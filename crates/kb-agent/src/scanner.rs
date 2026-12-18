use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use jiff::Timestamp;
use kb_sync::constants::{MAX_ATTACHMENT_BYTES, MAX_MARKDOWN_BYTES};
use kb_sync::crypto::hash_bytes_blake3;
use kb_sync::paths::{IgnoreRules, detect_mime_type, is_allowed_attachment_mime, is_markdown_path, normalize_rel_path};
use kb_sync::protocol::{FileKind, ManifestEntry};
use walkdir::WalkDir;

use crate::ingest::audit::MAX_BINARY_DOC_BYTES;
use crate::ingest::is_ingestable_doc_path;
use crate::staging::{CONVERSION_PROMPT_FILE_NAME, STAGING_DIR_NAME};

/// Coarse racy-stat guard when filesystem mtime has whole-second granularity (`subsec_nanos == 0`).
const RACY_STAT_WINDOW_COARSE: Duration = Duration::from_secs(2);
/// Subsecond racy-stat guard for modern nanosecond/millisecond filesystems (APFS, ext4, NTFS).
const RACY_STAT_WINDOW_SUBSEC: Duration = Duration::from_millis(50);

/// Portable file metadata stamp used to skip redundant disk reads for demonstrably unchanged files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FileStamp {
    pub size_bytes: u64,
    pub mtime: Option<SystemTime>,
    #[cfg(unix)]
    pub dev: u64,
    #[cfg(unix)]
    pub ino: u64,
    #[cfg(unix)]
    pub ctime: i64,
    #[cfg(unix)]
    pub ctime_nsec: i64,
}

impl FileStamp {
    pub(crate) fn from_metadata(metadata: &walkdir::Metadata) -> Self {
        #[cfg(unix)]
        {
            use walkdir::os::unix::MetadataExt;
            Self {
                size_bytes: metadata.len(),
                mtime: metadata.modified().ok(),
                dev: metadata.dev(),
                ino: metadata.ino(),
                ctime: metadata.ctime(),
                ctime_nsec: metadata.ctime_nsec(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                size_bytes: metadata.len(),
                mtime: metadata.modified().ok(),
            }
        }
    }
}

/// Frontmatter human-review visibility gate cached per Markdown note across incremental reloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum FrontmatterGate {
    /// Note is indexed and served normally over the tunnel.
    #[default]
    Allowed,
    /// Excluded because YAML frontmatter sets `review_status: pending` (counted in `staged_note_count`).
    ReviewPending,
    /// Excluded because YAML frontmatter sets `review_status: rejected` or `kb_rag_exclude: true`.
    Excluded,
}

/// Lightweight per-file cache entry kept by [`crate::local_index::LocalVaultIndex`] across reloads.
#[derive(Debug, Clone)]
pub(crate) struct CachedScanMeta {
    pub file_kind: FileKind,
    pub abs_path: PathBuf,
    pub size_bytes: u64,
    pub remote_mtime: Option<Timestamp>,
    pub content_hash: String,
    pub mime_type: String,
    pub stamp: FileStamp,
    pub frontmatter_gate: FrontmatterGate,
}

/// Classification of a file observed during an incremental vault scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScannedFileStatus {
    /// Stat stamp matched and fell outside the racy window; file bytes were not re-read.
    StatCacheHit,
    /// File was read and BLAKE3-hashed, and its hash matched the cached entry.
    HashMatched,
    /// File is new or its content hash changed since the previous scan.
    Updated,
}

/// Lightweight scanned entry returned by [`scan_vault_for_index`].
#[derive(Debug, Clone)]
pub(crate) struct IndexedScanEntry {
    pub entry: ManifestEntry,
    pub abs_path: PathBuf,
    pub stamp: FileStamp,
    pub status: ScannedFileStatus,
}

/// Output of [`scan_vault_for_index`] carrying canonical root, compiled ignore rules, and sorted file headers.
#[derive(Debug)]
pub(crate) struct IndexScanResult {
    pub canonical_root: PathBuf,
    pub ignore_rules: IgnoreRules,
    pub scan_started_at: SystemTime,
    pub files: Vec<IndexedScanEntry>,
    pub warnings: Vec<String>,
    pub case_collisions: Vec<(String, String)>,
    /// Count-only tally of Markdown notes inside `_staging/` (excluding `CONVERSION_PROMPT.md` and symlinks).
    pub staging_dir_note_count: u64,
    /// Count-only tally of files excluded by credential/secret ignore rules (`.env`, `*.pem`, `*.key`, etc.).
    pub excluded_secret_count: u64,
}

/// A single local vault file scanned for sync.
#[derive(Debug, Clone)]
pub struct ScannedFile {
    pub entry: ManifestEntry,
    pub abs_path: PathBuf,
}

/// Complete output of [`scan_local_vault`].
#[derive(Debug, Clone)]
pub struct ScanResult {
    pub files: Vec<ScannedFile>,
    pub warnings: Vec<String>,
    pub case_collisions: Vec<(String, String)>,
}

/// Errors returned by [`scan_local_vault`], separating mount sentinel failures from I/O errors.
#[derive(Debug)]
pub enum ScanError {
    MountUnavailable(String),
    IgnoreRules(String),
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MountUnavailable(msg) => write!(f, "vault mount unavailable: {msg}"),
            Self::IgnoreRules(msg) => write!(f, "invalid ignore rules: {msg}"),
        }
    }
}

impl std::error::Error for ScanError {}

/// Detect case-insensitive path collisions (e.g. `Notes/Foo.md` vs `notes/foo.md`).
#[must_use]
pub fn detect_case_collisions(paths: &[String]) -> Vec<(String, String)> {
    let mut seen: HashMap<String, String> = HashMap::with_capacity(paths.len());
    let mut collisions = Vec::new();

    for path in paths {
        let folded = path.to_lowercase();
        if let Some(existing) = seen.get(&folded) {
            if existing != path {
                collisions.push((existing.clone(), path.clone()));
            }
        } else {
            seen.insert(folded, path.clone());
        }
    }

    collisions.sort();
    collisions
}

/// Scan a local Obsidian vault directory safely, enforcing:
/// - Mount sentinel verification (root exists + `.obsidian` OR `.kb-rag-vault` OR non-empty `.md` when previously synced)
/// - Symlink-escape rejection (`verify_no_symlink_escape`)
/// - Default + `.kb-rag-ignore` glob filtering
/// - Size caps (`5 MB` markdown, `10 MB` attachments)
/// - Attachment MIME allowlist
/// - Raw-byte `BLAKE3` content hashing
/// - Case-insensitive path collision warnings
pub fn scan_local_vault(root: &Path, previously_synced: bool) -> Result<ScanResult, ScanError> {
    let empty_cache = HashMap::new();
    let scan = scan_vault_for_index(root, previously_synced, None, &empty_cache, |_, _, _| {})?;
    let files = scan
        .files
        .into_iter()
        .map(|f| ScannedFile {
            entry: f.entry,
            abs_path: f.abs_path,
        })
        .collect();
    let mut warnings = scan.warnings;
    for (first, second) in &scan.case_collisions {
        warnings.push(format!(
            "case-insensitive path collision detected: '{first}' vs '{second}'"
        ));
    }
    Ok(ScanResult {
        files,
        warnings,
        case_collisions: scan.case_collisions,
    })
}

fn stamp_is_clean_cache_hit(
    cached: &CachedScanMeta,
    current_stamp: &FileStamp,
    safe_abs_path: &Path,
    file_kind: FileKind,
    prev_scan_started_at: Option<SystemTime>,
) -> bool {
    if cached.file_kind != file_kind || cached.abs_path != safe_abs_path || cached.stamp != *current_stamp {
        return false;
    }
    let (Some(mtime), Some(prev_scan)) = (current_stamp.mtime, prev_scan_started_at) else {
        return false;
    };
    let has_subsec = mtime.duration_since(UNIX_EPOCH).is_ok_and(|d| d.subsec_nanos() != 0);
    let racy_window = if has_subsec {
        RACY_STAT_WINDOW_SUBSEC
    } else {
        RACY_STAT_WINDOW_COARSE
    };
    if !prev_scan.duration_since(mtime).is_ok_and(|age| age >= racy_window) {
        return false;
    }
    // On Unix, also guard against tools that overwrite a file while preserving/backdating `mtime`:
    // require `ctime` to fall outside the racy-stat window as well.
    #[cfg(unix)]
    {
        let ctime_sys = if current_stamp.ctime >= 0 {
            UNIX_EPOCH.checked_add(Duration::new(
                current_stamp.ctime as u64,
                current_stamp.ctime_nsec.clamp(0, 999_999_999) as u32,
            ))
        } else {
            None
        };
        let Some(ctime_sys) = ctime_sys else {
            return false;
        };
        let ctime_window = if current_stamp.ctime_nsec != 0 {
            RACY_STAT_WINDOW_SUBSEC
        } else {
            RACY_STAT_WINDOW_COARSE
        };
        if !prev_scan.duration_since(ctime_sys).is_ok_and(|age| age >= ctime_window) {
            return false;
        }
    }
    true
}

/// Incremental, single-read vault scanner for [`crate::local_index::LocalVaultIndex`].
///
/// - Enforces the exact same mount sentinel, symlink-escape, `.kb-rag-ignore`, size-cap,
///   MIME allowlist, and case-collision rules as [`scan_local_vault`].
/// - Skips disk reads for demonstrably unchanged files whose [`FileStamp`] matches `prev_cache`
///   outside the racy-stat window.
/// - Streams raw Markdown bytes directly to `on_updated_markdown` for new or content-changed
///   notes so each file is read from disk at most once and raw byte buffers are dropped immediately.
pub(crate) fn scan_vault_for_index<F>(
    root: &Path,
    previously_synced: bool,
    prev_scan_started_at: Option<SystemTime>,
    prev_cache: &HashMap<String, CachedScanMeta>,
    on_updated_markdown: F,
) -> Result<IndexScanResult, ScanError>
where
    F: FnMut(&ManifestEntry, &Path, &[u8]),
{
    scan_mount_for_index(
        "",
        root,
        previously_synced,
        prev_scan_started_at,
        prev_cache,
        false,
        &[],
        on_updated_markdown,
    )
}

/// Per-mount incremental scanner used by [`crate::local_index::LocalVaultIndex`] in both legacy
/// single-root (`mount_name == ""`) and multi-root (`mount_name != ""`) modes.
///
/// All ignore rules (`.kb-rag-ignore`, CLI `--exclude-glob`, credential/secret exclusions,
/// `_staging/`, `_inbox/`) and symlink-escape checks (`verify_allowed_target`) are evaluated
/// strictly against this mount's `canonical_root` and mount-local relative path before applying
/// the virtual `<mount_name>/` prefix.
#[allow(clippy::too_many_arguments)]
pub(crate) fn scan_mount_for_index<F>(
    mount_name: &str,
    root: &Path,
    previously_synced: bool,
    prev_scan_started_at: Option<SystemTime>,
    prev_cache: &HashMap<String, CachedScanMeta>,
    auto_ingest_binary_docs: bool,
    extra_exclude_globs: &[String],
    mut on_updated_file: F,
) -> Result<IndexScanResult, ScanError>
where
    F: FnMut(&ManifestEntry, &Path, &[u8]),
{
    let scan_started_at = SystemTime::now();
    let mount_label = if mount_name.is_empty() {
        format!("vault root '{}'", root.display())
    } else {
        format!("mount '{}' ('{}')", mount_name, root.display())
    };

    if !root.exists() || !root.is_dir() {
        return Err(ScanError::MountUnavailable(format!(
            "{mount_label} does not exist or is not a directory"
        )));
    }

    let canonical_root = std::fs::canonicalize(root)
        .map_err(|err| ScanError::MountUnavailable(format!("cannot canonicalize {mount_label}: {err}")))?;

    let has_obsidian = canonical_root.join(".obsidian").exists();
    let has_kb_sentinel = canonical_root.join(".kb-rag-vault").exists();

    let ignore_rules =
        IgnoreRules::from_vault_root_with_extra(&canonical_root, extra_exclude_globs).map_err(|err| {
            if mount_name.is_empty() {
                ScanError::IgnoreRules(err.to_string())
            } else {
                ScanError::IgnoreRules(format!("mount '{mount_name}': {err}"))
            }
        })?;

    let mut files: Vec<IndexedScanEntry> = Vec::with_capacity(prev_cache.len());
    let mut warnings: Vec<String> = Vec::new();
    let mut excluded_secret_count: u64 = 0;

    let mut iter = WalkDir::new(&canonical_root).follow_links(false).into_iter();
    while let Some(next_entry) = iter.next() {
        let entry = match next_entry {
            Ok(e) => e,
            Err(err) => {
                warnings.push(format!("walk error: {err}"));
                continue;
            }
        };

        if entry.depth() == 0 {
            continue;
        }

        let rel_os = match entry.path().strip_prefix(&canonical_root) {
            Ok(p) => p,
            Err(_) => continue,
        };
        let Some(rel_raw) = rel_os.to_str() else {
            warnings.push(format!("skipping non-UTF-8 path: {}", entry.path().display()));
            continue;
        };

        let local_rel_path = match normalize_rel_path(rel_raw) {
            Ok(p) => p,
            Err(err) => {
                warnings.push(format!("skipping invalid path '{rel_raw}': {err}"));
                continue;
            }
        };

        // Evaluate per-root ignore and credential rules strictly on mount-local relative paths.
        if ignore_rules.is_ignored(&local_rel_path) {
            if ignore_rules.is_credential_file(&local_rel_path) {
                if entry.file_type().is_dir() {
                    excluded_secret_count =
                        excluded_secret_count.saturating_add(count_files_in_credential_dir(entry.path()));
                    iter.skip_current_dir();
                } else {
                    excluded_secret_count = excluded_secret_count.saturating_add(1);
                }
            } else if entry.file_type().is_dir() {
                iter.skip_current_dir();
            }
            continue;
        }

        let virtual_rel_path = if mount_name.is_empty() {
            local_rel_path.clone()
        } else {
            format!("{mount_name}/{local_rel_path}")
        };

        let (safe_abs_path, reused_entry_meta) = if entry.path_is_symlink() {
            match ignore_rules.verify_allowed_target(&canonical_root, entry.path()) {
                Ok(target) => {
                    if target.is_dir() {
                        warnings.push(format!(
                            "skipping directory symlink '{virtual_rel_path}' to avoid cycles"
                        ));
                        continue;
                    }
                    (target, false)
                }
                Err(err) => {
                    if symlink_targets_credential_file(&canonical_root, entry.path(), &ignore_rules) {
                        excluded_secret_count = excluded_secret_count.saturating_add(1);
                    }
                    warnings.push(format!("rejected symlink '{virtual_rel_path}': {err}"));
                    continue;
                }
            }
        } else {
            if entry.file_type().is_dir() {
                continue;
            }
            match std::fs::canonicalize(entry.path()) {
                Ok(canon) if canon == entry.path() => {
                    // `entry.path()` is already under `canonical_root` and its `local_rel_path`
                    // already passed `ignore_rules.is_ignored(&local_rel_path)` above.
                    (canon, true)
                }
                _ => match ignore_rules.verify_allowed_target(&canonical_root, entry.path()) {
                    Ok(p) => (p, false),
                    Err(err) => {
                        warnings.push(format!("rejected path '{virtual_rel_path}': {err}"));
                        continue;
                    }
                },
            }
        };

        let metadata = if reused_entry_meta {
            match entry.metadata() {
                Ok(m) => m,
                Err(err) => {
                    warnings.push(format!("failed to stat '{virtual_rel_path}': {err}"));
                    continue;
                }
            }
        } else {
            match walkdir::metadata(&safe_abs_path) {
                Ok(m) => m,
                Err(err) => {
                    warnings.push(format!("failed to stat '{virtual_rel_path}': {err}"));
                    continue;
                }
            }
        };

        if !metadata.is_file() {
            continue;
        }

        let size_bytes = metadata.len();
        let file_kind = if is_markdown_path(&local_rel_path) {
            FileKind::Markdown
        } else {
            FileKind::Attachment
        };

        let is_auto_ingestable_doc =
            auto_ingest_binary_docs && file_kind == FileKind::Attachment && is_ingestable_doc_path(&local_rel_path);
        let size_cap = match file_kind {
            FileKind::Markdown => MAX_MARKDOWN_BYTES as u64,
            FileKind::Attachment if is_auto_ingestable_doc => MAX_BINARY_DOC_BYTES as u64,
            FileKind::Attachment => MAX_ATTACHMENT_BYTES as u64,
        };
        if size_bytes > size_cap {
            warnings.push(format!(
                "skipping '{virtual_rel_path}': size {size_bytes} bytes exceeds {} limit ({size_cap} bytes)",
                file_kind
            ));
            continue;
        }

        let mut stamp = FileStamp::from_metadata(&metadata);

        if let Some(cached) = prev_cache.get(&virtual_rel_path)
            && stamp_is_clean_cache_hit(cached, &stamp, &safe_abs_path, file_kind, prev_scan_started_at)
        {
            files.push(IndexedScanEntry {
                entry: ManifestEntry {
                    rel_path: virtual_rel_path,
                    file_kind,
                    size_bytes: cached.size_bytes,
                    remote_mtime: cached.remote_mtime,
                    content_hash: cached.content_hash.clone(),
                    mime_type: Some(cached.mime_type.clone()),
                },
                abs_path: safe_abs_path,
                stamp,
                status: ScannedFileStatus::StatCacheHit,
            });
            continue;
        }

        let raw_bytes = match std::fs::read(&safe_abs_path) {
            Ok(b) => b,
            Err(err) => {
                warnings.push(format!("failed to read '{virtual_rel_path}': {err}"));
                continue;
            }
        };

        // Re-check actual bytes read in case the file grew concurrently between stat and read.
        if (raw_bytes.len() as u64) > size_cap {
            warnings.push(format!(
                "skipping '{virtual_rel_path}': read {} bytes exceeding {size_cap} bytes",
                raw_bytes.len()
            ));
            continue;
        }
        if (raw_bytes.len() as u64) != size_bytes {
            // Concurrent modification between stat and read: force re-verification on next reload.
            stamp.size_bytes = raw_bytes.len() as u64;
            stamp.mtime = None;
        }

        let mime_type = detect_mime_type(&local_rel_path, &raw_bytes);
        if file_kind == FileKind::Attachment && !is_allowed_attachment_mime(&mime_type) {
            warnings.push(format!(
                "skipping disallowed attachment '{virtual_rel_path}' (MIME '{mime_type}')"
            ));
            continue;
        }

        let content_hash = hash_bytes_blake3(&raw_bytes);
        let remote_mtime = metadata.modified().ok().and_then(|st| Timestamp::try_from(st).ok());

        let entry = ManifestEntry {
            rel_path: virtual_rel_path,
            file_kind,
            size_bytes: raw_bytes.len() as u64,
            remote_mtime,
            content_hash,
            mime_type: Some(mime_type),
        };

        let hash_matched = prev_cache
            .get(&entry.rel_path)
            .is_some_and(|cached| cached.file_kind == file_kind && cached.content_hash == entry.content_hash);

        let status = if hash_matched {
            ScannedFileStatus::HashMatched
        } else {
            if file_kind == FileKind::Markdown || is_auto_ingestable_doc {
                on_updated_file(&entry, &safe_abs_path, &raw_bytes);
            }
            ScannedFileStatus::Updated
        };

        files.push(IndexedScanEntry {
            entry,
            abs_path: safe_abs_path,
            stamp,
            status,
        });
    }

    files.sort_by(|a, b| a.entry.rel_path.cmp(&b.entry.rel_path));

    let has_non_empty_md = files.iter().any(|f| {
        f.entry.size_bytes > 0
            && (f.entry.file_kind == FileKind::Markdown
                || (auto_ingest_binary_docs && is_ingestable_doc_path(&f.entry.rel_path)))
    });

    if !has_obsidian && !has_kb_sentinel && !has_non_empty_md {
        let reason = if previously_synced {
            format!(
                "{mount_label}: previously synced folder has no non-empty .md notes, .kb-rag-vault, or .obsidian marker (possible unmounted volume)"
            )
        } else {
            format!("{mount_label}: folder contains no non-empty .md notes (and no .kb-rag-vault or .obsidian marker)")
        };
        return Err(ScanError::MountUnavailable(reason));
    }

    let rel_paths: Vec<String> = files.iter().map(|f| f.entry.rel_path.clone()).collect();
    let case_collisions = detect_case_collisions(&rel_paths);

    let staging_dir_note_count = count_staging_markdown_notes(&canonical_root, &ignore_rules);

    Ok(IndexScanResult {
        canonical_root,
        ignore_rules,
        scan_started_at,
        files,
        warnings,
        case_collisions,
        staging_dir_note_count,
        excluded_secret_count,
    })
}

/// Count-only scan of non-directory entries inside an ignored credential directory (e.g. `secrets/`),
/// reading zero bytes and never following symlinks.
fn count_files_in_credential_dir(dir: &Path) -> u64 {
    let mut count: u64 = 0;
    let mut iter = WalkDir::new(dir).follow_links(false).into_iter();
    while let Some(next_entry) = iter.next() {
        let Ok(entry) = next_entry else {
            continue;
        };
        if entry.depth() == 0 {
            continue;
        }
        if entry.file_type().is_dir() {
            if matches!(entry.file_name().to_str(), Some(".obsidian" | ".git" | ".trash")) {
                iter.skip_current_dir();
            }
            continue;
        }
        count = count.saturating_add(1);
    }
    count
}

fn symlink_targets_credential_file(canonical_root: &Path, candidate: &Path, ignore_rules: &IgnoreRules) -> bool {
    let Ok(canon) = std::fs::canonicalize(candidate) else {
        return false;
    };
    let Ok(rel_os) = canon.strip_prefix(canonical_root) else {
        return false;
    };
    let Some(rel_raw) = rel_os.to_str() else {
        return false;
    };
    let Ok(rel_norm) = normalize_rel_path(rel_raw) else {
        return false;
    };
    ignore_rules.is_credential_file(&rel_norm)
}

/// Count-only scan of Markdown draft notes sitting in `<vault>/_staging/` (case-insensitive dir match,
/// zero filenames or content read).
///
/// Excludes `_staging/CONVERSION_PROMPT.md`, symlinks, hidden metadata directories, temporary lock files,
/// and credential-pattern filenames.
fn count_staging_markdown_notes(canonical_root: &Path, ignore_rules: &IgnoreRules) -> u64 {
    let Ok(entries) = std::fs::read_dir(canonical_root) else {
        return 0;
    };

    let mut count: u64 = 0;
    for dir_entry in entries.flatten() {
        let Some(name) = dir_entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !name.eq_ignore_ascii_case(STAGING_DIR_NAME) {
            continue;
        }
        let staging_dir = dir_entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&staging_dir) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let Ok(canon_staging) = std::fs::canonicalize(&staging_dir) else {
            continue;
        };
        if !canon_staging.starts_with(canonical_root) {
            continue;
        }

        let mut iter = WalkDir::new(&canon_staging).follow_links(false).into_iter();
        while let Some(next_entry) = iter.next() {
            let Ok(entry) = next_entry else {
                continue;
            };
            if entry.depth() == 0 {
                continue;
            }
            if entry.path_is_symlink() {
                continue;
            }
            let Ok(rel_in_staging) = entry.path().strip_prefix(&canon_staging) else {
                continue;
            };
            let Some(rel_raw) = rel_in_staging.to_str() else {
                continue;
            };
            let Ok(rel_norm) = normalize_rel_path(rel_raw) else {
                continue;
            };

            if entry.file_type().is_dir() {
                if matches!(entry.file_name().to_str(), Some(".obsidian" | ".git" | ".trash")) {
                    iter.skip_current_dir();
                }
                continue;
            }

            if !entry.file_type().is_file() {
                continue;
            }
            if rel_norm.eq_ignore_ascii_case(CONVERSION_PROMPT_FILE_NAME) {
                continue;
            }
            if ignore_rules.is_credential_file(&rel_norm) {
                continue;
            }
            if let Some(fname) = entry.file_name().to_str()
                && (fname.starts_with('~') || fname.ends_with(".tmp"))
            {
                continue;
            }
            if is_markdown_path(&rel_norm) {
                count = count.saturating_add(1);
            }
        }
    }

    count
}

/// Normalize Markdown line endings (`\r\n` and standalone `\r` -> `\n`) for upload.
#[must_use]
pub fn normalize_line_endings(text: &str) -> String {
    if !text.contains('\r') {
        return text.to_owned();
    }
    text.replace("\r\n", "\n").replace('\r', "\n")
}
