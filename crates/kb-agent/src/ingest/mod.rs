pub mod audit;
pub mod cache;
pub mod docx;
pub mod pdf;

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, bail};
use kb_sync::crypto::hash_bytes_blake3;
use kb_sync::ignore::IgnoreRules;
use kb_sync::paths::{join_rel_path, normalize_rel_path, verify_no_symlink_escape};
use kb_vault::parse_markdown;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use walkdir::WalkDir;

use crate::config::{IngestMode, clean_canonical_vault_path};
use crate::ingest::audit::{
    ExtractedDocument, ExtractionRiskFlag, MAX_BINARY_DOC_BYTES, MAX_EXTRACTED_MD_BYTES, PageTrustStatus,
    SourceDocType, parse_document_anchors,
};
use crate::ingest::cache::{IngestDiskCache, is_valid_blake3_hex};
use crate::staging::{
    CONVERSION_PROMPT_FILE_NAME, INBOX_DIR_NAME, STAGING_DIR_NAME, contains_secret_material, ensure_local_subdir,
};

static INGEST_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Returns `true` when `rel_path` has a supported Phase 1 binary document extension (`.pdf` or `.docx`).
#[must_use]
pub fn is_ingestable_doc_path(rel_path: &str) -> bool {
    SourceDocType::from_extension(rel_path).is_some()
}

/// Extract and deterministically audit a single PDF or DOCX byte buffer with zero LLM involvement.
#[must_use]
pub fn ingest_file_bytes(source_rel_path: &str, bytes: &[u8], review_status: &str) -> ExtractedDocument {
    match SourceDocType::from_extension(source_rel_path) {
        Some(SourceDocType::Pdf) => pdf::extract_pdf(source_rel_path, bytes, review_status),
        Some(SourceDocType::Docx) => docx::extract_docx(source_rel_path, bytes, review_status),
        None => ExtractedDocument::rejected(
            source_rel_path.to_owned(),
            SourceDocType::Pdf,
            hash_bytes_blake3(bytes),
            ExtractionRiskFlag::InvalidMagicBytes,
            format!("unsupported binary document extension for '{source_rel_path}' (expected .pdf or .docx)"),
        ),
    }
}

/// Extract or load a BLAKE3-cached virtual document for opt-in `auto-verified-only` indexing.
///
/// Always checks secret absence and rejects any `Rejected` document. Re-renders with the live
/// `source_rel_path` if the same bytes were cached under a different filename.
#[must_use]
pub fn extract_or_load_cached_auto_verified(
    source_rel_path: &str,
    bytes: &[u8],
    cache: Option<&IngestDiskCache>,
) -> ExtractedDocument {
    let Some(doc_type) = SourceDocType::from_extension(source_rel_path) else {
        return ExtractedDocument::rejected(
            source_rel_path.to_owned(),
            SourceDocType::Pdf,
            hash_bytes_blake3(bytes),
            ExtractionRiskFlag::InvalidMagicBytes,
            format!("unsupported binary document extension for '{source_rel_path}'"),
        );
    };
    let source_blake3 = hash_bytes_blake3(bytes);

    if let Some(disk_cache) = cache
        && let Some(cached) = disk_cache.get(&source_blake3, doc_type)
    {
        // Re-check that cached frontmatter `source_file` matches the current `source_rel_path`
        // so renamed/copied identical files carry accurate provenance.
        let parsed = parse_markdown(source_rel_path, &cached.rendered_markdown);
        let cached_source_matches =
            parsed.frontmatter_json.get("source_file").and_then(Value::as_str) == Some(source_rel_path);
        if cached_source_matches {
            return ExtractedDocument {
                source_rel_path: source_rel_path.to_owned(),
                source_type: cached.source_type,
                source_blake3: cached.source_blake3,
                title: parsed.title,
                overall_status: cached.overall_status,
                document_flags: cached.document_flags,
                rejection_reason: None,
                units: Vec::new(),
                verified_units: cached.verified_units,
                needs_review_units: cached.needs_review_units,
                rejected_units: cached.rejected_units,
                rendered_markdown: cached.rendered_markdown,
            };
        }
    }

    let extracted = ingest_file_bytes(source_rel_path, bytes, "approved");
    if let Some(disk_cache) = cache
        && extracted.overall_status != PageTrustStatus::Rejected
    {
        let _ = disk_cache.put(&extracted, &extracted.rendered_markdown);
    }
    extracted
}

/// Per-file outcome emitted by [`ingest_vault_documents`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestFileOutcome {
    pub source_rel_path: String,
    pub source_type: SourceDocType,
    pub source_blake3: String,
    pub status: PageTrustStatus,
    pub verified_units: Vec<u32>,
    pub needs_review_units: Vec<u32>,
    pub rejected_units: Vec<u32>,
    pub risk_flags: Vec<ExtractionRiskFlag>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staging_rel_path: Option<String>,
    pub cached: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejection_reason: Option<String>,
}

/// Summary report returned by `kb-rag-agent ingest run`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestRunReport {
    pub vault_root: PathBuf,
    pub mode: IngestMode,
    pub processed: usize,
    pub staged: usize,
    pub cached: usize,
    pub verified: usize,
    pub needs_review: usize,
    pub rejected: usize,
    pub outcomes: Vec<IngestFileOutcome>,
}

/// Per-document status entry returned by `kb-rag-agent ingest status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestDocumentStatus {
    pub source_rel_path: String,
    pub source_type: SourceDocType,
    pub source_blake3: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staging_rel_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_rel_path: Option<String>,
    pub cached: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub risk_flags: Vec<String>,
}

/// Summary report returned by `kb-rag-agent ingest status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestStatusReport {
    pub vault_root: PathBuf,
    pub documents: Vec<IngestDocumentStatus>,
    pub pending_staging_count: usize,
    pub approved_count: usize,
    pub stale_count: usize,
    pub uningested_count: usize,
}

/// Summary report returned by `kb-rag-agent ingest approve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApproveDraftReport {
    pub staging_rel_path: String,
    pub approved_rel_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_blake3: Option<String>,
    pub partial_verified: bool,
    pub bytes_written: u64,
}

/// Run deterministic local PDF & DOCX ingestion over a vault (or a single `--source` file inside it).
pub fn ingest_vault_documents(
    vault_root: &Path,
    single_source: Option<&Path>,
    mode: IngestMode,
    cache_dir: Option<&Path>,
) -> Result<IngestRunReport> {
    let canonical_root = canonicalize_vault_root(vault_root)?;
    let ignore_rules = IgnoreRules::from_vault_root(&canonical_root)
        .map_err(|err| anyhow::anyhow!("failed to load ignore rules: {err}"))?;
    let disk_cache = cache_dir.map(|d| IngestDiskCache::new(d.to_path_buf()));

    let sources = match single_source {
        Some(src) => vec![resolve_single_source_file(&canonical_root, &ignore_rules, src)?],
        None => discover_ingestable_sources(&canonical_root, &ignore_rules),
    };

    if mode == IngestMode::Quarantine && !sources.is_empty() {
        let staging_dir = canonical_root.join(STAGING_DIR_NAME);
        ensure_local_subdir(&canonical_root, &staging_dir, STAGING_DIR_NAME)?;
    }

    let mut report = IngestRunReport {
        vault_root: canonical_root.clone(),
        mode,
        processed: 0,
        staged: 0,
        cached: 0,
        verified: 0,
        needs_review: 0,
        rejected: 0,
        outcomes: Vec::with_capacity(sources.len()),
    };

    let mut used_staging_paths: HashSet<String> = HashSet::new();

    for (source_rel_path, abs_path) in sources {
        let doc_type = SourceDocType::from_extension(&source_rel_path).unwrap_or(SourceDocType::Pdf);
        let bytes = match read_bounded_binary_file(&abs_path) {
            Ok(b) => b,
            Err((flag, reason)) => {
                report.processed += 1;
                report.rejected += 1;
                report.outcomes.push(IngestFileOutcome {
                    source_rel_path,
                    source_type: doc_type,
                    source_blake3: String::new(),
                    status: PageTrustStatus::Rejected,
                    verified_units: Vec::new(),
                    needs_review_units: Vec::new(),
                    rejected_units: Vec::new(),
                    risk_flags: vec![flag],
                    staging_rel_path: None,
                    cached: false,
                    rejection_reason: Some(reason),
                });
                continue;
            }
        };

        let review_status = match mode {
            IngestMode::Quarantine => "pending",
            IngestMode::AutoVerifiedOnly => "approved",
        };
        let extracted = ingest_file_bytes(&source_rel_path, &bytes, review_status);

        report.processed += 1;
        match extracted.overall_status {
            PageTrustStatus::Verified => report.verified += 1,
            PageTrustStatus::NeedsReview => report.needs_review += 1,
            PageTrustStatus::Rejected => report.rejected += 1,
        }

        let mut staging_rel_path = None;
        let mut was_cached = false;

        if extracted.overall_status != PageTrustStatus::Rejected {
            match mode {
                IngestMode::Quarantine => {
                    let target_rel = write_ingest_staging_draft(
                        &canonical_root,
                        &ignore_rules,
                        &source_rel_path,
                        &extracted.rendered_markdown,
                        &mut used_staging_paths,
                    )?;
                    staging_rel_path = Some(target_rel);
                    report.staged += 1;
                }
                IngestMode::AutoVerifiedOnly => {
                    if let Some(ref c) = disk_cache {
                        c.put(&extracted, &extracted.rendered_markdown)?;
                        was_cached = true;
                        report.cached += 1;
                    }
                }
            }
        }

        report.outcomes.push(IngestFileOutcome {
            source_rel_path: extracted.source_rel_path,
            source_type: extracted.source_type,
            source_blake3: extracted.source_blake3,
            status: extracted.overall_status,
            verified_units: extracted.verified_units,
            needs_review_units: extracted.needs_review_units,
            rejected_units: extracted.rejected_units,
            risk_flags: extracted.document_flags,
            staging_rel_path,
            cached: was_cached,
            rejection_reason: extracted.rejection_reason,
        });
    }

    Ok(report)
}

/// Inspect ingestion status across all `.pdf` / `.docx` documents in `vault_root` (including `_inbox/`).
pub fn ingest_status(vault_root: &Path, cache_dir: Option<&Path>) -> Result<IngestStatusReport> {
    let canonical_root = canonicalize_vault_root(vault_root)?;
    let ignore_rules = IgnoreRules::from_vault_root(&canonical_root)
        .map_err(|err| anyhow::anyhow!("failed to load ignore rules: {err}"))?;
    let disk_cache = cache_dir.map(|d| IngestDiskCache::new(d.to_path_buf()));

    let sources = discover_ingestable_sources(&canonical_root, &ignore_rules);

    // Index existing staging drafts and approved live Markdown notes by `source_file`.
    let mut staged_by_source: BTreeMap<String, (String, Option<String>, Vec<String>)> = BTreeMap::new();
    let mut approved_by_source: BTreeMap<String, (String, Option<String>, Vec<String>)> = BTreeMap::new();

    for entry in WalkDir::new(&canonical_root).follow_links(false).into_iter().flatten() {
        if entry.depth() == 0 || entry.path_is_symlink() || !entry.file_type().is_file() {
            continue;
        }
        let Ok(rel_os) = entry.path().strip_prefix(&canonical_root) else {
            continue;
        };
        let Some(rel_raw) = rel_os.to_str() else {
            continue;
        };
        let Ok(rel_norm) = normalize_rel_path(rel_raw) else {
            continue;
        };
        if !rel_norm.ends_with(".md") && !rel_norm.ends_with(".markdown") {
            continue;
        }
        if ignore_rules.is_credential_file(&rel_norm) {
            continue;
        }
        let is_in_staging = is_under_dir(&rel_norm, STAGING_DIR_NAME);
        if !is_in_staging && ignore_rules.is_ignored(&rel_norm) {
            continue;
        }
        if is_in_staging && rel_norm.eq_ignore_ascii_case(&format!("{STAGING_DIR_NAME}/{CONVERSION_PROMPT_FILE_NAME}"))
        {
            continue;
        }
        let Ok(content) = fs::read_to_string(entry.path()) else {
            continue;
        };
        let parsed = parse_markdown(&rel_norm, &content);
        let Some(src_file) = parsed
            .frontmatter_json
            .get("source_file")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Ok(src_norm) = normalize_rel_path(src_file) else {
            continue;
        };
        let fm_blake3 = parsed
            .frontmatter_json
            .get("source_blake3")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_owned());
        let risk_flags: Vec<String> = parsed
            .frontmatter_json
            .get("extraction_risk_flags")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).map(ToOwned::to_owned).collect())
            .unwrap_or_default();

        let review_status_fm = parsed
            .frontmatter_json
            .get("review_status")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase());
        let is_excluded_fm = parsed
            .frontmatter_json
            .get("kb_rag_exclude")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || review_status_fm.as_deref() == Some("rejected");
        let is_pending_fm = review_status_fm.as_deref() == Some("pending");

        if is_in_staging {
            staged_by_source.insert(src_norm, (rel_norm, fm_blake3, risk_flags));
        } else if is_excluded_fm {
            // Excluded via frontmatter (`kb_rag_exclude: true` or `review_status: rejected`) — never count as approved.
        } else if is_pending_fm {
            staged_by_source
                .entry(src_norm)
                .or_insert((rel_norm, fm_blake3, risk_flags));
        } else {
            approved_by_source.insert(src_norm, (rel_norm, fm_blake3, risk_flags));
        }
    }

    let mut documents = Vec::with_capacity(sources.len());
    let mut pending_staging_count = 0usize;
    let mut approved_count = 0usize;
    let mut stale_count = 0usize;
    let mut uningested_count = 0usize;

    for (source_rel_path, abs_path) in sources {
        let Some(doc_type) = SourceDocType::from_extension(&source_rel_path) else {
            continue;
        };
        let source_blake3 = match read_bounded_binary_file(&abs_path) {
            Ok(bytes) => hash_bytes_blake3(&bytes),
            Err(_) => String::new(),
        };
        let cached = !source_blake3.is_empty()
            && disk_cache
                .as_ref()
                .is_some_and(|c| c.get(&source_blake3, doc_type).is_some());

        let staged = staged_by_source.get(&source_rel_path);
        let approved = approved_by_source.get(&source_rel_path);

        let (state, risk_flags) = if let Some((_, app_hash, flags)) = approved {
            if app_hash.as_deref() == Some(source_blake3.as_str()) {
                approved_count += 1;
                ("approved".to_owned(), flags.clone())
            } else {
                stale_count += 1;
                ("stale_source_needs_reverify".to_owned(), flags.clone())
            }
        } else if let Some((_, stg_hash, flags)) = staged {
            if stg_hash.as_deref() == Some(source_blake3.as_str()) {
                pending_staging_count += 1;
                ("pending_review".to_owned(), flags.clone())
            } else {
                stale_count += 1;
                ("stale_staging_needs_reingest".to_owned(), flags.clone())
            }
        } else if cached {
            approved_count += 1;
            ("cached_auto_verified".to_owned(), Vec::new())
        } else {
            uningested_count += 1;
            ("uningested".to_owned(), Vec::new())
        };

        documents.push(IngestDocumentStatus {
            source_rel_path,
            source_type: doc_type,
            source_blake3,
            state,
            staging_rel_path: staged.map(|(p, _, _)| p.clone()),
            approved_rel_path: approved.map(|(p, _, _)| p.clone()),
            cached,
            risk_flags,
        });
    }

    Ok(IngestStatusReport {
        vault_root: canonical_root,
        documents,
        pending_staging_count,
        approved_count,
        stale_count,
        uningested_count,
    })
}

/// Explicitly approve and promote a quarantined `_staging/<draft>.md` artifact into the live vault.
///
/// Enforces:
/// - strict `_staging/` source containment (no symlinks, no path traversal, never `CONVERSION_PROMPT.md`),
/// - zero secret material and zero hard-rejection risk flags,
/// - blocks partial documents containing `NeedsReview` pages/sections unless `allow_partial_verified == true`,
/// - cryptographic `source_blake3` re-verification against the live source `.pdf`/`.docx` on disk
///   (fails closed with `stale_source_needs_reverify`),
/// - flips `review_status: pending -> approved` (verified with `parse_markdown`),
/// - atomically writes destination outside `_staging/` and removes the staging draft.
pub fn approve_staging_draft(
    vault_root: &Path,
    staging_rel_path: &str,
    dest_subdir: Option<&str>,
    allow_partial_verified: bool,
) -> Result<ApproveDraftReport> {
    let canonical_root = canonicalize_vault_root(vault_root)?;
    let ignore_rules = IgnoreRules::from_vault_root(&canonical_root)
        .map_err(|err| anyhow::anyhow!("failed to load ignore rules: {err}"))?;

    let normalized_in = normalize_rel_path(staging_rel_path.trim())
        .map_err(|err| anyhow::anyhow!("invalid staging path '{staging_rel_path}': {err}"))?;
    let subpath = match normalized_in.split_once('/') {
        Some((first, rest)) if first.eq_ignore_ascii_case(STAGING_DIR_NAME) => rest.to_owned(),
        _ => normalized_in.clone(),
    };
    if subpath.is_empty() || subpath.eq_ignore_ascii_case(CONVERSION_PROMPT_FILE_NAME) {
        bail!("cannot approve '{staging_rel_path}': must name a staged .md draft inside _staging/");
    }
    if !subpath.ends_with(".md") && !subpath.ends_with(".markdown") {
        bail!("staging draft '{subpath}' must be a Markdown (.md) file");
    }
    if ignore_rules.is_credential_file(&subpath) {
        bail!("refusing to approve credential/secret filename '{subpath}'");
    }

    let full_staging_rel = format!("{STAGING_DIR_NAME}/{subpath}");
    let staging_dir = canonical_root.join(STAGING_DIR_NAME);
    let canon_staging = clean_canonical_vault_path(
        fs::canonicalize(&staging_dir)
            .with_context(|| format!("staging directory '{}' does not exist", staging_dir.display()))?,
    );
    if !canon_staging.starts_with(&canonical_root) {
        bail!("_staging resolves outside vault root");
    }

    let src_abs = join_rel_path(&canon_staging, &subpath);
    let src_meta =
        fs::symlink_metadata(&src_abs).with_context(|| format!("staging draft '{full_staging_rel}' not found"))?;
    if src_meta.file_type().is_symlink() || !src_meta.is_file() {
        bail!("staging draft '{full_staging_rel}' is a symlink or not a regular file");
    }
    let canon_src = clean_canonical_vault_path(
        fs::canonicalize(&src_abs).with_context(|| format!("failed to canonicalize '{full_staging_rel}'"))?,
    );
    if !canon_src.starts_with(&canon_staging) {
        bail!("staging draft '{full_staging_rel}' resolves outside _staging/");
    }
    if src_meta.len() as usize > MAX_EXTRACTED_MD_BYTES {
        bail!("staging draft '{full_staging_rel}' exceeds maximum size of {MAX_EXTRACTED_MD_BYTES} bytes");
    }

    let raw_md =
        fs::read_to_string(&canon_src).with_context(|| format!("failed to read staging draft '{full_staging_rel}'"))?;
    if contains_secret_material(&raw_md) {
        bail!("secret_content_detected: refusing to approve '{full_staging_rel}' containing secret material");
    }

    let parsed = parse_markdown(&full_staging_rel, &raw_md);
    if parsed.warnings.iter().any(|w| w.code == "invalid_frontmatter_yaml") {
        bail!("refusing to approve '{full_staging_rel}': malformed YAML frontmatter");
    }

    // Reject hard-rejection flags.
    if let Some(flags) = parsed
        .frontmatter_json
        .get("extraction_risk_flags")
        .and_then(Value::as_array)
    {
        for flag_str in flags.iter().filter_map(Value::as_str) {
            if let Some(flag) = ExtractionRiskFlag::parse_str(flag_str)
                && flag.is_hard_rejection()
            {
                bail!("refusing to approve '{full_staging_rel}': contains hard rejection flag '{flag_str}'");
            }
        }
    }

    let review_status_val = parsed
        .frontmatter_json
        .get("review_status")
        .and_then(Value::as_str)
        .map(str::trim);
    if review_status_val.is_some_and(|s| s.eq_ignore_ascii_case("rejected")) {
        bail!("refusing to approve '{full_staging_rel}': review_status is 'rejected'");
    }

    // Check unverified pages/sections gate.
    let anchors = parse_document_anchors(&raw_md);
    let mut unverified_units: Vec<u32> = anchors
        .iter()
        .filter(|a| a.status != PageTrustStatus::Verified)
        .map(|a| a.index)
        .collect();
    for key in ["needs_review_pages", "needs_review_sections"] {
        if let Some(arr) = parsed.frontmatter_json.get(key).and_then(Value::as_array) {
            for n in arr.iter().filter_map(Value::as_u64) {
                if let Ok(u) = u32::try_from(n)
                    && !unverified_units.contains(&u)
                {
                    unverified_units.push(u);
                }
            }
        }
    }
    unverified_units.sort_unstable();
    let partial_verified = !unverified_units.is_empty();
    if partial_verified && !allow_partial_verified {
        bail!(
            "refusing to approve '{full_staging_rel}': contains unverified pages/sections {unverified_units:?}. \
             Inspect the original document and re-run with `--allow-partial-verified` to promote verified sections with abstention stubs."
        );
    }

    // Cryptographic stale-source check against the original file on disk.
    if let Err(err) = verify_source_freshness(&canonical_root, &ignore_rules, &parsed.frontmatter_json, &raw_md) {
        bail!("{err}");
    }

    let source_file = parsed
        .frontmatter_json
        .get("source_file")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_owned());
    let source_blake3 = parsed
        .frontmatter_json
        .get("source_blake3")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_owned());

    let approved_md = rewrite_review_status_approved(&raw_md)?;

    // Determine safe destination relative path outside `_staging/`.
    let file_name = Path::new(&subpath)
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow::anyhow!("invalid staging filename '{subpath}'"))?;
    let dest_rel = match dest_subdir.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw_dir) => {
            let norm_dir =
                normalize_rel_path(raw_dir).map_err(|err| anyhow::anyhow!("invalid --dest '{raw_dir}': {err}"))?;
            format!("{norm_dir}/{file_name}")
        }
        None => subpath.clone(),
    };

    if is_under_dir(&dest_rel, STAGING_DIR_NAME) || is_under_dir(&dest_rel, INBOX_DIR_NAME) {
        bail!("destination '{dest_rel}' must be outside _staging/ and _inbox/");
    }
    if ignore_rules.is_ignored(&dest_rel) {
        bail!("destination '{dest_rel}' is excluded by vault ignore or credential rules");
    }

    let segments: Vec<&str> = dest_rel.split('/').collect();
    let mut cur_dir = canonical_root.clone();
    for dir_seg in &segments[..segments.len().saturating_sub(1)] {
        cur_dir = cur_dir.join(dir_seg);
        ensure_local_subdir(&canonical_root, &cur_dir, dir_seg)?;
    }

    let dest_abs = join_rel_path(&canonical_root, &dest_rel);
    if let Ok(meta) = fs::symlink_metadata(&dest_abs) {
        if meta.file_type().is_symlink() || meta.is_dir() {
            bail!("destination '{dest_rel}' exists as a symlink or directory");
        }
        // Atomic replace via temp file + rename so re-approved re-ingested docs update cleanly.
        let parent_dir = dest_abs.parent().unwrap_or(&canonical_root);
        let seq = INGEST_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent_dir.join(format!(".kb-approve-{}-{seq}.tmp", std::process::id()));
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .with_context(|| format!("failed to create temp file for '{dest_rel}'"))?;
        if let Err(err) = f.write_all(approved_md.as_bytes()).and_then(|()| f.sync_all()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err).with_context(|| format!("failed to write approved note '{dest_rel}'"));
        }
        drop(f);
        if let Err(err) = fs::rename(&tmp_path, &dest_abs) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err).with_context(|| format!("failed to move approved note to '{dest_rel}'"));
        }
    } else {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dest_abs)
            .with_context(|| format!("failed to create approved note '{dest_rel}'"))?;
        f.write_all(approved_md.as_bytes())
            .and_then(|()| f.sync_all())
            .with_context(|| format!("failed to write approved note '{dest_rel}'"))?;
    }

    fs::remove_file(&canon_src)
        .with_context(|| format!("approved '{dest_rel}' but failed to remove staging file '{full_staging_rel}'"))?;

    Ok(ApproveDraftReport {
        staging_rel_path: full_staging_rel,
        approved_rel_path: dest_rel,
        source_file,
        source_blake3,
        partial_verified,
        bytes_written: approved_md.len() as u64,
    })
}

/// Returns `true` when a note carries ingested binary-document provenance metadata or embedded
/// page/section anchors that MUST pass cryptographic `source_blake3` freshness verification.
///
/// Fails closed whenever any of `source_blake3`, `ingest_schema_version`, `source_type: pdf|docx`,
/// or `<!-- kb-page:` / `<!-- kb-section:` anchors are present — preventing fail-open bypasses via
/// omitting or blanking `source_blake3`.
#[must_use]
pub fn requires_source_freshness_check(frontmatter: &Value, content: &str) -> bool {
    if frontmatter.get("source_blake3").is_some() || frontmatter.get("ingest_schema_version").is_some() {
        return true;
    }
    if frontmatter
        .get("source_type")
        .and_then(Value::as_str)
        .and_then(SourceDocType::parse_str)
        .is_some()
    {
        return true;
    }
    content.contains("<!-- kb-page:") || content.contains("<!-- kb-section:")
}

/// Cryptographically verify that an ingested note's underlying `source_file` still exists inside
/// `canonical_vault_root` and its raw BLAKE3 digest matches `source_blake3` (using bounded streaming
/// I/O so large binary files are never buffered wholly in RAM).
///
/// Returns `Ok(())` immediately for ordinary Markdown notes without ingested document provenance.
/// Fails closed with a `stale_source_needs_reverify` error whenever `source_file`/`source_blake3`
/// is missing/blank on an ingested document, or when the underlying binary document was moved,
/// deleted, escaped via symlink, or modified on disk.
pub fn verify_source_freshness(
    canonical_vault_root: &Path,
    ignore_rules: &IgnoreRules,
    frontmatter: &Value,
    content: &str,
) -> Result<(), String> {
    if !requires_source_freshness_check(frontmatter, content) {
        return Ok(());
    }

    let raw_source = frontmatter
        .get("source_file")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "stale_source_needs_reverify: ingested document is missing required source_file metadata".to_owned()
        })?;
    let expected_blake3 = frontmatter
        .get("source_blake3")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            format!("stale_source_needs_reverify: ingested document '{raw_source}' is missing required source_blake3")
        })?;

    if !is_valid_blake3_hex(expected_blake3) {
        return Err(format!(
            "stale_source_needs_reverify: invalid source_blake3 metadata for '{raw_source}'"
        ));
    }

    let norm_source = normalize_rel_path(raw_source)
        .map_err(|err| format!("stale_source_needs_reverify: invalid source_file path '{raw_source}': {err}"))?;

    if ignore_rules.is_credential_file(&norm_source) {
        return Err(format!(
            "stale_source_needs_reverify: source_file '{norm_source}' matches blocked credential rules"
        ));
    }
    if is_under_dir(&norm_source, STAGING_DIR_NAME) {
        return Err(format!(
            "stale_source_needs_reverify: source_file '{norm_source}' cannot reside inside _staging/"
        ));
    }
    // Allow `_inbox/` (standard quarantine drop folder) as well as non-ignored vault paths.
    if !is_under_dir(&norm_source, INBOX_DIR_NAME) && ignore_rules.is_ignored(&norm_source) {
        return Err(format!(
            "stale_source_needs_reverify: source_file '{norm_source}' is excluded by ignore rules"
        ));
    }

    let candidate = join_rel_path(canonical_vault_root, &norm_source);
    let safe_abs = clean_canonical_vault_path(verify_no_symlink_escape(canonical_vault_root, &candidate).map_err(
        |err| format!("stale_source_needs_reverify: source document '{norm_source}' is missing or unsafe: {err}"),
    )?);
    let clean_root = clean_canonical_vault_path(canonical_vault_root.to_path_buf());

    // Re-check canonical target relative path against credential rules.
    let target_rel = safe_abs
        .strip_prefix(&clean_root)
        .ok()
        .and_then(|p| p.to_str())
        .and_then(|s| normalize_rel_path(s).ok())
        .ok_or_else(|| format!("stale_source_needs_reverify: canonical source '{norm_source}' escaped vault root"))?;
    if ignore_rules.is_credential_file(&target_rel)
        || (!is_under_dir(&target_rel, INBOX_DIR_NAME) && ignore_rules.is_ignored(&target_rel))
    {
        return Err(format!(
            "stale_source_needs_reverify: canonical source '{target_rel}' is excluded"
        ));
    }

    let actual_blake3 = stream_hash_bounded_binary_file(&safe_abs).map_err(|(_, reason)| {
        format!("stale_source_needs_reverify: failed to hash source '{norm_source}': {reason}")
    })?;
    if actual_blake3 != expected_blake3 {
        return Err(format!(
            "stale_source_needs_reverify: source document '{norm_source}' changed on disk \
             (expected BLAKE3 {expected_blake3}, found {actual_blake3}); re-ingest and re-verify before citing"
        ));
    }

    Ok(())
}

/// Discover all allowed `.pdf` and `.docx` documents inside `canonical_root` (including `_inbox/`),
/// strictly excluding `_staging/`, `.git/`, `.obsidian/`, `.trash/`, symlinks escaping the vault,
/// and credential/secret filenames.
#[must_use]
pub fn discover_ingestable_sources(canonical_root: &Path, ignore_rules: &IgnoreRules) -> Vec<(String, PathBuf)> {
    let mut results: Vec<(String, PathBuf)> = Vec::new();
    let mut iter = WalkDir::new(canonical_root).follow_links(false).into_iter();

    while let Some(next_entry) = iter.next() {
        let Ok(entry) = next_entry else {
            continue;
        };
        if entry.depth() == 0 {
            continue;
        }
        let Ok(rel_os) = entry.path().strip_prefix(canonical_root) else {
            continue;
        };
        let Some(rel_raw) = rel_os.to_str() else {
            continue;
        };
        let Ok(rel_norm) = normalize_rel_path(rel_raw) else {
            continue;
        };

        if ignore_rules.is_credential_file(&rel_norm) {
            if entry.file_type().is_dir() {
                iter.skip_current_dir();
            }
            continue;
        }

        let in_inbox = is_under_dir(&rel_norm, INBOX_DIR_NAME);
        if !in_inbox && ignore_rules.is_ignored(&rel_norm) {
            if entry.file_type().is_dir() {
                iter.skip_current_dir();
            }
            continue;
        }

        if entry.file_type().is_dir() {
            continue;
        }

        if !is_ingestable_doc_path(&rel_norm) {
            continue;
        }

        // Verify symlink containment and target safety.
        let safe_abs = if entry.path_is_symlink() {
            let Ok(raw_target) = verify_no_symlink_escape(canonical_root, entry.path()) else {
                continue;
            };
            let target = clean_canonical_vault_path(raw_target);
            let clean_root = clean_canonical_vault_path(canonical_root.to_path_buf());
            let Ok(target_rel_os) = target.strip_prefix(&clean_root) else {
                continue;
            };
            let Some(target_rel_raw) = target_rel_os.to_str() else {
                continue;
            };
            let Ok(target_rel) = normalize_rel_path(target_rel_raw) else {
                continue;
            };
            if ignore_rules.is_credential_file(&target_rel)
                || (!is_under_dir(&target_rel, INBOX_DIR_NAME) && ignore_rules.is_ignored(&target_rel))
            {
                continue;
            }
            target
        } else {
            entry.path().to_path_buf()
        };

        if safe_abs.is_file() {
            results.push((rel_norm, safe_abs));
        }
    }

    results.sort_by(|a, b| a.0.cmp(&b.0));
    results
}

fn resolve_single_source_file(
    canonical_root: &Path,
    ignore_rules: &IgnoreRules,
    raw_source: &Path,
) -> Result<(String, PathBuf)> {
    let candidate = if raw_source.is_absolute() {
        raw_source.to_path_buf()
    } else {
        let rel = normalize_rel_path(&raw_source.to_string_lossy())
            .map_err(|err| anyhow::anyhow!("invalid --source path '{}': {err}", raw_source.display()))?;
        join_rel_path(canonical_root, &rel)
    };

    let safe_abs = clean_canonical_vault_path(
        verify_no_symlink_escape(canonical_root, &candidate)
            .map_err(|err| anyhow::anyhow!("source '{}' rejected: {err}", raw_source.display()))?,
    );
    if !safe_abs.is_file() {
        bail!("source '{}' is not a regular file", raw_source.display());
    }

    let rel_os = safe_abs
        .strip_prefix(canonical_root)
        .map_err(|_| anyhow::anyhow!("source '{}' is outside vault root", raw_source.display()))?;
    let rel_raw = rel_os
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("source '{}' has non-UTF-8 path", raw_source.display()))?;
    let rel_norm =
        normalize_rel_path(rel_raw).map_err(|err| anyhow::anyhow!("invalid source path '{rel_raw}': {err}"))?;

    if ignore_rules.is_credential_file(&rel_norm) {
        bail!("source '{rel_norm}' matches blocked credential/secret exclusion rules");
    }
    if is_under_dir(&rel_norm, STAGING_DIR_NAME) {
        bail!("source '{rel_norm}' cannot be inside _staging/");
    }
    if !is_under_dir(&rel_norm, INBOX_DIR_NAME) && ignore_rules.is_ignored(&rel_norm) {
        bail!("source '{rel_norm}' is excluded by vault ignore rules");
    }
    if !is_ingestable_doc_path(&rel_norm) {
        bail!("source '{rel_norm}' must have a .pdf or .docx extension");
    }

    Ok((rel_norm, safe_abs))
}

fn write_ingest_staging_draft(
    canonical_root: &Path,
    ignore_rules: &IgnoreRules,
    source_rel_path: &str,
    rendered_markdown: &str,
    used_staging_paths: &mut HashSet<String>,
) -> Result<String> {
    if contains_secret_material(rendered_markdown) {
        bail!("secret_content_detected: refusing to write staging draft containing secret material");
    }

    let staging_dir = canonical_root.join(STAGING_DIR_NAME);
    ensure_local_subdir(canonical_root, &staging_dir, STAGING_DIR_NAME)?;
    let canon_staging = clean_canonical_vault_path(
        fs::canonicalize(&staging_dir)
            .with_context(|| format!("failed to canonicalize '{}'", staging_dir.display()))?,
    );
    if !canon_staging.starts_with(canonical_root) {
        bail!("_staging resolves outside vault root");
    }

    // Derive deterministic collision-free staging subpath: strip leading `_inbox/` if present,
    // never overwrite `_staging/CONVERSION_PROMPT.md`, and disambiguate colliding basenames
    // (e.g. `report.pdf` vs `report.docx`, or `_inbox/spec.pdf` vs `spec.pdf`).
    let stripped = match source_rel_path.split_once('/') {
        Some((first, rest)) if first.eq_ignore_ascii_case(INBOX_DIR_NAME) => rest,
        _ => source_rel_path,
    };
    let stem_path = Path::new(stripped);
    let stem = stem_path.file_stem().and_then(|s| s.to_str()).unwrap_or("document");
    let ext_lower = Path::new(source_rel_path)
        .extension()
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_else(|| "doc".to_owned());
    let sanitized_stem: String = stem
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let sanitized_stem = sanitized_stem.trim().trim_end_matches('.');
    let base_stem = if sanitized_stem.is_empty() {
        "document"
    } else {
        sanitized_stem
    };
    let parent_prefix = stem_path.parent().and_then(|p| p.to_str()).filter(|s| !s.is_empty());

    let path_hash_full = blake3::hash(source_rel_path.as_bytes()).to_hex().to_string();
    let path_hash_short = &path_hash_full[..8];
    let candidate_names = [
        format!("{base_stem}.md"),
        format!("{base_stem}.{ext_lower}.md"),
        format!("{base_stem}.{ext_lower}.{path_hash_short}.md"),
    ];

    let mut chosen_subpath: Option<String> = None;
    for fname in candidate_names {
        let candidate = match parent_prefix {
            Some(parent) => format!("{parent}/{fname}"),
            None => fname,
        };
        if candidate.eq_ignore_ascii_case(CONVERSION_PROMPT_FILE_NAME) {
            continue;
        }
        let folded = candidate.to_ascii_lowercase();
        if used_staging_paths.contains(&folded) {
            continue;
        }
        let disk_path = join_rel_path(&canon_staging, &candidate);
        if disk_path.is_file()
            && let Ok(existing_md) = fs::read_to_string(&disk_path)
        {
            let existing_parsed = parse_markdown(&candidate, &existing_md);
            if let Some(existing_src) = existing_parsed
                .frontmatter_json
                .get("source_file")
                .and_then(Value::as_str)
                .map(str::trim)
                && !existing_src.is_empty()
                && existing_src != source_rel_path
            {
                continue;
            }
        }
        used_staging_paths.insert(folded);
        chosen_subpath = Some(candidate);
        break;
    }

    let subpath = chosen_subpath
        .ok_or_else(|| anyhow::anyhow!("failed to allocate non-colliding staging path for '{source_rel_path}'"))?;
    if ignore_rules.is_credential_file(&subpath) {
        bail!("refusing to write credential/secret staging filename '{subpath}'");
    }

    let segments: Vec<&str> = subpath.split('/').collect();
    let mut cur_dir = canon_staging.clone();
    for seg in &segments[..segments.len().saturating_sub(1)] {
        cur_dir = cur_dir.join(seg);
        ensure_local_subdir(&canon_staging, &cur_dir, seg)?;
    }

    let target_path = join_rel_path(&canon_staging, &subpath);
    if let Ok(meta) = fs::symlink_metadata(&target_path)
        && (meta.file_type().is_symlink() || meta.is_dir())
    {
        bail!("staging target '_staging/{subpath}' is a symlink or directory");
    }

    let parent_dir = target_path.parent().unwrap_or(&canon_staging);
    let seq = INGEST_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent_dir.join(format!(".kb-ingest-{}-{seq}.tmp", std::process::id()));
    let mut tmp = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .with_context(|| format!("failed to create staging temp file for '_staging/{subpath}'"))?;
    if let Err(err) = tmp
        .write_all(rendered_markdown.as_bytes())
        .and_then(|()| tmp.sync_all())
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(err).with_context(|| format!("failed to write staging draft '_staging/{subpath}'"));
    }
    drop(tmp);
    if let Err(err) = fs::rename(&tmp_path, &target_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err).with_context(|| format!("failed to finalize staging draft '_staging/{subpath}'"));
    }

    Ok(format!("{STAGING_DIR_NAME}/{subpath}"))
}

fn rewrite_review_status_approved(raw_md: &str) -> Result<String> {
    let normalized = raw_md.replace("\r\n", "\n").replace('\r', "\n");
    let lines: Vec<&str> = normalized.lines().collect();
    let has_fm = lines.first().is_some_and(|l| l.trim_end_matches([' ', '\t']) == "---");
    let close_idx = if has_fm {
        lines
            .iter()
            .enumerate()
            .skip(1)
            .find(|(_, l)| {
                let t = l.trim_end_matches([' ', '\t']);
                t == "---" || t == "..."
            })
            .map(|(i, _)| i)
    } else {
        None
    };

    let mut out = String::with_capacity(normalized.len() + 32);
    if let Some(close) = close_idx {
        out.push_str("---\n");
        let mut skipping_status = false;
        for line in &lines[1..close] {
            let is_top_level = !line.is_empty() && !line.starts_with([' ', '\t']);
            if skipping_status {
                if is_top_level {
                    skipping_status = false;
                } else {
                    continue;
                }
            }
            if is_top_level
                && let Some((k, _)) = line.split_once(':')
                && k.trim().trim_matches(['"', '\'']).eq_ignore_ascii_case("review_status")
            {
                skipping_status = true;
                continue;
            }
            out.push_str(line);
            out.push('\n');
        }
        out.push_str("review_status: approved\n---\n");
        let rest = lines[close + 1..].join("\n");
        if !rest.is_empty() {
            out.push_str(&rest);
            out.push('\n');
        }
    } else {
        out.push_str("---\nreview_status: approved\n---\n\n");
        out.push_str(normalized.trim_start_matches('\n'));
        if !out.ends_with('\n') {
            out.push('\n');
        }
    }

    let verified = parse_markdown("approve_verify.md", &out);
    let ok = verified.frontmatter_json.get("review_status").and_then(Value::as_str) == Some("approved")
        && !verified.warnings.iter().any(|w| w.code == "invalid_frontmatter_yaml");
    if !ok {
        bail!("failed post-condition YAML verification after setting review_status: approved");
    }

    Ok(out)
}

fn read_bounded_binary_file(path: &Path) -> Result<Vec<u8>, (ExtractionRiskFlag, String)> {
    let meta = fs::metadata(path).map_err(|err| {
        (
            ExtractionRiskFlag::CorruptDocument,
            format!("failed to stat '{}': {err}", path.display()),
        )
    })?;
    if !meta.is_file() {
        return Err((
            ExtractionRiskFlag::CorruptDocument,
            format!("'{}' is not a regular file", path.display()),
        ));
    }
    if meta.len() as usize > MAX_BINARY_DOC_BYTES {
        return Err((
            ExtractionRiskFlag::ResourceCapExceeded,
            format!(
                "file size ({} bytes) exceeds cap of {MAX_BINARY_DOC_BYTES} bytes",
                meta.len()
            ),
        ));
    }
    let file = fs::File::open(path).map_err(|err| {
        (
            ExtractionRiskFlag::CorruptDocument,
            format!("failed to open '{}': {err}", path.display()),
        )
    })?;
    let mut buf = Vec::with_capacity((meta.len() as usize).min(1024 * 1024));
    file.take((MAX_BINARY_DOC_BYTES as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| {
            (
                ExtractionRiskFlag::CorruptDocument,
                format!("failed to read '{}': {err}", path.display()),
            )
        })?;
    if buf.len() > MAX_BINARY_DOC_BYTES {
        return Err((
            ExtractionRiskFlag::ResourceCapExceeded,
            format!("file grew beyond {MAX_BINARY_DOC_BYTES} bytes during read"),
        ));
    }
    Ok(buf)
}

/// Stream-hash a binary file with a fixed 64 KiB buffer (capped at `MAX_BINARY_DOC_BYTES`) so
/// freshness verification never buffers large PDFs/DOCX files wholly in RAM.
fn stream_hash_bounded_binary_file(path: &Path) -> Result<String, (ExtractionRiskFlag, String)> {
    let meta = fs::metadata(path).map_err(|err| {
        (
            ExtractionRiskFlag::CorruptDocument,
            format!("failed to stat '{}': {err}", path.display()),
        )
    })?;
    if !meta.is_file() {
        return Err((
            ExtractionRiskFlag::CorruptDocument,
            format!("'{}' is not a regular file", path.display()),
        ));
    }
    if meta.len() as usize > MAX_BINARY_DOC_BYTES {
        return Err((
            ExtractionRiskFlag::ResourceCapExceeded,
            format!(
                "file size ({} bytes) exceeds cap of {MAX_BINARY_DOC_BYTES} bytes",
                meta.len()
            ),
        ));
    }
    let mut file = fs::File::open(path).map_err(|err| {
        (
            ExtractionRiskFlag::CorruptDocument,
            format!("failed to open '{}': {err}", path.display()),
        )
    })?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 65_536];
    let mut total: usize = 0;
    loop {
        let n = file.read(&mut buf).map_err(|err| {
            (
                ExtractionRiskFlag::CorruptDocument,
                format!("failed to read '{}': {err}", path.display()),
            )
        })?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n);
        if total > MAX_BINARY_DOC_BYTES {
            return Err((
                ExtractionRiskFlag::ResourceCapExceeded,
                format!("file grew beyond {MAX_BINARY_DOC_BYTES} bytes during read"),
            ));
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn canonicalize_vault_root(vault_root: &Path) -> Result<PathBuf> {
    if !vault_root.exists() || !vault_root.is_dir() {
        bail!(
            "vault path '{}' does not exist or is not a directory",
            vault_root.display()
        );
    }
    Ok(clean_canonical_vault_path(fs::canonicalize(vault_root).with_context(
        || format!("failed to canonicalize vault path '{}'", vault_root.display()),
    )?))
}

fn is_under_dir(rel_norm: &str, dir_name: &str) -> bool {
    rel_norm.eq_ignore_ascii_case(dir_name)
        || rel_norm
            .split_once('/')
            .is_some_and(|(first, _)| first.eq_ignore_ascii_case(dir_name))
}

/// Re-export for convenience across `local_index` and CLI.
pub use audit::{collect_note_extraction_warnings, is_non_factual_ingest_line, resolve_source_locator};
