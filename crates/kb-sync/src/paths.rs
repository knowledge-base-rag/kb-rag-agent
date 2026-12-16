use std::path::{Component, Path, PathBuf};

use unicode_normalization::UnicodeNormalization;

use crate::error::SyncError;
pub use crate::ignore::{CREDENTIAL_IGNORE_PATTERNS, DEFAULT_IGNORE_PATTERNS, IgnoreRules};

fn is_windows_drive_prefix(segment: &str) -> bool {
    let bytes = segment.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Normalize a vault-relative path to POSIX `/` separators and Unicode NFC.
///
/// Rejects empty paths, leading slashes, Windows drive prefixes (at the start or in
/// any nested segment), null bytes, control characters (`\r`, `\n`), and any `..`
/// traversal segment.
pub fn normalize_rel_path(raw: &str) -> Result<String, SyncError> {
    if raw.is_empty() {
        return Err(SyncError::InvalidPath {
            path: raw.to_owned(),
            reason: "path cannot be empty".into(),
        });
    }

    if raw.contains('\0') || raw.contains('\r') || raw.contains('\n') {
        return Err(SyncError::InvalidPath {
            path: raw.to_owned(),
            reason: "path contains forbidden control or null characters".into(),
        });
    }

    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(SyncError::InvalidPath {
            path: raw.to_owned(),
            reason: "path must be relative (leading slash is not allowed)".into(),
        });
    }

    if is_windows_drive_prefix(raw) {
        return Err(SyncError::InvalidPath {
            path: raw.to_owned(),
            reason: "Windows drive prefixes are not allowed".into(),
        });
    }

    let replaced = raw.replace('\\', "/");
    let nfc: String = replaced.nfc().collect();

    let mut clean_segments: Vec<&str> = Vec::new();
    for segment in nfc.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return Err(SyncError::InvalidPath {
                path: raw.to_owned(),
                reason: "parent directory traversal ('..') is forbidden".into(),
            });
        }
        // Reject Windows drive-letter segments anywhere in the path (e.g. `./C:/foo` or
        // `notes/A:`), because `PathBuf::push("A:")` replaces the root prefix on Windows.
        if is_windows_drive_prefix(segment) {
            return Err(SyncError::InvalidPath {
                path: raw.to_owned(),
                reason: "Windows drive prefixes are not allowed".into(),
            });
        }
        let mut comps = Path::new(segment).components();
        if !matches!((comps.next(), comps.next()), (Some(Component::Normal(_)), None)) {
            return Err(SyncError::InvalidPath {
                path: raw.to_owned(),
                reason: "path segment is not a normal relative component".into(),
            });
        }
        clean_segments.push(segment);
    }

    if clean_segments.is_empty() {
        return Err(SyncError::InvalidPath {
            path: raw.to_owned(),
            reason: "path resolves to empty after normalization".into(),
        });
    }

    Ok(clean_segments.join("/"))
}

/// Join a normalized POSIX vault-relative path (e.g. `notes/sub/hello.md`) onto `root`
/// segment-by-segment using the host's native path separator.
///
/// This is required on Windows because `std::fs::canonicalize` returns verbatim `\\?\` paths
/// (such as `\\?\C:\Vault` or `\\?\UNC\nas\vault`) where Win32 does NOT convert embedded `/`
/// characters into `\`.
#[must_use]
pub fn join_rel_path(root: &Path, rel_path: &str) -> PathBuf {
    let mut joined = root.to_path_buf();
    for segment in rel_path.split(['/', '\\']) {
        if !segment.is_empty() && segment != "." {
            joined.push(segment);
        }
    }
    joined
}

/// Canonicalize `root` and `candidate` and verify that `candidate` stays strictly
/// inside `root`, preventing symlink escapes outside the vault directory.
pub fn verify_no_symlink_escape(root: &Path, candidate: &Path) -> Result<PathBuf, SyncError> {
    let canonical_root = std::fs::canonicalize(root)?;
    let canonical_candidate = std::fs::canonicalize(candidate)?;

    if !canonical_candidate.starts_with(&canonical_root) {
        return Err(SyncError::SymlinkEscape {
            path: candidate.display().to_string(),
        });
    }

    Ok(canonical_candidate)
}

/// Returns `true` if `rel_path` has a Markdown file extension (`.md` or `.markdown`).
#[must_use]
pub fn is_markdown_path(rel_path: &str) -> bool {
    Path::new(rel_path)
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("md") || ext.eq_ignore_ascii_case("markdown"))
}

/// Detect MIME type by sniffing leading magic bytes first, falling back to file extension.
#[must_use]
pub fn detect_mime_type(rel_path: &str, bytes: &[u8]) -> String {
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return "image/png".to_owned();
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return "image/jpeg".to_owned();
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return "image/gif".to_owned();
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return "image/webp".to_owned();
    }
    if bytes.starts_with(b"%PDF-") {
        return "application/pdf".to_owned();
    }
    if bytes.starts_with(&[0x50, 0x4B, 0x03, 0x04]) && has_ext(rel_path, &["docx"]) {
        return "application/vnd.openxmlformats-officedocument.wordprocessingml.document".to_owned();
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WAVE" {
        return "audio/wav".to_owned();
    }
    if bytes.starts_with(b"OggS") {
        return "audio/ogg".to_owned();
    }
    if (bytes.starts_with(b"ID3") || (bytes.len() >= 2 && bytes[0] == 0xFF && (bytes[1] & 0xE0) == 0xE0))
        && has_ext(rel_path, &["mp3"])
    {
        return "audio/mpeg".to_owned();
    }
    if bytes.len() >= 8 && &bytes[4..8] == b"ftyp" {
        if has_ext(rel_path, &["m4a", "mp4a"]) {
            return "audio/mp4".to_owned();
        }
        return "video/mp4".to_owned();
    }
    if bytes.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        return "video/webm".to_owned();
    }

    // Check for SVG XML payload only if file extension indicates svg or xml payload contains <svg.
    if let Ok(prefix) = std::str::from_utf8(&bytes[..bytes.len().min(512)]) {
        let lower = prefix.trim_start().to_ascii_lowercase();
        if lower.starts_with("<svg") || (lower.starts_with("<?xml") && lower.contains("<svg")) {
            return "image/svg+xml".to_owned();
        }
        if lower.starts_with("<!doctype html") || lower.starts_with("<html") {
            return "text/html".to_owned();
        }
    }

    match Path::new(rel_path)
        .extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| ext.to_ascii_lowercase())
        .as_deref()
    {
        Some("md" | "markdown") => "text/markdown; charset=utf-8".to_owned(),
        Some("png") => "image/png".to_owned(),
        Some("jpg" | "jpeg") => "image/jpeg".to_owned(),
        Some("gif") => "image/gif".to_owned(),
        Some("webp") => "image/webp".to_owned(),
        Some("bmp") => "image/bmp".to_owned(),
        Some("avif") => "image/avif".to_owned(),
        Some("svg") => "image/svg+xml".to_owned(),
        Some("pdf") => "application/pdf".to_owned(),
        Some("docx") => "application/vnd.openxmlformats-officedocument.wordprocessingml.document".to_owned(),
        Some("txt") => "text/plain; charset=utf-8".to_owned(),
        Some("csv") => "text/csv; charset=utf-8".to_owned(),
        Some("json" | "canvas" | "excalidraw") => "application/json".to_owned(),
        Some("mp3") => "audio/mpeg".to_owned(),
        Some("wav") => "audio/wav".to_owned(),
        Some("ogg") => "audio/ogg".to_owned(),
        Some("m4a") => "audio/mp4".to_owned(),
        Some("mp4") => "video/mp4".to_owned(),
        Some("webm") => "video/webm".to_owned(),
        Some("html" | "htm") => "text/html".to_owned(),
        Some("js" | "mjs" | "cjs") => "application/javascript".to_owned(),
        _ => "application/octet-stream".to_owned(),
    }
}

fn has_ext(rel_path: &str, exts: &[&str]) -> bool {
    Path::new(rel_path)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| exts.iter().any(|cand| e.eq_ignore_ascii_case(cand)))
}

/// Allowlist check for synced attachment MIME types.
///
/// Explicitly rejects active web/executable content such as `text/html`,
/// `application/javascript`, and generic `application/octet-stream`.
#[must_use]
pub fn is_allowed_attachment_mime(mime: &str) -> bool {
    let base = mime.split(';').next().unwrap_or_default().trim().to_ascii_lowercase();

    matches!(
        base.as_str(),
        "image/png"
            | "image/jpeg"
            | "image/gif"
            | "image/webp"
            | "image/bmp"
            | "image/avif"
            | "image/svg+xml"
            | "application/pdf"
            | "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            | "text/plain"
            | "text/csv"
            | "application/json"
            | "audio/mpeg"
            | "audio/wav"
            | "audio/ogg"
            | "audio/mp4"
            | "video/mp4"
            | "video/webm"
    )
}
