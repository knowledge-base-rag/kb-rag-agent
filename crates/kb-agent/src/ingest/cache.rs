use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::ingest::audit::{
    ExtractedDocument, ExtractionRiskFlag, INGEST_SCHEMA_VERSION, MAX_EXTRACTED_MD_BYTES, PageTrustStatus,
    SourceDocType,
};
use crate::staging::contains_secret_material;

static CACHE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Serialized local BLAKE3-keyed incremental cache entry stored strictly on the user's machine.
///
/// Zero bytes ever leave the host. `Rejected` documents and secret-containing documents are never
/// written to or loaded from this cache.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedIngestArtifact {
    pub schema_version: u32,
    pub source_blake3: String,
    pub source_type: SourceDocType,
    pub overall_status: PageTrustStatus,
    #[serde(default)]
    pub document_flags: Vec<ExtractionRiskFlag>,
    #[serde(default)]
    pub verified_units: Vec<u32>,
    #[serde(default)]
    pub needs_review_units: Vec<u32>,
    #[serde(default)]
    pub rejected_units: Vec<u32>,
    pub rendered_markdown: String,
}

/// BLAKE3-keyed local disk cache for deterministic PDF & DOCX ingestion outputs.
#[derive(Debug, Clone)]
pub struct IngestDiskCache {
    dir: PathBuf,
}

impl IngestDiskCache {
    #[must_use]
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn entry_path(&self, source_blake3: &str) -> Result<PathBuf> {
        if !is_valid_blake3_hex(source_blake3) {
            bail!("invalid source_blake3 key '{source_blake3}': expected 64 lowercase hex characters");
        }
        Ok(self.dir.join(format!("{source_blake3}.json")))
    }

    /// Look up a cached artifact by `source_blake3`, re-verifying schema version, hash equality,
    /// non-rejected status, size cap, and secret-material absence (Zero Trust on local cache).
    #[must_use]
    pub fn get(&self, source_blake3: &str, expected_type: SourceDocType) -> Option<CachedIngestArtifact> {
        let path = self.entry_path(source_blake3).ok()?;
        let meta = fs::symlink_metadata(&path).ok()?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return None;
        }
        if meta.len() as usize > MAX_EXTRACTED_MD_BYTES + 128 * 1024 {
            return None;
        }
        let raw = fs::read_to_string(&path).ok()?;
        let artifact: CachedIngestArtifact = serde_json::from_str(&raw).ok()?;
        if artifact.schema_version != INGEST_SCHEMA_VERSION
            || artifact.source_blake3 != source_blake3
            || artifact.source_type != expected_type
            || artifact.overall_status == PageTrustStatus::Rejected
            || artifact.rendered_markdown.len() > MAX_EXTRACTED_MD_BYTES
        {
            return None;
        }
        if artifact.document_flags.iter().any(|f| f.is_hard_rejection()) {
            return None;
        }
        if contains_secret_material(&artifact.rendered_markdown) {
            return None;
        }
        Some(artifact)
    }

    /// Atomically persist a non-rejected extraction artifact under `self.dir` with `0600` permissions on Unix.
    pub fn put(&self, doc: &ExtractedDocument, rendered_markdown: &str) -> Result<()> {
        if doc.overall_status == PageTrustStatus::Rejected
            || doc.document_flags.iter().any(|f| f.is_hard_rejection())
            || contains_secret_material(rendered_markdown)
        {
            // Never persist rejected or secret-bearing documents to the local cache.
            return Ok(());
        }
        if rendered_markdown.len() > MAX_EXTRACTED_MD_BYTES {
            bail!("refusing to cache oversized extracted Markdown (> {MAX_EXTRACTED_MD_BYTES} bytes)");
        }

        let target_path = self.entry_path(&doc.source_blake3)?;
        fs::create_dir_all(&self.dir)
            .with_context(|| format!("failed to create ingest cache dir '{}'", self.dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700));
        }

        let artifact = CachedIngestArtifact {
            schema_version: INGEST_SCHEMA_VERSION,
            source_blake3: doc.source_blake3.clone(),
            source_type: doc.source_type,
            overall_status: doc.overall_status,
            document_flags: doc.document_flags.clone(),
            verified_units: doc.verified_units.clone(),
            needs_review_units: doc.needs_review_units.clone(),
            rejected_units: doc.rejected_units.clone(),
            rendered_markdown: rendered_markdown.to_owned(),
        };
        let payload = serde_json::to_vec(&artifact).context("failed to serialize ingest cache artifact")?;

        let seq = CACHE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = self.dir.join(format!(
            ".ingest-{}-{seq}-{}.tmp",
            std::process::id(),
            &doc.source_blake3[..12]
        ));

        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::OpenOptionsExt;
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&tmp_path)
                .with_context(|| format!("failed to create temp ingest cache file '{}'", tmp_path.display()))?
        };
        #[cfg(not(unix))]
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)
            .with_context(|| format!("failed to create temp ingest cache file '{}'", tmp_path.display()))?;

        if let Err(err) = file.write_all(&payload).and_then(|()| file.sync_all()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err).with_context(|| format!("failed to write ingest cache '{}'", tmp_path.display()));
        }
        drop(file);

        if let Err(err) = fs::rename(&tmp_path, &target_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err).with_context(|| format!("failed to finalize ingest cache '{}'", target_path.display()));
        }

        Ok(())
    }
}

/// Returns `true` when `raw` is a valid 64-character lowercase hexadecimal BLAKE3 digest.
#[must_use]
pub fn is_valid_blake3_hex(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
