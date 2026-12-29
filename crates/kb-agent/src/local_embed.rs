use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use reqwest::Client;
use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use tracing::{debug, info};

use crate::config::{
    DEFAULT_LOCAL_EMBED_MODEL, is_loopback_endpoint_url, validate_agent_llm_base_url, validate_local_embed_model_id,
};

#[cfg(feature = "local-embed")]
use std::borrow::Cow;
#[cfg(feature = "local-embed")]
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize};
#[cfg(feature = "local-embed")]
use std::sync::{Mutex, Weak};
#[cfg(feature = "local-embed")]
use std::time::Instant;

#[cfg(feature = "local-embed")]
use crate::config::{AgentEmbeddingsConfig, DEFAULT_LOCAL_EMBED_IDLE_UNLOAD_SECS, is_local_embed_provider};
#[cfg(feature = "local-embed")]
use crate::embeddings::{
    BoxFuture, EmbeddingInputKind, EmbeddingProvider, ResolvedEmbeddingPrefixMode, format_embedding_input,
    l2_normalize_in_place, resolve_embedding_prefix_mode, vector_cache_key_for_model,
};

/// `true` when this binary was compiled with `--features local-embed` (pure-Rust `candle` support).
pub const LOCAL_EMBED_FEATURE_ENABLED: bool = cfg!(feature = "local-embed");

/// `true` when this binary was compiled with macOS Apple Metal acceleration (`--features local-embed-metal`).
pub const LOCAL_EMBED_METAL_FEATURE_ENABLED: bool = cfg!(all(target_os = "macos", feature = "local-embed-metal"));

/// `true` when this binary was compiled with macOS Accelerate BLAS acceleration (`--features local-embed-accelerate`).
pub const LOCAL_EMBED_ACCELERATE_FEATURE_ENABLED: bool =
    cfg!(all(target_os = "macos", feature = "local-embed-accelerate"));

/// Device label reported by [`LocalCandleEmbeddingProvider::active_device_label`] when running on Apple Metal GPU.
pub const LOCAL_EMBED_DEVICE_METAL: &str = "metal";
/// Device label reported by [`LocalCandleEmbeddingProvider::active_device_label`] when running on CPU.
pub const LOCAL_EMBED_DEVICE_CPU: &str = "cpu";

/// Default public HuggingFace Hub base URL used strictly for initial lazy download of model files.
pub const DEFAULT_HF_HUB_BASE_URL: &str = "https://huggingface.co";

/// Curated China-accessible HuggingFace Hub mirror base URL for initial lazy download of model files.
pub const HF_MIRROR_CN_BASE_URL: &str = "https://hf-mirror.com";

/// Curated HuggingFace Hub mirror preset for on-device embedding model downloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HfMirrorPreset {
    pub id: &'static str,
    pub label: &'static str,
    pub base_url: &'static str,
}

/// Built-in HuggingFace Hub mirror presets (Global + China mirror).
pub const HF_MIRROR_PRESETS: &[HfMirrorPreset] = &[
    HfMirrorPreset {
        id: "huggingface",
        label: "HuggingFace Global",
        base_url: DEFAULT_HF_HUB_BASE_URL,
    },
    HfMirrorPreset {
        id: "hf-mirror-cn",
        label: "HF Mirror (China)",
        base_url: HF_MIRROR_CN_BASE_URL,
    },
];

/// Look up a curated HuggingFace mirror preset by ID or common alias (`"huggingface"`, `"global"`,
/// `"default"`, `"hf-mirror"`, `"hf-mirror-cn"`, `"cn"`, `"china"`).
#[must_use]
pub fn find_hf_mirror_preset(id_or_alias: &str) -> Option<&'static HfMirrorPreset> {
    let lower = id_or_alias.trim().to_ascii_lowercase();
    match lower.as_str() {
        "huggingface" | "hf" | "global" | "default" => Some(&HF_MIRROR_PRESETS[0]),
        "hf-mirror-cn" | "hf-mirror" | "hf_mirror" | "cn" | "china" => Some(&HF_MIRROR_PRESETS[1]),
        _ => None,
    }
}

/// Resolve a curated HuggingFace mirror preset ID/alias or validate a custom HTTPS base URL.
///
/// Empty or whitespace-only inputs resolve to [`DEFAULT_HF_HUB_BASE_URL`].
pub fn resolve_hf_mirror_base_url(preset_or_url: &str, allow_insecure_loopback: bool) -> Result<String> {
    let trimmed = preset_or_url.trim();
    if trimmed.is_empty() {
        return Ok(DEFAULT_HF_HUB_BASE_URL.to_owned());
    }
    if let Some(preset) = find_hf_mirror_preset(trimmed) {
        return Ok(preset.base_url.to_owned());
    }
    validate_hf_base_url(trimmed, allow_insecure_loopback)
}

/// Default batch size for CPU on-device embedding inference (balances throughput and peak RAM:
/// keeps `[B, H, S, S]` attention buffers small enough to fit L2/SLC cache while cutting peak RSS).
pub const DEFAULT_LOCAL_EMBED_BATCH_SIZE: usize = 4;

/// Default batch size for Apple Metal GPU on-device embedding inference (4× CPU batch size to
/// saturate unified-memory GPU cores while preserving 2-bucket length-bucketing per 32-chunk sync).
pub const DEFAULT_LOCAL_EMBED_METAL_BATCH_SIZE: usize = 16;

/// Progress snapshot emitted while downloading and SHA-256-verifying on-device embedding model files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelDownloadProgress {
    /// Canonical HuggingFace model identifier (e.g. `"intfloat/multilingual-e5-small"`).
    pub model_id: String,
    /// Relative path of the file currently being downloaded or verified (e.g. `"model.safetensors"`).
    pub relative_path: String,
    /// 1-based index of the current file in the download plan (`1..=total_files`).
    pub file_index: usize,
    /// Total number of files in the download plan.
    pub total_files: usize,
    /// Cumulative bytes downloaded for the current file so far.
    pub bytes_downloaded: u64,
    /// Expected total bytes for the current file from HTTP `Content-Length`, when provided.
    pub total_bytes: Option<u64>,
    /// `true` once file streaming has completed and final SHA-256 verification / atomic commit is running.
    pub verifying_sha256: bool,
}

impl ModelDownloadProgress {
    /// Convenience alias for `self.relative_path`.
    #[must_use]
    pub fn file(&self) -> &str {
        &self.relative_path
    }
}

/// Progress callback invoked while streaming and verifying on-device embedding model files.
pub type ModelDownloadProgressCallback = Arc<dyn Fn(ModelDownloadProgress) + Send + Sync>;

/// Typed error returned when an on-device embedding model download is cancelled by the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelDownloadCancelled {
    pub model_id: String,
    pub relative_path: Option<String>,
}

impl std::fmt::Display for ModelDownloadCancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.relative_path {
            Some(path) => write!(
                f,
                "on-device embedding model download cancelled for '{}' while downloading '{}'",
                self.model_id, path
            ),
            None => write!(
                f,
                "on-device embedding model download cancelled for '{}'",
                self.model_id
            ),
        }
    }
}

impl std::error::Error for ModelDownloadCancelled {}

/// Returns `true` if `err` (or any cause in its anyhow chain) is [`ModelDownloadCancelled`].
#[must_use]
pub fn is_download_cancelled(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| cause.is::<ModelDownloadCancelled>())
}

/// Connect timeout for initial HuggingFace Hub model download.
const MODEL_DOWNLOAD_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Per-request read timeout for streaming model weight downloads.
const MODEL_DOWNLOAD_READ_TIMEOUT: Duration = Duration::from_secs(60);

/// Hard upper bounds on downloaded model files to guard local disk and RAM.
pub const MAX_CONFIG_FILE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_TOKENIZER_FILE_BYTES: usize = 128 * 1024 * 1024;
pub const MAX_WEIGHTS_FILE_BYTES: usize = 2 * 1024 * 1024 * 1024;

static DOWNLOAD_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Token pooling strategy applied to transformer hidden states before L2 normalization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolingStrategy {
    /// Attention-masked mean pooling across all non-pad tokens (used by E5, MiniLM, etc.).
    Mean,
    /// First-token (`[CLS]` / `<s>`) pooling (used by BGE models).
    Cls,
}

/// Download specification for a single file belonging to a curated local embedding model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalModelFileSpec {
    pub relative_path: &'static str,
    pub expected_sha256: Option<&'static str>,
    pub max_bytes: usize,
    pub required: bool,
}

/// Curated local on-device embedding model metadata with verified SHA-256 digests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CuratedLocalModelSpec {
    pub id: &'static str,
    pub default_pooling: PoolingStrategy,
    pub expected_dims: Option<usize>,
    pub files: &'static [LocalModelFileSpec],
}

const MULTILINGUAL_E5_SMALL_FILES: &[LocalModelFileSpec] = &[
    LocalModelFileSpec {
        relative_path: "config.json",
        expected_sha256: Some("69137736cab8b8903a07fe8afaafdda25aac55415a12a55d1bffa9f581abf959"),
        max_bytes: MAX_CONFIG_FILE_BYTES,
        required: true,
    },
    LocalModelFileSpec {
        relative_path: "tokenizer.json",
        expected_sha256: Some("0b44a9d7b51c3c62626640cda0e2c2f70fdacdc25bbbd68038369d14ebdf4c39"),
        max_bytes: MAX_TOKENIZER_FILE_BYTES,
        required: true,
    },
    LocalModelFileSpec {
        relative_path: "1_Pooling/config.json",
        expected_sha256: None,
        max_bytes: MAX_CONFIG_FILE_BYTES,
        required: false,
    },
    LocalModelFileSpec {
        relative_path: "model.safetensors",
        expected_sha256: Some("1a55775f53449dac10a2bcbc312469fac40b96d53198c407081a831f81c98477"),
        max_bytes: MAX_WEIGHTS_FILE_BYTES,
        required: true,
    },
];

const GENERIC_MODEL_FILES: &[LocalModelFileSpec] = &[
    LocalModelFileSpec {
        relative_path: "config.json",
        expected_sha256: None,
        max_bytes: MAX_CONFIG_FILE_BYTES,
        required: true,
    },
    LocalModelFileSpec {
        relative_path: "tokenizer.json",
        expected_sha256: None,
        max_bytes: MAX_TOKENIZER_FILE_BYTES,
        required: true,
    },
    LocalModelFileSpec {
        relative_path: "1_Pooling/config.json",
        expected_sha256: None,
        max_bytes: MAX_CONFIG_FILE_BYTES,
        required: false,
    },
    LocalModelFileSpec {
        relative_path: "model.safetensors",
        expected_sha256: None,
        max_bytes: MAX_WEIGHTS_FILE_BYTES,
        required: true,
    },
];

/// Built-in curated on-device embedding models with pinned SHA-256 verification digests.
pub const CURATED_LOCAL_MODELS: &[CuratedLocalModelSpec] = &[CuratedLocalModelSpec {
    id: DEFAULT_LOCAL_EMBED_MODEL,
    default_pooling: PoolingStrategy::Mean,
    expected_dims: Some(384),
    files: MULTILINGUAL_E5_SMALL_FILES,
}];

/// Look up a curated local embedding model by canonical `org/repo` ID (case-insensitive).
#[must_use]
pub fn find_curated_local_model(model_id: &str) -> Option<&'static CuratedLocalModelSpec> {
    let trimmed = model_id.trim();
    CURATED_LOCAL_MODELS
        .iter()
        .find(|spec| spec.id.eq_ignore_ascii_case(trimmed))
}

/// Clear, actionable error returned when built-in on-device embeddings are requested in a binary
/// compiled without `--features local-embed`.
#[must_use]
pub fn local_embed_unavailable_error() -> anyhow::Error {
    anyhow::anyhow!(
        "built-in on-device embeddings ('local' / candle) are not compiled into this binary. \
         Rebuild with `cargo build --release -p kb-agent --features local-embed` (or `cargo install kb-agent --features local-embed`), \
         or configure a local HTTP provider such as Ollama via `kb-rag-agent configure-embeddings --provider ollama`."
    )
}

/// Resolve the safe local cache directory for `model_id` under `models_cache_dir`:
/// `<models_cache_dir>/<org>/<repo>`.
pub fn model_dir_for_id(models_cache_dir: &Path, model_id: &str) -> Result<PathBuf> {
    let canonical = validate_local_embed_model_id(model_id)?;
    let (org, repo) = canonical
        .split_once('/')
        .context("validated local embedding model ID must contain '/'")?;
    Ok(models_cache_dir.join(org).join(repo))
}

/// Resolved local paths for a cached on-device embedding model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalModelFiles {
    pub model_id: String,
    pub model_dir: PathBuf,
    pub config_path: PathBuf,
    pub tokenizer_path: PathBuf,
    pub weights_path: PathBuf,
    pub pooling_config_path: Option<PathBuf>,
    pub downloaded_any: bool,
}

impl LocalModelFiles {
    /// Total size in bytes of the core cached model files on disk.
    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        let mut total = 0u64;
        for p in [&self.config_path, &self.tokenizer_path, &self.weights_path] {
            if let Ok(meta) = std::fs::metadata(p) {
                total = total.saturating_add(meta.len());
            }
        }
        if let Some(pooling) = &self.pooling_config_path
            && let Ok(meta) = std::fs::metadata(pooling)
        {
            total = total.saturating_add(meta.len());
        }
        total
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LocalModelManifest {
    model_id: String,
    files: std::collections::BTreeMap<String, String>,
}

/// Check whether all required model files (`config.json`, `tokenizer.json`, `model.safetensors`)
/// already exist as non-empty regular files in `model_dir` for 100% offline reuse.
#[must_use]
pub fn resolve_cached_model_files(model_id: &str, model_dir: &Path) -> Option<LocalModelFiles> {
    let config_path = model_dir.join("config.json");
    let tokenizer_path = model_dir.join("tokenizer.json");
    let weights_path = model_dir.join("model.safetensors");
    for required in [&config_path, &tokenizer_path, &weights_path] {
        let meta = std::fs::metadata(required).ok()?;
        if !meta.is_file() || meta.len() == 0 {
            return None;
        }
    }
    let pooling_candidate = model_dir.join("1_Pooling").join("config.json");
    let pooling_config_path = std::fs::metadata(&pooling_candidate)
        .ok()
        .filter(|m| m.is_file() && m.len() > 0)
        .map(|_| pooling_candidate);

    Some(LocalModelFiles {
        model_id: model_id.to_owned(),
        model_dir: model_dir.to_path_buf(),
        config_path,
        tokenizer_path,
        weights_path,
        pooling_config_path,
        downloaded_any: false,
    })
}

/// Compute total disk usage in bytes for all cached files belonging to `model_id` under
/// `models_cache_dir`. Returns `Ok(0)` when the model directory does not exist yet.
///
/// Never follows symlinks and validates `model_id` strictly to prevent path traversal.
pub fn cached_model_disk_bytes(models_cache_dir: &Path, model_id: &str) -> Result<u64> {
    let model_dir = model_dir_for_id(models_cache_dir, model_id)?;
    if !model_dir.exists() {
        return Ok(0);
    }
    let mut total = 0u64;
    for entry in walkdir::WalkDir::new(&model_dir).follow_links(false) {
        let entry =
            entry.with_context(|| format!("failed to inspect cached model directory {}", model_dir.display()))?;
        if entry.file_type().is_file() {
            let meta = entry
                .metadata()
                .with_context(|| format!("failed to stat cached model file {}", entry.path().display()))?;
            total = total.saturating_add(meta.len());
        }
    }
    Ok(total)
}

/// Remove all cached files for `model_id` under `models_cache_dir` (and prune its parent `<org>`
/// folder if it becomes empty). Returns `Ok(true)` if the model directory existed and was removed,
/// or `Ok(false)` if nothing was cached on disk.
pub fn delete_cached_model_files(models_cache_dir: &Path, model_id: &str) -> Result<bool> {
    let model_dir = model_dir_for_id(models_cache_dir, model_id)?;
    if !model_dir.starts_with(models_cache_dir) || model_dir == models_cache_dir {
        bail!(
            "refusing to delete cached model path '{}' outside '{}'",
            model_dir.display(),
            models_cache_dir.display()
        );
    }
    if !model_dir.exists() {
        return Ok(false);
    }
    std::fs::remove_dir_all(&model_dir)
        .with_context(|| format!("failed to remove cached model directory {}", model_dir.display()))?;
    // Best-effort remove empty `<models_cache_dir>/<org>` parent directory without failing if non-empty.
    if let Some(org_dir) = model_dir.parent()
        && org_dir != models_cache_dir
        && org_dir.starts_with(models_cache_dir)
    {
        let _ = std::fs::remove_dir(org_dir);
    }
    Ok(true)
}

/// Validate a HuggingFace Hub / mirror base URL used for initial model downloads.
pub fn validate_hf_base_url(raw: &str, allow_insecure_loopback: bool) -> Result<String> {
    let normalized = validate_agent_llm_base_url(raw).context("invalid HuggingFace Hub base URL")?;
    let parsed = reqwest::Url::parse(&normalized).context("failed to parse HuggingFace Hub base URL")?;
    if parsed.scheme() == "http" {
        if !(allow_insecure_loopback && is_loopback_endpoint_url(&normalized)) {
            bail!(
                "HuggingFace Hub base URL '{}' must use https:// to protect model downloads in transit",
                normalized
            );
        }
    } else if parsed.scheme() != "https" {
        bail!("HuggingFace Hub base URL '{}' must use https://", normalized);
    }
    Ok(normalized)
}

/// Validate a redirect target URL during HuggingFace Hub / CDN model downloads.
///
/// Permits query parameters (required for presigned LFS/Xet CDN URLs) while enforcing:
/// - `https://` scheme (or loopback `http://` strictly when `allow_http_loopback` is enabled),
/// - zero embedded credentials (`user:pass@`),
/// - rejection of cloud metadata hostnames and link-local / unspecified / multicast / private IPs.
fn validate_download_redirect_url(url: &reqwest::Url, allow_http_loopback: bool) -> Result<()> {
    if !url.username().is_empty() || url.password().is_some() {
        bail!("refusing redirect URL with embedded credentials during embedding model download");
    }
    let scheme = url.scheme();
    let is_loopback = is_loopback_endpoint_url(url.as_str());
    let scheme_ok = scheme == "https" || (scheme == "http" && allow_http_loopback && is_loopback);
    if !scheme_ok {
        bail!("refusing insecure non-HTTPS redirect during embedding model download");
    }
    let host_raw = url
        .host_str()
        .context("refusing redirect URL without a host during embedding model download")?;
    let host = host_raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_raw)
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if matches!(
        host.as_str(),
        "metadata.google.internal" | "metadata.goog" | "metadata" | "instance-data" | "metadata.azure.internal"
    ) || host.ends_with(".internal")
    {
        bail!("refusing redirect to cloud metadata host '{host}' during embedding model download");
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        let blocked = match ip {
            std::net::IpAddr::V4(v4) => {
                v4.is_link_local()
                    || v4.is_unspecified()
                    || v4.is_broadcast()
                    || v4.is_multicast()
                    || v4.is_private()
                    || (v4.is_loopback() && !allow_http_loopback)
            }
            std::net::IpAddr::V6(v6) => {
                v6.is_unspecified()
                    || v6.is_multicast()
                    || (v6.segments()[0] & 0xffc0) == 0xfe80
                    || (v6.segments()[0] & 0xfe00) == 0xfc00
                    || (v6.is_loopback() && !allow_http_loopback)
                    || v6.to_ipv4_mapped().is_some_and(|v4| {
                        v4.is_link_local()
                            || v4.is_unspecified()
                            || v4.is_private()
                            || (v4.is_loopback() && !allow_http_loopback)
                    })
            }
        };
        if blocked {
            bail!("refusing redirect to blocked IP address '{ip}' during embedding model download");
        }
    } else if is_loopback && !allow_http_loopback {
        bail!("refusing redirect to loopback host '{host}' during embedding model download");
    }
    Ok(())
}

/// Ensure all required model files for `model_id` are cached under `models_cache_dir`.
///
/// Thin backward-compatible wrapper around [`ensure_model_files_with_progress`] with no progress
/// callback or cancellation signal.
pub async fn ensure_model_files(
    model_id: &str,
    models_cache_dir: &Path,
    hf_base_url: &str,
    force_download: bool,
    allow_insecure_loopback: bool,
) -> Result<LocalModelFiles> {
    ensure_model_files_with_progress(
        model_id,
        models_cache_dir,
        hf_base_url,
        force_download,
        allow_insecure_loopback,
        None,
        None,
    )
    .await
}

fn check_download_cancelled(
    cancel: &Option<watch::Receiver<bool>>,
    model_id: &str,
    relative_path: Option<&str>,
) -> Result<()> {
    if cancel.as_ref().is_some_and(|rx| *rx.borrow()) {
        return Err(anyhow::Error::new(ModelDownloadCancelled {
            model_id: model_id.to_owned(),
            relative_path: relative_path.map(str::to_owned),
        }));
    }
    Ok(())
}

async fn wait_for_download_cancel(cancel: &mut Option<watch::Receiver<bool>>) {
    match cancel {
        Some(rx) => loop {
            if *rx.borrow() {
                return;
            }
            if rx.changed().await.is_err() {
                // Sender was dropped without signalling `true`: stay pending so normal downloads finish.
                std::future::pending::<()>().await;
            }
        },
        None => std::future::pending::<()>().await,
    }
}

/// Ensure all required model files for `model_id` are cached under `models_cache_dir`, with
/// optional live download progress reporting and cooperative cancellation.
///
/// - When cached files already exist and `force_download` is `false`, returns immediately with
///   **zero network calls** (100% offline reuse), unless `cancel` is already asserted.
/// - Accepts either a curated mirror preset ID (see [`HF_MIRROR_PRESETS`]) or a validated HTTPS URL
///   for `hf_base_url`.
/// - When downloading, streams each file into a sibling temporary file, verifies its SHA-256
///   against pinned curated digests (if defined), enforces size caps, writes with `0600`
///   permissions on Unix, syncs, and renames atomically so interrupted or cancelled downloads
///   never leave partial or corrupt artifacts on disk.
pub async fn ensure_model_files_with_progress(
    model_id: &str,
    models_cache_dir: &Path,
    hf_base_url: &str,
    force_download: bool,
    allow_insecure_loopback: bool,
    on_progress: Option<ModelDownloadProgressCallback>,
    mut cancel: Option<watch::Receiver<bool>>,
) -> Result<LocalModelFiles> {
    let canonical_id = validate_local_embed_model_id(model_id)?;
    check_download_cancelled(&cancel, &canonical_id, None)?;
    let model_dir = model_dir_for_id(models_cache_dir, &canonical_id)?;

    if !force_download && let Some(cached) = resolve_cached_model_files(&canonical_id, &model_dir) {
        debug!(
            model = %canonical_id,
            dir = %model_dir.display(),
            "reusing cached on-device embedding model files (offline)"
        );
        return Ok(cached);
    }

    let base_url = resolve_hf_mirror_base_url(hf_base_url, allow_insecure_loopback)?;
    let allow_http_redirect = allow_insecure_loopback && is_loopback_endpoint_url(&base_url);
    crate::ensure_rustls_crypto_provider();
    let http = Client::builder()
        .connect_timeout(MODEL_DOWNLOAD_CONNECT_TIMEOUT)
        .read_timeout(MODEL_DOWNLOAD_READ_TIMEOUT)
        .redirect(Policy::custom(move |attempt| {
            if attempt.previous().len() >= 10 {
                return attempt.error("too many redirects while downloading embedding model");
            }
            match validate_download_redirect_url(attempt.url(), allow_http_redirect) {
                Ok(()) => attempt.follow(),
                Err(err) => attempt.error(err.to_string()),
            }
        }))
        .build()
        .context("failed to build HTTP client for on-device embedding model download")?;

    ensure_secure_dir(&model_dir)?;

    let file_specs = find_curated_local_model(&canonical_id)
        .map(|spec| spec.files)
        .unwrap_or(GENERIC_MODEL_FILES);
    let total_files = file_specs.len();

    let mut manifest_files = std::collections::BTreeMap::new();
    let mut downloaded_any = false;

    for (idx, spec) in file_specs.iter().enumerate() {
        let file_index = idx + 1;
        check_download_cancelled(&cancel, &canonical_id, Some(spec.relative_path))?;

        let dest_path = join_safe_relative_path(&model_dir, spec.relative_path)?;
        if !force_download
            && let Ok(meta) = std::fs::metadata(&dest_path)
            && meta.is_file()
            && meta.len() > 0
        {
            let sha = sha256_file(&dest_path)?;
            if let Some(expected) = spec.expected_sha256
                && !sha.eq_ignore_ascii_case(expected)
            {
                info!(
                    model = %canonical_id,
                    file = spec.relative_path,
                    "cached model file SHA-256 mismatch; re-downloading cleanly"
                );
            } else {
                if let Some(cb) = &on_progress {
                    cb(ModelDownloadProgress {
                        model_id: canonical_id.clone(),
                        relative_path: spec.relative_path.to_owned(),
                        file_index,
                        total_files,
                        bytes_downloaded: meta.len(),
                        total_bytes: Some(meta.len()),
                        verifying_sha256: false,
                    });
                }
                manifest_files.insert(spec.relative_path.to_owned(), sha);
                continue;
            }
        }

        let url = format!("{base_url}/{canonical_id}/resolve/main/{}", spec.relative_path);
        let progress_ctx = DownloadProgressContext {
            model_id: &canonical_id,
            relative_path: spec.relative_path,
            file_index,
            total_files,
            on_progress: on_progress.as_ref(),
        };
        match download_file_atomic_verified(
            &http,
            &url,
            &dest_path,
            spec.max_bytes,
            spec.expected_sha256,
            &progress_ctx,
            &mut cancel,
        )
        .await
        {
            Ok(Some(sha)) => {
                downloaded_any = true;
                manifest_files.insert(spec.relative_path.to_owned(), sha);
            }
            Ok(None) if !spec.required => {
                debug!(
                    model = %canonical_id,
                    file = spec.relative_path,
                    "optional model metadata file not present (404); using default pooling"
                );
            }
            Ok(None) => {
                bail!(
                    "required model file '{}' not found (HTTP 404) at '{url}'",
                    spec.relative_path
                );
            }
            Err(err) if is_download_cancelled(&err) => return Err(err),
            Err(err) if !spec.required => {
                debug!(
                    model = %canonical_id,
                    file = spec.relative_path,
                    error = %err,
                    "skipping optional model metadata file after download error"
                );
            }
            Err(err) => return Err(err),
        }
    }

    // Persist a lightweight SHA-256 manifest atomically for diagnostics & future integrity checks.
    let manifest = LocalModelManifest {
        model_id: canonical_id.clone(),
        files: manifest_files,
    };
    if let Ok(manifest_bytes) = serde_json::to_vec_pretty(&manifest) {
        let manifest_path = model_dir.join("manifest.json");
        let _ = write_bytes_atomic(&manifest_path, &manifest_bytes);
    }

    let mut files = resolve_cached_model_files(&canonical_id, &model_dir)
        .context("model download completed but required files are missing on disk")?;
    files.downloaded_any = downloaded_any;
    Ok(files)
}

fn ensure_secure_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("failed to create directory {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn join_safe_relative_path(base: &Path, rel: &str) -> Result<PathBuf> {
    let mut out = base.to_path_buf();
    for segment in rel.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." || segment.contains('\\') {
            bail!("unsafe model file relative path '{rel}'");
        }
        out.push(segment);
    }
    Ok(out)
}

fn sha256_file(path: &Path) -> Result<String> {
    use std::io::Read;
    let mut file = File::open(path).with_context(|| format!("failed to open {} for SHA-256", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("failed to read {} for SHA-256", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn write_bytes_atomic(dest_path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = dest_path
        .parent()
        .context("atomic write destination must have a parent directory")?;
    ensure_secure_dir(parent)?;
    let seq = DOWNLOAD_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = dest_path.file_name().and_then(|s| s.to_str()).unwrap_or("file");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    let write_res = (|| -> Result<()> {
        let mut file = open_private_tmp_file(&tmp_path)?;
        file.write_all(bytes)
            .with_context(|| format!("failed to write {}", tmp_path.display()))?;
        file.sync_all()
            .with_context(|| format!("failed to sync {}", tmp_path.display()))?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = std::fs::rename(&tmp_path, dest_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err).with_context(|| format!("failed to rename {} -> {}", tmp_path.display(), dest_path.display()));
    }
    Ok(())
}

fn open_private_tmp_file(path: &Path) -> Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("failed to create temporary file {}", path.display()))
    }
    #[cfg(not(unix))]
    {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .with_context(|| format!("failed to create temporary file {}", path.display()))
    }
}

struct DownloadProgressContext<'a> {
    model_id: &'a str,
    relative_path: &'a str,
    file_index: usize,
    total_files: usize,
    on_progress: Option<&'a ModelDownloadProgressCallback>,
}

impl DownloadProgressContext<'_> {
    fn emit(&self, bytes_downloaded: u64, total_bytes: Option<u64>, verifying_sha256: bool) {
        if let Some(cb) = self.on_progress {
            cb(ModelDownloadProgress {
                model_id: self.model_id.to_owned(),
                relative_path: self.relative_path.to_owned(),
                file_index: self.file_index,
                total_files: self.total_files,
                bytes_downloaded,
                total_bytes,
                verifying_sha256,
            });
        }
    }
}

/// RAII cleanup guard ensuring sibling `.tmp` files are always deleted on error, cancellation,
/// or async task drop unless explicitly disarmed after an atomic rename succeeds.
///
/// Always declare this BEFORE opening the [`File`] handle so reverse-order local drop closes
/// the file descriptor first (required on Windows for `remove_file` to succeed).
struct TempFileCleanupGuard {
    path: Option<PathBuf>,
}

impl TempFileCleanupGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileCleanupGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Stream a file from `url` to a sibling temp file, compute its SHA-256 on the fly, verify
/// against `expected_sha256` if set, and atomically rename into `dest_path`.
///
/// Returns `Ok(None)` specifically for HTTP 404 (so optional files can be skipped cleanly).
async fn download_file_atomic_verified(
    http: &Client,
    url: &str,
    dest_path: &Path,
    max_bytes: usize,
    expected_sha256: Option<&str>,
    progress: &DownloadProgressContext<'_>,
    cancel: &mut Option<watch::Receiver<bool>>,
) -> Result<Option<String>> {
    check_download_cancelled(cancel, progress.model_id, Some(progress.relative_path))?;

    let parent = dest_path
        .parent()
        .context("download destination must have a parent directory")?;
    ensure_secure_dir(parent)?;

    let mut resp = tokio::select! {
        biased;
        () = wait_for_download_cancel(cancel) => {
            return Err(anyhow::Error::new(ModelDownloadCancelled {
                model_id: progress.model_id.to_owned(),
                relative_path: Some(progress.relative_path.to_owned()),
            }));
        }
        send_res = http.get(url).send() => {
            send_res.with_context(|| format!("failed to download model file from '{url}'"))?
        }
    };

    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !resp.status().is_success() {
        bail!(
            "model download from '{url}' failed with HTTP {}",
            resp.status().as_u16()
        );
    }

    let total_bytes = resp.content_length();
    if let Some(content_len) = total_bytes
        && content_len > max_bytes as u64
    {
        bail!("model file '{url}' size ({content_len} bytes) exceeds safety limit ({max_bytes} bytes)");
    }

    let seq = DOWNLOAD_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = dest_path.file_name().and_then(|s| s.to_str()).unwrap_or("model.bin");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    // Declared BEFORE `file` so `file` is guaranteed to close before `tmp_guard` removes `tmp_path`.
    let mut tmp_guard = TempFileCleanupGuard::new(tmp_path.clone());
    let mut file = open_private_tmp_file(&tmp_path)?;
    let mut hasher = Sha256::new();
    let mut written: usize = 0;

    progress.emit(0, total_bytes, false);

    let stream_res: Result<()> = async {
        loop {
            let chunk_opt = tokio::select! {
                biased;
                () = wait_for_download_cancel(cancel) => {
                    return Err(anyhow::Error::new(ModelDownloadCancelled {
                        model_id: progress.model_id.to_owned(),
                        relative_path: Some(progress.relative_path.to_owned()),
                    }));
                }
                next_chunk = resp.chunk() => {
                    next_chunk.with_context(|| format!("failed while streaming model file from '{url}'"))?
                }
            };
            let Some(chunk) = chunk_opt else {
                break;
            };
            written = written.saturating_add(chunk.len());
            if written > max_bytes {
                bail!("model file '{url}' exceeded safety limit ({max_bytes} bytes) while streaming");
            }
            hasher.update(&chunk);
            file.write_all(&chunk)
                .with_context(|| format!("failed to write temporary model file {}", tmp_path.display()))?;
            if !chunk.is_empty() {
                progress.emit(written as u64, total_bytes, false);
            }
        }
        check_download_cancelled(cancel, progress.model_id, Some(progress.relative_path))?;
        if written == 0 {
            bail!("model file '{url}' returned empty body");
        }
        progress.emit(written as u64, total_bytes, true);
        file.sync_all()
            .with_context(|| format!("failed to sync temporary model file {}", tmp_path.display()))?;
        Ok(())
    }
    .await;

    drop(file);

    if let Err(err) = stream_res {
        drop(tmp_guard);
        return Err(err);
    }

    let actual_sha256 = hex::encode(hasher.finalize());
    if let Some(expected) = expected_sha256
        && !actual_sha256.eq_ignore_ascii_case(expected)
    {
        drop(tmp_guard);
        bail!("SHA-256 verification failed for '{url}': expected {expected}, got {actual_sha256}");
    }

    check_download_cancelled(cancel, progress.model_id, Some(progress.relative_path))?;

    if let Err(err) = std::fs::rename(&tmp_path, dest_path) {
        drop(tmp_guard);
        return Err(err).with_context(|| {
            format!(
                "failed to atomically move downloaded model file {} -> {}",
                tmp_path.display(),
                dest_path.display()
            )
        });
    }

    tmp_guard.disarm();
    Ok(Some(actual_sha256))
}

// =================================================================================================
// Pure-Rust `candle` On-Device BERT / XLM-RoBERTa Encoder + Idle-Unloading EmbeddingProvider
// =================================================================================================

#[cfg(feature = "local-embed")]
mod candle_backend {
    use super::*;
    use candle_core::{DType, Device, IndexOp, Shape, Tensor};
    use candle_nn::var_builder::SimpleBackend;
    use candle_nn::{Activation, Embedding, LayerNorm, Linear, Module, VarBuilder, embedding, linear};
    use std::collections::HashMap;
    use std::io::{Read, Seek, SeekFrom};
    use tokenizers::{PaddingDirection, PaddingParams, PaddingStrategy, Tokenizer, TruncationParams};

    /// Safety cap on `.safetensors` JSON header size (16 MiB).
    const MAX_SAFETENSORS_HEADER_BYTES: usize = 16 * 1024 * 1024;
    /// Reusable streaming read chunk size for zero-copy F32 tensor loading (256 KiB, divisible by 4).
    const STREAM_READ_CHUNK_BYTES: usize = 256 * 1024;

    const ACTIVE_DEVICE_UNSET: u8 = 0;
    const ACTIVE_DEVICE_CPU: u8 = 1;
    const ACTIVE_DEVICE_METAL: u8 = 2;

    pub(super) fn device_label(device: &Device) -> &'static str {
        if device.is_metal() {
            LOCAL_EMBED_DEVICE_METAL
        } else {
            LOCAL_EMBED_DEVICE_CPU
        }
    }

    fn device_code(device: &Device) -> u8 {
        if device.is_metal() {
            ACTIVE_DEVICE_METAL
        } else {
            ACTIVE_DEVICE_CPU
        }
    }

    fn code_to_device_label(code: u8) -> Option<&'static str> {
        match code {
            ACTIVE_DEVICE_METAL => Some(LOCAL_EMBED_DEVICE_METAL),
            ACTIVE_DEVICE_CPU => Some(LOCAL_EMBED_DEVICE_CPU),
            _ => None,
        }
    }

    pub(super) fn default_batch_size_for_device(device: &Device) -> usize {
        if device.is_metal() {
            DEFAULT_LOCAL_EMBED_METAL_BATCH_SIZE
        } else {
            DEFAULT_LOCAL_EMBED_BATCH_SIZE
        }
    }

    /// Verify that basic floating-point matmul and host readback succeed on `device` before
    /// committing model weights to it.
    #[cfg(any(test, all(target_os = "macos", feature = "local-embed-metal")))]
    pub(super) fn verify_device_smoke_op(device: &Device) -> candle_core::Result<()> {
        let a = Tensor::from_vec(vec![1.0_f32, 2.0, 3.0, 4.0], (2, 2), device)?;
        let b = Tensor::from_vec(vec![2.0_f32, 0.0, 0.0, 2.0], (2, 2), device)?;
        let prod = a.matmul(&b)?;
        let out = prod.to_vec2::<f32>()?;
        if out.len() != 2
            || out[0].len() != 2
            || out[1].len() != 2
            || (out[0][0] - 2.0).abs() > 1e-3
            || (out[1][1] - 8.0).abs() > 1e-3
        {
            return Err(candle_core::Error::Msg(format!(
                "device smoke op returned unexpected values: {out:?}"
            )));
        }
        Ok(())
    }

    /// Resolve a candidate accelerator device and run a minimal tensor smoke test, falling back
    /// safely to [`Device::Cpu`] with a warning if initialization or kernel execution fails.
    #[cfg(any(test, all(target_os = "macos", feature = "local-embed-metal")))]
    pub(super) fn resolve_best_device_with<F>(try_accelerator: F) -> Device
    where
        F: FnOnce() -> candle_core::Result<Device>,
    {
        match try_accelerator() {
            Ok(device) => match verify_device_smoke_op(&device) {
                Ok(()) => device,
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "on-device embedding accelerator smoke test failed; falling back to CPU"
                    );
                    Device::Cpu
                }
            },
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "on-device embedding accelerator unavailable; falling back to CPU"
                );
                Device::Cpu
            }
        }
    }

    /// Select the fastest supported `candle` device for this build & host (Apple Metal when
    /// compiled with `local-embed-metal` on macOS and verified working; otherwise `Device::Cpu`).
    pub(super) fn resolve_best_device() -> Device {
        #[cfg(all(target_os = "macos", feature = "local-embed-metal"))]
        {
            resolve_best_device_with(|| Device::new_metal(0))
        }
        #[cfg(not(all(target_os = "macos", feature = "local-embed-metal")))]
        {
            Device::Cpu
        }
    }

    #[derive(Debug, Clone, Deserialize)]
    struct SafetensorEntryRaw {
        dtype: String,
        shape: Vec<usize>,
        data_offsets: [u64; 2],
    }

    #[derive(Debug, Clone)]
    struct SafetensorEntry {
        dtype: String,
        shape: Vec<usize>,
        start: u64,
        end: u64,
    }

    /// Safe-Rust streaming safetensors [`SimpleBackend`] that reads only requested tensors directly
    /// from disk one at a time (zero `unsafe` mmap, zero duplicate full-file `Vec<u8>` buffer).
    pub(super) struct StreamingSafetensorsBackend {
        file: Mutex<File>,
        data_start: u64,
        tensors: HashMap<String, SafetensorEntry>,
    }

    impl StreamingSafetensorsBackend {
        pub(super) fn open(path: &Path) -> Result<Self> {
            let mut file =
                File::open(path).with_context(|| format!("failed to open model weights '{}'", path.display()))?;
            let file_len = file
                .metadata()
                .with_context(|| format!("failed to stat model weights '{}'", path.display()))?
                .len();
            if file_len > MAX_WEIGHTS_FILE_BYTES as u64 {
                bail!(
                    "model weights '{}' ({file_len} bytes) exceed safety limit ({MAX_WEIGHTS_FILE_BYTES} bytes)",
                    path.display()
                );
            }
            if file_len < 8 {
                bail!(
                    "invalid safetensors file '{}': shorter than 8-byte header length",
                    path.display()
                );
            }

            let mut len_buf = [0u8; 8];
            file.read_exact(&mut len_buf)
                .with_context(|| format!("failed to read safetensors header length from '{}'", path.display()))?;
            let header_len_u64 = u64::from_le_bytes(len_buf);
            if header_len_u64 == 0 || header_len_u64 > MAX_SAFETENSORS_HEADER_BYTES as u64 {
                bail!(
                    "invalid safetensors header length {header_len_u64} in '{}' (limit {MAX_SAFETENSORS_HEADER_BYTES} bytes)",
                    path.display()
                );
            }
            let data_start = 8u64
                .checked_add(header_len_u64)
                .context("safetensors header length overflow")?;
            if data_start > file_len {
                bail!(
                    "safetensors header length ({header_len_u64}) exceeds file size ({file_len}) in '{}'",
                    path.display()
                );
            }
            let data_len = file_len - data_start;

            let mut header_bytes = vec![0u8; header_len_u64 as usize];
            file.read_exact(&mut header_bytes)
                .with_context(|| format!("failed to read safetensors header from '{}'", path.display()))?;
            let raw_map: HashMap<String, serde_json::Value> = serde_json::from_slice(&header_bytes)
                .with_context(|| format!("failed to parse safetensors header JSON in '{}'", path.display()))?;

            let mut tensors = HashMap::with_capacity(raw_map.len());
            for (name, val) in raw_map {
                if name == "__metadata__" {
                    continue;
                }
                let entry: SafetensorEntryRaw = serde_json::from_value(val)
                    .with_context(|| format!("invalid safetensors metadata entry '{name}' in '{}'", path.display()))?;
                let [start, end] = entry.data_offsets;
                if start > end || end > data_len {
                    bail!(
                        "safetensors tensor '{name}' has out-of-bounds offsets [{start}, {end}] (data length {data_len})"
                    );
                }
                tensors.insert(
                    name,
                    SafetensorEntry {
                        dtype: entry.dtype,
                        shape: entry.shape,
                        start,
                        end,
                    },
                );
            }

            Ok(Self {
                file: Mutex::new(file),
                data_start,
                tensors,
            })
        }

        fn parse_dtype(raw: &str) -> candle_core::Result<DType> {
            match raw {
                "F32" => Ok(DType::F32),
                "F16" => Ok(DType::F16),
                "BF16" => Ok(DType::BF16),
                "F64" => Ok(DType::F64),
                "I64" => Ok(DType::I64),
                "U32" => Ok(DType::U32),
                "U8" => Ok(DType::U8),
                other => Err(candle_core::Error::Msg(format!(
                    "unsupported safetensors dtype '{other}'"
                ))),
            }
        }
    }

    impl SimpleBackend for StreamingSafetensorsBackend {
        fn get(
            &self,
            s: Shape,
            name: &str,
            _h: candle_nn::Init,
            dtype: DType,
            dev: &Device,
        ) -> candle_core::Result<Tensor> {
            let entry = self
                .tensors
                .get(name)
                .ok_or_else(|| candle_core::Error::CannotFindTensor { path: name.to_owned() })?;
            if entry.shape.as_slice() != s.dims() {
                return Err(candle_core::Error::UnexpectedShape {
                    msg: format!("shape mismatch for safetensors tensor '{name}'"),
                    expected: s,
                    got: Shape::from_dims(&entry.shape),
                });
            }
            self.get_unchecked(name, dtype, dev)
        }

        fn get_unchecked(&self, name: &str, dtype: DType, dev: &Device) -> candle_core::Result<Tensor> {
            let entry = self
                .tensors
                .get(name)
                .ok_or_else(|| candle_core::Error::CannotFindTensor { path: name.to_owned() })?;
            let src_dtype = Self::parse_dtype(&entry.dtype)?;
            let elem_count = entry
                .shape
                .iter()
                .try_fold(1usize, |acc, &d| acc.checked_mul(d))
                .ok_or_else(|| candle_core::Error::Msg(format!("tensor '{name}' element count overflow")))?;
            let expected_bytes = elem_count
                .checked_mul(src_dtype.size_in_bytes())
                .ok_or_else(|| candle_core::Error::Msg(format!("tensor '{name}' byte length overflow")))?;
            let actual_bytes = usize::try_from(entry.end - entry.start)
                .map_err(|_| candle_core::Error::Msg(format!("tensor '{name}' byte span exceeds usize")))?;
            if actual_bytes != expected_bytes {
                return Err(candle_core::Error::Msg(format!(
                    "tensor '{name}' byte length mismatch: expected {expected_bytes}, got {actual_bytes}"
                )));
            }

            let abs_start = self
                .data_start
                .checked_add(entry.start)
                .ok_or_else(|| candle_core::Error::Msg(format!("tensor '{name}' offset overflow")))?;
            let mut file = self.file.lock().unwrap_or_else(|p| p.into_inner());
            file.seek(SeekFrom::Start(abs_start))
                .map_err(|err| candle_core::Error::Msg(format!("failed to seek tensor '{name}': {err}")))?;

            // Fast zero-copy path for F32 -> F32: stream directly into Vec<f32> via 256 KiB buffer
            // and move into Tensor::from_vec without holding a duplicate raw byte buffer.
            if src_dtype == DType::F32 && dtype == DType::F32 {
                let mut values = Vec::with_capacity(elem_count);
                let mut chunk_buf = vec![0u8; STREAM_READ_CHUNK_BYTES.min(actual_bytes.max(4))];
                let mut remaining = actual_bytes;
                while remaining > 0 {
                    let to_read = remaining.min(chunk_buf.len());
                    file.read_exact(&mut chunk_buf[..to_read])
                        .map_err(|err| candle_core::Error::Msg(format!("failed to read tensor '{name}': {err}")))?;
                    for &bytes in chunk_buf[..to_read].as_chunks::<4>().0 {
                        values.push(f32::from_le_bytes(bytes));
                    }
                    remaining -= to_read;
                }
                drop(file);
                return Tensor::from_vec(values, entry.shape.as_slice(), dev);
            }

            let mut raw = vec![0u8; actual_bytes];
            file.read_exact(&mut raw)
                .map_err(|err| candle_core::Error::Msg(format!("failed to read tensor '{name}': {err}")))?;
            drop(file);
            let tensor = Tensor::from_raw_buffer(&raw, src_dtype, &entry.shape, dev)?;
            drop(raw);
            if src_dtype != dtype {
                tensor.to_dtype(dtype)
            } else {
                Ok(tensor)
            }
        }

        fn contains_tensor(&self, name: &str) -> bool {
            self.tensors.contains_key(name)
        }
    }

    #[derive(Debug, Clone, Deserialize)]
    struct HfModelConfig {
        vocab_size: usize,
        hidden_size: usize,
        num_hidden_layers: usize,
        num_attention_heads: usize,
        intermediate_size: usize,
        #[serde(default = "default_hidden_act")]
        hidden_act: String,
        #[serde(default = "default_layer_norm_eps")]
        layer_norm_eps: f64,
        #[serde(default = "default_max_position_embeddings")]
        max_position_embeddings: usize,
        #[serde(default = "default_type_vocab_size")]
        type_vocab_size: usize,
        #[serde(default)]
        pad_token_id: u32,
        #[serde(default = "default_model_type")]
        model_type: String,
    }

    fn default_hidden_act() -> String {
        "gelu".to_owned()
    }

    fn default_layer_norm_eps() -> f64 {
        1e-12
    }

    fn default_max_position_embeddings() -> usize {
        512
    }

    fn default_type_vocab_size() -> usize {
        2
    }

    fn default_model_type() -> String {
        "bert".to_owned()
    }

    impl HfModelConfig {
        fn is_roberta_family(&self) -> bool {
            let lower = self.model_type.trim().to_ascii_lowercase();
            matches!(lower.as_str(), "roberta" | "xlm-roberta" | "camembert")
        }

        fn max_seq_len(&self) -> usize {
            let raw = if self.is_roberta_family() {
                self.max_position_embeddings
                    .saturating_sub(self.pad_token_id as usize + 1)
            } else {
                self.max_position_embeddings
            };
            raw.clamp(1, 512)
        }

        fn activation(&self) -> Result<Activation> {
            match self.hidden_act.trim().to_ascii_lowercase().as_str() {
                "gelu" => Ok(Activation::Gelu),
                "gelu_new" | "gelu_fast" | "gelu_pytorch_tanh" => Ok(Activation::NewGelu),
                "relu" => Ok(Activation::Relu),
                "silu" | "swish" => Ok(Activation::Silu),
                other => bail!("unsupported transformer hidden_act '{other}'"),
            }
        }

        fn validate(&self) -> Result<()> {
            if self.vocab_size == 0 || self.hidden_size == 0 || self.num_hidden_layers == 0 {
                bail!("invalid model config: vocab_size, hidden_size, and num_hidden_layers must be > 0");
            }
            if self.num_attention_heads == 0 || !self.hidden_size.is_multiple_of(self.num_attention_heads) {
                bail!(
                    "invalid model config: hidden_size ({}) must be divisible by num_attention_heads ({})",
                    self.hidden_size,
                    self.num_attention_heads
                );
            }
            if self.intermediate_size == 0 {
                bail!("invalid model config: intermediate_size must be > 0");
            }
            if self.max_position_embeddings == 0 {
                bail!("invalid model config: max_position_embeddings must be > 0");
            }
            let _ = self.activation()?;
            Ok(())
        }
    }

    #[derive(Debug, Clone, Deserialize)]
    struct HfPoolingConfig {
        #[serde(default)]
        pooling_mode_cls_token: bool,
        #[serde(default)]
        pooling_mode_mean_tokens: bool,
    }

    fn resolve_pooling_strategy(model_id: &str, pooling_config_path: Option<&Path>) -> PoolingStrategy {
        if let Some(path) = pooling_config_path
            && let Ok(raw) = std::fs::read_to_string(path)
            && let Ok(cfg) = serde_json::from_str::<HfPoolingConfig>(&raw)
        {
            if cfg.pooling_mode_cls_token && !cfg.pooling_mode_mean_tokens {
                return PoolingStrategy::Cls;
            }
            if cfg.pooling_mode_mean_tokens {
                return PoolingStrategy::Mean;
            }
        }
        if let Some(spec) = find_curated_local_model(model_id) {
            return spec.default_pooling;
        }
        let lower = model_id.to_ascii_lowercase();
        if lower.contains("bge-") || lower.contains("/bge") {
            PoolingStrategy::Cls
        } else {
            PoolingStrategy::Mean
        }
    }

    fn load_layer_norm(size: usize, eps: f64, vb: VarBuilder<'_>) -> candle_core::Result<LayerNorm> {
        if vb.contains_tensor("weight") {
            candle_nn::layer_norm(size, eps, vb)
        } else {
            let weight = vb.get(size, "gamma")?;
            let bias = vb.get(size, "beta")?;
            Ok(LayerNorm::new(weight, bias, eps))
        }
    }

    struct BertEmbeddings {
        word_embeddings: Embedding,
        position_embeddings: Embedding,
        token_type_embeddings: Option<Embedding>,
        layer_norm: LayerNorm,
        is_roberta_family: bool,
        pad_token_id: u32,
        max_position_embeddings: usize,
        type_vocab_size: usize,
    }

    impl BertEmbeddings {
        fn load(cfg: &HfModelConfig, vb: VarBuilder<'_>) -> Result<Self> {
            let word_embeddings = embedding(cfg.vocab_size, cfg.hidden_size, vb.pp("word_embeddings"))
                .context("failed to load embeddings.word_embeddings")?;
            let position_embeddings = embedding(
                cfg.max_position_embeddings,
                cfg.hidden_size,
                vb.pp("position_embeddings"),
            )
            .context("failed to load embeddings.position_embeddings")?;
            let token_type_embeddings = if cfg.type_vocab_size > 0 && vb.contains_tensor("token_type_embeddings.weight")
            {
                Some(
                    embedding(cfg.type_vocab_size, cfg.hidden_size, vb.pp("token_type_embeddings"))
                        .context("failed to load embeddings.token_type_embeddings")?,
                )
            } else {
                None
            };
            let layer_norm = load_layer_norm(cfg.hidden_size, cfg.layer_norm_eps, vb.pp("LayerNorm"))
                .context("failed to load embeddings.LayerNorm")?;
            Ok(Self {
                word_embeddings,
                position_embeddings,
                token_type_embeddings,
                layer_norm,
                is_roberta_family: cfg.is_roberta_family(),
                pad_token_id: cfg.pad_token_id,
                max_position_embeddings: cfg.max_position_embeddings,
                type_vocab_size: cfg.type_vocab_size,
            })
        }

        fn forward(&self, input_ids: &Tensor, token_type_ids: &Tensor, position_ids: &Tensor) -> Result<Tensor> {
            let inputs_embeds = self.word_embeddings.forward(input_ids)?;
            let pos_embeds = self.position_embeddings.forward(position_ids)?;
            let mut hidden = inputs_embeds.broadcast_add(&pos_embeds)?;
            if let Some(tt_emb) = &self.token_type_embeddings {
                let tt_embeds = tt_emb.forward(token_type_ids)?;
                hidden = hidden.broadcast_add(&tt_embeds)?;
            }
            Ok(self.layer_norm.forward(&hidden)?)
        }

        fn build_position_ids(&self, batch_ids: &[Vec<u32>], seq_len: usize, device: &Device) -> Result<Tensor> {
            let batch_size = batch_ids.len();
            let max_pos = (self.max_position_embeddings - 1) as u32;
            let mut flat = Vec::with_capacity(batch_size * seq_len);
            if self.is_roberta_family {
                for row in batch_ids {
                    let mut cumsum: u32 = 0;
                    for &tok in row.iter().take(seq_len) {
                        if tok != self.pad_token_id {
                            cumsum = cumsum.saturating_add(1);
                            flat.push(cumsum.saturating_add(self.pad_token_id).min(max_pos));
                        } else {
                            flat.push(self.pad_token_id.min(max_pos));
                        }
                    }
                }
            } else {
                for _ in 0..batch_size {
                    for pos in 0..seq_len {
                        flat.push((pos as u32).min(max_pos));
                    }
                }
            }
            Ok(Tensor::from_vec(flat, (batch_size, seq_len), device)?)
        }
    }

    struct BertSelfAttention {
        query: Linear,
        key: Linear,
        value: Linear,
        output_dense: Linear,
        output_layer_norm: LayerNorm,
        num_attention_heads: usize,
        attention_head_size: usize,
        scale: f64,
    }

    impl BertSelfAttention {
        fn load(cfg: &HfModelConfig, vb: VarBuilder<'_>) -> Result<Self> {
            let self_vb = vb.pp("self");
            let out_vb = vb.pp("output");
            let h = cfg.hidden_size;
            let query = linear(h, h, self_vb.pp("query")).context("load attention.self.query")?;
            let key = linear(h, h, self_vb.pp("key")).context("load attention.self.key")?;
            let value = linear(h, h, self_vb.pp("value")).context("load attention.self.value")?;
            let output_dense = linear(h, h, out_vb.pp("dense")).context("load attention.output.dense")?;
            let output_layer_norm = load_layer_norm(h, cfg.layer_norm_eps, out_vb.pp("LayerNorm"))
                .context("load attention.output.LayerNorm")?;
            let attention_head_size = h / cfg.num_attention_heads;
            Ok(Self {
                query,
                key,
                value,
                output_dense,
                output_layer_norm,
                num_attention_heads: cfg.num_attention_heads,
                attention_head_size,
                scale: 1.0 / (attention_head_size as f64).sqrt(),
            })
        }

        fn forward(&self, hidden_states: &Tensor, extended_mask: &Tensor) -> Result<Tensor> {
            let (batch, seq_len, hidden) = hidden_states.dims3()?;
            let q = self
                .query
                .forward(hidden_states)?
                .reshape((batch, seq_len, self.num_attention_heads, self.attention_head_size))?
                .transpose(1, 2)?
                .contiguous()?;
            let k = self
                .key
                .forward(hidden_states)?
                .reshape((batch, seq_len, self.num_attention_heads, self.attention_head_size))?
                .transpose(1, 2)?
                .contiguous()?;
            let v = self
                .value
                .forward(hidden_states)?
                .reshape((batch, seq_len, self.num_attention_heads, self.attention_head_size))?
                .transpose(1, 2)?
                .contiguous()?;

            let q = (q * self.scale)?;
            let kt = k.transpose(2, 3)?.contiguous()?;
            drop(k);
            let raw_scores = q.matmul(&kt)?;
            drop(q);
            drop(kt);
            let scores = raw_scores.broadcast_add(extended_mask)?;
            drop(raw_scores);
            let probs = candle_nn::ops::softmax_last_dim(&scores)?;
            drop(scores);
            let ctx = probs
                .matmul(&v)?
                .transpose(1, 2)?
                .contiguous()?
                .reshape((batch, seq_len, hidden))?;
            drop(probs);
            drop(v);
            let projected = self.output_dense.forward(&ctx)?;
            Ok(self.output_layer_norm.forward(&(projected + hidden_states)?)?)
        }
    }

    struct BertLayer {
        attention: BertSelfAttention,
        intermediate_dense: Linear,
        output_dense: Linear,
        output_layer_norm: LayerNorm,
        activation: Activation,
    }

    impl BertLayer {
        fn load(cfg: &HfModelConfig, vb: VarBuilder<'_>) -> Result<Self> {
            let attention = BertSelfAttention::load(cfg, vb.pp("attention"))?;
            let intermediate_dense = linear(
                cfg.hidden_size,
                cfg.intermediate_size,
                vb.pp("intermediate").pp("dense"),
            )
            .context("load intermediate.dense")?;
            let output_dense = linear(cfg.intermediate_size, cfg.hidden_size, vb.pp("output").pp("dense"))
                .context("load output.dense")?;
            let output_layer_norm =
                load_layer_norm(cfg.hidden_size, cfg.layer_norm_eps, vb.pp("output").pp("LayerNorm"))
                    .context("load output.LayerNorm")?;
            Ok(Self {
                attention,
                intermediate_dense,
                output_dense,
                output_layer_norm,
                activation: cfg.activation()?,
            })
        }

        fn forward(&self, hidden_states: &Tensor, extended_mask: &Tensor) -> Result<Tensor> {
            let attn_out = self.attention.forward(hidden_states, extended_mask)?;
            let inter = self.intermediate_dense.forward(&attn_out)?;
            let inter = self.activation.forward(&inter)?;
            let ffn_out = self.output_dense.forward(&inter)?;
            Ok(self.output_layer_norm.forward(&(ffn_out + attn_out)?)?)
        }
    }

    struct BertEncoder {
        embeddings: BertEmbeddings,
        layers: Vec<BertLayer>,
        hidden_size: usize,
        vocab_size: usize,
        max_seq_len: usize,
        pad_token_id: u32,
        pooling: PoolingStrategy,
        device: Device,
    }

    impl BertEncoder {
        fn load(cfg: &HfModelConfig, pooling: PoolingStrategy, vb: VarBuilder<'_>, device: Device) -> Result<Self> {
            cfg.validate()?;
            let root = if vb.contains_tensor("embeddings.word_embeddings.weight") {
                vb
            } else if vb.contains_tensor("bert.embeddings.word_embeddings.weight") {
                vb.pp("bert")
            } else if vb.contains_tensor("roberta.embeddings.word_embeddings.weight") {
                vb.pp("roberta")
            } else {
                bail!(
                    "model.safetensors missing expected 'embeddings.word_embeddings.weight' (checked root, 'bert.', and 'roberta.' prefixes)"
                );
            };

            let embeddings = BertEmbeddings::load(cfg, root.pp("embeddings"))?;
            let encoder_vb = root.pp("encoder").pp("layer");
            let mut layers = Vec::with_capacity(cfg.num_hidden_layers);
            for i in 0..cfg.num_hidden_layers {
                layers.push(
                    BertLayer::load(cfg, encoder_vb.pp(i))
                        .with_context(|| format!("failed to load transformer layer {i}"))?,
                );
            }

            Ok(Self {
                embeddings,
                layers,
                hidden_size: cfg.hidden_size,
                vocab_size: cfg.vocab_size,
                max_seq_len: cfg.max_seq_len(),
                pad_token_id: cfg.pad_token_id,
                pooling,
                device,
            })
        }

        fn encode_batch(&self, tokenizer: &Tokenizer, texts: &[String]) -> Result<Vec<Vec<f32>>> {
            if texts.is_empty() {
                return Ok(Vec::new());
            }

            let encodings = tokenizer
                .encode_batch(texts.to_vec(), true)
                .map_err(|err| anyhow::anyhow!("tokenizer failed to encode batch: {err}"))?;

            let batch_size = encodings.len();
            let seq_len = encodings.iter().map(|e| e.get_ids().len()).max().unwrap_or(0);
            if seq_len == 0 {
                bail!("tokenizer produced empty token sequence");
            }

            let max_type_id = self.embeddings.type_vocab_size.saturating_sub(1) as u32;
            let mut batch_ids: Vec<Vec<u32>> = Vec::with_capacity(batch_size);
            let mut flat_ids = Vec::with_capacity(batch_size * seq_len);
            let mut flat_mask = Vec::with_capacity(batch_size * seq_len);
            let mut flat_types = Vec::with_capacity(batch_size * seq_len);

            for enc in &encodings {
                let ids = enc.get_ids();
                let mask = enc.get_attention_mask();
                let type_ids = enc.get_type_ids();
                let mut row_ids = Vec::with_capacity(seq_len);

                for idx in 0..seq_len {
                    let tok = ids.get(idx).copied().unwrap_or(self.pad_token_id);
                    if (tok as usize) >= self.vocab_size {
                        bail!(
                            "tokenizer emitted token ID {tok} out of bounds for vocab_size {}",
                            self.vocab_size
                        );
                    }
                    let attn = mask.get(idx).copied().unwrap_or(0);
                    let tt = if self.embeddings.is_roberta_family || self.embeddings.type_vocab_size <= 1 {
                        0
                    } else {
                        type_ids.get(idx).copied().unwrap_or(0).min(max_type_id)
                    };
                    row_ids.push(tok);
                    flat_ids.push(tok);
                    flat_mask.push(attn);
                    flat_types.push(tt);
                }
                batch_ids.push(row_ids);
            }

            let input_ids = Tensor::from_vec(flat_ids, (batch_size, seq_len), &self.device)?;
            let token_type_ids = Tensor::from_vec(flat_types, (batch_size, seq_len), &self.device)?;
            let position_ids = self.embeddings.build_position_ids(&batch_ids, seq_len, &self.device)?;
            let attention_mask =
                Tensor::from_vec(flat_mask, (batch_size, seq_len), &self.device)?.to_dtype(DType::F32)?;

            // Extended additive attention mask `[B, 1, 1, S]`: 0.0 for real tokens, -1e9 for pad tokens.
            let ones = Tensor::ones((batch_size, seq_len), DType::F32, &self.device)?;
            let extended_mask = ((ones - &attention_mask)? * (-1e9_f64))?.unsqueeze(1)?.unsqueeze(2)?;

            let mut hidden = self.embeddings.forward(&input_ids, &token_type_ids, &position_ids)?;
            for layer in &self.layers {
                hidden = layer.forward(&hidden, &extended_mask)?;
            }

            let pooled = match self.pooling {
                PoolingStrategy::Mean => {
                    let mask_3d = attention_mask.unsqueeze(2)?;
                    let summed = hidden.broadcast_mul(&mask_3d)?.sum(1)?;
                    let counts = mask_3d.sum(1)?.clamp(1e-9_f64, f64::MAX)?;
                    summed.broadcast_div(&counts)?
                }
                PoolingStrategy::Cls => hidden.i((.., 0, ..))?,
            };

            let mut vectors = pooled.to_vec2::<f32>()?;
            for vec in &mut vectors {
                l2_normalize_in_place(vec)?;
            }
            Ok(vectors)
        }
    }

    struct LoadedCandleModel {
        encoder: BertEncoder,
        tokenizer: Tokenizer,
    }

    impl LoadedCandleModel {
        fn load_from_files(files: &LocalModelFiles) -> Result<Self> {
            let config_raw = std::fs::read_to_string(&files.config_path)
                .with_context(|| format!("failed to read model config '{}'", files.config_path.display()))?;
            let cfg: HfModelConfig = serde_json::from_str(&config_raw)
                .with_context(|| format!("failed to parse model config '{}'", files.config_path.display()))?;
            cfg.validate()?;

            let pooling = resolve_pooling_strategy(&files.model_id, files.pooling_config_path.as_deref());

            let mut tokenizer = Tokenizer::from_file(&files.tokenizer_path).map_err(|err| {
                anyhow::anyhow!("failed to load tokenizer '{}': {err}", files.tokenizer_path.display())
            })?;
            let max_seq_len = cfg.max_seq_len();
            tokenizer
                .with_truncation(Some(TruncationParams {
                    max_length: max_seq_len,
                    ..Default::default()
                }))
                .map_err(|err| anyhow::anyhow!("failed to configure tokenizer truncation: {err}"))?;
            let pad_token = tokenizer
                .id_to_token(cfg.pad_token_id)
                .unwrap_or_else(|| "[PAD]".to_owned());
            tokenizer.with_padding(Some(PaddingParams {
                strategy: PaddingStrategy::BatchLongest,
                direction: PaddingDirection::Right,
                pad_id: cfg.pad_token_id,
                pad_type_id: 0,
                pad_token,
                ..Default::default()
            }));

            // Safe-Rust streaming safetensors load (zero `unsafe` mmap, zero duplicate full-file
            // `Vec<u8>` buffer): reads only tensors requested by `BertEncoder` directly from disk.
            let device = resolve_best_device();
            let backend = StreamingSafetensorsBackend::open(&files.weights_path)?;
            let vb = VarBuilder::from_backend(Box::new(backend), DType::F32, device.clone());
            let encoder = BertEncoder::load(&cfg, pooling, vb, device)?;

            info!(
                model = %files.model_id,
                dims = encoder.hidden_size,
                max_seq_len = encoder.max_seq_len,
                pooling = ?encoder.pooling,
                device = device_label(&encoder.device),
                "loaded pure-Rust candle on-device embedding model"
            );

            Ok(Self { encoder, tokenizer })
        }
    }

    struct LocalEmbedState {
        model_id: String,
        models_cache_dir: PathBuf,
        model_dir: PathBuf,
        hf_base_url: String,
        allow_insecure_loopback_http: bool,
        idle_timeout: Option<Duration>,
        /// Async lock preventing concurrent redundant downloads of the same model.
        download_lock: tokio::sync::Mutex<()>,
        /// Synchronous lock guarding loaded model weights & serializing inference batches.
        loaded: Mutex<Option<LoadedCandleModel>>,
        /// Milliseconds since `created_at` when the model was last loaded or used.
        last_used_ms: AtomicU64,
        created_at: Instant,
        /// Learned vector dimensionality once loaded (or from curated metadata).
        learned_dims: AtomicUsize,
        /// Resolved active execution device (`ACTIVE_DEVICE_*`).
        active_device: AtomicU8,
        /// Whether a single background idle-reaper task is currently armed.
        reaper_active: AtomicBool,
        /// Count of idle/explicit model unloads (for observability and tests).
        unload_count: AtomicU64,
        /// Wakes any sleeping idle-reaper immediately when the provider is dropped.
        shutdown_tx: tokio::sync::watch::Sender<bool>,
    }

    enum IdleUnloadCheck {
        /// Model is already unloaded; reaper can exit cleanly.
        NotLoaded,
        /// Another thread is actively loading or running inference; recheck after `timeout_ms`.
        Busy,
        /// Model is loaded but not yet idle; sleep for the returned remaining milliseconds.
        StillWarm(u64),
        /// Model exceeded idle timeout and was detached for off-worker drop.
        Unloaded(Box<LoadedCandleModel>),
    }

    impl LocalEmbedState {
        fn now_ms(&self) -> u64 {
            self.created_at.elapsed().as_millis().min(u64::MAX as u128) as u64
        }

        fn mark_used(&self) {
            self.last_used_ms.store(self.now_ms(), Ordering::Release);
        }

        fn try_take_if_idle(&self, timeout_ms: u64) -> IdleUnloadCheck {
            let mut guard = match self.loaded.try_lock() {
                Ok(g) => g,
                Err(std::sync::TryLockError::WouldBlock) => return IdleUnloadCheck::Busy,
                Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
            };
            if guard.is_none() {
                return IdleUnloadCheck::NotLoaded;
            }
            let elapsed_ms = self.now_ms().saturating_sub(self.last_used_ms.load(Ordering::Acquire));
            if elapsed_ms >= timeout_ms {
                let model = guard.take().expect("checked is_some above");
                self.unload_count.fetch_add(1, Ordering::Relaxed);
                info!(
                    model = %self.model_id,
                    idle_ms = elapsed_ms,
                    "unloaded idle on-device embedding model weights from RAM"
                );
                IdleUnloadCheck::Unloaded(Box::new(model))
            } else {
                IdleUnloadCheck::StillWarm(timeout_ms.saturating_sub(elapsed_ms))
            }
        }

        fn unload_if_idle(&self) -> bool {
            let Some(timeout) = self.idle_timeout else {
                return false;
            };
            let timeout_ms = timeout.as_millis().min(u64::MAX as u128) as u64;
            let mut guard = self.loaded.lock().unwrap_or_else(|p| p.into_inner());
            if guard.is_none() {
                return false;
            }
            let elapsed_ms = self.now_ms().saturating_sub(self.last_used_ms.load(Ordering::Acquire));
            if elapsed_ms >= timeout_ms {
                guard.take();
                self.unload_count.fetch_add(1, Ordering::Relaxed);
                info!(
                    model = %self.model_id,
                    idle_ms = elapsed_ms,
                    "unloaded idle on-device embedding model weights from RAM"
                );
                true
            } else {
                false
            }
        }

        fn spawn_reaper_if_needed_on(self: &Arc<Self>, handle: &tokio::runtime::Handle) {
            let Some(timeout) = self.idle_timeout else {
                return;
            };
            if self
                .reaper_active
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return;
            }
            let weak: Weak<Self> = Arc::downgrade(self);
            let mut shutdown_rx = self.shutdown_tx.subscribe();
            let drop_handle = handle.clone();
            handle.spawn(async move {
                let timeout_ms = timeout.as_millis().min(u64::MAX as u128) as u64;
                loop {
                    if *shutdown_rx.borrow() {
                        if let Some(s) = weak.upgrade() {
                            s.reaper_active.store(false, Ordering::Release);
                        }
                        break;
                    }
                    let Some(state) = weak.upgrade() else {
                        break;
                    };

                    // Never block a Tokio async worker thread on `state.loaded` or on dropping ~470 MiB of tensors.
                    let sleep_ms = match state.try_take_if_idle(timeout_ms) {
                        IdleUnloadCheck::NotLoaded => {
                            state.reaper_active.store(false, Ordering::Release);
                            break;
                        }
                        IdleUnloadCheck::Busy => timeout_ms.max(1),
                        IdleUnloadCheck::StillWarm(remaining_ms) => remaining_ms.max(1),
                        IdleUnloadCheck::Unloaded(model) => {
                            drop_handle.spawn_blocking(move || drop(model));
                            state.reaper_active.store(false, Ordering::Release);
                            // Guard against an inference reloading right as we cleared `reaper_active`.
                            let still_loaded = match state.loaded.try_lock() {
                                Ok(g) => g.is_some(),
                                Err(std::sync::TryLockError::WouldBlock) => true,
                                Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner().is_some(),
                            };
                            if still_loaded
                                && state
                                    .reaper_active
                                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                                    .is_ok()
                            {
                                continue;
                            }
                            break;
                        }
                    };

                    drop(state);
                    tokio::select! {
                        _ = shutdown_rx.changed() => {
                            if let Some(s) = weak.upgrade() {
                                s.reaper_active.store(false, Ordering::Release);
                            }
                            break;
                        }
                        _ = tokio::time::sleep(Duration::from_millis(sleep_ms)) => {}
                    }
                }
            });
        }
    }

    /// Pure-Rust on-device `candle` embedding provider with lazy model caching and idle RAM unloading.
    ///
    /// Implements [`EmbeddingProvider`] with zero C++/ONNX dependencies and zero data egress:
    /// once model weights are cached under `~/.cache/kb-rag-agent/models/<org>/<repo>/`, all
    /// indexing and queries run 100% offline.
    pub struct LocalCandleEmbeddingProvider {
        state: Arc<LocalEmbedState>,
        resolved_prefix_mode: ResolvedEmbeddingPrefixMode,
        batch_size_override: Option<usize>,
    }

    impl std::fmt::Debug for LocalCandleEmbeddingProvider {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("LocalCandleEmbeddingProvider")
                .field("model_id", &self.state.model_id)
                .field("model_dir", &self.state.model_dir)
                .field("resolved_prefix_mode", &self.resolved_prefix_mode)
                .field("batch_size_override", &self.batch_size_override)
                .field("active_device", &self.active_device_label())
                .field("idle_timeout", &self.state.idle_timeout)
                .field("is_loaded", &self.is_loaded())
                .field("dims", &self.dims())
                .finish()
        }
    }

    impl Drop for LocalCandleEmbeddingProvider {
        fn drop(&mut self) {
            let _ = self.state.shutdown_tx.send(true);
        }
    }

    impl LocalCandleEmbeddingProvider {
        /// Build a validated on-device `candle` embedding provider from [`AgentEmbeddingsConfig`].
        pub fn from_config(
            config: &AgentEmbeddingsConfig,
            models_cache_dir: PathBuf,
            hf_base_url: Option<String>,
        ) -> Result<Self> {
            let valid = config.normalized_and_validated()?;
            if !is_local_embed_provider(&valid.provider) {
                bail!(
                    "LocalCandleEmbeddingProvider requires provider 'local' (got '{}')",
                    valid.provider
                );
            }
            let model_dir = model_dir_for_id(&models_cache_dir, &valid.model)?;
            let resolved_prefix_mode =
                resolve_embedding_prefix_mode(&valid.model, valid.prefix_mode.unwrap_or_default());
            let idle_secs = valid.idle_unload_secs.unwrap_or(DEFAULT_LOCAL_EMBED_IDLE_UNLOAD_SECS);
            let idle_timeout = (idle_secs > 0).then(|| Duration::from_secs(idle_secs));
            let expected_dims = find_curated_local_model(&valid.model)
                .and_then(|spec| spec.expected_dims)
                .unwrap_or(0);
            let hf_url = hf_base_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|raw| {
                    find_hf_mirror_preset(raw)
                        .map(|preset| preset.base_url)
                        .unwrap_or_else(|| raw.trim_end_matches('/'))
                })
                .unwrap_or(DEFAULT_HF_HUB_BASE_URL)
                .to_owned();

            let (shutdown_tx, _) = tokio::sync::watch::channel(false);
            let initial_device = if LOCAL_EMBED_METAL_FEATURE_ENABLED {
                ACTIVE_DEVICE_UNSET
            } else {
                ACTIVE_DEVICE_CPU
            };
            Ok(Self {
                state: Arc::new(LocalEmbedState {
                    model_id: valid.model,
                    models_cache_dir,
                    model_dir,
                    hf_base_url: hf_url,
                    allow_insecure_loopback_http: false,
                    idle_timeout,
                    download_lock: tokio::sync::Mutex::new(()),
                    loaded: Mutex::new(None),
                    last_used_ms: AtomicU64::new(0),
                    created_at: Instant::now(),
                    learned_dims: AtomicUsize::new(expected_dims),
                    active_device: AtomicU8::new(initial_device),
                    reaper_active: AtomicBool::new(false),
                    unload_count: AtomicU64::new(0),
                    shutdown_tx,
                }),
                resolved_prefix_mode,
                batch_size_override: None,
            })
        }

        /// Override per-call inference batch size (clamped to `1..=128`).
        ///
        /// When unset, batch size scales automatically for the active execution device
        /// ([`DEFAULT_LOCAL_EMBED_METAL_BATCH_SIZE`] on Metal GPU vs [`DEFAULT_LOCAL_EMBED_BATCH_SIZE`] on CPU).
        #[must_use]
        pub fn with_batch_size(mut self, batch_size: usize) -> Self {
            self.batch_size_override = Some(batch_size.clamp(1, 128));
            self
        }

        /// Override the idle unload timeout (`None` disables automatic unloading).
        #[must_use]
        pub fn with_idle_timeout(mut self, timeout: Option<Duration>) -> Self {
            if let Some(state) = Arc::get_mut(&mut self.state) {
                state.idle_timeout = timeout.filter(|d| !d.is_zero());
            }
            self
        }

        /// Allow `http://127.0.0.1` / `http://localhost` Hub URLs strictly for offline loopback tests.
        #[must_use]
        pub fn with_allow_insecure_loopback_http(mut self, allow: bool) -> Self {
            if let Some(state) = Arc::get_mut(&mut self.state) {
                state.allow_insecure_loopback_http = allow;
            }
            self
        }

        /// Resolved local cache directory `<models_cache_dir>/<org>/<repo>`.
        #[must_use]
        pub fn model_dir(&self) -> &Path {
            &self.state.model_dir
        }

        /// Configured HuggingFace Hub or mirror base URL for initial model downloads.
        #[must_use]
        pub fn hf_base_url(&self) -> &str {
            &self.state.hf_base_url
        }

        /// Active execution device label (`"metal"` | `"cpu"`) for Diagnostics and Settings UI.
        #[must_use]
        pub fn active_device_label(&self) -> &'static str {
            if let Some(label) = code_to_device_label(self.state.active_device.load(Ordering::Acquire)) {
                return label;
            }
            let resolved = resolve_best_device();
            self.state
                .active_device
                .store(device_code(&resolved), Ordering::Release);
            device_label(&resolved)
        }

        /// Effective micro-batch size for the active device (respecting any explicit [`Self::with_batch_size`]).
        #[must_use]
        pub fn effective_batch_size(&self) -> usize {
            if let Some(explicit) = self.batch_size_override {
                return explicit;
            }
            if self.active_device_label() == LOCAL_EMBED_DEVICE_METAL {
                DEFAULT_LOCAL_EMBED_METAL_BATCH_SIZE
            } else {
                DEFAULT_LOCAL_EMBED_BATCH_SIZE
            }
        }

        /// Effective prefix mode (e.g. `E5` for `intfloat/multilingual-e5-small`).
        #[must_use]
        pub fn resolved_prefix_mode(&self) -> ResolvedEmbeddingPrefixMode {
            self.resolved_prefix_mode
        }

        /// Returns `true` while model weights are currently resident in RAM.
        #[must_use]
        pub fn is_loaded(&self) -> bool {
            self.state.loaded.lock().unwrap_or_else(|p| p.into_inner()).is_some()
        }

        /// Total number of times model weights were unloaded from RAM.
        #[must_use]
        pub fn unload_count(&self) -> u64 {
            self.state.unload_count.load(Ordering::Relaxed)
        }

        /// Immediately drop loaded model weights from RAM if currently resident.
        pub fn unload_now(&self) -> bool {
            let mut guard = self.state.loaded.lock().unwrap_or_else(|p| p.into_inner());
            if guard.take().is_some() {
                self.state.unload_count.fetch_add(1, Ordering::Relaxed);
                true
            } else {
                false
            }
        }

        /// Drop loaded model weights from RAM if the configured idle timeout has elapsed.
        pub fn unload_if_idle(&self) -> bool {
            self.state.unload_if_idle()
        }

        /// Ensure all required model files exist locally, downloading & SHA-256-verifying if absent.
        pub async fn ensure_downloaded(&self, force_download: bool) -> Result<LocalModelFiles> {
            self.ensure_downloaded_with_progress(force_download, None, None).await
        }

        /// Ensure all required model files exist locally with live progress reporting and cancellation.
        pub async fn ensure_downloaded_with_progress(
            &self,
            force_download: bool,
            on_progress: Option<ModelDownloadProgressCallback>,
            cancel: Option<watch::Receiver<bool>>,
        ) -> Result<LocalModelFiles> {
            let _dl_guard = self.state.download_lock.lock().await;
            ensure_model_files_with_progress(
                &self.state.model_id,
                &self.state.models_cache_dir,
                &self.state.hf_base_url,
                force_download,
                self.state.allow_insecure_loopback_http,
                on_progress,
                cancel,
            )
            .await
        }

        async fn embed_raw_batch(&self, inputs: Vec<String>) -> Result<Vec<Vec<f32>>> {
            if inputs.is_empty() {
                return Ok(Vec::new());
            }

            // Ensure model files exist on disk BEFORE entering blocking inference.
            // Only take the lock-free cache fast path when no download is currently active so
            // concurrent callers cannot race ahead of an in-flight download of optional metadata.
            let files = match self.state.download_lock.try_lock() {
                Ok(_guard) => match resolve_cached_model_files(&self.state.model_id, &self.state.model_dir) {
                    Some(cached) => cached,
                    None => {
                        drop(_guard);
                        self.ensure_downloaded(false).await?
                    }
                },
                Err(_) => self.ensure_downloaded(false).await?,
            };

            let state = Arc::clone(&self.state);
            let rt_handle = tokio::runtime::Handle::current();
            let batch_size_override = self.batch_size_override;
            let vectors = tokio::task::spawn_blocking(move || -> Result<Vec<Vec<f32>>> {
                let mut guard = state.loaded.lock().unwrap_or_else(|p| p.into_inner());
                if guard.is_none() {
                    let loaded = LoadedCandleModel::load_from_files(&files)?;
                    state.learned_dims.store(loaded.encoder.hidden_size, Ordering::Relaxed);
                    state
                        .active_device
                        .store(device_code(&loaded.encoder.device), Ordering::Release);
                    *guard = Some(loaded);
                    // Mark active and arm the idle reaper immediately upon storing weights so even
                    // if the outer async caller times out or `encode_batch` fails, weights still unload.
                    state.mark_used();
                    state.spawn_reaper_if_needed_on(&rt_handle);
                }
                let model = guard
                    .as_ref()
                    .context("loaded on-device embedding model unexpectedly absent")?;
                let batch_size =
                    batch_size_override.unwrap_or_else(|| default_batch_size_for_device(&model.encoder.device));

                let all_vectors = if inputs.len() <= batch_size {
                    model.encoder.encode_batch(&model.tokenizer, &inputs)?
                } else {
                    // Length-bucketed micro-batching avoids padding short chunks to the longest
                    // outlier across a 32-chunk indexing batch while preserving exact caller order.
                    let mut order: Vec<usize> = (0..inputs.len()).collect();
                    order.sort_by_key(|&idx| inputs[idx].len());
                    let mut out: Vec<Option<Vec<f32>>> = vec![None; inputs.len()];
                    for idx_chunk in order.chunks(batch_size) {
                        let batch_texts: Vec<String> = idx_chunk.iter().map(|&i| inputs[i].clone()).collect();
                        let vecs = model.encoder.encode_batch(&model.tokenizer, &batch_texts)?;
                        if vecs.len() != idx_chunk.len() {
                            bail!(
                                "on-device embedding batch size mismatch: expected {}, got {}",
                                idx_chunk.len(),
                                vecs.len()
                            );
                        }
                        for (&orig_idx, vec) in idx_chunk.iter().zip(vecs) {
                            out[orig_idx] = Some(vec);
                        }
                    }
                    out.into_iter()
                        .map(|opt| opt.context("missing embedding vector after length-bucketed batching"))
                        .collect::<Result<Vec<_>>>()?
                };
                state.mark_used();
                state.spawn_reaper_if_needed_on(&rt_handle);
                Ok(all_vectors)
            })
            .await
            .context("on-device embedding worker task panicked")??;

            Ok(vectors)
        }
    }

    impl EmbeddingProvider for LocalCandleEmbeddingProvider {
        fn model_id(&self) -> &str {
            &self.state.model_id
        }

        fn cache_key(&self) -> Cow<'_, str> {
            vector_cache_key_for_model(&self.state.model_id, self.resolved_prefix_mode)
        }

        fn dims(&self) -> Option<usize> {
            match self.state.learned_dims.load(Ordering::Relaxed) {
                0 => None,
                d => Some(d),
            }
        }

        fn embed_batch<'a>(&'a self, inputs: &'a [String]) -> BoxFuture<'a, Result<Vec<Vec<f32>>>> {
            let owned = inputs.to_vec();
            Box::pin(async move { self.embed_raw_batch(owned).await })
        }

        fn embed_passages<'a>(&'a self, inputs: &'a [String]) -> BoxFuture<'a, Result<Vec<Vec<f32>>>> {
            let formatted: Vec<String> = if self.resolved_prefix_mode == ResolvedEmbeddingPrefixMode::None {
                inputs.to_vec()
            } else {
                inputs
                    .iter()
                    .map(|text| {
                        format_embedding_input(self.resolved_prefix_mode, EmbeddingInputKind::Passage, text)
                            .into_owned()
                    })
                    .collect()
            };
            Box::pin(async move { self.embed_raw_batch(formatted).await })
        }

        fn embed_query<'a>(&'a self, query: &'a str) -> BoxFuture<'a, Result<Vec<f32>>> {
            let formatted =
                format_embedding_input(self.resolved_prefix_mode, EmbeddingInputKind::Query, query).into_owned();
            Box::pin(async move {
                let mut out = self.embed_raw_batch(vec![formatted]).await?;
                out.pop()
                    .context("on-device embedding provider returned empty vector list for single query")
            })
        }
    }
}

#[cfg(feature = "local-embed")]
pub use candle_backend::LocalCandleEmbeddingProvider;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_test_dir(label: &str) -> PathBuf {
        let seq = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("kb_local_embed_test_{label}_{}_{}", std::process::id(), seq));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn model_dir_resolution_and_hf_url_validation_reject_unsafe_inputs() {
        let base = PathBuf::from("/tmp/models");
        assert_eq!(
            model_dir_for_id(&base, "intfloat/multilingual-e5-small").unwrap(),
            PathBuf::from("/tmp/models/intfloat/multilingual-e5-small")
        );
        assert_eq!(
            model_dir_for_id(&base, "multilingual-e5-small").unwrap(),
            PathBuf::from("/tmp/models/intfloat/multilingual-e5-small")
        );
        assert!(model_dir_for_id(&base, "../etc/passwd").is_err());
        assert!(model_dir_for_id(&base, "org/repo/extra").is_err());
        assert!(model_dir_for_id(&base, "CON/model").is_err());

        assert_eq!(
            validate_hf_base_url("https://huggingface.co/", false).unwrap(),
            "https://huggingface.co"
        );
        assert!(validate_hf_base_url("http://huggingface.co", false).is_err());
        assert!(validate_hf_base_url("http://127.0.0.1:9999", false).is_err());
        assert_eq!(
            validate_hf_base_url("http://127.0.0.1:9999/", true).unwrap(),
            "http://127.0.0.1:9999"
        );
        assert!(validate_hf_base_url("http://169.254.169.254", true).is_err());

        let err_msg = local_embed_unavailable_error().to_string();
        assert!(err_msg.contains("-p kb-agent --features local-embed"));
        assert!(err_msg.contains("ollama"));

        // Redirect URL validator rejects SSRF metadata, private IPs, credentials, and HTTP downgrades
        // while allowing legitimate HTTPS presigned CDN redirects.
        assert!(
            validate_download_redirect_url(
                &reqwest::Url::parse("https://cas-bridge.xethub.hf.co/blob?X-Amz-Signature=abc").unwrap(),
                false,
            )
            .is_ok()
        );
        for blocked in [
            "https://169.254.169.254/latest/meta-data",
            "https://metadata.google.internal/computeMetadata/v1",
            "https://user:pass@cdn.huggingface.co/model.safetensors",
            "https://10.0.0.5/model.safetensors",
            "https://127.0.0.1:8443/model.safetensors",
            "http://cdn.huggingface.co/model.safetensors",
        ] {
            let parsed = reqwest::Url::parse(blocked).unwrap();
            assert!(
                validate_download_redirect_url(&parsed, false).is_err(),
                "expected redirect URL '{blocked}' to be blocked"
            );
        }
        assert!(
            validate_download_redirect_url(&reqwest::Url::parse("http://127.0.0.1:8080/blob").unwrap(), true,).is_ok()
        );
    }

    #[test]
    fn hf_mirror_presets_and_custom_url_resolution() {
        assert_eq!(DEFAULT_HF_HUB_BASE_URL, "https://huggingface.co");
        assert_eq!(HF_MIRROR_CN_BASE_URL, "https://hf-mirror.com");
        assert_eq!(HF_MIRROR_PRESETS.len(), 2);
        assert_eq!(HF_MIRROR_PRESETS[0].base_url, DEFAULT_HF_HUB_BASE_URL);
        assert_eq!(HF_MIRROR_PRESETS[1].base_url, HF_MIRROR_CN_BASE_URL);

        assert_eq!(
            find_hf_mirror_preset("huggingface").map(|p| p.base_url),
            Some(DEFAULT_HF_HUB_BASE_URL)
        );
        assert_eq!(
            find_hf_mirror_preset("global").map(|p| p.base_url),
            Some(DEFAULT_HF_HUB_BASE_URL)
        );
        assert_eq!(
            find_hf_mirror_preset("hf-mirror-cn").map(|p| p.base_url),
            Some(HF_MIRROR_CN_BASE_URL)
        );
        assert_eq!(
            find_hf_mirror_preset("hf-mirror").map(|p| p.base_url),
            Some(HF_MIRROR_CN_BASE_URL)
        );
        assert_eq!(
            find_hf_mirror_preset("CN").map(|p| p.base_url),
            Some(HF_MIRROR_CN_BASE_URL)
        );
        assert!(find_hf_mirror_preset("https://custom-mirror.example.com").is_none());

        assert_eq!(resolve_hf_mirror_base_url("", false).unwrap(), DEFAULT_HF_HUB_BASE_URL);
        assert_eq!(
            resolve_hf_mirror_base_url("huggingface", false).unwrap(),
            DEFAULT_HF_HUB_BASE_URL
        );
        assert_eq!(
            resolve_hf_mirror_base_url("hf-mirror-cn", false).unwrap(),
            HF_MIRROR_CN_BASE_URL
        );
        assert_eq!(
            resolve_hf_mirror_base_url("https://hf-mirror.com/", false).unwrap(),
            HF_MIRROR_CN_BASE_URL
        );
        assert_eq!(
            resolve_hf_mirror_base_url("https://mirror.example.org/hf/", false).unwrap(),
            "https://mirror.example.org/hf"
        );
        assert!(resolve_hf_mirror_base_url("http://hf-mirror.com", false).is_err());
        assert!(resolve_hf_mirror_base_url("http://mirror.example.org", false).is_err());
        assert!(resolve_hf_mirror_base_url("http://127.0.0.1:9000", false).is_err());
        assert_eq!(
            resolve_hf_mirror_base_url("http://127.0.0.1:9000/", true).unwrap(),
            "http://127.0.0.1:9000"
        );
    }

    #[test]
    fn cached_model_disk_bytes_and_delete_cached_model_files_lifecycle() {
        let dir = temp_test_dir("cache_inspect_delete");
        let model_a = "test-org/model-a";
        let model_b = "test-org/model-b";

        assert_eq!(cached_model_disk_bytes(&dir, model_a).unwrap(), 0);
        assert!(!delete_cached_model_files(&dir, model_a).unwrap());

        let dir_a = model_dir_for_id(&dir, model_a).unwrap();
        let dir_b = model_dir_for_id(&dir, model_b).unwrap();
        std::fs::create_dir_all(dir_a.join("1_Pooling")).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();
        std::fs::write(dir_a.join("config.json"), [b'a'; 100]).unwrap();
        std::fs::write(dir_a.join("tokenizer.json"), [b'b'; 250]).unwrap();
        std::fs::write(dir_a.join("model.safetensors"), [b'c'; 1024]).unwrap();
        std::fs::write(dir_a.join("1_Pooling").join("config.json"), [b'd'; 42]).unwrap();
        std::fs::write(dir_b.join("config.json"), [b'z'; 16]).unwrap();

        assert_eq!(cached_model_disk_bytes(&dir, model_a).unwrap(), 100 + 250 + 1024 + 42);
        assert_eq!(cached_model_disk_bytes(&dir, model_b).unwrap(), 16);

        // Deleting model_a keeps sibling model_b and parent org dir intact.
        assert!(delete_cached_model_files(&dir, model_a).unwrap());
        assert_eq!(cached_model_disk_bytes(&dir, model_a).unwrap(), 0);
        assert!(!dir_a.exists());
        assert!(dir_b.exists());
        assert_eq!(cached_model_disk_bytes(&dir, model_b).unwrap(), 16);
        assert!(!delete_cached_model_files(&dir, model_a).unwrap());

        // Deleting last model under test-org prunes the now-empty org directory.
        assert!(delete_cached_model_files(&dir, model_b).unwrap());
        assert!(!dir.join("test-org").exists());

        // Path traversal is rejected strictly.
        assert!(cached_model_disk_bytes(&dir, "../etc/passwd").is_err());
        assert!(delete_cached_model_files(&dir, "../etc/passwd").is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn ensure_model_files_with_progress_reports_monotonic_streaming_and_sha_verification() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let dir = temp_test_dir("download_progress");
        let weights_payload = vec![0x5Au8; 24 * 1024];
        let weights_payload_srv = weights_payload.clone();

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind loopback");
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            for _ in 0..4 {
                let (mut sock, _) = listener.accept().await.expect("accept");
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                if first_line.contains("/model.safetensors ") {
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        weights_payload_srv.len()
                    );
                    sock.write_all(header.as_bytes()).await.unwrap();
                    for part in weights_payload_srv.chunks(4096) {
                        sock.write_all(part).await.unwrap();
                        sock.flush().await.unwrap();
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    continue;
                }
                let (status, body): (&str, &[u8]) =
                    if first_line.contains("/config.json ") && !first_line.contains("1_Pooling") {
                        ("200 OK", br#"{"hidden_size":8}"#)
                    } else if first_line.contains("/tokenizer.json ") {
                        ("200 OK", br#"{"version":"1.0"}"#)
                    } else {
                        ("404 Not Found", b"not found")
                    };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
                sock.write_all(body).await.unwrap();
            }
        });

        let events = Arc::new(std::sync::Mutex::new(Vec::<ModelDownloadProgress>::new()));
        let events_cb = Arc::clone(&events);
        let cb: ModelDownloadProgressCallback = Arc::new(move |progress| {
            events_cb.lock().unwrap().push(progress);
        });

        // Dropped cancel sender (never signalled true) must not cancel a healthy download.
        let (cancel_tx, cancel_rx) = watch::channel(false);
        drop(cancel_tx);

        let files = ensure_model_files_with_progress(
            "test-org/progress-model",
            &dir,
            &format!("http://{addr}"),
            false,
            true,
            Some(cb),
            Some(cancel_rx),
        )
        .await
        .expect("download with progress callback");
        let _ = server.await;
        assert!(files.downloaded_any);
        assert_eq!(std::fs::read(&files.weights_path).unwrap(), weights_payload);

        let captured = events.lock().unwrap().clone();
        assert!(!captured.is_empty(), "expected progress callbacks");
        for ev in &captured {
            assert_eq!(ev.model_id, "test-org/progress-model");
            assert_eq!(ev.total_files, 4);
            assert!((1..=4).contains(&ev.file_index));
            assert_eq!(ev.file(), ev.relative_path.as_str());
        }

        let weights_events: Vec<&ModelDownloadProgress> = captured
            .iter()
            .filter(|ev| ev.relative_path == "model.safetensors")
            .collect();
        assert!(
            weights_events.len() >= 3,
            "expected start, streaming, and verify events for model.safetensors, got: {weights_events:?}"
        );
        assert_eq!(weights_events[0].bytes_downloaded, 0);
        assert_eq!(weights_events[0].total_bytes, Some(weights_payload.len() as u64));
        assert!(!weights_events[0].verifying_sha256);
        for pair in weights_events.windows(2) {
            assert!(
                pair[1].bytes_downloaded >= pair[0].bytes_downloaded,
                "bytes_downloaded must be monotonic: {pair:?}"
            );
        }
        let last = weights_events.last().unwrap();
        assert_eq!(last.bytes_downloaded, weights_payload.len() as u64);
        assert!(last.verifying_sha256);

        // Zero leftover .tmp files in model_dir.
        for entry in walkdir::WalkDir::new(&files.model_dir) {
            let name = entry.unwrap().file_name().to_string_lossy().to_string();
            assert!(!name.contains(".tmp."), "unexpected temp file left on disk: {name}");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn ensure_model_files_with_progress_cancels_cleanly_mid_stream_with_zero_partial_files() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let dir = temp_test_dir("download_cancel");

        // 1. Pre-cancelled watch channel aborts before any network or disk side effect.
        let (_pre_tx, pre_rx) = watch::channel(true);
        let pre_err = ensure_model_files_with_progress(
            "test-org/cancel-pre",
            &dir,
            "http://127.0.0.1:1",
            false,
            true,
            None,
            Some(pre_rx),
        )
        .await
        .expect_err("pre-cancelled download must fail with ModelDownloadCancelled");
        assert!(is_download_cancelled(&pre_err), "got: {pre_err:#}");
        assert!(pre_err.downcast_ref::<ModelDownloadCancelled>().is_some());
        assert!(!model_dir_for_id(&dir, "test-org/cancel-pre").unwrap().exists());

        // 2. Mid-stream cancellation during model.safetensors removes .tmp and leaves zero corrupt artifacts.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind loopback");
        let addr = listener.local_addr().unwrap();
        let (release_srv_tx, release_srv_rx) = tokio::sync::oneshot::channel::<()>();

        let server = tokio::spawn(async move {
            let mut release_rx = Some(release_srv_rx);
            for _ in 0..4 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                if first_line.contains("/model.safetensors ") {
                    let header = "HTTP/1.1 200 OK\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(header.as_bytes()).await;
                    let _ = sock.write_all(&[0xABu8; 4096]).await;
                    let _ = sock.flush().await;
                    // Hold the connection open until the client cancels and drops the socket.
                    if let Some(rx) = release_rx.take() {
                        let _ = tokio::time::timeout(Duration::from_secs(5), rx).await;
                    }
                    break;
                }
                let (status, body): (&str, &[u8]) =
                    if first_line.contains("/config.json ") && !first_line.contains("1_Pooling") {
                        ("200 OK", br#"{"hidden_size":8}"#)
                    } else if first_line.contains("/tokenizer.json ") {
                        ("200 OK", br#"{"version":"1.0"}"#)
                    } else {
                        ("404 Not Found", b"not found")
                    };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(body).await;
            }
        });

        let (cancel_tx, cancel_rx) = watch::channel(false);
        let cancel_tx_cb = cancel_tx.clone();
        let cb: ModelDownloadProgressCallback = Arc::new(move |progress| {
            if progress.relative_path == "model.safetensors" && progress.bytes_downloaded >= 4096 {
                let _ = cancel_tx_cb.send(true);
            }
        });

        let model_id = "test-org/cancel-midstream";
        let err = tokio::time::timeout(
            Duration::from_secs(5),
            ensure_model_files_with_progress(
                model_id,
                &dir,
                &format!("http://{addr}"),
                false,
                true,
                Some(cb),
                Some(cancel_rx),
            ),
        )
        .await
        .expect("mid-stream cancellation must abort promptly")
        .expect_err("mid-stream cancellation must return Err");

        let _ = release_srv_tx.send(());
        let _ = server.await;

        assert!(
            is_download_cancelled(&err),
            "expected ModelDownloadCancelled, got: {err:#}"
        );
        let cancelled = err
            .downcast_ref::<ModelDownloadCancelled>()
            .expect("downcast ModelDownloadCancelled");
        assert_eq!(cancelled.model_id, model_id);
        assert_eq!(cancelled.relative_path.as_deref(), Some("model.safetensors"));

        let model_dir = model_dir_for_id(&dir, model_id).unwrap();
        assert!(
            !model_dir.join("model.safetensors").exists(),
            "cancelled model.safetensors must not be promoted into cache"
        );
        assert!(
            resolve_cached_model_files(model_id, &model_dir).is_none(),
            "incomplete cancelled download must not resolve as ready cache"
        );
        for entry in walkdir::WalkDir::new(&model_dir) {
            let name = entry.unwrap().file_name().to_string_lossy().to_string();
            assert!(
                !name.contains(".tmp."),
                "cancelled download left partial temp file behind: {name}"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn ensure_model_files_downloads_verifies_and_reuses_offline_cache() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let dir = temp_test_dir("download_and_cache");
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_srv = std::sync::Arc::clone(&hits);

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind loopback");
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            for _ in 0..4 {
                let (mut sock, _) = listener.accept().await.expect("accept");
                hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let (status, body): (&str, &[u8]) =
                    if first_line.contains("/config.json ") && !first_line.contains("1_Pooling") {
                        ("200 OK", br#"{"hidden_size":8}"#)
                    } else if first_line.contains("/tokenizer.json ") {
                        ("200 OK", br#"{"version":"1.0"}"#)
                    } else if first_line.contains("/model.safetensors ") {
                        ("200 OK", b"synthetic-weights-bytes")
                    } else {
                        ("404 Not Found", b"not found")
                    };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
                sock.write_all(body).await.unwrap();
            }
        });

        let base_url = format!("http://{addr}");
        let files = ensure_model_files("test-org/tiny-model", &dir, &base_url, false, true)
            .await
            .expect("download synthetic model files");
        assert!(files.downloaded_any);
        assert!(files.config_path.exists());
        assert!(files.tokenizer_path.exists());
        assert!(files.weights_path.exists());
        assert!(files.pooling_config_path.is_none());
        assert!(files.model_dir.join("manifest.json").exists());
        let _ = server.await;
        assert_eq!(hits.load(Ordering::SeqCst), 4);

        // Second call MUST reuse local cache with ZERO network calls (even with an unreachable URL).
        let cached = ensure_model_files("test-org/tiny-model", &dir, "http://127.0.0.1:1", false, true)
            .await
            .expect("offline cache reuse must succeed without network");
        assert!(!cached.downloaded_any);
        assert_eq!(cached.weights_path, files.weights_path);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn ensure_model_files_rejects_sha256_mismatch_for_curated_model() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let dir = temp_test_dir("sha_mismatch");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind loopback");
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let body = b"tampered-config-json";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            sock.write_all(body).await.unwrap();
        });

        let err = ensure_model_files(DEFAULT_LOCAL_EMBED_MODEL, &dir, &format!("http://{addr}"), false, true)
            .await
            .expect_err("tampered curated file must fail SHA-256 verification");
        assert!(err.to_string().contains("SHA-256 verification failed"), "got: {err}");
        let model_dir = model_dir_for_id(&dir, DEFAULT_LOCAL_EMBED_MODEL).unwrap();
        assert!(
            !model_dir.join("config.json").exists(),
            "failed download must not leave corrupt config.json behind"
        );
        let _ = server.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "local-embed")]
    mod candle_tests {
        use super::*;
        use crate::config::{AgentEmbeddingsConfig, EmbeddingPrefixMode, LOCAL_EMBED_PROVIDER_ID};
        use crate::embeddings::{VectorDiskCache, dot_f32_i8, quantize_unit_vector};
        use safetensors::tensor::{Dtype, TensorView};
        use std::collections::BTreeMap;

        /// Build a deterministic tiny BERT or XLM-RoBERTa safetensors + config.json + WordLevel
        /// tokenizer.json completely offline in `model_dir` so all candle tests run with zero network.
        fn write_synthetic_transformer_model(
            model_dir: &Path,
            model_type: &str,
            pooling_cls: bool,
            use_bert_prefix: bool,
        ) {
            std::fs::create_dir_all(model_dir).expect("create model dir");

            let hidden = 8usize;
            let intermediate = 16usize;
            let num_heads = 2usize;
            let num_layers = 1usize;
            let vocab_size = 16usize;
            let max_pos = 32usize;
            let pad_id: u32 = if model_type == "xlm-roberta" { 1 } else { 0 };
            let type_vocab_size = if model_type == "xlm-roberta" { 1 } else { 2 };

            let config_json = serde_json::json!({
                "model_type": model_type,
                "vocab_size": vocab_size,
                "hidden_size": hidden,
                "num_hidden_layers": num_layers,
                "num_attention_heads": num_heads,
                "intermediate_size": intermediate,
                "hidden_act": "gelu",
                "layer_norm_eps": 1e-12,
                "max_position_embeddings": max_pos,
                "type_vocab_size": type_vocab_size,
                "pad_token_id": pad_id
            });
            std::fs::write(
                model_dir.join("config.json"),
                serde_json::to_vec_pretty(&config_json).unwrap(),
            )
            .unwrap();

            // Write 1_Pooling/config.json to verify both Mean and CLS pooling paths.
            let pooling_dir = model_dir.join("1_Pooling");
            std::fs::create_dir_all(&pooling_dir).unwrap();
            let pooling_json = serde_json::json!({
                "word_embedding_dimension": hidden,
                "pooling_mode_cls_token": pooling_cls,
                "pooling_mode_mean_tokens": !pooling_cls,
                "pooling_mode_max_tokens": false,
                "pooling_mode_mean_sqrt_len_tokens": false
            });
            std::fs::write(
                pooling_dir.join("config.json"),
                serde_json::to_vec_pretty(&pooling_json).unwrap(),
            )
            .unwrap();

            // Minimal WordLevel tokenizer.json (pure Rust, zero external files).
            let mut vocab = serde_json::Map::new();
            let tokens = [
                "[PAD]",
                "<pad>",
                "[UNK]",
                "[CLS]",
                "[SEP]",
                "query:",
                "passage:",
                "rust",
                "vault",
                "search",
                "obsidian",
                "gallery",
                "finance",
                "quarterly",
                "margin",
                "alpha",
            ];
            for (i, tok) in tokens.iter().enumerate() {
                vocab.insert((*tok).to_owned(), serde_json::json!(i));
            }
            let tokenizer_json = serde_json::json!({
                "version": "1.0",
                "truncation": null,
                "padding": null,
                "added_tokens": [
                    { "id": 0, "content": "[PAD]", "single_word": false, "lstrip": false, "rstrip": false, "normalized": false, "special": true },
                    { "id": 1, "content": "<pad>", "single_word": false, "lstrip": false, "rstrip": false, "normalized": false, "special": true },
                    { "id": 2, "content": "[UNK]", "single_word": false, "lstrip": false, "rstrip": false, "normalized": false, "special": true },
                    { "id": 3, "content": "[CLS]", "single_word": false, "lstrip": false, "rstrip": false, "normalized": false, "special": true },
                    { "id": 4, "content": "[SEP]", "single_word": false, "lstrip": false, "rstrip": false, "normalized": false, "special": true }
                ],
                "normalizer": { "type": "Lowercase" },
                "pre_tokenizer": { "type": "WhitespaceSplit" },
                "post_processor": {
                    "type": "TemplateProcessing",
                    "single": [
                        { "SpecialToken": { "id": "[CLS]", "type_id": 0 } },
                        { "Sequence": { "id": "A", "type_id": 0 } },
                        { "SpecialToken": { "id": "[SEP]", "type_id": 0 } }
                    ],
                    "pair": [
                        { "SpecialToken": { "id": "[CLS]", "type_id": 0 } },
                        { "Sequence": { "id": "A", "type_id": 0 } },
                        { "SpecialToken": { "id": "[SEP]", "type_id": 0 } },
                        { "Sequence": { "id": "B", "type_id": 1 } },
                        { "SpecialToken": { "id": "[SEP]", "type_id": 1 } }
                    ],
                    "special_tokens": {
                        "[CLS]": { "id": "[CLS]", "ids": [3], "tokens": ["[CLS]"] },
                        "[SEP]": { "id": "[SEP]", "ids": [4], "tokens": ["[SEP]"] }
                    }
                },
                "decoder": null,
                "model": {
                    "type": "WordLevel",
                    "vocab": vocab,
                    "unk_token": "[UNK]"
                }
            });
            std::fs::write(
                model_dir.join("tokenizer.json"),
                serde_json::to_vec_pretty(&tokenizer_json).unwrap(),
            )
            .unwrap();

            // Deterministic distinct token embeddings & well-conditioned weights.
            let mut raw_tensors: BTreeMap<String, (Vec<usize>, Vec<u8>)> = BTreeMap::new();
            let prefix = if use_bert_prefix { "bert." } else { "" };

            let mut insert_f32 = |name: &str, shape: Vec<usize>, values: Vec<f32>| {
                let mut bytes = Vec::with_capacity(values.len() * 4);
                for v in values {
                    bytes.extend_from_slice(&v.to_le_bytes());
                }
                raw_tensors.insert(format!("{prefix}{name}"), (shape, bytes));
            };

            let mut word_emb = Vec::with_capacity(vocab_size * hidden);
            for tok in 0..vocab_size {
                // Synthetic semantic subspaces:
                // - Topic A (rust/vault/search/obsidian, ids 7..=10) aligns on dims 0..2
                // - Topic B (finance/quarterly/margin/alpha, ids 12..=15) aligns on dims 4..6
                // - E5 prefixes ("query:"=5, "passage:"=6) apply distinct small perturbations on dims 6..8
                let mut vec = [0.0_f32; 8];
                match tok {
                    5 => {
                        vec[6] = 0.6;
                        vec[7] = -0.3;
                    }
                    6 => {
                        vec[6] = -0.3;
                        vec[7] = 0.6;
                    }
                    7..=10 => {
                        vec[0] = 1.2;
                        vec[1] = 0.9;
                        vec[2] = -0.7;
                        vec[3] = -0.7;
                        vec[(tok - 7) % 4] += 0.25;
                    }
                    11 => {
                        vec[2] = 1.1;
                        vec[3] = 0.8;
                        vec[0] = -0.6;
                    }
                    12..=15 => {
                        vec[4] = 1.2;
                        vec[5] = 0.9;
                        vec[0] = -0.7;
                        vec[1] = -0.7;
                        vec[4 + ((tok - 12) % 4)] += 0.25;
                    }
                    _ => {
                        vec[tok % 8] = 0.2;
                        vec[(tok + 3) % 8] = -0.2;
                    }
                }
                word_emb.extend_from_slice(&vec);
            }
            insert_f32("embeddings.word_embeddings.weight", vec![vocab_size, hidden], word_emb);

            let mut pos_emb = Vec::with_capacity(max_pos * hidden);
            for p in 0..max_pos {
                for d in 0..hidden {
                    pos_emb.push(((p + d) as f32 * 0.05).cos() * 0.05);
                }
            }
            insert_f32("embeddings.position_embeddings.weight", vec![max_pos, hidden], pos_emb);
            insert_f32(
                "embeddings.token_type_embeddings.weight",
                vec![type_vocab_size, hidden],
                vec![0.0_f32; type_vocab_size * hidden],
            );
            insert_f32("embeddings.LayerNorm.weight", vec![hidden], vec![1.0_f32; hidden]);
            insert_f32("embeddings.LayerNorm.bias", vec![hidden], vec![0.0_f32; hidden]);

            let eye = |n: usize, scale: f32| -> Vec<f32> {
                let mut v = vec![0.0_f32; n * n];
                for i in 0..n {
                    v[i * n + i] = scale;
                }
                v
            };

            insert_f32(
                "encoder.layer.0.attention.self.query.weight",
                vec![hidden, hidden],
                eye(hidden, 0.5),
            );
            insert_f32(
                "encoder.layer.0.attention.self.query.bias",
                vec![hidden],
                vec![0.0; hidden],
            );
            insert_f32(
                "encoder.layer.0.attention.self.key.weight",
                vec![hidden, hidden],
                eye(hidden, 0.5),
            );
            insert_f32(
                "encoder.layer.0.attention.self.key.bias",
                vec![hidden],
                vec![0.0; hidden],
            );
            insert_f32(
                "encoder.layer.0.attention.self.value.weight",
                vec![hidden, hidden],
                eye(hidden, 0.7),
            );
            insert_f32(
                "encoder.layer.0.attention.self.value.bias",
                vec![hidden],
                vec![0.0; hidden],
            );
            insert_f32(
                "encoder.layer.0.attention.output.dense.weight",
                vec![hidden, hidden],
                eye(hidden, 0.6),
            );
            insert_f32(
                "encoder.layer.0.attention.output.dense.bias",
                vec![hidden],
                vec![0.0; hidden],
            );
            insert_f32(
                "encoder.layer.0.attention.output.LayerNorm.weight",
                vec![hidden],
                vec![1.0; hidden],
            );
            insert_f32(
                "encoder.layer.0.attention.output.LayerNorm.bias",
                vec![hidden],
                vec![0.0; hidden],
            );

            let mut inter_w = vec![0.0_f32; intermediate * hidden];
            for r in 0..intermediate {
                inter_w[r * hidden + (r % hidden)] = 0.25;
            }
            insert_f32(
                "encoder.layer.0.intermediate.dense.weight",
                vec![intermediate, hidden],
                inter_w,
            );
            insert_f32(
                "encoder.layer.0.intermediate.dense.bias",
                vec![intermediate],
                vec![0.0; intermediate],
            );

            let mut out_w = vec![0.0_f32; hidden * intermediate];
            for r in 0..hidden {
                out_w[r * intermediate + r] = 0.25;
            }
            insert_f32("encoder.layer.0.output.dense.weight", vec![hidden, intermediate], out_w);
            insert_f32("encoder.layer.0.output.dense.bias", vec![hidden], vec![0.0; hidden]);
            insert_f32(
                "encoder.layer.0.output.LayerNorm.weight",
                vec![hidden],
                vec![1.0; hidden],
            );
            insert_f32("encoder.layer.0.output.LayerNorm.bias", vec![hidden], vec![0.0; hidden]);

            let views: BTreeMap<&str, TensorView<'_>> = raw_tensors
                .iter()
                .map(|(k, (shape, bytes))| {
                    (
                        k.as_str(),
                        TensorView::new(Dtype::F32, shape.clone(), bytes).expect("valid tensor view"),
                    )
                })
                .collect();
            let serialized = safetensors::serialize(&views, None).expect("serialize safetensors");
            std::fs::write(model_dir.join("model.safetensors"), serialized).unwrap();
        }

        #[tokio::test]
        async fn candle_provider_runs_offline_e5_prefixing_l2_norm_i8_cache_and_idle_unload() {
            let root = temp_test_dir("candle_e5_lifecycle");
            let models_dir = root.join("models");
            let vector_cache_dir = root.join("vectors");
            let model_id = "test-org/tiny-e5-small";
            let model_dir = model_dir_for_id(&models_dir, model_id).unwrap();
            write_synthetic_transformer_model(&model_dir, "bert", false, false);

            let cfg = AgentEmbeddingsConfig {
                provider: LOCAL_EMBED_PROVIDER_ID.to_owned(),
                base_url: String::new(),
                model: model_id.to_owned(),
                api_key: String::new(),
                min_cosine: None,
                prefix_mode: Some(EmbeddingPrefixMode::Auto),
                idle_unload_secs: Some(300),
            };
            let provider = LocalCandleEmbeddingProvider::from_config(&cfg, models_dir.clone(), None)
                .expect("build candle provider")
                .with_batch_size(2)
                .with_idle_timeout(Some(Duration::from_millis(80)));

            // Lazy loading: 0 weights loaded before first inference.
            assert!(!provider.is_loaded());
            assert_eq!(provider.resolved_prefix_mode(), ResolvedEmbeddingPrefixMode::E5);
            assert_eq!(provider.cache_key(), "test-org/tiny-e5-small|prefix=e5");

            // Embed passages + query (verifies batching across >batch_size, L2 normalization, and E5 prefix sensitivity).
            let passages = vec![
                "rust vault search".to_owned(),
                "finance quarterly margin".to_owned(),
                "obsidian gallery".to_owned(),
            ];
            let p_vecs = provider.embed_passages(&passages).await.expect("embed passages");
            assert!(provider.is_loaded());
            assert_eq!(provider.dims(), Some(8));
            assert_eq!(p_vecs.len(), 3);
            for v in &p_vecs {
                assert_eq!(v.len(), 8);
                let norm: f32 = v.iter().map(|x| x * x).sum::<f32>().sqrt();
                assert!((norm - 1.0).abs() < 1e-4, "expected unit L2 norm, got {norm}");
            }

            // Query vs raw batch differs because E5 prepends `"query: "` vs `"passage: "`.
            let q_vec = provider.embed_query("rust vault search").await.expect("embed query");
            let raw_vec = provider
                .embed_batch(&["rust vault search".to_owned()])
                .await
                .expect("embed raw");
            assert_ne!(
                q_vec, raw_vec[0],
                "E5 query embedding must differ from unprefixed raw embedding"
            );

            // Determinism + `i8` VectorDiskCache compatibility.
            let q_vec_2 = provider.embed_query("rust vault search").await.expect("embed query 2");
            for (a, b) in q_vec.iter().zip(q_vec_2.iter()) {
                assert!((a - b).abs() < 1e-5, "embeddings must be deterministic");
            }
            let quantized = quantize_unit_vector(&p_vecs[0]);
            let sim_same = dot_f32_i8(&q_vec, &quantized.values, quantized.scale);
            let q_other = quantize_unit_vector(&p_vecs[1]);
            let sim_other = dot_f32_i8(&q_vec, &q_other.values, q_other.scale);
            assert!(
                sim_same > sim_other,
                "matching topic passage ({sim_same:.4}) should score higher than unrelated topic ({sim_other:.4})"
            );
            let mut disk_cache = VectorDiskCache::new(provider.cache_key().as_ref(), 8);
            disk_cache.insert([7u8; 32], quantized);
            disk_cache
                .save_atomic(&vector_cache_dir, provider.cache_key().as_ref())
                .expect("save i8 cache");
            let reloaded =
                VectorDiskCache::load(&vector_cache_dir, provider.cache_key().as_ref()).expect("reload i8 cache");
            assert_eq!(reloaded.dims(), 8);
            assert_eq!(reloaded.len(), 1);

            // Idle model unloading: wait past 80ms timeout and confirm weights are dropped from RAM.
            let deadline = Instant::now() + Duration::from_secs(2);
            while provider.is_loaded() && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(
                !provider.is_loaded(),
                "expected idle reaper to unload model weights after 80ms inactivity"
            );
            assert!(provider.unload_count() >= 1);

            // Transparent offline reload after idle unload produces identical vectors.
            let q_vec_after_reload = provider
                .embed_query("rust vault search")
                .await
                .expect("reload & embed after idle unload");
            assert!(provider.is_loaded());
            for (a, b) in q_vec.iter().zip(q_vec_after_reload.iter()) {
                assert!((a - b).abs() < 1e-5, "vector after reload must match pre-unload vector");
            }

            // Explicit unload_now releases weights immediately.
            assert!(provider.unload_now());
            assert!(!provider.is_loaded());
            assert!(!provider.unload_now());

            let _ = std::fs::remove_dir_all(&root);
        }

        #[tokio::test]
        async fn candle_provider_supports_xlm_roberta_cls_pooling_and_bert_key_prefix() {
            let root = temp_test_dir("candle_xlmr_and_cls");
            let models_dir = root.join("models");

            // 1. XLM-RoBERTa with shifted position IDs (`pad_token_id = 1`) and mean pooling.
            let xlmr_id = "test-org/tiny-xlmr";
            write_synthetic_transformer_model(
                &model_dir_for_id(&models_dir, xlmr_id).unwrap(),
                "xlm-roberta",
                false,
                false,
            );
            let xlmr_cfg = AgentEmbeddingsConfig {
                provider: "candle".to_owned(),
                base_url: String::new(),
                model: xlmr_id.to_owned(),
                api_key: String::new(),
                min_cosine: None,
                prefix_mode: None,
                idle_unload_secs: Some(0),
            };
            let xlmr = LocalCandleEmbeddingProvider::from_config(&xlmr_cfg, models_dir.clone(), None)
                .expect("build xlmr provider");
            assert_eq!(xlmr.resolved_prefix_mode(), ResolvedEmbeddingPrefixMode::None);
            let xlmr_vecs = xlmr
                .embed_batch(&["rust vault".to_owned(), "finance quarterly margin alpha".to_owned()])
                .await
                .expect("embed xlmr batch with padding");
            assert_eq!(xlmr_vecs.len(), 2);
            assert_ne!(xlmr_vecs[0], xlmr_vecs[1]);

            // 2. BERT with `bert.` tensor prefix and CLS pooling (BGE-style).
            let bge_id = "test-org/tiny-bge-cls";
            write_synthetic_transformer_model(&model_dir_for_id(&models_dir, bge_id).unwrap(), "bert", true, true);
            let bge_cfg = AgentEmbeddingsConfig {
                provider: "local-embed".to_owned(),
                base_url: String::new(),
                model: bge_id.to_owned(),
                api_key: String::new(),
                min_cosine: None,
                prefix_mode: None,
                idle_unload_secs: Some(0),
            };
            let bge =
                LocalCandleEmbeddingProvider::from_config(&bge_cfg, models_dir, None).expect("build bge cls provider");
            let bge_vec = bge.embed_query("obsidian search").await.expect("embed cls query");
            let norm: f32 = bge_vec.iter().map(|x| x * x).sum::<f32>().sqrt();
            assert!((norm - 1.0).abs() < 1e-4);

            let _ = std::fs::remove_dir_all(&root);
        }

        #[tokio::test]
        async fn candle_provider_integrates_with_shared_vault_index_offline_and_unloads() {
            use crate::local_index::{EmbeddingRuntime, SharedVaultIndex};

            let root = temp_test_dir("candle_vault_e2e");
            let vault_dir = root.join("vault");
            let models_dir = root.join("models");
            let vector_cache_dir = root.join("vectors");
            std::fs::create_dir_all(&vault_dir).unwrap();
            std::fs::write(
                vault_dir.join("rust_notes.md"),
                "# rust\n\nrust vault search rust vault search rust vault search obsidian\n",
            )
            .unwrap();
            std::fs::write(
                vault_dir.join("finance.md"),
                "# finance\n\nfinance quarterly margin alpha finance quarterly margin alpha\n",
            )
            .unwrap();

            let model_id = "test-org/tiny-e5-vault";
            write_synthetic_transformer_model(&model_dir_for_id(&models_dir, model_id).unwrap(), "bert", false, false);

            let cfg = AgentEmbeddingsConfig {
                provider: LOCAL_EMBED_PROVIDER_ID.to_owned(),
                base_url: String::new(),
                model: model_id.to_owned(),
                api_key: String::new(),
                min_cosine: Some(0.1),
                prefix_mode: Some(EmbeddingPrefixMode::Auto),
                idle_unload_secs: Some(300),
            };
            let provider = Arc::new(
                LocalCandleEmbeddingProvider::from_config(&cfg, models_dir, None)
                    .expect("build candle provider")
                    .with_idle_timeout(Some(Duration::from_millis(80))),
            );
            let trait_provider: Arc<dyn EmbeddingProvider> = Arc::clone(&provider) as Arc<dyn EmbeddingProvider>;

            let shared = SharedVaultIndex::load(&vault_dir)
                .expect("load synthetic vault")
                .with_embeddings(Some(EmbeddingRuntime::new(
                    trait_provider,
                    Some(vector_cache_dir.clone()),
                    Some(0.1),
                )));

            let report = shared.sync_embeddings_once().await.expect("sync candle embeddings");
            assert!(report.freshly_embedded >= 2);
            assert!(
                report.total_chunks >= 2,
                "expected synced chunks in vector index, got {report:?}"
            );
            assert!(provider.is_loaded());

            let search = shared
                .mcp_search_async("rust vault search", None, None, Some(5))
                .await
                .expect("hybrid candle search");
            assert_eq!(search.engine, "local_hybrid_bm25_vec");
            assert!(!search.hits.is_empty());
            assert_eq!(search.hits[0].file_path, "rust_notes.md");

            // Confirm idle unload drops weights from RAM after indexing + query inactivity.
            let deadline = Instant::now() + Duration::from_secs(2);
            while provider.is_loaded() && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(!provider.is_loaded(), "expected idle unload after vault search");

            let _ = std::fs::remove_dir_all(&root);
        }

        #[tokio::test]
        async fn length_bucketed_micro_batching_preserves_caller_order_and_matches_solo() {
            let root = temp_test_dir("candle_length_bucket");
            let models_dir = root.join("models");
            let model_id = "test-org/tiny-e5-bucket";
            write_synthetic_transformer_model(&model_dir_for_id(&models_dir, model_id).unwrap(), "bert", false, false);

            let cfg = AgentEmbeddingsConfig {
                provider: LOCAL_EMBED_PROVIDER_ID.to_owned(),
                base_url: String::new(),
                model: model_id.to_owned(),
                api_key: String::new(),
                min_cosine: None,
                prefix_mode: Some(EmbeddingPrefixMode::Auto),
                idle_unload_secs: Some(0),
            };
            let provider = LocalCandleEmbeddingProvider::from_config(&cfg, models_dir, None)
                .expect("build candle provider")
                .with_batch_size(2);

            // Deliberately interleave long, tiny, medium, and short inputs across 5 items (> batch_size=2).
            let inputs = vec![
                "finance quarterly margin alpha finance quarterly margin alpha finance quarterly".to_owned(),
                "rust".to_owned(),
                "obsidian search vault".to_owned(),
                "alpha".to_owned(),
                "rust vault search obsidian rust vault search obsidian".to_owned(),
            ];
            let batched = provider.embed_passages(&inputs).await.expect("bucketed batch embed");
            assert_eq!(batched.len(), inputs.len());

            for (idx, text) in inputs.iter().enumerate() {
                let solo = provider
                    .embed_passages(std::slice::from_ref(text))
                    .await
                    .expect("solo embed");
                assert_eq!(batched[idx].len(), solo[0].len());
                let max_diff: f32 = batched[idx]
                    .iter()
                    .zip(solo[0].iter())
                    .map(|(a, b)| (a - b).abs())
                    .fold(0.0_f32, f32::max);
                assert!(
                    max_diff < 1e-5,
                    "input[{idx}] ('{text}') mismatch after length-bucketed batching: max_diff={max_diff}"
                );
            }

            let _ = std::fs::remove_dir_all(&root);
        }

        #[tokio::test]
        async fn streaming_safetensors_loader_rejects_corrupt_header_and_oob_offsets() {
            let root = temp_test_dir("candle_corrupt_st");
            let models_dir = root.join("models");
            let model_id = "test-org/corrupt-st";
            let model_dir = model_dir_for_id(&models_dir, model_id).unwrap();
            write_synthetic_transformer_model(&model_dir, "bert", false, false);

            let cfg = AgentEmbeddingsConfig {
                provider: LOCAL_EMBED_PROVIDER_ID.to_owned(),
                base_url: String::new(),
                model: model_id.to_owned(),
                api_key: String::new(),
                min_cosine: None,
                prefix_mode: None,
                idle_unload_secs: Some(0),
            };
            let weights_path = model_dir.join("model.safetensors");

            // 1. Truncated file (< 8 bytes)
            std::fs::write(&weights_path, [1u8, 2, 3]).unwrap();
            let provider = LocalCandleEmbeddingProvider::from_config(&cfg, models_dir.clone(), None).unwrap();
            let err = provider
                .embed_query("rust")
                .await
                .expect_err("truncated safetensors must fail");
            assert!(err.to_string().contains("shorter than 8-byte header"), "got: {err:#}");

            // 2. Oversized header length (> MAX_SAFETENSORS_HEADER_BYTES)
            let huge_len = (32u64 * 1024 * 1024).to_le_bytes();
            std::fs::write(&weights_path, huge_len).unwrap();
            let err = provider
                .embed_query("rust")
                .await
                .expect_err("oversized header must fail");
            assert!(
                err.to_string().contains("invalid safetensors header length"),
                "got: {err:#}"
            );

            // 3. Out-of-bounds tensor data_offsets
            let bad_header =
                br#"{"embeddings.word_embeddings.weight":{"dtype":"F32","shape":[2,2],"data_offsets":[0,9999]}}"#;
            let mut bad_file = Vec::new();
            bad_file.extend_from_slice(&(bad_header.len() as u64).to_le_bytes());
            bad_file.extend_from_slice(bad_header);
            bad_file.extend_from_slice(&[0u8; 16]);
            std::fs::write(&weights_path, &bad_file).unwrap();
            let err = provider.embed_query("rust").await.expect_err("oob offsets must fail");
            assert!(err.to_string().contains("out-of-bounds offsets"), "got: {err:#}");

            // 4. Header length exceeding total file size (`data_start > file_len`)
            let mut trunc_hdr = Vec::new();
            trunc_hdr.extend_from_slice(&128u64.to_le_bytes());
            trunc_hdr.extend_from_slice(b"{}");
            std::fs::write(&weights_path, &trunc_hdr).unwrap();
            let err = provider
                .embed_query("rust")
                .await
                .expect_err("truncated header must fail");
            assert!(err.to_string().contains("exceeds file size"), "got: {err:#}");

            // 5. Byte-length mismatch (`actual_bytes != expected_bytes`) with matching shape `[16, 8]`
            let mismatch_header =
                br#"{"embeddings.word_embeddings.weight":{"dtype":"F32","shape":[16,8],"data_offsets":[0,8]}}"#;
            let mut mismatch_file = Vec::new();
            mismatch_file.extend_from_slice(&(mismatch_header.len() as u64).to_le_bytes());
            mismatch_file.extend_from_slice(mismatch_header);
            mismatch_file.extend_from_slice(&[0u8; 8]);
            std::fs::write(&weights_path, &mismatch_file).unwrap();
            let err = provider
                .embed_query("rust")
                .await
                .expect_err("byte-length mismatch must fail");
            assert!(format!("{err:#}").contains("byte length mismatch"), "got: {err:#}");

            let _ = std::fs::remove_dir_all(&root);
        }

        #[test]
        fn streaming_safetensors_backend_streams_multichunk_f32_converts_f16_and_checks_shape_early() {
            use super::super::candle_backend::StreamingSafetensorsBackend;
            use candle_core::{DType, Device, Shape};
            use candle_nn::var_builder::SimpleBackend;
            use safetensors::tensor::{Dtype, TensorView};
            use std::collections::BTreeMap;

            let root = temp_test_dir("candle_stream_multichunk_f16");
            let path = root.join("weights.safetensors");

            // > 256 KiB F32 tensor (70,000 floats = 280,000 bytes -> exercises multi-chunk streaming loop)
            let big_f32: Vec<f32> = (0..70_000).map(|i| (i as f32) * 0.125 - 100.0).collect();
            let mut big_bytes = Vec::with_capacity(big_f32.len() * 4);
            for v in &big_f32 {
                big_bytes.extend_from_slice(&v.to_le_bytes());
            }

            // IEEE-754 half-precision (F16) tensor: [1.0, -2.0, 0.5, 4.0]
            let f16_bits: [u16; 4] = [0x3c00, 0xc000, 0x3800, 0x4400];
            let mut f16_bytes = Vec::with_capacity(8);
            for b in f16_bits {
                f16_bytes.extend_from_slice(&b.to_le_bytes());
            }

            let mut views = BTreeMap::new();
            views.insert(
                "big_f32",
                TensorView::new(Dtype::F32, vec![70_000], &big_bytes).expect("big f32 view"),
            );
            views.insert(
                "small_f16",
                TensorView::new(Dtype::F16, vec![2, 2], &f16_bytes).expect("f16 view"),
            );
            let serialized = safetensors::serialize(views, None).expect("serialize safetensors");
            std::fs::write(&path, serialized).expect("write safetensors");

            let backend = StreamingSafetensorsBackend::open(&path).expect("open streaming backend");
            assert!(backend.contains_tensor("big_f32"));
            assert!(backend.contains_tensor("small_f16"));

            // 1. Multi-chunk F32 streaming matches input bit-for-bit
            let loaded_big = backend
                .get(
                    Shape::from_dims(&[70_000]),
                    "big_f32",
                    candle_nn::Init::Const(0.0),
                    DType::F32,
                    &Device::Cpu,
                )
                .expect("load multi-chunk f32");
            assert_eq!(loaded_big.to_vec1::<f32>().unwrap(), big_f32);

            // 2. Non-F32 (F16) converts cleanly to F32
            let loaded_f16 = backend
                .get(
                    Shape::from_dims(&[2, 2]),
                    "small_f16",
                    candle_nn::Init::Const(0.0),
                    DType::F32,
                    &Device::Cpu,
                )
                .expect("load f16 as f32");
            assert_eq!(
                loaded_f16.to_vec2::<f32>().unwrap(),
                vec![vec![1.0, -2.0], vec![0.5, 4.0]]
            );

            // 3. Shape mismatch fails fast before allocating/streaming
            let shape_err = backend
                .get(
                    Shape::from_dims(&[3, 3]),
                    "small_f16",
                    candle_nn::Init::Const(0.0),
                    DType::F32,
                    &Device::Cpu,
                )
                .expect_err("wrong shape must fail");
            assert!(shape_err.to_string().contains("shape mismatch"), "got: {shape_err}");

            let _ = std::fs::remove_dir_all(&root);
        }

        #[tokio::test]
        async fn device_resolution_falls_back_to_cpu_scales_batch_and_resolves_hf_mirrors() {
            use super::super::candle_backend::{
                default_batch_size_for_device, device_label, resolve_best_device, resolve_best_device_with,
                verify_device_smoke_op,
            };
            use candle_core::Device;

            // 1. Simulated accelerator init failure falls back safely to Device::Cpu.
            let fallback = resolve_best_device_with(|| {
                Err(candle_core::Error::Msg(
                    "simulated Metal GPU initialization failure".into(),
                ))
            });
            assert!(fallback.is_cpu());
            assert_eq!(device_label(&fallback), LOCAL_EMBED_DEVICE_CPU);
            assert_eq!(default_batch_size_for_device(&fallback), DEFAULT_LOCAL_EMBED_BATCH_SIZE);
            verify_device_smoke_op(&Device::Cpu).expect("CPU smoke op must pass");

            // 2. Host device resolution succeeds and matches compiled feature expectations.
            let resolved = resolve_best_device();
            let expected_label = device_label(&resolved);
            assert!(matches!(
                expected_label,
                LOCAL_EMBED_DEVICE_CPU | LOCAL_EMBED_DEVICE_METAL
            ));
            if !LOCAL_EMBED_METAL_FEATURE_ENABLED {
                assert_eq!(expected_label, LOCAL_EMBED_DEVICE_CPU);
            }

            // 3. LocalCandleEmbeddingProvider resolves curated HF mirrors + custom HTTPS URLs,
            //    reports active_device_label, and scales batch size automatically vs explicit override.
            let root = temp_test_dir("candle_device_and_mirrors");
            let models_dir = root.join("models");
            let model_id = "test-org/tiny-device-check";
            write_synthetic_transformer_model(&model_dir_for_id(&models_dir, model_id).unwrap(), "bert", false, false);

            let cfg = AgentEmbeddingsConfig {
                provider: LOCAL_EMBED_PROVIDER_ID.to_owned(),
                base_url: String::new(),
                model: model_id.to_owned(),
                api_key: String::new(),
                min_cosine: None,
                prefix_mode: Some(EmbeddingPrefixMode::Auto),
                idle_unload_secs: Some(0),
            };

            let global = LocalCandleEmbeddingProvider::from_config(&cfg, models_dir.clone(), None).unwrap();
            assert_eq!(global.hf_base_url(), DEFAULT_HF_HUB_BASE_URL);
            let cn_preset =
                LocalCandleEmbeddingProvider::from_config(&cfg, models_dir.clone(), Some("hf-mirror-cn".to_owned()))
                    .unwrap();
            assert_eq!(cn_preset.hf_base_url(), HF_MIRROR_CN_BASE_URL);
            let cn_url = LocalCandleEmbeddingProvider::from_config(
                &cfg,
                models_dir.clone(),
                Some("https://hf-mirror.com".to_owned()),
            )
            .unwrap();
            assert_eq!(cn_url.hf_base_url(), HF_MIRROR_CN_BASE_URL);
            let custom = LocalCandleEmbeddingProvider::from_config(
                &cfg,
                models_dir.clone(),
                Some("https://mirror.example.org/hf".to_owned()),
            )
            .unwrap();
            assert_eq!(custom.hf_base_url(), "https://mirror.example.org/hf");

            assert_eq!(global.active_device_label(), expected_label);
            let expected_default_batch = if expected_label == LOCAL_EMBED_DEVICE_METAL {
                DEFAULT_LOCAL_EMBED_METAL_BATCH_SIZE
            } else {
                DEFAULT_LOCAL_EMBED_BATCH_SIZE
            };
            assert_eq!(global.effective_batch_size(), expected_default_batch);

            // Inference populates active_device_label cleanly and produces unit-normalized vectors.
            let vec = global
                .embed_query("rust vault search")
                .await
                .expect("embed on resolved device");
            assert_eq!(vec.len(), 8);
            assert_eq!(global.active_device_label(), expected_label);
            let norm: f32 = vec.iter().map(|x| x * x).sum::<f32>().sqrt();
            assert!((norm - 1.0).abs() < 1e-4, "expected unit L2 norm, got {norm}");

            // Explicit batch size override is honored regardless of device.
            let overridden = global.with_batch_size(3);
            assert_eq!(overridden.effective_batch_size(), 3);

            // Provider-level ensure_downloaded_with_progress respects pre-cancellation cleanly.
            let (_cancel_tx, cancel_rx) = watch::channel(true);
            let cancel_err = overridden
                .ensure_downloaded_with_progress(true, None, Some(cancel_rx))
                .await
                .expect_err("provider ensure_downloaded_with_progress must honor cancel");
            assert!(is_download_cancelled(&cancel_err), "got: {cancel_err:#}");

            let _ = std::fs::remove_dir_all(&root);
        }
    }
}
