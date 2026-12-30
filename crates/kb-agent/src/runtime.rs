//! Reusable in-process runtime orchestration for `kb-agent`.
//!
//! Extracts vault/config filesystem watchers, embedding & LLM relay builders, config/adaptation
//! hot-reload evaluation, per-token advisory tunnel lockfiles, CLI service detection helpers, and
//! [`ManagedVaultRuntime`] so both the `kb-rag-agent` CLI binary and embedded callers (such as the
//! Desktop app) share one zero-duplication runtime lifecycle.

use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use kb_sync::tunnel::AgentLlmRelayMetadata;
use notify_debouncer_full::notify::RecursiveMode;
use notify_debouncer_full::{DebounceEventResult, Debouncer, RecommendedCache, new_debouncer};
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, mpsc, watch};
use tracing::{error, info, warn};

use crate::adaptation::{
    AdaptationStore, VaultAdaptationState, config_matches_vault_mounts, load_effective_adaptation,
    resolve_adaptation_dir, vault_adaptation_fingerprint,
};
use crate::client::AGENT_VERSION;
use crate::config::{
    AgentConfig, AgentEmbeddingsConfig, AgentLlmConfig, IngestMode, OPENAI_CODEX_DEFAULT_REASONING_EFFORT, VaultMount,
    canonical_llm_provider_id, canonicalize_and_validate_mounts, clean_canonical_vault_path, default_ingest_cache_dir,
    default_locks_cache_dir, default_models_cache_dir, default_vector_cache_dir, find_llm_provider_preset,
    is_local_embed_provider, is_openai_codex_provider, load_config,
};
use crate::embeddings::{EmbeddingProvider, HttpEmbeddingProvider};
pub use crate::llm_relay::OAuthRefreshCallback;
use crate::llm_relay::{AgentLlmRelay, sanitize_relay_error};
#[cfg(feature = "local-embed")]
use crate::local_embed::LocalCandleEmbeddingProvider;
#[cfg(not(feature = "local-embed"))]
use crate::local_embed::local_embed_unavailable_error;
use crate::local_index::{EmbeddingRuntime, SharedVaultIndex};
use crate::scanner::ScanError;
pub use crate::service::{
    ServiceStatusReport, detect_cli_service_status, detect_cli_service_status_with_runner, is_cli_service_running,
};
use crate::tunnel_client::TunnelClient;
pub use crate::tunnel_client::TunnelConnectionState;
use crate::updater::{InflightRpcTracker, UpdateTriggerRequest};

/// Default debounce window for recursive vault filesystem watching (500ms).
pub const DEFAULT_VAULT_WATCHER_DEBOUNCE: Duration = Duration::from_millis(500);

/// Default debounce window for `config.json` watching (250ms).
pub const DEFAULT_CONFIG_WATCHER_DEBOUNCE: Duration = Duration::from_millis(250);

/// Default periodic poll interval for `config.json` and adaptation hot-reload (3s).
pub const DEFAULT_CONFIG_RELOAD_POLL_INTERVAL: Duration = Duration::from_secs(3);

/// Default periodic poll interval for recovering unmounted/failed vault watchers (5s).
pub const DEFAULT_RECOVERY_POLL_INTERVAL: Duration = Duration::from_secs(5);

/// Default broadcast channel capacity for [`RuntimeEvent`] subscribers.
pub const DEFAULT_RUNTIME_EVENT_CAPACITY: usize = 64;

const MAX_LOCKFILE_READ_BYTES: usize = 1024;

type InnerDebouncer = Debouncer<notify_debouncer_full::notify::RecommendedWatcher, RecommendedCache>;

/// RAII handle keeping a recursive filesystem watcher alive over one or more vault roots.
pub struct VaultWatcherHandle {
    _debouncer: InnerDebouncer,
}

impl fmt::Debug for VaultWatcherHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultWatcherHandle").finish_non_exhaustive()
    }
}

impl VaultWatcherHandle {
    /// Start a recursive vault watcher with the default 500ms debounce window.
    pub fn start(vault_paths: &[PathBuf], fs_tx: mpsc::Sender<()>) -> Result<Self> {
        Self::start_with_debounce(vault_paths, fs_tx, DEFAULT_VAULT_WATCHER_DEBOUNCE)
    }

    /// Start a recursive vault watcher with an explicit debounce window.
    pub fn start_with_debounce(vault_paths: &[PathBuf], fs_tx: mpsc::Sender<()>, debounce: Duration) -> Result<Self> {
        if vault_paths.is_empty() {
            bail!("cannot start filesystem watcher with zero vault paths");
        }

        let mut debouncer = new_debouncer(debounce, None, move |result: DebounceEventResult| match result {
            Ok(events) if !events.is_empty() => {
                let _ = fs_tx.try_send(());
            }
            Ok(_) => {}
            Err(errors) => {
                for err in errors {
                    warn!(error = %err, "filesystem watcher error");
                }
            }
        })
        .with_context(|| format!("failed to initialize {}ms filesystem debouncer", debounce.as_millis()))?;

        for vault_path in vault_paths {
            debouncer
                .watch(vault_path, RecursiveMode::Recursive)
                .with_context(|| format!("failed to watch '{}'", vault_path.display()))?;
        }

        Ok(Self { _debouncer: debouncer })
    }
}

/// Start a recursive vault filesystem watcher with the default 500ms debounce window.
pub fn start_vault_watcher(vault_paths: &[PathBuf], fs_tx: mpsc::Sender<()>) -> Result<VaultWatcherHandle> {
    VaultWatcherHandle::start(vault_paths, fs_tx)
}

/// Start a recursive vault filesystem watcher with a custom debounce window.
pub fn start_vault_watcher_with_debounce(
    vault_paths: &[PathBuf],
    fs_tx: mpsc::Sender<()>,
    debounce: Duration,
) -> Result<VaultWatcherHandle> {
    VaultWatcherHandle::start_with_debounce(vault_paths, fs_tx, debounce)
}

/// RAII handle keeping a non-recursive filesystem watcher alive on `config.json`'s parent directory.
pub struct ConfigWatcherHandle {
    _debouncer: InnerDebouncer,
}

impl fmt::Debug for ConfigWatcherHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfigWatcherHandle").finish_non_exhaustive()
    }
}

impl ConfigWatcherHandle {
    /// Watch `config_path`'s parent directory with a 250ms debounce and signal `cfg_tx` on changes.
    pub fn start(config_path: &Path, cfg_tx: mpsc::Sender<()>) -> Result<Self> {
        let parent = config_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let canonical_parent = fs::canonicalize(&parent).unwrap_or_else(|_| parent.clone());
        let target_name = config_path.file_name().map(OsString::from);

        let mut debouncer = new_debouncer(
            DEFAULT_CONFIG_WATCHER_DEBOUNCE,
            None,
            move |result: DebounceEventResult| match result {
                Ok(events) => {
                    let relevant = events.iter().any(|ev| {
                        ev.paths.is_empty()
                            || target_name.is_none()
                            || ev.paths.iter().any(|p| {
                                p.file_name() == target_name.as_deref() || p == &parent || p == &canonical_parent
                            })
                    });
                    if relevant {
                        let _ = cfg_tx.try_send(());
                    }
                }
                Err(errors) => {
                    for err in errors {
                        warn!(error = %err, "config watcher error");
                    }
                }
            },
        )
        .context("failed to initialize 250ms config debouncer")?;

        let watch_dir = config_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        debouncer
            .watch(watch_dir, RecursiveMode::NonRecursive)
            .with_context(|| format!("failed to watch config directory '{}'", watch_dir.display()))?;

        Ok(Self { _debouncer: debouncer })
    }
}

/// Start a non-recursive watcher on `config_path`'s parent directory (250ms debounce).
pub fn start_config_watcher(config_path: &Path, cfg_tx: mpsc::Sender<()>) -> Result<ConfigWatcherHandle> {
    ConfigWatcherHandle::start(config_path, cfg_tx)
}

/// Resolve the local embedding models cache directory, honoring `KB_RAG_AGENT_MODELS_CACHE_DIR`.
pub fn resolve_models_cache_dir() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os("KB_RAG_AGENT_MODELS_CACHE_DIR").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(dir));
    }
    default_models_cache_dir()
}

/// Resolve the advisory lockfile directory, honoring `KB_RAG_AGENT_LOCKS_CACHE_DIR`.
pub fn resolve_locks_cache_dir() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os("KB_RAG_AGENT_LOCKS_CACHE_DIR").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(dir));
    }
    default_locks_cache_dir()
}

/// Build an optional [`EmbeddingRuntime`] from [`AgentEmbeddingsConfig`], supporting both the
/// built-in pure-Rust Candle provider (when compiled with `--features local-embed`) and
/// HTTP/OpenAI-compatible providers (`Ollama`, `LM Studio`, `OpenAI`, etc.).
///
/// Honors `KB_RAG_AGENT_MODELS_CACHE_DIR`, `KB_RAG_AGENT_VECTOR_CACHE_DIR`, and
/// `KB_RAG_AGENT_HF_ENDPOINT`.
pub fn build_embeddings_runtime(cfg: Option<&AgentEmbeddingsConfig>) -> Result<Option<EmbeddingRuntime>> {
    let Some(emb_cfg) = cfg else {
        return Ok(None);
    };
    let valid = emb_cfg
        .normalized_and_validated()
        .context("invalid local embeddings configuration in agent config")?;
    let provider: Arc<dyn EmbeddingProvider> = if is_local_embed_provider(&valid.provider) {
        #[cfg(feature = "local-embed")]
        {
            let models_dir = resolve_models_cache_dir()?;
            let hf_endpoint = std::env::var("KB_RAG_AGENT_HF_ENDPOINT")
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            Arc::new(LocalCandleEmbeddingProvider::from_config(
                &valid,
                models_dir,
                hf_endpoint,
            )?)
        }
        #[cfg(not(feature = "local-embed"))]
        {
            return Err(local_embed_unavailable_error());
        }
    } else {
        Arc::new(HttpEmbeddingProvider::new(&valid)?)
    };
    let cache_dir = std::env::var_os("KB_RAG_AGENT_VECTOR_CACHE_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| default_vector_cache_dir().ok());
    Ok(Some(EmbeddingRuntime::new(provider, cache_dir, valid.min_cosine)))
}

/// Build an optional [`AgentLlmRelay`] from [`AgentLlmConfig`], wiring `config_path` (when it
/// exists on disk) and an optional [`OAuthRefreshCallback`] invoked on every successful Codex
/// OAuth token refresh.
///
/// Embedders that keep secrets in an OS credential store rather than `config.json` should pass
/// `config_path = None` and supply `on_oauth_refreshed` so mid-session token rotations persist
/// without writing plaintext secrets to disk.
pub fn build_llm_relay_with_oauth_callback(
    llm: Option<&AgentLlmConfig>,
    config_path: Option<&Path>,
    on_oauth_refreshed: Option<OAuthRefreshCallback>,
) -> Result<Option<Arc<AgentLlmRelay>>> {
    match llm {
        Some(cfg) => {
            let mut relay = AgentLlmRelay::new(cfg).context("invalid local LLM configuration in agent config")?;
            if let Some(path) = config_path
                && path.exists()
            {
                relay = relay.with_config_path(path.to_path_buf());
            }
            if let Some(callback) = on_oauth_refreshed {
                relay = relay.with_on_oauth_refreshed(callback);
            }
            Ok(Some(Arc::new(relay)))
        }
        None => Ok(None),
    }
}

/// Build an optional [`AgentLlmRelay`] from [`AgentLlmConfig`], wiring `config_path` when it
/// exists on disk so OAuth token refreshes and live model updates persist atomically.
pub fn build_llm_relay(llm: Option<&AgentLlmConfig>, config_path: Option<&Path>) -> Result<Option<Arc<AgentLlmRelay>>> {
    build_llm_relay_with_oauth_callback(llm, config_path, None)
}

/// Outcome of evaluating a `config.json` change for LLM relay hot-reload.
pub enum ConfigLlmReloadOutcome {
    Unchanged,
    Updated(Arc<AgentLlmRelay>),
    Cleared,
    Error(String),
}

impl fmt::Debug for ConfigLlmReloadOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unchanged => f.write_str("Unchanged"),
            Self::Updated(relay) => f.debug_tuple("Updated").field(&relay.metadata()).finish(),
            Self::Cleared => f.write_str("Cleared"),
            Self::Error(msg) => f.debug_tuple("Error").field(msg).finish(),
        }
    }
}

/// Status of vault mounts detected while inspecting a modified `config.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigMountsReloadStatus {
    Unchanged,
    Changed(Vec<VaultMount>),
    Invalid(String),
}

/// Combined result of evaluating `config.json` against the last observed content hash.
#[derive(Debug)]
pub struct ConfigHotReloadEval {
    pub next_hash: Option<[u8; 32]>,
    pub llm_outcome: ConfigLlmReloadOutcome,
    pub mounts_status: ConfigMountsReloadStatus,
}

/// Hash a file's bytes with BLAKE3, returning `Ok(None)` when the file does not exist.
pub fn read_config_file_hash(config_path: &Path) -> io::Result<Option<[u8; 32]>> {
    match fs::read(config_path) {
        Ok(bytes) => Ok(Some(*blake3::hash(&bytes).as_bytes())),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// Canonicalize each mount path best-effort (cleaning Windows verbatim prefixes).
#[must_use]
pub fn canonicalize_mounts_best_effort(mounts: Vec<VaultMount>) -> Vec<VaultMount> {
    mounts
        .into_iter()
        .map(|m| {
            let path = fs::canonicalize(&m.path)
                .map(clean_canonical_vault_path)
                .unwrap_or(m.path);
            VaultMount { name: m.name, path }
        })
        .collect()
}

/// Format a concise, human-readable summary of mounted vault roots for logs and warnings.
#[must_use]
pub fn format_mounts_summary(mounts: &[VaultMount]) -> String {
    mounts
        .iter()
        .map(|m| {
            if m.name.is_empty() {
                m.path.display().to_string()
            } else {
                format!("{}={}", m.name, m.path.display())
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Overlay `KB_RAG_AGENT_LLM_*` environment variables onto an optional persisted [`AgentLlmConfig`].
#[must_use]
pub fn resolve_llm_from_env(persisted: Option<AgentLlmConfig>) -> Option<AgentLlmConfig> {
    let env_provider = std::env::var("KB_RAG_AGENT_LLM_PROVIDER")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let env_base_url = std::env::var("KB_RAG_AGENT_LLM_BASE_URL")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let env_model = std::env::var("KB_RAG_AGENT_LLM_MODEL")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let env_reasoning_effort = std::env::var("KB_RAG_AGENT_LLM_REASONING_EFFORT")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let env_api_key = std::env::var("KB_RAG_AGENT_LLM_API_KEY")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    if env_provider.is_none()
        && env_base_url.is_none()
        && env_model.is_none()
        && env_reasoning_effort.is_none()
        && env_api_key.is_none()
    {
        return persisted;
    }

    let provider = env_provider
        .as_deref()
        .map(canonical_llm_provider_id)
        .or_else(|| persisted.as_ref().map(|c| canonical_llm_provider_id(&c.provider)))
        .unwrap_or_else(|| "custom".to_owned());
    let same_provider = persisted
        .as_ref()
        .is_some_and(|c| canonical_llm_provider_id(&c.provider) == provider);
    let preset = find_llm_provider_preset(&provider);
    let base_url = env_base_url
        .or_else(|| {
            if same_provider {
                persisted.as_ref().map(|c| c.base_url.clone())
            } else {
                None
            }
        })
        .or_else(|| preset.map(|p| p.default_base_url.to_owned()).filter(|s| !s.is_empty()))
        .unwrap_or_default();
    let model = env_model
        .or_else(|| {
            if same_provider {
                persisted.as_ref().map(|c| c.model.clone())
            } else {
                None
            }
        })
        .or_else(|| preset.map(|p| p.default_model.to_owned()).filter(|s| !s.is_empty()))
        .unwrap_or_default();
    let same_endpoint = same_provider
        && persisted.as_ref().is_some_and(|c| {
            c.base_url
                .trim()
                .trim_end_matches('/')
                .eq_ignore_ascii_case(base_url.trim().trim_end_matches('/'))
        });
    let api_key = env_api_key
        .or_else(|| {
            if same_endpoint {
                persisted.as_ref().map(|c| c.api_key.clone())
            } else {
                None
            }
        })
        .unwrap_or_default();
    let reasoning_effort = if is_openai_codex_provider(&provider) {
        env_reasoning_effort
            .or_else(|| {
                if same_provider {
                    persisted.as_ref().and_then(|c| c.reasoning_effort.clone())
                } else {
                    None
                }
            })
            .or_else(|| Some(OPENAI_CODEX_DEFAULT_REASONING_EFFORT.to_owned()))
    } else {
        None
    };
    let oauth = if same_endpoint && is_openai_codex_provider(&provider) {
        persisted.and_then(|c| c.oauth)
    } else {
        None
    };

    Some(AgentLlmConfig {
        provider,
        base_url,
        model,
        reasoning_effort,
        api_key,
        oauth,
    })
}

/// Evaluate whether `config.json` changed on disk and derive the next [`AgentLlmRelay`] and mount
/// diff without mutating live runtime state.
pub fn evaluate_config_llm_reload(
    config_path: &Path,
    last_seen_hash: Option<[u8; 32]>,
    current_relay: Option<&AgentLlmRelay>,
    active_mounts: Option<&[VaultMount]>,
) -> ConfigHotReloadEval {
    let raw_bytes = match fs::read(config_path) {
        Ok(bytes) => Some(bytes),
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => {
            return ConfigHotReloadEval {
                next_hash: last_seen_hash,
                llm_outcome: ConfigLlmReloadOutcome::Error(format!(
                    "failed to read agent config at {}: {err}",
                    config_path.display()
                )),
                mounts_status: ConfigMountsReloadStatus::Unchanged,
            };
        }
    };

    let current_hash = raw_bytes.as_deref().map(|bytes| *blake3::hash(bytes).as_bytes());
    if current_hash == last_seen_hash {
        return ConfigHotReloadEval {
            next_hash: last_seen_hash,
            llm_outcome: ConfigLlmReloadOutcome::Unchanged,
            mounts_status: ConfigMountsReloadStatus::Unchanged,
        };
    }

    let (persisted_llm, persisted_mounts) = match raw_bytes {
        Some(bytes) => match serde_json::from_slice::<AgentConfig>(&bytes) {
            Ok(cfg) => {
                let mounts_res = cfg.resolved_mounts().map(canonicalize_mounts_best_effort);
                (cfg.llm, Some(mounts_res))
            }
            Err(err) => {
                return ConfigHotReloadEval {
                    next_hash: current_hash,
                    llm_outcome: ConfigLlmReloadOutcome::Error(format!(
                        "failed to parse agent config at {}: {err}",
                        config_path.display()
                    )),
                    mounts_status: ConfigMountsReloadStatus::Unchanged,
                };
            }
        },
        None => (None, None),
    };

    let mounts_status = match (active_mounts, persisted_mounts) {
        (Some(active), Some(Ok(persisted))) if persisted != active => ConfigMountsReloadStatus::Changed(persisted),
        (Some(_), Some(Err(err))) => ConfigMountsReloadStatus::Invalid(err.to_string()),
        _ => ConfigMountsReloadStatus::Unchanged,
    };

    let effective_llm = resolve_llm_from_env(persisted_llm);
    let outcome = match effective_llm {
        None => {
            if current_relay.is_none() {
                ConfigLlmReloadOutcome::Unchanged
            } else {
                ConfigLlmReloadOutcome::Cleared
            }
        }
        Some(raw_llm) => {
            let valid = match raw_llm.normalized_and_validated() {
                Ok(v) => v,
                Err(err) => {
                    return ConfigHotReloadEval {
                        next_hash: current_hash,
                        llm_outcome: ConfigLlmReloadOutcome::Error(err.to_string()),
                        mounts_status,
                    };
                }
            };
            if current_relay.is_some_and(|relay| relay.matches_effective_config(&valid)) {
                ConfigLlmReloadOutcome::Unchanged
            } else {
                match build_llm_relay(Some(&valid), Some(config_path)) {
                    Ok(Some(relay)) => ConfigLlmReloadOutcome::Updated(relay),
                    Ok(None) => ConfigLlmReloadOutcome::Unchanged,
                    Err(err) => ConfigLlmReloadOutcome::Error(err.to_string()),
                }
            }
        }
    };

    ConfigHotReloadEval {
        next_hash: current_hash,
        llm_outcome: outcome,
        mounts_status,
    }
}

/// Load the effective per-vault local adaptation state for `mounts` when enabled.
#[must_use]
pub fn load_runtime_adaptation(
    mounts: &[VaultMount],
    persisted_cfg: Option<&AgentConfig>,
) -> Option<VaultAdaptationState> {
    let target_fp = vault_adaptation_fingerprint(mounts);
    let matching_cfg_adaptation = persisted_cfg
        .filter(|cfg| config_matches_vault_mounts(cfg, &target_fp))
        .and_then(|cfg| cfg.adaptation.as_ref());
    let state_dir = matching_cfg_adaptation.and_then(|a| a.state_dir.as_deref());
    let adaptation_dir = resolve_adaptation_dir(None, state_dir).ok()?;
    load_effective_adaptation(mounts, matching_cfg_adaptation, &adaptation_dir)
}

/// Resolve the on-disk JSON state file path for local vault adaptation.
#[must_use]
pub fn resolve_runtime_adaptation_state_path(
    mounts: &[VaultMount],
    persisted_cfg: Option<&AgentConfig>,
) -> Option<PathBuf> {
    let target_fp = vault_adaptation_fingerprint(mounts);
    let matching_cfg_adaptation = persisted_cfg
        .filter(|cfg| config_matches_vault_mounts(cfg, &target_fp))
        .and_then(|cfg| cfg.adaptation.as_ref());
    let state_dir = matching_cfg_adaptation.and_then(|a| a.state_dir.as_deref());
    let adaptation_dir = resolve_adaptation_dir(None, state_dir).ok()?;
    AdaptationStore::new(adaptation_dir).state_path(&target_fp).ok()
}

/// Compute the BLAKE3 hash of the per-vault adaptation JSON state file, if present.
#[must_use]
pub fn read_runtime_adaptation_file_hash(
    mounts: &[VaultMount],
    persisted_cfg: Option<&AgentConfig>,
) -> Option<[u8; 32]> {
    let path = resolve_runtime_adaptation_state_path(mounts, persisted_cfg)?;
    read_config_file_hash(&path).ok().flatten()
}

/// Stateful tracker deduplicating repeated config/adaptation hot-reload warnings and hashes.
#[derive(Debug, Default)]
pub struct ConfigHotReloadState {
    pub last_seen_config_hash: Option<[u8; 32]>,
    pub last_seen_adaptation_hash: Option<[u8; 32]>,
    pub last_config_reload_error: Option<String>,
    pub last_warned_mounts: Option<ConfigMountsReloadStatus>,
}

impl ConfigHotReloadState {
    /// Initialize hot-reload tracking from current on-disk `config.json` and adaptation files.
    #[must_use]
    pub fn from_disk(config_path: &Path, active_mounts: &[VaultMount], persisted_cfg: Option<&AgentConfig>) -> Self {
        Self {
            last_seen_config_hash: read_config_file_hash(config_path).ok().flatten(),
            last_seen_adaptation_hash: read_runtime_adaptation_file_hash(active_mounts, persisted_cfg),
            last_config_reload_error: None,
            last_warned_mounts: None,
        }
    }
}

/// Structured summary emitted by [`sync_config_and_adaptation_hot_reload`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfigHotReloadSyncOutcome {
    pub config_changed: bool,
    pub relay_changed: bool,
    pub adaptation_reloaded: bool,
    pub mounts_changed: bool,
    pub llm_metadata: Option<AgentLlmRelayMetadata>,
    pub error: Option<String>,
}

impl ConfigHotReloadSyncOutcome {
    /// Returns `true` when any observable runtime state or warning changed.
    #[must_use]
    pub fn has_observable_change(&self) -> bool {
        self.relay_changed || self.adaptation_reloaded || self.mounts_changed || self.error.is_some()
    }
}

/// Evaluate and apply `config.json` (LLM relay) and per-vault adaptation hot-reload onto
/// `index` and an optional live `tunnel`.
pub async fn sync_config_and_adaptation_hot_reload(
    config_path: &Path,
    active_mounts: &[VaultMount],
    tunnel: Option<&TunnelClient>,
    index: &SharedVaultIndex,
    state: &mut ConfigHotReloadState,
) -> ConfigHotReloadSyncOutcome {
    let cfg_path = config_path.to_path_buf();
    let prev_hash = state.last_seen_config_hash;
    let current_relay = tunnel.and_then(TunnelClient::current_llm_relay);
    let active_mounts_owned = active_mounts.to_vec();
    let outcome = tokio::task::spawn_blocking(move || {
        evaluate_config_llm_reload(
            &cfg_path,
            prev_hash,
            current_relay.as_deref(),
            Some(&active_mounts_owned),
        )
    })
    .await;

    let mut summary = ConfigHotReloadSyncOutcome::default();

    let (config_valid_for_adaptation, config_changed) = match outcome {
        Ok(eval) => {
            let changed = eval.next_hash != state.last_seen_config_hash;
            summary.config_changed = changed;
            let valid = !matches!(eval.llm_outcome, ConfigLlmReloadOutcome::Error(_));
            match eval.mounts_status {
                ConfigMountsReloadStatus::Changed(new_mounts) => {
                    let status = ConfigMountsReloadStatus::Changed(new_mounts);
                    if state.last_warned_mounts.as_ref() != Some(&status) {
                        if let ConfigMountsReloadStatus::Changed(ref mounts_ref) = status {
                            warn!(
                                config = %config_path.display(),
                                active_mounts = %format_mounts_summary(active_mounts),
                                configured_mounts = %format_mounts_summary(mounts_ref),
                                "vault mounts changed in config.json; restart `kb-rag-agent` (or background service) to apply mount changes"
                            );
                        }
                        state.last_warned_mounts = Some(status);
                        summary.mounts_changed = true;
                    }
                }
                ConfigMountsReloadStatus::Invalid(msg) => {
                    let status = ConfigMountsReloadStatus::Invalid(msg);
                    if state.last_warned_mounts.as_ref() != Some(&status) {
                        if let ConfigMountsReloadStatus::Invalid(ref err_msg) = status {
                            warn!(
                                config = %config_path.display(),
                                error = %err_msg,
                                "invalid vault mounts detected in config.json; fix mounts before restarting `kb-rag-agent`"
                            );
                        }
                        state.last_warned_mounts = Some(status);
                    }
                }
                ConfigMountsReloadStatus::Unchanged => {
                    if changed {
                        state.last_warned_mounts = None;
                    }
                }
            }

            match eval.llm_outcome {
                ConfigLlmReloadOutcome::Unchanged => {
                    if changed {
                        state.last_seen_config_hash = eval.next_hash;
                        state.last_config_reload_error = None;
                    }
                }
                ConfigLlmReloadOutcome::Updated(new_relay) => {
                    state.last_seen_config_hash = eval.next_hash;
                    state.last_config_reload_error = None;
                    let meta = new_relay.metadata();
                    if let Some(t) = tunnel {
                        t.set_llm_relay(Some(new_relay));
                    }
                    info!(
                        config = %config_path.display(),
                        llm_provider = meta.provider_label.as_deref().unwrap_or("none"),
                        llm_model = meta.model.as_deref().unwrap_or("none"),
                        llm_reasoning_effort = meta.reasoning_effort.as_deref().unwrap_or("none"),
                        "hot-reloaded local Agent LLM Relay configuration onto live tunnel"
                    );
                    summary.relay_changed = true;
                    summary.llm_metadata = Some(meta);
                }
                ConfigLlmReloadOutcome::Cleared => {
                    state.last_seen_config_hash = eval.next_hash;
                    state.last_config_reload_error = None;
                    if let Some(t) = tunnel {
                        t.set_llm_relay(None);
                    }
                    info!(
                        config = %config_path.display(),
                        "cleared local Agent LLM Relay configuration on live tunnel"
                    );
                    summary.relay_changed = true;
                    summary.llm_metadata = Some(AgentLlmRelayMetadata::default());
                }
                ConfigLlmReloadOutcome::Error(msg) => {
                    state.last_seen_config_hash = eval.next_hash;
                    let sanitized = sanitize_relay_error(&msg, "", None);
                    if state.last_config_reload_error.as_deref() != Some(sanitized.as_str()) {
                        warn!(
                            config = %config_path.display(),
                            error = %sanitized,
                            "ignoring invalid config.json while hot-reloading LLM configuration; keeping current relay"
                        );
                        state.last_config_reload_error = Some(sanitized.clone());
                        summary.error = Some(sanitized);
                    }
                }
            }
            (valid, changed)
        }
        Err(err) => {
            error!(error = %err, "config hot-reload task panicked");
            (false, false)
        }
    };

    if config_valid_for_adaptation {
        let cfg_path_adapt = config_path.to_path_buf();
        let mounts_adapt = active_mounts.to_vec();
        let prev_adapt_hash = state.last_seen_adaptation_hash;
        if let Ok(Some((next_adapt_hash, next_adaptation))) = tokio::task::spawn_blocking(move || {
            let cfg_opt = if cfg_path_adapt.exists() {
                match load_config(&cfg_path_adapt) {
                    Ok(c) => Some(c),
                    Err(_) => return None,
                }
            } else {
                None
            };
            let next_hash = read_runtime_adaptation_file_hash(&mounts_adapt, cfg_opt.as_ref());
            if config_changed || next_hash != prev_adapt_hash {
                let adapt_state = load_runtime_adaptation(&mounts_adapt, cfg_opt.as_ref());
                Some((next_hash, adapt_state))
            } else {
                None
            }
        })
        .await
        {
            state.last_seen_adaptation_hash = next_adapt_hash;
            index.set_adaptation(next_adaptation);
            summary.adaptation_reloaded = true;
        }
    }

    summary
}

// ---------------------------------------------------------------------------
// Per-Token Advisory Tunnel Lockfile
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TunnelLockMetadata {
    pid: u32,
    started_at_unix: i64,
    version: String,
}

fn tunnel_lock_hash_prefix(token: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"kb-rag-agent:tunnel-lock:v1:");
    hasher.update(token.as_bytes());
    let hex = hasher.finalize().to_hex();
    hex[..16].to_owned()
}

/// Deterministic, non-secret lockfile name (`tunnel-<16-hex-blake3-prefix>.lock`) derived from the
/// tunnel bearer token using a domain-separated BLAKE3 hash. The raw token is never exposed.
#[must_use]
pub fn tunnel_lock_filename(token: &str) -> String {
    format!("tunnel-{}.lock", tunnel_lock_hash_prefix(token))
}

/// Deterministic, non-secret companion metadata filename (`tunnel-<16-hex-blake3-prefix>.meta`)
/// storing unlocked owner diagnostics (`pid`, start timestamp, version) so conflict inspection
/// works on Windows, where [`File::try_lock`] acquires a mandatory whole-file lock.
#[must_use]
pub fn tunnel_lock_metadata_filename(token: &str) -> String {
    format!("tunnel-{}.meta", tunnel_lock_hash_prefix(token))
}

/// Full lockfile path under `locks_dir` (`<locks_dir>/tunnel-<blake3_prefix>.lock`).
#[must_use]
pub fn tunnel_lock_path(locks_dir: &Path, token: &str) -> PathBuf {
    locks_dir.join(tunnel_lock_filename(token))
}

/// Full companion metadata path under `locks_dir` (`<locks_dir>/tunnel-<blake3_prefix>.meta`).
#[must_use]
pub fn tunnel_lock_metadata_path(locks_dir: &Path, token: &str) -> PathBuf {
    locks_dir.join(tunnel_lock_metadata_filename(token))
}

/// Typed conflict returned when another process (e.g. an installed CLI background service or
/// another Desktop instance) already holds the advisory tunnel lock for the same token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelLockConflict {
    pub owner_pid: Option<u32>,
    pub cli_service_running: bool,
    pub lock_path: PathBuf,
}

impl fmt::Display for TunnelLockConflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.owner_pid, self.cli_service_running) {
            (Some(pid), true) => write!(
                f,
                "another kb-rag-agent tunnel process (pid {pid}) is already running for this token (CLI background service appears active; lockfile: {})",
                self.lock_path.display()
            ),
            (Some(pid), false) => write!(
                f,
                "another kb-rag-agent tunnel process (pid {pid}) is already running for this token (lockfile: {})",
                self.lock_path.display()
            ),
            (None, true) => write!(
                f,
                "another kb-rag-agent tunnel process is already running for this token (CLI background service appears active; lockfile: {})",
                self.lock_path.display()
            ),
            (None, false) => write!(
                f,
                "another kb-rag-agent tunnel process is already running for this token (lockfile: {})",
                self.lock_path.display()
            ),
        }
    }
}

impl std::error::Error for TunnelLockConflict {}

/// Errors produced when acquiring a per-token advisory tunnel lockfile.
#[derive(Debug)]
pub enum TunnelLockError {
    Conflict(TunnelLockConflict),
    Io { path: PathBuf, source: io::Error },
}

impl fmt::Display for TunnelLockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Conflict(conflict) => fmt::Display::fmt(conflict, f),
            Self::Io { path, source } => write!(f, "failed to acquire tunnel lockfile '{}': {source}", path.display()),
        }
    }
}

impl std::error::Error for TunnelLockError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Conflict(conflict) => Some(conflict),
            Self::Io { source, .. } => Some(source),
        }
    }
}

/// Exclusive OS-level file lock guard (`std::fs::File::try_lock`) protecting a single live tunnel
/// token against concurrent CLI service + Desktop collisions.
///
/// The `.lock` file holds the exclusive OS lock (advisory on Unix, mandatory whole-file lock on
/// Windows) and is intentionally NOT unlinked on drop so concurrent openers never race across
/// distinct inodes. Non-secret owner diagnostics ([`TunnelLockMetadata`]) are written to an
/// unlocked companion `.meta` file (`0600` on Unix) while holding the lock so contending callers
/// can inspect `owner_pid` on both Windows and Unix without hitting Windows `ERROR_LOCK_VIOLATION`.
/// The OS kernel releases the lock immediately on process exit or crash (providing automatic,
/// race-free stale-lock recovery).
#[derive(Debug)]
pub struct TunnelLockGuard {
    file: File,
    path: PathBuf,
    metadata_path: PathBuf,
}

impl TunnelLockGuard {
    /// Acquire the per-token tunnel lock inside the default `<cache>/locks` directory.
    pub fn acquire_default(token: &str, config_path: Option<&Path>) -> Result<Self> {
        let locks_dir = resolve_locks_cache_dir()?;
        Self::acquire(token, &locks_dir, config_path).map_err(anyhow::Error::new)
    }

    /// Acquire the per-token tunnel lock inside `locks_dir`, probing host CLI service status on
    /// contention.
    pub fn acquire(
        token: &str,
        locks_dir: &Path,
        config_path: Option<&Path>,
    ) -> std::result::Result<Self, TunnelLockError> {
        Self::acquire_with_service_probe(token, locks_dir, || is_cli_service_running(config_path))
    }

    /// Acquire the per-token tunnel lock inside `locks_dir` with an injectable CLI-service probe
    /// (for deterministic unit testing without invoking `launchctl`/`systemctl`/`powershell.exe`).
    pub fn acquire_with_service_probe<F>(
        token: &str,
        locks_dir: &Path,
        cli_service_probe: F,
    ) -> std::result::Result<Self, TunnelLockError>
    where
        F: FnOnce() -> bool,
    {
        ensure_private_locks_dir(locks_dir).map_err(|source| TunnelLockError::Io {
            path: locks_dir.to_path_buf(),
            source,
        })?;

        let path = tunnel_lock_path(locks_dir, token);
        let metadata_path = tunnel_lock_metadata_path(locks_dir, token);
        let mut file = open_lockfile_no_truncate(&path).map_err(|source| TunnelLockError::Io {
            path: path.clone(),
            source,
        })?;

        match file.try_lock() {
            Ok(()) => {
                // We now exclusively hold the OS lock (including automatic recovery from any stale
                // lockfile left behind by a previously crashed process). Clear any legacy bytes in
                // the `.lock` file and publish fresh non-secret metadata to the unlocked companion
                // `.meta` file so Windows readers never hit ERROR_LOCK_VIOLATION.
                let _ = file.set_len(0);
                let meta = TunnelLockMetadata {
                    pid: std::process::id(),
                    started_at_unix: jiff::Timestamp::now().as_second(),
                    version: AGENT_VERSION.to_owned(),
                };
                let _ = write_lock_metadata(&metadata_path, &meta);
                Ok(Self {
                    file,
                    path,
                    metadata_path,
                })
            }
            Err(TryLockError::WouldBlock) => {
                let owner_pid =
                    read_lock_metadata_owner_pid(&metadata_path).or_else(|| read_lockfile_owner_pid(&mut file));
                let cli_service_running = cli_service_probe();
                Err(TunnelLockError::Conflict(TunnelLockConflict {
                    owner_pid,
                    cli_service_running,
                    lock_path: path,
                }))
            }
            Err(TryLockError::Error(source)) => Err(TunnelLockError::Io { path, source }),
        }
    }

    /// Path of the acquired OS lockfile (`tunnel-<hash>.lock`).
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Path of the unlocked companion metadata file (`tunnel-<hash>.meta`).
    #[must_use]
    pub fn metadata_path(&self) -> &Path {
        &self.metadata_path
    }
}

impl Drop for TunnelLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

fn ensure_private_locks_dir(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn open_lockfile_no_truncate(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(file)
}

fn write_lock_metadata(meta_path: &Path, meta: &TunnelLockMetadata) -> io::Result<()> {
    let mut encoded = serde_json::to_vec(meta).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    encoded.push(b'\n');

    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        meta_path.file_name().and_then(|n| n.to_str()).unwrap_or("tunnel.meta"),
        std::process::id(),
        jiff::Timestamp::now().as_nanosecond()
    );
    let tmp_path = meta_path.with_file_name(tmp_name);

    let write_tmp_res = (|| -> io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        }
        file.write_all(&encoded)?;
        file.flush()?;
        Ok(())
    })();

    if write_tmp_res.is_ok() {
        if fs::rename(&tmp_path, meta_path).is_ok() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(meta_path, fs::Permissions::from_mode(0o600));
            }
            return Ok(());
        }
        let _ = fs::remove_file(&tmp_path);
    } else {
        let _ = fs::remove_file(&tmp_path);
    }

    // Fallback when rename contends with a concurrent Windows reader: overwrite in place.
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(meta_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(meta_path, fs::Permissions::from_mode(0o600));
    }
    file.write_all(&encoded)?;
    file.flush()?;
    Ok(())
}

fn parse_lock_metadata_owner_pid(buf: &[u8]) -> Option<u32> {
    let text = String::from_utf8_lossy(buf);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(meta) = serde_json::from_str::<TunnelLockMetadata>(trimmed) {
        return Some(meta.pid);
    }
    trimmed.parse::<u32>().ok()
}

fn read_lock_metadata_owner_pid(meta_path: &Path) -> Option<u32> {
    let file = File::open(meta_path).ok()?;
    let mut buf = Vec::new();
    let mut limited = file.take(MAX_LOCKFILE_READ_BYTES as u64);
    if limited.read_to_end(&mut buf).is_err() {
        return None;
    }
    parse_lock_metadata_owner_pid(&buf)
}

fn read_lockfile_owner_pid(file: &mut File) -> Option<u32> {
    let _ = file.seek(SeekFrom::Start(0));
    let mut buf = Vec::new();
    let mut limited = file.take(MAX_LOCKFILE_READ_BYTES as u64);
    if limited.read_to_end(&mut buf).is_err() {
        return None;
    }
    parse_lock_metadata_owner_pid(&buf)
}

// ---------------------------------------------------------------------------
// ManagedVaultRuntime & Structured Lifecycle Events
// ---------------------------------------------------------------------------

/// Strictly non-secret lifecycle events emitted by [`ManagedVaultRuntime`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeEvent {
    VaultReloaded {
        vault_revision: i64,
        file_count: u64,
        staged_note_count: u64,
        via_polling: bool,
    },
    MountUnavailable {
        reason: String,
    },
    EmbeddingSynced {
        notes_applied: usize,
        freshly_embedded: usize,
        cache_hits: usize,
        cache_pruned: usize,
        total_chunks: usize,
        dims: usize,
    },
    EmbeddingError {
        message: String,
    },
    ConfigReloaded {
        relay_changed: bool,
        adaptation_reloaded: bool,
        llm_metadata: Option<AgentLlmRelayMetadata>,
        mounts_changed: bool,
        error: Option<String>,
    },
    TunnelStatusChanged {
        state: TunnelConnectionState,
    },
}

/// Optional outbound live tunnel configuration attached to [`ManagedVaultRuntime`].
pub struct ManagedTunnelConfig {
    pub server_url: String,
    pub token: String,
    pub llm_relay: Option<Arc<AgentLlmRelay>>,
    pub inflight_tracker: Option<Arc<InflightRpcTracker>>,
    pub update_trigger_tx: Option<mpsc::Sender<UpdateTriggerRequest>>,
    /// Optional lock directory override (defaults to `<cache>/locks`).
    pub locks_dir: Option<PathBuf>,
    /// Acquire the per-token advisory lockfile before opening the tunnel (default `true`).
    pub acquire_lock: bool,
}

impl ManagedTunnelConfig {
    #[must_use]
    pub fn new(server_url: impl Into<String>, token: impl Into<String>) -> Self {
        Self {
            server_url: server_url.into(),
            token: token.into(),
            llm_relay: None,
            inflight_tracker: None,
            update_trigger_tx: None,
            locks_dir: None,
            acquire_lock: true,
        }
    }
}

impl fmt::Debug for ManagedTunnelConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagedTunnelConfig")
            .field("server_url", &self.server_url)
            .field("token", &"[REDACTED]")
            .field("has_llm_relay", &self.llm_relay.is_some())
            .field("locks_dir", &self.locks_dir)
            .field("acquire_lock", &self.acquire_lock)
            .finish()
    }
}

/// Configuration for [`ManagedVaultRuntime::start`].
pub struct ManagedVaultRuntimeConfig {
    pub mounts: Vec<VaultMount>,
    pub ingest_mode: IngestMode,
    pub ingest_cache_dir: Option<PathBuf>,
    pub exclude_globs: Vec<String>,
    pub embeddings: Option<AgentEmbeddingsConfig>,
    pub embeddings_runtime_override: Option<EmbeddingRuntime>,
    pub as_of_no_mtime_fallback: bool,
    pub persisted_config: Option<AgentConfig>,
    pub config_path: Option<PathBuf>,
    pub watcher_debounce: Duration,
    pub recovery_poll_interval: Duration,
    pub config_poll_interval: Duration,
    pub event_channel_capacity: usize,
    pub tunnel: Option<ManagedTunnelConfig>,
}

impl ManagedVaultRuntimeConfig {
    #[must_use]
    pub fn new(mounts: Vec<VaultMount>) -> Self {
        Self {
            mounts,
            ingest_mode: IngestMode::default(),
            ingest_cache_dir: default_ingest_cache_dir().ok(),
            exclude_globs: Vec::new(),
            embeddings: None,
            embeddings_runtime_override: None,
            as_of_no_mtime_fallback: false,
            persisted_config: None,
            config_path: None,
            watcher_debounce: DEFAULT_VAULT_WATCHER_DEBOUNCE,
            recovery_poll_interval: DEFAULT_RECOVERY_POLL_INTERVAL,
            config_poll_interval: DEFAULT_CONFIG_RELOAD_POLL_INTERVAL,
            event_channel_capacity: DEFAULT_RUNTIME_EVENT_CAPACITY,
            tunnel: None,
        }
    }
}

/// Options for attaching [`ManagedVaultRuntime`] to a pre-built [`SharedVaultIndex`].
pub struct ManagedVaultRuntimeOptions {
    pub persisted_config: Option<AgentConfig>,
    pub config_path: Option<PathBuf>,
    pub watcher_debounce: Duration,
    pub recovery_poll_interval: Duration,
    pub config_poll_interval: Duration,
    pub event_channel_capacity: usize,
    pub tunnel: Option<ManagedTunnelConfig>,
}

impl Default for ManagedVaultRuntimeOptions {
    fn default() -> Self {
        Self {
            persisted_config: None,
            config_path: None,
            watcher_debounce: DEFAULT_VAULT_WATCHER_DEBOUNCE,
            recovery_poll_interval: DEFAULT_RECOVERY_POLL_INTERVAL,
            config_poll_interval: DEFAULT_CONFIG_RELOAD_POLL_INTERVAL,
            event_channel_capacity: DEFAULT_RUNTIME_EVENT_CAPACITY,
            tunnel: None,
        }
    }
}

/// In-process vault runtime coordinating [`SharedVaultIndex`], recursive filesystem watching,
/// background embedding sync, optional `config.json`/adaptation hot-reload, and an optional
/// lockfile-guarded [`TunnelClient`] with graceful `watch::Sender<bool>` shutdown.
pub struct ManagedVaultRuntime {
    index: SharedVaultIndex,
    active_mounts: Vec<VaultMount>,
    tunnel: Option<TunnelClient>,
    tunnel_lock: Option<TunnelLockGuard>,
    watcher_active: Arc<AtomicBool>,
    events_tx: broadcast::Sender<RuntimeEvent>,
    shutdown_tx: watch::Sender<bool>,
    watcher_task: Option<tokio::task::JoinHandle<()>>,
    config_task: Option<tokio::task::JoinHandle<()>>,
    embed_task: Option<tokio::task::JoinHandle<()>>,
    tunnel_task: Option<tokio::task::JoinHandle<()>>,
    tunnel_status_task: Option<tokio::task::JoinHandle<()>>,
}

impl ManagedVaultRuntime {
    /// Validate mounts, build optional embeddings & local adaptation, load [`SharedVaultIndex`],
    /// and launch all managed background loops.
    pub fn start(config: ManagedVaultRuntimeConfig) -> Result<Self> {
        let active_mounts = canonicalize_and_validate_mounts(&config.mounts)?;
        let mounts_summary = format_mounts_summary(&active_mounts);
        let embeddings_runtime = match config.embeddings_runtime_override {
            Some(rt) => Some(rt),
            None => build_embeddings_runtime(config.embeddings.as_ref())?,
        };
        let local_adaptation = load_runtime_adaptation(&active_mounts, config.persisted_config.as_ref());
        let index = SharedVaultIndex::load_mounts_with_options(
            &active_mounts,
            config.ingest_mode,
            config.ingest_cache_dir,
            config.exclude_globs,
        )
        .with_context(|| format!("failed to build local index for {mounts_summary}"))?
        .with_embeddings(embeddings_runtime)
        .with_as_of_no_mtime_fallback(config.as_of_no_mtime_fallback)
        .with_adaptation(local_adaptation);

        let options = ManagedVaultRuntimeOptions {
            persisted_config: config.persisted_config,
            config_path: config.config_path,
            watcher_debounce: config.watcher_debounce,
            recovery_poll_interval: config.recovery_poll_interval,
            config_poll_interval: config.config_poll_interval,
            event_channel_capacity: config.event_channel_capacity,
            tunnel: config.tunnel,
        };
        Self::from_index(index, active_mounts, options)
    }

    /// Launch managed watcher, embedding, config hot-reload, and optional tunnel loops around an
    /// already-loaded [`SharedVaultIndex`].
    pub fn from_index(
        index: SharedVaultIndex,
        active_mounts: Vec<VaultMount>,
        options: ManagedVaultRuntimeOptions,
    ) -> Result<Self> {
        let capacity = options.event_channel_capacity.max(1);
        let (events_tx, _) = broadcast::channel::<RuntimeEvent>(capacity);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        // Acquire the per-token advisory lockfile synchronously BEFORE spawning any background
        // tasks so lock conflicts fail fast with a typed `TunnelLockConflict` error.
        let (tunnel, tunnel_lock, tunnel_status_rx) = match options.tunnel {
            Some(tcfg) => {
                let lock_guard = if tcfg.acquire_lock {
                    let locks_dir = match tcfg.locks_dir {
                        Some(dir) => dir,
                        None => resolve_locks_cache_dir()?,
                    };
                    Some(TunnelLockGuard::acquire(
                        &tcfg.token,
                        &locks_dir,
                        options.config_path.as_deref(),
                    )?)
                } else {
                    None
                };

                let (status_tx, status_rx) = mpsc::unbounded_channel::<TunnelConnectionState>();
                let mut client = TunnelClient::new(tcfg.server_url, tcfg.token)?
                    .with_llm_relay(tcfg.llm_relay)
                    .with_update_trigger(tcfg.update_trigger_tx)
                    .with_status_sender(Some(status_tx));
                if let Some(tracker) = tcfg.inflight_tracker {
                    client = client.with_inflight_tracker(tracker);
                }
                (Some(client), lock_guard, Some(status_rx))
            }
            None => (None, None, None),
        };

        // 1. Vault filesystem watcher + mount recovery loop.
        let watch_paths = index.canonical_roots();
        let mounts_summary = format_mounts_summary(&active_mounts);
        let (fs_tx, mut fs_rx) = mpsc::channel::<()>(16);
        let watcher_debounce = options.watcher_debounce;
        let initial_watcher = match start_vault_watcher_with_debounce(&watch_paths, fs_tx.clone(), watcher_debounce) {
            Ok(w) => Some(w),
            Err(err) => {
                warn!(
                    error = %err,
                    mounts = %mounts_summary,
                    "filesystem watcher unavailable; falling back to periodic re-index polling"
                );
                None
            }
        };
        let watcher_active = Arc::new(AtomicBool::new(initial_watcher.is_some()));

        let watcher_task = tokio::spawn({
            let index = index.clone();
            let watcher_active = Arc::clone(&watcher_active);
            let events_tx = events_tx.clone();
            let mut shutdown_rx = shutdown_rx.clone();
            let recovery_interval_dur = options.recovery_poll_interval.max(Duration::from_millis(50));
            async move {
                let mut watcher = initial_watcher;
                let mut recovery_interval = tokio::time::interval(recovery_interval_dur);
                recovery_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                recovery_interval.tick().await;

                loop {
                    tokio::select! {
                        biased;
                        _ = wait_for_shutdown(&mut shutdown_rx) => break,
                        maybe_evt = fs_rx.recv() => {
                            if maybe_evt.is_none() {
                                watcher = None;
                                watcher_active.store(false, Ordering::Relaxed);
                                break;
                            }
                            while fs_rx.try_recv().is_ok() {}
                            let idx = index.clone();
                            match tokio::task::spawn_blocking(move || idx.reload()).await {
                                Ok(Ok(true)) => {
                                    let snap = index.heartbeat_snapshot();
                                    info!(
                                        revision = snap.vault_revision,
                                        file_count = snap.file_count,
                                        staged_note_count = snap.staged_note_count,
                                        "local vault index updated"
                                    );
                                    let _ = events_tx.send(RuntimeEvent::VaultReloaded {
                                        vault_revision: snap.vault_revision,
                                        file_count: snap.file_count,
                                        staged_note_count: snap.staged_note_count,
                                        via_polling: false,
                                    });
                                }
                                Ok(Ok(false)) => {}
                                Ok(Err(ScanError::MountUnavailable(reason))) => {
                                    watcher = None;
                                    watcher_active.store(false, Ordering::Relaxed);
                                    warn!(reason = %reason, "vault mount unavailable");
                                    let _ = events_tx.send(RuntimeEvent::MountUnavailable { reason });
                                }
                                Ok(Err(err)) => {
                                    error!(error = %err, "local vault re-index failed");
                                }
                                Err(err) => {
                                    error!(error = %err, "reindex task panicked");
                                }
                            }
                        }
                        _ = recovery_interval.tick() => {
                            if index.has_mount_error() || watcher.is_none() {
                                let was_mount_error = index.has_mount_error();
                                let idx = index.clone();
                                match tokio::task::spawn_blocking(move || idx.reload()).await {
                                    Ok(Ok(changed)) => {
                                        if was_mount_error {
                                            info!(mounts = %mounts_summary, "vault mount recovered; re-attaching filesystem watcher");
                                        } else if changed {
                                            let snap = index.heartbeat_snapshot();
                                            info!(
                                                revision = snap.vault_revision,
                                                file_count = snap.file_count,
                                                "local vault index updated via polling"
                                            );
                                        }
                                        if was_mount_error || changed {
                                            let snap = index.heartbeat_snapshot();
                                            let _ = events_tx.send(RuntimeEvent::VaultReloaded {
                                                vault_revision: snap.vault_revision,
                                                file_count: snap.file_count,
                                                staged_note_count: snap.staged_note_count,
                                                via_polling: true,
                                            });
                                        }
                                        match start_vault_watcher_with_debounce(&watch_paths, fs_tx.clone(), watcher_debounce) {
                                            Ok(new_watcher) => {
                                                watcher = Some(new_watcher);
                                                watcher_active.store(true, Ordering::Relaxed);
                                            }
                                            Err(err) => {
                                                watcher = None;
                                                watcher_active.store(false, Ordering::Relaxed);
                                                if was_mount_error {
                                                    warn!(error = %err, "failed to re-attach watcher after mount recovery; continuing with periodic polling");
                                                }
                                            }
                                        }
                                    }
                                    Ok(Err(ScanError::MountUnavailable(reason))) => {
                                        watcher = None;
                                        watcher_active.store(false, Ordering::Relaxed);
                                        warn!(reason = %reason, "vault mount still unavailable");
                                    }
                                    Ok(Err(err)) => {
                                        warn!(error = %err, "mount recovery reload failed");
                                    }
                                    Err(err) => {
                                        error!(error = %err, "mount recovery task panicked");
                                    }
                                }
                            }
                        }
                    }
                }
                drop(watcher);
                watcher_active.store(false, Ordering::Relaxed);
            }
        });

        // 2. Background embedding worker emitting structured sync/error events.
        let embed_events_tx = events_tx.clone();
        let embed_task =
            index.spawn_embedding_worker_with_observer(shutdown_rx.clone(), move |outcome| match outcome {
                Ok(report) => {
                    let _ = embed_events_tx.send(RuntimeEvent::EmbeddingSynced {
                        notes_applied: report.notes_applied,
                        freshly_embedded: report.freshly_embedded,
                        cache_hits: report.cache_hits,
                        cache_pruned: report.cache_pruned,
                        total_chunks: report.total_chunks,
                        dims: report.dims,
                    });
                }
                Err(err) => {
                    let sanitized = sanitize_relay_error(&err.to_string(), "", None);
                    let _ = embed_events_tx.send(RuntimeEvent::EmbeddingError { message: sanitized });
                }
            });

        // 3. Optional config.json + adaptation hot-reload watcher/poller.
        let config_task = options.config_path.map(|cfg_path| {
            let active_mounts_clone = active_mounts.clone();
            let persisted_cfg = options.persisted_config;
            let tunnel_clone = tunnel.clone();
            let index_clone = index.clone();
            let events_tx = events_tx.clone();
            let mut shutdown_rx = shutdown_rx.clone();
            let poll_dur = options.config_poll_interval.max(Duration::from_millis(50));

            let (cfg_tx, mut cfg_rx) = mpsc::channel::<()>(8);
            let initial_cfg_watcher = match start_config_watcher(&cfg_path, cfg_tx.clone()) {
                Ok(w) => Some(w),
                Err(err) => {
                    warn!(
                        error = %err,
                        config = %cfg_path.display(),
                        "config watcher unavailable; falling back to periodic config polling for hot-reload"
                    );
                    None
                }
            };
            let initial_state =
                ConfigHotReloadState::from_disk(&cfg_path, &active_mounts_clone, persisted_cfg.as_ref());

            tokio::spawn(async move {
                let mut cfg_watcher = initial_cfg_watcher;
                let mut hot_reload_state = initial_state;
                let mut cfg_poll_interval = tokio::time::interval(poll_dur);
                cfg_poll_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                cfg_poll_interval.tick().await;

                loop {
                    tokio::select! {
                        biased;
                        _ = wait_for_shutdown(&mut shutdown_rx) => break,
                        Some(()) = cfg_rx.recv() => {
                            while cfg_rx.try_recv().is_ok() {}
                            let summary = sync_config_and_adaptation_hot_reload(
                                &cfg_path,
                                &active_mounts_clone,
                                tunnel_clone.as_ref(),
                                &index_clone,
                                &mut hot_reload_state,
                            )
                            .await;
                            if summary.has_observable_change() {
                                let _ = events_tx.send(RuntimeEvent::ConfigReloaded {
                                    relay_changed: summary.relay_changed,
                                    adaptation_reloaded: summary.adaptation_reloaded,
                                    llm_metadata: summary.llm_metadata,
                                    mounts_changed: summary.mounts_changed,
                                    error: summary.error,
                                });
                            }
                        }
                        _ = cfg_poll_interval.tick() => {
                            if cfg_watcher.is_none()
                                && cfg_path.parent().is_some_and(Path::exists)
                                && let Ok(new_watcher) = start_config_watcher(&cfg_path, cfg_tx.clone())
                            {
                                cfg_watcher = Some(new_watcher);
                            }
                            let summary = sync_config_and_adaptation_hot_reload(
                                &cfg_path,
                                &active_mounts_clone,
                                tunnel_clone.as_ref(),
                                &index_clone,
                                &mut hot_reload_state,
                            )
                            .await;
                            if summary.has_observable_change() {
                                let _ = events_tx.send(RuntimeEvent::ConfigReloaded {
                                    relay_changed: summary.relay_changed,
                                    adaptation_reloaded: summary.adaptation_reloaded,
                                    llm_metadata: summary.llm_metadata,
                                    mounts_changed: summary.mounts_changed,
                                    error: summary.error,
                                });
                            }
                        }
                    }
                }
                drop(cfg_watcher);
            })
        });

        // 4. Optional outbound tunnel loop + status event forwarder.
        let tunnel_status_task = tunnel_status_rx.map(|mut status_rx| {
            let events_tx = events_tx.clone();
            tokio::spawn(async move {
                while let Some(state) = status_rx.recv().await {
                    let _ = events_tx.send(RuntimeEvent::TunnelStatusChanged { state });
                }
            })
        });

        let tunnel_task = tunnel.clone().map(|t| {
            let index = index.clone();
            let shutdown_rx = shutdown_rx.clone();
            tokio::spawn(async move {
                t.run_forever(&index, shutdown_rx).await;
            })
        });

        Ok(Self {
            index,
            active_mounts,
            tunnel,
            tunnel_lock,
            watcher_active,
            events_tx,
            shutdown_tx,
            watcher_task: Some(watcher_task),
            config_task,
            embed_task: Some(embed_task),
            tunnel_task,
            tunnel_status_task,
        })
    }

    /// Borrow the live [`SharedVaultIndex`].
    #[must_use]
    pub fn index(&self) -> &SharedVaultIndex {
        &self.index
    }

    /// Canonicalized active vault mounts managed by this runtime.
    #[must_use]
    pub fn active_mounts(&self) -> &[VaultMount] {
        &self.active_mounts
    }

    /// Borrow the active [`TunnelClient`], if tunnel mode is enabled.
    #[must_use]
    pub fn tunnel(&self) -> Option<&TunnelClient> {
        self.tunnel.as_ref()
    }

    /// Path of the held advisory tunnel lockfile, if lock acquisition is enabled.
    #[must_use]
    pub fn tunnel_lock_path(&self) -> Option<&Path> {
        self.tunnel_lock.as_ref().map(TunnelLockGuard::path)
    }

    /// Live indicator reflecting whether the recursive filesystem watcher is currently attached.
    #[must_use]
    pub fn watcher_active(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.watcher_active)
    }

    /// Subscribe to structured [`RuntimeEvent`] notifications.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<RuntimeEvent> {
        self.events_tx.subscribe()
    }

    /// Clone the `watch::Sender<bool>` used to trigger graceful shutdown across all tasks.
    #[must_use]
    pub fn shutdown_sender(&self) -> watch::Sender<bool> {
        self.shutdown_tx.clone()
    }

    /// Signal graceful shutdown without awaiting task completion.
    pub fn trigger_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Gracefully stop watchers, config hot-reload, tunnel, and embedding workers, releasing the
    /// per-token advisory tunnel lockfile only after the tunnel task has exited.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);

        if let Some(mut handle) = self.config_task.take()
            && tokio::time::timeout(Duration::from_secs(2), &mut handle).await.is_err()
        {
            handle.abort();
        }
        if let Some(mut handle) = self.watcher_task.take()
            && tokio::time::timeout(Duration::from_secs(2), &mut handle).await.is_err()
        {
            handle.abort();
        }
        if let Some(mut handle) = self.tunnel_task.take()
            && tokio::time::timeout(Duration::from_secs(5), &mut handle).await.is_err()
        {
            handle.abort();
        }
        // Drop the TunnelClient before awaiting tunnel_status_task so the status sender closes.
        self.tunnel = None;
        if let Some(mut handle) = self.tunnel_status_task.take()
            && tokio::time::timeout(Duration::from_secs(1), &mut handle).await.is_err()
        {
            handle.abort();
        }
        if let Some(mut handle) = self.embed_task.take()
            && tokio::time::timeout(Duration::from_secs(2), &mut handle).await.is_err()
        {
            handle.abort();
        }
        // Release the advisory tunnel lock AFTER the tunnel task has terminated so no successor
        // process can race with a closing SSE stream.
        drop(self.tunnel_lock.take());
    }
}

impl Drop for ManagedVaultRuntime {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::config::save_config;
    use crate::embeddings::BoxFuture;

    fn make_temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "kb_rag_agent_runtime_{label}_{}_{}",
            std::process::id(),
            jiff::Timestamp::now().as_nanosecond()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn tunnel_lock_filename_hashes_token_without_leaking_secret() {
        let secret_token = "kbr_live_super_secret_token_9876543210";
        let name_a = tunnel_lock_filename(secret_token);
        let name_b = tunnel_lock_filename(secret_token);
        let name_other = tunnel_lock_filename("kbr_live_different_token_1111111111");
        let meta_a = tunnel_lock_metadata_filename(secret_token);

        assert_eq!(name_a, name_b);
        assert_ne!(name_a, name_other);
        assert!(name_a.starts_with("tunnel-"));
        assert!(name_a.ends_with(".lock"));
        assert_eq!(name_a.len(), "tunnel-".len() + 16 + ".lock".len());
        assert!(!name_a.contains("super_secret"));
        assert!(!name_a.contains("kbr_live_"));

        assert!(meta_a.starts_with("tunnel-"));
        assert!(meta_a.ends_with(".meta"));
        assert_eq!(
            meta_a.strip_suffix(".meta"),
            name_a.strip_suffix(".lock"),
            "companion metadata file must share the exact lock hash prefix"
        );
        assert!(!meta_a.contains("super_secret"));
        assert!(!meta_a.contains("kbr_live_"));
    }

    #[test]
    fn tunnel_lock_prevents_contention_reports_conflict_and_releases_on_drop() {
        let dir = make_temp_dir("lock_contention");
        let locks_dir = dir.join("locks");
        let token = "kbr_live_contention_test_token_abc123";

        let guard = TunnelLockGuard::acquire_with_service_probe(token, &locks_dir, || false)
            .expect("first lock acquisition succeeds");
        assert!(guard.path().starts_with(&locks_dir));
        assert!(guard.path().is_file());
        assert_eq!(guard.metadata_path(), tunnel_lock_metadata_path(&locks_dir, token));
        assert!(guard.metadata_path().is_file());

        // Verify zero secret leakage inside the unlocked companion metadata file (readable from
        // another handle on both Windows and Unix while the `.lock` file is exclusively held).
        let contents = fs::read_to_string(guard.metadata_path()).expect("read lock metadata file");
        assert!(contents.contains(&std::process::id().to_string()));
        assert!(!contents.contains(token));
        assert!(!contents.contains("kbr_live_"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = fs::metadata(guard.path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(file_mode, 0o600, "lockfile must be 0600 on Unix");
            let meta_mode = fs::metadata(guard.metadata_path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(meta_mode, 0o600, "companion metadata file must be 0600 on Unix");
            let dir_mode = fs::metadata(&locks_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700, "locks directory must be 0700 on Unix");
        }

        // Second concurrent acquire with the same token must fail with typed TunnelLockConflict
        // carrying the active holder's PID even on Windows mandatory locks.
        let err = TunnelLockGuard::acquire_with_service_probe(token, &locks_dir, || true)
            .expect_err("second concurrent lock acquisition must fail");
        match err {
            TunnelLockError::Conflict(conflict) => {
                assert_eq!(conflict.owner_pid, Some(std::process::id()));
                assert!(conflict.cli_service_running);
                assert_eq!(conflict.lock_path, guard.path());
                let msg = conflict.to_string();
                assert!(!msg.contains(token), "conflict error must never leak raw token");
                assert!(msg.contains(&std::process::id().to_string()));
                assert!(msg.contains("CLI background service"));
            }
            other => panic!("expected TunnelLockError::Conflict, got {other:?}"),
        }

        // A different token acquires cleanly in parallel.
        let other_guard = TunnelLockGuard::acquire_with_service_probe("kbr_live_other_token_xyz", &locks_dir, || false)
            .expect("distinct token lock succeeds");
        assert_ne!(other_guard.path(), guard.path());
        assert_ne!(other_guard.metadata_path(), guard.metadata_path());

        // Dropping the first guard releases the OS lock cleanly.
        drop(guard);
        let reacquired = TunnelLockGuard::acquire_with_service_probe(token, &locks_dir, || false)
            .expect("re-acquiring after drop succeeds");
        assert_eq!(reacquired.path(), tunnel_lock_path(&locks_dir, token));

        drop(reacquired);
        drop(other_guard);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tunnel_lock_recovers_from_stale_lockfile_without_active_owner() {
        let dir = make_temp_dir("lock_stale");
        let locks_dir = dir.join("locks");
        fs::create_dir_all(&locks_dir).unwrap();
        let token = "kbr_live_stale_recovery_token_777";
        let path = tunnel_lock_path(&locks_dir, token);
        let meta_path = tunnel_lock_metadata_path(&locks_dir, token);

        // Simulate a crashed process leaving stale lock + PID metadata on disk without an OS lock.
        fs::write(&path, r#"{"pid":99999999,"started_at_unix":1,"version":"0.11.0"}"#).unwrap();
        fs::write(&meta_path, r#"{"pid":99999999,"started_at_unix":1,"version":"0.11.0"}"#).unwrap();

        let guard = TunnelLockGuard::acquire_with_service_probe(token, &locks_dir, || false)
            .expect("stale unlocked file must be recovered automatically");
        let updated = fs::read_to_string(guard.metadata_path()).expect("read overwritten metadata file");
        let parsed: TunnelLockMetadata = serde_json::from_str(updated.trim()).expect("parse updated metadata");
        assert_eq!(parsed.pid, std::process::id());
        assert_eq!(parsed.version, AGENT_VERSION);

        // Subsequent contention must report the recovered holder's PID rather than the stale PID.
        let err = TunnelLockGuard::acquire_with_service_probe(token, &locks_dir, || false)
            .expect_err("contending acquire must observe active recovered owner");
        match err {
            TunnelLockError::Conflict(conflict) => {
                assert_eq!(conflict.owner_pid, Some(std::process::id()));
            }
            other => panic!("expected TunnelLockError::Conflict, got {other:?}"),
        }

        drop(guard);
        let _ = fs::remove_dir_all(&dir);
    }

    struct MockEmbeddingProvider {
        fail_with: Option<String>,
    }

    impl EmbeddingProvider for MockEmbeddingProvider {
        fn model_id(&self) -> &str {
            "mock-embed-3d"
        }

        fn dims(&self) -> Option<usize> {
            Some(3)
        }

        fn embed_batch<'a>(&'a self, texts: &'a [String]) -> BoxFuture<'a, Result<Vec<Vec<f32>>>> {
            let count = texts.len();
            let fail = self.fail_with.clone();
            Box::pin(async move {
                if let Some(msg) = fail {
                    bail!("{msg}");
                }
                Ok(vec![vec![1.0, 0.0, 0.0]; count])
            })
        }
    }

    #[tokio::test]
    async fn managed_vault_runtime_emits_vault_reload_and_embedding_events_and_shuts_down() {
        let dir = make_temp_dir("managed_events");
        let vault = dir.join("vault");
        fs::create_dir_all(vault.join(".obsidian")).unwrap();
        fs::write(vault.join("hello.md"), "# Hello\nInitial body.\n").unwrap();

        let mut cfg = ManagedVaultRuntimeConfig::new(vec![VaultMount {
            name: "vault".to_owned(),
            path: vault.clone(),
        }]);
        cfg.watcher_debounce = Duration::from_millis(50);
        cfg.recovery_poll_interval = Duration::from_millis(200);
        cfg.embeddings_runtime_override = Some(EmbeddingRuntime::new(
            Arc::new(MockEmbeddingProvider { fail_with: None }),
            Some(dir.join("vectors")),
            Some(0.25),
        ));

        let runtime = ManagedVaultRuntime::start(cfg).expect("start managed runtime");
        let mut rx = runtime.subscribe();

        // Trigger a vault file mutation so both VaultReloaded and EmbeddingSynced fire.
        tokio::time::sleep(Duration::from_millis(120)).await;
        fs::write(vault.join("added.md"), "# Added\nFresh note for reload.\n").unwrap();

        let mut saw_reload = false;
        let mut saw_embed = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !(saw_reload && saw_embed) && tokio::time::Instant::now() < deadline {
            if let Ok(Ok(evt)) = tokio::time::timeout(Duration::from_millis(250), rx.recv()).await {
                match evt {
                    RuntimeEvent::VaultReloaded { file_count, .. } if file_count >= 2 => {
                        saw_reload = true;
                    }
                    RuntimeEvent::EmbeddingSynced { total_chunks, dims, .. } if total_chunks > 0 && dims == 3 => {
                        saw_embed = true;
                    }
                    _ => {}
                }
            }
        }
        assert!(saw_reload, "expected RuntimeEvent::VaultReloaded after adding note");
        assert!(saw_embed, "expected RuntimeEvent::EmbeddingSynced from mock provider");

        runtime.shutdown().await;

        // Also verify EmbeddingError redacts prefixed secrets.
        let mut err_cfg = ManagedVaultRuntimeConfig::new(vec![VaultMount {
            name: "vault".to_owned(),
            path: vault.clone(),
        }]);
        err_cfg.embeddings_runtime_override = Some(EmbeddingRuntime::new(
            Arc::new(MockEmbeddingProvider {
                fail_with: Some("upstream rejected Bearer sk-secret-embed-key-12345".to_owned()),
            }),
            Some(dir.join("vectors_err")),
            Some(0.25),
        ));
        let err_runtime = ManagedVaultRuntime::start(err_cfg).expect("start err runtime");
        let mut err_rx = err_runtime.subscribe();
        let mut saw_embed_err = false;
        let deadline2 = tokio::time::Instant::now() + Duration::from_secs(3);
        while !saw_embed_err && tokio::time::Instant::now() < deadline2 {
            if let Ok(Ok(RuntimeEvent::EmbeddingError { message })) =
                tokio::time::timeout(Duration::from_millis(250), err_rx.recv()).await
            {
                assert!(
                    !message.contains("sk-secret-embed-key-12345"),
                    "EmbeddingError must redact secrets: {message}"
                );
                saw_embed_err = true;
            }
        }
        assert!(saw_embed_err, "expected RuntimeEvent::EmbeddingError");
        err_runtime.shutdown().await;

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn managed_vault_runtime_enforces_tunnel_lock_and_emits_tunnel_and_config_events() {
        let dir = make_temp_dir("managed_tunnel_cfg");
        let vault = dir.join("vault");
        let locks_dir = dir.join("locks");
        let cfg_path = dir.join("config.json");
        fs::create_dir_all(vault.join(".obsidian")).unwrap();
        fs::write(vault.join("note.md"), "# Note\ncontent").unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock sse server");
        let addr = listener.local_addr().unwrap();
        let server_url = format!("http://{addr}");
        let token = "kbr_live_managed_runtime_token_xyz";

        let initial_cfg = AgentConfig {
            server: server_url.clone(),
            token: token.to_owned(),
            vault_path: vault.clone(),
            mounts: Vec::new(),
            previously_synced: false,
            auto_update: None,
            ingest_mode: None,
            as_of_no_mtime_fallback: None,
            llm: None,
            embeddings: None,
            adaptation: None,
        };
        save_config(&cfg_path, &initial_cfg).expect("save initial config");

        let (hold_tx, mut hold_rx) = watch::channel(false);
        let server_task = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 2048];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = stream.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n\r\nevent: connected\ndata: {\"protocol_version\":1}\n\n";
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.flush().await;
                let _ = hold_rx.changed().await;
            }
        });

        let mut rt_cfg = ManagedVaultRuntimeConfig::new(vec![VaultMount {
            name: "vault".to_owned(),
            path: vault.clone(),
        }]);
        rt_cfg.persisted_config = Some(initial_cfg.clone());
        rt_cfg.config_path = Some(cfg_path.clone());
        rt_cfg.config_poll_interval = Duration::from_millis(80);
        let mut tcfg = ManagedTunnelConfig::new(server_url.clone(), token);
        tcfg.locks_dir = Some(locks_dir.clone());
        rt_cfg.tunnel = Some(tcfg);

        let runtime = ManagedVaultRuntime::start(rt_cfg).expect("start runtime #1 with tunnel lock");
        let mut rx = runtime.subscribe();

        // A second runtime using the same token & locks_dir must fail fast with TunnelLockConflict.
        let mut rt_cfg2 = ManagedVaultRuntimeConfig::new(vec![VaultMount {
            name: "vault".to_owned(),
            path: vault.clone(),
        }]);
        let mut tcfg2 = ManagedTunnelConfig::new(server_url.clone(), token);
        tcfg2.locks_dir = Some(locks_dir.clone());
        rt_cfg2.tunnel = Some(tcfg2);
        let conflict_err = match ManagedVaultRuntime::start(rt_cfg2) {
            Ok(_) => panic!("duplicate tunnel runtime must fail"),
            Err(err) => err,
        };
        let lock_err = conflict_err
            .downcast_ref::<TunnelLockError>()
            .expect("error should downcast to TunnelLockError");
        match lock_err {
            TunnelLockError::Conflict(conflict) => {
                assert_eq!(conflict.owner_pid, Some(std::process::id()));
            }
            other => panic!("expected TunnelLockError::Conflict, got {other:?}"),
        }

        // Mutate config.json to add a local LLM relay so ConfigReloaded fires.
        let mut updated_cfg = initial_cfg;
        updated_cfg.llm = Some(AgentLlmConfig {
            provider: "ollama".to_owned(),
            base_url: "http://127.0.0.1:11434/v1".to_owned(),
            model: "qwen2.5:14b".to_owned(),
            reasoning_effort: None,
            api_key: String::new(),
            oauth: None,
        });
        save_config(&cfg_path, &updated_cfg).expect("save updated config");

        let mut saw_connected = false;
        let mut saw_config_reloaded = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !(saw_connected && saw_config_reloaded) && tokio::time::Instant::now() < deadline {
            if let Ok(Ok(evt)) = tokio::time::timeout(Duration::from_millis(250), rx.recv()).await {
                match evt {
                    RuntimeEvent::TunnelStatusChanged {
                        state: TunnelConnectionState::Connected,
                    } => {
                        saw_connected = true;
                    }
                    RuntimeEvent::ConfigReloaded {
                        relay_changed: true,
                        llm_metadata: Some(meta),
                        ..
                    } => {
                        assert!(meta.available);
                        assert_eq!(meta.model.as_deref(), Some("qwen2.5:14b"));
                        saw_config_reloaded = true;
                    }
                    _ => {}
                }
            }
        }
        assert!(saw_connected, "expected TunnelStatusChanged::Connected");
        assert!(saw_config_reloaded, "expected ConfigReloaded with relay_changed=true");

        let _ = hold_tx.send(true);
        runtime.shutdown().await;
        let _ = server_task.await;

        // After shutdown, lock is released and can be acquired immediately.
        let post_shutdown_lock = TunnelLockGuard::acquire_with_service_probe(token, &locks_dir, || false)
            .expect("lock released after runtime.shutdown()");
        drop(post_shutdown_lock);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_llm_relay_with_oauth_callback_handles_none_and_wires_callback() {
        let cb: OAuthRefreshCallback = Arc::new(|_| Ok(()));
        assert!(
            build_llm_relay_with_oauth_callback(None, None, Some(Arc::clone(&cb)))
                .expect("none llm")
                .is_none()
        );

        let cfg = AgentLlmConfig {
            provider: "openai-codex".to_owned(),
            base_url: "https://chatgpt.com/backend-api/codex".to_owned(),
            model: "gpt-6.3-astra".to_owned(),
            reasoning_effort: Some("medium".to_owned()),
            api_key: String::new(),
            oauth: Some(crate::config::AgentLlmOAuthConfig {
                access_token: "eyJhbGciOiJub25lIn0.e30.sig".to_owned(),
                refresh_token: "rt_runtime_test".to_owned(),
                expires_at_unix: 4_102_444_800,
                account_id: "acct_runtime_test".to_owned(),
            }),
        };

        let without_cb = build_llm_relay(Some(&cfg), None)
            .expect("build relay without callback")
            .expect("some relay");
        assert!(format!("{without_cb:?}").contains("has_oauth_refresh_callback: false"));

        let with_cb = build_llm_relay_with_oauth_callback(Some(&cfg), None, Some(cb))
            .expect("build relay with callback")
            .expect("some relay");
        assert!(format!("{with_cb:?}").contains("has_oauth_refresh_callback: true"));
    }
}
