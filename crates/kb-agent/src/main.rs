use std::collections::HashSet;
use std::ffi::OsString;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use kb_agent::adaptation::{
    AdaptationStore, VaultAdaptationState, build_status_report, config_matches_vault_mounts,
    format_adaptation_inspect_human, format_adaptation_status_human, load_effective_adaptation, parse_env_bool,
    resolve_adaptation_dir, vault_adaptation_fingerprint,
};
use kb_agent::cli_query::{
    format_search_human, format_status_human, parse_exclude_globs, parse_frontmatter_filter_specs,
};
use kb_agent::client::{AGENT_VERSION, AgentClient};
use kb_agent::codex_oauth::{CodexLoginOptions, run_codex_oauth_login};
use kb_agent::config::{
    AgentAdaptationConfig, AgentConfig, AgentEmbeddingsConfig, AgentLlmConfig, DEFAULT_LOCAL_EMBED_IDLE_UNLOAD_SECS,
    DEFAULT_LOCAL_EMBED_MODEL, EMBEDDING_PROVIDER_PRESETS, EmbeddingPrefixMode, IngestMode, LLM_PROVIDER_PRESETS,
    LOCAL_EMBED_PROVIDER_ID, OPENAI_CODEX_DEFAULT_BASE_URL, OPENAI_CODEX_DEFAULT_MODEL,
    OPENAI_CODEX_DEFAULT_REASONING_EFFORT, OPENAI_CODEX_PROVIDER_ID, VaultMount, canonical_embedding_provider_id,
    canonical_llm_provider_id, canonicalize_and_validate_mounts, clean_canonical_vault_path, default_config_path,
    default_ingest_cache_dir, default_models_cache_dir, default_vector_cache_dir, embedding_provider_display_label,
    find_embedding_provider_preset, find_llm_provider_preset, is_local_embed_provider, is_loopback_endpoint_url,
    is_openai_codex_provider, load_config, provider_display_label, resolve_vault_mount_specs, save_config,
    validate_agent_llm_base_url, validate_agent_llm_model, validate_codex_reasoning_effort,
};
use kb_agent::embeddings::{
    EmbeddingProvider, HttpEmbeddingProvider, default_min_cosine_for_model, is_e5_model_id,
    resolve_embedding_prefix_mode,
};
use kb_agent::ingest::{approve_staging_draft, ingest_status, ingest_vault_documents};
use kb_agent::llm_relay::AgentLlmRelay;
#[cfg(feature = "local-embed")]
use kb_agent::local_embed::LocalCandleEmbeddingProvider;
use kb_agent::local_embed::{
    DEFAULT_HF_HUB_BASE_URL, LOCAL_EMBED_FEATURE_ENABLED, ensure_model_files, local_embed_unavailable_error,
    model_dir_for_id,
};
use kb_agent::local_index::{EmbeddingRuntime, SearchFilters, SharedVaultIndex};
use kb_agent::mcp::{
    McpServerConfig, run_stdio_server_with_config, spawn_detached_stdin, vault_search_json_payload,
    vault_status_json_payload,
};
use kb_agent::query::parse_as_of_cutoff;
use kb_agent::scanner::ScanError;
use kb_agent::service::{
    ServiceLayout, SystemCommandRunner, install_service, service_status, stream_service_logs, uninstall_service,
};
use kb_agent::setup::{SetupOptions, SystemStdin, run_setup_wizard};
use kb_agent::staging::init_staging;
use kb_agent::tunnel_client::TunnelClient;
use kb_agent::updater::{
    DEFAULT_GITHUB_API_BASE, DEFAULT_GITHUB_RELEASE_REPO, GitHubReleaseClient, InflightRpcTracker,
    OLD_BINARY_CLEANUP_DELAY, RPC_DRAIN_TIMEOUT, StagedUpdate, UpdateTriggerRequest, atomic_swap_binary,
    check_and_stage_update, cleanup_old_binary, is_running_in_docker, load_failed_versions, prepare_staged_update,
    prepare_staged_update_from_github, prepare_staged_update_with_sha256sums, read_sha256sums_file,
    record_pending_update_target, resolve_expected_sha256, restart_after_update,
};
use kb_sync::mcp_contract::McpVaultScope;
use kb_sync::protocol::{AgentPlatform, AgentUpdateCheckResponse, HeartbeatRequest, HeartbeatResponse};
use kb_sync::semver::is_newer_version;
use kb_sync::tunnel::{AgentLlmRelayMetadata, SEARCH_FILTERS_APPLIED_METADATA_KEY, TunnelUpdateStatusResult};
use notify::RecursiveMode;
use notify_debouncer_full::new_debouncer;
use rand::RngExt;
use tokio::sync::{mpsc, oneshot, watch};
use tracing::{error, info, warn};

const DEFAULT_SERVER_URL: &str = "https://kb-rag.syzroy.com";
const CONFIG_RELOAD_POLL_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Debug, Parser)]
#[command(
    name = "kb-rag-agent",
    version = AGENT_VERSION,
    about = "Zero-retention outbound Live On-Demand Tunnel agent for KB-RAG"
)]
struct Cli {
    /// Override config file path (defaults to ~/.config/kb-rag-agent/config.json or %APPDATA%\kb-rag-agent\config.json on Windows).
    #[arg(long, global = true, env = "KB_RAG_AGENT_CONFIG")]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, clap::Args)]
struct SetupArgs {
    /// Base URL of the KB-RAG server (defaults to https://kb-rag.syzroy.com).
    #[arg(long, env = "KB_RAG_SERVER", default_value = DEFAULT_SERVER_URL)]
    server: String,
    /// Prompt for the KB-RAG server URL even when using the default hosted server.
    #[arg(long, default_value_t = false)]
    ask_server: bool,
    /// Vault-scoped agent bearer token (kbr_live_...).
    #[arg(long, env = "KB_RAG_TOKEN")]
    token: Option<String>,
    /// Local filesystem path to a single notes folder or Obsidian vault (also reads KB_RAG_VAULT_PATH when neither --path nor --vault is passed).
    #[arg(long, conflicts_with = "vault")]
    path: Option<PathBuf>,
    /// Repeatable local folder mount(s): `--vault /path` or `--vault notes=/path1 --vault papers=/path2`.
    #[arg(long, action = clap::ArgAction::Append, value_name = "[NAME=]PATH", conflicts_with = "path")]
    vault: Vec<String>,
    /// Skip the optional local Agent LLM Relay step.
    #[arg(long, default_value_t = false)]
    skip_llm: bool,
    /// Install and start the background service automatically without prompting.
    #[arg(long, default_value_t = false, conflicts_with = "no_service")]
    install_service: bool,
    /// Skip installing the background service.
    #[arg(long, default_value_t = false, conflicts_with = "install_service")]
    no_service: bool,
    /// Fail instead of prompting interactively when required inputs are missing.
    #[arg(long, default_value_t = false)]
    non_interactive: bool,
    /// For optional ChatGPT (Codex) OAuth: use OpenAI Device Code flow (`https://auth.openai.com/codex/device`) for SSH/NAS/Docker/headless machines.
    #[arg(long, default_value_t = false, conflicts_with = "manual_oauth")]
    device_oauth: bool,
    /// For optional ChatGPT (Codex) OAuth: skip the local port-1455 callback listener and paste the callback URL manually.
    #[arg(long, default_value_t = false, conflicts_with = "device_oauth")]
    manual_oauth: bool,
    /// For optional ChatGPT (Codex) OAuth: print the sign-in URL without automatically opening the system browser.
    #[arg(long, default_value_t = false)]
    no_browser: bool,
}

#[derive(Debug, clap::Args)]
struct ConfigureLlmArgs {
    /// Provider preset ID (deepseek, bailian-intl, bailian-cn, tencent-tokenhub, volcano-ark, openrouter, fireworks, glm, openai, ollama, lmstudio, vllm, custom; legacy alias: qwen; or optional openai-codex/codex/chatgpt).
    #[arg(long, env = "KB_RAG_AGENT_LLM_PROVIDER")]
    provider: Option<String>,
    /// OpenAI-compatible base URL (e.g. https://api.deepseek.com/v1, http://127.0.0.1:11434/v1, or https://chatgpt.com/backend-api/codex).
    #[arg(long, env = "KB_RAG_AGENT_LLM_BASE_URL")]
    base_url: Option<String>,
    /// Default model ID (e.g. deepseek-flash, gpt-5.4, qwen2.5:14b, gpt-6.3-astra).
    #[arg(long, env = "KB_RAG_AGENT_LLM_MODEL")]
    model: Option<String>,
    /// For optional openai-codex OAuth: reasoning effort level (low, medium, high, xhigh; defaults to medium).
    #[arg(long, env = "KB_RAG_AGENT_LLM_REASONING_EFFORT")]
    reasoning_effort: Option<String>,
    /// API key (prefer KB_RAG_AGENT_LLM_API_KEY env var or --api-key-stdin to avoid shell history).
    #[arg(long, env = "KB_RAG_AGENT_LLM_API_KEY")]
    api_key: Option<String>,
    /// Read API key from stdin (trimmed of trailing newline) so secrets never appear in CLI args.
    #[arg(long, default_value_t = false)]
    api_key_stdin: bool,
    /// For optional openai-codex OAuth: use OpenAI Device Code flow (`https://auth.openai.com/codex/device`) for headless/SSH/NAS/Docker machines.
    #[arg(long, default_value_t = false, conflicts_with = "manual")]
    device: bool,
    /// For optional openai-codex OAuth: skip the local port-1455 callback listener and paste the callback URL manually.
    #[arg(long, default_value_t = false, conflicts_with = "device")]
    manual: bool,
    /// For optional openai-codex OAuth: print the sign-in URL without automatically opening the system browser.
    #[arg(long, default_value_t = false)]
    no_browser: bool,
    /// Remove saved local LLM relay configuration (reverts to browser-only BYOK).
    #[arg(long, default_value_t = false)]
    clear: bool,
}

#[derive(Debug, clap::Args)]
struct ConfigureEmbeddingsArgs {
    /// Use the built-in pure-Rust on-device embedding provider (`candle`, zero Ollama; requires `--features local-embed`).
    #[arg(long, default_value_t = false, conflicts_with = "clear")]
    local_embed: bool,
    /// Embedding provider preset ID (local, ollama, lmstudio, vllm, openai, qwen/dashscope, openrouter, jina, custom).
    #[arg(long, env = "KB_RAG_AGENT_EMBEDDINGS_PROVIDER")]
    provider: Option<String>,
    /// OpenAI-compatible `/v1` or Ollama `/api/embed` base URL (e.g. http://127.0.0.1:11434/v1).
    #[arg(long, env = "KB_RAG_AGENT_EMBEDDINGS_BASE_URL")]
    base_url: Option<String>,
    /// Embedding model ID (e.g. intfloat/multilingual-e5-small, bge-m3, nomic-embed-text, text-embedding-3-small).
    #[arg(long, env = "KB_RAG_AGENT_EMBEDDINGS_MODEL")]
    model: Option<String>,
    /// Optional API key (prefer KB_RAG_AGENT_EMBEDDINGS_API_KEY env var or --api-key-stdin to avoid shell history).
    #[arg(long, env = "KB_RAG_AGENT_EMBEDDINGS_API_KEY")]
    api_key: Option<String>,
    /// Read API key from stdin (trimmed of trailing newline) so secrets never appear in CLI args.
    #[arg(long, default_value_t = false)]
    api_key_stdin: bool,
    /// Optional calibrated cosine similarity floor (0.0..=1.0; defaults to 0.78 for E5 models, 0.42 otherwise) to protect Honest Abstention.
    #[arg(long, env = "KB_RAG_AGENT_EMBEDDINGS_MIN_COSINE")]
    min_cosine: Option<f32>,
    /// Asymmetric query/passage text prefix mode (`auto` [default: E5 query:/passage: for E5 models], `e5`, or `none`).
    #[arg(long, env = "KB_RAG_AGENT_EMBEDDINGS_PREFIX_MODE")]
    prefix_mode: Option<String>,
    /// Unload built-in on-device (`local`) model weights from RAM after this many seconds of inactivity (default 300; `0` disables unloading).
    #[arg(long, env = "KB_RAG_AGENT_EMBEDDINGS_IDLE_UNLOAD_SECS")]
    idle_unload_secs: Option<u64>,
    /// Remove saved embeddings configuration (reverts to pure BM25 local search).
    #[arg(long, default_value_t = false)]
    clear: bool,
}

#[derive(Debug, clap::Args)]
struct EnableSemanticArgs {
    /// Built-in pure-Rust on-device embedding model ID (defaults to `intfloat/multilingual-e5-small`).
    #[arg(long, env = "KB_RAG_AGENT_EMBEDDINGS_MODEL", default_value = DEFAULT_LOCAL_EMBED_MODEL)]
    model: String,
    /// Optional calibrated cosine similarity floor (0.0..=1.0; defaults to 0.78 for E5 models, 0.42 otherwise).
    #[arg(long, env = "KB_RAG_AGENT_EMBEDDINGS_MIN_COSINE")]
    min_cosine: Option<f32>,
    /// Asymmetric query/passage text prefix mode (`auto` [default: E5 query:/passage: for E5 models], `e5`, or `none`).
    #[arg(long, env = "KB_RAG_AGENT_EMBEDDINGS_PREFIX_MODE")]
    prefix_mode: Option<String>,
    /// Unload model weights from RAM after this many seconds of inactivity (`0` keeps weights resident until exit).
    #[arg(
        long,
        env = "KB_RAG_AGENT_EMBEDDINGS_IDLE_UNLOAD_SECS",
        default_value_t = DEFAULT_LOCAL_EMBED_IDLE_UNLOAD_SECS
    )]
    idle_unload_secs: u64,
    /// Optional custom HuggingFace Hub / mirror base URL for initial model download (e.g. https://hf-mirror.com).
    #[arg(long, env = "KB_RAG_AGENT_HF_ENDPOINT")]
    hf_endpoint: Option<String>,
    /// Only download and SHA-256-verify model files into the local cache without updating `config.json`.
    #[arg(long, default_value_t = false)]
    download_only: bool,
    /// Save `config.json` without downloading weights immediately (weights will lazy-download on first use).
    #[arg(long, default_value_t = false, conflicts_with = "download_only")]
    no_download: bool,
    /// Force re-download and SHA-256 verification of model files even if already cached locally.
    #[arg(long, default_value_t = false)]
    force_download: bool,
}

#[derive(Debug, clap::Args)]
struct LoginOpenaiArgs {
    /// Default Codex model ID (defaults to gpt-6.3-astra; e.g. gpt-5.4).
    #[arg(long, env = "KB_RAG_AGENT_LLM_MODEL")]
    model: Option<String>,
    /// Codex reasoning effort level (low, medium, high, xhigh; defaults to medium).
    #[arg(long, env = "KB_RAG_AGENT_LLM_REASONING_EFFORT")]
    reasoning_effort: Option<String>,
    /// Override Codex Responses API base URL (defaults to https://chatgpt.com/backend-api/codex).
    #[arg(long, env = "KB_RAG_AGENT_LLM_BASE_URL")]
    base_url: Option<String>,
    /// Use OpenAI Device Code flow (`https://auth.openai.com/codex/device`) — recommended for headless/SSH/NAS/Docker environments or when port 1455 is busy.
    #[arg(long, default_value_t = false, conflicts_with = "manual")]
    device: bool,
    /// Skip the local port-1455 callback listener and paste the redirected callback URL manually.
    #[arg(long, default_value_t = false, conflicts_with = "device")]
    manual: bool,
    /// Print the sign-in URL without automatically opening the system browser.
    #[arg(long, default_value_t = false)]
    no_browser: bool,
}

#[derive(Debug, clap::Args)]
struct SearchArgs {
    /// Query string to search for (can also be passed via `--query` / `-q`).
    #[arg(value_name = "QUERY", conflicts_with = "query_flag")]
    query: Option<String>,
    /// Query string to search for (alternative to positional QUERY).
    #[arg(short = 'q', long = "query", value_name = "QUERY", conflicts_with = "query")]
    query_flag: Option<String>,
    /// Repeatable local folder mount(s): `--vault /path` or `--vault notes=/path1 --vault papers=/path2` (defaults to config.json).
    #[arg(long, action = clap::ArgAction::Append, value_name = "[NAME=]PATH", conflicts_with = "path")]
    vault: Vec<String>,
    /// Single local folder path (alias for single-root `--vault`; also reads KB_RAG_VAULT_PATH when neither --path nor --vault is passed).
    #[arg(long, conflicts_with = "vault")]
    path: Option<PathBuf>,
    /// Optional relative folder or mount prefix filter (e.g. `papers` or `projects/2026`).
    #[arg(long)]
    path_prefix: Option<String>,
    /// Optional tag filter (with or without leading `#`).
    #[arg(long)]
    tag: Option<String>,
    /// Repeatable YAML frontmatter filter(s): `KEY=VALUE` (also supports `!=`, `>=`, `<=`, `>`, `<`, `~=`).
    #[arg(long, action = clap::ArgAction::Append, value_name = "KEY=VALUE")]
    frontmatter: Vec<String>,
    /// Point-in-time cutoff (`YYYY-MM-DD`, `YYYY-MM`, `YYYY`, or RFC3339); excludes notes newer than cutoff.
    #[arg(long, value_name = "TIMESTAMP")]
    as_of: Option<String>,
    /// Optional explicit frontmatter timestamp key evaluated by `--as-of` (requires `--as-of`).
    #[arg(long, value_name = "KEY")]
    as_of_field: Option<String>,
    /// Maximum number of ranked hits to return.
    #[arg(short = 'n', long)]
    limit: Option<u32>,
    /// Local PDF/DOCX ingestion mode (`quarantine` [default] or `auto-verified-only`).
    #[arg(long, env = "KB_RAG_INGEST_MODE")]
    ingest_mode: Option<IngestMode>,
    /// Fail closed on `--as-of` point-in-time queries when a note lacks explicit frontmatter timestamps instead of falling back to filesystem mtime (`updated_at`).
    #[arg(
        long,
        env = "KB_RAG_AS_OF_NO_MTIME_FALLBACK",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true"
    )]
    as_of_no_mtime_fallback: Option<bool>,
    /// Repeatable vault-relative glob pattern(s) to exclude from indexing and search (e.g. `--exclude-glob '_templates/**' --exclude-glob 'archive/**'`) without modifying files inside the vault.
    #[arg(long, action = clap::ArgAction::Append, value_name = "GLOB")]
    exclude_glob: Vec<String>,
    /// Output machine-readable JSON matching the MCP `vault_search` payload schema.
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, clap::Args)]
struct StatusArgs {
    /// Repeatable local folder mount(s): `--vault /path` or `--vault notes=/path1 --vault papers=/path2` (defaults to config.json).
    #[arg(long, action = clap::ArgAction::Append, value_name = "[NAME=]PATH", conflicts_with = "path")]
    vault: Vec<String>,
    /// Single local folder path (alias for single-root `--vault`; also reads KB_RAG_VAULT_PATH when neither --path nor --vault is passed).
    #[arg(long, conflicts_with = "vault")]
    path: Option<PathBuf>,
    /// Repeatable YAML frontmatter filter(s): `KEY=VALUE` (also supports `!=`, `>=`, `<=`, `>`, `<`, `~=`).
    #[arg(long, action = clap::ArgAction::Append, value_name = "KEY=VALUE")]
    frontmatter: Vec<String>,
    /// Point-in-time cutoff (`YYYY-MM-DD`, `YYYY-MM`, `YYYY`, or RFC3339) for filtered note count.
    #[arg(long, value_name = "TIMESTAMP")]
    as_of: Option<String>,
    /// Optional explicit frontmatter timestamp key evaluated by `--as-of` (requires `--as-of`).
    #[arg(long, value_name = "KEY")]
    as_of_field: Option<String>,
    /// Local PDF/DOCX ingestion mode (`quarantine` [default] or `auto-verified-only`).
    #[arg(long, env = "KB_RAG_INGEST_MODE")]
    ingest_mode: Option<IngestMode>,
    /// Fail closed on `--as-of` point-in-time queries when a note lacks explicit frontmatter timestamps instead of falling back to filesystem mtime (`updated_at`).
    #[arg(
        long,
        env = "KB_RAG_AS_OF_NO_MTIME_FALLBACK",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true"
    )]
    as_of_no_mtime_fallback: Option<bool>,
    /// Repeatable vault-relative glob pattern(s) to exclude from indexing and status counts (e.g. `--exclude-glob '_templates/**' --exclude-glob 'archive/**'`) without modifying files inside the vault.
    #[arg(long, action = clap::ArgAction::Append, value_name = "GLOB")]
    exclude_glob: Vec<String>,
    /// Output machine-readable JSON matching the MCP `vault_status` payload schema.
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, clap::Args)]
struct ServeOnceArgs {
    #[arg(long, default_value_t = 1)]
    max_requests: usize,
    #[arg(long, default_value_t = 30)]
    timeout_secs: u64,
    #[arg(long, env = "KB_RAG_SERVER")]
    server: Option<String>,
    #[arg(long, env = "KB_RAG_TOKEN")]
    token: Option<String>,
    /// Single local folder path (also reads KB_RAG_VAULT_PATH when neither --path nor --vault is passed).
    #[arg(long, conflicts_with = "vault")]
    path: Option<PathBuf>,
    /// Repeatable local folder mount(s): `--vault /path` or `--vault notes=/path1 --vault papers=/path2`.
    #[arg(long, action = clap::ArgAction::Append, value_name = "[NAME=]PATH", conflicts_with = "path")]
    vault: Vec<String>,
    /// Local PDF/DOCX ingestion mode (`quarantine` [default] or `auto-verified-only`).
    #[arg(long, env = "KB_RAG_INGEST_MODE")]
    ingest_mode: Option<IngestMode>,
    /// Fail closed on `as_of` point-in-time queries when a note lacks explicit frontmatter timestamps instead of falling back to filesystem mtime (`updated_at`).
    #[arg(
        long,
        env = "KB_RAG_AS_OF_NO_MTIME_FALLBACK",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true"
    )]
    as_of_no_mtime_fallback: Option<bool>,
}

#[derive(Debug, clap::Args)]
struct RunArgs {
    /// Heartbeat and mount-sentinel check interval in seconds.
    #[arg(long, default_value_t = 30, env = "KB_RAG_HEARTBEAT_SECS")]
    heartbeat_secs: u64,
    /// Opt in to automatic idle and remote background self-updates (disabled by default for corporate/managed laptop safety; overrides config.json `auto_update`, overridden by `--no-auto-update`).
    #[arg(
        long,
        default_value_t = false,
        env = "KB_RAG_AUTO_UPDATE",
        action = clap::ArgAction::SetTrue,
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    auto_update: bool,
    /// Explicitly disable automatic and remote background self-updates (takes precedence over `--auto-update`, `KB_RAG_AUTO_UPDATE`, and config.json `auto_update`).
    #[arg(
        long,
        default_value_t = false,
        env = "KB_RAG_NO_AUTO_UPDATE",
        action = clap::ArgAction::SetTrue,
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    no_auto_update: bool,
    #[arg(long, env = "KB_RAG_SERVER")]
    server: Option<String>,
    #[arg(long, env = "KB_RAG_TOKEN")]
    token: Option<String>,
    /// Single local folder path (also reads KB_RAG_VAULT_PATH when neither --path nor --vault is passed).
    #[arg(long, conflicts_with = "vault")]
    path: Option<PathBuf>,
    /// Repeatable local folder mount(s): `--vault /path` or `--vault notes=/path1 --vault papers=/path2`.
    #[arg(long, action = clap::ArgAction::Append, value_name = "[NAME=]PATH", conflicts_with = "path")]
    vault: Vec<String>,
    /// Local PDF/DOCX ingestion mode (`quarantine` [default] or `auto-verified-only`).
    #[arg(long, env = "KB_RAG_INGEST_MODE")]
    ingest_mode: Option<IngestMode>,
    /// Fail closed on `as_of` point-in-time queries when a note lacks explicit frontmatter timestamps instead of falling back to filesystem mtime (`updated_at`).
    #[arg(
        long,
        env = "KB_RAG_AS_OF_NO_MTIME_FALLBACK",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true"
    )]
    as_of_no_mtime_fallback: Option<bool>,
}

#[derive(Debug, clap::Args)]
struct McpArgs {
    /// Repeatable local folder mount(s): `--vault /path` or `--vault notes=/path1 --vault papers=/path2` (defaults to config.json).
    #[arg(long, action = clap::ArgAction::Append, value_name = "[NAME=]PATH", conflicts_with = "path")]
    vault: Vec<String>,
    /// Single local folder path (alias for single-root `--vault`; also reads KB_RAG_VAULT_PATH when neither --path nor --vault is passed).
    #[arg(long, conflicts_with = "vault")]
    path: Option<PathBuf>,
    /// Local PDF/DOCX ingestion mode (`quarantine` [default] or `auto-verified-only`).
    #[arg(long, env = "KB_RAG_INGEST_MODE")]
    ingest_mode: Option<IngestMode>,
    /// Vault scope for MCP server instructions and tool descriptions (`external` [default] or `in-repo` for repo-mounted knowledge bases).
    #[arg(long, env = "KB_RAG_MCP_VAULT_SCOPE", value_enum, default_value_t = CliMcpVaultScope::External)]
    vault_scope: CliMcpVaultScope,
    /// Optional custom MCP server `instructions` string returned during `initialize` (overrides default scope instructions).
    #[arg(long, env = "KB_RAG_MCP_INSTRUCTIONS")]
    instructions: Option<String>,
    /// Fail closed on `as_of` point-in-time queries when a note lacks explicit frontmatter timestamps instead of falling back to filesystem mtime (`updated_at`).
    #[arg(
        long,
        env = "KB_RAG_AS_OF_NO_MTIME_FALLBACK",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true"
    )]
    as_of_no_mtime_fallback: Option<bool>,
    /// Repeatable vault-relative glob pattern(s) to exclude from indexing, search, list, grep, and reads (e.g. `--exclude-glob '_templates/**' --exclude-glob 'archive/**'`) without modifying files inside the vault.
    #[arg(long, action = clap::ArgAction::Append, value_name = "GLOB")]
    exclude_glob: Vec<String>,
    /// Enable built-in pure-Rust on-device (`candle`) hybrid semantic search without Ollama or `config.json` (requires `--features local-embed`).
    #[arg(long, default_value_t = false)]
    local_embed: bool,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Interactive guided setup wizard (token -> vault folder -> optional LLM relay -> background service).
    Setup(Box<SetupArgs>),

    /// Manage the zero-sudo per-user background service (macOS launchd, Linux systemd --user, Windows Task Scheduler).
    Service {
        #[command(subcommand)]
        action: ServiceCommands,
    },

    /// Link one or more local Markdown folders / Obsidian vaults to a KB-RAG server using a revocable agent token.
    Link {
        /// Base URL of the KB-RAG server (defaults to https://kb-rag.syzroy.com).
        #[arg(long, env = "KB_RAG_SERVER", default_value = DEFAULT_SERVER_URL)]
        server: String,
        /// Vault-scoped agent bearer token (kbr_live_...).
        #[arg(long, env = "KB_RAG_TOKEN")]
        token: String,
        /// Local filesystem path to a single notes folder or Obsidian vault (also reads KB_RAG_VAULT_PATH when neither --path nor --vault is passed).
        #[arg(long, conflicts_with = "vault")]
        path: Option<PathBuf>,
        /// Repeatable local folder mount(s): `--vault /path` or `--vault notes=/path1 --vault papers=/path2`.
        #[arg(long, action = clap::ArgAction::Append, value_name = "[NAME=]PATH", conflicts_with = "path")]
        vault: Vec<String>,
    },

    /// Configure (or clear) the local zero-knowledge Agent LLM Relay stored in config.json.
    ///
    /// Recommended: standard OpenAI-compatible BYOK API keys (DeepSeek, Alibaba Bailian Global/CN,
    /// Tencent TokenHub, Volcano Engine Ark, OpenRouter, Fireworks AI, Zhipu GLM, OpenAI) or local
    /// Ollama / LM Studio / vLLM. Optional third-party ChatGPT (Codex) OAuth is also supported
    /// (`--provider openai-codex`).
    /// Credentials stay strictly on this PC/NAS (0600 / NTFS ACL) and are NEVER sent to KB-RAG servers.
    ConfigureLlm(Box<ConfigureLlmArgs>),

    /// Configure (or clear) local-only hybrid semantic search embeddings stored in config.json.
    ///
    /// Vectors are quantized to scalar `i8` and cached strictly on this PC/NAS (0600, zero chunk
    /// text persisted). Embedding secrets and vectors are NEVER sent to KB-RAG servers.
    ConfigureEmbeddings(Box<ConfigureEmbeddingsArgs>),

    /// Enable built-in pure-Rust on-device semantic search (`candle`, zero Ollama; requires `--features local-embed`).
    ///
    /// Lazy-downloads and SHA-256-verifies a compact multilingual embedding model (default
    /// `intfloat/multilingual-e5-small`) into `~/.cache/kb-rag-agent/models/` for 100% offline reuse
    /// with automatic idle RAM unloading. Zero bytes of vault text or embeddings leave this machine.
    EnableSemantic(Box<EnableSemanticArgs>),

    /// Optional third-party ChatGPT (Codex) OAuth 2.0 sign-in for local Agent LLM Relay.
    ///
    /// Uses your personal ChatGPT account under OpenAI's Terms of Use via browser PKCE or `--device`
    /// Device Code flow (`https://auth.openai.com/codex/device`, auto-selected on SSH/Docker/headless
    /// Linux). OAuth tokens stay strictly on this PC/NAS in 0600 config.json and are NEVER sent to
    /// KB-RAG servers. Prefer standard BYOK API keys or local Ollama/vLLM? Use `configure-llm`.
    LoginOpenai(Box<LoginOpenaiArgs>),

    /// Connect once over the outbound tunnel, serve up to `--max-requests` RPCs (or until timeout/EOF), and exit.
    ServeOnce(Box<ServeOnceArgs>),

    /// Run continuously: maintain a fast local pure-Rust index, watch filesystem changes, and serve live tunnel RPCs.
    Run(Box<RunArgs>),

    /// Check for and apply a SHA-256-verified self-update from public GitHub Releases (or the linked KB-RAG server when configured).
    Update {
        /// Only check if a newer release is available without downloading or replacing the binary.
        #[arg(long, default_value_t = false)]
        check: bool,
        /// Apply the update even if already running the same/newer version or inside Docker.
        #[arg(long, default_value_t = false)]
        force: bool,
        /// Optional path to a local release `SHA256SUMS.txt` manifest to cross-verify before staging or swapping (fails closed on missing entry or mismatch).
        #[arg(long, value_name = "SHA256SUMS_FILE")]
        sha256sums: Option<PathBuf>,
        #[arg(long, env = "KB_RAG_SERVER")]
        server: Option<String>,
        #[arg(long, env = "KB_RAG_TOKEN")]
        token: Option<String>,
        /// Optional GitHub repository (`owner/repo`) for standalone public release updates (defaults to `knowledge-base-rag/kb-rag-agent`).
        #[arg(long, env = "KB_RAG_AGENT_REPO", hide = true)]
        repo: Option<String>,
        /// Optional GitHub REST API base URL override for standalone release updates (HTTPS-only; loopback HTTP permitted for local testing).
        #[arg(long, env = "KB_RAG_GITHUB_API_BASE", hide = true)]
        github_api_base: Option<String>,
    },

    /// Idempotently initialize `_inbox/`, `_staging/`, and `_staging/CONVERSION_PROMPT.md` for local human review.
    InitStaging {
        /// Configured mount name (in multi-root config.json) or local filesystem path (defaults to primary mount in config.json).
        #[arg(long, alias = "path", env = "KB_RAG_VAULT_PATH", value_name = "NAME_OR_PATH")]
        vault: Option<String>,
        /// Overwrite an existing `_staging/CONVERSION_PROMPT.md` template.
        #[arg(long)]
        force: bool,
    },

    /// Zero-trust pure-Rust local PDF & DOCX ingestion with quarantine-by-default human review.
    Ingest {
        #[command(subcommand)]
        action: IngestCommands,
    },

    /// Run a local zero-retention stdio MCP JSON-RPC 2.0 server against the vault index (all logs go strictly to stderr).
    Mcp(Box<McpArgs>),

    /// Run a deterministic one-shot local search against one or more vaults without starting MCP stdio.
    Search(Box<SearchArgs>),

    /// Inspect zero-content local vault status, active mounts, and optional filtered note count without starting MCP stdio.
    Status(Box<StatusArgs>),

    /// Manage opt-in, 100% on-device local vault adaptation (acronym/synonym glossary & citation-hub weights; 0 B uploaded).
    Adaptation {
        #[command(subcommand)]
        action: AdaptationCommands,
    },
}

#[derive(Debug, clap::Args)]
struct AdaptationTargetArgs {
    /// Repeatable local folder mount(s): `--vault /path` or `--vault notes=/path1 --vault papers=/path2` (defaults to config.json).
    #[arg(long, action = clap::ArgAction::Append, value_name = "[NAME=]PATH", conflicts_with = "path")]
    vault: Vec<String>,
    /// Single local folder path (alias for single-root `--vault`; also reads KB_RAG_VAULT_PATH when neither --path nor --vault is passed).
    #[arg(long, conflicts_with = "vault")]
    path: Option<PathBuf>,
    /// Override and persist local adaptation state directory (defaults to ~/.cache/kb-rag-agent/adaptation; use KB_RAG_ADAPTATION_DIR env var for a per-process override without modifying config.json).
    #[arg(long)]
    adaptation_dir: Option<PathBuf>,
    /// Output machine-readable JSON.
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Subcommand)]
enum AdaptationCommands {
    /// Show whether local vault adaptation is enabled/disabled and summary counts (0 B uploaded).
    Status(Box<AdaptationTargetArgs>),
    /// Inspect all stored local glossary entries and pinned citation-hub notes for a vault.
    Inspect(Box<AdaptationTargetArgs>),
    /// Opt in to local vault adaptation for this vault (persisted strictly on-device with 0600 permissions).
    Enable(Box<AdaptationTargetArgs>),
    /// Immediately disable local vault adaptation without deleting stored entries or touching vault files.
    Disable(Box<AdaptationTargetArgs>),
    /// Delete local adaptation state for this vault and disable adaptation (never touches vault files).
    Reset(Box<AdaptationTargetArgs>),
    /// Add one or more deterministic acronym/synonym expansion targets for a vault-local term.
    GlossaryAdd {
        /// Source acronym or alias (e.g. `K8S`, `NISA`, `CR`).
        term: String,
        /// One or more expansion phrases (e.g. `kubernetes`, `jp_new_nisa`, `"closed route"`).
        #[arg(required = true)]
        expansions: Vec<String>,
        /// Also enable local adaptation immediately if currently disabled.
        #[arg(long, default_value_t = false)]
        enable: bool,
        #[command(flatten)]
        target: Box<AdaptationTargetArgs>,
    },
    /// Remove a single expansion target or an entire glossary entry for a term.
    GlossaryRemove {
        /// Source acronym or alias to remove.
        term: String,
        /// Optional specific expansion target to remove (omit to remove the entire term).
        #[arg(long)]
        expansion: Option<String>,
        #[command(flatten)]
        target: Box<AdaptationTargetArgs>,
    },
    /// Pin or update a vault-relative note path as a confirmed local citation hub.
    HubPin {
        /// Vault-relative path to the note (e.g. `architecture/k8s_overview.md`).
        rel_path: String,
        /// Bounded pin weight in `0.0..=1.0` (defaults to `1.0`).
        #[arg(long)]
        weight: Option<f64>,
        /// Optional local citation count (log-saturated boost).
        #[arg(long)]
        citations: Option<u32>,
        /// Optional short local annotation explaining why this hub note was pinned.
        #[arg(long)]
        note: Option<String>,
        /// Also enable local adaptation immediately if currently disabled.
        #[arg(long, default_value_t = false)]
        enable: bool,
        #[command(flatten)]
        target: Box<AdaptationTargetArgs>,
    },
    /// Unpin and remove a hub note entry from local adaptation state.
    HubUnpin {
        /// Vault-relative path to unpin.
        rel_path: String,
        #[command(flatten)]
        target: Box<AdaptationTargetArgs>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum CliMcpVaultScope {
    /// External personal/cross-project knowledge vault (instructs coding agents not to replace native repo tools).
    External,
    /// Repository-mounted knowledge base (e.g. docs/, research/, sources/) inside the active workspace.
    #[value(name = "in-repo", alias = "in_repo")]
    InRepo,
}

impl From<CliMcpVaultScope> for McpVaultScope {
    fn from(value: CliMcpVaultScope) -> Self {
        match value {
            CliMcpVaultScope::External => Self::External,
            CliMcpVaultScope::InRepo => Self::InRepo,
        }
    }
}

#[derive(Debug, Subcommand)]
enum IngestCommands {
    /// Extract local `.pdf` / `.docx` files deterministically into `_staging/` (default) or the BLAKE3 ingest cache.
    Run {
        /// Configured mount name or local filesystem path (defaults to primary mount in config.json).
        #[arg(long, alias = "path", env = "KB_RAG_VAULT_PATH", value_name = "NAME_OR_PATH")]
        vault: Option<String>,
        /// Optional single `.pdf` or `.docx` file inside the vault (vault-relative or absolute path).
        #[arg(long)]
        source: Option<PathBuf>,
        /// Ingestion mode (`quarantine` [default] writes strictly to `_staging/`; `auto-verified-only` writes verified pages to local BLAKE3 cache).
        #[arg(long, default_value = "quarantine")]
        mode: IngestMode,
        /// Output machine-readable JSON audit report.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Show ingestion, staging, approval, cache, and stale-source status for all `.pdf` / `.docx` files in the vault.
    Status {
        /// Configured mount name or local filesystem path (defaults to primary mount in config.json).
        #[arg(long, alias = "path", env = "KB_RAG_VAULT_PATH", value_name = "NAME_OR_PATH")]
        vault: Option<String>,
        /// Output machine-readable JSON status.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Cryptographically verify and promote a reviewed `_staging/<draft>.md` artifact into the live vault.
    Approve {
        /// Vault-relative path to the staged Markdown draft (e.g. `_staging/paper.md` or `paper.md`).
        staging_rel_path: String,
        /// Configured mount name or local filesystem path (defaults to primary mount in config.json).
        #[arg(long, alias = "path", env = "KB_RAG_VAULT_PATH", value_name = "NAME_OR_PATH")]
        vault: Option<String>,
        /// Optional destination subdirectory inside the vault (e.g. `papers` or `contracts/2026`).
        #[arg(long)]
        dest: Option<String>,
        /// Allow promoting documents that still contain `NeedsReview` pages/sections (unverified pages remain abstention stubs).
        #[arg(long, default_value_t = false)]
        allow_partial_verified: bool,
        /// Output machine-readable JSON approval report.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ServiceCommands {
    /// Install and start the per-user background service (zero sudo).
    Install {
        /// Write the service definition without starting it immediately.
        #[arg(long, default_value_t = false)]
        no_start: bool,
    },
    /// Stop and remove the per-user background service (never touches your vault files).
    Uninstall {
        /// Also delete local config.json (vault files are NEVER touched).
        #[arg(long, default_value_t = false)]
        purge_config: bool,
    },
    /// Show installation and running status of the background service.
    Status {
        /// Output machine-readable JSON status.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Show recent background service logs (optionally streaming with --follow).
    Logs {
        /// Number of trailing log lines to print.
        #[arg(short = 'n', long, default_value_t = 50)]
        lines: usize,
        /// Stream new log entries as they are written (Ctrl+C to stop).
        #[arg(short = 'f', long, default_value_t = false)]
        follow: bool,
    },
}

fn main() -> Result<()> {
    // Windows defaults to a 1 MiB main-thread stack; run CLI parsing and command execution on an
    // 8 MiB stack thread (matching Unix defaults) in addition to boxing heavy clap Args and async
    // subcommand futures so debug and release binaries behave consistently on every OS.
    match std::thread::Builder::new()
        .name("kb-rag-agent-main".to_owned())
        .stack_size(8 * 1024 * 1024)
        .spawn(main_entry)
        .context("failed to spawn main agent thread")?
        .join()
    {
        Ok(res) => res,
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

fn main_entry() -> Result<()> {
    let cli = Cli::parse();
    let default_log_level = if matches!(
        cli.command,
        Commands::Search(_) | Commands::Status(_) | Commands::Adaptation { .. }
    ) {
        "warn"
    } else {
        "info"
    };
    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(default_log_level));
    if matches!(
        cli.command,
        Commands::Mcp(_) | Commands::Search(_) | Commands::Status(_) | Commands::Adaptation { .. }
    ) {
        tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .with_writer(std::io::stderr)
            .with_ansi(false)
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(env_filter).init();
    }

    let config_path = match cli.config {
        Some(p) => p,
        None => default_config_path()?,
    };

    match cli.command {
        Commands::Search(args) => run_search_command(&config_path, *args),
        Commands::Status(args) => run_status_command(&config_path, *args),
        Commands::Adaptation { action } => run_adaptation_command(&config_path, action),
        other => {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .context("failed to initialize Tokio runtime")?;
            rt.block_on(run_async_command(other, config_path))
        }
    }
}

async fn run_async_command(command: Commands, config_path: PathBuf) -> Result<()> {
    match command {
        Commands::Setup(args) => {
            let SetupArgs {
                server,
                ask_server,
                token,
                path,
                vault,
                skip_llm,
                install_service: flag_install_service,
                no_service,
                non_interactive,
                device_oauth,
                manual_oauth,
                no_browser,
            } = *args;
            let exe_path = std::env::current_exe().context("failed to locate current executable path")?;
            let runner = SystemCommandRunner;
            let layout = ServiceLayout::resolve_current(exe_path, config_path.clone(), &runner)?;
            let home_dir = std::env::var_os("HOME")
                .or_else(|| std::env::var_os("USERPROFILE"))
                .map(PathBuf::from);
            let install_pref = if flag_install_service {
                Some(true)
            } else if no_service {
                Some(false)
            } else {
                None
            };
            let effective_path = if vault.is_empty() {
                path.or_else(env_vault_path)
            } else {
                path
            };
            let mut reader = SystemStdin;
            let mut stdout = io::stdout();
            run_setup_wizard(
                SetupOptions {
                    server,
                    ask_server,
                    token,
                    vault_path: effective_path,
                    vault_specs: vault,
                    skip_llm,
                    install_service: install_pref,
                    non_interactive,
                    device_oauth,
                    manual_oauth,
                    no_browser,
                },
                &layout,
                home_dir.as_deref(),
                &runner,
                &mut reader,
                &mut stdout,
            )
            .await?;
            Ok(())
        }

        Commands::Service { action } => {
            let exe_path = std::env::current_exe().context("failed to locate current executable path")?;
            let runner = SystemCommandRunner;
            let layout = ServiceLayout::resolve_current(exe_path, config_path.clone(), &runner)?;

            match action {
                ServiceCommands::Install { no_start } => {
                    let report = install_service(&layout, !no_start, &runner)?;
                    println!(
                        "Installed {} service '{}' ({}).",
                        report.platform.display_name(),
                        report.service_id,
                        report.definition_path.display()
                    );
                    println!("  Config:  {}", report.config_path.display());
                    println!("  Logs:    {}", report.log_path.display());
                    println!("  Started: {}", if report.started { "yes" } else { "no (--no-start)" });
                    Ok(())
                }
                ServiceCommands::Uninstall { purge_config } => {
                    let report = uninstall_service(&layout, purge_config, &runner)?;
                    println!(
                        "Uninstalled {} service '{}'. Your Obsidian vault files were NOT touched.",
                        report.platform.display_name(),
                        report.service_id
                    );
                    println!(
                        "  Service definition removed: {}",
                        if report.definition_removed {
                            "yes"
                        } else {
                            "already absent"
                        }
                    );
                    println!(
                        "  Config ({}): {}",
                        report.config_path.display(),
                        if report.config_removed {
                            "removed (--purge-config)"
                        } else {
                            "preserved (pass --purge-config to remove)"
                        }
                    );
                    Ok(())
                }
                ServiceCommands::Status { json } => {
                    let report = service_status(&layout, &runner)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&report)?);
                    } else {
                        println!("Service:    {} ({})", report.service_id, report.platform.display_name());
                        println!("Installed:  {}", if report.installed { "yes" } else { "no" });
                        println!(
                            "Running:    {} ({})",
                            if report.running { "yes" } else { "no" },
                            report.detail
                        );
                        println!("Definition: {}", report.definition_path.display());
                        println!(
                            "Config:     {} ({})",
                            report.config_path.display(),
                            if report.config_exists { "found" } else { "missing" }
                        );
                        println!("Logs:       {}", report.log_path.display());
                    }
                    Ok(())
                }
                ServiceCommands::Logs { lines, follow } => {
                    let mut stdout = io::stdout();
                    stream_service_logs(&layout.log_path, lines, follow, &mut stdout).await
                }
            }
        }

        Commands::Link {
            server,
            token,
            path,
            vault,
        } => {
            let resolved_mounts = resolve_link_mounts(&config_path, path, vault)?;
            let normalized_server = normalize_server_url(&server);
            let (
                existing_llm,
                existing_embeddings,
                existing_auto_update,
                existing_ingest_mode,
                existing_as_of_no_mtime_fallback,
                existing_adaptation,
            ) = if config_path.exists() {
                match load_config(&config_path).ok() {
                    Some(c) => (
                        c.llm,
                        c.embeddings,
                        c.auto_update,
                        c.ingest_mode,
                        c.as_of_no_mtime_fallback,
                        c.adaptation,
                    ),
                    None => (None, None, None, None, None, None),
                }
            } else {
                (None, None, None, None, None, None)
            };
            let mut cfg = AgentConfig {
                server: normalized_server,
                token,
                vault_path: resolved_mounts[0].path.clone(),
                mounts: Vec::new(),
                previously_synced: false,
                llm: existing_llm,
                embeddings: existing_embeddings,
                auto_update: existing_auto_update,
                ingest_mode: existing_ingest_mode,
                as_of_no_mtime_fallback: existing_as_of_no_mtime_fallback,
                adaptation: existing_adaptation,
            };
            cfg.apply_mounts(resolved_mounts.clone())?;
            save_config(&config_path, &cfg)?;
            info!(
                config = %config_path.display(),
                vault = %cfg.vault_path.display(),
                mounts = %format_mounts_summary(&resolved_mounts),
                server = %cfg.server,
                "linked zero-retention vault configuration saved"
            );
            Ok(())
        }

        Commands::ConfigureLlm(args) => {
            let ConfigureLlmArgs {
                provider,
                base_url,
                model,
                reasoning_effort,
                api_key,
                api_key_stdin,
                device,
                manual,
                no_browser,
                clear,
            } = *args;
            if !config_path.exists() {
                bail!(
                    "agent config not found at '{}'; run `kb-rag-agent link` first",
                    config_path.display()
                );
            }
            let mut cfg = load_config(&config_path)?;
            if clear {
                cfg.llm = None;
                save_config(&config_path, &cfg)?;
                println!(
                    "Cleared local Agent LLM Relay configuration in {}.",
                    config_path.display()
                );
                print_llm_apply_guidance(true);
                return Ok(());
            }

            let llm_cfg = resolve_configure_llm_input_async(
                provider,
                base_url,
                model,
                reasoning_effort,
                api_key,
                api_key_stdin,
                device,
                manual,
                no_browser,
                Some(cfg.server.as_str()),
                cfg.llm.as_ref(),
            )
            .await?;
            let valid = llm_cfg.normalized_and_validated()?;
            let label = provider_display_label(&valid.provider);
            let is_oauth = valid.oauth.is_some();
            let has_key = !valid.api_key.is_empty();
            cfg.llm = Some(valid.clone());
            save_config(&config_path, &cfg)?;

            println!(
                "Saved local Agent LLM Relay configuration to {}:",
                config_path.display()
            );
            println!("  Provider:  {label}");
            println!("  Base URL:  {}", valid.base_url);
            println!("  Model:     {}", valid.model);
            if let Some(ref effort) = valid.reasoning_effort {
                println!("  Reasoning: {effort}");
            }
            println!(
                "  Auth:      {}",
                if is_oauth {
                    "ChatGPT (Codex) OAuth (tokens stored locally only, never sent to KB-RAG server)"
                } else if has_key {
                    "API key configured (stored locally only, never sent to KB-RAG server)"
                } else {
                    "none (local unauthenticated endpoint)"
                }
            );
            print_llm_apply_guidance(false);
            Ok(())
        }

        Commands::ConfigureEmbeddings(args) => {
            let ConfigureEmbeddingsArgs {
                local_embed,
                provider,
                base_url,
                model,
                api_key,
                api_key_stdin,
                min_cosine,
                prefix_mode,
                idle_unload_secs,
                clear,
            } = *args;
            if !config_path.exists() {
                bail!(
                    "agent config not found at '{}'; run `kb-rag-agent link` first",
                    config_path.display()
                );
            }
            let mut cfg = load_config(&config_path)?;
            if clear {
                cfg.embeddings = None;
                save_config(&config_path, &cfg)?;
                println!(
                    "Cleared local hybrid semantic search embeddings configuration in {}.",
                    config_path.display()
                );
                println!("Search will run in pure BM25 + T2S + wikilink PPR mode after restart.");
                return Ok(());
            }

            let effective_provider = if local_embed {
                Some(LOCAL_EMBED_PROVIDER_ID.to_owned())
            } else {
                provider
            };
            let parsed_prefix_mode = prefix_mode
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::parse::<EmbeddingPrefixMode>)
                .transpose()?;
            let emb_cfg = resolve_configure_embeddings_input(
                effective_provider,
                base_url,
                model,
                api_key,
                api_key_stdin,
                min_cosine,
                parsed_prefix_mode,
                idle_unload_secs,
                cfg.embeddings.as_ref(),
            )?;
            let valid = emb_cfg.normalized_and_validated()?;
            if is_local_embed_provider(&valid.provider) && !LOCAL_EMBED_FEATURE_ENABLED {
                return Err(local_embed_unavailable_error());
            }
            let label = embedding_provider_display_label(&valid.provider);
            let has_key = !valid.api_key.is_empty();
            let is_builtin_local = is_local_embed_provider(&valid.provider);
            let is_local = is_builtin_local || is_loopback_endpoint_url(&valid.base_url);
            let effective_min_cosine = valid
                .min_cosine
                .unwrap_or_else(|| default_min_cosine_for_model(&valid.model));
            let min_cosine_source = if valid.min_cosine.is_some() {
                "explicit override"
            } else if is_e5_model_id(&valid.model) {
                "E5 family default"
            } else {
                "default"
            };
            let configured_prefix_mode = valid.prefix_mode.unwrap_or_default();
            let active_prefix_mode = resolve_embedding_prefix_mode(&valid.model, configured_prefix_mode);
            cfg.embeddings = Some(valid.clone());
            save_config(&config_path, &cfg)?;

            println!(
                "Saved local hybrid semantic search embeddings configuration to {}:",
                config_path.display()
            );
            println!("  Provider:    {label}");
            if is_builtin_local {
                let effective_idle = valid.idle_unload_secs.unwrap_or(DEFAULT_LOCAL_EMBED_IDLE_UNLOAD_SECS);
                let models_dir = resolve_models_cache_dir()?;
                let model_dir = model_dir_for_id(&models_dir, &valid.model)?;
                println!("  Model:       {}", valid.model);
                println!("  Model Cache: {}", model_dir.display());
                println!(
                    "  Idle Unload: {}",
                    if effective_idle == 0 {
                        "disabled (weights stay resident)".to_owned()
                    } else {
                        format!("{effective_idle}s inactivity")
                    }
                );
                println!("  Min Cosine:  {effective_min_cosine:.2} ({min_cosine_source})");
                println!("  Prefix Mode: {configured_prefix_mode} (active: {active_prefix_mode})");
            } else {
                println!("  Base URL:    {}", valid.base_url);
                println!("  Model:       {}", valid.model);
                println!("  Min Cosine:  {effective_min_cosine:.2} ({min_cosine_source})");
                println!("  Prefix Mode: {configured_prefix_mode} (active: {active_prefix_mode})");
                println!(
                    "  Auth:        {}",
                    if has_key {
                        "API key configured (stored locally only in 0600 config.json, NEVER sent to KB-RAG server)"
                    } else {
                        "none (local unauthenticated endpoint)"
                    }
                );
            }
            println!();
            println!(
                "{}",
                format_embeddings_privacy_notice(&valid.provider, &valid.base_url, is_local)
            );
            Ok(())
        }

        Commands::EnableSemantic(args) => {
            let EnableSemanticArgs {
                model,
                min_cosine,
                prefix_mode,
                idle_unload_secs,
                hf_endpoint,
                download_only,
                no_download,
                force_download,
            } = *args;
            if !LOCAL_EMBED_FEATURE_ENABLED {
                return Err(local_embed_unavailable_error());
            }
            let parsed_prefix_mode = prefix_mode
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::parse::<EmbeddingPrefixMode>)
                .transpose()?;
            let emb_cfg = AgentEmbeddingsConfig {
                provider: LOCAL_EMBED_PROVIDER_ID.to_owned(),
                base_url: String::new(),
                model,
                api_key: String::new(),
                min_cosine,
                prefix_mode: parsed_prefix_mode,
                idle_unload_secs: Some(idle_unload_secs),
            }
            .normalized_and_validated()?;

            let models_dir = resolve_models_cache_dir()?;
            let hf_url = hf_endpoint
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(DEFAULT_HF_HUB_BASE_URL);

            if !no_download {
                println!(
                    "Preparing pure-Rust on-device embedding model '{}' in {}...",
                    emb_cfg.model,
                    models_dir.display()
                );
                let files = ensure_model_files(&emb_cfg.model, &models_dir, hf_url, force_download, false).await?;
                let total_mb = files.total_bytes() as f64 / (1024.0 * 1024.0);
                if files.downloaded_any {
                    println!(
                        "Downloaded & verified '{}' ({total_mb:.1} MiB) at {} (ready for 100% offline use).",
                        files.model_id,
                        files.model_dir.display()
                    );
                } else {
                    println!(
                        "Reusing cached '{}' ({total_mb:.1} MiB) at {} (0 network bytes transferred).",
                        files.model_id,
                        files.model_dir.display()
                    );
                }
            }

            let effective_min_cosine = emb_cfg
                .min_cosine
                .unwrap_or_else(|| default_min_cosine_for_model(&emb_cfg.model));
            let configured_prefix_mode = emb_cfg.prefix_mode.unwrap_or_default();
            let active_prefix_mode = resolve_embedding_prefix_mode(&emb_cfg.model, configured_prefix_mode);

            if !download_only {
                if config_path.exists() {
                    let mut cfg = load_config(&config_path)?;
                    cfg.embeddings = Some(emb_cfg.clone());
                    save_config(&config_path, &cfg)?;
                    println!(
                        "Enabled built-in on-device semantic search in {}:",
                        config_path.display()
                    );
                } else {
                    println!(
                        "Model ready for standalone zero-cloud MCP mode (no {} found; nothing written to config.json).",
                        config_path.display()
                    );
                    println!("Run MCP with built-in on-device embeddings via:");
                    println!("  kb-rag-agent mcp --local-embed --vault /path/to/vault");
                    println!("Or set `KB_RAG_AGENT_EMBEDDINGS_PROVIDER=local` in your MCP client config.");
                }
            }

            println!("  Provider:    {}", embedding_provider_display_label(&emb_cfg.provider));
            println!("  Model:       {}", emb_cfg.model);
            println!("  Min Cosine:  {effective_min_cosine:.2}");
            println!("  Prefix Mode: {configured_prefix_mode} (active: {active_prefix_mode})");
            println!(
                "  Idle Unload: {}",
                if idle_unload_secs == 0 {
                    "disabled (weights stay resident)".to_owned()
                } else {
                    format!("{idle_unload_secs}s inactivity")
                }
            );
            println!();
            println!("{}", format_embeddings_privacy_notice(&emb_cfg.provider, "", true));
            Ok(())
        }

        Commands::LoginOpenai(args) => {
            let LoginOpenaiArgs {
                model,
                reasoning_effort,
                base_url,
                device,
                manual,
                no_browser,
            } = *args;
            if !config_path.exists() {
                bail!(
                    "agent config not found at '{}'; run `kb-rag-agent link` first",
                    config_path.display()
                );
            }
            let mut cfg = load_config(&config_path)?;
            let existing_codex = cfg.llm.as_ref().filter(|llm| is_openai_codex_provider(&llm.provider));
            let resolved_base_url = validate_agent_llm_base_url(
                base_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| existing_codex.map(|c| c.base_url.as_str()).filter(|s| !s.is_empty()))
                    .unwrap_or(OPENAI_CODEX_DEFAULT_BASE_URL),
            )?;
            let resolved_model = validate_agent_llm_model(
                model
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| existing_codex.map(|c| c.model.as_str()).filter(|s| !s.is_empty()))
                    .unwrap_or(OPENAI_CODEX_DEFAULT_MODEL),
            )?;
            let resolved_reasoning_effort = validate_codex_reasoning_effort(
                reasoning_effort
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        existing_codex
                            .and_then(|c| c.reasoning_effort.as_deref())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    })
                    .unwrap_or(OPENAI_CODEX_DEFAULT_REASONING_EFFORT),
            )?;

            let oauth = run_codex_oauth_login(CodexLoginOptions {
                device_code: device,
                manual,
                no_browser,
                server_url: Some(cfg.server.clone()),
                model: Some(resolved_model.clone()),
                reasoning_effort: Some(resolved_reasoning_effort.clone()),
                ..CodexLoginOptions::default()
            })
            .await?;

            let valid = AgentLlmConfig {
                provider: OPENAI_CODEX_PROVIDER_ID.to_owned(),
                base_url: resolved_base_url,
                model: resolved_model,
                reasoning_effort: Some(resolved_reasoning_effort),
                api_key: String::new(),
                oauth: Some(oauth),
            }
            .normalized_and_validated()?;

            let label = provider_display_label(&valid.provider);
            cfg.llm = Some(valid.clone());
            save_config(&config_path, &cfg)?;

            println!();
            println!(
                "Signed in and saved local ChatGPT (Codex) OAuth configuration to {}:",
                config_path.display()
            );
            println!("  Provider:  {label}");
            println!("  Base URL:  {}", valid.base_url);
            println!("  Model:     {}", valid.model);
            if let Some(ref effort) = valid.reasoning_effort {
                println!("  Reasoning: {effort}");
            }
            println!("  Auth:      ChatGPT (Codex) OAuth (tokens stored locally only, never sent to KB-RAG server)");
            print_llm_apply_guidance(false);
            Ok(())
        }

        Commands::ServeOnce(args) => {
            let ServeOnceArgs {
                max_requests,
                timeout_secs,
                server,
                token,
                path,
                vault,
                ingest_mode,
                as_of_no_mtime_fallback,
            } = *args;
            #[inline(never)]
            #[allow(clippy::too_many_arguments)]
            fn boxed_serve_once(
                config_path: PathBuf,
                max_requests: usize,
                timeout_secs: u64,
                server: Option<String>,
                token: Option<String>,
                path: Option<PathBuf>,
                vault: Vec<String>,
                ingest_mode: Option<IngestMode>,
                as_of_no_mtime_fallback: Option<bool>,
            ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>>>> {
                Box::pin(async move {
                    let cfg = resolve_config(&config_path, server, token, path, vault)?;
                    let mounts = canonicalize_and_validate_mounts(&cfg.resolved_mounts()?)?;
                    let relay = build_optional_llm_relay(cfg.llm.as_ref(), Some(&config_path))?;
                    let relay_meta = relay.as_ref().map(|r| r.metadata()).unwrap_or_default();
                    let embeddings_runtime = build_optional_embeddings_runtime(cfg.embeddings.as_ref())?;
                    let effective_ingest_mode = ingest_mode.unwrap_or_else(|| cfg.effective_ingest_mode());
                    let effective_as_of_no_mtime_fallback =
                        as_of_no_mtime_fallback.unwrap_or_else(|| cfg.as_of_no_mtime_fallback_enabled());
                    let ingest_cache_dir = default_ingest_cache_dir().ok();
                    let local_adaptation = load_runtime_adaptation(&mounts, Some(&cfg));
                    let index =
                        SharedVaultIndex::load_mounts_with_ingest(&mounts, effective_ingest_mode, ingest_cache_dir)
                            .with_context(|| format!("failed to index vault(s): {}", format_mounts_summary(&mounts)))?
                            .with_embeddings(embeddings_runtime)
                            .with_as_of_no_mtime_fallback(effective_as_of_no_mtime_fallback)
                            .with_adaptation(local_adaptation);
                    let client = AgentClient::new(cfg.server.clone(), cfg.token.clone())?;
                    let snap = index.heartbeat_snapshot();
                    let sent_event_ids: Vec<String> =
                        snap.pending_index_updates.iter().map(|u| u.event_id.clone()).collect();
                    if let Ok(hb) = client
                        .heartbeat(&build_heartbeat_request(
                            snap.status,
                            snap.status_message,
                            snap.vault_revision,
                            snap.file_count,
                            snap.staged_note_count,
                            &relay_meta,
                            snap.pending_index_updates,
                        ))
                        .await
                    {
                        index.sync_revision_floor(hb.vault_revision);
                        index.acknowledge_index_updates(&sent_event_ids);
                    }

                    let tunnel = TunnelClient::new(cfg.server, cfg.token)?.with_llm_relay(relay);
                    let (shutdown_tx, shutdown_rx) = watch::channel(false);
                    let mut embed_handle = index.spawn_embedding_worker(shutdown_rx.clone());

                    let served = tokio::time::timeout(
                        Duration::from_secs(timeout_secs.max(1)),
                        tunnel.run_session(&index, Some(max_requests.max(1)), shutdown_rx),
                    )
                    .await
                    .context("serve-once timed out waiting for tunnel RPCs")??;

                    let _ = shutdown_tx.send(true);
                    if tokio::time::timeout(Duration::from_secs(2), &mut embed_handle)
                        .await
                        .is_err()
                    {
                        embed_handle.abort();
                    }
                    println!(
                        "Served {served} live tunnel RPCs (revision {}, {} files, {} staged)",
                        snap.vault_revision, snap.file_count, snap.staged_note_count
                    );
                    Ok(())
                })
            }
            boxed_serve_once(
                config_path,
                max_requests,
                timeout_secs,
                server,
                token,
                path,
                vault,
                ingest_mode,
                as_of_no_mtime_fallback,
            )
            .await
        }

        Commands::Run(args) => {
            let RunArgs {
                heartbeat_secs,
                auto_update,
                no_auto_update,
                server,
                token,
                path,
                vault,
                ingest_mode,
                as_of_no_mtime_fallback,
            } = *args;
            #[inline(never)]
            #[allow(clippy::too_many_arguments)]
            fn boxed_run(
                config_path: PathBuf,
                heartbeat_secs: u64,
                auto_update: bool,
                no_auto_update: bool,
                server: Option<String>,
                token: Option<String>,
                path: Option<PathBuf>,
                vault: Vec<String>,
                ingest_mode: Option<IngestMode>,
                as_of_no_mtime_fallback: Option<bool>,
            ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>>>> {
                Box::pin(async move {
                    let cfg = resolve_config(&config_path, server, token, path, vault)?;
                    let active_mounts = canonicalize_and_validate_mounts(&cfg.resolved_mounts()?)?;
                    let mounts_summary = format_mounts_summary(&active_mounts);
                    let relay = build_optional_llm_relay(cfg.llm.as_ref(), Some(&config_path))?;
                    let embeddings_runtime = build_optional_embeddings_runtime(cfg.embeddings.as_ref())?;
                    let effective_ingest_mode = ingest_mode.unwrap_or_else(|| cfg.effective_ingest_mode());
                    let effective_as_of_no_mtime_fallback =
                        as_of_no_mtime_fallback.unwrap_or_else(|| cfg.as_of_no_mtime_fallback_enabled());
                    let ingest_cache_dir = default_ingest_cache_dir().ok();
                    let local_adaptation = load_runtime_adaptation(&active_mounts, Some(&cfg));
                    let index = SharedVaultIndex::load_mounts_with_ingest(
                        &active_mounts,
                        effective_ingest_mode,
                        ingest_cache_dir,
                    )
                    .with_context(|| format!("failed to build local index for {mounts_summary}"))?
                    .with_embeddings(embeddings_runtime)
                    .with_as_of_no_mtime_fallback(effective_as_of_no_mtime_fallback)
                    .with_adaptation(local_adaptation);
                    let watch_paths = index.canonical_roots();
                    let http_client = AgentClient::new(cfg.server.clone(), cfg.token.clone())?;
                    let inflight_tracker = InflightRpcTracker::new();
                    let (update_trigger_tx, mut update_trigger_rx) = mpsc::channel::<UpdateTriggerRequest>(4);
                    let tunnel = TunnelClient::new(cfg.server.clone(), cfg.token.clone())?
                        .with_llm_relay(relay)
                        .with_inflight_tracker(Arc::clone(&inflight_tracker))
                        .with_update_trigger(Some(update_trigger_tx));

                    let current_exe = std::env::current_exe().ok();
                    let current_platform = AgentPlatform::current();
                    let in_docker = is_running_in_docker();
                    let auto_update_enabled = resolve_idle_auto_update_enabled(
                        cfg.auto_update,
                        auto_update,
                        no_auto_update,
                        in_docker,
                        current_platform.is_some(),
                        current_exe.is_some(),
                    );
                    let started_at = Instant::now();
                    let mut old_cleaned_up = false;
                    let mut failed_update_versions: HashSet<String> =
                        current_exe.as_deref().map(load_failed_versions).unwrap_or_default();
                    let mut update_in_progress = false;
                    let mut pending_auto_update: Option<(String, tokio::time::Instant)> = None;
                    let mut pending_restart_update: Option<StagedUpdate> = None;
                    let (staged_tx, mut staged_rx) =
                        mpsc::channel::<std::result::Result<StagedUpdate, (String, anyhow::Error)>>(2);
                    let (trigger_check_tx, mut trigger_check_rx) = mpsc::channel::<CompletedRemoteUpdateCheck>(4);

                    let snap = index.heartbeat_snapshot();
                    let initial_relay_meta = tunnel.llm_relay_metadata();
                    let initial_event_ids: Vec<String> =
                        snap.pending_index_updates.iter().map(|u| u.event_id.clone()).collect();
                    match http_client
                        .heartbeat(&build_heartbeat_request(
                            snap.status,
                            snap.status_message,
                            snap.vault_revision,
                            snap.file_count,
                            snap.staged_note_count,
                            &initial_relay_meta,
                            snap.pending_index_updates,
                        ))
                        .await
                    {
                        Ok(hb) => {
                            index.sync_revision_floor(hb.vault_revision);
                            index.acknowledge_index_updates(&initial_event_ids);
                            maybe_schedule_auto_update(
                                &hb,
                                auto_update_enabled,
                                update_in_progress,
                                &failed_update_versions,
                                &mut pending_auto_update,
                            );
                        }
                        Err(err) => {
                            warn!(error = %err, "initial heartbeat failed; tunnel will keep retrying");
                        }
                    }

                    let (fs_tx, mut fs_rx) = mpsc::channel::<()>(16);
                    let mut debouncer = match start_vault_watcher(&watch_paths, fs_tx.clone()) {
                        Ok(d) => Some(d),
                        Err(err) => {
                            warn!(
                                error = %err,
                                mounts = %mounts_summary,
                                "filesystem watcher unavailable; falling back to periodic re-index on heartbeat ticks"
                            );
                            None
                        }
                    };

                    let (cfg_tx, mut cfg_rx) = mpsc::channel::<()>(8);
                    let mut cfg_debouncer = match start_config_watcher(&config_path, cfg_tx.clone()) {
                        Ok(d) => Some(d),
                        Err(err) => {
                            warn!(
                                error = %err,
                                config = %config_path.display(),
                                "config watcher unavailable; falling back to periodic config polling for LLM hot-reload"
                            );
                            None
                        }
                    };
                    let mut last_seen_config_hash = read_config_file_hash(&config_path).ok().flatten();
                    let mut last_seen_adaptation_hash = read_runtime_adaptation_file_hash(&active_mounts, Some(&cfg));
                    let (relay_hb_tx, mut relay_hb_rx) = mpsc::channel::<(Vec<String>, Result<HeartbeatResponse>)>(4);
                    let mut relay_heartbeat_in_flight = false;
                    let mut relay_heartbeat_dirty = false;
                    let mut last_config_reload_error: Option<String> = None;
                    let mut last_warned_mounts: Option<ConfigMountsReloadStatus> = None;

                    let (shutdown_tx, shutdown_rx) = watch::channel(false);
                    let mut embed_handle = index.spawn_embedding_worker(shutdown_rx.clone());
                    let tunnel_handle = tokio::spawn({
                        let tunnel = tunnel.clone();
                        let index = index.clone();
                        let shutdown_rx = shutdown_rx.clone();
                        async move {
                            tunnel.run_forever(&index, shutdown_rx).await;
                        }
                    });

                    info!(
                        version = AGENT_VERSION,
                        vault = %cfg.vault_path.display(),
                        mounts = %mounts_summary,
                        server = %cfg.server,
                        revision = snap.vault_revision,
                        file_count = snap.file_count,
                        staged_note_count = snap.staged_note_count,
                        heartbeat_secs,
                        auto_update = auto_update_enabled,
                        "kb-rag-agent serving live zero-retention tunnel"
                    );

                    let mut hb_interval = tokio::time::interval(Duration::from_secs(heartbeat_secs.max(5)));
                    hb_interval.tick().await;
                    let mut cfg_poll_interval = tokio::time::interval(CONFIG_RELOAD_POLL_INTERVAL);
                    cfg_poll_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    cfg_poll_interval.tick().await;

                    // Pin the shutdown listener ONCE outside the loop so Unix SIGTERM signals are never
                    // lost while another tokio::select! branch is executing.
                    let shutdown = shutdown_signal();
                    tokio::pin!(shutdown);

                    loop {
                        tokio::select! {
                            Some(()) = fs_rx.recv() => {
                                while fs_rx.try_recv().is_ok() {}
                                let idx_clone = index.clone();
                                match tokio::task::spawn_blocking(move || idx_clone.reload()).await {
                                    Ok(Ok(true)) => {
                                        let snap = index.heartbeat_snapshot();
                                        info!(
                                            revision = snap.vault_revision,
                                            file_count = snap.file_count,
                                            staged_note_count = snap.staged_note_count,
                                            "local vault index updated"
                                        );
                                        if relay_heartbeat_in_flight {
                                            relay_heartbeat_dirty = true;
                                        } else {
                                            relay_heartbeat_in_flight = true;
                                            spawn_immediate_relay_heartbeat(&http_client, &index, &tunnel, &relay_hb_tx);
                                        }
                                    }
                                    Ok(Ok(false)) => {}
                                    Ok(Err(ScanError::MountUnavailable(reason))) => {
                                        warn!(reason = %reason, "vault mount unavailable; reporting to server");
                                        let live_relay_meta = tunnel.llm_relay_metadata();
                                        let _ = http_client
                                            .heartbeat(&build_heartbeat_request(
                                                "mount_unavailable".to_owned(),
                                                Some(reason),
                                                index.status_snapshot().2,
                                                0,
                                                0,
                                                &live_relay_meta,
                                                Vec::new(),
                                            ))
                                            .await;
                                    }
                                    Ok(Err(err)) => {
                                        error!(error = %err, "local vault re-index failed");
                                    }
                                    Err(err) => {
                                        error!(error = %err, "reindex task panicked");
                                    }
                                }
                            }
                            Some(()) = cfg_rx.recv() => {
                                while cfg_rx.try_recv().is_ok() {}
                                sync_llm_config_hot_reload(
                                    &config_path,
                                    &active_mounts,
                                    &tunnel,
                                    &index,
                                    &http_client,
                                    &relay_hb_tx,
                                    &mut last_seen_config_hash,
                                    &mut last_seen_adaptation_hash,
                                    &mut relay_heartbeat_in_flight,
                                    &mut relay_heartbeat_dirty,
                                    &mut last_config_reload_error,
                                    &mut last_warned_mounts,
                                )
                                .await;
                            }
                            _ = cfg_poll_interval.tick() => {
                                if cfg_debouncer.is_none()
                                    && config_path.parent().is_some_and(std::path::Path::exists)
                                    && let Ok(new_debouncer) = start_config_watcher(&config_path, cfg_tx.clone())
                                {
                                    cfg_debouncer = Some(new_debouncer);
                                }
                                sync_llm_config_hot_reload(
                                    &config_path,
                                    &active_mounts,
                                    &tunnel,
                                    &index,
                                    &http_client,
                                    &relay_hb_tx,
                                    &mut last_seen_config_hash,
                                    &mut last_seen_adaptation_hash,
                                    &mut relay_heartbeat_in_flight,
                                    &mut relay_heartbeat_dirty,
                                    &mut last_config_reload_error,
                                    &mut last_warned_mounts,
                                )
                                .await;
                            }
                            Some((sent_event_ids, hb_outcome)) = relay_hb_rx.recv() => {
                                relay_heartbeat_in_flight = false;
                                match hb_outcome {
                                    Ok(hb) => {
                                        index.sync_revision_floor(hb.vault_revision);
                                        index.acknowledge_index_updates(&sent_event_ids);
                                        maybe_schedule_auto_update(
                                            &hb,
                                            auto_update_enabled,
                                            update_in_progress,
                                            &failed_update_versions,
                                            &mut pending_auto_update,
                                        );
                                    }
                                    Err(err) => {
                                        warn!(
                                            error = %err,
                                            "immediate metadata heartbeat failed; next scheduled heartbeat will retry"
                                        );
                                    }
                                }
                                if relay_heartbeat_dirty {
                                    relay_heartbeat_dirty = false;
                                    relay_heartbeat_in_flight = true;
                                    spawn_immediate_relay_heartbeat(&http_client, &index, &tunnel, &relay_hb_tx);
                                }
                            }
                            _ = hb_interval.tick() => {
                                // Defer removing `<exe>.old` until healthy runtime exceeds the `<15s`
                                // crash auto-rollback window AND no self-update is currently downloading/staging.
                                if !old_cleaned_up && !update_in_progress && started_at.elapsed() >= OLD_BINARY_CLEANUP_DELAY {
                                    if let Some(ref exe) = current_exe {
                                        cleanup_old_binary(exe);
                                    }
                                    old_cleaned_up = true;
                                }

                                // Probe mount recovery when previously wedged in `mount_unavailable`:
                                // SMB/NFS unmount+remount stops `notify` watches, so retrying `reload()`
                                // and re-attaching the debouncer automatically recovers without restart.
                                if index.has_mount_error() || debouncer.is_none() {
                                    let was_mount_error = index.has_mount_error();
                                    let idx_clone = index.clone();
                                    match tokio::task::spawn_blocking(move || idx_clone.reload()).await {
                                        Ok(Ok(changed)) => {
                                            if was_mount_error {
                                                info!(mounts = %mounts_summary, "vault mount recovered; re-attaching filesystem watcher");
                                            } else if changed {
                                                let (_, _, rev, count) = index.status_snapshot();
                                                info!(revision = rev, file_count = count, "local vault index updated via polling");
                                            }
                                            if was_mount_error || debouncer.is_none() {
                                                match start_vault_watcher(&watch_paths, fs_tx.clone()) {
                                                    Ok(new_debouncer) => {
                                                        debouncer = Some(new_debouncer);
                                                    }
                                                    Err(err) => {
                                                        if was_mount_error {
                                                            debouncer = None;
                                                            warn!(error = %err, "failed to re-attach watcher after mount recovery; continuing with periodic polling");
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        Ok(Err(ScanError::MountUnavailable(reason))) => {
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

                                if relay_heartbeat_in_flight {
                                    relay_heartbeat_dirty = true;
                                } else {
                                    let snap = index.heartbeat_snapshot();
                                    let live_relay_meta = tunnel.llm_relay_metadata();
                                    let updates: Vec<_> = snap
                                        .pending_index_updates
                                        .into_iter()
                                        .take(kb_sync::protocol::MAX_HEARTBEAT_INDEX_UPDATES)
                                        .collect();
                                    let sent_event_ids: Vec<String> =
                                        updates.iter().map(|u| u.event_id.clone()).collect();
                                    match http_client
                                        .heartbeat(&build_heartbeat_request(
                                            snap.status,
                                            snap.status_message,
                                            snap.vault_revision,
                                            snap.file_count,
                                            snap.staged_note_count,
                                            &live_relay_meta,
                                            updates,
                                        ))
                                        .await
                                    {
                                        Ok(hb) => {
                                            index.sync_revision_floor(hb.vault_revision);
                                            index.acknowledge_index_updates(&sent_event_ids);
                                            maybe_schedule_auto_update(
                                                &hb,
                                                auto_update_enabled,
                                                update_in_progress,
                                                &failed_update_versions,
                                                &mut pending_auto_update,
                                            );
                                        }
                                        Err(err) => {
                                            warn!(error = %err, "heartbeat failed");
                                        }
                                    }
                                }
                            }
                            _ = wait_until_optional_deadline(pending_auto_update.as_ref().map(|(_, d)| *d)) => {
                                if let Some((target_ver, _)) = pending_auto_update.take() {
                                    if !auto_update_enabled || update_in_progress || failed_update_versions.contains(&target_ver) {
                                        continue;
                                    }
                                    if inflight_tracker.active_count() > 0 {
                                        pending_auto_update =
                                            Some((target_ver, tokio::time::Instant::now() + Duration::from_secs(5)));
                                        continue;
                                    }
                                    if let (Some(platform), Some(exe)) = (current_platform, current_exe.clone()) {
                                        update_in_progress = true;
                                        let client_clone = http_client.clone();
                                        let tx = staged_tx.clone();
                                        let ver_for_err = target_ver.clone();
                                        tokio::spawn(async move {
                                            match check_and_stage_update(&client_clone, platform, AGENT_VERSION, &exe, false).await {
                                                Ok(Some(staged)) => {
                                                    let _ = tx.send(Ok(staged)).await;
                                                }
                                                Ok(None) => {
                                                    let _ = tx
                                                        .send(Err((
                                                            ver_for_err,
                                                            anyhow::anyhow!("no newer verified update asset available"),
                                                        )))
                                                        .await;
                                                }
                                                Err(err) => {
                                                    let _ = tx.send(Err((ver_for_err, err))).await;
                                                }
                                            }
                                        });
                                    }
                                }
                            }
                            Some(req) = update_trigger_rx.recv() => {
                                dispatch_remote_update_check(
                                    &http_client,
                                    current_platform,
                                    current_exe.as_ref(),
                                    in_docker,
                                    auto_update_enabled,
                                    update_in_progress,
                                    &trigger_check_tx,
                                    req,
                                );
                            }
                            Some(completed) = trigger_check_rx.recv() => {
                                finalize_remote_update_trigger(
                                    &http_client,
                                    current_exe.as_ref(),
                                    &mut update_in_progress,
                                    &mut failed_update_versions,
                                    &mut pending_auto_update,
                                    &staged_tx,
                                    completed,
                                );
                            }
                            Some(outcome) = staged_rx.recv() => {
                                match outcome {
                                    Ok(staged) => {
                                        info!(
                                            from = AGENT_VERSION,
                                            to = %staged.target_version,
                                            active_rpcs = inflight_tracker.active_count(),
                                            "staged update passed SHA-256 and pre-flight checks; draining active RPCs"
                                        );
                                        let drained = inflight_tracker.wait_until_idle(RPC_DRAIN_TIMEOUT).await;
                                        if !drained {
                                            warn!(
                                                remaining_rpcs = inflight_tracker.active_count(),
                                                "RPC drain timeout reached; proceeding with binary swap"
                                            );
                                        }
                                        pending_restart_update = Some(staged);
                                        let _ = shutdown_tx.send(true);
                                        break;
                                    }
                                    Err((ver, err)) => {
                                        update_in_progress = false;
                                        if !ver.is_empty() {
                                            failed_update_versions.insert(ver.clone());
                                        }
                                        warn!(
                                            version = %ver,
                                            error = %err,
                                            "kb-rag-agent self-update aborted; skipping automatic retries for this version"
                                        );
                                    }
                                }
                            }
                            _ = &mut shutdown => {
                                info!("shutting down kb-rag-agent");
                                let _ = shutdown_tx.send(true);
                                break;
                            }
                        }
                    }

                    drop(cfg_debouncer);
                    drop(debouncer);
                    let _ = tokio::time::timeout(Duration::from_secs(5), tunnel_handle).await;
                    if tokio::time::timeout(Duration::from_secs(2), &mut embed_handle)
                        .await
                        .is_err()
                    {
                        embed_handle.abort();
                    }

                    if let Some(staged) = pending_restart_update {
                        record_pending_update_target(&staged.target_exe, &staged.target_version);
                        atomic_swap_binary(&staged.target_exe, &staged.staged_path)?;
                        let restart_args: Vec<OsString> = std::env::args_os().skip(1).collect();
                        restart_after_update(&staged.target_exe, &restart_args)?;
                    }
                    Ok(())
                })
            }
            boxed_run(
                config_path,
                heartbeat_secs,
                auto_update,
                no_auto_update,
                server,
                token,
                path,
                vault,
                ingest_mode,
                as_of_no_mtime_fallback,
            )
            .await
        }

        Commands::Update {
            check,
            force,
            sha256sums,
            server,
            token,
            repo,
            github_api_base,
        } => {
            let source = resolve_update_source(&config_path, server, token, github_api_base, repo)?;
            let platform = AgentPlatform::current().context(
                "self-update is only available for prebuilt macOS (aarch64/x86_64), Linux (x86_64/aarch64), and Windows (x86_64) binaries",
            )?;
            if is_running_in_docker() && !check && !force {
                bail!(
                    "auto-update is disabled inside Docker containers; pull the latest ghcr.io/knowledge-base-rag/kb-rag-agent image instead (or pass --force)"
                );
            }

            let sha256sums_manifest = match sha256sums.as_deref() {
                Some(path) => Some(read_sha256sums_file(path)?),
                None => None,
            };

            enum ResolvedUpdateTarget {
                Server {
                    client: AgentClient,
                    meta: AgentUpdateCheckResponse,
                },
                GitHub {
                    client: GitHubReleaseClient,
                    update: kb_agent::updater::GitHubReleaseUpdate,
                },
            }

            let target = match source {
                UpdateSource::Server { server_url, token } => {
                    let client = AgentClient::new(server_url, token)?;
                    let meta = client.check_update(platform).await?;
                    ResolvedUpdateTarget::Server { client, meta }
                }
                UpdateSource::GitHubReleases { api_base, repo } => {
                    let client = GitHubReleaseClient::new_allowing_loopback_http(&api_base, &repo)?;
                    let update = client.check_update(platform).await?;
                    ResolvedUpdateTarget::GitHub { client, update }
                }
            };

            let (meta, unavailable_msg, source_label, restart_hint) = match &target {
                ResolvedUpdateTarget::Server { meta, .. } => (
                    meta,
                    format!(
                        "No verified update release is available on the server for {} (current: v{}).",
                        platform.as_str(),
                        AGENT_VERSION
                    ),
                    "server update metadata",
                    "Restart any running agent service to apply.",
                ),
                ResolvedUpdateTarget::GitHub { client, update } => (
                    &update.check,
                    format!(
                        "No verified update release is available on GitHub Releases ({}) for {} (current: v{}).",
                        client.repo(),
                        platform.as_str(),
                        AGENT_VERSION
                    ),
                    "GitHub release metadata",
                    "Restart any running MCP client or agent service to apply.",
                ),
            };

            if !meta.available {
                println!("{unavailable_msg}");
                return Ok(());
            }

            let latest = meta
                .latest_version
                .as_deref()
                .with_context(|| format!("{source_label} missing latest_version"))?;
            let newer = is_newer_version(AGENT_VERSION, latest);

            if check {
                if let Some(manifest) = sha256sums_manifest.as_deref() {
                    let _ = resolve_expected_sha256(meta, Some(platform.updater_asset_name()), Some(manifest))?;
                }
                if newer {
                    println!(
                        "Update available: v{} -> v{} (asset: {}, sha256: {})",
                        AGENT_VERSION,
                        latest,
                        meta.asset_name.as_deref().unwrap_or("unknown"),
                        meta.sha256.as_deref().unwrap_or("unknown")
                    );
                } else {
                    println!("kb-rag-agent v{AGENT_VERSION} is up to date (latest: v{latest}).");
                }
                return Ok(());
            }

            if !force && !newer {
                println!("kb-rag-agent v{AGENT_VERSION} is already up to date (latest: v{latest}).");
                return Ok(());
            }

            let current_exe = std::env::current_exe().context("failed to locate current executable path")?;
            let staged = match &target {
                ResolvedUpdateTarget::Server { client, meta } => {
                    prepare_staged_update_with_sha256sums(
                        client,
                        meta,
                        AGENT_VERSION,
                        &current_exe,
                        force,
                        Some(platform.updater_asset_name()),
                        sha256sums_manifest.as_deref(),
                    )
                    .await?
                }
                ResolvedUpdateTarget::GitHub { client, update } => {
                    prepare_staged_update_from_github(
                        client,
                        update,
                        AGENT_VERSION,
                        &current_exe,
                        force,
                        Some(platform.updater_asset_name()),
                        sha256sums_manifest.as_deref(),
                    )
                    .await?
                }
            };
            atomic_swap_binary(&staged.target_exe, &staged.staged_path)?;
            println!(
                "Updated kb-rag-agent from v{} to v{} at {}. {restart_hint}",
                AGENT_VERSION,
                staged.target_version,
                staged.target_exe.display()
            );
            Ok(())
        }

        Commands::InitStaging { vault, force } => {
            let vault_path = resolve_staging_vault_path(&config_path, vault.as_deref())?;
            let report = init_staging(&vault_path, force)?;
            println!(
                "Local staging workflow ready in '{}':\n  - {} ({})\n  - {} ({})\n  - {} ({})\n\nDrop raw files in _inbox/, save AI-converted drafts in _staging/ with `review_status: pending`, then move reviewed notes out of _staging/ and set `review_status: approved` (or remove the line) to index automatically.",
                report.vault_root.display(),
                report.inbox_dir.display(),
                if report.inbox_created { "created" } else { "exists" },
                report.staging_dir.display(),
                if report.staging_created { "created" } else { "exists" },
                report.prompt_path.display(),
                if report.prompt_written { "written" } else { "preserved" },
            );
            Ok(())
        }

        Commands::Ingest { action } => match action {
            IngestCommands::Run {
                vault,
                source,
                mode,
                json,
            } => {
                let vault_path = resolve_staging_vault_path(&config_path, vault.as_deref())?;
                let cache_dir = default_ingest_cache_dir().ok();
                let report = ingest_vault_documents(&vault_path, source.as_deref(), mode, cache_dir.as_deref())?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!(
                        "Ingested {} document(s) in '{}' (mode: {}): {} verified, {} needs_review, {} rejected ({} staged, {} cached).",
                        report.processed,
                        report.vault_root.display(),
                        report.mode,
                        report.verified,
                        report.needs_review,
                        report.rejected,
                        report.staged,
                        report.cached
                    );
                    for item in &report.outcomes {
                        let flags = if item.risk_flags.is_empty() {
                            String::new()
                        } else {
                            let joined = item.risk_flags.iter().map(|f| f.as_str()).collect::<Vec<_>>().join(",");
                            format!(" flags=[{joined}]")
                        };
                        let dest = item
                            .staging_rel_path
                            .as_deref()
                            .map(|p| format!(" -> {p}"))
                            .unwrap_or_default();
                        let reason = item
                            .rejection_reason
                            .as_deref()
                            .map(|r| format!(" ({r})"))
                            .unwrap_or_default();
                        println!(
                            "  - {} [{}] status={} verified={:?} needs_review={:?}{flags}{dest}{reason}",
                            item.source_rel_path,
                            item.source_type,
                            item.status,
                            item.verified_units,
                            item.needs_review_units
                        );
                    }
                }
                Ok(())
            }
            IngestCommands::Status { vault, json } => {
                let vault_path = resolve_staging_vault_path(&config_path, vault.as_deref())?;
                let cache_dir = default_ingest_cache_dir().ok();
                let report = ingest_status(&vault_path, cache_dir.as_deref())?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!(
                        "Ingest status for '{}': {} document(s) ({} approved, {} pending_review, {} stale, {} uningested).",
                        report.vault_root.display(),
                        report.documents.len(),
                        report.approved_count,
                        report.pending_staging_count,
                        report.stale_count,
                        report.uningested_count
                    );
                    for doc in &report.documents {
                        println!(
                            "  - {} [{}] state={} cached={}{}",
                            doc.source_rel_path,
                            doc.source_type,
                            doc.state,
                            doc.cached,
                            if doc.risk_flags.is_empty() {
                                String::new()
                            } else {
                                format!(" flags=[{}]", doc.risk_flags.join(","))
                            }
                        );
                    }
                }
                Ok(())
            }
            IngestCommands::Approve {
                staging_rel_path,
                vault,
                dest,
                allow_partial_verified,
                json,
            } => {
                let vault_path = resolve_staging_vault_path(&config_path, vault.as_deref())?;
                let report =
                    approve_staging_draft(&vault_path, &staging_rel_path, dest.as_deref(), allow_partial_verified)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!(
                        "Approved '{}' -> '{}' ({} bytes{}).",
                        report.staging_rel_path,
                        report.approved_rel_path,
                        report.bytes_written,
                        if report.partial_verified {
                            ", partial-verified with abstention stubs"
                        } else {
                            ""
                        }
                    );
                }
                Ok(())
            }
        },

        Commands::Mcp(args) => {
            let McpArgs {
                vault,
                path,
                ingest_mode,
                vault_scope,
                instructions,
                as_of_no_mtime_fallback,
                exclude_glob,
                local_embed,
            } = *args;
            #[inline(never)]
            #[allow(clippy::too_many_arguments)]
            fn boxed_mcp(
                config_path: PathBuf,
                vault: Vec<String>,
                path: Option<PathBuf>,
                ingest_mode: Option<IngestMode>,
                vault_scope: CliMcpVaultScope,
                instructions: Option<String>,
                as_of_no_mtime_fallback: Option<bool>,
                exclude_glob: Vec<String>,
                local_embed: bool,
            ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>>>> {
                Box::pin(async move {
                    if local_embed && !LOCAL_EMBED_FEATURE_ENABLED {
                        return Err(local_embed_unavailable_error());
                    }
                    let instructions = match instructions {
                        Some(raw) => {
                            let trimmed = raw.trim();
                            if trimmed.is_empty() {
                                bail!("--instructions must not be empty");
                            }
                            Some(trimmed.to_owned())
                        }
                        None => None,
                    };
                    let exclude_globs = parse_exclude_globs(&exclude_glob)?;
                    let mcp_config = McpServerConfig {
                        vault_scope: vault_scope.into(),
                        instructions,
                    };
                    let mounts = resolve_mcp_mounts(&config_path, path, vault)?;
                    let mounts_summary = format_mounts_summary(&mounts);
                    let persisted_cfg = if config_path.exists() {
                        load_config(&config_path).ok()
                    } else {
                        None
                    };
                    let persisted_embeddings = persisted_cfg.as_ref().and_then(|c| c.embeddings.clone());
                    let effective_ingest_mode = ingest_mode
                        .or_else(|| persisted_cfg.as_ref().and_then(|c| c.ingest_mode))
                        .unwrap_or_default();
                    let effective_as_of_no_mtime_fallback = as_of_no_mtime_fallback.unwrap_or_else(|| {
                        persisted_cfg
                            .as_ref()
                            .is_some_and(AgentConfig::as_of_no_mtime_fallback_enabled)
                    });
                    let resolved_embeddings = if local_embed {
                        resolve_local_embed_cli_override(persisted_embeddings)
                    } else {
                        resolve_embeddings_from_env(persisted_embeddings)
                    };
                    let embeddings_runtime = match build_optional_embeddings_runtime(resolved_embeddings.as_ref()) {
                        Ok(rt) => rt,
                        Err(err) => {
                            if local_embed {
                                return Err(err);
                            }
                            warn!(error = %err, "invalid local embeddings config for MCP; continuing in pure BM25 mode");
                            None
                        }
                    };

                    let ingest_cache_dir = default_ingest_cache_dir().ok();
                    let local_adaptation = load_runtime_adaptation(&mounts, persisted_cfg.as_ref());
                    let index = SharedVaultIndex::load_mounts_with_options(
                        &mounts,
                        effective_ingest_mode,
                        ingest_cache_dir,
                        exclude_globs,
                    )
                    .with_context(|| format!("failed to load local vault index from {mounts_summary}"))?
                    .with_embeddings(embeddings_runtime)
                    .with_as_of_no_mtime_fallback(effective_as_of_no_mtime_fallback)
                    .with_adaptation(local_adaptation);
                    let watch_paths = index.canonical_roots();
                    let status = index.mcp_status();
                    info!(
                        vault = %status.vault_root,
                        mounts = %mounts_summary,
                        notes = status.indexed_note_count,
                        revision = status.vault_revision,
                        excluded_secrets = status.excluded_secret_file_count,
                        staging_files = status.staging_file_count,
                        "kb-rag-agent local stdio MCP server ready"
                    );

                    let (fs_tx, mut fs_rx) = mpsc::channel::<()>(16);
                    let mut debouncer = match start_vault_watcher_with_debounce(
                        &watch_paths,
                        fs_tx.clone(),
                        Duration::from_millis(200),
                    ) {
                        Ok(d) => Some(d),
                        Err(err) => {
                            warn!(
                                error = %err,
                                "failed to start filesystem watcher for MCP mode; falling back to on-demand incremental rescan"
                            );
                            None
                        }
                    };
                    let watcher_active = Arc::new(AtomicBool::new(debouncer.is_some()));

                    let (watch_shutdown_tx, mut watch_shutdown_rx) = watch::channel(false);
                    let mut embed_handle = index.spawn_embedding_worker(watch_shutdown_rx.clone());
                    let watch_index = index.clone();
                    let watch_active_flag = Arc::clone(&watcher_active);
                    let watch_vault_paths = watch_paths.clone();
                    let watch_mounts_summary = mounts_summary.clone();
                    let watch_task = tokio::spawn(async move {
                        let mut recovery_interval = tokio::time::interval(Duration::from_secs(5));
                        recovery_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                        recovery_interval.tick().await;

                        loop {
                            tokio::select! {
                                biased;
                                _ = watch_shutdown_rx.changed() => {
                                    if *watch_shutdown_rx.borrow() {
                                        break;
                                    }
                                }
                                maybe_evt = fs_rx.recv() => {
                                    if maybe_evt.is_none() {
                                        debouncer = None;
                                        watch_active_flag.store(false, Ordering::Relaxed);
                                        break;
                                    }
                                    while fs_rx.try_recv().is_ok() {}
                                    let idx = watch_index.clone();
                                    match tokio::task::spawn_blocking(move || idx.reload()).await {
                                        Ok(Ok(true)) => {
                                            let snap = watch_index.mcp_status();
                                            info!(
                                                revision = snap.vault_revision,
                                                notes = snap.indexed_note_count,
                                                "MCP local vault index incrementally refreshed"
                                            );
                                        }
                                        Ok(Ok(false)) => {}
                                        Ok(Err(ScanError::MountUnavailable(reason))) => {
                                            debouncer = None;
                                            watch_active_flag.store(false, Ordering::Relaxed);
                                            warn!(reason = %reason, "MCP vault mount became unavailable; will retry watcher attachment");
                                        }
                                        Ok(Err(err)) => {
                                            warn!(error = %err, "MCP local vault incremental refresh failed");
                                        }
                                        Err(err) => {
                                            error!(error = %err, "MCP refresh task panicked");
                                        }
                                    }
                                }
                                _ = recovery_interval.tick() => {
                                    if watch_index.has_mount_error() || debouncer.is_none() {
                                        let idx = watch_index.clone();
                                        match tokio::task::spawn_blocking(move || idx.reload()).await {
                                            Ok(Ok(_)) => {
                                                match start_vault_watcher_with_debounce(
                                                    &watch_vault_paths,
                                                    fs_tx.clone(),
                                                    Duration::from_millis(200),
                                                ) {
                                                    Ok(new_debouncer) => {
                                                        debouncer = Some(new_debouncer);
                                                        watch_active_flag.store(true, Ordering::Relaxed);
                                                        info!(mounts = %watch_mounts_summary, "MCP vault watcher recovered and re-attached");
                                                    }
                                                    Err(err) => {
                                                        debouncer = None;
                                                        watch_active_flag.store(false, Ordering::Relaxed);
                                                        warn!(error = %err, "MCP failed to re-attach filesystem watcher; continuing with on-demand refresh");
                                                    }
                                                }
                                            }
                                            Ok(Err(ScanError::MountUnavailable(_))) => {
                                                debouncer = None;
                                                watch_active_flag.store(false, Ordering::Relaxed);
                                            }
                                            Ok(Err(err)) => {
                                                warn!(error = %err, "MCP recovery reload failed");
                                            }
                                            Err(err) => {
                                                error!(error = %err, "MCP recovery reload task panicked");
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        drop(debouncer);
                        watch_active_flag.store(false, Ordering::Relaxed);
                    });

                    let stdin = tokio::io::BufReader::new(
                        spawn_detached_stdin().context("failed to spawn detached MCP stdin reader")?,
                    );
                    let stdout = tokio::io::stdout();
                    let result = tokio::select! {
                        res = run_stdio_server_with_config(index, watcher_active, mcp_config, stdin, stdout) => res,
                        _ = shutdown_signal() => {
                            info!("received shutdown signal; stopping MCP stdio server");
                            Ok(())
                        }
                    };

                    let _ = watch_shutdown_tx.send(true);
                    let _ = tokio::time::timeout(Duration::from_secs(2), watch_task).await;
                    if tokio::time::timeout(Duration::from_secs(2), &mut embed_handle)
                        .await
                        .is_err()
                    {
                        embed_handle.abort();
                    }
                    info!("MCP watcher and embedding tasks stopped cleanly");
                    result
                })
            }
            boxed_mcp(
                config_path,
                vault,
                path,
                ingest_mode,
                vault_scope,
                instructions,
                as_of_no_mtime_fallback,
                exclude_glob,
                local_embed,
            )
            .await
        }

        Commands::Search(_) | Commands::Status(_) | Commands::Adaptation { .. } => {
            unreachable!("sync CLI commands are dispatched directly in main()")
        }
    }
}

fn run_search_command(config_path: &std::path::Path, args: SearchArgs) -> Result<()> {
    let SearchArgs {
        query,
        query_flag,
        vault,
        path,
        path_prefix,
        tag,
        frontmatter,
        as_of,
        as_of_field,
        limit,
        ingest_mode,
        as_of_no_mtime_fallback,
        exclude_glob,
        json,
    } = args;
    let query_str = query_flag
        .or(query)
        .map(|q| q.trim().to_owned())
        .filter(|q| !q.is_empty())
        .context("missing search query: pass positional QUERY or `--query <QUERY>`")?;
    let parsed_frontmatter = parse_frontmatter_filter_specs(&frontmatter)?;
    let exclude_globs = parse_exclude_globs(&exclude_glob)?;
    parse_as_of_cutoff(as_of.as_deref(), as_of_field.as_deref())
        .map_err(|msg| anyhow::anyhow!("invalid_args: {msg}"))?;
    let index = load_local_cli_index(
        config_path,
        path,
        vault,
        ingest_mode,
        as_of_no_mtime_fallback,
        exclude_globs,
    )?;

    let filters = SearchFilters {
        frontmatter: &parsed_frontmatter,
        as_of: as_of.as_deref(),
        as_of_field: as_of_field.as_deref(),
        strict_as_of: false,
    };
    let filters_active = filters.is_active();
    let result = index
        .mcp_search_with_filters(&query_str, path_prefix.as_deref(), tag.as_deref(), limit, filters)
        .map_err(|err| anyhow::anyhow!("{}: {}", err.code, err.message))?;

    if json {
        let payload = vault_search_json_payload(&result, filters_active);
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        print!("{}", format_search_human(&result));
    }
    Ok(())
}

fn run_status_command(config_path: &std::path::Path, args: StatusArgs) -> Result<()> {
    let StatusArgs {
        vault,
        path,
        frontmatter,
        as_of,
        as_of_field,
        ingest_mode,
        as_of_no_mtime_fallback,
        exclude_glob,
        json,
    } = args;
    let parsed_frontmatter = parse_frontmatter_filter_specs(&frontmatter)?;
    let exclude_globs = parse_exclude_globs(&exclude_glob)?;
    parse_as_of_cutoff(as_of.as_deref(), as_of_field.as_deref())
        .map_err(|msg| anyhow::anyhow!("invalid_args: {msg}"))?;
    let index = load_local_cli_index(
        config_path,
        path,
        vault,
        ingest_mode,
        as_of_no_mtime_fallback,
        exclude_globs,
    )?;

    let filters = SearchFilters {
        frontmatter: &parsed_frontmatter,
        as_of: as_of.as_deref(),
        as_of_field: as_of_field.as_deref(),
        strict_as_of: false,
    };
    let filters_active = filters.is_active();
    let filtered_note_count = if filters_active {
        Some(
            index
                .count_matching_notes(filters)
                .map_err(|err| anyhow::anyhow!("{}: {}", err.code, err.message))?,
        )
    } else {
        None
    };

    let snap = index.mcp_status();
    if json {
        let mut payload = vault_status_json_payload(&snap, false);
        if let (Some(filtered), Some(obj)) = (filtered_note_count, payload.as_object_mut()) {
            obj.insert(SEARCH_FILTERS_APPLIED_METADATA_KEY.to_owned(), serde_json::json!(true));
            obj.insert("filtered_note_count".to_owned(), serde_json::json!(filtered));
        }
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        print!("{}", format_status_human(&snap, AGENT_VERSION, filtered_note_count));
    }
    Ok(())
}

fn load_local_cli_index(
    config_path: &std::path::Path,
    path: Option<PathBuf>,
    vault: Vec<String>,
    ingest_mode: Option<IngestMode>,
    as_of_no_mtime_fallback: Option<bool>,
    exclude_globs: Vec<String>,
) -> Result<SharedVaultIndex> {
    let mounts = resolve_mcp_mounts(config_path, path, vault)?;
    let mounts_summary = format_mounts_summary(&mounts);
    let persisted_cfg = if config_path.exists() {
        load_config(config_path).ok()
    } else {
        None
    };
    let effective_ingest_mode = ingest_mode
        .or_else(|| persisted_cfg.as_ref().and_then(|c| c.ingest_mode))
        .unwrap_or_default();
    let effective_as_of_no_mtime_fallback = as_of_no_mtime_fallback.unwrap_or_else(|| {
        persisted_cfg
            .as_ref()
            .is_some_and(AgentConfig::as_of_no_mtime_fallback_enabled)
    });
    let ingest_cache_dir = default_ingest_cache_dir().ok();
    let local_adaptation = load_runtime_adaptation(&mounts, persisted_cfg.as_ref());
    let index =
        SharedVaultIndex::load_mounts_with_options(&mounts, effective_ingest_mode, ingest_cache_dir, exclude_globs)
            .with_context(|| format!("failed to load local vault index from {mounts_summary}"))?
            .with_as_of_no_mtime_fallback(effective_as_of_no_mtime_fallback)
            .with_adaptation(local_adaptation);
    Ok(index)
}

fn load_runtime_adaptation(mounts: &[VaultMount], persisted_cfg: Option<&AgentConfig>) -> Option<VaultAdaptationState> {
    let target_fp = vault_adaptation_fingerprint(mounts);
    let matching_cfg_adaptation = persisted_cfg
        .filter(|cfg| config_matches_vault_mounts(cfg, &target_fp))
        .and_then(|cfg| cfg.adaptation.as_ref());
    let state_dir = matching_cfg_adaptation.and_then(|a| a.state_dir.as_deref());
    let adaptation_dir = resolve_adaptation_dir(None, state_dir).ok()?;
    load_effective_adaptation(mounts, matching_cfg_adaptation, &adaptation_dir)
}

fn resolve_runtime_adaptation_state_path(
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

fn read_runtime_adaptation_file_hash(mounts: &[VaultMount], persisted_cfg: Option<&AgentConfig>) -> Option<[u8; 32]> {
    let path = resolve_runtime_adaptation_state_path(mounts, persisted_cfg)?;
    read_config_file_hash(&path).ok().flatten()
}

fn update_matching_config_adaptation(
    config_path: &std::path::Path,
    target_fingerprint: &str,
    enabled: bool,
    explicit_state_dir: Option<&std::path::Path>,
) -> Result<Option<AgentAdaptationConfig>> {
    if !config_path.exists() {
        return Ok(None);
    }
    let Ok(mut cfg) = load_config(config_path) else {
        return Ok(None);
    };
    if !config_matches_vault_mounts(&cfg, target_fingerprint) {
        return Ok(None);
    }
    let next_state_dir = explicit_state_dir
        .map(std::path::Path::to_path_buf)
        .or_else(|| cfg.adaptation.as_ref().and_then(|a| a.state_dir.clone()));
    let next_adapt = AgentAdaptationConfig {
        enabled,
        state_dir: next_state_dir,
    };
    cfg.adaptation = Some(next_adapt.clone());
    save_config(config_path, &cfg)?;
    Ok(Some(next_adapt))
}

fn run_adaptation_command(config_path: &std::path::Path, action: AdaptationCommands) -> Result<()> {
    let persisted_cfg = if config_path.exists() {
        load_config(config_path).ok()
    } else {
        None
    };

    let resolve_target =
        |target: &AdaptationTargetArgs| -> Result<(String, AdaptationStore, PathBuf, Option<AgentAdaptationConfig>)> {
            let mounts = resolve_mcp_mounts(config_path, target.path.clone(), target.vault.clone())?;
            let fingerprint = vault_adaptation_fingerprint(&mounts);
            let matching_cfg_adaptation = persisted_cfg
                .as_ref()
                .filter(|cfg| config_matches_vault_mounts(cfg, &fingerprint))
                .and_then(|cfg| cfg.adaptation.clone());
            let dir = resolve_adaptation_dir(
                target.adaptation_dir.as_deref(),
                matching_cfg_adaptation.as_ref().and_then(|a| a.state_dir.as_deref()),
            )?;
            let store = AdaptationStore::new(dir);
            let state_path = store.state_path(&fingerprint)?;
            Ok((fingerprint, store, state_path, matching_cfg_adaptation))
        };

    let env_override = parse_env_bool(std::env::var("KB_RAG_ADAPTATION_ENABLED").ok().as_deref());

    match action {
        AdaptationCommands::Status(target) => {
            let (fp, store, state_path, cfg_adapt) = resolve_target(&target)?;
            let state = store.load_strict(&fp)?;
            let report = build_status_report(&fp, &state_path, state.as_ref(), cfg_adapt.as_ref(), env_override);
            if target.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", format_adaptation_status_human(&report));
            }
            Ok(())
        }
        AdaptationCommands::Inspect(target) => {
            let (fp, store, state_path, cfg_adapt) = resolve_target(&target)?;
            let state = store.load_strict(&fp)?;
            let report = build_status_report(&fp, &state_path, state.as_ref(), cfg_adapt.as_ref(), env_override);
            if target.json {
                let payload = serde_json::json!({
                    "status": report,
                    "state": state,
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                print!("{}", format_adaptation_inspect_human(&report, state.as_ref()));
            }
            Ok(())
        }
        AdaptationCommands::Enable(target) => {
            let (fp, store, state_path, _) = resolve_target(&target)?;
            let mut state = store
                .load_strict(&fp)?
                .unwrap_or_else(|| VaultAdaptationState::new(fp.clone()));
            state.enabled = true;
            state.touch();
            store.save_atomic(&state)?;
            let next_cfg_adapt =
                update_matching_config_adaptation(config_path, &fp, true, target.adaptation_dir.as_deref())?;
            let report = build_status_report(&fp, &state_path, Some(&state), next_cfg_adapt.as_ref(), env_override);
            if target.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("Enabled opt-in local vault adaptation (100% on-device, 0 B uploaded).");
                print!("{}", format_adaptation_status_human(&report));
            }
            Ok(())
        }
        AdaptationCommands::Disable(target) => {
            let (fp, store, state_path, _) = resolve_target(&target)?;
            let mut state = store.load_strict(&fp)?;
            if let Some(ref mut existing) = state {
                existing.enabled = false;
                existing.touch();
                store.save_atomic(existing)?;
            }
            let next_cfg_adapt =
                update_matching_config_adaptation(config_path, &fp, false, target.adaptation_dir.as_deref())?;
            let report = build_status_report(&fp, &state_path, state.as_ref(), next_cfg_adapt.as_ref(), env_override);
            if target.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("Disabled local vault adaptation (vault files untouched; stored entries preserved).");
                print!("{}", format_adaptation_status_human(&report));
            }
            Ok(())
        }
        AdaptationCommands::Reset(target) => {
            let (fp, store, state_path, _) = resolve_target(&target)?;
            let removed = store.reset(&fp)?;
            let next_cfg_adapt =
                update_matching_config_adaptation(config_path, &fp, false, target.adaptation_dir.as_deref())?;
            let report = build_status_report(&fp, &state_path, None, next_cfg_adapt.as_ref(), env_override);
            if target.json {
                let payload = serde_json::json!({
                    "reset": true,
                    "state_file_removed": removed,
                    "status": report,
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                println!(
                    "Reset local vault adaptation ({}; vault files untouched).",
                    if removed {
                        "state file deleted"
                    } else {
                        "no state file existed"
                    }
                );
                print!("{}", format_adaptation_status_human(&report));
            }
            Ok(())
        }
        AdaptationCommands::GlossaryAdd {
            term,
            expansions,
            enable,
            target,
        } => {
            let (fp, store, state_path, mut cfg_adapt) = resolve_target(&target)?;
            let mut state = store
                .load_strict(&fp)?
                .unwrap_or_else(|| VaultAdaptationState::new(fp.clone()));
            let (canonical_term, added) = state.add_glossary_expansions(&term, &expansions)?;
            if enable {
                state.enabled = true;
                state.touch();
            }
            store.save_atomic(&state)?;
            if enable {
                cfg_adapt =
                    update_matching_config_adaptation(config_path, &fp, true, target.adaptation_dir.as_deref())?;
            }
            let report = build_status_report(&fp, &state_path, Some(&state), cfg_adapt.as_ref(), env_override);
            if target.json {
                let payload = serde_json::json!({
                    "term": canonical_term,
                    "added": added,
                    "expansions": state.glossary.get(&canonical_term),
                    "status": report,
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                let list = state
                    .glossary
                    .get(&canonical_term)
                    .map(|v| v.join(", "))
                    .unwrap_or_default();
                println!("Updated local glossary: {canonical_term} -> {list} ({added} added)");
                if !report.enabled {
                    println!(
                        "Note: local adaptation is currently disabled; run `kb-rag-agent adaptation enable` to activate."
                    );
                }
            }
            Ok(())
        }
        AdaptationCommands::GlossaryRemove {
            term,
            expansion,
            target,
        } => {
            let (fp, store, state_path, cfg_adapt) = resolve_target(&target)?;
            let mut state = store.load_strict(&fp)?;
            let removed = if let Some(ref mut existing) = state {
                let changed = existing.remove_glossary(&term, expansion.as_deref())?;
                if changed {
                    store.save_atomic(existing)?;
                }
                changed
            } else {
                // Validate input syntax even when no state file exists yet.
                let _ = VaultAdaptationState::new(fp.clone()).remove_glossary(&term, expansion.as_deref())?;
                false
            };
            let report = build_status_report(&fp, &state_path, state.as_ref(), cfg_adapt.as_ref(), env_override);
            if target.json {
                let payload = serde_json::json!({
                    "removed": removed,
                    "status": report,
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else if removed {
                println!("Removed local glossary entry for '{term}'.");
            } else {
                println!("No matching local glossary entry found for '{term}'.");
            }
            Ok(())
        }
        AdaptationCommands::HubPin {
            rel_path,
            weight,
            citations,
            note,
            enable,
            target,
        } => {
            let (fp, store, state_path, mut cfg_adapt) = resolve_target(&target)?;
            let mut state = store
                .load_strict(&fp)?
                .unwrap_or_else(|| VaultAdaptationState::new(fp.clone()));
            let canonical_path = state.pin_hub_note(&rel_path, weight, citations, note)?;
            if enable {
                state.enabled = true;
                state.touch();
            }
            store.save_atomic(&state)?;
            if enable {
                cfg_adapt =
                    update_matching_config_adaptation(config_path, &fp, true, target.adaptation_dir.as_deref())?;
            }
            let report = build_status_report(&fp, &state_path, Some(&state), cfg_adapt.as_ref(), env_override);
            if target.json {
                let payload = serde_json::json!({
                    "rel_path": canonical_path,
                    "entry": state.hub_notes.get(&canonical_path),
                    "status": report,
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                let entry = state.hub_notes.get(&canonical_path);
                println!(
                    "Pinned local hub note: {canonical_path} (weight={:.2}, citations={})",
                    entry.map_or(1.0, |e| e.weight),
                    entry.map_or(0, |e| e.citation_count)
                );
                if !report.enabled {
                    println!(
                        "Note: local adaptation is currently disabled; run `kb-rag-agent adaptation enable` to activate."
                    );
                }
            }
            Ok(())
        }
        AdaptationCommands::HubUnpin { rel_path, target } => {
            let (fp, store, state_path, cfg_adapt) = resolve_target(&target)?;
            let mut state = store.load_strict(&fp)?;
            let removed = if let Some(ref mut existing) = state {
                let changed = existing.unpin_hub_note(&rel_path)?;
                if changed {
                    store.save_atomic(existing)?;
                }
                changed
            } else {
                let _ = VaultAdaptationState::new(fp.clone()).unpin_hub_note(&rel_path)?;
                false
            };
            let report = build_status_report(&fp, &state_path, state.as_ref(), cfg_adapt.as_ref(), env_override);
            if target.json {
                let payload = serde_json::json!({
                    "removed": removed,
                    "status": report,
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else if removed {
                println!("Unpinned local hub note '{rel_path}'.");
            } else {
                println!("No pinned local hub note found for '{rel_path}'.");
            }
            Ok(())
        }
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = match signal(SignalKind::terminate()) {
            Ok(s) => Some(s),
            Err(err) => {
                warn!(error = %err, "failed to install SIGTERM handler; falling back to Ctrl+C only");
                None
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(s) = sigterm.as_mut() {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn format_llm_apply_guidance(cleared: bool) -> &'static str {
    if cleared {
        "Next steps:\n  \
         - If `kb-rag-agent run` is already running, it will apply this change automatically within a few seconds (restart it if running an older version).\n  \
         - Your web workspace will fall back to browser-side API keys (or the server default model if configured)."
    } else {
        "Next steps:\n  \
         - If `kb-rag-agent run` is already running, it will hot-reload this configuration automatically within a few seconds (restart it if running an older version).\n  \
         - Otherwise, start the agent with `kb-rag-agent run` to connect your vault and use this model across all devices."
    }
}

fn print_llm_apply_guidance(cleared: bool) {
    println!();
    println!("{}", format_llm_apply_guidance(cleared));
}

fn start_config_watcher(
    config_path: &std::path::Path,
    cfg_tx: mpsc::Sender<()>,
) -> Result<
    notify_debouncer_full::Debouncer<
        notify_debouncer_full::notify::RecommendedWatcher,
        notify_debouncer_full::RecommendedCache,
    >,
> {
    let parent = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."))
        .to_path_buf();
    let canonical_parent = std::fs::canonicalize(&parent).unwrap_or_else(|_| parent.clone());
    let target_name = config_path.file_name().map(OsString::from);

    let mut debouncer = new_debouncer(
        Duration::from_millis(250),
        None,
        move |result: notify_debouncer_full::DebounceEventResult| match result {
            Ok(events) => {
                let relevant = events.iter().any(|ev| {
                    ev.paths.is_empty()
                        || target_name.is_none()
                        || ev
                            .paths
                            .iter()
                            .any(|p| p.file_name() == target_name.as_deref() || p == &parent || p == &canonical_parent)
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
        .unwrap_or_else(|| std::path::Path::new("."));
    debouncer
        .watch(watch_dir, RecursiveMode::NonRecursive)
        .with_context(|| format!("failed to watch config directory '{}'", watch_dir.display()))?;

    Ok(debouncer)
}

enum ConfigLlmReloadOutcome {
    Unchanged,
    Updated(Arc<AgentLlmRelay>),
    Cleared,
    Error(String),
}

fn read_config_file_hash(config_path: &std::path::Path) -> io::Result<Option<[u8; 32]>> {
    match std::fs::read(config_path) {
        Ok(bytes) => Ok(Some(*blake3::hash(&bytes).as_bytes())),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ConfigMountsReloadStatus {
    Unchanged,
    Changed(Vec<VaultMount>),
    Invalid(String),
}

struct ConfigHotReloadEval {
    next_hash: Option<[u8; 32]>,
    llm_outcome: ConfigLlmReloadOutcome,
    mounts_status: ConfigMountsReloadStatus,
}

fn canonicalize_mounts_best_effort(mounts: Vec<VaultMount>) -> Vec<VaultMount> {
    mounts
        .into_iter()
        .map(|m| {
            let path = std::fs::canonicalize(&m.path)
                .map(clean_canonical_vault_path)
                .unwrap_or(m.path);
            VaultMount { name: m.name, path }
        })
        .collect()
}

fn evaluate_config_llm_reload(
    config_path: &std::path::Path,
    last_seen_hash: Option<[u8; 32]>,
    current_relay: Option<&AgentLlmRelay>,
    active_mounts: Option<&[VaultMount]>,
) -> ConfigHotReloadEval {
    let raw_bytes = match std::fs::read(config_path) {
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
                match build_optional_llm_relay(Some(&valid), Some(config_path)) {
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

fn spawn_immediate_relay_heartbeat(
    http_client: &AgentClient,
    index: &SharedVaultIndex,
    tunnel: &TunnelClient,
    relay_hb_tx: &mpsc::Sender<(Vec<String>, Result<HeartbeatResponse>)>,
) {
    let client = http_client.clone();
    let snap = index.heartbeat_snapshot();
    let live_relay_meta = tunnel.llm_relay_metadata();
    let updates: Vec<_> = snap
        .pending_index_updates
        .into_iter()
        .take(kb_sync::protocol::MAX_HEARTBEAT_INDEX_UPDATES)
        .collect();
    let sent_event_ids: Vec<String> = updates.iter().map(|u| u.event_id.clone()).collect();
    let tx = relay_hb_tx.clone();
    tokio::spawn(async move {
        let req = build_heartbeat_request(
            snap.status,
            snap.status_message,
            snap.vault_revision,
            snap.file_count,
            snap.staged_note_count,
            &live_relay_meta,
            updates,
        );
        let outcome = match tokio::time::timeout(Duration::from_secs(10), client.heartbeat(&req)).await {
            Ok(res) => res,
            Err(_) => Err(anyhow::anyhow!("immediate metadata heartbeat timed out after 10s")),
        };
        let _ = tx.send((sent_event_ids, outcome)).await;
    });
}

#[allow(clippy::too_many_arguments)]
async fn sync_llm_config_hot_reload(
    config_path: &std::path::Path,
    active_mounts: &[VaultMount],
    tunnel: &TunnelClient,
    index: &SharedVaultIndex,
    http_client: &AgentClient,
    relay_hb_tx: &mpsc::Sender<(Vec<String>, Result<HeartbeatResponse>)>,
    last_seen_config_hash: &mut Option<[u8; 32]>,
    last_seen_adaptation_hash: &mut Option<[u8; 32]>,
    relay_heartbeat_in_flight: &mut bool,
    relay_heartbeat_dirty: &mut bool,
    last_config_reload_error: &mut Option<String>,
    last_warned_mounts: &mut Option<ConfigMountsReloadStatus>,
) {
    let cfg_path = config_path.to_path_buf();
    let prev_hash = *last_seen_config_hash;
    let current_relay = tunnel.current_llm_relay();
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

    let mut relay_changed = false;
    let (config_valid_for_adaptation, config_changed) = match outcome {
        Ok(eval) => {
            let changed = eval.next_hash != *last_seen_config_hash;
            let valid = !matches!(eval.llm_outcome, ConfigLlmReloadOutcome::Error(_));
            match eval.mounts_status {
                ConfigMountsReloadStatus::Changed(new_mounts) => {
                    let status = ConfigMountsReloadStatus::Changed(new_mounts);
                    if last_warned_mounts.as_ref() != Some(&status) {
                        if let ConfigMountsReloadStatus::Changed(ref mounts_ref) = status {
                            warn!(
                                config = %config_path.display(),
                                active_mounts = %format_mounts_summary(active_mounts),
                                configured_mounts = %format_mounts_summary(mounts_ref),
                                "vault mounts changed in config.json; restart `kb-rag-agent` (or background service) to apply mount changes"
                            );
                        }
                        *last_warned_mounts = Some(status);
                    }
                }
                ConfigMountsReloadStatus::Invalid(msg) => {
                    let status = ConfigMountsReloadStatus::Invalid(msg);
                    if last_warned_mounts.as_ref() != Some(&status) {
                        if let ConfigMountsReloadStatus::Invalid(ref err_msg) = status {
                            warn!(
                                config = %config_path.display(),
                                error = %err_msg,
                                "invalid vault mounts detected in config.json; fix mounts before restarting `kb-rag-agent`"
                            );
                        }
                        *last_warned_mounts = Some(status);
                    }
                }
                ConfigMountsReloadStatus::Unchanged => {
                    if eval.next_hash != *last_seen_config_hash {
                        *last_warned_mounts = None;
                    }
                }
            }

            match eval.llm_outcome {
                ConfigLlmReloadOutcome::Unchanged => {
                    if eval.next_hash != *last_seen_config_hash {
                        *last_seen_config_hash = eval.next_hash;
                        *last_config_reload_error = None;
                    }
                }
                ConfigLlmReloadOutcome::Updated(new_relay) => {
                    *last_seen_config_hash = eval.next_hash;
                    *last_config_reload_error = None;
                    let meta = new_relay.metadata();
                    tunnel.set_llm_relay(Some(new_relay));
                    info!(
                        config = %config_path.display(),
                        llm_provider = meta.provider_label.as_deref().unwrap_or("none"),
                        llm_model = meta.model.as_deref().unwrap_or("none"),
                        llm_reasoning_effort = meta.reasoning_effort.as_deref().unwrap_or("none"),
                        "hot-reloaded local Agent LLM Relay configuration onto live tunnel"
                    );
                    relay_changed = true;
                }
                ConfigLlmReloadOutcome::Cleared => {
                    *last_seen_config_hash = eval.next_hash;
                    *last_config_reload_error = None;
                    tunnel.set_llm_relay(None);
                    info!(
                        config = %config_path.display(),
                        "cleared local Agent LLM Relay configuration on live tunnel"
                    );
                    relay_changed = true;
                }
                ConfigLlmReloadOutcome::Error(msg) => {
                    *last_seen_config_hash = eval.next_hash;
                    if last_config_reload_error.as_deref() != Some(msg.as_str()) {
                        warn!(
                            config = %config_path.display(),
                            error = %msg,
                            "ignoring invalid config.json while hot-reloading LLM configuration; keeping current relay"
                        );
                        *last_config_reload_error = Some(msg);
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

    // Hot-reload local adaptation when config.json changed cleanly OR when the per-vault
    // adaptation JSON file changed on disk; preserve prior state if config.json failed to parse.
    if config_valid_for_adaptation {
        let cfg_path_adapt = config_path.to_path_buf();
        let mounts_adapt = active_mounts.to_vec();
        let prev_adapt_hash = *last_seen_adaptation_hash;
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
                let state = load_runtime_adaptation(&mounts_adapt, cfg_opt.as_ref());
                Some((next_hash, state))
            } else {
                None
            }
        })
        .await
        {
            *last_seen_adaptation_hash = next_adapt_hash;
            index.set_adaptation(next_adaptation);
        }
    }

    if relay_changed {
        if *relay_heartbeat_in_flight {
            *relay_heartbeat_dirty = true;
        } else {
            *relay_heartbeat_in_flight = true;
            spawn_immediate_relay_heartbeat(http_client, index, tunnel, relay_hb_tx);
        }
    }
}

fn start_vault_watcher(
    vault_paths: &[PathBuf],
    fs_tx: mpsc::Sender<()>,
) -> Result<
    notify_debouncer_full::Debouncer<
        notify_debouncer_full::notify::RecommendedWatcher,
        notify_debouncer_full::RecommendedCache,
    >,
> {
    start_vault_watcher_with_debounce(vault_paths, fs_tx, Duration::from_millis(500))
}

fn start_vault_watcher_with_debounce(
    vault_paths: &[PathBuf],
    fs_tx: mpsc::Sender<()>,
    debounce: Duration,
) -> Result<
    notify_debouncer_full::Debouncer<
        notify_debouncer_full::notify::RecommendedWatcher,
        notify_debouncer_full::RecommendedCache,
    >,
> {
    if vault_paths.is_empty() {
        bail!("cannot start filesystem watcher with zero vault paths");
    }

    let mut debouncer = new_debouncer(
        debounce,
        None,
        move |result: notify_debouncer_full::DebounceEventResult| match result {
            Ok(events) if !events.is_empty() => {
                let _ = fs_tx.try_send(());
            }
            Ok(_) => {}
            Err(errors) => {
                for err in errors {
                    warn!(error = %err, "filesystem watcher error");
                }
            }
        },
    )
    .with_context(|| format!("failed to initialize {}ms filesystem debouncer", debounce.as_millis()))?;

    for vault_path in vault_paths {
        debouncer
            .watch(vault_path, RecursiveMode::Recursive)
            .with_context(|| format!("failed to watch '{}'", vault_path.display()))?;
    }

    Ok(debouncer)
}

fn normalize_server_url(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        DEFAULT_SERVER_URL.to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn build_heartbeat_request(
    status: String,
    status_message: Option<String>,
    vault_revision: i64,
    file_count: u64,
    staged_note_count: u64,
    relay_meta: &AgentLlmRelayMetadata,
    recent_index_updates: Vec<kb_sync::protocol::IndexUpdateSummary>,
) -> HeartbeatRequest {
    HeartbeatRequest {
        agent_version: AGENT_VERSION.to_owned(),
        status,
        status_message,
        vault_revision: Some(vault_revision),
        file_count: Some(file_count),
        llm_relay_available: Some(relay_meta.available),
        llm_provider_label: relay_meta.provider_label.clone(),
        llm_model: relay_meta.model.clone(),
        llm_reasoning_effort: relay_meta.reasoning_effort.clone(),
        staged_note_count: Some(staged_note_count),
        recent_index_updates,
    }
}

fn build_optional_llm_relay(
    llm: Option<&AgentLlmConfig>,
    config_path: Option<&std::path::Path>,
) -> Result<Option<Arc<AgentLlmRelay>>> {
    match llm {
        Some(cfg) => {
            let mut relay = AgentLlmRelay::new(cfg).context("invalid local LLM configuration in agent config")?;
            if let Some(path) = config_path
                && path.exists()
            {
                relay = relay.with_config_path(path.to_path_buf());
            }
            Ok(Some(Arc::new(relay)))
        }
        None => Ok(None),
    }
}

fn resolve_models_cache_dir() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os("KB_RAG_AGENT_MODELS_CACHE_DIR").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(dir));
    }
    default_models_cache_dir()
}

fn build_optional_embeddings_runtime(cfg: Option<&AgentEmbeddingsConfig>) -> Result<Option<EmbeddingRuntime>> {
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

fn format_embeddings_privacy_notice(provider: &str, base_url: &str, is_loopback: bool) -> String {
    if is_local_embed_provider(provider) {
        "Privacy: 100% on-device pure-Rust candle model (zero Ollama, zero network inference).\n  Model weights are cached locally under ~/.cache/kb-rag-agent/models/ and reused 100% offline; quantized i8 vectors are cached locally (0600, zero chunk text persisted) and 0 bytes of vault text or embeddings ever leave this machine.".to_owned()
    } else if is_loopback {
        format!(
            "Privacy: 100% on-device local endpoint ({base_url}).\n  Note chunks are embedded strictly on this machine; quantized i8 vectors are cached locally (0600, zero chunk text persisted) and NEVER sent to KB-RAG servers."
        )
    } else {
        let host = reqwest::Url::parse(base_url)
            .ok()
            .and_then(|u| u.host_str().map(ToOwned::to_owned))
            .unwrap_or_else(|| base_url.to_owned());
        format!(
            "Privacy Notice: Non-loopback embeddings endpoint selected ({host}).\n  Contextual chunks from indexed notes (excluding .kb-rag-ignore, secrets, _staging/, and review_status: pending) will be sent directly from this agent to your chosen endpoint ({base_url}) to compute vectors.\n  Quantized i8 vectors are cached strictly on this machine (0600, zero chunk text persisted) and NEVER sent to KB-RAG servers.\n  For 100% offline on-device embeddings, run `kb-rag-agent enable-semantic` (with `--features local-embed`) or Ollama locally at http://127.0.0.1:11434/v1."
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_configure_embeddings_input(
    provider: Option<String>,
    base_url: Option<String>,
    model: Option<String>,
    api_key: Option<String>,
    api_key_stdin: bool,
    min_cosine: Option<f32>,
    prefix_mode: Option<EmbeddingPrefixMode>,
    idle_unload_secs: Option<u64>,
    existing: Option<&AgentEmbeddingsConfig>,
) -> Result<AgentEmbeddingsConfig> {
    let stdin_key = if api_key_stdin {
        let mut line = String::new();
        io::stdin()
            .lock()
            .read_line(&mut line)
            .context("failed to read embeddings API key from stdin")?;
        Some(line.trim().to_owned())
    } else {
        None
    };

    let has_non_interactive = provider.is_some()
        || base_url.is_some()
        || model.is_some()
        || api_key.is_some()
        || stdin_key.is_some()
        || min_cosine.is_some()
        || prefix_mode.is_some()
        || idle_unload_secs.is_some();

    let resolved_provider = if let Some(p) = provider.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) {
        canonical_embedding_provider_id(&p)
    } else if has_non_interactive {
        existing
            .map(|c| canonical_embedding_provider_id(&c.provider))
            .unwrap_or_else(|| "custom".to_owned())
    } else {
        println!("Select a local/BYOK embeddings provider preset:");
        for (idx, preset) in EMBEDDING_PROVIDER_PRESETS.iter().enumerate() {
            println!("  {}. {} ({})", idx + 1, preset.label, preset.id);
        }
        let default_provider = existing.map(|c| c.provider.as_str()).unwrap_or("ollama");
        let choice = prompt_line(&format!("Provider [number or id, default: {default_provider}]: "))?;
        if choice.is_empty() {
            canonical_embedding_provider_id(default_provider)
        } else if let Ok(num) = choice.parse::<usize>()
            && num >= 1
            && num <= EMBEDDING_PROVIDER_PRESETS.len()
        {
            EMBEDDING_PROVIDER_PRESETS[num - 1].id.to_owned()
        } else {
            canonical_embedding_provider_id(&choice)
        }
    };

    let is_builtin_local = is_local_embed_provider(&resolved_provider);
    let preset = find_embedding_provider_preset(&resolved_provider);
    let same_provider = existing.is_some_and(|c| canonical_embedding_provider_id(&c.provider) == resolved_provider);
    let default_url = if is_builtin_local {
        ""
    } else {
        same_provider
            .then(|| existing.map(|c| c.base_url.as_str()).filter(|s| !s.is_empty()))
            .flatten()
            .or_else(|| preset.map(|p| p.default_base_url).filter(|s| !s.is_empty()))
            .unwrap_or("")
    };
    let default_model = same_provider
        .then(|| existing.map(|c| c.model.as_str()).filter(|s| !s.is_empty()))
        .flatten()
        .or_else(|| preset.map(|p| p.default_model).filter(|s| !s.is_empty()))
        .unwrap_or("");

    let resolved_base_url = if is_builtin_local {
        base_url
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_default()
    } else if let Some(u) = base_url.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) {
        u
    } else if has_non_interactive && !default_url.is_empty() {
        default_url.to_owned()
    } else {
        let prompt = if default_url.is_empty() {
            "OpenAI-compatible /v1 or Ollama /api/embed Base URL (e.g. http://127.0.0.1:11434/v1): ".to_owned()
        } else {
            format!("Base URL [Enter for {default_url}]: ")
        };
        let entered = prompt_line(&prompt)?;
        if entered.is_empty() {
            default_url.to_owned()
        } else {
            entered
        }
    };

    let resolved_model = if let Some(m) = model.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) {
        m
    } else if has_non_interactive && !default_model.is_empty() {
        default_model.to_owned()
    } else {
        let prompt = if default_model.is_empty() {
            "Embedding Model ID (e.g. bge-m3, nomic-embed-text, text-embedding-3-small): ".to_owned()
        } else {
            format!("Embedding Model ID [Enter for {default_model}]: ")
        };
        let entered = prompt_line(&prompt)?;
        if entered.is_empty() {
            default_model.to_owned()
        } else {
            entered
        }
    };

    let same_endpoint = same_provider
        && existing.is_some_and(|c| {
            c.base_url
                .trim()
                .trim_end_matches('/')
                .eq_ignore_ascii_case(resolved_base_url.trim().trim_end_matches('/'))
        });

    let requires_key = preset.is_some_and(|p| p.requires_api_key);
    let resolved_api_key = if is_builtin_local {
        stdin_key.or(api_key).map(|k| k.trim().to_owned()).unwrap_or_default()
    } else if let Some(k) = stdin_key.or(api_key) {
        k.trim().to_owned()
    } else if has_non_interactive {
        if same_endpoint {
            existing.map(|c| c.api_key.clone()).unwrap_or_default()
        } else {
            String::new()
        }
    } else if requires_key {
        let has_existing_key = same_endpoint && existing.is_some_and(|c| !c.api_key.is_empty());
        let prompt = if has_existing_key {
            "API key [Enter to keep existing]: "
        } else {
            "API key: "
        };
        let entered = prompt_line(prompt)?;
        if entered.is_empty() && has_existing_key {
            existing.map(|c| c.api_key.clone()).unwrap_or_default()
        } else {
            entered
        }
    } else {
        let entered = prompt_line("API key [optional, Enter for none]: ")?;
        if entered.is_empty() && same_endpoint {
            existing.map(|c| c.api_key.clone()).unwrap_or_default()
        } else {
            entered
        }
    };

    let same_model =
        same_provider && existing.is_some_and(|c| c.model.trim().eq_ignore_ascii_case(resolved_model.trim()));
    let same_model_family =
        same_provider && existing.is_some_and(|c| is_e5_model_id(&c.model) == is_e5_model_id(&resolved_model));

    let resolved_min_cosine =
        min_cosine.or_else(|| same_model_family.then(|| existing.and_then(|c| c.min_cosine)).flatten());
    let resolved_prefix_mode =
        prefix_mode.or_else(|| same_model.then(|| existing.and_then(|c| c.prefix_mode)).flatten());
    let resolved_idle_unload_secs = idle_unload_secs.or_else(|| {
        same_provider
            .then(|| existing.and_then(|c| c.idle_unload_secs))
            .flatten()
    });

    Ok(AgentEmbeddingsConfig {
        provider: resolved_provider,
        base_url: resolved_base_url,
        model: resolved_model,
        api_key: resolved_api_key,
        min_cosine: resolved_min_cosine,
        prefix_mode: resolved_prefix_mode,
        idle_unload_secs: resolved_idle_unload_secs,
    })
}

fn resolve_local_embed_cli_override(persisted: Option<AgentEmbeddingsConfig>) -> Option<AgentEmbeddingsConfig> {
    let env_model = std::env::var("KB_RAG_AGENT_EMBEDDINGS_MODEL").ok();
    let env_min_cosine = std::env::var("KB_RAG_AGENT_EMBEDDINGS_MIN_COSINE").ok();
    let env_prefix_mode = std::env::var("KB_RAG_AGENT_EMBEDDINGS_PREFIX_MODE").ok();
    let env_idle_unload_secs = std::env::var("KB_RAG_AGENT_EMBEDDINGS_IDLE_UNLOAD_SECS").ok();
    resolve_embeddings_from_env_values(
        persisted,
        Some(LOCAL_EMBED_PROVIDER_ID),
        None,
        env_model.as_deref(),
        None,
        env_min_cosine.as_deref(),
        env_prefix_mode.as_deref(),
        env_idle_unload_secs.as_deref(),
    )
}

fn resolve_embeddings_from_env(persisted: Option<AgentEmbeddingsConfig>) -> Option<AgentEmbeddingsConfig> {
    let env_provider = std::env::var("KB_RAG_AGENT_EMBEDDINGS_PROVIDER").ok();
    let env_base_url = std::env::var("KB_RAG_AGENT_EMBEDDINGS_BASE_URL").ok();
    let env_model = std::env::var("KB_RAG_AGENT_EMBEDDINGS_MODEL").ok();
    let env_api_key = std::env::var("KB_RAG_AGENT_EMBEDDINGS_API_KEY").ok();
    let env_min_cosine = std::env::var("KB_RAG_AGENT_EMBEDDINGS_MIN_COSINE").ok();
    let env_prefix_mode = std::env::var("KB_RAG_AGENT_EMBEDDINGS_PREFIX_MODE").ok();
    let env_idle_unload_secs = std::env::var("KB_RAG_AGENT_EMBEDDINGS_IDLE_UNLOAD_SECS").ok();
    resolve_embeddings_from_env_values(
        persisted,
        env_provider.as_deref(),
        env_base_url.as_deref(),
        env_model.as_deref(),
        env_api_key.as_deref(),
        env_min_cosine.as_deref(),
        env_prefix_mode.as_deref(),
        env_idle_unload_secs.as_deref(),
    )
}

#[allow(clippy::too_many_arguments)]
fn resolve_embeddings_from_env_values(
    persisted: Option<AgentEmbeddingsConfig>,
    raw_provider: Option<&str>,
    raw_base_url: Option<&str>,
    raw_model: Option<&str>,
    raw_api_key: Option<&str>,
    raw_min_cosine: Option<&str>,
    raw_prefix_mode: Option<&str>,
    raw_idle_unload_secs: Option<&str>,
) -> Option<AgentEmbeddingsConfig> {
    let env_provider = raw_provider
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let env_base_url = raw_base_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let env_model = raw_model
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let env_api_key = raw_api_key
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let env_min_cosine = raw_min_cosine
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<f32>().ok());
    let env_prefix_mode =
        raw_prefix_mode
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|s| match s.parse::<EmbeddingPrefixMode>() {
                Ok(mode) => Some(mode),
                Err(err) => {
                    warn!(error = %err, "ignoring invalid KB_RAG_AGENT_EMBEDDINGS_PREFIX_MODE");
                    None
                }
            });
    let env_idle_unload_secs = raw_idle_unload_secs
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| match s.parse::<u64>() {
            Ok(secs) => Some(secs),
            Err(err) => {
                warn!(error = %err, "ignoring invalid KB_RAG_AGENT_EMBEDDINGS_IDLE_UNLOAD_SECS");
                None
            }
        });

    if env_provider.is_none()
        && env_base_url.is_none()
        && env_model.is_none()
        && env_api_key.is_none()
        && env_min_cosine.is_none()
        && env_prefix_mode.is_none()
        && env_idle_unload_secs.is_none()
    {
        return persisted;
    }

    // Tuning-only env vars (`min_cosine`, `prefix_mode`, `idle_unload_secs`) must never fabricate
    // an invalid empty embeddings config when no endpoint/provider/model is configured.
    if persisted.is_none()
        && env_provider.is_none()
        && env_base_url.is_none()
        && env_model.is_none()
        && env_api_key.is_none()
    {
        return None;
    }

    let provider = canonical_embedding_provider_id(
        env_provider
            .as_deref()
            .or_else(|| persisted.as_ref().map(|c| c.provider.as_str()))
            .unwrap_or("custom"),
    );
    let is_builtin_local = is_local_embed_provider(&provider);
    let same_provider = persisted
        .as_ref()
        .is_some_and(|c| canonical_embedding_provider_id(&c.provider) == provider);
    let preset = find_embedding_provider_preset(&provider);
    let base_url = if is_builtin_local {
        env_base_url.unwrap_or_default()
    } else {
        env_base_url
            .or_else(|| {
                if same_provider {
                    persisted.as_ref().map(|c| c.base_url.clone())
                } else {
                    None
                }
            })
            .or_else(|| preset.map(|p| p.default_base_url.to_owned()).filter(|s| !s.is_empty()))
            .unwrap_or_default()
    };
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
    let same_model = same_provider
        && persisted
            .as_ref()
            .is_some_and(|c| c.model.trim().eq_ignore_ascii_case(model.trim()));
    let same_model_family = same_provider
        && persisted
            .as_ref()
            .is_some_and(|c| is_e5_model_id(&c.model) == is_e5_model_id(&model));
    let api_key = if is_builtin_local {
        env_api_key.unwrap_or_default()
    } else {
        env_api_key
            .or_else(|| {
                if same_endpoint {
                    persisted.as_ref().map(|c| c.api_key.clone())
                } else {
                    None
                }
            })
            .unwrap_or_default()
    };
    let min_cosine = env_min_cosine.or_else(|| {
        if same_model_family {
            persisted.as_ref().and_then(|c| c.min_cosine)
        } else {
            None
        }
    });
    let prefix_mode = env_prefix_mode.or_else(|| {
        if same_model {
            persisted.as_ref().and_then(|c| c.prefix_mode)
        } else {
            None
        }
    });
    let idle_unload_secs = env_idle_unload_secs.or_else(|| {
        if same_provider {
            persisted.as_ref().and_then(|c| c.idle_unload_secs)
        } else {
            None
        }
    });

    Some(AgentEmbeddingsConfig {
        provider,
        base_url,
        model,
        api_key,
        min_cosine,
        prefix_mode,
        idle_unload_secs,
    })
}

#[allow(clippy::too_many_arguments)]
async fn resolve_configure_llm_input_async(
    provider: Option<String>,
    base_url: Option<String>,
    model: Option<String>,
    reasoning_effort: Option<String>,
    api_key: Option<String>,
    api_key_stdin: bool,
    device: bool,
    manual: bool,
    no_browser: bool,
    server_url: Option<&str>,
    existing: Option<&AgentLlmConfig>,
) -> Result<AgentLlmConfig> {
    let has_explicit_non_auth_update = model.as_deref().is_some_and(|s| !s.trim().is_empty())
        || reasoning_effort.as_deref().is_some_and(|s| !s.trim().is_empty());
    let mut resolved = resolve_configure_llm_input(
        provider,
        base_url,
        model,
        reasoning_effort,
        api_key,
        api_key_stdin,
        existing,
    )?;
    if is_openai_codex_provider(&resolved.provider) {
        let valid_url = validate_agent_llm_base_url(&resolved.base_url)?;
        let valid_model = validate_agent_llm_model(&resolved.model)?;
        let valid_effort = match resolved
            .reasoning_effort
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => validate_codex_reasoning_effort(raw)?,
            None => OPENAI_CODEX_DEFAULT_REASONING_EFFORT.to_owned(),
        };
        resolved.base_url = valid_url;
        resolved.model = valid_model.clone();
        resolved.reasoning_effort = Some(valid_effort.clone());

        let keep_existing_oauth =
            resolved.oauth.is_some() && has_explicit_non_auth_update && !device && !manual && !no_browser;
        if !keep_existing_oauth {
            let oauth = run_codex_oauth_login(CodexLoginOptions {
                device_code: device,
                manual,
                no_browser,
                server_url: server_url.map(ToOwned::to_owned),
                model: Some(valid_model),
                reasoning_effort: Some(valid_effort),
                ..CodexLoginOptions::default()
            })
            .await?;
            resolved.oauth = Some(oauth);
        }
    }
    Ok(resolved)
}

fn resolve_configure_llm_input(
    provider: Option<String>,
    base_url: Option<String>,
    model: Option<String>,
    reasoning_effort: Option<String>,
    api_key: Option<String>,
    api_key_stdin: bool,
    existing: Option<&AgentLlmConfig>,
) -> Result<AgentLlmConfig> {
    let stdin_key = if api_key_stdin {
        let mut line = String::new();
        io::stdin()
            .lock()
            .read_line(&mut line)
            .context("failed to read API key from stdin")?;
        Some(line.trim().to_owned())
    } else {
        None
    };

    let has_non_interactive = provider.is_some()
        || base_url.is_some()
        || model.is_some()
        || reasoning_effort.is_some()
        || api_key.is_some()
        || stdin_key.is_some();

    let resolved_provider = if let Some(p) = provider.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) {
        canonical_llm_provider_id(&p)
    } else if has_non_interactive {
        existing
            .map(|c| canonical_llm_provider_id(&c.provider))
            .unwrap_or_else(|| "custom".to_owned())
    } else {
        // Lead with standard BYOK API keys and local models ahead of optional third-party Codex OAuth.
        let ordered_presets: Vec<_> = LLM_PROVIDER_PRESETS
            .iter()
            .filter(|p| !is_openai_codex_provider(p.id))
            .chain(LLM_PROVIDER_PRESETS.iter().filter(|p| is_openai_codex_provider(p.id)))
            .copied()
            .collect();
        println!("Select an LLM provider preset (standard BYOK API keys & local models first):");
        for (idx, preset) in ordered_presets.iter().enumerate() {
            println!("  {:>2}. {} ({}) — {}", idx + 1, preset.label, preset.id, preset.hint);
        }
        let default_provider = existing.map(|c| c.provider.as_str()).unwrap_or("deepseek");
        let choice = prompt_line(&format!("Provider [number or id, default: {default_provider}]: "))?;
        if choice.is_empty() {
            canonical_llm_provider_id(default_provider)
        } else if let Ok(num) = choice.parse::<usize>()
            && num >= 1
            && num <= ordered_presets.len()
        {
            ordered_presets[num - 1].id.to_owned()
        } else {
            canonical_llm_provider_id(&choice)
        }
    };

    let preset = find_llm_provider_preset(&resolved_provider);
    let same_provider = existing.is_some_and(|c| canonical_llm_provider_id(&c.provider) == resolved_provider);
    let default_url = same_provider
        .then(|| existing.map(|c| c.base_url.as_str()).filter(|s| !s.is_empty()))
        .flatten()
        .or_else(|| preset.map(|p| p.default_base_url).filter(|s| !s.is_empty()))
        .unwrap_or("");
    let default_model = same_provider
        .then(|| existing.map(|c| c.model.as_str()).filter(|s| !s.is_empty()))
        .flatten()
        .or_else(|| preset.map(|p| p.default_model).filter(|s| !s.is_empty()))
        .unwrap_or("");

    let resolved_base_url = if let Some(u) = base_url.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) {
        u
    } else if has_non_interactive && !default_url.is_empty() {
        default_url.to_owned()
    } else {
        let prompt = if default_url.is_empty() {
            "OpenAI-compatible Base URL (e.g. https://api.deepseek.com/v1 or http://127.0.0.1:11434/v1): ".to_owned()
        } else {
            format!("Base URL [Enter for {default_url}]: ")
        };
        let entered = prompt_line(&prompt)?;
        if entered.is_empty() {
            default_url.to_owned()
        } else {
            entered
        }
    };

    let resolved_model = if let Some(m) = model.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) {
        m
    } else if has_non_interactive && !default_model.is_empty() {
        default_model.to_owned()
    } else {
        let prompt = if default_model.is_empty() {
            "Model ID (e.g. deepseek-flash, gpt-6.3-astra, qwen2.5:14b): ".to_owned()
        } else {
            format!("Model ID [Enter for {default_model}]: ")
        };
        let entered = prompt_line(&prompt)?;
        if entered.is_empty() {
            default_model.to_owned()
        } else {
            entered
        }
    };

    let same_endpoint = same_provider
        && existing.is_some_and(|c| {
            c.base_url
                .trim()
                .trim_end_matches('/')
                .eq_ignore_ascii_case(resolved_base_url.trim().trim_end_matches('/'))
        });

    if is_openai_codex_provider(&resolved_provider) {
        let default_effort = same_provider
            .then(|| {
                existing
                    .and_then(|c| c.reasoning_effort.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .flatten()
            .unwrap_or(OPENAI_CODEX_DEFAULT_REASONING_EFFORT);
        let resolved_effort = if let Some(eff) = reasoning_effort.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
        {
            eff
        } else if has_non_interactive {
            default_effort.to_owned()
        } else {
            let entered = prompt_line(&format!(
                "Reasoning effort [low/medium/high/xhigh, Enter for {default_effort}]: "
            ))?;
            if entered.is_empty() {
                default_effort.to_owned()
            } else {
                entered
            }
        };
        let existing_oauth = if same_endpoint {
            existing.and_then(|c| c.oauth.clone())
        } else {
            None
        };
        return Ok(AgentLlmConfig {
            provider: OPENAI_CODEX_PROVIDER_ID.to_owned(),
            base_url: resolved_base_url,
            model: resolved_model,
            reasoning_effort: Some(resolved_effort),
            api_key: String::new(),
            oauth: existing_oauth,
        });
    }

    let requires_key = preset.is_some_and(|p| p.requires_api_key);
    let resolved_api_key = if let Some(k) = stdin_key.or(api_key) {
        k.trim().to_owned()
    } else if has_non_interactive {
        // Only preserve the previously saved API key when keeping the exact same provider & endpoint
        // (e.g., updating only `--model`). Never leak an old cloud key to a different provider/URL!
        if same_endpoint {
            existing.map(|c| c.api_key.clone()).unwrap_or_default()
        } else {
            String::new()
        }
    } else {
        let prompt = if requires_key {
            "API key (stored locally only): ".to_owned()
        } else {
            "API key [optional for local Ollama/LM Studio/vLLM — Enter to leave empty]: ".to_owned()
        };
        prompt_line(&prompt)?
    };

    Ok(AgentLlmConfig {
        provider: resolved_provider,
        base_url: resolved_base_url,
        model: resolved_model,
        reasoning_effort: None,
        api_key: resolved_api_key,
        oauth: None,
    })
}

fn prompt_line(prompt: &str) -> Result<String> {
    print!("{prompt}");
    io::stdout().flush().context("failed to flush prompt")?;
    let mut line = String::new();
    io::stdin()
        .lock()
        .read_line(&mut line)
        .context("failed to read interactive input")?;
    Ok(line.trim().to_owned())
}

fn resolve_llm_from_env(persisted: Option<AgentLlmConfig>) -> Option<AgentLlmConfig> {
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

fn env_vault_path() -> Option<PathBuf> {
    std::env::var_os("KB_RAG_VAULT_PATH")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn format_mounts_summary(mounts: &[VaultMount]) -> String {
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

fn resolve_link_mounts(
    config_path: &std::path::Path,
    path: Option<PathBuf>,
    vault_specs: Vec<String>,
) -> Result<Vec<VaultMount>> {
    if !vault_specs.is_empty() {
        return resolve_vault_mount_specs(&vault_specs);
    }
    if let Some(p) = path.or_else(env_vault_path) {
        return canonicalize_and_validate_mounts(&[VaultMount {
            name: String::new(),
            path: p,
        }]);
    }
    if config_path.exists() {
        let cfg = load_config(config_path)?;
        let mounts = cfg.resolved_mounts()?;
        return canonicalize_and_validate_mounts(&mounts);
    }
    bail!("missing --vault or --path (or set KB_RAG_VAULT_PATH)")
}

fn resolve_mcp_mounts(
    config_path: &std::path::Path,
    path: Option<PathBuf>,
    vault_specs: Vec<String>,
) -> Result<Vec<VaultMount>> {
    if !vault_specs.is_empty() {
        return resolve_vault_mount_specs(&vault_specs);
    }
    if let Some(p) = path.or_else(env_vault_path) {
        return canonicalize_and_validate_mounts(&[VaultMount {
            name: String::new(),
            path: p,
        }]);
    }
    if config_path.exists() {
        let cfg = load_config(config_path)?;
        let mounts = cfg.resolved_mounts()?;
        return canonicalize_and_validate_mounts(&mounts);
    }
    bail!("missing --vault (or run `kb-rag-agent link` first)")
}

fn resolve_staging_vault_path(config_path: &std::path::Path, vault: Option<&str>) -> Result<PathBuf> {
    if let Some(raw) = vault.map(str::trim).filter(|s| !s.is_empty()) {
        let persisted = if config_path.exists() {
            load_config(config_path).ok()
        } else {
            None
        };
        if let Some(ref cfg) = persisted
            && let Ok(mounts) = cfg.resolved_mounts()
            && let Some(found) = mounts
                .iter()
                .find(|m| !m.name.is_empty() && m.name.eq_ignore_ascii_case(raw))
        {
            return Ok(found.path.clone());
        }
        let candidate = PathBuf::from(raw);
        if candidate.exists() {
            return Ok(candidate);
        }
        if let Some(ref cfg) = persisted
            && let Ok(mounts) = cfg.resolved_mounts()
        {
            let named: Vec<&str> = mounts
                .iter()
                .filter(|m| !m.name.is_empty())
                .map(|m| m.name.as_str())
                .collect();
            if !named.is_empty() {
                bail!(
                    "vault '{raw}' is neither an existing directory nor a configured mount name (available mounts: {})",
                    named.join(", ")
                );
            }
        }
        return Ok(candidate);
    }

    if config_path.exists() {
        let cfg = load_config(config_path)?;
        let mounts = cfg.resolved_mounts()?;
        return Ok(mounts[0].path.clone());
    }
    bail!("missing --vault (or run `kb-rag-agent link` first)")
}

fn resolve_config(
    config_path: &std::path::Path,
    server: Option<String>,
    token: Option<String>,
    path: Option<PathBuf>,
    vault_specs: Vec<String>,
) -> Result<AgentConfig> {
    let persisted = if config_path.exists() {
        Some(load_config(config_path)?)
    } else {
        None
    };

    let server = server
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            persisted
                .as_ref()
                .map(|c| c.server.trim().to_owned())
                .filter(|s| !s.is_empty())
        })
        .map(|s| normalize_server_url(&s))
        .unwrap_or_else(|| DEFAULT_SERVER_URL.to_owned());
    let token = token
        .or_else(|| persisted.as_ref().map(|c| c.token.clone()))
        .context("missing --token (or run `kb-rag-agent link` first)")?;

    let (vault_path, mounts) = if !vault_specs.is_empty() {
        let resolved = resolve_vault_mount_specs(&vault_specs)?;
        let primary = resolved[0].path.clone();
        let stored_mounts = if resolved.len() == 1 && resolved[0].is_unprefixed() {
            Vec::new()
        } else {
            resolved
        };
        (primary, stored_mounts)
    } else if let Some(p) = path.or_else(env_vault_path) {
        (p, Vec::new())
    } else if let Some(ref cfg) = persisted {
        let resolved = cfg.resolved_mounts()?;
        let primary = resolved[0].path.clone();
        let stored_mounts = if resolved.len() == 1 && resolved[0].is_unprefixed() {
            Vec::new()
        } else {
            resolved
        };
        (primary, stored_mounts)
    } else {
        bail!("missing --vault or --path (or run `kb-rag-agent link` first)");
    };

    let resolved_effective_mounts: Vec<VaultMount> = if mounts.is_empty() {
        vec![VaultMount {
            name: String::new(),
            path: vault_path.clone(),
        }]
    } else {
        mounts.clone()
    };
    let resolved_fp = vault_adaptation_fingerprint(&resolved_effective_mounts);
    let previously_synced = persisted.as_ref().is_some_and(|c| c.previously_synced);
    let auto_update = persisted.as_ref().and_then(|c| c.auto_update);
    let ingest_mode = persisted.as_ref().and_then(|c| c.ingest_mode);
    let as_of_no_mtime_fallback = persisted.as_ref().and_then(|c| c.as_of_no_mtime_fallback);
    let adaptation = persisted
        .as_ref()
        .filter(|c| config_matches_vault_mounts(c, &resolved_fp))
        .and_then(|c| c.adaptation.clone());
    let persisted_embeddings = persisted.as_ref().and_then(|c| c.embeddings.clone());
    let llm = resolve_llm_from_env(persisted.and_then(|c| c.llm));
    let embeddings = resolve_embeddings_from_env(persisted_embeddings);

    Ok(AgentConfig {
        server,
        token,
        vault_path,
        mounts,
        previously_synced,
        llm,
        embeddings,
        auto_update,
        ingest_mode,
        as_of_no_mtime_fallback,
        adaptation,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum UpdateSource {
    /// Linked KB-RAG server (`/api/agent/v1/updates/*`) authenticated with a vault bearer token.
    Server { server_url: String, token: String },
    /// Public GitHub Releases (`https://api.github.com`) requiring zero tunnel config or token.
    GitHubReleases { api_base: String, repo: String },
}

fn resolve_update_source(
    config_path: &std::path::Path,
    server: Option<String>,
    token: Option<String>,
    github_api_base: Option<String>,
    repo: Option<String>,
) -> Result<UpdateSource> {
    let persisted = if config_path.exists() {
        Some(load_config(config_path)?)
    } else {
        None
    };

    let explicit_server = server.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
    let explicit_token = token.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
    let explicit_github_api_base = github_api_base.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
    let explicit_repo = repo.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
    let has_explicit_server_args = explicit_server.is_some() || explicit_token.is_some();
    let has_explicit_github_args = explicit_github_api_base.is_some() || explicit_repo.is_some();

    if has_explicit_server_args && has_explicit_github_args {
        bail!("cannot combine --server/--token with --repo/--github-api-base");
    }

    if has_explicit_github_args {
        return Ok(UpdateSource::GitHubReleases {
            api_base: explicit_github_api_base.unwrap_or_else(|| DEFAULT_GITHUB_API_BASE.to_owned()),
            repo: explicit_repo.unwrap_or_else(|| DEFAULT_GITHUB_RELEASE_REPO.to_owned()),
        });
    }

    let persisted_token = persisted
        .as_ref()
        .map(|c| c.token.trim().to_owned())
        .filter(|s| !s.is_empty());

    if let Some(token_val) = explicit_token.or(persisted_token) {
        let server_url = explicit_server
            .or_else(|| {
                persisted
                    .as_ref()
                    .map(|c| c.server.trim().to_owned())
                    .filter(|s| !s.is_empty())
            })
            .map(|s| normalize_server_url(&s))
            .unwrap_or_else(|| DEFAULT_SERVER_URL.to_owned());
        return Ok(UpdateSource::Server {
            server_url,
            token: token_val,
        });
    }

    if explicit_server.is_some() {
        bail!(
            "missing --token for explicit --server (run `kb-rag-agent link` first, or omit --server to update from public GitHub Releases)"
        );
    }

    Ok(UpdateSource::GitHubReleases {
        api_base: DEFAULT_GITHUB_API_BASE.to_owned(),
        repo: DEFAULT_GITHUB_RELEASE_REPO.to_owned(),
    })
}

/// Resolve whether idle background self-update is enabled for `kb-rag-agent run`.
///
/// Defaults to **disabled** (`false`) for corporate/managed laptop safety unless the user
/// explicitly opts in via `--auto-update` / `KB_RAG_AUTO_UPDATE=1` or `"auto_update": true` in
/// `config.json`. Always disabled inside Docker, when `--no-auto-update` is passed, or when
/// platform/executable metadata is unavailable.
#[must_use]
const fn resolve_idle_auto_update_enabled(
    cfg_auto_update: Option<bool>,
    cli_auto_update: bool,
    cli_no_auto_update: bool,
    in_docker: bool,
    has_platform: bool,
    has_exe: bool,
) -> bool {
    if in_docker || !has_platform || !has_exe || cli_no_auto_update {
        return false;
    }
    if cli_auto_update {
        return true;
    }
    matches!(cfg_auto_update, Some(true))
}

fn maybe_schedule_auto_update(
    hb: &HeartbeatResponse,
    auto_update_enabled: bool,
    update_in_progress: bool,
    failed_versions: &HashSet<String>,
    pending_auto_update: &mut Option<(String, tokio::time::Instant)>,
) {
    if !auto_update_enabled || update_in_progress || pending_auto_update.is_some() {
        return;
    }
    if hb.update_available != Some(true) {
        return;
    }
    let Some(ref latest) = hb.latest_agent_version else {
        return;
    };
    if failed_versions.contains(latest) || !is_newer_version(AGENT_VERSION, latest) {
        return;
    }
    let jitter_secs = rand::rng().random_range(5..=25);
    info!(
        current_version = AGENT_VERSION,
        latest_version = %latest,
        jitter_secs,
        "scheduling idle background self-update"
    );
    *pending_auto_update = Some((
        latest.clone(),
        tokio::time::Instant::now() + Duration::from_secs(jitter_secs),
    ));
}

async fn wait_until_optional_deadline(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(when) => tokio::time::sleep_until(when).await,
        None => std::future::pending::<()>().await,
    }
}

struct CompletedRemoteUpdateCheck {
    requested_target: Option<String>,
    force: bool,
    reply_tx: oneshot::Sender<TunnelUpdateStatusResult>,
    check_result: Result<AgentUpdateCheckResponse>,
}

/// Non-blocking first stage for `TriggerUpdate`: rejects immediate preconditions synchronously,
/// otherwise spawns a bounded (8s) HTTP check task so `Run`'s `select!` loop never stalls.
#[allow(clippy::too_many_arguments)]
fn dispatch_remote_update_check(
    http_client: &AgentClient,
    current_platform: Option<AgentPlatform>,
    current_exe: Option<&PathBuf>,
    in_docker: bool,
    auto_update_enabled: bool,
    update_in_progress: bool,
    completed_tx: &mpsc::Sender<CompletedRemoteUpdateCheck>,
    req: UpdateTriggerRequest,
) {
    if update_in_progress {
        let _ = req.reply_tx.send(TunnelUpdateStatusResult {
            status: "updating".to_owned(),
            current_version: AGENT_VERSION.to_owned(),
            target_version: req.target_version,
            message: "An agent self-update is already in progress.".to_owned(),
        });
        return;
    }

    if in_docker && !req.force {
        let _ = req.reply_tx.send(TunnelUpdateStatusResult {
            status: "disabled".to_owned(),
            current_version: AGENT_VERSION.to_owned(),
            target_version: req.target_version,
            message: "Auto-update is disabled inside Docker containers. Pull the latest ghcr.io/knowledge-base-rag/kb-rag-agent image instead.".to_owned(),
        });
        return;
    }

    if !auto_update_enabled {
        let _ = req.reply_tx.send(TunnelUpdateStatusResult {
            status: "disabled".to_owned(),
            current_version: AGENT_VERSION.to_owned(),
            target_version: req.target_version,
            message: "Remote and idle self-update is disabled (opt-in required). Start `kb-rag-agent run --auto-update` (or set `\"auto_update\": true` in config.json), or run `kb-rag-agent update` locally.".to_owned(),
        });
        return;
    }

    let Some(platform) = current_platform else {
        let _ = req.reply_tx.send(TunnelUpdateStatusResult {
            status: "unsupported".to_owned(),
            current_version: AGENT_VERSION.to_owned(),
            target_version: req.target_version,
            message: "One-click self-update is not available for this platform build. Download or rebuild the latest binary manually.".to_owned(),
        });
        return;
    };

    if current_exe.is_none() {
        let _ = req.reply_tx.send(TunnelUpdateStatusResult {
            status: "error".to_owned(),
            current_version: AGENT_VERSION.to_owned(),
            target_version: req.target_version,
            message: "Unable to determine the running agent executable path.".to_owned(),
        });
        return;
    }

    let client_clone = http_client.clone();
    let tx = completed_tx.clone();
    tokio::spawn(async move {
        let check_result = match tokio::time::timeout(Duration::from_secs(8), client_clone.check_update(platform)).await
        {
            Ok(res) => res,
            Err(_) => Err(anyhow::anyhow!("update metadata check timed out after 8s")),
        };
        let _ = tx
            .send(CompletedRemoteUpdateCheck {
                requested_target: req.target_version,
                force: req.force,
                reply_tx: req.reply_tx,
                check_result,
            })
            .await;
    });
}

fn finalize_remote_update_trigger(
    http_client: &AgentClient,
    current_exe: Option<&PathBuf>,
    update_in_progress: &mut bool,
    failed_versions: &mut HashSet<String>,
    pending_auto_update: &mut Option<(String, tokio::time::Instant)>,
    staged_tx: &mpsc::Sender<std::result::Result<StagedUpdate, (String, anyhow::Error)>>,
    completed: CompletedRemoteUpdateCheck,
) {
    // If the tunnel RPC timed out while checking metadata, do NOT start a surprise background swap.
    if completed.reply_tx.is_closed() {
        tracing::debug!("ignoring late TriggerUpdate check result after RPC caller timed out");
        return;
    }

    if *update_in_progress {
        let _ = completed.reply_tx.send(TunnelUpdateStatusResult {
            status: "updating".to_owned(),
            current_version: AGENT_VERSION.to_owned(),
            target_version: completed.requested_target,
            message: "An agent self-update is already in progress.".to_owned(),
        });
        return;
    }

    let Some(exe) = current_exe.cloned() else {
        let _ = completed.reply_tx.send(TunnelUpdateStatusResult {
            status: "error".to_owned(),
            current_version: AGENT_VERSION.to_owned(),
            target_version: completed.requested_target,
            message: "Unable to determine the running agent executable path.".to_owned(),
        });
        return;
    };

    let meta = match completed.check_result {
        Ok(m) => m,
        Err(err) => {
            let _ = completed.reply_tx.send(TunnelUpdateStatusResult {
                status: "error".to_owned(),
                current_version: AGENT_VERSION.to_owned(),
                target_version: completed.requested_target,
                message: format!("Unable to check for updates: {err}"),
            });
            return;
        }
    };

    if !meta.available {
        let _ = completed.reply_tx.send(TunnelUpdateStatusResult {
            status: "unsupported".to_owned(),
            current_version: AGENT_VERSION.to_owned(),
            target_version: completed.requested_target,
            message: "No SHA-256-verified self-update binary is published for this platform yet. Download the latest release ZIP manually.".to_owned(),
        });
        return;
    }

    let Some(latest) = meta.latest_version.clone() else {
        let _ = completed.reply_tx.send(TunnelUpdateStatusResult {
            status: "error".to_owned(),
            current_version: AGENT_VERSION.to_owned(),
            target_version: None,
            message: "Server update metadata was missing latest_version.".to_owned(),
        });
        return;
    };

    if !completed.force && !is_newer_version(AGENT_VERSION, &latest) {
        let _ = completed.reply_tx.send(TunnelUpdateStatusResult {
            status: "up_to_date".to_owned(),
            current_version: AGENT_VERSION.to_owned(),
            target_version: Some(latest.clone()),
            message: format!("Agent is already up to date (v{AGENT_VERSION})."),
        });
        return;
    }

    let reply = TunnelUpdateStatusResult {
        status: "updating".to_owned(),
        current_version: AGENT_VERSION.to_owned(),
        target_version: Some(latest.clone()),
        message: format!("Downloading verified update v{latest}. Agent will restart and reconnect automatically."),
    };
    if completed.reply_tx.send(reply).is_err() {
        return;
    }

    *update_in_progress = true;
    *pending_auto_update = None;
    failed_versions.remove(&latest);

    let client_clone = http_client.clone();
    let tx = staged_tx.clone();
    let ver_for_err = latest.clone();
    let force = completed.force;
    tokio::spawn(async move {
        match prepare_staged_update(&client_clone, &meta, AGENT_VERSION, &exe, force).await {
            Ok(staged) => {
                let _ = tx.send(Ok(staged)).await;
            }
            Err(err) => {
                let _ = tx.send(Err((ver_for_err, err))).await;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use kb_sync::constants::{MAX_ATTACHMENT_BYTES, MAX_MARKDOWN_BYTES};
    use kb_sync::crypto::hash_bytes_blake3;
    use kb_sync::protocol::FileKind;
    use kb_sync::tunnel::{TunnelPayload, TunnelRequest, TunnelScope};

    use kb_agent::config::{AgentConfig, default_config_path_from_env, save_config, strip_windows_verbatim_prefix_str};
    use kb_agent::local_index::LocalVaultIndex;
    use kb_agent::scanner::{ScanError, detect_case_collisions, normalize_line_endings, scan_local_vault};

    fn make_temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "kb_agent_test_{name}_{}_{}",
            std::process::id(),
            jiff::Timestamp::now().as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn scan_local_vault_respects_ignore_credential_guard_and_caps() {
        let root = make_temp_dir("scan_basic");
        std::fs::create_dir_all(root.join(".obsidian")).unwrap();
        std::fs::write(root.join(".obsidian/workspace.json"), "{}").unwrap();
        std::fs::write(root.join(".kb-rag-ignore"), "drafts/\n*.bak\n").unwrap();

        // Credential files MUST be ignored even without `.kb-rag-ignore` entries!
        std::fs::write(root.join(".env"), "DB_PASSWORD=supersecret").unwrap();
        std::fs::write(root.join(".env.local"), "API_KEY=123").unwrap();
        std::fs::write(root.join("server.key"), "PRIVATE KEY").unwrap();
        std::fs::write(root.join("cert.pem"), "CERTIFICATE").unwrap();
        std::fs::write(root.join("id_rsa"), "SSH PRIVATE KEY").unwrap();
        std::fs::write(root.join("aws_credentials.txt"), "AKIA...").unwrap();

        std::fs::create_dir_all(root.join("drafts")).unwrap();
        std::fs::write(root.join("drafts/private.md"), "do not expose").unwrap();

        std::fs::create_dir_all(root.join("notes")).unwrap();
        let md_bytes = b"# Title\r\nLine two\r\n";
        std::fs::write(root.join("notes/hello.md"), md_bytes).unwrap();
        std::fs::write(root.join("notes/old.bak"), "ignored backup").unwrap();

        let png_bytes = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x01, 0x02];
        std::fs::create_dir_all(root.join("assets")).unwrap();
        std::fs::write(root.join("assets/pic.png"), png_bytes).unwrap();
        std::fs::write(root.join("assets/page.html"), "<html>bad</html>").unwrap();

        let huge_md = vec![b'a'; MAX_MARKDOWN_BYTES + 1];
        std::fs::write(root.join("notes/huge.md"), huge_md).unwrap();

        let mut huge_png = vec![0u8; MAX_ATTACHMENT_BYTES + 1];
        huge_png[..8].copy_from_slice(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
        std::fs::write(root.join("assets/huge.png"), huge_png).unwrap();

        let result = scan_local_vault(&root, false).expect("scan succeeds");
        let paths: Vec<&str> = result.files.iter().map(|f| f.entry.rel_path.as_str()).collect();
        assert_eq!(paths, vec!["assets/pic.png", "notes/hello.md"]);

        let hello = &result.files[1];
        assert_eq!(hello.entry.file_kind, FileKind::Markdown);
        assert_eq!(hello.entry.content_hash, hash_bytes_blake3(md_bytes));
        assert_eq!(
            normalize_line_endings(std::str::from_utf8(md_bytes).unwrap()),
            "# Title\nLine two\n"
        );

        let pic = &result.files[0];
        assert_eq!(pic.entry.file_kind, FileKind::Attachment);
        assert_eq!(pic.entry.mime_type.as_deref(), Some("image/png"));
        assert_eq!(pic.entry.content_hash, hash_bytes_blake3(&png_bytes));

        assert!(result.warnings.len() >= 3);
        assert!(result.case_collisions.is_empty());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn local_vault_index_serves_bilingual_bm25_grep_links_assets_and_blocks_credentials() {
        let root = make_temp_dir("local_index_full");
        std::fs::create_dir_all(root.join(".obsidian")).unwrap();
        std::fs::create_dir_all(root.join("notes")).unwrap();
        std::fs::create_dir_all(root.join("assets")).unwrap();

        // Credential files that MUST NEVER leak through any RPC
        std::fs::write(root.join(".env"), "SECRET_TOKEN=leaked_env_val").unwrap();
        std::fs::write(root.join("id_rsa"), "PRIVATE_RSA_KEY_MATERIAL").unwrap();
        std::fs::write(root.join("server.key"), "TLS_PRIVATE_KEY").unwrap();
        std::fs::write(root.join("secrets.pem"), "PEM_PRIVATE_BLOCK").unwrap();

        std::fs::write(
            root.join("notes/architecture.md"),
            "---\ntitle: Tunnel Architecture\ntags:\n  - architecture\n---\n# Tunnel Architecture\n\nUses outbound SSE tunnel with [[中文筆記]] and ![[diagram.png]].\n",
        )
        .unwrap();
        std::fs::write(
            root.join("notes/中文筆記.md"),
            "---\ntitle: 中文筆記\ntags:\n  - 知識庫\n---\n# 繁體中文檢索\n\n使用純 Rust 引擎進行繁體中文檢索與驗證。\n",
        )
        .unwrap();
        let png_bytes = [
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52, 0x00, 0x00,
            0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4, 0x89, 0x00, 0x00, 0x00,
            0x0D, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0x60, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01, 0xE2, 0x21, 0xBC,
            0x33, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
        ];
        std::fs::write(root.join("assets/diagram.png"), png_bytes).unwrap();

        let index = LocalVaultIndex::load(&root, false).expect("index loads");

        // 1. VaultTree excludes all credential files
        match index.execute(&TunnelRequest::VaultTree) {
            TunnelPayload::VaultTree(tree) => {
                let paths: Vec<&str> = tree.files.iter().map(|f| f.rel_path.as_str()).collect();
                assert_eq!(
                    paths,
                    vec!["assets/diagram.png", "notes/architecture.md", "notes/中文筆記.md"]
                );
                assert_eq!(tree.vault_revision, 1);
                assert!(tree.vault_map_md.contains("Tunnel Architecture"));
            }
            other => panic!("expected VaultTree, got {other:?}"),
        }

        // 2. Simplified Chinese query matches Traditional Chinese note via T2S BM25
        match index.execute(&TunnelRequest::SearchNotes {
            query: "繁体中文检索".to_owned(),
            prefix: None,
            tag: None,
            frontmatter: Vec::new(),
            as_of: None,
            as_of_field: None,
            strict_as_of: false,
            limit: Some(5),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(res) => {
                assert!(res.hit_count >= 1);
                assert!(res.text_for_llm.contains("notes/中文筆記.md"));
            }
            other => panic!("expected ToolResult, got {other:?}"),
        }

        // 3. Grep & Search NEVER return credential contents
        match index.execute(&TunnelRequest::GrepNotes {
            pattern: "SECRET_TOKEN".to_owned(),
            literal: true,
            case_sensitive: false,
            prefix: None,
            tag: None,
            limit: Some(10),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(res) => {
                assert_eq!(res.hit_count, 0);
            }
            other => panic!("expected ToolResult, got {other:?}"),
        }

        // 4. Direct ReadFile & ReadAsset on credential files fail cleanly
        for cred in [".env", "id_rsa", "server.key", "secrets.pem"] {
            assert!(matches!(
                index.execute(&TunnelRequest::ReadFile {
                    rel_path: Some(cred.to_owned()),
                    file_id: None
                }),
                TunnelPayload::Error(_)
            ));
            assert!(matches!(
                index.execute(&TunnelRequest::ReadAsset {
                    rel_path: Some(cred.to_owned()),
                    file_id: None
                }),
                TunnelPayload::Error(_)
            ));
        }

        // 5. Wikilinks resolved cleanly
        match index.execute(&TunnelRequest::GetLinks {
            rel_path: "notes/中文筆記.md".to_owned(),
            direction: "backlinks".to_owned(),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(res) => {
                assert_eq!(res.hit_count, 1);
                assert!(res.text_for_llm.contains("notes/architecture.md"));
            }
            other => panic!("expected ToolResult, got {other:?}"),
        }

        // 6. ReadAsset returns base64 PNG with verified MIME
        match index.execute(&TunnelRequest::ReadAsset {
            rel_path: Some("assets/diagram.png".to_owned()),
            file_id: None,
        }) {
            TunnelPayload::ReadAsset(asset) => {
                assert_eq!(asset.mime_type, "image/png");
                assert_eq!(asset.size_bytes, png_bytes.len() as u64);
                assert!(!asset.content_base64.is_empty());
            }
            other => panic!("expected ReadAsset, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn mount_sentinel_blocks_missing_or_unmounted_empty_dir() {
        let missing = std::env::temp_dir().join("kb_agent_definitely_missing_dir_99999");
        assert!(matches!(
            scan_local_vault(&missing, true),
            Err(ScanError::MountUnavailable(_))
        ));

        let empty = make_temp_dir("empty_mount");
        assert!(matches!(
            scan_local_vault(&empty, true),
            Err(ScanError::MountUnavailable(_))
        ));

        std::fs::write(empty.join(".kb-rag-vault"), "").unwrap();
        assert!(scan_local_vault(&empty, true).is_ok());

        std::fs::remove_file(empty.join(".kb-rag-vault")).unwrap();
        std::fs::write(empty.join("index.md"), "# Note").unwrap();
        assert!(scan_local_vault(&empty, true).is_ok());

        let _ = std::fs::remove_dir_all(&empty);
    }

    #[cfg(unix)]
    #[test]
    fn scan_local_vault_rejects_escaping_symlinks() {
        use std::os::unix::fs::symlink;

        let base = make_temp_dir("symlink_reject");
        let vault = base.join("vault");
        let outside = base.join("outside");
        std::fs::create_dir_all(vault.join(".obsidian")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        std::fs::write(vault.join("ok.md"), "# Safe").unwrap();
        let outside_file = outside.join("external_doc.md");
        std::fs::write(&outside_file, "do not exfiltrate").unwrap();
        symlink(&outside_file, vault.join("evil.md")).unwrap();

        let result = scan_local_vault(&vault, false).expect("scan completes");
        let paths: Vec<&str> = result.files.iter().map(|f| f.entry.rel_path.as_str()).collect();
        assert_eq!(paths, vec!["ok.md"]);
        assert!(
            result
                .warnings
                .iter()
                .any(|w| w.contains("evil.md") && w.contains("symlink"))
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn scan_and_local_index_block_in_vault_symlinks_to_credentials_and_ignored_files() {
        use std::os::unix::fs::symlink;

        let vault = make_temp_dir("in_vault_symlink_cred");
        std::fs::create_dir_all(vault.join(".obsidian")).unwrap();
        std::fs::create_dir_all(vault.join("notes")).unwrap();
        std::fs::create_dir_all(vault.join("private")).unwrap();

        std::fs::write(vault.join(".kb-rag-ignore"), "private/\n").unwrap();
        std::fs::write(vault.join(".env"), "API_SECRET=super-sensitive-value\n").unwrap();
        std::fs::write(vault.join("id_rsa"), "PRIVATE KEY CONTENT\n").unwrap();
        std::fs::write(vault.join("private/diary.md"), "# Secret Diary\n").unwrap();
        std::fs::write(vault.join("notes/ok.md"), "# Public Note\n\nSafe body.\n").unwrap();

        // In-vault symlinks with benign names pointing to excluded files MUST be blocked!
        symlink(vault.join(".env"), vault.join("notes/leak_env.md")).unwrap();
        symlink(vault.join("id_rsa"), vault.join("notes/leak_key.txt")).unwrap();
        symlink(vault.join("private/diary.md"), vault.join("notes/leak_diary.md")).unwrap();

        let index = LocalVaultIndex::load(&vault, false).expect("load local index");
        match index.execute(&TunnelRequest::VaultTree) {
            TunnelPayload::VaultTree(tree) => {
                let paths: Vec<&str> = tree.files.iter().map(|f| f.rel_path.as_str()).collect();
                assert_eq!(paths, vec!["notes/ok.md"]);
            }
            other => panic!("expected VaultTree, got {other:?}"),
        }

        // Grep must NOT find leaked secret content.
        match index.execute(&TunnelRequest::GrepNotes {
            pattern: "super-sensitive-value".to_owned(),
            literal: true,
            case_sensitive: false,
            prefix: None,
            tag: None,
            limit: Some(10),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(res) => assert_eq!(res.hit_count, 0),
            other => panic!("expected ToolResult, got {other:?}"),
        }

        // Even if a previously indexed note is later replaced on disk with a symlink to `.env`,
        // on-demand ReadFile / ReadNote MUST reject it immediately before returning content!
        std::fs::remove_file(vault.join("notes/ok.md")).unwrap();
        symlink(vault.join(".env"), vault.join("notes/ok.md")).unwrap();
        assert!(matches!(
            index.execute(&TunnelRequest::ReadFile {
                rel_path: Some("notes/ok.md".to_owned()),
                file_id: None,
            }),
            TunnelPayload::Error(_)
        ));
        assert!(matches!(
            index.execute(&TunnelRequest::ReadNote {
                rel_path: "notes/ok.md".to_owned(),
                heading: None,
                start_line: None,
                end_line: None,
                max_lines: 50,
                scope: TunnelScope::default(),
            }),
            TunnelPayload::Error(_)
        ));

        let _ = std::fs::remove_dir_all(&vault);
    }

    #[test]
    fn detect_case_collisions_flags_conflicting_paths() {
        let paths = vec![
            "Notes/Architecture.md".to_owned(),
            "notes/architecture.md".to_owned(),
            "Notes/Unique.md".to_owned(),
        ];
        let collisions = detect_case_collisions(&paths);
        assert_eq!(
            collisions,
            vec![("Notes/Architecture.md".to_owned(), "notes/architecture.md".to_owned())]
        );
    }

    #[cfg(unix)]
    #[test]
    fn save_config_sets_0600_permissions() {
        use std::os::unix::fs::PermissionsExt;

        use kb_agent::config::load_config;

        let dir = make_temp_dir("config_perms");
        let cfg_path = dir.join("config.json");
        let cfg = AgentConfig {
            server: "https://kb.example.com".into(),
            token: "kbr_live_secret".into(),
            vault_path: dir.clone(),
            mounts: Vec::new(),
            previously_synced: false,
            llm: None,
            embeddings: None,
            auto_update: None,
            ingest_mode: None,
            as_of_no_mtime_fallback: None,
            adaptation: None,
        };
        save_config(&cfg_path, &cfg).expect("save config");

        let mode = std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let loaded = load_config(&cfg_path).expect("load config");
        assert_eq!(loaded.token, "kbr_live_secret");
        assert_eq!(loaded.server, "https://kb.example.com");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn default_config_path_respects_windows_appdata_and_unix_xdg_precedence() {
        use std::ffi::OsString;

        let win_appdata = default_config_path_from_env(
            true,
            None,
            Some(OsString::from(r"C:\Users\Alice\AppData\Roaming")),
            None,
            Some(OsString::from(r"C:\Users\Alice")),
        )
        .expect("windows APPDATA path");
        assert_eq!(
            win_appdata,
            PathBuf::from(r"C:\Users\Alice\AppData\Roaming")
                .join("kb-rag-agent")
                .join("config.json")
        );

        let win_fallback =
            default_config_path_from_env(true, None, None, None, Some(OsString::from(r"C:\Users\Alice")))
                .expect("windows USERPROFILE fallback");
        assert_eq!(
            win_fallback,
            PathBuf::from(r"C:\Users\Alice")
                .join(".config")
                .join("kb-rag-agent")
                .join("config.json")
        );

        let unix_xdg = default_config_path_from_env(
            false,
            Some(OsString::from("/custom/xdg")),
            Some(OsString::from("/ignored/appdata")),
            Some(OsString::from("/home/alice")),
            None,
        )
        .expect("unix XDG path");
        assert_eq!(unix_xdg, PathBuf::from("/custom/xdg/kb-rag-agent/config.json"));

        let unix_home = default_config_path_from_env(
            false,
            None,
            Some(OsString::from("/ignored/appdata")),
            Some(OsString::from("/home/alice")),
            None,
        )
        .expect("unix HOME path");
        assert_eq!(unix_home, PathBuf::from("/home/alice/.config/kb-rag-agent/config.json"));
    }

    #[test]
    fn strip_windows_verbatim_prefix_handles_drive_unc_and_unix_paths() {
        assert_eq!(
            strip_windows_verbatim_prefix_str(r"\\?\C:\Users\Alice\ObsidianVault"),
            r"C:\Users\Alice\ObsidianVault"
        );
        assert_eq!(
            strip_windows_verbatim_prefix_str(r"\\?\UNC\nas.local\obsidian\vault"),
            r"\\nas.local\obsidian\vault"
        );
        assert_eq!(
            strip_windows_verbatim_prefix_str("/volume1/obsidian"),
            "/volume1/obsidian"
        );
    }

    #[test]
    fn cli_and_resolve_config_default_server_url_while_honoring_overrides() {
        use clap::Parser;

        use super::{Cli, Commands, DEFAULT_SERVER_URL, resolve_config};

        let parsed_default = Cli::try_parse_from([
            "kb-rag-agent",
            "link",
            "--token",
            "kbr_live_default_test",
            "--path",
            "/tmp/vault",
        ])
        .expect("parse link without --server");
        match parsed_default.command {
            Commands::Link { server, .. } => assert_eq!(server, DEFAULT_SERVER_URL),
            other => panic!("expected Link command, got {other:?}"),
        }

        let parsed_override = Cli::try_parse_from([
            "kb-rag-agent",
            "link",
            "--server",
            "http://127.0.0.1:8000",
            "--token",
            "kbr_live_override_test",
            "--path",
            "/tmp/vault",
        ])
        .expect("parse link with explicit --server");
        match parsed_override.command {
            Commands::Link { server, .. } => assert_eq!(server, "http://127.0.0.1:8000"),
            other => panic!("expected Link command, got {other:?}"),
        }

        let dir = make_temp_dir("resolve_server_default");
        let missing_cfg = dir.join("missing.json");
        let resolved_default = resolve_config(
            &missing_cfg,
            None,
            Some("kbr_live_tok".to_owned()),
            Some(dir.clone()),
            Vec::new(),
        )
        .expect("resolve config defaults server");
        assert_eq!(resolved_default.server, DEFAULT_SERVER_URL);

        let saved_cfg_path = dir.join("config.json");
        save_config(
            &saved_cfg_path,
            &AgentConfig {
                server: "http://127.0.0.1:9000".to_owned(),
                token: "kbr_live_saved".to_owned(),
                vault_path: dir.clone(),
                mounts: Vec::new(),
                previously_synced: false,
                llm: None,
                embeddings: None,
                auto_update: Some(false),
                ingest_mode: None,
                as_of_no_mtime_fallback: None,
                adaptation: None,
            },
        )
        .expect("save config");

        let from_saved = resolve_config(&saved_cfg_path, None, None, None, Vec::new()).expect("resolve from saved");
        assert_eq!(from_saved.server, "http://127.0.0.1:9000");

        let overridden = resolve_config(
            &saved_cfg_path,
            Some("https://custom.example.com/".to_owned()),
            None,
            None,
            Vec::new(),
        )
        .expect("resolve with explicit override");
        assert_eq!(overridden.server, "https://custom.example.com");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn agent_llm_config_redacts_secrets_in_debug_and_metadata_and_parses_configure_llm() {
        use clap::Parser;
        use kb_agent::config::AgentLlmConfig;

        use super::{Cli, Commands};

        let secret = "sk-local-agent-never-leak-778899";
        let llm = AgentLlmConfig {
            provider: "deepseek".to_owned(),
            base_url: "https://api.deepseek.com/v1/".to_owned(),
            model: "deepseek-chat".to_owned(),
            reasoning_effort: None,
            api_key: secret.to_owned(),
            oauth: None,
        };

        let debug_str = format!("{llm:?}");
        assert!(!debug_str.contains(secret), "Debug output leaked api_key: {debug_str}");
        assert!(debug_str.contains("[REDACTED]"));

        let meta = llm.relay_metadata();
        assert!(meta.available);
        assert_eq!(meta.provider_label.as_deref(), Some("DeepSeek"));
        assert_eq!(meta.model.as_deref(), Some("deepseek-chat"));
        let meta_json = serde_json::to_string(&meta).expect("serialize metadata");
        assert!(!meta_json.contains(secret));
        assert!(!meta_json.contains("api.deepseek.com"));

        // Local Ollama accepts empty API key and http://127.0.0.1
        let ollama = AgentLlmConfig {
            provider: "ollama".to_owned(),
            base_url: "http://127.0.0.1:11434/v1".to_owned(),
            model: "qwen2.5:14b".to_owned(),
            reasoning_effort: None,
            api_key: String::new(),
            oauth: None,
        };
        let ollama_meta = ollama.relay_metadata();
        assert!(ollama_meta.available);
        assert_eq!(ollama_meta.provider_label.as_deref(), Some("Ollama (Local)"));
        assert_eq!(ollama_meta.model.as_deref(), Some("qwen2.5:14b"));

        // Cloud metadata IPs (including IPv4-mapped IPv6) are rejected even on local agent
        for bad_url in [
            "http://169.254.169.254/v1",
            "http://[::ffff:169.254.169.254]/v1",
            "http://[::ffff:0.0.0.0]/v1",
        ] {
            let bad_meta = AgentLlmConfig {
                provider: "custom".to_owned(),
                base_url: bad_url.to_owned(),
                model: "evil".to_owned(),
                reasoning_effort: None,
                api_key: String::new(),
                oauth: None,
            };
            assert!(
                bad_meta.normalized_and_validated().is_err(),
                "expected {bad_url} to be rejected"
            );
        }

        // Switching providers in non-interactive configure-llm MUST NOT copy the old provider's API key
        let switched =
            super::resolve_configure_llm_input(Some("ollama".to_owned()), None, None, None, None, false, Some(&llm))
                .expect("switch to ollama");
        assert_eq!(switched.provider, "ollama");
        assert_eq!(switched.base_url, "http://127.0.0.1:11434/v1");
        assert!(switched.api_key.is_empty(), "old DeepSeek key must not leak to Ollama");

        // Updating only --model on the SAME provider & base URL preserves the saved API key
        let model_only = super::resolve_configure_llm_input(
            Some("deepseek".to_owned()),
            None,
            Some("deepseek-reasoner".to_owned()),
            None,
            None,
            false,
            Some(&llm),
        )
        .expect("update model on same provider");
        assert_eq!(model_only.api_key, secret);
        assert_eq!(model_only.model, "deepseek-reasoner");

        // Updating only --reasoning-effort on an existing Codex config preserves custom model, custom base_url, and OAuth tokens
        let existing_custom_codex = AgentLlmConfig {
            provider: "openai-codex".to_owned(),
            base_url: "https://custom-codex.example.com/backend-api/codex".to_owned(),
            model: "gpt-5.4".to_owned(),
            reasoning_effort: Some("medium".to_owned()),
            api_key: String::new(),
            oauth: Some(kb_agent::config::AgentLlmOAuthConfig {
                access_token: "at_preserve_me".to_owned(),
                refresh_token: "rt_preserve_me".to_owned(),
                expires_at_unix: 1_900_000_000,
                account_id: "acct_preserve_me".to_owned(),
            }),
        };
        let effort_only = super::resolve_configure_llm_input(
            None,
            None,
            None,
            Some("high".to_owned()),
            None,
            false,
            Some(&existing_custom_codex),
        )
        .expect("update reasoning effort only");
        assert_eq!(effort_only.model, "gpt-5.4");
        assert_eq!(
            effort_only.base_url,
            "https://custom-codex.example.com/backend-api/codex"
        );
        assert_eq!(effort_only.reasoning_effort.as_deref(), Some("high"));
        assert_eq!(
            effort_only.oauth.as_ref().map(|o| o.refresh_token.as_str()),
            Some("rt_preserve_me")
        );

        // CLI parses configure-llm subcommand cleanly (including --reasoning-effort)
        let parsed = Cli::try_parse_from([
            "kb-rag-agent",
            "configure-llm",
            "--provider",
            "openai-codex",
            "--model",
            "gpt-6.3-astra",
            "--reasoning-effort",
            "high",
        ])
        .expect("parse configure-llm");
        match parsed.command {
            Commands::ConfigureLlm(args) => {
                assert_eq!(args.provider.as_deref(), Some("openai-codex"));
                assert_eq!(args.model.as_deref(), Some("gpt-6.3-astra"));
                assert_eq!(args.reasoning_effort.as_deref(), Some("high"));
                assert!(!args.clear);
            }
            other => panic!("expected ConfigureLlm, got {other:?}"),
        }

        // CLI parses login-openai subcommand with --model, --reasoning-effort, --manual, and --no-browser
        let parsed_login = Cli::try_parse_from([
            "kb-rag-agent",
            "login-openai",
            "--model",
            "gpt-5.4",
            "--reasoning-effort",
            "xhigh",
            "--manual",
            "--no-browser",
        ])
        .expect("parse login-openai");
        match parsed_login.command {
            Commands::LoginOpenai(args) => {
                assert_eq!(args.model.as_deref(), Some("gpt-5.4"));
                assert_eq!(args.reasoning_effort.as_deref(), Some("xhigh"));
                assert!(!args.device);
                assert!(args.manual);
                assert!(args.no_browser);
            }
            other => panic!("expected LoginOpenai, got {other:?}"),
        }

        // CLI parses login-openai --device and rejects conflicting --device + --manual
        let parsed_device =
            Cli::try_parse_from(["kb-rag-agent", "login-openai", "--device", "--model", "gpt-6.3-astra"])
                .expect("parse login-openai --device");
        match parsed_device.command {
            Commands::LoginOpenai(args) => {
                assert!(args.device);
                assert!(!args.manual);
                assert_eq!(args.model.as_deref(), Some("gpt-6.3-astra"));
            }
            other => panic!("expected LoginOpenai --device, got {other:?}"),
        }
        assert!(
            Cli::try_parse_from(["kb-rag-agent", "login-openai", "--device", "--manual"]).is_err(),
            "--device and --manual must conflict"
        );
        assert!(
            Cli::try_parse_from([
                "kb-rag-agent",
                "configure-llm",
                "--provider",
                "openai-codex",
                "--device"
            ])
            .is_ok(),
            "configure-llm must accept --device"
        );
        assert!(
            Cli::try_parse_from(["kb-rag-agent", "setup", "--device-oauth"]).is_ok(),
            "setup must accept --device-oauth"
        );

        // Built-in provider preset defaults: Codex gpt-6.3-astra, DeepSeek deepseek-flash,
        // and CN & Global ZDR presets + legacy `qwen` alias.
        let codex_preset = kb_agent::config::find_llm_provider_preset("openai-codex").expect("codex preset");
        assert_eq!(codex_preset.default_model, "gpt-6.3-astra");
        let deepseek_preset = kb_agent::config::find_llm_provider_preset("deepseek").expect("deepseek preset");
        assert_eq!(deepseek_preset.default_model, "deepseek-flash");

        for (provider_in, expected_id, expected_url, expected_model) in [
            (
                "bailian-intl",
                "bailian-intl",
                "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
                "qwen-flash",
            ),
            (
                "qwen",
                "bailian-intl",
                "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
                "qwen-flash",
            ),
            (
                "bailian-cn",
                "bailian-cn",
                "https://dashscope.aliyuncs.com/compatible-mode/v1",
                "qwen-flash",
            ),
            (
                "tencent-tokenhub",
                "tencent-tokenhub",
                "https://api.lkeap.cloud.tencent.com/v1",
                "deepseek-flash",
            ),
            (
                "volcano-ark",
                "volcano-ark",
                "https://ark.cn-beijing.volces.com/api/v3",
                "deepseek-flash",
            ),
            (
                "fireworks",
                "fireworks",
                "https://api.fireworks.ai/inference/v1",
                "accounts/fireworks/models/deepseek-v3",
            ),
        ] {
            let resolved = super::resolve_configure_llm_input(
                Some(provider_in.to_owned()),
                None,
                None,
                None,
                Some("sk-zdr-preset-key".to_owned()),
                false,
                Some(&llm),
            )
            .unwrap_or_else(|e| panic!("configure-llm preset {provider_in} failed: {e}"));
            let valid = resolved
                .normalized_and_validated()
                .unwrap_or_else(|e| panic!("validate preset {provider_in} failed: {e}"));
            assert_eq!(valid.provider, expected_id);
            assert_eq!(valid.base_url, expected_url);
            assert_eq!(valid.model, expected_model);
            assert_eq!(valid.api_key, "sk-zdr-preset-key");
        }

        // Alias normalization for openai-codex / codex / chatgpt and legacy JSON backward compatibility
        let legacy_json = r#"{"provider":"deepseek","base_url":"https://api.deepseek.com/v1","model":"deepseek-chat","api_key":"sk-legacy"}"#;
        let legacy: AgentLlmConfig = serde_json::from_str(legacy_json).expect("legacy config without oauth");
        assert!(legacy.oauth.is_none());
        assert!(legacy.reasoning_effort.is_none());

        let codex_without_oauth = AgentLlmConfig {
            provider: "chatgpt".to_owned(),
            base_url: "https://chatgpt.com/backend-api/codex".to_owned(),
            model: "gpt-6.3-astra".to_owned(),
            reasoning_effort: None,
            api_key: String::new(),
            oauth: None,
        };
        assert!(codex_without_oauth.normalized_and_validated().is_err());

        let codex_with_oauth = AgentLlmConfig {
            provider: "codex".to_owned(),
            base_url: "https://chatgpt.com/backend-api/codex".to_owned(),
            model: "gpt-6.3-astra".to_owned(),
            reasoning_effort: None,
            api_key: String::new(),
            oauth: Some(kb_agent::config::AgentLlmOAuthConfig {
                access_token: "at_secret_999".to_owned(),
                refresh_token: "rt_secret_888".to_owned(),
                expires_at_unix: 1_900_000_000,
                account_id: "acct_secret_777".to_owned(),
            }),
        };
        let codex_valid = codex_with_oauth
            .normalized_and_validated()
            .expect("valid codex oauth config");
        assert_eq!(codex_valid.provider, "openai-codex");
        assert_eq!(codex_valid.reasoning_effort.as_deref(), Some("medium"));
        let codex_dbg = format!("{codex_valid:?}");
        assert!(!codex_dbg.contains("at_secret_999"));
        assert!(!codex_dbg.contains("rt_secret_888"));
        assert!(!codex_dbg.contains("acct_secret_777"));
        let codex_meta = codex_valid.relay_metadata();
        assert!(codex_meta.available);
        assert_eq!(codex_meta.provider_label.as_deref(), Some("ChatGPT (Codex)"));
        assert_eq!(codex_meta.model.as_deref(), Some("gpt-6.3-astra"));
        assert_eq!(codex_meta.reasoning_effort.as_deref(), Some("medium"));
        let codex_meta_json = serde_json::to_string(&codex_meta).expect("serialize codex metadata");
        assert!(!codex_meta_json.contains("at_secret_999"));
        assert!(!codex_meta_json.contains("rt_secret_888"));
        assert!(!codex_meta_json.contains("acct_secret_777"));
        assert!(!codex_meta_json.contains("chatgpt.com"));
    }

    #[test]
    fn resolve_update_source_supports_standalone_github_and_preserves_linked_server() {
        use super::{
            DEFAULT_GITHUB_API_BASE, DEFAULT_GITHUB_RELEASE_REPO, DEFAULT_SERVER_URL, UpdateSource,
            resolve_update_source,
        };

        let dir = make_temp_dir("resolve_update_source");
        let missing_cfg = dir.join("config.json");

        // 1. Fresh unlinked standalone install (no config.json, no --server, no --token) -> GitHub Releases.
        assert_eq!(
            resolve_update_source(&missing_cfg, None, None, None, None).expect("standalone github source"),
            UpdateSource::GitHubReleases {
                api_base: DEFAULT_GITHUB_API_BASE.to_owned(),
                repo: DEFAULT_GITHUB_RELEASE_REPO.to_owned(),
            }
        );

        // 2. Explicit --server without any token fails closed instead of silently calling public GitHub.
        let err = resolve_update_source(
            &missing_cfg,
            Some("https://kb.corp.internal".to_owned()),
            None,
            None,
            None,
        )
        .expect_err("explicit --server without token must fail closed");
        assert!(err.to_string().contains("missing --token"));

        // 3. Explicit --token without config.json uses default KB-RAG server.
        assert_eq!(
            resolve_update_source(&missing_cfg, None, Some("kbr_live_cli".to_owned()), None, None)
                .expect("explicit token source"),
            UpdateSource::Server {
                server_url: DEFAULT_SERVER_URL.to_owned(),
                token: "kbr_live_cli".to_owned(),
            }
        );

        // 4. Config.json with empty token still resolves to public GitHub Releases.
        let unlinked_cfg = dir.join("unlinked.json");
        save_config(
            &unlinked_cfg,
            &AgentConfig {
                server: String::new(),
                token: "   ".to_owned(),
                vault_path: dir.clone(),
                mounts: Vec::new(),
                previously_synced: false,
                llm: None,
                embeddings: None,
                auto_update: Some(false),
                ingest_mode: None,
                as_of_no_mtime_fallback: None,
                adaptation: None,
            },
        )
        .expect("save unlinked config");
        assert_eq!(
            resolve_update_source(&unlinked_cfg, None, None, None, None).expect("unlinked config uses github"),
            UpdateSource::GitHubReleases {
                api_base: DEFAULT_GITHUB_API_BASE.to_owned(),
                repo: DEFAULT_GITHUB_RELEASE_REPO.to_owned(),
            }
        );

        // 5. Linked config.json preserves custom server URL and stored bearer token.
        let linked_cfg = dir.join("linked.json");
        save_config(
            &linked_cfg,
            &AgentConfig {
                server: "https://kb.selfhosted.example/".to_owned(),
                token: "kbr_live_saved".to_owned(),
                vault_path: dir.clone(),
                mounts: Vec::new(),
                previously_synced: false,
                llm: None,
                embeddings: None,
                auto_update: Some(false),
                ingest_mode: None,
                as_of_no_mtime_fallback: None,
                adaptation: None,
            },
        )
        .expect("save linked config");
        assert_eq!(
            resolve_update_source(&linked_cfg, None, None, None, None).expect("linked config uses server"),
            UpdateSource::Server {
                server_url: "https://kb.selfhosted.example".to_owned(),
                token: "kbr_live_saved".to_owned(),
            }
        );

        // 6. Explicit --server overrides linked config.json server while reusing its token.
        assert_eq!(
            resolve_update_source(
                &linked_cfg,
                Some("https://staging.example.com/".to_owned()),
                None,
                None,
                None,
            )
            .expect("explicit server override"),
            UpdateSource::Server {
                server_url: "https://staging.example.com".to_owned(),
                token: "kbr_live_saved".to_owned(),
            }
        );

        // 7. Explicit --repo or --github-api-base selects GitHub Releases even when linked config.json exists.
        assert_eq!(
            resolve_update_source(
                &linked_cfg,
                None,
                None,
                Some("https://ghe.example.com/api/v3".to_owned()),
                Some("my-org/kb-rag-agent".to_owned()),
            )
            .expect("explicit github override"),
            UpdateSource::GitHubReleases {
                api_base: "https://ghe.example.com/api/v3".to_owned(),
                repo: "my-org/kb-rag-agent".to_owned(),
            }
        );

        // 8. Combining explicit --server/--token with --repo/--github-api-base fails closed.
        let conflict_err = resolve_update_source(
            &linked_cfg,
            Some("https://kb.selfhosted.example".to_owned()),
            None,
            None,
            Some("my-org/kb-rag-agent".to_owned()),
        )
        .expect_err("conflicting server and github flags must fail");
        assert!(conflict_err.to_string().contains("cannot combine"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_parses_update_and_opt_in_auto_update_and_avoids_failed_version_retry_loop() {
        use std::collections::HashSet;

        use clap::Parser;
        use kb_sync::protocol::HeartbeatResponse;

        use super::{Cli, Commands, maybe_schedule_auto_update, resolve_idle_auto_update_enabled};

        let parsed_check = Cli::try_parse_from(["kb-rag-agent", "update", "--check"]).expect("parse update --check");
        match parsed_check.command {
            Commands::Update {
                check,
                force,
                sha256sums,
                ..
            } => {
                assert!(check);
                assert!(!force);
                assert!(sha256sums.is_none());
            }
            other => panic!("expected Update, got {other:?}"),
        }

        let parsed_force = Cli::try_parse_from([
            "kb-rag-agent",
            "update",
            "--force",
            "--sha256sums",
            "/tmp/SHA256SUMS.txt",
        ])
        .expect("parse update --force --sha256sums");
        match parsed_force.command {
            Commands::Update {
                check,
                force,
                sha256sums,
                ..
            } => {
                assert!(!check);
                assert!(force);
                assert_eq!(sha256sums.as_deref(), Some(std::path::Path::new("/tmp/SHA256SUMS.txt")));
            }
            other => panic!("expected Update, got {other:?}"),
        }

        // Default `run` has idle auto-update OFF.
        let parsed_run_default = Cli::try_parse_from(["kb-rag-agent", "run"]).expect("parse default run");
        match parsed_run_default.command {
            Commands::Run(args) => {
                assert!(!args.auto_update);
                assert!(!args.no_auto_update);
                assert!(!resolve_idle_auto_update_enabled(
                    None,
                    args.auto_update,
                    args.no_auto_update,
                    false,
                    true,
                    true
                ));
            }
            other => panic!("expected Run, got {other:?}"),
        }

        // Explicit opt-in `--auto-update` enables idle auto-update (except inside Docker).
        let parsed_run_optin =
            Cli::try_parse_from(["kb-rag-agent", "run", "--auto-update"]).expect("parse run --auto-update");
        match parsed_run_optin.command {
            Commands::Run(args) => {
                assert!(args.auto_update);
                assert!(!args.no_auto_update);
                assert!(resolve_idle_auto_update_enabled(
                    None,
                    args.auto_update,
                    args.no_auto_update,
                    false,
                    true,
                    true
                ));
                assert!(!resolve_idle_auto_update_enabled(
                    None,
                    args.auto_update,
                    args.no_auto_update,
                    true,
                    true,
                    true
                ));
            }
            other => panic!("expected Run, got {other:?}"),
        }

        // Explicit `--no-auto-update` overrides config opt-in (`auto_update: Some(true)`).
        let parsed_run = Cli::try_parse_from(["kb-rag-agent", "run", "--no-auto-update"]).expect("parse run flag");
        match parsed_run.command {
            Commands::Run(args) => {
                assert!(!args.auto_update);
                assert!(args.no_auto_update);
                assert!(!resolve_idle_auto_update_enabled(
                    Some(true),
                    args.auto_update,
                    args.no_auto_update,
                    false,
                    true,
                    true
                ));
            }
            other => panic!("expected Run, got {other:?}"),
        }

        // Passing both `--auto-update` and `--no-auto-update` (e.g. env opt-in + CLI disable) parses cleanly
        // and `--no-auto-update` takes fail-safe precedence.
        let parsed_run_both = Cli::try_parse_from(["kb-rag-agent", "run", "--auto-update", "--no-auto-update"])
            .expect("parse both flags without conflict");
        match parsed_run_both.command {
            Commands::Run(args) => {
                assert!(args.auto_update);
                assert!(args.no_auto_update);
                assert!(!resolve_idle_auto_update_enabled(
                    Some(true),
                    args.auto_update,
                    args.no_auto_update,
                    false,
                    true,
                    true
                ));
            }
            other => panic!("expected Run, got {other:?}"),
        }

        // BoolishValueParser accepts numeric env values ("1"/"0") documented in README/THREAT_MODEL.
        {
            use clap::builder::TypedValueParser;
            let parser = clap::builder::BoolishValueParser::new();
            let cmd = clap::Command::new("test");
            let arg = clap::Arg::new("auto-update");
            assert!(parser.parse_ref(&cmd, Some(&arg), std::ffi::OsStr::new("1")).unwrap());
            assert!(!parser.parse_ref(&cmd, Some(&arg), std::ffi::OsStr::new("0")).unwrap());
        }

        // Remote TriggerUpdate RPC fails closed when opt-in auto_update_enabled is false.
        {
            use kb_agent::client::AgentClient;
            use kb_agent::updater::UpdateTriggerRequest;
            use tokio::sync::{mpsc, oneshot};

            use super::dispatch_remote_update_check;

            let client = AgentClient::new("http://127.0.0.1:1", "kbr_live_test").unwrap();
            let (completed_tx, _completed_rx) = mpsc::channel(1);
            let (reply_tx, mut reply_rx) = oneshot::channel();
            let exe = PathBuf::from("/usr/local/bin/kb-rag-agent");
            dispatch_remote_update_check(
                &client,
                Some(kb_sync::protocol::AgentPlatform::LinuxX86_64),
                Some(&exe),
                false,
                false,
                false,
                &completed_tx,
                UpdateTriggerRequest {
                    target_version: Some("99.0.0".to_owned()),
                    force: true,
                    reply_tx,
                },
            );
            let reply = reply_rx.try_recv().expect("immediate disabled reply");
            assert_eq!(reply.status, "disabled");
        }

        // Config default `auto_update: None` is disabled; explicit `Some(true)` opts in.
        let default_cfg = AgentConfig {
            server: "https://kb.example.com".to_owned(),
            token: "kbr_live_test".to_owned(),
            vault_path: PathBuf::from("/tmp/vault"),
            mounts: Vec::new(),
            previously_synced: false,
            llm: None,
            embeddings: None,
            auto_update: None,
            ingest_mode: None,
            as_of_no_mtime_fallback: None,
            adaptation: None,
        };
        assert!(!default_cfg.auto_update_enabled());
        assert!(resolve_idle_auto_update_enabled(
            Some(true),
            false,
            false,
            false,
            true,
            true
        ));

        let hb = HeartbeatResponse {
            ok: true,
            vault_id: 1,
            vault_revision: 1,
            latest_agent_version: Some("99.0.0".to_owned()),
            update_available: Some(true),
        };

        // Disabled auto_update never schedules.
        let mut pending = None;
        let mut failed = HashSet::new();
        maybe_schedule_auto_update(&hb, false, false, &failed, &mut pending);
        assert!(pending.is_none());

        // Failed version never retry-loops.
        failed.insert("99.0.0".to_owned());
        maybe_schedule_auto_update(&hb, true, false, &failed, &mut pending);
        assert!(pending.is_none());

        // Enabled and not failed schedules once with jitter.
        failed.clear();
        maybe_schedule_auto_update(&hb, true, false, &failed, &mut pending);
        assert_eq!(pending.as_ref().map(|(v, _)| v.as_str()), Some("99.0.0"));
    }

    #[test]
    fn evaluate_config_llm_reload_handles_add_noop_update_clear_and_invalid_json() {
        use kb_agent::config::AgentLlmConfig;

        use super::{
            ConfigLlmReloadOutcome, evaluate_config_llm_reload, format_llm_apply_guidance, read_config_file_hash,
        };

        let dir = make_temp_dir("llm_hot_reload_eval");
        let cfg_path = dir.join("config.json");

        // 1. Initial config with no LLM -> Unchanged when current_relay is None
        let mut cfg = AgentConfig {
            server: "https://kb.example.com".to_owned(),
            token: "kbr_live_reload_test".to_owned(),
            vault_path: dir.clone(),
            mounts: Vec::new(),
            previously_synced: false,
            llm: None,
            embeddings: None,
            auto_update: Some(false),
            ingest_mode: None,
            as_of_no_mtime_fallback: None,
            adaptation: None,
        };
        save_config(&cfg_path, &cfg).expect("save initial config");
        let mut last_hash = read_config_file_hash(&cfg_path).expect("hash initial");
        let eval = evaluate_config_llm_reload(&cfg_path, last_hash, None, None);
        assert_eq!(eval.next_hash, last_hash);
        assert!(matches!(eval.llm_outcome, ConfigLlmReloadOutcome::Unchanged));

        // 2. Adding DeepSeek config -> Updated
        cfg.llm = Some(AgentLlmConfig {
            provider: "deepseek".to_owned(),
            base_url: "https://api.deepseek.com/v1".to_owned(),
            model: "deepseek-flash".to_owned(),
            reasoning_effort: None,
            api_key: "sk-hot-reload-1".to_owned(),
            oauth: None,
        });
        save_config(&cfg_path, &cfg).expect("save deepseek config");
        let eval = evaluate_config_llm_reload(&cfg_path, last_hash, None, None);
        last_hash = eval.next_hash;
        let relay = match eval.llm_outcome {
            ConfigLlmReloadOutcome::Updated(r) => r,
            _ => panic!("expected Updated after adding LLM config"),
        };
        assert_eq!(relay.metadata().provider_label.as_deref(), Some("DeepSeek"));
        assert_eq!(relay.metadata().model.as_deref(), Some("deepseek-flash"));

        // 3. Re-evaluating unchanged config.json -> Unchanged (even if live relay was updated in memory
        //    without persisting to disk, e.g., env-var-overridden Docker config or failed OAuth disk persist)
        let detached_relay = kb_agent::llm_relay::AgentLlmRelay::new(&AgentLlmConfig {
            provider: "deepseek".to_owned(),
            base_url: "https://api.deepseek.com/v1".to_owned(),
            model: "deepseek-v4-pro".to_owned(),
            reasoning_effort: None,
            api_key: "sk-hot-reload-1".to_owned(),
            oauth: None,
        })
        .expect("build detached relay");
        let eval = evaluate_config_llm_reload(&cfg_path, last_hash, Some(&detached_relay), None);
        assert_eq!(eval.next_hash, last_hash);
        assert!(
            matches!(eval.llm_outcome, ConfigLlmReloadOutcome::Unchanged),
            "unchanged config.json must not revert in-memory live relay updates"
        );

        // 4. Self-written UpdateLlmSettings updates relay + disk -> Unchanged (no redundant rebuild)
        relay
            .update_settings("deepseek-v4-pro", None)
            .expect("live update_settings persists to config.json");
        let eval = evaluate_config_llm_reload(&cfg_path, last_hash, Some(&relay), None);
        assert_ne!(eval.next_hash, last_hash);
        last_hash = eval.next_hash;
        assert!(matches!(eval.llm_outcome, ConfigLlmReloadOutcome::Unchanged));

        // 5. External change (rotated API key or new provider) -> Updated
        cfg.llm = Some(AgentLlmConfig {
            provider: "qwen".to_owned(),
            base_url: "https://dashscope-intl.aliyuncs.com/compatible-mode/v1".to_owned(),
            model: "qwen-flash".to_owned(),
            reasoning_effort: None,
            api_key: "sk-hot-reload-2".to_owned(),
            oauth: None,
        });
        save_config(&cfg_path, &cfg).expect("save qwen config");
        let eval = evaluate_config_llm_reload(&cfg_path, last_hash, Some(&relay), None);
        last_hash = eval.next_hash;
        let relay2 = match eval.llm_outcome {
            ConfigLlmReloadOutcome::Updated(r) => r,
            _ => panic!("expected Updated after switching provider"),
        };
        // Legacy `qwen` provider ID resolves cleanly to Alibaba Bailian (Global)
        assert_eq!(
            relay2.metadata().provider_label.as_deref(),
            Some("Alibaba Bailian (Global)")
        );
        assert_eq!(relay2.metadata().model.as_deref(), Some("qwen-flash"));

        // 6. Malformed JSON on disk -> Error once (caller preserves active relay2), then Unchanged until fixed
        std::fs::write(&cfg_path, "{broken json").expect("write broken json");
        let eval = evaluate_config_llm_reload(&cfg_path, last_hash, Some(&relay2), None);
        last_hash = eval.next_hash;
        assert!(matches!(eval.llm_outcome, ConfigLlmReloadOutcome::Error(_)));
        let repeat_eval = evaluate_config_llm_reload(&cfg_path, last_hash, Some(&relay2), None);
        assert!(matches!(repeat_eval.llm_outcome, ConfigLlmReloadOutcome::Unchanged));

        // 7. Clearing LLM config -> Cleared
        cfg.llm = None;
        save_config(&cfg_path, &cfg).expect("save cleared config");
        let eval = evaluate_config_llm_reload(&cfg_path, last_hash, Some(&relay2), None);
        assert!(matches!(eval.llm_outcome, ConfigLlmReloadOutcome::Cleared));

        // 8. Missing config.json (Docker env-only mode) -> Unchanged on repeated polls
        let missing_cfg = dir.join("missing.json");
        let missing_eval = evaluate_config_llm_reload(&missing_cfg, None, Some(&detached_relay), None);
        assert_eq!(missing_eval.next_hash, None);
        assert!(matches!(missing_eval.llm_outcome, ConfigLlmReloadOutcome::Unchanged));

        // 9. CLI guidance mentions automatic hot-reload and restart fallback for older agents
        let saved_guidance = format_llm_apply_guidance(false);
        assert!(saved_guidance.contains("hot-reload"));
        assert!(saved_guidance.contains("kb-rag-agent run"));
        assert!(saved_guidance.contains("restart"));

        let cleared_guidance = format_llm_apply_guidance(true);
        assert!(cleared_guidance.contains("kb-rag-agent run"));
        assert!(cleared_guidance.contains("restart"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_parses_repeatable_vault_flags_detects_conflicts_and_hot_reload_mount_changes() {
        use clap::Parser;
        use kb_agent::config::{VaultMount, clean_canonical_vault_path};

        use super::{Cli, Commands, evaluate_config_llm_reload, read_config_file_hash, resolve_staging_vault_path};

        // 1. Repeatable `--vault` parses cleanly across link, run, serve-once, mcp, setup.
        for subcmd in [
            vec![
                "kb-rag-agent",
                "link",
                "--token",
                "kbr_live_tok",
                "--vault",
                "notes=/tmp/a",
                "--vault",
                "papers=/tmp/b",
            ],
            vec![
                "kb-rag-agent",
                "run",
                "--vault",
                "notes=/tmp/a",
                "--vault",
                "papers=/tmp/b",
            ],
            vec![
                "kb-rag-agent",
                "serve-once",
                "--vault",
                "notes=/tmp/a",
                "--vault",
                "papers=/tmp/b",
            ],
            vec![
                "kb-rag-agent",
                "mcp",
                "--vault",
                "notes=/tmp/a",
                "--vault",
                "papers=/tmp/b",
            ],
            vec![
                "kb-rag-agent",
                "setup",
                "--vault",
                "notes=/tmp/a",
                "--vault",
                "papers=/tmp/b",
            ],
        ] {
            let parsed = Cli::try_parse_from(&subcmd).unwrap_or_else(|e| panic!("failed parsing {subcmd:?}: {e}"));
            let vaults = match parsed.command {
                Commands::Link { vault, .. } => vault,
                Commands::Run(args) => args.vault,
                Commands::ServeOnce(args) => args.vault,
                Commands::Mcp(args) => args.vault,
                Commands::Setup(args) => args.vault,
                other => panic!("unexpected command: {other:?}"),
            };
            assert_eq!(vaults, vec!["notes=/tmp/a".to_owned(), "papers=/tmp/b".to_owned()]);
        }

        // 2. Combining `--path` and `--vault` is rejected by clap.
        assert!(
            Cli::try_parse_from([
                "kb-rag-agent",
                "link",
                "--token",
                "kbr_live_tok",
                "--path",
                "/tmp/a",
                "--vault",
                "notes=/tmp/b",
            ])
            .is_err()
        );
        assert!(Cli::try_parse_from(["kb-rag-agent", "mcp", "--path", "/tmp/a", "--vault", "/tmp/b"]).is_err());

        // 3. `init-staging --vault <name>` resolves named mount from multi-root config.json and defaults to primary.
        let dir = make_temp_dir("multi_root_cli_helpers");
        let notes = dir.join("notes");
        let papers = dir.join("papers");
        std::fs::create_dir_all(&notes).unwrap();
        std::fs::create_dir_all(&papers).unwrap();
        let canon_notes = clean_canonical_vault_path(std::fs::canonicalize(&notes).unwrap());
        let canon_papers = clean_canonical_vault_path(std::fs::canonicalize(&papers).unwrap());

        let cfg_path = dir.join("config.json");
        let mut cfg = AgentConfig {
            server: "https://kb.example.com".to_owned(),
            token: "kbr_live_multi_test".to_owned(),
            vault_path: canon_notes.clone(),
            mounts: vec![
                VaultMount {
                    name: "notes".to_owned(),
                    path: canon_notes.clone(),
                },
                VaultMount {
                    name: "papers".to_owned(),
                    path: canon_papers.clone(),
                },
            ],
            previously_synced: false,
            llm: None,
            embeddings: None,
            auto_update: Some(false),
            ingest_mode: None,
            as_of_no_mtime_fallback: None,
            adaptation: None,
        };
        save_config(&cfg_path, &cfg).unwrap();

        assert_eq!(resolve_staging_vault_path(&cfg_path, None).unwrap(), canon_notes);
        assert_eq!(
            resolve_staging_vault_path(&cfg_path, Some("papers")).unwrap(),
            canon_papers
        );
        assert_eq!(
            resolve_staging_vault_path(&cfg_path, Some("PAPERS")).unwrap(),
            canon_papers
        );
        assert!(resolve_staging_vault_path(&cfg_path, Some("unknown_mount")).is_err());

        // 4. Config hot-reload evaluator detects both valid mount changes AND invalid mount edits.
        let active_mounts = cfg.resolved_mounts().unwrap();
        let last_hash = read_config_file_hash(&cfg_path).unwrap();
        let extra = dir.join("extra");
        std::fs::create_dir_all(&extra).unwrap();
        let canon_extra = clean_canonical_vault_path(std::fs::canonicalize(&extra).unwrap());
        cfg.mounts.push(VaultMount {
            name: "extra".to_owned(),
            path: canon_extra,
        });
        save_config(&cfg_path, &cfg).unwrap();

        let eval = evaluate_config_llm_reload(&cfg_path, last_hash, None, Some(&active_mounts));
        match eval.mounts_status {
            super::ConfigMountsReloadStatus::Changed(changed) => {
                assert_eq!(changed.len(), 3);
                assert_eq!(changed[2].name, "extra");
            }
            other => panic!("expected ConfigMountsReloadStatus::Changed, got {other:?}"),
        }

        // Invalid mounts in config.json (e.g. reserved `_staging` name) surface as Invalid, never silently ignored.
        let bad_hash = eval.next_hash;
        cfg.mounts.push(VaultMount {
            name: "_staging".to_owned(),
            path: dir.clone(),
        });
        save_config(&cfg_path, &cfg).unwrap();
        let invalid_eval = evaluate_config_llm_reload(&cfg_path, bad_hash, None, Some(&active_mounts));
        assert!(
            matches!(invalid_eval.mounts_status, super::ConfigMountsReloadStatus::Invalid(_)),
            "expected Invalid mounts status, got {:?}",
            invalid_eval.mounts_status
        );

        // 5. `init-staging --vault <explicit_dir>` still works even if config.json is corrupted.
        std::fs::write(&cfg_path, "{corrupt json").unwrap();
        assert_eq!(
            resolve_staging_vault_path(&cfg_path, Some(papers.to_str().unwrap())).unwrap(),
            papers
        );

        // 6. `resolve_link_mounts` reuses existing saved multi-root mounts when rotating token without --path/--vault.
        let mut relink_cfg = AgentConfig {
            server: "https://kb.example.com".to_owned(),
            token: "kbr_live_old_token_123456".to_owned(),
            vault_path: canon_notes.clone(),
            mounts: Vec::new(),
            previously_synced: false,
            llm: None,
            embeddings: None,
            auto_update: None,
            ingest_mode: None,
            as_of_no_mtime_fallback: None,
            adaptation: None,
        };
        relink_cfg
            .apply_mounts(vec![
                VaultMount {
                    name: "notes".to_owned(),
                    path: canon_notes.clone(),
                },
                VaultMount {
                    name: "papers".to_owned(),
                    path: canon_papers.clone(),
                },
            ])
            .unwrap();
        save_config(&cfg_path, &relink_cfg).unwrap();

        let reused =
            super::resolve_link_mounts(&cfg_path, None, Vec::new()).expect("reuses saved mounts on token rotation");
        assert_eq!(reused.len(), 2);
        assert_eq!(reused[0].name, "notes");
        assert_eq!(reused[0].path, canon_notes);
        assert_eq!(reused[1].name, "papers");
        assert_eq!(reused[1].path, canon_papers);

        let missing_cfg = dir.join("missing_config.json");
        assert!(super::resolve_link_mounts(&missing_cfg, None, Vec::new()).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_parses_configure_embeddings_prints_privacy_notices_and_never_leaks_to_heartbeat() {
        use clap::Parser;
        use kb_agent::config::{AgentEmbeddingsConfig, is_loopback_endpoint_url};
        use kb_sync::tunnel::AgentLlmRelayMetadata;

        use super::{
            Cli, Commands, build_heartbeat_request, format_embeddings_privacy_notice,
            resolve_configure_embeddings_input,
        };

        let parsed = Cli::try_parse_from([
            "kb-rag-agent",
            "configure-embeddings",
            "--provider",
            "ollama",
            "--base-url",
            "http://127.0.0.1:11434/v1",
            "--model",
            "bge-m3",
            "--min-cosine",
            "0.42",
        ])
        .expect("parse configure-embeddings");
        match parsed.command {
            Commands::ConfigureEmbeddings(args) => {
                assert_eq!(args.provider.as_deref(), Some("ollama"));
                assert_eq!(args.base_url.as_deref(), Some("http://127.0.0.1:11434/v1"));
                assert_eq!(args.model.as_deref(), Some("bge-m3"));
                assert_eq!(args.min_cosine, Some(0.42));
                assert!(!args.clear);
            }
            other => panic!("expected ConfigureEmbeddings, got {other:?}"),
        }

        let resolved = resolve_configure_embeddings_input(
            Some("ollama".to_owned()),
            None,
            None,
            None,
            false,
            None,
            None,
            None,
            None,
        )
        .expect("resolve ollama preset defaults")
        .normalized_and_validated()
        .expect("validate ollama preset");
        assert_eq!(resolved.base_url, "http://127.0.0.1:11434/v1");
        assert_eq!(resolved.model, "bge-m3");
        assert_eq!(resolved.prefix_mode, None);

        let local_notice = format_embeddings_privacy_notice(
            &resolved.provider,
            &resolved.base_url,
            is_loopback_endpoint_url(&resolved.base_url),
        );
        assert!(local_notice.contains("100% on-device"));
        assert!(local_notice.contains("NEVER sent to KB-RAG servers"));

        let builtin_notice = format_embeddings_privacy_notice("local", "", true);
        assert!(builtin_notice.contains("pure-Rust candle"));
        assert!(builtin_notice.contains("0 bytes"));

        let cloud_notice = format_embeddings_privacy_notice(
            "openai",
            "https://api.openai.com/v1",
            is_loopback_endpoint_url("https://api.openai.com/v1"),
        );
        assert!(cloud_notice.contains("Non-loopback embeddings endpoint"));
        assert!(cloud_notice.contains("api.openai.com"));
        assert!(cloud_notice.contains("NEVER sent to KB-RAG servers"));

        // Verify heartbeat wire payload schema never carries embeddings config or secrets.
        let _secret_cfg = AgentEmbeddingsConfig {
            provider: "openai".to_owned(),
            base_url: "https://api.openai.com/v1".to_owned(),
            model: "text-embedding-3-small".to_owned(),
            api_key: "sk-embedding-secret-never-sent".to_owned(),
            min_cosine: Some(0.4),
            prefix_mode: None,
            idle_unload_secs: None,
        };
        let hb = build_heartbeat_request(
            "online".to_owned(),
            None,
            1,
            10,
            0,
            &AgentLlmRelayMetadata::default(),
            Vec::new(),
        );
        let hb_json = serde_json::to_string(&hb).expect("serialize heartbeat");
        assert!(!hb_json.contains("embedding"));
        assert!(!hb_json.contains("sk-embedding-secret-never-sent"));
    }

    #[test]
    fn cli_configure_embeddings_handles_prefix_mode_and_model_family_switches() {
        use clap::Parser;
        use kb_agent::config::{AgentEmbeddingsConfig, EmbeddingPrefixMode};

        use super::{Cli, Commands, resolve_configure_embeddings_input, resolve_embeddings_from_env_values};

        for (flag, expected) in [
            ("auto", EmbeddingPrefixMode::Auto),
            ("e5", EmbeddingPrefixMode::E5),
            ("E5", EmbeddingPrefixMode::E5),
            ("none", EmbeddingPrefixMode::None),
            ("off", EmbeddingPrefixMode::None),
        ] {
            let parsed = Cli::try_parse_from([
                "kb-rag-agent",
                "configure-embeddings",
                "--provider",
                "custom",
                "--base-url",
                "http://127.0.0.1:8000/v1",
                "--model",
                "intfloat/multilingual-e5-small",
                "--prefix-mode",
                flag,
            ])
            .expect("parse configure-embeddings with --prefix-mode");
            match parsed.command {
                Commands::ConfigureEmbeddings(args) => {
                    let parsed_mode = args
                        .prefix_mode
                        .as_deref()
                        .unwrap()
                        .parse::<EmbeddingPrefixMode>()
                        .expect("parse EmbeddingPrefixMode");
                    assert_eq!(parsed_mode, expected);
                }
                other => panic!("expected ConfigureEmbeddings, got {other:?}"),
            }
        }

        let existing_e5 = AgentEmbeddingsConfig {
            provider: "custom".to_owned(),
            base_url: "http://127.0.0.1:8000/v1".to_owned(),
            model: "intfloat/multilingual-e5-small".to_owned(),
            api_key: String::new(),
            min_cosine: Some(0.81),
            prefix_mode: Some(EmbeddingPrefixMode::None),
            idle_unload_secs: None,
        };

        // Updating endpoint on the SAME model preserves both explicit min_cosine and prefix_mode.
        let same_model_update = resolve_configure_embeddings_input(
            Some("custom".to_owned()),
            Some("http://127.0.0.1:8001/v1".to_owned()),
            None,
            None,
            false,
            None,
            None,
            None,
            Some(&existing_e5),
        )
        .expect("same-model update");
        assert_eq!(same_model_update.model, "intfloat/multilingual-e5-small");
        assert_eq!(same_model_update.min_cosine, Some(0.81));
        assert_eq!(same_model_update.prefix_mode, Some(EmbeddingPrefixMode::None));

        // Switching to another model in the SAME E5 family preserves min_cosine, resets prefix_mode to Auto (None).
        let same_family_switch = resolve_configure_embeddings_input(
            Some("custom".to_owned()),
            None,
            Some("intfloat/multilingual-e5-base".to_owned()),
            None,
            false,
            None,
            None,
            None,
            Some(&existing_e5),
        )
        .expect("same-family switch");
        assert_eq!(same_family_switch.model, "intfloat/multilingual-e5-base");
        assert_eq!(same_family_switch.min_cosine, Some(0.81));
        assert_eq!(same_family_switch.prefix_mode, None);

        // Switching from E5 -> non-E5 without --min-cosine MUST NOT carry over stale 0.81 floor or prefix_mode.
        let e5_to_bge = resolve_configure_embeddings_input(
            Some("custom".to_owned()),
            None,
            Some("BAAI/bge-base-en-v1.5".to_owned()),
            None,
            false,
            None,
            None,
            None,
            Some(&existing_e5),
        )
        .expect("e5 to bge switch");
        assert_eq!(e5_to_bge.model, "BAAI/bge-base-en-v1.5");
        assert_eq!(e5_to_bge.min_cosine, None);
        assert_eq!(e5_to_bge.prefix_mode, None);

        // Switching from BGE (0.42) -> E5 without --min-cosine MUST NOT carry over stale 0.42 floor.
        let existing_bge = AgentEmbeddingsConfig {
            provider: "custom".to_owned(),
            base_url: "http://127.0.0.1:8000/v1".to_owned(),
            model: "BAAI/bge-base-en-v1.5".to_owned(),
            api_key: String::new(),
            min_cosine: Some(0.42),
            prefix_mode: None,
            idle_unload_secs: None,
        };
        let bge_to_e5 = resolve_configure_embeddings_input(
            Some("custom".to_owned()),
            None,
            Some("intfloat/multilingual-e5-small".to_owned()),
            None,
            false,
            None,
            None,
            None,
            Some(&existing_bge),
        )
        .expect("bge to e5 switch");
        assert_eq!(bge_to_e5.model, "intfloat/multilingual-e5-small");
        assert_eq!(bge_to_e5.min_cosine, None);

        // Explicit --min-cosine and --prefix-mode overrides are always respected across model switches.
        let explicit_override = resolve_configure_embeddings_input(
            Some("custom".to_owned()),
            None,
            Some("BAAI/bge-base-en-v1.5".to_owned()),
            None,
            false,
            Some(0.65),
            Some(EmbeddingPrefixMode::E5),
            None,
            Some(&existing_e5),
        )
        .expect("explicit override on switch");
        assert_eq!(explicit_override.min_cosine, Some(0.65));
        assert_eq!(explicit_override.prefix_mode, Some(EmbeddingPrefixMode::E5));

        // Env resolution: tuning-only env vars with no persisted config return None (never fabricate empty URL/model).
        assert!(resolve_embeddings_from_env_values(None, None, None, None, None, None, Some("auto"), None).is_none());
        assert!(resolve_embeddings_from_env_values(None, None, None, None, None, Some("0.78"), None, None).is_none());
        assert!(resolve_embeddings_from_env_values(None, None, None, None, None, None, None, Some("120")).is_none());

        // Env resolution: invalid prefix_mode falls back cleanly; cross-family model override drops stale min_cosine & prefix_mode.
        let env_invalid_prefix = resolve_embeddings_from_env_values(
            Some(existing_e5.clone()),
            None,
            None,
            None,
            None,
            None,
            Some("bogus"),
            None,
        )
        .expect("persisted config preserved on invalid env prefix_mode");
        assert_eq!(env_invalid_prefix.prefix_mode, Some(EmbeddingPrefixMode::None));
        assert_eq!(env_invalid_prefix.min_cosine, Some(0.81));

        let env_e5_to_bge = resolve_embeddings_from_env_values(
            Some(existing_e5.clone()),
            None,
            None,
            Some("BAAI/bge-base-en-v1.5"),
            None,
            None,
            None,
            None,
        )
        .expect("env model override e5 -> bge");
        assert_eq!(env_e5_to_bge.model, "BAAI/bge-base-en-v1.5");
        assert_eq!(env_e5_to_bge.min_cosine, None);
        assert_eq!(env_e5_to_bge.prefix_mode, None);

        let env_same_family = resolve_embeddings_from_env_values(
            Some(existing_e5),
            None,
            None,
            Some("intfloat/multilingual-e5-base"),
            None,
            None,
            Some("E5"),
            None,
        )
        .expect("env model override within e5 family");
        assert_eq!(env_same_family.model, "intfloat/multilingual-e5-base");
        assert_eq!(env_same_family.min_cosine, Some(0.81));
        assert_eq!(env_same_family.prefix_mode, Some(EmbeddingPrefixMode::E5));
    }

    #[test]
    fn cli_parses_enable_semantic_local_embed_flags_and_feature_gate_behavior() {
        use clap::Parser;
        use kb_agent::config::{AgentEmbeddingsConfig, DEFAULT_LOCAL_EMBED_MODEL, LOCAL_EMBED_PROVIDER_ID};

        use super::{
            Cli, Commands, build_optional_embeddings_runtime, resolve_configure_embeddings_input,
            resolve_embeddings_from_env_values,
        };

        // 1. `enable-semantic` subcommand parsing.
        let parsed = Cli::try_parse_from([
            "kb-rag-agent",
            "enable-semantic",
            "--model",
            "intfloat/multilingual-e5-small",
            "--idle-unload-secs",
            "120",
            "--download-only",
        ])
        .expect("parse enable-semantic");
        match parsed.command {
            Commands::EnableSemantic(args) => {
                assert_eq!(args.model, DEFAULT_LOCAL_EMBED_MODEL);
                assert_eq!(args.idle_unload_secs, 120);
                assert!(args.download_only);
                assert!(!args.no_download);
                assert!(!args.force_download);
            }
            other => panic!("expected EnableSemantic, got {other:?}"),
        }

        // 2. `configure-embeddings --local-embed` & `mcp --local-embed` parsing.
        let cfg_cli = Cli::try_parse_from([
            "kb-rag-agent",
            "configure-embeddings",
            "--local-embed",
            "--idle-unload-secs",
            "60",
        ])
        .expect("parse configure-embeddings --local-embed");
        match cfg_cli.command {
            Commands::ConfigureEmbeddings(args) => {
                assert!(args.local_embed);
                assert_eq!(args.idle_unload_secs, Some(60));
            }
            other => panic!("expected ConfigureEmbeddings, got {other:?}"),
        }

        let mcp_cli = Cli::try_parse_from(["kb-rag-agent", "mcp", "--local-embed", "--vault", "/tmp/kb"])
            .expect("parse mcp --local-embed");
        match mcp_cli.command {
            Commands::Mcp(args) => assert!(args.local_embed),
            other => panic!("expected Mcp, got {other:?}"),
        }

        // 3. Switching from Ollama -> local via configure-embeddings or env clears stale base_url & api_key.
        let persisted_ollama = AgentEmbeddingsConfig {
            provider: "ollama".to_owned(),
            base_url: "http://127.0.0.1:11434/v1".to_owned(),
            model: "bge-m3".to_owned(),
            api_key: "sk-stale".to_owned(),
            min_cosine: Some(0.42),
            prefix_mode: None,
            idle_unload_secs: None,
        };
        let resolved_local = resolve_configure_embeddings_input(
            Some(LOCAL_EMBED_PROVIDER_ID.to_owned()),
            None,
            None,
            None,
            false,
            None,
            None,
            Some(180),
            Some(&persisted_ollama),
        )
        .expect("resolve local preset")
        .normalized_and_validated()
        .expect("validate local preset");
        assert_eq!(resolved_local.provider, LOCAL_EMBED_PROVIDER_ID);
        assert!(resolved_local.base_url.is_empty());
        assert!(resolved_local.api_key.is_empty());
        assert_eq!(resolved_local.model, DEFAULT_LOCAL_EMBED_MODEL);
        assert_eq!(resolved_local.idle_unload_secs, Some(180));

        let env_local = resolve_embeddings_from_env_values(
            Some(persisted_ollama),
            Some("candle"),
            None,
            None,
            None,
            None,
            None,
            Some("90"),
        )
        .expect("env override to local")
        .normalized_and_validated()
        .expect("validate env local");
        assert_eq!(env_local.provider, LOCAL_EMBED_PROVIDER_ID);
        assert!(env_local.base_url.is_empty());
        assert!(env_local.api_key.is_empty());
        assert_eq!(env_local.model, DEFAULT_LOCAL_EMBED_MODEL);
        assert_eq!(env_local.idle_unload_secs, Some(90));

        // 4. Runtime construction obeys the `local-embed` Cargo feature gate cleanly.
        let runtime_res = build_optional_embeddings_runtime(Some(&resolved_local));
        #[cfg(feature = "local-embed")]
        {
            let rt = runtime_res
                .expect("local-embed feature build constructs candle runtime")
                .expect("runtime present");
            assert_eq!(rt.provider.model_id(), DEFAULT_LOCAL_EMBED_MODEL);
            assert_eq!(rt.provider.cache_key(), "intfloat/multilingual-e5-small|prefix=e5");
            assert!((rt.min_cosine - kb_agent::embeddings::E5_DEFAULT_EMBEDDINGS_MIN_COSINE).abs() < 1e-6);
        }
        #[cfg(not(feature = "local-embed"))]
        {
            let err = match runtime_res {
                Err(e) => e.to_string(),
                Ok(_) => panic!("default build without local-embed must return clear error"),
            };
            assert!(err.contains("--features local-embed"), "got: {err}");
        }
    }

    #[test]
    fn mcp_cli_parses_vault_scope_and_instructions_with_safe_external_default() {
        use clap::Parser as _;
        use kb_sync::mcp_contract::McpVaultScope;

        use crate::{Cli, CliMcpVaultScope, Commands};

        let default_cli =
            Cli::try_parse_from(["kb-rag-agent", "mcp", "--vault", "/tmp/kb"]).expect("parse default mcp");
        match default_cli.command {
            Commands::Mcp(args) => {
                assert_eq!(args.vault_scope, CliMcpVaultScope::External);
                assert_eq!(McpVaultScope::from(args.vault_scope), McpVaultScope::External);
                assert_eq!(args.instructions, None);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let in_repo_cli = Cli::try_parse_from([
            "kb-rag-agent",
            "mcp",
            "--vault",
            "/tmp/kb",
            "--vault-scope",
            "in-repo",
            "--instructions",
            "Use for mounted docs/ and research/.",
            "--exclude-glob",
            "_templates/**",
            "--exclude-glob",
            "archive/**",
        ])
        .expect("parse in-repo mcp");
        match in_repo_cli.command {
            Commands::Mcp(args) => {
                assert_eq!(args.vault_scope, CliMcpVaultScope::InRepo);
                assert_eq!(McpVaultScope::from(args.vault_scope), McpVaultScope::InRepo);
                assert_eq!(
                    args.instructions.as_deref(),
                    Some("Use for mounted docs/ and research/.")
                );
                assert_eq!(
                    args.exclude_glob,
                    vec!["_templates/**".to_owned(), "archive/**".to_owned()]
                );
            }
            other => panic!("unexpected command: {other:?}"),
        }

        assert!(
            Cli::try_parse_from(["kb-rag-agent", "mcp", "--vault-scope", "bogus"]).is_err(),
            "unknown --vault-scope must fail clap validation"
        );

        let search_cli = Cli::try_parse_from([
            "kb-rag-agent",
            "search",
            "CR-008",
            "--vault",
            "/tmp/kb",
            "--exclude-glob",
            "_templates/**",
            "--exclude-glob",
            "archive/**",
        ])
        .expect("parse search with repeatable --exclude-glob");
        match search_cli.command {
            Commands::Search(args) => {
                assert_eq!(
                    args.exclude_glob,
                    vec!["_templates/**".to_owned(), "archive/**".to_owned()]
                );
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let status_cli = Cli::try_parse_from([
            "kb-rag-agent",
            "status",
            "--vault",
            "/tmp/kb",
            "--exclude-glob",
            "_templates/**",
            "--exclude-glob",
            "archive/**",
        ])
        .expect("parse status with repeatable --exclude-glob");
        match status_cli.command {
            Commands::Status(args) => {
                assert_eq!(
                    args.exclude_glob,
                    vec!["_templates/**".to_owned(), "archive/**".to_owned()]
                );
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn cli_parses_as_of_no_mtime_fallback_flag_and_config_default() {
        use clap::Parser;
        use kb_agent::config::{AgentConfig, load_config, save_config};

        use super::{Cli, Commands};

        let mcp_default = Cli::try_parse_from(["kb-rag-agent", "mcp"]).expect("parse mcp default");
        let mcp_default_flag = match mcp_default.command {
            Commands::Mcp(args) => args.as_of_no_mtime_fallback,
            other => panic!("expected Mcp, got {other:?}"),
        };
        assert_eq!(mcp_default_flag, None);

        let mcp_strict =
            Cli::try_parse_from(["kb-rag-agent", "mcp", "--as-of-no-mtime-fallback"]).expect("parse mcp strict");
        match mcp_strict.command {
            Commands::Mcp(args) => assert_eq!(args.as_of_no_mtime_fallback, Some(true)),
            other => panic!("expected Mcp, got {other:?}"),
        }

        let mcp_override_false = Cli::try_parse_from(["kb-rag-agent", "mcp", "--as-of-no-mtime-fallback=false"])
            .expect("parse mcp explicit false override");
        let mcp_false_flag = match mcp_override_false.command {
            Commands::Mcp(args) => args.as_of_no_mtime_fallback,
            other => panic!("expected Mcp, got {other:?}"),
        };
        assert_eq!(mcp_false_flag, Some(false));

        let run_strict =
            Cli::try_parse_from(["kb-rag-agent", "run", "--as-of-no-mtime-fallback"]).expect("parse run strict");
        match run_strict.command {
            Commands::Run(args) => assert_eq!(args.as_of_no_mtime_fallback, Some(true)),
            other => panic!("expected Run, got {other:?}"),
        }

        let serve_once_strict = Cli::try_parse_from(["kb-rag-agent", "serve-once", "--as-of-no-mtime-fallback"])
            .expect("parse serve-once strict");
        match serve_once_strict.command {
            Commands::ServeOnce(args) => assert_eq!(args.as_of_no_mtime_fallback, Some(true)),
            other => panic!("expected ServeOnce, got {other:?}"),
        }

        let dir = make_temp_dir("as_of_no_mtime_cfg");
        let cfg_path = dir.join("config.json");
        let cfg = AgentConfig {
            server: "https://kb.example.com".to_owned(),
            token: "kbr_live_strict_cfg".to_owned(),
            vault_path: dir.clone(),
            mounts: Vec::new(),
            previously_synced: false,
            llm: None,
            embeddings: None,
            auto_update: None,
            ingest_mode: None,
            as_of_no_mtime_fallback: Some(true),
            adaptation: None,
        };
        save_config(&cfg_path, &cfg).expect("save config");
        let loaded = load_config(&cfg_path).expect("load config");
        assert!(loaded.as_of_no_mtime_fallback_enabled());
        // Explicit `--as-of-no-mtime-fallback=false` overrides saved `as_of_no_mtime_fallback: true` in config.json.
        assert!(!mcp_false_flag.unwrap_or_else(|| loaded.as_of_no_mtime_fallback_enabled()));
        assert!(mcp_default_flag.unwrap_or_else(|| loaded.as_of_no_mtime_fallback_enabled()));

        let legacy_json = r#"{"server":"https://kb.example.com","token":"kbr_live_legacy","vault_path":"/tmp"}"#;
        let legacy: AgentConfig = serde_json::from_str(legacy_json).expect("decode legacy config");
        assert!(!legacy.as_of_no_mtime_fallback_enabled());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_async_command_future_fits_safely_within_windows_1mib_stack() {
        use clap::Parser;

        use super::{Cli, run_async_command};

        let dir = std::env::temp_dir().join(format!(
            "kb_rag_stack_budget_{}_{}",
            std::process::id(),
            jiff::Timestamp::now().as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp vault dir");
        let cfg_path = dir.join("config.json");

        // Parse, construct, and execute the CLI on a constrained 512 KiB stack (half of Windows's 1 MiB default main stack).
        let dir_str = dir.to_str().unwrap().to_owned();
        let cfg_for_thread = cfg_path.clone();
        let handle = std::thread::Builder::new()
            .name("stack-budget-check".to_owned())
            .stack_size(512 * 1024)
            .spawn(move || {
                let cli = Cli::try_parse_from([
                    "kb-rag-agent",
                    "link",
                    "--token",
                    "kbr_live_test_stack_budget",
                    "--vault",
                    dir_str.as_str(),
                ])
                .expect("parse link command");
                let fut = run_async_command(cli.command, cfg_for_thread);
                let fut_bytes = std::mem::size_of_val(&fut);
                assert!(
                    fut_bytes < 64 * 1024,
                    "run_async_command future ({fut_bytes} bytes) must stay well under Windows 1 MiB main-thread stack"
                );
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("build runtime")
                    .block_on(fut)
            })
            .expect("spawn constrained-stack thread");
        handle
            .join()
            .expect("constrained-stack thread must not overflow stack")
            .expect("link command must succeed");
        assert!(cfg_path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
