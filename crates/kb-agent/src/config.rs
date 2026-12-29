use std::ffi::OsString;
use std::fmt;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, bail};
use kb_sync::tunnel::AgentLlmRelayMetadata;
use serde::{Deserialize, Serialize};

const MAX_LLM_URL_LEN: usize = 512;
const MAX_LLM_MODEL_LEN: usize = 120;
const MAX_LLM_API_KEY_LEN: usize = 512;
const MAX_OAUTH_TOKEN_LEN: usize = 16 * 1024;
const MAX_OAUTH_ACCOUNT_ID_LEN: usize = 256;
const MAX_PROVIDER_LABEL_LEN: usize = 64;
pub const MAX_MOUNT_NAME_LEN: usize = 48;

static CONFIG_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
static CONFIG_FILE_MUTEX: Mutex<()> = Mutex::new(());

pub const OPENAI_CODEX_PROVIDER_ID: &str = "openai-codex";
pub const OPENAI_CODEX_DEFAULT_BASE_URL: &str = "https://chatgpt.com/backend-api/codex";
pub const OPENAI_CODEX_DEFAULT_MODEL: &str = "gpt-6.3-astra";
pub const OPENAI_CODEX_DEFAULT_REASONING_EFFORT: &str = "medium";
pub const VALID_CODEX_REASONING_EFFORTS: &[&str] = &["low", "medium", "high", "xhigh"];

/// Built-in provider preset metadata for `kb-rag-agent configure-llm` and interactive setup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LlmProviderPreset {
    pub id: &'static str,
    pub label: &'static str,
    pub hint: &'static str,
    pub default_base_url: &'static str,
    pub default_model: &'static str,
    pub requires_api_key: bool,
}

pub const LLM_PROVIDER_PRESETS: &[LlmProviderPreset] = &[
    LlmProviderPreset {
        id: "deepseek",
        label: "DeepSeek",
        hint: "Official API · deepseek-flash",
        default_base_url: "https://api.deepseek.com/v1",
        default_model: "deepseek-flash",
        requires_api_key: true,
    },
    LlmProviderPreset {
        id: "bailian-intl",
        label: "Alibaba Bailian (Global)",
        hint: "No data retention · Singapore/Global",
        default_base_url: "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
        default_model: "qwen-flash",
        requires_api_key: true,
    },
    LlmProviderPreset {
        id: "bailian-cn",
        label: "Alibaba Bailian (China)",
        hint: "Mainland China · Qwen & DeepSeek",
        default_base_url: "https://dashscope.aliyuncs.com/compatible-mode/v1",
        default_model: "qwen-flash",
        requires_api_key: true,
    },
    LlmProviderPreset {
        id: "tencent-tokenhub",
        label: "Tencent TokenHub",
        hint: "No data retention · China & Global",
        default_base_url: "https://api.lkeap.cloud.tencent.com/v1",
        default_model: "deepseek-flash",
        requires_api_key: true,
    },
    LlmProviderPreset {
        id: "volcano-ark",
        label: "Volcano Engine Ark",
        hint: "Mainland China · High throughput",
        default_base_url: "https://ark.cn-beijing.volces.com/api/v3",
        default_model: "deepseek-flash",
        requires_api_key: true,
    },
    LlmProviderPreset {
        id: "openrouter",
        label: "OpenRouter",
        hint: "No data retention option · Global",
        default_base_url: "https://openrouter.ai/api/v1",
        default_model: "deepseek/deepseek-chat",
        requires_api_key: true,
    },
    LlmProviderPreset {
        id: "fireworks",
        label: "Fireworks AI",
        hint: "No data retention · US & Europe",
        default_base_url: "https://api.fireworks.ai/inference/v1",
        default_model: "accounts/fireworks/models/deepseek-v3",
        requires_api_key: true,
    },
    LlmProviderPreset {
        id: "glm",
        label: "Zhipu GLM",
        hint: "Mainland China · glm-4.7-flash",
        default_base_url: "https://open.bigmodel.cn/api/paas/v4",
        default_model: "glm-4.7-flash",
        requires_api_key: true,
    },
    LlmProviderPreset {
        id: "openai",
        label: "OpenAI",
        hint: "Official API · Global",
        default_base_url: "https://api.openai.com/v1",
        default_model: "gpt-4o-mini",
        requires_api_key: true,
    },
    LlmProviderPreset {
        id: OPENAI_CODEX_PROVIDER_ID,
        label: "ChatGPT (Codex)",
        hint: "Optional OAuth browser/device login",
        default_base_url: OPENAI_CODEX_DEFAULT_BASE_URL,
        default_model: OPENAI_CODEX_DEFAULT_MODEL,
        requires_api_key: false,
    },
    LlmProviderPreset {
        id: "ollama",
        label: "Ollama (Local)",
        hint: "Runs locally · 127.0.0.1",
        default_base_url: "http://127.0.0.1:11434/v1",
        default_model: "qwen2.5:14b",
        requires_api_key: false,
    },
    LlmProviderPreset {
        id: "lmstudio",
        label: "LM Studio (Local)",
        hint: "Runs locally · 127.0.0.1",
        default_base_url: "http://127.0.0.1:1234/v1",
        default_model: "local-model",
        requires_api_key: false,
    },
    LlmProviderPreset {
        id: "vllm",
        label: "vLLM (Local)",
        hint: "Runs locally · 127.0.0.1",
        default_base_url: "http://127.0.0.1:8000/v1",
        default_model: "default",
        requires_api_key: false,
    },
    LlmProviderPreset {
        id: "custom",
        label: "Custom",
        hint: "Any OpenAI-compatible API endpoint",
        default_base_url: "",
        default_model: "",
        requires_api_key: false,
    },
];

/// Canonicalize a provider identifier, mapping legacy and regional aliases (`qwen` / `dashscope`
/// -> `bailian-intl`, `bailian_cn` -> `bailian-cn`, `tokenhub` / `lkeap` -> `tencent-tokenhub`,
/// `volcengine` / `ark` -> `volcano-ark`, `fireworks-ai` -> `fireworks`, `codex` / `chatgpt` ->
/// `openai-codex`) and empty values to `custom`.
#[must_use]
pub fn canonical_llm_provider_id(provider: &str) -> String {
    let normalized = provider.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "" => "custom".to_owned(),
        "qwen" | "dashscope" | "dashscope-intl" | "bailian-intl" | "bailian_intl" => "bailian-intl".to_owned(),
        "bailian-cn" | "bailian_cn" | "dashscope-cn" => "bailian-cn".to_owned(),
        "tencent-tokenhub" | "tencent_tokenhub" | "tokenhub" | "lkeap" => "tencent-tokenhub".to_owned(),
        "volcano-ark" | "volcano_ark" | "volcengine" | "ark" => "volcano-ark".to_owned(),
        "fireworks" | "fireworks-ai" => "fireworks".to_owned(),
        "openai-codex" | "codex" | "chatgpt" | "chatgpt-codex" | "codex-login" | "codex_login" | "login-openai"
        | "login_openai" | "codex-oauth" | "codex_oauth" | "openai-oauth" | "openai_oauth" => {
            OPENAI_CODEX_PROVIDER_ID.to_owned()
        }
        other => other.to_owned(),
    }
}

/// Returns true when the provider identifier (or alias) selects the ChatGPT / Codex OAuth adapter.
#[must_use]
pub fn is_openai_codex_provider(provider: &str) -> bool {
    canonical_llm_provider_id(provider) == OPENAI_CODEX_PROVIDER_ID
}

/// Look up a built-in LLM provider preset by case-insensitive ID or alias.
#[must_use]
pub fn find_llm_provider_preset(provider: &str) -> Option<LlmProviderPreset> {
    let trimmed = provider.trim();
    if trimmed.is_empty() {
        return None;
    }
    let normalized = canonical_llm_provider_id(trimmed);
    LLM_PROVIDER_PRESETS.iter().copied().find(|p| p.id == normalized)
}

/// Produce a non-secret, human-readable provider label safe to advertise in tunnel handshakes/heartbeats.
#[must_use]
pub fn provider_display_label(provider: &str) -> String {
    if let Some(preset) = find_llm_provider_preset(provider) {
        return preset.label.to_owned();
    }
    let cleaned: String = provider
        .trim()
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(MAX_PROVIDER_LABEL_LEN)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "Custom".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Optional OAuth 2.0 PKCE credentials for ChatGPT / Codex (`openai-codex`), stored strictly
/// inside the user's local ACL/0600 `config.json`.
///
/// Tokens and account IDs are NEVER transmitted to the KB-RAG server, NEVER sent in heartbeats
/// or tunnel handshakes, and NEVER printed by `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentLlmOAuthConfig {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_at_unix: i64,
    pub account_id: String,
}

impl fmt::Debug for AgentLlmOAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentLlmOAuthConfig")
            .field(
                "access_token",
                if self.access_token.is_empty() {
                    &""
                } else {
                    &"[REDACTED]"
                },
            )
            .field(
                "refresh_token",
                if self.refresh_token.is_empty() {
                    &""
                } else {
                    &"[REDACTED]"
                },
            )
            .field("expires_at_unix", &self.expires_at_unix)
            .field(
                "account_id",
                if self.account_id.is_empty() { &"" } else { &"[REDACTED]" },
            )
            .finish()
    }
}

impl AgentLlmOAuthConfig {
    /// Normalize and validate stored OAuth credentials.
    pub fn normalized_and_validated(&self) -> Result<Self> {
        let access_token = validate_oauth_secret("OAuth access token", &self.access_token, MAX_OAUTH_TOKEN_LEN)?;
        let refresh_token = validate_oauth_secret("OAuth refresh token", &self.refresh_token, MAX_OAUTH_TOKEN_LEN)?;
        let account_id = validate_oauth_secret("ChatGPT account ID", &self.account_id, MAX_OAUTH_ACCOUNT_ID_LEN)?;
        Ok(Self {
            access_token,
            refresh_token,
            expires_at_unix: self.expires_at_unix,
            account_id,
        })
    }
}

fn validate_oauth_secret(label: &str, raw: &str, max_len: usize) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("{label} cannot be empty; run `kb-rag-agent login-openai` to sign in");
    }
    if trimmed.len() > max_len {
        bail!("{label} exceeds {max_len} bytes");
    }
    if !trimmed.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        bail!("{label} must contain printable ASCII characters only (no spaces or control chars)");
    }
    Ok(trimmed.to_owned())
}

/// Optional local LLM relay configuration stored strictly inside the user's ACL/0600 `config.json`.
///
/// `api_key` and `oauth` tokens are NEVER transmitted to the KB-RAG server, NEVER sent in
/// heartbeats or tunnel handshakes, and NEVER printed by `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentLlmConfig {
    pub provider: String,
    pub base_url: String,
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<String>,
    #[serde(default)]
    pub api_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth: Option<AgentLlmOAuthConfig>,
}

impl fmt::Debug for AgentLlmConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentLlmConfig")
            .field("provider", &self.provider)
            .field("base_url", &self.base_url)
            .field("model", &self.model)
            .field("reasoning_effort", &self.reasoning_effort)
            .field("api_key", if self.api_key.is_empty() { &"" } else { &"[REDACTED]" })
            .field("oauth", &self.oauth)
            .finish()
    }
}

impl AgentLlmConfig {
    /// Normalize and validate this local LLM configuration.
    pub fn normalized_and_validated(&self) -> Result<Self> {
        let provider = canonical_llm_provider_id(&self.provider);
        let base_url = validate_agent_llm_base_url(&self.base_url)?;
        let model = validate_agent_llm_model(&self.model)?;

        if provider == OPENAI_CODEX_PROVIDER_ID {
            let reasoning_effort = match self
                .reasoning_effort
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(raw) => Some(validate_codex_reasoning_effort(raw)?),
                None => Some(OPENAI_CODEX_DEFAULT_REASONING_EFFORT.to_owned()),
            };
            let oauth = self
                .oauth
                .as_ref()
                .context("ChatGPT (Codex) OAuth credentials are missing; run `kb-rag-agent login-openai` to sign in")?
                .normalized_and_validated()?;
            Ok(Self {
                provider,
                base_url,
                model,
                reasoning_effort,
                api_key: String::new(),
                oauth: Some(oauth),
            })
        } else {
            let api_key = validate_agent_llm_api_key(&self.api_key, &provider)?;
            Ok(Self {
                provider,
                base_url,
                model,
                reasoning_effort: None,
                api_key,
                oauth: None,
            })
        }
    }

    /// Extract strictly non-secret metadata safe to report in tunnel handshakes and heartbeats.
    #[must_use]
    pub fn relay_metadata(&self) -> AgentLlmRelayMetadata {
        match self.normalized_and_validated() {
            Ok(valid) => AgentLlmRelayMetadata {
                available: true,
                provider_label: Some(provider_display_label(&valid.provider)),
                model: Some(valid.model),
                reasoning_effort: valid.reasoning_effort,
            },
            Err(_) => AgentLlmRelayMetadata::default(),
        }
    }
}

/// Validate a local agent LLM base URL.
///
/// Unlike server-side browser BYOK (which blocks private IPs to stop SSRF on the server), the agent
/// runs on the user's own PC/NAS so `http://127.0.0.1:11434/v1` (Ollama), LM Studio, vLLM, and LAN
/// endpoints are explicitly supported. Cloud metadata hosts, embedded credentials, non-HTTP schemes,
/// query strings, and fragments are still rejected.
pub fn validate_agent_llm_base_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("LLM base URL cannot be empty");
    }
    if trimmed.len() > MAX_LLM_URL_LEN {
        bail!("LLM base URL exceeds {MAX_LLM_URL_LEN} characters");
    }
    if trimmed
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b.is_ascii_whitespace())
    {
        bail!("LLM base URL must not contain control or whitespace characters");
    }

    let parsed = reqwest::Url::parse(trimmed).context("LLM base URL is not a valid URL")?;
    if !matches!(parsed.scheme(), "https" | "http") {
        bail!("LLM base URL must start with https:// or http://");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("LLM base URL must not include embedded credentials");
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        bail!("LLM base URL must not include query parameters or fragments");
    }

    let raw_host = parsed.host_str().context("LLM base URL must include a valid host")?;
    let host = raw_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw_host);
    let lower_host = host.trim_end_matches('.').to_ascii_lowercase();
    if lower_host.is_empty()
        || lower_host == "metadata"
        || lower_host == "instance-data"
        || lower_host == "metadata.google.internal"
        || lower_host.ends_with(".metadata.google.internal")
        || lower_host == "metadata.goog"
        || lower_host.ends_with(".metadata.goog")
        || lower_host == "metadata.azure.internal"
        || lower_host.ends_with(".metadata.azure.internal")
    {
        bail!("LLM base URL targets a blocked metadata hostname");
    }
    if let Ok(ip) = host.parse::<IpAddr>()
        && is_blocked_agent_ip(ip)
    {
        bail!("LLM base URL targets a blocked link-local or metadata IP address");
    }

    Ok(parsed.as_str().trim_end_matches('/').to_owned())
}

fn is_blocked_agent_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 0 || v4.is_link_local() || v4.is_multicast() || v4.is_broadcast() || o[0] >= 240
        }
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_blocked_agent_ip(IpAddr::V4(mapped_v4));
            }
            let s = v6.segments();
            // SIIT IPv4-translated (::ffff:0:0:0/96)
            if s[0..4] == [0, 0, 0, 0] && s[4] == 0xffff && s[5] == 0 {
                let mapped = std::net::Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
                return is_blocked_agent_ip(IpAddr::V4(mapped));
            }
            v6.is_unspecified()
                || v6.is_multicast()
                || s == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254]
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] & 0xffc0) == 0xfec0
        }
    }
}

/// Validate a model identifier for local agent LLM relay.
pub fn validate_agent_llm_model(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("LLM model ID cannot be empty");
    }
    if trimmed.chars().count() > MAX_LLM_MODEL_LEN {
        bail!("LLM model ID must be at most {MAX_LLM_MODEL_LEN} characters");
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | ':' | '@' | '+'))
    {
        bail!("LLM model ID contains unsupported characters");
    }
    Ok(trimmed.to_owned())
}

/// Validate a ChatGPT / Codex reasoning effort level (`low`, `medium`, `high`, `xhigh`).
pub fn validate_codex_reasoning_effort(raw: &str) -> Result<String> {
    let normalized = raw.trim().to_ascii_lowercase();
    if VALID_CODEX_REASONING_EFFORTS.contains(&normalized.as_str()) {
        Ok(normalized)
    } else {
        bail!("invalid Codex reasoning effort '{raw}': expected one of low, medium, high, xhigh");
    }
}

/// Validate an optional local agent LLM API key (empty allowed for local Ollama/LM Studio/vLLM/custom).
pub fn validate_agent_llm_api_key(raw: &str, provider: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        if find_llm_provider_preset(provider).is_some_and(|p| p.requires_api_key) {
            bail!("API key is required for provider '{provider}'");
        }
        return Ok(String::new());
    }
    if trimmed.len() > MAX_LLM_API_KEY_LEN {
        bail!("LLM API key exceeds {MAX_LLM_API_KEY_LEN} bytes");
    }
    if !trimmed.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        bail!("LLM API key must contain printable ASCII characters only (no spaces or non-ASCII)");
    }
    Ok(trimmed.to_owned())
}

/// Canonical provider ID for the built-in pure-Rust `candle` on-device embedding provider.
pub const LOCAL_EMBED_PROVIDER_ID: &str = "local";
/// Default multilingual model ID for the built-in pure-Rust `candle` on-device embedding provider.
pub const DEFAULT_LOCAL_EMBED_MODEL: &str = "intfloat/multilingual-e5-small";
/// Default inactivity timeout (seconds) before unloading built-in on-device embedding weights from RAM.
pub const DEFAULT_LOCAL_EMBED_IDLE_UNLOAD_SECS: u64 = 300;
/// Upper bound on configurable idle unload timeout (24 hours).
pub const MAX_LOCAL_EMBED_IDLE_UNLOAD_SECS: u64 = 86_400;

/// Built-in embedding provider preset metadata for `kb-rag-agent configure-embeddings`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmbeddingProviderPreset {
    pub id: &'static str,
    pub label: &'static str,
    pub default_base_url: &'static str,
    pub default_model: &'static str,
    pub requires_api_key: bool,
}

pub const EMBEDDING_PROVIDER_PRESETS: &[EmbeddingProviderPreset] = &[
    EmbeddingProviderPreset {
        id: LOCAL_EMBED_PROVIDER_ID,
        label: "Built-in On-Device (Candle, zero Ollama)",
        default_base_url: "",
        default_model: DEFAULT_LOCAL_EMBED_MODEL,
        requires_api_key: false,
    },
    EmbeddingProviderPreset {
        id: "ollama",
        label: "Ollama (Local)",
        default_base_url: "http://127.0.0.1:11434/v1",
        default_model: "bge-m3",
        requires_api_key: false,
    },
    EmbeddingProviderPreset {
        id: "lmstudio",
        label: "LM Studio (Local)",
        default_base_url: "http://127.0.0.1:1234/v1",
        default_model: "text-embedding-nomic-embed-text-v1.5",
        requires_api_key: false,
    },
    EmbeddingProviderPreset {
        id: "vllm",
        label: "vLLM (Local)",
        default_base_url: "http://127.0.0.1:8000/v1",
        default_model: "BAAI/bge-m3",
        requires_api_key: false,
    },
    EmbeddingProviderPreset {
        id: "openai",
        label: "OpenAI",
        default_base_url: "https://api.openai.com/v1",
        default_model: "text-embedding-3-small",
        requires_api_key: true,
    },
    EmbeddingProviderPreset {
        id: "qwen",
        label: "DashScope / Qwen",
        default_base_url: "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
        default_model: "text-embedding-v3",
        requires_api_key: true,
    },
    EmbeddingProviderPreset {
        id: "openrouter",
        label: "OpenRouter",
        default_base_url: "https://openrouter.ai/api/v1",
        default_model: "openai/text-embedding-3-small",
        requires_api_key: true,
    },
    EmbeddingProviderPreset {
        id: "jina",
        label: "Jina AI",
        default_base_url: "https://api.jina.ai/v1",
        default_model: "jina-embeddings-v3",
        requires_api_key: true,
    },
    EmbeddingProviderPreset {
        id: "custom",
        label: "Custom",
        default_base_url: "",
        default_model: "",
        requires_api_key: false,
    },
];

/// Canonicalize an embedding provider identifier.
#[must_use]
pub fn canonical_embedding_provider_id(provider: &str) -> String {
    let normalized = provider.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "" => "custom".to_owned(),
        "local" | "local-embed" | "local_embed" | "candle" | "builtin" | "on-device" => {
            LOCAL_EMBED_PROVIDER_ID.to_owned()
        }
        "dashscope" | "dashscope-qwen" => "qwen".to_owned(),
        "lm-studio" => "lmstudio".to_owned(),
        other => other.to_owned(),
    }
}

/// Returns `true` when `provider` resolves to the built-in pure-Rust on-device (`candle`) provider.
#[must_use]
pub fn is_local_embed_provider(provider: &str) -> bool {
    canonical_embedding_provider_id(provider) == LOCAL_EMBED_PROVIDER_ID
}

/// Expand short curated aliases for built-in on-device embedding models into canonical `org/repo` IDs.
#[must_use]
pub fn canonical_local_embed_model_id(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("multilingual-e5-small")
        || trimmed.eq_ignore_ascii_case("e5-small")
    {
        return DEFAULT_LOCAL_EMBED_MODEL.to_owned();
    }
    if trimmed.eq_ignore_ascii_case("multilingual-e5-base") || trimmed.eq_ignore_ascii_case("e5-base") {
        return "intfloat/multilingual-e5-base".to_owned();
    }
    if trimmed.eq_ignore_ascii_case("bge-small-en-v1.5") || trimmed.eq_ignore_ascii_case("bge-small-en") {
        return "BAAI/bge-small-en-v1.5".to_owned();
    }
    if trimmed.eq_ignore_ascii_case("bge-small-zh-v1.5") || trimmed.eq_ignore_ascii_case("bge-small-zh") {
        return "BAAI/bge-small-zh-v1.5".to_owned();
    }
    trimmed.to_owned()
}

fn is_windows_reserved_segment(segment: &str) -> bool {
    let stem = segment.split('.').next().unwrap_or(segment);
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Validate a built-in on-device embedding model identifier (`org/repo`, e.g. `intfloat/multilingual-e5-small`).
///
/// Rejects path traversal (`..`), leading/trailing dots, control characters, URLs, and Windows
/// reserved device names so the ID can safely map to `~/.cache/kb-rag-agent/models/<org>/<repo>/`.
pub fn validate_local_embed_model_id(raw: &str) -> Result<String> {
    let canonical = canonical_local_embed_model_id(raw);
    if canonical.len() > 160 {
        bail!("local embedding model ID exceeds 160 characters");
    }
    let Some((org, repo)) = canonical.split_once('/') else {
        bail!(
            "invalid local embedding model ID '{raw}': expected HuggingFace 'org/repo' format (e.g. '{DEFAULT_LOCAL_EMBED_MODEL}')"
        );
    };
    if repo.contains('/') {
        bail!(
            "invalid local embedding model ID '{raw}': expected exactly one '/' separating org and repo (e.g. '{DEFAULT_LOCAL_EMBED_MODEL}')"
        );
    }
    for (label, seg) in [("organization", org), ("repository", repo)] {
        if seg.is_empty() || seg.len() > 96 {
            bail!("invalid local embedding model {label} segment in '{raw}'");
        }
        if seg.starts_with('.') || seg.ends_with('.') || seg.contains("..") {
            bail!("local embedding model {label} segment '{seg}' must not start/end with '.' or contain '..'");
        }
        if !seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            bail!(
                "local embedding model {label} segment '{seg}' contains unsupported characters (allowed: ASCII letters, digits, '-', '_', '.')"
            );
        }
        if is_windows_reserved_segment(seg) {
            bail!("local embedding model {label} segment '{seg}' uses a reserved filesystem device name");
        }
    }
    Ok(canonical)
}

/// Look up a built-in embedding provider preset by case-insensitive ID or alias.
#[must_use]
pub fn find_embedding_provider_preset(provider: &str) -> Option<EmbeddingProviderPreset> {
    let trimmed = provider.trim();
    if trimmed.is_empty() {
        return None;
    }
    let normalized = canonical_embedding_provider_id(trimmed);
    EMBEDDING_PROVIDER_PRESETS.iter().copied().find(|p| p.id == normalized)
}

/// Produce a non-secret display label for an embedding provider.
#[must_use]
pub fn embedding_provider_display_label(provider: &str) -> String {
    if let Some(preset) = find_embedding_provider_preset(provider) {
        return preset.label.to_owned();
    }
    provider_display_label(provider)
}

/// Returns `true` when `base_url` resolves strictly to the local loopback interface
/// (`localhost`, `*.localhost`, `127.0.0.0/8`, or `::1`), meaning chunk text never leaves the machine.
#[must_use]
pub fn is_loopback_endpoint_url(base_url: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(base_url.trim()) else {
        return false;
    };
    let Some(raw_host) = parsed.host_str() else {
        return false;
    };
    let host = raw_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw_host);
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") {
        return true;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => v4.is_loopback(),
            IpAddr::V6(v6) => v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|mapped| mapped.is_loopback()),
        };
    }
    false
}

/// Validate an optional local agent embeddings API key.
pub fn validate_agent_embeddings_api_key(raw: &str, provider: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        if find_embedding_provider_preset(provider).is_some_and(|p| p.requires_api_key) {
            bail!("API key is required for embedding provider '{provider}'");
        }
        return Ok(String::new());
    }
    if trimmed.len() > MAX_LLM_API_KEY_LEN {
        bail!("Embeddings API key exceeds {MAX_LLM_API_KEY_LEN} bytes");
    }
    if !trimmed.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        bail!("Embeddings API key must contain printable ASCII characters only (no spaces or non-ASCII)");
    }
    Ok(trimmed.to_owned())
}

/// Controls whether asymmetric query/passage prefixes (such as E5 `"query: "` / `"passage: "`)
/// are prepended before sending text to an embedding endpoint.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EmbeddingPrefixMode {
    /// Automatically enable E5 `"query: "` / `"passage: "` prefixing for E5-family model IDs
    /// and leave non-E5 models unprefixed.
    #[default]
    Auto,
    /// Always prepend E5 `"query: "` (queries) and `"passage: "` (passages) idempotently.
    E5,
    /// Disable automatic prefixing even for E5-family model IDs.
    None,
}

impl fmt::Display for EmbeddingPrefixMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::E5 => f.write_str("e5"),
            Self::None => f.write_str("none"),
        }
    }
}

impl std::str::FromStr for EmbeddingPrefixMode {
    type Err = anyhow::Error;

    fn from_str(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "e5" => Ok(Self::E5),
            "none" | "off" | "disabled" => Ok(Self::None),
            other => bail!("invalid embeddings prefix mode '{other}': expected one of auto, e5, none"),
        }
    }
}

/// Optional local-only hybrid semantic search embeddings configuration stored strictly inside the
/// user's ACL/0600 `config.json`.
///
/// Embeddings configuration and `api_key` are NEVER transmitted to the KB-RAG server, NEVER sent
/// in heartbeats or tunnel handshakes, and `api_key` is NEVER printed by `Debug`.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentEmbeddingsConfig {
    pub provider: String,
    #[serde(default)]
    pub base_url: String,
    pub model: String,
    #[serde(default)]
    pub api_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_cosine: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix_mode: Option<EmbeddingPrefixMode>,
    /// Optional idle unload timeout in seconds for the built-in `local` (`candle`) provider.
    /// Defaults to [`DEFAULT_LOCAL_EMBED_IDLE_UNLOAD_SECS`] (300s); `0` keeps weights loaded until exit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_unload_secs: Option<u64>,
}

impl fmt::Debug for AgentEmbeddingsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentEmbeddingsConfig")
            .field("provider", &self.provider)
            .field("base_url", &self.base_url)
            .field("model", &self.model)
            .field("api_key", if self.api_key.is_empty() { &"" } else { &"[REDACTED]" })
            .field("min_cosine", &self.min_cosine)
            .field("prefix_mode", &self.prefix_mode)
            .field("idle_unload_secs", &self.idle_unload_secs)
            .finish()
    }
}

impl AgentEmbeddingsConfig {
    /// Normalize and validate this local embeddings configuration using the agent SSRF policy.
    pub fn normalized_and_validated(&self) -> Result<Self> {
        let provider = canonical_embedding_provider_id(&self.provider);
        let min_cosine = match self.min_cosine {
            Some(v) => {
                if !v.is_finite() || !(0.0..=1.0).contains(&v) {
                    bail!("embeddings min_cosine must be a finite number between 0.0 and 1.0 (got {v})");
                }
                Some(v)
            }
            None => None,
        };
        if let Some(secs) = self.idle_unload_secs
            && secs > MAX_LOCAL_EMBED_IDLE_UNLOAD_SECS
        {
            bail!(
                "embeddings idle_unload_secs ({secs}) exceeds maximum allowed ({MAX_LOCAL_EMBED_IDLE_UNLOAD_SECS} seconds)"
            );
        }

        if is_local_embed_provider(&provider) {
            let trimmed_url = self.base_url.trim();
            if !trimmed_url.is_empty() {
                bail!(
                    "embeddings base_url must be empty for built-in on-device provider '{LOCAL_EMBED_PROVIDER_ID}' (got '{trimmed_url}')"
                );
            }
            if !self.api_key.trim().is_empty() {
                bail!("embeddings api_key must be empty for built-in on-device provider '{LOCAL_EMBED_PROVIDER_ID}'");
            }
            let model = validate_local_embed_model_id(&self.model).context("invalid local embeddings model ID")?;
            return Ok(Self {
                provider,
                base_url: String::new(),
                model,
                api_key: String::new(),
                min_cosine,
                prefix_mode: self.prefix_mode,
                idle_unload_secs: self.idle_unload_secs,
            });
        }

        let base_url = validate_agent_llm_base_url(&self.base_url).context("invalid embeddings base URL")?;
        let model = validate_agent_llm_model(&self.model).context("invalid embeddings model ID")?;
        let api_key = validate_agent_embeddings_api_key(&self.api_key, &provider)?;
        Ok(Self {
            provider,
            base_url,
            model,
            api_key,
            min_cosine,
            prefix_mode: self.prefix_mode,
            idle_unload_secs: self.idle_unload_secs,
        })
    }
}

/// A single local folder mount exposed by `kb-rag-agent`.
///
/// - In single-root legacy mode, `name` is empty (`""`) and notes keep unprefixed virtual paths
///   (preserving 100% backwards compatibility with existing `rel_path`s and `stable_file_id`s).
/// - In named or multi-root mode, `name` is a validated ASCII identifier (`[a-zA-Z0-9_-]`, 1..=48
///   chars, no leading `.` or `_`) and notes are exposed under `<name>/<local_rel_path>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultMount {
    pub name: String,
    pub path: PathBuf,
}

impl VaultMount {
    /// Returns `true` when this mount uses the unprefixed single-root legacy namespace.
    #[must_use]
    pub fn is_unprefixed(&self) -> bool {
        self.name.is_empty()
    }

    /// Map a mount-local normalized relative path into the virtual vault namespace.
    #[must_use]
    pub fn virtual_rel_path(&self, local_rel_path: &str) -> String {
        if self.name.is_empty() {
            local_rel_path.to_owned()
        } else {
            format!("{}/{local_rel_path}", self.name)
        }
    }

    /// Human-readable label for logs and error messages.
    #[must_use]
    pub fn display_label(&self) -> String {
        if self.name.is_empty() {
            format!("vault root '{}'", self.path.display())
        } else {
            format!("mount '{}' ('{}')", self.name, self.path.display())
        }
    }
}

/// Parsed `--vault` CLI argument before canonicalization and basename derivation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedVaultSpec {
    pub explicit_name: Option<String>,
    pub path: PathBuf,
}

/// Validate a virtual mount name:
/// - trimmed length `1..=48` ASCII characters
/// - characters strictly in `[a-zA-Z0-9_-]`
/// - must not start with `.` or `_` (avoids collisions with `_staging`, `_inbox`, `.obsidian`, `.git`)
pub fn validate_mount_name(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_MOUNT_NAME_LEN {
        bail!("invalid mount name '{raw}': must be 1..={MAX_MOUNT_NAME_LEN} ASCII characters matching [a-zA-Z0-9_-]");
    }
    if trimmed.starts_with('.') || trimmed.starts_with('_') {
        bail!(
            "invalid mount name '{trimmed}': must not start with '.' or '_' (reserved for _staging, _inbox, and hidden metadata folders)"
        );
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        bail!("invalid mount name '{trimmed}': only ASCII letters, digits, '_' and '-' are allowed");
    }
    Ok(trimmed.to_owned())
}

/// Parse a single `--vault` CLI argument (`[name=]path`) safely on Unix and Windows.
///
/// Splits on the FIRST `=` ONLY when the left-hand side is non-empty, contains no `/` or `\`,
/// is not `.`, `..`, or `~`, and is not a Windows drive-letter prefix (e.g. `C:...`).
/// This preserves bare Windows paths (`C:\Users\me\Notes`, `C:\Users\me\a=b`) while parsing
/// named mounts (`notes=C:\Users\me\Notes`, `papers=/data/papers`) unambiguously.
pub fn parse_vault_mount_arg(raw: &str) -> Result<ParsedVaultSpec> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("vault mount specification cannot be empty");
    }

    if let Some((lhs_raw, rhs_raw)) = trimmed.split_once('=') {
        let lhs = lhs_raw.trim();
        let is_windows_drive_lhs =
            lhs.len() >= 2 && lhs.as_bytes()[0].is_ascii_alphabetic() && lhs.as_bytes()[1] == b':';
        let treat_as_named = !lhs.is_empty()
            && !lhs.contains('/')
            && !lhs.contains('\\')
            && !matches!(lhs, "." | ".." | "~")
            && !is_windows_drive_lhs;

        if treat_as_named {
            let name = validate_mount_name(lhs)?;
            let rhs = rhs_raw.trim();
            if rhs.is_empty() {
                bail!("vault mount '{name}' is missing a directory path after '='");
            }
            return Ok(ParsedVaultSpec {
                explicit_name: Some(name),
                path: PathBuf::from(rhs),
            });
        }
    }

    Ok(ParsedVaultSpec {
        explicit_name: None,
        path: PathBuf::from(trimmed),
    })
}

/// Derive a validated ASCII mount name from a directory's basename when multiple bare `--vault`
/// paths are supplied without explicit `name=` prefixes.
pub fn derive_mount_name_from_path(path: &Path) -> Result<String> {
    let raw_base = path.file_name().and_then(|s| s.to_str()).ok_or_else(|| {
        anyhow::anyhow!(
            "cannot derive a mount name from '{}'; pass an explicit name like `--vault notes={}`",
            path.display(),
            path.display()
        )
    })?;

    let mut sanitized = String::with_capacity(raw_base.len().min(MAX_MOUNT_NAME_LEN));
    let mut last_dash = false;
    for ch in raw_base.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            sanitized.push(ch);
            last_dash = ch == '-';
        } else if !last_dash && !sanitized.is_empty() {
            sanitized.push('-');
            last_dash = true;
        }
    }

    let trimmed = sanitized.trim_start_matches(['_', '-']).trim_end_matches('-');
    let truncated: String = trimmed.chars().take(MAX_MOUNT_NAME_LEN).collect();
    let candidate = truncated.trim_end_matches('-');
    if candidate.is_empty() {
        bail!(
            "cannot derive a valid ASCII mount name from folder '{}' ('{}'); pass an explicit name like `--vault notes={}`",
            raw_base,
            path.display(),
            path.display()
        );
    }

    validate_mount_name(candidate).with_context(|| {
        format!(
            "derived mount name '{candidate}' from '{}' is invalid; pass an explicit name like `--vault notes={}`",
            path.display(),
            path.display()
        )
    })
}

/// Validate mount-name syntax and case-insensitive uniqueness across a mount list.
///
/// Allows an empty `name` strictly when `mounts.len() == 1` (legacy single-root mode).
pub fn validate_mount_names(mounts: &[VaultMount]) -> Result<Vec<VaultMount>> {
    if mounts.is_empty() {
        bail!("at least one vault mount is required");
    }

    if mounts.len() == 1 && mounts[0].name.is_empty() {
        if mounts[0].path.as_os_str().is_empty() {
            bail!("vault path cannot be empty");
        }
        return Ok(vec![mounts[0].clone()]);
    }

    let mut seen: std::collections::HashMap<String, String> = std::collections::HashMap::with_capacity(mounts.len());
    let mut normalized = Vec::with_capacity(mounts.len());
    for mount in mounts {
        if mount.path.as_os_str().is_empty() {
            bail!("mount '{}' has an empty directory path", mount.name);
        }
        let valid_name = validate_mount_name(&mount.name)?;
        let folded = valid_name.to_ascii_lowercase();
        if let Some(prev) = seen.insert(folded, valid_name.clone()) {
            bail!(
                "duplicate mount name '{valid_name}' (case-insensitive collision with '{prev}'); pass distinct names like `--vault work=<path1> --vault personal=<path2>`"
            );
        }
        normalized.push(VaultMount {
            name: valid_name,
            path: mount.path.clone(),
        });
    }

    Ok(normalized)
}

/// Reject duplicate or nested/overlapping canonical mount roots (`a.starts_with(b) || b.starts_with(a)`).
pub fn validate_non_overlapping_canonical_roots(mounts: &[VaultMount]) -> Result<()> {
    for i in 0..mounts.len() {
        for j in (i + 1)..mounts.len() {
            let a = &mounts[i];
            let b = &mounts[j];
            if a.path == b.path {
                bail!(
                    "duplicate mount root: {} and {} resolve to the same directory '{}'",
                    a.display_label(),
                    b.display_label(),
                    a.path.display()
                );
            }
            if a.path.starts_with(&b.path) || b.path.starts_with(&a.path) {
                bail!(
                    "nested/overlapping mount roots are not allowed: {} overlaps with {}",
                    a.display_label(),
                    b.display_label()
                );
            }
        }
    }
    Ok(())
}

/// Validate mount names, verify every directory exists on disk, canonicalize every root
/// (`clean_canonical_vault_path`), and reject duplicate or nested/overlapping canonical roots.
pub fn canonicalize_and_validate_mounts(mounts: &[VaultMount]) -> Result<Vec<VaultMount>> {
    let validated = validate_mount_names(mounts)?;
    let mut canonical = Vec::with_capacity(validated.len());
    for mount in validated {
        if !mount.path.exists() || !mount.path.is_dir() {
            bail!("{} does not exist or is not a directory", mount.display_label());
        }
        let canon = clean_canonical_vault_path(
            std::fs::canonicalize(&mount.path)
                .with_context(|| format!("failed to canonicalize {}", mount.display_label()))?,
        );
        canonical.push(VaultMount {
            name: mount.name,
            path: canon,
        });
    }
    validate_non_overlapping_canonical_roots(&canonical)?;
    Ok(canonical)
}

/// Parse one or more `--vault [name=]path` CLI arguments, canonicalize every root, derive
/// sanitized basenames when multiple bare paths are given, and reject name collisions or
/// duplicate/nested canonical roots.
pub fn resolve_vault_mount_specs(specs: &[String]) -> Result<Vec<VaultMount>> {
    if specs.is_empty() {
        bail!("at least one vault path is required");
    }

    let mut parsed_canonical: Vec<(Option<String>, PathBuf)> = Vec::with_capacity(specs.len());
    for raw in specs {
        let parsed = parse_vault_mount_arg(raw)?;
        if !parsed.path.exists() || !parsed.path.is_dir() {
            match parsed.explicit_name {
                Some(ref name) => bail!(
                    "mount '{name}' ('{}') does not exist or is not a directory",
                    parsed.path.display()
                ),
                None => bail!(
                    "vault path '{}' does not exist or is not a directory",
                    parsed.path.display()
                ),
            }
        }
        let canon = clean_canonical_vault_path(
            std::fs::canonicalize(&parsed.path)
                .with_context(|| format!("failed to canonicalize '{}'", parsed.path.display()))?,
        );
        parsed_canonical.push((parsed.explicit_name, canon));
    }

    let mounts: Vec<VaultMount> = if parsed_canonical.len() == 1 {
        let (explicit_name, path) = parsed_canonical.into_iter().next().expect("len == 1");
        vec![VaultMount {
            name: explicit_name.unwrap_or_default(),
            path,
        }]
    } else {
        let mut out = Vec::with_capacity(parsed_canonical.len());
        for (explicit_name, path) in parsed_canonical {
            let name = match explicit_name {
                Some(name) => name,
                None => derive_mount_name_from_path(&path)?,
            };
            out.push(VaultMount { name, path });
        }
        out
    };

    let validated = validate_mount_names(&mounts)?;
    validate_non_overlapping_canonical_roots(&validated)?;
    Ok(validated)
}

/// Controls how local binary documents (`.pdf`, `.docx`) are ingested into the vault.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IngestMode {
    /// Strict Quarantine Default: extracted drafts are written strictly to `_staging/` with
    /// per-page/section audit flags; nothing enters live search/Q&A/MCP until explicit
    /// `kb-rag-agent ingest approve`.
    #[default]
    Quarantine,
    /// Opt-in Auto-Verified-Only: serves strictly `Verified` pages/sections directly via the
    /// BLAKE3-keyed local ingest cache while still emitting honest abstention stubs and
    /// warnings for every `NeedsReview`/`Rejected` page.
    AutoVerifiedOnly,
}

impl fmt::Display for IngestMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Quarantine => f.write_str("quarantine"),
            Self::AutoVerifiedOnly => f.write_str("auto-verified-only"),
        }
    }
}

impl std::str::FromStr for IngestMode {
    type Err = anyhow::Error;

    fn from_str(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "quarantine" => Ok(Self::Quarantine),
            "auto-verified-only" | "auto_verified_only" => Ok(Self::AutoVerifiedOnly),
            other => bail!("invalid ingest mode '{other}': expected 'quarantine' or 'auto-verified-only'"),
        }
    }
}

/// Optional local-only vault adaptation settings stored strictly in local `config.json`.
///
/// Adaptation is OFF by default (`enabled: false`). All per-vault state stays strictly on-device
/// under `~/.cache/kb-rag-agent/adaptation/<vault-fingerprint>.json` (or `state_dir`) and is NEVER
/// transmitted to the KB-RAG server or included in tunnel/MCP wire payloads.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentAdaptationConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_dir: Option<PathBuf>,
}

/// Persisted configuration for `kb-rag-agent` stored at `~/.config/kb-rag-agent/config.json`
/// (or `%APPDATA%\kb-rag-agent\config.json` on Windows).
#[derive(Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    pub server: String,
    pub token: String,
    pub vault_path: PathBuf,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mounts: Vec<VaultMount>,
    #[serde(default)]
    pub previously_synced: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub llm: Option<AgentLlmConfig>,
    /// Optional local-only hybrid semantic search embeddings endpoint (NEVER sent to KB-RAG server).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub embeddings: Option<AgentEmbeddingsConfig>,
    /// Automatic background self-updates (opt-in; defaults to `false` when omitted for
    /// corporate/managed laptop safety; auto-disabled in Docker).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_update: Option<bool>,
    /// Local binary document (`.pdf`, `.docx`) ingestion mode (defaults to `Quarantine`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingest_mode: Option<IngestMode>,
    /// Fail closed on `as_of` point-in-time queries when a note lacks explicit frontmatter
    /// timestamps instead of falling back to mutable filesystem mtime (`updated_at`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_of_no_mtime_fallback: Option<bool>,
    /// Optional opt-in local-only vault adaptation configuration (defaults to disabled; NEVER sent to server).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adaptation: Option<AgentAdaptationConfig>,
}

impl fmt::Debug for AgentConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentConfig")
            .field("server", &self.server)
            .field("token", if self.token.is_empty() { &"" } else { &"[REDACTED]" })
            .field("vault_path", &self.vault_path)
            .field("mounts", &self.mounts)
            .field("previously_synced", &self.previously_synced)
            .field("llm", &self.llm)
            .field("embeddings", &self.embeddings)
            .field("auto_update", &self.auto_update)
            .field("ingest_mode", &self.ingest_mode)
            .field("as_of_no_mtime_fallback", &self.as_of_no_mtime_fallback)
            .field("adaptation", &self.adaptation)
            .finish()
    }
}

impl AgentConfig {
    /// Resolve configured mounts:
    /// - When `self.mounts` is empty -> single-root legacy mode returning 1 mount with `name: ""`
    ///   (empty virtual prefix) so existing single-root `rel_path`s and `stable_file_id`s never change.
    /// - When `self.mounts` is non-empty -> validates every mount name and case-insensitive uniqueness,
    ///   returning named mounts (`<name>/<local_rel_path>`).
    pub fn resolved_mounts(&self) -> Result<Vec<VaultMount>> {
        if self.mounts.is_empty() {
            if self.vault_path.as_os_str().is_empty() {
                bail!("vault_path cannot be empty");
            }
            return Ok(vec![VaultMount {
                name: String::new(),
                path: self.vault_path.clone(),
            }]);
        }

        // Reject empty names inside `self.mounts` even if `self.mounts.len() == 1` — legacy
        // unprefixed mode is represented by `mounts: []` + `vault_path`.
        if self.mounts.iter().any(|m| m.name.trim().is_empty()) {
            bail!("every entry in `mounts` must have a non-empty mount name");
        }
        validate_mount_names(&self.mounts)
    }

    /// Apply a validated mount list to this config, keeping `vault_path` populated with `mounts[0].path`
    /// for backwards compatibility and keeping `mounts` empty for unprefixed single-root mode.
    pub fn apply_mounts(&mut self, mounts: Vec<VaultMount>) -> Result<()> {
        let validated = validate_mount_names(&mounts)?;
        self.vault_path = validated[0].path.clone();
        if validated.len() == 1 && validated[0].is_unprefixed() {
            self.mounts.clear();
        } else {
            self.mounts = validated;
        }
        Ok(())
    }

    /// Returns strictly non-secret LLM relay metadata for tunnel handshakes and heartbeats.
    #[must_use]
    pub fn llm_relay_metadata(&self) -> AgentLlmRelayMetadata {
        self.llm
            .as_ref()
            .map(AgentLlmConfig::relay_metadata)
            .unwrap_or_default()
    }

    /// Returns whether automatic background self-updates are enabled in config (opt-in; defaults to `false`).
    #[must_use]
    pub fn auto_update_enabled(&self) -> bool {
        self.auto_update.unwrap_or(false)
    }

    /// Returns the effective local document ingestion mode (defaults to [`IngestMode::Quarantine`]).
    #[must_use]
    pub fn effective_ingest_mode(&self) -> IngestMode {
        self.ingest_mode.unwrap_or_default()
    }

    /// Returns whether `as_of` filtering disables filesystem mtime fallback (defaults to `false`).
    #[must_use]
    pub fn as_of_no_mtime_fallback_enabled(&self) -> bool {
        self.as_of_no_mtime_fallback.unwrap_or(false)
    }

    /// Returns whether opt-in local-only vault adaptation is enabled in config (defaults to `false`).
    #[must_use]
    pub fn adaptation_enabled(&self) -> bool {
        self.adaptation.as_ref().is_some_and(|a| a.enabled)
    }

    /// Returns an optional configured override directory for local vault adaptation state files.
    #[must_use]
    pub fn adaptation_state_dir(&self) -> Option<&Path> {
        self.adaptation.as_ref().and_then(|a| a.state_dir.as_deref())
    }
}

/// Resolve the default configuration path:
/// - `$XDG_CONFIG_HOME/kb-rag-agent/config.json` when `XDG_CONFIG_HOME` is set and non-empty
/// - `%APPDATA%\kb-rag-agent\config.json` on Windows when `APPDATA` is set and non-empty
/// - `$HOME/.config/kb-rag-agent/config.json` (or `%USERPROFILE%\.config\kb-rag-agent\config.json`)
pub fn default_config_path() -> Result<PathBuf> {
    default_config_path_from_env(
        cfg!(windows),
        std::env::var_os("XDG_CONFIG_HOME"),
        std::env::var_os("APPDATA"),
        std::env::var_os("HOME"),
        std::env::var_os("USERPROFILE"),
    )
}

/// Pure helper backing [`default_config_path`] so both Windows and Unix resolution rules are unit-tested.
pub fn default_config_path_from_env(
    is_windows: bool,
    xdg_config_home: Option<OsString>,
    appdata: Option<OsString>,
    home: Option<OsString>,
    userprofile: Option<OsString>,
) -> Result<PathBuf> {
    if let Some(xdg) = xdg_config_home
        && !xdg.is_empty()
    {
        return Ok(PathBuf::from(xdg).join("kb-rag-agent").join("config.json"));
    }

    if is_windows
        && let Some(app_data) = appdata
        && !app_data.is_empty()
    {
        return Ok(PathBuf::from(app_data).join("kb-rag-agent").join("config.json"));
    }

    let base_home = home
        .filter(|v| !v.is_empty())
        .or_else(|| userprofile.filter(|v| !v.is_empty()))
        .context("could not determine home directory (HOME/USERPROFILE/APPDATA unset)")?;

    Ok(PathBuf::from(base_home)
        .join(".config")
        .join("kb-rag-agent")
        .join("config.json"))
}

fn default_named_cache_dir_from_env(
    subdir: &str,
    is_windows: bool,
    xdg_cache_home: Option<OsString>,
    local_app_data: Option<OsString>,
    home: Option<OsString>,
    userprofile: Option<OsString>,
) -> Result<PathBuf> {
    if let Some(xdg) = xdg_cache_home
        && !xdg.is_empty()
    {
        return Ok(PathBuf::from(xdg).join("kb-rag-agent").join(subdir));
    }

    if is_windows
        && let Some(local_data) = local_app_data
        && !local_data.is_empty()
    {
        return Ok(PathBuf::from(local_data)
            .join("kb-rag-agent")
            .join("cache")
            .join(subdir));
    }

    let base_home = home
        .filter(|v| !v.is_empty())
        .or_else(|| userprofile.filter(|v| !v.is_empty()))
        .context("could not determine cache home directory (XDG_CACHE_HOME/LOCALAPPDATA/HOME/USERPROFILE unset)")?;

    Ok(PathBuf::from(base_home)
        .join(".cache")
        .join("kb-rag-agent")
        .join(subdir))
}

/// Resolve the default local vector-only cache directory:
/// - `$XDG_CACHE_HOME/kb-rag-agent/vectors` when `XDG_CACHE_HOME` is set and non-empty
/// - `%LOCALAPPDATA%\kb-rag-agent\cache\vectors` on Windows when `LOCALAPPDATA` is set and non-empty
/// - `$HOME/.cache/kb-rag-agent/vectors` (or `%USERPROFILE%\.cache\kb-rag-agent\vectors`)
pub fn default_vector_cache_dir() -> Result<PathBuf> {
    default_vector_cache_dir_from_env(
        cfg!(windows),
        std::env::var_os("XDG_CACHE_HOME"),
        std::env::var_os("LOCALAPPDATA"),
        std::env::var_os("HOME"),
        std::env::var_os("USERPROFILE"),
    )
}

/// Pure helper backing [`default_vector_cache_dir`] for deterministic cross-platform testing.
pub fn default_vector_cache_dir_from_env(
    is_windows: bool,
    xdg_cache_home: Option<OsString>,
    local_app_data: Option<OsString>,
    home: Option<OsString>,
    userprofile: Option<OsString>,
) -> Result<PathBuf> {
    default_named_cache_dir_from_env("vectors", is_windows, xdg_cache_home, local_app_data, home, userprofile)
}

/// Resolve the default local on-device embedding model cache directory:
/// - `$XDG_CACHE_HOME/kb-rag-agent/models` when `XDG_CACHE_HOME` is set and non-empty
/// - `%LOCALAPPDATA%\kb-rag-agent\cache\models` on Windows when `LOCALAPPDATA` is set and non-empty
/// - `$HOME/.cache/kb-rag-agent/models` (or `%USERPROFILE%\.cache\kb-rag-agent\models`)
pub fn default_models_cache_dir() -> Result<PathBuf> {
    default_models_cache_dir_from_env(
        cfg!(windows),
        std::env::var_os("XDG_CACHE_HOME"),
        std::env::var_os("LOCALAPPDATA"),
        std::env::var_os("HOME"),
        std::env::var_os("USERPROFILE"),
    )
}

/// Pure helper backing [`default_models_cache_dir`] for deterministic cross-platform testing.
pub fn default_models_cache_dir_from_env(
    is_windows: bool,
    xdg_cache_home: Option<OsString>,
    local_app_data: Option<OsString>,
    home: Option<OsString>,
    userprofile: Option<OsString>,
) -> Result<PathBuf> {
    default_named_cache_dir_from_env("models", is_windows, xdg_cache_home, local_app_data, home, userprofile)
}

/// Resolve the default local BLAKE3-keyed document ingest cache directory:
/// - `$XDG_CACHE_HOME/kb-rag-agent/ingest` when `XDG_CACHE_HOME` is set and non-empty
/// - `%LOCALAPPDATA%\kb-rag-agent\cache\ingest` on Windows when `LOCALAPPDATA` is set and non-empty
/// - `$HOME/.cache/kb-rag-agent/ingest` (or `%USERPROFILE%\.cache\kb-rag-agent\ingest`)
pub fn default_ingest_cache_dir() -> Result<PathBuf> {
    default_ingest_cache_dir_from_env(
        cfg!(windows),
        std::env::var_os("XDG_CACHE_HOME"),
        std::env::var_os("LOCALAPPDATA"),
        std::env::var_os("HOME"),
        std::env::var_os("USERPROFILE"),
    )
}

/// Pure helper backing [`default_ingest_cache_dir`] for deterministic cross-platform testing.
pub fn default_ingest_cache_dir_from_env(
    is_windows: bool,
    xdg_cache_home: Option<OsString>,
    local_app_data: Option<OsString>,
    home: Option<OsString>,
    userprofile: Option<OsString>,
) -> Result<PathBuf> {
    default_named_cache_dir_from_env("ingest", is_windows, xdg_cache_home, local_app_data, home, userprofile)
}

/// Resolve the default local advisory lockfile directory:
/// - `$XDG_CACHE_HOME/kb-rag-agent/locks` when `XDG_CACHE_HOME` is set and non-empty
/// - `%LOCALAPPDATA%\kb-rag-agent\cache\locks` on Windows when `LOCALAPPDATA` is set and non-empty
/// - `$HOME/.cache/kb-rag-agent/locks` (or `%USERPROFILE%\.cache\kb-rag-agent\locks`)
pub fn default_locks_cache_dir() -> Result<PathBuf> {
    default_locks_cache_dir_from_env(
        cfg!(windows),
        std::env::var_os("XDG_CACHE_HOME"),
        std::env::var_os("LOCALAPPDATA"),
        std::env::var_os("HOME"),
        std::env::var_os("USERPROFILE"),
    )
}

/// Pure helper backing [`default_locks_cache_dir`] for deterministic cross-platform testing.
pub fn default_locks_cache_dir_from_env(
    is_windows: bool,
    xdg_cache_home: Option<OsString>,
    local_app_data: Option<OsString>,
    home: Option<OsString>,
    userprofile: Option<OsString>,
) -> Result<PathBuf> {
    default_named_cache_dir_from_env("locks", is_windows, xdg_cache_home, local_app_data, home, userprofile)
}

/// Strip Windows extended-length verbatim path prefixes (`\\?\` and `\\?\UNC\`) for clean config
/// display and `notify` watcher compatibility while leaving normal and Unix paths untouched.
#[must_use]
pub fn strip_windows_verbatim_prefix_str(raw: &str) -> String {
    if let Some(unc_rest) = raw.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{unc_rest}");
    }
    if let Some(drive_rest) = raw.strip_prefix(r"\\?\") {
        let bytes = drive_rest.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return drive_rest.to_owned();
        }
    }
    raw.to_owned()
}

/// PathBuf wrapper around [`strip_windows_verbatim_prefix_str`].
#[must_use]
pub fn clean_canonical_vault_path(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(raw) = path.to_str() {
            return PathBuf::from(strip_windows_verbatim_prefix_str(raw));
        }
    }
    path
}

/// Atomically save agent config JSON to `path`, creating parent directories and restricting file
/// permissions to `0600` on Unix before swapping the temporary file into place.
pub fn save_config(path: &Path, config: &AgentConfig) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .with_context(|| format!("failed to create config directory {}", parent.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
    }

    let payload = serde_json::to_string_pretty(config).context("failed to serialize agent config")?;
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("config.json");
    let seq = CONFIG_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    let write_result = (|| -> Result<()> {
        use std::io::Write;

        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&tmp_path)
                .with_context(|| format!("failed to open temp config file {}", tmp_path.display()))?
        };

        #[cfg(not(unix))]
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)
            .with_context(|| format!("failed to open temp config file {}", tmp_path.display()))?;

        file.write_all(payload.as_bytes())
            .with_context(|| format!("failed to write temp config file {}", tmp_path.display()))?;
        file.sync_all()
            .with_context(|| format!("failed to sync temp config file {}", tmp_path.display()))?;
        drop(file);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600))
                .with_context(|| format!("failed to chmod 0600 {}", tmp_path.display()))?;
        }

        #[cfg(windows)]
        {
            tighten_windows_file_acl_best_effort(&tmp_path);
        }

        std::fs::rename(&tmp_path, path)
            .with_context(|| format!("failed to atomically replace config file {}", path.display()))?;
        Ok(())
    })();

    if write_result.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }

    write_result
}

/// Restrict a newly created temp config file's NTFS ACL on Windows to the current user's SID
/// before atomically renaming it over `config.json`, preventing `std::fs::rename` from downgrading
/// an existing tightened ACL to inherited directory permissions.
#[cfg(windows)]
fn tighten_windows_file_acl_best_effort(path: &Path) {
    let Ok(output) = std::process::Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
    else {
        return;
    };
    if !output.status.success() {
        return;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let Some(sid) = stdout
        .trim()
        .rsplit(',')
        .next()
        .map(|s| s.trim().trim_matches('"'))
        .filter(|s| s.starts_with("S-1-"))
    else {
        return;
    };
    let grant = format!("*{sid}:F");
    let mut cmd = std::process::Command::new("icacls");
    cmd.arg(path).args(["/inheritance:r", "/grant:r", &grant]);
    for well_known in ["S-1-5-18", "S-1-5-32-544", "S-1-5-32-545", "S-1-5-11", "S-1-1-0"] {
        if !sid.eq_ignore_ascii_case(well_known) {
            cmd.args(["/remove", &format!("*{well_known}")]);
        }
    }
    let _ = cmd
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}

/// Reload `config.json`, update only the saved `openai-codex` OAuth credentials, and persist
/// atomically so concurrent refreshes never corrupt or clobber unrelated config fields.
pub fn persist_refreshed_oauth(path: &Path, refreshed: &AgentLlmOAuthConfig) -> Result<()> {
    let valid_oauth = refreshed.normalized_and_validated()?;
    let _guard = CONFIG_FILE_MUTEX
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut cfg = load_config(path)?;
    if let Some(llm) = cfg.llm.as_mut()
        && is_openai_codex_provider(&llm.provider)
    {
        llm.oauth = Some(valid_oauth);
        save_config(path, &cfg)?;
    }
    Ok(())
}

/// Reload `config.json`, update only non-secret `llm.model` (and `llm.reasoning_effort` for
/// `openai-codex`), and persist atomically with `0600` / Windows NTFS ACL while preserving
/// `token`, `llm.api_key`, `llm.oauth`, and all unrelated fields untouched.
///
/// Returns `Ok(true)` when `config.json` had a matching-provider `llm` block and was updated on
/// disk, or `Ok(false)` when `config.json` has no `llm` block or a different provider (e.g.
/// env-var-overridden relay) so on-disk credentials for another provider are never mismatched.
pub fn persist_llm_settings(
    path: &Path,
    expected_provider: &str,
    model: &str,
    reasoning_effort: Option<&str>,
) -> Result<bool> {
    let valid_model = validate_agent_llm_model(model)?;
    let validated_effort = match reasoning_effort.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(validate_codex_reasoning_effort(raw)?),
        None => None,
    };
    let expected_canonical = canonical_llm_provider_id(expected_provider);

    let _guard = CONFIG_FILE_MUTEX
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut cfg = load_config(path)?;
    let Some(llm) = cfg.llm.as_mut() else {
        return Ok(false);
    };
    if canonical_llm_provider_id(&llm.provider) != expected_canonical {
        return Ok(false);
    }

    llm.model = valid_model;
    if is_openai_codex_provider(&llm.provider) {
        if let Some(effort) = validated_effort {
            llm.reasoning_effort = Some(effort);
        } else if llm.reasoning_effort.as_deref().map(str::trim).is_none_or(str::is_empty) {
            llm.reasoning_effort = Some(OPENAI_CODEX_DEFAULT_REASONING_EFFORT.to_owned());
        }
    } else {
        llm.reasoning_effort = None;
    }

    save_config(path, &cfg)?;
    Ok(true)
}

/// Load persisted agent config JSON from `path`.
pub fn load_config(path: &Path) -> Result<AgentConfig> {
    let raw =
        std::fs::read_to_string(path).with_context(|| format!("failed to read agent config at {}", path.display()))?;
    serde_json::from_str(&raw).with_context(|| format!("failed to parse agent config at {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "kb_config_mount_test_{label}_{}_{}",
            std::process::id(),
            jiff::Timestamp::now().as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn validate_mount_name_enforces_charset_length_and_reserved_prefixes() {
        assert_eq!(validate_mount_name("notes").unwrap(), "notes");
        assert_eq!(validate_mount_name("  Research-2026_v1  ").unwrap(), "Research-2026_v1");
        assert_eq!(
            validate_mount_name(&"a".repeat(MAX_MOUNT_NAME_LEN)).unwrap().len(),
            MAX_MOUNT_NAME_LEN
        );

        for invalid in [
            "",
            "   ",
            ".obsidian",
            ".git",
            "_staging",
            "_inbox",
            "_private",
            "my notes",
            "a/b",
            r"a\b",
            "notes:1",
            "中文",
            &"a".repeat(MAX_MOUNT_NAME_LEN + 1),
        ] {
            assert!(
                validate_mount_name(invalid).is_err(),
                "expected mount name '{invalid}' to be rejected"
            );
        }
    }

    #[test]
    fn parse_vault_mount_arg_handles_windows_paths_and_named_specs_safely() {
        // Bare Windows drive paths (including '=' inside a subpath) stay bare paths.
        let win_bare = parse_vault_mount_arg(r"C:\Users\me\Notes").expect("parse windows bare path");
        assert_eq!(win_bare.explicit_name, None);
        assert_eq!(win_bare.path, PathBuf::from(r"C:\Users\me\Notes"));

        let win_eq_subpath = parse_vault_mount_arg(r"C:\Users\me\a=b\Notes").expect("parse windows path with =");
        assert_eq!(win_eq_subpath.explicit_name, None);
        assert_eq!(win_eq_subpath.path, PathBuf::from(r"C:\Users\me\a=b\Notes"));

        let win_drive_rel = parse_vault_mount_arg("C:rel=dir").expect("parse windows drive-relative path");
        assert_eq!(win_drive_rel.explicit_name, None);
        assert_eq!(win_drive_rel.path, PathBuf::from("C:rel=dir"));

        // Named mount pointing to a Windows drive path splits on the FIRST '=' cleanly.
        let win_named = parse_vault_mount_arg(r"notes=C:\Users\me\Notes").expect("parse named windows path");
        assert_eq!(win_named.explicit_name.as_deref(), Some("notes"));
        assert_eq!(win_named.path, PathBuf::from(r"C:\Users\me\Notes"));

        // Unix bare path containing '=' inside directory name stays bare.
        let unix_eq_subpath = parse_vault_mount_arg("/tmp/a=b/notes").expect("parse unix path with =");
        assert_eq!(unix_eq_subpath.explicit_name, None);
        assert_eq!(unix_eq_subpath.path, PathBuf::from("/tmp/a=b/notes"));

        // Leading '.', '..', '~' before '=' are not treated as mount names.
        for special in [".=foo", "..=bar", "~=baz", "./a=b"] {
            let p = parse_vault_mount_arg(special).expect("parse special bare path");
            assert_eq!(p.explicit_name, None, "expected '{special}' to stay bare");
        }

        // Invalid mount name before '=' or empty RHS fails cleanly.
        assert!(parse_vault_mount_arg("_staging=/tmp/a").is_err());
        assert!(parse_vault_mount_arg("bad name=/tmp/a").is_err());
        assert!(parse_vault_mount_arg("notes=").is_err());
        assert!(parse_vault_mount_arg("   ").is_err());
    }

    #[test]
    fn resolve_vault_mount_specs_handles_single_named_multi_bare_collisions_and_overlap() {
        let base = make_temp_dir("resolve_specs");
        let dir_notes = base.join("My Notes");
        let dir_papers = base.join("papers");
        let dir_nested = dir_notes.join("sub");
        let dir_dup_name = base.join("other").join("papers");
        std::fs::create_dir_all(&dir_nested).unwrap();
        std::fs::create_dir_all(&dir_papers).unwrap();
        std::fs::create_dir_all(&dir_dup_name).unwrap();

        // 1. Single bare path -> legacy unprefixed mount (`name == ""`).
        let single_bare = resolve_vault_mount_specs(&[dir_notes.display().to_string()]).expect("single bare");
        assert_eq!(single_bare.len(), 1);
        assert!(single_bare[0].is_unprefixed());
        assert_eq!(single_bare[0].virtual_rel_path("a.md"), "a.md");

        // 2. Single explicit `name=path` -> named single mount.
        let single_named =
            resolve_vault_mount_specs(&[format!("notes={}", dir_notes.display())]).expect("single named");
        assert_eq!(single_named.len(), 1);
        assert_eq!(single_named[0].name, "notes");
        assert_eq!(single_named[0].virtual_rel_path("a.md"), "notes/a.md");

        // 3. Multiple bare paths derive sanitized ASCII basenames.
        let multi_bare =
            resolve_vault_mount_specs(&[dir_notes.display().to_string(), dir_papers.display().to_string()])
                .expect("multi bare");
        assert_eq!(multi_bare.len(), 2);
        assert_eq!(multi_bare[0].name, "My-Notes");
        assert_eq!(multi_bare[1].name, "papers");

        // 4. Multiple bare paths with colliding basenames fail with clear instructions.
        let collision_err =
            resolve_vault_mount_specs(&[dir_papers.display().to_string(), dir_dup_name.display().to_string()])
                .expect_err("colliding basenames must fail");
        assert!(collision_err.to_string().contains("duplicate mount name"));

        // 5. Case-insensitive explicit mount name collision fails.
        let ci_err = resolve_vault_mount_specs(&[
            format!("Notes={}", dir_notes.display()),
            format!("notes={}", dir_papers.display()),
        ])
        .expect_err("case-insensitive duplicate mount names must fail");
        assert!(ci_err.to_string().contains("duplicate mount name"));

        // 6. Duplicate canonical root fails naming both mounts.
        let dup_root_err = resolve_vault_mount_specs(&[
            format!("a={}", dir_notes.display()),
            format!("b={}", dir_notes.display()),
        ])
        .expect_err("duplicate canonical root must fail");
        let dup_msg = dup_root_err.to_string();
        assert!(dup_msg.contains("duplicate mount root") && dup_msg.contains("'a'") && dup_msg.contains("'b'"));

        // 7. Nested/overlapping canonical roots fail naming both mounts.
        let nested_err = resolve_vault_mount_specs(&[
            format!("parent={}", dir_notes.display()),
            format!("child={}", dir_nested.display()),
        ])
        .expect_err("nested roots must fail");
        let nested_msg = nested_err.to_string();
        assert!(
            nested_msg.contains("nested/overlapping")
                && nested_msg.contains("'parent'")
                && nested_msg.contains("'child'")
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn agent_config_legacy_and_multi_root_serde_backwards_compatibility() {
        let legacy_json = r#"{
            "server": "https://kb-rag.syzroy.com",
            "token": "kbr_live_legacy_token_1234",
            "vault_path": "/tmp/legacy-vault"
        }"#;
        let legacy: AgentConfig = serde_json::from_str(legacy_json).expect("deserialize legacy config");
        assert!(legacy.mounts.is_empty());
        let resolved = legacy.resolved_mounts().expect("resolve legacy mounts");
        assert_eq!(resolved.len(), 1);
        assert!(resolved[0].is_unprefixed());
        assert_eq!(resolved[0].path, PathBuf::from("/tmp/legacy-vault"));
        let serialized_legacy = serde_json::to_string(&legacy).expect("serialize legacy config");
        assert!(
            !serialized_legacy.contains("\"mounts\""),
            "legacy single-root config should omit empty mounts field"
        );

        let mut multi = legacy;
        multi
            .apply_mounts(vec![
                VaultMount {
                    name: "notes".to_owned(),
                    path: PathBuf::from("/tmp/notes"),
                },
                VaultMount {
                    name: "papers".to_owned(),
                    path: PathBuf::from("/tmp/papers"),
                },
            ])
            .expect("apply multi mounts");
        assert_eq!(multi.vault_path, PathBuf::from("/tmp/notes"));
        assert_eq!(multi.mounts.len(), 2);

        let multi_json = serde_json::to_string(&multi).expect("serialize multi config");
        let reloaded: AgentConfig = serde_json::from_str(&multi_json).expect("reload multi config");
        assert_eq!(reloaded.vault_path, PathBuf::from("/tmp/notes"));
        assert_eq!(reloaded.resolved_mounts().unwrap().len(), 2);
    }

    #[test]
    fn embeddings_config_validates_ssrf_redacts_debug_and_detects_loopback() {
        let local = AgentEmbeddingsConfig {
            provider: "ollama".to_owned(),
            base_url: "http://127.0.0.1:11434/v1/".to_owned(),
            model: "bge-m3".to_owned(),
            api_key: String::new(),
            min_cosine: Some(0.42),
            prefix_mode: None,
            idle_unload_secs: None,
        }
        .normalized_and_validated()
        .expect("valid local ollama config");
        assert_eq!(local.base_url, "http://127.0.0.1:11434/v1");
        assert!(is_loopback_endpoint_url(&local.base_url));
        assert!(is_loopback_endpoint_url("http://localhost:11434/v1"));
        assert!(is_loopback_endpoint_url("http://[::1]:11434/v1"));
        assert!(!is_loopback_endpoint_url("https://api.openai.com/v1"));
        assert!(!is_loopback_endpoint_url("http://192.168.1.50:11434/v1"));

        let cloud = AgentEmbeddingsConfig {
            provider: "openai".to_owned(),
            base_url: "https://api.openai.com/v1".to_owned(),
            model: "text-embedding-3-small".to_owned(),
            api_key: "sk-super-secret-embedding-key-999".to_owned(),
            min_cosine: None,
            prefix_mode: None,
            idle_unload_secs: None,
        }
        .normalized_and_validated()
        .expect("valid openai embeddings config");
        let debug_str = format!("{cloud:?}");
        assert!(debug_str.contains("[REDACTED]"));
        assert!(
            !debug_str.contains("sk-super-secret-embedding-key-999"),
            "Debug MUST redact embeddings api_key"
        );

        // Missing required API key for cloud preset is rejected.
        assert!(
            AgentEmbeddingsConfig {
                provider: "openai".to_owned(),
                base_url: "https://api.openai.com/v1".to_owned(),
                model: "text-embedding-3-small".to_owned(),
                api_key: String::new(),
                min_cosine: None,
                prefix_mode: None,
                idle_unload_secs: None,
            }
            .normalized_and_validated()
            .is_err()
        );

        // SSRF metadata hosts and link-local IPs are rejected.
        for bad_url in [
            "http://169.254.169.254/latest/meta-data",
            "http://metadata.google.internal/v1",
            "http://user:pass@127.0.0.1:11434/v1",
            "http://127.0.0.1:11434/v1?foo=bar",
            "ftp://127.0.0.1/v1",
        ] {
            assert!(
                AgentEmbeddingsConfig {
                    provider: "custom".to_owned(),
                    base_url: bad_url.to_owned(),
                    model: "bge-m3".to_owned(),
                    api_key: String::new(),
                    min_cosine: None,
                    prefix_mode: None,
                    idle_unload_secs: None,
                }
                .normalized_and_validated()
                .is_err(),
                "expected SSRF/invalid URL '{bad_url}' to be rejected"
            );
        }

        // Out-of-range or NaN min_cosine is rejected.
        for bad_cos in [-0.1_f32, 1.05, f32::NAN, f32::INFINITY] {
            assert!(
                AgentEmbeddingsConfig {
                    provider: "ollama".to_owned(),
                    base_url: "http://127.0.0.1:11434/v1".to_owned(),
                    model: "bge-m3".to_owned(),
                    api_key: String::new(),
                    min_cosine: Some(bad_cos),
                    prefix_mode: None,
                    idle_unload_secs: None,
                }
                .normalized_and_validated()
                .is_err()
            );
        }

        // Vector cache dir resolution on Unix & Windows.
        let unix_xdg = default_vector_cache_dir_from_env(
            false,
            Some(OsString::from("/tmp/xdg-cache")),
            None,
            Some(OsString::from("/home/u")),
            None,
        )
        .unwrap();
        assert_eq!(unix_xdg, PathBuf::from("/tmp/xdg-cache/kb-rag-agent/vectors"));
        let win_local = default_vector_cache_dir_from_env(
            true,
            None,
            Some(OsString::from(r"C:\Users\Alice\AppData\Local")),
            None,
            Some(OsString::from(r"C:\Users\Alice")),
        )
        .unwrap();
        assert_eq!(
            win_local,
            PathBuf::from(r"C:\Users\Alice\AppData\Local")
                .join("kb-rag-agent")
                .join("cache")
                .join("vectors")
        );
    }

    #[test]
    fn embeddings_config_prefix_mode_backwards_compat_and_roundtrip() {
        // Legacy config.json without `prefix_mode` field deserializes cleanly to `None` (Auto).
        let legacy_json = r#"{
            "provider": "custom",
            "base_url": "http://127.0.0.1:8000/v1",
            "model": "intfloat/multilingual-e5-small",
            "api_key": "",
            "min_cosine": 0.78
        }"#;
        let legacy: AgentEmbeddingsConfig = serde_json::from_str(legacy_json).expect("deserialize legacy config");
        assert_eq!(legacy.prefix_mode, None);
        assert_eq!(legacy.min_cosine, Some(0.78));
        let reserialized = serde_json::to_string(&legacy).expect("reserialize legacy config");
        assert!(
            !reserialized.contains("prefix_mode"),
            "prefix_mode: None should be omitted from serialized JSON"
        );

        for (mode, wire) in [
            (EmbeddingPrefixMode::Auto, "\"auto\""),
            (EmbeddingPrefixMode::E5, "\"e5\""),
            (EmbeddingPrefixMode::None, "\"none\""),
        ] {
            let cfg = AgentEmbeddingsConfig {
                provider: "ollama".to_owned(),
                base_url: "http://127.0.0.1:11434/v1".to_owned(),
                model: "bge-m3".to_owned(),
                api_key: String::new(),
                min_cosine: None,
                prefix_mode: Some(mode),
                idle_unload_secs: None,
            }
            .normalized_and_validated()
            .expect("validate config with prefix_mode");
            assert_eq!(cfg.prefix_mode, Some(mode));
            let json = serde_json::to_string(&cfg).expect("serialize config");
            assert!(json.contains(&format!("\"prefix_mode\":{wire}")), "got {json}");
            let decoded: AgentEmbeddingsConfig = serde_json::from_str(&json).expect("roundtrip config");
            assert_eq!(decoded.prefix_mode, Some(mode));
        }

        assert_eq!(
            "auto".parse::<EmbeddingPrefixMode>().unwrap(),
            EmbeddingPrefixMode::Auto
        );
        assert_eq!("E5".parse::<EmbeddingPrefixMode>().unwrap(), EmbeddingPrefixMode::E5);
        assert_eq!(
            "none".parse::<EmbeddingPrefixMode>().unwrap(),
            EmbeddingPrefixMode::None
        );
        assert_eq!("off".parse::<EmbeddingPrefixMode>().unwrap(), EmbeddingPrefixMode::None);
        assert!("bogus".parse::<EmbeddingPrefixMode>().is_err());
    }

    #[test]
    fn local_embed_config_validates_aliases_rejects_traversal_and_resolves_models_cache_dir() {
        for alias in ["local", "local-embed", "local_embed", "candle", "builtin", "on-device"] {
            assert!(is_local_embed_provider(alias), "expected '{alias}' to be local");
        }
        assert!(!is_local_embed_provider("ollama"));

        // Curated alias expansion and default empty base_url/api_key.
        let cfg = AgentEmbeddingsConfig {
            provider: "candle".to_owned(),
            base_url: String::new(),
            model: "multilingual-e5-small".to_owned(),
            api_key: String::new(),
            min_cosine: None,
            prefix_mode: None,
            idle_unload_secs: Some(300),
        }
        .normalized_and_validated()
        .expect("valid local candle config");
        assert_eq!(cfg.provider, LOCAL_EMBED_PROVIDER_ID);
        assert_eq!(cfg.model, DEFAULT_LOCAL_EMBED_MODEL);
        assert!(cfg.base_url.is_empty());
        assert_eq!(cfg.idle_unload_secs, Some(300));

        // JSON without base_url or idle_unload_secs deserializes cleanly for provider=local.
        let minimal_json = r#"{"provider":"local","model":"intfloat/multilingual-e5-small"}"#;
        let decoded: AgentEmbeddingsConfig = serde_json::from_str(minimal_json).expect("deserialize minimal local");
        let valid = decoded.normalized_and_validated().expect("validate minimal local");
        assert_eq!(valid.model, DEFAULT_LOCAL_EMBED_MODEL);
        assert_eq!(valid.idle_unload_secs, None);

        // Rejects non-empty base_url, non-empty api_key, excessive idle_unload_secs, and unsafe model IDs.
        assert!(
            AgentEmbeddingsConfig {
                provider: "local".to_owned(),
                base_url: "http://127.0.0.1:11434/v1".to_owned(),
                model: DEFAULT_LOCAL_EMBED_MODEL.to_owned(),
                api_key: String::new(),
                min_cosine: None,
                prefix_mode: None,
                idle_unload_secs: None,
            }
            .normalized_and_validated()
            .is_err()
        );
        assert!(
            AgentEmbeddingsConfig {
                provider: "local".to_owned(),
                base_url: String::new(),
                model: DEFAULT_LOCAL_EMBED_MODEL.to_owned(),
                api_key: "sk-nope".to_owned(),
                min_cosine: None,
                prefix_mode: None,
                idle_unload_secs: None,
            }
            .normalized_and_validated()
            .is_err()
        );
        assert!(
            AgentEmbeddingsConfig {
                provider: "local".to_owned(),
                base_url: String::new(),
                model: DEFAULT_LOCAL_EMBED_MODEL.to_owned(),
                api_key: String::new(),
                min_cosine: None,
                prefix_mode: None,
                idle_unload_secs: Some(MAX_LOCAL_EMBED_IDLE_UNLOAD_SECS + 1),
            }
            .normalized_and_validated()
            .is_err()
        );
        for bad_model in [
            "../etc/passwd",
            "org/../repo",
            ".hidden/repo",
            "org/repo/extra",
            "no-slash-unknown-model",
            "CON/model",
            "org/NUL.txt",
        ] {
            assert!(
                validate_local_embed_model_id(bad_model).is_err(),
                "expected bad local model ID '{bad_model}' to be rejected"
            );
        }

        // Models cache dir resolution on Unix & Windows.
        let unix_xdg = default_models_cache_dir_from_env(
            false,
            Some(OsString::from("/tmp/xdg")),
            None,
            Some(OsString::from("/home/u")),
            None,
        )
        .unwrap();
        assert_eq!(unix_xdg, PathBuf::from("/tmp/xdg/kb-rag-agent/models"));
        let unix_home =
            default_models_cache_dir_from_env(false, None, None, Some(OsString::from("/home/u")), None).unwrap();
        assert_eq!(unix_home, PathBuf::from("/home/u/.cache/kb-rag-agent/models"));
        let win_local = default_models_cache_dir_from_env(
            true,
            None,
            Some(OsString::from(r"C:\Users\Alice\AppData\Local")),
            None,
            Some(OsString::from(r"C:\Users\Alice")),
        )
        .unwrap();
        assert_eq!(
            win_local,
            PathBuf::from(r"C:\Users\Alice\AppData\Local")
                .join("kb-rag-agent")
                .join("cache")
                .join("models")
        );
    }

    #[test]
    fn llm_provider_presets_include_cn_and_global_zdr_providers_with_legacy_qwen_alias() {
        let expected = [
            (
                "bailian-intl",
                "Alibaba Bailian (Global)",
                "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
                "qwen-flash",
                "No data retention",
                true,
            ),
            (
                "bailian-cn",
                "Alibaba Bailian (China)",
                "https://dashscope.aliyuncs.com/compatible-mode/v1",
                "qwen-flash",
                "Mainland China",
                true,
            ),
            (
                "tencent-tokenhub",
                "Tencent TokenHub",
                "https://api.lkeap.cloud.tencent.com/v1",
                "deepseek-flash",
                "No data retention",
                true,
            ),
            (
                "volcano-ark",
                "Volcano Engine Ark",
                "https://ark.cn-beijing.volces.com/api/v3",
                "deepseek-flash",
                "Mainland China",
                true,
            ),
            (
                "fireworks",
                "Fireworks AI",
                "https://api.fireworks.ai/inference/v1",
                "accounts/fireworks/models/deepseek-v3",
                "No data retention",
                true,
            ),
        ];

        for (id, label, url, model, hint_substr, requires_key) in expected {
            let preset = find_llm_provider_preset(id).unwrap_or_else(|| panic!("missing preset {id}"));
            assert_eq!(preset.id, id);
            assert_eq!(preset.label, label);
            assert_eq!(preset.default_base_url, url);
            assert_eq!(preset.default_model, model);
            assert!(
                preset.hint.contains(hint_substr),
                "preset {id} hint '{}' should mention '{hint_substr}'",
                preset.hint
            );
            assert_eq!(preset.requires_api_key, requires_key);
            assert_eq!(provider_display_label(id), label);

            // Missing API key must be rejected for cloud ZDR presets.
            assert!(
                AgentLlmConfig {
                    provider: id.to_owned(),
                    base_url: url.to_owned(),
                    model: model.to_owned(),
                    reasoning_effort: None,
                    api_key: String::new(),
                    oauth: None,
                }
                .normalized_and_validated()
                .is_err(),
                "preset {id} must require an API key"
            );
        }

        // Legacy `qwen` and regional/underscore aliases map cleanly to canonical IDs.
        assert_eq!(canonical_llm_provider_id("qwen"), "bailian-intl");
        assert_eq!(canonical_llm_provider_id("QWEN"), "bailian-intl");
        assert_eq!(canonical_llm_provider_id("dashscope"), "bailian-intl");
        assert_eq!(canonical_llm_provider_id("bailian_intl"), "bailian-intl");
        assert_eq!(canonical_llm_provider_id("bailian_cn"), "bailian-cn");
        assert_eq!(canonical_llm_provider_id("tencent_tokenhub"), "tencent-tokenhub");
        assert_eq!(canonical_llm_provider_id("volcano_ark"), "volcano-ark");
        assert_eq!(canonical_llm_provider_id("fireworks-ai"), "fireworks");

        let qwen_preset = find_llm_provider_preset("qwen").expect("legacy qwen alias must resolve");
        assert_eq!(qwen_preset.id, "bailian-intl");
        assert_eq!(
            qwen_preset.default_base_url,
            "https://dashscope-intl.aliyuncs.com/compatible-mode/v1"
        );
        assert_eq!(qwen_preset.default_model, "qwen-flash");
        assert_eq!(provider_display_label("qwen"), "Alibaba Bailian (Global)");

        let legacy_qwen_cfg = AgentLlmConfig {
            provider: "qwen".to_owned(),
            base_url: "https://dashscope-intl.aliyuncs.com/compatible-mode/v1".to_owned(),
            model: "qwen-flash".to_owned(),
            reasoning_effort: None,
            api_key: "sk-legacy-qwen-key".to_owned(),
            oauth: None,
        }
        .normalized_and_validated()
        .expect("legacy qwen config validates cleanly");
        assert_eq!(legacy_qwen_cfg.provider, "bailian-intl");
        assert_eq!(
            legacy_qwen_cfg.relay_metadata().provider_label.as_deref(),
            Some("Alibaba Bailian (Global)")
        );

        // Existing DeepSeek, OpenRouter, Zhipu GLM, OpenAI, Codex, and Ollama presets remain intact.
        for existing_id in [
            "deepseek",
            "openrouter",
            "glm",
            "openai",
            "openai-codex",
            "ollama",
            "lmstudio",
            "vllm",
            "custom",
        ] {
            assert!(
                find_llm_provider_preset(existing_id).is_some(),
                "existing preset '{existing_id}' must be preserved"
            );
        }
    }

    #[test]
    fn default_locks_cache_dir_resolves_cross_platform_paths() {
        let unix_xdg = default_locks_cache_dir_from_env(
            false,
            Some(OsString::from("/var/cache/custom")),
            None,
            Some(OsString::from("/home/u")),
            None,
        )
        .unwrap();
        assert_eq!(unix_xdg, PathBuf::from("/var/cache/custom/kb-rag-agent/locks"));

        let unix_home =
            default_locks_cache_dir_from_env(false, None, None, Some(OsString::from("/home/u")), None).unwrap();
        assert_eq!(unix_home, PathBuf::from("/home/u/.cache/kb-rag-agent/locks"));

        let win_local = default_locks_cache_dir_from_env(
            true,
            None,
            Some(OsString::from(r"C:\Users\u\AppData\Local")),
            None,
            Some(OsString::from(r"C:\Users\u")),
        )
        .unwrap();
        assert_eq!(
            win_local,
            PathBuf::from(r"C:\Users\u\AppData\Local")
                .join("kb-rag-agent")
                .join("cache")
                .join("locks")
        );
    }
}
