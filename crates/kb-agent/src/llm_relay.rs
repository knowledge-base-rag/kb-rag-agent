use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use jiff::Timestamp;
use kb_sync::llm_cache::{
    DEFAULT_RUNAWAY_MAX_TOKENS, REASONING_MODEL_MIN_MAX_TOKENS, apply_prompt_cache_hints, apply_runaway_max_tokens,
    is_openai_fixed_temperature_model, is_reasoning_model, parse_openai_usage, should_emit_reasoning_content,
};
use kb_sync::tunnel::{
    AgentLlmRelayMetadata, TunnelErrorPayload, TunnelLlmCompleteRequest, TunnelLlmCompleteResult, TunnelLlmTiming,
    TunnelLlmToolCall, TunnelLlmUsage, TunnelPayload,
};
use reqwest::{Client, Url, redirect::Policy};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Map, Value, json};
use tokio::sync::Mutex;
use tracing::warn;

use crate::client::AGENT_VERSION;
use crate::codex_oauth::{
    CODEX_OAUTH_ORIGINATOR, CODEX_OAUTH_REFRESH_LEEWAY_SECS, CODEX_RESIDENCY_HEADER, DEFAULT_CODEX_TOKEN_URL,
    extract_chatgpt_residency, refresh_oauth_tokens, resolved_client_id,
};
use crate::config::{
    AgentLlmConfig, AgentLlmOAuthConfig, OPENAI_CODEX_DEFAULT_REASONING_EFFORT, OPENAI_CODEX_PROVIDER_ID,
    persist_llm_settings, persist_refreshed_oauth, provider_display_label, validate_agent_llm_model,
    validate_codex_reasoning_effort,
};

const MAX_RETRIES: usize = 3;
const DEFAULT_RETRY_BASE_BACKOFF: Duration = Duration::from_millis(350);
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(90);
const MAX_UPSTREAM_ERROR_LEN: usize = 500;
const FALLBACK_CODEX_INSTRUCTIONS: &str = "You are a helpful assistant.";
/// Hard ceiling on upstream LLM response bodies (2 MiB) to bound agent RAM.
pub const MAX_RELAY_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone)]
enum RelayAuth {
    ApiKey(SecretString),
    CodexOAuth(Arc<Mutex<AgentLlmOAuthConfig>>),
}

#[derive(Debug, Clone)]
struct RelayRuntimeSettings {
    model: String,
    reasoning_effort: Option<String>,
}

/// Typed failure for [`AgentLlmRelay::update_settings`] separating safe validation errors from
/// local disk persistence errors (so OS filesystem paths are never leaked over the tunnel).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateLlmSettingsError {
    Validation(String),
    PersistFailed,
}

impl std::fmt::Display for UpdateLlmSettingsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Validation(msg) => f.write_str(msg),
            Self::PersistFailed => f.write_str(
                "Failed to persist updated model settings to local agent config.json. Check file permissions and try again.",
            ),
        }
    }
}

impl std::error::Error for UpdateLlmSettingsError {}

/// Callback invoked after every successful ChatGPT (Codex) OAuth token refresh
/// (both proactive expiry refresh and reactive HTTP 401 refresh).
///
/// Embedders that store secrets in an OS credential store (e.g. macOS Keychain or Windows
/// Credential Manager) rather than plaintext `config.json` can leave `config_path` unset and
/// register this hook via [`AgentLlmRelay::with_on_oauth_refreshed`] so rotated single-use
/// `refresh_token`s are persisted durably across restarts.
pub type OAuthRefreshCallback = Arc<dyn Fn(&AgentLlmOAuthConfig) -> Result<()> + Send + Sync>;

/// Local zero-knowledge LLM executor running strictly on `kb-rag-agent` (user's PC / NAS).
///
/// Supports:
/// - Standard OpenAI-compatible `/chat/completions` (cloud BYOK API keys and local Ollama/LM Studio/vLLM)
/// - Optional ChatGPT / Codex OAuth 2.0 (browser PKCE or Device Code) over the Codex Responses API
///   (`POST <base_url>/responses` with SSE and honest `originator: kb-rag-agent` identification)
///
/// All credentials (API keys and OAuth tokens) stay strictly on the user's machine and never touch
/// the KB-RAG server.
#[derive(Clone)]
pub struct AgentLlmRelay {
    http: Client,
    provider_id: String,
    provider_label: String,
    base_url: String,
    settings: Arc<RwLock<RelayRuntimeSettings>>,
    settings_update_lock: Arc<std::sync::Mutex<()>>,
    auth: RelayAuth,
    config_path: Option<PathBuf>,
    on_oauth_refreshed: Option<OAuthRefreshCallback>,
    oauth_token_url: String,
    oauth_client_id: String,
    request_timeout: Duration,
    retry_base_backoff: Duration,
    max_response_bytes: usize,
}

impl std::fmt::Debug for AgentLlmRelay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let current = self.settings_snapshot();
        let mut s = f.debug_struct("AgentLlmRelay");
        s.field("provider_label", &self.provider_label)
            .field("default_model", &current.model)
            .field("reasoning_effort", &current.reasoning_effort);
        match &self.auth {
            RelayAuth::ApiKey(key) => {
                s.field("auth_mode", &"api_key")
                    .field("has_api_key", &(!key.expose_secret().is_empty()));
            }
            RelayAuth::CodexOAuth(_) => {
                s.field("auth_mode", &"openai_codex_oauth")
                    .field("has_oauth", &true)
                    .field("has_oauth_refresh_callback", &self.on_oauth_refreshed.is_some());
            }
        }
        s.finish()
    }
}

impl AgentLlmRelay {
    pub fn new(config: &AgentLlmConfig) -> Result<Self> {
        crate::ensure_rustls_crypto_provider();
        let valid = config.normalized_and_validated()?;
        let http = Client::builder()
            .redirect(Policy::none())
            .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .tcp_keepalive(Duration::from_secs(60))
            .tcp_nodelay(true)
            .user_agent(format!("kb-rag-agent/{AGENT_VERSION}"))
            .build()
            .context("failed to build local LLM relay HTTP client")?;

        let auth = if valid.provider == OPENAI_CODEX_PROVIDER_ID {
            let oauth = valid
                .oauth
                .context("ChatGPT (Codex) OAuth credentials missing after validation")?;
            RelayAuth::CodexOAuth(Arc::new(Mutex::new(oauth)))
        } else {
            RelayAuth::ApiKey(SecretString::from(valid.api_key))
        };

        Ok(Self {
            http,
            provider_id: valid.provider.clone(),
            provider_label: provider_display_label(&valid.provider),
            base_url: valid.base_url,
            settings: Arc::new(RwLock::new(RelayRuntimeSettings {
                model: valid.model,
                reasoning_effort: valid.reasoning_effort,
            })),
            settings_update_lock: Arc::new(std::sync::Mutex::new(())),
            auth,
            config_path: None,
            on_oauth_refreshed: None,
            oauth_token_url: DEFAULT_CODEX_TOKEN_URL.to_owned(),
            oauth_client_id: resolved_client_id(),
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            retry_base_backoff: DEFAULT_RETRY_BASE_BACKOFF,
            max_response_bytes: MAX_RELAY_RESPONSE_BYTES,
        })
    }

    fn settings_snapshot(&self) -> RelayRuntimeSettings {
        self.settings
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    #[must_use]
    pub fn is_codex_oauth(&self) -> bool {
        matches!(self.auth, RelayAuth::CodexOAuth(_))
    }

    /// Attach the local `config.json` path so rotated Codex OAuth tokens are persisted atomically.
    #[must_use]
    pub fn with_config_path(mut self, path: PathBuf) -> Self {
        self.config_path = Some(path);
        self
    }

    /// Register a callback invoked on every successful ChatGPT (Codex) OAuth token refresh.
    ///
    /// Runs inside the detached refresh task (surviving caller RPC cancellation) while holding
    /// the single-flight OAuth mutex so concurrent refreshes persist strictly in rotation order.
    /// Errors returned by the callback are logged with OAuth secrets redacted without failing the
    /// active LLM completion.
    #[must_use]
    pub fn with_on_oauth_refreshed(mut self, callback: OAuthRefreshCallback) -> Self {
        self.on_oauth_refreshed = Some(callback);
        self
    }

    /// Override the OAuth token refresh endpoint and client ID (useful for deterministic tests).
    #[must_use]
    pub fn with_oauth_token_endpoint(mut self, token_url: impl Into<String>, client_id: impl Into<String>) -> Self {
        self.oauth_token_url = token_url.into();
        self.oauth_client_id = client_id.into();
        self
    }

    /// Override per-request timeout (useful for deterministic tests).
    #[must_use]
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Override exponential retry base backoff (useful for deterministic tests).
    #[must_use]
    pub fn with_retry_base_backoff(mut self, backoff: Duration) -> Self {
        self.retry_base_backoff = backoff;
        self
    }

    /// Override max response body size in bytes (defaults to 2 MiB).
    #[must_use]
    pub fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes;
        self
    }

    /// Non-secret metadata safe to advertise in tunnel handshakes and heartbeats.
    #[must_use]
    pub fn metadata(&self) -> AgentLlmRelayMetadata {
        let current = self.settings_snapshot();
        AgentLlmRelayMetadata {
            available: true,
            provider_label: Some(self.provider_label.clone()),
            model: Some(current.model),
            reasoning_effort: current.reasoning_effort,
        }
    }

    /// Returns `true` when `cfg` (after normalization and validation) matches this live relay's
    /// active provider, base URL, model, reasoning effort, and credentials.
    ///
    /// Used by `kb-rag-agent run` to hot-reload external `configure-llm` / `login-openai` edits
    /// while skipping no-op reloads from self-written `UpdateLlmSettings` or OAuth-refresh saves.
    #[must_use]
    pub fn matches_effective_config(&self, cfg: &AgentLlmConfig) -> bool {
        let Ok(valid) = cfg.normalized_and_validated() else {
            return false;
        };
        if self.provider_id != valid.provider || self.base_url != valid.base_url {
            return false;
        }
        let current = self.settings_snapshot();
        if current.model != valid.model || current.reasoning_effort != valid.reasoning_effort {
            return false;
        }
        match (&self.auth, &valid.oauth) {
            (RelayAuth::ApiKey(key), None) => key.expose_secret() == valid.api_key,
            (RelayAuth::CodexOAuth(oauth_mutex), Some(expected_oauth)) => match oauth_mutex.try_lock() {
                Ok(guard) => *guard == *expected_oauth,
                // An OAuth refresh is actively updating memory & disk; defer reload check until next tick.
                Err(_) => true,
            },
            _ => false,
        }
    }

    /// Live-update non-secret `model` (and Codex `reasoning_effort`) in memory with zero restart
    /// and atomically persist to `config.json` when attached, preserving all API keys & OAuth tokens.
    ///
    /// Serializes disk persistence and in-memory update under one lock so concurrent RPCs can never
    /// leave memory and `config.json` diverged, and keeps local filesystem paths out of returned errors.
    pub fn update_settings(
        &self,
        model: &str,
        reasoning_effort: Option<&str>,
    ) -> std::result::Result<AgentLlmRelayMetadata, UpdateLlmSettingsError> {
        let valid_model =
            validate_agent_llm_model(model).map_err(|e| UpdateLlmSettingsError::Validation(e.to_string()))?;
        let validated_effort = match reasoning_effort.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Some(
                validate_codex_reasoning_effort(raw).map_err(|e| UpdateLlmSettingsError::Validation(e.to_string()))?,
            ),
            None => None,
        };

        let _update_guard = self
            .settings_update_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let next_effort = if self.is_codex_oauth() {
            validated_effort
                .or_else(|| self.settings_snapshot().reasoning_effort)
                .or_else(|| Some(OPENAI_CODEX_DEFAULT_REASONING_EFFORT.to_owned()))
        } else {
            None
        };

        if let Some(ref cfg_path) = self.config_path
            && let Err(err) = persist_llm_settings(cfg_path, &self.provider_id, &valid_model, next_effort.as_deref())
        {
            warn!(
                config = %cfg_path.display(),
                error = %err,
                "failed to persist live LLM settings update to config.json"
            );
            return Err(UpdateLlmSettingsError::PersistFailed);
        }

        {
            let mut guard = self.settings.write().unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.model = valid_model;
            guard.reasoning_effort = next_effort;
        }

        Ok(self.metadata())
    }

    /// Builds the outbound `/chat/completions` JSON body with strict host/model-gated prompt-cache
    /// hints, reasoning-model completion token headroom, OpenAI fixed-temperature gating, and
    /// outbound `reasoning_content` sanitization.
    #[must_use]
    pub fn build_request_body(&self, request: &TunnelLlmCompleteRequest, model: &str) -> Value {
        if matches!(self.auth, RelayAuth::CodexOAuth(_)) {
            let effort = self.settings_snapshot().reasoning_effort;
            return build_codex_responses_body(request, model, effort.as_deref());
        }

        let outbound_messages = sanitize_outbound_messages(&request.messages, &self.base_url, model);
        let mut body = json!({
            "model": model,
            "messages": outbound_messages,
        });
        if let Some(temp) = request.temperature
            && !is_openai_fixed_temperature_model(&self.base_url, model)
        {
            body["temperature"] = json!(temp);
        }
        if !request.tools.is_empty() {
            body["tools"] = json!(request.tools);
        }
        if let Some(tool_choice) = &request.tool_choice {
            body["tool_choice"] = tool_choice.clone();
        }

        let base_max_tokens = request.max_tokens.unwrap_or(DEFAULT_RUNAWAY_MAX_TOKENS);
        let effective_max_tokens = if is_reasoning_model(model) {
            base_max_tokens.max(REASONING_MODEL_MIN_MAX_TOKENS)
        } else {
            base_max_tokens
        };
        apply_runaway_max_tokens(&self.base_url, model, &mut body, effective_max_tokens);
        apply_prompt_cache_hints(&self.base_url, model, &mut body, request.prompt_cache_key.as_deref());

        body
    }

    /// Execute one local LLM completion RPC and return a [`TunnelPayload`].
    ///
    /// All error messages are strictly redacted so local API keys, OAuth tokens, account IDs, and
    /// custom URL paths never leak back to the KB-RAG server or browser.
    pub async fn complete(&self, request: TunnelLlmCompleteRequest) -> TunnelPayload {
        let current = self.settings_snapshot();
        let model = request
            .model
            .as_deref()
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .unwrap_or(&current.model)
            .to_owned();

        match &self.auth {
            RelayAuth::ApiKey(api_key) => {
                self.complete_chat_completions(&request, &model, api_key.expose_secret())
                    .await
            }
            RelayAuth::CodexOAuth(oauth_mutex) => {
                self.complete_codex_responses(&request, &model, current.reasoning_effort.as_deref(), oauth_mutex)
                    .await
            }
        }
    }

    async fn complete_chat_completions(
        &self,
        request: &TunnelLlmCompleteRequest,
        model: &str,
        api_key: &str,
    ) -> TunnelPayload {
        let body = self.build_request_body(request, model);
        let url = format!("{}/chat/completions", self.base_url);
        let mut last_err: Option<TunnelErrorPayload> = None;

        for attempt in 0..MAX_RETRIES {
            let send_start = Instant::now();
            let mut req_builder = self.http.post(&url).timeout(self.request_timeout).json(&body);
            if !api_key.is_empty() {
                req_builder = req_builder.bearer_auth(api_key);
            }

            match req_builder.send().await {
                Ok(resp) => {
                    let ttfb_ms = send_start.elapsed().as_millis() as u64;
                    let status = resp.status();
                    let body_start = Instant::now();
                    match read_bounded_response_text(resp, self.max_response_bytes).await {
                        Ok(text) if status.as_u16() == 429 => {
                            let safe = sanitize_relay_error(&text, api_key, Some(&self.base_url));
                            last_err = Some(TunnelErrorPayload::new("llm_rate_limited", safe));
                        }
                        Ok(text) if status.is_server_error() => {
                            let safe = sanitize_relay_error(&text, api_key, Some(&self.base_url));
                            last_err = Some(TunnelErrorPayload::new(
                                "llm_transport",
                                format!("HTTP {status}: {safe}"),
                            ));
                        }
                        Ok(text) if !status.is_success() => {
                            let safe = sanitize_relay_error(&text, api_key, Some(&self.base_url));
                            return TunnelPayload::Error(TunnelErrorPayload::new(
                                "llm_transport",
                                format!("HTTP {status}: {safe}"),
                            ));
                        }
                        Ok(text) => match parse_openai_response(&text) {
                            Ok(mut parsed) => {
                                let body_ms = body_start.elapsed().as_millis() as u64;
                                parsed.timing = Some(TunnelLlmTiming {
                                    ttfb_ms,
                                    body_ms,
                                    retry_count: attempt as u32,
                                    http_status: Some(status.as_u16()),
                                });
                                parsed.model = Some(model.to_owned());
                                return TunnelPayload::LlmComplete(parsed);
                            }
                            Err(parse_err) => {
                                let safe = sanitize_relay_error(&parse_err, api_key, Some(&self.base_url));
                                return TunnelPayload::Error(TunnelErrorPayload::new("llm_invalid_response", safe));
                            }
                        },
                        Err(BoundedReadError::TooLarge { limit }) => {
                            return TunnelPayload::Error(TunnelErrorPayload::new(
                                "llm_invalid_response",
                                format!("Upstream LLM response exceeded maximum size of {limit} bytes"),
                            ));
                        }
                        Err(BoundedReadError::Transport(err)) => {
                            let safe =
                                sanitize_relay_error(&err.without_url().to_string(), api_key, Some(&self.base_url));
                            last_err = Some(TunnelErrorPayload::new("llm_transport", safe));
                        }
                    }
                }
                Err(err) => {
                    let safe = sanitize_relay_error(&err.without_url().to_string(), api_key, Some(&self.base_url));
                    last_err = Some(TunnelErrorPayload::new("llm_transport", safe));
                }
            }

            if attempt + 1 < MAX_RETRIES {
                let backoff = self.retry_base_backoff.saturating_mul(1u32 << attempt);
                if !backoff.is_zero() {
                    tokio::time::sleep(backoff).await;
                }
            }
        }

        TunnelPayload::Error(
            last_err.unwrap_or_else(|| TunnelErrorPayload::new("llm_transport", "Agent LLM relay request failed")),
        )
    }

    async fn get_valid_codex_credentials(
        &self,
        oauth_mutex: &Arc<Mutex<AgentLlmOAuthConfig>>,
    ) -> Result<AgentLlmOAuthConfig, String> {
        // Fast path: check under lock without spawning when token is comfortably fresh.
        {
            let guard = oauth_mutex.lock().await;
            let now = Timestamp::now().as_second();
            if now.saturating_add(CODEX_OAUTH_REFRESH_LEEWAY_SECS) < guard.expires_at_unix {
                return Ok(guard.clone());
            }
        }

        // Run the refresh + state update + atomic config.json write in a detached task so
        // cancelling the caller's RPC future (e.g. CancelRpc / Stop) can NEVER drop a rotated
        // single-use refresh_token mid-flight.
        let mutex = Arc::clone(oauth_mutex);
        let http = self.http.clone();
        let token_url = self.oauth_token_url.clone();
        let client_id = self.oauth_client_id.clone();
        let config_path = self.config_path.clone();
        let on_oauth_refreshed = self.on_oauth_refreshed.clone();

        tokio::spawn(async move {
            let mut guard = mutex.lock().await;
            let now = Timestamp::now().as_second();
            if now.saturating_add(CODEX_OAUTH_REFRESH_LEEWAY_SECS) < guard.expires_at_unix {
                return Ok(guard.clone());
            }
            let refreshed = refresh_oauth_tokens(&http, &token_url, &client_id, &guard)
                .await
                .map_err(|e| e.to_string())?;
            *guard = refreshed.clone();
            persist_refreshed_oauth_best_effort(config_path, on_oauth_refreshed, refreshed.clone()).await;
            Ok(refreshed)
        })
        .await
        .map_err(|e| format!("OAuth refresh task failed: {e}"))?
    }

    async fn refresh_codex_credentials_after_401(
        &self,
        oauth_mutex: &Arc<Mutex<AgentLlmOAuthConfig>>,
        failed_access_token: &str,
    ) -> Result<AgentLlmOAuthConfig, String> {
        // Detached task guarantees single-use rotated refresh tokens are always stored in memory
        // and on disk even if the waiting RPC is cancelled before the refresh finishes.
        let mutex = Arc::clone(oauth_mutex);
        let failed = failed_access_token.to_owned();
        let http = self.http.clone();
        let token_url = self.oauth_token_url.clone();
        let client_id = self.oauth_client_id.clone();
        let config_path = self.config_path.clone();
        let on_oauth_refreshed = self.on_oauth_refreshed.clone();

        tokio::spawn(async move {
            let mut guard = mutex.lock().await;
            // Another concurrent RPC already refreshed and rotated the tokens while we waited on the mutex.
            if guard.access_token != failed {
                return Ok(guard.clone());
            }

            let refreshed = refresh_oauth_tokens(&http, &token_url, &client_id, &guard)
                .await
                .map_err(|e| e.to_string())?;
            *guard = refreshed.clone();
            persist_refreshed_oauth_best_effort(config_path, on_oauth_refreshed, refreshed.clone()).await;
            Ok(refreshed)
        })
        .await
        .map_err(|e| format!("OAuth refresh task failed: {e}"))?
    }

    async fn complete_codex_responses(
        &self,
        request: &TunnelLlmCompleteRequest,
        model: &str,
        reasoning_effort: Option<&str>,
        oauth_mutex: &Arc<Mutex<AgentLlmOAuthConfig>>,
    ) -> TunnelPayload {
        let body = build_codex_responses_body(request, model, reasoning_effort);
        let url = format!("{}/responses", self.base_url);
        let mut creds = match self.get_valid_codex_credentials(oauth_mutex).await {
            Ok(c) => c,
            Err(err_msg) => {
                return TunnelPayload::Error(TunnelErrorPayload::new("llm_transport", err_msg));
            }
        };

        let mut refreshed_on_401 = false;
        let mut retry_count: u32 = 0;
        let mut last_err: Option<TunnelErrorPayload> = None;

        for attempt in 0..MAX_RETRIES {
            let mut inner_retried_401 = false;
            loop {
                let secrets = [
                    creds.access_token.as_str(),
                    creds.refresh_token.as_str(),
                    creds.account_id.as_str(),
                ];
                let send_start = Instant::now();
                let mut req_builder = self
                    .http
                    .post(&url)
                    .timeout(self.request_timeout)
                    .bearer_auth(&creds.access_token)
                    .header("ChatGPT-Account-ID", &creds.account_id)
                    .header("Accept", "text/event-stream")
                    .header("originator", CODEX_OAUTH_ORIGINATOR);
                if let Some(residency) = extract_chatgpt_residency(&creds.access_token) {
                    req_builder = req_builder.header(CODEX_RESIDENCY_HEADER, residency);
                }
                let req_builder = req_builder.json(&body);

                match req_builder.send().await {
                    Ok(resp) => {
                        let ttfb_ms = send_start.elapsed().as_millis() as u64;
                        let status = resp.status();
                        let body_start = Instant::now();
                        match read_bounded_response_text(resp, self.max_response_bytes).await {
                            Ok(text) if status.as_u16() == 401 => {
                                if !refreshed_on_401 && !inner_retried_401 {
                                    refreshed_on_401 = true;
                                    inner_retried_401 = true;
                                    match self
                                        .refresh_codex_credentials_after_401(oauth_mutex, &creds.access_token)
                                        .await
                                    {
                                        Ok(new_creds) => {
                                            creds = new_creds;
                                            retry_count = retry_count.saturating_add(1);
                                            continue;
                                        }
                                        Err(refresh_err) => {
                                            return TunnelPayload::Error(TunnelErrorPayload::new(
                                                "llm_transport",
                                                refresh_err,
                                            ));
                                        }
                                    }
                                }
                                let safe = sanitize_relay_error_with_secrets(&text, &secrets, Some(&self.base_url));
                                return TunnelPayload::Error(TunnelErrorPayload::new(
                                    "llm_transport",
                                    format!(
                                        "ChatGPT (Codex) OAuth session expired or unauthorized (HTTP 401). \
                                         Run `kb-rag-agent login-openai` on your PC/NAS to sign in again. ({safe})"
                                    ),
                                ));
                            }
                            Ok(text) if status.as_u16() == 403 => {
                                let safe = sanitize_relay_error_with_secrets(&text, &secrets, Some(&self.base_url));
                                return TunnelPayload::Error(TunnelErrorPayload::new(
                                    "llm_transport",
                                    format!(
                                        "ChatGPT (Codex) access forbidden (HTTP 403). Verify your ChatGPT subscription \
                                         and model access, or re-run `kb-rag-agent login-openai`. ({safe})"
                                    ),
                                ));
                            }
                            Ok(text) if status.as_u16() == 429 => {
                                let safe = sanitize_relay_error_with_secrets(&text, &secrets, Some(&self.base_url));
                                last_err = Some(TunnelErrorPayload::new(
                                    "llm_rate_limited",
                                    format!(
                                        "ChatGPT (Codex) rate limit reached (HTTP 429). Wait a moment or check your \
                                         ChatGPT usage quota. ({safe})"
                                    ),
                                ));
                            }
                            Ok(text) if status.is_server_error() => {
                                let safe = sanitize_relay_error_with_secrets(&text, &secrets, Some(&self.base_url));
                                last_err = Some(TunnelErrorPayload::new(
                                    "llm_transport",
                                    format!("ChatGPT (Codex) upstream error (HTTP {status}): {safe}"),
                                ));
                            }
                            Ok(text) if !status.is_success() => {
                                let safe = sanitize_relay_error_with_secrets(&text, &secrets, Some(&self.base_url));
                                return TunnelPayload::Error(TunnelErrorPayload::new(
                                    "llm_transport",
                                    format!("HTTP {status}: {safe}"),
                                ));
                            }
                            Ok(text) => match parse_codex_sse_response(&text) {
                                Ok(mut parsed) => {
                                    let body_ms = body_start.elapsed().as_millis() as u64;
                                    parsed.timing = Some(TunnelLlmTiming {
                                        ttfb_ms,
                                        body_ms,
                                        retry_count,
                                        http_status: Some(status.as_u16()),
                                    });
                                    if parsed.model.as_deref().is_none_or(|m| m.trim().is_empty()) {
                                        parsed.model = Some(model.to_owned());
                                    }
                                    return TunnelPayload::LlmComplete(parsed);
                                }
                                Err(CodexSseError::RateLimited(msg)) => {
                                    let safe = sanitize_relay_error_with_secrets(&msg, &secrets, Some(&self.base_url));
                                    last_err = Some(TunnelErrorPayload::new("llm_rate_limited", safe));
                                }
                                Err(CodexSseError::Truncated(msg)) => {
                                    let safe = sanitize_relay_error_with_secrets(&msg, &secrets, Some(&self.base_url));
                                    last_err = Some(TunnelErrorPayload::new("llm_transport", safe));
                                }
                                Err(CodexSseError::Upstream(msg)) => {
                                    let safe = sanitize_relay_error_with_secrets(&msg, &secrets, Some(&self.base_url));
                                    return TunnelPayload::Error(TunnelErrorPayload::new("llm_transport", safe));
                                }
                                Err(CodexSseError::Invalid(msg)) => {
                                    let safe = sanitize_relay_error_with_secrets(&msg, &secrets, Some(&self.base_url));
                                    return TunnelPayload::Error(TunnelErrorPayload::new("llm_invalid_response", safe));
                                }
                            },
                            Err(BoundedReadError::TooLarge { limit }) => {
                                return TunnelPayload::Error(TunnelErrorPayload::new(
                                    "llm_invalid_response",
                                    format!("Upstream Codex SSE response exceeded maximum size of {limit} bytes"),
                                ));
                            }
                            Err(BoundedReadError::Transport(err)) => {
                                let safe = sanitize_relay_error_with_secrets(
                                    &err.without_url().to_string(),
                                    &secrets,
                                    Some(&self.base_url),
                                );
                                last_err = Some(TunnelErrorPayload::new("llm_transport", safe));
                            }
                        }
                    }
                    Err(err) => {
                        let safe = sanitize_relay_error_with_secrets(
                            &err.without_url().to_string(),
                            &secrets,
                            Some(&self.base_url),
                        );
                        last_err = Some(TunnelErrorPayload::new("llm_transport", safe));
                    }
                }
                break;
            }

            if attempt + 1 < MAX_RETRIES {
                retry_count = retry_count.saturating_add(1);
                let backoff = self.retry_base_backoff.saturating_mul(1u32 << attempt);
                if !backoff.is_zero() {
                    tokio::time::sleep(backoff).await;
                }
            }
        }

        TunnelPayload::Error(last_err.unwrap_or_else(|| {
            TunnelErrorPayload::new("llm_transport", "Agent Codex Responses API relay request failed")
        }))
    }
}

async fn persist_refreshed_oauth_best_effort(
    config_path: Option<PathBuf>,
    on_oauth_refreshed: Option<OAuthRefreshCallback>,
    refreshed: AgentLlmOAuthConfig,
) {
    if config_path.is_none() && on_oauth_refreshed.is_none() {
        return;
    }
    let secrets_for_join = [
        refreshed.access_token.clone(),
        refreshed.refresh_token.clone(),
        refreshed.account_id.clone(),
    ];
    let handle = tokio::task::spawn_blocking(move || {
        persist_oauth_to_path_best_effort(config_path.as_deref(), &refreshed);
        if let Some(callback) = on_oauth_refreshed
            && let Err(err) = callback(&refreshed)
        {
            let secrets = [
                refreshed.access_token.as_str(),
                refreshed.refresh_token.as_str(),
                refreshed.account_id.as_str(),
            ];
            let safe = sanitize_relay_error_with_secrets(&err.to_string(), &secrets, None);
            warn!(
                error = %safe,
                "failed to persist refreshed ChatGPT (Codex) OAuth tokens via on_oauth_refreshed callback"
            );
        }
    });
    if let Err(err) = handle.await {
        let secrets = [
            secrets_for_join[0].as_str(),
            secrets_for_join[1].as_str(),
            secrets_for_join[2].as_str(),
        ];
        let safe = sanitize_relay_error_with_secrets(&err.to_string(), &secrets, None);
        warn!(
            error = %safe,
            "ChatGPT (Codex) OAuth refresh persistence task failed"
        );
    }
}

fn persist_oauth_to_path_best_effort(config_path: Option<&std::path::Path>, refreshed: &AgentLlmOAuthConfig) {
    if let Some(cfg_path) = config_path
        && let Err(err) = persist_refreshed_oauth(cfg_path, refreshed)
    {
        warn!(
            config = %cfg_path.display(),
            error = %err,
            "failed to persist refreshed ChatGPT (Codex) OAuth tokens to config.json"
        );
    }
}

/// Translate an OpenAI Chat Completions-shaped [`TunnelLlmCompleteRequest`] into a ChatGPT Codex
/// Responses API JSON payload (`POST https://chatgpt.com/backend-api/codex/responses`).
///
/// Guarantees:
/// - Joins `system` / `developer` messages into top-level `instructions`.
/// - Maps `user`, `assistant` (text + `tool_calls`), and `tool` messages into Responses `input`
///   items (`message`, `function_call`, `function_call_output`).
/// - Flattens nested `tools[*].function` definitions and `tool_choice.function`.
/// - Always sets `"store": false`, `"stream": true`, and `"reasoning": { "effort": "<effort>" }`
///   (defaulting to `"medium"`) while omitting unsupported `temperature` / `max_tokens` / `max_output_tokens`.
/// - Forwards `prompt_cache_key` when present.
#[must_use]
pub fn build_codex_responses_body(
    request: &TunnelLlmCompleteRequest,
    model: &str,
    reasoning_effort: Option<&str>,
) -> Value {
    let mut system_parts: Vec<String> = Vec::new();
    let mut input: Vec<Value> = Vec::new();

    for msg in &request.messages {
        let role = msg.get("role").and_then(Value::as_str).unwrap_or("");
        match role {
            "system" | "developer" => {
                let text = extract_message_text(msg.get("content"));
                if !text.trim().is_empty() {
                    system_parts.push(text);
                }
            }
            "user" => {
                let content_items = translate_user_content_parts(msg.get("content"));
                input.push(json!({
                    "type": "message",
                    "role": "user",
                    "content": content_items,
                }));
            }
            "assistant" => {
                let text = extract_message_text(msg.get("content"));
                if !text.is_empty() {
                    input.push(json!({
                        "type": "message",
                        "role": "assistant",
                        "status": "completed",
                        "content": [{
                            "type": "output_text",
                            "text": text,
                        }],
                    }));
                }

                if let Some(tool_calls) = msg.get("tool_calls").and_then(Value::as_array) {
                    for (idx, tc) in tool_calls.iter().enumerate() {
                        let call_id = tc
                            .get("id")
                            .or_else(|| tc.get("call_id"))
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .map(ToString::to_string)
                            .unwrap_or_else(|| format!("call_{idx}"));
                        let name = tc
                            .get("function")
                            .and_then(|f| f.get("name"))
                            .or_else(|| tc.get("name"))
                            .and_then(Value::as_str)
                            .unwrap_or_default();
                        let arguments = match tc
                            .get("function")
                            .and_then(|f| f.get("arguments"))
                            .or_else(|| tc.get("arguments"))
                        {
                            Some(Value::String(s)) => s.clone(),
                            Some(Value::Null) | None => "{}".to_owned(),
                            Some(other) => other.to_string(),
                        };
                        input.push(json!({
                            "type": "function_call",
                            "call_id": call_id,
                            "name": name,
                            "arguments": arguments,
                        }));
                    }
                }
            }
            "tool" => {
                let call_id = msg
                    .get("tool_call_id")
                    .or_else(|| msg.get("call_id"))
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let output = extract_message_text(msg.get("content"));
                input.push(json!({
                    "type": "function_call_output",
                    "call_id": call_id,
                    "output": output,
                }));
            }
            _ => {}
        }
    }

    let instructions = if system_parts.is_empty() {
        FALLBACK_CODEX_INSTRUCTIONS.to_owned()
    } else {
        system_parts.join("\n\n")
    };

    let effort = reasoning_effort
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(OPENAI_CODEX_DEFAULT_REASONING_EFFORT);

    let mut body = Map::new();
    body.insert("model".to_owned(), Value::String(model.to_owned()));
    body.insert("instructions".to_owned(), Value::String(instructions));
    body.insert("input".to_owned(), Value::Array(input));
    body.insert("store".to_owned(), Value::Bool(false));
    body.insert("stream".to_owned(), Value::Bool(true));
    body.insert("reasoning".to_owned(), json!({ "effort": effort }));

    if !request.tools.is_empty() {
        let flat_tools: Vec<Value> = request.tools.iter().map(flatten_codex_tool).collect();
        body.insert("tools".to_owned(), Value::Array(flat_tools));
    }

    if let Some(tool_choice) = &request.tool_choice {
        body.insert("tool_choice".to_owned(), translate_codex_tool_choice(tool_choice));
    }

    if let Some(key) = request
        .prompt_cache_key
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty())
    {
        body.insert("prompt_cache_key".to_owned(), Value::String(key.to_owned()));
    }

    Value::Object(body)
}

fn extract_message_text(content: Option<&Value>) -> String {
    match content {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(parts)) => parts
            .iter()
            .filter_map(|p| p.get("text").and_then(Value::as_str).or_else(|| p.as_str()))
            .collect::<Vec<_>>()
            .join("\n"),
        Some(Value::Null) | None => String::new(),
        Some(other) => other.to_string(),
    }
}

fn translate_user_content_parts(content: Option<&Value>) -> Vec<Value> {
    match content {
        Some(Value::String(s)) => vec![json!({ "type": "input_text", "text": s })],
        Some(Value::Array(parts)) => {
            let mut out = Vec::with_capacity(parts.len());
            for part in parts {
                match part.get("type").and_then(Value::as_str) {
                    Some("text" | "input_text") => {
                        let text = part.get("text").and_then(Value::as_str).unwrap_or_default();
                        out.push(json!({ "type": "input_text", "text": text }));
                    }
                    Some("image_url") => {
                        let url = part
                            .get("image_url")
                            .and_then(|v| v.get("url").and_then(Value::as_str).or_else(|| v.as_str()))
                            .unwrap_or_default();
                        if !url.is_empty() {
                            out.push(json!({ "type": "input_image", "image_url": url }));
                        }
                    }
                    Some("input_image") => out.push(part.clone()),
                    _ => {
                        let fallback = extract_message_text(Some(part));
                        if !fallback.is_empty() {
                            out.push(json!({ "type": "input_text", "text": fallback }));
                        }
                    }
                }
            }
            if out.is_empty() {
                out.push(json!({ "type": "input_text", "text": "" }));
            }
            out
        }
        other => vec![json!({ "type": "input_text", "text": extract_message_text(other) })],
    }
}

fn flatten_codex_tool(tool: &Value) -> Value {
    if tool.get("type").and_then(Value::as_str) == Some("function")
        && let Some(func) = tool.get("function").and_then(Value::as_object)
    {
        let mut flat = Map::new();
        flat.insert("type".to_owned(), Value::String("function".to_owned()));
        if let Some(name) = func.get("name") {
            flat.insert("name".to_owned(), name.clone());
        }
        if let Some(desc) = func.get("description") {
            flat.insert("description".to_owned(), desc.clone());
        }
        if let Some(params) = func.get("parameters") {
            flat.insert("parameters".to_owned(), params.clone());
        }
        if let Some(strict) = func.get("strict") {
            flat.insert("strict".to_owned(), strict.clone());
        }
        return Value::Object(flat);
    }
    tool.clone()
}

fn translate_codex_tool_choice(tool_choice: &Value) -> Value {
    if tool_choice.get("type").and_then(Value::as_str) == Some("function")
        && let Some(name) = tool_choice
            .get("function")
            .and_then(|f| f.get("name"))
            .and_then(Value::as_str)
    {
        return json!({
            "type": "function",
            "name": name,
        });
    }
    tool_choice.clone()
}

#[derive(Debug, PartialEq, Eq)]
pub enum CodexSseError {
    RateLimited(String),
    Truncated(String),
    Upstream(String),
    Invalid(String),
}

#[derive(Default)]
struct PendingToolCall {
    call_id: String,
    name: String,
    arguments_buf: String,
}

/// Parse a bounded Codex Responses API SSE stream (or single JSON fallback) into
/// [`TunnelLlmCompleteResult`], extracting assistant text, parallel `function_call` tool calls,
/// and `usage` (`input_tokens`, `output_tokens`, `input_tokens_details.cached_tokens`).
pub fn parse_codex_sse_response(raw: &str) -> Result<TunnelLlmCompleteResult, CodexSseError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CodexSseError::Invalid(
            "Codex Responses API returned an empty stream".to_owned(),
        ));
    }

    // Defensive fallback if an upstream proxy returns a single non-SSE Responses JSON object.
    if trimmed.starts_with('{') {
        let parsed: Value = serde_json::from_str(trimmed).map_err(|e| CodexSseError::Invalid(e.to_string()))?;
        if let Some(err_obj) = parsed.get("error").filter(|v| !v.is_null()) {
            return Err(classify_codex_error(err_obj));
        }
        return parse_completed_responses_object(&parsed);
    }

    let mut saw_valid_event = false;
    let mut saw_terminal_event = false;
    let mut text_deltas = String::new();
    let mut output_text_done: Vec<String> = Vec::new();
    let mut item_message_texts: Vec<String> = Vec::new();
    let mut completed_message_texts: Vec<String> = Vec::new();

    let mut tool_calls: Vec<TunnelLlmToolCall> = Vec::new();
    let mut tool_call_index_by_id: HashMap<String, usize> = HashMap::new();
    let mut pending_calls: HashMap<String, PendingToolCall> = HashMap::new();
    let mut pending_order: Vec<String> = Vec::new();

    let mut usage = TunnelLlmUsage::default();
    let mut response_model: Option<String> = None;

    let mut current_event_name: Option<String> = None;
    let mut data_lines: Vec<&str> = Vec::new();

    let mut dispatch_event = |event_name: Option<&str>, lines: &[&str]| -> Result<(), CodexSseError> {
        if lines.is_empty() {
            return Ok(());
        }
        let payload_str = lines.join("\n");
        let data = payload_str.trim();
        if data.is_empty() || data == "[DONE]" {
            return Ok(());
        }

        let val: Value = serde_json::from_str(data)
            .map_err(|e| CodexSseError::Invalid(format!("invalid JSON in Codex SSE frame: {e}")))?;
        saw_valid_event = true;

        let event_type = val.get("type").and_then(Value::as_str).or(event_name).unwrap_or("");

        match event_type {
            "response.output_text.delta" => {
                if let Some(delta) = val.get("delta").and_then(Value::as_str) {
                    text_deltas.push_str(delta);
                }
            }
            "response.output_text.done" => {
                if let Some(text) = val.get("text").and_then(Value::as_str)
                    && !text.is_empty()
                {
                    output_text_done.push(text.to_owned());
                }
            }
            "response.output_item.added" => {
                if let Some(item) = val.get("item")
                    && item.get("type").and_then(Value::as_str) == Some("function_call")
                {
                    let item_id = item
                        .get("id")
                        .or_else(|| item.get("call_id"))
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    if !item_id.is_empty() {
                        let call_id = item
                            .get("call_id")
                            .or_else(|| item.get("id"))
                            .and_then(Value::as_str)
                            .unwrap_or(&item_id)
                            .to_owned();
                        let name = item.get("name").and_then(Value::as_str).unwrap_or_default().to_owned();
                        if !pending_calls.contains_key(&item_id) {
                            pending_order.push(item_id.clone());
                        }
                        pending_calls.insert(
                            item_id,
                            PendingToolCall {
                                call_id,
                                name,
                                arguments_buf: String::new(),
                            },
                        );
                    }
                }
            }
            "response.function_call_arguments.delta" => {
                if let Some(item_id) = val.get("item_id").and_then(Value::as_str)
                    && let Some(delta) = val.get("delta").and_then(Value::as_str)
                {
                    let entry = pending_calls.entry(item_id.to_owned()).or_insert_with(|| {
                        pending_order.push(item_id.to_owned());
                        PendingToolCall {
                            call_id: item_id.to_owned(),
                            name: String::new(),
                            arguments_buf: String::new(),
                        }
                    });
                    entry.arguments_buf.push_str(delta);
                }
            }
            "response.function_call_arguments.done" => {
                if let Some(item_id) = val.get("item_id").and_then(Value::as_str)
                    && let Some(entry) = pending_calls.get_mut(item_id)
                {
                    if let Some(args) = val.get("arguments").and_then(Value::as_str) {
                        entry.arguments_buf = args.to_owned();
                    }
                    if let Some(name) = val.get("name").and_then(Value::as_str)
                        && !name.is_empty()
                    {
                        entry.name = name.to_owned();
                    }
                }
            }
            "response.output_item.done" => {
                if let Some(item) = val.get("item") {
                    match item.get("type").and_then(Value::as_str) {
                        Some("function_call") => {
                            let tc = parse_responses_function_call(item, tool_calls.len());
                            upsert_tool_call(&mut tool_calls, &mut tool_call_index_by_id, tc);
                        }
                        Some("message") => {
                            collect_message_output_text(item, &mut item_message_texts);
                        }
                        _ => {}
                    }
                }
            }
            "response.completed" | "response.done" | "response.incomplete" => {
                saw_terminal_event = true;
                let resp_obj = val.get("response").unwrap_or(&val);
                if let Some(u) = resp_obj.get("usage").or_else(|| val.get("usage"))
                    && !u.is_null()
                {
                    usage = parse_responses_usage(u);
                }
                if let Some(m) = resp_obj.get("model").and_then(Value::as_str)
                    && !m.trim().is_empty()
                {
                    response_model = Some(m.trim().to_owned());
                }
                if let Some(output_items) = resp_obj.get("output").and_then(Value::as_array) {
                    for item in output_items {
                        match item.get("type").and_then(Value::as_str) {
                            Some("function_call") => {
                                let tc = parse_responses_function_call(item, tool_calls.len());
                                upsert_tool_call(&mut tool_calls, &mut tool_call_index_by_id, tc);
                            }
                            Some("message") => {
                                collect_message_output_text(item, &mut completed_message_texts);
                            }
                            _ => {}
                        }
                    }
                }
            }
            "response.failed" => {
                let err_val = val
                    .get("response")
                    .and_then(|r| r.get("error"))
                    .or_else(|| val.get("error"))
                    .unwrap_or(&val);
                return Err(classify_codex_error(err_val));
            }
            "error" => {
                let err_val = val.get("error").unwrap_or(&val);
                return Err(classify_codex_error(err_val));
            }
            _ => {}
        }

        Ok(())
    };

    for raw_line in raw.lines() {
        if raw_line.is_empty() {
            dispatch_event(current_event_name.as_deref(), &data_lines)?;
            current_event_name = None;
            data_lines.clear();
            continue;
        }
        if raw_line.starts_with(':') {
            continue;
        }
        if let Some(ev) = raw_line.strip_prefix("event:") {
            current_event_name = Some(ev.trim().to_owned());
        } else if let Some(data) = raw_line.strip_prefix("data:") {
            data_lines.push(data.strip_prefix(' ').unwrap_or(data));
        }
    }
    if !data_lines.is_empty() {
        dispatch_event(current_event_name.as_deref(), &data_lines)?;
    }

    if !saw_valid_event {
        return Err(CodexSseError::Invalid(
            "Codex SSE stream ended without any valid events".to_owned(),
        ));
    }
    if !saw_terminal_event {
        return Err(CodexSseError::Truncated(
            "Codex SSE stream ended before a terminal completion event (response.completed)".to_owned(),
        ));
    }

    // Flush any function_call items that only arrived via output_item.added + arguments deltas.
    for item_id in pending_order {
        if let Some(pending) = pending_calls.remove(&item_id)
            && !pending.name.is_empty()
            && !tool_call_index_by_id.contains_key(&pending.call_id)
        {
            let arguments = if pending.arguments_buf.trim().is_empty() {
                json!({})
            } else {
                serde_json::from_str(&pending.arguments_buf).unwrap_or_else(|_| json!({}))
            };
            upsert_tool_call(
                &mut tool_calls,
                &mut tool_call_index_by_id,
                TunnelLlmToolCall {
                    id: pending.call_id,
                    name: pending.name,
                    arguments,
                },
            );
        }
    }

    let content = if !text_deltas.is_empty() {
        Some(text_deltas)
    } else if !output_text_done.is_empty() {
        Some(output_text_done.join(""))
    } else if !item_message_texts.is_empty() {
        Some(item_message_texts.join(""))
    } else if !completed_message_texts.is_empty() {
        Some(completed_message_texts.join(""))
    } else {
        None
    };

    Ok(TunnelLlmCompleteResult {
        content,
        reasoning_content: None,
        tool_calls,
        usage,
        timing: None,
        model: response_model,
    })
}

fn parse_completed_responses_object(obj: &Value) -> Result<TunnelLlmCompleteResult, CodexSseError> {
    let mut texts = Vec::new();
    let mut tool_calls = Vec::new();
    let mut index_by_id = HashMap::new();

    if let Some(output) = obj.get("output").and_then(Value::as_array) {
        for item in output {
            match item.get("type").and_then(Value::as_str) {
                Some("function_call") => {
                    let tc = parse_responses_function_call(item, tool_calls.len());
                    upsert_tool_call(&mut tool_calls, &mut index_by_id, tc);
                }
                Some("message") => collect_message_output_text(item, &mut texts),
                _ => {}
            }
        }
    } else {
        return Err(CodexSseError::Invalid(
            "Codex Responses JSON missing `output` array".to_owned(),
        ));
    }

    let usage = obj.get("usage").map(parse_responses_usage).unwrap_or_default();
    let model = obj
        .get("model")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .map(ToString::to_string);

    let content = (!texts.is_empty()).then(|| texts.join(""));

    Ok(TunnelLlmCompleteResult {
        content,
        reasoning_content: None,
        tool_calls,
        usage,
        timing: None,
        model,
    })
}

fn parse_responses_function_call(item: &Value, fallback_idx: usize) -> TunnelLlmToolCall {
    let id = item
        .get("call_id")
        .or_else(|| item.get("id"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("call_{fallback_idx}"));
    let name = item.get("name").and_then(Value::as_str).unwrap_or_default().to_owned();
    let arguments = match item.get("arguments") {
        Some(Value::String(s)) => serde_json::from_str(s).unwrap_or_else(|_| json!({})),
        Some(other) if !other.is_null() => other.clone(),
        _ => json!({}),
    };
    TunnelLlmToolCall { id, name, arguments }
}

fn upsert_tool_call(
    tool_calls: &mut Vec<TunnelLlmToolCall>,
    index_by_id: &mut HashMap<String, usize>,
    tc: TunnelLlmToolCall,
) {
    if let Some(&existing_idx) = index_by_id.get(&tc.id) {
        tool_calls[existing_idx] = tc;
    } else {
        let idx = tool_calls.len();
        index_by_id.insert(tc.id.clone(), idx);
        tool_calls.push(tc);
    }
}

fn collect_message_output_text(item: &Value, out: &mut Vec<String>) {
    if let Some(parts) = item.get("content").and_then(Value::as_array) {
        for part in parts {
            if matches!(part.get("type").and_then(Value::as_str), Some("output_text" | "text"))
                && let Some(text) = part.get("text").and_then(Value::as_str)
                && !text.is_empty()
            {
                out.push(text.to_owned());
            }
        }
    }
}

fn parse_reasoning_tokens(usage_obj: &Value) -> u32 {
    usage_obj
        .get("output_tokens_details")
        .and_then(|d| d.get("reasoning_tokens"))
        .or_else(|| {
            usage_obj
                .get("completion_tokens_details")
                .and_then(|d| d.get("reasoning_tokens"))
        })
        .or_else(|| usage_obj.get("reasoning_tokens"))
        .and_then(Value::as_u64)
        .map(|v| u32::try_from(v).unwrap_or(u32::MAX))
        .unwrap_or(0)
}

fn parse_responses_usage(usage_obj: &Value) -> TunnelLlmUsage {
    let input = usage_obj
        .get("input_tokens")
        .or_else(|| usage_obj.get("prompt_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let cached = usage_obj
        .get("input_tokens_details")
        .and_then(|d| d.get("cached_tokens"))
        .or_else(|| {
            usage_obj
                .get("prompt_tokens_details")
                .and_then(|d| d.get("cached_tokens"))
        })
        .and_then(Value::as_u64)
        .unwrap_or(0)
        .min(input);
    let output = usage_obj
        .get("output_tokens")
        .or_else(|| usage_obj.get("completion_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or_else(|| {
            usage_obj
                .get("total_tokens")
                .and_then(Value::as_u64)
                .map(|total| total.saturating_sub(input))
                .unwrap_or(0)
        });
    let reasoning = parse_reasoning_tokens(usage_obj);

    TunnelLlmUsage {
        prompt_tokens: u32::try_from(input).unwrap_or(u32::MAX),
        cached_prompt_tokens: u32::try_from(cached).unwrap_or(u32::MAX),
        completion_tokens: u32::try_from(output).unwrap_or(u32::MAX),
        reasoning_tokens: reasoning,
    }
}

fn classify_codex_error(err_val: &Value) -> CodexSseError {
    let code = err_val
        .get("code")
        .or_else(|| err_val.get("type"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_ascii_lowercase();
    let msg = err_val
        .get("message")
        .and_then(Value::as_str)
        .map(ToString::to_string)
        .unwrap_or_else(|| err_val.to_string());

    if code.contains("rate_limit") || code.contains("usage_limit") || msg.to_ascii_lowercase().contains("rate limit") {
        CodexSseError::RateLimited(msg)
    } else {
        CodexSseError::Upstream(msg)
    }
}

enum BoundedReadError {
    TooLarge { limit: usize },
    Transport(reqwest::Error),
}

async fn read_bounded_response_text(mut resp: reqwest::Response, max_bytes: usize) -> Result<String, BoundedReadError> {
    if let Some(content_len) = resp.content_length()
        && content_len > max_bytes as u64
    {
        return Err(BoundedReadError::TooLarge { limit: max_bytes });
    }

    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(BoundedReadError::Transport)? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(BoundedReadError::TooLarge { limit: max_bytes });
        }
        buf.extend_from_slice(&chunk);
    }

    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Preserves ephemeral `reasoning_content` on outbound assistant messages when permitted for
/// `(base_url, model)`, while stripping `null`/empty `reasoning_content` (or non-assistant fields)
/// so non-thinking endpoints never receive unexpected fields.
fn sanitize_outbound_messages(messages: &[Value], base_url: &str, model: &str) -> Vec<Value> {
    messages
        .iter()
        .map(|msg| {
            let Some(obj) = msg.as_object() else {
                return msg.clone();
            };
            if !obj.contains_key("reasoning_content") {
                return msg.clone();
            }
            let is_assistant = obj.get("role").and_then(Value::as_str) == Some("assistant");
            let rc = obj.get("reasoning_content").and_then(Value::as_str);
            if is_assistant && should_emit_reasoning_content(base_url, model, rc) {
                return msg.clone();
            }
            let mut cleaned = obj.clone();
            cleaned.remove("reasoning_content");
            Value::Object(cleaned)
        })
        .collect()
}

fn parse_openai_response(raw: &str) -> Result<TunnelLlmCompleteResult, String> {
    let parsed: Value = serde_json::from_str(raw).map_err(|e| e.to_string())?;

    let choice_msg = parsed
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|c| c.get("message"))
        .ok_or_else(|| "missing choices[0].message".to_owned())?;

    let content = choice_msg
        .get("content")
        .and_then(Value::as_str)
        .map(ToString::to_string);

    let reasoning_content = choice_msg
        .get("reasoning_content")
        .and_then(Value::as_str)
        .map(ToString::to_string);

    let mut tool_calls = Vec::new();
    if let Some(arr) = choice_msg.get("tool_calls").and_then(Value::as_array) {
        for (idx, tc) in arr.iter().enumerate() {
            let id = tc
                .get("id")
                .and_then(Value::as_str)
                .map(ToString::to_string)
                .unwrap_or_else(|| format!("call_{idx}"));
            let name = tc
                .get("function")
                .and_then(|f| f.get("name"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let arguments = match tc.get("function").and_then(|f| f.get("arguments")) {
                Some(Value::String(s)) => serde_json::from_str(s).unwrap_or_else(|_| json!({})),
                Some(other) => other.clone(),
                None => json!({}),
            };
            tool_calls.push(TunnelLlmToolCall { id, name, arguments });
        }
    }

    let parsed_usage = parse_openai_usage(&parsed["usage"]);
    let reasoning_tokens = parse_reasoning_tokens(&parsed["usage"]);

    Ok(TunnelLlmCompleteResult {
        content,
        reasoning_content,
        tool_calls,
        usage: TunnelLlmUsage {
            prompt_tokens: parsed_usage.prompt_tokens,
            cached_prompt_tokens: parsed_usage.cached_prompt_tokens,
            completion_tokens: parsed_usage.completion_tokens,
            reasoning_tokens,
        },
        timing: None,
        model: None,
    })
}

/// Redacts bearer tokens, the configured API key, prefixed keys (`sk-...`, `kbr_live_...`),
/// JWT tokens (`eyJ...`), and custom base URLs/paths from any upstream error before replying over
/// the tunnel.
#[must_use]
pub fn sanitize_relay_error(raw: &str, api_key: &str, base_url: Option<&str>) -> String {
    sanitize_relay_error_with_secrets(raw, &[api_key], base_url)
}

/// Redacts multiple explicit secrets (API keys, OAuth access/refresh tokens, account IDs),
/// bearer tokens, prefixed keys/JWTs, and custom base URLs/paths from an upstream error string.
#[must_use]
pub fn sanitize_relay_error_with_secrets(raw: &str, secrets: &[&str], base_url: Option<&str>) -> String {
    let mut cleaned = raw.to_owned();
    for secret in secrets {
        if !secret.is_empty() {
            cleaned = cleaned.replace(secret, "[REDACTED]");
        }
    }

    if let Some(url) = base_url.map(str::trim).filter(|u| !u.is_empty()) {
        let trimmed_url = url.trim_end_matches('/');
        cleaned = cleaned.replace(&format!("{trimmed_url}/chat/completions"), "[REDACTED_URL]");
        cleaned = cleaned.replace(&format!("{trimmed_url}/responses"), "[REDACTED_URL]");
        cleaned = cleaned.replace(trimmed_url, "[REDACTED_URL]");
        if let Ok(parsed) = Url::parse(trimmed_url) {
            let path = parsed.path();
            if path.len() > 8 {
                cleaned = cleaned.replace(path, "/[REDACTED_PATH]");
            }
        }
    }

    cleaned = redact_bearer_tokens(&cleaned);
    cleaned = redact_prefixed_keys(&cleaned);

    if cleaned.chars().count() > MAX_UPSTREAM_ERROR_LEN {
        let mut head: String = cleaned.chars().take(MAX_UPSTREAM_ERROR_LEN).collect();
        head.push_str("...");
        head
    } else {
        cleaned
    }
}

fn redact_bearer_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0;

    while let Some(rel) = lower[cursor..].find("bearer ") {
        let start = cursor + rel;
        out.push_str(&input[cursor..start]);
        out.push_str("Bearer [REDACTED]");
        let mut idx = start + "bearer ".len();
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        while idx < bytes.len()
            && !bytes[idx].is_ascii_whitespace()
            && !matches!(bytes[idx], b'"' | b'\'' | b',' | b'}' | b']' | b')')
        {
            idx += 1;
        }
        cursor = idx;
    }

    out.push_str(&input[cursor..]);
    out
}

fn redact_prefixed_keys(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let rest = &input[i..];
        let matched_prefix = if rest.starts_with("sk-") {
            Some((3, false))
        } else if rest.starts_with("kbr_live_") {
            Some((9, false))
        } else if rest.starts_with("eyJ") {
            Some((3, true))
        } else {
            None
        };

        if let Some((prefix_len, require_jwt_dots)) = matched_prefix {
            let mut end = i + prefix_len;
            while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'-' | b'_' | b'.'))
            {
                end += 1;
            }
            let trimmed_end = if require_jwt_dots {
                let mut te = end;
                while te > i && bytes[te - 1] == b'.' {
                    te -= 1;
                }
                te
            } else {
                end
            };
            let token = &input[i..trimmed_end];
            let is_match = if require_jwt_dots {
                let mut segs = token.split('.');
                let (Some(a), Some(b), Some(c), None) = (segs.next(), segs.next(), segs.next(), segs.next()) else {
                    // Not a 3-segment JWT; fall through without redacting.
                    if let Some(ch) = rest.chars().next() {
                        out.push(ch);
                        i += ch.len_utf8();
                        continue;
                    }
                    break;
                };
                token.len() >= 20 && !a.is_empty() && !b.is_empty() && !c.is_empty()
            } else {
                trimmed_end - (i + prefix_len) >= 6
            };
            if is_match {
                out.push_str("[REDACTED]");
                i = trimmed_end;
                continue;
            }
        }

        if let Some(ch) = rest.chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::Mutex;

    use crate::config::{AgentConfig, load_config, save_config};

    use super::*;

    fn make_test_jwt(account_id: &str) -> String {
        let hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","typ":"JWT"}"#);
        let payload = URL_SAFE_NO_PAD.encode(
            json!({
                "https://api.openai.com/auth": {
                    "chatgpt_account_id": account_id
                }
            })
            .to_string()
            .as_bytes(),
        );
        format!("{hdr}.{payload}.test_sig_part")
    }

    async fn read_http_request(
        stream: &mut tokio::net::TcpStream,
    ) -> Option<(String, HashMap<String, String>, Vec<u8>)> {
        let mut buf = Vec::with_capacity(4096);
        let mut chunk = [0u8; 2048];
        let mut content_len = 0usize;
        let mut header_end = None;
        while header_end.is_none() {
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let end = pos + 4;
                let hdr = String::from_utf8_lossy(&buf[..end]);
                for line in hdr.lines() {
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
                header_end = Some(end);
            }
        }
        let hdr_end = header_end?;
        while buf.len() < hdr_end + content_len {
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        let hdr_str = String::from_utf8_lossy(&buf[..hdr_end]);
        let mut lines = hdr_str.lines();
        let req_line = lines.next().unwrap_or("").to_owned();
        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }
        let body = buf[hdr_end..hdr_end + content_len].to_vec();
        Some((req_line, headers, body))
    }

    async fn spawn_one_shot_http_server(
        status: u16,
        reason: &'static str,
        body: String,
    ) -> (String, Arc<Mutex<Option<(Option<String>, Value)>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind listener");
        let addr = listener.local_addr().expect("local_addr");
        let captured = Arc::new(Mutex::new(None));
        let captured_clone = Arc::clone(&captured);

        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await
                && let Some((_, headers, body_bytes)) = read_http_request(&mut stream).await
            {
                let auth = headers.get("authorization").cloned();
                let body_json: Value = serde_json::from_slice(&body_bytes).unwrap_or(Value::Null);
                *captured_clone.lock().await = Some((auth, body_json));

                let response = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        (format!("http://{addr}/v1"), captured)
    }

    #[tokio::test]
    async fn relay_executes_openai_compatible_completion_and_supports_local_unauthenticated_ollama() {
        // 1. Authenticated cloud-style BYOK call with tool_calls & cached tokens
        let reply_body = json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": "call_1",
                        "type": "function",
                        "function": {
                            "name": "search_notes",
                            "arguments": "{\"query\":\"tunnel\"}"
                        }
                    }]
                }
            }],
            "usage": {
                "prompt_tokens": 120,
                "prompt_cache_hit_tokens": 64,
                "completion_tokens": 18
            }
        })
        .to_string();

        let (base_url, captured) = spawn_one_shot_http_server(200, "OK", reply_body).await;
        let relay = AgentLlmRelay::new(&AgentLlmConfig {
            provider: "deepseek".to_owned(),
            base_url,
            model: "deepseek-chat".to_owned(),
            reasoning_effort: None,
            api_key: "sk-local-agent-secret-111".to_owned(),
            oauth: None,
        })
        .expect("build relay")
        .with_retry_base_backoff(Duration::ZERO);

        let payload = relay
            .complete(TunnelLlmCompleteRequest {
                messages: vec![json!({"role": "user", "content": "Search tunnel"})],
                tools: vec![json!({"type": "function", "function": {"name": "search_notes"}})],
                tool_choice: None,
                temperature: Some(0.0),
                max_tokens: Some(256),
                model: None,
                prompt_cache_key: None,
            })
            .await;

        match payload {
            TunnelPayload::LlmComplete(res) => {
                assert_eq!(res.tool_calls.len(), 1);
                assert_eq!(res.tool_calls[0].name, "search_notes");
                assert_eq!(res.usage.prompt_tokens, 120);
                assert_eq!(res.usage.cached_prompt_tokens, 64);
                assert_eq!(res.usage.completion_tokens, 18);
                assert_eq!(res.model.as_deref(), Some("deepseek-chat"));
            }
            other => panic!("expected LlmComplete, got {other:?}"),
        }

        let (auth, body) = captured.lock().await.clone().expect("captured request");
        assert_eq!(auth.as_deref(), Some("Bearer sk-local-agent-secret-111"));
        assert_eq!(body["model"].as_str(), Some("deepseek-chat"));
        assert_eq!(body["max_tokens"].as_u64(), Some(256));

        // 2. Local unauthenticated Ollama call (no Authorization header sent)
        let ollama_body = json!({
            "choices": [{
                "message": { "role": "assistant", "content": "Hello from local Ollama" }
            }],
            "usage": { "prompt_tokens": 10, "completion_tokens": 5 }
        })
        .to_string();
        let (ollama_url, ollama_captured) = spawn_one_shot_http_server(200, "OK", ollama_body).await;
        let ollama_relay = AgentLlmRelay::new(&AgentLlmConfig {
            provider: "ollama".to_owned(),
            base_url: ollama_url,
            model: "qwen2.5:14b".to_owned(),
            reasoning_effort: None,
            api_key: String::new(),
            oauth: None,
        })
        .expect("build ollama relay");

        let ollama_payload = ollama_relay
            .complete(TunnelLlmCompleteRequest {
                messages: vec![json!({"role": "user", "content": "Hi"})],
                tools: Vec::new(),
                tool_choice: None,
                temperature: None,
                max_tokens: None,
                model: None,
                prompt_cache_key: None,
            })
            .await;

        match ollama_payload {
            TunnelPayload::LlmComplete(res) => {
                assert_eq!(res.content.as_deref(), Some("Hello from local Ollama"));
                assert_eq!(res.model.as_deref(), Some("qwen2.5:14b"));
            }
            other => panic!("expected LlmComplete, got {other:?}"),
        }
        let (ollama_auth, _) = ollama_captured.lock().await.clone().expect("ollama captured");
        assert_eq!(
            ollama_auth, None,
            "unauthenticated Ollama must omit Authorization header"
        );
    }

    #[tokio::test]
    async fn relay_redacts_secrets_and_urls_from_upstream_errors() {
        let secret = "sk-agent-super-secret-998877";
        let err_body = format!("Invalid auth header Bearer {secret} and raw key {secret} plus sk-otherleaked999999");
        let (base_url, _) = spawn_one_shot_http_server(401, "Unauthorized", err_body).await;

        let relay = AgentLlmRelay::new(&AgentLlmConfig {
            provider: "custom".to_owned(),
            base_url: format!("{base_url}/tenants/secret-path-token"),
            model: "custom-model".to_owned(),
            reasoning_effort: None,
            api_key: secret.to_owned(),
            oauth: None,
        })
        .expect("build relay")
        .with_retry_base_backoff(Duration::ZERO);

        let payload = relay
            .complete(TunnelLlmCompleteRequest {
                messages: vec![json!({"role": "user", "content": "Hi"})],
                tools: Vec::new(),
                tool_choice: None,
                temperature: None,
                max_tokens: None,
                model: None,
                prompt_cache_key: None,
            })
            .await;

        match payload {
            TunnelPayload::Error(err) => {
                assert_eq!(err.code, "llm_transport");
                assert!(!err.message.contains(secret), "API key leaked: {}", err.message);
                assert!(
                    !err.message.contains("sk-otherleaked999999"),
                    "prefixed key leaked: {}",
                    err.message
                );
                assert!(
                    !err.message.contains("secret-path-token"),
                    "URL path leaked: {}",
                    err.message
                );
                assert!(err.message.contains("[REDACTED]"));
            }
            other => panic!("expected redacted TunnelPayload::Error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn relay_rejects_oversized_upstream_response() {
        let huge = format!("{{\"padding\":\"{}\"}}", "x".repeat(4096));
        let (base_url, _) = spawn_one_shot_http_server(200, "OK", huge).await;
        let relay = AgentLlmRelay::new(&AgentLlmConfig {
            provider: "custom".to_owned(),
            base_url,
            model: "local-test".to_owned(),
            reasoning_effort: None,
            api_key: String::new(),
            oauth: None,
        })
        .expect("build relay")
        .with_max_response_bytes(512)
        .with_retry_base_backoff(Duration::ZERO);

        let payload = relay
            .complete(TunnelLlmCompleteRequest {
                messages: vec![json!({"role": "user", "content": "Hi"})],
                tools: Vec::new(),
                tool_choice: None,
                temperature: None,
                max_tokens: None,
                model: None,
                prompt_cache_key: None,
            })
            .await;

        match payload {
            TunnelPayload::Error(err) => {
                assert_eq!(err.code, "llm_invalid_response");
                assert!(err.message.contains("exceeded maximum size"));
            }
            other => panic!("expected size-cap error, got {other:?}"),
        }
    }

    #[test]
    fn relay_applies_strict_host_and_model_gated_prompt_cache_hints_and_runaway_ceiling() {
        let req = TunnelLlmCompleteRequest {
            messages: vec![
                json!({"role": "system", "content": "You are KB-RAG.\n\n<vault_map>\n# Vault Map\n</vault_map>"}),
                json!({"role": "user", "content": "Summarize notes."}),
            ],
            tools: vec![json!({"type": "function", "function": {"name": "search_notes"}})],
            tool_choice: None,
            temperature: Some(0.0),
            max_tokens: None,
            model: None,
            prompt_cache_key: Some("kbr-v1-aabbccddeeff001122334455".to_owned()),
        };

        // DeepSeek: zero extra cache fields, defaults to generous 4096 max_tokens
        let ds = AgentLlmRelay::new(&AgentLlmConfig {
            provider: "deepseek".to_owned(),
            base_url: "https://api.deepseek.com/v1".to_owned(),
            model: "deepseek-chat".to_owned(),
            reasoning_effort: None,
            api_key: "sk-ds".to_owned(),
            oauth: None,
        })
        .expect("deepseek relay");
        let ds_body = ds.build_request_body(&req, "deepseek-chat");
        assert!(ds_body.get("prompt_cache_key").is_none());
        assert!(ds_body["messages"][0]["content"].is_string());
        assert_eq!(ds_body["max_tokens"].as_u64(), Some(4096));

        // Zhipu GLM (open.bigmodel.cn & api.z.ai): zero extra fields, NEVER cache_control
        for url in ["https://open.bigmodel.cn/api/paas/v4", "https://api.z.ai/api/paas/v4"] {
            let glm = AgentLlmRelay::new(&AgentLlmConfig {
                provider: "glm".to_owned(),
                base_url: url.to_owned(),
                model: "glm-4.7-flash".to_owned(),
                reasoning_effort: None,
                api_key: "sk-glm".to_owned(),
                oauth: None,
            })
            .expect("glm relay");
            let glm_body = glm.build_request_body(&req, "glm-4.7-flash");
            assert!(glm_body.get("prompt_cache_key").is_none());
            assert!(glm_body["messages"][0]["content"].is_string());
        }

        // OpenAI: forwards stable per-vault prompt_cache_key
        let oai = AgentLlmRelay::new(&AgentLlmConfig {
            provider: "openai".to_owned(),
            base_url: "https://api.openai.com/v1".to_owned(),
            model: "gpt-4o-mini".to_owned(),
            reasoning_effort: None,
            api_key: "sk-oai".to_owned(),
            oauth: None,
        })
        .expect("openai relay");
        let oai_body = oai.build_request_body(&req, "gpt-4o-mini");
        assert_eq!(
            oai_body["prompt_cache_key"].as_str(),
            Some("kbr-v1-aabbccddeeff001122334455")
        );
        assert!(oai_body["messages"][0]["content"].is_string());

        // OpenRouter: explicit cache_control ONLY for anthropic/*, alibaba/*, qwen/*; never provider.order
        let or_relay = AgentLlmRelay::new(&AgentLlmConfig {
            provider: "openrouter".to_owned(),
            base_url: "https://openrouter.ai/api/v1".to_owned(),
            model: "anthropic/claude-sonnet-4".to_owned(),
            reasoning_effort: None,
            api_key: "sk-or".to_owned(),
            oauth: None,
        })
        .expect("openrouter relay");
        for model in [
            "anthropic/claude-sonnet-4",
            "alibaba/qwen-2.5-72b-instruct",
            "qwen/qwen3-32b",
        ] {
            let body = or_relay.build_request_body(&req, model);
            assert!(body.get("prompt_cache_key").is_none());
            assert!(body.get("provider").is_none());
            assert_eq!(
                body["messages"][0]["content"][0]["cache_control"],
                json!({ "type": "ephemeral" })
            );
        }
        for model in [
            "openai/gpt-4o-mini",
            "deepseek/deepseek-chat",
            "google/gemini-2.5-flash",
        ] {
            let body = or_relay.build_request_body(&req, model);
            assert!(body.get("prompt_cache_key").is_none());
            assert!(body.get("provider").is_none());
            assert!(body["messages"][0]["content"].is_string());
        }

        // DashScope Qwen: explicit cache_control on system content block
        let qwen = AgentLlmRelay::new(&AgentLlmConfig {
            provider: "qwen".to_owned(),
            base_url: "https://dashscope-intl.aliyuncs.com/compatible-mode/v1".to_owned(),
            model: "qwen-flash".to_owned(),
            reasoning_effort: None,
            api_key: "sk-qwen".to_owned(),
            oauth: None,
        })
        .expect("qwen relay");
        let qwen_body = qwen.build_request_body(&req, "qwen-flash");
        assert!(qwen_body.get("prompt_cache_key").is_none());
        assert_eq!(
            qwen_body["messages"][0]["content"][0]["cache_control"],
            json!({ "type": "ephemeral" })
        );

        // Local Ollama: zero non-standard fields
        let ollama = AgentLlmRelay::new(&AgentLlmConfig {
            provider: "ollama".to_owned(),
            base_url: "http://127.0.0.1:11434/v1".to_owned(),
            model: "qwen2.5:14b".to_owned(),
            reasoning_effort: None,
            api_key: String::new(),
            oauth: None,
        })
        .expect("ollama relay");
        let ollama_body = ollama.build_request_body(&req, "qwen2.5:14b");
        assert!(ollama_body.get("prompt_cache_key").is_none());
        assert!(ollama_body.get("provider").is_none());
        assert!(ollama_body["messages"][0]["content"].is_string());
    }

    #[test]
    fn codex_responses_body_translates_system_multiturn_tools_tool_outputs_and_cache_key() {
        let req = TunnelLlmCompleteRequest {
            messages: vec![
                json!({"role": "system", "content": "You are KB-RAG."}),
                json!({"role": "user", "content": "Compare Alpha and Beta."}),
                json!({
                    "role": "assistant",
                    "content": "Searching both notes now.",
                    "tool_calls": [
                        {
                            "id": "call_alpha",
                            "type": "function",
                            "function": {
                                "name": "search_notes",
                                "arguments": "{\"query\":\"Alpha\"}"
                            }
                        },
                        {
                            "id": "call_beta",
                            "type": "function",
                            "function": {
                                "name": "read_note",
                                "arguments": "{\"rel_path\":\"beta.md\"}"
                            }
                        }
                    ]
                }),
                json!({
                    "role": "tool",
                    "tool_call_id": "call_alpha",
                    "name": "search_notes",
                    "content": "Found alpha.md"
                }),
                json!({
                    "role": "tool",
                    "tool_call_id": "call_beta",
                    "name": "read_note",
                    "content": "# Beta\nDetails here."
                }),
            ],
            tools: vec![json!({
                "type": "function",
                "function": {
                    "name": "submit_answer",
                    "description": "Submit grounded answer",
                    "parameters": {
                        "type": "object",
                        "properties": { "answer": { "type": "string" } },
                        "required": ["answer"]
                    }
                }
            })],
            tool_choice: Some(json!({
                "type": "function",
                "function": { "name": "submit_answer" }
            })),
            temperature: Some(0.0),
            max_tokens: Some(4096),
            model: None,
            prompt_cache_key: Some("kbr-v1-00112233445566778899aabb".to_owned()),
        };

        let body = build_codex_responses_body(&req, "gpt-6.3-astra", None);
        assert_eq!(body["model"].as_str(), Some("gpt-6.3-astra"));
        assert_eq!(body["instructions"].as_str(), Some("You are KB-RAG."));
        assert_eq!(body["store"].as_bool(), Some(false));
        assert_eq!(body["stream"].as_bool(), Some(true));
        assert_eq!(body["reasoning"], json!({ "effort": "medium" }));

        for effort in ["low", "medium", "high", "xhigh"] {
            let b = build_codex_responses_body(&req, "gpt-6.3-astra", Some(effort));
            assert_eq!(b["reasoning"], json!({ "effort": effort }));
        }
        assert_eq!(
            body["prompt_cache_key"].as_str(),
            Some("kbr-v1-00112233445566778899aabb")
        );
        // Unsupported Codex parameters must be omitted
        assert!(body.get("temperature").is_none());
        assert!(body.get("max_tokens").is_none());
        assert!(body.get("max_output_tokens").is_none());

        // Flattened tools and tool_choice
        assert_eq!(body["tools"][0]["type"].as_str(), Some("function"));
        assert_eq!(body["tools"][0]["name"].as_str(), Some("submit_answer"));
        assert_eq!(body["tools"][0]["description"].as_str(), Some("Submit grounded answer"));
        assert!(body["tools"][0].get("function").is_none());
        assert_eq!(
            body["tool_choice"],
            json!({ "type": "function", "name": "submit_answer" })
        );

        // Input items preserve exact order: user -> assistant msg -> 2 function_calls -> 2 function_call_outputs
        let input = body["input"].as_array().expect("input array");
        assert_eq!(input.len(), 6);
        assert_eq!(input[0]["type"].as_str(), Some("message"));
        assert_eq!(input[0]["role"].as_str(), Some("user"));
        assert_eq!(input[0]["content"][0]["type"].as_str(), Some("input_text"));
        assert_eq!(input[0]["content"][0]["text"].as_str(), Some("Compare Alpha and Beta."));

        assert_eq!(input[1]["type"].as_str(), Some("message"));
        assert_eq!(input[1]["role"].as_str(), Some("assistant"));
        assert_eq!(input[1]["content"][0]["type"].as_str(), Some("output_text"));
        assert_eq!(
            input[1]["content"][0]["text"].as_str(),
            Some("Searching both notes now.")
        );

        assert_eq!(input[2]["type"].as_str(), Some("function_call"));
        assert_eq!(input[2]["call_id"].as_str(), Some("call_alpha"));
        assert_eq!(input[2]["name"].as_str(), Some("search_notes"));
        assert_eq!(input[2]["arguments"].as_str(), Some("{\"query\":\"Alpha\"}"));

        assert_eq!(input[3]["type"].as_str(), Some("function_call"));
        assert_eq!(input[3]["call_id"].as_str(), Some("call_beta"));
        assert_eq!(input[3]["name"].as_str(), Some("read_note"));

        assert_eq!(input[4]["type"].as_str(), Some("function_call_output"));
        assert_eq!(input[4]["call_id"].as_str(), Some("call_alpha"));
        assert_eq!(input[4]["output"].as_str(), Some("Found alpha.md"));

        assert_eq!(input[5]["type"].as_str(), Some("function_call_output"));
        assert_eq!(input[5]["call_id"].as_str(), Some("call_beta"));
        assert_eq!(input[5]["output"].as_str(), Some("# Beta\nDetails here."));
    }

    #[test]
    fn parse_codex_sse_extracts_text_parallel_tool_calls_usage_and_errors() {
        let sse = concat!(
            "event: response.created\n",
            "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_1\"}}\n\n",
            "event: response.output_text.delta\n",
            "data: {\"type\":\"response.output_text.delta\",\"delta\":\"Checking \"}\n\n",
            "event: response.output_text.delta\n",
            "data: {\"type\":\"response.output_text.delta\",\"delta\":\"vault notes.\"}\n\n",
            "event: response.output_item.done\n",
            "data: {\"type\":\"response.output_item.done\",\"item\":{\"type\":\"function_call\",\"id\":\"fc_1\",\"call_id\":\"call_1\",\"name\":\"search_notes\",\"arguments\":\"{\\\"query\\\":\\\"alpha\\\"}\"}}\n\n",
            "event: response.output_item.done\n",
            "data: {\"type\":\"response.output_item.done\",\"item\":{\"type\":\"function_call\",\"id\":\"fc_2\",\"call_id\":\"call_2\",\"name\":\"read_note\",\"arguments\":\"{\\\"rel_path\\\":\\\"notes/a.md\\\"}\"}}\n\n",
            "event: response.completed\n",
            "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"model\":\"gpt-5.3-codex\",\"output\":[{\"type\":\"function_call\",\"call_id\":\"call_1\",\"name\":\"search_notes\",\"arguments\":\"{\\\"query\\\":\\\"alpha\\\"}\"}],\"usage\":{\"input_tokens\":1400,\"output_tokens\":95,\"total_tokens\":1495,\"input_tokens_details\":{\"cached_tokens\":1024}}}}\n\n",
            "data: [DONE]\n\n"
        );

        let parsed = parse_codex_sse_response(sse).expect("parse codex SSE");
        assert_eq!(parsed.content.as_deref(), Some("Checking vault notes."));
        assert_eq!(parsed.tool_calls.len(), 2);
        assert_eq!(parsed.tool_calls[0].id, "call_1");
        assert_eq!(parsed.tool_calls[0].name, "search_notes");
        assert_eq!(parsed.tool_calls[0].arguments, json!({"query": "alpha"}));
        assert_eq!(parsed.tool_calls[1].id, "call_2");
        assert_eq!(parsed.tool_calls[1].name, "read_note");
        assert_eq!(parsed.tool_calls[1].arguments, json!({"rel_path": "notes/a.md"}));
        assert_eq!(parsed.usage.prompt_tokens, 1400);
        assert_eq!(parsed.usage.cached_prompt_tokens, 1024);
        assert_eq!(parsed.usage.completion_tokens, 95);
        assert_eq!(parsed.model.as_deref(), Some("gpt-5.3-codex"));

        // Rate-limited SSE error maps to CodexSseError::RateLimited.
        let rate_limited_sse = "event: response.failed\ndata: {\"type\":\"response.failed\",\"response\":{\"error\":{\"code\":\"rate_limit_exceeded\",\"message\":\"Too many requests\"}}}\n\n";
        assert!(matches!(
            parse_codex_sse_response(rate_limited_sse),
            Err(CodexSseError::RateLimited(_))
        ));

        // Empty SSE fails cleanly.
        assert!(matches!(
            parse_codex_sse_response("   \n"),
            Err(CodexSseError::Invalid(_))
        ));

        // Incremental function_call_arguments deltas without output_item.done and total_tokens fallback.
        let incremental_sse = concat!(
            "event: response.output_item.added\n",
            "data: {\"type\":\"response.output_item.added\",\"item\":{\"type\":\"function_call\",\"id\":\"item_fc_9\",\"call_id\":\"call_inc_9\",\"name\":\"grep_notes\"}}\n\n",
            "event: response.function_call_arguments.delta\n",
            "data: {\"type\":\"response.function_call_arguments.delta\",\"item_id\":\"item_fc_9\",\"delta\":\"{\\\"pattern\\\":\\\"\"}\n\n",
            "event: response.function_call_arguments.delta\n",
            "data: {\"type\":\"response.function_call_arguments.delta\",\"item_id\":\"item_fc_9\",\"delta\":\"IFRS17\\\"}\"}\n\n",
            "event: response.completed\n",
            "data: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":200,\"total_tokens\":245}}}\n\n"
        );
        let inc_parsed = parse_codex_sse_response(incremental_sse).expect("parse incremental tool call");
        assert_eq!(inc_parsed.tool_calls.len(), 1);
        assert_eq!(inc_parsed.tool_calls[0].id, "call_inc_9");
        assert_eq!(inc_parsed.tool_calls[0].name, "grep_notes");
        assert_eq!(inc_parsed.tool_calls[0].arguments, json!({"pattern": "IFRS17"}));
        assert_eq!(inc_parsed.usage.prompt_tokens, 200);
        assert_eq!(inc_parsed.usage.completion_tokens, 45);
    }

    #[tokio::test]
    async fn codex_relay_serializes_concurrent_token_refresh_persists_atomically_and_completes_sse() {
        let dir = std::env::temp_dir().join(format!(
            "kb_agent_codex_refresh_{}_{}",
            std::process::id(),
            Timestamp::now().as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let cfg_path = dir.join("config.json");

        let initial_jwt = make_test_jwt("acct_codex_initial");
        let refreshed_jwt = make_test_jwt("acct_codex_refreshed");
        let initial_oauth = AgentLlmOAuthConfig {
            access_token: initial_jwt.clone(),
            refresh_token: "rt_before_rotation_111".to_owned(),
            // Already expired so all concurrent callers trigger proactive refresh.
            expires_at_unix: Timestamp::now().as_second() - 120,
            account_id: "acct_codex_initial".to_owned(),
        };

        let llm_cfg = AgentLlmConfig {
            provider: "openai-codex".to_owned(),
            base_url: "https://chatgpt.com/backend-api/codex".to_owned(),
            model: "gpt-6.3-astra".to_owned(),
            reasoning_effort: None,
            api_key: String::new(),
            oauth: Some(initial_oauth.clone()),
        };

        // Verify Debug & metadata never leak OAuth secrets.
        let dbg = format!("{llm_cfg:?}");
        assert!(!dbg.contains(&initial_jwt));
        assert!(!dbg.contains("rt_before_rotation_111"));
        assert!(!dbg.contains("acct_codex_initial"));
        let meta = llm_cfg.relay_metadata();
        assert!(meta.available);
        assert_eq!(meta.provider_label.as_deref(), Some("ChatGPT (Codex)"));
        assert_eq!(meta.model.as_deref(), Some("gpt-6.3-astra"));
        assert_eq!(meta.reasoning_effort.as_deref(), Some("medium"));

        // Mock OAuth token server counting refresh calls (MUST be exactly 1 across 4 concurrent RPCs!).
        let refresh_count = Arc::new(AtomicUsize::new(0));
        let refresh_count_srv = Arc::clone(&refresh_count);
        let refreshed_jwt_srv = refreshed_jwt.clone();
        let oauth_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind oauth mock");
        let oauth_addr = oauth_listener.local_addr().expect("oauth addr");
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = oauth_listener.accept().await {
                let count = refresh_count_srv.fetch_add(1, Ordering::SeqCst);
                let _ = read_http_request(&mut stream).await;
                // Brief artificial delay so concurrent callers genuinely queue on the async Mutex.
                tokio::time::sleep(Duration::from_millis(40)).await;
                let resp_body = if count == 0 {
                    json!({
                        "access_token": refreshed_jwt_srv,
                        "refresh_token": "rt_after_rotation_222",
                        "expires_in": 3600
                    })
                    .to_string()
                } else {
                    json!({ "error": "invalid_grant", "error_description": "refresh token already rotated" })
                        .to_string()
                };
                let (status, reason) = if count == 0 { (200, "OK") } else { (400, "Bad Request") };
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        // Mock Codex Responses API SSE server verifying headers, path, and returning SSE.
        let codex_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind codex mock");
        let codex_addr = codex_listener.local_addr().expect("codex addr");
        let expected_auth = format!("Bearer {refreshed_jwt}");
        let codex_hits = Arc::new(AtomicUsize::new(0));
        let codex_hits_srv = Arc::clone(&codex_hits);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = codex_listener.accept().await {
                let expected_auth = expected_auth.clone();
                let codex_hits_srv = Arc::clone(&codex_hits_srv);
                tokio::spawn(async move {
                    if let Some((req_line, headers, body_bytes)) = read_http_request(&mut stream).await {
                        codex_hits_srv.fetch_add(1, Ordering::SeqCst);
                        assert!(
                            req_line.starts_with("POST /backend-api/codex/responses "),
                            "unexpected Codex path: {req_line}"
                        );
                        assert_eq!(
                            headers.get("authorization").map(String::as_str),
                            Some(expected_auth.as_str())
                        );
                        assert_eq!(
                            headers.get("chatgpt-account-id").map(String::as_str),
                            Some("acct_codex_refreshed")
                        );
                        assert_eq!(headers.get("accept").map(String::as_str), Some("text/event-stream"));
                        let body_json: Value = serde_json::from_slice(&body_bytes).expect("codex JSON");
                        assert_eq!(body_json["store"].as_bool(), Some(false));
                        assert_eq!(body_json["stream"].as_bool(), Some(true));

                        let sse_body = concat!(
                            "event: response.output_text.delta\n",
                            "data: {\"type\":\"response.output_text.delta\",\"delta\":\"Grounded answer.\"}\n\n",
                            "event: response.completed\n",
                            "data: {\"type\":\"response.completed\",\"response\":{\"model\":\"gpt-5.3-codex\",\"usage\":{\"input_tokens\":500,\"output_tokens\":20,\"input_tokens_details\":{\"cached_tokens\":300}}}}\n\n"
                        );
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse_body}",
                            sse_body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.shutdown().await;
                    }
                });
            }
        });

        let mut persisted_llm = llm_cfg.clone();
        persisted_llm.base_url = format!("http://{codex_addr}/backend-api/codex");
        save_config(
            &cfg_path,
            &AgentConfig {
                server: "https://kb.example.com".to_owned(),
                token: "kbr_live_test_token_1234".to_owned(),
                vault_path: dir.clone(),
                mounts: Vec::new(),
                previously_synced: false,
                llm: Some(persisted_llm.clone()),
                embeddings: None,
                auto_update: Some(true),
                ingest_mode: None,
                as_of_no_mtime_fallback: None,
                adaptation: None,
            },
        )
        .expect("save initial config");

        let relay = Arc::new(
            AgentLlmRelay::new(&persisted_llm)
                .expect("build codex relay")
                .with_config_path(cfg_path.clone())
                .with_oauth_token_endpoint(format!("http://{oauth_addr}/oauth/token"), "app_test_client")
                .with_retry_base_backoff(Duration::ZERO),
        );

        let relay_dbg = format!("{relay:?}");
        assert!(!relay_dbg.contains(&initial_jwt));
        assert!(!relay_dbg.contains("rt_before_rotation_111"));

        // Fire 4 concurrent LLM completions; single-flight mutex must invoke /oauth/token ONLY ONCE.
        let mut handles = Vec::new();
        for _ in 0..4 {
            let r = Arc::clone(&relay);
            handles.push(tokio::spawn(async move {
                r.complete(TunnelLlmCompleteRequest {
                    messages: vec![
                        json!({"role": "system", "content": "Be concise."}),
                        json!({"role": "user", "content": "Hi"}),
                    ],
                    tools: Vec::new(),
                    tool_choice: None,
                    temperature: Some(0.0),
                    max_tokens: Some(4096),
                    model: None,
                    prompt_cache_key: Some("kbr-v1-singleflight".to_owned()),
                })
                .await
            }));
        }

        for h in handles {
            match h.await.expect("join rpc") {
                TunnelPayload::LlmComplete(res) => {
                    assert_eq!(res.content.as_deref(), Some("Grounded answer."));
                    assert_eq!(res.usage.prompt_tokens, 500);
                    assert_eq!(res.usage.cached_prompt_tokens, 300);
                    assert_eq!(res.usage.completion_tokens, 20);
                }
                other => panic!("expected LlmComplete, got {other:?}"),
            }
        }

        assert_eq!(
            refresh_count.load(Ordering::SeqCst),
            1,
            "concurrent RPCs must serialize behind mutex and refresh exactly once"
        );
        assert_eq!(codex_hits.load(Ordering::SeqCst), 4);

        // Verify rotated tokens were atomically persisted to config.json with 0600 permissions.
        let reloaded = load_config(&cfg_path).expect("reload config");
        let saved_oauth = reloaded.llm.expect("llm saved").oauth.expect("oauth saved");
        assert_eq!(saved_oauth.access_token, refreshed_jwt);
        assert_eq!(saved_oauth.refresh_token, "rt_after_rotation_222");
        assert_eq!(saved_oauth.account_id, "acct_codex_refreshed");
        assert_eq!(reloaded.auto_update, Some(true), "unrelated config fields preserved");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn codex_relay_refreshes_once_on_401_and_redacts_secrets_on_403_or_repeated_401() {
        let stale_jwt = make_test_jwt("acct_401_test");
        let fresh_jwt = make_test_jwt("acct_401_test");

        let oauth_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind oauth");
        let oauth_addr = oauth_listener.local_addr().expect("oauth addr");
        let fresh_jwt_srv = fresh_jwt.clone();
        let refresh_calls = Arc::new(AtomicUsize::new(0));
        let refresh_calls_srv = Arc::clone(&refresh_calls);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = oauth_listener.accept().await {
                refresh_calls_srv.fetch_add(1, Ordering::SeqCst);
                let _ = read_http_request(&mut stream).await;
                let body = json!({
                    "access_token": fresh_jwt_srv,
                    "refresh_token": "rt_fresh_401_retry",
                    "expires_in": 3600
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        let codex_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind codex");
        let codex_addr = codex_listener.local_addr().expect("codex addr");
        let stale_auth = format!("Bearer {stale_jwt}");
        let fresh_auth = format!("Bearer {fresh_jwt}");
        let stale_jwt_srv = stale_jwt.clone();
        tokio::spawn(async move {
            for step in 0..2 {
                if let Ok((mut stream, _)) = codex_listener.accept().await
                    && let Some((_, headers, _)) = read_http_request(&mut stream).await
                {
                    if step == 0 {
                        assert_eq!(
                            headers.get("authorization").map(String::as_str),
                            Some(stale_auth.as_str())
                        );
                        let err_body = format!("token expired for Bearer {stale_jwt_srv}");
                        let resp = format!(
                            "HTTP/1.1 401 Unauthorized\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err_body}",
                            err_body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    } else {
                        assert_eq!(
                            headers.get("authorization").map(String::as_str),
                            Some(fresh_auth.as_str())
                        );
                        let sse = "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"output\":[{\"type\":\"message\",\"content\":[{\"type\":\"output_text\",\"text\":\"Recovered after 401\"}]}],\"usage\":{\"input_tokens\":50,\"output_tokens\":10}}}\n\n";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
                            sse.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                    let _ = stream.shutdown().await;
                }
            }
        });

        let relay = AgentLlmRelay::new(&AgentLlmConfig {
            provider: "codex".to_owned(),
            base_url: format!("http://{codex_addr}/backend-api/codex"),
            model: "gpt-6.3-astra".to_owned(),
            reasoning_effort: Some("high".to_owned()),
            api_key: String::new(),
            oauth: Some(AgentLlmOAuthConfig {
                access_token: stale_jwt.clone(),
                refresh_token: "rt_stale_401".to_owned(),
                expires_at_unix: Timestamp::now().as_second() + 3600,
                account_id: "acct_401_test".to_owned(),
            }),
        })
        .expect("build codex relay")
        .with_oauth_token_endpoint(format!("http://{oauth_addr}/oauth/token"), "app_test_client")
        .with_retry_base_backoff(Duration::ZERO);

        let payload = relay
            .complete(TunnelLlmCompleteRequest {
                messages: vec![json!({"role": "user", "content": "Hello"})],
                tools: Vec::new(),
                tool_choice: None,
                temperature: None,
                max_tokens: None,
                model: None,
                prompt_cache_key: None,
            })
            .await;

        match payload {
            TunnelPayload::LlmComplete(res) => {
                assert_eq!(res.content.as_deref(), Some("Recovered after 401"));
                assert_eq!(res.timing.as_ref().map(|t| t.retry_count), Some(1));
            }
            other => panic!("expected recovery after 401 refresh, got {other:?}"),
        }
        assert_eq!(refresh_calls.load(Ordering::SeqCst), 1);

        // 403 Forbidden must return actionable subscription message with zero leaked tokens/account IDs.
        let secret_jwt = make_test_jwt("acct_secret_403_xyz");
        let err_body = format!("forbidden for account acct_secret_403_xyz with Bearer {secret_jwt} and rt_403_secret");
        let (bad_url, _) = spawn_one_shot_http_server(403, "Forbidden", err_body).await;
        let forbidden_relay = AgentLlmRelay::new(&AgentLlmConfig {
            provider: "chatgpt".to_owned(),
            base_url: bad_url,
            model: "gpt-5.4".to_owned(),
            reasoning_effort: None,
            api_key: String::new(),
            oauth: Some(AgentLlmOAuthConfig {
                access_token: secret_jwt.clone(),
                refresh_token: "rt_403_secret".to_owned(),
                expires_at_unix: Timestamp::now().as_second() + 3600,
                account_id: "acct_secret_403_xyz".to_owned(),
            }),
        })
        .expect("build 403 relay")
        .with_retry_base_backoff(Duration::ZERO);

        match forbidden_relay
            .complete(TunnelLlmCompleteRequest {
                messages: vec![json!({"role": "user", "content": "Hi"})],
                tools: Vec::new(),
                tool_choice: None,
                temperature: None,
                max_tokens: None,
                model: None,
                prompt_cache_key: None,
            })
            .await
        {
            TunnelPayload::Error(err) => {
                assert_eq!(err.code, "llm_transport");
                assert!(err.message.contains("403"));
                assert!(err.message.contains("login-openai"));
                assert!(!err.message.contains(&secret_jwt), "JWT leaked: {}", err.message);
                assert!(
                    !err.message.contains("rt_403_secret"),
                    "refresh_token leaked: {}",
                    err.message
                );
                assert!(
                    !err.message.contains("acct_secret_403_xyz"),
                    "account_id leaked: {}",
                    err.message
                );
            }
            other => panic!("expected 403 error payload, got {other:?}"),
        }

        // Oversized Codex SSE stream is rejected cleanly with llm_invalid_response.
        let huge_sse = format!(
            "event: response.output_text.delta\ndata: {{\"type\":\"response.output_text.delta\",\"delta\":\"{}\"}}\n\n",
            "a".repeat(2048)
        );
        let (huge_url, _) = spawn_one_shot_http_server(200, "OK", huge_sse).await;
        let capped_relay = AgentLlmRelay::new(&AgentLlmConfig {
            provider: "openai-codex".to_owned(),
            base_url: huge_url,
            model: "gpt-6.3-astra".to_owned(),
            reasoning_effort: None,
            api_key: String::new(),
            oauth: Some(AgentLlmOAuthConfig {
                access_token: fresh_jwt,
                refresh_token: "rt_cap".to_owned(),
                expires_at_unix: Timestamp::now().as_second() + 3600,
                account_id: "acct_cap".to_owned(),
            }),
        })
        .expect("build capped relay")
        .with_max_response_bytes(256)
        .with_retry_base_backoff(Duration::ZERO);

        match capped_relay
            .complete(TunnelLlmCompleteRequest {
                messages: vec![json!({"role": "user", "content": "Hi"})],
                tools: Vec::new(),
                tool_choice: None,
                temperature: None,
                max_tokens: None,
                model: None,
                prompt_cache_key: None,
            })
            .await
        {
            TunnelPayload::Error(err) => {
                assert_eq!(err.code, "llm_invalid_response");
                assert!(err.message.contains("exceeded maximum size"));
            }
            other => panic!("expected size-cap error for Codex SSE, got {other:?}"),
        }

        // Truncated SSE stream (no response.completed) MUST NOT return Ok; returns Truncated.
        let truncated_sse = concat!(
            "event: response.created\n",
            "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_trunc\"}}\n\n",
            "event: response.output_text.delta\n",
            "data: {\"type\":\"response.output_text.delta\",\"delta\":\"Half-finished\"}\n\n"
        );
        assert!(matches!(
            parse_codex_sse_response(truncated_sse),
            Err(CodexSseError::Truncated(_))
        ));

        // JWT followed by sentence-ending period or ellipsis MUST still be redacted.
        let sample_jwt = make_test_jwt("acct_sentence_end");
        let sanitized = sanitize_relay_error(&format!("Invalid token {sample_jwt}."), "", None);
        assert!(
            !sanitized.contains(&sample_jwt),
            "JWT before period leaked: {sanitized}"
        );
        assert_eq!(sanitized, "Invalid token [REDACTED].");
    }

    #[tokio::test]
    async fn codex_oauth_refresh_completes_and_persists_even_when_caller_rpc_is_cancelled() {
        let dir = std::env::temp_dir().join(format!(
            "kb_agent_codex_cancel_refresh_{}_{}",
            std::process::id(),
            Timestamp::now().as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let cfg_path = dir.join("config.json");

        let old_jwt = make_test_jwt("acct_cancel_test");
        let rotated_jwt = make_test_jwt("acct_cancel_test");
        let rotated_jwt_srv = rotated_jwt.clone();

        let oauth_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind oauth mock");
        let oauth_addr = oauth_listener.local_addr().expect("oauth addr");
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = oauth_listener.accept().await {
                let _ = read_http_request(&mut stream).await;
                tokio::time::sleep(Duration::from_millis(80)).await;
                let body = json!({
                    "access_token": rotated_jwt_srv,
                    "refresh_token": "rt_survives_rpc_cancel",
                    "expires_in": 3600
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        let llm_cfg = AgentLlmConfig {
            provider: "openai-codex".to_owned(),
            base_url: "http://127.0.0.1:9/backend-api/codex".to_owned(),
            model: "gpt-6.3-astra".to_owned(),
            reasoning_effort: Some("medium".to_owned()),
            api_key: String::new(),
            oauth: Some(AgentLlmOAuthConfig {
                access_token: old_jwt,
                refresh_token: "rt_before_cancel".to_owned(),
                expires_at_unix: Timestamp::now().as_second() - 60,
                account_id: "acct_cancel_test".to_owned(),
            }),
        };
        save_config(
            &cfg_path,
            &AgentConfig {
                server: "https://kb.example.com".to_owned(),
                token: "kbr_live_cancel_test".to_owned(),
                vault_path: dir.clone(),
                mounts: Vec::new(),
                previously_synced: false,
                llm: Some(llm_cfg.clone()),
                embeddings: None,
                auto_update: None,
                ingest_mode: None,
                as_of_no_mtime_fallback: None,
                adaptation: None,
            },
        )
        .expect("save initial config");

        let relay = AgentLlmRelay::new(&llm_cfg)
            .expect("build relay")
            .with_config_path(cfg_path.clone())
            .with_oauth_token_endpoint(format!("http://{oauth_addr}/oauth/token"), "app_test_client")
            .with_retry_base_backoff(Duration::ZERO);

        // Start RPC and cancel it after 20ms (while the 80ms /oauth/token request is in flight).
        let cancelled = tokio::time::timeout(
            Duration::from_millis(20),
            relay.complete(TunnelLlmCompleteRequest {
                messages: vec![json!({"role": "user", "content": "Cancel me"})],
                tools: Vec::new(),
                tool_choice: None,
                temperature: None,
                max_tokens: None,
                model: None,
                prompt_cache_key: None,
            }),
        )
        .await;
        assert!(cancelled.is_err(), "outer RPC future should time out / be cancelled");

        // Wait for the detached refresh task to finish and verify rotated refresh_token was NOT lost!
        for _ in 0..30 {
            let loaded = load_config(&cfg_path).expect("load config");
            if loaded
                .llm
                .as_ref()
                .and_then(|l| l.oauth.as_ref())
                .is_some_and(|o| o.refresh_token == "rt_survives_rpc_cancel")
            {
                assert_eq!(loaded.llm.unwrap().oauth.unwrap().access_token, rotated_jwt);
                let _ = std::fs::remove_dir_all(&dir);
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("detached OAuth refresh did not persist rotated refresh_token after RPC cancellation");
    }

    #[tokio::test]
    async fn update_settings_mutates_relay_live_and_persists_atomically_without_touching_secrets() {
        let dir = std::env::temp_dir().join(format!(
            "kb_agent_live_llm_switch_{}_{}",
            std::process::id(),
            Timestamp::now().as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let cfg_path = dir.join("config.json");

        // 1. Codex OAuth relay: update model + reasoning_effort live and verify upstream payload & 0600 config.json
        let captured_codex_body: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
        let captured_codex_srv = Arc::clone(&captured_codex_body);
        let codex_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind codex mock");
        let codex_addr = codex_listener.local_addr().expect("codex addr");
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = codex_listener.accept().await
                && let Some((_, _, body_bytes)) = read_http_request(&mut stream).await
            {
                let json_body: Value = serde_json::from_slice(&body_bytes).expect("valid codex json");
                *captured_codex_srv.lock().await = Some(json_body);
                let sse = "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"model\":\"gpt-5.4\",\"output\":[{\"type\":\"message\",\"content\":[{\"type\":\"output_text\",\"text\":\"Switched!\"}]}],\"usage\":{\"input_tokens\":10,\"output_tokens\":2}}}\n\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
                    sse.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        let access_jwt = make_test_jwt("acct_live_switch");
        let codex_llm = AgentLlmConfig {
            provider: "openai-codex".to_owned(),
            base_url: format!("http://{codex_addr}/backend-api/codex"),
            model: "gpt-6.3-astra".to_owned(),
            reasoning_effort: None,
            api_key: String::new(),
            oauth: Some(AgentLlmOAuthConfig {
                access_token: access_jwt.clone(),
                refresh_token: "rt_preserved_secret_999".to_owned(),
                expires_at_unix: Timestamp::now().as_second() + 3600,
                account_id: "acct_live_switch".to_owned(),
            }),
        };
        save_config(
            &cfg_path,
            &AgentConfig {
                server: "https://kb.example.com".to_owned(),
                token: "kbr_live_preserved_agent_token".to_owned(),
                vault_path: dir.clone(),
                mounts: Vec::new(),
                previously_synced: true,
                llm: Some(codex_llm.clone()),
                embeddings: None,
                auto_update: Some(false),
                ingest_mode: None,
                as_of_no_mtime_fallback: None,
                adaptation: None,
            },
        )
        .expect("save codex config");

        let relay = AgentLlmRelay::new(&codex_llm)
            .expect("build codex relay")
            .with_config_path(cfg_path.clone())
            .with_retry_base_backoff(Duration::ZERO);
        let cloned_relay = relay.clone();
        assert_eq!(relay.metadata().model.as_deref(), Some("gpt-6.3-astra"));
        assert_eq!(relay.metadata().reasoning_effort.as_deref(), Some("medium"));

        // Invalid model / reasoning effort must fail without mutating memory or disk.
        assert!(relay.update_settings("bad model with spaces", Some("high")).is_err());
        assert!(relay.update_settings("gpt-5.4", Some("turbo")).is_err());
        assert_eq!(relay.metadata().model.as_deref(), Some("gpt-6.3-astra"));
        assert_eq!(relay.metadata().reasoning_effort.as_deref(), Some("medium"));

        // Valid live switch updates both clones in memory AND persists atomically to config.json.
        let updated = relay
            .update_settings("gpt-5.4", Some("xhigh"))
            .expect("live update succeeds");
        assert_eq!(updated.model.as_deref(), Some("gpt-5.4"));
        assert_eq!(updated.reasoning_effort.as_deref(), Some("xhigh"));
        assert_eq!(cloned_relay.metadata(), updated);

        // Next completion uses the new model and reasoning.effort with zero restart.
        let payload = cloned_relay
            .complete(TunnelLlmCompleteRequest {
                messages: vec![json!({"role": "user", "content": "Hello"})],
                tools: Vec::new(),
                tool_choice: None,
                temperature: None,
                max_tokens: None,
                model: None,
                prompt_cache_key: None,
            })
            .await;
        assert!(matches!(payload, TunnelPayload::LlmComplete(_)));
        let sent = captured_codex_body.lock().await.clone().expect("captured codex body");
        assert_eq!(sent["model"].as_str(), Some("gpt-5.4"));
        assert_eq!(sent["reasoning"], json!({ "effort": "xhigh" }));

        let reloaded = load_config(&cfg_path).expect("reload config");
        assert_eq!(reloaded.token, "kbr_live_preserved_agent_token");
        assert_eq!(reloaded.auto_update, Some(false));
        let reloaded_llm = reloaded.llm.expect("llm present");
        assert_eq!(reloaded_llm.model, "gpt-5.4");
        assert_eq!(reloaded_llm.reasoning_effort.as_deref(), Some("xhigh"));
        let oauth = reloaded_llm.oauth.expect("oauth preserved");
        assert_eq!(oauth.access_token, access_jwt);
        assert_eq!(oauth.refresh_token, "rt_preserved_secret_999");
        assert_eq!(oauth.account_id, "acct_live_switch");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // 2. API-key provider (DeepSeek): preserves api_key untouched and keeps reasoning_effort None.
        let ds_cfg_path = dir.join("deepseek-config.json");
        let ds_llm = AgentLlmConfig {
            provider: "deepseek".to_owned(),
            base_url: "https://api.deepseek.com/v1".to_owned(),
            model: "deepseek-chat".to_owned(),
            reasoning_effort: None,
            api_key: "sk-deepseek-preserved-key-123".to_owned(),
            oauth: None,
        };
        save_config(
            &ds_cfg_path,
            &AgentConfig {
                server: "https://kb.example.com".to_owned(),
                token: "kbr_live_ds_token".to_owned(),
                vault_path: dir.clone(),
                mounts: Vec::new(),
                previously_synced: false,
                llm: Some(ds_llm.clone()),
                embeddings: None,
                auto_update: Some(true),
                ingest_mode: None,
                as_of_no_mtime_fallback: None,
                adaptation: None,
            },
        )
        .expect("save deepseek config");

        let ds_relay = AgentLlmRelay::new(&ds_llm)
            .expect("build deepseek relay")
            .with_config_path(ds_cfg_path.clone());
        let ds_updated = ds_relay
            .update_settings("deepseek-reasoner", None)
            .expect("switch deepseek model");
        assert_eq!(ds_updated.model.as_deref(), Some("deepseek-reasoner"));
        assert_eq!(ds_updated.reasoning_effort, None);

        let ds_reloaded = load_config(&ds_cfg_path).expect("reload deepseek config");
        let ds_reloaded_llm = ds_reloaded.llm.expect("ds llm present");
        assert_eq!(ds_reloaded_llm.model, "deepseek-reasoner");
        assert_eq!(ds_reloaded_llm.api_key, "sk-deepseek-preserved-key-123");
        assert_eq!(ds_reloaded_llm.reasoning_effort, None);

        // 3. Env-var provider override must NOT overwrite another provider's config.json model
        let ollama_override_relay = AgentLlmRelay::new(&AgentLlmConfig {
            provider: "ollama".to_owned(),
            base_url: "http://127.0.0.1:11434/v1".to_owned(),
            model: "qwen2.5:14b".to_owned(),
            reasoning_effort: None,
            api_key: String::new(),
            oauth: None,
        })
        .expect("build ollama relay")
        .with_config_path(ds_cfg_path.clone());
        let ollama_meta = ollama_override_relay
            .update_settings("llama3.3:70b", None)
            .expect("update in-memory ollama relay");
        assert_eq!(ollama_meta.model.as_deref(), Some("llama3.3:70b"));
        let ds_untouched = load_config(&ds_cfg_path).expect("reload deepseek config after mismatch");
        assert_eq!(
            ds_untouched.llm.expect("ds llm").model,
            "deepseek-reasoner",
            "mismatched provider on disk must not be overwritten"
        );

        // 4. Missing config path returns typed PersistFailed with zero local path leakage
        let missing_cfg_path = dir.join("missing-subdir-secret-name").join("config.json");
        let bad_disk_relay = AgentLlmRelay::new(&ds_llm)
            .expect("build relay")
            .with_config_path(missing_cfg_path);
        let persist_err = bad_disk_relay
            .update_settings("deepseek-v4-pro", None)
            .expect_err("missing config file must fail persistence");
        assert_eq!(persist_err, UpdateLlmSettingsError::PersistFailed);
        assert!(
            !persist_err.to_string().contains("missing-subdir-secret-name"),
            "persist error must never leak local filesystem paths"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn codex_responses_sends_honest_originator_user_agent_and_optional_residency_header() {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        let make_jwt_with_residency = |account_id: &str, residency: Option<&str>| {
            let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","typ":"JWT"}"#);
            let mut auth_claim = json!({ "chatgpt_account_id": account_id });
            if let Some(res) = residency {
                auth_claim["chatgpt_data_residency"] = json!(res);
            }
            let body = URL_SAFE_NO_PAD.encode(
                json!({
                    "sub": "user_header_test",
                    "https://api.openai.com/auth": auth_claim
                })
                .to_string()
                .as_bytes(),
            );
            format!("{header}.{body}.sig")
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock codex");
        let addr = listener.local_addr().expect("addr");
        let seen_headers = Arc::new(Mutex::new(Vec::<HashMap<String, String>>::new()));
        let seen_headers_srv = Arc::clone(&seen_headers);

        tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((mut stream, _)) = listener.accept().await
                    && let Some((_, headers, _)) = read_http_request(&mut stream).await
                {
                    seen_headers_srv.lock().await.push(headers);
                    let sse = "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"output\":[{\"type\":\"message\",\"content\":[{\"type\":\"output_text\",\"text\":\"ok\"}]}],\"usage\":{\"input_tokens\":5,\"output_tokens\":1}}}\n\n";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
                        sse.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                }
            }
        });

        let req = TunnelLlmCompleteRequest {
            model: None,
            messages: vec![json!({"role": "user", "content": "ping"})],
            tools: Vec::new(),
            tool_choice: None,
            temperature: None,
            max_tokens: None,
            prompt_cache_key: None,
        };

        // 1. JWT with chatgpt_data_residency -> forwards x-openai-internal-codex-residency
        let relay_with_res = AgentLlmRelay::new(&AgentLlmConfig {
            provider: "openai-codex".to_owned(),
            base_url: format!("http://{addr}/backend-api/codex"),
            model: "gpt-6.3-astra".to_owned(),
            reasoning_effort: Some("medium".to_owned()),
            api_key: String::new(),
            oauth: Some(AgentLlmOAuthConfig {
                access_token: make_jwt_with_residency("acct_hdr_eu", Some("eu")),
                refresh_token: "rt_hdr_1".to_owned(),
                expires_at_unix: Timestamp::now().as_second() + 3600,
                account_id: "acct_hdr_eu".to_owned(),
            }),
        })
        .expect("build relay with residency");
        assert!(matches!(
            relay_with_res.complete(req.clone()).await,
            TunnelPayload::LlmComplete(_)
        ));

        // 2. JWT without residency -> omits x-openai-internal-codex-residency
        let relay_without_res = AgentLlmRelay::new(&AgentLlmConfig {
            provider: "openai-codex".to_owned(),
            base_url: format!("http://{addr}/backend-api/codex"),
            model: "gpt-6.3-astra".to_owned(),
            reasoning_effort: Some("medium".to_owned()),
            api_key: String::new(),
            oauth: Some(AgentLlmOAuthConfig {
                access_token: make_jwt_with_residency("acct_hdr_plain", None),
                refresh_token: "rt_hdr_2".to_owned(),
                expires_at_unix: Timestamp::now().as_second() + 3600,
                account_id: "acct_hdr_plain".to_owned(),
            }),
        })
        .expect("build relay without residency");
        assert!(matches!(
            relay_without_res.complete(req).await,
            TunnelPayload::LlmComplete(_)
        ));

        let captured = seen_headers.lock().await;
        assert_eq!(captured.len(), 2);

        let expected_ua = format!("kb-rag-agent/{AGENT_VERSION}");
        assert_eq!(captured[0].get("originator").map(String::as_str), Some("kb-rag-agent"));
        assert_ne!(captured[0].get("originator").map(String::as_str), Some("codex_cli_rs"));
        assert_eq!(
            captured[0].get("user-agent").map(String::as_str),
            Some(expected_ua.as_str())
        );
        assert_eq!(
            captured[0].get("chatgpt-account-id").map(String::as_str),
            Some("acct_hdr_eu")
        );
        assert_eq!(
            captured[0].get("x-openai-internal-codex-residency").map(String::as_str),
            Some("eu")
        );

        assert_eq!(captured[1].get("originator").map(String::as_str), Some("kb-rag-agent"));
        assert_eq!(captured[1].get("x-openai-internal-codex-residency"), None);
    }

    #[test]
    fn build_request_body_gates_reasoning_max_tokens_openai_temperature_and_outbound_reasoning_content() {
        let make_req = |assistant_msg: Value, max_tokens: Option<u32>| TunnelLlmCompleteRequest {
            messages: vec![
                json!({"role": "system", "content": "You are KB-RAG."}),
                json!({"role": "user", "content": "What was revenue?"}),
                assistant_msg,
                json!({
                    "role": "tool",
                    "tool_call_id": "call_1",
                    "name": "search_notes",
                    "content": "1. finance/fy2024.md"
                }),
            ],
            tools: vec![json!({"type": "function", "function": {"name": "search_notes"}})],
            tool_choice: None,
            temperature: Some(0.0),
            max_tokens,
            model: None,
            prompt_cache_key: None,
        };

        let assistant_with_rc = |rc: Value| {
            json!({
                "role": "assistant",
                "content": null,
                "reasoning_content": rc,
                "tool_calls": [{
                    "id": "call_1",
                    "type": "function",
                    "function": { "name": "search_notes", "arguments": "{\"query\":\"revenue\"}" }
                }]
            })
        };
        let assistant_without_rc = json!({
            "role": "assistant",
            "content": null,
            "tool_calls": [{
                "id": "call_1",
                "type": "function",
                "function": { "name": "search_notes", "arguments": "{\"query\":\"revenue\"}" }
            }]
        });

        // 1. DeepSeek thinking models: max_tokens >= 8192 (even if caller asks for None or 4096),
        // preserves temperature, preserves non-empty & empty reasoning_content, strips null, never synthesizes absent.
        let ds_relay = AgentLlmRelay::new(&AgentLlmConfig {
            provider: "deepseek".to_owned(),
            base_url: "https://api.deepseek.com/v1".to_owned(),
            model: "deepseek-reasoner".to_owned(),
            reasoning_effort: None,
            api_key: "sk-ds".to_owned(),
            oauth: None,
        })
        .expect("deepseek relay");

        for model in ["deepseek-reasoner", "deepseek-v4-pro"] {
            for requested_cap in [None, Some(4096)] {
                let body = ds_relay.build_request_body(
                    &make_req(assistant_with_rc(json!("step 1 think")), requested_cap),
                    model,
                );
                assert_eq!(body["max_tokens"].as_u64(), Some(8192), "model={model}");
                assert!(body.get("max_completion_tokens").is_none());
                assert_eq!(body["temperature"].as_f64(), Some(0.0));
                assert_eq!(body["messages"][2]["reasoning_content"].as_str(), Some("step 1 think"));
            }

            // Respects higher caller-requested cap above 8192.
            let high_cap = ds_relay.build_request_body(&make_req(assistant_without_rc.clone(), Some(16384)), model);
            assert_eq!(high_cap["max_tokens"].as_u64(), Some(16384));

            // Empty string reasoning_content is preserved for DeepSeek thinking models.
            let empty_rc = ds_relay.build_request_body(&make_req(assistant_with_rc(json!("")), Some(4096)), model);
            assert_eq!(empty_rc["messages"][2]["reasoning_content"].as_str(), Some(""));

            // Null reasoning_content is stripped; absent reasoning_content is never synthesized.
            let null_rc = ds_relay.build_request_body(&make_req(assistant_with_rc(Value::Null), Some(4096)), model);
            assert!(null_rc["messages"][2].get("reasoning_content").is_none());

            let absent_rc = ds_relay.build_request_body(&make_req(assistant_without_rc.clone(), Some(4096)), model);
            assert!(absent_rc["messages"][2].get("reasoning_content").is_none());
        }

        // 2. OpenAI fixed-temperature reasoning models on api.openai.com: omit temperature,
        // set max_completion_tokens >= 8192, omit max_tokens.
        let oai_relay = AgentLlmRelay::new(&AgentLlmConfig {
            provider: "openai".to_owned(),
            base_url: "https://api.openai.com/v1".to_owned(),
            model: "o4-mini".to_owned(),
            reasoning_effort: None,
            api_key: "sk-oai".to_owned(),
            oauth: None,
        })
        .expect("openai relay");

        for model in ["o1", "o3-mini", "o4-mini", "gpt-5", "gpt-5.4"] {
            let body = oai_relay.build_request_body(&make_req(assistant_without_rc.clone(), Some(4096)), model);
            assert!(body.get("temperature").is_none(), "{model} must omit temperature");
            assert!(body.get("max_tokens").is_none(), "{model} must omit max_tokens");
            assert_eq!(
                body["max_completion_tokens"].as_u64(),
                Some(8192),
                "{model} must use max_completion_tokens >= 8192"
            );
        }

        // OpenRouter openai/o4-mini keeps temperature and uses max_tokens >= 8192.
        let or_relay = AgentLlmRelay::new(&AgentLlmConfig {
            provider: "openrouter".to_owned(),
            base_url: "https://openrouter.ai/api/v1".to_owned(),
            model: "openai/o4-mini".to_owned(),
            reasoning_effort: None,
            api_key: "sk-or".to_owned(),
            oauth: None,
        })
        .expect("openrouter relay");
        let or_body =
            or_relay.build_request_body(&make_req(assistant_without_rc.clone(), Some(4096)), "openai/o4-mini");
        assert_eq!(or_body["temperature"].as_f64(), Some(0.0));
        assert_eq!(or_body["max_tokens"].as_u64(), Some(8192));
        assert!(or_body.get("max_completion_tokens").is_none());

        // 3. Non-thinking models keep 4096 ceiling and strip null/empty reasoning_content.
        for (provider, url, model, api_key) in [
            ("deepseek", "https://api.deepseek.com/v1", "deepseek-chat", "sk-ds"),
            ("openai", "https://api.openai.com/v1", "gpt-4o-mini", "sk-oai"),
            (
                "qwen",
                "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
                "qwen-flash",
                "sk-qwen",
            ),
            ("glm", "https://open.bigmodel.cn/api/paas/v4", "glm-4.7-flash", "sk-glm"),
            ("ollama", "http://127.0.0.1:11434/v1", "qwen2.5:14b", ""),
        ] {
            let relay = AgentLlmRelay::new(&AgentLlmConfig {
                provider: provider.to_owned(),
                base_url: url.to_owned(),
                model: model.to_owned(),
                reasoning_effort: None,
                api_key: api_key.to_owned(),
                oauth: None,
            })
            .expect("build non-thinking relay");

            let body_null = relay.build_request_body(&make_req(assistant_with_rc(Value::Null), None), model);
            assert_eq!(body_null["max_tokens"].as_u64(), Some(4096));
            assert_eq!(body_null["temperature"].as_f64(), Some(0.0));
            assert!(
                body_null["messages"][2].get("reasoning_content").is_none(),
                "{model} on {url} must strip null reasoning_content"
            );

            let body_empty = relay.build_request_body(&make_req(assistant_with_rc(json!("")), Some(4096)), model);
            assert!(
                body_empty["messages"][2].get("reasoning_content").is_none(),
                "{model} on {url} must strip empty reasoning_content"
            );

            let body_absent = relay.build_request_body(&make_req(assistant_without_rc.clone(), Some(4096)), model);
            assert!(body_absent["messages"][2].get("reasoning_content").is_none());
        }

        // 4. Codex OAuth Responses API never leaks reasoning_content into input items.
        let codex_body = build_codex_responses_body(
            &make_req(assistant_with_rc(json!("CANARY_CODEX_NO_LEAK")), Some(4096)),
            "gpt-5.3-codex",
            Some("medium"),
        );
        let codex_serialized = serde_json::to_string(&codex_body).expect("serialize codex body");
        assert!(!codex_serialized.contains("CANARY_CODEX_NO_LEAK"));
        assert!(!codex_serialized.contains("reasoning_content"));
    }

    #[test]
    fn parse_openai_response_extracts_reasoning_content_and_ignores_null_or_missing() {
        let with_rc = json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": null,
                    "reasoning_content": "Inspect FY2024 note first.",
                    "tool_calls": [{
                        "id": "call_1",
                        "type": "function",
                        "function": { "name": "search_notes", "arguments": "{\"query\":\"10-K\"}" }
                    }]
                }
            }],
            "usage": { "prompt_tokens": 100, "completion_tokens": 35 }
        })
        .to_string();
        let parsed = parse_openai_response(&with_rc).expect("parse with reasoning_content");
        assert_eq!(parsed.content, None);
        assert_eq!(parsed.reasoning_content.as_deref(), Some("Inspect FY2024 note first."));
        assert_eq!(parsed.tool_calls.len(), 1);

        let empty_rc = json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": "Done",
                    "reasoning_content": ""
                }
            }],
            "usage": { "prompt_tokens": 12, "completion_tokens": 4 }
        })
        .to_string();
        let parsed_empty = parse_openai_response(&empty_rc).expect("parse empty reasoning_content");
        assert_eq!(parsed_empty.reasoning_content.as_deref(), Some(""));

        let null_rc = json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": "Done",
                    "reasoning_content": null
                }
            }],
            "usage": { "prompt_tokens": 12, "completion_tokens": 4 }
        })
        .to_string();
        let parsed_null = parse_openai_response(&null_rc).expect("parse null reasoning_content");
        assert_eq!(parsed_null.reasoning_content, None);

        let missing_rc = json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": "Done"
                }
            }],
            "usage": { "prompt_tokens": 12, "completion_tokens": 4 }
        })
        .to_string();
        let parsed_missing = parse_openai_response(&missing_rc).expect("parse missing reasoning_content");
        assert_eq!(parsed_missing.reasoning_content, None);
    }

    #[tokio::test]
    async fn relay_multiturn_mock_http_roundtrips_deepseek_thinking_without_400_or_persistence() {
        let dir = std::env::temp_dir().join(format!(
            "kb_agent_relay_reasoning_{}_{}",
            std::process::id(),
            Timestamp::now().as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let cfg_path = dir.join("config.json");

        for model in ["deepseek-reasoner", "deepseek-v4-pro"] {
            let canary_turn1 = format!("CANARY_RELAY_THINK_T1_{model}");
            let canary_turn2 = format!("CANARY_RELAY_THINK_T2_{model}");

            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind listener");
            let addr = listener.local_addr().expect("local_addr");
            let captured_bodies = Arc::new(Mutex::new(Vec::<Value>::new()));
            let captured_srv = Arc::clone(&captured_bodies);
            let turn_counter = Arc::new(AtomicUsize::new(0));
            let turn_srv = Arc::clone(&turn_counter);
            let c1 = canary_turn1.clone();
            let c2 = canary_turn2.clone();

            tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let Some((_, _, body_bytes)) = read_http_request(&mut stream).await else {
                        continue;
                    };
                    let req_json: Value = serde_json::from_slice(&body_bytes).unwrap_or(Value::Null);
                    captured_srv.lock().await.push(req_json.clone());
                    let turn = turn_srv.fetch_add(1, Ordering::SeqCst);

                    // Mimic DeepSeek thinking API strict check: any assistant message with tool_calls
                    // MUST include string reasoning_content, otherwise return HTTP 400.
                    let missing_rc = req_json.get("messages").and_then(Value::as_array).is_some_and(|msgs| {
                        msgs.iter().any(|m| {
                            m.get("role").and_then(Value::as_str) == Some("assistant")
                                && m.get("tool_calls")
                                    .and_then(Value::as_array)
                                    .is_some_and(|t| !t.is_empty())
                                && m.get("reasoning_content").and_then(Value::as_str).is_none()
                        })
                    });

                    let (status, reason, resp_body) = if missing_rc {
                        (
                            400,
                            "Bad Request",
                            json!({
                                "error": {
                                    "message": "Missing reasoning_content field in the assistant message at message index 2"
                                }
                            })
                            .to_string(),
                        )
                    } else if turn == 0 {
                        (
                            200,
                            "OK",
                            json!({
                                "choices": [{
                                    "message": {
                                        "role": "assistant",
                                        "content": null,
                                        "reasoning_content": c1,
                                        "tool_calls": [{
                                            "id": "call_ds_1",
                                            "type": "function",
                                            "function": {
                                                "name": "search_notes",
                                                "arguments": "{\"query\":\"FY2024 net income\"}"
                                            }
                                        }]
                                    }
                                }],
                                "usage": { "prompt_tokens": 150, "prompt_cache_hit_tokens": 0, "completion_tokens": 40 }
                            })
                            .to_string(),
                        )
                    } else {
                        (
                            200,
                            "OK",
                            json!({
                                "choices": [{
                                    "message": {
                                        "role": "assistant",
                                        "content": "Net income was $1,250M [E1].",
                                        "reasoning_content": c2
                                    }
                                }],
                                "usage": { "prompt_tokens": 220, "prompt_cache_hit_tokens": 150, "completion_tokens": 30 }
                            })
                            .to_string(),
                        )
                    };

                    let resp = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                }
            });

            let llm_cfg = AgentLlmConfig {
                provider: "deepseek".to_owned(),
                base_url: format!("http://{addr}/v1"),
                model: model.to_owned(),
                reasoning_effort: None,
                api_key: "sk-ds-relay-test-key".to_owned(),
                oauth: None,
            };
            save_config(
                &cfg_path,
                &AgentConfig {
                    server: "https://kb.example.com".to_owned(),
                    token: "kbr_live_test_token_1234".to_owned(),
                    vault_path: dir.clone(),
                    mounts: Vec::new(),
                    previously_synced: false,
                    llm: Some(llm_cfg.clone()),
                    embeddings: None,
                    auto_update: Some(true),
                    ingest_mode: None,
                    as_of_no_mtime_fallback: None,
                    adaptation: None,
                },
            )
            .expect("save temp config");

            let relay = AgentLlmRelay::new(&llm_cfg)
                .expect("build relay")
                .with_config_path(cfg_path.clone())
                .with_retry_base_backoff(Duration::ZERO);

            // Turn 1: server sends user question, relay returns tool_call + ephemeral reasoning_content.
            let turn1_payload = relay
                .complete(TunnelLlmCompleteRequest {
                    messages: vec![
                        json!({"role": "system", "content": "You are KB-RAG."}),
                        json!({"role": "user", "content": "What was FY2024 net income?"}),
                    ],
                    tools: vec![json!({"type": "function", "function": {"name": "search_notes"}})],
                    tool_choice: None,
                    temperature: Some(0.0),
                    max_tokens: Some(4096),
                    model: None,
                    prompt_cache_key: None,
                })
                .await;

            let turn1_res = match turn1_payload {
                TunnelPayload::LlmComplete(res) => res,
                other => panic!("expected Turn 1 LlmComplete for {model}, got {other:?}"),
            };
            assert_eq!(turn1_res.reasoning_content.as_deref(), Some(canary_turn1.as_str()));
            assert_eq!(turn1_res.tool_calls.len(), 1);
            assert_eq!(turn1_res.tool_calls[0].id, "call_ds_1");

            // Turn 2: server replays assistant tool_call with reasoning_content + tool result.
            let turn2_payload = relay
                .complete(TunnelLlmCompleteRequest {
                    messages: vec![
                        json!({"role": "system", "content": "You are KB-RAG."}),
                        json!({"role": "user", "content": "What was FY2024 net income?"}),
                        json!({
                            "role": "assistant",
                            "content": turn1_res.content,
                            "reasoning_content": turn1_res.reasoning_content,
                            "tool_calls": [{
                                "id": "call_ds_1",
                                "type": "function",
                                "function": {
                                    "name": "search_notes",
                                    "arguments": turn1_res.tool_calls[0].arguments.to_string()
                                }
                            }]
                        }),
                        json!({
                            "role": "tool",
                            "tool_call_id": "call_ds_1",
                            "name": "search_notes",
                            "content": "finance/fy2024.md: Net income was $1,250M."
                        }),
                    ],
                    tools: vec![json!({"type": "function", "function": {"name": "search_notes"}})],
                    tool_choice: None,
                    temperature: Some(0.0),
                    max_tokens: Some(4096),
                    model: None,
                    prompt_cache_key: None,
                })
                .await;

            let turn2_res = match turn2_payload {
                TunnelPayload::LlmComplete(res) => res,
                other => panic!("expected Turn 2 LlmComplete (no HTTP 400) for {model}, got {other:?}"),
            };
            assert_eq!(turn2_res.content.as_deref(), Some("Net income was $1,250M [E1]."));
            assert_eq!(turn2_res.reasoning_content.as_deref(), Some(canary_turn2.as_str()));

            let recorded = captured_bodies.lock().await;
            assert_eq!(recorded.len(), 2);
            assert_eq!(recorded[0]["max_tokens"].as_u64(), Some(8192));
            assert_eq!(recorded[1]["max_tokens"].as_u64(), Some(8192));
            assert_eq!(
                recorded[1]["messages"][2]["reasoning_content"].as_str(),
                Some(canary_turn1.as_str())
            );

            // Zero-retention & zero-leak checks: Debug (relay & result), metadata, and persisted
            // config.json never contain reasoning_content.
            let dbg = format!("{relay:?}");
            let turn1_dbg = format!("{turn1_res:?}");
            let turn2_dbg = format!("{turn2_res:?}");
            let meta_json = serde_json::to_string(&relay.metadata()).expect("serialize metadata");
            let saved_cfg_text = std::fs::read_to_string(&cfg_path).expect("read config.json");
            for needle in [canary_turn1.as_str(), canary_turn2.as_str()] {
                assert!(!dbg.contains(needle), "reasoning_content leaked into relay Debug");
                assert!(
                    !turn1_dbg.contains(needle),
                    "reasoning_content leaked into Turn 1 Debug"
                );
                assert!(
                    !turn2_dbg.contains(needle),
                    "reasoning_content leaked into Turn 2 Debug"
                );
                assert!(!meta_json.contains(needle), "reasoning_content leaked into metadata");
                assert!(
                    !saved_cfg_text.contains(needle),
                    "reasoning_content persisted into config.json"
                );
            }
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn relay_multiturn_mock_http_non_thinking_model_omits_reasoning_content_and_keeps_4096_cap() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind listener");
        let addr = listener.local_addr().expect("local_addr");
        let captured_bodies = Arc::new(Mutex::new(Vec::<Value>::new()));
        let captured_srv = Arc::clone(&captured_bodies);
        let turn_counter = Arc::new(AtomicUsize::new(0));
        let turn_srv = Arc::clone(&turn_counter);

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let Some((_, _, body_bytes)) = read_http_request(&mut stream).await else {
                    continue;
                };
                let req_json: Value = serde_json::from_slice(&body_bytes).unwrap_or(Value::Null);
                captured_srv.lock().await.push(req_json);
                let turn = turn_srv.fetch_add(1, Ordering::SeqCst);

                let resp_body = if turn == 0 {
                    json!({
                        "choices": [{
                            "message": {
                                "role": "assistant",
                                "content": null,
                                "tool_calls": [{
                                    "id": "call_chat_1",
                                    "type": "function",
                                    "function": { "name": "search_notes", "arguments": "{\"query\":\"q\"}" }
                                }]
                            }
                        }],
                        "usage": { "prompt_tokens": 50, "completion_tokens": 15 }
                    })
                    .to_string()
                } else {
                    json!({
                        "choices": [{
                            "message": {
                                "role": "assistant",
                                "content": "Plain chat answer."
                            }
                        }],
                        "usage": { "prompt_tokens": 80, "completion_tokens": 10 }
                    })
                    .to_string()
                };

                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        let relay = AgentLlmRelay::new(&AgentLlmConfig {
            provider: "deepseek".to_owned(),
            base_url: format!("http://{addr}/v1"),
            model: "deepseek-chat".to_owned(),
            reasoning_effort: None,
            api_key: "sk-ds-chat".to_owned(),
            oauth: None,
        })
        .expect("build chat relay")
        .with_retry_base_backoff(Duration::ZERO);

        let t1 = relay
            .complete(TunnelLlmCompleteRequest {
                messages: vec![json!({"role": "user", "content": "Hi"})],
                tools: vec![json!({"type": "function", "function": {"name": "search_notes"}})],
                tool_choice: None,
                temperature: Some(0.0),
                max_tokens: Some(4096),
                model: None,
                prompt_cache_key: None,
            })
            .await;
        match t1 {
            TunnelPayload::LlmComplete(res) => assert_eq!(res.reasoning_content, None),
            other => panic!("expected LlmComplete, got {other:?}"),
        }

        let t2 = relay
            .complete(TunnelLlmCompleteRequest {
                messages: vec![
                    json!({"role": "user", "content": "Hi"}),
                    json!({
                        "role": "assistant",
                        "content": null,
                        "reasoning_content": "",
                        "tool_calls": [{
                            "id": "call_chat_1",
                            "type": "function",
                            "function": { "name": "search_notes", "arguments": "{\"query\":\"q\"}" }
                        }]
                    }),
                    json!({
                        "role": "tool",
                        "tool_call_id": "call_chat_1",
                        "name": "search_notes",
                        "content": "hit"
                    }),
                ],
                tools: vec![json!({"type": "function", "function": {"name": "search_notes"}})],
                tool_choice: None,
                temperature: Some(0.0),
                max_tokens: Some(4096),
                model: None,
                prompt_cache_key: None,
            })
            .await;
        match t2 {
            TunnelPayload::LlmComplete(res) => {
                assert_eq!(res.content.as_deref(), Some("Plain chat answer."));
                assert_eq!(res.reasoning_content, None);
            }
            other => panic!("expected LlmComplete, got {other:?}"),
        }

        let recorded = captured_bodies.lock().await;
        assert_eq!(recorded.len(), 2);
        for req in recorded.iter() {
            assert_eq!(req["max_tokens"].as_u64(), Some(4096));
            for msg in req["messages"].as_array().expect("messages array") {
                assert!(
                    msg.get("reasoning_content").is_none(),
                    "non-thinking model must not receive reasoning_content: {msg}"
                );
            }
        }
    }

    #[test]
    fn parse_openai_response_extracts_reasoning_tokens_across_providers() {
        // OpenAI / DeepSeek chat completions with completion_tokens_details.reasoning_tokens
        let openai_raw = json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": "Final answer.",
                    "reasoning_content": "Internal chain of thought"
                }
            }],
            "usage": {
                "prompt_tokens": 300,
                "prompt_cache_hit_tokens": 120,
                "prompt_cache_miss_tokens": 180,
                "completion_tokens": 450,
                "completion_tokens_details": {
                    "reasoning_tokens": 310
                }
            }
        })
        .to_string();
        let parsed = parse_openai_response(&openai_raw).expect("parse openai response");
        assert_eq!(parsed.usage.prompt_tokens, 300);
        assert_eq!(parsed.usage.cached_prompt_tokens, 120);
        assert_eq!(parsed.usage.completion_tokens, 450);
        assert_eq!(parsed.usage.reasoning_tokens, 310);

        // Top-level reasoning_tokens fallback
        let top_level_raw = json!({
            "choices": [{
                "message": { "role": "assistant", "content": "OK" }
            }],
            "usage": {
                "prompt_tokens": 50,
                "completion_tokens": 90,
                "reasoning_tokens": 64
            }
        })
        .to_string();
        let parsed_top = parse_openai_response(&top_level_raw).expect("parse top-level reasoning_tokens");
        assert_eq!(parsed_top.usage.reasoning_tokens, 64);

        // Legacy payload without reasoning_tokens defaults to 0
        let legacy_raw = json!({
            "choices": [{
                "message": { "role": "assistant", "content": "Plain" }
            }],
            "usage": {
                "prompt_tokens": 40,
                "completion_tokens": 12
            }
        })
        .to_string();
        let parsed_legacy = parse_openai_response(&legacy_raw).expect("parse legacy usage");
        assert_eq!(parsed_legacy.usage.reasoning_tokens, 0);
    }

    #[test]
    fn parse_codex_responses_sse_and_usage_extracts_reasoning_tokens() {
        let sse = concat!(
            "event: response.output_text.delta\n",
            "data: {\"type\":\"response.output_text.delta\",\"delta\":\"Grounded answer.\"}\n\n",
            "event: response.completed\n",
            "data: {\"type\":\"response.completed\",\"response\":{\"model\":\"gpt-6.3-astra\",\"usage\":{\"input_tokens\":1000,\"input_tokens_details\":{\"cached_tokens\":600},\"output_tokens\":420,\"output_tokens_details\":{\"reasoning_tokens\":295}},\"output\":[]}}\n\n",
        );
        let parsed = parse_codex_sse_response(sse).expect("parse codex sse");
        assert_eq!(parsed.content.as_deref(), Some("Grounded answer."));
        assert_eq!(parsed.usage.prompt_tokens, 1000);
        assert_eq!(parsed.usage.cached_prompt_tokens, 600);
        assert_eq!(parsed.usage.completion_tokens, 420);
        assert_eq!(parsed.usage.reasoning_tokens, 295);

        let fallback_usage = parse_responses_usage(&json!({
            "input_tokens": 100,
            "output_tokens": 50
        }));
        assert_eq!(fallback_usage.reasoning_tokens, 0);
    }

    #[tokio::test]
    async fn codex_oauth_proactive_refresh_invokes_callback_without_writing_config() {
        let dir = std::env::temp_dir().join(format!(
            "kb_agent_codex_cb_proactive_{}_{}",
            std::process::id(),
            Timestamp::now().as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let cfg_path = dir.join("config.json");

        let initial_jwt = make_test_jwt("acct_cb_initial");
        let refreshed_jwt = make_test_jwt("acct_cb_refreshed");

        let refresh_count = Arc::new(AtomicUsize::new(0));
        let refresh_count_srv = Arc::clone(&refresh_count);
        let refreshed_jwt_srv = refreshed_jwt.clone();
        let oauth_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind oauth mock");
        let oauth_addr = oauth_listener.local_addr().expect("oauth addr");
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = oauth_listener.accept().await {
                let count = refresh_count_srv.fetch_add(1, Ordering::SeqCst);
                let _ = read_http_request(&mut stream).await;
                tokio::time::sleep(Duration::from_millis(30)).await;
                let body = json!({
                    "access_token": refreshed_jwt_srv,
                    "refresh_token": format!("rt_cb_rotated_{count}"),
                    "expires_in": 3600
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        let codex_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind codex mock");
        let codex_addr = codex_listener.local_addr().expect("codex addr");
        let expected_jwt = refreshed_jwt.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = codex_listener.accept().await {
                let (_, headers, _) = read_http_request(&mut stream).await.expect("codex request");
                assert_eq!(
                    headers.get("authorization").map(String::as_str),
                    Some(format!("Bearer {expected_jwt}").as_str()),
                    "expected rotated bearer token in Codex request"
                );
                let sse = concat!(
                    "event: response.output_text.delta\n",
                    "data: {\"type\":\"response.output_text.delta\",\"delta\":\"Callback persisted.\"}\n\n",
                    "event: response.completed\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":50,\"output_tokens\":10},\"output\":[]}}\n\n",
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
                    sse.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        let llm_cfg = AgentLlmConfig {
            provider: "openai-codex".to_owned(),
            base_url: format!("http://{codex_addr}/backend-api/codex"),
            model: "gpt-6.3-astra".to_owned(),
            reasoning_effort: Some("medium".to_owned()),
            api_key: String::new(),
            oauth: Some(AgentLlmOAuthConfig {
                access_token: initial_jwt,
                refresh_token: "rt_cb_initial".to_owned(),
                expires_at_unix: Timestamp::now().as_second() - 120,
                account_id: "acct_cb_initial".to_owned(),
            }),
        };

        // Write a secret-free config.json to disk (mimicking Desktop's stripped config) and do NOT
        // attach config_path to the relay; verify it remains completely free of secrets.
        let mut secret_free_llm = llm_cfg.clone();
        secret_free_llm.oauth = None;
        save_config(
            &cfg_path,
            &AgentConfig {
                server: String::new(),
                token: String::new(),
                vault_path: dir.clone(),
                mounts: Vec::new(),
                previously_synced: false,
                llm: Some(secret_free_llm),
                embeddings: None,
                auto_update: None,
                ingest_mode: None,
                as_of_no_mtime_fallback: None,
                adaptation: None,
            },
        )
        .expect("save secret-free config");

        let captured: Arc<std::sync::Mutex<Vec<AgentLlmOAuthConfig>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
        let captured_cb = Arc::clone(&captured);
        let callback: OAuthRefreshCallback = Arc::new(move |refreshed| {
            captured_cb.lock().expect("capture mutex").push(refreshed.clone());
            Ok(())
        });

        let relay = Arc::new(
            AgentLlmRelay::new(&llm_cfg)
                .expect("build codex relay")
                .with_on_oauth_refreshed(callback)
                .with_oauth_token_endpoint(format!("http://{oauth_addr}/oauth/token"), "app_test_client")
                .with_retry_base_backoff(Duration::ZERO),
        );
        assert!(format!("{relay:?}").contains("has_oauth_refresh_callback: true"));

        let mut handles = Vec::new();
        for _ in 0..2 {
            let r = Arc::clone(&relay);
            handles.push(tokio::spawn(async move {
                r.complete(TunnelLlmCompleteRequest {
                    messages: vec![json!({"role": "user", "content": "Hello"})],
                    tools: Vec::new(),
                    tool_choice: None,
                    temperature: None,
                    max_tokens: None,
                    model: None,
                    prompt_cache_key: None,
                })
                .await
            }));
        }
        for h in handles {
            match h.await.expect("join rpc") {
                TunnelPayload::LlmComplete(res) => assert_eq!(res.content.as_deref(), Some("Callback persisted.")),
                other => panic!("expected LlmComplete, got {other:?}"),
            }
        }

        assert_eq!(refresh_count.load(Ordering::SeqCst), 1, "single-flight refresh once");
        let saved = captured.lock().expect("captured lock");
        assert_eq!(saved.len(), 1, "callback must fire exactly once per refresh");
        assert_eq!(saved[0].access_token, refreshed_jwt);
        assert_eq!(saved[0].refresh_token, "rt_cb_rotated_0");
        assert_eq!(saved[0].account_id, "acct_cb_refreshed");
        assert!(saved[0].expires_at_unix > Timestamp::now().as_second() + 3000);

        let disk_raw = std::fs::read_to_string(&cfg_path).expect("read config.json");
        assert!(
            !disk_raw.contains("rt_cb_rotated_0"),
            "config.json must stay secret-free"
        );
        assert!(!disk_raw.contains(&refreshed_jwt), "config.json must stay secret-free");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn codex_oauth_401_refresh_invokes_callback_and_tolerates_callback_error() {
        let stale_jwt = make_test_jwt("acct_401_cb");
        let rotated_jwt = make_test_jwt("acct_401_cb");

        let oauth_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind oauth mock");
        let oauth_addr = oauth_listener.local_addr().expect("oauth addr");
        let rotated_jwt_oauth = rotated_jwt.clone();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = oauth_listener.accept().await {
                let _ = read_http_request(&mut stream).await;
                let body = json!({
                    "access_token": rotated_jwt_oauth,
                    "refresh_token": "rt_after_401_cb",
                    "expires_in": 3600
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        let codex_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind codex mock");
        let codex_addr = codex_listener.local_addr().expect("codex addr");
        let rotated_jwt_codex = rotated_jwt.clone();
        tokio::spawn(async move {
            let mut seen = 0usize;
            while let Ok((mut stream, _)) = codex_listener.accept().await {
                seen += 1;
                let (_, headers, _) = read_http_request(&mut stream).await.expect("codex request");
                let resp = if seen == 1 {
                    let body = r#"{"error":{"message":"invalid token"}}"#;
                    format!(
                        "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else {
                    assert_eq!(
                        headers.get("authorization").map(String::as_str),
                        Some(format!("Bearer {rotated_jwt_codex}").as_str()),
                        "expected rotated bearer token on retry"
                    );
                    let sse = concat!(
                        "event: response.output_text.delta\n",
                        "data: {\"type\":\"response.output_text.delta\",\"delta\":\"Recovered after 401.\"}\n\n",
                        "event: response.completed\n",
                        "data: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":10,\"output_tokens\":5},\"output\":[]}}\n\n",
                    );
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
                        sse.len()
                    )
                };
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        let captured: Arc<std::sync::Mutex<Vec<AgentLlmOAuthConfig>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
        let captured_cb = Arc::clone(&captured);
        let callback: OAuthRefreshCallback = Arc::new(move |refreshed| {
            captured_cb.lock().expect("capture mutex").push(refreshed.clone());
            // Return an error to verify persistence failures are logged best-effort and never break completion.
            anyhow::bail!("simulated keychain locked for {}", refreshed.refresh_token);
        });

        let relay = AgentLlmRelay::new(&AgentLlmConfig {
            provider: "openai-codex".to_owned(),
            base_url: format!("http://{codex_addr}/backend-api/codex"),
            model: "gpt-6.3-astra".to_owned(),
            reasoning_effort: Some("medium".to_owned()),
            api_key: String::new(),
            oauth: Some(AgentLlmOAuthConfig {
                access_token: stale_jwt,
                refresh_token: "rt_before_401_cb".to_owned(),
                // Not expired yet so completion hits Codex first and triggers 401 refresh.
                expires_at_unix: Timestamp::now().as_second() + 3600,
                account_id: "acct_401_cb".to_owned(),
            }),
        })
        .expect("build codex relay")
        .with_on_oauth_refreshed(callback)
        .with_oauth_token_endpoint(format!("http://{oauth_addr}/oauth/token"), "app_test_client")
        .with_retry_base_backoff(Duration::ZERO);

        match relay
            .complete(TunnelLlmCompleteRequest {
                messages: vec![json!({"role": "user", "content": "Retry on 401"})],
                tools: Vec::new(),
                tool_choice: None,
                temperature: None,
                max_tokens: None,
                model: None,
                prompt_cache_key: None,
            })
            .await
        {
            TunnelPayload::LlmComplete(res) => {
                assert_eq!(res.content.as_deref(), Some("Recovered after 401."));
            }
            other => panic!("expected LlmComplete after 401 refresh, got {other:?}"),
        }

        let saved = captured.lock().expect("captured lock");
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].access_token, rotated_jwt);
        assert_eq!(saved[0].refresh_token, "rt_after_401_cb");
    }

    #[tokio::test]
    async fn codex_oauth_refresh_callback_runs_even_when_caller_rpc_is_cancelled() {
        let old_jwt = make_test_jwt("acct_cb_cancel");
        let rotated_jwt = make_test_jwt("acct_cb_cancel");
        let rotated_jwt_srv = rotated_jwt.clone();

        let oauth_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind oauth mock");
        let oauth_addr = oauth_listener.local_addr().expect("oauth addr");
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = oauth_listener.accept().await {
                let _ = read_http_request(&mut stream).await;
                tokio::time::sleep(Duration::from_millis(80)).await;
                let body = json!({
                    "access_token": rotated_jwt_srv,
                    "refresh_token": "rt_cb_survives_cancel",
                    "expires_in": 3600
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        let captured: Arc<std::sync::Mutex<Option<AgentLlmOAuthConfig>>> = Arc::new(std::sync::Mutex::new(None));
        let captured_cb = Arc::clone(&captured);
        let callback: OAuthRefreshCallback = Arc::new(move |refreshed| {
            *captured_cb.lock().expect("capture mutex") = Some(refreshed.clone());
            Ok(())
        });

        let relay = AgentLlmRelay::new(&AgentLlmConfig {
            provider: "openai-codex".to_owned(),
            base_url: "http://127.0.0.1:9/backend-api/codex".to_owned(),
            model: "gpt-6.3-astra".to_owned(),
            reasoning_effort: Some("medium".to_owned()),
            api_key: String::new(),
            oauth: Some(AgentLlmOAuthConfig {
                access_token: old_jwt,
                refresh_token: "rt_cb_before_cancel".to_owned(),
                expires_at_unix: Timestamp::now().as_second() - 60,
                account_id: "acct_cb_cancel".to_owned(),
            }),
        })
        .expect("build relay")
        .with_on_oauth_refreshed(callback)
        .with_oauth_token_endpoint(format!("http://{oauth_addr}/oauth/token"), "app_test_client")
        .with_retry_base_backoff(Duration::ZERO);

        let cancelled = tokio::time::timeout(
            Duration::from_millis(20),
            relay.complete(TunnelLlmCompleteRequest {
                messages: vec![json!({"role": "user", "content": "Cancel me"})],
                tools: Vec::new(),
                tool_choice: None,
                temperature: None,
                max_tokens: None,
                model: None,
                prompt_cache_key: None,
            }),
        )
        .await;
        assert!(cancelled.is_err(), "outer RPC future should time out / be cancelled");

        for _ in 0..30 {
            if let Some(refreshed) = captured.lock().expect("capture lock").clone() {
                assert_eq!(refreshed.access_token, rotated_jwt);
                assert_eq!(refreshed.refresh_token, "rt_cb_survives_cancel");
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("detached OAuth refresh did not invoke on_oauth_refreshed callback after RPC cancellation");
    }
}
