use std::fmt;
use std::io::{self, BufRead, Write};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jiff::Timestamp;
use rand::Rng;
use reqwest::{Client, StatusCode, Url, redirect::Policy};
use serde::{Deserialize, Deserializer, Serialize, de};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::client::AGENT_VERSION;
use crate::config::{AgentLlmOAuthConfig, OPENAI_CODEX_DEFAULT_MODEL, OPENAI_CODEX_DEFAULT_REASONING_EFFORT};
use crate::llm_relay::sanitize_relay_error_with_secrets;
use crate::updater::is_running_in_docker;

pub const DEFAULT_CODEX_ISSUER: &str = "https://auth.openai.com";
pub const DEFAULT_CODEX_AUTHORIZE_URL: &str = "https://auth.openai.com/oauth/authorize";
pub const DEFAULT_CODEX_TOKEN_URL: &str = "https://auth.openai.com/oauth/token";
pub const CODEX_DEVICE_VERIFICATION_PATH: &str = "/codex/device";
pub const CODEX_DEVICE_USERCODE_PATH: &str = "/api/accounts/deviceauth/usercode";
pub const CODEX_DEVICE_TOKEN_PATH: &str = "/api/accounts/deviceauth/token";
pub const CODEX_DEVICE_CALLBACK_PATH: &str = "/deviceauth/callback";
/// Public OAuth 2.0 client ID for OpenAI Codex login (shared by `openai/codex`, OpenCode,
/// Hermes Agent, and OpenHands). Override via `KB_RAG_OPENAI_OAUTH_CLIENT_ID` if needed.
pub const DEFAULT_CODEX_CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";
pub const CODEX_OAUTH_CLIENT_ID_ENV: &str = "KB_RAG_OPENAI_OAUTH_CLIENT_ID";
pub const CODEX_OAUTH_REDIRECT_URI: &str = "http://localhost:1455/auth/callback";
pub const CODEX_OAUTH_CALLBACK_HOST: &str = "127.0.0.1";
pub const CODEX_OAUTH_CALLBACK_PORT: u16 = 1455;
pub const CODEX_OAUTH_CALLBACK_PATH: &str = "/auth/callback";
pub const CODEX_OAUTH_SCOPES: &str = "openid profile email offline_access";
/// Honest third-party harness originator sent on OAuth authorize requests and Codex `/responses`
/// calls. Per `openai/codex` (`is_first_party_originator`), `codex_cli_rs` is reserved for
/// first-party OpenAI CLI clients, while third-party harnesses (OpenCode `"opencode"`, Hermes
/// Agent `"hermes-agent"`, OpenHands `"openhands"`) identify themselves honestly.
pub const CODEX_OAUTH_ORIGINATOR: &str = "kb-rag-agent";
/// Optional workspace residency header derived from the Codex OAuth JWT (matching `openai/codex`
/// and Hermes Agent `codex_account_headers`) so residency-enforced workspaces succeed.
pub const CODEX_RESIDENCY_HEADER: &str = "x-openai-internal-codex-residency";
pub const CODEX_OAUTH_REFRESH_LEEWAY_SECS: i64 = 60;
pub const DEFAULT_OAUTH_CALLBACK_TIMEOUT: Duration = Duration::from_secs(300);
pub const DEFAULT_DEVICE_CODE_TIMEOUT: Duration = Duration::from_secs(15 * 60);
pub const DEFAULT_DEVICE_POLL_INTERVAL_SECS: u64 = 5;

const OPENAI_AUTH_JWT_CLAIM: &str = "https://api.openai.com/auth";
const DEFAULT_TOKEN_TTL_SECS: i64 = 3600;
const MAX_OAUTH_TOKEN_RESPONSE_BYTES: usize = 256 * 1024;
const MAX_CALLBACK_REQUEST_BYTES: usize = 16 * 1024;
const PER_CONN_READ_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_DEVICE_POLL_CONSECUTIVE_TRANSPORT_ERRORS: usize = 5;

/// Resolve the OAuth 2.0 public client ID, allowing `KB_RAG_OPENAI_OAUTH_CLIENT_ID` override
/// for future official partner client registration without recompiling.
#[must_use]
pub fn resolved_client_id() -> String {
    std::env::var(CODEX_OAUTH_CLIENT_ID_ENV)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && s.bytes().all(|b| (0x21..=0x7e).contains(&b)))
        .unwrap_or_else(|| DEFAULT_CODEX_CLIENT_ID.to_owned())
}

/// RFC 7636 PKCE verifier + S256 challenge pair (verifier redacted in `Debug`).
#[derive(Clone, PartialEq, Eq)]
pub struct PkceChallenge {
    pub verifier: String,
    pub challenge: String,
}

impl fmt::Debug for PkceChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PkceChallenge")
            .field("verifier", &"[REDACTED]")
            .field("challenge", &self.challenge)
            .finish()
    }
}

/// Generate a cryptographically random PKCE verifier (64 random bytes -> 86 URL-safe base64 chars)
/// and its `S256` challenge.
#[must_use]
pub fn generate_pkce() -> PkceChallenge {
    let mut random_bytes = [0u8; 64];
    rand::rng().fill_bytes(&mut random_bytes);
    let verifier = URL_SAFE_NO_PAD.encode(random_bytes);
    let challenge = pkce_s256_challenge(&verifier);
    PkceChallenge { verifier, challenge }
}

/// Compute the RFC 7636 `S256` challenge `BASE64URL-NOPAD(SHA256(verifier))`.
#[must_use]
pub fn pkce_s256_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// Generate a cryptographically random 256-bit CSRF `state` token (64 lowercase hex characters).
#[must_use]
pub fn generate_state() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Build the OpenAI / ChatGPT OAuth 2.0 PKCE authorization URL.
pub fn build_authorize_url(
    authorize_endpoint: &str,
    client_id: &str,
    redirect_uri: &str,
    pkce_challenge: &str,
    state: &str,
) -> Result<String> {
    let url = Url::parse_with_params(
        authorize_endpoint,
        &[
            ("response_type", "code"),
            ("client_id", client_id),
            ("redirect_uri", redirect_uri),
            ("scope", CODEX_OAUTH_SCOPES),
            ("code_challenge", pkce_challenge),
            ("code_challenge_method", "S256"),
            ("state", state),
            ("id_token_add_organizations", "true"),
            ("codex_cli_simplified_flow", "true"),
            ("originator", CODEX_OAUTH_ORIGINATOR),
        ],
    )
    .context("failed to build OpenAI OAuth authorize URL")?;
    Ok(url.into())
}

/// Constant-time equality check for CSRF `state` tokens.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Parse and strictly validate an OAuth redirect URL, path+query, or raw query string against the
/// expected CSRF `state`, returning the authorization `code`.
pub fn parse_callback_redirect(raw_input: &str, expected_state: &str) -> Result<String> {
    let trimmed = raw_input.trim();
    if trimmed.is_empty() {
        bail!("callback URL cannot be empty");
    }

    let parsed = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        Url::parse(trimmed).context("invalid OAuth callback URL")?
    } else if trimmed.starts_with('/') {
        Url::parse(&format!("http://localhost{trimmed}")).context("invalid OAuth callback path")?
    } else if trimmed.starts_with('?') {
        Url::parse(&format!("http://localhost{CODEX_OAUTH_CALLBACK_PATH}{trimmed}"))
            .context("invalid OAuth callback query")?
    } else if let Some((_, query)) = trimmed.split_once('?') {
        Url::parse(&format!("http://localhost{CODEX_OAUTH_CALLBACK_PATH}?{query}"))
            .context("invalid OAuth callback URL query")?
    } else if trimmed.contains("code=") || trimmed.contains("error=") || trimmed.contains("state=") {
        Url::parse(&format!("http://localhost{CODEX_OAUTH_CALLBACK_PATH}?{trimmed}"))
            .context("invalid OAuth callback query parameters")?
    } else {
        bail!("expected a redirected callback URL containing ?code=...&state=...");
    };

    let mut code: Option<String> = None;
    let mut state: Option<String> = None;
    let mut oauth_error: Option<String> = None;
    let mut oauth_error_desc: Option<String> = None;

    for (k, v) in parsed.query_pairs() {
        match k.as_ref() {
            "code" if !v.trim().is_empty() => code = Some(v.into_owned()),
            "state" if !v.trim().is_empty() => state = Some(v.into_owned()),
            "error" if !v.trim().is_empty() => oauth_error = Some(v.into_owned()),
            "error_description" if !v.trim().is_empty() => oauth_error_desc = Some(v.into_owned()),
            _ => {}
        }
    }

    if let Some(err) = oauth_error {
        if let Some(desc) = oauth_error_desc {
            bail!("OpenAI sign-in was rejected ({err}): {desc}");
        }
        bail!("OpenAI sign-in was rejected ({err})");
    }

    let received_state = state.context("OAuth callback is missing required `state` parameter")?;
    if !constant_time_eq(received_state.as_bytes(), expected_state.as_bytes()) {
        bail!("OAuth CSRF `state` mismatch — aborting login for security; please try signing in again");
    }

    let auth_code = code.context("OAuth callback is missing authorization `code` parameter")?;
    Ok(auth_code)
}

/// Decode the payload segment of a JWT (without verifying external signatures) as JSON.
fn decode_jwt_payload(jwt: &str) -> Result<Value> {
    let mut parts = jwt.trim().split('.');
    let _header = parts.next().context("JWT is missing header segment")?;
    let payload_b64 = parts.next().context("JWT is missing payload segment")?;
    let _sig = parts.next().context("JWT is missing signature segment")?;
    if parts.next().is_some() {
        bail!("JWT has unexpected extra segments");
    }

    let unpadded = payload_b64.trim_end_matches('=');
    let bytes = URL_SAFE_NO_PAD
        .decode(unpadded.as_bytes())
        .context("failed to base64url-decode JWT payload")?;
    serde_json::from_slice(&bytes).context("JWT payload is not valid JSON")
}

/// Extract `chatgpt_account_id` from the JWT `https://api.openai.com/auth` claim.
pub fn extract_chatgpt_account_id(jwt: &str) -> Result<String> {
    let payload = decode_jwt_payload(jwt)?;
    let account_id = payload
        .get(OPENAI_AUTH_JWT_CLAIM)
        .and_then(|claim| claim.get("chatgpt_account_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .context("JWT is missing `https://api.openai.com/auth.chatgpt_account_id` claim")?;
    Ok(account_id.to_owned())
}

/// Extract numeric `exp` claim (Unix seconds) from a JWT if present.
#[must_use]
pub fn extract_jwt_exp(jwt: &str) -> Option<i64> {
    decode_jwt_payload(jwt)
        .ok()?
        .get("exp")
        .and_then(Value::as_i64)
        .filter(|&exp| exp > 0)
}

/// Extract optional workspace residency (`chatgpt_data_residency` or fallback
/// `chatgpt_compute_residency`) from the JWT `https://api.openai.com/auth` claim.
///
/// Returns `None` when absent, malformed, or containing non-header-safe characters.
#[must_use]
pub fn extract_chatgpt_residency(jwt: &str) -> Option<String> {
    let payload = decode_jwt_payload(jwt).ok()?;
    let auth_claim = payload.get(OPENAI_AUTH_JWT_CLAIM)?;
    let raw = auth_claim
        .get("chatgpt_data_residency")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            auth_claim
                .get("chatgpt_compute_residency")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })?;
    if raw.len() > 64 || !raw.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return None;
    }
    Some(raw.to_owned())
}

/// Build an HTTP client suitable for OAuth token exchange/refresh (redirects disabled).
pub fn build_oauth_http_client() -> Result<Client> {
    crate::ensure_rustls_crypto_provider();
    Client::builder()
        .redirect(Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .user_agent(format!("kb-rag-agent/{AGENT_VERSION}"))
        .build()
        .context("failed to build OAuth HTTP client")
}

#[derive(Deserialize)]
struct OAuthTokenResponse {
    access_token: Option<String>,
    refresh_token: Option<String>,
    id_token: Option<String>,
    expires_in: Option<i64>,
}

/// Active OpenAI Codex OAuth Device Code authorization session (`device_auth_id` redacted in `Debug`).
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceCodeSession {
    pub verification_url: String,
    pub user_code: String,
    pub device_auth_id: String,
    pub interval_secs: u64,
}

impl fmt::Debug for DeviceCodeSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceCodeSession")
            .field("verification_url", &self.verification_url)
            .field("user_code", &self.user_code)
            .field("device_auth_id", &"[REDACTED]")
            .field("interval_secs", &self.interval_secs)
            .finish()
    }
}

/// Authorization code + server-issued PKCE verifier returned when Device Code polling succeeds
/// (both fields redacted in `Debug`).
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceAuthCodeResponse {
    pub authorization_code: String,
    pub code_verifier: String,
}

impl fmt::Debug for DeviceAuthCodeResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceAuthCodeResponse")
            .field("authorization_code", &"[REDACTED]")
            .field("code_verifier", &"[REDACTED]")
            .finish()
    }
}

#[derive(Serialize)]
struct DeviceUserCodeRequest<'a> {
    client_id: &'a str,
}

#[derive(Deserialize)]
struct DeviceUserCodeResponse {
    device_auth_id: Option<String>,
    user_code: Option<String>,
    usercode: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_u64_or_string")]
    interval: Option<u64>,
}

#[derive(Serialize)]
struct DeviceTokenPollRequest<'a> {
    device_auth_id: &'a str,
    user_code: &'a str,
}

#[derive(Deserialize)]
struct RawDeviceAuthCodeResponse {
    authorization_code: Option<String>,
    code_verifier: Option<String>,
}

fn deserialize_optional_u64_or_string<'de, D>(deserializer: D) -> std::result::Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StringOrU64 {
        U64(u64),
        String(String),
    }

    let opt = Option::<StringOrU64>::deserialize(deserializer)?;
    match opt {
        None => Ok(None),
        Some(StringOrU64::U64(v)) => Ok(Some(v)),
        Some(StringOrU64::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                trimmed
                    .parse::<u64>()
                    .map(Some)
                    .map_err(|_| de::Error::custom(format!("invalid device poll interval: {trimmed}")))
            }
        }
    }
}

/// Pure decision helper matching `openai/codex` (`device_login.rs`): prefer Device Code flow when
/// running over SSH, inside Docker/containers, or on headless Linux without a display server.
#[must_use]
pub fn should_prefer_device_code(is_ssh: bool, is_docker: bool, is_linux_headless: bool) -> bool {
    is_ssh || is_docker || is_linux_headless
}

/// Detect whether the current process environment should automatically prefer OpenAI Device Code
/// login instead of attempting a local desktop browser loopback callback.
#[must_use]
pub fn prefer_device_code_flow() -> bool {
    let is_ssh = ["SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"]
        .iter()
        .any(|var| std::env::var_os(var).is_some_and(|v| !v.is_empty()));
    let is_docker = is_running_in_docker();
    let is_linux_headless = cfg!(target_os = "linux")
        && !["DISPLAY", "WAYLAND_DISPLAY"]
            .iter()
            .any(|var| std::env::var_os(var).is_some_and(|v| !v.is_empty()));
    should_prefer_device_code(is_ssh, is_docker, is_linux_headless)
}

/// Request a one-time OpenAI Codex Device Code (`POST {issuer}/api/accounts/deviceauth/usercode`).
pub async fn request_device_code(http: &Client, issuer: &str, client_id: &str) -> Result<DeviceCodeSession> {
    let base = issuer.trim_end_matches('/');
    let url = format!("{base}{CODEX_DEVICE_USERCODE_PATH}");
    let resp = http
        .post(&url)
        .json(&DeviceUserCodeRequest { client_id })
        .send()
        .await
        .map_err(|err| anyhow!("OpenAI device code request failed: {}", err.without_url()))?;

    let status = resp.status();
    let body = read_bounded_oauth_body(resp).await?;
    if !status.is_success() {
        if status == StatusCode::NOT_FOUND {
            bail!(
                "OpenAI device code login is not enabled on this endpoint (HTTP 404). \
                 Use browser sign-in or `kb-rag-agent login-openai --manual` instead."
            );
        }
        let safe = sanitize_relay_error_with_secrets(&body, &[client_id], Some(&url));
        if status == StatusCode::TOO_MANY_REQUESTS {
            bail!("OpenAI rate-limited device code login requests (HTTP 429). Wait a moment and retry. ({safe})");
        }
        bail!("OpenAI device code request failed (HTTP {status}): {safe}");
    }

    let parsed: DeviceUserCodeResponse =
        serde_json::from_str(&body).context("failed to parse OpenAI device code JSON response")?;
    let device_auth_id = parsed
        .device_auth_id
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .context("OpenAI device code response missing device_auth_id")?;
    let user_code = parsed
        .user_code
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .or_else(|| parsed.usercode.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()))
        .context("OpenAI device code response missing user_code")?;
    let interval_secs = parsed.interval.unwrap_or(DEFAULT_DEVICE_POLL_INTERVAL_SECS).max(1);

    Ok(DeviceCodeSession {
        verification_url: format!("{base}{CODEX_DEVICE_VERIFICATION_PATH}"),
        user_code,
        device_auth_id,
        interval_secs,
    })
}

fn parse_retry_after_secs(headers: &reqwest::header::HeaderMap) -> Option<u64> {
    headers
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|secs| secs.clamp(1, 60))
}

/// Poll `POST {issuer}/api/accounts/deviceauth/token` until OpenAI issues an authorization code
/// (HTTP `403` and `404` indicate the user has not completed browser authorization yet; HTTP `429`
/// backs off via `Retry-After` or doubled interval).
pub async fn poll_device_authorization_code(
    http: &Client,
    issuer: &str,
    session: &DeviceCodeSession,
    timeout: Duration,
    poll_interval_override: Option<Duration>,
) -> Result<DeviceAuthCodeResponse> {
    let base = issuer.trim_end_matches('/');
    let url = format!("{base}{CODEX_DEVICE_TOKEN_PATH}");
    let base_interval = poll_interval_override.unwrap_or_else(|| Duration::from_secs(session.interval_secs.max(1)));
    let mut current_interval = base_interval;
    let deadline = Instant::now() + timeout;
    let secrets = [session.device_auth_id.as_str(), session.user_code.as_str()];
    let mut consecutive_transport_errors: usize = 0;

    let timeout_error = || {
        anyhow!(
            "OpenAI device code authorization timed out after {}s. \
             Re-run `kb-rag-agent login-openai --device` to generate a fresh code.",
            timeout.as_secs()
        )
    };

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(timeout_error());
        }

        let poll_attempt = tokio::time::timeout(remaining, async {
            let resp = http
                .post(&url)
                .json(&DeviceTokenPollRequest {
                    device_auth_id: &session.device_auth_id,
                    user_code: &session.user_code,
                })
                .send()
                .await
                .map_err(|err| err.without_url().to_string())?;
            let status = resp.status();
            let retry_after = parse_retry_after_secs(resp.headers());
            let body = read_bounded_oauth_body(resp).await.map_err(|err| err.to_string())?;
            Ok::<(StatusCode, Option<u64>, String), String>((status, retry_after, body))
        })
        .await;

        let next_sleep = match poll_attempt {
            Err(_) => return Err(timeout_error()),
            Ok(Ok((status, retry_after, body))) => {
                consecutive_transport_errors = 0;

                if status.is_success() {
                    let parsed: RawDeviceAuthCodeResponse =
                        serde_json::from_str(&body).context("failed to parse OpenAI device token JSON response")?;
                    let authorization_code = parsed
                        .authorization_code
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty())
                        .context("OpenAI device token response missing authorization_code")?;
                    let code_verifier = parsed
                        .code_verifier
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty())
                        .context("OpenAI device token response missing code_verifier")?;
                    return Ok(DeviceAuthCodeResponse {
                        authorization_code,
                        code_verifier,
                    });
                }

                if status == StatusCode::TOO_MANY_REQUESTS {
                    current_interval = retry_after
                        .map(Duration::from_secs)
                        .unwrap_or_else(|| current_interval.saturating_mul(2).min(Duration::from_secs(30)));
                    current_interval
                } else if status == StatusCode::FORBIDDEN || status == StatusCode::NOT_FOUND {
                    current_interval = base_interval;
                    current_interval
                } else {
                    let safe = sanitize_relay_error_with_secrets(&body, &secrets, Some(&url));
                    bail!("OpenAI device code authorization failed (HTTP {status}): {safe}");
                }
            }
            Ok(Err(err_msg)) => {
                consecutive_transport_errors += 1;
                if consecutive_transport_errors >= MAX_DEVICE_POLL_CONSECUTIVE_TRANSPORT_ERRORS {
                    let safe = sanitize_relay_error_with_secrets(&err_msg, &secrets, Some(&url));
                    bail!(
                        "OpenAI device code polling failed after {consecutive_transport_errors} consecutive transport errors: {safe}"
                    );
                }
                current_interval
            }
        };

        let remaining_after = deadline.saturating_duration_since(Instant::now());
        if remaining_after.is_zero() || next_sleep >= remaining_after {
            return Err(timeout_error());
        }
        if !next_sleep.is_zero() {
            tokio::time::sleep(next_sleep).await;
        }
    }
}

/// Complete an OpenAI Codex Device Code flow against `issuer` (request user code -> invoke
/// `on_user_code` callback to display URL/code -> poll -> exchange code for OAuth tokens).
pub async fn run_device_code_flow_with_issuer<F>(
    http: &Client,
    issuer: &str,
    client_id: &str,
    timeout: Duration,
    poll_interval_override: Option<Duration>,
    on_user_code: F,
) -> Result<AgentLlmOAuthConfig>
where
    F: FnOnce(&DeviceCodeSession),
{
    let session = request_device_code(http, issuer, client_id).await?;
    on_user_code(&session);
    let auth = poll_device_authorization_code(http, issuer, &session, timeout, poll_interval_override).await?;
    let base = issuer.trim_end_matches('/');
    let token_url = format!("{base}/oauth/token");
    let redirect_uri = format!("{base}{CODEX_DEVICE_CALLBACK_PATH}");
    exchange_authorization_code(
        http,
        &token_url,
        client_id,
        &redirect_uri,
        &auth.authorization_code,
        &auth.code_verifier,
    )
    .await
}

async fn read_bounded_oauth_body(mut resp: reqwest::Response) -> Result<String> {
    if let Some(len) = resp.content_length()
        && len > MAX_OAUTH_TOKEN_RESPONSE_BYTES as u64
    {
        bail!("OAuth token response exceeded maximum size ({MAX_OAUTH_TOKEN_RESPONSE_BYTES} bytes)");
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.context("failed reading OAuth token response")? {
        if buf.len().saturating_add(chunk.len()) > MAX_OAUTH_TOKEN_RESPONSE_BYTES {
            bail!("OAuth token response exceeded maximum size ({MAX_OAUTH_TOKEN_RESPONSE_BYTES} bytes)");
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn parse_expires_at_unix(expires_in: Option<i64>, access_token: &str) -> i64 {
    let now = Timestamp::now().as_second();
    if let Some(secs) = expires_in
        && secs > 0
    {
        return now.saturating_add(secs);
    }
    if let Some(exp) = extract_jwt_exp(access_token) {
        return exp;
    }
    now.saturating_add(DEFAULT_TOKEN_TTL_SECS)
}

fn resolve_account_id_from_tokens(
    access_token: &str,
    id_token: Option<&str>,
    fallback: Option<&str>,
) -> Result<String> {
    if let Ok(id) = extract_chatgpt_account_id(access_token) {
        return Ok(id);
    }
    if let Some(id_tok) = id_token
        && let Ok(id) = extract_chatgpt_account_id(id_tok)
    {
        return Ok(id);
    }
    if let Some(existing) = fallback.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(existing.to_owned());
    }
    bail!(
        "could not extract `chatgpt_account_id` from OpenAI OAuth JWT (`{OPENAI_AUTH_JWT_CLAIM}`); ensure your ChatGPT account has Codex access"
    )
}

/// Exchange an OAuth 2.0 authorization `code` + PKCE `code_verifier` for tokens and account ID.
pub async fn exchange_authorization_code(
    http: &Client,
    token_url: &str,
    client_id: &str,
    redirect_uri: &str,
    code: &str,
    code_verifier: &str,
) -> Result<AgentLlmOAuthConfig> {
    let resp = http
        .post(token_url)
        .form(&[
            ("grant_type", "authorization_code"),
            ("client_id", client_id),
            ("code", code),
            ("code_verifier", code_verifier),
            ("redirect_uri", redirect_uri),
        ])
        .send()
        .await
        .map_err(|err| anyhow!("OAuth token exchange request failed: {}", err.without_url()))?;

    let status = resp.status();
    let body = read_bounded_oauth_body(resp).await?;
    if !status.is_success() {
        let safe = sanitize_relay_error_with_secrets(&body, &[code, code_verifier], Some(token_url));
        bail!("OpenAI OAuth token exchange failed (HTTP {status}): {safe}");
    }

    let parsed: OAuthTokenResponse =
        serde_json::from_str(&body).context("failed to parse OpenAI OAuth token exchange JSON response")?;
    let access_token = parsed
        .access_token
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .context("OpenAI OAuth token response missing access_token")?;
    let refresh_token = parsed
        .refresh_token
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .context("OpenAI OAuth token response missing refresh_token (offline_access scope required)")?;
    let expires_at_unix = parse_expires_at_unix(parsed.expires_in, &access_token);
    let account_id = resolve_account_id_from_tokens(&access_token, parsed.id_token.as_deref(), None)?;

    AgentLlmOAuthConfig {
        access_token,
        refresh_token,
        expires_at_unix,
        account_id,
    }
    .normalized_and_validated()
}

/// Refresh an expired or unauthorized Codex OAuth session using `refresh_token`.
///
/// Preserves the previous `refresh_token` if the token endpoint does not rotate it, and preserves
/// the previous `account_id` if the refreshed token omits the claim.
pub async fn refresh_oauth_tokens(
    http: &Client,
    token_url: &str,
    client_id: &str,
    current: &AgentLlmOAuthConfig,
) -> Result<AgentLlmOAuthConfig> {
    let resp = http
        .post(token_url)
        .form(&[
            ("grant_type", "refresh_token"),
            ("client_id", client_id),
            ("refresh_token", current.refresh_token.as_str()),
        ])
        .send()
        .await
        .map_err(|err| anyhow!("OAuth token refresh request failed: {}", err.without_url()))?;

    let status = resp.status();
    let body = read_bounded_oauth_body(resp).await?;
    if !status.is_success() {
        let safe = sanitize_relay_error_with_secrets(
            &body,
            &[
                current.access_token.as_str(),
                current.refresh_token.as_str(),
                current.account_id.as_str(),
            ],
            Some(token_url),
        );
        bail!(
            "ChatGPT (Codex) OAuth token refresh failed (HTTP {status}). Run `kb-rag-agent login-openai` to sign in again. ({safe})"
        );
    }

    let parsed: OAuthTokenResponse =
        serde_json::from_str(&body).context("failed to parse OpenAI OAuth token refresh JSON response")?;
    let access_token = parsed
        .access_token
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .context("OpenAI OAuth refresh response missing access_token")?;
    let refresh_token = parsed
        .refresh_token
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| current.refresh_token.clone());
    let expires_at_unix = parse_expires_at_unix(parsed.expires_in, &access_token);
    let account_id =
        resolve_account_id_from_tokens(&access_token, parsed.id_token.as_deref(), Some(&current.account_id))?;

    AgentLlmOAuthConfig {
        access_token,
        refresh_token,
        expires_at_unix,
        account_id,
    }
    .normalized_and_validated()
}

/// Ephemeral loopback HTTP server waiting for `GET /auth/callback?code=...&state=...`.
pub struct LoopbackCallbackServer {
    primary: TcpListener,
    ipv6: Option<TcpListener>,
    local_addr: SocketAddr,
}

impl LoopbackCallbackServer {
    /// Bind the local OAuth callback listener on `host:port` (default `127.0.0.1:1455`).
    ///
    /// When binding `127.0.0.1`, also best-effort binds `[::1]:port` so browsers that resolve
    /// `localhost` to IPv6 first succeed transparently.
    pub async fn bind(host: &str, port: u16) -> Result<Self> {
        let primary = TcpListener::bind((host, port)).await.with_context(|| {
            if port == CODEX_OAUTH_CALLBACK_PORT {
                format!(
                    "could not bind local OAuth callback server on http://localhost:{port}{CODEX_OAUTH_CALLBACK_PATH}. \
                     Port {port} is likely in use by another Codex/ChatGPT login flow or local service. \
                     Close the conflicting process or re-run with `kb-rag-agent login-openai --device` (or `--manual`)."
                )
            } else {
                format!("failed to bind local OAuth callback server on {host}:{port}")
            }
        })?;
        let local_addr = primary
            .local_addr()
            .context("failed to read local OAuth callback listener address")?;

        let ipv6 = if host == CODEX_OAUTH_CALLBACK_HOST && port != 0 {
            match TcpListener::bind(("::1", port)).await {
                Ok(listener) => Some(listener),
                Err(err) if err.kind() == io::ErrorKind::AddrInUse => {
                    let msg = if port == CODEX_OAUTH_CALLBACK_PORT {
                        format!(
                            "could not bind IPv6 loopback OAuth callback server on [::1]:{port}. \
                             Port {port} is already in use by another Codex/ChatGPT login flow or local service. \
                             Close the conflicting process or re-run with `kb-rag-agent login-openai --device` (or `--manual`)."
                        )
                    } else {
                        format!("failed to bind IPv6 loopback OAuth callback server on [::1]:{port}")
                    };
                    return Err(anyhow::Error::new(err).context(msg));
                }
                Err(_) => None,
            }
        } else {
            None
        };

        Ok(Self {
            primary,
            ipv6,
            local_addr,
        })
    }

    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Wait up to `timeout` for a valid `/auth/callback` hit, ignoring unrelated browser probes
    /// like `/favicon.ico`, and strictly validating the CSRF `state`.
    pub async fn wait_for_code(self, expected_state: &str, timeout: Duration) -> Result<String> {
        self.wait_for_code_with_context(expected_state, timeout, &CallbackPageContext::default())
            .await
    }

    /// Wait up to `timeout` for a valid `/auth/callback` hit, rendering the branded bilingual
    /// callback card using the supplied [`CallbackPageContext`].
    pub async fn wait_for_code_with_context(
        self,
        expected_state: &str,
        timeout: Duration,
        page_ctx: &CallbackPageContext,
    ) -> Result<String> {
        let deadline = Instant::now() + timeout;

        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                bail!(
                    "timed out after {}s waiting for ChatGPT sign-in callback on http://localhost:{}{CODEX_OAUTH_CALLBACK_PATH}. \
                     Re-run `kb-rag-agent login-openai` (or `--manual` to paste the callback URL).",
                    timeout.as_secs(),
                    self.local_addr.port()
                );
            }

            let accept_res = tokio::time::timeout(remaining, accept_next(&self.primary, self.ipv6.as_ref())).await;
            let (mut stream, _) = match accept_res {
                Ok(Ok(conn)) => conn,
                Ok(Err(err)) => {
                    bail!("local OAuth callback listener accept failed: {err}");
                }
                Err(_) => {
                    bail!(
                        "timed out after {}s waiting for ChatGPT sign-in callback on http://localhost:{}{CODEX_OAUTH_CALLBACK_PATH}. \
                         Re-run `kb-rag-agent login-openai` (or `--manual` to paste the callback URL).",
                        timeout.as_secs(),
                        self.local_addr.port()
                    );
                }
            };

            match handle_callback_connection(&mut stream, expected_state, page_ctx).await {
                CallbackStep::Code(code) => return Ok(code),
                CallbackStep::Ignore => continue,
                CallbackStep::Error(err) => return Err(err),
            }
        }
    }
}

/// Locale selected from the browser's `Accept-Language` header on the OAuth callback request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallbackLocale {
    En,
    ZhCn,
}

/// Non-secret display context rendered on the local OAuth callback HTML card.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CallbackPageContext {
    pub server_url: Option<String>,
    pub model: Option<String>,
    pub reasoning_effort: Option<String>,
}

/// Visual state rendered on the local OAuth callback HTML card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallbackPageState<'a> {
    Success,
    Error(&'a str),
    MethodNotAllowed,
    NotFound,
}

/// Detect whether the browser prefers Simplified Chinese (`zh-CN`) or English (`en`) from
/// an HTTP `Accept-Language` header value.
#[must_use]
pub fn detect_callback_locale(accept_language: Option<&str>) -> CallbackLocale {
    let Some(raw) = accept_language else {
        return CallbackLocale::En;
    };

    let mut best_locale: Option<CallbackLocale> = None;
    let mut best_q: f32 = -1.0;

    for part in raw.split(',') {
        let mut segments = part.split(';');
        let Some(tag_raw) = segments.next() else {
            continue;
        };
        let tag = tag_raw.trim().to_ascii_lowercase();
        let candidate = if tag == "zh" || tag.starts_with("zh-") {
            Some(CallbackLocale::ZhCn)
        } else if tag == "en" || tag.starts_with("en-") {
            Some(CallbackLocale::En)
        } else {
            None
        };
        let Some(locale) = candidate else {
            continue;
        };

        let mut q = 1.0_f32;
        for param in segments {
            let trimmed = param.trim();
            if let Some(val) = trimmed.strip_prefix("q=").or_else(|| trimmed.strip_prefix("Q="))
                && let Ok(parsed) = val.trim().parse::<f32>()
                && parsed.is_finite()
            {
                q = parsed.clamp(0.0, 1.0);
            }
        }

        if q > 0.0 && q > best_q {
            best_q = q;
            best_locale = Some(locale);
        }
    }

    best_locale.unwrap_or(CallbackLocale::En)
}

fn extract_http_header<'a>(request_text: &'a str, header_name: &str) -> Option<&'a str> {
    for line in request_text.lines().skip(1) {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':')
            && name.trim().eq_ignore_ascii_case(header_name)
        {
            return Some(value.trim());
        }
    }
    None
}

/// Strictly validate a return URL for the OAuth callback CTA button (`http://` or `https://` only,
/// no embedded credentials, no control characters).
#[must_use]
pub fn sanitize_callback_return_url(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return None;
    }
    if trimmed
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b.is_ascii_whitespace())
    {
        return None;
    }
    let parsed = Url::parse(trimmed).ok()?;
    if !matches!(parsed.scheme(), "https" | "http") {
        return None;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return None;
    }
    Some(parsed.as_str().to_owned())
}

async fn accept_next(primary: &TcpListener, ipv6: Option<&TcpListener>) -> io::Result<(TcpStream, SocketAddr)> {
    match ipv6 {
        Some(v6) => {
            tokio::select! {
                res = primary.accept() => res,
                res = v6.accept() => res,
            }
        }
        None => primary.accept().await,
    }
}

enum CallbackStep {
    Code(String),
    Ignore,
    Error(anyhow::Error),
}

async fn handle_callback_connection(
    stream: &mut TcpStream,
    expected_state: &str,
    page_ctx: &CallbackPageContext,
) -> CallbackStep {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 1024];

    let read_res = tokio::time::timeout(PER_CONN_READ_TIMEOUT, async {
        while buf.len() < MAX_CALLBACK_REQUEST_BYTES {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            let take = n.min(MAX_CALLBACK_REQUEST_BYTES - buf.len());
            buf.extend_from_slice(&chunk[..take]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.windows(2).any(|w| w == b"\n\n") {
                break;
            }
        }
        Ok::<(), io::Error>(())
    })
    .await;

    if read_res.is_err() || matches!(read_res, Ok(Err(_))) || buf.is_empty() {
        return CallbackStep::Ignore;
    }

    let req_text = String::from_utf8_lossy(&buf);
    let Some(request_line) = req_text.lines().next() else {
        return CallbackStep::Ignore;
    };
    let locale = detect_callback_locale(extract_http_header(&req_text, "accept-language"));
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");

    if !method.eq_ignore_ascii_case("GET") {
        let html = render_oauth_callback_html(page_ctx, CallbackPageState::MethodNotAllowed, locale);
        let _ = write_html_response(stream, 405, "Method Not Allowed", &html).await;
        return CallbackStep::Ignore;
    }

    let path_only = target.split('?').next().unwrap_or("");
    if path_only != CODEX_OAUTH_CALLBACK_PATH {
        let html = render_oauth_callback_html(page_ctx, CallbackPageState::NotFound, locale);
        let _ = write_html_response(stream, 404, "Not Found", &html).await;
        return CallbackStep::Ignore;
    }

    match parse_callback_redirect(target, expected_state) {
        Ok(code) => {
            let html = render_oauth_callback_html(page_ctx, CallbackPageState::Success, locale);
            let _ = write_html_response(stream, 200, "OK", &html).await;
            CallbackStep::Code(code)
        }
        Err(err) => {
            let err_msg = err.to_string();
            let html = render_oauth_callback_html(page_ctx, CallbackPageState::Error(&err_msg), locale);
            let _ = write_html_response(stream, 400, "Bad Request", &html).await;
            CallbackStep::Error(err)
        }
    }
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            other => out.push(other),
        }
    }
    out
}

fn localized_effort_label(effort: &str, locale: CallbackLocale) -> &'static str {
    match (effort.trim().to_ascii_lowercase().as_str(), locale) {
        ("low", CallbackLocale::ZhCn) => "低 · low",
        ("low", CallbackLocale::En) => "Low (low)",
        ("high", CallbackLocale::ZhCn) => "高 · high",
        ("high", CallbackLocale::En) => "High (high)",
        ("xhigh", CallbackLocale::ZhCn) => "极高 · xhigh",
        ("xhigh", CallbackLocale::En) => "Extra High (xhigh)",
        (_, CallbackLocale::ZhCn) => "中 · medium",
        (_, CallbackLocale::En) => "Medium (medium)",
    }
}

/// Render the self-contained dark/light (`prefers-color-scheme`) bilingual (`zh-CN` / `en`)
/// KB-RAG OAuth callback HTML card with zero external assets and strict HTML escaping.
#[must_use]
pub fn render_oauth_callback_html(
    context: &CallbackPageContext,
    state: CallbackPageState<'_>,
    locale: CallbackLocale,
) -> String {
    let is_zh = locale == CallbackLocale::ZhCn;
    let html_lang = if is_zh { "zh-CN" } else { "en" };
    let is_success = matches!(state, CallbackPageState::Success);

    let (title_text, heading_text, subtitle_text, error_detail) = match state {
        CallbackPageState::Success => (
            if is_zh {
                "已完成授权 — KB-RAG"
            } else {
                "Signed in — KB-RAG"
            },
            if is_zh {
                "已连接 ChatGPT (Codex)"
            } else {
                "Signed in to KB-RAG"
            },
            if is_zh {
                "ChatGPT (Codex) OAuth 授权成功。本地 Agent 现已就绪，手机、iPad 与各浏览器均可零粘贴直接使用。"
            } else {
                "ChatGPT (Codex) authorization succeeded. Your local agent is ready to relay requests across all your devices."
            },
            None,
        ),
        CallbackPageState::Error(detail) => (
            if is_zh {
                "授权未完成 — KB-RAG"
            } else {
                "Sign-in failed — KB-RAG"
            },
            if is_zh {
                "无法完成 ChatGPT 授权"
            } else {
                "Sign-in could not be completed"
            },
            if is_zh {
                "请返回终端重试 `kb-rag-agent login-openai`（如 1455 端口被占用或处于无头/SSH 环境，可添加 `--device` 或 `--manual`）。"
            } else {
                "Return to your terminal and re-run `kb-rag-agent login-openai` (or pass `--device` / `--manual` for headless/SSH or busy port 1455)."
            },
            Some(detail),
        ),
        CallbackPageState::MethodNotAllowed => (
            if is_zh {
                "请求方法不支持 — KB-RAG"
            } else {
                "Method Not Allowed — KB-RAG"
            },
            if is_zh {
                "不支持的请求方法"
            } else {
                "Method Not Allowed"
            },
            if is_zh {
                "本地 OAuth 回调端点仅接受 GET 请求。"
            } else {
                "Only GET requests are accepted on the local OAuth callback."
            },
            None,
        ),
        CallbackPageState::NotFound => (
            if is_zh {
                "页面未找到 — KB-RAG"
            } else {
                "Not Found — KB-RAG"
            },
            if is_zh {
                "正在等待 OAuth 回调"
            } else {
                "Waiting for OAuth callback"
            },
            if is_zh {
                "请完成浏览器中的 ChatGPT 登录流程，完成后将自动跳回 /auth/callback。"
            } else {
                "Complete the ChatGPT sign-in flow in your browser to redirect back to /auth/callback."
            },
            None,
        ),
    };

    let model_raw = context
        .model
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(OPENAI_CODEX_DEFAULT_MODEL);
    let effort_raw = context
        .reasoning_effort
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(OPENAI_CODEX_DEFAULT_REASONING_EFFORT);

    let safe_title = escape_html(title_text);
    let safe_heading = escape_html(heading_text);
    let safe_subtitle = escape_html(subtitle_text);
    let safe_model = escape_html(model_raw);
    let safe_effort = escape_html(localized_effort_label(effort_raw, locale));

    let status_icon_svg = if is_success {
        "<div class=\"status-icon status-ok\" aria-hidden=\"true\">\
           <svg width=\"24\" height=\"24\" viewBox=\"0 0 24 24\" fill=\"none\" xmlns=\"http://www.w3.org/2000/svg\">\
             <path d=\"M20 6.5L9.5 17L4.5 12\" stroke=\"currentColor\" stroke-width=\"2.2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"/>\
           </svg>\
         </div>"
    } else {
        "<div class=\"status-icon status-err\" aria-hidden=\"true\">\
           <svg width=\"24\" height=\"24\" viewBox=\"0 0 24 24\" fill=\"none\" xmlns=\"http://www.w3.org/2000/svg\">\
             <path d=\"M12 8.25V12.75M12 16.25H12.01\" stroke=\"currentColor\" stroke-width=\"2.2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"/>\
             <circle cx=\"12\" cy=\"12\" r=\"9\" stroke=\"currentColor\" stroke-width=\"1.8\"/>\
           </svg>\
         </div>"
    };

    let details_section = if is_success {
        let provider_label = if is_zh { "模型服务商" } else { "Provider" };
        let model_label = if is_zh { "默认模型" } else { "Model" };
        let reasoning_label = if is_zh { "推理强度" } else { "Reasoning" };
        let badge_title = if is_zh {
            "零留存 · 仅存本机"
        } else {
            "Zero-Retention · Local Only"
        };
        let badge_desc = if is_zh {
            "OAuth 令牌仅加密权限保存在本机 config.json（0600 / NTFS ACL），绝不上传至 KB-RAG 服务器。"
        } else {
            "OAuth tokens stay strictly in your local config.json (0600 / NTFS ACL) and never touch KB-RAG servers."
        };
        format!(
            "<div class=\"meta-grid\" role=\"list\">\
               <div class=\"meta-row\" role=\"listitem\">\
                 <span class=\"meta-label\">{provider_label}</span>\
                 <span class=\"meta-value\">ChatGPT (Codex)</span>\
               </div>\
               <div class=\"meta-row\" role=\"listitem\">\
                 <span class=\"meta-label\">{model_label}</span>\
                 <code class=\"pill\">{safe_model}</code>\
               </div>\
               <div class=\"meta-row\" role=\"listitem\">\
                 <span class=\"meta-label\">{reasoning_label}</span>\
                 <span class=\"pill pill-muted\">{safe_effort}</span>\
               </div>\
             </div>\
             <div class=\"privacy-badge\">\
               <svg class=\"shield-icon\" width=\"16\" height=\"16\" viewBox=\"0 0 24 24\" fill=\"none\" aria-hidden=\"true\">\
                 <path d=\"M12 3L4.5 6V11.5C4.5 16.35 7.68 20.78 12 22C16.32 20.78 19.5 16.35 19.5 11.5V6L12 3Z\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linejoin=\"round\"/>\
                 <path d=\"M9 12.25L11 14.25L15.25 10\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\"/>\
               </svg>\
               <div>\
                 <div class=\"privacy-title\">{badge_title}</div>\
                 <div class=\"privacy-desc\">{badge_desc}</div>\
               </div>\
             </div>"
        )
    } else if let Some(detail) = error_detail {
        let safe_detail = escape_html(detail);
        let detail_label = if is_zh { "错误详情" } else { "Error details" };
        format!(
            "<div class=\"error-box\" role=\"alert\">\
               <div class=\"error-label\">{detail_label}</div>\
               <div class=\"error-text\">{safe_detail}</div>\
             </div>"
        )
    } else {
        String::new()
    };

    let cta_section = if let Some(safe_url) = sanitize_callback_return_url(context.server_url.as_deref()) {
        let escaped_url = escape_html(&safe_url);
        let cta_label = if is_zh { "返回 KB-RAG" } else { "Return to KB-RAG" };
        format!(
            "<div class=\"actions\">\
               <a class=\"cta\" href=\"{escaped_url}\" rel=\"noopener noreferrer\">\
                 <span>{cta_label}</span>\
                 <svg width=\"15\" height=\"15\" viewBox=\"0 0 20 20\" fill=\"none\" aria-hidden=\"true\">\
                   <path d=\"M4.5 10H15.5M11 5.5L15.5 10L11 14.5\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\"/>\
                 </svg>\
               </a>\
             </div>"
        )
    } else {
        String::new()
    };

    let brand_tagline = if is_zh {
        "零留存本地知识库隧道"
    } else {
        "Zero-Retention Vault Tunnel"
    };
    let footer_hint = if is_success {
        if is_zh {
            "您可以安全关闭此标签页，或返回终端查看代理运行状态。"
        } else {
            "You can safely close this tab or return to your terminal."
        }
    } else if is_zh {
        "关闭此页面后可在终端重新运行授权命令。"
    } else {
        "Close this tab and re-run the login command in your terminal."
    };

    format!(
        "<!doctype html>\
<html lang=\"{html_lang}\">\
<head>\
<meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<meta name=\"color-scheme\" content=\"light dark\">\
<title>{safe_title}</title>\
<style>\
:root{{\
--kb-bg:#f6f4ee;\
--kb-surface:#fffdf9;\
--kb-surface-muted:#eeebe3;\
--kb-border:#e3ddd1;\
--kb-border-strong:#cdc5b5;\
--kb-ink:#161513;\
--kb-ink-secondary:#37342e;\
--kb-ink-muted:#565249;\
--kb-accent:#11523a;\
--kb-accent-hover:#0c3e2b;\
--kb-accent-ink:#ffffff;\
--kb-accent-soft:#e4f3ec;\
--kb-accent-border:#b2dac7;\
--kb-err:#b91c1c;\
--kb-err-soft:#fef2f2;\
--kb-err-border:#fecaca;\
--kb-brand-bg:#181715;\
--kb-brand-fg:#f8f7f3;\
--kb-shadow:0 20px 56px -22px rgba(22,21,19,0.18);\
}}\
@media(prefers-color-scheme:dark){{\
:root{{\
--kb-bg:#0c0d0f;\
--kb-surface:#131518;\
--kb-surface-muted:#1a1d22;\
--kb-border:#252931;\
--kb-border-strong:#373d49;\
--kb-ink:#f4f1ea;\
--kb-ink-secondary:#d6d2c9;\
--kb-ink-muted:#9fa3af;\
--kb-accent:#34d399;\
--kb-accent-hover:#6ee7b7;\
--kb-accent-ink:#0c0d0f;\
--kb-accent-soft:rgba(16,185,129,0.13);\
--kb-accent-border:rgba(52,211,153,0.3);\
--kb-err:#f87171;\
--kb-err-soft:rgba(239,68,68,0.13);\
--kb-err-border:rgba(248,113,113,0.32);\
--kb-brand-bg:#f3f1ec;\
--kb-brand-fg:#0c0d0f;\
--kb-shadow:0 28px 72px -18px rgba(0,0,0,0.75);\
}}\
}}\
*{{box-sizing:border-box}}\
html,body{{margin:0;padding:0;min-height:100%}}\
body{{\
font-family:'PingFang SC','Hiragino Sans GB','Microsoft YaHei','Noto Sans SC',system-ui,-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;\
background:var(--kb-bg);\
color:var(--kb-ink);\
display:flex;\
align-items:center;\
justify-content:center;\
padding:24px 16px;\
line-height:1.55;\
-webkit-font-smoothing:antialiased;\
}}\
.card{{\
width:100%;\
max-width:460px;\
background:var(--kb-surface);\
border:1px solid var(--kb-border-strong);\
border-radius:18px;\
padding:28px 26px 24px;\
box-shadow:var(--kb-shadow);\
}}\
.brand-row{{\
display:flex;\
align-items:center;\
justify-content:space-between;\
gap:12px;\
padding-bottom:18px;\
border-bottom:1px solid var(--kb-border);\
}}\
.brand-left{{display:flex;align-items:center;gap:10px}}\
.brand-mark{{\
width:30px;height:30px;border-radius:8px;\
background:var(--kb-brand-bg);color:var(--kb-brand-fg);\
display:inline-flex;align-items:center;justify-content:center;\
flex-shrink:0;\
}}\
.brand-name{{font-weight:700;font-size:15px;letter-spacing:-0.01em}}\
.brand-sub{{font-size:11px;color:var(--kb-ink-muted)}}\
.hero{{display:flex;align-items:flex-start;gap:14px;margin-top:20px}}\
.status-icon{{\
width:42px;height:42px;border-radius:12px;\
display:inline-flex;align-items:center;justify-content:center;\
flex-shrink:0;\
}}\
.status-ok{{background:var(--kb-accent-soft);color:var(--kb-accent);border:1px solid var(--kb-accent-border)}}\
.status-err{{background:var(--kb-err-soft);color:var(--kb-err);border:1px solid var(--kb-err-border)}}\
h1{{margin:0;font-size:20px;line-height:1.3;font-weight:650;letter-spacing:-0.015em;color:var(--kb-ink)}}\
.subtitle{{margin:6px 0 0;font-size:13.5px;color:var(--kb-ink-secondary)}}\
.meta-grid{{\
margin-top:18px;\
background:var(--kb-bg);\
border:1px solid var(--kb-border);\
border-radius:12px;\
padding:4px 14px;\
}}\
.meta-row{{\
display:flex;\
align-items:center;\
justify-content:space-between;\
gap:12px;\
padding:9px 0;\
font-size:13px;\
}}\
.meta-row+.meta-row{{border-top:1px solid var(--kb-border)}}\
.meta-label{{color:var(--kb-ink-muted);font-size:12.5px}}\
.meta-value{{color:var(--kb-ink);font-weight:600}}\
.pill{{\
font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,'PingFang SC','Microsoft YaHei',monospace;\
font-size:12px;\
font-weight:600;\
padding:2px 8px;\
border-radius:6px;\
background:var(--kb-accent-soft);\
color:var(--kb-accent);\
border:1px solid var(--kb-accent-border);\
word-break:break-all;\
}}\
.pill-muted{{\
background:var(--kb-surface-muted);\
color:var(--kb-ink-secondary);\
border-color:var(--kb-border);\
font-weight:500;\
}}\
.privacy-badge{{\
margin-top:14px;\
display:flex;\
align-items:flex-start;\
gap:10px;\
padding:11px 13px;\
border-radius:12px;\
background:var(--kb-accent-soft);\
border:1px solid var(--kb-accent-border);\
}}\
.shield-icon{{color:var(--kb-accent);flex-shrink:0;margin-top:2px}}\
.privacy-title{{font-size:12.5px;font-weight:650;color:var(--kb-ink)}}\
.privacy-desc{{margin-top:2px;font-size:12px;color:var(--kb-ink-secondary);line-height:1.45}}\
.error-box{{\
margin-top:16px;\
padding:12px 14px;\
border-radius:12px;\
background:var(--kb-err-soft);\
border:1px solid var(--kb-err-border);\
}}\
.error-label{{font-size:11.5px;font-weight:650;text-transform:uppercase;letter-spacing:0.04em;color:var(--kb-err)}}\
.error-text{{\
margin-top:4px;\
font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;\
font-size:12px;\
color:var(--kb-ink);\
word-break:break-word;\
}}\
.actions{{margin-top:18px}}\
.cta{{\
display:inline-flex;\
width:100%;\
align-items:center;\
justify-content:center;\
gap:8px;\
padding:10px 16px;\
border-radius:10px;\
background:var(--kb-accent);\
color:var(--kb-accent-ink);\
font-size:13.5px;\
font-weight:600;\
text-decoration:none;\
transition:background-color 140ms ease;\
}}\
.cta:hover{{background:var(--kb-accent-hover)}}\
.cta:focus-visible{{outline:2px solid var(--kb-accent);outline-offset:2px}}\
.footer{{margin:16px 0 0;font-size:12px;color:var(--kb-ink-muted);text-align:center}}\
</style>\
</head>\
<body>\
<main class=\"card\">\
<header class=\"brand-row\">\
<div class=\"brand-left\">\
<span class=\"brand-mark\" aria-hidden=\"true\">\
<svg width=\"19\" height=\"19\" viewBox=\"0 0 20 20\" fill=\"none\" xmlns=\"http://www.w3.org/2000/svg\">\
<rect x=\"3\" y=\"2.5\" width=\"11\" height=\"15\" rx=\"2\" stroke=\"currentColor\" stroke-width=\"1.5\"/>\
<path d=\"M14 5.5H15.5C16.3284 5.5 17 6.17157 17 7V15.5C17 16.3284 16.3284 17 15.5 17H7\" stroke=\"currentColor\" stroke-width=\"1.4\" stroke-linecap=\"round\" opacity=\"0.45\"/>\
<line x1=\"6\" y1=\"7\" x2=\"11\" y2=\"7\" stroke=\"currentColor\" stroke-width=\"1.4\" stroke-linecap=\"round\"/>\
<line x1=\"6\" y1=\"10.25\" x2=\"11\" y2=\"10.25\" stroke=\"#F59E0B\" stroke-width=\"2\" stroke-linecap=\"round\"/>\
<line x1=\"6\" y1=\"13.5\" x2=\"9.25\" y2=\"13.5\" stroke=\"currentColor\" stroke-width=\"1.4\" stroke-linecap=\"round\" opacity=\"0.65\"/>\
</svg>\
</span>\
<span class=\"brand-name\">KB-RAG</span>\
</div>\
<span class=\"brand-sub\">{brand_tagline}</span>\
</header>\
<section class=\"hero\">\
{status_icon_svg}\
<div>\
<h1>{safe_heading}</h1>\
<p class=\"subtitle\">{safe_subtitle}</p>\
</div>\
</section>\
{details_section}\
{cta_section}\
<p class=\"footer\">{footer_hint}</p>\
</main>\
</body>\
</html>"
    )
}

async fn write_html_response(stream: &mut TcpStream, status: u16, reason: &str, body: &str) -> io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Referrer-Policy: no-referrer\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'\r\n\
         Connection: close\r\n\r\n\
         {body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.shutdown().await
}

/// Best-effort open a URL in the user's default system browser without shell interpolation.
pub fn open_browser(url: &str) -> Result<()> {
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = std::process::Command::new("open");
        c.arg(url);
        c
    };

    #[cfg(target_os = "windows")]
    let mut cmd = {
        let mut c = std::process::Command::new("rundll32");
        c.args(["url.dll,FileProtocolHandler", url]);
        c
    };

    #[cfg(all(unix, not(target_os = "macos")))]
    let mut cmd = {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(url);
        c
    };

    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .context("failed to launch system browser")?;
    Ok(())
}

/// Options controlling interactive ChatGPT / Codex OAuth 2.0 login (browser PKCE, `--device`
/// Device Code flow, or `--manual` redirect-URL paste).
#[derive(Debug, Clone)]
pub struct CodexLoginOptions {
    pub device_code: bool,
    pub manual: bool,
    pub no_browser: bool,
    pub callback_timeout: Duration,
    pub device_code_timeout: Duration,
    pub server_url: Option<String>,
    pub model: Option<String>,
    pub reasoning_effort: Option<String>,
}

impl Default for CodexLoginOptions {
    fn default() -> Self {
        Self {
            device_code: false,
            manual: false,
            no_browser: false,
            callback_timeout: DEFAULT_OAUTH_CALLBACK_TIMEOUT,
            device_code_timeout: DEFAULT_DEVICE_CODE_TIMEOUT,
            server_url: None,
            model: None,
            reasoning_effort: None,
        }
    }
}

fn is_addr_in_use(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<io::Error>()
            .is_some_and(|e| e.kind() == io::ErrorKind::AddrInUse)
    })
}

fn print_chatgpt_oauth_notice() {
    println!();
    println!("Optional third-party sign-in: ChatGPT (Codex) OAuth");
    println!("  - Uses your personal ChatGPT account under OpenAI's Terms of Use:");
    println!("    https://openai.com/policies/terms-of-use/");
    println!("  - OAuth tokens stay strictly on this device in 0600 config.json (never sent to KB-RAG servers).");
    println!("  - Prefer standard BYOK API keys or local Ollama/vLLM? Run `kb-rag-agent configure-llm` instead.");
}

async fn run_interactive_device_code_login(client_id: &str, timeout: Duration) -> Result<AgentLlmOAuthConfig> {
    let http = build_oauth_http_client()?;
    run_device_code_flow_with_issuer(&http, DEFAULT_CODEX_ISSUER, client_id, timeout, None, |session| {
        println!();
        println!("Sign in with your ChatGPT account using OpenAI Device Code authorization:");
        println!("  1. Open this link in any browser (desktop, phone, or another machine):");
        println!("     {}", session.verification_url);
        println!();
        println!("  2. Enter this one-time code (expires in 15 minutes):");
        println!("     {}", session.user_code);
        println!();
        println!("  Continue only if you started this sign-in in kb-rag-agent.");
        println!("  Waiting for authorization... (press Ctrl+C to cancel)");
    })
    .await
}

/// Execute the full interactive ChatGPT / Codex OAuth 2.0 login flow:
/// - `--device` (or auto-detected SSH / Docker / headless Linux): OpenAI Device Code flow
///   (`https://auth.openai.com/codex/device`)
/// - `--manual`: PKCE authorization URL with manual callback URL paste
/// - Default desktop flow: ephemeral `http://localhost:1455/auth/callback` PKCE listener,
///   automatically falling back to Device Code flow if port `1455` is already in use.
pub async fn run_codex_oauth_login(options: CodexLoginOptions) -> Result<AgentLlmOAuthConfig> {
    let client_id = resolved_client_id();
    print_chatgpt_oauth_notice();

    if options.device_code {
        return run_interactive_device_code_login(&client_id, options.device_code_timeout).await;
    }

    if !options.manual && prefer_device_code_flow() {
        println!();
        println!(
            "Headless / SSH / container environment detected — using OpenAI Device Code sign-in \
             (pass `--manual` to paste a browser redirect URL instead)."
        );
        return run_interactive_device_code_login(&client_id, options.device_code_timeout).await;
    }

    let listener = if options.manual {
        None
    } else {
        match LoopbackCallbackServer::bind(CODEX_OAUTH_CALLBACK_HOST, CODEX_OAUTH_CALLBACK_PORT).await {
            Ok(server) => Some(server),
            Err(err) if is_addr_in_use(&err) => {
                println!();
                println!(
                    "Port {CODEX_OAUTH_CALLBACK_PORT} is already in use (another Codex/ChatGPT login may be active). \
                     Falling back to OpenAI Device Code sign-in..."
                );
                return run_interactive_device_code_login(&client_id, options.device_code_timeout).await;
            }
            Err(err) => return Err(err),
        }
    };

    let pkce = generate_pkce();
    let state = generate_state();
    let authorize_url = build_authorize_url(
        DEFAULT_CODEX_AUTHORIZE_URL,
        &client_id,
        CODEX_OAUTH_REDIRECT_URI,
        &pkce.challenge,
        &state,
    )?;

    println!();
    println!("Sign in with your ChatGPT account (Codex OAuth 2.0 PKCE):");
    println!("  {authorize_url}");
    println!();

    if !options.no_browser {
        if let Err(err) = open_browser(&authorize_url) {
            println!("Could not open system browser automatically ({err}). Open the URL above manually.");
        } else {
            println!("Opened sign-in page in your default browser.");
        }
    }

    let page_ctx = CallbackPageContext {
        server_url: options.server_url,
        model: options.model,
        reasoning_effort: options.reasoning_effort,
    };

    let auth_code = if let Some(server) = listener {
        println!("Waiting for sign-in callback on {CODEX_OAUTH_REDIRECT_URI} ...");
        server
            .wait_for_code_with_context(&state, options.callback_timeout, &page_ctx)
            .await?
    } else {
        println!(
            "After signing in, your browser will redirect to {CODEX_OAUTH_REDIRECT_URI}?code=...&state=... \
             (the page may fail to load in manual mode — copy the full URL from the browser address bar)."
        );
        print!("Paste the full redirected callback URL: ");
        io::stdout().flush().context("failed to flush prompt")?;
        let mut line = String::new();
        io::stdin()
            .lock()
            .read_line(&mut line)
            .context("failed to read pasted OAuth callback URL")?;
        parse_callback_redirect(&line, &state)?
    };

    let http = build_oauth_http_client()?;
    exchange_authorization_code(
        &http,
        DEFAULT_CODEX_TOKEN_URL,
        &client_id,
        CODEX_OAUTH_REDIRECT_URI,
        &auth_code,
        &pkce.verifier,
    )
    .await
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;
    use tokio::sync::Mutex;

    use super::*;

    fn make_test_jwt(payload: &Value) -> String {
        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","typ":"JWT"}"#);
        let body = URL_SAFE_NO_PAD.encode(payload.to_string().as_bytes());
        format!("{header}.{body}.fake_signature")
    }

    async fn spawn_mock_token_server(
        status: u16,
        reason: &'static str,
        body: String,
    ) -> (String, Arc<Mutex<Option<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock token server");
        let addr = listener.local_addr().expect("local_addr");
        let captured_form = Arc::new(Mutex::new(None));
        let captured_clone = Arc::clone(&captured_form);

        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = Vec::with_capacity(4096);
                let mut chunk = [0u8; 1024];
                let mut content_len = 0usize;
                let mut header_end = None;
                while header_end.is_none() {
                    let Ok(n) = stream.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        return;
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
                let hdr_end = header_end.unwrap();
                while buf.len() < hdr_end + content_len {
                    let Ok(n) = stream.read(&mut chunk).await else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                let form_str = String::from_utf8_lossy(&buf[hdr_end..hdr_end + content_len]).into_owned();
                *captured_clone.lock().await = Some(form_str);

                let response = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        (format!("http://{addr}/oauth/token"), captured_form)
    }

    #[test]
    fn pkce_challenge_matches_rfc7636_s256_and_debug_redacts_verifier() {
        // RFC 7636 Appendix B test vector
        let rfc_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(
            pkce_s256_challenge(rfc_verifier),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );

        let pkce = generate_pkce();
        assert!(pkce.verifier.len() >= 43 && pkce.verifier.len() <= 128);
        assert_eq!(pkce.challenge, pkce_s256_challenge(&pkce.verifier));
        let dbg = format!("{pkce:?}");
        assert!(!dbg.contains(&pkce.verifier), "Debug leaked PKCE verifier: {dbg}");
        assert!(dbg.contains("[REDACTED]"));

        let state = generate_state();
        assert_eq!(state.len(), 64);
        assert!(state.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn authorize_url_and_callback_redirect_validate_csrf_state_strictly() {
        let pkce = generate_pkce();
        let state = "deadbeef0123456789abcdef";
        let url = build_authorize_url(
            DEFAULT_CODEX_AUTHORIZE_URL,
            DEFAULT_CODEX_CLIENT_ID,
            CODEX_OAUTH_REDIRECT_URI,
            &pkce.challenge,
            state,
        )
        .expect("build authorize URL");
        let parsed = Url::parse(&url).expect("parse authorize URL");
        let params: std::collections::HashMap<String, String> = parsed.query_pairs().into_owned().collect();
        assert_eq!(params.get("response_type").map(String::as_str), Some("code"));
        assert_eq!(
            params.get("client_id").map(String::as_str),
            Some(DEFAULT_CODEX_CLIENT_ID)
        );
        assert_eq!(
            params.get("redirect_uri").map(String::as_str),
            Some(CODEX_OAUTH_REDIRECT_URI)
        );
        assert_eq!(params.get("scope").map(String::as_str), Some(CODEX_OAUTH_SCOPES));
        assert_eq!(params.get("code_challenge_method").map(String::as_str), Some("S256"));
        assert_eq!(
            params.get("code_challenge").map(String::as_str),
            Some(pkce.challenge.as_str())
        );
        assert_eq!(params.get("state").map(String::as_str), Some(state));
        assert_eq!(params.get("originator").map(String::as_str), Some("kb-rag-agent"));
        assert_ne!(params.get("originator").map(String::as_str), Some("codex_cli_rs"));

        // Valid full URL, path+query, and query-only manual paste all succeed when state matches.
        assert_eq!(
            parse_callback_redirect(
                "http://localhost:1455/auth/callback?code=auth_code_123&state=deadbeef0123456789abcdef",
                state
            )
            .expect("valid full URL"),
            "auth_code_123"
        );
        assert_eq!(
            parse_callback_redirect(
                "/auth/callback?code=auth_code_456&state=deadbeef0123456789abcdef",
                state
            )
            .expect("valid path"),
            "auth_code_456"
        );
        assert_eq!(
            parse_callback_redirect("code=auth_code_789&state=deadbeef0123456789abcdef", state).expect("valid query"),
            "auth_code_789"
        );
        assert_eq!(
            parse_callback_redirect(
                "localhost:1455/auth/callback?code=auth_code_schemeless&state=deadbeef0123456789abcdef",
                state
            )
            .expect("valid schemeless URL"),
            "auth_code_schemeless"
        );

        // Mismatched state MUST be rejected.
        let bad_state = parse_callback_redirect(
            "http://localhost:1455/auth/callback?code=auth_code_123&state=wrong_state",
            state,
        )
        .expect_err("mismatched state must fail");
        assert!(bad_state.to_string().contains("state"));

        // Missing state MUST be rejected.
        assert!(parse_callback_redirect("http://localhost:1455/auth/callback?code=auth_code_123", state).is_err());

        // OAuth error parameter surfaces cleanly.
        let denied = parse_callback_redirect(
            "http://localhost:1455/auth/callback?error=access_denied&error_description=user+cancelled",
            state,
        )
        .expect_err("oauth error must fail");
        assert!(denied.to_string().contains("access_denied"));
        assert!(denied.to_string().contains("user cancelled"));
    }

    #[test]
    fn extract_chatgpt_account_id_reads_openai_auth_jwt_claim() {
        let jwt = make_test_jwt(&json!({
            "sub": "auth0|user_123",
            "exp": 1_893_456_000_i64,
            "https://api.openai.com/auth": {
                "chatgpt_account_id": "acct_chatgpt_998877",
                "chatgpt_plan_type": "plus"
            }
        }));
        assert_eq!(
            extract_chatgpt_account_id(&jwt).expect("extract account_id"),
            "acct_chatgpt_998877"
        );
        assert_eq!(extract_jwt_exp(&jwt), Some(1_893_456_000_i64));

        // Missing claim fails clearly.
        let jwt_missing = make_test_jwt(&json!({ "sub": "user_no_claim" }));
        assert!(extract_chatgpt_account_id(&jwt_missing).is_err());

        // Malformed JWT fails clearly.
        assert!(extract_chatgpt_account_id("not-a-jwt").is_err());
    }

    #[tokio::test]
    async fn loopback_callback_server_ignores_favicon_validates_state_and_returns_code() {
        let server = LoopbackCallbackServer::bind("127.0.0.1", 0)
            .await
            .expect("bind ephemeral loopback server");
        let addr = server.local_addr();
        let expected_state = "state_loopback_ok_1234";

        let wait_task = tokio::spawn(async move { server.wait_for_code(expected_state, Duration::from_secs(5)).await });

        crate::ensure_rustls_crypto_provider();
        let http = Client::builder().redirect(Policy::none()).build().expect("http client");

        // 1. Browser probe to /favicon.ico receives 404 and does NOT abort the login.
        let fav = http
            .get(format!("http://{addr}/favicon.ico"))
            .send()
            .await
            .expect("favicon request");
        assert_eq!(fav.status().as_u16(), 404);

        // 2. Real callback with matching state receives 200 HTML and resolves the code.
        let cb = http
            .get(format!(
                "http://{addr}/auth/callback?code=code_loopback_999&state={expected_state}"
            ))
            .send()
            .await
            .expect("callback request");
        assert_eq!(cb.status().as_u16(), 200);
        let html = cb.text().await.expect("html body");
        assert!(html.contains("Signed in to KB-RAG"));

        let code = wait_task.await.expect("join wait_task").expect("got code");
        assert_eq!(code, "code_loopback_999");

        // 3. Mismatched state on loopback returns 400 and fails the server task.
        let server2 = LoopbackCallbackServer::bind("127.0.0.1", 0)
            .await
            .expect("bind second server");
        let addr2 = server2.local_addr();
        let wait_task2 = tokio::spawn(async move {
            server2
                .wait_for_code("expected_state_xyz", Duration::from_secs(5))
                .await
        });

        let bad_cb = http
            .get(format!("http://{addr2}/auth/callback?code=c1&state=tampered"))
            .send()
            .await
            .expect("bad callback request");
        assert_eq!(bad_cb.status().as_u16(), 400);
        let err = wait_task2
            .await
            .expect("join wait_task2")
            .expect_err("must reject state");
        assert!(err.to_string().contains("state"));
    }

    #[tokio::test]
    async fn exchange_and_refresh_oauth_tokens_work_and_redact_secrets_on_error() {
        let access_jwt = make_test_jwt(&json!({
            "https://api.openai.com/auth": {
                "chatgpt_account_id": "acct_codex_001"
            }
        }));
        let token_body = json!({
            "access_token": access_jwt,
            "refresh_token": "rt_initial_secret_111",
            "expires_in": 3600
        })
        .to_string();

        let (token_url, captured_form) = spawn_mock_token_server(200, "OK", token_body).await;
        let http = build_oauth_http_client().expect("oauth http");

        let exchanged = exchange_authorization_code(
            &http,
            &token_url,
            "app_test_client",
            CODEX_OAUTH_REDIRECT_URI,
            "code_abc",
            "verifier_xyz",
        )
        .await
        .expect("exchange code");

        assert_eq!(exchanged.account_id, "acct_codex_001");
        assert_eq!(exchanged.refresh_token, "rt_initial_secret_111");
        assert!(exchanged.expires_at_unix > Timestamp::now().as_second() + 3000);

        let form = captured_form.lock().await.clone().expect("captured form");
        assert!(form.contains("grant_type=authorization_code"));
        assert!(form.contains("client_id=app_test_client"));
        assert!(form.contains("code=code_abc"));
        assert!(form.contains("code_verifier=verifier_xyz"));

        // Refresh rotates refresh_token and updates access_token.
        let refreshed_jwt = make_test_jwt(&json!({
            "https://api.openai.com/auth": {
                "chatgpt_account_id": "acct_codex_001"
            }
        }));
        let refresh_body = json!({
            "access_token": refreshed_jwt,
            "refresh_token": "rt_rotated_secret_222",
            "expires_in": 7200
        })
        .to_string();
        let (refresh_url, refresh_form) = spawn_mock_token_server(200, "OK", refresh_body).await;
        let refreshed = refresh_oauth_tokens(&http, &refresh_url, "app_test_client", &exchanged)
            .await
            .expect("refresh tokens");
        assert_eq!(refreshed.refresh_token, "rt_rotated_secret_222");
        assert_eq!(refreshed.account_id, "acct_codex_001");
        let rform = refresh_form.lock().await.clone().expect("captured refresh form");
        assert!(rform.contains("grant_type=refresh_token"));
        assert!(rform.contains("refresh_token=rt_initial_secret_111"));

        // Refresh error MUST redact current refresh_token & access_token.
        let err_body = format!(
            "invalid_grant for refresh_token {} and Bearer {}",
            refreshed.refresh_token, refreshed.access_token
        );
        let (fail_url, _) = spawn_mock_token_server(401, "Unauthorized", err_body).await;
        let err = refresh_oauth_tokens(&http, &fail_url, "app_test_client", &refreshed)
            .await
            .expect_err("refresh must fail");
        let msg = err.to_string();
        assert!(!msg.contains("rt_rotated_secret_222"), "refresh_token leaked: {msg}");
        assert!(!msg.contains(&refreshed.access_token), "access_token leaked: {msg}");
        assert!(msg.contains("login-openai"));

        // Fallback to id_token when access_token lacks the https://api.openai.com/auth claim.
        let opaque_access = make_test_jwt(&json!({ "sub": "user_without_claim" }));
        let id_jwt = make_test_jwt(&json!({
            "https://api.openai.com/auth": { "chatgpt_account_id": "acct_from_id_token" }
        }));
        let id_fallback_body = json!({
            "access_token": opaque_access,
            "refresh_token": "rt_id_fallback",
            "id_token": id_jwt,
            "expires_in": 1800
        })
        .to_string();
        let (id_url, _) = spawn_mock_token_server(200, "OK", id_fallback_body).await;
        let from_id = exchange_authorization_code(
            &http,
            &id_url,
            "app_test_client",
            CODEX_OAUTH_REDIRECT_URI,
            "code_id_fallback",
            "verifier_id_fallback",
        )
        .await
        .expect("exchange with id_token fallback");
        assert_eq!(from_id.account_id, "acct_from_id_token");
    }

    #[tokio::test]
    async fn loopback_callback_server_reports_bind_conflict_clearly() {
        let first = LoopbackCallbackServer::bind("127.0.0.1", 0)
            .await
            .expect("bind first listener");
        let busy_port = first.local_addr().port();
        let conflict = LoopbackCallbackServer::bind("127.0.0.1", busy_port)
            .await
            .err()
            .expect("second bind on same port must fail");
        assert!(
            conflict.to_string().contains(&busy_port.to_string()),
            "conflict error should report busy port: {conflict}"
        );
        assert!(
            is_addr_in_use(&conflict),
            "bind conflict must preserve io::ErrorKind::AddrInUse for automatic Device Code fallback"
        );

        // If IPv6 loopback [::1] is available and busy on a port while 127.0.0.1 is free, bind MUST fail.
        if let Ok(v6_busy) = TcpListener::bind(("::1", 0)).await {
            let v6_port = v6_busy.local_addr().expect("v6 local addr").port();
            let v6_conflict = LoopbackCallbackServer::bind("127.0.0.1", v6_port)
                .await
                .err()
                .expect("must fail when [::1]:port is already bound");
            assert!(
                v6_conflict.to_string().contains(&v6_port.to_string()),
                "IPv6 conflict error should report busy port: {v6_conflict}"
            );
            assert!(
                is_addr_in_use(&v6_conflict),
                "IPv6 bind conflict must preserve io::ErrorKind::AddrInUse for automatic Device Code fallback"
            );
        }
    }

    #[tokio::test]
    async fn callback_page_renders_bilingual_dark_light_card_and_escapes_untrusted_values() {
        // 1. Accept-Language locale detection
        assert_eq!(detect_callback_locale(None), CallbackLocale::En);
        assert_eq!(detect_callback_locale(Some("en-US,en;q=0.9")), CallbackLocale::En);
        assert_eq!(
            detect_callback_locale(Some("zh-CN,zh;q=0.9,en;q=0.8")),
            CallbackLocale::ZhCn
        );
        assert_eq!(
            detect_callback_locale(Some("en-US;q=0.6,zh-TW;q=0.9")),
            CallbackLocale::ZhCn
        );
        assert_eq!(
            detect_callback_locale(Some("en-US;q=0.9,zh-CN;q=0.5")),
            CallbackLocale::En
        );

        // 2. Return URL sanitization rejects javascript:/data:/credentials and allows http/https
        assert_eq!(
            sanitize_callback_return_url(Some("https://kb-rag.syzroy.com")),
            Some("https://kb-rag.syzroy.com/".to_owned())
        );
        assert_eq!(
            sanitize_callback_return_url(Some("http://127.0.0.1:8000/dashboard")),
            Some("http://127.0.0.1:8000/dashboard".to_owned())
        );
        assert_eq!(sanitize_callback_return_url(Some("javascript:alert(1)")), None);
        assert_eq!(sanitize_callback_return_url(Some("data:text/html,<script>")), None);
        assert_eq!(
            sanitize_callback_return_url(Some("https://user:pass@kb-rag.syzroy.com")),
            None
        );

        // 3. Rendered zh-CN success HTML includes dark/light media query, brand mark, model, effort, zero-retention badge, and safe CTA
        let ctx = CallbackPageContext {
            server_url: Some("https://kb-rag.syzroy.com".to_owned()),
            model: Some("gpt-6.3-astra".to_owned()),
            reasoning_effort: Some("medium".to_owned()),
        };
        let zh_html = render_oauth_callback_html(&ctx, CallbackPageState::Success, CallbackLocale::ZhCn);
        assert!(zh_html.contains("<html lang=\"zh-CN\">"));
        assert!(zh_html.contains("prefers-color-scheme:dark"));
        assert!(zh_html.contains("gpt-6.3-astra"));
        assert!(zh_html.contains("medium"));
        assert!(zh_html.contains("零留存"));
        assert!(zh_html.contains("返回 KB-RAG"));
        assert!(zh_html.contains("href=\"https://kb-rag.syzroy.com/\""));
        assert!(!zh_html.contains("<script"));
        assert!(!zh_html.contains("fonts.googleapis.com"));

        // 4. Rendered en error HTML strictly escapes XSS payloads in error & unsafe URLs
        let xss_ctx = CallbackPageContext {
            server_url: Some("javascript:alert(1)".to_owned()),
            model: Some("<script>alert(1)</script>".to_owned()),
            reasoning_effort: Some("high".to_owned()),
        };
        let err_html = render_oauth_callback_html(
            &xss_ctx,
            CallbackPageState::Error("<img src=x onerror=\"alert('xss')\">"),
            CallbackLocale::En,
        );
        assert!(err_html.contains("<html lang=\"en\">"));
        assert!(err_html.contains("Sign-in could not be completed"));
        assert!(!err_html.contains("<img src=x"));
        assert!(err_html.contains("&lt;img src=x onerror=&quot;alert(&#x27;xss&#x27;)&quot;&gt;"));
        assert!(!err_html.contains("javascript:"));

        // 5. End-to-end loopback HTTP check with Accept-Language: zh-CN
        let server = LoopbackCallbackServer::bind("127.0.0.1", 0)
            .await
            .expect("bind loopback");
        let addr = server.local_addr();
        let ctx_clone = ctx.clone();
        let wait_task = tokio::spawn(async move {
            server
                .wait_for_code_with_context("state_zh_check", Duration::from_secs(5), &ctx_clone)
                .await
        });
        crate::ensure_rustls_crypto_provider();
        let http = Client::builder().redirect(Policy::none()).build().expect("http");
        let resp = http
            .get(format!(
                "http://{addr}/auth/callback?code=code_zh_ok&state=state_zh_check"
            ))
            .header("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")
            .send()
            .await
            .expect("send zh callback");
        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(
            resp.headers().get("cache-control").and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let body = resp.text().await.expect("body");
        assert!(body.contains("<html lang=\"zh-CN\">"));
        assert!(body.contains("返回 KB-RAG"));
        assert!(body.contains("gpt-6.3-astra"));
        assert_eq!(wait_task.await.unwrap().unwrap(), "code_zh_ok");
    }

    #[test]
    fn extract_chatgpt_residency_and_headless_detection_behave_safely() {
        let jwt_data = make_test_jwt(&json!({
            "https://api.openai.com/auth": {
                "chatgpt_account_id": "acct_res_1",
                "chatgpt_data_residency": "eu",
                "chatgpt_compute_residency": "us"
            }
        }));
        assert_eq!(extract_chatgpt_residency(&jwt_data).as_deref(), Some("eu"));

        let jwt_compute = make_test_jwt(&json!({
            "https://api.openai.com/auth": {
                "chatgpt_account_id": "acct_res_2",
                "chatgpt_compute_residency": "us"
            }
        }));
        assert_eq!(extract_chatgpt_residency(&jwt_compute).as_deref(), Some("us"));

        let jwt_none = make_test_jwt(&json!({
            "https://api.openai.com/auth": {
                "chatgpt_account_id": "acct_res_3"
            }
        }));
        assert_eq!(extract_chatgpt_residency(&jwt_none), None);

        // Reject header-injection / control characters in residency claim.
        let jwt_bad = make_test_jwt(&json!({
            "https://api.openai.com/auth": {
                "chatgpt_data_residency": "us\r\nX-Injected: 1"
            }
        }));
        assert_eq!(extract_chatgpt_residency(&jwt_bad), None);
        assert_eq!(extract_chatgpt_residency("malformed"), None);

        // Headless/SSH/Docker detection matrix
        assert!(!should_prefer_device_code(false, false, false));
        assert!(should_prefer_device_code(true, false, false));
        assert!(should_prefer_device_code(false, true, false));
        assert!(should_prefer_device_code(false, false, true));

        // Honest originator constant (never spoofs first-party codex_cli_rs)
        assert_eq!(CODEX_OAUTH_ORIGINATOR, "kb-rag-agent");
        assert_ne!(CODEX_OAUTH_ORIGINATOR, "codex_cli_rs");
    }

    #[tokio::test]
    async fn device_code_flow_polls_exchanges_tokens_and_redacts_secrets() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let access_jwt = make_test_jwt(&json!({
            "https://api.openai.com/auth": {
                "chatgpt_account_id": "acct_device_flow_77"
            }
        }));

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock issuer");
        let addr = listener.local_addr().expect("local_addr");
        let issuer = format!("http://{addr}");
        let poll_count = Arc::new(AtomicUsize::new(0));
        let poll_count_srv = Arc::clone(&poll_count);
        let captured_token_form = Arc::new(Mutex::new(None::<String>));
        let captured_token_form_srv = Arc::clone(&captured_token_form);
        let captured_ua = Arc::new(Mutex::new(None::<String>));
        let captured_ua_srv = Arc::clone(&captured_ua);
        let access_jwt_srv = access_jwt.clone();

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = Vec::with_capacity(4096);
                let mut chunk = [0u8; 1024];
                let mut content_len = 0usize;
                let mut header_end = None;
                while header_end.is_none() {
                    let Ok(n) = stream.read(&mut chunk).await else {
                        break;
                    };
                    if n == 0 {
                        break;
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
                let Some(hdr_end) = header_end else {
                    continue;
                };
                while buf.len() < hdr_end + content_len {
                    let Ok(n) = stream.read(&mut chunk).await else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }

                let header_text = String::from_utf8_lossy(&buf[..hdr_end]).into_owned();
                let req_line = header_text.lines().next().unwrap_or("");
                let path = req_line.split_whitespace().nth(1).unwrap_or("");
                let body_str = String::from_utf8_lossy(&buf[hdr_end..hdr_end + content_len]).into_owned();

                if let Some(ua) = extract_http_header(&header_text, "user-agent") {
                    *captured_ua_srv.lock().await = Some(ua.to_owned());
                }

                let (status, reason, resp_body) = match path {
                    "/api/accounts/deviceauth/usercode" => {
                        let req_json: Value = serde_json::from_str(&body_str).expect("usercode json");
                        assert_eq!(req_json["client_id"], "app_device_test");
                        (
                            200,
                            "OK",
                            json!({
                                "device_auth_id": "da_secret_id_999",
                                "user_code": "ABCD-1234",
                                "usercode": "LEGACY-9999",
                                "interval": "1"
                            })
                            .to_string(),
                        )
                    }
                    "/api/accounts/deviceauth/token" => {
                        let req_json: Value = serde_json::from_str(&body_str).expect("token poll json");
                        assert_eq!(req_json["device_auth_id"], "da_secret_id_999");
                        assert_eq!(req_json["user_code"], "ABCD-1234");
                        let n = poll_count_srv.fetch_add(1, Ordering::SeqCst);
                        if n == 0 {
                            (404, "Not Found", r#"{"error":"authorization_pending"}"#.to_owned())
                        } else if n == 1 {
                            (403, "Forbidden", r#"{"error":"authorization_pending"}"#.to_owned())
                        } else if n == 2 {
                            (429, "Too Many Requests", r#"{"error":"slow_down"}"#.to_owned())
                        } else {
                            (
                                200,
                                "OK",
                                json!({
                                    "authorization_code": "dev_auth_code_secret_123",
                                    "code_challenge": "ignored_challenge",
                                    "code_verifier": "dev_verifier_secret_456"
                                })
                                .to_string(),
                            )
                        }
                    }
                    "/oauth/token" => {
                        *captured_token_form_srv.lock().await = Some(body_str);
                        (
                            200,
                            "OK",
                            json!({
                                "access_token": access_jwt_srv,
                                "refresh_token": "rt_device_secret_888",
                                "expires_in": 3600
                            })
                            .to_string(),
                        )
                    }
                    _ => (404, "Not Found", "{}".to_owned()),
                };

                let response = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        let http = build_oauth_http_client().expect("oauth http");
        let mut seen_session = None;
        let creds = run_device_code_flow_with_issuer(
            &http,
            &issuer,
            "app_device_test",
            Duration::from_secs(5),
            Some(Duration::from_millis(10)),
            |session| {
                seen_session = Some(session.clone());
            },
        )
        .await
        .expect("device code flow succeeds");

        let session = seen_session.expect("callback received session");
        assert_eq!(session.verification_url, format!("{issuer}/codex/device"));
        assert_eq!(session.user_code, "ABCD-1234");
        assert_eq!(session.interval_secs, 1);
        let session_dbg = format!("{session:?}");
        assert!(!session_dbg.contains("da_secret_id_999"), "Debug leaked device_auth_id");
        assert!(session_dbg.contains("[REDACTED]"));

        assert_eq!(poll_count.load(Ordering::SeqCst), 4);
        assert_eq!(creds.account_id, "acct_device_flow_77");
        assert_eq!(creds.refresh_token, "rt_device_secret_888");

        let form = captured_token_form.lock().await.clone().expect("captured token form");
        assert!(form.contains("grant_type=authorization_code"));
        assert!(form.contains("client_id=app_device_test"));
        assert!(form.contains("code=dev_auth_code_secret_123"));
        assert!(form.contains("code_verifier=dev_verifier_secret_456"));
        assert!(
            form.contains("%2Fdeviceauth%2Fcallback"),
            "redirect_uri must target /deviceauth/callback: {form}"
        );

        let ua = captured_ua.lock().await.clone().expect("captured user-agent");
        assert_eq!(ua, format!("kb-rag-agent/{AGENT_VERSION}"));

        // Verify DeviceAuthCodeResponse Debug redacts both secrets
        let auth_dbg = format!(
            "{:?}",
            DeviceAuthCodeResponse {
                authorization_code: "secret_ac".to_owned(),
                code_verifier: "secret_cv".to_owned(),
            }
        );
        assert!(!auth_dbg.contains("secret_ac"));
        assert!(!auth_dbg.contains("secret_cv"));
    }

    #[tokio::test]
    async fn device_code_error_paths_report_actionable_redacted_errors() {
        let http = build_oauth_http_client().expect("oauth http");

        // 1. 404 on /usercode gives clear disabled message
        let (url_404, _) = spawn_mock_token_server(404, "Not Found", r#"{"error":"not_found"}"#.to_owned()).await;
        let issuer_404 = url_404.trim_end_matches("/oauth/token");
        let err_404 = request_device_code(&http, issuer_404, "app_test")
            .await
            .expect_err("404 must fail");
        assert!(err_404.to_string().contains("not enabled"));

        // 2. 500 on /token poll redacts device_auth_id and user_code
        let (url_500, _) = spawn_mock_token_server(
            500,
            "Internal Server Error",
            "boom for da_leak_secret_xyz and CODE-9999".to_owned(),
        )
        .await;
        let issuer_500 = url_500.trim_end_matches("/oauth/token");
        let session = DeviceCodeSession {
            verification_url: format!("{issuer_500}/codex/device"),
            user_code: "CODE-9999".to_owned(),
            device_auth_id: "da_leak_secret_xyz".to_owned(),
            interval_secs: 1,
        };
        let err_500 = poll_device_authorization_code(
            &http,
            issuer_500,
            &session,
            Duration::from_secs(2),
            Some(Duration::from_millis(5)),
        )
        .await
        .expect_err("500 must fail");
        let msg = err_500.to_string();
        assert!(!msg.contains("da_leak_secret_xyz"), "device_auth_id leaked: {msg}");
        assert!(!msg.contains("CODE-9999"), "user_code leaked: {msg}");

        // 3. Timeout exits cleanly without firing extra post-deadline polls
        let pending_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind pending server");
        let pending_addr = pending_listener.local_addr().expect("pending addr");
        let pending_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let pending_hits_srv = Arc::clone(&pending_hits);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = pending_listener.accept().await {
                pending_hits_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let resp = "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        let timeout_session = DeviceCodeSession {
            verification_url: format!("http://{pending_addr}/codex/device"),
            user_code: "WAIT-0001".to_owned(),
            device_auth_id: "da_timeout_test".to_owned(),
            interval_secs: 1,
        };
        let err_timeout = poll_device_authorization_code(
            &http,
            &format!("http://{pending_addr}"),
            &timeout_session,
            Duration::from_millis(160),
            Some(Duration::from_millis(90)),
        )
        .await
        .expect_err("timeout must fail");
        assert!(err_timeout.to_string().contains("timed out"));
        let hits = pending_hits.load(std::sync::atomic::Ordering::SeqCst);
        assert!(
            (1..=2).contains(&hits),
            "should stop cleanly before overshooting deadline (got {hits} polls)"
        );

        // 4. Transient body-read/TCP drops recover within retry budget and succeed on later poll
        let flaky_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind flaky server");
        let flaky_addr = flaky_listener.local_addr().expect("flaky addr");
        let flaky_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let flaky_hits_srv = Arc::clone(&flaky_hits);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = flaky_listener.accept().await {
                let n = flaky_hits_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                if n == 0 {
                    // Send truncated body with Content-Length mismatch to trigger read_bounded_oauth_body error
                    let _ = stream
                        .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 500\r\nConnection: close\r\n\r\npart")
                        .await;
                    let _ = stream.shutdown().await;
                } else {
                    let body = json!({
                        "authorization_code": "recovered_code",
                        "code_verifier": "recovered_verifier"
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                }
            }
        });
        let flaky_session = DeviceCodeSession {
            verification_url: format!("http://{flaky_addr}/codex/device"),
            user_code: "FLAKY-001".to_owned(),
            device_auth_id: "da_flaky_test".to_owned(),
            interval_secs: 1,
        };
        let recovered = poll_device_authorization_code(
            &http,
            &format!("http://{flaky_addr}"),
            &flaky_session,
            Duration::from_secs(2),
            Some(Duration::from_millis(10)),
        )
        .await
        .expect("single transient body error must recover");
        assert_eq!(recovered.authorization_code, "recovered_code");
        assert_eq!(recovered.code_verifier, "recovered_verifier");
    }
}
