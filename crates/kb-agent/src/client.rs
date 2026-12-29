use std::time::Duration;

use anyhow::{Context, Result, bail};
use kb_sync::protocol::{AgentPlatform, AgentUpdateCheckResponse, HeartbeatRequest, HeartbeatResponse};
use reqwest::redirect::Policy;

/// Agent binary version reported in heartbeats, tunnel handshakes, and `--version`.
///
/// Release builds inject `KB_RAG_AGENT_RELEASE_VERSION` (exact stripped SemVer from the release tag)
/// so `AGENT_VERSION` always matches the published GitHub Release tag.
pub const AGENT_VERSION: &str = match option_env!("KB_RAG_AGENT_RELEASE_VERSION") {
    Some(v) if !v.is_empty() => v,
    _ => env!("CARGO_PKG_VERSION"),
};

/// HTTP client talking exclusively to `/api/agent/v1/*` using the vault-scoped bearer token.
#[derive(Clone)]
pub struct AgentClient {
    http: reqwest::Client,
    download_http: reqwest::Client,
    server_url: String,
    token: String,
}

impl AgentClient {
    pub fn new(server_url: impl Into<String>, token: impl Into<String>) -> Result<Self> {
        crate::ensure_rustls_crypto_provider();
        let user_agent = format!("kb-rag-agent/{AGENT_VERSION}");
        let http = reqwest::Client::builder()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(30))
            .user_agent(&user_agent)
            .build()
            .context("failed to build HTTP client")?;

        let download_http = reqwest::Client::builder()
            .redirect(Policy::none())
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(180))
            .user_agent(&user_agent)
            .build()
            .context("failed to build update download HTTP client")?;

        let server_url = server_url.into().trim_end_matches('/').to_owned();
        Ok(Self {
            http,
            download_http,
            server_url,
            token: token.into(),
        })
    }

    pub async fn heartbeat(&self, payload: &HeartbeatRequest) -> Result<HeartbeatResponse> {
        let url = format!("{}/api/agent/v1/heartbeat", self.server_url);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.token)
            .json(payload)
            .send()
            .await
            .with_context(|| format!("heartbeat request to {url} failed"))?;

        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            bail!("heartbeat failed ({status}): {body}");
        }

        resp.json::<HeartbeatResponse>()
            .await
            .context("failed to decode heartbeat response")
    }

    pub async fn check_update(&self, platform: AgentPlatform) -> Result<AgentUpdateCheckResponse> {
        let url = format!(
            "{}/api/agent/v1/updates/latest?platform={}",
            self.server_url,
            platform.as_str()
        );
        let resp = self
            .http
            .get(&url)
            .bearer_auth(&self.token)
            .send()
            .await
            .with_context(|| format!("update check request to {url} failed"))?;

        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            bail!("update check failed ({status}): {body}");
        }

        resp.json::<AgentUpdateCheckResponse>()
            .await
            .context("failed to decode update check response")
    }

    pub async fn download_update_stream(&self, download_path: &str) -> Result<reqwest::Response> {
        let trimmed = download_path.trim();
        if !trimmed.starts_with("/api/agent/v1/updates/download")
            || trimmed.starts_with("//")
            || trimmed.contains("://")
        {
            bail!("refusing untrusted update download path '{trimmed}'");
        }

        let url = format!("{}{trimmed}", self.server_url);
        let resp = self
            .download_http
            .get(&url)
            .bearer_auth(&self.token)
            .send()
            .await
            .with_context(|| format!("update download request to {url} failed"))?;

        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            bail!("update download failed ({status}): {body}");
        }

        Ok(resp)
    }
}
