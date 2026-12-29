use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use futures_util::StreamExt;
use kb_sync::tunnel::{
    AgentLlmRelayMetadata, TUNNEL_CAPABILITIES_HEADER, TUNNEL_CAPABILITY_SEARCH_FILTERS,
    TUNNEL_CAPABILITY_STRICT_AS_OF, TunnelErrorPayload, TunnelPayload, TunnelRequest, TunnelRequestEnvelope,
    TunnelResponse, TunnelUpdateStatusResult,
};
use rand::RngExt;
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tracing::{debug, info, warn};

use crate::client::AGENT_VERSION;
use crate::llm_relay::{AgentLlmRelay, UpdateLlmSettingsError, sanitize_relay_error_with_secrets};
use crate::local_index::SharedVaultIndex;
use crate::updater::{InflightRpcTracker, UpdateTriggerRequest};

/// Maximum buffered SSE bytes before disconnecting a stalled/malformed stream (4 MiB).
const MAX_SSE_BUFFER_BYTES: usize = 4 * 1024 * 1024;
/// Maximum idle time waiting for the next SSE chunk/keepalive before assuming a half-open socket.
/// Server emits keepalive comments every 15s, so 45s tolerates 2 missed keepalives cleanly.
const SSE_IDLE_TIMEOUT: Duration = Duration::from_secs(45);
/// Maximum concurrent local vault RPC workers to bound CPU & RAM on NAS/Docker hosts.
const MAX_CONCURRENT_RPCS: usize = 8;
/// Separate concurrency pool for outbound LLM relay calls so slow LLM turns never starve vault reads.
const MAX_CONCURRENT_LLM_RPCS: usize = 4;

/// Capabilities advertised by this `kb-rag-agent` build on tunnel registration (`X-Agent-Capabilities`).
pub const AGENT_TUNNEL_CAPABILITIES: &[&str] = &[TUNNEL_CAPABILITY_SEARCH_FILTERS, TUNNEL_CAPABILITY_STRICT_AS_OF];

/// Lifecycle state transitions reported by [`TunnelClient`] (strictly non-secret).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelConnectionState {
    Connecting,
    Connected,
    Disconnected {
        reason: Option<String>,
        retry_in_ms: Option<u64>,
    },
    Stopped,
}

/// Persistent outbound SSE command-stream + HTTP reply tunnel client.
#[derive(Clone)]
pub struct TunnelClient {
    stream_http: reqwest::Client,
    reply_http: reqwest::Client,
    server_url: String,
    token: String,
    llm_relay: Arc<RwLock<Option<Arc<AgentLlmRelay>>>>,
    inflight_tracker: Arc<InflightRpcTracker>,
    update_trigger_tx: Option<mpsc::Sender<UpdateTriggerRequest>>,
    status_tx: Option<mpsc::UnboundedSender<TunnelConnectionState>>,
}

impl TunnelClient {
    pub fn new(server_url: impl Into<String>, token: impl Into<String>) -> Result<Self> {
        crate::ensure_rustls_crypto_provider();
        let stream_http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .tcp_keepalive(Some(Duration::from_secs(30)))
            .user_agent(format!("kb-rag-agent/{AGENT_VERSION}"))
            .build()
            .context("failed to build tunnel stream HTTP client")?;

        let reply_http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .user_agent(format!("kb-rag-agent/{AGENT_VERSION}"))
            .build()
            .context("failed to build tunnel reply HTTP client")?;

        Ok(Self {
            stream_http,
            reply_http,
            server_url: server_url.into().trim_end_matches('/').to_owned(),
            token: token.into(),
            llm_relay: Arc::new(RwLock::new(None)),
            inflight_tracker: InflightRpcTracker::new(),
            update_trigger_tx: None,
            status_tx: None,
        })
    }

    /// Attach an optional local [`AgentLlmRelay`] so the agent advertises non-secret relay capability
    /// metadata and executes `LlmComplete` RPCs directly from the user's PC/NAS.
    #[must_use]
    pub fn with_llm_relay(self, relay: Option<Arc<AgentLlmRelay>>) -> Self {
        self.set_llm_relay(relay);
        self
    }

    /// Hot-swap or clear the active [`AgentLlmRelay`] across all clones of this [`TunnelClient`]
    /// without interrupting in-flight RPCs or tearing down the live SSE tunnel session.
    pub fn set_llm_relay(&self, relay: Option<Arc<AgentLlmRelay>>) {
        let mut guard = self.llm_relay.write().unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = relay;
    }

    /// Snapshot the currently attached [`AgentLlmRelay`], if any.
    #[must_use]
    pub fn current_llm_relay(&self) -> Option<Arc<AgentLlmRelay>> {
        self.llm_relay
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Attach a shared [`InflightRpcTracker`] so the self-updater can wait for active RPCs to drain.
    #[must_use]
    pub fn with_inflight_tracker(mut self, tracker: Arc<InflightRpcTracker>) -> Self {
        self.inflight_tracker = tracker;
        self
    }

    /// Attach a channel that receives server-initiated `TriggerUpdate` RPC requests.
    #[must_use]
    pub fn with_update_trigger(mut self, tx: Option<mpsc::Sender<UpdateTriggerRequest>>) -> Self {
        self.update_trigger_tx = tx;
        self
    }

    /// Attach an unbounded channel that receives non-secret tunnel connection lifecycle transitions.
    #[must_use]
    pub fn with_status_sender(mut self, tx: Option<mpsc::UnboundedSender<TunnelConnectionState>>) -> Self {
        self.status_tx = tx;
        self
    }

    fn emit_status(&self, state: TunnelConnectionState) {
        if let Some(ref tx) = self.status_tx {
            let _ = tx.send(state);
        }
    }

    /// Returns the shared active-RPC tracker used for graceful update draining.
    #[must_use]
    pub fn inflight_tracker(&self) -> Arc<InflightRpcTracker> {
        Arc::clone(&self.inflight_tracker)
    }

    /// Non-secret LLM relay metadata currently advertised by this tunnel client.
    #[must_use]
    pub fn llm_relay_metadata(&self) -> AgentLlmRelayMetadata {
        self.current_llm_relay().map(|r| r.metadata()).unwrap_or_default()
    }

    /// Connect once to `GET /api/agent/v1/tunnel/events` and dispatch incoming `rpc` frames
    /// concurrently against `index` until EOF, shutdown, or `max_requests` replies complete.
    pub async fn run_session(
        &self,
        index: &SharedVaultIndex,
        max_requests: Option<usize>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<usize> {
        let snap = index.heartbeat_snapshot();
        let url = format!("{}/api/agent/v1/tunnel/events", self.server_url);
        let relay_meta = self.llm_relay_metadata();

        let mut req = self
            .stream_http
            .get(&url)
            .bearer_auth(&self.token)
            .header("Accept", "text/event-stream")
            .header("X-Agent-Version", AGENT_VERSION)
            .header(TUNNEL_CAPABILITIES_HEADER, AGENT_TUNNEL_CAPABILITIES.join(","))
            .header("X-Vault-Revision", snap.vault_revision.to_string())
            .header("X-Vault-File-Count", snap.file_count.to_string())
            .header("X-Vault-Staged-Note-Count", snap.staged_note_count.to_string())
            .header("X-Agent-Status", snap.status)
            .header("X-Agent-Llm-Relay", if relay_meta.available { "true" } else { "false" });
        if let Some(ref provider) = relay_meta.provider_label {
            req = req.header("X-Agent-Llm-Provider", provider);
        }
        if let Some(ref model) = relay_meta.model {
            req = req.header("X-Agent-Llm-Model", model);
        }
        if let Some(ref reasoning_effort) = relay_meta.reasoning_effort {
            req = req.header("X-Agent-Llm-Reasoning-Effort", reasoning_effort);
        }

        let resp = req
            .send()
            .await
            .with_context(|| format!("failed to open outbound tunnel stream at {url}"))?;

        let http_status = resp.status();
        if !http_status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            bail!("tunnel stream rejected ({http_status}): {body}");
        }

        info!(
            server = %self.server_url,
            revision = snap.vault_revision,
            file_count = snap.file_count,
            staged_note_count = snap.staged_note_count,
            llm_relay = relay_meta.available,
            llm_provider = relay_meta.provider_label.as_deref().unwrap_or("none"),
            llm_model = relay_meta.model.as_deref().unwrap_or("none"),
            llm_reasoning_effort = relay_meta.reasoning_effort.as_deref().unwrap_or("none"),
            "outbound live tunnel connected"
        );
        self.emit_status(TunnelConnectionState::Connected);

        let mut byte_stream = resp.bytes_stream();
        // Buffer raw bytes until a complete `\n\n` or `\r\n\r\n` frame delimiter arrives so
        // multibyte UTF-8 characters (e.g. CJK note paths/queries) split across TCP chunks are never corrupted.
        let mut buffer: Vec<u8> = Vec::with_capacity(4096);
        let handled = Arc::new(AtomicUsize::new(0));
        let rpc_semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_RPCS));
        let llm_semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_LLM_RPCS));
        let inflight_llm: Arc<Mutex<HashMap<String, oneshot::Sender<()>>>> = Arc::new(Mutex::new(HashMap::new()));
        let mut inflight: Vec<tokio::task::JoinHandle<()>> = Vec::new();
        let mut session_err: Option<anyhow::Error> = None;

        'session: loop {
            tokio::select! {
                _ = wait_for_shutdown(&mut shutdown_rx) => {
                    info!("tunnel session stopping on shutdown signal");
                    break 'session;
                }
                chunk_outcome = tokio::time::timeout(SSE_IDLE_TIMEOUT, byte_stream.next()) => {
                    let maybe_chunk = match chunk_outcome {
                        Ok(item) => item,
                        Err(_) => {
                            session_err = Some(anyhow::anyhow!(
                                "tunnel SSE stream timed out after {}s with no keepalive or event",
                                SSE_IDLE_TIMEOUT.as_secs()
                            ));
                            break 'session;
                        }
                    };

                    let Some(chunk_res) = maybe_chunk else {
                        info!("outbound tunnel stream closed by server");
                        break 'session;
                    };
                    let bytes = chunk_res.context("error reading SSE chunk from tunnel stream")?;
                    if buffer.len().saturating_add(bytes.len()) > MAX_SSE_BUFFER_BYTES {
                        session_err = Some(anyhow::anyhow!(
                            "tunnel SSE frame buffer exceeded {} bytes limit",
                            MAX_SSE_BUFFER_BYTES
                        ));
                        break 'session;
                    }
                    buffer.extend_from_slice(&bytes);

                    while let Some(raw_frame_bytes) = take_next_sse_frame_bytes(&mut buffer) {
                        let raw_frame = String::from_utf8_lossy(&raw_frame_bytes);
                        let Some((event_name, data)) = parse_sse_frame(&raw_frame) else {
                            continue;
                        };
                        match event_name.as_str() {
                            "connected" => {
                                debug!(payload = %data, "tunnel handshake confirmed");
                            }
                            "rpc" => {
                                let envelope: TunnelRequestEnvelope = match serde_json::from_str(&data) {
                                    Ok(env) => env,
                                    Err(err) => {
                                        warn!(error = %err, "failed to decode TunnelRequestEnvelope");
                                        if let Ok(raw_val) = serde_json::from_str::<serde_json::Value>(&data)
                                            && let Some(rpc_id) = raw_val.get("rpc_id").and_then(|v| v.as_str())
                                        {
                                            let rpc_id = rpc_id.to_owned();
                                            let err_msg = format!(
                                                "Unsupported or malformed tunnel RPC request for kb-rag-agent/{AGENT_VERSION}: {err}"
                                            );
                                            let client_clone = self.clone();
                                            let tracker_clone = Arc::clone(&self.inflight_tracker);
                                            let handle = tokio::spawn(async move {
                                                let _rpc_guard = tracker_clone.enter();
                                                let reply = TunnelResponse {
                                                    rpc_id: rpc_id.clone(),
                                                    agent_local_ms: 0.0,
                                                    payload: TunnelPayload::Error(TunnelErrorPayload::new(
                                                        "unsupported_rpc",
                                                        err_msg,
                                                    )),
                                                };
                                                if let Err(post_err) = client_clone.post_reply(&reply).await {
                                                    warn!(rpc_id = %rpc_id, error = %post_err, "failed to post unsupported_rpc reply");
                                                }
                                            });
                                            inflight.push(handle);
                                        }
                                        continue;
                                    }
                                };

                                match envelope.request {
                                    TunnelRequest::CancelRpc { target_rpc_id } => {
                                        let cancel_tx = {
                                            let mut guard = inflight_llm
                                                .lock()
                                                .unwrap_or_else(|poisoned| poisoned.into_inner());
                                            guard.remove(&target_rpc_id)
                                        };
                                        if let Some(tx) = cancel_tx {
                                            let _ = tx.send(());
                                            debug!(target_rpc_id = %target_rpc_id, "cancelled in-flight LLM relay RPC on cancel_rpc");
                                        }
                                        continue;
                                    }
                                    TunnelRequest::TriggerUpdate { target_version, force } => {
                                        let rpc_id = envelope.rpc_id;
                                        let client_clone = self.clone();
                                        let trigger_tx = self.update_trigger_tx.clone();
                                        let handled_clone = Arc::clone(&handled);
                                        let tracker_clone = Arc::clone(&self.inflight_tracker);

                                        let handle = tokio::spawn(async move {
                                            let _rpc_guard = tracker_clone.enter();
                                            let started = Instant::now();
                                            let status = if let Some(tx) = trigger_tx {
                                                let (reply_tx, reply_rx) = oneshot::channel();
                                                if tx
                                                    .send(UpdateTriggerRequest {
                                                        target_version: target_version.clone(),
                                                        force,
                                                        reply_tx,
                                                    })
                                                    .await
                                                    .is_err()
                                                {
                                                    TunnelUpdateStatusResult {
                                                        status: "error".to_owned(),
                                                        current_version: AGENT_VERSION.to_owned(),
                                                        target_version,
                                                        message: "Agent updater coordinator is shutting down."
                                                            .to_owned(),
                                                    }
                                                } else {
                                                    match tokio::time::timeout(Duration::from_secs(10), reply_rx).await
                                                    {
                                                        Ok(Ok(res)) => res,
                                                        _ => TunnelUpdateStatusResult {
                                                            status: "error".to_owned(),
                                                            current_version: AGENT_VERSION.to_owned(),
                                                            target_version,
                                                            message: "Timed out waiting for agent update check."
                                                                .to_owned(),
                                                        },
                                                    }
                                                }
                                            } else {
                                                TunnelUpdateStatusResult {
                                                    status: "unsupported".to_owned(),
                                                    current_version: AGENT_VERSION.to_owned(),
                                                    target_version,
                                                    message: "Remote self-update is not enabled in this agent mode."
                                                        .to_owned(),
                                                }
                                            };

                                            let agent_local_ms =
                                                ((started.elapsed().as_secs_f64() * 1000.0) * 100.0).round() / 100.0;
                                            let reply = TunnelResponse {
                                                rpc_id: rpc_id.clone(),
                                                agent_local_ms,
                                                payload: TunnelPayload::UpdateStatus(status),
                                            };
                                            if let Err(err) = client_clone.post_reply(&reply).await {
                                                warn!(rpc_id = %rpc_id, method = "trigger_update", error = %err, "failed to post TriggerUpdate reply");
                                            } else {
                                                handled_clone.fetch_add(1, Ordering::SeqCst);
                                            }
                                        });
                                        inflight.push(handle);
                                    }
                                    TunnelRequest::UpdateLlmSettings {
                                        model,
                                        reasoning_effort,
                                    } => {
                                        let rpc_id = envelope.rpc_id;
                                        let client_clone = self.clone();
                                        let relay_clone = self.current_llm_relay();
                                        let handled_clone = Arc::clone(&handled);
                                        let tracker_clone = Arc::clone(&self.inflight_tracker);

                                        let handle = tokio::spawn(async move {
                                            let _rpc_guard = tracker_clone.enter();
                                            let started = Instant::now();
                                            let payload = match relay_clone {
                                                Some(relay) => {
                                                    let outcome = tokio::task::spawn_blocking(move || {
                                                        relay.update_settings(&model, reasoning_effort.as_deref())
                                                    })
                                                    .await;
                                                    match outcome {
                                                        Ok(Ok(meta)) => {
                                                            info!(
                                                                model = meta.model.as_deref().unwrap_or("none"),
                                                                reasoning_effort =
                                                                    meta.reasoning_effort.as_deref().unwrap_or("none"),
                                                                "updated local Agent LLM Relay settings live"
                                                            );
                                                            TunnelPayload::LlmRelayMetadata(meta)
                                                        }
                                                        Ok(Err(UpdateLlmSettingsError::Validation(msg))) => {
                                                            TunnelPayload::Error(TunnelErrorPayload::new(
                                                                "invalid_llm_settings",
                                                                msg,
                                                            ))
                                                        }
                                                        Ok(Err(err @ UpdateLlmSettingsError::PersistFailed)) => {
                                                            TunnelPayload::Error(TunnelErrorPayload::new(
                                                                "llm_config_persist_failed",
                                                                err.to_string(),
                                                            ))
                                                        }
                                                        Err(err) => TunnelPayload::Error(TunnelErrorPayload::new(
                                                            "internal_error",
                                                            format!("Failed to update local LLM settings: {err}"),
                                                        )),
                                                    }
                                                }
                                                None => TunnelPayload::Error(TunnelErrorPayload::new(
                                                    "llm_not_configured",
                                                    "This kb-rag-agent does not have a local LLM configured. Run `kb-rag-agent login-openai` or `kb-rag-agent configure-llm` on your PC/NAS first.",
                                                )),
                                            };

                                            let agent_local_ms =
                                                ((started.elapsed().as_secs_f64() * 1000.0) * 100.0).round() / 100.0;
                                            let reply = TunnelResponse {
                                                rpc_id: rpc_id.clone(),
                                                agent_local_ms,
                                                payload,
                                            };
                                            if let Err(err) = client_clone.post_reply(&reply).await {
                                                warn!(rpc_id = %rpc_id, method = "update_llm_settings", error = %err, "failed to post UpdateLlmSettings reply");
                                            } else {
                                                handled_clone.fetch_add(1, Ordering::SeqCst);
                                            }
                                        });
                                        inflight.push(handle);
                                    }
                                    TunnelRequest::LlmComplete(llm_req) => {
                                        // Register cancellation handle BEFORE spawning and acquire `llm_semaphore`
                                        // INSIDE the spawned task so saturated LLM slots never head-of-line block
                                        // `CancelRpc` frames or fast local vault RPCs, and cleanup never races insert.
                                        let (cancel_tx, mut cancel_rx) = oneshot::channel::<()>();
                                        let rpc_id = envelope.rpc_id;
                                        {
                                            let mut guard = inflight_llm
                                                .lock()
                                                .unwrap_or_else(|poisoned| poisoned.into_inner());
                                            guard.insert(rpc_id.clone(), cancel_tx);
                                        }

                                        let client_clone = self.clone();
                                        let relay_clone = self.current_llm_relay();
                                        let handled_clone = Arc::clone(&handled);
                                        let inflight_llm_clone = Arc::clone(&inflight_llm);
                                        let llm_sem_clone = Arc::clone(&llm_semaphore);
                                        let tracker_clone = Arc::clone(&self.inflight_tracker);
                                        let mut task_shutdown_rx = shutdown_rx.clone();

                                        let handle = tokio::spawn(async move {
                                            let _rpc_guard = tracker_clone.enter();
                                            struct CleanupGuard {
                                                map: Arc<Mutex<HashMap<String, oneshot::Sender<()>>>>,
                                                key: String,
                                            }
                                            impl Drop for CleanupGuard {
                                                fn drop(&mut self) {
                                                    let mut guard = self
                                                        .map
                                                        .lock()
                                                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                                                    guard.remove(&self.key);
                                                }
                                            }
                                            let _cleanup = CleanupGuard {
                                                map: inflight_llm_clone,
                                                key: rpc_id.clone(),
                                            };

                                            let _permit = tokio::select! {
                                                biased;
                                                _ = &mut cancel_rx => return,
                                                _ = wait_for_shutdown(&mut task_shutdown_rx) => return,
                                                res = llm_sem_clone.acquire_owned() => match res {
                                                    Ok(p) => p,
                                                    Err(_) => return,
                                                },
                                            };

                                            let started = Instant::now();
                                            let payload = match relay_clone {
                                                Some(relay) => {
                                                    tokio::select! {
                                                        biased;
                                                        _ = &mut cancel_rx => return,
                                                        _ = wait_for_shutdown(&mut task_shutdown_rx) => return,
                                                        payload = relay.complete(llm_req) => payload,
                                                    }
                                                }
                                                None => TunnelPayload::Error(TunnelErrorPayload::new(
                                                    "llm_not_configured",
                                                    "This kb-rag-agent does not have a local LLM configured. Run `kb-rag-agent configure-llm` or configure BYOK in browser Model Settings.",
                                                )),
                                            };
                                            let agent_local_ms =
                                                ((started.elapsed().as_secs_f64() * 1000.0) * 100.0).round() / 100.0;
                                            let reply = TunnelResponse {
                                                rpc_id: rpc_id.clone(),
                                                agent_local_ms,
                                                payload,
                                            };

                                            if let Err(err) = client_clone.post_reply(&reply).await {
                                                warn!(rpc_id = %rpc_id, method = "llm_complete", error = %err, "failed to post LLM tunnel reply");
                                            } else {
                                                handled_clone.fetch_add(1, Ordering::SeqCst);
                                            }
                                        });

                                        inflight.push(handle);
                                    }
                                    vault_req => {
                                        let permit = tokio::select! {
                                            res = Arc::clone(&rpc_semaphore).acquire_owned() => match res {
                                                Ok(p) => p,
                                                Err(_) => break 'session,
                                            },
                                            _ = wait_for_shutdown(&mut shutdown_rx) => {
                                                info!("tunnel session stopping on shutdown signal while waiting for RPC slot");
                                                break 'session;
                                            }
                                        };

                                        let vault_envelope = TunnelRequestEnvelope {
                                            rpc_id: envelope.rpc_id,
                                            request: vault_req,
                                        };
                                        let client_clone = self.clone();
                                        let index_clone = index.clone();
                                        let handled_clone = Arc::clone(&handled);
                                        let tracker_clone = Arc::clone(&self.inflight_tracker);
                                        let handle = tokio::spawn(async move {
                                            let _rpc_guard = tracker_clone.enter();
                                            let _permit = permit;
                                            let rpc_id = vault_envelope.rpc_id.clone();
                                            let method = vault_envelope.request.method_name();
                                            let reply = index_clone.handle_envelope_async(vault_envelope).await;

                                            if let Err(err) = client_clone.post_reply(&reply).await {
                                                warn!(rpc_id = %rpc_id, method, error = %err, "failed to post tunnel reply");
                                            } else {
                                                handled_clone.fetch_add(1, Ordering::SeqCst);
                                            }
                                        });
                                        inflight.push(handle);
                                    }
                                }

                                if let Some(limit) = max_requests
                                    && inflight.len() >= limit
                                {
                                    // Wait for the spawned batch to finish replying before closing session.
                                    for h in inflight.drain(..) {
                                        let _ = h.await;
                                    }
                                    return Ok(handled.load(Ordering::SeqCst));
                                }
                            }
                            other => {
                                debug!(event = other, "ignoring non-rpc tunnel SSE event");
                            }
                        }
                    }

                    // Reap completed handles to keep Vec bounded on long-lived connections.
                    inflight.retain(|h| !h.is_finished());
                }
            }
        }

        // Cancel any in-flight LLM relay requests immediately when the tunnel session closes/shuts down.
        {
            let mut guard = inflight_llm.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            for (_, tx) in guard.drain() {
                let _ = tx.send(());
            }
        }

        for h in inflight {
            let _ = h.await;
        }

        if let Some(err) = session_err {
            return Err(err);
        }

        Ok(handled.load(Ordering::SeqCst))
    }

    /// Run a persistent auto-reconnecting tunnel loop with exponential backoff + jitter.
    pub async fn run_forever(&self, index: &SharedVaultIndex, shutdown_rx: watch::Receiver<bool>) {
        let mut backoff_ms: u64 = 500;
        const MAX_BACKOFF_MS: u64 = 30_000;

        loop {
            if *shutdown_rx.borrow() {
                break;
            }

            self.emit_status(TunnelConnectionState::Connecting);
            let session_start = std::time::Instant::now();
            let disconnect_reason = match self.run_session(index, None, shutdown_rx.clone()).await {
                Ok(count) => {
                    info!(handled_rpcs = count, "tunnel session ended cleanly");
                    if session_start.elapsed() >= Duration::from_secs(5) {
                        backoff_ms = 500;
                    }
                    None
                }
                Err(err) => {
                    warn!(error = %err, backoff_ms, "outbound tunnel disconnected; reconnecting");
                    Some(sanitize_relay_error_with_secrets(
                        &err.to_string(),
                        &[&self.token],
                        None,
                    ))
                }
            };

            if *shutdown_rx.borrow() {
                break;
            }

            let jitter_ms = rand::rng().random_range(0..=(backoff_ms / 4).max(50));
            let sleep_dur = Duration::from_millis(backoff_ms.saturating_add(jitter_ms));
            self.emit_status(TunnelConnectionState::Disconnected {
                reason: disconnect_reason,
                retry_in_ms: Some(sleep_dur.as_millis() as u64),
            });
            let mut rx = shutdown_rx.clone();
            tokio::select! {
                _ = tokio::time::sleep(sleep_dur) => {}
                _ = rx.changed() => {
                    if *rx.borrow() {
                        break;
                    }
                }
            }
            backoff_ms = (backoff_ms.saturating_mul(2)).min(MAX_BACKOFF_MS);
        }

        self.emit_status(TunnelConnectionState::Stopped);
    }

    pub async fn post_reply(&self, reply: &TunnelResponse) -> Result<()> {
        let url = format!("{}/api/agent/v1/tunnel/reply/{}", self.server_url, reply.rpc_id);
        let resp = self
            .reply_http
            .post(&url)
            .bearer_auth(&self.token)
            .json(reply)
            .send()
            .await
            .with_context(|| format!("failed to POST tunnel reply to {url}"))?;

        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            bail!("tunnel reply rejected ({status}): {body}");
        }
        Ok(())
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

fn take_next_sse_frame_bytes(buffer: &mut Vec<u8>) -> Option<Vec<u8>> {
    // Find earliest blank line delimiter (`\n\n` or `\r\n\r\n`) on raw bytes.
    let lf = buffer.windows(2).position(|w| w == b"\n\n").map(|pos| (pos, 2));
    let crlf = buffer.windows(4).position(|w| w == b"\r\n\r\n").map(|pos| (pos, 4));
    let (pos, delim_len) = match (lf, crlf) {
        (Some(a), Some(b)) => {
            if a.0 <= b.0 {
                a
            } else {
                b
            }
        }
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => return None,
    };

    let frame = buffer[..pos].to_vec();
    buffer.drain(..pos + delim_len);
    Some(frame)
}

fn parse_sse_frame(raw: &str) -> Option<(String, String)> {
    let mut event_name = "message".to_owned();
    let mut data_lines = Vec::new();

    for line in raw.lines() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() || trimmed.starts_with(':') {
            continue;
        }
        if let Some(ev) = trimmed.strip_prefix("event:") {
            event_name = ev.trim().to_owned();
        } else if let Some(d) = trimmed.strip_prefix("data:") {
            data_lines.push(d.strip_prefix(' ').unwrap_or(d));
        }
    }

    if data_lines.is_empty() {
        return None;
    }

    Some((event_name, data_lines.join("\n")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sse_byte_buffer_preserves_multibyte_cjk_utf8_split_across_chunks() {
        let full_frame = "event: rpc\ndata: {\"rel_path\":\"notes/中文筆記.md\",\"query\":\"繁體檢索\"}\n\n";
        let raw_bytes = full_frame.as_bytes();
        // Find the first byte of '中' (3-byte UTF-8 sequence) and split right in the middle of it.
        let cjk_pos = full_frame.find('中').expect("cjk char present");
        let split_at = cjk_pos + 1;
        assert!(!full_frame.is_char_boundary(split_at));

        let mut buf = Vec::new();
        buf.extend_from_slice(&raw_bytes[..split_at]);
        assert!(take_next_sse_frame_bytes(&mut buf).is_none());

        buf.extend_from_slice(&raw_bytes[split_at..]);
        let frame_bytes = take_next_sse_frame_bytes(&mut buf).expect("complete SSE frame");
        assert!(buf.is_empty());

        let frame_str = String::from_utf8_lossy(&frame_bytes);
        let (event_name, data) = parse_sse_frame(&frame_str).expect("parsed SSE event");
        assert_eq!(event_name, "rpc");
        assert_eq!(data, "{\"rel_path\":\"notes/中文筆記.md\",\"query\":\"繁體檢索\"}");
    }

    #[tokio::test]
    async fn run_session_advertises_search_filters_capability_header() {
        use kb_sync::tunnel::parse_tunnel_capabilities;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let dir = std::env::temp_dir().join(format!(
            "kb_rag_agent_caps_test_{}_{}",
            std::process::id(),
            jiff::Timestamp::now().as_nanosecond()
        ));
        std::fs::create_dir_all(dir.join(".obsidian")).expect("create .obsidian");
        std::fs::write(dir.join("note.md"), "# Note\nhello").expect("write note");
        let index = SharedVaultIndex::load(&dir).expect("load shared index");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock server");
        let addr = listener.local_addr().expect("local addr");
        let captured_caps = Arc::new(Mutex::new(None::<String>));
        let captured_clone = Arc::clone(&captured_caps);

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
                let n = stream.read(&mut chunk).await.expect("read");
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            let headers = String::from_utf8_lossy(&buf);
            for line in headers.lines() {
                if let Some((name, value)) = line.split_once(':')
                    && name.trim().eq_ignore_ascii_case(TUNNEL_CAPABILITIES_HEADER)
                {
                    *captured_clone.lock().unwrap() = Some(value.trim().to_owned());
                }
            }
            let body = "event: connected\ndata: {\"protocol_version\":1}\n\n";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(resp.as_bytes()).await.expect("write response");
            let _ = stream.shutdown().await;
        });

        let client = TunnelClient::new(format!("http://{addr}"), "test_token").expect("build tunnel client");
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let handled = client
            .run_session(&index, None, shutdown_rx)
            .await
            .expect("session completes cleanly on EOF");
        assert_eq!(handled, 0);
        server.await.expect("server join");

        let raw_header = captured_caps.lock().unwrap().clone();
        let caps = parse_tunnel_capabilities(raw_header.as_deref());
        assert!(
            caps.contains(TUNNEL_CAPABILITY_SEARCH_FILTERS),
            "expected search_filters capability header, got {raw_header:?}"
        );
        assert!(
            caps.contains(TUNNEL_CAPABILITY_STRICT_AS_OF),
            "expected strict_as_of capability header, got {raw_header:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
