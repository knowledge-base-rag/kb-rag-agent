use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use kb_sync::protocol::{HeartbeatRequest, HeartbeatResponse};
use kb_sync::tunnel::{
    TunnelLlmCompleteRequest, TunnelPayload, TunnelRequest, TunnelRequestEnvelope, TunnelResponse, TunnelScope,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, mpsc};

const TINY_PNG: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4, 0x89, 0x00, 0x00, 0x00, 0x0D, 0x49,
    0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0x60, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01, 0xE2, 0x21, 0xBC, 0x33, 0x00, 0x00,
    0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
];

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "kb_rag_agent_bin_{label}_{}_{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[derive(Default)]
struct ServerState {
    heartbeats: usize,
    replies: Vec<TunnelResponse>,
}

async fn read_http(stream: &mut TcpStream) -> Option<(String, String, Option<String>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(8192);
    let mut chunk = [0u8; 4096];

    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let header_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = header_str.lines();
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();

    let mut content_length = 0usize;
    let mut auth = None;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let k = name.trim().to_ascii_lowercase();
            let v = val.trim();
            if k == "content-length" {
                content_length = v.parse().unwrap_or(0);
            } else if k == "authorization" {
                auth = Some(v.to_string());
            }
        }
    }

    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);

    Some((method, path, auth, body))
}

async fn write_json(stream: &mut TcpStream, status: u16, reason: &str, body: &impl serde::Serialize) {
    let payload = serde_json::to_string(body).expect("serialize mock response");
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(payload.as_bytes()).await;
    let _ = stream.shutdown().await;
}

#[tokio::test]
async fn compiled_kb_rag_agent_binary_links_and_serves_live_tunnel_over_sse() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock tunnel server");
    let addr = listener.local_addr().expect("local_addr");
    let expected_token = "kbr_live_binary_tunnel_e2e_token";

    let state = Arc::new(Mutex::new(ServerState::default()));
    let state_clone = Arc::clone(&state);

    let rpcs = vec![
        TunnelRequestEnvelope {
            rpc_id: "rpc_tree".to_owned(),
            request: TunnelRequest::VaultTree,
        },
        TunnelRequestEnvelope {
            rpc_id: "rpc_search".to_owned(),
            request: TunnelRequest::SearchNotes {
                query: "CLI".to_owned(),
                prefix: None,
                tag: None,
                frontmatter: Vec::new(),
                as_of: None,
                as_of_field: None,
                strict_as_of: false,
                limit: Some(5),
                scope: TunnelScope::default(),
            },
        },
        TunnelRequestEnvelope {
            rpc_id: "rpc_cred".to_owned(),
            request: TunnelRequest::ReadFile {
                rel_path: Some(".env".to_owned()),
                file_id: None,
            },
        },
        TunnelRequestEnvelope {
            rpc_id: "rpc_asset".to_owned(),
            request: TunnelRequest::ReadAsset {
                rel_path: Some("assets/icon.png".to_owned()),
                file_id: None,
            },
        },
    ];
    let expected_rpc_count = rpcs.len();

    let server_handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let state_ref = Arc::clone(&state_clone);
            let rpcs_clone = rpcs.clone();
            tokio::spawn(async move {
                let Some((method, path, auth, body)) = read_http(&mut stream).await else {
                    return;
                };
                assert_eq!(
                    auth.as_deref(),
                    Some("Bearer kbr_live_binary_tunnel_e2e_token"),
                    "binary must authenticate with Bearer token"
                );

                match (method.as_str(), path.as_str()) {
                    ("POST", "/api/agent/v1/heartbeat") => {
                        state_ref.lock().await.heartbeats += 1;
                        write_json(
                            &mut stream,
                            200,
                            "OK",
                            &HeartbeatResponse {
                                ok: true,
                                vault_id: 42,
                                vault_revision: 1,
                                latest_agent_version: None,
                                update_available: None,
                            },
                        )
                        .await;
                    }
                    ("GET", "/api/agent/v1/tunnel/events") => {
                        let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(headers.as_bytes()).await;
                        let connected =
                            "event: connected\ndata: {\"vault_id\":42,\"agent_id\":1,\"protocol_version\":1}\n\n";
                        let _ = stream.write_all(connected.as_bytes()).await;

                        for env in &rpcs_clone {
                            let data = serde_json::to_string(env).expect("serialize rpc");
                            let frame = format!("event: rpc\ndata: {data}\n\n");
                            let _ = stream.write_all(frame.as_bytes()).await;
                        }
                        let _ = stream.flush().await;
                        // Keep stream open briefly while binary posts replies.
                        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                    }
                    ("POST", p) if p.starts_with("/api/agent/v1/tunnel/reply/") => {
                        let reply: TunnelResponse = serde_json::from_slice(&body).expect("parse TunnelResponse");
                        state_ref.lock().await.replies.push(reply);
                        write_json(&mut stream, 200, "OK", &serde_json::json!({ "ok": true })).await;
                    }
                    _ => {
                        write_json(&mut stream, 404, "Not Found", &serde_json::json!({})).await;
                    }
                }
            });
        }
    });

    // Build temp vault with credential files + symlink escape + valid note & PNG
    let tmp = TempDirGuard::new("cli_tunnel_e2e");
    let config_path = tmp.path().join("agent-config.json");
    let vault_dir = tmp.path().join("obsidian-vault");
    let outside_dir = tmp.path().join("outside");
    std::fs::create_dir_all(vault_dir.join(".obsidian")).unwrap();
    std::fs::create_dir_all(vault_dir.join("notes")).unwrap();
    std::fs::create_dir_all(vault_dir.join("assets")).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();

    std::fs::write(vault_dir.join(".obsidian/app.json"), "{}").unwrap();
    std::fs::write(vault_dir.join(".env"), "API_KEY=must_not_expose").unwrap();
    std::fs::write(vault_dir.join("id_rsa"), "PRIVATE_SSH_KEY").unwrap();
    std::fs::write(vault_dir.join("server.key"), "TLS_PRIVATE_KEY").unwrap();
    std::fs::write(
        vault_dir.join("notes/welcome.md"),
        "# Welcome\nHello from live tunnel CLI!\n",
    )
    .unwrap();
    std::fs::write(vault_dir.join("assets/icon.png"), TINY_PNG).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside_file = outside_dir.join("external_doc.md");
        std::fs::write(&outside_file, "outside data").unwrap();
        symlink(&outside_file, vault_dir.join("notes/escape.md")).unwrap();
    }

    let bin = env!("CARGO_BIN_EXE_kb-rag-agent");
    let server_url = format!("http://{addr}");

    // 1. Run `kb-rag-agent link`
    let link_out = tokio::task::spawn_blocking({
        let config_path = config_path.clone();
        let vault_dir = vault_dir.clone();
        let server_url = server_url.clone();
        move || {
            Command::new(bin)
                .env_remove("KB_RAG_SERVER")
                .env_remove("KB_RAG_TOKEN")
                .env_remove("KB_RAG_VAULT_PATH")
                .env_remove("KB_RAG_AGENT_CONFIG")
                .args([
                    "--config",
                    config_path.to_str().unwrap(),
                    "link",
                    "--server",
                    &server_url,
                    "--token",
                    expected_token,
                    "--path",
                    vault_dir.to_str().unwrap(),
                ])
                .output()
                .expect("run kb-rag-agent link")
        }
    })
    .await
    .unwrap();
    assert!(
        link_out.status.success(),
        "kb-rag-agent link failed: {}",
        String::from_utf8_lossy(&link_out.stderr)
    );
    assert!(config_path.exists());

    // 2. Run `kb-rag-agent serve-once --max-requests 4` using saved config
    let serve_out = tokio::task::spawn_blocking({
        let config_path = config_path.clone();
        move || {
            Command::new(bin)
                .env_remove("KB_RAG_SERVER")
                .env_remove("KB_RAG_TOKEN")
                .env_remove("KB_RAG_VAULT_PATH")
                .env_remove("KB_RAG_AGENT_CONFIG")
                .args([
                    "--config",
                    config_path.to_str().unwrap(),
                    "serve-once",
                    "--max-requests",
                    &expected_rpc_count.to_string(),
                    "--timeout-secs",
                    "15",
                ])
                .output()
                .expect("run kb-rag-agent serve-once")
        }
    })
    .await
    .unwrap();
    assert!(
        serve_out.status.success(),
        "kb-rag-agent serve-once failed: {}",
        String::from_utf8_lossy(&serve_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&serve_out.stdout);
    assert!(
        stdout.contains("Served 4 live tunnel RPCs"),
        "unexpected serve-once stdout: {stdout}"
    );

    // 3. Inspect every reply returned by the compiled binary
    let guard = state.lock().await;
    assert_eq!(guard.heartbeats, 1);
    assert_eq!(guard.replies.len(), expected_rpc_count);

    let tree_reply = guard
        .replies
        .iter()
        .find(|r| r.rpc_id == "rpc_tree")
        .expect("tree reply");
    assert!(tree_reply.agent_local_ms >= 0.0);
    match &tree_reply.payload {
        TunnelPayload::VaultTree(tree) => {
            let paths: Vec<&str> = tree.files.iter().map(|f| f.rel_path.as_str()).collect();
            assert_eq!(paths, vec!["assets/icon.png", "notes/welcome.md"]);
        }
        other => panic!("expected VaultTree, got {other:?}"),
    }

    let search_reply = guard
        .replies
        .iter()
        .find(|r| r.rpc_id == "rpc_search")
        .expect("search reply");
    match &search_reply.payload {
        TunnelPayload::ToolResult(res) => {
            assert_eq!(res.hit_count, 1);
            assert!(res.text_for_llm.contains("notes/welcome.md"));
        }
        other => panic!("expected ToolResult, got {other:?}"),
    }

    let cred_reply = guard
        .replies
        .iter()
        .find(|r| r.rpc_id == "rpc_cred")
        .expect("cred reply");
    assert!(
        matches!(&cred_reply.payload, TunnelPayload::Error(_)),
        "reading .env must be blocked"
    );

    let asset_reply = guard
        .replies
        .iter()
        .find(|r| r.rpc_id == "rpc_asset")
        .expect("asset reply");
    match &asset_reply.payload {
        TunnelPayload::ReadAsset(asset) => {
            assert_eq!(asset.mime_type, "image/png");
            assert_eq!(asset.size_bytes, TINY_PNG.len() as u64);
        }
        other => panic!("expected ReadAsset, got {other:?}"),
    }

    server_handle.abort();
}

#[test]
fn compiled_kb_rag_agent_configure_llm_and_clear_keep_secret_out_of_output() {
    let dir = std::env::temp_dir().join(format!(
        "kb_agent_cfg_llm_cli_{}_{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let vault_dir = dir.join("vault");
    std::fs::create_dir_all(vault_dir.join(".obsidian")).expect("create vault");
    std::fs::write(vault_dir.join("note.md"), "# Note\n").expect("write note");
    let cfg_path = dir.join("config.json");

    let bin = env!("CARGO_BIN_EXE_kb-rag-agent");

    let link_out = std::process::Command::new(bin)
        .arg("--config")
        .arg(&cfg_path)
        .arg("link")
        .arg("--token")
        .arg("kbr_live_cli_test_token_1234")
        .arg("--path")
        .arg(&vault_dir)
        .output()
        .expect("run kb-rag-agent link");
    assert!(
        link_out.status.success(),
        "link failed: {}",
        String::from_utf8_lossy(&link_out.stderr)
    );

    let secret = "sk-cli-configure-llm-secret-556677";
    let cfg_out = std::process::Command::new(bin)
        .arg("--config")
        .arg(&cfg_path)
        .arg("configure-llm")
        .arg("--provider")
        .arg("deepseek")
        .arg("--model")
        .arg("deepseek-reasoner")
        .env("KB_RAG_AGENT_LLM_API_KEY", secret)
        .output()
        .expect("run kb-rag-agent configure-llm");
    assert!(
        cfg_out.status.success(),
        "configure-llm failed: {}",
        String::from_utf8_lossy(&cfg_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&cfg_out.stdout);
    let stderr = String::from_utf8_lossy(&cfg_out.stderr);
    assert!(!stdout.contains(secret), "configure-llm stdout leaked secret: {stdout}");
    assert!(!stderr.contains(secret), "configure-llm stderr leaked secret: {stderr}");
    assert!(stdout.contains("DeepSeek"));
    assert!(stdout.contains("deepseek-reasoner"));

    let loaded = kb_agent::config::load_config(&cfg_path).expect("load saved config");
    let llm = loaded.llm.expect("llm config persisted");
    assert_eq!(llm.provider, "deepseek");
    assert_eq!(llm.base_url, "https://api.deepseek.com/v1");
    assert_eq!(llm.model, "deepseek-reasoner");
    assert_eq!(llm.api_key, secret);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "config.json must remain 0600 after configure-llm");
    }

    // Re-linking preserves existing LLM config
    let relink_out = std::process::Command::new(bin)
        .arg("--config")
        .arg(&cfg_path)
        .arg("link")
        .arg("--token")
        .arg("kbr_live_cli_rotated_token_5678")
        .arg("--path")
        .arg(&vault_dir)
        .output()
        .expect("re-link vault");
    assert!(relink_out.status.success());
    let after_relink = kb_agent::config::load_config(&cfg_path).expect("load after relink");
    assert_eq!(after_relink.token, "kbr_live_cli_rotated_token_5678");
    assert!(after_relink.llm.is_some());

    // Clearing removes local LLM config cleanly
    let clear_out = std::process::Command::new(bin)
        .arg("--config")
        .arg(&cfg_path)
        .arg("configure-llm")
        .arg("--clear")
        .output()
        .expect("clear llm config");
    assert!(clear_out.status.success());
    let after_clear = kb_agent::config::load_config(&cfg_path).expect("load after clear");
    assert!(after_clear.llm.is_none());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn kb_rag_agent_init_staging_cli_creates_folders_and_uses_config_fallback_idempotently() {
    let tmp = TempDirGuard::new("init_staging_cli");
    let vault_dir = tmp.path().join("obsidian-vault");
    let config_path = tmp.path().join("config.json");
    std::fs::create_dir_all(vault_dir.join(".obsidian")).unwrap();

    let bin = env!("CARGO_BIN_EXE_kb-rag-agent");

    // 1. Run `init-staging --vault <PATH>` directly
    let out1 = Command::new(bin)
        .env_remove("KB_RAG_VAULT_PATH")
        .env_remove("KB_RAG_AGENT_CONFIG")
        .args(["init-staging", "--vault", vault_dir.to_str().unwrap()])
        .output()
        .expect("run init-staging --vault");
    assert!(
        out1.status.success(),
        "init-staging --vault failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    assert!(vault_dir.join("_inbox").is_dir());
    assert!(vault_dir.join("_staging").is_dir());
    let prompt_path = vault_dir.join("_staging/CONVERSION_PROMPT.md");
    assert!(prompt_path.is_file());
    let prompt_body = std::fs::read_to_string(&prompt_path).unwrap();
    assert!(prompt_body.contains("review_status: pending"));

    // 2. Customize prompt, link config, and run `init-staging` without `--vault` (falls back to config.json)
    std::fs::write(&prompt_path, "# Custom User Template\n").unwrap();
    let link_out = Command::new(bin)
        .env_remove("KB_RAG_SERVER")
        .env_remove("KB_RAG_TOKEN")
        .env_remove("KB_RAG_VAULT_PATH")
        .args([
            "--config",
            config_path.to_str().unwrap(),
            "link",
            "--token",
            "kbr_live_init_staging_test",
            "--path",
            vault_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run link");
    assert!(link_out.status.success());

    let out2 = Command::new(bin)
        .env_remove("KB_RAG_VAULT_PATH")
        .args(["--config", config_path.to_str().unwrap(), "init-staging"])
        .output()
        .expect("run init-staging via config fallback");
    assert!(
        out2.status.success(),
        "init-staging config fallback failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(&prompt_path).unwrap(),
        "# Custom User Template\n",
        "init-staging must not overwrite user edits without --force"
    );
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn compiled_kb_rag_agent_run_hot_reloads_llm_config_and_clear_onto_live_tunnel() {
    // 1. Mock local OpenAI-compatible LLM server to verify hot-reloaded LlmComplete RPC execution
    let llm_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock LLM");
    let llm_addr = llm_listener.local_addr().expect("mock LLM addr");
    let llm_auth_headers = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
    let llm_auth_sink = Arc::clone(&llm_auth_headers);
    let llm_handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = llm_listener.accept().await else {
                break;
            };
            let sink = Arc::clone(&llm_auth_sink);
            tokio::spawn(async move {
                let Some((_method, _path, auth, _body)) = read_http(&mut stream).await else {
                    return;
                };
                sink.lock().await.push(auth);
                write_json(
                    &mut stream,
                    200,
                    "OK",
                    &serde_json::json!({
                        "choices": [{
                            "message": {
                                "role": "assistant",
                                "content": "Hot-reloaded relay reply OK."
                            }
                        }],
                        "usage": { "prompt_tokens": 10, "completion_tokens": 5 }
                    }),
                )
                .await;
            });
        }
    });

    // 2. Mock KB-RAG tunnel + heartbeat server
    let tunnel_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock tunnel");
    let tunnel_addr = tunnel_listener.local_addr().expect("mock tunnel addr");
    let expected_token = "kbr_live_hot_reload_e2e_token";

    let heartbeats = Arc::new(Mutex::new(Vec::<HeartbeatRequest>::new()));
    let replies = Arc::new(Mutex::new(Vec::<TunnelResponse>::new()));
    let tunnel_connected = Arc::new(Mutex::new(false));
    let (rpc_tx, rpc_rx) = mpsc::channel::<TunnelRequestEnvelope>(8);
    let shared_rpc_rx = Arc::new(Mutex::new(Some(rpc_rx)));

    let hb_sink = Arc::clone(&heartbeats);
    let reply_sink = Arc::clone(&replies);
    let connected_sink = Arc::clone(&tunnel_connected);
    let tunnel_handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = tunnel_listener.accept().await else {
                break;
            };
            let hb_ref = Arc::clone(&hb_sink);
            let reply_ref = Arc::clone(&reply_sink);
            let conn_ref = Arc::clone(&connected_sink);
            let rpc_rx_ref = Arc::clone(&shared_rpc_rx);
            tokio::spawn(async move {
                let Some((method, path, auth, body)) = read_http(&mut stream).await else {
                    return;
                };
                assert_eq!(auth.as_deref(), Some("Bearer kbr_live_hot_reload_e2e_token"));

                match (method.as_str(), path.as_str()) {
                    ("POST", "/api/agent/v1/heartbeat") => {
                        let hb: HeartbeatRequest = serde_json::from_slice(&body).expect("parse HeartbeatRequest");
                        hb_ref.lock().await.push(hb);
                        write_json(
                            &mut stream,
                            200,
                            "OK",
                            &HeartbeatResponse {
                                ok: true,
                                vault_id: 77,
                                vault_revision: 1,
                                latest_agent_version: None,
                                update_available: None,
                            },
                        )
                        .await;
                    }
                    ("GET", "/api/agent/v1/tunnel/events") => {
                        let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(headers.as_bytes()).await;
                        let connected =
                            "event: connected\ndata: {\"vault_id\":77,\"agent_id\":1,\"protocol_version\":1}\n\n";
                        let _ = stream.write_all(connected.as_bytes()).await;
                        let _ = stream.flush().await;
                        *conn_ref.lock().await = true;

                        if let Some(mut rx) = rpc_rx_ref.lock().await.take() {
                            while let Some(env) = rx.recv().await {
                                let data = serde_json::to_string(&env).expect("serialize rpc");
                                let frame = format!("event: rpc\ndata: {data}\n\n");
                                if stream.write_all(frame.as_bytes()).await.is_err() {
                                    break;
                                }
                                let _ = stream.flush().await;
                            }
                        }
                    }
                    ("POST", p) if p.starts_with("/api/agent/v1/tunnel/reply/") => {
                        let reply: TunnelResponse = serde_json::from_slice(&body).expect("parse TunnelResponse");
                        reply_ref.lock().await.push(reply);
                        write_json(&mut stream, 200, "OK", &serde_json::json!({ "ok": true })).await;
                    }
                    _ => {
                        write_json(&mut stream, 404, "Not Found", &serde_json::json!({})).await;
                    }
                }
            });
        }
    });

    // 3. Create temp vault + config and run `kb-rag-agent link` (no LLM yet)
    let tmp = TempDirGuard::new("hot_reload_e2e");
    let vault_dir = tmp.path().join("vault");
    let config_path = tmp.path().join("config.json");
    std::fs::create_dir_all(vault_dir.join(".obsidian")).unwrap();
    std::fs::write(vault_dir.join("note.md"), "# Hot Reload Test\n").unwrap();

    let bin = env!("CARGO_BIN_EXE_kb-rag-agent");
    let server_url = format!("http://{tunnel_addr}");

    let link_out = Command::new(bin)
        .env_remove("KB_RAG_SERVER")
        .env_remove("KB_RAG_TOKEN")
        .env_remove("KB_RAG_VAULT_PATH")
        .env_remove("KB_RAG_AGENT_CONFIG")
        .env_remove("KB_RAG_AGENT_LLM_PROVIDER")
        .env_remove("KB_RAG_AGENT_LLM_BASE_URL")
        .env_remove("KB_RAG_AGENT_LLM_MODEL")
        .env_remove("KB_RAG_AGENT_LLM_API_KEY")
        .args([
            "--config",
            config_path.to_str().unwrap(),
            "link",
            "--server",
            &server_url,
            "--token",
            expected_token,
            "--path",
            vault_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run kb-rag-agent link");
    assert!(
        link_out.status.success(),
        "link failed: {}",
        String::from_utf8_lossy(&link_out.stderr)
    );

    // 4. Start `kb-rag-agent run --heartbeat-secs 60 --no-auto-update` in background
    let _running_agent = ChildGuard(
        Command::new(bin)
            .env_remove("KB_RAG_SERVER")
            .env_remove("KB_RAG_TOKEN")
            .env_remove("KB_RAG_VAULT_PATH")
            .env_remove("KB_RAG_AGENT_CONFIG")
            .env_remove("KB_RAG_AGENT_LLM_PROVIDER")
            .env_remove("KB_RAG_AGENT_LLM_BASE_URL")
            .env_remove("KB_RAG_AGENT_LLM_MODEL")
            .env_remove("KB_RAG_AGENT_LLM_REASONING_EFFORT")
            .env_remove("KB_RAG_AGENT_LLM_API_KEY")
            .args([
                "--config",
                config_path.to_str().unwrap(),
                "run",
                "--heartbeat-secs",
                "60",
                "--no-auto-update",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn kb-rag-agent run"),
    );

    // Wait for initial heartbeat (llm_relay_available == Some(false)) and active SSE tunnel
    for _ in 0..80 {
        let ready = *tunnel_connected.lock().await
            && heartbeats
                .lock()
                .await
                .iter()
                .any(|hb| hb.llm_relay_available == Some(false));
        if ready {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(*tunnel_connected.lock().await, "tunnel should connect");
    assert!(
        heartbeats
            .lock()
            .await
            .iter()
            .any(|hb| hb.llm_relay_available == Some(false)),
        "initial heartbeat should report llm_relay_available=false"
    );

    // 5. While `kb-rag-agent run` is active, run `kb-rag-agent configure-llm`
    let secret = "sk-hot-reload-live-secret-4242";
    let llm_base_url = format!("http://{llm_addr}/v1");
    let cfg_out = tokio::task::spawn_blocking({
        let config_path = config_path.clone();
        let llm_base_url = llm_base_url.clone();
        move || {
            Command::new(bin)
                .env_remove("KB_RAG_AGENT_CONFIG")
                .env("KB_RAG_AGENT_LLM_API_KEY", secret)
                .args([
                    "--config",
                    config_path.to_str().unwrap(),
                    "configure-llm",
                    "--provider",
                    "deepseek",
                    "--base-url",
                    &llm_base_url,
                    "--model",
                    "deepseek-flash",
                ])
                .output()
                .expect("run kb-rag-agent configure-llm")
        }
    })
    .await
    .unwrap();
    assert!(
        cfg_out.status.success(),
        "configure-llm failed: {}",
        String::from_utf8_lossy(&cfg_out.stderr)
    );
    let cfg_stdout = String::from_utf8_lossy(&cfg_out.stdout);
    assert!(
        !cfg_stdout.contains(secret),
        "configure-llm stdout leaked secret: {cfg_stdout}"
    );
    assert!(
        cfg_stdout.contains("hot-reload") && cfg_stdout.contains("kb-rag-agent run"),
        "expected hot-reload guidance in configure-llm stdout: {cfg_stdout}"
    );

    // 6. Verify running agent hot-reloads config.json within seconds (far earlier than 60s heartbeat!)
    let mut reloaded = false;
    for _ in 0..120 {
        let guard = heartbeats.lock().await;
        if guard.iter().any(|hb| {
            hb.llm_relay_available == Some(true)
                && hb.llm_provider_label.as_deref() == Some("DeepSeek")
                && hb.llm_model.as_deref() == Some("deepseek-flash")
        }) {
            reloaded = true;
            break;
        }
        drop(guard);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        reloaded,
        "running kb-rag-agent should hot-reload DeepSeek LLM metadata via immediate heartbeat; observed: {:?}",
        heartbeats.lock().await
    );

    // 7. Dispatch a live LlmComplete RPC on the ALREADY-OPEN tunnel without restarting the agent
    rpc_tx
        .send(TunnelRequestEnvelope {
            rpc_id: "rpc_hot_llm_1".to_owned(),
            request: TunnelRequest::LlmComplete(TunnelLlmCompleteRequest {
                model: None,
                messages: vec![serde_json::json!({ "role": "user", "content": "Hello hot-reload" })],
                tools: vec![],
                tool_choice: None,
                temperature: Some(0.0),
                max_tokens: Some(64),
                prompt_cache_key: None,
            }),
        })
        .await
        .expect("send hot-reloaded LlmComplete RPC");

    let mut llm_reply: Option<TunnelResponse> = None;
    for _ in 0..100 {
        let guard = replies.lock().await;
        if let Some(found) = guard.iter().find(|r| r.rpc_id == "rpc_hot_llm_1") {
            llm_reply = Some(found.clone());
            break;
        }
        drop(guard);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let llm_reply = llm_reply.expect("expected live LlmComplete reply after hot-reload");
    match llm_reply.payload {
        TunnelPayload::LlmComplete(done) => {
            assert_eq!(done.content.as_deref(), Some("Hot-reloaded relay reply OK."));
            assert_eq!(done.model.as_deref(), Some("deepseek-flash"));
        }
        other => panic!("expected LlmComplete payload, got {other:?}"),
    }
    assert_eq!(
        llm_auth_headers.lock().await.as_slice(),
        &[Some(format!("Bearer {secret}"))]
    );

    // 8. Clear LLM config while `kb-rag-agent run` is active and verify immediate clear heartbeat
    let hb_count_before_clear = heartbeats.lock().await.len();
    let clear_out = tokio::task::spawn_blocking({
        let config_path = config_path.clone();
        move || {
            Command::new(bin)
                .env_remove("KB_RAG_AGENT_CONFIG")
                .args(["--config", config_path.to_str().unwrap(), "configure-llm", "--clear"])
                .output()
                .expect("run kb-rag-agent configure-llm --clear")
        }
    })
    .await
    .unwrap();
    assert!(clear_out.status.success());
    let clear_stdout = String::from_utf8_lossy(&clear_out.stdout);
    assert!(
        clear_stdout.contains("kb-rag-agent run"),
        "expected guidance in configure-llm --clear stdout: {clear_stdout}"
    );

    let mut cleared = false;
    for _ in 0..120 {
        let guard = heartbeats.lock().await;
        if guard[hb_count_before_clear..]
            .iter()
            .any(|hb| hb.llm_relay_available == Some(false) && hb.llm_provider_label.is_none())
        {
            cleared = true;
            break;
        }
        drop(guard);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        cleared,
        "running kb-rag-agent should hot-clear LLM metadata via immediate heartbeat; observed: {:?}",
        heartbeats.lock().await
    );

    drop(rpc_tx);
    tunnel_handle.abort();
    llm_handle.abort();
}

#[tokio::test]
async fn compiled_kb_rag_agent_multi_root_link_init_staging_and_serve_once() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock tunnel server");
    let addr = listener.local_addr().expect("local_addr");
    let expected_token = "kbr_live_multi_root_e2e_token";

    let state = Arc::new(Mutex::new(ServerState::default()));
    let state_clone = Arc::clone(&state);

    let rpcs = vec![
        TunnelRequestEnvelope {
            rpc_id: "rpc_tree".to_owned(),
            request: TunnelRequest::VaultTree,
        },
        TunnelRequestEnvelope {
            rpc_id: "rpc_search_papers".to_owned(),
            request: TunnelRequest::SearchNotes {
                query: "shared".to_owned(),
                prefix: Some("papers".to_owned()),
                tag: None,
                frontmatter: Vec::new(),
                as_of: None,
                as_of_field: None,
                strict_as_of: false,
                limit: Some(10),
                scope: TunnelScope::default(),
            },
        },
        TunnelRequestEnvelope {
            rpc_id: "rpc_write_staging".to_owned(),
            request: TunnelRequest::WriteStagingDraft {
                filename: "multi-draft.md".to_owned(),
                title: Some("Multi Draft".to_owned()),
                content_markdown: "# Multi Draft\nDraft body.\n".to_owned(),
                overwrite: false,
            },
        },
    ];
    let expected_rpc_count = rpcs.len();

    let server_handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let state_ref = Arc::clone(&state_clone);
            let rpcs_clone = rpcs.clone();
            tokio::spawn(async move {
                let Some((method, path, auth, body)) = read_http(&mut stream).await else {
                    return;
                };
                assert_eq!(auth.as_deref(), Some("Bearer kbr_live_multi_root_e2e_token"));
                match (method.as_str(), path.as_str()) {
                    ("POST", "/api/agent/v1/heartbeat") => {
                        state_ref.lock().await.heartbeats += 1;
                        write_json(
                            &mut stream,
                            200,
                            "OK",
                            &HeartbeatResponse {
                                ok: true,
                                vault_id: 99,
                                vault_revision: 1,
                                latest_agent_version: None,
                                update_available: None,
                            },
                        )
                        .await;
                    }
                    ("GET", "/api/agent/v1/tunnel/events") => {
                        let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(headers.as_bytes()).await;
                        let connected =
                            "event: connected\ndata: {\"vault_id\":99,\"agent_id\":1,\"protocol_version\":1}\n\n";
                        let _ = stream.write_all(connected.as_bytes()).await;
                        for env in &rpcs_clone {
                            let data = serde_json::to_string(env).expect("serialize rpc");
                            let frame = format!("event: rpc\ndata: {data}\n\n");
                            let _ = stream.write_all(frame.as_bytes()).await;
                        }
                        let _ = stream.flush().await;
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    }
                    ("POST", p) if p.starts_with("/api/agent/v1/tunnel/reply/") => {
                        let reply: TunnelResponse = serde_json::from_slice(&body).expect("parse TunnelResponse");
                        state_ref.lock().await.replies.push(reply);
                        write_json(&mut stream, 200, "OK", &serde_json::json!({ "ok": true })).await;
                    }
                    _ => {
                        write_json(&mut stream, 404, "Not Found", &serde_json::json!({})).await;
                    }
                }
            });
        }
    });

    let tmp = TempDirGuard::new("multi_root_cli");
    let config_path = tmp.path().join("config.json");
    let notes_dir = tmp.path().join("notes");
    let papers_dir = tmp.path().join("papers");
    std::fs::create_dir_all(&notes_dir).unwrap();
    std::fs::create_dir_all(&papers_dir).unwrap();
    std::fs::write(notes_dir.join("note.md"), "# Note\nShared keyword in notes.\n").unwrap();
    std::fs::write(papers_dir.join("paper.md"), "# Paper\nShared keyword in papers.\n").unwrap();

    let bin = env!("CARGO_BIN_EXE_kb-rag-agent");
    let server_url = format!("http://{addr}");

    // 1. `kb-rag-agent link --vault notes=... --vault papers=...`
    let link_out = tokio::task::spawn_blocking({
        let config_path = config_path.clone();
        let notes_dir = notes_dir.clone();
        let papers_dir = papers_dir.clone();
        let server_url = server_url.clone();
        move || {
            Command::new(bin)
                .env_remove("KB_RAG_SERVER")
                .env_remove("KB_RAG_TOKEN")
                .env_remove("KB_RAG_VAULT_PATH")
                .env_remove("KB_RAG_AGENT_CONFIG")
                .args([
                    "--config",
                    config_path.to_str().unwrap(),
                    "link",
                    "--server",
                    &server_url,
                    "--token",
                    expected_token,
                    "--vault",
                    &format!("notes={}", notes_dir.display()),
                    "--vault",
                    &format!("papers={}", papers_dir.display()),
                ])
                .output()
                .expect("run multi-root link")
        }
    })
    .await
    .unwrap();
    assert!(
        link_out.status.success(),
        "multi-root link failed: {}",
        String::from_utf8_lossy(&link_out.stderr)
    );

    let saved = kb_agent::config::load_config(&config_path).expect("load multi-root config");
    assert_eq!(saved.mounts.len(), 2);
    assert_eq!(saved.mounts[0].name, "notes");
    assert_eq!(saved.mounts[1].name, "papers");
    assert_eq!(saved.vault_path, saved.mounts[0].path);

    // 2. `kb-rag-agent init-staging --vault papers` resolves named mount cleanly.
    let staging_out = tokio::task::spawn_blocking({
        let config_path = config_path.clone();
        move || {
            Command::new(bin)
                .env_remove("KB_RAG_VAULT_PATH")
                .env_remove("KB_RAG_AGENT_CONFIG")
                .args([
                    "--config",
                    config_path.to_str().unwrap(),
                    "init-staging",
                    "--vault",
                    "papers",
                ])
                .output()
                .expect("run init-staging --vault papers")
        }
    })
    .await
    .unwrap();
    assert!(
        staging_out.status.success(),
        "init-staging --vault papers failed: {}",
        String::from_utf8_lossy(&staging_out.stderr)
    );
    assert!(papers_dir.join("_staging/CONVERSION_PROMPT.md").is_file());
    assert!(!notes_dir.join("_staging").exists());

    // 3. `kb-rag-agent serve-once` serves all mounts from config.json.
    let serve_out = tokio::task::spawn_blocking({
        let config_path = config_path.clone();
        move || {
            Command::new(bin)
                .env_remove("KB_RAG_SERVER")
                .env_remove("KB_RAG_TOKEN")
                .env_remove("KB_RAG_VAULT_PATH")
                .env_remove("KB_RAG_AGENT_CONFIG")
                .args([
                    "--config",
                    config_path.to_str().unwrap(),
                    "serve-once",
                    "--max-requests",
                    &expected_rpc_count.to_string(),
                    "--timeout-secs",
                    "15",
                ])
                .output()
                .expect("run multi-root serve-once")
        }
    })
    .await
    .unwrap();
    assert!(
        serve_out.status.success(),
        "multi-root serve-once failed: {}",
        String::from_utf8_lossy(&serve_out.stderr)
    );

    let guard = state.lock().await;
    assert_eq!(guard.replies.len(), expected_rpc_count);

    let tree = guard.replies.iter().find(|r| r.rpc_id == "rpc_tree").expect("tree");
    match &tree.payload {
        TunnelPayload::VaultTree(t) => {
            let paths: Vec<&str> = t.files.iter().map(|f| f.rel_path.as_str()).collect();
            assert_eq!(paths, vec!["notes/note.md", "papers/paper.md"]);
        }
        other => panic!("expected VaultTree, got {other:?}"),
    }

    let search = guard
        .replies
        .iter()
        .find(|r| r.rpc_id == "rpc_search_papers")
        .expect("search");
    match &search.payload {
        TunnelPayload::ToolResult(res) => {
            assert_eq!(res.hit_count, 1);
            assert!(res.text_for_llm.contains("papers/paper.md"));
            assert!(!res.text_for_llm.contains("notes/note.md"));
        }
        other => panic!("expected ToolResult, got {other:?}"),
    }

    let staging = guard
        .replies
        .iter()
        .find(|r| r.rpc_id == "rpc_write_staging")
        .expect("write staging");
    match &staging.payload {
        TunnelPayload::StagingDraftWritten(written) => {
            assert_eq!(written.rel_path, "notes/_staging/multi-draft.md");
            assert!(notes_dir.join("_staging/multi-draft.md").is_file());
        }
        other => panic!("expected StagingDraftWritten, got {other:?}"),
    }

    server_handle.abort();
}
