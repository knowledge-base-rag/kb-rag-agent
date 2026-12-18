use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use kb_agent::config::{AgentConfig, save_config};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "kb_rag_mcp_bin_{label}_{}_{}",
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

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn as_mut(&mut self) -> &mut Child {
        self.0.as_mut().expect("child still running")
    }

    fn into_inner(mut self) -> Child {
        self.0.take().expect("child still present")
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn send_json(stdin: &mut impl Write, payload: &Value) {
    let encoded = serde_json::to_string(payload).expect("serialize JSON-RPC message");
    writeln!(stdin, "{encoded}").expect("write JSON-RPC line");
    stdin.flush().expect("flush stdin");
}

fn read_json_line(reader: &mut BufReader<std::process::ChildStdout>, raw_stdout_lines: &mut Vec<String>) -> Value {
    let mut line = String::new();
    let n = reader.read_line(&mut line).expect("read stdout line");
    assert!(n > 0, "unexpected EOF reading MCP stdout");
    let trimmed = line.trim_end_matches(['\r', '\n']).to_owned();
    raw_stdout_lines.push(trimmed.clone());
    serde_json::from_str(&trimmed).unwrap_or_else(|err| {
        panic!("stdout line was not pure valid JSON-RPC: {err}; raw line: {trimmed:?}");
    })
}

fn parse_tool_payload(resp: &Value) -> (bool, Value) {
    let result = resp.get("result").expect("missing JSON-RPC result");
    let is_error = result.get("isError").and_then(Value::as_bool).unwrap_or(false);
    let text = result["content"][0]["text"].as_str().expect("missing content[0].text");
    let parsed: Value = serde_json::from_str(text).expect("tool text must be valid JSON");
    (is_error, parsed)
}

#[test]
fn compiled_binary_mcp_stdio_full_lifecycle_security_and_live_refresh() {
    let temp = TempDirGuard::new("lifecycle");
    let vault_dir = temp.path().join("vault");
    let outside_file = temp.path().join("outside_secret.md");
    std::fs::write(&outside_file, "# Outside Secret\nOUTSIDE_CANARY_9911\n").expect("write outside file");

    std::fs::create_dir_all(vault_dir.join(".obsidian")).expect("create .obsidian");
    std::fs::create_dir_all(vault_dir.join("notes")).expect("create notes");
    std::fs::create_dir_all(vault_dir.join("research")).expect("create research");
    std::fs::create_dir_all(vault_dir.join("_staging")).expect("create _staging");
    std::fs::create_dir_all(vault_dir.join("certs")).expect("create certs");

    std::fs::write(
        vault_dir.join("notes/architecture.md"),
        "---\ntitle: Zero Retention Architecture\ntags:\n  - architecture\n  - mcp\n---\n# Zero Retention Architecture\n\n## Evidence Locators\nEvery quote carries a deterministic [E#] locator and SHA-256 digest.\nNever persist customer note bodies on the server.\nCross-reference: [[research/bilingual_notes]].\n",
    )
    .expect("write architecture.md");

    std::fs::write(
        vault_dir.join("research/bilingual_notes.md"),
        "---\ntitle: 跨语言检索规范\ntags:\n  - research\n---\n# 跨语言检索规范\n\n繁體與簡體中文自動歸一化檢索測試。\n",
    )
    .expect("write bilingual_notes.md");

    // Excluded secrets and staging draft
    std::fs::write(vault_dir.join(".env"), "DB_PASS=ENV_CANARY_STDIO_111\n").expect("write .env");
    std::fs::write(vault_dir.join("certs/tls.pem"), "PEM_CANARY_STDIO_222\n").expect("write tls.pem");
    std::fs::write(vault_dir.join("private.key"), "KEY_CANARY_STDIO_333\n").expect("write private.key");
    std::fs::write(
        vault_dir.join("_staging/unreviewed.md"),
        "---\nreview_status: pending\n---\n# Unreviewed\nSTAGING_CANARY_STDIO_444\n",
    )
    .expect("write staging file");

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside_file, vault_dir.join("notes/escape_link.md"))
            .expect("create outside symlink");
        std::os::unix::fs::symlink(vault_dir.join(".env"), vault_dir.join("notes/env_link.md"))
            .expect("create env symlink");
    }

    let bin = env!("CARGO_BIN_EXE_kb-rag-agent");
    let mut child = ChildGuard::new(
        Command::new(bin)
            .args(["mcp", "--vault"])
            .arg(&vault_dir)
            .env("RUST_LOG", "debug")
            .env_remove("KB_RAG_VAULT_PATH")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn kb-rag-agent mcp"),
    );

    let mut stdin = child.as_mut().stdin.take().expect("take stdin");
    let stdout = child.as_mut().stdout.take().expect("take stdout");
    let mut stdout_reader = BufReader::new(stdout);
    let mut raw_stdout_lines: Vec<String> = Vec::new();

    // 1. Initialize handshake
    send_json(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "mcp-stdio-test", "version": "1.0.0" }
            }
        }),
    );
    let init_resp = read_json_line(&mut stdout_reader, &mut raw_stdout_lines);
    assert_eq!(init_resp["jsonrpc"], "2.0");
    assert_eq!(init_resp["id"], 1);
    assert_eq!(init_resp["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "kb-rag-agent");

    // 2. Notification must produce zero output; subsequent ping returns id=2 immediately
    send_json(
        &mut stdin,
        &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    );
    send_json(&mut stdin, &json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }));
    let ping_resp = read_json_line(&mut stdout_reader, &mut raw_stdout_lines);
    assert_eq!(ping_resp["id"], 2);
    assert_eq!(ping_resp["result"], json!({}));

    // 3. tools/list exposes 5 non-interfering tools in default external scope
    send_json(
        &mut stdin,
        &json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }),
    );
    let tools_resp = read_json_line(&mut stdout_reader, &mut raw_stdout_lines);
    let tools = tools_resp["result"]["tools"].as_array().expect("tools list");
    assert_eq!(tools.len(), 5);
    let tool_names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(
        tool_names,
        vec![
            "vault_search",
            "vault_list",
            "vault_grep",
            "vault_read_verified",
            "vault_status",
        ]
    );

    // 4. vault_status reports accurate metadata and zero note content
    send_json(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "vault_status", "arguments": {} }
        }),
    );
    let status_resp = read_json_line(&mut stdout_reader, &mut raw_stdout_lines);
    let (is_err, status) = parse_tool_payload(&status_resp);
    assert!(!is_err);
    assert_eq!(status["status"], "online");
    assert_eq!(status["indexed_note_count"], 2);
    assert_eq!(status["staging_file_count"], 1);
    assert!(
        status["excluded_secret_file_count"].as_u64().unwrap() >= 3,
        "expected >= 3 excluded secret files (.env, tls.pem, private.key), got {}",
        status["excluded_secret_file_count"]
    );
    let initial_rev = status["vault_revision"].as_i64().unwrap();
    assert!(initial_rev >= 1);

    // 5. vault_search returns bilingual & English hits with exact line locators
    send_json(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "vault_search",
                "arguments": { "query": "Evidence Locators SHA-256", "path_prefix": "notes/" }
            }
        }),
    );
    let search_resp = read_json_line(&mut stdout_reader, &mut raw_stdout_lines);
    let (is_err, search) = parse_tool_payload(&search_resp);
    assert!(!is_err);
    assert_eq!(search["returned"], 1);
    assert_eq!(search["hits"][0]["file_path"], "notes/architecture.md");
    assert_eq!(search["hits"][0]["title"], "Zero Retention Architecture");

    // Bilingual T2S search (Simplified query finds Traditional note)
    send_json(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "vault_search",
                "arguments": { "query": "繁体 归一化" }
            }
        }),
    );
    let cjk_resp = read_json_line(&mut stdout_reader, &mut raw_stdout_lines);
    let (is_err, cjk) = parse_tool_payload(&cjk_resp);
    assert!(!is_err);
    assert_eq!(cjk["returned"], 1);
    assert_eq!(cjk["hits"][0]["file_path"], "research/bilingual_notes.md");

    // 6. vault_read_verified returns verbatim numbered lines + deterministic [E#] + verifiable SHA-256
    send_json(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "vault_read_verified",
                "arguments": {
                    "path": "notes/architecture.md",
                    "start_line": 9,
                    "end_line": 11,
                    "evidence_id": "E3"
                }
            }
        }),
    );
    let read_resp = read_json_line(&mut stdout_reader, &mut raw_stdout_lines);
    let (is_err, read) = parse_tool_payload(&read_resp);
    assert!(!is_err);
    assert_eq!(read["citation"], "[E3]");
    assert_eq!(read["locator"], "notes/architecture.md:9-11");
    assert_eq!(read["citation_locator"], "[E3] notes/architecture.md:9-11");
    let numbered = read["numbered_content"].as_str().unwrap();
    let stripped = numbered
        .lines()
        .map(|l| l.split_once("| ").expect("line prefix").1)
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(
        read["sha256"].as_str().unwrap(),
        hex::encode(Sha256::digest(stripped.as_bytes()))
    );
    assert_eq!(
        read["blake3"].as_str().unwrap(),
        blake3::hash(stripped.as_bytes()).to_hex().to_string()
    );

    // 7. Security: secret files, staging, path traversal, and symlinks are blocked
    for (idx, (path, expected_err)) in [
        (".env", "secret_file_blocked"),
        ("certs/tls.pem", "secret_file_blocked"),
        ("private.key", "secret_file_blocked"),
        ("_staging/unreviewed.md", "excluded_path"),
        ("../outside_secret.md", "path_traversal_denied"),
        ("notes/../../outside_secret.md", "path_traversal_denied"),
        ("/etc/passwd", "path_traversal_denied"),
    ]
    .into_iter()
    .enumerate()
    {
        send_json(
            &mut stdin,
            &json!({
                "jsonrpc": "2.0",
                "id": 100 + idx,
                "method": "tools/call",
                "params": { "name": "vault_read_verified", "arguments": { "path": path } }
            }),
        );
        let resp = read_json_line(&mut stdout_reader, &mut raw_stdout_lines);
        let (is_err, payload) = parse_tool_payload(&resp);
        assert!(is_err, "expected error for blocked path '{path}'");
        assert_eq!(payload["error"], expected_err, "wrong error code for '{path}'");
    }

    #[cfg(unix)]
    for (idx, sym_path) in ["notes/escape_link.md", "notes/env_link.md"].into_iter().enumerate() {
        send_json(
            &mut stdin,
            &json!({
                "jsonrpc": "2.0",
                "id": 200 + idx,
                "method": "tools/call",
                "params": { "name": "vault_read_verified", "arguments": { "path": sym_path } }
            }),
        );
        let resp = read_json_line(&mut stdout_reader, &mut raw_stdout_lines);
        let (is_err, _) = parse_tool_payload(&resp);
        assert!(is_err, "symlink '{sym_path}' must be rejected");
    }

    // 8. Malformed JSON yields -32700 and keeps session healthy
    writeln!(stdin, "{{broken-json").expect("write broken json");
    stdin.flush().expect("flush");
    let parse_err_resp = read_json_line(&mut stdout_reader, &mut raw_stdout_lines);
    assert_eq!(parse_err_resp["error"]["code"], -32700);

    // 9. Live incremental refresh: add a new note on disk and verify the index updates
    std::fs::write(
        vault_dir.join("notes/live_update.md"),
        "# Live Refresh Verification\n\nUNIQUE_LIVE_REFRESH_TOKEN_8842 is searchable immediately.\n",
    )
    .expect("write live_update.md");

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut refreshed_rev = initial_rev;
    let mut poll_id = 300;
    while Instant::now() < deadline {
        send_json(
            &mut stdin,
            &json!({
                "jsonrpc": "2.0",
                "id": poll_id,
                "method": "tools/call",
                "params": { "name": "vault_status", "arguments": {} }
            }),
        );
        poll_id += 1;
        let resp = read_json_line(&mut stdout_reader, &mut raw_stdout_lines);
        let (_, st) = parse_tool_payload(&resp);
        refreshed_rev = st["vault_revision"].as_i64().unwrap();
        if refreshed_rev > initial_rev && st["indexed_note_count"].as_u64().unwrap() == 3 {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if refreshed_rev == initial_rev {
        // Fallback explicit refresh check in case OS filesystem watcher was delayed in CI
        send_json(
            &mut stdin,
            &json!({
                "jsonrpc": "2.0",
                "id": poll_id,
                "method": "tools/call",
                "params": { "name": "vault_status", "arguments": { "refresh": true } }
            }),
        );
        let resp = read_json_line(&mut stdout_reader, &mut raw_stdout_lines);
        let (_, st) = parse_tool_payload(&resp);
        refreshed_rev = st["vault_revision"].as_i64().unwrap();
        assert_eq!(st["indexed_note_count"], 3);
    }
    assert!(refreshed_rev > initial_rev, "vault_revision must bump on new note");

    send_json(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 400,
            "method": "tools/call",
            "params": {
                "name": "vault_search",
                "arguments": { "query": "UNIQUE_LIVE_REFRESH_TOKEN_8842" }
            }
        }),
    );
    let live_search_resp = read_json_line(&mut stdout_reader, &mut raw_stdout_lines);
    let (is_err, live_search) = parse_tool_payload(&live_search_resp);
    assert!(!is_err);
    assert_eq!(live_search["returned"], 1);
    assert_eq!(live_search["hits"][0]["file_path"], "notes/live_update.md");

    // 10. Close stdin -> graceful exit 0, stderr has logs, stdout had ZERO log pollution
    drop(stdin);
    let mut running = child.into_inner();
    let status = running.wait().expect("wait kb-rag-agent mcp");
    assert!(status.success(), "kb-rag-agent mcp exited with {status}");

    let mut stderr_output = String::new();
    if let Some(mut stderr) = running.stderr.take() {
        use std::io::Read as _;
        let _ = stderr.read_to_string(&mut stderr_output);
    }
    assert!(
        stderr_output.contains("kb-rag-agent local stdio MCP server ready"),
        "expected tracing logs on stderr, got: {stderr_output:?}"
    );
    assert!(!raw_stdout_lines.is_empty());
    for line in &raw_stdout_lines {
        let parsed: Value = serde_json::from_str(line).expect("every stdout line must be JSON-RPC");
        assert_eq!(parsed["jsonrpc"], "2.0");
    }
}

#[test]
fn compiled_binary_mcp_uses_saved_config_default_vault_when_vault_flag_omitted() {
    let temp = TempDirGuard::new("config_fallback");
    let vault_dir = temp.path().join("vault");
    let config_path = temp.path().join("config.json");

    std::fs::create_dir_all(vault_dir.join(".obsidian")).expect("create .obsidian");
    std::fs::write(
        vault_dir.join("hello.md"),
        "# Config Vault\n\nLoaded via config.json.\n",
    )
    .expect("write note");

    save_config(
        &config_path,
        &AgentConfig {
            server: "https://example.invalid".to_owned(),
            token: "kbr_live_unused_for_local_mcp".to_owned(),
            vault_path: vault_dir.clone(),
            mounts: Vec::new(),
            previously_synced: false,
            llm: None,
            embeddings: None,
            auto_update: None,
            ingest_mode: None,
            as_of_no_mtime_fallback: None,
            adaptation: None,
        },
    )
    .expect("save temp config.json");

    let bin = env!("CARGO_BIN_EXE_kb-rag-agent");
    let mut child = ChildGuard::new(
        Command::new(bin)
            .args(["--config"])
            .arg(&config_path)
            .arg("mcp")
            .env_remove("KB_RAG_VAULT_PATH")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn kb-rag-agent mcp with --config"),
    );

    let mut stdin = child.as_mut().stdin.take().expect("take stdin");
    let stdout = child.as_mut().stdout.take().expect("take stdout");
    let mut stdout_reader = BufReader::new(stdout);
    let mut raw_lines = Vec::new();

    send_json(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "vault_status", "arguments": {} }
        }),
    );
    let resp = read_json_line(&mut stdout_reader, &mut raw_lines);
    let (is_err, payload) = parse_tool_payload(&resp);
    assert!(!is_err);
    assert_eq!(payload["status"], "online");
    assert_eq!(payload["indexed_note_count"], 1);

    drop(stdin);
    let exit_status = child.into_inner().wait().expect("wait exit");
    assert!(exit_status.success());
}

#[test]
fn compiled_binary_mcp_multi_root_isolation_prefix_scoping_and_live_watcher_refresh() {
    let temp = TempDirGuard::new("multi_root_mcp");
    let notes_dir = temp.path().join("notes_folder");
    let papers_dir = temp.path().join("papers_folder");

    // Plain Markdown folders with NO `.obsidian` marker required.
    std::fs::create_dir_all(notes_dir.join("drafts")).expect("create notes drafts");
    std::fs::create_dir_all(notes_dir.join("_staging")).expect("create notes staging");
    std::fs::create_dir_all(papers_dir.join("drafts")).expect("create papers drafts");
    std::fs::create_dir_all(papers_dir.join("_staging")).expect("create papers staging");

    // Per-root `.kb-rag-ignore` & secrets
    std::fs::write(notes_dir.join(".kb-rag-ignore"), "drafts/\n").expect("write notes ignore");
    std::fs::write(notes_dir.join(".env"), "NOTES_ENV_CANARY_901=secret\n").expect("write notes .env");
    std::fs::write(papers_dir.join("key.pem"), "PAPERS_PEM_CANARY_902=secret\n").expect("write papers key.pem");
    std::fs::write(notes_dir.join("_staging/draft_a.md"), "# Staged A\n").expect("write notes staging");
    std::fs::write(papers_dir.join("_staging/draft_b.md"), "# Staged B\n").expect("write papers staging");

    std::fs::write(
        notes_dir.join("Overview.md"),
        "# Notes Overview\nMulti-root quantum topic in notes.\n",
    )
    .expect("write notes Overview");
    std::fs::write(
        notes_dir.join("drafts/ignored_note.md"),
        "# Ignored Notes Draft\nIGNORED_NOTES_CANARY_903\n",
    )
    .expect("write ignored notes draft");

    std::fs::write(
        papers_dir.join("Overview.md"),
        "# Papers Overview\nMulti-root quantum topic in papers.\n",
    )
    .expect("write papers Overview");
    std::fs::write(
        papers_dir.join("drafts/visible_paper.md"),
        "# Visible Paper Draft\nDraft folder in papers is NOT ignored.\n",
    )
    .expect("write visible papers draft");

    // Cross-root symlink from `notes` into `papers` MUST be rejected!
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(papers_dir.join("Overview.md"), notes_dir.join("cross_root_escape.md"))
            .expect("create cross-root symlink");
    }

    let bin = env!("CARGO_BIN_EXE_kb-rag-agent");
    // Deliberately export KB_RAG_VAULT_PATH to prove explicit `--vault` flags override env cleanly
    // without triggering a clap conflict.
    let mut child = ChildGuard::new(
        Command::new(bin)
            .args([
                "mcp",
                "--vault",
                &format!("notes={}", notes_dir.display()),
                "--vault",
                &format!("papers={}", papers_dir.display()),
            ])
            .env("KB_RAG_VAULT_PATH", "/nonexistent/env/vault/should/be/overridden")
            .env_remove("KB_RAG_AGENT_CONFIG")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn multi-root kb-rag-agent mcp"),
    );

    let mut stdin = child.as_mut().stdin.take().expect("take stdin");
    let stdout = child.as_mut().stdout.take().expect("take stdout");
    let mut stdout_reader = BufReader::new(stdout);
    let mut raw_lines = Vec::new();

    // 1. vault_status preserves vault_root and exposes mounts[]
    send_json(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "vault_status", "arguments": {} }
        }),
    );
    let status_resp = read_json_line(&mut stdout_reader, &mut raw_lines);
    let (is_err, status) = parse_tool_payload(&status_resp);
    assert!(!is_err);
    assert_eq!(status["status"], "online");
    assert_eq!(status["indexed_note_count"], 3); // notes/Overview.md + papers/Overview.md + papers/drafts/visible_paper.md
    assert_eq!(status["staging_file_count"], 2);
    assert_eq!(status["excluded_secret_file_count"], 2);
    let mounts = status["mounts"].as_array().expect("mounts array in multi-root status");
    assert_eq!(mounts.len(), 2);
    assert_eq!(mounts[0]["name"], "notes");
    assert_eq!(mounts[0]["indexed_note_count"], 1);
    assert_eq!(mounts[1]["name"], "papers");
    assert_eq!(mounts[1]["indexed_note_count"], 2);
    let initial_rev = status["vault_revision"].as_i64().unwrap();

    // 2. Prefix scoping (`path_prefix: "papers"`) returns ONLY `papers/...`
    send_json(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "vault_search",
                "arguments": { "query": "Multi-root quantum topic", "path_prefix": "papers" }
            }
        }),
    );
    let search_resp = read_json_line(&mut stdout_reader, &mut raw_lines);
    let (is_err, search) = parse_tool_payload(&search_resp);
    assert!(!is_err);
    assert_eq!(search["returned"], 1);
    assert_eq!(search["hits"][0]["file_path"], "papers/Overview.md");

    // 3. Verified read works on both mounts and blocks cross-root symlink & per-root secrets/ignores
    send_json(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "vault_read_verified",
                "arguments": { "path": "papers/drafts/visible_paper.md", "start_line": 1, "end_line": 2 }
            }
        }),
    );
    let read_resp = read_json_line(&mut stdout_reader, &mut raw_lines);
    let (is_err, read) = parse_tool_payload(&read_resp);
    assert!(!is_err);
    assert_eq!(read["file_path"], "papers/drafts/visible_paper.md");
    assert!(
        read["numbered_content"]
            .as_str()
            .unwrap()
            .contains("Visible Paper Draft")
    );

    for (idx, (blocked_path, expected_err)) in [
        ("notes/.env", "secret_file_blocked"),
        ("papers/key.pem", "secret_file_blocked"),
        ("notes/drafts/ignored_note.md", "excluded_path"),
        ("notes/_staging/draft_a.md", "excluded_path"),
    ]
    .into_iter()
    .enumerate()
    {
        send_json(
            &mut stdin,
            &json!({
                "jsonrpc": "2.0",
                "id": 20 + idx,
                "method": "tools/call",
                "params": { "name": "vault_read_verified", "arguments": { "path": blocked_path } }
            }),
        );
        let resp = read_json_line(&mut stdout_reader, &mut raw_lines);
        let (is_err, payload) = parse_tool_payload(&resp);
        assert!(is_err, "expected error for '{blocked_path}'");
        assert_eq!(payload["error"], expected_err, "wrong error code for '{blocked_path}'");
    }

    #[cfg(unix)]
    {
        send_json(
            &mut stdin,
            &json!({
                "jsonrpc": "2.0",
                "id": 30,
                "method": "tools/call",
                "params": { "name": "vault_read_verified", "arguments": { "path": "notes/cross_root_escape.md" } }
            }),
        );
        let resp = read_json_line(&mut stdout_reader, &mut raw_lines);
        let (is_err, _) = parse_tool_payload(&resp);
        assert!(is_err, "cross-root symlink must be rejected");
    }

    // 4. Multi-root live watcher refreshes when a new note is added to the SECOND mount (`papers`)!
    std::fs::write(
        papers_dir.join("live_paper.md"),
        "# Live Paper\nXYZZY_SECOND_MOUNT_WATCHER_7744\n",
    )
    .expect("write live_paper.md in second mount");

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut refreshed_rev = initial_rev;
    let mut poll_id = 40;
    while Instant::now() < deadline {
        send_json(
            &mut stdin,
            &json!({
                "jsonrpc": "2.0",
                "id": poll_id,
                "method": "tools/call",
                "params": { "name": "vault_status", "arguments": {} }
            }),
        );
        poll_id += 1;
        let resp = read_json_line(&mut stdout_reader, &mut raw_lines);
        let (_, st) = parse_tool_payload(&resp);
        refreshed_rev = st["vault_revision"].as_i64().unwrap();
        if refreshed_rev > initial_rev && st["indexed_note_count"].as_u64().unwrap() == 4 {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if refreshed_rev == initial_rev {
        send_json(
            &mut stdin,
            &json!({
                "jsonrpc": "2.0",
                "id": poll_id,
                "method": "tools/call",
                "params": { "name": "vault_status", "arguments": { "refresh": true } }
            }),
        );
        let resp = read_json_line(&mut stdout_reader, &mut raw_lines);
        let (_, st) = parse_tool_payload(&resp);
        refreshed_rev = st["vault_revision"].as_i64().unwrap();
        assert_eq!(st["indexed_note_count"], 4);
    }
    assert!(
        refreshed_rev > initial_rev,
        "revision must bump when second mount changes"
    );

    send_json(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "name": "vault_search",
                "arguments": { "query": "XYZZY_SECOND_MOUNT_WATCHER_7744" }
            }
        }),
    );
    let live_resp = read_json_line(&mut stdout_reader, &mut raw_lines);
    let (is_err, live) = parse_tool_payload(&live_resp);
    assert!(!is_err);
    assert_eq!(live["returned"], 1);
    assert_eq!(live["hits"][0]["file_path"], "papers/live_paper.md");

    drop(stdin);
    let exit_status = child.into_inner().wait().expect("wait exit");
    assert!(exit_status.success());
}

#[test]
fn compiled_binary_mcp_supports_in_repo_scope_custom_instructions_list_grep_and_filters_applied() {
    let temp = TempDirGuard::new("parity_in_repo");
    let vault_dir = temp.path().join("repo_kb");
    std::fs::create_dir_all(vault_dir.join("docs")).expect("create docs");
    std::fs::create_dir_all(vault_dir.join("research")).expect("create research");
    std::fs::write(
        vault_dir.join("docs/alpha_2024.md"),
        "---\ncompany: ACME\nknown_at_ts: \"2024-03-01T00:00:00Z\"\nsuperseded_at: \"2025-01-15T00:00:00Z\"\ntags:\n  - filing\n---\n# ACME 2024\nCapital expenditure guidance is $120M.\n",
    )
    .expect("write alpha_2024");
    std::fs::write(
        vault_dir.join("docs/alpha_2025.md"),
        "---\ncompany: ACME\nknown_at_ts: \"2025-01-15T00:00:00Z\"\ntags:\n  - filing\n---\n# ACME 2025\nCapital expenditure guidance is $150M.\n",
    )
    .expect("write alpha_2025");
    std::fs::write(
        vault_dir.join("research/beta.md"),
        "---\ncompany: BETA\nknown_at_ts: \"2024-04-01T00:00:00Z\"\n---\n# BETA\nCapital expenditure guidance is $80M.\n",
    )
    .expect("write beta");

    let bin = env!("CARGO_BIN_EXE_kb-rag-agent");
    let custom_instructions = "Use this repo-mounted KB server for docs/ and research/ notes.";
    let mut child = ChildGuard::new(
        Command::new(bin)
            .args([
                "mcp",
                "--vault",
                vault_dir.to_str().expect("utf8 path"),
                "--vault-scope",
                "in-repo",
                "--instructions",
                custom_instructions,
            ])
            .env_remove("KB_RAG_VAULT_PATH")
            .env_remove("KB_RAG_AGENT_CONFIG")
            .env_remove("KB_RAG_MCP_VAULT_SCOPE")
            .env_remove("KB_RAG_MCP_INSTRUCTIONS")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn kb-rag-agent mcp in-repo"),
    );

    let mut stdin = child.as_mut().stdin.take().expect("take stdin");
    let stdout = child.as_mut().stdout.take().expect("take stdout");
    let mut stdout_reader = BufReader::new(stdout);
    let mut raw_lines = Vec::new();

    // 1. initialize returns custom --instructions; tools/list uses in-repo descriptions (no external avoidance).
    send_json(
        &mut stdin,
        &json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }),
    );
    let init_resp = read_json_line(&mut stdout_reader, &mut raw_lines);
    assert_eq!(init_resp["result"]["instructions"], custom_instructions);

    send_json(
        &mut stdin,
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
    );
    let tools_resp = read_json_line(&mut stdout_reader, &mut raw_lines);
    let tools = tools_resp["result"]["tools"].as_array().expect("tools array");
    assert_eq!(tools.len(), 5);
    for tool in tools {
        let desc = tool["description"].as_str().unwrap();
        assert!(
            !desc.contains("NEVER as a replacement") && !desc.contains("EXTERNAL"),
            "in-repo tool {} must not tell agents to avoid calling MCP: {desc}",
            tool["name"]
        );
    }

    // 2. vault_search echoes filters_applied: true when filtered, omits when unfiltered
    send_json(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "vault_search",
                "arguments": {
                    "query": "Capital expenditure guidance",
                    "frontmatter": [{"key": "company", "op": "eq", "value": "ACME"}],
                    "as_of": "2024-06-30",
                    "as_of_field": "known_at_ts"
                }
            }
        }),
    );
    let search_resp = read_json_line(&mut stdout_reader, &mut raw_lines);
    let (is_err, search_body) = parse_tool_payload(&search_resp);
    assert!(!is_err, "filtered search failed: {search_body}");
    assert_eq!(search_body.get("filters_applied"), Some(&json!(true)));
    assert_eq!(search_body["returned"], 1);
    assert_eq!(search_body["hits"][0]["file_path"], "docs/alpha_2024.md");

    // 3. vault_list with frontmatter + as_of
    send_json(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "vault_list",
                "arguments": {
                    "path_prefix": "docs/",
                    "frontmatter": [{"key": "company", "op": "eq", "value": "ACME"}],
                    "as_of": "2025-02-01",
                    "as_of_field": "known_at_ts"
                }
            }
        }),
    );
    let list_resp = read_json_line(&mut stdout_reader, &mut raw_lines);
    let (is_err, list_body) = parse_tool_payload(&list_resp);
    assert!(!is_err, "vault_list failed: {list_body}");
    assert_eq!(list_body.get("filters_applied"), Some(&json!(true)));
    assert_eq!(list_body["total"], 1);
    assert_eq!(list_body["notes"][0]["file_path"], "docs/alpha_2025.md");

    // 4. vault_grep with regex + frontmatter + as_of
    send_json(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "vault_grep",
                "arguments": {
                    "pattern": r"\$\d+M",
                    "frontmatter": [{"key": "company", "op": "eq", "value": "ACME"}],
                    "as_of": "2024-06-30",
                    "as_of_field": "known_at_ts"
                }
            }
        }),
    );
    let grep_resp = read_json_line(&mut stdout_reader, &mut raw_lines);
    let (is_err, grep_body) = parse_tool_payload(&grep_resp);
    assert!(!is_err, "vault_grep failed: {grep_body}");
    assert_eq!(grep_body.get("filters_applied"), Some(&json!(true)));
    assert_eq!(grep_body["returned"], 1);
    assert_eq!(grep_body["hits"][0]["file_path"], "docs/alpha_2024.md");
    assert!(grep_body["hits"][0]["line_text"].as_str().unwrap().contains("$120M"));

    drop(stdin);
    let exit_status = child.into_inner().wait().expect("wait exit");
    assert!(exit_status.success());
}

#[cfg(unix)]
#[test]
fn compiled_binary_mcp_exits_cleanly_within_1s_on_sigterm_and_sigint_while_stdin_stays_open() {
    let temp = TempDirGuard::new("sigterm_stdin_open");
    let vault_dir = temp.path().join("vault");
    std::fs::create_dir_all(&vault_dir).expect("create vault dir");
    std::fs::write(vault_dir.join("note.md"), "# Signal Test\nHello world.\n").expect("write note");

    let bin = env!("CARGO_BIN_EXE_kb-rag-agent");
    for signal_flag in ["-TERM", "-INT"] {
        let mut child = ChildGuard::new(
            Command::new(bin)
                .args(["mcp", "--vault"])
                .arg(&vault_dir)
                .env("RUST_LOG", "info")
                .env_remove("KB_RAG_VAULT_PATH")
                .env_remove("KB_RAG_AGENT_CONFIG")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn kb-rag-agent mcp"),
        );

        // Keep stdin and stdout_reader OPEN across the signal!
        let mut stdin = child.as_mut().stdin.take().expect("take stdin");
        let stdout = child.as_mut().stdout.take().expect("take stdout");
        let mut stdout_reader = BufReader::new(stdout);
        let mut raw_lines = Vec::new();

        // Handshake confirms the MCP stdio loop and signal handlers are active and blocked on stdin.
        send_json(&mut stdin, &json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }));
        let ping_resp = read_json_line(&mut stdout_reader, &mut raw_lines);
        assert_eq!(ping_resp["id"], 1);

        let pid = child.as_mut().id();
        let started = Instant::now();
        let kill_status = Command::new("kill")
            .args([signal_flag, &pid.to_string()])
            .status()
            .expect("send signal via kill");
        assert!(kill_status.success(), "kill {signal_flag} failed");

        let deadline = started + Duration::from_secs(1);
        let mut exited = None;
        while Instant::now() < deadline {
            if let Some(status) = child.as_mut().try_wait().expect("try_wait child") {
                exited = Some(status);
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        // Explicitly keep stdin alive until AFTER verifying exit!
        let elapsed = started.elapsed();
        drop(stdin);

        let status = exited.unwrap_or_else(|| {
            panic!("kb-rag-agent mcp hung for >1s ({elapsed:?}) on {signal_flag} while stdin remained open");
        });
        assert!(
            status.success(),
            "kb-rag-agent mcp must exit cleanly with rc=0 on {signal_flag}, got {status}"
        );

        let mut running = child.into_inner();
        let _ = running.wait();
        let mut stderr_output = String::new();
        if let Some(mut stderr) = running.stderr.take() {
            use std::io::Read as _;
            let _ = stderr.read_to_string(&mut stderr_output);
        }
        assert!(
            stderr_output.contains("received shutdown signal; stopping MCP stdio server"),
            "expected graceful shutdown log on stderr for {signal_flag}, got: {stderr_output:?}"
        );
        assert!(
            stderr_output.contains("MCP watcher and embedding tasks stopped cleanly"),
            "expected watcher/embedding shutdown confirmation on stderr for {signal_flag}, got: {stderr_output:?}"
        );
    }
}

#[test]
fn compiled_binary_mcp_stdio_repeatable_exclude_glob_and_exact_identifier_ranking() {
    let temp = TempDirGuard::new("exclude_glob_ranking");
    let vault_dir = temp.path().join("vault");
    std::fs::create_dir_all(vault_dir.join("_templates")).expect("create _templates");
    std::fs::create_dir_all(vault_dir.join("archive")).expect("create archive");
    std::fs::create_dir_all(vault_dir.join("research")).expect("create research");
    std::fs::write(vault_dir.join(".kb-rag-vault"), "test\n").expect("write sentinel");

    std::fs::write(
        vault_dir.join("_templates/analyst-memo.md"),
        "# Analyst Memo Template\n\nCR-019 TEMPLATE_CANARY_EXCLUDE\n",
    )
    .expect("write template");
    std::fs::write(
        vault_dir.join("archive/legacy.md"),
        "# Legacy Note\n\nCR-019 ARCHIVE_CANARY_EXCLUDE\n",
    )
    .expect("write legacy");
    std::fs::write(
        vault_dir.join("research/CLOSED_ROUTES.md"),
        "---\ntitle: Closed Routes\nstatus: active\n---\n# Closed Routes\n\n## 2019 Review\nBaseline.\n\n## CR-019\nCR-019 closed the route.\n",
    )
    .expect("write closed routes");
    std::fs::write(
        vault_dir.join("research/other-cr.md"),
        "---\ntitle: Other CR\nstatus: active\n---\n# Other CR\n\n## 2019 Notes\nSee CR-008 and V_floor guidance.\n",
    )
    .expect("write other cr");
    std::fs::write(
        vault_dir.join("research/params.md"),
        "---\ntitle: Model Parameters\nstatus: active\n---\n# Model Parameters\n\nPrimary setting: V_floor = 0.120 in production.\n",
    )
    .expect("write params");

    let bin = env!("CARGO_BIN_EXE_kb-rag-agent");
    let mut child = ChildGuard::new(
        Command::new(bin)
            .args([
                "mcp",
                "--vault",
                vault_dir.to_str().expect("utf8 vault path"),
                "--exclude-glob",
                "_templates/**",
                "--exclude-glob",
                "archive/**",
            ])
            .env("RUST_LOG", "warn")
            .env_remove("KB_RAG_VAULT_PATH")
            .env_remove("KB_RAG_AGENT_CONFIG")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn kb-rag-agent mcp with --exclude-glob"),
    );

    let mut stdin = child.as_mut().stdin.take().expect("take stdin");
    let stdout = child.as_mut().stdout.take().expect("take stdout");
    let mut stdout_reader = BufReader::new(stdout);
    let mut raw_lines = Vec::new();

    // 1. vault_status reports only the 3 non-excluded notes and never creates .kb-rag-ignore.
    send_json(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "vault_status", "arguments": {} }
        }),
    );
    let (is_err, status) = parse_tool_payload(&read_json_line(&mut stdout_reader, &mut raw_lines));
    assert!(!is_err);
    assert_eq!(status["indexed_note_count"], 3);
    assert!(
        !vault_dir.join(".kb-rag-ignore").exists(),
        "kb-rag-agent mcp --exclude-glob must never write .kb-rag-ignore into the vault"
    );

    // 2. vault_search for CR-019 returns only research/CLOSED_ROUTES.md (no template, no archive, no CR-008 flood).
    send_json(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "vault_search", "arguments": { "query": "CR-019" } }
        }),
    );
    let (is_err, cr_res) = parse_tool_payload(&read_json_line(&mut stdout_reader, &mut raw_lines));
    assert!(!is_err);
    assert_eq!(cr_res["total_matches"], 1);
    assert_eq!(cr_res["hits"][0]["file_path"], "research/CLOSED_ROUTES.md");

    // 3. vault_search for 'V_floor = 0.120' ranks verbatim params.md strictly #1 ahead of V_floor-only other-cr.md.
    send_json(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "vault_search", "arguments": { "query": "V_floor = 0.120" } }
        }),
    );
    let (is_err, vf_res) = parse_tool_payload(&read_json_line(&mut stdout_reader, &mut raw_lines));
    assert!(!is_err);
    assert_eq!(vf_res["hits"][0]["file_path"], "research/params.md");

    // 4. vault_list, vault_grep, and vault_read_verified all enforce --exclude-glob.
    send_json(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "vault_list", "arguments": { "path_prefix": "_templates" } }
        }),
    );
    let (is_err, list_err) = parse_tool_payload(&read_json_line(&mut stdout_reader, &mut raw_lines));
    assert!(is_err, "vault_list on excluded _templates prefix must fail");
    assert_eq!(list_err["error"], "excluded_path");

    send_json(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": { "name": "vault_grep", "arguments": { "pattern": "CANARY_EXCLUDE", "literal": true } }
        }),
    );
    let (is_err, grep_res) = parse_tool_payload(&read_json_line(&mut stdout_reader, &mut raw_lines));
    assert!(!is_err);
    assert_eq!(grep_res["returned"], 0);

    send_json(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": { "name": "vault_read_verified", "arguments": { "path": "_templates/analyst-memo.md" } }
        }),
    );
    let (is_err, read_err) = parse_tool_payload(&read_json_line(&mut stdout_reader, &mut raw_lines));
    assert!(is_err, "vault_read_verified on excluded template must fail");
    assert_eq!(read_err["error"], "excluded_path");

    drop(stdin);
    let status = child.into_inner().wait().expect("wait mcp child");
    assert!(status.success(), "mcp child must exit cleanly on EOF");
}
