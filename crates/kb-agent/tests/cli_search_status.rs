use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use serde_json::{Value, json};

struct TempDirGuard {
    dir: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "kb_rag_cli_query_{label}_{}_{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        Self { dir }
    }

    fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct ChildGuard(Child);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(child)
    }

    fn as_mut(&mut self) -> &mut Child {
        &mut self.0
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn canonical_display(path: &Path) -> String {
    kb_agent::config::clean_canonical_vault_path(std::fs::canonicalize(path).expect("canonicalize"))
        .display()
        .to_string()
}

fn build_multi_mount_fixture(base: &Path) -> (PathBuf, PathBuf) {
    let notes_dir = base.join("notes");
    let papers_dir = base.join("papers");
    std::fs::create_dir_all(notes_dir.join(".obsidian")).expect("create notes/.obsidian");
    std::fs::create_dir_all(papers_dir.join(".obsidian")).expect("create papers/.obsidian");

    // Note 1: active 2024-Q1 thesis for ACME (published 2024-03-15, superseded later on 2024-09-01)
    std::fs::write(
        notes_dir.join("acme_q1_2024.md"),
        "---\ntitle: ACME Q1 2024 Thesis\nticker: ACME\nsector: semiconductors\nstatus: superseded\npublished_at: 2024-03-15\nsuperseded_at: 2024-09-01\ncustom_review_date: 2024-03-20\ntags:\n  - equity\n---\n# ACME Q1 2024 Thesis\n\nQuarterly revenue acceleration driven by foundry utilization recovery.\n",
    )
    .expect("write acme_q1_2024.md");

    // Note 2: active 2024-Q3 thesis for ACME (published 2024-09-01)
    std::fs::write(
        notes_dir.join("acme_q3_2024.md"),
        "---\ntitle: ACME Q3 2024 Thesis\nticker: ACME\nsector: semiconductors\nstatus: active\npublished_at: 2024-09-01\ncustom_review_date: 2024-09-05\ntags:\n  - equity\n---\n# ACME Q3 2024 Thesis\n\nQuarterly revenue acceleration paused due to export licensing headwinds.\n",
    )
    .expect("write acme_q3_2024.md");

    // Note 3: active 2024-Q1 thesis for BETA (different ticker/sector)
    std::fs::write(
        notes_dir.join("beta_q1_2024.md"),
        "---\ntitle: BETA Q1 2024 Thesis\nticker: BETA\nsector: biotech\nstatus: active\npublished_at: 2024-02-10\ncustom_review_date: 2024-02-12\ntags:\n  - healthcare\n---\n# BETA Q1 2024 Thesis\n\nQuarterly revenue acceleration from Phase 3 commercialization.\n",
    )
    .expect("write beta_q1_2024.md");

    // Note 4: second mount (`papers`) note matching ACME in 2024-05
    std::fs::write(
        papers_dir.join("foundry_brief.md"),
        "---\ntitle: Foundry Utilization Brief\nticker: ACME\nsector: semiconductors\nstatus: active\npublished_at: 2024-05-01\ncustom_review_date: 2024-05-10\ntags:\n  - equity\n---\n# Foundry Utilization Brief\n\nQuarterly revenue acceleration correlates with 3nm wafer starts.\n",
    )
    .expect("write foundry_brief.md");

    // Secret file must remain excluded from search & counted in excluded_secret_file_count
    std::fs::write(notes_dir.join(".env"), "API_KEY=super_secret_should_never_index\n").expect("write .env");

    (notes_dir, papers_dir)
}

#[test]
fn cli_version_and_mcp_handshake_report_synced_package_version() {
    let bin = env!("CARGO_BIN_EXE_kb-rag-agent");
    let pkg_ver = env!("CARGO_PKG_VERSION");
    let expected_ver = kb_agent::client::AGENT_VERSION;
    assert_ne!(pkg_ver, "0.1.0", "package version must no longer be stale 0.1.0");
    assert!(
        !kb_sync::semver::is_newer_version(pkg_ver, "0.10.0"),
        "package version must be >= 0.10.0, got {pkg_ver}"
    );

    // 1. `kb-rag-agent --version`
    let ver_out = Command::new(bin)
        .arg("--version")
        .output()
        .expect("run kb-rag-agent --version");
    assert!(
        ver_out.status.success(),
        "--version failed: {}",
        String::from_utf8_lossy(&ver_out.stderr)
    );
    let ver_stdout = String::from_utf8_lossy(&ver_out.stdout);
    assert_eq!(ver_stdout.trim(), format!("kb-rag-agent {expected_ver}"));

    // 2. MCP `initialize` + `vault_status` over stdio with multi-mount vaults
    let tmp = TempDirGuard::new("version_mcp");
    let (notes_dir, papers_dir) = build_multi_mount_fixture(tmp.path());
    let expected_notes_root = canonical_display(&notes_dir);
    let expected_papers_root = canonical_display(&papers_dir);

    let mut child = ChildGuard::new(
        Command::new(bin)
            .args([
                "mcp",
                "--vault",
                &format!("notes={}", notes_dir.display()),
                "--vault",
                &format!("papers={}", papers_dir.display()),
            ])
            .env_remove("KB_RAG_VAULT_PATH")
            .env_remove("KB_RAG_AGENT_CONFIG")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn kb-rag-agent mcp"),
    );

    let mut stdin = child.as_mut().stdin.take().expect("stdin");
    let stdout = child.as_mut().stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);

    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": { "name": "test", "version": "1" } }
    });
    writeln!(stdin, "{init_req}").expect("write init");
    stdin.flush().expect("flush init");

    let mut line = String::new();
    reader.read_line(&mut line).expect("read init resp");
    let init_resp: Value = serde_json::from_str(&line).expect("parse init resp");
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "kb-rag-agent");
    assert_eq!(init_resp["result"]["serverInfo"]["version"], expected_ver);

    let status_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "vault_status", "arguments": {} }
    });
    writeln!(stdin, "{status_req}").expect("write status");
    stdin.flush().expect("flush status");

    line.clear();
    reader.read_line(&mut line).expect("read status resp");
    let status_resp: Value = serde_json::from_str(&line).expect("parse status resp");
    assert_eq!(status_resp["result"]["isError"], false);
    let text = status_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("status payload text");
    let status: Value = serde_json::from_str(text).expect("parse status payload");
    assert_eq!(status["agent_version"], expected_ver);
    assert_eq!(status["vault_root"], expected_notes_root);
    assert_eq!(
        status["vault_roots"],
        json!([expected_notes_root, expected_papers_root])
    );
    assert_eq!(status["mount_count"], 2);
    let mounts = status["mounts"].as_array().expect("mounts array");
    assert_eq!(mounts.len(), 2);
    assert_eq!(mounts[0]["name"], "notes");
    assert_eq!(mounts[0]["root"], expected_notes_root);
    assert_eq!(mounts[1]["name"], "papers");
    assert_eq!(mounts[1]["root"], expected_papers_root);

    drop(stdin);
}

#[test]
fn cli_search_json_supports_multi_mount_as_of_and_frontmatter() {
    let tmp = TempDirGuard::new("search_json");
    let (notes_dir, papers_dir) = build_multi_mount_fixture(tmp.path());
    let bin = env!("CARGO_BIN_EXE_kb-rag-agent");

    // 1. `--query` flag + multi-mount + `--as-of` + `--frontmatter` + `--json` + noisy RUST_LOG=info
    let out = Command::new(bin)
        .args([
            "search",
            "--vault",
            &format!("notes={}", notes_dir.display()),
            "--vault",
            &format!("papers={}", papers_dir.display()),
            "--query",
            "Quarterly revenue acceleration",
            "--as-of",
            "2024-06-30",
            "--frontmatter",
            "ticker=ACME",
            "--frontmatter",
            "sector=semiconductors",
            "--json",
        ])
        .env("RUST_LOG", "info")
        .env_remove("KB_RAG_VAULT_PATH")
        .env_remove("KB_RAG_AGENT_CONFIG")
        .output()
        .expect("run kb-rag-agent search --json");
    assert!(
        out.status.success(),
        "search --json failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
    let payload: Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("stdout must be clean JSON even with RUST_LOG=info: {e}\nraw:\n{stdout}"));
    assert_eq!(payload["filters_applied"], true);
    assert_eq!(payload["returned"], 2);
    let paths: Vec<&str> = payload["hits"]
        .as_array()
        .expect("hits")
        .iter()
        .map(|h| h["file_path"].as_str().unwrap())
        .collect();
    // Both 2024-03-15 (not yet superseded on 2024-06-30) and 2024-05-01 match; 2024-09-01 and BETA are excluded.
    assert!(paths.contains(&"notes/acme_q1_2024.md"), "paths={paths:?}");
    assert!(paths.contains(&"papers/foundry_brief.md"), "paths={paths:?}");
    assert!(!paths.contains(&"notes/acme_q3_2024.md"), "paths={paths:?}");
    assert!(!paths.contains(&"notes/beta_q1_2024.md"), "paths={paths:?}");

    // 2. Positional QUERY + `--as-of-field` + `--path-prefix` + `--limit`
    let out_pos = Command::new(bin)
        .args([
            "search",
            "Quarterly revenue acceleration",
            "--vault",
            &format!("notes={}", notes_dir.display()),
            "--vault",
            &format!("papers={}", papers_dir.display()),
            "--as-of",
            "2024-04-01",
            "--as-of-field",
            "custom_review_date",
            "--path-prefix",
            "notes",
            "--frontmatter",
            "ticker=ACME",
            "--limit",
            "5",
            "--json",
        ])
        .env_remove("KB_RAG_VAULT_PATH")
        .env_remove("KB_RAG_AGENT_CONFIG")
        .output()
        .expect("run positional kb-rag-agent search --json");
    assert!(
        out_pos.status.success(),
        "positional search failed: {}",
        String::from_utf8_lossy(&out_pos.stderr)
    );
    let pos_payload: Value = serde_json::from_slice(&out_pos.stdout).expect("parse positional search JSON");
    assert_eq!(pos_payload["filters_applied"], true);
    assert_eq!(pos_payload["returned"], 1);
    assert_eq!(pos_payload["hits"][0]["file_path"], "notes/acme_q1_2024.md");

    // 3. Unfiltered search omits `filters_applied` and human mode prints readable output
    let out_human = Command::new(bin)
        .args([
            "search",
            "--vault",
            notes_dir.to_str().unwrap(),
            "--query",
            "Phase 3 commercialization",
        ])
        .env_remove("KB_RAG_VAULT_PATH")
        .env_remove("KB_RAG_AGENT_CONFIG")
        .output()
        .expect("run human search");
    assert!(out_human.status.success());
    let human_stdout = String::from_utf8_lossy(&out_human.stdout);
    assert!(human_stdout.contains("beta_q1_2024.md"), "stdout={human_stdout}");

    // 4. Fail-closed validation on bad `--as-of`, `--as-of-field` without `--as-of`, bad `--frontmatter`, and secret prefix
    for bad_args in [
        vec![
            "search",
            "revenue",
            "--vault",
            notes_dir.to_str().unwrap(),
            "--as-of",
            "not-a-date",
            "--json",
        ],
        vec![
            "search",
            "revenue",
            "--vault",
            notes_dir.to_str().unwrap(),
            "--as-of-field",
            "published_at",
            "--json",
        ],
        vec![
            "search",
            "revenue",
            "--vault",
            notes_dir.to_str().unwrap(),
            "--frontmatter",
            "missing_equals",
            "--json",
        ],
        vec![
            "search",
            "revenue",
            "--vault",
            notes_dir.to_str().unwrap(),
            "--path-prefix",
            ".env",
            "--json",
        ],
        vec!["search", "--vault", notes_dir.to_str().unwrap(), "--json"],
    ] {
        let res = Command::new(bin)
            .args(&bad_args)
            .env_remove("KB_RAG_VAULT_PATH")
            .env_remove("KB_RAG_AGENT_CONFIG")
            .output()
            .expect("run invalid search");
        assert!(
            !res.status.success(),
            "expected failure for args {bad_args:?}, got stdout={}",
            String::from_utf8_lossy(&res.stdout)
        );
    }
}

#[test]
fn cli_status_json_and_human_expose_multi_mount_roots_and_filters() {
    let tmp = TempDirGuard::new("status_json");
    let (notes_dir, papers_dir) = build_multi_mount_fixture(tmp.path());
    let expected_notes_root = canonical_display(&notes_dir);
    let expected_papers_root = canonical_display(&papers_dir);
    let bin = env!("CARGO_BIN_EXE_kb-rag-agent");
    let expected_ver = kb_agent::client::AGENT_VERSION;

    // 1. Single-root legacy mode preserves vault_root, adds vault_roots[1], omits mounts[]
    let single_out = Command::new(bin)
        .args(["status", "--vault", notes_dir.to_str().unwrap(), "--json"])
        .env("RUST_LOG", "info")
        .env_remove("KB_RAG_VAULT_PATH")
        .env_remove("KB_RAG_AGENT_CONFIG")
        .output()
        .expect("run single-root status --json");
    assert!(
        single_out.status.success(),
        "single status failed: {}",
        String::from_utf8_lossy(&single_out.stderr)
    );
    let single: Value = serde_json::from_slice(&single_out.stdout).expect("parse single status JSON");
    assert_eq!(single["status"], "online");
    assert_eq!(single["agent_version"], expected_ver);
    assert_eq!(single["vault_root"], expected_notes_root);
    assert_eq!(single["vault_roots"], json!([expected_notes_root]));
    assert_eq!(single["mount_count"], 1);
    assert!(single.get("mounts").is_none(), "legacy single-root must omit mounts[]");
    assert_eq!(single["indexed_note_count"], 3);
    assert_eq!(single["excluded_secret_file_count"], 1);
    assert_eq!(single["watcher_active"], false);
    assert_eq!(single["zero_retention"], true);
    assert!(single.get("filters_applied").is_none());
    assert!(single.get("filtered_note_count").is_none());

    // 2. Multi-mount mode exposes vault_root (primary), vault_roots (all), mount_count, and mounts[]
    let multi_out = Command::new(bin)
        .args([
            "status",
            "--vault",
            &format!("notes={}", notes_dir.display()),
            "--vault",
            &format!("papers={}", papers_dir.display()),
            "--json",
        ])
        .env_remove("KB_RAG_VAULT_PATH")
        .env_remove("KB_RAG_AGENT_CONFIG")
        .output()
        .expect("run multi-mount status --json");
    assert!(
        multi_out.status.success(),
        "multi status failed: {}",
        String::from_utf8_lossy(&multi_out.stderr)
    );
    let multi: Value = serde_json::from_slice(&multi_out.stdout).expect("parse multi status JSON");
    assert_eq!(multi["agent_version"], expected_ver);
    assert_eq!(multi["vault_root"], expected_notes_root);
    assert_eq!(multi["vault_roots"], json!([expected_notes_root, expected_papers_root]));
    assert_eq!(multi["mount_count"], 2);
    assert_eq!(multi["indexed_note_count"], 4);
    let mounts = multi["mounts"].as_array().expect("mounts array");
    assert_eq!(mounts.len(), 2);
    assert_eq!(mounts[0]["name"], "notes");
    assert_eq!(mounts[0]["indexed_note_count"], 3);
    assert_eq!(mounts[1]["name"], "papers");
    assert_eq!(mounts[1]["indexed_note_count"], 1);

    // 3. Filtered status reports `filters_applied: true` and exact `filtered_note_count`
    let filtered_out = Command::new(bin)
        .args([
            "status",
            "--vault",
            &format!("notes={}", notes_dir.display()),
            "--vault",
            &format!("papers={}", papers_dir.display()),
            "--as-of",
            "2024-06-30",
            "--as-of-field",
            "custom_review_date",
            "--frontmatter",
            "ticker=ACME",
            "--json",
        ])
        .env_remove("KB_RAG_VAULT_PATH")
        .env_remove("KB_RAG_AGENT_CONFIG")
        .output()
        .expect("run filtered status --json");
    assert!(
        filtered_out.status.success(),
        "filtered status failed: {}",
        String::from_utf8_lossy(&filtered_out.stderr)
    );
    let filtered: Value = serde_json::from_slice(&filtered_out.stdout).expect("parse filtered status JSON");
    assert_eq!(filtered["filters_applied"], true);
    assert_eq!(filtered["indexed_note_count"], 4);
    assert_eq!(filtered["filtered_note_count"], 2);

    // 4. Human-readable multi-mount status prints both mount roots clearly
    let human_out = Command::new(bin)
        .args([
            "status",
            "--vault",
            &format!("notes={}", notes_dir.display()),
            "--vault",
            &format!("papers={}", papers_dir.display()),
        ])
        .env_remove("KB_RAG_VAULT_PATH")
        .env_remove("KB_RAG_AGENT_CONFIG")
        .output()
        .expect("run human multi-mount status");
    assert!(human_out.status.success());
    let human = String::from_utf8_lossy(&human_out.stdout);
    assert!(human.contains("Mounts (2):"), "human={human}");
    assert!(human.contains(&expected_notes_root), "human={human}");
    assert!(human.contains(&expected_papers_root), "human={human}");

    // 5. Fail-closed on invalid `--as-of-field` without `--as-of`
    let invalid_out = Command::new(bin)
        .args([
            "status",
            "--vault",
            notes_dir.to_str().unwrap(),
            "--as-of-field",
            "published_at",
            "--json",
        ])
        .env_remove("KB_RAG_VAULT_PATH")
        .env_remove("KB_RAG_AGENT_CONFIG")
        .output()
        .expect("run invalid status");
    assert!(!invalid_out.status.success());
}

#[test]
fn cli_search_and_status_support_repeatable_exclude_glob_matching_mcp_semantics() {
    let tmp = TempDirGuard::new("exclude_glob_parity");
    let vault_dir = tmp.path().join("vault");
    std::fs::create_dir_all(vault_dir.join(".obsidian")).expect("create .obsidian");
    std::fs::create_dir_all(vault_dir.join("_templates")).expect("create _templates");
    std::fs::create_dir_all(vault_dir.join("archive/2024")).expect("create archive/2024");
    std::fs::create_dir_all(vault_dir.join("research")).expect("create research");

    std::fs::write(
        vault_dir.join("_templates/analyst-memo.md"),
        "---\ntitle: Memo Template\nstatus: active\n---\n# Memo Template\n\nPassing template mention of CR-008.\n",
    )
    .expect("write template");
    std::fs::write(
        vault_dir.join("archive/2024/old-route.md"),
        "---\ntitle: Archived Route\nstatus: active\n---\n# Archived Route\n\nArchived mention of CR-008.\n",
    )
    .expect("write archived");
    std::fs::write(
        vault_dir.join("research/CLOSED_ROUTES.md"),
        "---\ntitle: Closed Routes\nstatus: active\n---\n# Closed Routes\n\n| **CR-008** | FX carry route | Closed |\n",
    )
    .expect("write closed routes");

    let bin = env!("CARGO_BIN_EXE_kb-rag-agent");
    let vault_arg = vault_dir.to_str().unwrap();

    // 1. Baseline status & search without `--exclude-glob` see all 3 notes.
    let base_status_out = Command::new(bin)
        .args(["status", "--vault", vault_arg, "--json"])
        .env_remove("KB_RAG_VAULT_PATH")
        .env_remove("KB_RAG_AGENT_CONFIG")
        .output()
        .expect("run baseline status");
    assert!(base_status_out.status.success());
    let base_status: Value = serde_json::from_slice(&base_status_out.stdout).expect("parse baseline status JSON");
    assert_eq!(base_status["indexed_note_count"], 3);

    // 2. `status` with repeatable `--exclude-glob` excludes `_templates/**` and `archive/**` without creating `.kb-rag-ignore`.
    let excl_status_out = Command::new(bin)
        .args([
            "status",
            "--vault",
            vault_arg,
            "--exclude-glob",
            "_templates/**",
            "--exclude-glob",
            "archive/**",
            "--json",
        ])
        .env_remove("KB_RAG_VAULT_PATH")
        .env_remove("KB_RAG_AGENT_CONFIG")
        .output()
        .expect("run excluded status");
    assert!(
        excl_status_out.status.success(),
        "status --exclude-glob failed: {}",
        String::from_utf8_lossy(&excl_status_out.stderr)
    );
    let excl_status: Value = serde_json::from_slice(&excl_status_out.stdout).expect("parse excluded status JSON");
    assert_eq!(excl_status["indexed_note_count"], 1);
    assert!(
        !vault_dir.join(".kb-rag-ignore").exists(),
        "--exclude-glob must never write .kb-rag-ignore into the vault"
    );

    // 3. `search` with repeatable `--exclude-glob` matches `research/CLOSED_ROUTES.md` only.
    let excl_search_out = Command::new(bin)
        .args([
            "search",
            "CR-008",
            "--vault",
            vault_arg,
            "--exclude-glob",
            "_templates/**",
            "--exclude-glob",
            "archive/**",
            "--json",
        ])
        .env_remove("KB_RAG_VAULT_PATH")
        .env_remove("KB_RAG_AGENT_CONFIG")
        .output()
        .expect("run excluded search");
    assert!(
        excl_search_out.status.success(),
        "search --exclude-glob failed: {}",
        String::from_utf8_lossy(&excl_search_out.stderr)
    );
    let excl_search: Value = serde_json::from_slice(&excl_search_out.stdout).expect("parse excluded search JSON");
    assert_eq!(excl_search["total_matches"], 1);
    assert_eq!(excl_search["returned"], 1);
    assert_eq!(excl_search["hits"][0]["file_path"], "research/CLOSED_ROUTES.md");

    // 4. Verify exact parity with `kb-rag-agent mcp --exclude-glob`.
    let mut child = ChildGuard::new(
        Command::new(bin)
            .args([
                "mcp",
                "--vault",
                vault_arg,
                "--exclude-glob",
                "_templates/**",
                "--exclude-glob",
                "archive/**",
            ])
            .env_remove("KB_RAG_VAULT_PATH")
            .env_remove("KB_RAG_AGENT_CONFIG")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn kb-rag-agent mcp"),
    );
    let mut stdin = child.as_mut().stdin.take().expect("stdin");
    let stdout = child.as_mut().stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);

    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": { "name": "test", "version": "1" } }
    });
    writeln!(stdin, "{init_req}").expect("write init");
    let search_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "vault_search", "arguments": { "query": "CR-008" } }
    });
    writeln!(stdin, "{search_req}").expect("write search");
    let status_req = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": { "name": "vault_status", "arguments": {} }
    });
    writeln!(stdin, "{status_req}").expect("write status");
    stdin.flush().expect("flush");

    let mut line = String::new();
    reader.read_line(&mut line).expect("read init");
    line.clear();
    reader.read_line(&mut line).expect("read mcp search");
    let mcp_search_resp: Value = serde_json::from_str(&line).expect("parse mcp search resp");
    let mcp_search: Value = serde_json::from_str(mcp_search_resp["result"]["content"][0]["text"].as_str().unwrap())
        .expect("parse mcp search payload");
    assert_eq!(mcp_search["total_matches"], excl_search["total_matches"]);
    assert_eq!(mcp_search["hits"][0]["file_path"], excl_search["hits"][0]["file_path"]);

    line.clear();
    reader.read_line(&mut line).expect("read mcp status");
    let mcp_status_resp: Value = serde_json::from_str(&line).expect("parse mcp status resp");
    let mcp_status: Value = serde_json::from_str(mcp_status_resp["result"]["content"][0]["text"].as_str().unwrap())
        .expect("parse mcp status payload");
    assert_eq!(mcp_status["indexed_note_count"], excl_status["indexed_note_count"]);
    drop(stdin);

    // 5. Fail-closed on excluded `--path-prefix` and on empty/whitespace `--exclude-glob` for both `search` and `status`.
    for bad_args in [
        vec![
            "search",
            "CR-008",
            "--vault",
            vault_arg,
            "--exclude-glob",
            "_templates/**",
            "--path-prefix",
            "_templates",
            "--json",
        ],
        vec![
            "search",
            "CR-008",
            "--vault",
            vault_arg,
            "--exclude-glob",
            "   ",
            "--json",
        ],
        vec!["status", "--vault", vault_arg, "--exclude-glob", "   ", "--json"],
    ] {
        let res = Command::new(bin)
            .args(&bad_args)
            .env_remove("KB_RAG_VAULT_PATH")
            .env_remove("KB_RAG_AGENT_CONFIG")
            .output()
            .expect("run invalid exclude-glob command");
        assert!(
            !res.status.success(),
            "expected failure for args {bad_args:?}, got stdout={}",
            String::from_utf8_lossy(&res.stdout)
        );
    }
}
