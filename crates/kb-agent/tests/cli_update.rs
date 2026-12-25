use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use flate2::Compression;
use flate2::write::GzEncoder;
use kb_agent::config::{AgentConfig, save_config};
#[cfg(unix)]
use kb_agent::updater::{old_binary_path, staged_binary_path, temp_gz_path};
use kb_sync::protocol::AgentPlatform;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct TempDirGuard {
    dir: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "kb_rag_cli_update_{label}_{}_{}",
            std::process::id(),
            jiff::Timestamp::now().as_nanosecond()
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

fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(raw).expect("gzip write");
    enc.finish().expect("gzip finish")
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn clean_command(bin: &Path, home_dir: &Path, xdg_dir: &Path) -> Command {
    let mut cmd = Command::new(bin);
    cmd.env("HOME", home_dir)
        .env("XDG_CONFIG_HOME", xdg_dir)
        .env_remove("APPDATA")
        .env_remove("USERPROFILE")
        .env_remove("KB_RAG_AGENT_CONFIG")
        .env_remove("KB_RAG_SERVER")
        .env_remove("KB_RAG_TOKEN")
        .env_remove("KB_RAG_AGENT_REPO")
        .env_remove("KB_RAG_GITHUB_API_BASE")
        .env_remove("KB_RAG_IN_DOCKER");
    cmd
}

#[test]
fn standalone_unlinked_update_check_does_not_require_token_with_empty_xdg_and_no_env() {
    let bin = Path::new(env!("CARGO_BIN_EXE_kb-rag-agent"));
    let tmp = TempDirGuard::new("no_env");
    let home_dir = tmp.path().join("home");
    let xdg_dir = tmp.path().join("xdg");
    std::fs::create_dir_all(&home_dir).expect("create home");
    std::fs::create_dir_all(&xdg_dir).expect("create xdg");

    // 1. Fresh empty XDG config dir, no config.json, no --token, no KB_RAG_* env vars:
    // Passing a nonexistent --sha256sums must fail on reading SHA256SUMS.txt (NOT `missing --token`).
    let missing_sums = tmp.path().join("does-not-exist-SHA256SUMS.txt");
    let out = clean_command(bin, &home_dir, &xdg_dir)
        .args(["update", "--check", "--sha256sums"])
        .arg(&missing_sums)
        .output()
        .expect("run kb-rag-agent update --check");
    assert!(!out.status.success(), "missing SHA256SUMS.txt must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("missing --token"),
        "standalone unlinked update must not demand a tunnel token: {stderr}"
    );
    assert!(
        stderr.contains("failed to open SHA256SUMS.txt"),
        "expected SHA256SUMS.txt error after standalone source resolution, got: {stderr}"
    );

    // 2. Non-HTTPS remote GitHub API base must fail closed before any network request.
    let insecure_out = clean_command(bin, &home_dir, &xdg_dir)
        .env("KB_RAG_GITHUB_API_BASE", "http://api.github.com")
        .args(["update", "--check"])
        .output()
        .expect("run update with insecure http api base");
    assert!(!insecure_out.status.success(), "non-HTTPS remote API base must fail");
    let insecure_stderr = String::from_utf8_lossy(&insecure_out.stderr);
    assert!(
        insecure_stderr.contains("must use https://"),
        "expected HTTPS-only error, got: {insecure_stderr}"
    );

    // 3. Explicit --server without --token and without linked config.json must fail closed.
    let server_only_out = clean_command(bin, &home_dir, &xdg_dir)
        .args(["update", "--check", "--server", "https://kb.corp.internal"])
        .output()
        .expect("run update with explicit --server only");
    assert!(
        !server_only_out.status.success(),
        "explicit --server without token must fail closed"
    );
    let server_only_stderr = String::from_utf8_lossy(&server_only_out.stderr);
    assert!(
        server_only_stderr.contains("missing --token"),
        "expected missing --token error for explicit --server, got: {server_only_stderr}"
    );
}

#[tokio::test]
async fn standalone_unlinked_update_check_and_apply_against_mock_github_releases() {
    let Some(platform) = AgentPlatform::current() else {
        return;
    };
    let bin = Path::new(env!("CARGO_BIN_EXE_kb-rag-agent"));
    let asset_name = platform.updater_asset_name();
    let new_script = b"#!/bin/sh\necho 'kb-rag-agent 99.0.0'\n";
    let valid_gz = gzip_bytes(new_script);
    let valid_sha = sha256_hex(&valid_gz);
    let sums_body = format!("{valid_sha}  {asset_name}\n");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock github");
    let addr = listener.local_addr().expect("mock github addr");
    let base_url = format!("http://{addr}");

    let seen_auth = Arc::new(Mutex::new(Vec::<String>::new()));
    let serve_tampered = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen_auth_srv = Arc::clone(&seen_auth);
    let tamper_srv = Arc::clone(&serve_tampered);
    let gz_srv = valid_gz.clone();
    let sums_srv = sums_body.clone();
    let base_srv = base_url.clone();

    let server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 4096];
            let Ok(n) = stream.read(&mut buf).await else {
                continue;
            };
            let req = String::from_utf8_lossy(&buf[..n]);
            for line in req.lines() {
                if line.to_ascii_lowercase().starts_with("authorization:") {
                    seen_auth_srv.lock().unwrap().push(line.to_owned());
                }
            }
            let path = req
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("");
            if path == "/repos/knowledge-base-rag/kb-rag-agent/releases/latest" {
                let body = serde_json::json!({
                    "tag_name": "v99.0.0",
                    "draft": false,
                    "published_at": "2026-04-01T00:00:00Z",
                    "assets": [
                        {
                            "id": 1,
                            "name": "SHA256SUMS.txt",
                            "size": sums_srv.len(),
                            "browser_download_url": format!("{base_srv}/releases/download/v99.0.0/SHA256SUMS.txt")
                        },
                        {
                            "id": 2,
                            "name": asset_name,
                            "size": gz_srv.len(),
                            "browser_download_url": format!("{base_srv}/releases/download/v99.0.0/{asset_name}")
                        }
                    ]
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            } else if path == "/releases/download/v99.0.0/SHA256SUMS.txt" {
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: {base_srv}/cdn/SHA256SUMS.txt\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            } else if path == "/cdn/SHA256SUMS.txt" {
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    sums_srv.len(),
                    sums_srv
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            } else if path == format!("/releases/download/v99.0.0/{asset_name}") {
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: {base_srv}/cdn/{asset_name}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            } else if path == format!("/cdn/{asset_name}") {
                let mut payload = gz_srv.clone();
                if tamper_srv.load(std::sync::atomic::Ordering::SeqCst) {
                    payload[0] ^= 0xff;
                }
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&payload).await;
            } else {
                let _ = stream
                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            }
        }
    });

    let tmp = TempDirGuard::new("standalone_gh");
    let home_dir = tmp.path().join("home");
    let xdg_dir = tmp.path().join("xdg");
    std::fs::create_dir_all(&home_dir).expect("create home");
    std::fs::create_dir_all(&xdg_dir).expect("create xdg");

    // 1. Standalone `update --check` succeeds with zero config.json and zero token.
    let bin_check = bin.to_path_buf();
    let home_c = home_dir.clone();
    let xdg_c = xdg_dir.clone();
    let api_c = base_url.clone();
    let check_out = tokio::task::spawn_blocking(move || {
        clean_command(&bin_check, &home_c, &xdg_c)
            .env("KB_RAG_GITHUB_API_BASE", &api_c)
            .args(["update", "--check"])
            .output()
            .expect("run standalone update --check")
    })
    .await
    .expect("join check");
    assert!(
        check_out.status.success(),
        "standalone update --check failed: {}",
        String::from_utf8_lossy(&check_out.stderr)
    );
    let check_stdout = String::from_utf8_lossy(&check_out.stdout);
    assert!(check_stdout.contains("Update available: v"), "stdout: {check_stdout}");
    assert!(check_stdout.contains("-> v99.0.0"), "stdout: {check_stdout}");
    assert!(check_stdout.contains(&valid_sha), "stdout: {check_stdout}");

    // 2. Local `--sha256sums` cross-verification succeeds on match and fails closed on mismatch.
    let matching_sums_path = tmp.path().join("SHA256SUMS.match.txt");
    let mismatched_sums_path = tmp.path().join("SHA256SUMS.bad.txt");
    std::fs::write(&matching_sums_path, &sums_body).expect("write matching sums");
    std::fs::write(&mismatched_sums_path, format!("{}  {asset_name}\n", "0".repeat(64)))
        .expect("write mismatched sums");

    let bin_c = bin.to_path_buf();
    let home_c = home_dir.clone();
    let xdg_c = xdg_dir.clone();
    let api_c = base_url.clone();
    let match_path_c = matching_sums_path.clone();
    let match_out = tokio::task::spawn_blocking(move || {
        clean_command(&bin_c, &home_c, &xdg_c)
            .env("KB_RAG_GITHUB_API_BASE", &api_c)
            .args(["update", "--check", "--sha256sums"])
            .arg(&match_path_c)
            .output()
            .expect("run check with matching sha256sums")
    })
    .await
    .expect("join match check");
    assert!(
        match_out.status.success(),
        "matching --sha256sums failed: {}",
        String::from_utf8_lossy(&match_out.stderr)
    );

    let bin_c = bin.to_path_buf();
    let home_c = home_dir.clone();
    let xdg_c = xdg_dir.clone();
    let api_c = base_url.clone();
    let bad_path_c = mismatched_sums_path.clone();
    let mismatch_out = tokio::task::spawn_blocking(move || {
        clean_command(&bin_c, &home_c, &xdg_c)
            .env("KB_RAG_GITHUB_API_BASE", &api_c)
            .args(["update", "--check", "--sha256sums"])
            .arg(&bad_path_c)
            .output()
            .expect("run check with mismatched sha256sums")
    })
    .await
    .expect("join mismatch check");
    assert!(
        !mismatch_out.status.success(),
        "mismatched --sha256sums must fail closed"
    );
    let mismatch_stderr = String::from_utf8_lossy(&mismatch_out.stderr);
    assert!(
        mismatch_stderr.contains("SHA256SUMS.txt mismatch"),
        "expected mismatch error, got: {mismatch_stderr}"
    );

    // 3. Full self-update binary replacement (copied temp executable so target/debug binary is never modified).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let installed_bin = tmp.path().join("kb-rag-agent");
        std::fs::copy(bin, &installed_bin).expect("copy binary into temp dir");
        std::fs::set_permissions(&installed_bin, std::fs::Permissions::from_mode(0o755)).expect("chmod temp binary");

        // 3a. Tampered .gz stream fails closed on SHA-256 verification and leaves installed_bin untouched.
        serve_tampered.store(true, std::sync::atomic::Ordering::SeqCst);
        let bin_c = installed_bin.clone();
        let home_c = home_dir.clone();
        let xdg_c = xdg_dir.clone();
        let api_c = base_url.clone();
        let tamper_out = tokio::task::spawn_blocking(move || {
            clean_command(&bin_c, &home_c, &xdg_c)
                .env("KB_RAG_GITHUB_API_BASE", &api_c)
                .arg("update")
                .output()
                .expect("run tampered update")
        })
        .await
        .expect("join tamper update");
        assert!(!tamper_out.status.success(), "tampered download must fail closed");
        let tamper_stderr = String::from_utf8_lossy(&tamper_out.stderr);
        assert!(
            tamper_stderr.contains("SHA-256 mismatch"),
            "expected SHA-256 mismatch error, got: {tamper_stderr}"
        );
        assert!(!staged_binary_path(&installed_bin).exists());
        assert!(!temp_gz_path(&installed_bin).exists());

        // 3b. Verified download succeeds, pre-flight verifies --version, and atomically replaces binary.
        serve_tampered.store(false, std::sync::atomic::Ordering::SeqCst);
        let bin_c = installed_bin.clone();
        let home_c = home_dir.clone();
        let xdg_c = xdg_dir.clone();
        let api_c = base_url.clone();
        let apply_out = tokio::task::spawn_blocking(move || {
            clean_command(&bin_c, &home_c, &xdg_c)
                .env("KB_RAG_GITHUB_API_BASE", &api_c)
                .arg("update")
                .output()
                .expect("run standalone update")
        })
        .await
        .expect("join apply update");
        assert!(
            apply_out.status.success(),
            "standalone update failed: {}",
            String::from_utf8_lossy(&apply_out.stderr)
        );
        let apply_stdout = String::from_utf8_lossy(&apply_out.stdout);
        assert!(
            apply_stdout.contains("Updated kb-rag-agent from v") && apply_stdout.contains("to v99.0.0"),
            "unexpected update stdout: {apply_stdout}"
        );
        assert!(
            old_binary_path(&installed_bin).exists(),
            ".old backup must be preserved"
        );
        assert!(
            !staged_binary_path(&installed_bin).exists(),
            ".new staging file must be moved"
        );
        assert!(!temp_gz_path(&installed_bin).exists(), ".gz.part must be cleaned up");

        let ver_out = Command::new(&installed_bin)
            .arg("--version")
            .output()
            .expect("run swapped binary --version");
        assert!(ver_out.status.success());
        assert_eq!(String::from_utf8_lossy(&ver_out.stdout).trim(), "kb-rag-agent 99.0.0");
    }

    assert!(
        seen_auth.lock().unwrap().is_empty(),
        "public GitHub Releases requests must never send Authorization headers"
    );
    server.abort();
}

#[tokio::test]
async fn linked_config_update_check_and_apply_uses_configured_server_and_token() {
    let Some(platform) = AgentPlatform::current() else {
        return;
    };
    let bin = Path::new(env!("CARGO_BIN_EXE_kb-rag-agent"));
    let asset_name = platform.updater_asset_name();
    let new_script = b"#!/bin/sh\necho 'kb-rag-agent 99.1.0'\n";
    let valid_gz = gzip_bytes(new_script);
    let valid_sha = sha256_hex(&valid_gz);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock kb-rag server");
    let addr = listener.local_addr().expect("mock kb-rag addr");
    let server_url = format!("http://{addr}");
    let expected_token = "kbr_live_linked_update_token";

    let auth_headers = Arc::new(Mutex::new(Vec::<String>::new()));
    let auth_srv = Arc::clone(&auth_headers);
    let gz_srv = valid_gz.clone();
    let sha_srv = valid_sha.clone();
    let platform_str = platform.as_str().to_owned();

    let server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 4096];
            let Ok(n) = stream.read(&mut buf).await else {
                continue;
            };
            let req = String::from_utf8_lossy(&buf[..n]);
            for line in req.lines() {
                if line.to_ascii_lowercase().starts_with("authorization:") {
                    auth_srv.lock().unwrap().push(line.trim().to_owned());
                }
            }
            let path = req
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("");
            if path == format!("/api/agent/v1/updates/latest?platform={platform_str}") {
                let body = serde_json::json!({
                    "available": true,
                    "latest_version": "99.1.0",
                    "tag": "v99.1.0",
                    "published_at": "2026-04-02T00:00:00Z",
                    "asset_name": asset_name,
                    "sha256": sha_srv,
                    "size_bytes": gz_srv.len(),
                    "download_path": format!("/api/agent/v1/updates/download?platform={platform_str}&version=99.1.0")
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            } else if path == format!("/api/agent/v1/updates/download?platform={platform_str}&version=99.1.0") {
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    gz_srv.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&gz_srv).await;
            } else {
                let _ = stream
                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            }
        }
    });

    let tmp = TempDirGuard::new("linked_server");
    let home_dir = tmp.path().join("home");
    let xdg_dir = tmp.path().join("xdg");
    let vault_dir = tmp.path().join("vault");
    std::fs::create_dir_all(&home_dir).expect("create home");
    std::fs::create_dir_all(&xdg_dir).expect("create xdg");
    std::fs::create_dir_all(&vault_dir).expect("create vault");

    let cfg_path = xdg_dir.join("kb-rag-agent").join("config.json");
    save_config(
        &cfg_path,
        &AgentConfig {
            server: server_url,
            token: expected_token.to_owned(),
            vault_path: vault_dir,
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
    .expect("save linked config.json");

    // 1. Linked `update --check` routes through configured server with Bearer token.
    let bin_c = bin.to_path_buf();
    let home_c = home_dir.clone();
    let xdg_c = xdg_dir.clone();
    let cfg_c = cfg_path.clone();
    let check_out = tokio::task::spawn_blocking(move || {
        clean_command(&bin_c, &home_c, &xdg_c)
            .args(["--config"])
            .arg(&cfg_c)
            .args(["update", "--check"])
            .output()
            .expect("run linked update --check")
    })
    .await
    .expect("join linked check");
    assert!(
        check_out.status.success(),
        "linked update --check failed: {}",
        String::from_utf8_lossy(&check_out.stderr)
    );
    let check_stdout = String::from_utf8_lossy(&check_out.stdout);
    assert!(check_stdout.contains("-> v99.1.0"), "stdout: {check_stdout}");

    // 2. Linked `update` applies update from configured server and swaps binary atomically.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let installed_bin = tmp.path().join("kb-rag-agent-linked");
        std::fs::copy(bin, &installed_bin).expect("copy binary");
        std::fs::set_permissions(&installed_bin, std::fs::Permissions::from_mode(0o755)).expect("chmod");

        let bin_c = installed_bin.clone();
        let home_c = home_dir.clone();
        let xdg_c = xdg_dir.clone();
        let cfg_c = cfg_path.clone();
        let apply_out = tokio::task::spawn_blocking(move || {
            clean_command(&bin_c, &home_c, &xdg_c)
                .args(["--config"])
                .arg(&cfg_c)
                .arg("update")
                .output()
                .expect("run linked update")
        })
        .await
        .expect("join linked apply");
        assert!(
            apply_out.status.success(),
            "linked update failed: {}",
            String::from_utf8_lossy(&apply_out.stderr)
        );
        let ver_out = Command::new(&installed_bin)
            .arg("--version")
            .output()
            .expect("run swapped linked binary");
        assert_eq!(String::from_utf8_lossy(&ver_out.stdout).trim(), "kb-rag-agent 99.1.0");
    }

    let seen = auth_headers.lock().unwrap();
    assert!(!seen.is_empty(), "linked update must authenticate with Bearer token");
    assert!(
        seen.iter()
            .all(|h| h.eq_ignore_ascii_case(&format!("authorization: bearer {expected_token}"))),
        "unexpected Authorization headers: {seen:?}"
    );
    server.abort();
}
