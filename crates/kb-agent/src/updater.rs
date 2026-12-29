use std::collections::{BTreeMap, HashSet};
use std::ffi::OsString;
use std::fs::File;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use flate2::read::GzDecoder;
use futures_util::StreamExt;
use kb_sync::protocol::{AgentPlatform, AgentUpdateCheckResponse};
use kb_sync::semver::{AgentSemVer, is_newer_version};
use kb_sync::tunnel::TunnelUpdateStatusResult;
use reqwest::redirect::Policy;
use reqwest::{Client, StatusCode, Url};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tokio::sync::{Notify, oneshot};
use tracing::{debug, info, warn};

use crate::client::{AGENT_VERSION, AgentClient};
use crate::config::is_loopback_endpoint_url;

/// Default public GitHub REST API base URL for standalone unlinked self-updates.
pub const DEFAULT_GITHUB_API_BASE: &str = "https://api.github.com";
/// Default public GitHub repository hosting `kb-rag-agent` releases and `SHA256SUMS.txt`.
pub const DEFAULT_GITHUB_RELEASE_REPO: &str = "knowledge-base-rag/kb-rag-agent";
/// Maximum GitHub release metadata JSON payload accepted by the updater (2 MiB).
const MAX_GITHUB_RELEASE_JSON_BYTES: u64 = 2 * 1024 * 1024;
/// Maximum non-2xx GitHub error body snippet buffered for diagnostic messages (2 KiB).
const MAX_GITHUB_ERROR_BODY_BYTES: usize = 2048;
/// Timeout for GitHub Releases metadata and `SHA256SUMS.txt` requests.
const GITHUB_API_META_TIMEOUT: Duration = Duration::from_secs(30);
/// Connect timeout for GitHub Release `.gz` downloads.
const GITHUB_DOWNLOAD_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Total timeout for GitHub Release `.gz` downloads.
const GITHUB_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(180);
/// Maximum validated HTTP redirect hops followed when downloading a GitHub Release asset.
const GITHUB_MAX_REDIRECTS: usize = 3;

/// Process exit code signalling the Windows `run-agent-hidden.ps1` supervisor to relaunch immediately.
pub const UPDATE_RESTART_EXIT_CODE: i32 = 42;
/// Process exit code signalling `launchd` (`KeepAlive = true`) or `systemd --user` (`Restart=always`)
/// to restart the service cleanly onto the newly swapped binary.
pub const SERVICE_MANAGER_RESTART_EXIT_CODE: i32 = 0;
/// Maximum compressed `.gz` download size accepted by the updater (100 MiB).
pub const MAX_UPDATE_COMPRESSED_BYTES: u64 = 100 * 1024 * 1024;
/// Maximum `SHA256SUMS.txt` manifest size accepted by the updater (256 KiB).
pub const MAX_SHA256SUMS_BYTES: u64 = 256 * 1024;
/// Maximum decompressed binary size accepted from a `.gz` stream (200 MiB gzip-bomb guard).
pub const MAX_UPDATE_DECOMPRESSED_BYTES: u64 = 200 * 1024 * 1024;
/// Maximum wait for active tunnel RPCs to finish before swapping the binary and restarting.
pub const RPC_DRAIN_TIMEOUT: Duration = Duration::from_secs(15);
/// Timeout for the pre-flight `staged --version` smoke check before swapping.
pub const PREFLIGHT_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum attempts to execute a freshly staged binary when Linux returns transient `ETXTBSY`
/// (`ErrorKind::ExecutableFileBusy`) during a concurrent multi-threaded `fork()+exec()`.
const ETXTBSY_MAX_ATTEMPTS: usize = 5;
/// Base backoff between transient `ETXTBSY` retries (10ms, 15ms, 20ms, 25ms).
const ETXTBSY_BASE_BACKOFF: Duration = Duration::from_millis(10);
/// Linear step added per retry attempt for transient `ETXTBSY` backoff.
const ETXTBSY_BACKOFF_STEP: Duration = Duration::from_millis(5);
/// Delay after healthy startup before deleting `.old` so `<15s` crash rollback keeps the backup intact.
pub const OLD_BINARY_CLEANUP_DELAY: Duration = Duration::from_secs(20);

/// Cooperative tracker for active in-flight tunnel RPCs so updates wait until idle or drain cleanly.
#[derive(Default)]
pub struct InflightRpcTracker {
    active: AtomicUsize,
    zero_notify: Notify,
}

impl InflightRpcTracker {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    #[must_use]
    pub fn enter(self: &Arc<Self>) -> InflightRpcGuard {
        self.active.fetch_add(1, Ordering::SeqCst);
        InflightRpcGuard {
            tracker: Arc::clone(self),
        }
    }

    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active.load(Ordering::SeqCst)
    }

    /// Wait until active RPC count reaches zero or `timeout` elapses. Returns `true` if drained cleanly.
    pub async fn wait_until_idle(&self, timeout: Duration) -> bool {
        if self.active_count() == 0 {
            return true;
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.zero_notify.notified();
            if self.active_count() == 0 {
                return true;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return self.active_count() == 0;
            }
            if tokio::time::timeout(remaining, notified).await.is_err() {
                return self.active_count() == 0;
            }
        }
    }
}

pub struct InflightRpcGuard {
    tracker: Arc<InflightRpcTracker>,
}

impl Drop for InflightRpcGuard {
    fn drop(&mut self) {
        if self.tracker.active.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.tracker.zero_notify.notify_waiters();
        }
    }
}

/// Request sent from `TunnelClient` to the `Run` coordinator when `TriggerUpdate` arrives over the tunnel.
pub struct UpdateTriggerRequest {
    pub target_version: Option<String>,
    pub force: bool,
    pub reply_tx: oneshot::Sender<TunnelUpdateStatusResult>,
}

/// Verified, smoke-tested binary staged alongside the running executable ready for atomic swap.
#[derive(Debug, Clone)]
pub struct StagedUpdate {
    pub target_version: String,
    pub staged_path: PathBuf,
    pub target_exe: PathBuf,
}

/// Returns `true` when running inside a Docker/OCI container where image updates replace self-update.
#[must_use]
pub fn is_running_in_docker() -> bool {
    is_running_in_docker_with(
        std::env::var("KB_RAG_IN_DOCKER").ok().as_deref(),
        Path::new("/.dockerenv").exists(),
    )
}

#[must_use]
pub fn is_running_in_docker_with(env_val: Option<&str>, dockerenv_exists: bool) -> bool {
    if dockerenv_exists {
        return true;
    }
    env_val.is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
}

/// External supervisor managing the `kb-rag-agent` process lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupervisorKind {
    /// Windows `run-agent-hidden.ps1` loop (expects exit code `42` for immediate update relaunch).
    WindowsRunner,
    /// macOS `launchd` LaunchAgent (`KeepAlive = true`; clean exit `0` triggers immediate restart).
    Launchd,
    /// Linux `systemd --user` service (`Restart=always`; clean exit `0` triggers immediate restart).
    Systemd,
    /// Direct terminal / unsupervised execution.
    None,
}

/// Detect the active service supervisor from environment variables.
#[must_use]
pub fn detect_supervisor_kind() -> SupervisorKind {
    detect_supervisor_kind_from_env(
        std::env::var("KB_RAG_SUPERVISOR").ok().as_deref(),
        std::env::var("KB_RAG_SERVICE_MANAGER").ok().as_deref(),
        std::env::var("XPC_SERVICE_NAME").ok().as_deref(),
    )
}

/// Pure, unit-testable core for [`detect_supervisor_kind`].
///
/// Intentionally ignores ambient `INVOCATION_ID` because desktop terminals and SSH sessions on
/// systemd-based Linux hosts inherit `INVOCATION_ID` even when `kb-rag-agent run` is launched
/// manually; systemd supervision is signalled explicitly via `KB_RAG_SERVICE_MANAGER=systemd`.
#[must_use]
pub fn detect_supervisor_kind_from_env(
    kb_rag_supervisor: Option<&str>,
    kb_rag_service_manager: Option<&str>,
    xpc_service_name: Option<&str>,
) -> SupervisorKind {
    if kb_rag_supervisor.is_some_and(|v| v.trim() == "1") {
        return SupervisorKind::WindowsRunner;
    }
    if let Some(mgr) = kb_rag_service_manager.map(|v| v.trim().to_ascii_lowercase()) {
        match mgr.as_str() {
            "launchd" => return SupervisorKind::Launchd,
            "systemd" => return SupervisorKind::Systemd,
            "windows" | "windows-runner" | "task-scheduler" => return SupervisorKind::WindowsRunner,
            _ => {}
        }
    }
    if xpc_service_name.is_some_and(|v| v.trim().starts_with("com.kbrag.")) {
        return SupervisorKind::Launchd;
    }
    SupervisorKind::None
}

/// Returns the exit code to emit after a self-update swap when supervised, or `None` when
/// unsupervised (so the caller should `exec` / spawn detached directly).
#[must_use]
pub const fn update_restart_exit_code(kind: SupervisorKind) -> Option<i32> {
    match kind {
        SupervisorKind::WindowsRunner => Some(UPDATE_RESTART_EXIT_CODE),
        SupervisorKind::Launchd | SupervisorKind::Systemd => Some(SERVICE_MANAGER_RESTART_EXIT_CODE),
        SupervisorKind::None => None,
    }
}

/// Returns `true` when launched under any recognized supervisor (`run-agent-hidden.ps1`, `launchd`, or `systemd`).
#[must_use]
pub fn is_supervised() -> bool {
    detect_supervisor_kind() != SupervisorKind::None
}

/// Backup path adjacent to `exe_path` (e.g. `kb-rag-agent.exe.old` or `kb-rag-agent.old`).
#[must_use]
pub fn old_binary_path(exe_path: &Path) -> PathBuf {
    let mut name = exe_path.as_os_str().to_os_string();
    name.push(".old");
    PathBuf::from(name)
}

/// Staging path adjacent to `exe_path`. Preserves `.exe` suffix on Windows so `CreateProcess`
/// executes the pre-flight `--version` smoke test cleanly.
#[must_use]
pub fn staged_binary_path(exe_path: &Path) -> PathBuf {
    let parent = exe_path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = exe_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "kb-rag-agent".to_owned());

    if let Some(stem) = file_name
        .strip_suffix(".exe")
        .or_else(|| file_name.strip_suffix(".EXE"))
    {
        parent.join(format!("{stem}.new.exe"))
    } else {
        parent.join(format!("{file_name}.new"))
    }
}

/// Temporary compressed download path adjacent to `exe_path`.
#[must_use]
pub fn temp_gz_path(exe_path: &Path) -> PathBuf {
    let mut name = exe_path.as_os_str().to_os_string();
    name.push(".update.gz.part");
    PathBuf::from(name)
}

/// Marker file recording the version being swapped in so the supervisor can persist it
/// to [`failed_versions_path`] if the new binary crashes within `<15s` and rolls back.
#[must_use]
pub fn last_update_target_path(exe_path: &Path) -> PathBuf {
    let mut name = exe_path.as_os_str().to_os_string();
    name.push(".last-update-target");
    PathBuf::from(name)
}

/// Newline-delimited list of versions that crashed and rolled back, preventing endless
/// download -> crash -> rollback loops across process restarts.
#[must_use]
pub fn failed_versions_path(exe_path: &Path) -> PathBuf {
    let mut name = exe_path.as_os_str().to_os_string();
    name.push(".failed-versions");
    PathBuf::from(name)
}

/// Record the target version right before swapping binaries so crash rollback knows what failed.
pub fn record_pending_update_target(exe_path: &Path, target_version: &str) {
    let path = last_update_target_path(exe_path);
    if let Err(err) = std::fs::write(&path, format!("{}\n", target_version.trim())) {
        warn!(path = %path.display(), error = %err, "could not write pending update target marker");
    }
}

/// Load any rolled-back versions persisted by the supervisor so auto-update skips them.
#[must_use]
pub fn load_failed_versions(exe_path: &Path) -> HashSet<String> {
    let path = failed_versions_path(exe_path);
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return HashSet::new();
    };
    raw.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

/// Best-effort cleanup of `.old` backup and stale staging artifacts adjacent to `exe_path`.
pub fn cleanup_old_binary(exe_path: &Path) {
    for candidate in [
        old_binary_path(exe_path),
        staged_binary_path(exe_path),
        temp_gz_path(exe_path),
        last_update_target_path(exe_path),
    ] {
        match std::fs::remove_file(&candidate) {
            Ok(()) => debug!(path = %candidate.display(), "cleaned up previous update artifact"),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => warn!(path = %candidate.display(), error = %err, "could not remove old update artifact"),
        }
    }
}

/// Validate and normalize a 64-character hexadecimal SHA-256 digest string.
pub fn normalize_sha256_hex(raw: &str) -> Result<String> {
    let normalized = raw.trim().to_ascii_lowercase();
    if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("invalid SHA-256 digest '{raw}': expected 64 hexadecimal characters");
    }
    Ok(normalized)
}

/// Strictly parse a GNU `SHA256SUMS.txt` manifest into a map of `asset_name -> lowercase sha256`.
///
/// Strips an optional leading UTF-8 BOM (common on Windows PowerShell/Notepad) and fails closed
/// when the manifest is empty, contains malformed lines, has invalid digests, or declares
/// conflicting digests for the same asset name.
pub fn parse_sha256sums(manifest: &str) -> Result<BTreeMap<String, String>> {
    let manifest = manifest.strip_prefix('\u{feff}').unwrap_or(manifest);
    let mut entries: BTreeMap<String, String> = BTreeMap::new();
    for (idx, raw_line) in manifest.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut split = trimmed.splitn(2, [' ', '\t']);
        let Some(digest_raw) = split.next() else {
            bail!("malformed SHA256SUMS.txt at line {line_no}: missing digest");
        };
        let Some(rest) = split.next() else {
            bail!("malformed SHA256SUMS.txt at line {line_no}: missing filename");
        };
        let digest =
            normalize_sha256_hex(digest_raw).with_context(|| format!("malformed SHA256SUMS.txt at line {line_no}"))?;
        let filename_raw = rest.trim_start_matches([' ', '\t']);
        let filename_no_mode = filename_raw.strip_prefix('*').unwrap_or(filename_raw);
        let filename = filename_no_mode.strip_prefix("./").unwrap_or(filename_no_mode).trim();
        if filename.is_empty() || filename.contains('/') || filename.contains('\\') {
            bail!("malformed SHA256SUMS.txt at line {line_no}: invalid asset filename '{filename_raw}'");
        }
        if let Some(existing) = entries.insert(filename.to_owned(), digest.clone())
            && existing != digest
        {
            bail!("conflicting SHA256SUMS.txt entries for '{filename}': '{existing}' vs '{digest}'");
        }
    }
    if entries.is_empty() {
        bail!("SHA256SUMS.txt contains no checksum entries");
    }
    Ok(entries)
}

/// Look up the expected lowercase SHA-256 digest for `asset_name` inside `SHA256SUMS.txt`.
/// Fails closed if `SHA256SUMS.txt` is malformed or lacks an entry for `asset_name`.
pub fn lookup_sha256sums_entry(manifest: &str, asset_name: &str) -> Result<String> {
    let target = asset_name.trim();
    if target.is_empty() {
        bail!("cannot look up SHA256SUMS.txt entry: asset name is empty");
    }
    let entries = parse_sha256sums(manifest)?;
    entries
        .get(target)
        .cloned()
        .with_context(|| format!("SHA256SUMS.txt is missing an entry for '{target}'; refusing unverified update"))
}

/// Read a local `SHA256SUMS.txt` manifest file (or FIFO/process-substitution stream) with strict
/// bounded streaming I/O, failing closed if missing, empty, oversized, or syntactically invalid.
pub fn read_sha256sums_file(path: &Path) -> Result<String> {
    let file = File::open(path).with_context(|| format!("failed to open SHA256SUMS.txt at '{}'", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_SHA256SUMS_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .with_context(|| format!("failed to read SHA256SUMS.txt at '{}'", path.display()))?;
    if buf.is_empty() {
        bail!("SHA256SUMS.txt at '{}' is empty", path.display());
    }
    if buf.len() as u64 > MAX_SHA256SUMS_BYTES {
        bail!(
            "SHA256SUMS.txt at '{}' exceeds maximum size limit ({} bytes)",
            path.display(),
            MAX_SHA256SUMS_BYTES
        );
    }
    let content =
        String::from_utf8(buf).with_context(|| format!("SHA256SUMS.txt at '{}' is not valid UTF-8", path.display()))?;
    // Validate syntax immediately so callers fail closed before any network I/O.
    let _ = parse_sha256sums(&content)?;
    Ok(content)
}

/// Verify in-memory bytes against the matching entry in `SHA256SUMS.txt`.
pub fn verify_bytes_against_sha256sums(manifest: &str, asset_name: &str, bytes: &[u8]) -> Result<String> {
    let expected = lookup_sha256sums_entry(manifest, asset_name)?;
    let actual = hex::encode(Sha256::digest(bytes));
    if actual != expected {
        bail!("SHA256SUMS.txt checksum mismatch for '{asset_name}': expected {expected}, got {actual}");
    }
    Ok(actual)
}

/// Stream a file from disk and verify its SHA-256 digest against the matching entry in `SHA256SUMS.txt`.
pub fn verify_file_against_sha256sums(manifest: &str, asset_name: &str, path: &Path) -> Result<String> {
    let expected = lookup_sha256sums_entry(manifest, asset_name)?;
    let mut file =
        File::open(path).with_context(|| format!("failed to open '{}' for SHA-256 verification", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("failed reading '{}' for SHA-256 verification", path.display()))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        hasher.update(&buf[..n]);
    }
    if total == 0 {
        bail!("refusing verification: file '{}' is empty", path.display());
    }
    let actual = hex::encode(hasher.finalize());
    if actual != expected {
        bail!("SHA256SUMS.txt checksum mismatch for '{asset_name}': expected {expected}, got {actual}");
    }
    Ok(actual)
}

/// Resolve and cross-check the expected SHA-256 digest from server metadata and an optional
/// `SHA256SUMS.txt` manifest. When `expected_asset_name` is supplied (pinned to
/// [`AgentPlatform::updater_asset_name`]), also refuses any mismatched or missing server
/// `asset_name`. Always fails closed on missing, invalid, or disagreeing digests.
pub fn resolve_expected_sha256(
    meta: &AgentUpdateCheckResponse,
    expected_asset_name: Option<&str>,
    sha256sums: Option<&str>,
) -> Result<String> {
    let server_sha_raw = meta
        .sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .context("server update response missing sha256 checksum")?;
    let server_sha =
        normalize_sha256_hex(server_sha_raw).context("refusing update: server returned invalid SHA-256 digest")?;

    let server_asset = meta.asset_name.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if let Some(expected_asset) = expected_asset_name {
        let actual_asset =
            server_asset.context("server update response missing asset_name required to verify platform asset")?;
        if actual_asset != expected_asset {
            bail!(
                "refusing update: server returned asset '{actual_asset}', expected platform asset '{expected_asset}'"
            );
        }
    }

    if let Some(manifest) = sha256sums {
        let lookup_asset = expected_asset_name
            .or(server_asset)
            .context("server update response missing asset_name required to verify SHA256SUMS.txt")?;
        let manifest_sha = lookup_sha256sums_entry(manifest, lookup_asset)?;
        if manifest_sha != server_sha {
            bail!(
                "SHA256SUMS.txt mismatch for '{lookup_asset}': manifest has {manifest_sha}, server advertised {server_sha}"
            );
        }
    }

    Ok(server_sha)
}

/// Validate a GitHub `owner/repo` slug strictly (rejecting path traversal, extra slashes, or control chars).
pub fn validate_github_repo(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let Some((owner, repo)) = trimmed.split_once('/') else {
        bail!("invalid GitHub release repository '{raw}': expected 'owner/repo'");
    };
    if repo.contains('/') {
        bail!("invalid GitHub release repository '{raw}': expected exactly one '/'");
    }
    for (label, seg) in [("owner", owner), ("repo", repo)] {
        if seg.is_empty() || seg.len() > 100 || seg == "." || seg == ".." || seg.contains("..") {
            bail!("invalid GitHub release repository {label} segment '{seg}'");
        }
        if !seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            bail!("invalid GitHub release repository {label} segment '{seg}': unsupported characters");
        }
    }
    Ok(format!("{owner}/{repo}"))
}

fn normalize_url_host(raw: &str) -> String {
    raw.trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw.trim())
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn is_blocked_release_host_or_ip(host: &str) -> bool {
    if host.is_empty()
        || matches!(
            host,
            "metadata" | "instance-data" | "metadata.google.internal" | "metadata.goog" | "metadata.azure.internal"
        )
        || host.ends_with(".metadata.google.internal")
        || host.ends_with(".metadata.goog")
        || host.ends_with(".metadata.azure.internal")
    {
        return true;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return is_blocked_release_ip(ip);
    }
    false
}

fn is_blocked_release_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 0 || v4.is_link_local() || v4.is_multicast() || v4.is_broadcast() || o[0] >= 240
        }
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_blocked_release_ip(IpAddr::V4(mapped_v4));
            }
            let s = v6.segments();
            if s[0..4] == [0, 0, 0, 0] && s[4] == 0xffff && s[5] == 0 {
                let mapped = std::net::Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
                return is_blocked_release_ip(IpAddr::V4(mapped));
            }
            v6.is_unspecified()
                || v6.is_multicast()
                || s == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254]
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] & 0xffc0) == 0xfec0
        }
    }
}

fn is_allowed_github_release_host(host: &str) -> bool {
    matches!(
        host,
        "api.github.com"
            | "github.com"
            | "uploads.github.com"
            | "objects.githubusercontent.com"
            | "release-assets.githubusercontent.com"
            | "github-releases.githubusercontent.com"
            | "codeload.githubusercontent.com"
    ) || host
        .strip_prefix("github-production-release-asset-")
        .and_then(|s| s.strip_suffix(".s3.amazonaws.com"))
        .is_some_and(|bucket| !bucket.is_empty() && bucket.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

/// Validate a GitHub Releases API base URL.
///
/// Enforces `https://` strictly for all remote hosts, rejects embedded credentials, queries,
/// fragments, and cloud metadata / link-local destinations, and only permits `http://` on
/// loopback when `allow_http_loopback` is explicitly enabled.
pub fn validate_github_api_base(raw: &str, allow_http_loopback: bool) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("GitHub API base URL cannot be empty");
    }
    if trimmed.len() > 512 {
        bail!("GitHub API base URL exceeds 512 characters");
    }
    if trimmed
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b.is_ascii_whitespace())
    {
        bail!("GitHub API base URL must not contain control or whitespace characters");
    }
    let parsed = Url::parse(trimmed).context("GitHub API base URL is not a valid URL")?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("GitHub API base URL must not include embedded credentials");
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        bail!("GitHub API base URL must not include query parameters or fragments");
    }
    let host = normalize_url_host(
        parsed
            .host_str()
            .context("GitHub API base URL must include a valid host")?,
    );
    if is_blocked_release_host_or_ip(&host) {
        bail!("GitHub API base URL targets a blocked host or IP address");
    }
    match parsed.scheme() {
        "https" => {}
        "http" if allow_http_loopback && is_loopback_endpoint_url(trimmed) => {}
        "http" => {
            bail!("GitHub release API base URL '{trimmed}' must use https:// to protect release fetches in transit");
        }
        other => {
            bail!("GitHub release API base URL scheme '{other}' is not allowed; expected https://");
        }
    }
    Ok(parsed.as_str().trim_end_matches('/').to_owned())
}

/// Validate a GitHub Release download or redirect target strictly against an HTTPS-only allowlist
/// of GitHub release storage hosts (or the exact same host+port as a custom/loopback `api_base`).
#[must_use]
pub fn resolve_safe_github_redirect_url(api_base: &str, base_url: &str, location: &str) -> Option<Url> {
    let trimmed_location = location.trim();
    if trimmed_location.is_empty() {
        return None;
    }
    let api_parsed = Url::parse(api_base).ok()?;
    let base = Url::parse(base_url).ok()?;
    let target = base.join(trimmed_location).ok()?;

    if !target.username().is_empty() || target.password().is_some() {
        return None;
    }

    let allow_http = api_parsed.scheme() == "http" && is_loopback_endpoint_url(api_base);
    let scheme_ok = match target.scheme() {
        "https" => true,
        "http" => allow_http,
        _ => false,
    };
    if !scheme_ok {
        return None;
    }

    let target_host = normalize_url_host(target.host_str()?);
    if is_blocked_release_host_or_ip(&target_host) {
        return None;
    }

    if target.scheme() == "https" && is_allowed_github_release_host(&target_host) {
        return Some(target);
    }

    // For custom/test API bases (e.g. local mock loopback server or GitHub Enterprise),
    // permit redirects strictly to the exact same host and port.
    let api_host = normalize_url_host(api_parsed.host_str()?);
    if api_host != "api.github.com"
        && target_host == api_host
        && target.port_or_known_default() == api_parsed.port_or_known_default()
    {
        return Some(target);
    }

    None
}

/// Resolved public GitHub Release update check payload plus its validated HTTPS download URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitHubReleaseUpdate {
    pub check: AgentUpdateCheckResponse,
    pub download_url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GithubReleaseDto {
    #[serde(default)]
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    assets: Vec<GithubAssetDto>,
}

#[derive(Debug, Deserialize)]
struct GithubAssetDto {
    #[serde(default)]
    id: u64,
    #[serde(default)]
    name: String,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    browser_download_url: Option<String>,
}

fn has_agent_release_asset(release: &GithubReleaseDto) -> bool {
    release.assets.iter().any(|a| a.name.starts_with("kb-rag-agent-"))
}

fn unavailable_update_check_response() -> AgentUpdateCheckResponse {
    AgentUpdateCheckResponse {
        available: false,
        latest_version: None,
        tag: None,
        published_at: None,
        asset_name: None,
        sha256: None,
        size_bytes: None,
        download_path: None,
    }
}

/// Unauthenticated public GitHub Releases client for standalone `kb-rag-agent update`.
///
/// Enforces HTTPS-only release fetches (unless explicitly constructed with loopback HTTP for tests),
/// allowlisted redirect validation, strict `SHA256SUMS.txt` verification, and zero tunnel token usage.
#[derive(Clone)]
pub struct GitHubReleaseClient {
    http: Client,
    download_http: Client,
    api_base: String,
    repo: String,
}

impl GitHubReleaseClient {
    /// Construct a production HTTPS-only GitHub Releases updater client.
    pub fn new(api_base: &str, repo: &str) -> Result<Self> {
        Self::build(api_base, repo, false)
    }

    /// Construct a GitHub Releases updater client that additionally permits `http://` strictly on
    /// loopback hosts (`127.0.0.1`, `[::1]`, `localhost`) for local mock testing while still
    /// rejecting all non-loopback `http://` URLs.
    pub fn new_allowing_loopback_http(api_base: &str, repo: &str) -> Result<Self> {
        Self::build(api_base, repo, true)
    }

    fn build(api_base: &str, repo: &str, allow_http_loopback: bool) -> Result<Self> {
        crate::ensure_rustls_crypto_provider();
        let api_base = validate_github_api_base(api_base, allow_http_loopback)?;
        let repo = validate_github_repo(repo)?;
        let user_agent = format!("kb-rag-agent/{AGENT_VERSION}");

        let http = Client::builder()
            .redirect(Policy::none())
            .connect_timeout(GITHUB_DOWNLOAD_CONNECT_TIMEOUT)
            .timeout(GITHUB_API_META_TIMEOUT)
            .user_agent(&user_agent)
            .build()
            .context("failed to build GitHub Releases HTTP client")?;

        let download_http = Client::builder()
            .redirect(Policy::none())
            .connect_timeout(GITHUB_DOWNLOAD_CONNECT_TIMEOUT)
            .timeout(GITHUB_DOWNLOAD_TIMEOUT)
            .user_agent(&user_agent)
            .build()
            .context("failed to build GitHub Releases download HTTP client")?;

        Ok(Self {
            http,
            download_http,
            api_base,
            repo,
        })
    }

    #[must_use]
    pub fn repo(&self) -> &str {
        &self.repo
    }

    /// Query public GitHub Releases for the latest published non-draft `kb-rag-agent` release,
    /// fetch and strictly parse its `SHA256SUMS.txt` manifest, and return verified metadata for `platform`.
    pub async fn check_update(&self, platform: AgentPlatform) -> Result<GitHubReleaseUpdate> {
        let (ver, release, release_api_url) = match self.fetch_latest_release().await? {
            Some(found) => found,
            None => {
                return Ok(GitHubReleaseUpdate {
                    check: unavailable_update_check_response(),
                    download_url: None,
                });
            }
        };

        let expected_asset_name = platform.updater_asset_name();
        let Some(asset) = release.assets.iter().find(|a| a.name == expected_asset_name) else {
            return Ok(GitHubReleaseUpdate {
                check: unavailable_update_check_response(),
                download_url: None,
            });
        };

        if let Some(size) = asset.size {
            if size == 0 {
                bail!("refusing update: GitHub release asset '{expected_asset_name}' is empty");
            }
            if size > MAX_UPDATE_COMPRESSED_BYTES {
                bail!(
                    "refusing update: GitHub release asset '{expected_asset_name}' exceeds maximum size limit ({MAX_UPDATE_COMPRESSED_BYTES} bytes)"
                );
            }
        }

        let sums_asset = release
            .assets
            .iter()
            .find(|a| a.name == "SHA256SUMS.txt")
            .with_context(|| {
                format!(
                    "GitHub release '{}' is missing SHA256SUMS.txt; refusing unverified update",
                    release.tag_name
                )
            })?;
        if sums_asset.size.is_some_and(|sz| sz > MAX_SHA256SUMS_BYTES) {
            bail!(
                "refusing update: GitHub release SHA256SUMS.txt exceeds maximum size limit ({MAX_SHA256SUMS_BYTES} bytes)"
            );
        }

        let sums_url = self.resolve_asset_url(&release_api_url, sums_asset)?;
        let sums_text = self
            .fetch_bounded_text(&sums_url, MAX_SHA256SUMS_BYTES, "SHA256SUMS.txt")
            .await?;
        let expected_sha256 = lookup_sha256sums_entry(&sums_text, expected_asset_name)?;
        let download_url = self.resolve_asset_url(&release_api_url, asset)?;

        Ok(GitHubReleaseUpdate {
            check: AgentUpdateCheckResponse {
                available: true,
                latest_version: Some(ver.canonical()),
                tag: Some(release.tag_name),
                published_at: release.published_at,
                asset_name: Some(asset.name.clone()),
                sha256: Some(expected_sha256),
                size_bytes: asset.size,
                download_path: None,
            },
            download_url: Some(download_url),
        })
    }

    /// Open a validated, redirect-checked HTTPS stream for a previously resolved GitHub Release asset URL.
    pub async fn download_update_stream(&self, download_url: &str) -> Result<reqwest::Response> {
        let validated = resolve_safe_github_redirect_url(&self.api_base, &self.api_base, download_url)
            .with_context(|| format!("refusing untrusted GitHub release download URL '{download_url}'"))?;
        self.open_asset_stream(validated.as_str(), &self.download_http).await
    }

    async fn fetch_latest_release(&self) -> Result<Option<(AgentSemVer, GithubReleaseDto, String)>> {
        let latest_url = format!("{}/repos/{}/releases/latest", self.api_base, self.repo);
        let latest_resp = self
            .http
            .get(&latest_url)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .send()
            .await
            .with_context(|| format!("GitHub release check request to {latest_url} failed"))?;

        if latest_resp.status().is_success() {
            let bytes =
                read_bounded_response_bytes(latest_resp, MAX_GITHUB_RELEASE_JSON_BYTES, "GitHub release metadata")
                    .await?;
            let release: GithubReleaseDto =
                serde_json::from_slice(&bytes).context("failed to decode GitHub latest release JSON response")?;
            if !release.draft
                && has_agent_release_asset(&release)
                && let Some(ver) = AgentSemVer::parse(&release.tag_name)
            {
                return Ok(Some((ver, release, latest_url)));
            }
        } else if latest_resp.status() != StatusCode::NOT_FOUND {
            return Err(format_github_api_error("latest release check", latest_resp).await);
        }

        // Fall back to recent published non-draft releases (handles prerelease-only repos or
        // non-agent releases marked latest) and select the highest SemVer tag.
        let list_url = format!("{}/repos/{}/releases?per_page=10", self.api_base, self.repo);
        let list_resp = self
            .http
            .get(&list_url)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .send()
            .await
            .with_context(|| format!("GitHub releases list request to {list_url} failed"))?;

        if list_resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !list_resp.status().is_success() {
            return Err(format_github_api_error("releases list", list_resp).await);
        }

        let bytes =
            read_bounded_response_bytes(list_resp, MAX_GITHUB_RELEASE_JSON_BYTES, "GitHub releases list").await?;
        let releases: Vec<GithubReleaseDto> =
            serde_json::from_slice(&bytes).context("failed to decode GitHub releases list JSON response")?;

        let mut chosen: Option<(AgentSemVer, GithubReleaseDto)> = None;
        for release in releases {
            if release.draft || !has_agent_release_asset(&release) {
                continue;
            }
            let Some(ver) = AgentSemVer::parse(&release.tag_name) else {
                continue;
            };
            if chosen.as_ref().is_none_or(|(best, _)| ver > *best) {
                chosen = Some((ver, release));
            }
        }

        Ok(chosen.map(|(ver, rel)| (ver, rel, list_url)))
    }

    fn resolve_asset_url(&self, release_api_url: &str, asset: &GithubAssetDto) -> Result<String> {
        if let Some(raw_browser_url) = asset
            .browser_download_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let validated = resolve_safe_github_redirect_url(&self.api_base, release_api_url, raw_browser_url)
                .with_context(|| format!("refusing untrusted GitHub release asset URL for '{}'", asset.name))?;
            if validated.host_str().map(normalize_url_host).as_deref() == Some("github.com") {
                let expected_prefix = format!("/{}/releases/download/", self.repo.to_ascii_lowercase());
                if !validated.path().to_ascii_lowercase().starts_with(&expected_prefix) {
                    bail!(
                        "refusing GitHub release asset URL outside expected repository '{}' for '{}'",
                        self.repo,
                        asset.name
                    );
                }
            }
            return Ok(validated.to_string());
        }

        if asset.id == 0 {
            bail!(
                "GitHub release asset '{}' is missing both browser_download_url and asset id",
                asset.name
            );
        }
        Ok(format!(
            "{}/repos/{}/releases/assets/{}",
            self.api_base, self.repo, asset.id
        ))
    }

    async fn fetch_bounded_text(&self, url: &str, max_bytes: u64, label: &str) -> Result<String> {
        let resp = self.open_asset_stream(url, &self.http).await?;
        let bytes = read_bounded_response_bytes(resp, max_bytes, label).await?;
        if bytes.is_empty() {
            bail!("{label} is empty");
        }
        String::from_utf8(bytes).with_context(|| format!("{label} is not valid UTF-8"))
    }

    async fn open_asset_stream(&self, initial_url: &str, client: &Client) -> Result<reqwest::Response> {
        let mut current_url = resolve_safe_github_redirect_url(&self.api_base, &self.api_base, initial_url)
            .with_context(|| format!("refusing untrusted GitHub release URL '{initial_url}'"))?;

        for hop in 0..=GITHUB_MAX_REDIRECTS {
            let mut req = client.get(current_url.clone());
            // GitHub REST API asset endpoints require `Accept: application/octet-stream` to return
            // the binary stream instead of asset JSON metadata. Do not forward API headers to
            // redirected CDN/S3 blob URLs.
            if hop == 0 && current_url.path().contains("/releases/assets/") {
                req = req
                    .header("Accept", "application/octet-stream")
                    .header("X-GitHub-Api-Version", "2022-11-28");
            }
            let resp = req
                .send()
                .await
                .with_context(|| format!("GitHub release asset request to {} failed", current_url))?;

            if resp.status().is_redirection() {
                if hop == GITHUB_MAX_REDIRECTS {
                    bail!("GitHub release asset download exceeded maximum redirect limit ({GITHUB_MAX_REDIRECTS})");
                }
                let raw_location = resp
                    .headers()
                    .get("location")
                    .and_then(|v| v.to_str().ok())
                    .context("GitHub release asset redirect missing Location header")?;
                current_url = resolve_safe_github_redirect_url(&self.api_base, current_url.as_str(), raw_location)
                    .context("refusing disallowed GitHub release asset redirect destination")?;
                continue;
            }

            if !resp.status().is_success() {
                return Err(format_github_api_error("release asset download", resp).await);
            }

            return Ok(resp);
        }

        bail!("GitHub release asset download exceeded maximum redirect limit ({GITHUB_MAX_REDIRECTS})")
    }
}

async fn read_bounded_response_bytes(resp: reqwest::Response, max_bytes: u64, label: &str) -> Result<Vec<u8>> {
    if resp.content_length().is_some_and(|len| len > max_bytes) {
        bail!("{label} exceeds maximum size limit ({max_bytes} bytes)");
    }
    let mut stream = resp.bytes_stream();
    let mut buf = Vec::new();
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res.with_context(|| format!("error reading {label} stream"))?;
        if (buf.len() as u64).saturating_add(chunk.len() as u64) > max_bytes {
            bail!("{label} exceeds maximum size limit ({max_bytes} bytes)");
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

async fn format_github_api_error(action: &str, resp: reqwest::Response) -> anyhow::Error {
    let status = resp.status();
    let rate_limited = status == StatusCode::TOO_MANY_REQUESTS
        || (status == StatusCode::FORBIDDEN
            && (resp
                .headers()
                .get("x-ratelimit-remaining")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.trim() == "0")
                || resp.headers().contains_key("retry-after")));
    if rate_limited {
        return anyhow::anyhow!(
            "GitHub API rate limit exceeded during {action} ({status}); retry later or link to a KB-RAG server"
        );
    }

    let mut stream = resp.bytes_stream();
    let mut buf = Vec::new();
    let mut truncated = false;
    while let Some(Ok(chunk)) = stream.next().await {
        let remaining = MAX_GITHUB_ERROR_BODY_BYTES.saturating_sub(buf.len());
        if chunk.len() > remaining {
            buf.extend_from_slice(&chunk[..remaining]);
            truncated = true;
            break;
        }
        buf.extend_from_slice(&chunk);
    }

    let body = String::from_utf8_lossy(&buf);
    let snippet = body.trim();
    if snippet.is_empty() {
        anyhow::anyhow!("GitHub {action} failed ({status})")
    } else if truncated {
        anyhow::anyhow!("GitHub {action} failed ({status}): {snippet}...")
    } else {
        anyhow::anyhow!("GitHub {action} failed ({status}): {snippet}")
    }
}

/// Download a `.gz` update stream via `reqwest` (never writes Windows Zone.Identifier MOTW),
/// compute its SHA-256 digest incrementally, enforce `MAX_UPDATE_COMPRESSED_BYTES`, and fail closed
/// on any checksum mismatch.
pub async fn download_and_verify_gz(
    client: &AgentClient,
    download_path: &str,
    expected_sha256: &str,
    dest_gz: &Path,
) -> Result<u64> {
    let expected = normalize_sha256_hex(expected_sha256)
        .with_context(|| format!("refusing update: server returned invalid SHA-256 digest '{expected_sha256}'"))?;

    let resp = client.download_update_stream(download_path).await?;
    verify_and_write_gz_response(resp, &expected, dest_gz).await
}

/// Download a `.gz` update stream directly from public GitHub Releases, enforcing
/// `MAX_UPDATE_COMPRESSED_BYTES` and failing closed on any SHA-256 mismatch.
pub async fn download_and_verify_github_gz(
    client: &GitHubReleaseClient,
    download_url: &str,
    expected_sha256: &str,
    dest_gz: &Path,
) -> Result<u64> {
    let expected = normalize_sha256_hex(expected_sha256)
        .with_context(|| format!("refusing update: invalid SHA-256 digest '{expected_sha256}'"))?;

    let resp = client.download_update_stream(download_url).await?;
    verify_and_write_gz_response(resp, &expected, dest_gz).await
}

async fn verify_and_write_gz_response(resp: reqwest::Response, expected_sha256: &str, dest_gz: &Path) -> Result<u64> {
    if resp
        .content_length()
        .is_some_and(|len| len > MAX_UPDATE_COMPRESSED_BYTES)
    {
        bail!(
            "refusing update: download content-length exceeds {} bytes limit",
            MAX_UPDATE_COMPRESSED_BYTES
        );
    }

    let mut file = tokio::fs::File::create(dest_gz)
        .await
        .with_context(|| format!("failed to create update temp file '{}'", dest_gz.display()))?;

    let mut stream = resp.bytes_stream();
    let mut hasher = Sha256::new();
    let mut total_bytes: u64 = 0;

    let download_result: Result<()> = async {
        while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res.context("error reading update download stream")?;
            total_bytes = total_bytes.saturating_add(chunk.len() as u64);
            if total_bytes > MAX_UPDATE_COMPRESSED_BYTES {
                bail!(
                    "update download exceeded maximum size limit ({} bytes)",
                    MAX_UPDATE_COMPRESSED_BYTES
                );
            }
            hasher.update(&chunk);
            file.write_all(&chunk)
                .await
                .with_context(|| format!("failed writing update temp file '{}'", dest_gz.display()))?;
        }
        file.flush().await.context("failed to flush update temp file")?;
        file.sync_all().await.context("failed to sync update temp file")?;
        Ok(())
    }
    .await;

    drop(file);

    if let Err(err) = download_result {
        let _ = std::fs::remove_file(dest_gz);
        return Err(err);
    }

    if total_bytes == 0 {
        let _ = std::fs::remove_file(dest_gz);
        bail!("refusing update: downloaded archive is empty");
    }

    let actual = hex::encode(hasher.finalize());
    if actual != expected_sha256 {
        let _ = std::fs::remove_file(dest_gz);
        bail!("SHA-256 mismatch for update download: expected {expected_sha256}, got {actual}");
    }

    Ok(total_bytes)
}

/// Decompress a verified `.gz` file to `staged_path` with a strict upper bound to prevent gzip bombs,
/// flush/sync to disk, and set executable `0755` permissions on Unix.
pub fn gunzip_to_staging(gz_path: &Path, staged_path: &Path, max_decompressed_bytes: u64) -> Result<u64> {
    let gz_file =
        File::open(gz_path).with_context(|| format!("failed to open downloaded gzip file '{}'", gz_path.display()))?;
    let mut decoder = GzDecoder::new(gz_file).take(max_decompressed_bytes.saturating_add(1));

    let mut out_file = File::create(staged_path)
        .with_context(|| format!("failed to create staged binary '{}'", staged_path.display()))?;

    let copy_res = (|| -> Result<u64> {
        let mut buf = [0u8; 64 * 1024];
        let mut total: u64 = 0;
        loop {
            let n = decoder.read(&mut buf).context("failed to decompress gzip update")?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            if total > max_decompressed_bytes {
                bail!(
                    "decompressed update binary exceeds maximum limit ({} bytes)",
                    max_decompressed_bytes
                );
            }
            out_file
                .write_all(&buf[..n])
                .with_context(|| format!("failed writing staged binary '{}'", staged_path.display()))?;
        }
        if total == 0 {
            bail!("decompressed update binary is empty");
        }
        out_file.flush().context("failed flushing staged binary")?;
        out_file.sync_all().context("failed syncing staged binary")?;
        Ok(total)
    })();

    drop(out_file);

    let total = match copy_res {
        Ok(n) => n,
        Err(err) => {
            let _ = std::fs::remove_file(staged_path);
            return Err(err);
        }
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = std::fs::set_permissions(staged_path, std::fs::Permissions::from_mode(0o755)) {
            let _ = std::fs::remove_file(staged_path);
            return Err(err).with_context(|| format!("failed to chmod 0755 '{}'", staged_path.display()));
        }
    }

    Ok(total)
}

#[cfg(target_os = "linux")]
fn is_executable_file_busy(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::ExecutableFileBusy || err.raw_os_error() == Some(26)
}

#[cfg(not(target_os = "linux"))]
fn is_executable_file_busy(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::ExecutableFileBusy
}

fn etxtbsy_backoff(retry_index: usize) -> Duration {
    ETXTBSY_BASE_BACKOFF + ETXTBSY_BACKOFF_STEP.saturating_mul(retry_index as u32)
}

/// Retry spawning a freshly written executable when the OS reports transient `ETXTBSY`
/// (`io::ErrorKind::ExecutableFileBusy`, Linux `os error 26`) caused by another thread's
/// concurrent `fork()+exec()` briefly holding a duplicate of the writable fd.
///
/// Any non-`ETXTBSY` error is returned immediately on the first attempt without retrying.
async fn retry_on_etxtbsy<T, F>(mut op: F) -> std::io::Result<T>
where
    F: FnMut() -> std::io::Result<T>,
{
    let mut attempt = 0;
    loop {
        match op() {
            Ok(value) => return Ok(value),
            Err(err) if is_executable_file_busy(&err) && attempt + 1 < ETXTBSY_MAX_ATTEMPTS => {
                let delay = etxtbsy_backoff(attempt);
                debug!(
                    attempt = attempt + 1,
                    max_attempts = ETXTBSY_MAX_ATTEMPTS,
                    delay_ms = delay.as_millis() as u64,
                    "transient ETXTBSY executing staged binary; retrying"
                );
                tokio::time::sleep(delay).await;
                attempt += 1;
            }
            Err(err) => return Err(err),
        }
    }
}

/// Execute `staged_path --version` with a bounded timeout and verify exit code 0 plus exact
/// SemVer match against `expected_version`.
pub async fn preflight_verify_version(staged_path: &Path, expected_version: &str) -> Result<String> {
    let expected = AgentSemVer::parse(expected_version)
        .with_context(|| format!("invalid expected version '{expected_version}'"))?;

    let output = tokio::time::timeout(PREFLIGHT_TIMEOUT, async {
        let child = retry_on_etxtbsy(|| {
            let mut cmd = tokio::process::Command::new(staged_path);
            cmd.arg("--version")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true);
            cmd.spawn()
        })
        .await?;
        child.wait_with_output().await
    })
    .await
    .with_context(|| {
        format!(
            "pre-flight smoke check timed out after {}s for '{}'",
            PREFLIGHT_TIMEOUT.as_secs(),
            staged_path.display()
        )
    })?
    .with_context(|| format!("failed to execute staged binary '{}'", staged_path.display()))?;

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();

    if !output.status.success() {
        bail!(
            "pre-flight `--version` failed with status {} (stderr: '{}')",
            output.status,
            stderr
        );
    }

    let reported = extract_semver_from_version_output(&stdout).with_context(|| {
        format!("pre-flight `--version` output did not contain a valid semantic version: '{stdout}'")
    })?;

    if reported != expected {
        bail!(
            "pre-flight `--version` mismatch: expected {}, staged binary reported {} (raw: '{}')",
            expected.canonical(),
            reported.canonical(),
            stdout
        );
    }

    Ok(reported.canonical())
}

#[must_use]
pub fn extract_semver_from_version_output(stdout: &str) -> Option<AgentSemVer> {
    stdout
        .split_whitespace()
        .find_map(|tok| AgentSemVer::parse(tok.trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')' | '"'))))
}

/// Atomically replace `current_exe` with `staged_exe`.
///
/// - Windows: removes stale `.old`, renames running `.exe` -> `.exe.old`, renames staged -> `.exe`
///   (automatically rolling back `.exe.old` -> `.exe` if the second rename fails).
/// - Unix: ensures `0755` permissions and atomically `rename(staged_exe, current_exe)`.
pub fn atomic_swap_binary(current_exe: &Path, staged_exe: &Path) -> Result<()> {
    atomic_swap_with_backup(current_exe, staged_exe, cfg!(windows))
}

/// Testable core implementing both Windows rename-while-running (`.exe -> .old`, `staged -> .exe`
/// with automatic rollback on failure) and POSIX atomic `rename`.
pub fn atomic_swap_with_backup(current_exe: &Path, staged_exe: &Path, use_backup_swap: bool) -> Result<()> {
    if !staged_exe.exists() {
        bail!("staged binary '{}' does not exist", staged_exe.display());
    }

    let old_path = old_binary_path(current_exe);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(staged_exe, std::fs::Permissions::from_mode(0o755))
            .with_context(|| format!("failed to chmod 0755 '{}'", staged_exe.display()))?;
    }

    if use_backup_swap {
        if old_path.exists() {
            std::fs::remove_file(&old_path)
                .with_context(|| format!("failed to remove previous backup '{}'", old_path.display()))?;
        }
        std::fs::rename(current_exe, &old_path).with_context(|| {
            format!(
                "failed to rename running binary '{}' -> '{}'",
                current_exe.display(),
                old_path.display()
            )
        })?;
        if let Err(err) = std::fs::rename(staged_exe, current_exe) {
            if let Err(rb_err) = std::fs::rename(&old_path, current_exe) {
                warn!(
                    error = %rb_err,
                    backup = %old_path.display(),
                    target = %current_exe.display(),
                    "failed to roll back binary after swap error"
                );
            }
            return Err(err).with_context(|| {
                format!(
                    "failed to promote staged binary '{}' -> '{}' (rolled back to previous binary)",
                    staged_exe.display(),
                    current_exe.display()
                )
            });
        }
    } else {
        // POSIX atomic replace: preserve a `.old` backup via hard-link (or copy fallback) before
        // atomically renaming `staged_exe` over `current_exe` so rollback remains available with
        // zero window where `current_exe` is absent.
        let _ = std::fs::remove_file(&old_path);
        let created_backup = if current_exe.exists() {
            std::fs::hard_link(current_exe, &old_path)
                .or_else(|_| std::fs::copy(current_exe, &old_path).map(|_| ()))
                .is_ok()
        } else {
            false
        };
        if let Err(err) = std::fs::rename(staged_exe, current_exe) {
            if created_backup {
                let _ = std::fs::remove_file(&old_path);
            }
            return Err(err).with_context(|| {
                format!(
                    "failed to atomically replace '{}' with '{}'",
                    current_exe.display(),
                    staged_exe.display()
                )
            });
        }
    }

    Ok(())
}

/// Restore `<exe>.old` back over `<exe>` (returns `Ok(true)` if restored, `Ok(false)` if no backup exists).
pub fn rollback_binary_from_old(current_exe: &Path) -> Result<bool> {
    let old_path = old_binary_path(current_exe);
    if !old_path.exists() {
        return Ok(false);
    }
    let failed_path = PathBuf::from(format!("{}.failed", current_exe.display()));
    let _ = std::fs::remove_file(&failed_path);
    if current_exe.exists() {
        let _ = std::fs::rename(current_exe, &failed_path);
    }
    std::fs::rename(&old_path, current_exe).with_context(|| {
        format!(
            "failed to roll back '{}' -> '{}'",
            old_path.display(),
            current_exe.display()
        )
    })?;
    let _ = std::fs::remove_file(&failed_path);
    Ok(true)
}

/// Full pre-swap pipeline: validate metadata -> fail-closed SHA-256 (and optional `SHA256SUMS.txt`)
/// verification -> download `.gz` -> gunzip to staging -> pre-flight `staged --version` smoke test.
///
/// Leaves the running executable untouched until the caller drains active RPCs and invokes
/// [`atomic_swap_binary`]. Cleans up all temporary files on any failure.
pub async fn prepare_staged_update(
    client: &AgentClient,
    meta: &AgentUpdateCheckResponse,
    current_version: &str,
    target_exe: &Path,
    force: bool,
) -> Result<StagedUpdate> {
    prepare_staged_update_with_sha256sums(client, meta, current_version, target_exe, force, None, None).await
}

/// Variant of [`prepare_staged_update`] that additionally pins the expected platform asset name
/// and cross-verifies against an explicit `SHA256SUMS.txt` manifest before downloading, staging,
/// or swapping any binary.
pub async fn prepare_staged_update_with_sha256sums(
    client: &AgentClient,
    meta: &AgentUpdateCheckResponse,
    current_version: &str,
    target_exe: &Path,
    force: bool,
    expected_asset_name: Option<&str>,
    sha256sums: Option<&str>,
) -> Result<StagedUpdate> {
    if !meta.available {
        bail!("no verified update asset is available on the server");
    }
    let latest_version = meta
        .latest_version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .context("server update response missing latest_version")?;
    let sha256 = resolve_expected_sha256(meta, expected_asset_name, sha256sums)?;
    let download_path = meta
        .download_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .context("server update response missing download_path")?;

    if !force && !is_newer_version(current_version, latest_version) {
        bail!(
            "already up to date (current {}, latest {})",
            current_version,
            latest_version
        );
    }

    let gz_path = temp_gz_path(target_exe);
    let staged_path = staged_binary_path(target_exe);
    let _ = std::fs::remove_file(&gz_path);
    let _ = std::fs::remove_file(&staged_path);

    info!(
        current_version,
        target_version = latest_version,
        asset = meta.asset_name.as_deref().unwrap_or("unknown"),
        "downloading verified kb-rag-agent update"
    );

    // `sha256` is already cross-verified against `sha256sums` (when supplied) above, and
    // `download_and_verify_gz` computes SHA-256 incrementally while streaming and fails closed.
    download_and_verify_gz(client, download_path, &sha256, &gz_path).await?;
    stage_downloaded_gz(&gz_path, &staged_path, target_exe, latest_version).await
}

/// Full pre-swap pipeline for standalone public GitHub Releases updates:
/// validate metadata -> fail-closed SHA-256 (and optional local `SHA256SUMS.txt`) verification ->
/// HTTPS-validated download -> gunzip with gzip-bomb cap -> pre-flight `staged --version` smoke check.
pub async fn prepare_staged_update_from_github(
    client: &GitHubReleaseClient,
    update: &GitHubReleaseUpdate,
    current_version: &str,
    target_exe: &Path,
    force: bool,
    expected_asset_name: Option<&str>,
    sha256sums: Option<&str>,
) -> Result<StagedUpdate> {
    let meta = &update.check;
    if !meta.available {
        bail!("no verified update asset is available on GitHub Releases");
    }
    let latest_version = meta
        .latest_version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .context("GitHub release metadata missing latest_version")?;
    let sha256 = resolve_expected_sha256(meta, expected_asset_name, sha256sums)?;
    let download_url = update
        .download_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .context("GitHub release metadata missing download_url")?;

    if !force && !is_newer_version(current_version, latest_version) {
        bail!(
            "already up to date (current {}, latest {})",
            current_version,
            latest_version
        );
    }

    let gz_path = temp_gz_path(target_exe);
    let staged_path = staged_binary_path(target_exe);
    let _ = std::fs::remove_file(&gz_path);
    let _ = std::fs::remove_file(&staged_path);

    info!(
        current_version,
        target_version = latest_version,
        repo = client.repo(),
        asset = meta.asset_name.as_deref().unwrap_or("unknown"),
        "downloading verified kb-rag-agent update from GitHub Releases"
    );

    download_and_verify_github_gz(client, download_url, &sha256, &gz_path).await?;
    stage_downloaded_gz(&gz_path, &staged_path, target_exe, latest_version).await
}

async fn stage_downloaded_gz(
    gz_path: &Path,
    staged_path: &Path,
    target_exe: &Path,
    latest_version: &str,
) -> Result<StagedUpdate> {
    let gz_for_unpack = gz_path.to_path_buf();
    let staged_for_unpack = staged_path.to_path_buf();
    let unpack_res = tokio::task::spawn_blocking(move || {
        gunzip_to_staging(&gz_for_unpack, &staged_for_unpack, MAX_UPDATE_DECOMPRESSED_BYTES)
    })
    .await
    .context("gunzip task panicked")?;
    let _ = std::fs::remove_file(gz_path);

    let unpacked_bytes = match unpack_res {
        Ok(bytes) => bytes,
        Err(err) => {
            let _ = std::fs::remove_file(staged_path);
            return Err(err);
        }
    };

    debug!(
        staged = %staged_path.display(),
        unpacked_bytes,
        "running pre-flight --version smoke check on staged binary"
    );

    if let Err(err) = preflight_verify_version(staged_path, latest_version).await {
        let _ = std::fs::remove_file(staged_path);
        return Err(err);
    }

    Ok(StagedUpdate {
        target_version: latest_version.to_owned(),
        staged_path: staged_path.to_path_buf(),
        target_exe: target_exe.to_path_buf(),
    })
}

/// Fetch update metadata for `platform`, check version, and run [`prepare_staged_update`].
pub async fn check_and_stage_update(
    client: &AgentClient,
    platform: AgentPlatform,
    current_version: &str,
    target_exe: &Path,
    force: bool,
) -> Result<Option<StagedUpdate>> {
    let meta = client.check_update(platform).await?;
    if !meta.available {
        return Ok(None);
    }
    let Some(ref latest) = meta.latest_version else {
        return Ok(None);
    };
    if !force && !is_newer_version(current_version, latest) {
        return Ok(None);
    }
    let staged = prepare_staged_update_with_sha256sums(
        client,
        &meta,
        current_version,
        target_exe,
        force,
        Some(platform.updater_asset_name()),
        None,
    )
    .await?;
    Ok(Some(staged))
}

/// Restart the agent after a successful binary swap.
///
/// - Under Windows `run-agent-hidden.ps1` (`KB_RAG_SUPERVISOR=1`), exits with code `42` so the
///   supervisor immediately relaunches the new binary and monitors `<15s` startup health for auto-rollback.
/// - Under macOS `launchd` (`KeepAlive = true`) or Linux `systemd --user` (`Restart=always`), exits
///   cleanly with code `0` so the OS service manager relaunches the swapped binary automatically.
/// - Unsupervised on Unix: replaces the current process in place via `exec`.
/// - Unsupervised on Windows: spawns a detached child process and exits `0`.
pub fn restart_after_update(target_exe: &Path, args: &[OsString]) -> Result<()> {
    let supervisor = detect_supervisor_kind();
    if let Some(exit_code) = update_restart_exit_code(supervisor) {
        info!(
            supervisor = ?supervisor,
            exit_code,
            "exiting cleanly for supervisor relaunch after self-update"
        );
        std::process::exit(exit_code);
    }

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        info!(exe = %target_exe.display(), "exec-restarting updated kb-rag-agent binary");
        let mut attempt = 0;
        let err = loop {
            let err = std::process::Command::new(target_exe).args(args).exec();
            if is_executable_file_busy(&err) && attempt + 1 < ETXTBSY_MAX_ATTEMPTS {
                let delay = etxtbsy_backoff(attempt);
                debug!(
                    attempt = attempt + 1,
                    max_attempts = ETXTBSY_MAX_ATTEMPTS,
                    delay_ms = delay.as_millis() as u64,
                    "transient ETXTBSY exec-restarting updated binary; retrying"
                );
                std::thread::sleep(delay);
                attempt += 1;
                continue;
            }
            break err;
        };
        Err(anyhow::anyhow!(
            "failed to exec updated binary '{}': {err}",
            target_exe.display()
        ))
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const DETACHED_PROCESS: u32 = 0x0000_0008;

        info!(exe = %target_exe.display(), "spawning detached updated kb-rag-agent binary");
        std::process::Command::new(target_exe)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS)
            .spawn()
            .with_context(|| format!("failed to spawn updated binary '{}'", target_exe.display()))?;
        std::process::exit(0);
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = (target_exe, args);
        std::process::exit(0);
    }
}

#[cfg(test)]
mod tests {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    fn make_temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "kb_updater_test_{label}_{}_{}",
            std::process::id(),
            jiff::Timestamp::now().as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(raw).expect("gzip write");
        enc.finish().expect("gzip finish")
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }

    #[test]
    fn docker_detection_and_staging_paths_handle_windows_and_unix() {
        assert!(!is_running_in_docker_with(None, false));
        assert!(is_running_in_docker_with(None, true));
        assert!(is_running_in_docker_with(Some("1"), false));
        assert!(is_running_in_docker_with(Some("true"), false));
        assert!(!is_running_in_docker_with(Some("0"), false));

        assert_eq!(
            staged_binary_path(Path::new("/opt/kb-rag-agent")),
            PathBuf::from("/opt/kb-rag-agent.new")
        );
        assert_eq!(
            staged_binary_path(Path::new("C:/Users/Alice/AppData/Local/kb-rag-agent/kb-rag-agent.exe")),
            PathBuf::from("C:/Users/Alice/AppData/Local/kb-rag-agent/kb-rag-agent.new.exe")
        );
        assert_eq!(
            old_binary_path(Path::new("/opt/kb-rag-agent")),
            PathBuf::from("/opt/kb-rag-agent.old")
        );
        assert_eq!(
            extract_semver_from_version_output("kb-rag-agent 0.2.0").map(|v| v.canonical()),
            Some("0.2.0".to_owned())
        );
        assert_eq!(
            extract_semver_from_version_output("kb-rag-agent v0.2.0-rc.1").map(|v| v.canonical()),
            Some("0.2.0-rc.1".to_owned())
        );
    }

    #[test]
    fn atomic_swap_with_backup_and_rollback_preserve_working_binary() {
        let dir = make_temp_dir("swap_rollback");
        let current = dir.join("kb-rag-agent.exe");
        let staged = staged_binary_path(&current);
        let old = old_binary_path(&current);

        std::fs::write(&current, b"old-v0.1.0-binary").unwrap();
        std::fs::write(&staged, b"new-v0.2.0-binary").unwrap();

        atomic_swap_with_backup(&current, &staged, true).expect("backup swap succeeds");
        assert_eq!(std::fs::read(&current).unwrap(), b"new-v0.2.0-binary");
        assert_eq!(std::fs::read(&old).unwrap(), b"old-v0.1.0-binary");
        assert!(!staged.exists());

        // Rollback restores v0.1.0 cleanly.
        assert!(rollback_binary_from_old(&current).expect("rollback succeeds"));
        assert_eq!(std::fs::read(&current).unwrap(), b"old-v0.1.0-binary");
        assert!(!old.exists());

        // Unix-style direct atomic rename replaces binary in one step AND preserves `.old` for rollback.
        std::fs::write(&staged, b"new-v0.3.0-binary").unwrap();
        atomic_swap_with_backup(&current, &staged, false).expect("direct swap succeeds");
        assert_eq!(std::fs::read(&current).unwrap(), b"new-v0.3.0-binary");
        assert_eq!(std::fs::read(&old).unwrap(), b"old-v0.1.0-binary");
        assert!(!staged.exists());
        assert!(rollback_binary_from_old(&current).expect("unix rollback succeeds"));
        assert_eq!(std::fs::read(&current).unwrap(), b"old-v0.1.0-binary");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn supervisor_detection_and_restart_exit_codes_cover_launchd_systemd_and_windows() {
        assert_eq!(
            detect_supervisor_kind_from_env(Some("1"), None, None),
            SupervisorKind::WindowsRunner
        );
        assert_eq!(
            update_restart_exit_code(SupervisorKind::WindowsRunner),
            Some(UPDATE_RESTART_EXIT_CODE)
        );

        assert_eq!(
            detect_supervisor_kind_from_env(None, Some("launchd"), None),
            SupervisorKind::Launchd
        );
        assert_eq!(
            detect_supervisor_kind_from_env(None, None, Some("com.kbrag.agent")),
            SupervisorKind::Launchd
        );
        assert_eq!(
            update_restart_exit_code(SupervisorKind::Launchd),
            Some(SERVICE_MANAGER_RESTART_EXIT_CODE)
        );

        assert_eq!(
            detect_supervisor_kind_from_env(None, Some("systemd"), None),
            SupervisorKind::Systemd
        );
        assert_eq!(
            update_restart_exit_code(SupervisorKind::Systemd),
            Some(SERVICE_MANAGER_RESTART_EXIT_CODE)
        );

        assert_eq!(
            detect_supervisor_kind_from_env(None, None, Some("com.apple.Terminal")),
            SupervisorKind::None
        );
        assert_eq!(detect_supervisor_kind_from_env(None, None, None), SupervisorKind::None);
        assert_eq!(update_restart_exit_code(SupervisorKind::None), None);
    }

    #[test]
    fn gunzip_enforces_size_limit_and_cleans_up_on_gzip_bomb() {
        let dir = make_temp_dir("gzip_bomb");
        let gz_path = dir.join("payload.gz");
        let staged_path = dir.join("kb-rag-agent.new");

        let big = vec![b'A'; 4096];
        std::fs::write(&gz_path, gzip_bytes(&big)).unwrap();

        let err = gunzip_to_staging(&gz_path, &staged_path, 1024).expect_err("must reject oversize payload");
        assert!(err.to_string().contains("exceeds maximum limit"));
        assert!(!staged_path.exists(), "partial staged file must be removed on failure");

        let unpacked = gunzip_to_staging(&gz_path, &staged_path, 8192).expect("within limit succeeds");
        assert_eq!(unpacked, 4096);
        assert_eq!(std::fs::read(&staged_path).unwrap(), big);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn download_and_verify_gz_fails_closed_on_sha256_mismatch_and_succeeds_on_match() {
        let payload = gzip_bytes(b"mock-binary-content-v0.2.0");
        let valid_sha = sha256_hex(&payload);
        let payload_srv = payload.clone();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload_srv.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&payload_srv).await;
            }
        });

        let client = AgentClient::new(format!("http://{addr}"), "kbr_live_testtoken").unwrap();
        let dir = make_temp_dir("sha256_check");
        let dest = dir.join("agent.gz.part");

        // 1. Wrong SHA-256 must fail closed and delete partial file
        let bad_sha = "f".repeat(64);
        let err = download_and_verify_gz(
            &client,
            "/api/agent/v1/updates/download?platform=linux-x86_64&version=0.2.0",
            &bad_sha,
            &dest,
        )
        .await
        .expect_err("checksum mismatch must fail");
        assert!(err.to_string().contains("SHA-256 mismatch"));
        assert!(!dest.exists(), "temp gz file must be deleted on mismatch");

        // 2. Correct SHA-256 succeeds
        let n = download_and_verify_gz(
            &client,
            "/api/agent/v1/updates/download?platform=linux-x86_64&version=0.2.0",
            &valid_sha,
            &dest,
        )
        .await
        .expect("matching checksum succeeds");
        assert_eq!(n, payload.len() as u64);
        assert_eq!(std::fs::read(&dest).unwrap(), payload);

        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn prepare_staged_update_preflight_verifies_version_and_aborts_on_wrong_version() {
        use std::os::unix::fs::PermissionsExt;

        let good_script = b"#!/bin/sh\necho 'kb-rag-agent 0.2.0'\n";
        let bad_script = b"#!/bin/sh\necho 'kb-rag-agent 0.1.9'\n";
        let good_gz = gzip_bytes(good_script);
        let bad_gz = gzip_bytes(bad_script);
        let good_sha = sha256_hex(&good_gz);
        let bad_sha = sha256_hex(&bad_gz);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let good_gz_srv = good_gz.clone();
        let bad_gz_srv = bad_gz.clone();

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 2048];
                let Ok(n) = stream.read(&mut buf).await else {
                    break;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                let body = if path.contains("good") {
                    &good_gz_srv
                } else {
                    &bad_gz_srv
                };
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(body).await;
            }
        });

        let client = AgentClient::new(format!("http://{addr}"), "kbr_live_testtoken").unwrap();
        let dir = make_temp_dir("preflight_mock");
        let current_exe = dir.join("kb-rag-agent");
        std::fs::write(&current_exe, b"#!/bin/sh\necho 'kb-rag-agent 0.1.0'\n").unwrap();
        std::fs::set_permissions(&current_exe, std::fs::Permissions::from_mode(0o755)).unwrap();

        // 1. Bad version in --version output MUST abort and clean up staged file
        let bad_meta = AgentUpdateCheckResponse {
            available: true,
            latest_version: Some("0.2.0".to_owned()),
            tag: Some("agent-v0.2.0".to_owned()),
            published_at: None,
            asset_name: Some("kb-rag-agent-linux-x86_64.gz".to_owned()),
            sha256: Some(bad_sha),
            size_bytes: Some(bad_gz.len() as u64),
            download_path: Some(
                "/api/agent/v1/updates/download?platform=linux-x86_64&version=0.2.0&case=bad".to_owned(),
            ),
        };
        let err = prepare_staged_update(&client, &bad_meta, "0.1.0", &current_exe, false)
            .await
            .expect_err("wrong --version must abort");
        assert!(err.to_string().contains("pre-flight `--version` mismatch"));
        assert!(!staged_binary_path(&current_exe).exists());

        // 2. Valid version passes pre-flight and swaps atomically
        let good_meta = AgentUpdateCheckResponse {
            available: true,
            latest_version: Some("0.2.0".to_owned()),
            tag: Some("agent-v0.2.0".to_owned()),
            published_at: None,
            asset_name: Some("kb-rag-agent-linux-x86_64.gz".to_owned()),
            sha256: Some(good_sha),
            size_bytes: Some(good_gz.len() as u64),
            download_path: Some(
                "/api/agent/v1/updates/download?platform=linux-x86_64&version=0.2.0&case=good".to_owned(),
            ),
        };
        let staged = prepare_staged_update(&client, &good_meta, "0.1.0", &current_exe, false)
            .await
            .expect("valid update stages cleanly");
        assert_eq!(staged.target_version, "0.2.0");
        assert!(staged.staged_path.exists());

        atomic_swap_binary(&current_exe, &staged.staged_path).expect("swap succeeds");
        assert_eq!(std::fs::read(&current_exe).unwrap(), good_script);
        assert!(!staged.staged_path.exists());

        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_version_marker_persists_across_rollback_and_cleans_target_marker() {
        let dir = make_temp_dir("failed_marker");
        let exe = dir.join("kb-rag-agent.exe");
        std::fs::write(&exe, b"bin").unwrap();

        record_pending_update_target(&exe, "0.2.0");
        assert_eq!(
            std::fs::read_to_string(last_update_target_path(&exe)).unwrap().trim(),
            "0.2.0"
        );

        // Simulate supervisor persisting rolled-back version on crash
        std::fs::write(failed_versions_path(&exe), "0.2.0\n0.2.1\n").unwrap();
        let loaded = load_failed_versions(&exe);
        assert!(loaded.contains("0.2.0"));
        assert!(loaded.contains("0.2.1"));

        // Healthy startup cleanup removes last-update-target while keeping failed-versions history
        cleanup_old_binary(&exe);
        assert!(!last_update_target_path(&exe).exists());
        assert!(failed_versions_path(&exe).exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn inflight_rpc_tracker_drains_cleanly() {
        let tracker = InflightRpcTracker::new();
        assert_eq!(tracker.active_count(), 0);
        assert!(tracker.wait_until_idle(Duration::from_millis(50)).await);

        let guard = tracker.enter();
        assert_eq!(tracker.active_count(), 1);
        assert!(!tracker.wait_until_idle(Duration::from_millis(20)).await);

        let tracker_clone = Arc::clone(&tracker);
        let drop_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            drop(guard);
        });
        assert!(tracker_clone.wait_until_idle(Duration::from_secs(1)).await);
        let _ = drop_task.await;
    }

    #[test]
    fn sha256sums_validation_accepts_valid_and_fails_closed_on_tampered_or_missing_entry() {
        let payload = gzip_bytes(b"verified-kb-rag-agent-binary-v0.13.0");
        let valid_sha = sha256_hex(&payload);
        let other_sha = sha256_hex(b"other-platform-archive");

        let manifest = format!(
            "\u{feff}# Release checksums\n{}  kb-rag-agent-linux-x86_64.gz\n{} *./kb-rag-agent-macos-aarch64.gz\n",
            valid_sha.to_uppercase(),
            other_sha,
        );
        // Also verify UTF-8 BOM right at the start of a digest line (Windows PowerShell/Notepad).
        let bom_digest_manifest = format!("\u{feff}{valid_sha}  kb-rag-agent-linux-x86_64.gz\n");
        assert_eq!(
            lookup_sha256sums_entry(&bom_digest_manifest, "kb-rag-agent-linux-x86_64.gz")
                .expect("leading UTF-8 BOM on digest line parses cleanly"),
            valid_sha
        );

        // 1. Valid checksum (case-insensitive hex + GNU `*` / `./` prefixes) passes.
        assert_eq!(
            verify_bytes_against_sha256sums(&manifest, "kb-rag-agent-linux-x86_64.gz", &payload)
                .expect("valid checksum passes"),
            valid_sha
        );
        assert_eq!(
            lookup_sha256sums_entry(&manifest, "kb-rag-agent-macos-aarch64.gz").expect("binary-mode ./ entry parses"),
            other_sha
        );

        // 2. Tampered payload fails closed with mismatch error.
        let mut tampered = payload.clone();
        tampered[0] ^= 0xff;
        let err = verify_bytes_against_sha256sums(&manifest, "kb-rag-agent-linux-x86_64.gz", &tampered)
            .expect_err("tampered payload must fail closed");
        assert!(err.to_string().contains("checksum mismatch"));

        // 3. Missing checksum entry fails closed.
        let missing_err = verify_bytes_against_sha256sums(&manifest, "kb-rag-agent-windows-x86_64.exe.gz", &payload)
            .expect_err("missing asset entry must fail closed");
        assert!(missing_err.to_string().contains("missing an entry"));

        // 4. Empty/malformed manifests and conflicting duplicate entries fail closed.
        assert!(parse_sha256sums("").is_err());
        assert!(parse_sha256sums("not-a-valid-line").is_err());
        assert!(parse_sha256sums("abcd  kb-rag-agent-linux-x86_64.gz").is_err());
        let duplicate_conflict =
            format!("{valid_sha}  kb-rag-agent-linux-x86_64.gz\n{other_sha}  kb-rag-agent-linux-x86_64.gz\n");
        assert!(parse_sha256sums(&duplicate_conflict).is_err());

        // 5. File-backed verification + read_sha256sums_file fail closed when file is missing.
        let dir = make_temp_dir("sha256sums_file");
        let payload_path = dir.join("kb-rag-agent-linux-x86_64.gz");
        let sums_path = dir.join("SHA256SUMS.txt");
        std::fs::write(&payload_path, &payload).unwrap();
        std::fs::write(&sums_path, &manifest).unwrap();

        let loaded = read_sha256sums_file(&sums_path).expect("read valid SHA256SUMS.txt");
        assert_eq!(
            verify_file_against_sha256sums(&loaded, "kb-rag-agent-linux-x86_64.gz", &payload_path)
                .expect("file verification succeeds"),
            valid_sha
        );
        assert!(read_sha256sums_file(&dir.join("missing-SHA256SUMS.txt")).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn prepare_staged_update_with_sha256sums_fails_closed_on_missing_or_tampered_manifest() {
        use std::os::unix::fs::PermissionsExt;

        let script = b"#!/bin/sh\necho 'kb-rag-agent 0.13.0'\n";
        let gz = gzip_bytes(script);
        let valid_sha = sha256_hex(&gz);
        let gz_srv = gz.clone();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    gz_srv.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&gz_srv).await;
            }
        });

        let client = AgentClient::new(format!("http://{addr}"), "kbr_live_testtoken").unwrap();
        let dir = make_temp_dir("staged_sha256sums");
        let current_exe = dir.join("kb-rag-agent");
        std::fs::write(&current_exe, b"#!/bin/sh\necho 'kb-rag-agent 0.12.1'\n").unwrap();
        std::fs::set_permissions(&current_exe, std::fs::Permissions::from_mode(0o755)).unwrap();

        let meta = AgentUpdateCheckResponse {
            available: true,
            latest_version: Some("0.13.0".to_owned()),
            tag: Some("v0.13.0".to_owned()),
            published_at: None,
            asset_name: Some("kb-rag-agent-linux-x86_64.gz".to_owned()),
            sha256: Some(valid_sha.clone()),
            size_bytes: Some(gz.len() as u64),
            download_path: Some("/api/agent/v1/updates/download?platform=linux-x86_64&version=0.13.0".to_owned()),
        };

        // 1. Missing entry in SHA256SUMS.txt aborts before staging.
        let missing_manifest = format!("{}  kb-rag-agent-macos-aarch64.gz\n", "a".repeat(64));
        let err = prepare_staged_update_with_sha256sums(
            &client,
            &meta,
            "0.12.1",
            &current_exe,
            false,
            Some("kb-rag-agent-linux-x86_64.gz"),
            Some(&missing_manifest),
        )
        .await
        .expect_err("missing entry in SHA256SUMS.txt must fail closed");
        assert!(err.to_string().contains("missing an entry"));
        assert!(!staged_binary_path(&current_exe).exists());

        // 2. Cross-platform asset substitution aborts even when SHA256SUMS.txt contains the substituted asset.
        let cross_platform_err = resolve_expected_sha256(
            &meta,
            Some("kb-rag-agent-macos-aarch64.gz"),
            Some(&format!("{valid_sha}  kb-rag-agent-linux-x86_64.gz\n")),
        )
        .expect_err("mismatched platform asset_name must fail closed");
        assert!(cross_platform_err.to_string().contains("expected platform asset"));

        // 3. Tampered checksum in SHA256SUMS.txt aborts before staging.
        let tampered_manifest = format!("{}  kb-rag-agent-linux-x86_64.gz\n", "b".repeat(64));
        let err = prepare_staged_update_with_sha256sums(
            &client,
            &meta,
            "0.12.1",
            &current_exe,
            false,
            Some("kb-rag-agent-linux-x86_64.gz"),
            Some(&tampered_manifest),
        )
        .await
        .expect_err("tampered SHA256SUMS.txt digest must fail closed");
        assert!(err.to_string().contains("SHA256SUMS.txt mismatch"));
        assert!(!staged_binary_path(&current_exe).exists());

        // 4. Valid SHA256SUMS.txt entry passes full download + verify + pre-flight staging.
        let valid_manifest = format!("{valid_sha}  kb-rag-agent-linux-x86_64.gz\n");
        let staged = prepare_staged_update_with_sha256sums(
            &client,
            &meta,
            "0.12.1",
            &current_exe,
            false,
            Some("kb-rag-agent-linux-x86_64.gz"),
            Some(&valid_manifest),
        )
        .await
        .expect("valid SHA256SUMS.txt stages cleanly");
        assert_eq!(staged.target_version, "0.13.0");
        assert!(staged.staged_path.exists());

        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn retry_on_etxtbsy_retries_transient_busy_and_fails_fast_on_other_errors() {
        // 1. Transient ExecutableFileBusy succeeds once the busy window clears.
        let mut transient_attempts = 0usize;
        let ok = retry_on_etxtbsy(|| {
            transient_attempts += 1;
            if transient_attempts < 3 {
                Err(std::io::Error::new(
                    std::io::ErrorKind::ExecutableFileBusy,
                    "Text file busy",
                ))
            } else {
                Ok("spawned")
            }
        })
        .await
        .expect("transient ETXTBSY should succeed after retries");
        assert_eq!(ok, "spawned");
        assert_eq!(transient_attempts, 3);

        // 2. Persistent ExecutableFileBusy stops at ETXTBSY_MAX_ATTEMPTS and returns the error.
        let mut persistent_attempts = 0usize;
        let err = retry_on_etxtbsy(|| -> std::io::Result<()> {
            persistent_attempts += 1;
            Err(std::io::Error::new(
                std::io::ErrorKind::ExecutableFileBusy,
                "Text file busy",
            ))
        })
        .await
        .expect_err("persistent ETXTBSY must fail after bounded attempts");
        assert_eq!(err.kind(), std::io::ErrorKind::ExecutableFileBusy);
        assert_eq!(persistent_attempts, ETXTBSY_MAX_ATTEMPTS);

        // 3. Non-ETXTBSY errors surface immediately on the first attempt without retries.
        let mut other_attempts = 0usize;
        let err = retry_on_etxtbsy(|| -> std::io::Result<()> {
            other_attempts += 1;
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "permission denied",
            ))
        })
        .await
        .expect_err("non-ETXTBSY error must fail immediately");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(other_attempts, 1);

        // 4. Backoff schedule stays bounded (10ms, 15ms, 20ms, 25ms).
        assert_eq!(etxtbsy_backoff(0), Duration::from_millis(10));
        assert_eq!(etxtbsy_backoff(1), Duration::from_millis(15));
        assert_eq!(etxtbsy_backoff(2), Duration::from_millis(20));
        assert_eq!(etxtbsy_backoff(3), Duration::from_millis(25));

        #[cfg(target_os = "linux")]
        {
            let mut raw_attempts = 0usize;
            let val = retry_on_etxtbsy(|| {
                raw_attempts += 1;
                if raw_attempts == 1 {
                    Err(std::io::Error::from_raw_os_error(26))
                } else {
                    Ok("recovered")
                }
            })
            .await
            .expect("Linux raw os error 26 should be retried");
            assert_eq!(val, "recovered");
            assert_eq!(raw_attempts, 2);
        }
    }

    #[test]
    fn github_release_url_repo_and_redirect_validators_enforce_https_and_block_traversal_and_ssrf() {
        // 1. Repo validation accepts standard owner/repo and rejects traversal or malformed slugs.
        assert_eq!(
            validate_github_repo("knowledge-base-rag/kb-rag-agent").expect("valid repo"),
            "knowledge-base-rag/kb-rag-agent"
        );
        for bad_repo in [
            "",
            "noslash",
            "a/b/c",
            "../evil",
            "owner/..",
            "owner/repo..x",
            "owner/repo?foo=bar",
            "owner/repo with space",
        ] {
            assert!(
                validate_github_repo(bad_repo).is_err(),
                "expected invalid repo to be rejected: {bad_repo}"
            );
        }

        // 2. API base validation enforces HTTPS-only for all remote hosts and guards loopback HTTP.
        assert_eq!(
            validate_github_api_base("https://api.github.com/", false).expect("https api.github.com"),
            "https://api.github.com"
        );
        for blocked_base in [
            "",
            "http://api.github.com",
            "http://evil.example.com",
            "http://169.254.169.254",
            "https://169.254.169.254",
            "https://metadata.google.internal",
            "https://user:pass@api.github.com",
            "https://api.github.com?foo=1",
            "https://api.github.com#frag",
            "file:///etc/passwd",
        ] {
            assert!(
                validate_github_api_base(blocked_base, false).is_err(),
                "expected blocked API base (strict): {blocked_base}"
            );
            assert!(
                validate_github_api_base(blocked_base, true).is_err(),
                "expected blocked API base (even with loopback HTTP): {blocked_base}"
            );
        }
        assert!(validate_github_api_base("http://127.0.0.1:8080", false).is_err());
        assert_eq!(
            validate_github_api_base("http://127.0.0.1:8080/", true).expect("loopback http allowed for tests"),
            "http://127.0.0.1:8080"
        );

        // 3. Redirect allowlist accepts HTTPS GitHub release hosts and rejects HTTP/SSRF/spoofed S3 buckets.
        let api = "https://api.github.com";
        let asset = "https://api.github.com/repos/knowledge-base-rag/kb-rag-agent/releases/assets/42";
        for allowed in [
            "https://github.com/knowledge-base-rag/kb-rag-agent/releases/download/v0.12.3/kb-rag-agent-macos-aarch64.gz",
            "https://objects.githubusercontent.com/github-production-release-asset/foo?sig=1",
            "https://release-assets.githubusercontent.com/github-production-release-asset/foo",
            "https://github-production-release-asset-2e65be.s3.amazonaws.com/12345",
        ] {
            assert!(
                resolve_safe_github_redirect_url(api, asset, allowed).is_some(),
                "expected allowed redirect: {allowed}"
            );
        }
        for blocked in [
            "",
            "   ",
            "http://objects.githubusercontent.com/insecure",
            "http://127.0.0.1:8080/local",
            "https://169.254.169.254/latest/meta-data/",
            "https://evil.example.com/agent.gz",
            "https://raw.githubusercontent.com/attacker/repo/main/bin",
            "https://user:pass@objects.githubusercontent.com/foo",
            "https://github-production-release-asset-foo.evil.s3.amazonaws.com/123",
            "file:///etc/passwd",
        ] {
            assert!(
                resolve_safe_github_redirect_url(api, asset, blocked).is_none(),
                "expected blocked redirect: {blocked}"
            );
        }

        // Loopback test mock permits exact same host+port only.
        let mock_api = "http://127.0.0.1:18443";
        let mock_asset = "http://127.0.0.1:18443/repos/o/r/releases/assets/1";
        assert!(resolve_safe_github_redirect_url(mock_api, mock_asset, "http://127.0.0.1:18443/blob/a").is_some());
        assert!(resolve_safe_github_redirect_url(mock_api, mock_asset, "/blob/a").is_some());
        assert!(resolve_safe_github_redirect_url(mock_api, mock_asset, "http://127.0.0.1:9999/other").is_none());
        assert!(resolve_safe_github_redirect_url(mock_api, mock_asset, "http://169.254.169.254/latest").is_none());
        assert!(resolve_safe_github_redirect_url(mock_api, mock_asset, "http://evil.example.com/a").is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn github_release_client_verifies_sha256sums_follows_safe_redirect_and_stages_without_auth_header() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::Mutex;

        let script = b"#!/bin/sh\necho 'kb-rag-agent 0.14.0'\n";
        let gz = gzip_bytes(script);
        let valid_sha = sha256_hex(&gz);
        let platform = AgentPlatform::LinuxX86_64;
        let asset_name = platform.updater_asset_name();
        let sums_body = format!("{valid_sha}  {asset_name}\n");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");

        let seen_auth_header = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_auth_srv = Arc::clone(&seen_auth_header);
        let gz_srv = gz.clone();
        let sums_srv = sums_body.clone();
        let base_srv = base_url.clone();

        let server = tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let Ok(n) = stream.read(&mut buf).await else {
                    break;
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
                        "tag_name": "v0.14.0",
                        "draft": false,
                        "published_at": "2026-04-01T00:00:00Z",
                        "assets": [
                            {
                                "id": 101,
                                "name": "SHA256SUMS.txt",
                                "size": sums_srv.len(),
                                "browser_download_url": format!("{base_srv}/download/v0.14.0/SHA256SUMS.txt")
                            },
                            {
                                "id": 102,
                                "name": asset_name,
                                "size": gz_srv.len(),
                                "browser_download_url": format!("{base_srv}/download/v0.14.0/{asset_name}")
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
                } else if path == "/download/v0.14.0/SHA256SUMS.txt" {
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: {base_srv}/blob/SHA256SUMS.txt\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                } else if path == "/blob/SHA256SUMS.txt" {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        sums_srv.len(),
                        sums_srv
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                } else if path == format!("/download/v0.14.0/{asset_name}") {
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: {base_srv}/blob/{asset_name}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                } else if path == format!("/blob/{asset_name}") {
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

        let client = GitHubReleaseClient::new_allowing_loopback_http(&base_url, DEFAULT_GITHUB_RELEASE_REPO)
            .expect("build loopback GitHubReleaseClient");
        let update = client.check_update(platform).await.expect("check_update succeeds");
        assert!(update.check.available);
        assert_eq!(update.check.latest_version.as_deref(), Some("0.14.0"));
        assert_eq!(update.check.asset_name.as_deref(), Some(asset_name));
        assert_eq!(update.check.sha256.as_deref(), Some(valid_sha.as_str()));

        let dir = make_temp_dir("github_release_stage");
        let current_exe = dir.join("kb-rag-agent");
        std::fs::write(&current_exe, b"#!/bin/sh\necho 'kb-rag-agent 0.12.3'\n").unwrap();
        std::fs::set_permissions(&current_exe, std::fs::Permissions::from_mode(0o755)).unwrap();

        // Downgrade/same-version refused when force=false.
        let downgrade_err =
            prepare_staged_update_from_github(&client, &update, "0.14.0", &current_exe, false, Some(asset_name), None)
                .await
                .expect_err("same version without force must fail");
        assert!(downgrade_err.to_string().contains("already up to date"));

        // Mismatched local --sha256sums fails closed before download.
        let bad_local_sums = format!("{}  {asset_name}\n", "c".repeat(64));
        let mismatch_err = prepare_staged_update_from_github(
            &client,
            &update,
            "0.12.3",
            &current_exe,
            false,
            Some(asset_name),
            Some(&bad_local_sums),
        )
        .await
        .expect_err("mismatched local SHA256SUMS.txt must fail closed");
        assert!(mismatch_err.to_string().contains("SHA256SUMS.txt mismatch"));

        // Happy path stages, pre-flight verifies --version, and atomically swaps binary.
        let staged = prepare_staged_update_from_github(
            &client,
            &update,
            "0.12.3",
            &current_exe,
            false,
            Some(asset_name),
            Some(&sums_body),
        )
        .await
        .expect("GitHub release update stages cleanly");
        assert_eq!(staged.target_version, "0.14.0");
        atomic_swap_binary(&staged.target_exe, &staged.staged_path).expect("atomic swap succeeds");
        assert_eq!(std::fs::read(&current_exe).unwrap(), script);
        assert!(old_binary_path(&current_exe).exists());
        assert!(
            seen_auth_header.lock().unwrap().is_empty(),
            "public GitHub Releases requests must never send Authorization headers"
        );

        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn github_release_client_fails_closed_on_missing_sha256sums_untrusted_redirect_and_falls_back_on_404() {
        let gz = gzip_bytes(b"mock-binary-v0.15.0-rc.1");
        let valid_sha = sha256_hex(&gz);
        let platform = AgentPlatform::MacosAarch64;
        let asset_name = platform.updater_asset_name();
        let sums_body = format!("{valid_sha}  {asset_name}\n");

        // Case 1: /releases/latest returns 404 -> falls back to /releases?per_page=10 picking highest non-draft SemVer.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let sums_srv = sums_body.clone();
        let base_srv = base_url.clone();

        let server = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let Ok(n) = stream.read(&mut buf).await else {
                    break;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                if path == "/repos/knowledge-base-rag/kb-rag-agent/releases/latest" {
                    let _ = stream
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                } else if path == "/repos/knowledge-base-rag/kb-rag-agent/releases?per_page=10" {
                    let body = serde_json::json!([
                        {
                            "tag_name": "v0.16.0",
                            "draft": true,
                            "assets": [{ "id": 1, "name": asset_name, "size": 100 }]
                        },
                        {
                            "tag_name": "v0.15.0-rc.1",
                            "draft": false,
                            "assets": [
                                { "id": 2, "name": "SHA256SUMS.txt", "size": sums_srv.len() },
                                { "id": 3, "name": asset_name, "size": 100 }
                            ]
                        },
                        {
                            "tag_name": "v0.14.0",
                            "draft": false,
                            "assets": [{ "id": 4, "name": asset_name, "size": 100 }]
                        }
                    ])
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                } else if path == "/repos/knowledge-base-rag/kb-rag-agent/releases/assets/2" {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        sums_srv.len(),
                        sums_srv
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                } else if path == "/repos/knowledge-base-rag/kb-rag-agent/releases/assets/3" {
                    // Malicious redirect to untrusted external host must be blocked!
                    let resp = "HTTP/1.1 302 Found\r\nLocation: https://evil.example.com/malicious.gz\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes()).await;
                } else {
                    let _ = stream
                        .write_all(format!("HTTP/1.1 404 Not Found\r\nX-Base: {base_srv}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes())
                        .await;
                }
            }
        });

        let client =
            GitHubReleaseClient::new_allowing_loopback_http(&base_url, DEFAULT_GITHUB_RELEASE_REPO).expect("client");
        let update = client.check_update(platform).await.expect("fallback check succeeds");
        assert_eq!(update.check.latest_version.as_deref(), Some("0.15.0-rc.1"));
        assert_eq!(update.check.sha256.as_deref(), Some(valid_sha.as_str()));

        // Untrusted redirect during asset download must fail closed.
        let redirect_err = client
            .download_update_stream(update.download_url.as_deref().unwrap())
            .await
            .expect_err("redirect to evil.example.com must fail closed");
        assert!(
            redirect_err
                .to_string()
                .contains("disallowed GitHub release asset redirect")
        );
        server.abort();

        // Case 2: Release missing SHA256SUMS.txt fails closed.
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let base_url2 = format!("http://{addr2}");
        let server2 = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener2.accept().await {
                let mut buf = vec![0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let body = serde_json::json!({
                    "tag_name": "v0.15.0",
                    "draft": false,
                    "assets": [{ "id": 10, "name": asset_name, "size": 100 }]
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let client2 =
            GitHubReleaseClient::new_allowing_loopback_http(&base_url2, DEFAULT_GITHUB_RELEASE_REPO).expect("client2");
        let missing_sums_err = client2
            .check_update(platform)
            .await
            .expect_err("release without SHA256SUMS.txt must fail closed");
        assert!(missing_sums_err.to_string().contains("missing SHA256SUMS.txt"));
        server2.abort();

        // Case 3: HTTP 429 (even without x-ratelimit-remaining) reports rate-limit guidance, and oversized 500 error bodies are bounded.
        let listener3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr3 = listener3.local_addr().unwrap();
        let base_url3 = format!("http://{addr3}");
        let server3 = tokio::spawn(async move {
            for idx in 0..2 {
                let Ok((mut stream, _)) = listener3.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 2048];
                let _ = stream.read(&mut buf).await;
                if idx == 0 {
                    let resp = "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 60\r\nContent-Length: 10\r\nConnection: close\r\n\r\nrate limit";
                    let _ = stream.write_all(resp.as_bytes()).await;
                } else {
                    let huge = "X".repeat(MAX_GITHUB_ERROR_BODY_BYTES * 4);
                    let resp = format!(
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        huge.len(),
                        huge
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                }
            }
        });

        let client3 =
            GitHubReleaseClient::new_allowing_loopback_http(&base_url3, DEFAULT_GITHUB_RELEASE_REPO).expect("client3");
        let rate_err = client3
            .check_update(platform)
            .await
            .expect_err("429 must fail with rate limit error");
        assert!(
            rate_err.to_string().contains("rate limit exceeded"),
            "unexpected 429 error: {rate_err}"
        );

        let bounded_err = client3
            .check_update(platform)
            .await
            .expect_err("500 must fail with bounded body");
        let bounded_msg = bounded_err.to_string();
        assert!(
            bounded_msg.ends_with("..."),
            "expected truncated snippet: {bounded_msg}"
        );
        assert!(
            bounded_msg.len() <= MAX_GITHUB_ERROR_BODY_BYTES + 128,
            "error body must remain bounded, got {} bytes",
            bounded_msg.len()
        );
        server3.abort();
    }
}
