use std::collections::{BTreeMap, HashSet};
use std::ffi::OsString;
use std::fs::File;
use std::io::{Read, Write};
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
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tokio::sync::{Notify, oneshot};
use tracing::{debug, info, warn};

use crate::client::AgentClient;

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
    if actual != expected {
        let _ = std::fs::remove_file(dest_gz);
        bail!("SHA-256 mismatch for update download: expected {expected}, got {actual}");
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

    let gz_for_unpack = gz_path.clone();
    let staged_for_unpack = staged_path.clone();
    let unpack_res = tokio::task::spawn_blocking(move || {
        gunzip_to_staging(&gz_for_unpack, &staged_for_unpack, MAX_UPDATE_DECOMPRESSED_BYTES)
    })
    .await
    .context("gunzip task panicked")?;
    let _ = std::fs::remove_file(&gz_path);

    let unpacked_bytes = match unpack_res {
        Ok(bytes) => bytes,
        Err(err) => {
            let _ = std::fs::remove_file(&staged_path);
            return Err(err);
        }
    };

    debug!(
        staged = %staged_path.display(),
        unpacked_bytes,
        "running pre-flight --version smoke check on staged binary"
    );

    if let Err(err) = preflight_verify_version(&staged_path, latest_version).await {
        let _ = std::fs::remove_file(&staged_path);
        return Err(err);
    }

    Ok(StagedUpdate {
        target_version: latest_version.to_owned(),
        staged_path,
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
}
