use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use jiff::Timestamp;
use rand::Rng;
use serde::{Deserialize, Serialize};

use crate::constants::{MASS_DELETE_MIN_ACTIVE, MASS_DELETE_THRESHOLD_RATIO};

/// Distinguishes Markdown notes from binary/media attachments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    Markdown,
    Attachment,
}

impl FileKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Markdown => "markdown",
            Self::Attachment => "attachment",
        }
    }
}

impl fmt::Display for FileKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for FileKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "markdown" => Ok(Self::Markdown),
            "attachment" => Ok(Self::Attachment),
            other => Err(format!("unknown file kind: '{other}'")),
        }
    }
}

/// Single file entry reported by an intranet agent in its sync manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub rel_path: String,
    pub file_kind: FileKind,
    pub size_bytes: u64,
    #[serde(default)]
    pub remote_mtime: Option<Timestamp>,
    pub content_hash: String,
    #[serde(default)]
    pub mime_type: Option<String>,
}

/// Representation of an active `vault_files` record used as input to [`plan_sync_diff`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveFileRecord {
    pub file_id: i64,
    pub rel_path: String,
    pub file_kind: FileKind,
    pub size_bytes: u64,
    pub content_hash: String,
}

/// Maximum count-only index update summaries carried per heartbeat (shared by agent queue and server).
pub const MAX_HEARTBEAT_INDEX_UPDATES: usize = 32;

/// Count-only summary of a local vault index change (zero filenames, paths, or note bodies).
///
/// Sent opportunistically on `POST /api/agent/v1/heartbeat` so the Connection & Vault Status
/// page can reflect live watcher updates without persisting any customer content on the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexUpdateSummary {
    /// RFC-4122 UUID string used as an idempotency key (`vault_sync_runs.sync_session_id`).
    pub event_id: String,
    pub base_revision: i64,
    pub target_revision: i64,
    #[serde(default)]
    pub files_scanned: u32,
    #[serde(default)]
    pub files_added: u32,
    #[serde(default)]
    pub files_updated: u32,
    #[serde(default)]
    pub files_renamed: u32,
    #[serde(default)]
    pub files_deleted: u32,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_at: Option<Timestamp>,
}

/// Generate a random RFC-4122 UUIDv4 string for [`IndexUpdateSummary::event_id`].
#[must_use]
pub fn generate_update_event_id() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

/// `POST /api/agent/v1/heartbeat` request payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatRequest {
    pub agent_version: String,
    pub status: String,
    #[serde(default)]
    pub status_message: Option<String>,
    #[serde(default)]
    pub vault_revision: Option<i64>,
    #[serde(default)]
    pub file_count: Option<u64>,
    /// Non-secret flag announcing whether this agent has a local LLM relay configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub llm_relay_available: Option<bool>,
    /// Non-secret human-readable LLM provider label (e.g. "DeepSeek", "Ollama (Local)").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub llm_provider_label: Option<String>,
    /// Non-secret configured LLM model identifier (e.g. "deepseek-chat", "gpt-6.3-astra").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub llm_model: Option<String>,
    /// Non-secret Codex reasoning effort (e.g. "low", "medium", "high", "xhigh").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub llm_reasoning_effort: Option<String>,
    /// Count-only tally of local excluded `_staging/` and `review_status: pending` notes (zero filenames/PII).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged_note_count: Option<u64>,
    /// Pending count-only local index updates recorded since the last acknowledged heartbeat.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent_index_updates: Vec<IndexUpdateSummary>,
}

/// Supported prebuilt release platforms for `kb-rag-agent` downloads and self-updates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AgentPlatform {
    #[serde(rename = "windows-x86_64")]
    WindowsX86_64,
    #[serde(rename = "macos-aarch64")]
    MacosAarch64,
    #[serde(rename = "macos-x86_64")]
    MacosX86_64,
    #[serde(rename = "linux-x86_64")]
    LinuxX86_64,
    #[serde(rename = "linux-aarch64")]
    LinuxAarch64,
}

impl AgentPlatform {
    pub const ALL: [Self; 5] = [
        Self::WindowsX86_64,
        Self::MacosAarch64,
        Self::MacosX86_64,
        Self::LinuxX86_64,
        Self::LinuxAarch64,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WindowsX86_64 => "windows-x86_64",
            Self::MacosAarch64 => "macos-aarch64",
            Self::MacosX86_64 => "macos-x86_64",
            Self::LinuxX86_64 => "linux-x86_64",
            Self::LinuxAarch64 => "linux-aarch64",
        }
    }

    /// Standalone gzipped binary asset name published alongside user-facing `.zip`/`.tar.gz` bundles.
    #[must_use]
    pub const fn updater_asset_name(self) -> &'static str {
        match self {
            Self::WindowsX86_64 => "kb-rag-agent-windows-x86_64.exe.gz",
            Self::MacosAarch64 => "kb-rag-agent-macos-aarch64.gz",
            Self::MacosX86_64 => "kb-rag-agent-macos-x86_64.gz",
            Self::LinuxX86_64 => "kb-rag-agent-linux-x86_64.gz",
            Self::LinuxAarch64 => "kb-rag-agent-linux-aarch64.gz",
        }
    }

    /// User-facing release archive asset name for initial downloads.
    #[must_use]
    pub const fn archive_asset_name(self) -> &'static str {
        match self {
            Self::WindowsX86_64 => "kb-rag-agent-windows-x86_64.zip",
            Self::MacosAarch64 => "kb-rag-agent-macos-aarch64.tar.gz",
            Self::MacosX86_64 => "kb-rag-agent-macos-x86_64.tar.gz",
            Self::LinuxX86_64 => "kb-rag-agent-linux-x86_64.tar.gz",
            Self::LinuxAarch64 => "kb-rag-agent-linux-aarch64.tar.gz",
        }
    }

    /// HTTP `Content-Type` for [`Self::archive_asset_name`].
    #[must_use]
    pub const fn archive_content_type(self) -> &'static str {
        match self {
            Self::WindowsX86_64 => "application/zip",
            Self::MacosAarch64 | Self::MacosX86_64 | Self::LinuxX86_64 | Self::LinuxAarch64 => "application/gzip",
        }
    }

    /// Compile-time release platform of the current binary (`None` on unsupported targets).
    #[must_use]
    pub const fn current() -> Option<Self> {
        #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
        {
            Some(Self::WindowsX86_64)
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            Some(Self::MacosAarch64)
        }
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            Some(Self::MacosX86_64)
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            Some(Self::LinuxX86_64)
        }
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        {
            Some(Self::LinuxAarch64)
        }
        #[cfg(not(any(
            all(target_os = "windows", target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64"),
            all(target_os = "macos", target_arch = "x86_64"),
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "linux", target_arch = "aarch64")
        )))]
        {
            None
        }
    }
}

impl fmt::Display for AgentPlatform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AgentPlatform {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "windows-x86_64" => Ok(Self::WindowsX86_64),
            "macos-aarch64" => Ok(Self::MacosAarch64),
            "macos-x86_64" => Ok(Self::MacosX86_64),
            "linux-x86_64" => Ok(Self::LinuxX86_64),
            "linux-aarch64" => Ok(Self::LinuxAarch64),
            other => Err(format!(
                "unsupported agent platform '{other}': expected macos-aarch64, macos-x86_64, linux-x86_64, linux-aarch64, or windows-x86_64"
            )),
        }
    }
}

/// `POST /api/agent/v1/heartbeat` response payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatResponse {
    pub ok: bool,
    pub vault_id: i64,
    pub vault_revision: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_agent_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_available: Option<bool>,
}

/// `GET /api/agent/v1/updates/latest?platform=...` response payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentUpdateCheckResponse {
    pub available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_path: Option<String>,
}

/// `POST /api/agent/v1/sync/plan` request payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncPlanRequest {
    pub base_revision: i64,
    pub entries: Vec<ManifestEntry>,
    #[serde(default)]
    pub force_approve_deletes: bool,
}

/// `POST /api/agent/v1/sync/plan` response payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncPlanResponse {
    pub sync_session_id: String,
    pub upload_paths: Vec<String>,
    pub skipped_count: usize,
    pub renamed_count: usize,
    pub delete_count: usize,
    pub max_attachment_bytes: usize,
}

/// Individual file payload uploaded inside [`FileUploadBatch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadedFilePayload {
    pub rel_path: String,
    pub file_kind: FileKind,
    pub size_bytes: u64,
    #[serde(default)]
    pub remote_mtime: Option<Timestamp>,
    pub content_hash: String,
    #[serde(default)]
    pub mime_type: Option<String>,
    /// UTF-8 Markdown content with `\r\n` normalized to `\n`.
    #[serde(default)]
    pub content_text: Option<String>,
    /// Standard base64-encoded binary content for attachments.
    #[serde(default)]
    pub content_base64: Option<String>,
}

/// `PUT /api/agent/v1/sync/{sync_session_id}/files` request payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileUploadBatch {
    pub files: Vec<UploadedFilePayload>,
}

/// Single rejected file reported by [`FileUploadResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectedUpload {
    pub rel_path: String,
    pub reason: String,
}

/// `PUT /api/agent/v1/sync/{sync_session_id}/files` response payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileUploadResponse {
    pub accepted: usize,
    pub rejected: Vec<RejectedUpload>,
}

/// `POST /api/agent/v1/sync/{sync_session_id}/commit` request payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitRequest {
    pub sync_session_id: String,
}

/// `POST /api/agent/v1/sync/{sync_session_id}/commit` response payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitResponse {
    pub ok: bool,
    pub vault_revision: i64,
    pub files_added: usize,
    pub files_updated: usize,
    pub files_renamed: usize,
    pub files_deleted: usize,
    pub parse_warnings_count: usize,
}

/// Strict 1-to-1 rename pairing between an active file and a new incoming path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenamePair {
    pub file_id: i64,
    pub from_path: String,
    pub to_path: String,
    pub content_hash: String,
}

/// Pure deterministic diff result produced by [`plan_sync_diff`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanDiffResult {
    /// All paths the agent must upload (sorted union of `add_paths` and `update_paths`).
    pub upload_paths: Vec<String>,
    /// New paths to insert.
    pub add_paths: Vec<String>,
    /// Existing paths whose content hash or file kind changed.
    pub update_paths: Vec<String>,
    /// Existing paths unchanged by content hash and file kind.
    pub skipped_paths: Vec<String>,
    /// Strict 1-to-1 non-empty hash-matched renames.
    pub renames: Vec<RenamePair>,
    /// Active paths missing from the incoming manifest that should be tombstoned.
    pub delete_paths: Vec<String>,
    /// `true` if the mass-deletion circuit breaker tripped (`>50%` drop when `active >= 20` and `!force_approve_deletes`).
    pub mass_delete_triggered: bool,
}

/// Compute a deterministic 3-tier sync plan from currently active DB files and the incoming manifest.
///
/// Rules:
/// 1. Paths present in both with matching `(file_kind, content_hash)` are skipped.
/// 2. Paths present in both with differing `content_hash` or `file_kind` are scheduled for update.
/// 3. Missing active paths and new incoming paths are paired as a rename **strictly** when:
///    - `size_bytes > 0` on both sides (empty files are never paired as renames),
///    - `(file_kind, content_hash)` matches identically, and
///    - the `(file_kind, content_hash)` appears **exactly once** in candidate deletes and
///      **exactly once** in candidate adds (no ambiguity from duplicates).
/// 4. Remaining missing active paths become `delete_paths`, and remaining new incoming paths become `add_paths`.
/// 5. Mass-deletion circuit breaker triggers when `!force_approve_deletes`,
///    `active_files.len() >= MASS_DELETE_MIN_ACTIVE` (20), and
///    `delete_paths.len() / active_files.len() > MASS_DELETE_THRESHOLD_RATIO` (0.50).
#[must_use]
pub fn plan_sync_diff(
    active_files: &[ActiveFileRecord],
    incoming_manifest: &[ManifestEntry],
    force_approve_deletes: bool,
) -> PlanDiffResult {
    let mut active_by_path: BTreeMap<&str, &ActiveFileRecord> = BTreeMap::new();
    for file in active_files {
        active_by_path.insert(file.rel_path.as_str(), file);
    }

    let mut incoming_by_path: BTreeMap<&str, &ManifestEntry> = BTreeMap::new();
    for entry in incoming_manifest {
        incoming_by_path.insert(entry.rel_path.as_str(), entry);
    }

    let mut skipped_paths = Vec::new();
    let mut update_paths = Vec::new();
    let mut candidate_deletes: Vec<&ActiveFileRecord> = Vec::new();
    let mut candidate_adds: Vec<&ManifestEntry> = Vec::new();

    for (&path, &active) in &active_by_path {
        if let Some(&incoming) = incoming_by_path.get(path) {
            if active.file_kind == incoming.file_kind && active.content_hash == incoming.content_hash {
                skipped_paths.push(path.to_owned());
            } else {
                update_paths.push(path.to_owned());
            }
        } else {
            candidate_deletes.push(active);
        }
    }

    for (&path, &incoming) in &incoming_by_path {
        if !active_by_path.contains_key(path) {
            candidate_adds.push(incoming);
        }
    }

    // Group non-empty candidate deletes and adds by (file_kind, content_hash).
    let mut del_by_key: BTreeMap<(FileKind, &str), Vec<&ActiveFileRecord>> = BTreeMap::new();
    for del in &candidate_deletes {
        if del.size_bytes > 0 {
            del_by_key
                .entry((del.file_kind, del.content_hash.as_str()))
                .or_default()
                .push(del);
        }
    }

    let mut add_by_key: BTreeMap<(FileKind, &str), Vec<&ManifestEntry>> = BTreeMap::new();
    for add in &candidate_adds {
        if add.size_bytes > 0 {
            add_by_key
                .entry((add.file_kind, add.content_hash.as_str()))
                .or_default()
                .push(add);
        }
    }

    let mut renames = Vec::new();
    let mut renamed_from: BTreeSet<&str> = BTreeSet::new();
    let mut renamed_to: BTreeSet<&str> = BTreeSet::new();

    for (key, dels) in &del_by_key {
        if dels.len() != 1 {
            continue;
        }
        if let Some(adds) = add_by_key.get(key)
            && adds.len() == 1
        {
            let del = dels[0];
            let add = adds[0];
            renamed_from.insert(del.rel_path.as_str());
            renamed_to.insert(add.rel_path.as_str());
            renames.push(RenamePair {
                file_id: del.file_id,
                from_path: del.rel_path.clone(),
                to_path: add.rel_path.clone(),
                content_hash: del.content_hash.clone(),
            });
        }
    }

    renames.sort_by(|a, b| a.from_path.cmp(&b.from_path).then(a.to_path.cmp(&b.to_path)));

    let mut delete_paths: Vec<String> = candidate_deletes
        .into_iter()
        .filter(|d| !renamed_from.contains(d.rel_path.as_str()))
        .map(|d| d.rel_path.clone())
        .collect();
    delete_paths.sort();

    let mut add_paths: Vec<String> = candidate_adds
        .into_iter()
        .filter(|a| !renamed_to.contains(a.rel_path.as_str()))
        .map(|a| a.rel_path.clone())
        .collect();
    add_paths.sort();

    update_paths.sort();
    skipped_paths.sort();

    let mut upload_paths = Vec::with_capacity(add_paths.len() + update_paths.len());
    upload_paths.extend(add_paths.iter().cloned());
    upload_paths.extend(update_paths.iter().cloned());
    upload_paths.sort();

    let active_count = active_by_path.len();
    let delete_count = delete_paths.len();
    let ratio = if active_count == 0 {
        0.0
    } else {
        delete_count as f64 / active_count as f64
    };
    let mass_delete_triggered =
        !force_approve_deletes && active_count >= MASS_DELETE_MIN_ACTIVE && ratio > MASS_DELETE_THRESHOLD_RATIO;

    PlanDiffResult {
        upload_paths,
        add_paths,
        update_paths,
        skipped_paths,
        renames,
        delete_paths,
        mass_delete_triggered,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_platform_parses_and_maps_all_five_platforms() {
        assert_eq!(AgentPlatform::ALL.len(), 5);
        for (raw, expected, updater, archive, ct) in [
            (
                "windows-x86_64",
                AgentPlatform::WindowsX86_64,
                "kb-rag-agent-windows-x86_64.exe.gz",
                "kb-rag-agent-windows-x86_64.zip",
                "application/zip",
            ),
            (
                "macos-aarch64",
                AgentPlatform::MacosAarch64,
                "kb-rag-agent-macos-aarch64.gz",
                "kb-rag-agent-macos-aarch64.tar.gz",
                "application/gzip",
            ),
            (
                "macos-x86_64",
                AgentPlatform::MacosX86_64,
                "kb-rag-agent-macos-x86_64.gz",
                "kb-rag-agent-macos-x86_64.tar.gz",
                "application/gzip",
            ),
            (
                "linux-x86_64",
                AgentPlatform::LinuxX86_64,
                "kb-rag-agent-linux-x86_64.gz",
                "kb-rag-agent-linux-x86_64.tar.gz",
                "application/gzip",
            ),
            (
                "linux-aarch64",
                AgentPlatform::LinuxAarch64,
                "kb-rag-agent-linux-aarch64.gz",
                "kb-rag-agent-linux-aarch64.tar.gz",
                "application/gzip",
            ),
        ] {
            let parsed = AgentPlatform::from_str(raw).expect("valid platform");
            assert_eq!(parsed, expected);
            assert_eq!(parsed.as_str(), raw);
            assert_eq!(parsed.updater_asset_name(), updater);
            assert_eq!(parsed.archive_asset_name(), archive);
            assert_eq!(parsed.archive_content_type(), ct);
        }

        assert!(AgentPlatform::from_str("macos-arm64").is_err());
        assert!(AgentPlatform::from_str("freebsd-x86_64").is_err());
    }

    #[test]
    fn protocol_timestamps_roundtrip_rfc3339_wire_formats() {
        for (raw_ts, expected_wire) in [
            ("2025-03-14T10:30:00Z", "2025-03-14T10:30:00Z"),
            ("2025-03-14T10:30:00+00:00", "2025-03-14T10:30:00Z"),
            ("2025-03-14T19:30:00+09:00", "2025-03-14T10:30:00Z"),
            ("2025-03-14T10:30:00.123456Z", "2025-03-14T10:30:00.123456Z"),
            ("2025-03-14T10:30:00.123456789+00:00", "2025-03-14T10:30:00.123456789Z"),
        ] {
            let manifest_json = serde_json::json!({
                "rel_path": "notes/a.md",
                "file_kind": "markdown",
                "size_bytes": 42,
                "remote_mtime": raw_ts,
                "content_hash": "abc"
            });
            let manifest: ManifestEntry =
                serde_json::from_value(manifest_json).expect("deserialize ManifestEntry timestamp");
            let reencoded = serde_json::to_value(&manifest).expect("serialize ManifestEntry");
            assert_eq!(reencoded["remote_mtime"], expected_wire);

            let update_json = serde_json::json!({
                "event_id": "00000000-0000-4000-8000-000000000001",
                "base_revision": 1,
                "target_revision": 2,
                "recorded_at": raw_ts
            });
            let update: IndexUpdateSummary =
                serde_json::from_value(update_json).expect("deserialize IndexUpdateSummary timestamp");
            let update_reencoded = serde_json::to_value(&update).expect("serialize IndexUpdateSummary");
            assert_eq!(update_reencoded["recorded_at"], expected_wire);

            let upload_json = serde_json::json!({
                "rel_path": "notes/a.md",
                "file_kind": "markdown",
                "size_bytes": 42,
                "remote_mtime": raw_ts,
                "content_hash": "abc"
            });
            let upload: UploadedFilePayload =
                serde_json::from_value(upload_json).expect("deserialize UploadedFilePayload timestamp");
            let upload_reencoded = serde_json::to_value(&upload).expect("serialize UploadedFilePayload");
            assert_eq!(upload_reencoded["remote_mtime"], expected_wire);
        }
    }
}
