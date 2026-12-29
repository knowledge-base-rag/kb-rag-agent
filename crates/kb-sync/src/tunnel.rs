use std::collections::BTreeSet;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::mcp_contract::SourceLocator;
use crate::protocol::FileKind;

/// Protocol version announced on tunnel connection handshakes.
pub const TUNNEL_PROTOCOL_VERSION: u32 = 1;

/// HTTP request header carrying comma-separated tunnel capability tokens advertised by
/// `kb-rag-agent` when opening `GET /api/agent/v1/tunnel/events`.
pub const TUNNEL_CAPABILITIES_HEADER: &str = "X-Agent-Capabilities";

/// Tunnel capability token indicating the agent enforces `frontmatter`, `as_of`, and
/// `as_of_field` filters on [`TunnelRequest::SearchNotes`] and echoes `filters_applied: true`
/// in [`TunnelToolResult::metadata`].
pub const TUNNEL_CAPABILITY_SEARCH_FILTERS: &str = "search_filters";

/// Tunnel capability token indicating the agent enforces `strict_as_of` (fail-closed no-mtime-fallback
/// point-in-time filtering) on [`TunnelRequest::SearchNotes`].
pub const TUNNEL_CAPABILITY_STRICT_AS_OF: &str = "strict_as_of";

fn is_false(value: &bool) -> bool {
    !*value
}

fn is_zero_u32(value: &u32) -> bool {
    *value == 0
}

/// Metadata key echoed as `true` in [`TunnelToolResult::metadata`] for
/// [`TunnelRequest::SearchNotes`] whenever `frontmatter`, `as_of`, or `as_of_field` filters
/// were validated and enforced.
pub const SEARCH_FILTERS_APPLIED_METADATA_KEY: &str = "filters_applied";

const MAX_TUNNEL_CAPABILITIES: usize = 64;
const MAX_TUNNEL_CAPABILITY_LEN: usize = 64;

/// Parse and strictly sanitize a comma-separated [`TUNNEL_CAPABILITIES_HEADER`] value into
/// normalized lowercase capability tokens.
#[must_use]
pub fn parse_tunnel_capabilities(raw: Option<&str>) -> BTreeSet<String> {
    let mut caps = BTreeSet::new();
    let Some(header) = raw else {
        return caps;
    };
    for part in header.split(',') {
        if caps.len() >= MAX_TUNNEL_CAPABILITIES {
            break;
        }
        let token = part.trim().to_ascii_lowercase();
        if !token.is_empty()
            && token.len() <= MAX_TUNNEL_CAPABILITY_LEN
            && token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            caps.insert(token);
        }
    }
    caps
}

/// Compute a deterministic, positive 53-bit stable `file_id` from a normalized vault-relative path.
///
/// Using 53 bits guarantees exact representation in both PostgreSQL `BIGINT` (`i64`) and JavaScript
/// IEEE-754 `Number` (`<= Number.MAX_SAFE_INTEGER`), enabling stable Read Ledger citations,
/// file selection, and asset URLs without persisting `vault_files` rows on the server.
#[must_use]
pub fn stable_file_id(rel_path: &str) -> i64 {
    let hash = blake3::hash(rel_path.as_bytes());
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&hash.as_bytes()[..8]);
    let raw = u64::from_le_bytes(bytes) & 0x001F_FFFF_FFFF_FFFF;
    let non_zero = if raw == 0 { 1 } else { raw };
    non_zero as i64
}

/// Envelope pushed from server to `kb-rag-agent` over the outbound SSE command stream (`event: rpc`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelRequestEnvelope {
    pub rpc_id: String,
    pub request: TunnelRequest,
}

/// Optional scope filter carried inside Virtual-FS tunnel RPCs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelScope {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
}

/// Structured YAML frontmatter predicate forwarded in [`TunnelRequest::QueryNotes`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TunnelFrontmatterFilter {
    pub key: String,
    #[serde(default = "default_frontmatter_op")]
    pub op: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
}

fn default_frontmatter_op() -> String {
    "eq".to_owned()
}

/// Non-secret capability metadata advertised by `kb-rag-agent` when a local LLM relay is configured.
///
/// Strictly excludes `api_key` and `base_url` so credentials and private LAN URLs never leave the agent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentLlmRelayMetadata {
    #[serde(default)]
    pub available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<String>,
}

/// OpenAI-compatible chat completion request dispatched from the KB-RAG server to `kb-rag-agent`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TunnelLlmCompleteRequest {
    /// OpenAI-compatible `messages` array (`role`, `content`, optional ephemeral `reasoning_content`,
    /// `tool_calls`, `tool_call_id`, `name`).
    pub messages: Vec<Value>,
    /// Optional OpenAI-compatible tool definitions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<Value>,
    /// Optional OpenAI-compatible `tool_choice` payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_choice: Option<Value>,
    /// Optional sampling temperature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f64>,
    /// Optional completion token cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u32>,
    /// Optional model override (when omitted, `kb-rag-agent` uses its locally configured model).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Optional stable per-vault prompt cache key forwarded strictly to OpenAI (`api.openai.com`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_cache_key: Option<String>,
}

/// Strongly typed live on-demand RPC request dispatched from the KB-RAG server to `kb-rag-agent`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "method", content = "params", rename_all = "snake_case")]
pub enum TunnelRequest {
    VaultTree,
    ReadFile {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rel_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        file_id: Option<i64>,
    },
    ReadAsset {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rel_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        file_id: Option<i64>,
    },
    ListVault {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tag: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<u32>,
        #[serde(default)]
        scope: TunnelScope,
    },
    SearchNotes {
        query: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tag: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        frontmatter: Vec<TunnelFrontmatterFilter>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        as_of: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        as_of_field: Option<String>,
        #[serde(default, skip_serializing_if = "is_false")]
        strict_as_of: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<u32>,
        #[serde(default)]
        scope: TunnelScope,
    },
    QueryNotes {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        tags_all: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        tags_any: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        tags_not: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        frontmatter: Vec<TunnelFrontmatterFilter>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        date_field: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        date_after: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        date_before: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sort_by: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sort_order: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        include_fields: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<u32>,
        #[serde(default)]
        scope: TunnelScope,
    },
    PeekNotes {
        paths: Vec<String>,
        #[serde(default = "default_true")]
        include_frontmatter: bool,
        #[serde(default = "default_true")]
        include_headings: bool,
        #[serde(default = "default_true")]
        include_links: bool,
        #[serde(default)]
        scope: TunnelScope,
    },
    GrepNotes {
        pattern: String,
        #[serde(default)]
        literal: bool,
        #[serde(default)]
        case_sensitive: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tag: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<u32>,
        #[serde(default)]
        scope: TunnelScope,
    },
    ReadNote {
        rel_path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        heading: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        start_line: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        end_line: Option<u32>,
        max_lines: u32,
        #[serde(default)]
        scope: TunnelScope,
    },
    GetLinks {
        rel_path: String,
        #[serde(default = "default_direction")]
        direction: String,
        #[serde(default)]
        scope: TunnelScope,
    },
    /// Execute an OpenAI-compatible `/chat/completions` call directly from `kb-rag-agent`.
    LlmComplete(TunnelLlmCompleteRequest),
    /// Best-effort cooperative cancellation signal for an in-flight RPC (e.g. SSE Stop).
    CancelRpc {
        target_rpc_id: String,
    },
    /// Trigger an immediate self-update check and binary swap on the connected agent.
    TriggerUpdate {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_version: Option<String>,
        #[serde(default)]
        force: bool,
    },
    /// Update non-secret local LLM relay model and optional Codex reasoning effort in memory and config.json.
    UpdateLlmSettings {
        model: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reasoning_effort: Option<String>,
    },
    /// Safely propose a human-reviewed Markdown draft strictly inside `_staging/<sanitized>.md`.
    WriteStagingDraft {
        filename: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title: Option<String>,
        content_markdown: String,
        #[serde(default)]
        overwrite: bool,
    },
}

fn default_direction() -> String {
    "both".to_owned()
}

fn default_true() -> bool {
    true
}

impl TunnelRequest {
    /// Returns a short stable RPC method identifier for profiling spans and logs.
    #[must_use]
    pub const fn method_name(&self) -> &'static str {
        match self {
            Self::VaultTree => "vault_tree",
            Self::ReadFile { .. } => "read_file",
            Self::ReadAsset { .. } => "read_asset",
            Self::ListVault { .. } => "list_vault",
            Self::SearchNotes { .. } => "search_notes",
            Self::QueryNotes { .. } => "query_notes",
            Self::PeekNotes { .. } => "peek_notes",
            Self::GrepNotes { .. } => "grep_notes",
            Self::ReadNote { .. } => "read_note",
            Self::GetLinks { .. } => "get_links",
            Self::LlmComplete(_) => "llm_complete",
            Self::CancelRpc { .. } => "cancel_rpc",
            Self::TriggerUpdate { .. } => "trigger_update",
            Self::UpdateLlmSettings { .. } => "update_llm_settings",
            Self::WriteStagingDraft { .. } => "write_staging_draft",
        }
    }

    /// Returns the tunnel capability token required from `kb-rag-agent` to safely execute this
    /// request without silent serde field stripping, if any.
    #[must_use]
    pub fn required_capability(&self) -> Option<&'static str> {
        match self {
            Self::SearchNotes { strict_as_of: true, .. } => Some(TUNNEL_CAPABILITY_STRICT_AS_OF),
            Self::SearchNotes {
                frontmatter,
                as_of,
                as_of_field,
                ..
            } if !frontmatter.is_empty() || as_of.is_some() || as_of_field.is_some() => {
                Some(TUNNEL_CAPABILITY_SEARCH_FILTERS)
            }
            _ => None,
        }
    }
}

/// Envelope returned from `kb-rag-agent` to `POST /api/agent/v1/tunnel/reply/{rpc_id}`.
///
/// Always includes `agent_local_ms` so server profiling separates local NAS search/read time
/// from WAN tunnel round-trip time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelResponse {
    pub rpc_id: String,
    pub agent_local_ms: f64,
    pub payload: TunnelPayload,
}

/// Typed payload variants inside [`TunnelResponse`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum TunnelPayload {
    VaultTree(VaultTreeResult),
    ReadFile(ReadFileResult),
    ReadAsset(ReadAssetResult),
    ToolResult(TunnelToolResult),
    ReadNote(TunnelReadNoteResult),
    LlmComplete(TunnelLlmCompleteResult),
    LlmRelayMetadata(AgentLlmRelayMetadata),
    UpdateStatus(TunnelUpdateStatusResult),
    StagingDraftWritten(StagingDraftWrittenResult),
    Error(TunnelErrorPayload),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelFileSummary {
    pub id: i64,
    pub rel_path: String,
    pub title: String,
    pub kind: FileKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    pub size_bytes: u64,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub aliases: Vec<String>,
    pub line_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<Timestamp>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelParseWarning {
    pub id: String,
    pub rel_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_id: Option<i64>,
    pub warning_type: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultTreeResult {
    pub files: Vec<TunnelFileSummary>,
    pub tags: Vec<String>,
    pub vault_map_md: String,
    pub vault_revision: i64,
    pub total_bytes: u64,
    pub markdown_count: usize,
    pub attachment_count: usize,
    #[serde(default)]
    pub total_links: usize,
    #[serde(default)]
    pub dangling_links: usize,
    #[serde(default)]
    pub parse_warnings: Vec<TunnelParseWarning>,
    #[serde(default)]
    pub agent_version: String,
    /// Count-only tally of excluded `_staging/` and `review_status: pending` notes (zero filenames/PII).
    #[serde(default)]
    pub staged_note_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelHeading {
    pub level: u8,
    pub text: String,
    pub line: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelLinkInfo {
    pub id: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_id: Option<i64>,
    pub rel_path: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    pub is_resolved: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadFileResult {
    pub id: i64,
    pub rel_path: String,
    pub title: String,
    pub kind: FileKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    pub size_bytes: u64,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub aliases: Vec<String>,
    pub line_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<Timestamp>,
    pub content: String,
    pub frontmatter: Value,
    pub headings: Vec<TunnelHeading>,
    pub content_hash: String,
    #[serde(default)]
    pub backlinks: Vec<TunnelLinkInfo>,
    #[serde(default)]
    pub outlinks: Vec<TunnelLinkInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadAssetResult {
    pub file_id: i64,
    pub rel_path: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub content_base64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelToolResult {
    pub text_for_llm: String,
    pub hit_count: u32,
    pub truncated: bool,
    pub metadata: Value,
}

impl TunnelToolResult {
    /// Returns `true` iff the agent explicitly echoed `filters_applied: true` in tool metadata.
    #[must_use]
    pub fn has_search_filters_applied(&self) -> bool {
        self.metadata
            .get(SEARCH_FILTERS_APPLIED_METADATA_KEY)
            .and_then(Value::as_bool)
            == Some(true)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelReadNoteOutlink {
    pub raw_target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<String>,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelReadNoteHeading {
    pub level: u8,
    pub text: String,
    pub start_line: u32,
    pub end_line: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelReadNoteResult {
    pub file_id: i64,
    pub rel_path: String,
    pub start_line: u32,
    pub end_line: u32,
    pub total_lines: u32,
    pub content: String,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outlinks: Vec<TunnelReadNoteOutlink>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headings: Vec<TunnelReadNoteHeading>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_locator: Option<SourceLocator>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extraction_warnings: Vec<String>,
}

/// Single tool call returned from [`TunnelRequest::LlmComplete`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TunnelLlmToolCall {
    pub id: String,
    pub name: String,
    pub arguments: Value,
}

/// Token usage reported by the upstream LLM behind `kb-rag-agent`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelLlmUsage {
    pub prompt_tokens: u32,
    pub cached_prompt_tokens: u32,
    pub completion_tokens: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub reasoning_tokens: u32,
}

/// Transport and parse timing recorded by `kb-rag-agent` for an [`TunnelRequest::LlmComplete`] call.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelLlmTiming {
    pub ttfb_ms: u64,
    pub body_ms: u64,
    pub retry_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
}

/// Parsed chat completion result returned by `kb-rag-agent` over the tunnel.
///
/// NOTE: `reasoning_content` is strictly ephemeral in-memory for the active multi-turn tool loop
/// (required by DeepSeek thinking models) and must NEVER be logged or persisted. The custom
/// [`std::fmt::Debug`] implementation redacts `reasoning_content` so formatting this struct or
/// enclosing tunnel envelopes can never leak raw chain-of-thought into logs.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TunnelLlmCompleteResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_content: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<TunnelLlmToolCall>,
    #[serde(default)]
    pub usage: TunnelLlmUsage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timing: Option<TunnelLlmTiming>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
}

impl std::fmt::Debug for TunnelLlmCompleteResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunnelLlmCompleteResult")
            .field("content", &self.content)
            .field(
                "reasoning_content",
                &self.reasoning_content.as_ref().map(|_| "[REDACTED]"),
            )
            .field("tool_calls", &self.tool_calls)
            .field("usage", &self.usage)
            .field("timing", &self.timing)
            .field("model", &self.model)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelUpdateStatusResult {
    /// One of `"updating"`, `"up_to_date"`, `"disabled"`, `"unsupported"`, or `"error"`.
    pub status: String,
    pub current_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_version: Option<String>,
    pub message: String,
}

/// Result returned when `kb-rag-agent` writes a human-reviewed draft inside `_staging/*.md`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagingDraftWrittenResult {
    pub rel_path: String,
    pub bytes_written: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelErrorPayload {
    pub code: String,
    pub message: String,
}

impl TunnelErrorPayload {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn llm_complete_and_cancel_rpc_roundtrip_json() {
        let req = TunnelRequest::LlmComplete(TunnelLlmCompleteRequest {
            messages: vec![json!({"role": "user", "content": "Hello"})],
            tools: vec![json!({"type": "function", "function": {"name": "search_notes"}})],
            tool_choice: Some(json!({"type": "function", "function": {"name": "search_notes"}})),
            temperature: Some(0.0),
            max_tokens: Some(4096),
            model: Some("deepseek-chat".to_owned()),
            prompt_cache_key: Some("kbr-v1-0123456789abcdef01234567".to_owned()),
        });
        assert_eq!(req.method_name(), "llm_complete");
        let encoded = serde_json::to_string(&req).expect("serialize llm_complete");
        let decoded: TunnelRequest = serde_json::from_str(&encoded).expect("deserialize llm_complete");
        assert_eq!(decoded, req);

        // Backwards compatibility: legacy TunnelLlmCompleteRequest without prompt_cache_key still decodes.
        let legacy_json = json!({
            "method": "llm_complete",
            "params": {
                "messages": [{"role": "user", "content": "Hi"}],
                "max_tokens": 4096
            }
        });
        let legacy: TunnelRequest = serde_json::from_value(legacy_json).expect("decode legacy llm_complete");
        match legacy {
            TunnelRequest::LlmComplete(r) => assert_eq!(r.prompt_cache_key, None),
            other => panic!("expected LlmComplete, got {other:?}"),
        }

        let cancel = TunnelRequest::CancelRpc {
            target_rpc_id: "rpc_123".to_owned(),
        };
        assert_eq!(cancel.method_name(), "cancel_rpc");
        let cancel_json = serde_json::to_string(&cancel).expect("serialize cancel_rpc");
        let cancel_decoded: TunnelRequest = serde_json::from_str(&cancel_json).expect("deserialize cancel_rpc");
        assert_eq!(cancel_decoded, cancel);

        let payload = TunnelPayload::LlmComplete(TunnelLlmCompleteResult {
            content: Some("Answer".to_owned()),
            reasoning_content: None,
            tool_calls: vec![TunnelLlmToolCall {
                id: "call_1".to_owned(),
                name: "submit_answer".to_owned(),
                arguments: json!({"status": "answered"}),
            }],
            usage: TunnelLlmUsage {
                prompt_tokens: 100,
                cached_prompt_tokens: 40,
                completion_tokens: 25,
                reasoning_tokens: 0,
            },
            timing: Some(TunnelLlmTiming {
                ttfb_ms: 85,
                body_ms: 12,
                retry_count: 0,
                http_status: Some(200),
            }),
            model: Some("deepseek-chat".to_owned()),
        });
        let payload_json = serde_json::to_string(&payload).expect("serialize payload");
        assert!(
            !payload_json.contains("reasoning_content"),
            "reasoning_content must be omitted on wire when None"
        );
        assert!(
            !payload_json.contains("reasoning_tokens"),
            "reasoning_tokens must be omitted on wire when 0"
        );
        let payload_decoded: TunnelPayload = serde_json::from_str(&payload_json).expect("deserialize payload");
        match payload_decoded {
            TunnelPayload::LlmComplete(res) => {
                assert_eq!(res.reasoning_content, None);
                assert_eq!(res.usage.cached_prompt_tokens, 40);
                assert_eq!(res.usage.reasoning_tokens, 0);
                assert_eq!(res.tool_calls.len(), 1);
            }
            other => panic!("expected LlmComplete payload, got {other:?}"),
        }

        // Backwards compatibility: legacy TunnelLlmCompleteResult JSON without reasoning_content
        // or reasoning_tokens still decodes cleanly.
        let legacy_result_json = json!({
            "kind": "llm_complete",
            "data": {
                "content": "Legacy answer",
                "usage": { "prompt_tokens": 10, "cached_prompt_tokens": 0, "completion_tokens": 5 }
            }
        });
        let legacy_result: TunnelPayload =
            serde_json::from_value(legacy_result_json).expect("decode legacy llm_complete result");
        match legacy_result {
            TunnelPayload::LlmComplete(res) => {
                assert_eq!(res.content.as_deref(), Some("Legacy answer"));
                assert_eq!(res.reasoning_content, None);
                assert_eq!(res.usage.reasoning_tokens, 0);
            }
            other => panic!("expected LlmComplete payload, got {other:?}"),
        }

        // Non-zero reasoning_tokens round-trips cleanly across JSON wire envelopes.
        let reasoning_usage = TunnelLlmUsage {
            prompt_tokens: 250,
            cached_prompt_tokens: 100,
            completion_tokens: 600,
            reasoning_tokens: 480,
        };
        let encoded_usage = serde_json::to_string(&reasoning_usage).expect("serialize reasoning usage");
        assert!(
            encoded_usage.contains("\"reasoning_tokens\":480"),
            "expected non-zero reasoning_tokens on wire: {encoded_usage}"
        );
        let decoded_usage: TunnelLlmUsage = serde_json::from_str(&encoded_usage).expect("deserialize reasoning usage");
        assert_eq!(decoded_usage, reasoning_usage);

        // Ephemeral reasoning_content round-trips cleanly when present (including empty string).
        for rc in ["step-by-step reasoning", ""] {
            let thinking_payload = TunnelPayload::LlmComplete(TunnelLlmCompleteResult {
                content: None,
                reasoning_content: Some(rc.to_owned()),
                tool_calls: vec![TunnelLlmToolCall {
                    id: "call_r1".to_owned(),
                    name: "search_notes".to_owned(),
                    arguments: json!({"query": "revenue"}),
                }],
                usage: TunnelLlmUsage::default(),
                timing: None,
                model: Some("deepseek-reasoner".to_owned()),
            });
            let encoded = serde_json::to_string(&thinking_payload).expect("serialize thinking payload");
            let decoded: TunnelPayload = serde_json::from_str(&encoded).expect("deserialize thinking payload");
            let dbg = format!("{decoded:?}");
            if !rc.is_empty() {
                assert!(
                    !dbg.contains(rc),
                    "Debug output must redact ephemeral reasoning_content: {dbg}"
                );
            }
            assert!(dbg.contains("[REDACTED]"));
            match decoded {
                TunnelPayload::LlmComplete(res) => {
                    assert_eq!(res.reasoning_content.as_deref(), Some(rc));
                }
                other => panic!("expected LlmComplete payload, got {other:?}"),
            }
        }
    }

    #[test]
    fn trigger_update_rpc_and_update_status_roundtrip_json() {
        let req = TunnelRequest::TriggerUpdate {
            target_version: Some("0.2.0".to_owned()),
            force: true,
        };
        assert_eq!(req.method_name(), "trigger_update");
        let encoded = serde_json::to_string(&req).expect("serialize trigger_update");
        let decoded: TunnelRequest = serde_json::from_str(&encoded).expect("deserialize trigger_update");
        assert_eq!(decoded, req);

        let payload = TunnelPayload::UpdateStatus(TunnelUpdateStatusResult {
            status: "updating".to_owned(),
            current_version: "0.1.0".to_owned(),
            target_version: Some("0.2.0".to_owned()),
            message: "Updating to v0.2.0".to_owned(),
        });
        let p_json = serde_json::to_string(&payload).expect("serialize update_status");
        let p_decoded: TunnelPayload = serde_json::from_str(&p_json).expect("deserialize update_status");
        match p_decoded {
            TunnelPayload::UpdateStatus(st) => {
                assert_eq!(st.status, "updating");
                assert_eq!(st.current_version, "0.1.0");
                assert_eq!(st.target_version.as_deref(), Some("0.2.0"));
            }
            other => panic!("expected UpdateStatus payload, got {other:?}"),
        }
    }

    #[test]
    fn query_notes_peek_notes_and_legacy_search_notes_roundtrip_json() {
        // Legacy SearchNotes payload decodes cleanly without any wire changes.
        let legacy_search_json = json!({
            "method": "search_notes",
            "params": {
                "query": "capital expenditure",
                "limit": 10
            }
        });
        let legacy_search: TunnelRequest =
            serde_json::from_value(legacy_search_json).expect("decode legacy search_notes");
        match legacy_search {
            TunnelRequest::SearchNotes {
                query,
                limit,
                frontmatter,
                as_of,
                as_of_field,
                strict_as_of,
                ..
            } => {
                assert_eq!(query, "capital expenditure");
                assert_eq!(limit, Some(10));
                assert!(frontmatter.is_empty());
                assert!(as_of.is_none());
                assert!(as_of_field.is_none());
                assert!(!strict_as_of);
            }
            other => panic!("expected SearchNotes, got {other:?}"),
        }

        // Universal RAG partitioned + point-in-time SearchNotes roundtrips cleanly.
        let filtered_search = TunnelRequest::SearchNotes {
            query: "material weakness".to_owned(),
            prefix: Some("filings/".to_owned()),
            tag: None,
            frontmatter: vec![
                TunnelFrontmatterFilter {
                    key: "company".to_owned(),
                    op: "eq".to_owned(),
                    value: Some(json!("AAPL")),
                },
                TunnelFrontmatterFilter {
                    key: "doc_type".to_owned(),
                    op: "in".to_owned(),
                    value: Some(json!(["10-K", "10-K/A"])),
                },
            ],
            as_of: Some("2025-03-15".to_owned()),
            as_of_field: Some("known_at_ts".to_owned()),
            strict_as_of: true,
            limit: Some(8),
            scope: TunnelScope::default(),
        };
        let s_json = serde_json::to_string(&filtered_search).expect("serialize filtered search_notes");
        let s_dec: TunnelRequest = serde_json::from_str(&s_json).expect("deserialize filtered search_notes");
        assert_eq!(s_dec, filtered_search);

        let query_req = TunnelRequest::QueryNotes {
            prefix: Some("financebench/".to_owned()),
            tags_all: vec!["financebench".to_owned()],
            tags_any: vec![],
            tags_not: vec!["draft".to_owned()],
            frontmatter: vec![TunnelFrontmatterFilter {
                key: "company".to_owned(),
                op: "eq".to_owned(),
                value: Some(json!("3M")),
            }],
            date_field: Some("effective_date".to_owned()),
            date_after: Some("2024-01-01".to_owned()),
            date_before: None,
            sort_by: Some("updated_at".to_owned()),
            sort_order: Some("desc".to_owned()),
            include_fields: vec!["company".to_owned(), "document".to_owned()],
            limit: Some(25),
            scope: TunnelScope::default(),
        };
        assert_eq!(query_req.method_name(), "query_notes");
        let q_json = serde_json::to_string(&query_req).expect("serialize query_notes");
        let q_dec: TunnelRequest = serde_json::from_str(&q_json).expect("deserialize query_notes");
        assert_eq!(q_dec, query_req);

        let peek_req = TunnelRequest::PeekNotes {
            paths: vec!["a.md".to_owned(), "b.md".to_owned()],
            include_frontmatter: true,
            include_headings: true,
            include_links: true,
            scope: TunnelScope::default(),
        };
        assert_eq!(peek_req.method_name(), "peek_notes");
        let p_json = serde_json::to_string(&peek_req).expect("serialize peek_notes");
        let p_dec: TunnelRequest = serde_json::from_str(&p_json).expect("deserialize peek_notes");
        assert_eq!(p_dec, peek_req);
    }

    #[test]
    fn update_llm_settings_and_relay_metadata_roundtrip_json() {
        let req = TunnelRequest::UpdateLlmSettings {
            model: "gpt-6.3-astra".to_owned(),
            reasoning_effort: Some("high".to_owned()),
        };
        assert_eq!(req.method_name(), "update_llm_settings");
        let encoded = serde_json::to_string(&req).expect("serialize update_llm_settings");
        let decoded: TunnelRequest = serde_json::from_str(&encoded).expect("deserialize update_llm_settings");
        assert_eq!(decoded, req);

        // Legacy AgentLlmRelayMetadata without reasoning_effort decodes cleanly.
        let legacy_meta: AgentLlmRelayMetadata =
            serde_json::from_value(json!({"available": true, "provider_label": "DeepSeek", "model": "deepseek-chat"}))
                .expect("decode legacy relay metadata");
        assert_eq!(legacy_meta.reasoning_effort, None);

        let payload = TunnelPayload::LlmRelayMetadata(AgentLlmRelayMetadata {
            available: true,
            provider_label: Some("ChatGPT (Codex)".to_owned()),
            model: Some("gpt-6.3-astra".to_owned()),
            reasoning_effort: Some("medium".to_owned()),
        });
        let p_json = serde_json::to_string(&payload).expect("serialize llm_relay_metadata");
        let p_dec: TunnelPayload = serde_json::from_str(&p_json).expect("deserialize llm_relay_metadata");
        match p_dec {
            TunnelPayload::LlmRelayMetadata(meta) => {
                assert!(meta.available);
                assert_eq!(meta.provider_label.as_deref(), Some("ChatGPT (Codex)"));
                assert_eq!(meta.model.as_deref(), Some("gpt-6.3-astra"));
                assert_eq!(meta.reasoning_effort.as_deref(), Some("medium"));
            }
            other => panic!("expected LlmRelayMetadata, got {other:?}"),
        }
    }

    #[test]
    fn write_staging_draft_rpc_and_payload_roundtrip_json() {
        let req = TunnelRequest::WriteStagingDraft {
            filename: "q3-notes.md".to_owned(),
            title: Some("Q3 Notes".to_owned()),
            content_markdown: "# Draft\nPending review.".to_owned(),
            overwrite: false,
        };
        assert_eq!(req.method_name(), "write_staging_draft");
        let encoded = serde_json::to_string(&req).expect("serialize write_staging_draft");
        let decoded: TunnelRequest = serde_json::from_str(&encoded).expect("deserialize write_staging_draft");
        assert_eq!(decoded, req);

        let payload = TunnelPayload::StagingDraftWritten(StagingDraftWrittenResult {
            rel_path: "_staging/q3-notes.md".to_owned(),
            bytes_written: 84,
            sha256: "a".repeat(64),
        });
        let p_json = serde_json::to_string(&payload).expect("serialize staging_draft_written");
        let p_dec: TunnelPayload = serde_json::from_str(&p_json).expect("deserialize staging_draft_written");
        match p_dec {
            TunnelPayload::StagingDraftWritten(res) => {
                assert_eq!(res.rel_path, "_staging/q3-notes.md");
                assert_eq!(res.bytes_written, 84);
                assert_eq!(res.sha256.len(), 64);
            }
            other => panic!("expected StagingDraftWritten, got {other:?}"),
        }
    }

    #[test]
    fn tunnel_capability_parsing_and_search_filter_gates_behave_strictly() {
        assert!(parse_tunnel_capabilities(None).is_empty());
        assert!(parse_tunnel_capabilities(Some("   , , ")).is_empty());

        let parsed = parse_tunnel_capabilities(Some(
            " Search_Filters, custom-cap.v2 , bad cap, ctrl\x07tok, search_filters ",
        ));
        assert_eq!(
            parsed,
            BTreeSet::from(["search_filters".to_owned(), "custom-cap.v2".to_owned()])
        );

        let too_long = "a".repeat(MAX_TUNNEL_CAPABILITY_LEN + 1);
        assert!(parse_tunnel_capabilities(Some(&too_long)).is_empty());

        let many = (0..(MAX_TUNNEL_CAPABILITIES + 10))
            .map(|i| format!("cap_{i}"))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(parse_tunnel_capabilities(Some(&many)).len(), MAX_TUNNEL_CAPABILITIES);

        let unfiltered = TunnelRequest::SearchNotes {
            query: "liquidity".to_owned(),
            prefix: None,
            tag: None,
            frontmatter: Vec::new(),
            as_of: None,
            as_of_field: None,
            strict_as_of: false,
            limit: Some(5),
            scope: TunnelScope::default(),
        };
        assert_eq!(unfiltered.required_capability(), None);
        assert!(
            !serde_json::to_string(&unfiltered)
                .expect("serialize unfiltered")
                .contains("strict_as_of")
        );

        let with_fm = TunnelRequest::SearchNotes {
            query: "liquidity".to_owned(),
            prefix: None,
            tag: None,
            frontmatter: vec![TunnelFrontmatterFilter {
                key: "company".to_owned(),
                op: "eq".to_owned(),
                value: Some(json!("AAPL")),
            }],
            as_of: None,
            as_of_field: None,
            strict_as_of: false,
            limit: Some(5),
            scope: TunnelScope::default(),
        };
        assert_eq!(with_fm.required_capability(), Some(TUNNEL_CAPABILITY_SEARCH_FILTERS));

        let with_as_of = TunnelRequest::SearchNotes {
            query: "liquidity".to_owned(),
            prefix: None,
            tag: None,
            frontmatter: Vec::new(),
            as_of: Some("2025-01-01".to_owned()),
            as_of_field: None,
            strict_as_of: false,
            limit: Some(5),
            scope: TunnelScope::default(),
        };
        assert_eq!(with_as_of.required_capability(), Some(TUNNEL_CAPABILITY_SEARCH_FILTERS));

        let with_as_of_field = TunnelRequest::SearchNotes {
            query: "liquidity".to_owned(),
            prefix: None,
            tag: None,
            frontmatter: Vec::new(),
            as_of: None,
            as_of_field: Some("known_at_ts".to_owned()),
            strict_as_of: false,
            limit: Some(5),
            scope: TunnelScope::default(),
        };
        assert_eq!(
            with_as_of_field.required_capability(),
            Some(TUNNEL_CAPABILITY_SEARCH_FILTERS)
        );

        let with_strict_as_of = TunnelRequest::SearchNotes {
            query: "liquidity".to_owned(),
            prefix: None,
            tag: None,
            frontmatter: Vec::new(),
            as_of: Some("2025-01-01".to_owned()),
            as_of_field: None,
            strict_as_of: true,
            limit: Some(5),
            scope: TunnelScope::default(),
        };
        assert_eq!(
            with_strict_as_of.required_capability(),
            Some(TUNNEL_CAPABILITY_STRICT_AS_OF)
        );
        assert_eq!(TunnelRequest::VaultTree.required_capability(), None);

        let acked = TunnelToolResult {
            text_for_llm: String::new(),
            hit_count: 0,
            truncated: false,
            metadata: json!({ "filters_applied": true }),
        };
        assert!(acked.has_search_filters_applied());

        let legacy = TunnelToolResult {
            text_for_llm: String::new(),
            hit_count: 1,
            truncated: false,
            metadata: json!({ "hits": 1 }),
        };
        assert!(!legacy.has_search_filters_applied());

        let false_flag = TunnelToolResult {
            text_for_llm: String::new(),
            hit_count: 1,
            truncated: false,
            metadata: json!({ "filters_applied": false }),
        };
        assert!(!false_flag.has_search_filters_applied());
    }

    #[test]
    fn tunnel_timestamps_roundtrip_rfc3339_wire_formats() {
        for (raw_ts, expected_wire) in [
            ("2025-03-14T10:30:00Z", "2025-03-14T10:30:00Z"),
            ("2025-03-14T10:30:00+00:00", "2025-03-14T10:30:00Z"),
            ("2025-03-14T19:30:00+09:00", "2025-03-14T10:30:00Z"),
            ("2025-03-14T10:30:00.123456Z", "2025-03-14T10:30:00.123456Z"),
            ("2025-03-14T10:30:00.123456789+00:00", "2025-03-14T10:30:00.123456789Z"),
        ] {
            let summary_json = json!({
                "id": 1,
                "rel_path": "notes/a.md",
                "title": "A",
                "kind": "markdown",
                "size_bytes": 10,
                "line_count": 2,
                "updated_at": raw_ts
            });
            let summary: TunnelFileSummary =
                serde_json::from_value(summary_json).expect("deserialize TunnelFileSummary timestamp");
            let reencoded = serde_json::to_value(&summary).expect("serialize TunnelFileSummary");
            assert_eq!(reencoded["updated_at"], expected_wire);

            let read_json = json!({
                "id": 1,
                "rel_path": "notes/a.md",
                "title": "A",
                "kind": "markdown",
                "size_bytes": 10,
                "line_count": 2,
                "updated_at": raw_ts,
                "content": "# A",
                "frontmatter": {},
                "headings": [],
                "content_hash": "deadbeef"
            });
            let read: ReadFileResult = serde_json::from_value(read_json).expect("deserialize ReadFileResult timestamp");
            let read_reencoded = serde_json::to_value(&read).expect("serialize ReadFileResult");
            assert_eq!(read_reencoded["updated_at"], expected_wire);
        }
    }
}
