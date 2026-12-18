use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Default MCP protocol version advertised by both local stdio (`kb-rag-agent mcp`) and remote `/mcp`.
pub const MCP_DEFAULT_PROTOCOL_VERSION: &str = "2025-03-26";
/// Supported MCP protocol versions for negotiation during `initialize`.
pub const MCP_SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-03-26", "2024-11-05"];

/// Standard JSON-RPC 2.0 error codes shared by local and remote MCP servers.
pub const JSONRPC_PARSE_ERROR: i64 = -32700;
pub const JSONRPC_INVALID_REQUEST: i64 = -32600;
pub const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
pub const JSONRPC_INVALID_PARAMS: i64 = -32602;
pub const JSONRPC_INTERNAL_ERROR: i64 = -32603;

/// Canonical MCP tool names shared across local stdio and remote Streamable HTTP transports.
pub const TOOL_VAULT_SEARCH: &str = "vault_search";
pub const TOOL_VAULT_READ_VERIFIED: &str = "vault_read_verified";
pub const TOOL_VAULT_STATUS: &str = "vault_status";
pub const TOOL_VAULT_LIST: &str = "vault_list";
pub const TOOL_VAULT_GREP: &str = "vault_grep";
pub const TOOL_VAULT_ASK: &str = "vault_ask";
pub const TOOL_VAULT_THREADS: &str = "vault_threads";
pub const TOOL_VAULT_PROPOSE_STAGING_DRAFT: &str = "vault_propose_staging_draft";

/// Canonical vault-scope mode for local stdio `kb-rag-agent mcp`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum McpVaultScope {
    /// Vault is external to the active coding repository (safe default).
    /// Server instructions and tool descriptions explicitly keep agents from replacing
    /// native repository search/read tools with `vault_*`.
    #[default]
    External,
    /// Vault mounts knowledge-base folders inside the active project/repository
    /// (for example `docs/`, `research/`, or `sources/`). Instructions and tool descriptions
    /// guide agents to use `vault_*` for indexed knowledge retrieval without discouraging calls.
    InRepo,
}

impl McpVaultScope {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::External => "external",
            Self::InRepo => "in-repo",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "external" => Some(Self::External),
            "in-repo" | "in_repo" => Some(Self::InRepo),
            _ => None,
        }
    }
}

impl fmt::Display for McpVaultScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for McpVaultScope {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| format!("unknown vault scope '{}'; expected 'external' or 'in-repo'", s.trim()))
    }
}

/// Canonical non-interfering instructions for the local stdio `kb-rag-agent mcp` server
/// when serving an external knowledge vault (`--vault-scope external`, the default).
pub const MCP_LOCAL_SERVER_INSTRUCTIONS: &str = "Local zero-retention knowledge-vault MCP server (kb-rag-agent). \
Use vault_search, vault_list, vault_grep, vault_read_verified, and vault_status ONLY for the user's external knowledge vault \
(personal Obsidian notes, cross-project architecture specs, research papers, decision logs) — \
NEVER as a replacement for native rg, glob, grep, or read_file inside the active git repository.";

/// Canonical instructions for the local stdio `kb-rag-agent mcp` server when serving a
/// repository-mounted knowledge base (`--vault-scope in-repo`).
pub const MCP_LOCAL_IN_REPO_SERVER_INSTRUCTIONS: &str = "Local zero-retention knowledge-vault MCP server (kb-rag-agent) \
serving a repository-mounted knowledge base. Use vault_search, vault_list, vault_grep, vault_read_verified, and vault_status \
for indexed bilingual BM25/semantic search, YAML frontmatter and point-in-time as_of filtering, wikilink discovery, \
and verified [E#] line-range citations across the mounted knowledge folders.";

/// Return the default local stdio MCP server `instructions` string for `scope`.
#[must_use]
pub const fn local_server_instructions(scope: McpVaultScope) -> &'static str {
    match scope {
        McpVaultScope::External => MCP_LOCAL_SERVER_INSTRUCTIONS,
        McpVaultScope::InRepo => MCP_LOCAL_IN_REPO_SERVER_INSTRUCTIONS,
    }
}

/// Canonical non-interfering instructions for the remote Streamable HTTP `/mcp` server.
pub const MCP_REMOTE_SERVER_INSTRUCTIONS: &str = "Remote zero-retention knowledge-vault MCP server (KB-RAG). \
Use these vault_* tools ONLY for the user's external knowledge vaults (Obsidian notes, cross-project specs, \
research papers, decision logs) served live via kb-rag-agent — NEVER as a replacement for native rg, glob, \
grep, or read_file inside the active git repository. Draft proposals write strictly inside _staging/*.md with \
review_status: pending and never modify live vault notes.";

/// Extensible tagged evidence locator shared across local stdio MCP, remote `/mcp`, REST `/api/v1/*`,
/// and verified `[E#]` citations.
///
/// Additional additive variants (`Slide`, `MediaTimestamp`, `BlockRef`) can be added
/// without breaking existing clients that inspect `kind`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SourceLocator {
    MarkdownLines {
        path: String,
        start_line: u32,
        end_line: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        snippet_sha256: Option<String>,
    },
    DocumentPage {
        path: String,
        page: u32,
        start_line: u32,
        end_line: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_blake3: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        snippet_sha256: Option<String>,
    },
    DocumentSection {
        path: String,
        section_index: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        heading: Option<String>,
        start_line: u32,
        end_line: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_blake3: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        snippet_sha256: Option<String>,
    },
}

impl SourceLocator {
    /// Construct a line-range locator for a Markdown vault note.
    #[must_use]
    pub fn markdown_lines(
        path: impl Into<String>,
        start_line: u32,
        end_line: u32,
        snippet_sha256: Option<String>,
    ) -> Self {
        Self::MarkdownLines {
            path: path.into(),
            start_line,
            end_line,
            snippet_sha256,
        }
    }

    /// Construct a page-anchored locator for an ingested PDF document.
    #[must_use]
    pub fn document_page(
        path: impl Into<String>,
        page: u32,
        start_line: u32,
        end_line: u32,
        source_blake3: Option<String>,
        snippet_sha256: Option<String>,
    ) -> Self {
        Self::DocumentPage {
            path: path.into(),
            page,
            start_line,
            end_line,
            source_blake3,
            snippet_sha256,
        }
    }

    /// Construct a section-anchored locator for an ingested DOCX document.
    #[must_use]
    pub fn document_section(
        path: impl Into<String>,
        section_index: u32,
        heading: Option<String>,
        start_line: u32,
        end_line: u32,
        source_blake3: Option<String>,
        snippet_sha256: Option<String>,
    ) -> Self {
        Self::DocumentSection {
            path: path.into(),
            section_index,
            heading,
            start_line,
            end_line,
            source_blake3,
            snippet_sha256,
        }
    }

    /// Returns the vault-relative path referenced by this locator.
    #[must_use]
    pub fn path(&self) -> &str {
        match self {
            Self::MarkdownLines { path, .. } | Self::DocumentPage { path, .. } | Self::DocumentSection { path, .. } => {
                path.as_str()
            }
        }
    }

    /// Returns the 1-based inclusive start line referenced by this locator.
    #[must_use]
    pub const fn start_line(&self) -> u32 {
        match self {
            Self::MarkdownLines { start_line, .. }
            | Self::DocumentPage { start_line, .. }
            | Self::DocumentSection { start_line, .. } => *start_line,
        }
    }

    /// Returns the 1-based inclusive end line referenced by this locator.
    #[must_use]
    pub const fn end_line(&self) -> u32 {
        match self {
            Self::MarkdownLines { end_line, .. }
            | Self::DocumentPage { end_line, .. }
            | Self::DocumentSection { end_line, .. } => *end_line,
        }
    }

    /// Returns the optional cryptographic BLAKE3 hash of the underlying binary source document.
    #[must_use]
    pub fn source_blake3(&self) -> Option<&str> {
        match self {
            Self::MarkdownLines { .. } => None,
            Self::DocumentPage { source_blake3, .. } | Self::DocumentSection { source_blake3, .. } => {
                source_blake3.as_deref()
            }
        }
    }

    /// Returns the optional SHA-256 digest of the verbatim snippet.
    #[must_use]
    pub fn snippet_sha256(&self) -> Option<&str> {
        match self {
            Self::MarkdownLines { snippet_sha256, .. }
            | Self::DocumentPage { snippet_sha256, .. }
            | Self::DocumentSection { snippet_sha256, .. } => snippet_sha256.as_deref(),
        }
    }

    /// Formats the compact human- and LLM-readable locator string:
    /// - `MarkdownLines`: `<path>:<start_line>-<end_line>`
    /// - `DocumentPage`: `<path>#page=<page>:<start_line>-<end_line>`
    /// - `DocumentSection`: `<path>#section=<section_index>:<start_line>-<end_line>`
    #[must_use]
    pub fn format_compact(&self) -> String {
        match self {
            Self::MarkdownLines {
                path,
                start_line,
                end_line,
                ..
            } => format!("{path}:{start_line}-{end_line}"),
            Self::DocumentPage {
                path,
                page,
                start_line,
                end_line,
                ..
            } => format!("{path}#page={page}:{start_line}-{end_line}"),
            Self::DocumentSection {
                path,
                section_index,
                start_line,
                end_line,
                ..
            } => format!("{path}#section={section_index}:{start_line}-{end_line}"),
        }
    }

    /// Formats a deterministic `[E#]` citation locator string (e.g. `[E1] notes/spec.md:10-25`).
    #[must_use]
    pub fn format_citation(&self, evidence_id: &str) -> String {
        let trimmed = evidence_id.trim();
        let clean_id = trimmed.strip_prefix('[').unwrap_or(trimmed);
        let clean_id = clean_id.strip_suffix(']').unwrap_or(clean_id).trim();
        format!("[{clean_id}] {}", self.format_compact())
    }
}

/// Granular API and MCP permission scopes enforced across OAuth 2.1 access tokens and scoped PATs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ApiScope {
    #[serde(rename = "vaults:read")]
    VaultsRead,
    #[serde(rename = "notes:search")]
    NotesSearch,
    #[serde(rename = "notes:read")]
    NotesRead,
    #[serde(rename = "chat:ask")]
    ChatAsk,
    #[serde(rename = "chat:manage")]
    ChatManage,
    #[serde(rename = "staging:write")]
    StagingWrite,
    #[serde(rename = "vaults:manage")]
    VaultsManage,
}

impl ApiScope {
    /// Complete ordered list of all supported scopes.
    pub const ALL: &'static [Self] = &[
        Self::VaultsRead,
        Self::NotesSearch,
        Self::NotesRead,
        Self::ChatAsk,
        Self::ChatManage,
        Self::StagingWrite,
        Self::VaultsManage,
    ];

    /// Conservative read-only + cited Q&A default scope bundle.
    pub const READ_ONLY_DEFAULTS: &'static [Self] =
        &[Self::VaultsRead, Self::NotesSearch, Self::NotesRead, Self::ChatAsk];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VaultsRead => "vaults:read",
            Self::NotesSearch => "notes:search",
            Self::NotesRead => "notes:read",
            Self::ChatAsk => "chat:ask",
            Self::ChatManage => "chat:manage",
            Self::StagingWrite => "staging:write",
            Self::VaultsManage => "vaults:manage",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "vaults:read" => Some(Self::VaultsRead),
            "notes:search" => Some(Self::NotesSearch),
            "notes:read" => Some(Self::NotesRead),
            "chat:ask" => Some(Self::ChatAsk),
            "chat:manage" => Some(Self::ChatManage),
            "staging:write" => Some(Self::StagingWrite),
            "vaults:manage" => Some(Self::VaultsManage),
            _ => None,
        }
    }

    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::VaultsRead => "List accessible vaults and inspect live agent connection status",
            Self::NotesSearch => "Search, grep, and list allowed notes in external knowledge vaults",
            Self::NotesRead => "Read bounded verbatim note line ranges with [E#] locators and hashes",
            Self::ChatAsk => "Run grounded multi-hop verified Q&A returning [E#] citations and trace IDs",
            Self::ChatManage => "List and inspect recent conversation threads and citation traces",
            Self::StagingWrite => "Propose human-reviewed Markdown drafts strictly inside _staging/*.md",
            Self::VaultsManage => "Create/update vault metadata or revoke connected agents",
        }
    }

    /// Validate and deduplicate a list of scope strings into canonical order.
    pub fn parse_list<S: AsRef<str>>(raw_scopes: &[S]) -> Result<Vec<Self>, String> {
        let mut set = BTreeSet::new();
        for raw in raw_scopes {
            let trimmed = raw.as_ref().trim();
            if trimmed.is_empty() {
                continue;
            }
            let scope = Self::parse(trimmed).ok_or_else(|| format!("unknown scope '{trimmed}'"))?;
            set.insert(scope);
        }
        if set.is_empty() {
            return Err("at least one valid scope is required".to_owned());
        }
        Ok(set.into_iter().collect())
    }

    /// Parse an RFC 6749 space-delimited `scope` parameter into canonical deduplicated scopes.
    pub fn parse_oauth_scope_string(raw: &str) -> Result<Vec<Self>, String> {
        let tokens: Vec<&str> = raw.split_whitespace().collect();
        Self::parse_list(&tokens)
    }

    /// Format scopes into an RFC 6749 space-delimited `scope` string.
    #[must_use]
    pub fn format_oauth_scope_string(scopes: &[Self]) -> String {
        let set: BTreeSet<Self> = scopes.iter().copied().collect();
        set.into_iter().map(Self::as_str).collect::<Vec<_>>().join(" ")
    }
}

impl fmt::Display for ApiScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ApiScope {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| format!("unknown scope '{}'", s.trim()))
    }
}

/// Static descriptor for a canonical MCP tool, including its required [`ApiScope`] and MCP annotations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct McpToolMetadata {
    pub name: &'static str,
    pub required_scope: ApiScope,
    pub read_only: bool,
    pub destructive: bool,
    pub idempotent: bool,
    pub description: &'static str,
}

impl McpToolMetadata {
    /// Returns standard MCP tool `annotations` object for `tools/list`.
    #[must_use]
    pub fn annotations_json(&self) -> Value {
        json!({
            "readOnlyHint": self.read_only,
            "destructiveHint": self.destructive,
            "idempotentHint": self.idempotent,
            "openWorldHint": false
        })
    }
}

/// Canonical metadata for the 5 local stdio MCP tools exposed by `kb-rag-agent mcp`
/// in default `external` vault scope.
pub const LOCAL_STDIO_TOOLS: &[McpToolMetadata] = &[
    McpToolMetadata {
        name: TOOL_VAULT_SEARCH,
        required_scope: ApiScope::NotesSearch,
        read_only: true,
        destructive: false,
        idempotent: true,
        description: "Search the user's EXTERNAL personal knowledge vault (Obsidian notes, cross-project specs, research papers, filings, decision logs) using hybrid bilingual BM25, quantized semantic embeddings + RRF, heading/tag/alias matching, and wikilink graph ranking, with optional structured frontmatter metadata partitioning and point-in-time as_of filtering. Use ONLY for out-of-workspace knowledge vaults — NEVER as a replacement for native rg/glob/grep inside the active git repository. Returns compact ranked hits with file_path, title, matched headings/tags, match reasons, and exact start_line..end_line snippet previews ready for vault_read_verified.",
    },
    McpToolMetadata {
        name: TOOL_VAULT_LIST,
        required_scope: ApiScope::NotesSearch,
        read_only: true,
        destructive: false,
        idempotent: true,
        description: "List indexed notes and folders inside the user's EXTERNAL knowledge vault with optional path_prefix (or prefix), tag, structured YAML frontmatter, and point-in-time as_of filtering. Use ONLY for out-of-workspace knowledge vaults — NEVER as a replacement for native glob/ls inside the active git repository.",
    },
    McpToolMetadata {
        name: TOOL_VAULT_GREP,
        required_scope: ApiScope::NotesSearch,
        read_only: true,
        destructive: false,
        idempotent: true,
        description: "Run exact literal or bounded Rust regex grep across indexed notes in the user's EXTERNAL knowledge vault with optional path_prefix, tag, structured YAML frontmatter, and point-in-time as_of filtering. Use ONLY for out-of-workspace knowledge vaults — NEVER as a replacement for native rg/grep inside the active git repository.",
    },
    McpToolMetadata {
        name: TOOL_VAULT_READ_VERIFIED,
        required_scope: ApiScope::NotesRead,
        read_only: true,
        destructive: false,
        idempotent: true,
        description: "Read a bounded line range from an allowed note in the user's EXTERNAL knowledge vault and return verbatim numbered lines plus a deterministic [E#] locator (path:start-end) and SHA-256 + BLAKE3 snippet hashes for mechanical quote verification. Use ONLY for external knowledge vault notes (typically discovered via vault_search, vault_list, or vault_grep) — NEVER to replace native read_file inside the active git repository. Enforces secret-file exclusion (.env, *.pem, *.key, *secret*), _staging/ exclusion, and path-traversal protection.",
    },
    McpToolMetadata {
        name: TOOL_VAULT_STATUS,
        required_scope: ApiScope::VaultsRead,
        read_only: true,
        destructive: false,
        idempotent: true,
        description: "Return lightweight zero-content metadata for the linked EXTERNAL knowledge vault (vault root, indexed note count, attachment count, revision, excluded secret-file count, staging-file count, and watcher state) with zero note bodies. Use to verify external knowledge vault availability and freshness — not for active git repository status.",
    },
];

/// Canonical metadata for the 5 local stdio MCP tools exposed by `kb-rag-agent mcp`
/// in `in-repo` vault scope (repository-mounted knowledge bases).
pub const LOCAL_STDIO_IN_REPO_TOOLS: &[McpToolMetadata] = &[
    McpToolMetadata {
        name: TOOL_VAULT_SEARCH,
        required_scope: ApiScope::NotesSearch,
        read_only: true,
        destructive: false,
        idempotent: true,
        description: "Search the mounted knowledge base (docs, research notes, papers, filings, transcripts, decision logs) using hybrid bilingual BM25, quantized semantic embeddings + RRF, heading/tag/alias matching, and wikilink graph ranking, with optional structured frontmatter metadata partitioning and point-in-time as_of filtering. Returns compact ranked hits with file_path, title, matched headings/tags, match reasons, and exact start_line..end_line snippet previews ready for vault_read_verified.",
    },
    McpToolMetadata {
        name: TOOL_VAULT_LIST,
        required_scope: ApiScope::NotesSearch,
        read_only: true,
        destructive: false,
        idempotent: true,
        description: "List indexed notes and folders inside the mounted knowledge base with optional path_prefix (or prefix), tag, structured YAML frontmatter, and point-in-time as_of filtering.",
    },
    McpToolMetadata {
        name: TOOL_VAULT_GREP,
        required_scope: ApiScope::NotesSearch,
        read_only: true,
        destructive: false,
        idempotent: true,
        description: "Run exact literal or bounded Rust regex grep across indexed notes in the mounted knowledge base with optional path_prefix, tag, structured YAML frontmatter, and point-in-time as_of filtering.",
    },
    McpToolMetadata {
        name: TOOL_VAULT_READ_VERIFIED,
        required_scope: ApiScope::NotesRead,
        read_only: true,
        destructive: false,
        idempotent: true,
        description: "Read a bounded line range from an allowed note in the mounted knowledge base and return verbatim numbered lines plus a deterministic [E#] locator (path:start-end) and SHA-256 + BLAKE3 snippet hashes for mechanical quote verification. Enforces secret-file exclusion (.env, *.pem, *.key, *secret*), _staging/ exclusion, and path-traversal protection.",
    },
    McpToolMetadata {
        name: TOOL_VAULT_STATUS,
        required_scope: ApiScope::VaultsRead,
        read_only: true,
        destructive: false,
        idempotent: true,
        description: "Return lightweight zero-content metadata for the mounted knowledge base (vault root, indexed note count, attachment count, revision, excluded secret-file count, staging-file count, and watcher state) with zero note bodies.",
    },
];

/// Return the canonical local stdio MCP tool metadata slice for `scope`.
#[must_use]
pub const fn local_stdio_tools_for_scope(scope: McpVaultScope) -> &'static [McpToolMetadata] {
    match scope {
        McpVaultScope::External => LOCAL_STDIO_TOOLS,
        McpVaultScope::InRepo => LOCAL_STDIO_IN_REPO_TOOLS,
    }
}

/// Canonical metadata for remote Streamable HTTP `/mcp` tools, dynamically filtered by token scopes.
pub const REMOTE_MCP_TOOLS: &[McpToolMetadata] = &[
    McpToolMetadata {
        name: TOOL_VAULT_STATUS,
        required_scope: ApiScope::VaultsRead,
        read_only: true,
        destructive: false,
        idempotent: true,
        description: "List accessible EXTERNAL knowledge vaults or inspect a specific vault's live kb-rag-agent tunnel status, revision, and file counts with zero note bodies. Use ONLY for external KB-RAG knowledge vaults — not for active git repository status.",
    },
    McpToolMetadata {
        name: TOOL_VAULT_LIST,
        required_scope: ApiScope::NotesSearch,
        read_only: true,
        destructive: false,
        idempotent: true,
        description: "List notes and folders inside an EXTERNAL KB-RAG knowledge vault with optional path_prefix or tag filtering. Use ONLY for external knowledge vaults — NEVER to replace native glob/ls in the active git repository.",
    },
    McpToolMetadata {
        name: TOOL_VAULT_SEARCH,
        required_scope: ApiScope::NotesSearch,
        read_only: true,
        destructive: false,
        idempotent: true,
        description: "Search an EXTERNAL KB-RAG knowledge vault over the live zero-retention tunnel using bilingual BM25, quantized semantic embeddings + RRF, heading/tag/alias matching, and wikilink ranking, with optional structured frontmatter metadata partitioning and point-in-time as_of filtering. Use ONLY for external knowledge vaults — NEVER as a replacement for native rg/grep inside the active git repository.",
    },
    McpToolMetadata {
        name: TOOL_VAULT_GREP,
        required_scope: ApiScope::NotesSearch,
        read_only: true,
        destructive: false,
        idempotent: true,
        description: "Run exact or regex text grep across an EXTERNAL KB-RAG knowledge vault over the live tunnel. Use ONLY for external knowledge vaults — NEVER as a replacement for native rg/grep inside the active git repository.",
    },
    McpToolMetadata {
        name: TOOL_VAULT_READ_VERIFIED,
        required_scope: ApiScope::NotesRead,
        read_only: true,
        destructive: false,
        idempotent: true,
        description: "Read a bounded verbatim line range from an allowed note in an EXTERNAL KB-RAG knowledge vault with a typed SourceLocator, deterministic [E#] citation tag, and SHA-256 + BLAKE3 snippet digests. Use ONLY for external knowledge vaults — NEVER to replace native read_file inside the active git repository.",
    },
    McpToolMetadata {
        name: TOOL_VAULT_ASK,
        required_scope: ApiScope::ChatAsk,
        read_only: true,
        destructive: false,
        idempotent: false,
        description: "Ask a natural-language question over an EXTERNAL KB-RAG knowledge vault and receive a Read-Ledger verified answer with inline [E#] citations, grounding status (grounded|partial|abstained), and trace_id.",
    },
    McpToolMetadata {
        name: TOOL_VAULT_THREADS,
        required_scope: ApiScope::ChatManage,
        read_only: true,
        destructive: false,
        idempotent: true,
        description: "List recent Q&A conversation threads or inspect one thread's answers, citations, and trace metadata for an EXTERNAL KB-RAG knowledge vault (zero raw note bodies).",
    },
    McpToolMetadata {
        name: TOOL_VAULT_PROPOSE_STAGING_DRAFT,
        required_scope: ApiScope::StagingWrite,
        read_only: false,
        destructive: false,
        idempotent: false,
        description: "Propose a human-reviewed Markdown draft strictly inside _staging/<filename>.md on the connected EXTERNAL KB-RAG knowledge vault with mandatory review_status: pending YAML frontmatter. Never modifies live vault notes.",
    },
];

/// Build the exact `tools/list` JSON array for local stdio `kb-rag-agent mcp`
/// using the default `external` vault scope.
#[must_use]
pub fn local_stdio_tool_definitions() -> Value {
    local_stdio_tool_definitions_for_scope(McpVaultScope::External)
}

/// Build the exact `tools/list` JSON array for local stdio `kb-rag-agent mcp` for a given [`McpVaultScope`].
#[must_use]
pub fn local_stdio_tool_definitions_for_scope(scope: McpVaultScope) -> Value {
    let tools = local_stdio_tools_for_scope(scope);
    let search = &tools[0];
    let list = &tools[1];
    let grep = &tools[2];
    let read_verified = &tools[3];
    let status = &tools[4];

    json!([
        {
            "name": search.name,
            "description": search.description,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Search query (supports English, Simplified/Traditional Chinese, phrases, keywords, or technical terms)."
                    },
                    "path_prefix": {
                        "type": "string",
                        "description": "Optional vault-relative folder prefix filter (e.g. 'specs/' or 'research/rag'). Path traversal and excluded directories are rejected."
                    },
                    "tag": {
                        "type": "string",
                        "description": "Optional tag filter (with or without leading '#', case-insensitive)."
                    },
                    "frontmatter": search_frontmatter_property_schema(),
                    "as_of": search_as_of_property_schema(),
                    "as_of_field": search_as_of_field_property_schema(),
                    "strict_as_of": search_strict_as_of_property_schema(),
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 20,
                        "default": 8,
                        "description": "Maximum ranked notes to return (default 8, capped at 20)."
                    }
                },
                "required": ["query"],
                "additionalProperties": false
            },
            "annotations": search.annotations_json()
        },
        {
            "name": list.name,
            "description": list.description,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path_prefix": {
                        "type": "string",
                        "description": "Optional vault-relative folder prefix filter (e.g. 'specs/' or 'research/rag'). Path traversal and excluded directories are rejected."
                    },
                    "prefix": {
                        "type": "string",
                        "description": "Optional alias for 'path_prefix' matching remote /mcp vault_list."
                    },
                    "tag": {
                        "type": "string",
                        "description": "Optional tag filter (with or without leading '#', case-insensitive)."
                    },
                    "frontmatter": search_frontmatter_property_schema(),
                    "as_of": search_as_of_property_schema(),
                    "as_of_field": search_as_of_field_property_schema(),
                    "strict_as_of": search_strict_as_of_property_schema(),
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 200,
                        "default": 40,
                        "description": "Maximum notes to return (default 40, capped at 200)."
                    }
                },
                "additionalProperties": false
            },
            "annotations": list.annotations_json()
        },
        {
            "name": grep.name,
            "description": grep.description,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "pattern": {
                        "type": "string",
                        "description": "Exact literal substring (when literal=true) or bounded Rust regex pattern (default) to match across indexed vault notes."
                    },
                    "literal": {
                        "type": "boolean",
                        "default": false,
                        "description": "When true, match 'pattern' as a literal string rather than a regular expression (default false)."
                    },
                    "case_sensitive": {
                        "type": "boolean",
                        "default": false,
                        "description": "When true, perform case-sensitive matching (default false)."
                    },
                    "path_prefix": {
                        "type": "string",
                        "description": "Optional vault-relative folder prefix filter (e.g. 'specs/' or 'research/rag'). Path traversal and excluded directories are rejected."
                    },
                    "tag": {
                        "type": "string",
                        "description": "Optional tag filter (with or without leading '#', case-insensitive)."
                    },
                    "frontmatter": search_frontmatter_property_schema(),
                    "as_of": search_as_of_property_schema(),
                    "as_of_field": search_as_of_field_property_schema(),
                    "strict_as_of": search_strict_as_of_property_schema(),
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 50,
                        "default": 25,
                        "description": "Maximum matching lines to return (default 25, capped at 50)."
                    }
                },
                "required": ["pattern"],
                "additionalProperties": false
            },
            "annotations": grep.annotations_json()
        },
        {
            "name": read_verified.name,
            "description": read_verified.description,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Vault-relative path to the Markdown note (e.g. 'architecture/mcp.md')."
                    },
                    "start_line": {
                        "type": "integer",
                        "minimum": 1,
                        "default": 1,
                        "description": "1-based inclusive start line number (default 1)."
                    },
                    "end_line": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "1-based inclusive end line number (defaults to start_line + 99; capped at 200 lines per call)."
                    },
                    "evidence_id": {
                        "type": "string",
                        "description": "Optional evidence tag such as 'E1' or 'E2' (defaults to 'E1') for formatting the deterministic [E#] locator."
                    }
                },
                "required": ["path"],
                "additionalProperties": false
            },
            "annotations": read_verified.annotations_json()
        },
        {
            "name": status.name,
            "description": status.description,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "refresh": {
                        "type": "boolean",
                        "default": false,
                        "description": "When true, trigger an immediate incremental rescan on disk before returning vault metadata."
                    }
                },
                "additionalProperties": false
            },
            "annotations": status.annotations_json()
        }
    ])
}

/// Build the remote `/mcp` `tools/list` entries dynamically filtered to `granted_scopes`.
#[must_use]
pub fn remote_tool_definitions_for_scopes(granted_scopes: &[ApiScope]) -> Vec<Value> {
    REMOTE_MCP_TOOLS
        .iter()
        .filter(|meta| granted_scopes.contains(&meta.required_scope))
        .map(|meta| {
            json!({
                "name": meta.name,
                "description": meta.description,
                "inputSchema": remote_tool_input_schema(meta.name),
                "annotations": meta.annotations_json()
            })
        })
        .collect()
}

/// Look up canonical remote MCP tool metadata by tool name.
#[must_use]
pub fn find_remote_tool(name: &str) -> Option<&'static McpToolMetadata> {
    REMOTE_MCP_TOOLS.iter().find(|meta| meta.name == name)
}

fn remote_tool_input_schema(tool_name: &str) -> Value {
    match tool_name {
        TOOL_VAULT_STATUS => json!({
            "type": "object",
            "properties": {
                "vault_id": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Optional vault ID to inspect; omit to list all accessible vaults."
                }
            },
            "additionalProperties": false
        }),
        TOOL_VAULT_LIST => json!({
            "type": "object",
            "properties": {
                "vault_id": { "type": "integer", "minimum": 1 },
                "prefix": { "type": "string" },
                "tag": { "type": "string" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 200 }
            },
            "required": ["vault_id"],
            "additionalProperties": false
        }),
        TOOL_VAULT_SEARCH => json!({
            "type": "object",
            "properties": {
                "vault_id": { "type": "integer", "minimum": 1 },
                "query": { "type": "string" },
                "path_prefix": { "type": "string" },
                "tag": { "type": "string" },
                "frontmatter": search_frontmatter_property_schema(),
                "as_of": search_as_of_property_schema(),
                "as_of_field": search_as_of_field_property_schema(),
                "strict_as_of": search_strict_as_of_property_schema(),
                "limit": { "type": "integer", "minimum": 1, "maximum": 50 }
            },
            "required": ["vault_id", "query"],
            "additionalProperties": false
        }),
        TOOL_VAULT_GREP => json!({
            "type": "object",
            "properties": {
                "vault_id": { "type": "integer", "minimum": 1 },
                "pattern": { "type": "string" },
                "literal": { "type": "boolean", "default": false },
                "case_sensitive": { "type": "boolean", "default": false },
                "path_prefix": { "type": "string" },
                "tag": { "type": "string" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 50 }
            },
            "required": ["vault_id", "pattern"],
            "additionalProperties": false
        }),
        TOOL_VAULT_READ_VERIFIED => json!({
            "type": "object",
            "properties": {
                "vault_id": { "type": "integer", "minimum": 1 },
                "path": { "type": "string" },
                "heading": { "type": "string" },
                "start_line": { "type": "integer", "minimum": 1 },
                "end_line": { "type": "integer", "minimum": 1 },
                "evidence_id": { "type": "string" }
            },
            "required": ["vault_id", "path"],
            "additionalProperties": false
        }),
        TOOL_VAULT_ASK => json!({
            "type": "object",
            "properties": {
                "vault_id": { "type": "integer", "minimum": 1 },
                "query": { "type": "string" },
                "conversation_id": { "type": "integer", "minimum": 1 },
                "path_prefix": { "type": "string" },
                "tag": { "type": "string" },
                "strict_verify": { "type": "boolean", "default": false }
            },
            "required": ["vault_id", "query"],
            "additionalProperties": false
        }),
        TOOL_VAULT_THREADS => json!({
            "type": "object",
            "properties": {
                "vault_id": { "type": "integer", "minimum": 1 },
                "conversation_id": { "type": "integer", "minimum": 1 },
                "limit": { "type": "integer", "minimum": 1, "maximum": 50 }
            },
            "required": ["vault_id"],
            "additionalProperties": false
        }),
        TOOL_VAULT_PROPOSE_STAGING_DRAFT => json!({
            "type": "object",
            "properties": {
                "vault_id": { "type": "integer", "minimum": 1 },
                "filename": {
                    "type": "string",
                    "description": "Relative Markdown filename under _staging/ (e.g. 'architecture-summary.md')."
                },
                "title": { "type": "string" },
                "content_markdown": { "type": "string" },
                "overwrite": { "type": "boolean", "default": false }
            },
            "required": ["vault_id", "filename", "content_markdown"],
            "additionalProperties": false
        }),
        _ => json!({ "type": "object", "additionalProperties": false }),
    }
}

fn search_frontmatter_property_schema() -> Value {
    json!({
        "type": "array",
        "description": "Optional structured YAML frontmatter metadata partition filters applied BEFORE BM25, semantic embeddings, RRF, and PPR (e.g. [{\"key\":\"company\",\"op\":\"eq\",\"value\":\"AAPL\"}]).",
        "items": {
            "type": "object",
            "properties": {
                "key": {
                    "type": "string",
                    "description": "Frontmatter field key (dot-notation supported for nested maps)."
                },
                "op": {
                    "type": "string",
                    "enum": ["eq", "ne", "contains", "in", "gt", "gte", "lt", "lte", "exists", "not_exists"],
                    "default": "eq",
                    "description": "Comparison operator (default 'eq')."
                },
                "value": {
                    "description": "Comparison value (required for all ops except 'exists' and 'not_exists')."
                }
            },
            "required": ["key"],
            "additionalProperties": false
        }
    })
}

fn search_as_of_property_schema() -> Value {
    json!({
        "type": "string",
        "description": "Optional point-in-time cutoff timestamp (YYYY-MM-DD, YYYY-MM, YYYY, or RFC3339). Fail-closed: excludes undated notes, notes with timestamp > as_of (coarse note dates expand to end-of-period), notes with superseded_at <= as_of, and notes with valid_until < as_of (inclusive of valid_until) across BM25, semantic search, outlinks, and PPR."
    })
}

fn search_as_of_field_property_schema() -> Value {
    json!({
        "type": "string",
        "description": "Optional frontmatter timestamp key for as_of (requires as_of). Defaults to the first present key among known_at_ts, effective_date, published_at, published, upload_date, date, updated, created, year, or file updated_at (unless strict_as_of or --as-of-no-mtime-fallback is enabled)."
    })
}

fn search_strict_as_of_property_schema() -> Value {
    json!({
        "type": "boolean",
        "default": false,
        "description": "Optional strict point-in-time flag (requires as_of). When true, fails closed and excludes notes lacking explicit frontmatter timestamps instead of falling back to mutable filesystem mtime (updated_at)."
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_locator_tagged_json_and_compact_formatting() {
        let loc = SourceLocator::markdown_lines("specs/auth.md", 12, 24, Some("abc123".to_owned()));
        let encoded = serde_json::to_value(&loc).expect("serialize SourceLocator");
        assert_eq!(
            encoded,
            json!({
                "kind": "markdown_lines",
                "path": "specs/auth.md",
                "start_line": 12,
                "end_line": 24,
                "snippet_sha256": "abc123"
            })
        );
        let decoded: SourceLocator = serde_json::from_value(encoded).expect("deserialize SourceLocator");
        assert_eq!(decoded, loc);
        assert_eq!(loc.path(), "specs/auth.md");
        assert_eq!(loc.format_compact(), "specs/auth.md:12-24");
        assert_eq!(loc.format_citation("E2"), "[E2] specs/auth.md:12-24");
        assert_eq!(loc.format_citation("[E3]"), "[E3] specs/auth.md:12-24");
        assert_eq!(loc.format_citation("[E4"), "[E4] specs/auth.md:12-24");
        assert_eq!(loc.format_citation("E5]"), "[E5] specs/auth.md:12-24");

        let page_loc = SourceLocator::document_page(
            "papers/attention.pdf",
            4,
            18,
            32,
            Some("b3hash".to_owned()),
            Some("sha256hex".to_owned()),
        );
        let page_encoded = serde_json::to_value(&page_loc).expect("serialize DocumentPage");
        assert_eq!(
            page_encoded,
            json!({
                "kind": "document_page",
                "path": "papers/attention.pdf",
                "page": 4,
                "start_line": 18,
                "end_line": 32,
                "source_blake3": "b3hash",
                "snippet_sha256": "sha256hex"
            })
        );
        let page_decoded: SourceLocator = serde_json::from_value(page_encoded).expect("deserialize DocumentPage");
        assert_eq!(page_decoded, page_loc);
        assert_eq!(page_loc.path(), "papers/attention.pdf");
        assert_eq!(page_loc.start_line(), 18);
        assert_eq!(page_loc.end_line(), 32);
        assert_eq!(page_loc.source_blake3(), Some("b3hash"));
        assert_eq!(page_loc.snippet_sha256(), Some("sha256hex"));
        assert_eq!(page_loc.format_compact(), "papers/attention.pdf#page=4:18-32");
        assert_eq!(page_loc.format_citation("E1"), "[E1] papers/attention.pdf#page=4:18-32");

        let sec_loc = SourceLocator::document_section(
            "contracts/msa.docx",
            3,
            Some("Limitation of Liability".to_owned()),
            40,
            55,
            Some("docxhash".to_owned()),
            None,
        );
        let sec_encoded = serde_json::to_value(&sec_loc).expect("serialize DocumentSection");
        assert_eq!(
            sec_encoded,
            json!({
                "kind": "document_section",
                "path": "contracts/msa.docx",
                "section_index": 3,
                "heading": "Limitation of Liability",
                "start_line": 40,
                "end_line": 55,
                "source_blake3": "docxhash"
            })
        );
        let sec_decoded: SourceLocator = serde_json::from_value(sec_encoded).expect("deserialize DocumentSection");
        assert_eq!(sec_decoded, sec_loc);
        assert_eq!(sec_loc.path(), "contracts/msa.docx");
        assert_eq!(sec_loc.format_compact(), "contracts/msa.docx#section=3:40-55");
        assert_eq!(sec_loc.format_citation("E3"), "[E3] contracts/msa.docx#section=3:40-55");
    }

    #[test]
    fn api_scope_roundtrips_all_seven_scopes() {
        assert_eq!(ApiScope::ALL.len(), 7);
        for &scope in ApiScope::ALL {
            let s = scope.as_str();
            assert_eq!(ApiScope::parse(s), Some(scope));
            assert_eq!(s.parse::<ApiScope>().unwrap(), scope);
            let serialized = serde_json::to_string(&scope).unwrap();
            assert_eq!(serialized, format!("\"{s}\""));
            let deserialized: ApiScope = serde_json::from_str(&serialized).unwrap();
            assert_eq!(deserialized, scope);
            assert!(!scope.description().is_empty());
        }

        let parsed = ApiScope::parse_oauth_scope_string("notes:read vaults:read notes:read").unwrap();
        assert_eq!(parsed, vec![ApiScope::VaultsRead, ApiScope::NotesRead]);
        assert_eq!(ApiScope::format_oauth_scope_string(&parsed), "vaults:read notes:read");

        assert!(ApiScope::parse_oauth_scope_string("").is_err());
        assert!(ApiScope::parse_oauth_scope_string("notes:delete").is_err());
    }

    #[test]
    fn remote_tool_definitions_filter_strictly_by_granted_scopes() {
        let search_only = remote_tool_definitions_for_scopes(&[ApiScope::NotesSearch]);
        let names: Vec<&str> = search_only.iter().map(|v| v["name"].as_str().unwrap()).collect();
        assert_eq!(names, vec![TOOL_VAULT_LIST, TOOL_VAULT_SEARCH, TOOL_VAULT_GREP]);

        let staging_only = remote_tool_definitions_for_scopes(&[ApiScope::StagingWrite]);
        let staging_names: Vec<&str> = staging_only.iter().map(|v| v["name"].as_str().unwrap()).collect();
        assert_eq!(staging_names, vec![TOOL_VAULT_PROPOSE_STAGING_DRAFT]);

        let local = local_stdio_tool_definitions();
        let local_names: Vec<&str> = local
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            local_names,
            vec![
                TOOL_VAULT_SEARCH,
                TOOL_VAULT_LIST,
                TOOL_VAULT_GREP,
                TOOL_VAULT_READ_VERIFIED,
                TOOL_VAULT_STATUS,
            ]
        );
    }

    #[test]
    fn local_stdio_vault_scope_controls_instructions_and_tool_descriptions() {
        assert_eq!(McpVaultScope::default(), McpVaultScope::External);
        assert_eq!("external".parse::<McpVaultScope>().unwrap(), McpVaultScope::External);
        assert_eq!("in-repo".parse::<McpVaultScope>().unwrap(), McpVaultScope::InRepo);
        assert_eq!("in_repo".parse::<McpVaultScope>().unwrap(), McpVaultScope::InRepo);
        assert!("unknown".parse::<McpVaultScope>().is_err());

        assert!(local_server_instructions(McpVaultScope::External).contains("NEVER as a replacement for native rg"));
        assert!(!local_server_instructions(McpVaultScope::InRepo).contains("NEVER as a replacement"));

        let ext_tools = local_stdio_tool_definitions_for_scope(McpVaultScope::External);
        for tool in ext_tools.as_array().unwrap() {
            let desc = tool["description"].as_str().unwrap();
            assert!(
                desc.contains("EXTERNAL"),
                "external scope tool {} must say EXTERNAL",
                tool["name"]
            );
        }

        let in_repo_tools = local_stdio_tool_definitions_for_scope(McpVaultScope::InRepo);
        let in_repo_names: Vec<&str> = in_repo_tools
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            in_repo_names,
            vec![
                TOOL_VAULT_SEARCH,
                TOOL_VAULT_LIST,
                TOOL_VAULT_GREP,
                TOOL_VAULT_READ_VERIFIED,
                TOOL_VAULT_STATUS,
            ]
        );
        for tool in in_repo_tools.as_array().unwrap() {
            let desc = tool["description"].as_str().unwrap();
            assert!(
                !desc.contains("EXTERNAL") && !desc.contains("NEVER as a replacement"),
                "in-repo scope tool {} must not discourage in-repo usage: {desc}",
                tool["name"]
            );
        }
    }

    #[test]
    fn remote_vault_search_schema_exposes_frontmatter_and_as_of_filters() {
        let local_tools = local_stdio_tool_definitions();
        let local_search = local_tools
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == TOOL_VAULT_SEARCH)
            .expect("local vault_search tool");

        let remote_tools = remote_tool_definitions_for_scopes(&[ApiScope::NotesSearch]);
        let remote_search = remote_tools
            .iter()
            .find(|t| t["name"] == TOOL_VAULT_SEARCH)
            .expect("remote vault_search tool");

        let local_props = &local_search["inputSchema"]["properties"];
        let remote_props = &remote_search["inputSchema"]["properties"];

        for key in ["frontmatter", "as_of", "as_of_field", "strict_as_of"] {
            assert!(
                remote_props.get(key).is_some(),
                "remote vault_search schema missing '{key}'"
            );
            assert_eq!(
                remote_props[key], local_props[key],
                "remote and local vault_search schema drifted for '{key}'"
            );
        }
        assert_eq!(remote_search["inputSchema"]["required"], json!(["vault_id", "query"]));
        assert_eq!(remote_search["inputSchema"]["additionalProperties"], json!(false));
    }
}
