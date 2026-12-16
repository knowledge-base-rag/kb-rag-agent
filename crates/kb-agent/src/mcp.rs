use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result};
use kb_sync::mcp_contract::{
    JSONRPC_INVALID_PARAMS, JSONRPC_INVALID_REQUEST, JSONRPC_METHOD_NOT_FOUND, JSONRPC_PARSE_ERROR,
    MCP_DEFAULT_PROTOCOL_VERSION, MCP_LOCAL_SERVER_INSTRUCTIONS, MCP_SUPPORTED_PROTOCOL_VERSIONS,
    TOOL_VAULT_READ_VERIFIED, TOOL_VAULT_SEARCH, TOOL_VAULT_STATUS, local_stdio_tool_definitions,
};
use kb_sync::tunnel::TunnelFrontmatterFilter;
use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};
use tracing::{debug, warn};

use crate::client::AGENT_VERSION;
use crate::local_index::{OwnedSearchFilters, SearchFilters, SharedVaultIndex};
use crate::scanner::ScanError;

pub const DEFAULT_PROTOCOL_VERSION: &str = MCP_DEFAULT_PROTOCOL_VERSION;
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = MCP_SUPPORTED_PROTOCOL_VERSIONS;
pub const MAX_STDIN_LINE_BYTES: usize = 1024 * 1024;

const SERVER_INSTRUCTIONS: &str = MCP_LOCAL_SERVER_INSTRUCTIONS;

/// Pure-Rust local stdio MCP JSON-RPC 2.0 server backed directly by [`SharedVaultIndex`].
pub struct McpServer {
    index: SharedVaultIndex,
    watcher_active: Arc<AtomicBool>,
    initialized: bool,
}

impl McpServer {
    #[must_use]
    pub fn new(index: SharedVaultIndex, watcher_active: Arc<AtomicBool>) -> Self {
        Self {
            index,
            watcher_active,
            initialized: false,
        }
    }

    /// Process a single newline-delimited JSON-RPC 2.0 frame asynchronously, running query
    /// embeddings for `vault_search` BEFORE acquiring any read lock on [`SharedVaultIndex`].
    pub async fn handle_line_async(&mut self, raw_line: &str) -> Option<Value> {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            return None;
        }

        let payload: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(err) => {
                warn!(error = %err, "failed to parse incoming MCP JSON-RPC frame");
                return Some(jsonrpc_error(
                    Value::Null,
                    JSONRPC_PARSE_ERROR,
                    format!("Parse error: {err}"),
                ));
            }
        };

        self.handle_value_async(payload).await
    }

    /// Process a parsed JSON-RPC 2.0 value asynchronously.
    pub async fn handle_value_async(&mut self, payload: Value) -> Option<Value> {
        if is_vault_search_request(&payload) {
            let obj = payload.as_object().expect("checked object");
            let req_id = obj.get("id").cloned().expect("checked id");
            let params_obj = obj.get("params").and_then(Value::as_object).expect("checked params");
            let empty_args = Map::new();
            let args = match params_obj.get("arguments") {
                None | Some(Value::Null) => &empty_args,
                Some(Value::Object(map)) => map,
                Some(_) => {
                    return Some(jsonrpc_error(
                        req_id,
                        JSONRPC_INVALID_PARAMS,
                        "Invalid params: 'arguments' must be a JSON object",
                    ));
                }
            };
            return Some(jsonrpc_ok(req_id, self.call_vault_search_async(args).await));
        }

        self.handle_value(payload)
    }

    async fn call_vault_search_async(&self, args: &Map<String, Value>) -> Value {
        if let Err(msg) = reject_unknown_args(
            args,
            &[
                "query",
                "path_prefix",
                "tag",
                "frontmatter",
                "as_of",
                "as_of_field",
                "limit",
            ],
        ) {
            return tool_error_result("invalid_args", msg);
        }

        let query = match args.get("query").and_then(Value::as_str) {
            Some(q) if !q.trim().is_empty() => q,
            _ => {
                return tool_error_result("invalid_args", "required string argument 'query' must not be empty");
            }
        };

        let path_prefix = match optional_string_arg(args, "path_prefix") {
            Ok(v) => v,
            Err(msg) => return tool_error_result("invalid_args", msg),
        };
        let tag = match optional_string_arg(args, "tag") {
            Ok(v) => v,
            Err(msg) => return tool_error_result("invalid_args", msg),
        };
        let frontmatter = match optional_frontmatter_filters_arg(args) {
            Ok(v) => v,
            Err(msg) => return tool_error_result("invalid_args", msg),
        };
        let as_of = match optional_string_arg(args, "as_of") {
            Ok(v) => v.map(str::to_owned),
            Err(msg) => return tool_error_result("invalid_args", msg),
        };
        let as_of_field = match optional_string_arg(args, "as_of_field") {
            Ok(v) => v.map(str::to_owned),
            Err(msg) => return tool_error_result("invalid_args", msg),
        };
        let limit = match optional_u32_arg(args, "limit") {
            Ok(v) => v,
            Err(msg) => return tool_error_result("invalid_args", msg),
        };

        if !self.watcher_active.load(Ordering::Relaxed) || self.index.has_mount_error() {
            let idx = self.index.clone();
            match tokio::task::spawn_blocking(move || idx.reload()).await {
                Ok(Ok(_)) => {}
                Ok(Err(ScanError::MountUnavailable(reason))) => {
                    warn!(reason = %reason, "on-demand MCP vault reload hit unavailable mount");
                }
                Ok(Err(ScanError::IgnoreRules(msg))) => {
                    warn!(error = %msg, "on-demand MCP vault reload failed due to invalid ignore rules");
                    return tool_error_result("ignore_rules_error", format!("invalid vault ignore rules: {msg}"));
                }
                Err(err) => {
                    return tool_error_result("internal_error", format!("MCP vault reload panicked: {err}"));
                }
            }
        }

        let filters = OwnedSearchFilters {
            frontmatter,
            as_of,
            as_of_field,
        };
        match self
            .index
            .mcp_search_async_with_filters(query, path_prefix, tag, limit, filters)
            .await
        {
            Ok(result) => tool_json_result(&result),
            Err(err) => tool_error_result(&err.code, &err.message),
        }
    }

    /// Process a single newline-delimited JSON-RPC 2.0 frame.
    ///
    /// Returns `None` for notifications (which must never receive a response) and for blank lines.
    pub fn handle_line(&mut self, raw_line: &str) -> Option<Value> {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            return None;
        }

        let payload: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(err) => {
                warn!(error = %err, "failed to parse incoming MCP JSON-RPC frame");
                return Some(jsonrpc_error(
                    Value::Null,
                    JSONRPC_PARSE_ERROR,
                    format!("Parse error: {err}"),
                ));
            }
        };

        self.handle_value(payload)
    }

    /// Process a parsed JSON-RPC 2.0 value.
    pub fn handle_value(&mut self, payload: Value) -> Option<Value> {
        let Some(obj) = payload.as_object() else {
            return Some(jsonrpc_error(
                Value::Null,
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: expected JSON object",
            ));
        };

        let id = obj.get("id").cloned();

        let is_v2 = obj.get("jsonrpc").and_then(Value::as_str) == Some("2.0");
        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            return Some(jsonrpc_error(
                id.unwrap_or(Value::Null),
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: missing string 'method'",
            ));
        };
        if !is_v2 {
            return Some(jsonrpc_error(
                id.unwrap_or(Value::Null),
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: 'jsonrpc' must be \"2.0\"",
            ));
        }

        let params = obj.get("params");

        // JSON-RPC 2.0 notifications omit `id` and MUST NOT receive a response.
        // Per MCP spec, request `id` MUST be a non-null string or number.
        let req_id = match id {
            None => {
                self.handle_notification(method, params);
                return None;
            }
            Some(v @ (Value::String(_) | Value::Number(_))) => v,
            Some(_) => {
                return Some(jsonrpc_error(
                    Value::Null,
                    JSONRPC_INVALID_REQUEST,
                    "Invalid Request: 'id' must be a string or number",
                ));
            }
        };

        debug!(method, "handling MCP request");
        match method {
            "initialize" => Some(self.handle_initialize(req_id, params)),
            "ping" => Some(jsonrpc_ok(req_id, json!({}))),
            "tools/list" => Some(jsonrpc_ok(req_id, json!({ "tools": tool_definitions() }))),
            "tools/call" => Some(self.handle_tools_call(req_id, params)),
            _ => Some(jsonrpc_error(
                req_id,
                JSONRPC_METHOD_NOT_FOUND,
                format!("Method not found: {method}"),
            )),
        }
    }

    fn handle_notification(&mut self, method: &str, _params: Option<&Value>) {
        match method {
            "notifications/initialized" => {
                self.initialized = true;
                debug!("MCP client completed initialized handshake");
            }
            "notifications/cancelled" => {
                debug!("received MCP cancellation notification");
            }
            "notifications/roots/list_changed" => {
                debug!("received MCP roots/list_changed notification");
            }
            other => {
                debug!(method = other, "ignoring unhandled MCP notification");
            }
        }
    }

    fn handle_initialize(&mut self, id: Value, params: Option<&Value>) -> Value {
        let requested_version = params
            .and_then(Value::as_object)
            .and_then(|p| p.get("protocolVersion"))
            .and_then(Value::as_str);

        let negotiated_version = match requested_version {
            Some(ver) if SUPPORTED_PROTOCOL_VERSIONS.contains(&ver) => ver,
            _ => DEFAULT_PROTOCOL_VERSION,
        };

        jsonrpc_ok(
            id,
            json!({
                "protocolVersion": negotiated_version,
                "capabilities": {
                    "tools": {
                        "listChanged": false
                    }
                },
                "serverInfo": {
                    "name": "kb-rag-agent",
                    "version": AGENT_VERSION
                },
                "instructions": SERVER_INSTRUCTIONS
            }),
        )
    }

    fn handle_tools_call(&mut self, id: Value, params: Option<&Value>) -> Value {
        let Some(params_obj) = params.and_then(Value::as_object) else {
            return jsonrpc_error(
                id,
                JSONRPC_INVALID_PARAMS,
                "Invalid params: expected object with 'name' and optional 'arguments'",
            );
        };

        let Some(tool_name) = params_obj.get("name").and_then(Value::as_str) else {
            return jsonrpc_error(id, JSONRPC_INVALID_PARAMS, "Invalid params: missing string 'name'");
        };

        let empty_args = Map::new();
        let args = match params_obj.get("arguments") {
            None | Some(Value::Null) => &empty_args,
            Some(Value::Object(map)) => map,
            Some(_) => {
                return jsonrpc_error(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "Invalid params: 'arguments' must be a JSON object",
                );
            }
        };

        match tool_name {
            TOOL_VAULT_SEARCH => jsonrpc_ok(id, self.call_vault_search(args)),
            TOOL_VAULT_READ_VERIFIED => jsonrpc_ok(id, self.call_vault_read_verified(args)),
            TOOL_VAULT_STATUS => jsonrpc_ok(id, self.call_vault_status(args)),
            unknown => jsonrpc_error(
                id,
                JSONRPC_INVALID_PARAMS,
                format!(
                    "Unknown tool: '{unknown}'. Available tools: {TOOL_VAULT_SEARCH}, {TOOL_VAULT_READ_VERIFIED}, {TOOL_VAULT_STATUS}"
                ),
            ),
        }
    }

    fn maybe_refresh_if_needed(&self) -> Result<(), Value> {
        if !self.watcher_active.load(Ordering::Relaxed) || self.index.has_mount_error() {
            match self.index.reload() {
                Ok(_) => {}
                Err(ScanError::MountUnavailable(reason)) => {
                    warn!(reason = %reason, "on-demand MCP vault reload hit unavailable mount");
                }
                Err(ScanError::IgnoreRules(msg)) => {
                    warn!(error = %msg, "on-demand MCP vault reload failed due to invalid ignore rules");
                    return Err(tool_error_result(
                        "ignore_rules_error",
                        format!("invalid vault ignore rules: {msg}"),
                    ));
                }
            }
        }
        Ok(())
    }

    fn call_vault_search(&self, args: &Map<String, Value>) -> Value {
        if let Err(msg) = reject_unknown_args(
            args,
            &[
                "query",
                "path_prefix",
                "tag",
                "frontmatter",
                "as_of",
                "as_of_field",
                "limit",
            ],
        ) {
            return tool_error_result("invalid_args", msg);
        }

        let query = match args.get("query").and_then(Value::as_str) {
            Some(q) if !q.trim().is_empty() => q,
            _ => {
                return tool_error_result("invalid_args", "required string argument 'query' must not be empty");
            }
        };

        let path_prefix = match optional_string_arg(args, "path_prefix") {
            Ok(v) => v,
            Err(msg) => return tool_error_result("invalid_args", msg),
        };
        let tag = match optional_string_arg(args, "tag") {
            Ok(v) => v,
            Err(msg) => return tool_error_result("invalid_args", msg),
        };
        let frontmatter = match optional_frontmatter_filters_arg(args) {
            Ok(v) => v,
            Err(msg) => return tool_error_result("invalid_args", msg),
        };
        let as_of = match optional_string_arg(args, "as_of") {
            Ok(v) => v,
            Err(msg) => return tool_error_result("invalid_args", msg),
        };
        let as_of_field = match optional_string_arg(args, "as_of_field") {
            Ok(v) => v,
            Err(msg) => return tool_error_result("invalid_args", msg),
        };
        let limit = match optional_u32_arg(args, "limit") {
            Ok(v) => v,
            Err(msg) => return tool_error_result("invalid_args", msg),
        };

        if let Err(err_result) = self.maybe_refresh_if_needed() {
            return err_result;
        }

        let filters = SearchFilters {
            frontmatter: &frontmatter,
            as_of,
            as_of_field,
        };
        match self
            .index
            .mcp_search_with_filters(query, path_prefix, tag, limit, filters)
        {
            Ok(result) => tool_json_result(&result),
            Err(err) => tool_error_result(&err.code, &err.message),
        }
    }

    fn call_vault_read_verified(&self, args: &Map<String, Value>) -> Value {
        if let Err(msg) = reject_unknown_args(args, &["path", "start_line", "end_line", "evidence_id"]) {
            return tool_error_result("invalid_args", msg);
        }

        let path = match args.get("path").and_then(Value::as_str) {
            Some(p) if !p.trim().is_empty() => p,
            _ => {
                return tool_error_result("invalid_args", "required string argument 'path' must not be empty");
            }
        };

        let start_line = match optional_u32_arg(args, "start_line") {
            Ok(v) => v,
            Err(msg) => return tool_error_result("invalid_args", msg),
        };
        let end_line = match optional_u32_arg(args, "end_line") {
            Ok(v) => v,
            Err(msg) => return tool_error_result("invalid_args", msg),
        };
        let evidence_id = match optional_string_arg(args, "evidence_id") {
            Ok(v) => v,
            Err(msg) => return tool_error_result("invalid_args", msg),
        };

        if let Err(err_result) = self.maybe_refresh_if_needed() {
            return err_result;
        }

        match self.index.mcp_read_verified(path, start_line, end_line, evidence_id) {
            Ok(result) => tool_json_result(&result),
            Err(err) => tool_error_result(&err.code, &err.message),
        }
    }

    fn call_vault_status(&self, args: &Map<String, Value>) -> Value {
        if let Err(msg) = reject_unknown_args(args, &["refresh"]) {
            return tool_error_result("invalid_args", msg);
        }

        let refresh = match args.get("refresh") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return tool_error_result("invalid_args", "'refresh' must be a boolean"),
        };

        if refresh || !self.watcher_active.load(Ordering::Relaxed) || self.index.has_mount_error() {
            match self.index.reload() {
                Ok(_) => {}
                Err(ScanError::MountUnavailable(reason)) => {
                    warn!(reason = %reason, "MCP vault_status refresh hit unavailable mount");
                }
                Err(ScanError::IgnoreRules(msg)) => {
                    warn!(error = %msg, "MCP vault_status refresh failed due to invalid ignore rules");
                    return tool_error_result(
                        "ignore_rules_error",
                        format!("failed to refresh vault index: invalid ignore rules: {msg}"),
                    );
                }
            }
        }

        let snap = self.index.mcp_status();
        let watcher_active = self.watcher_active.load(Ordering::Relaxed);
        let mut payload = json!({
            "status": snap.status,
            "status_message": snap.status_message,
            "vault_root": snap.vault_root,
            "vault_revision": snap.vault_revision,
            "indexed_note_count": snap.indexed_note_count,
            "indexed_attachment_count": snap.indexed_attachment_count,
            "total_indexed_file_count": snap.total_indexed_file_count,
            "excluded_secret_file_count": snap.excluded_secret_file_count,
            "staging_file_count": snap.staging_file_count,
            "tag_count": snap.tag_count,
            "link_count": snap.link_count,
            "watcher_active": watcher_active,
            "agent_version": AGENT_VERSION,
            "zero_retention": true
        });
        if !snap.mounts.is_empty()
            && let Some(obj) = payload.as_object_mut()
        {
            obj.insert("mounts".to_owned(), json!(snap.mounts));
        }
        tool_json_result(&payload)
    }
}

/// Run the newline-delimited MCP stdio loop until EOF on `reader` or a broken pipe on `writer`.
///
/// All JSON-RPC responses are written strictly as single-line UTF-8 JSON frames terminated by `\n`.
pub async fn run_stdio_server<R, W>(
    index: SharedVaultIndex,
    watcher_active: Arc<AtomicBool>,
    mut reader: R,
    mut writer: W,
) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut server = Some(McpServer::new(index, watcher_active));
    let mut buf = Vec::with_capacity(4096);

    loop {
        buf.clear();
        let read_outcome = read_bounded_line(&mut reader, &mut buf, MAX_STDIN_LINE_BYTES).await?;
        let response = match read_outcome {
            BoundedLine::Eof => break,
            BoundedLine::Oversized => Some(jsonrpc_error(
                Value::Null,
                JSONRPC_INVALID_REQUEST,
                format!("Invalid Request: frame exceeds maximum length of {MAX_STDIN_LINE_BYTES} bytes"),
            )),
            BoundedLine::Line => match String::from_utf8(std::mem::take(&mut buf)) {
                Ok(line) => {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        None
                    } else {
                        match serde_json::from_str::<Value>(trimmed) {
                            Ok(payload) => {
                                let mut srv = server.take().expect("MCP server state must be present");
                                if is_vault_search_request(&payload) {
                                    let resp = srv.handle_value_async(payload).await;
                                    server = Some(srv);
                                    resp
                                } else {
                                    let (srv_back, resp) = tokio::task::spawn_blocking(move || {
                                        let resp = srv.handle_value(payload);
                                        (srv, resp)
                                    })
                                    .await
                                    .context("MCP request handler task panicked")?;
                                    server = Some(srv_back);
                                    resp
                                }
                            }
                            Err(err) => {
                                warn!(error = %err, "failed to parse incoming MCP JSON-RPC frame");
                                Some(jsonrpc_error(
                                    Value::Null,
                                    JSONRPC_PARSE_ERROR,
                                    format!("Parse error: {err}"),
                                ))
                            }
                        }
                    }
                }
                Err(err) => Some(jsonrpc_error(
                    Value::Null,
                    JSONRPC_PARSE_ERROR,
                    format!("Parse error: invalid UTF-8 frame: {err}"),
                )),
            },
        };

        if let Some(resp) = response {
            let mut encoded = serde_json::to_string(&resp).context("failed to serialize MCP JSON-RPC response")?;
            encoded.push('\n');
            if let Err(err) = writer.write_all(encoded.as_bytes()).await {
                if err.kind() == std::io::ErrorKind::BrokenPipe {
                    debug!("MCP stdout closed (broken pipe); shutting down cleanly");
                    break;
                }
                return Err(err).context("failed to write MCP JSON-RPC response to stdout");
            }
            if let Err(err) = writer.flush().await {
                if err.kind() == std::io::ErrorKind::BrokenPipe {
                    debug!("MCP stdout closed during flush; shutting down cleanly");
                    break;
                }
                return Err(err).context("failed to flush MCP stdout");
            }
        }
    }

    Ok(())
}

fn is_vault_search_request(payload: &Value) -> bool {
    payload
        .as_object()
        .filter(|obj| obj.get("jsonrpc").and_then(Value::as_str) == Some("2.0"))
        .filter(|obj| obj.get("method").and_then(Value::as_str) == Some("tools/call"))
        .filter(|obj| matches!(obj.get("id"), Some(Value::String(_) | Value::Number(_))))
        .and_then(|obj| obj.get("params").and_then(Value::as_object))
        .and_then(|p| p.get("name").and_then(Value::as_str))
        == Some(TOOL_VAULT_SEARCH)
}

enum BoundedLine {
    Eof,
    Line,
    Oversized,
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<BoundedLine> {
    let mut oversized = false;
    loop {
        let available = reader.fill_buf().await.context("failed to read MCP stdin")?;
        if available.is_empty() {
            if oversized {
                return Ok(BoundedLine::Oversized);
            }
            return Ok(if out.is_empty() {
                BoundedLine::Eof
            } else {
                BoundedLine::Line
            });
        }

        let newline_pos = available.iter().position(|&b| b == b'\n');
        let consume_len = match newline_pos {
            Some(pos) => pos + 1,
            None => available.len(),
        };

        if !oversized {
            let slice_len = newline_pos.unwrap_or(available.len());
            if out.len().saturating_add(slice_len) > max_bytes {
                oversized = true;
                out.clear();
            } else {
                out.extend_from_slice(&available[..slice_len]);
            }
        }

        reader.consume(consume_len);

        if newline_pos.is_some() {
            if oversized {
                return Ok(BoundedLine::Oversized);
            }
            if out.last() == Some(&b'\r') {
                out.pop();
            }
            return Ok(BoundedLine::Line);
        }
    }
}

fn reject_unknown_args(args: &Map<String, Value>, allowed: &[&str]) -> Result<(), String> {
    for key in args.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!(
                "unknown argument '{key}'; allowed arguments: {}",
                allowed.join(", ")
            ));
        }
    }
    Ok(())
}

fn optional_string_arg<'a>(args: &'a Map<String, Value>, key: &str) -> Result<Option<&'a str>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(format!("'{key}' must be a string")),
    }
}

fn optional_frontmatter_filters_arg(args: &Map<String, Value>) -> Result<Vec<TunnelFrontmatterFilter>, String> {
    match args.get("frontmatter") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                let Some(obj) = item.as_object() else {
                    return Err(format!("'frontmatter[{idx}]' must be a JSON object"));
                };
                for k in obj.keys() {
                    if !matches!(k.as_str(), "key" | "op" | "value") {
                        return Err(format!(
                            "unknown key '{k}' in 'frontmatter[{idx}]'; allowed keys: key, op, value"
                        ));
                    }
                }
                let filter: TunnelFrontmatterFilter = serde_json::from_value(item.clone())
                    .map_err(|err| format!("invalid 'frontmatter[{idx}]': {err}"))?;
                out.push(filter);
            }
            Ok(out)
        }
        Some(_) => Err("'frontmatter' must be an array of filter objects".to_owned()),
    }
}

fn optional_u32_arg(args: &Map<String, Value>, key: &str) -> Result<Option<u32>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .map(Some)
            .ok_or_else(|| format!("'{key}' must be a non-negative 32-bit integer")),
        Some(_) => Err(format!("'{key}' must be a non-negative integer")),
    }
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn jsonrpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into()
        }
    })
}

fn tool_json_result(payload: &impl serde::Serialize) -> Value {
    let text = serde_json::to_string_pretty(payload).unwrap_or_else(|_| "{}".to_owned());
    json!({
        "content": [
            {
                "type": "text",
                "text": text
            }
        ],
        "isError": false
    })
}

fn tool_error_result(code: &str, message: impl Into<String>) -> Value {
    let text = serde_json::to_string_pretty(&json!({
        "error": code,
        "message": message.into()
    }))
    .unwrap_or_else(|_| format!("{{\"error\":\"{code}\"}}"));
    json!({
        "content": [
            {
                "type": "text",
                "text": text
            }
        ],
        "isError": true
    })
}

/// Strictly 3 sharply scoped, read-only, non-interfering MCP tools for external knowledge vaults.
#[must_use]
pub fn tool_definitions() -> Value {
    local_stdio_tool_definitions()
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::local_index::SharedVaultIndex;

    struct TempVault {
        dir: PathBuf,
    }

    impl TempVault {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "kb_rag_mcp_unit_{label}_{}_{}",
                std::process::id(),
                chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join(".obsidian")).expect("create .obsidian");
            std::fs::create_dir_all(dir.join("specs")).expect("create specs");
            std::fs::create_dir_all(dir.join("_staging")).expect("create _staging");
            std::fs::create_dir_all(dir.join("secrets")).expect("create secrets");

            std::fs::write(
                dir.join("specs/mcp_design.md"),
                "---\ntitle: MCP Architecture\ntags:\n  - mcp\n  - architecture\n---\n# MCP Architecture\n\n## Phase 1 Stdio\nLocal zero-retention retrieval returns verified [E#] locators.\nEvery snippet carries SHA-256 and BLAKE3 digests.\nSee [[specs/security]] for guardrails.\n",
            )
            .expect("write mcp_design.md");

            std::fs::write(
                dir.join("specs/security.md"),
                "# Security Guardrails\n\nSecret files such as .env and private keys are never indexed.\n",
            )
            .expect("write security.md");

            // Excluded secrets & staging files
            std::fs::write(dir.join(".env"), "XYZZY_ENV_CANARY_9482=super-secret-env-value\n").expect("write .env");
            std::fs::write(dir.join("server.key"), "XYZZY_KEY_CANARY_7731\n").expect("write server.key");
            std::fs::write(dir.join("secrets/prod.pem"), "CERT-MATERIAL\n").expect("write prod.pem");
            std::fs::write(
                dir.join("_staging/draft_note.md"),
                "---\nreview_status: pending\n---\n# Staging Draft\nXYZZY_STAGING_CANARY_5190\n",
            )
            .expect("write staging draft");

            Self { dir }
        }
    }

    impl Drop for TempVault {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn parse_tool_json(resp: &Value) -> (bool, Value) {
        let result = resp.get("result").expect("jsonrpc result");
        let is_error = result.get("isError").and_then(Value::as_bool).unwrap_or(false);
        let text = result["content"][0]["text"].as_str().expect("tool text content");
        (is_error, serde_json::from_str(text).expect("valid tool JSON text"))
    }

    #[test]
    fn handshake_negotiates_protocol_version_and_handles_notifications_and_ping() {
        let vault = TempVault::new("handshake");
        let index = SharedVaultIndex::load(&vault.dir).expect("load vault");
        let mut server = McpServer::new(index, Arc::new(AtomicBool::new(true)));

        // 2024-11-05 echoed verbatim
        let init_old = server
            .handle_line(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": { "protocolVersion": "2024-11-05" }
                })
                .to_string(),
            )
            .expect("initialize response");
        assert_eq!(init_old["result"]["protocolVersion"], "2024-11-05");
        assert_eq!(init_old["result"]["serverInfo"]["name"], "kb-rag-agent");
        assert!(
            init_old["result"]["instructions"]
                .as_str()
                .unwrap()
                .contains("NEVER as a replacement for native rg")
        );

        // 2025-03-26 echoed verbatim
        let init_new = server
            .handle_line(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "initialize",
                    "params": { "protocolVersion": "2025-03-26" }
                })
                .to_string(),
            )
            .expect("initialize response");
        assert_eq!(init_new["result"]["protocolVersion"], "2025-03-26");

        // Unknown future version falls back to DEFAULT_PROTOCOL_VERSION
        let init_future = server
            .handle_line(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "initialize",
                    "params": { "protocolVersion": "2099-01-01" }
                })
                .to_string(),
            )
            .expect("initialize response");
        assert_eq!(init_future["result"]["protocolVersion"], DEFAULT_PROTOCOL_VERSION);

        // notifications/initialized produces NO response
        let notif = server.handle_line(
            &json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            })
            .to_string(),
        );
        assert!(notif.is_none());

        // ping returns empty object
        let ping = server
            .handle_line(&json!({ "jsonrpc": "2.0", "id": "p1", "method": "ping" }).to_string())
            .expect("ping response");
        assert_eq!(ping["id"], "p1");
        assert_eq!(ping["result"], json!({}));
    }

    #[test]
    fn tools_list_exposes_strictly_three_non_interfering_tools() {
        let vault = TempVault::new("tools_list");
        let index = SharedVaultIndex::load(&vault.dir).expect("load vault");
        let mut server = McpServer::new(index, Arc::new(AtomicBool::new(true)));

        let resp = server
            .handle_line(&json!({ "jsonrpc": "2.0", "id": 10, "method": "tools/list" }).to_string())
            .expect("tools/list response");
        let tools = resp["result"]["tools"].as_array().expect("tools array");
        assert_eq!(tools.len(), 3);

        let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(names, vec!["vault_search", "vault_read_verified", "vault_status"]);

        for tool in tools {
            let desc = tool["description"].as_str().expect("description");
            assert!(
                desc.contains("EXTERNAL"),
                "tool {} should explicitly scope to external knowledge vault",
                tool["name"]
            );
            assert_eq!(tool["annotations"]["readOnlyHint"], true);
            assert_eq!(tool["annotations"]["destructiveHint"], false);
        }
    }

    #[test]
    fn vault_status_search_and_verified_read_enforce_locators_hashes_and_security() {
        let vault = TempVault::new("tools_exec");
        let index = SharedVaultIndex::load(&vault.dir).expect("load vault");
        let mut server = McpServer::new(index, Arc::new(AtomicBool::new(true)));

        // 1. vault_status
        let status_resp = server
            .handle_line(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": { "name": "vault_status", "arguments": {} }
                })
                .to_string(),
            )
            .expect("vault_status response");
        let (is_err, status) = parse_tool_json(&status_resp);
        assert!(!is_err);
        assert_eq!(status["status"], "online");
        assert_eq!(status["indexed_note_count"], 2);
        assert_eq!(status["excluded_secret_file_count"], 3); // .env, server.key, secrets/prod.pem
        assert_eq!(status["staging_file_count"], 1); // _staging/draft_note.md
        assert_eq!(status["zero_retention"], true);
        assert!(!status.to_string().contains("XYZZY_ENV_CANARY_9482"));
        assert!(!status.to_string().contains("XYZZY_STAGING_CANARY_5190"));

        // 2. vault_search finds indexed note and NEVER returns secret or staging notes
        let search_resp = server
            .handle_line(&json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "vault_search",
                    "arguments": { "query": "Phase 1 Stdio SHA-256", "path_prefix": "specs/", "tag": "mcp", "limit": 5 }
                }
            }).to_string())
            .expect("vault_search response");
        let (is_err, search) = parse_tool_json(&search_resp);
        assert!(!is_err);
        assert_eq!(search["returned"], 1);
        let hit = &search["hits"][0];
        assert_eq!(hit["file_path"], "specs/mcp_design.md");
        assert_eq!(hit["title"], "MCP Architecture");
        assert!(hit["start_line"].as_u64().unwrap() >= 1);
        assert!(hit["end_line"].as_u64().unwrap() >= hit["start_line"].as_u64().unwrap());
        assert!(hit["locator"].as_str().unwrap().starts_with("specs/mcp_design.md:"));
        assert!(
            hit["matched_headings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|h| h == "Phase 1 Stdio")
        );
        assert!(
            hit["match_reasons"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r == "heading_match")
        );

        // Searching for secret or staging content yields 0 hits
        for forbidden_query in [
            "XYZZY_ENV_CANARY_9482",
            "XYZZY_KEY_CANARY_7731",
            "XYZZY_STAGING_CANARY_5190",
        ] {
            let r = server
                .handle_line(
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": { "name": "vault_search", "arguments": { "query": forbidden_query } }
                    })
                    .to_string(),
                )
                .expect("search response");
            let (err, payload) = parse_tool_json(&r);
            assert!(!err);
            assert_eq!(payload["returned"], 0, "query {forbidden_query} must not return hits");
        }

        // 3. vault_read_verified returns exact numbered lines + deterministic [E#] + verifiable SHA-256 & BLAKE3
        let read_resp = server
            .handle_line(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "vault_read_verified",
                        "arguments": {
                            "path": "specs/mcp_design.md",
                            "start_line": 9,
                            "end_line": 11,
                            "evidence_id": "E2"
                        }
                    }
                })
                .to_string(),
            )
            .expect("vault_read_verified response");
        let (is_err, read) = parse_tool_json(&read_resp);
        assert!(!is_err);
        assert_eq!(read["citation"], "[E2]");
        assert_eq!(read["locator"], "specs/mcp_design.md:9-11");
        assert_eq!(read["citation_locator"], "[E2] specs/mcp_design.md:9-11");
        assert_eq!(read["start_line"], 9);
        assert_eq!(read["end_line"], 11);
        assert_eq!(read["hash_scope"], "verbatim_lines_lf");

        let numbered = read["numbered_content"].as_str().expect("numbered_content");
        assert!(numbered.starts_with("9| ## Phase 1 Stdio\n10| "));
        // Mechanically verify SHA-256 and BLAKE3 by stripping `<line>| ` prefixes
        let reconstructed = numbered
            .lines()
            .map(|l| l.split_once("| ").expect("numbered prefix").1)
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(
            read["sha256"].as_str().unwrap(),
            hex::encode(Sha256::digest(reconstructed.as_bytes()))
        );
        assert_eq!(
            read["blake3"].as_str().unwrap(),
            blake3::hash(reconstructed.as_bytes()).to_hex().to_string()
        );

        // 4. Secret files, _staging/, and path traversal are strictly denied
        for (bad_path, expected_code) in [
            (".env", "secret_file_blocked"),
            ("server.key", "secret_file_blocked"),
            ("secrets/prod.pem", "secret_file_blocked"),
            ("_staging/draft_note.md", "excluded_path"),
            ("../outside.md", "path_traversal_denied"),
            ("/etc/passwd", "path_traversal_denied"),
        ] {
            let r = server
                .handle_line(
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 5,
                        "method": "tools/call",
                        "params": {
                            "name": "vault_read_verified",
                            "arguments": { "path": bad_path }
                        }
                    })
                    .to_string(),
                )
                .expect("denied read response");
            let (err, payload) = parse_tool_json(&r);
            assert!(err, "path '{bad_path}' must return isError=true");
            assert_eq!(payload["error"], expected_code, "path '{bad_path}' error code mismatch");
        }
    }

    #[test]
    fn jsonrpc_errors_cover_parse_invalid_method_and_unknown_tool() {
        let vault = TempVault::new("errors");
        let index = SharedVaultIndex::load(&vault.dir).expect("load vault");
        let mut server = McpServer::new(index, Arc::new(AtomicBool::new(true)));

        let parse_err = server.handle_line("{not-json").expect("parse error");
        assert_eq!(parse_err["error"]["code"], JSONRPC_PARSE_ERROR);

        let invalid_req = server
            .handle_line(&json!({ "jsonrpc": "1.0", "id": 1, "method": "ping" }).to_string())
            .expect("invalid req");
        assert_eq!(invalid_req["error"]["code"], JSONRPC_INVALID_REQUEST);

        let method_err = server
            .handle_line(&json!({ "jsonrpc": "2.0", "id": 2, "method": "resources/list" }).to_string())
            .expect("method not found");
        assert_eq!(method_err["error"]["code"], JSONRPC_METHOD_NOT_FOUND);

        let tool_err = server
            .handle_line(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": { "name": "read_file", "arguments": {} }
                })
                .to_string(),
            )
            .expect("unknown tool");
        assert_eq!(tool_err["error"]["code"], JSONRPC_INVALID_PARAMS);
    }

    #[tokio::test]
    async fn stdio_loop_streams_clean_ndjson_and_handles_oversized_frames() {
        let vault = TempVault::new("stdio_loop");
        let index = SharedVaultIndex::load(&vault.dir).expect("load vault");
        let watcher_active = Arc::new(AtomicBool::new(true));

        let input = format!(
            "{}\n{}\n{}\n",
            json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
            "x".repeat(MAX_STDIN_LINE_BYTES + 16),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }),
        );
        let reader = tokio::io::BufReader::new(input.as_bytes());
        let mut output: Vec<u8> = Vec::new();

        run_stdio_server(index, watcher_active, reader, &mut output)
            .await
            .expect("stdio loop exits cleanly on EOF");

        let out_str = String::from_utf8(output).expect("valid utf8 stdout");
        let lines: Vec<&str> = out_str.lines().collect();
        assert_eq!(lines.len(), 3);
        let first: Value = serde_json::from_str(lines[0]).unwrap();
        let second: Value = serde_json::from_str(lines[1]).unwrap();
        let third: Value = serde_json::from_str(lines[2]).unwrap();
        assert_eq!(first["id"], 1);
        assert_eq!(first["result"], json!({}));
        assert_eq!(second["error"]["code"], JSONRPC_INVALID_REQUEST);
        assert_eq!(third["id"], 2);
        assert_eq!(third["result"], json!({}));
    }

    #[test]
    fn vault_read_verified_bounds_line_spans_and_rejects_bad_ranges_and_search_prefixes() {
        let vault = TempVault::new("bounds");
        let long_note: String = (1..=250).map(|i| format!("Line {i}: content\n")).collect();
        std::fs::write(vault.dir.join("specs/long_note.md"), long_note).expect("write long_note.md");

        let index = SharedVaultIndex::load(&vault.dir).expect("load vault");
        let mut server = McpServer::new(index, Arc::new(AtomicBool::new(true)));

        // Requested 1..=250 is capped at 200 lines with truncated=true
        let capped_resp = server
            .handle_line(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "vault_read_verified",
                        "arguments": { "path": "specs/long_note.md", "start_line": 1, "end_line": 250 }
                    }
                })
                .to_string(),
            )
            .expect("capped read");
        let (is_err, capped) = parse_tool_json(&capped_resp);
        assert!(!is_err);
        assert_eq!(capped["start_line"], 1);
        assert_eq!(capped["end_line"], 200);
        assert_eq!(capped["total_lines"], 250);
        assert_eq!(capped["truncated"], true);
        assert_eq!(capped["locator"], "specs/long_note.md:1-200");

        // Invalid ranges: start_line=0, end_line < start_line, start_line > total_lines
        for (args, expected_code) in [
            (json!({ "path": "specs/long_note.md", "start_line": 0 }), "invalid_args"),
            (
                json!({ "path": "specs/long_note.md", "start_line": 10, "end_line": 5 }),
                "invalid_args",
            ),
            (
                json!({ "path": "specs/long_note.md", "start_line": 999 }),
                "out_of_range",
            ),
        ] {
            let r = server
                .handle_line(
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": { "name": "vault_read_verified", "arguments": args }
                    })
                    .to_string(),
                )
                .expect("bad range resp");
            let (err, payload) = parse_tool_json(&r);
            assert!(err);
            assert_eq!(payload["error"], expected_code);
        }

        // vault_search rejects traversal and excluded path_prefix
        for (bad_prefix, expected_code) in [
            ("../outside", "path_traversal_denied"),
            ("_staging/", "excluded_path"),
            ("secrets/", "secret_file_blocked"),
        ] {
            let r = server
                .handle_line(
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {
                            "name": "vault_search",
                            "arguments": { "query": "test", "path_prefix": bad_prefix }
                        }
                    })
                    .to_string(),
                )
                .expect("bad prefix resp");
            let (err, payload) = parse_tool_json(&r);
            assert!(err);
            assert_eq!(payload["error"], expected_code);
        }

        // Live TOCTOU symlink-swap attack caught on vault_read_verified even before reload
        #[cfg(unix)]
        {
            let target_note = vault.dir.join("specs/security.md");
            std::fs::remove_file(&target_note).expect("remove security.md");
            std::os::unix::fs::symlink(vault.dir.join(".env"), &target_note).expect("swap symlink to .env");

            let r = server
                .handle_line(
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {
                            "name": "vault_read_verified",
                            "arguments": { "path": "specs/security.md" }
                        }
                    })
                    .to_string(),
                )
                .expect("symlink swap resp");
            let (err, payload) = parse_tool_json(&r);
            assert!(err, "live symlink swap to .env must be rejected");
            assert_eq!(payload["error"], "access_denied");
        }
    }

    #[test]
    fn review_regressions_prefix_boundary_empty_note_unknown_args_ids_and_reload_errors() {
        let vault = TempVault::new("review_regressions");
        std::fs::create_dir_all(vault.dir.join("research/rag")).expect("create research/rag");
        std::fs::create_dir_all(vault.dir.join("research/rag-v2")).expect("create research/rag-v2");
        std::fs::write(
            vault.dir.join("research/rag/note.md"),
            "# RAG Note\n\nPrimary RAG specification referencing [[research/rag-v2/sibling]].\n",
        )
        .expect("write rag/note.md");
        std::fs::write(
            vault.dir.join("research/rag-v2/sibling.md"),
            "# RAG Sibling\n\nPrimary RAG specification in sibling folder.\n",
        )
        .expect("write rag-v2/sibling.md");
        std::fs::write(vault.dir.join("specs/empty_roadmap.md"), "").expect("write empty note");

        let index = SharedVaultIndex::load(&vault.dir).expect("load vault");
        let mut server = McpServer::new(index, Arc::new(AtomicBool::new(true)));

        // 1. Segment-boundary path_prefix must not leak sibling folder research/rag-v2/
        let prefix_resp = server
            .handle_line(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "vault_search",
                        "arguments": { "query": "Primary RAG specification", "path_prefix": "research/rag" }
                    }
                })
                .to_string(),
            )
            .expect("prefix search");
        let (is_err, prefix_data) = parse_tool_json(&prefix_resp);
        assert!(!is_err);
        assert_eq!(prefix_data["returned"], 1);
        assert_eq!(prefix_data["hits"][0]["file_path"], "research/rag/note.md");
        assert!(
            prefix_data
                .get("related_via_wikilinks")
                .and_then(Value::as_array)
                .is_none_or(|arr| arr.iter().all(|r| r["file_path"] != "research/rag-v2/sibling.md")),
            "PPR must not leak sibling folder notes outside path_prefix"
        );

        // 2. Empty note search omits start_line/end_line; read without range succeeds, read with start_line fails out_of_range
        let empty_search = server
            .handle_line(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": { "name": "vault_search", "arguments": { "query": "empty_roadmap" } }
                })
                .to_string(),
            )
            .expect("empty search");
        let (is_err, empty_data) = parse_tool_json(&empty_search);
        assert!(!is_err);
        assert_eq!(empty_data["returned"], 1);
        assert!(empty_data["hits"][0].get("start_line").is_none());
        assert!(empty_data["hits"][0].get("end_line").is_none());

        let empty_read_ok = server
            .handle_line(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": { "name": "vault_read_verified", "arguments": { "path": "specs/empty_roadmap.md" } }
                })
                .to_string(),
            )
            .expect("empty read ok");
        let (is_err, empty_read_payload) = parse_tool_json(&empty_read_ok);
        assert!(!is_err);
        assert_eq!(empty_read_payload["total_lines"], 0);
        assert_eq!(empty_read_payload["locator"], "specs/empty_roadmap.md:0-0");

        let empty_read_oor = server
            .handle_line(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "vault_read_verified",
                        "arguments": { "path": "specs/empty_roadmap.md", "start_line": 1 }
                    }
                })
                .to_string(),
            )
            .expect("empty read oor");
        let (is_err, oor_payload) = parse_tool_json(&empty_read_oor);
        assert!(is_err);
        assert_eq!(oor_payload["error"], "out_of_range");

        // 3. Bare "#" tag is rejected with invalid_args
        let bad_tag = server
            .handle_line(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": { "name": "vault_search", "arguments": { "query": "RAG", "tag": "#" } }
                })
                .to_string(),
            )
            .expect("bad tag");
        let (is_err, bad_tag_payload) = parse_tool_json(&bad_tag);
        assert!(is_err);
        assert_eq!(bad_tag_payload["error"], "invalid_args");

        // 4. Unknown tool arguments are rejected (additionalProperties: false)
        for (tool, args) in [
            ("vault_search", json!({ "query": "mcp", "prefix": "specs/" })),
            (
                "vault_read_verified",
                json!({ "path": "specs/mcp_design.md", "heading": "Phase 1" }),
            ),
            ("vault_status", json!({ "verbose": true })),
        ] {
            let r = server
                .handle_line(
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 6,
                        "method": "tools/call",
                        "params": { "name": tool, "arguments": args }
                    })
                    .to_string(),
                )
                .expect("unknown arg resp");
            let (is_err, payload) = parse_tool_json(&r);
            assert!(is_err, "tool {tool} must reject unknown arguments");
            assert_eq!(payload["error"], "invalid_args");
        }

        // 5. Invalid JSON-RPC id types (null, bool, object, array) are rejected with -32600
        for bad_id in [Value::Null, json!(true), json!({}), json!([1])] {
            let r = server
                .handle_line(&json!({ "jsonrpc": "2.0", "id": bad_id, "method": "ping" }).to_string())
                .expect("bad id resp");
            assert_eq!(r["error"]["code"], JSONRPC_INVALID_REQUEST);
        }

        // 6. Broken .kb-rag-ignore surfaces ignore_rules_error on vault_status(refresh=true) instead of stale online
        std::fs::write(vault.dir.join(".kb-rag-ignore"), "[unclosed-glob\n").expect("write broken ignore");
        let broken_refresh = server
            .handle_line(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "tools/call",
                    "params": { "name": "vault_status", "arguments": { "refresh": true } }
                })
                .to_string(),
            )
            .expect("broken refresh resp");
        let (is_err, broken_payload) = parse_tool_json(&broken_refresh);
        assert!(is_err, "broken .kb-rag-ignore must return isError=true");
        assert_eq!(broken_payload["error"], "ignore_rules_error");
    }

    #[tokio::test]
    async fn mcp_vault_search_supports_frontmatter_partition_and_as_of_filters() {
        let vault = TempVault::new("mcp_frontmatter_as_of");
        std::fs::create_dir_all(vault.dir.join("filings")).expect("mkdir filings");
        std::fs::write(
            vault.dir.join("filings/aapl_2024.md"),
            "---\ncompany: AAPL\ndoc_type: 10-K\nknown_at_ts: \"2024-02-15T21:14:00Z\"\nsuperseded_at: \"2025-03-01T16:30:00Z\"\n---\n# AAPL 2024\nGross margin commentary for QuantumChip.\n",
        )
        .expect("write aapl 2024");
        std::fs::write(
            vault.dir.join("filings/aapl_2025.md"),
            "---\ncompany: AAPL\ndoc_type: 10-K/A\nknown_at_ts: \"2025-03-01T16:30:00Z\"\n---\n# AAPL 2025 Amendment\nRestated gross margin commentary for QuantumChip.\n",
        )
        .expect("write aapl 2025");
        std::fs::write(
            vault.dir.join("filings/msft_2024.md"),
            "---\ncompany: MSFT\ndoc_type: 10-K\nknown_at_ts: \"2024-02-18T12:00:00Z\"\n---\n# MSFT 2024\nGross margin commentary for QuantumChip.\n",
        )
        .expect("write msft 2024");

        let index = SharedVaultIndex::load(&vault.dir).expect("load vault");
        let mut server = McpServer::new(index, Arc::new(AtomicBool::new(true)));

        // 1. tools/list advertises frontmatter, as_of, and as_of_field on vault_search.
        let list_resp = server
            .handle_line(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }).to_string())
            .expect("tools/list");
        let search_props = &list_resp["result"]["tools"][0]["inputSchema"]["properties"];
        assert!(search_props.get("frontmatter").is_some());
        assert!(search_props.get("as_of").is_some());
        assert!(search_props.get("as_of_field").is_some());

        // 2. Sync handle_line with frontmatter + as_of 2024-06-30 returns only aapl_2024.md.
        let resp_2024 = server
            .handle_line(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "vault_search",
                        "arguments": {
                            "query": "QuantumChip gross margin",
                            "frontmatter": [{"key": "company", "op": "eq", "value": "AAPL"}],
                            "as_of": "2024-06-30",
                            "as_of_field": "known_at_ts"
                        }
                    }
                })
                .to_string(),
            )
            .expect("sync search 2024");
        let (is_err, body_2024) = parse_tool_json(&resp_2024);
        assert!(!is_err, "unexpected error: {body_2024}");
        let paths_2024: Vec<&str> = body_2024["hits"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|h| h["file_path"].as_str())
            .collect();
        assert_eq!(paths_2024, vec!["filings/aapl_2024.md"]);

        // 3. Async handle_line_async with as_of 2025-03-15 returns only aapl_2025.md.
        let resp_2025 = server
            .handle_line_async(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "vault_search",
                        "arguments": {
                            "query": "QuantumChip gross margin",
                            "frontmatter": [{"key": "company", "op": "eq", "value": "AAPL"}],
                            "as_of": "2025-03-15",
                            "as_of_field": "known_at_ts"
                        }
                    }
                })
                .to_string(),
            )
            .await
            .expect("async search 2025");
        let (is_err, body_2025) = parse_tool_json(&resp_2025);
        assert!(!is_err, "unexpected error: {body_2025}");
        let paths_2025: Vec<&str> = body_2025["hits"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|h| h["file_path"].as_str())
            .collect();
        assert_eq!(paths_2025, vec!["filings/aapl_2025.md"]);

        // 4. Reject unknown keys inside frontmatter filter objects and malformed as_of.
        let bad_fm = server
            .handle_line(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "vault_search",
                        "arguments": {
                            "query": "QuantumChip",
                            "frontmatter": [{"key": "company", "op": "eq", "value": "AAPL", "extra": 1}]
                        }
                    }
                })
                .to_string(),
            )
            .expect("bad fm resp");
        let (is_err, bad_fm_body) = parse_tool_json(&bad_fm);
        assert!(is_err);
        assert_eq!(bad_fm_body["error"], "invalid_args");

        let bad_date = server
            .handle_line_async(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "vault_search",
                        "arguments": {
                            "query": "QuantumChip",
                            "as_of": "not-a-timestamp"
                        }
                    }
                })
                .to_string(),
            )
            .await
            .expect("bad as_of resp");
        let (is_err, bad_date_body) = parse_tool_json(&bad_date);
        assert!(is_err);
        assert_eq!(bad_date_body["error"], "invalid_args");
    }
}
