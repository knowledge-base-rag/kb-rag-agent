# Local MCP Server, CLI Search, Filters & Semantic Embeddings

[English](LOCAL_MCP_AND_SEARCH.md) · [简体中文](LOCAL_MCP_AND_SEARCH.zh-CN.md)

Use `kb-rag-agent` completely offline as a fast local stdio MCP server or one-shot CLI over your Obsidian vaults and Markdown folders — no KB-RAG server or account required.

---

## 1. Standalone Local MCP Server (`kb-rag-agent mcp`)

```bash
# Single folder (default Strict Quarantine for PDF/DOCX)
kb-rag-agent mcp --vault ~/Documents/ObsidianVault

# Multiple named mounts (each mount is isolated with its own canonical root)
kb-rag-agent mcp \
  --vault notes=~/Documents/ObsidianVault \
  --vault papers=~/Research/MarkdownNotes

# Opt-in verified-only PDF/DOCX indexing alongside Markdown
kb-rag-agent mcp --vault ~/Documents/ObsidianVault --ingest-mode auto-verified-only

# Exclude non-content folders at runtime without creating .kb-rag-ignore in the vault
kb-rag-agent mcp \
  --vault ~/Documents/ObsidianVault \
  --exclude-glob '_templates/**' \
  --exclude-glob 'archive/**'

# Mount a knowledge base inside an active repository (in-repo tool framing + optional custom instructions)
kb-rag-agent mcp \
  --vault docs=./docs \
  --vault-scope in-repo \
  --instructions "Use these tools to search and verify citations in the project knowledge base."
```

The local stdio server exposes five verified read-only MCP tools and writes all logs strictly to `stderr` so `stdout` carries clean JSON-RPC 2.0 frames (with clean `SIGTERM` shutdown):

| Tool | Purpose |
| --- | --- |
| `vault_search` | Hybrid BM25 (with atomic identifier preservation, exact-literal boost, and mixed-length calibration), optional quantized semantic embeddings + RRF, heading/tag/alias matching, and HippoRAG graph PPR across wikilinks, standard Markdown links, and Pandoc citations. Supports `path_prefix`, `tag`, `frontmatter`, `as_of`, `as_of_field`, and `strict_as_of`, echoing `filters_applied`. |
| `vault_list` | List indexed notes and folders with optional `path_prefix` (or `prefix`), `tag`, `frontmatter`, `as_of`, `as_of_field`, and `strict_as_of` filtering. |
| `vault_grep` | Run exact literal or bounded Rust regex grep across indexed notes with optional `path_prefix`, `tag`, `frontmatter`, `as_of`, `as_of_field`, and `strict_as_of` filtering. |
| `vault_read_verified` | Read a bounded line range from an allowed note and return verbatim numbered lines, a deterministic `[E#]` locator (`path:start-end`), and SHA-256 + BLAKE3 snippet hashes. Enforces secret-file exclusion, `_staging/` exclusion, `--exclude-glob`, and symlink containment. |
| `vault_status` | Return lightweight zero-content metadata (roots/mounts, per-mount and aggregate note counts, attachment count, revision, excluded secret-file count, staging-file count, and watcher state), with optional `refresh: true` to rescan mounts on demand. |

### Repository-Mounted Knowledge Bases & Runtime Exclusions

- **`--vault-scope <external|in-repo>`** (env: `KB_RAG_MCP_VAULT_SCOPE`, default: `external`): Controls MCP `initialize` server instructions and `tools/list` descriptions. Use `external` (default) for personal/out-of-workspace vaults so coding agents keep using native `rg`/`glob`/`read_file` inside the active git repo; use `in-repo` when mounting a repository-local docs or research knowledge base.
- **`--instructions <TEXT>`** (env: `KB_RAG_MCP_INSTRUCTIONS`): Overrides the default `initialize` `instructions` string sent to the MCP client for either scope.
- **`--exclude-glob <GLOB>`** (repeatable on `kb-rag-agent mcp`, `kb-rag-agent search`, and `kb-rag-agent status`): Excludes matching vault-relative paths across indexing, live reloads, all MCP tools, and one-shot CLI queries without creating or modifying `.kb-rag-ignore` inside the vault.

### Client Configuration (Claude Desktop / Cursor / Windsurf)

Add `kb-rag-agent` to `claude_desktop_config.json`, `.cursor/mcp.json`, or Windsurf MCP settings:

```json
{
  "mcpServers": {
    "obsidian-vault": {
      "command": "/Users/you/.local/bin/kb-rag-agent",
      "args": [
        "mcp",
        "--vault",
        "notes=/Users/you/Documents/ObsidianVault",
        "--vault",
        "papers=/Users/you/Research/Notes"
      ]
    }
  }
}
```

---

## 2. One-Shot Local CLI (`kb-rag-agent search` & `kb-rag-agent status`)

Query or inspect local folders directly from a terminal, CI job, or script without starting an MCP server or cloud tunnel:

```bash
# Ranked local search (human-readable or --json matching MCP vault_search schema)
kb-rag-agent search "revenue recognition" \
  --vault ~/Documents/ObsidianVault \
  --path-prefix research \
  --tag finance \
  --frontmatter company=AAPL \
  --as-of 2025-03-15 \
  --as-of-field known_at_ts \
  --as-of-no-mtime-fallback \
  --limit 10 \
  --json

# Zero-content vault status (multi-mount summary + optional filtered note count)
kb-rag-agent status \
  --vault notes=~/Documents/ObsidianVault \
  --vault papers=~/Research/Notes \
  --as-of 2025-03-15 \
  --json
```

`--frontmatter` is repeatable and supports `=`, `!=`, `>=`, `<=`, `>`, `<`, and `~=` (substring/contains). Both `search` and `status` also accept repeatable `--exclude-glob <GLOB>`, `--path` (or `KB_RAG_VAULT_PATH`), `--ingest-mode` (`KB_RAG_INGEST_MODE`), and `--as-of-no-mtime-fallback` (`KB_RAG_AS_OF_NO_MTIME_FALLBACK`).

---

## 3. Frontmatter Metadata & Point-in-Time (`as_of`) Filters

Local stdio MCP (`vault_search`, `vault_list`, `vault_grep`), remote Streamable HTTP `/mcp`, and live tunnel `SearchNotes` accept structured filtering parameters:

- `frontmatter`: array of `{ "key", "op", "value" }` filters over YAML frontmatter fields.
- `as_of`: ISO-8601 date/timestamp cutoff enforcing **fail-closed point-in-time retrieval** (`note_ts <= cutoff_ts`, excluding undated notes, notes superseded on/before `cutoff_ts`, and notes expired before `cutoff_ts`).
- `as_of_field`: optional frontmatter timestamp field name (for example, `known_at_ts`). When omitted, `as_of` checks `known_at_ts`, `effective_date`, `published_at`, `published`, `upload_date`, `date`, `updated`, `created`, `year` (supporting ISO dates, compact `YYYYMMDD`, and 4-digit `YYYY`), and finally filesystem mtime (`updated_at`) unless strict mode is enabled.
- `strict_as_of`: optional boolean flag (requires `as_of`) that fails closed and excludes notes lacking explicit frontmatter timestamps instead of falling back to mutable filesystem mtime (`updated_at`). For strict PIT replay across an entire process (e.g. fresh `git clone` / worktrees), pass `--as-of-no-mtime-fallback` (or `KB_RAG_AS_OF_NO_MTIME_FALLBACK=true` / `"as_of_no_mtime_fallback": true` in `config.json`) to `mcp`, `search`, `status`, `run`, or `serve-once` (pass `--as-of-no-mtime-fallback=false` to override an active env/config default).

Filters apply uniformly across BM25, quantized semantic embeddings, Reciprocal Rank Fusion (RRF), substring fallback, hit outlinks, and HippoRAG wikilink/Markdown-link/Pandoc-citation PPR. During tunnel registration, `kb-rag-agent` advertises the `search_filters` and `strict_as_of` capabilities and echoes `filters_applied` metadata so servers fail closed instead of silently dropping filters on older agents.

```json
{
  "query": "revenue recognition guidance",
  "frontmatter": [{ "key": "company", "op": "eq", "value": "AAPL" }],
  "as_of": "2025-03-15",
  "as_of_field": "known_at_ts"
}
```

---

## 4. Local Hybrid Semantic Search (Optional)

By default, `kb-rag-agent` uses pure-Rust BM25, wikilink/citation graph resolution, and regex/literal grep. To add dense semantic recall fused via Reciprocal Rank Fusion (RRF) in **zero-cloud standalone `mcp` mode** (no `config.json` or `link` required), pass `KB_RAG_AGENT_EMBEDDINGS_*` environment variables in your MCP client config:

```json
{
  "mcpServers": {
    "obsidian-vault": {
      "command": "/Users/you/.local/bin/kb-rag-agent",
      "args": ["mcp", "--vault", "/Users/you/Documents/ObsidianVault"],
      "env": {
        "KB_RAG_AGENT_EMBEDDINGS_PROVIDER": "ollama",
        "KB_RAG_AGENT_EMBEDDINGS_BASE_URL": "http://127.0.0.1:11434/v1",
        "KB_RAG_AGENT_EMBEDDINGS_MODEL": "bge-m3"
      }
    }
  }
}
```

E5-family models (such as `intfloat/multilingual-e5-small`) automatically receive `query: ` / `passage: ` prefixing and a calibrated `0.78` `min_cosine` default (overrideable via `KB_RAG_AGENT_EMBEDDINGS_PREFIX_MODE` and `KB_RAG_AGENT_EMBEDDINGS_MIN_COSINE`). When using a linked `config.json`, persist embedding settings via `kb-rag-agent configure-embeddings` (revert to pure BM25 with `kb-rag-agent configure-embeddings --clear`).

### Zero-Ollama Built-In On-Device Embeddings (`--features local-embed`)

To run dense multilingual semantic search completely in-process with **pure Rust (`candle`) and zero Ollama / zero C++ or ONNX DLLs**, build or install with the opt-in `local-embed` Cargo feature (kept off in default prebuilt binaries to keep release downloads lean):

```bash
# Build from source (or `cargo install kb-agent --features local-embed`)
cargo build --release --locked -p kb-agent --bin kb-rag-agent --features local-embed

# Download & SHA-256-verify intfloat/multilingual-e5-small into ~/.cache/kb-rag-agent/models/
# and enable it in config.json (pass --download-only for standalone MCP mode)
kb-rag-agent enable-semantic

# Or launch standalone zero-cloud MCP directly with built-in on-device embeddings
kb-rag-agent mcp --local-embed --vault /Users/you/Documents/ObsidianVault
```

- **100% offline reuse after download:** Model weights (`config.json`, `tokenizer.json`, `model.safetensors`, `465.1 MiB` total for `intfloat/multilingual-e5-small`) are SHA-256-verified and cached atomically under `~/.cache/kb-rag-agent/models/<org>/<repo>/` (overrideable via `KB_RAG_AGENT_MODELS_CACHE_DIR` / `KB_RAG_AGENT_HF_ENDPOINT`).
- **Automatic idle unloading:** Safe-Rust streaming safetensors loading drops loaded model weights automatically after `300s` of inactivity (`--idle-unload-secs` / `KB_RAG_AGENT_EMBEDDINGS_IDLE_UNLOAD_SECS`; set `0` to keep resident), keeping the quantized `i8` vector index live and transparently reloading offline on the next query.
- **Zero-retention parity:** Quantized `i8` vectors are stored strictly on your device (`0600` permissions) with zero note text persisted and 0 bytes leaving your machine.

---

## 5. Opt-In Local Vault Adaptation (`kb-rag-agent adaptation`)

Keep personal acronyms, synonyms, and confirmed citation hubs strictly on your machine (`0600` JSON under `~/.cache/kb-rag-agent/adaptation/<vault-fingerprint>.json`, **off by default**, **0 B uploaded** over the tunnel or MCP wire, never mutating vault files):

```bash
# Add vault-local acronym/synonym expansions (bounded, deterministic, single-hop)
kb-rag-agent adaptation glossary-add K8S kubernetes --vault ~/Documents/ObsidianVault
kb-rag-agent adaptation glossary-add NISA jp_new_nisa --vault ~/Documents/ObsidianVault
kb-rag-agent adaptation glossary-add CR "closed route" --vault ~/Documents/ObsidianVault

# Pin a confirmed local citation hub note (strictly respects scope, frontmatter & as_of PIT filters)
kb-rag-agent adaptation hub-pin architecture/overview.md --weight 1.0 --vault ~/Documents/ObsidianVault

# Enable, inspect, disable, or reset cleanly at any time
kb-rag-agent adaptation enable --vault ~/Documents/ObsidianVault
kb-rag-agent adaptation inspect --vault ~/Documents/ObsidianVault --json
kb-rag-agent adaptation disable --vault ~/Documents/ObsidianVault
kb-rag-agent adaptation reset --vault ~/Documents/ObsidianVault
```

Override storage or disable per-process via `KB_RAG_ADAPTATION_DIR` and `KB_RAG_ADAPTATION_ENABLED=false` (also supports `kb-rag-agent adaptation status|glossary-remove|hub-unpin`).
