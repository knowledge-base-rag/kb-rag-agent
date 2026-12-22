# kb-rag-agent

[English](README.md) · [简体中文](README.zh-CN.md)

[![CI](https://github.com/knowledge-base-rag/kb-rag-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/knowledge-base-rag/kb-rag-agent/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/knowledge-base-rag/kb-rag-agent?sort=semver)](https://github.com/knowledge-base-rag/kb-rag-agent/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-APACHE)
[![Security Policy](https://img.shields.io/badge/security-policy-brightgreen.svg)](SECURITY.md)

**Let AI search your private notes, PDFs, and Word docs—without ever uploading your files to a cloud database.**

Most AI note tools ask you to upload your entire Obsidian vault or company folder to their servers, wait for a cloud index to build, and hope the model doesn't cite outdated or invented quotes. `kb-rag-agent` keeps your files on your own computer and lets your AI read only what it needs, when it asks.

- **Your vault stays on your own disk:** Runs locally as a single binary that indexes Markdown folders, Obsidian vaults, PDFs, and `.docx` files in seconds—no cloud database or account required. Connect it locally to Claude Desktop, Claude Code, Cursor, Windsurf, or a local model over MCP (only the excerpts your client requests are returned to it), or search straight from your terminal completely offline.
- **Always fresh, down to the exact line:** Watches your folders live so edits show up right away, and returns exact file paths, line or page numbers, verbatim text, and file checksums straight from disk—never stale cloud copies.
- **Safe around private folders:** Automatically blocks sensitive files (`.env*`, `*.key`, `*.pem`, SSH keys, credentials, databases) and holds untrusted PDFs and Word docs in quarantine until you review or explicitly opt in.
- **Optional web workspace:** Want a browser UI or team sharing without giving up privacy? Connect `kb-rag-agent` to [KB-RAG](https://kb-rag.syzroy.com) over an outbound tunnel—the server still stores **0 bytes** of your notes, attachments, or API keys.

<details>
<summary>Technical details (MCP tools, local PDF/DOCX ingestion, point-in-time filters, security model)</summary>

- **Zero-cloud standalone MCP server & one-shot CLI (`kb-rag-agent mcp`, `search`, `status`):** Exposes one or more local Markdown folders, Obsidian vaults, and verified PDF/DOCX extractions over local stdio (`vault_search`, `vault_list`, `vault_grep`, `vault_read_verified`, `vault_status`) with pure-Rust BM25 and optional local hybrid semantic search—or runs one-shot `search`/`status` queries from scripts and terminals with zero network egress.
- **Zero-trust local PDF & DOCX ingestion:** Pure-Rust, zero-LLM, zero-C/C++-FFI ingestion with Strict Quarantine by default (`kb-rag-agent ingest run|status|approve`), opt-in `--ingest-mode auto-verified-only`, BLAKE3 stale-source fail-closed caching (`INGEST_SCHEMA_VERSION=2`), and typed page/section citations (`DocumentPage` / `DocumentSection`).
- **Frontmatter & point-in-time (`as_of`) filters:** Fail-closed `frontmatter`, `as_of`, `as_of_field`, and strict `--as-of-no-mtime-fallback` filtering across BM25, semantic embeddings, RRF fusion, and graph expansion (wikilinks, standard Markdown links, and Pandoc citations), with capability-gated `search_filters`/`strict_as_of` handshake and `filters_applied` echoes.
- **Live On-Demand Tunnel (`kb-rag-agent run`):** Outbound-only HTTPS/SSE tunnel to a hosted or self-hosted [KB-RAG](https://kb-rag.syzroy.com) workspace with **0 bytes** of note bodies or credentials stored on the server, plus curated CN & Global Zero Data Retention (ZDR) LLM presets.
- **Built-in defense-in-depth:** Hardcoded secret-file blocking (`.env*`, `*.key`, `*.pem`, `id_rsa*`, `*credentials*`, `*secret*`, `*.db`, etc.), `.kb-rag-ignore`, non-invasive `--exclude-glob` runtime exclusions, TOCTOU canonical symlink containment, and per-mount isolation.

</details>

See [THREAT_MODEL.md](THREAT_MODEL.md) for an honest breakdown of what stays on your machine vs. what traverses TLS when connected to a control plane, [SECURITY.md](SECURITY.md) for vulnerability reporting, and [CHANGELOG.md](CHANGELOG.md) for full `v0.12.2` release notes.

### Verifiable Benchmark Proof ([`kb-eval-bench v0.3.0`](https://github.com/knowledge-base-rag/kb-eval-bench))

Evaluated end-to-end as a black box on the open-source, deterministic-first [`knowledge-base-rag/kb-eval-bench`](https://github.com/knowledge-base-rag/kb-eval-bench) suite (`deepseek-chat`, `temp = 0.0`, `$0` on-disk quote/mutation verifiers, `$0` local `intfloat/multilingual-e5-small` embeddings) across two synthetic diagnostic suites (`83` & `1,240` notes) and the external real-world `6,557`-note [`obsidianmd/obsidian-help`](https://github.com/obsidianmd/obsidian-help) corpus (`11,997,531` verified DeepSeek tokens = `11.44×` a 1M context window, zero author-written distractors; reproduce locally for `$0` via `cargo run -p kb-eval-bench -- --offline-demo`):

| System | Small Synth (`83` notes) | Large Synth (`1,240` notes, `585K` tok) | Real-World `obsidian-help` (`6,557` notes, `12.0M` tok) | Cost / Verified (Large → Real-World) | Live Mutation (`scale_kb_v2`, 6 cases) | Persisted Server Bytes (Large → Real-World) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `long-context-1m` / `long-context` | **97.1%** | **97.9%** *(`p = 1.0000`)* | **0.0%** *(HTTP 400: `11.44×` 1M)* | `$0.04207` *(cached; `$0.1581` uncached)* → N/A | Prefix cache busted on edit | **0 B** *(ships `2.10 MiB`/call)* → overflow |
| `long-context-128k` *(+ binary `mtime`)* | N/A | **45.8%** *(`p = 0.0005`)* | **52.8%** *(`p = 0.0005`)* | `$0.01556` → `$0.01644` | Truncated (`16.4%` / `1.3%`) | **0 B** *(ships `342–364 KiB`/call)* |
| `bm25-fixed` / `hybrid-open` *(single-shot)* | `85.7%` / `88.6%` | `89.6%` *(`p = 0.0615`)* / `85.4%` *(`p = 0.0185`)* | `66.7%` *(`p = 0.0005`)* / `72.2%` *(`p = 0.0020`)* | `$0.00066`–`$0.00078` → `$0.00105`–`$0.00129` | `0/6` *(`*-static`, no watcher)* | `6.6–14.9 MiB` → `104.1–215.4 MiB` |
| `agentic-open` *(equal-compute multi-step)* | N/A | **93.8%** *(`p = 0.2694`; `75%` `pass^3`)* | **100.0%** *(`p = 1.0000`; `100%` `pass^3`)* | `$0.00460` → `$0.00656` | Static unless watched | `14.85 MiB` → `215.41 MiB` *(`13 min` embed)* |
| **KB-RAG (`kb-rag-agent`)** | **97.1%** | **97.9%** *(`100%` `pass^3`)* | **100.0%** *(`91.7%` `pass^3`)* | `$0.00553` → `$0.00644` | **6/6 strict** *(0 stale leaks)* | **0 B** → **0 B** *(`<1 s` index; `0/0/0` DB)* |

> **Honest trade-offs:** `long-context-1m` ties KB-RAG on `scale_kb_v2` (`97.9%`, `p = 1.0000`, `1,733 ms`) at `7.6×` cached / `28.6×` uncached cost and `2.10 MiB`/call line-numbered prompt egress (`1.91 MiB` raw vault), then hits HTTP 400 overflow at `6,557` notes (`11.44×` 1M). Equal-compute `agentic-open` ties KB-RAG on `obsidian_help_v1` (`100.0%`, `p = 1.0000`) with slightly faster p50 (`3,089 ms` vs. `3,478 ms`), higher `pass^3` (`100.0%` vs. `91.7%`), and higher Rubric #3 entailment (`98.4%` vs. `96.7%`), while costing slightly more (`$0.00656` vs. `$0.00644`), persisting `215.41 MiB` server-side (`13 min` MPS embed vs. `<1 s` local index), and trailing on `scale_kb_v2` `pass^3` (`75.0%` vs. `100.0%`), superseded temporal chains (`66.7%` vs. `100.0%`), p50/p95 latency (`3,413 / 8,853 ms` vs. `3,049 / 6,620 ms`), and `scale_kb_v2` Rubric #3 entailment (`91.3%` vs. `100.0%`). See [`kb-eval-bench/RESULTS.md`](https://github.com/knowledge-base-rag/kb-eval-bench/blob/main/RESULTS.md) for full tables, exact `p`-values, Rubric #3 verdicts, raw traces, and every failure mode.

---

## 1. Zero-Cloud Standalone Local MCP Server (`kb-rag-agent mcp`)

Use `kb-rag-agent` completely offline as a fast local stdio MCP server for your Obsidian vault or any local Markdown folders — no KB-RAG server or account required.

### Install the binary

```bash
# macOS / Linux (zero sudo; installs binary to ~/.local/bin without running cloud setup)
curl -fsSL https://raw.githubusercontent.com/knowledge-base-rag/kb-rag-agent/main/packaging/unix/install.sh | bash -s -- --no-setup
```

Or build from source (requires Rust 1.99+):

```bash
cargo build --release --locked -p kb-agent --bin kb-rag-agent
```

### Run directly or mount multiple folders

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

#### Repository-Mounted Knowledge Bases & Runtime Exclusions

- **`--vault-scope <external|in-repo>`** (env: `KB_RAG_MCP_VAULT_SCOPE`, default: `external`): Controls MCP `initialize` server instructions and `tools/list` descriptions. Use `external` (default) for personal/out-of-workspace vaults so coding agents keep using native `rg`/`glob`/`read_file` inside the active git repo; use `in-repo` when mounting a repository-local docs or research knowledge base.
- **`--instructions <TEXT>`** (env: `KB_RAG_MCP_INSTRUCTIONS`): Overrides the default `initialize` `instructions` string sent to the MCP client for either scope.
- **`--exclude-glob <GLOB>`** (repeatable on `kb-rag-agent mcp`, `kb-rag-agent search`, and `kb-rag-agent status`): Excludes matching vault-relative paths (e.g., `--exclude-glob '_templates/**' --exclude-glob 'archive/**'`) across indexing, live reloads, `vault_search`, `vault_list`, `vault_grep`, `vault_read_verified`, and one-shot CLI search/status without creating or modifying `.kb-rag-ignore` inside the vault.

### One-Shot Local CLI (`kb-rag-agent search` & `kb-rag-agent status`)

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

### Configure Claude Desktop / Cursor / Windsurf

Add `kb-rag-agent` to your MCP client configuration (e.g., `claude_desktop_config.json`, `.cursor/mcp.json`, or Windsurf MCP settings):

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

### Frontmatter Metadata & Point-in-Time (`as_of`) Search Filters

Local stdio MCP (`vault_search`, `vault_list`, `vault_grep`), remote Streamable HTTP `/mcp`, and live tunnel `SearchNotes` accept optional structured filtering parameters:

- `frontmatter`: array of `{ "key", "op", "value" }` filters over YAML frontmatter fields.
- `as_of`: ISO-8601 date/timestamp cutoff enforcing **fail-closed point-in-time retrieval** (`note_ts <= cutoff_ts`, excluding undated notes, notes superseded on/before `cutoff_ts`, and notes expired before `cutoff_ts`).
- `as_of_field`: optional frontmatter timestamp field name (for example, `known_at_ts`). When omitted, `as_of` checks `known_at_ts`, `effective_date`, `published_at`, `published`, `upload_date`, `date`, `updated`, `created`, `year` (supporting ISO dates, compact `YYYYMMDD`, and 4-digit `YYYY`), and finally filesystem mtime (`updated_at`) unless strict mode is enabled.
- `strict_as_of`: optional boolean flag (requires `as_of`) that fails closed and excludes notes lacking explicit frontmatter timestamps instead of falling back to mutable filesystem mtime (`updated_at`). For strict PIT replay across an entire process (e.g. fresh `git clone` / worktrees), pass `--as-of-no-mtime-fallback` (or `KB_RAG_AS_OF_NO_MTIME_FALLBACK=true` / `"as_of_no_mtime_fallback": true` in `config.json`) to `mcp`, `search`, `status`, `run`, or `serve-once` (use `--as-of-no-mtime-fallback=false` to override an active env/config default).

Filters are applied uniformly across BM25, quantized semantic embeddings, Reciprocal Rank Fusion (RRF), substring fallback, hit outlinks, and HippoRAG wikilink/Markdown-link/Pandoc-citation PPR. During tunnel registration, `kb-rag-agent` advertises the `search_filters` and `strict_as_of` capabilities and echoes `filters_applied` metadata in search responses so servers fail closed instead of silently dropping filters on older agents.

```json
{
  "query": "revenue recognition guidance",
  "frontmatter": [{ "key": "company", "op": "eq", "value": "AAPL" }],
  "as_of": "2025-03-15",
  "as_of_field": "known_at_ts"
}
```

### Enable Local Hybrid Semantic Search (Optional)

By default, `kb-rag-agent` indexes notes locally with pure-Rust BM25, wikilink resolution, and regex/literal grep. To add local dense semantic recall fused via Reciprocal Rank Fusion (RRF) in **zero-cloud standalone `mcp` mode** (no `config.json` or `link` required), pass `KB_RAG_AGENT_EMBEDDINGS_*` environment variables directly in your MCP client config:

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

E5-family models (such as `intfloat/multilingual-e5-small`) automatically receive `query: ` / `passage: ` prefixing and a calibrated `0.78` `min_cosine` default (overrideable via `KB_RAG_AGENT_EMBEDDINGS_PREFIX_MODE` and `KB_RAG_AGENT_EMBEDDINGS_MIN_COSINE`). If you have already linked a `config.json` via `kb-rag-agent setup` or `link`, you can also persist embedding settings via `kb-rag-agent configure-embeddings` (and revert to pure BM25 with `kb-rag-agent configure-embeddings --clear`).

#### Zero-Ollama Built-In On-Device Embeddings (Opt-In `--features local-embed`)

To run dense multilingual semantic search completely in-process with **pure Rust (`candle`) and zero Ollama / zero C++ or ONNX DLLs**, build or install with the opt-in `local-embed` Cargo feature (kept OFF by default in prebuilt GitHub Release archives so default binaries stay lean):

```bash
# Build from source (or install with `cargo install kb-agent --features local-embed`)
cargo build --release --locked -p kb-agent --bin kb-rag-agent --features local-embed

# Download & SHA-256-verify intfloat/multilingual-e5-small into ~/.cache/kb-rag-agent/models/
# and enable it in config.json (or pass --download-only for standalone MCP mode)
kb-rag-agent enable-semantic

# Or launch standalone zero-cloud MCP directly with built-in on-device embeddings
kb-rag-agent mcp --local-embed --vault /Users/you/Documents/ObsidianVault
```

- **100% offline reuse after initial download:** Model weights (`config.json`, `tokenizer.json`, `model.safetensors`, `465.1 MiB` total for `intfloat/multilingual-e5-small`) are SHA-256-verified, written atomically to `~/.cache/kb-rag-agent/models/<org>/<repo>/` (overrideable via `KB_RAG_AGENT_MODELS_CACHE_DIR` / `KB_RAG_AGENT_HF_ENDPOINT`), and reused offline with zero network calls.
- **Bounded RAM & automatic idle unloading:** Safe-Rust streaming safetensors loading (zero `unsafe` mmap, zero duplicate full-file buffer) plus length-bucketed micro-batching keeps real-weights `intfloat/multilingual-e5-small` indexing under `~884 MiB` peak RSS (`~637 MiB` steady-state physical footprint while loaded) and drops loaded weights automatically after `300s` of inactivity (`--idle-unload-secs` / `KB_RAG_AGENT_EMBEDDINGS_IDLE_UNLOAD_SECS`, set `0` to keep resident), reclaiming physical footprint back to `~38 MiB` while keeping the quantized `i8` vector index live and transparently reloading offline on the next query.
- **Same privacy guarantees:** Vectors are quantized to scalar `i8` and cached strictly on your machine (`0600` file permissions) with **zero note text persisted** and **0 bytes of vault text or embeddings ever leaving your device**.
- **Release packaging decision (`v0.12.0`):** Prebuilt GitHub Releases and GHCR Docker images continue shipping the lean default binary (`20.09 MiB` stripped / `8.40 MiB` `.gz`, vs. `23.40 MiB` / `9.51 MiB` `.gz` and ~2.4× longer clean release compile time with `--features local-embed`), while CI enforces `cargo clippy` + `cargo test` with `--features local-embed` on every commit. Users who want zero-Ollama in-process embeddings opt in via `cargo install kb-agent --features local-embed` (or `cargo build --release --locked -p kb-agent --bin kb-rag-agent --features local-embed`), while users running Ollama/LM Studio/vLLM can enable hybrid semantic search directly with the default prebuilt binary.

### Opt-In Local Vault Adaptation (`kb-rag-agent adaptation`)

Keep personal acronyms, synonyms, and confirmed citation hubs strictly on your machine (`0600` JSON under `~/.cache/kb-rag-agent/adaptation/<vault-fingerprint>.json`, **OFF by default**, **0 B uploaded** over the tunnel or MCP wire, never mutating vault files):

```bash
# Add vault-local acronym/synonym expansions (bounded, deterministic, single-hop)
kb-rag-agent adaptation glossary-add K8S kubernetes --vault ~/Documents/ObsidianVault
kb-rag-agent adaptation glossary-add NISA jp_new_nisa --vault ~/Documents/ObsidianVault
kb-rag-agent adaptation glossary-add CR "closed route" --vault ~/Documents/ObsidianVault

# Pin a confirmed local citation hub note (strictly respects scope, frontmatter & as_of PIT filters)
kb-rag-agent adaptation hub-pin architecture/overview.md --weight 1.0 --vault ~/Documents/ObsidianVault

# Opt in, inspect, disable, or reset cleanly at any time
kb-rag-agent adaptation enable --vault ~/Documents/ObsidianVault
kb-rag-agent adaptation inspect --vault ~/Documents/ObsidianVault --json
kb-rag-agent adaptation disable --vault ~/Documents/ObsidianVault
kb-rag-agent adaptation reset --vault ~/Documents/ObsidianVault
```

Override storage or disable per-process via `KB_RAG_ADAPTATION_DIR` and `KB_RAG_ADAPTATION_ENABLED=false` (or `kb-rag-agent adaptation status|glossary-remove|hub-unpin`).

---

## 2. Zero-Trust Local PDF & DOCX Ingestion

`kb-rag-agent` extracts local `.pdf` and `.docx` documents directly on your device using a **pure-Rust, zero-LLM, zero-C/C++-FFI** pipeline (`pdf_oxide`, `zip`, `quick-xml`):

- **Parser & content hardening:** Magic-byte verification, file size / page / zip entry / uncompressed-size / compression-ratio caps, XXE rejection, panic isolation, automatic secret-material quarantine, DOCX tracked-deletion (`w:del`) & hidden-text (`w:vanish`) stripping, and per-page PDF grading (hidden text, micro-font, scanned pages, CJK garble) that emits honest abstention stubs for unreadable pages instead of silent garbage.
- **Typed page & section citations:** Emits structured `SourceLocator` variants (`DocumentPage` `#page=<N>:<start>-<end>` and `DocumentSection` `#section=<idx>:<start>-<end>`) verified against the live file's BLAKE3 hash — stale or modified source files fail closed.

### Strict Quarantine (Default — `--ingest-mode quarantine`)

By default (`quarantine`), raw `.pdf`/`.docx` files never enter live Q&A until reviewed and promoted:

```bash
# 1. Extract local PDFs/DOCX deterministically into _staging/
kb-rag-agent ingest run --vault ~/Documents/Notes

# 2. Inspect extraction grades, cache, and stale-source status
kb-rag-agent ingest status --vault ~/Documents/Notes

# 3. Cryptographically verify and promote a reviewed draft into the live vault
kb-rag-agent ingest approve _staging/contract.md --vault ~/Documents/Notes --dest contracts/2026
# Pass --allow-partial-verified if unverified pages should remain explicit abstention stubs
```

### Opt-In Verified-Only Auto Mode (`--ingest-mode auto-verified-only`)

Pass `--ingest-mode auto-verified-only` (or set `KB_RAG_INGEST_MODE=auto-verified-only`) on `kb-rag-agent run`, `mcp`, `serve-once`, or `ingest run --mode auto-verified-only` to index verified PDF/DOCX pages automatically into the local BLAKE3-keyed incremental cache while keeping unverified pages as explicit abstention stubs:

```bash
kb-rag-agent run --ingest-mode auto-verified-only
```

---

## 3. Connect to a KB-RAG Web Workspace (Live Tunnel + Local Agent LLM Relay)

When you want cross-device web/mobile Q&A over your local vaults, connect `kb-rag-agent` to a hosted or self-hosted KB-RAG server over an outbound-only HTTPS/SSE tunnel (port 443, zero open inbound ports):

```bash
# Interactive guided wizard (macOS / Linux / Windows)
kb-rag-agent setup

# Point to a self-hosted KB-RAG server via --server or KB_RAG_SERVER
KB_RAG_SERVER=https://kb.example.com kb-rag-agent setup --ask-server
```

### Local Zero-Knowledge Agent LLM Relay & CN / Global ZDR Presets

Configure your LLM provider **once** on your machine so phones, tablets, and browsers can chat through your local agent without pasting API keys into every browser or ever storing keys on the KB-RAG server. `kb-rag-agent configure-llm` ships with curated **China and Global Zero Data Retention (ZDR)** presets alongside local loopback runtimes:

| Region / Profile | Preset IDs (`--provider`) | Notes |
| --- | --- | --- |
| **Global / ZDR** | `bailian-intl`, `openrouter`, `fireworks`, `openai`, `deepseek` | Alibaba Bailian Global (Singapore, no data retention; legacy alias `qwen`), OpenRouter (ZDR option), Fireworks AI (US/EU, no data retention), OpenAI, DeepSeek |
| **China & Cross-Region ZDR** | `tencent-tokenhub`, `bailian-cn`, `volcano-ark`, `glm` | Tencent TokenHub (no data retention, China & Global), Alibaba Bailian China, Volcano Engine Ark, Zhipu GLM |
| **100% Local (`127.0.0.1`)** | `ollama`, `lmstudio`, `vllm` | Local OpenAI-compatible inference with no cloud API key |
| **Custom OpenAI-Compatible** | `custom` | Any local or remote HTTPS OpenAI-compatible API endpoint (optional API key) |

```bash
# Global / CN ZDR BYOK preset examples
KB_RAG_AGENT_LLM_API_KEY="sk-..." kb-rag-agent configure-llm \
  --provider bailian-intl \
  --model qwen-flash

KB_RAG_AGENT_LLM_API_KEY="sk-..." kb-rag-agent configure-llm \
  --provider tencent-tokenhub \
  --model deepseek-flash

KB_RAG_AGENT_LLM_API_KEY="sk-..." kb-rag-agent configure-llm \
  --provider deepseek \
  --model deepseek-flash

# 100% local inference via Ollama, LM Studio, or vLLM
kb-rag-agent configure-llm \
  --provider ollama \
  --base-url http://127.0.0.1:11434/v1 \
  --model qwen2.5:14b
```

Credentials are stored strictly in your local `config.json` (`0600` on Unix / owner-only NTFS ACL on Windows) and are never uploaded to the KB-RAG server.

#### Optional Third-Party ChatGPT (Codex) OAuth

If you prefer signing in with your personal ChatGPT subscription under OpenAI's Terms of Use instead of using an API key or local model:

```bash
# Desktop browser PKCE login
kb-rag-agent login-openai

# Headless / SSH / Docker / NAS machines (OpenAI Device Code flow)
kb-rag-agent login-openai --device
```

`kb-rag-agent` identifies itself honestly as `"kb-rag-agent"` (`originator`), supports `KB_RAG_OPENAI_OAUTH_CLIENT_ID` override, and keeps OAuth refresh/access tokens strictly in your local `config.json`.

---

## 4. Background Service & Docker / NAS Deployment

### Zero-Sudo Background Service (macOS / Linux / Windows)

```bash
kb-rag-agent service install     # macOS launchd, Linux systemd --user, or Windows Task Scheduler
kb-rag-agent service status      # Check live status, PID, config & log paths
kb-rag-agent service logs -f     # Follow agent logs
kb-rag-agent service uninstall   # Stop & remove service (never touches your vault)
```

### One-Line macOS / Linux Installer

```bash
curl -fsSL https://raw.githubusercontent.com/knowledge-base-rag/kb-rag-agent/main/packaging/unix/install.sh | bash
```

Downloads the matching platform archive from GitHub Releases, verifies `SHA256SUMS.txt`, avoids macOS browser quarantine attributes, installs to `~/.local/bin/kb-rag-agent`, and launches `kb-rag-agent setup`.

### Windows PC (No Admin Required)

Download `kb-rag-agent-windows-x86_64.zip` from [GitHub Releases](https://github.com/knowledge-base-rag/kb-rag-agent/releases), unzip, and run `Start-KB-RAG-Agent.cmd` (supports local paths, mapped NAS drives `Z:\...`, and UNC paths `\\nas\share`).

### Docker / NAS (Synology, QNAP, TrueNAS — `linux/amd64` & `linux/arm64`)

Multi-arch images are published directly from this repository to `ghcr.io/knowledge-base-rag/kb-rag-agent`:

```bash
docker pull ghcr.io/knowledge-base-rag/kb-rag-agent:latest
```

See [packaging/docker/docker-compose.agent.yml](packaging/docker/docker-compose.agent.yml) for a hardened read-only Compose template (`read_only: true`, `cap_drop: [ALL]`, non-root UID `10001`, vault mounted `:ro`).

### Headless Always-On Team Daemon (`systemd` & Docker `:ro`)

Running a shared team vault 24/7 on a Linux VM or NAS instead of a laptop that sleeps? Follow the [Headless Always-On Team Agent Guide](docs/HEADLESS_TEAM_AGENT.md) ([简体中文](docs/HEADLESS_TEAM_AGENT.zh-CN.md)) and hardened reference unit [`packaging/unix/kb-rag-agent.service`](packaging/unix/kb-rag-agent.service).

---

## 5. Workspace Architecture & Reproducible Builds

This repository is a standalone Rust workspace with three crates and zero proprietary server dependencies:

| Crate | Purpose |
| --- | --- |
| [`crates/kb-agent`](crates/kb-agent) | `kb-rag-agent` binary: multi-root scanner, file watcher, pure-Rust PDF/DOCX ingest & BLAKE3 cache, local hybrid BM25 + semantic index, YAML frontmatter & `as_of` point-in-time filter engine, stdio MCP server, outbound tunnel client, local Agent LLM Relay (CN/Global ZDR presets), background service installer, SHA-256 updater, `_staging/` initializer |
| [`crates/kb-vault`](crates/kb-vault) | Pure-Rust Markdown parser, YAML frontmatter & wikilink resolver, BM25 tokenizer, regex/literal grep, vault map |
| [`crates/kb-sync`](crates/kb-sync) | Tunnel wire protocol (`search_filters` capability & `filters_applied` echoes), typed `SourceLocator` (`MarkdownLines`, `DocumentPage`, `DocumentSection`), SemVer comparison, path normalization, canonical symlink containment, hardcoded credential & `.kb-rag-ignore` rules, shared MCP contracts |

### Verify Release Binaries, Opt-In Updates, SLSA Provenance & Container SBOM

Every release asset and multi-arch container image is built directly from SHA-pinned GitHub Actions workflows in [`.github/workflows/release.yml`](.github/workflows/release.yml) (with optional secret-gated macOS Developer ID + notarization and Windows Authenticode signing hooks), accompanied by `SHA256SUMS.txt`, signed **SLSA build provenance attestations** (`actions/attest-build-provenance`), and Docker **SBOM + provenance** manifests.

For managed and corporate laptop safety, **idle background auto-update is opt-in (disabled by default)** — `kb-rag-agent run` never silently mutates binaries unless you explicitly pass `--auto-update` (or set `KB_RAG_AUTO_UPDATE=1` / `"auto_update": true` in `config.json`). On-demand updates remain available anytime via `kb-rag-agent update` (with strict fail-closed SHA-256 verification and optional `--sha256sums SHA256SUMS.txt` cross-check):

```bash
# Check or apply an explicit on-demand update (optional local SHA256SUMS.txt cross-check)
kb-rag-agent update --check
kb-rag-agent update --sha256sums SHA256SUMS.txt

# Opt in to idle background auto-updates when desired (off by default)
kb-rag-agent run --auto-update

# Verify a downloaded release archive (SHA-256 checksum + SLSA build provenance)
sha256sum -c SHA256SUMS.txt
gh attestation verify kb-rag-agent-macos-aarch64.tar.gz --repo knowledge-base-rag/kb-rag-agent

# Verify the GHCR multi-arch container image (SLSA provenance + attached SBOM)
gh attestation verify oci://ghcr.io/knowledge-base-rag/kb-rag-agent:0.12.2 \
  --repo knowledge-base-rag/kb-rag-agent
docker buildx imagetools inspect --format '{{json .SBOM}}' \
  ghcr.io/knowledge-base-rag/kb-rag-agent:0.12.2

# Run the full local test and supply-chain check suite
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check

# Build a release binary from source
cargo build --release --locked -p kb-agent --bin kb-rag-agent
```

---

## Documentation, Community & License

- [kb-eval-bench](https://github.com/knowledge-base-rag/kb-eval-bench) — Open-source black-box citation-verification & personal KB benchmark (`MIT OR Apache-2.0`).
- [docs/HEADLESS_TEAM_AGENT.md](docs/HEADLESS_TEAM_AGENT.md) ([简体中文](docs/HEADLESS_TEAM_AGENT.zh-CN.md)) — Production guide for always-on team daemons (`systemd` & Docker `:ro` on Linux VMs and NAS).
- [THREAT_MODEL.md](THREAT_MODEL.md) — Honest privacy, persistence, transport, and filesystem security boundaries.
- [SECURITY.md](SECURITY.md) — Vulnerability disclosure policy and supported versions.
- [CONTRIBUTING.md](CONTRIBUTING.md) — Development setup, security invariants, and contribution guidelines.
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — Contributor Covenant v2.1 community standards.
- [CHANGELOG.md](CHANGELOG.md) — Release history and `v0.12.2` release notes.
- Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
