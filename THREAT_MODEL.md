# Threat Model & Honest Privacy Architecture

This document states precisely what `kb-rag-agent` guarantees — and what it **does not** guarantee — across standalone local MCP mode and connected tunnel mode.

---

## 1. Two Operating Modes: Local-Only MCP vs. Connected Tunnel

| Property | Standalone `kb-rag-agent mcp` | Connected Tunnel (`kb-rag-agent run`) |
| --- | --- | --- |
| **Network listeners (inbound ports)** | None (stdio only) | None (outbound-only HTTPS/SSE on port 443) |
| **KB-RAG server required?** | No | Yes (hosted `https://kb-rag.syzroy.com` or self-hosted `--server`) |
| **Note text leaving your machine** | **Zero** (unless you point MCP at a cloud LLM client or configure a remote HTTP embedding URL) | Narrow selected chunks / file reads / requested attachments traverse the KB-RAG server's **ephemeral RAM** over TLS during active queries |
| **Server disk / DB persistence of notes** | N/A (no server) | **0 bytes** of note bodies, attachment blobs, or LLM credentials persisted on server disk or database |
| **LLM API keys / OAuth tokens** | N/A | Stored strictly on your machine (`0600` / NTFS ACL); never transmitted to the KB-RAG server |

---

## 2. Zero Server Disk/DB Persistence vs. Ephemeral In-Memory TLS Transport

We draw a sharp, honest distinction between **zero server persistence** and **end-to-end encrypted blind relay**:

1. **Zero Disk & Database Persistence (True in Tunnel Mode):**
   - Your Markdown files, frontmatter, and attachments stay on your PC or NAS.
   - The agent does **not** upload a mirror of your vault to object storage or a server database.
   - When connected to a KB-RAG workspace, the server keeps zero persistent copies of note bodies, attachment binaries, or local LLM secrets.

2. **Ephemeral In-Memory TLS Transport (Honest Trade-Off in Tunnel Mode):**
   - When you browse a note or ask a question through a connected KB-RAG server, the server sends a live RPC over the outbound tunnel asking `kb-rag-agent` to search the local index or read specific verified line ranges.
   - Those **narrow selected snippets, search hits, or opened file bytes** travel over TLS into the KB-RAG server's **ephemeral RAM** so the server can run orchestration, verification, and browser rendering.
   - **What this means for your threat model:** If you run against a hosted KB-RAG server, you are trusting that server operator not to log or exfiltrate ephemeral in-memory payloads. If your threat model prohibits *any* plaintext snippet transit through a third-party server's RAM:
     - Use **`kb-rag-agent mcp`** (100% localhost stdio, zero cloud control plane), **or**
     - **Self-host** your own KB-RAG server (`--server https://your-server.example`).

---

## 3. Local Agent LLM Relay & Optional Embedding Cache

### Agent LLM Relay

- When you configure a local LLM relay (`kb-rag-agent configure-llm` or `login-openai`), your API key, OAuth access/refresh tokens, and private LAN URLs (such as `http://127.0.0.1:11434/v1` for Ollama, vLLM, or LM Studio) are stored **only** in your local `config.json`:
  - **macOS / Linux:** `~/.config/kb-rag-agent/config.json` with mode `0600` (owner read/write only).
  - **Windows:** `%APPDATA%\kb-rag-agent\config.json` with an owner-only NTFS ACL.
- The agent **never** sends API keys, OAuth tokens, or private `base_url` values in heartbeats, capability handshakes, or tunnel replies (`kb-sync` structs structurally exclude them).
- Upstream provider error strings are scrubbed by `sanitize_relay_error_with_secrets` before returning over the tunnel so configured secret values, `Bearer` tokens, prefixed keys (`sk-...`, `kbr_live_...`), JWTs (`eyJ...`), and custom LAN URLs/paths are redacted.
- **Honest third-party inference boundary:** When the Agent LLM Relay calls a cloud LLM provider (DeepSeek, OpenRouter, OpenAI, Qwen, Zhipu GLM, or ChatGPT Codex OAuth), the prompt — including the selected vault evidence chunks — is sent directly from your machine to that LLM provider under that provider's terms and privacy policy. For **100% local inference with zero third-party egress**, configure a local Ollama, LM Studio, or vLLM endpoint.

### Local Hybrid Semantic Vector Cache

- Optional hybrid semantic search (`kb-rag-agent configure-embeddings`) computes embeddings locally (via your configured Ollama/vLLM/LM Studio or OpenAI-compatible `/v1` endpoint).
- Vectors are quantized to scalar `i8` and cached strictly on local disk with `0600` permissions on Unix.
- The cache stores only content hashes and quantized vectors — **zero raw note text** is written to the vector cache, and vectors are never uploaded to KB-RAG servers.
- As with chat models, if you point `configure-embeddings` at a remote cloud embedding API instead of local Ollama/vLLM, chunk text is sent to that embedding provider to compute vectors.

---

## 4. Local Filesystem Boundary & Defense-in-Depth

`kb-rag-agent` enforces multiple layers of local filesystem containment on **every** scan and **every** on-demand file/attachment read:

1. **Hardcoded Secret & Credential Blocking (Non-Overridable):**
   - `CREDENTIAL_IGNORE_PATTERNS` in `crates/kb-sync/src/ignore.rs` are matched case-insensitively on both initial indexing and on-demand reads and **cannot** be bypassed by remote requests:
     - `.env`, `.env*`, `.env*/**`
     - `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.kdbx`
     - `id_rsa*`, `id_ed25519*`
     - `*credentials*`, `*secret*` (files and directories)
     - `*.sqlite`, `*.db`
   - Default ignore rules also exclude `.obsidian/**`, `.git/**`, `.trash/**`, `_inbox/**`, `_staging/**`, `.DS_Store`, `Thumbs.db`, `*.tmp`, and `~*`.

2. **User-Defined Exclusions (`.kb-rag-ignore`):**
   - Place a `.kb-rag-ignore` file (gitignore-style glob syntax) at the root of any mounted vault folder to exclude private directories or file patterns from both indexing and reads.

3. **TOCTOU-Resistant Canonical Symlink Containment & Per-Mount Isolation:**
   - Every requested path is normalized (`normalize_rel_path`), checked against ignore & credential rules, canonicalized, and verified (`verify_no_symlink_escape`) to remain strictly inside the specific canonical mount root before opening.
   - Symlinks pointing outside a mounted vault root (or across separate multi-root mounts) are rejected.

4. **Live-Note Read-Only Invariant & Confined `_staging/` Drafts:**
   - `kb-rag-agent mcp` is strictly read-only and never writes to any mounted folder.
   - `kb-rag-agent run` never modifies, moves, or deletes your live vault notes. When connected to a KB-RAG server with a writable primary vault mount, it accepts server-authorized `WriteStagingDraft` RPCs strictly confined to `<primary_vault>/_staging/<sanitized>.md` with mandatory `review_status: pending` YAML frontmatter (refusing traversal, symlinks, and any writes when mounted read-only such as `:ro` in Docker).
   - All notes inside `_staging/` (and any note marked `review_status: pending` / `rejected` / `kb_rag_exclude: true` in frontmatter) remain excluded from search and Q&A until you explicitly review and promote them.

5. **Zero Open Inbound Ports:**
   - All tunnel communication uses outbound-only HTTPS/SSE connections initiated by `kb-rag-agent` to the configured server URL. No router port forwarding, inbound firewall holes, or public IP exposure is required.
   - Note: Interactive browser PKCE OAuth (`login-openai`) briefly binds a localhost-only callback listener on `127.0.0.1:1455` while waiting for the OAuth redirect; use `login-openai --device` (Device Code flow) or `--manual` to avoid binding any local port.

---

## 5. Supply Chain & Self-Update Verification

- Release archives and raw binaries are built transparently from public source commits in [`.github/workflows/release.yml`](.github/workflows/release.yml) with published `SHA256SUMS.txt` and conditional secret-gated macOS Developer ID / Windows Authenticode signing hooks.
- `packaging/unix/install.sh` verifies `SHA256SUMS.txt` before installing downloaded binaries.
- Built-in self-updates (`kb-rag-agent update [--sha256sums SHA256SUMS.txt]` and opt-in idle auto-update) fail closed on missing or mismatched SHA-256 digests before performing an atomic binary swap and support automatic rollback if the updated binary fails startup health checks.
- Idle background auto-update is **disabled by default** for managed/corporate laptop safety; opt in explicitly via `--auto-update`, `KB_RAG_AUTO_UPDATE=1`, or `"auto_update": true` in `config.json` (override off anytime with `--no-auto-update` / `KB_RAG_NO_AUTO_UPDATE=1`, and always disabled inside Docker containers with `KB_RAG_IN_DOCKER=1`).

---

## 6. Out of Scope / Residual Risks

- **Compromised local host / OS user account:** Anyone who already has access to your OS user account can read your vault files and `config.json` directly.
- **Compromised or misconfigured `KB_RAG_SERVER`:** A malicious server you choose to connect to in tunnel mode can issue authorized read/search RPCs within your mounted vaults (bounded by secret-blocking and `.kb-rag-ignore` rules), invoke your configured local LLM relay, and (if your primary vault is mounted writable) send `WriteStagingDraft` RPCs confined strictly to `<primary_vault>/_staging/*.md` with `review_status: pending`. Always verify `--server` / `KB_RAG_SERVER`, mount vaults read-only (`:ro`) in Docker if you never want staging drafts written, and rotate or revoke `kbr_live_...` agent tokens if compromised.
- **Secrets pasted inside regular `.md` notes:** Hardcoded credential blocking filters by filename/path patterns, not arbitrary note prose. Avoid storing raw passwords or private keys inside ordinary Markdown notes, or exclude those folders via `.kb-rag-ignore`.
