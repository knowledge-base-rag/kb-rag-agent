# kb-rag-agent

[English](README.md) · [简体中文](README.zh-CN.md)

[![CI](https://github.com/knowledge-base-rag/kb-rag-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/knowledge-base-rag/kb-rag-agent/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/knowledge-base-rag/kb-rag-agent?sort=semver)](https://github.com/knowledge-base-rag/kb-rag-agent/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-APACHE)
[![Security Policy](https://img.shields.io/badge/security-policy-brightgreen.svg)](SECURITY.md)

**Let AI search your private notes, PDFs, and Word docs—without ever uploading your files to a cloud database.**

`kb-rag-agent` is a single pure-Rust binary that indexes local Markdown folders, Obsidian vaults, PDFs, and `.docx` files on your own disk in seconds. Use it 100% offline over local MCP or the CLI, bundle it inside the native [**KB-RAG Desktop App**](https://github.com/knowledge-base-rag/kb-rag#native-desktop-app-macos--windows) (macOS & Windows, zero terminal, zero account, 0 bytes to KB-RAG servers), or connect it over an outbound tunnel to a [KB-RAG](https://kb-rag.syzroy.com) web workspace while keeping **0 bytes** of note bodies, attachments, or API keys persisted on the server.

- **Local-first & always fresh:** Watches folders live and returns exact file paths, line/page numbers, verbatim excerpts, and checksums straight from disk.
- **Safe around private folders:** Hardcoded secret-file blocking (`.env*`, `*.key`, `*.pem`, SSH keys, credentials, `*.db`), `.kb-rag-ignore`, `--exclude-glob`, and symlink containment.
- **Zero-trust PDF & DOCX parsing:** Pure-Rust, zero-LLM extraction with Strict Quarantine by default and BLAKE3 stale-source verification.
- **Verified retrieval:** Pure-Rust BM25 + wikilink/citation graph PPR + optional local semantic embeddings, YAML frontmatter filters, and fail-closed point-in-time (`as_of`) cutoffs.

---

## Quickstart

### Install

```bash
# macOS / Linux (zero sudo, SHA-256 verified, installs to ~/.local/bin)
curl -fsSL https://raw.githubusercontent.com/knowledge-base-rag/kb-rag-agent/v0.12.7/packaging/unix/install.sh | bash -s -- --no-setup
```

```powershell
# Windows (no admin, zero unzip, SHA-256 verified — PowerShell 5.1 & 7)
iex "& { $(irm 'https://raw.githubusercontent.com/knowledge-base-rag/kb-rag-agent/v0.12.7/packaging/windows/bootstrap.ps1') } -InstallAutoStart -RunNow"
```

- **Prefer a native Desktop App (no terminal)?** Download [**KB-RAG Desktop**](https://github.com/knowledge-base-rag/kb-rag-desktop/releases) (macOS `.dmg` & Windows `.msi`/`.zip`, verified via `SHA256SUMS.txt`; issues at [`kb-rag-desktop/issues`](https://github.com/knowledge-base-rag/kb-rag-desktop/issues)) — it bundles `kb-rag-agent` as its local MCP/tunnel sidecar, shares the same `0600` / NTFS-ACL `config.json`, adds 1-click SHA-256-verified on-device semantic search, and runs 100% local-first by default with zero account.
- **Windows (.zip bundle, no admin):** Download `kb-rag-agent-windows-x86_64.zip` from [GitHub Releases](https://github.com/knowledge-base-rag/kb-rag-agent/releases), right-click → **Extract All...**, and double-click `Start-KB-RAG-Agent.cmd`.
- **Docker / NAS (`linux/amd64`, `linux/arm64`):** `docker pull ghcr.io/knowledge-base-rag/kb-rag-agent:latest` (see [docker-compose.agent.yml](packaging/docker/docker-compose.agent.yml)).
- **From source (Rust 1.99+):** `cargo build --release --locked -p kb-agent --bin kb-rag-agent`

### Option A: Zero-Cloud Local MCP & CLI (No Account Required)

Run directly as a read-only local stdio MCP server (logs strictly to `stderr`) or run one-shot offline queries:

```bash
# Local stdio MCP server for one or more folders
kb-rag-agent mcp --vault ~/Documents/ObsidianVault

# One-shot terminal/script search (supports --json, --frontmatter, --as-of, --exclude-glob)
kb-rag-agent search "revenue recognition" --vault ~/Documents/ObsidianVault --json
```

Add to Claude Desktop (`claude_desktop_config.json`), Cursor (`.cursor/mcp.json`), or Windsurf:

```json
{
  "mcpServers": {
    "obsidian-vault": {
      "command": "/Users/you/.local/bin/kb-rag-agent",
      "args": ["mcp", "--vault", "notes=/Users/you/Documents/ObsidianVault"]
    }
  }
}
```

Exposes 5 read-only tools: `vault_search`, `vault_list`, `vault_grep`, `vault_read_verified`, and `vault_status`.

→ **Full reference:** [Local MCP, CLI, Filters, Semantic Search & Adaptation](docs/LOCAL_MCP_AND_SEARCH.md)

### Option B: Connect to a KB-RAG Web Workspace

Connect your local folders to a hosted ([kb-rag.syzroy.com](https://kb-rag.syzroy.com)) or self-hosted KB-RAG workspace over an outbound-only HTTPS/SSE tunnel (port 443, zero open inbound ports):

```bash
kb-rag-agent setup                # Guided wizard (pass --ask-server for self-hosted)
kb-rag-agent service install      # Zero-sudo background service (launchd / systemd --user / Task Scheduler)
kb-rag-agent service status       # Check status, PID, config & log paths
```

Configure your LLM provider **once** on your own machine (`kb-rag-agent configure-llm`, with curated CN & Global Zero Data Retention presets, Ollama/LM Studio/vLLM, or optional ChatGPT OAuth) so browsers and phones chat through your local agent without ever storing API keys on the server.

- **LLM Relay, ZDR presets & verification:** [Tunnel, Local LLM Relay & Reproducible Builds](docs/TUNNEL_AND_LLM_RELAY.md)
- **24/7 shared team servers (`systemd` / Docker `:ro`):** [Headless Always-On Team Agent Guide](docs/HEADLESS_TEAM_AGENT.md)

---

## Local PDF & DOCX Ingestion

`.pdf` and `.docx` files are extracted locally in pure Rust (zero LLM, zero C/C++ FFI) under **Strict Quarantine** by default (`_staging/` review before entering live Q&A), or opt-in `--ingest-mode auto-verified-only`:

```bash
kb-rag-agent ingest run --vault ~/Documents/Notes
kb-rag-agent ingest status --vault ~/Documents/Notes
kb-rag-agent ingest approve _staging/contract.md --vault ~/Documents/Notes --dest contracts/2026
```

→ **Full reference:** [Zero-Trust Local PDF & DOCX Ingestion](docs/DOCUMENT_INGESTION.md)

---

## Benchmark Proof ([`kb-eval-bench`](https://github.com/knowledge-base-rag/kb-eval-bench))

Black-box evaluation on [`knowledge-base-rag/kb-eval-bench`](https://github.com/knowledge-base-rag/kb-eval-bench) (`deepseek-chat`, `temp = 0.0`, `$0` on-disk quote/mutation verifiers; reproduce offline via `cargo run -p kb-eval-bench -- --offline-demo`):

| System | Large Synth (`1,240` notes, `585K` tok) | Real-World `obsidian-help` (`6,557` notes, `12.0M` tok) | Cost / Verified (Large → Real-World) | Live Mutation (`6` cases) | Persisted Server Bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| `long-context-1m` | **97.9%** | **0.0%** *(HTTP 400: `11.44×` 1M)* | `$0.042` *(cached)* → N/A | Cache busted on edit | **0 B** *(ships `2.10 MiB`/call)* |
| `long-context-128k` | `45.8%` | `52.8%` | `$0.016` → `$0.016` | Truncated | **0 B** *(ships `342–364 KiB`/call)* |
| `bm25-fixed` / `hybrid-open` | `89.6%` / `85.4%` | `66.7%` / `72.2%` | `$0.0007–$0.0008` → `$0.0011–$0.0013` | `0/6` *(static)* | `6.6–14.9 MiB` → `104–215 MiB` |
| `agentic-open` *(equal-compute)* | `93.8%` | **100.0%** | `$0.0046` → `$0.0066` | Static unless watched | `14.9 MiB` → `215.4 MiB` *(`13m` embed)* |
| **KB-RAG (`kb-rag-agent`)** | **97.9%** | **100.0%** | `$0.0055` → `$0.0064` | **6/6 strict** | **0 B** *(`<1 s` index; `0/0/0` DB)* |

> **Honest trade-offs:** `long-context-1m` ties on `1,240` notes (`p = 1.0000`, faster p50) at `7.6×` cached / `28.6×` uncached cost before overflowing on `6,557` notes. Equal-compute `agentic-open` ties on `obsidian-help` (`100%`, slightly faster p50 and `100%` vs `91.7%` `pass^3`), while persisting `215.4 MiB` server-side (`13 min` embed) and trailing on `scale_kb_v2` `pass^3` (`75%` vs `100%`) and temporal chains (`66.7%` vs `100%`). See [`kb-eval-bench/RESULTS.md`](https://github.com/knowledge-base-rag/kb-eval-bench/blob/main/RESULTS.md) for full tables, `p`-values, reasoning & PDF/DOCX tracks, and raw traces.

---

## Security, Supply Chain & Updates

- **Opt-in updates (off by default):** `kb-rag-agent run` never silently self-updates unless explicitly enabled (`--auto-update` or `KB_RAG_AUTO_UPDATE=1`). Upgrade on demand with fail-closed SHA-256 verification via `kb-rag-agent update`.
- **Verifiable builds:** Every GitHub Release and GHCR container ships `SHA256SUMS.txt`, signed **SLSA build provenance** (`gh attestation verify`), and Docker **SBOM** manifests built from SHA-pinned workflows ([`.github/workflows/release.yml`](.github/workflows/release.yml)).
- **Honest security boundaries:** See [THREAT_MODEL.md](THREAT_MODEL.md) for what stays on disk vs. what traverses TLS during Web Workspace Q&A.

---

## Documentation & License

- [docs/LOCAL_MCP_AND_SEARCH.md](docs/LOCAL_MCP_AND_SEARCH.md) — Multi-mount MCP, CLI `search`/`status`, `frontmatter` & `as_of` filters, local hybrid/on-device embeddings, and vault adaptation.
- [docs/DOCUMENT_INGESTION.md](docs/DOCUMENT_INGESTION.md) — Zero-trust local PDF & DOCX extraction, Strict Quarantine, and BLAKE3 stale-source verification.
- [docs/TUNNEL_AND_LLM_RELAY.md](docs/TUNNEL_AND_LLM_RELAY.md) — Web Workspace tunnel, CN/Global ZDR LLM Relay presets, Codex OAuth, SLSA/SBOM verification, and crate architecture.
- [docs/HEADLESS_TEAM_AGENT.md](docs/HEADLESS_TEAM_AGENT.md) — Production 24/7 team daemon deployment (`systemd` & Docker `:ro`).
- [THREAT_MODEL.md](THREAT_MODEL.md) · [SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) · [CHANGELOG.md](CHANGELOG.md)
- Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
