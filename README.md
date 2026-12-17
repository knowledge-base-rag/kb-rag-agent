# kb-rag-agent

[![CI](https://github.com/knowledge-base-rag/kb-rag-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/knowledge-base-rag/kb-rag-agent/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/knowledge-base-rag/kb-rag-agent?sort=semver)](https://github.com/knowledge-base-rag/kb-rag-agent/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-APACHE)
[![Security Policy](https://img.shields.io/badge/security-policy-brightgreen.svg)](SECURITY.md)

Zero-retention local Markdown & Obsidian tunnel agent and **standalone zero-cloud MCP server** with pure-Rust BM25 + optional local hybrid semantic search.

- **Zero-cloud standalone MCP server (`kb-rag-agent mcp`):** Expose one or more local Markdown folders or Obsidian vaults to Claude Desktop, Cursor, Windsurf, or any MCP client strictly over local stdio — no account, no cloud server, no network egress.
- **Live On-Demand Tunnel (`kb-rag-agent run`):** Optionally link your local vaults to a [KB-RAG](https://kb-rag.syzroy.com) web workspace (hosted or self-hosted) over outbound-only HTTPS/SSE with **zero bytes of note bodies or credentials stored on the server**.
- **Built-in defense-in-depth:** Hardcoded secret-file blocking (`.env*`, `*.key`, `*.pem`, `id_rsa*`, `*credentials*`, `*secret*`, `*.db`, etc.), `.kb-rag-ignore`, TOCTOU canonical symlink containment, and per-mount isolation.

See [THREAT_MODEL.md](THREAT_MODEL.md) for an honest breakdown of what stays on your machine vs. what traverses TLS when connected to a control plane, and [SECURITY.md](SECURITY.md) for vulnerability reporting.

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
# Single folder
kb-rag-agent mcp --vault ~/Documents/ObsidianVault

# Multiple named mounts (each mount is isolated with its own canonical root)
kb-rag-agent mcp \
  --vault notes=~/Documents/ObsidianVault \
  --vault papers=~/Research/MarkdownNotes
```

The local stdio server exposes three verified read-only MCP tools (`vault_search`, `vault_read_verified`, `vault_status`) and writes all logs strictly to `stderr` so `stdout` carries clean JSON-RPC 2.0 frames.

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

Vectors are quantized to scalar `i8` and cached strictly on your machine (`0600` file permissions) with **zero note text persisted** in the cache file.

---

## 2. Connect to a KB-RAG Web Workspace (Live Tunnel + Local Agent LLM Relay)

When you want cross-device web/mobile Q&A over your local vaults, connect `kb-rag-agent` to a hosted or self-hosted KB-RAG server over an outbound-only HTTPS/SSE tunnel (port 443, zero open inbound ports):

```bash
# Interactive guided wizard (macOS / Linux / Windows)
kb-rag-agent setup

# Point to a self-hosted KB-RAG server via --server or KB_RAG_SERVER
KB_RAG_SERVER=https://kb.example.com kb-rag-agent setup --ask-server
```

### Local Zero-Knowledge Agent LLM Relay

Configure your LLM provider **once** on your machine so phones, tablets, and browsers can chat through your local agent without pasting API keys into every browser or ever storing keys on the KB-RAG server:

```bash
# Standard BYOK API keys (recommended): DeepSeek, Alibaba Bailian (Global/CN), Tencent TokenHub,
# Volcano Engine Ark, OpenRouter, Fireworks AI, Zhipu GLM, OpenAI (legacy alias: qwen -> bailian-intl)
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

## 3. Background Service & Docker / NAS Deployment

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

---

## 4. Workspace Architecture & Reproducible Builds

This repository is a standalone Rust workspace with three crates and zero proprietary server dependencies:

| Crate | Purpose |
| --- | --- |
| [`crates/kb-agent`](crates/kb-agent) | `kb-rag-agent` binary: multi-root scanner, file watcher, local hybrid BM25 + semantic index, stdio MCP server, outbound tunnel client, local Agent LLM Relay, background service installer, SHA-256 updater, `_staging/` initializer |
| [`crates/kb-vault`](crates/kb-vault) | Pure-Rust Markdown parser, YAML frontmatter & wikilink resolver, BM25 tokenizer, regex/literal grep, vault map |
| [`crates/kb-sync`](crates/kb-sync) | Tunnel wire protocol, SemVer comparison, path normalization, canonical symlink containment, hardcoded credential & `.kb-rag-ignore` rules, shared MCP contracts |

### Verify release binaries & build from source

Every release asset is built directly from public commits in [`.github/workflows/release.yml`](.github/workflows/release.yml), accompanied by `SHA256SUMS.txt` and signed SLSA build provenance attestations:

```bash
# Verify a downloaded release archive (checksum + SLSA provenance)
sha256sum -c SHA256SUMS.txt
gh attestation verify kb-rag-agent-macos-aarch64.tar.gz --repo knowledge-base-rag/kb-rag-agent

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

- [THREAT_MODEL.md](THREAT_MODEL.md) — Honest privacy, persistence, transport, and filesystem security boundaries.
- [SECURITY.md](SECURITY.md) — Vulnerability disclosure policy and supported versions.
- [CONTRIBUTING.md](CONTRIBUTING.md) — Development setup, security invariants, and contribution guidelines.
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — Contributor Covenant v2.1 community standards.
- [CHANGELOG.md](CHANGELOG.md) — Release history and unreleased changes.
- Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
