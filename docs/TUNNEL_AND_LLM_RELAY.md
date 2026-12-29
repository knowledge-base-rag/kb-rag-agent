# Live Tunnel, Local Agent LLM Relay & Reproducible Builds

[English](TUNNEL_AND_LLM_RELAY.md) · [简体中文](TUNNEL_AND_LLM_RELAY.zh-CN.md)

Connect `kb-rag-agent` to a hosted or self-hosted [KB-RAG](https://kb-rag.syzroy.com) web workspace for cross-device web and mobile Q&A over an outbound-only HTTPS/SSE tunnel (port `443`, zero open inbound ports) with **0 bytes** of note bodies, attachments, or LLM API keys stored on the server.

---

## 1. Setup & Background Service

```bash
# Interactive guided wizard (macOS / Linux / Windows)
kb-rag-agent setup

# Point to a self-hosted KB-RAG server via --server or KB_RAG_SERVER
KB_RAG_SERVER=https://kb.example.com kb-rag-agent setup --ask-server
```

Install and manage the zero-sudo background service (macOS `launchd`, Linux `systemd --user`, or Windows Task Scheduler):

```bash
kb-rag-agent service install     # Install & start background service
kb-rag-agent service status      # Check live status, PID, config & log paths
kb-rag-agent service logs -f     # Follow agent logs
kb-rag-agent service uninstall   # Stop & remove service (never touches your vault)
```

For Windows PCs without admin rights, either run the SHA-256-verified 1-line PowerShell bootstrapper (`iex "& { $(irm 'https://raw.githubusercontent.com/knowledge-base-rag/kb-rag-agent/v0.12.6/packaging/windows/bootstrap.ps1') } -InstallAutoStart -RunNow"`, PowerShell 5.1 & 7, zero manual unzip) or extract `kb-rag-agent-windows-x86_64.zip` from [GitHub Releases](https://github.com/knowledge-base-rag/kb-rag-agent/releases) and double-click `Start-KB-RAG-Agent.cmd` (supports local paths, mapped NAS drives `Z:\...`, and UNC shares `\\nas\share`).

For 24/7 shared team vaults on Linux VMs (`systemd`) or Synology/QNAP/TrueNAS NAS (Docker `:ro`), see [HEADLESS_TEAM_AGENT.md](HEADLESS_TEAM_AGENT.md) and [packaging/docker/docker-compose.agent.yml](../packaging/docker/docker-compose.agent.yml).

---

## 2. Local Zero-Knowledge Agent LLM Relay & ZDR Presets

Configure your LLM provider **once** on your own machine so phones, tablets, and browsers chat through your local agent without pasting API keys into every browser or ever storing keys on the KB-RAG server. `kb-rag-agent configure-llm` ships with curated **China and Global Zero Data Retention (ZDR)** presets alongside local loopback runtimes:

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

### Optional Third-Party ChatGPT (Codex) OAuth

If you prefer signing in with your personal ChatGPT subscription under OpenAI's Terms of Use instead of an API key or local model:

```bash
# Desktop browser PKCE login
kb-rag-agent login-openai

# Headless / SSH / Docker / NAS machines (OpenAI Device Code flow)
kb-rag-agent login-openai --device
```

`kb-rag-agent` identifies itself honestly as `"kb-rag-agent"` (`originator`), supports `KB_RAG_OPENAI_OAUTH_CLIENT_ID` override, and keeps OAuth refresh/access tokens strictly in your local `config.json`.

---

## 3. Opt-In Updates, SLSA Provenance & Container SBOM

Every release asset and multi-arch container image is built from SHA-pinned GitHub Actions workflows in [`.github/workflows/release.yml`](../.github/workflows/release.yml) (with optional secret-gated macOS Developer ID + notarization and Windows Authenticode signing hooks), accompanied by `SHA256SUMS.txt`, signed **SLSA build provenance attestations** (`actions/attest-build-provenance`), and Docker **SBOM + provenance** manifests.

For managed and corporate laptop safety, **idle background auto-update is opt-in (disabled by default)** — `kb-rag-agent run` never silently mutates binaries unless you explicitly pass `--auto-update` (or set `KB_RAG_AUTO_UPDATE=1` / `"auto_update": true` in `config.json`).

```bash
# Explicit on-demand update (strict fail-closed SHA-256 verification)
kb-rag-agent update --check
kb-rag-agent update --sha256sums SHA256SUMS.txt

# Opt in to idle background auto-updates when desired (off by default)
kb-rag-agent run --auto-update

# Verify a downloaded release archive (SHA-256 checksum + SLSA build provenance)
sha256sum -c SHA256SUMS.txt
gh attestation verify kb-rag-agent-macos-aarch64.tar.gz --repo knowledge-base-rag/kb-rag-agent

# Verify the GHCR multi-arch container image (SLSA provenance + attached SBOM)
gh attestation verify oci://ghcr.io/knowledge-base-rag/kb-rag-agent:0.12.6 \
  --repo knowledge-base-rag/kb-rag-agent
docker buildx imagetools inspect --format '{{json .SBOM}}' \
  ghcr.io/knowledge-base-rag/kb-rag-agent:0.12.6
```

---

## 4. Workspace Architecture & Building from Source

This repository is a standalone Rust workspace with three crates and zero proprietary server dependencies:

| Crate | Purpose |
| --- | --- |
| [`crates/kb-agent`](../crates/kb-agent) | `kb-rag-agent` binary: multi-root scanner, file watcher, pure-Rust PDF/DOCX ingest & BLAKE3 cache, local hybrid BM25 + semantic index, YAML frontmatter & `as_of` point-in-time filter engine, stdio MCP server, outbound tunnel client, local Agent LLM Relay, background service installer, SHA-256 updater, `_staging/` initializer |
| [`crates/kb-vault`](../crates/kb-vault) | Pure-Rust Markdown parser, YAML frontmatter & wikilink resolver, BM25 tokenizer, regex/literal grep, vault map |
| [`crates/kb-sync`](../crates/kb-sync) | Tunnel wire protocol (`search_filters` / `strict_as_of` capability & `filters_applied` echoes), typed `SourceLocator` (`MarkdownLines`, `DocumentPage`, `DocumentSection`), SemVer comparison, path normalization, canonical symlink containment, hardcoded credential & `.kb-rag-ignore` rules, shared MCP contracts |

```bash
# Run full local test and supply-chain check suite (Rust 1.99+)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check

# Build a release binary from source
cargo build --release --locked -p kb-agent --bin kb-rag-agent
```
