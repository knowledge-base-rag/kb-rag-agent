# Contributing to `kb-rag-agent`

Thank you for your interest in contributing to `kb-rag-agent`! By participating in this repository, you agree to abide by our [Code of Conduct](CODE_OF_CONDUCT.md).

## Repository Scope: `kb-rag-agent` vs. Hosted `kb-rag`

This repository (`knowledge-base-rag/kb-rag-agent`) is the standalone, open-source Rust workspace (**MIT OR Apache-2.0**) covering:

- `crates/kb-agent` — the `kb-rag-agent` CLI, standalone zero-cloud stdio MCP server (`kb-rag-agent mcp`), local hybrid BM25 + semantic search, pure-Rust PDF/DOCX ingestion, outbound tunnel client, local Agent LLM Relay, background service installers, and SHA-256 self-updater.
- `crates/kb-vault` — pure-Rust Markdown parser, YAML frontmatter & wikilink resolver, BM25 tokenizer, regex/literal grep, and vault map.
- `crates/kb-sync` — wire protocol, canonical symlink containment, hardcoded credential & `.kb-rag-ignore` rules, and shared MCP contracts.
- `packaging/` — Unix/Windows installers, service templates, and hardened multi-arch Dockerfiles.

Issues and pull requests for the hosted web application or control plane at [kb-rag.syzroy.com](https://kb-rag.syzroy.com) (authentication, billing, web UI, server-side orchestration) are outside this repository's scope. Please report only local agent, MCP, vault indexing, ingestion, tunnel client, and packaging changes here.

## Reporting Security Vulnerabilities

**Do not** open a public issue or pull request for security vulnerabilities. Follow [SECURITY.md](SECURITY.md) to report privately via GitHub Security Advisories:

- <https://github.com/knowledge-base-rag/kb-rag-agent/security/advisories/new>

Never include real private vault notes, API keys, OAuth tokens, or `kbr_live_...` tokens in issues, logs, fixtures, or pull requests.

## Development Setup

### Prerequisites

- **Rust 1.99+** (`rustup` stable toolchain with `rustfmt` and `clippy` components)
- Optional (recommended, enforced in CI): [`cargo-deny`](https://embarkstudios.github.io/cargo-deny/) (`cargo install --locked cargo-deny` or `brew install cargo-deny`)

### Workspace Layout & Common Commands

```bash
# Format check
cargo fmt --all -- --check

# Lint (matches CI — warnings are denied)
cargo clippy --workspace --all-targets -- -D warnings

# Run all unit, integration, and property tests
cargo test --workspace

# Verify dependency licenses, RustSec advisories, and crates.io-only sources
cargo deny check

# Build the release binary
cargo build --release --locked -p kb-agent --bin kb-rag-agent
```

If you modify shell or PowerShell packaging scripts, also validate their syntax:

```bash
# Unix installer
bash -n packaging/unix/install.sh
```

```powershell
# Windows installers (PowerShell 7+)
foreach ($s in @('packaging/windows/install-windows.ps1', 'packaging/windows/uninstall-windows.ps1')) {
  $t = $null; $e = $null
  [void][System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $s).Path, [ref]$t, [ref]$e)
  if ($e.Count -gt 0) { throw $e }
}
```

## Security & Privacy Invariants

Before submitting changes, review [THREAT_MODEL.md](THREAT_MODEL.md). Pull requests must preserve:

1. **Zero-retention local-first boundaries** — never persist note bodies, attachment blobs, or LLM secrets on remote servers or in unredacted logs/caches.
2. **Defense-in-depth filesystem containment** — never weaken `CREDENTIAL_IGNORE_PATTERNS`, `.kb-rag-ignore` enforcement, canonical symlink containment (`verify_no_symlink_escape`), or multi-root mount isolation.
3. **Pure-Rust supply-chain discipline** — avoid unnecessary C/C++ FFI dependencies, keep dependencies sourced from `crates.io` with permissive licenses compatible with `MIT OR Apache-2.0` (verified by `deny.toml`), and keep tests self-contained without live network calls.
4. **Cross-platform compatibility** — `kb-rag-agent` ships on Linux (`musl`), macOS, and Windows; gate OS-specific APIs (`#[cfg(unix)]` / `#[cfg(windows)]`) cleanly so CI passes on all matrix targets.

## Pull Request Process

1. Fork the repository and create a topic branch from `main`.
2. Keep commits focused and include tests covering new behavior or bug fixes.
3. Update `README.md`, `THREAT_MODEL.md`, or `CHANGELOG.md` (`[Unreleased]`) when user-facing behavior or security boundaries change.
4. Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and `cargo deny check` before opening your PR.
5. Fill out the pull request template clearly. All CI checks (`ubuntu-latest`, `windows-latest`, `local-embed`, and `cargo-deny`; optional `macos-15` via manual `workflow_dispatch` and native `macos-aarch64` unit tests in `release.yml`) must pass before merge.

## Licensing

This project is dual-licensed under either of:

- [MIT License](LICENSE-MIT)
- [Apache License, Version 2.0](LICENSE-APACHE)

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in `kb-rag-agent` by you, as defined in the Apache-2.0 license, shall be dual-licensed as above, without any additional terms or conditions.
