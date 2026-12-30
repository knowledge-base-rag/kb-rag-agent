# AGENTS.md — `kb-rag-agent`

Standalone, open-source Rust workspace (**MIT OR Apache-2.0**, Rust `1.99+`, Edition `2024`) for the zero-retention local Markdown/Obsidian/PDF/DOCX tunnel agent and standalone stdio MCP server.

## Workspace Layout

- `crates/kb-agent` — `kb-rag-agent` CLI, standalone stdio MCP server, local hybrid BM25 + optional semantic search (`--features local-embed`, `local-embed-metal`, `local-embed-accelerate`), pure-Rust PDF/DOCX ingestion, outbound tunnel client, local LLM relay, background service installers, and SHA-256 self-updater.
- `crates/kb-vault` — Markdown/frontmatter/wikilink parser, BM25 tokenizer, grep, and vault map.
- `crates/kb-sync` — wire protocol, canonical symlink containment, credential/`.kb-rag-ignore` rules, and shared MCP contracts.
- `packaging/` — Unix (`packaging/unix/install.sh`), Windows (`packaging/windows/`), and multi-arch Docker packaging.
- `scripts/` — CI and build helper scripts.

## Local Verification Commands

Run these zero-cost local checks before opening or updating a pull request (matching `.github/workflows/ci.yml`):

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
```

When touching local embeddings, shell scripts, or Windows packaging, also run:

```bash
cargo clippy -p kb-agent --all-targets --features local-embed -- -D warnings
cargo test -p kb-agent --features local-embed
bash -n packaging/unix/install.sh
bash -n scripts/ci-stub-unused-dep-libs.sh
```

On Windows, validate packaging scripts under both PowerShell 7 and Windows PowerShell 5.1:

```powershell
./packaging/windows/test-windows-packaging.ps1
```

## Security & Architecture Invariants

Review [THREAT_MODEL.md](THREAT_MODEL.md) and [CONTRIBUTING.md](CONTRIBUTING.md) before modifying sensitive paths:

- **Zero-retention local-first boundaries:** Never persist raw note bodies, attachment blobs, or LLM secrets on remote servers or in unredacted logs/caches.
- **Filesystem containment:** Never weaken `CREDENTIAL_IGNORE_PATTERNS`, `.kb-rag-ignore` enforcement, canonical symlink containment (`verify_no_symlink_escape`), or multi-root mount isolation.
- **Pure-Rust supply chain:** Keep dependencies sourced from `crates.io` with permissive licenses compatible with `MIT OR Apache-2.0` (`deny.toml`), avoid unnecessary C/C++ FFI, and keep tests deterministic and offline with zero live network calls.
- **Cross-platform compatibility:** Gate OS-specific behavior cleanly (`#[cfg(unix)]`, `#[cfg(windows)]`, `#[cfg(target_os = "macos")]`) so Linux, macOS, and Windows CI stay green.

## Public-Repository Hygiene Rules

This is a public open-source repository. Never commit any of the following in code, tests, fixtures, scripts, documentation, or commit messages:

- Private hostnames, internal domains, Tailscale or CGNAT addresses, or private infrastructure identifiers.
- Personal user home-directory paths or machine-specific local filesystem paths.
- Real private vault notes, `.env` files, private keys, API keys, OAuth tokens, or live tunnel tokens.
- Unpinned third-party GitHub Actions (pin every `uses:` entry to a full 40-character commit SHA with a version comment) or mutable branch refs in release installer snippets (pin release notes and README installer URLs to the release tag).

## Release Checklist

When preparing a new release tag `vX.Y.Z`, bump all versioned references together before tagging:

- Workspace crate versions in `Cargo.toml`, `crates/kb-agent/Cargo.toml`, and `Cargo.lock` (enforced by `.github/workflows/release.yml`).
- Default `workflow_dispatch` tag in `.github/workflows/release.yml` and release entry/compare links in `CHANGELOG.md`.
- Both pinned installer URLs together in `README.md` and `README.zh-CN.md` (Unix `packaging/unix/install.sh` and Windows `packaging/windows/bootstrap.ps1`), plus pinned release tag references in `docs/` and `packaging/windows/` (`README-Windows.txt`, `bootstrap.ps1`).

Report security vulnerabilities privately via [SECURITY.md](SECURITY.md) rather than public issues or PRs.
