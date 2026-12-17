# Changelog

All notable changes to `kb-rag-agent` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.10.0] - 2026-12-17

### Added

- **Zero-trust local PDF & DOCX ingestion (`#1`):**
  - Pure-Rust, zero-LLM, zero-C/C++-FFI ingestion pipeline (`pdf_oxide`, `zip`, `quick-xml`) with magic-byte checks, size/page/entry/uncompressed/zip-ratio caps, XXE rejection, panic isolation, secret-material quarantine, DOCX tracked-deletion (`w:del`) & hidden-text (`w:vanish`) stripping, and per-page PDF hidden-text/micro-font/scanned/CJK-garble grading with honest abstention stubs.
  - Typed `SourceLocator` (`DocumentPage` and `DocumentSection`) across `kb-sync` and MCP contracts.
  - Default strict `_staging/` quarantine workflow (`kb-rag-agent ingest run|status|approve`) plus opt-in `--ingest-mode auto-verified-only` with local BLAKE3-keyed incremental caching and cryptographic stale-source fail-closed enforcement.
- **Structured frontmatter metadata partitioning, point-in-time `as_of` filtering & `search_filters` capability gate (`#2`, `#17`, `#18`):**
  - Optional `frontmatter`, `as_of`, and `as_of_field` parameters on `TunnelRequest::SearchNotes` and local/remote MCP `vault_search` schemas.
  - Fail-closed point-in-time filtering (`note_ts <= cutoff_ts`, excluding undated notes and notes superseded on/before `cutoff_ts` or expired before `cutoff_ts`) applied uniformly across BM25, quantized semantic embeddings, RRF fusion, substring fallback, hit outlinks, and HippoRAG wikilink PPR.
  - Advertise the `search_filters` capability on tunnel registration and echo `filters_applied` metadata in search responses so servers can enforce fail-closed filtering against older agents.
- **CN & Global Zero Data Retention (ZDR) provider presets (`#19`):**
  - Added curated CN and Global ZDR provider presets (with base URLs and default models) to `kb-rag-agent configure-llm`, interactive `kb-rag-agent setup`, Windows installer prompts, and Unix/Windows packaging docs.
- **OSS community health & supply-chain hardening (`#3`):**
  - Canonical SPDX `LICENSE-APACHE` (dual `MIT OR Apache-2.0`), `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, structured YAML issue templates + `config.yml`, pull request template, and `CHANGELOG.md`.
  - `.github/dependabot.yml` for weekly Cargo, GitHub Actions, and Docker updates.
  - `deny.toml` and `cargo-deny` CI enforcement for permissive license allowlisting, RustSec advisory checking, and `crates.io`-only source verification.
  - Full 40-character commit SHA pinning across GitHub Actions workflows, SLSA build provenance attestations (`actions/attest-build-provenance`) for release archives and GHCR container images, and Docker build SBOM + provenance generation.

### Fixed

- **PDF Markdown table-splitting (`#19`):** Prevented spurious Markdown pipe-table splitting on plain single-column PDF lines while hardening PDF column-geometry detection and cell sanitization.

### Changed

- **Dependencies & CI (`#4`–`#15`):** Consolidated Cargo dependency upgrades (`notify`, `notify-debouncer-full`, `pdf_oxide`, `quick-xml`, `rand`, `sha2`, `walkdir`, `zip`), Docker base image updates, and grouped GitHub Actions updates.

## [0.9.0] - 2026-12-17

### Added

- Initial open-source release of `kb-rag-agent` (`crates/kb-agent`, `crates/kb-vault`, `crates/kb-sync`) under dual `MIT OR Apache-2.0` licensing.
- **Zero-cloud standalone stdio MCP server (`kb-rag-agent mcp`):** Multi-mount local vault indexing with pure-Rust BM25, wikilink resolution, regex/literal grep, and read-only `vault_search`, `vault_read_verified`, and `vault_status` tools.
- **Optional local hybrid semantic search:** Local OpenAI-compatible/Ollama embedding support with E5-family query/passage prefixing, scalar `i8` quantized vector caching (`0600` permissions, zero raw note text stored), and Reciprocal Rank Fusion (RRF).
- **Live On-Demand Tunnel & Local Agent LLM Relay (`kb-rag-agent run`):** Outbound-only HTTPS/SSE tunnel (zero open inbound ports, zero server persistence of notes or keys) with local BYOK API keys, local Ollama/LM Studio/vLLM inference, and optional ChatGPT Codex OAuth (PKCE & Device Code).
- **Defense-in-depth filesystem security:** Non-overridable hardcoded credential file blocking, `.kb-rag-ignore` support, TOCTOU-resistant canonical symlink containment, per-mount isolation, and confined `_staging/` drafts.
- **Cross-platform packaging & verified updates:** Zero-sudo background services (`launchd`, `systemd --user`, Windows Task Scheduler), Unix/Windows installers, multi-arch Docker image (`linux/amd64`, `linux/arm64`), and SHA-256 verified self-updater with rollback.

[Unreleased]: https://github.com/knowledge-base-rag/kb-rag-agent/compare/v0.10.0...HEAD
[0.10.0]: https://github.com/knowledge-base-rag/kb-rag-agent/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/knowledge-base-rag/kb-rag-agent/releases/tag/v0.9.0
