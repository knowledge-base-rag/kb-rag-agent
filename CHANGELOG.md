# Changelog

All notable changes to `kb-rag-agent` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.12.7] - 2026-12-31

### Added

- **Reusable in-process `kb_agent::runtime` & per-token advisory tunnel lockfile (`#67`):**
  - Extracted reusable runtime orchestration (`VaultWatcherHandle`, `ConfigWatcherHandle`, `ManagedVaultRuntime`, typed non-secret `RuntimeEvent`s, and config/adaptation hot-reload helpers) from `main.rs` into `kb_agent::runtime` so standalone CLI and embedded callers (including KB-RAG Desktop) share one lifecycle implementation.
  - Added per-token advisory tunnel lockfiles (`<cache>/locks/tunnel-<blake3_prefix>.lock`, `0600` on Unix with an unlocked companion metadata file on Windows) returning typed `TunnelLockConflict` plus CLI service detection (`detect_cli_service_status` / `is_cli_service_running`) to prevent CLI-vs-Desktop tunnel collisions.
  - Added backward-compatible `reasoning_tokens` reporting to `kb_sync::tunnel::TunnelLlmUsage` and extracted it in `kb_agent::llm_relay` from OpenAI/DeepSeek chat completions and Codex `/responses` SSE payloads.
- **Apple Metal/Accelerate local-embed features, HF mirror presets & download progress (`#69`):**
  - Added opt-in `local-embed-metal` and `local-embed-accelerate` features alongside download progress/cancellation hooks, Hugging Face mirror presets, and cache helpers in `kb_agent::local_embed`.
- **External secret-store OAuth refresh callback (`#75`):**
  - Added an `on_oauth_refreshed` callback hook on `AgentLlmRelay` so embedded callers using external secret stores can persist rotated Codex OAuth tokens cleanly.

### Fixed

- **Windows installer owner-only NTFS ACL hardening & live E2E tests (`#70`):**
  - Replaced `Get-Acl`/`Set-Acl` in `packaging/windows/install-windows.ps1` with a SID-based `Set-OwnerOnlyAcl` helper (`icacls.exe` with DACL-only fallback) and tightened `tighten_windows_file_acl_best_effort` in `crates/kb-agent/src/config.rs`, verified by live end-to-end Windows installer, `.exe`, loopback tunnel, and uninstall tests in `packaging/windows/test-windows-packaging.ps1`.

### Changed

- **Dependencies, release-tag URL pinning, CI & documentation (`#67`, `#71`, `#72`, `#73`, `#74`):**
  - Upgraded `reqwest` from `0.12` to `0.13` across workspace crates (`rustls-no-provider` with explicit `rustls` ring `CryptoProvider` initialization).
  - Pinned release notes, README Unix/Windows installer URLs, and headless `systemd` unit/installer URLs to immutable release tags, added `AGENTS.md`, enabled macOS PR CI, and synced KB-RAG Desktop overview and download links across `README.md` and `README.zh-CN.md`.

## [0.12.6] - 2026-12-29

### Added

- **Zero-unzip Windows PowerShell bootstrapper (`packaging/windows/bootstrap.ps1`):**
  - Added a SHA-256-verified 1-line Windows PowerShell bootstrapper supporting both Windows PowerShell 5.1 and PowerShell 7 (`iex "& { $(irm '<url>') } -Token 'kbr_live_...' -InstallAutoStart -RunNow"` and direct `-File` execution).
  - Enforces TLS 1.2+, downloads `kb-rag-agent-windows-x86_64.zip` and `SHA256SUMS.txt` into a clean temp directory via `Invoke-WebRequest -UseBasicParsing` (avoiding browser Mark-of-the-Web prompts), verifies `Get-FileHash -Algorithm SHA256` strictly before extraction, extracts via `Expand-Archive`, runs defensive `Unblock-File`, forwards `-Token`, `-Server`, `-VaultPath`, `-InstallAutoStart`, `-RunNow`, and `-SkipLlm` to `install-windows.ps1`, and cleans up the temp directory in `finally`.
- **Unextracted ZIP-preview guard & Windows packaging CI tests:**
  - Updated `packaging/windows/Start-KB-RAG-Agent.cmd` and `packaging/windows/install-windows.ps1` to detect launches from inside an unextracted File Explorer ZIP preview (missing `kb-rag-agent.exe` or `install-windows.ps1` beside the script) and print clear bilingual EN/ZH "Extract All" instructions with a clean pause instead of a raw path error.
  - Added `packaging/windows/test-windows-packaging.ps1` and wired Windows CI (`check-windows`) to validate syntax, file encodings, `bootstrap.ps1` SHA-256 verification/parameter forwarding/cleanup, and ZIP-preview guards under both PowerShell 7 and Windows PowerShell 5.1.

## [0.12.5] - 2026-12-28

### Fixed

- **Returning-device relink & Windows installer / Codex OAuth ergonomics (`#60`):**
  - Preserved saved single-root and multi-root `mounts` in `kb-rag-agent link --token ...` and `kb-rag-agent setup --non-interactive --token ...` when `--path`/`--vault` are omitted.
  - Updated `install-windows.ps1` to detect existing `%APPDATA%\kb-rag-agent\config.json` up front (preserving saved folder/multi-root mounts and saved LLM Relay), bring `FolderBrowserDialog` to the foreground and restore keyboard focus back to the console via Win32 `SetForegroundWindow`, copy helper scripts into `%LOCALAPPDATA%\kb-rag-agent` and manage per-user `PATH` cleanly alongside `uninstall-windows.ps1`, add `-DeviceOAuth`, and warn-and-continue on interactive LLM setup failures so the background agent still starts.
  - Hardened Step 3/3 LLM provider selection in `setup` and `install-windows.ps1` with explicit `1-12` instructions, bracket/punctuation normalization (`[12]`, `12.`), loop-on-invalid retry, and `codex-login` / `login-openai` / `codex-oauth` / `openai-oauth` aliases.

## [0.12.4] - 2026-12-25

### Fixed

- **Standalone unlinked self-updates from public GitHub Releases (`#57`):**
  - Enabled `kb-rag-agent update` and `kb-rag-agent update --check` on standalone local MCP machines without a linked tunnel token or `config.json`, querying public GitHub Releases (`releases/latest` with fallback to `/releases?per_page=10`) and verifying `SHA256SUMS.txt` before applying updates.
  - Preserved existing linked-install behavior whenever a persisted `config.json` tunnel token or explicit `--token` is present, and failed closed if `--server` is passed without a token or combined with `--repo`/`--github-api-base`.
  - Enforced strict HTTPS-only fetches, allowlisted HTTPS redirect hosts, fail-closed `SHA256SUMS.txt` and `--sha256sums` cross-verification, bounded metadata/error/download streams with 429 rate-limit handling, gzip-bomb limits, pre-flight `--version` SemVer checks, downgrade protection, and atomic binary swap with `.old` backup.

## [0.12.3] - 2026-12-25

### Performance

- **5,000-note `search_notes` latency optimization (`#54`):**
  - Added exact branch-and-bound pruning on `search_notes` literal/hub scoring, slot-indexed wikilink PPR, and pure-ASCII / leading-character Traditional-to-Simplified fast paths while preserving identical ranking and snippet results.
  - Measured on `kb-bench --release`: 5,000-note `search_notes` p50 `39.88 ms -> 9.03 ms` (`4.41×` faster) and p95 `65.97 ms -> 17.61 ms` (`3.75×` faster); 1,000-note p50 `12.21 ms -> 2.90 ms` (`4.21×` faster).

### Fixed

- **Linux staged-binary updater retry (`#53`):**
  - Added bounded retry (`retry_on_etxtbsy`) for transient Linux `ETXTBSY` (`ExecutableFileBusy` / errno `26`) when invoking a freshly staged binary during `kb-rag-agent update`.

### Documentation & Packaging

- **Headless always-on team daemon packaging & guide (`#50`):**
  - Added a hardened reference systemd unit ([`packaging/unix/kb-rag-agent.service`](packaging/unix/kb-rag-agent.service)) and paired bilingual deployment guides ([`docs/HEADLESS_TEAM_AGENT.md`](docs/HEADLESS_TEAM_AGENT.md) / [`docs/HEADLESS_TEAM_AGENT.zh-CN.md`](docs/HEADLESS_TEAM_AGENT.zh-CN.md)) for 24/7 Linux VM (`systemd`) and NAS (Docker `:ro`) vaults.
- **Slimmed bilingual README & split reference guides (`#55`):**
  - Trimmed `README.md` and `README.zh-CN.md` (`432 -> 125` lines) to put Quickstart first and moved deep-dive reference material into paired bilingual guides under `docs/` (`LOCAL_MCP_AND_SEARCH`, `DOCUMENT_INGESTION`, `TUNNEL_AND_LLM_RELAY`).

### Changed

- **CI & release workflow slimming (`#51`, `#52`):**
  - Slimmed Rust CI caches (`-88%`), added a ruleset-safe docs-only PR gate and prebuilt `cargo-deny`, and removed redundant debug test runs from `release.yml`.

## [0.12.2] - 2026-12-22

### Added

- **Opt-in verified auto-update & conditional signing hooks (`#47`):**
  - Switched background idle auto-updates to **opt-in (off by default)** — enable explicitly via `kb-rag-agent run --auto-update`, `KB_RAG_AUTO_UPDATE=1`, or `"auto_update": true` in `config.json` (with `--no-auto-update` / `KB_RAG_NO_AUTO_UPDATE=1` override, while manual `kb-rag-agent update` works anytime).
  - Hardened release verification in the self-updater to fail closed on missing or mismatched SHA-256 digests before applying any binary replacement, and added an optional fail-closed `--sha256sums SHA256SUMS.txt` manifest cross-check to `kb-rag-agent update`.
  - Added conditional secret-gated macOS codesigning/notarization and Windows Authenticode signing hooks to `.github/workflows/release.yml`.
- **Simplified Chinese documentation (`#48`):**
  - Added a dedicated [`README.zh-CN.md`](README.zh-CN.md) with language switcher links across `README.md` and `README.zh-CN.md`.

### Changed

- **Dependencies & release bump (`#46`):**
  - Consolidated Dependabot updates (`alpine` `3.25`, `zip` `9.10.0`, `cross-toolchain` `1.46.1`) and bumped workspace crates (`kb-agent`, `kb-vault`, `kb-sync`) to `0.12.2`.

## [0.12.1] - 2026-12-20

### Added

- **Ephemeral `reasoning_content` pass-through & reasoning model gating in Agent LLM Relay (`#41`):**
  - Added optional ephemeral `reasoning_content` to `kb_sync::tunnel::TunnelLlmCompleteResult` (`serde(default, skip_serializing_if = "Option::is_none")` with redacted `Debug` output) and shared reasoning/thinking/fixed-temperature model helpers in `kb_sync::llm_cache` (including OpenRouter `:variant` suffix handling).
  - Parsed `choices[0].message.reasoning_content` in `kb_agent::llm_relay`, sanitized outbound assistant messages without emitting `null`/empty fields on non-thinking models, omitted `temperature` on `api.openai.com` fixed-temperature reasoning models, raised the outbound completion token floor to `8192` (`REASONING_MODEL_MIN_MAX_TOKENS`) for reasoning/thinking models, and preserved strict zero-retention with deterministic unit and mock-HTTP multi-turn tests.

### Changed

- **README benchmark metrics & patch release (`#40`):**
  - Synced refreshed `kb-eval-bench` `v0.12.0` headline metrics in `README.md` (`obsidian_help_v1` `100.0%` verified / `$0.00644` / `3,478ms` p50; `scale_kb_v2` `97.9%` verified / `100%` `pass^3` / `6/6` strict live mutations / `$0.00553` / `3,049ms` p50) and bumped workspace crates (`kb-agent`, `kb-vault`, `kb-sync`) to `0.12.1`.

## [0.12.0] - 2026-12-19

### Added

- **Bounded PPR link-authority & definition-context boost plus CLI `--exclude-glob` parity (`#31`):**
  - Fused bounded Personalized PageRank (PPR) / link-authority and definition-context boosts into `vault_search` ranking so hub/definition notes rank cleanly without drowning exact-literal matches.
  - Added repeatable `--exclude-glob <GLOB>` parity to one-shot `kb-rag-agent search` and `kb-rag-agent status` alongside `kb-rag-agent mcp`.
- **Opt-in pure-Rust on-device embeddings (`--features local-embed`, `#32`, `#37`):**
  - Added `LocalCandleEmbeddingProvider` powered by pure-Rust `candle` (`intfloat/multilingual-e5-small`) with automatic idle-unload memory reclamation, streaming `SimpleBackend` safetensors loading (zero `unsafe` mmap, zero duplicate 449 MiB buffer), pre-scaled `Q` attention drops, and length-bucketed micro-batching (`DEFAULT_LOCAL_EMBED_BATCH_SIZE = 4`) — cutting indexing peak RSS by `-70.4%` (`2,990 MiB -> 884 MiB`) and peak physical footprint by `-62.2%` (`3,066 MiB -> 1,159 MiB`) with bit-exact parity (`0.00e0` diff) and idle reclamation down to `38.2 MiB`.
  - Added a dedicated `Check (local-embed)` CI job in `.github/workflows/ci.yml` (`clippy` + `test`) and documented the `v0.12.0` release packaging decision in `README.md`: keep `release.yml` shipping lean default binaries (`20.09 MiB` stripped / `8.40 MiB` `.gz` vs. `23.40 MiB` / `9.51 MiB` `.gz` and ~2.4× compile time), with `cargo install kb-agent --features local-embed` as the supported opt-in path.
- **Opt-in local-only vault adaptation glossary & citation-hub weights (`#33`):**
  - Added `kb-rag-agent adaptation enable|inspect|disable|reset` (plus `glossary-add`/`glossary-remove` and `hub-pin`/`hub-unpin`) to manage a strictly local, vault-scoped alias/glossary & citation-hub adaptation cache (`0600` permissions, zero server egress or heartbeat leakage).

### Changed

- **Supply-chain & dependency modernization (`#34`):**
  - Migrated `kb-vault` off unmaintained `serde_yaml` to `serde-saphyr` and migrated `kb-sync` / `kb-agent` off `chrono` to `jiff` (`jiff::Timestamp`).
- **Plain-English README & `kb-eval-bench v0.3.0` sync (`#30`, `#35`, `#36`, `#38`):**
  - Reworked `README.md` to lead with a plain-English value proposition before technical details, synced the 3-tier `kb-eval-bench v0.3.0` honest benchmark table (`personal_kb_v1`, `scale_kb_v2`, and real-world 6,557-note / 12.0M-token `obsidian_help_v1`), and bumped workspace crates (`kb-agent`, `kb-vault`, `kb-sync`) to `0.12.0`.

## [0.11.0] - 2026-12-18

### Added

- **Local stdio MCP parity & clean `SIGTERM` shutdown (`#24`):**
  - Exposed `vault_list` and `vault_grep` alongside `vault_search`, `vault_read_verified`, and `vault_status` in `kb-rag-agent mcp` (all 5 read-only tools) with consistent `filters_applied` echoes, `frontmatter`/`as_of`/`as_of_field` support, segment-boundary prefix rules, and batched grep execution.
  - Added `--vault-scope <external|in-repo>` (`KB_RAG_MCP_VAULT_SCOPE`) and `--instructions` (`KB_RAG_MCP_INSTRUCTIONS`) to tailor MCP `initialize` instructions and tool descriptions for personal vs. repository-mounted knowledge bases.
  - Handled `SIGTERM` cleanly so stdio MCP servers exit gracefully when terminated by MCP hosts or process supervisors.
- **Standard Markdown link & Pandoc citation indexing for HippoRAG PPR (`#25`):**
  - Indexed standard Markdown links (`[label](path.md)`, including root-relative mounts and percent-encoded `#` filenames) and Pandoc citations (`[@citekey]`) alongside Obsidian wikilinks so graph-based Personalized PageRank expansion works on standard Markdown and academic vaults.
- **Expanded point-in-time (`as_of`) metadata keys & strict no-mtime-fallback mode (`#27`):**
  - Added `published`, `upload_date`, and `year` (with compact `YYYYMMDD` and 4-digit year guards and boolean `published` rejection) to `DEFAULT_AS_OF_FM_KEYS`.
  - Added `strict_as_of` request support, the `strict_as_of` tunnel capability, and process-wide `--as-of-no-mtime-fallback` (`KB_RAG_AS_OF_NO_MTIME_FALLBACK` / `as_of_no_mtime_fallback` in `config.json`) so point-in-time replay fails closed on fresh checkouts instead of falling back to filesystem mtime.
- **Retrieval ranking upgrades & non-invasive `--exclude-glob` (`#28`):**
  - Preserved atomic identifiers (e.g., error codes, tickers, SKUs, dotted/hyphenated IDs) during tokenization, boosted exact literal matches (with comment-safe scanning), and calibrated BM25 length normalization for mixed-length note corpora.
  - Added repeatable `--exclude-glob <GLOB>` on `kb-rag-agent mcp` to exclude vault-relative paths across indexing, reloads, `vault_search`, `vault_list`, `vault_grep`, and `vault_read_verified` without writing `.kb-rag-ignore` inside the vault.
- **One-shot `search` & `status` CLI subcommands and multi-mount `vault_status` clarity (`#26`):**
  - Added `kb-rag-agent search` (with `--path-prefix`, `--tag`, `--limit`, `--frontmatter`, `--as-of`, `--as-of-field`, `--as-of-no-mtime-fallback`, and `--json`) and `kb-rag-agent status` (with `--frontmatter`, `--as-of`, `--as-of-field`, `--as-of-no-mtime-fallback`, and `--json`) for scriptable local vault inspection without running an MCP server or tunnel.
  - Clarified multi-mount reporting in `vault_status` and added release-tag vs. `Cargo.toml`/`Cargo.lock` version verification in `.github/workflows/release.yml`.

### Changed

- **Workspace version & documentation (`#16`, `#21`, `#22`, `#26`):**
  - Upgraded `base64` from `0.22.1` to `0.23.1`, synced `README.md` with `kb-eval-bench` `v0.10.0` + Wave 2 metrics and all `v0.11.0` MCP/CLI capabilities, and bumped workspace crates (`kb-agent`, `kb-vault`, `kb-sync`) to `0.11.0`.

### Fixed

- **PDF/DOCX ingest schema & table formatting (`#23`):**
  - Bumped `INGEST_SCHEMA_VERSION` to `2` to automatically invalidate stale `schema_version=1` cache entries from pre-`kb-rag-134` / `v0.10.0` builds, and omitted synthetic Markdown table separator rows when extracting DOCX tables.
- **Windows debug stack overflow (`#27`):**
  - Dispatched the Tokio runtime on an explicit 8 MiB stack thread to prevent Windows debug-build stack overflows during CLI startup.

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

### Changed

- **Dependencies & CI (`#4`–`#15`):** Consolidated Cargo dependency upgrades (`chacha20poly1305`, `notify`, `notify-debouncer-full`, `rand`, `sha2`, `walkdir`), Docker base image updates, and grouped GitHub Actions updates.

### Fixed

- **PDF Markdown table-splitting (`#19`):** Prevented spurious Markdown pipe-table splitting on plain single-column PDF lines while hardening PDF column-geometry detection and cell sanitization.

## [0.9.0] - 2026-12-17

### Added

- Initial open-source release of `kb-rag-agent` (`crates/kb-agent`, `crates/kb-vault`, `crates/kb-sync`) under dual `MIT OR Apache-2.0` licensing.
- **Zero-cloud standalone stdio MCP server (`kb-rag-agent mcp`):** Multi-mount local vault indexing with pure-Rust BM25, wikilink resolution, regex/literal grep, and read-only `vault_search`, `vault_read_verified`, and `vault_status` tools.
- **Optional local hybrid semantic search:** Local OpenAI-compatible/Ollama embedding support with E5-family query/passage prefixing, scalar `i8` quantized vector caching (`0600` permissions, zero raw note text stored), and Reciprocal Rank Fusion (RRF).
- **Live On-Demand Tunnel & Local Agent LLM Relay (`kb-rag-agent run`):** Outbound-only HTTPS/SSE tunnel (zero open inbound ports, zero server persistence of notes or keys) with local BYOK API keys, local Ollama/LM Studio/vLLM inference, and optional ChatGPT Codex OAuth (PKCE & Device Code).
- **Defense-in-depth filesystem security:** Non-overridable hardcoded credential file blocking, `.kb-rag-ignore` support, TOCTOU-resistant canonical symlink containment, per-mount isolation, and confined `_staging/` drafts.
- **Cross-platform packaging & verified updates:** Zero-sudo background services (`launchd`, `systemd --user`, Windows Task Scheduler), Unix/Windows installers, multi-arch Docker image (`linux/amd64`, `linux/arm64`), and SHA-256 verified self-updater with rollback.

[Unreleased]: https://github.com/knowledge-base-rag/kb-rag-agent/compare/v0.12.7...HEAD
[0.12.7]: https://github.com/knowledge-base-rag/kb-rag-agent/compare/v0.12.6...v0.12.7
[0.12.6]: https://github.com/knowledge-base-rag/kb-rag-agent/compare/v0.12.5...v0.12.6
[0.12.5]: https://github.com/knowledge-base-rag/kb-rag-agent/compare/v0.12.4...v0.12.5
[0.12.4]: https://github.com/knowledge-base-rag/kb-rag-agent/compare/v0.12.3...v0.12.4
[0.12.3]: https://github.com/knowledge-base-rag/kb-rag-agent/compare/v0.12.2...v0.12.3
[0.12.2]: https://github.com/knowledge-base-rag/kb-rag-agent/compare/v0.12.1...v0.12.2
[0.12.1]: https://github.com/knowledge-base-rag/kb-rag-agent/compare/v0.12.0...v0.12.1
[0.12.0]: https://github.com/knowledge-base-rag/kb-rag-agent/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/knowledge-base-rag/kb-rag-agent/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/knowledge-base-rag/kb-rag-agent/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/knowledge-base-rag/kb-rag-agent/releases/tag/v0.9.0
