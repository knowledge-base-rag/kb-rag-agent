# Zero-Trust Local PDF & DOCX Ingestion

[English](DOCUMENT_INGESTION.md) · [简体中文](DOCUMENT_INGESTION.zh-CN.md)

`kb-rag-agent` extracts local `.pdf` and `.docx` documents directly on your device using a **pure-Rust, zero-LLM, zero-C/C++-FFI** pipeline (`pdf_oxide`, `zip`, `quick-xml`). Raw documents never leave your disk to a cloud parser.

---

## Security & Extraction Guarantees

- **Parser & content hardening:** Magic-byte verification, file size / page / zip entry / uncompressed-size / compression-ratio caps, XXE rejection, panic isolation, automatic secret-material quarantine, and DOCX tracked-deletion (`w:del`) & hidden-text (`w:vanish`) stripping.
- **Per-page PDF quality grading:** Detects hidden text, micro-font injection, scanned image-only pages, and CJK garble, emitting explicit honest abstention stubs for unreadable pages instead of silent garbage.
- **Typed page & section citations:** Emits structured `SourceLocator` variants (`DocumentPage` `#page=<N>:<start>-<end>` and `DocumentSection` `#section=<idx>:<start>-<end>`) cached under a BLAKE3-keyed incremental cache (`INGEST_SCHEMA_VERSION=2`) and verified against the live file's BLAKE3 hash — stale or modified source files fail closed.

---

## Mode 1: Strict Quarantine (Default — `--ingest-mode quarantine`)

By default (`quarantine`), raw `.pdf`/`.docx` files never enter live Q&A until extracted, inspected, and explicitly promoted:

```bash
# 1. Extract local PDFs/DOCX deterministically into _staging/
kb-rag-agent ingest run --vault ~/Documents/Notes

# 2. Inspect extraction grades, cache, and stale-source status
kb-rag-agent ingest status --vault ~/Documents/Notes

# 3. Cryptographically verify and promote a reviewed draft into the live vault
kb-rag-agent ingest approve _staging/contract.md --vault ~/Documents/Notes --dest contracts/2026

# Pass --allow-partial-verified if unverified pages should remain explicit abstention stubs
kb-rag-agent ingest approve _staging/scan-mix.md --vault ~/Documents/Notes --dest contracts/2026 --allow-partial-verified
```

---

## Mode 2: Opt-In Verified-Only Auto Mode (`--ingest-mode auto-verified-only`)

Pass `--ingest-mode auto-verified-only` (or set `KB_RAG_INGEST_MODE=auto-verified-only`) on `kb-rag-agent run`, `mcp`, `serve-once`, or `ingest run --mode auto-verified-only` to automatically index verified PDF/DOCX pages into the local BLAKE3-keyed incremental cache while keeping unverified pages as explicit abstention stubs:

```bash
# Live Web Workspace tunnel with automatic verified-only PDF/DOCX indexing
kb-rag-agent run --ingest-mode auto-verified-only

# Offline local MCP server with automatic verified-only PDF/DOCX indexing
kb-rag-agent mcp --vault ~/Documents/Notes --ingest-mode auto-verified-only
```
