# Security Policy

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via **GitHub Security Advisories** on this repository:

- <https://github.com/knowledge-base-rag/kb-rag-agent/security/advisories/new>

When reporting, please include:

- Affected component (`kb-agent`, `kb-vault`, `kb-sync`, or packaging/install scripts) and `kb-rag-agent --version` output.
- Clear reproduction steps or a minimal proof of concept.
- Potential impact (e.g., symlink traversal, credential filter bypass, secret leakage in logs/errors, update verification bypass).
- **Never** attach real customer notes, personal API keys, OAuth tokens, or `kbr_live_...` agent tokens.

We aim to acknowledge reports within 72 hours and coordinate a fix and public advisory once verified.

## Scope

In scope for `knowledge-base-rag/kb-rag-agent`:

- Local filesystem boundary enforcement (`kb-sync` ignore/credential rules, canonical symlink containment, multi-root mount isolation).
- Local credential protection (`config.json` permissions/ACLs, secret redaction in Agent LLM Relay error paths, OAuth PKCE/Device Code handling).
- Local `i8` embedding vector cache safety and permissions.
- Local stdio MCP server (`kb-rag-agent mcp`) input validation and isolation.
- Release installer scripts (`packaging/unix/install.sh`, `packaging/windows/bootstrap.ps1`, `packaging/windows/install-windows.ps1`), Dockerfiles, and SHA-256 self-update verification.

For a detailed architectural breakdown of trust boundaries and explicit non-guarantees, read [THREAT_MODEL.md](THREAT_MODEL.md).

## Supported Versions

Security fixes are shipped on the latest minor release on `main` (`v0.x`). Older prerelease builds are not backported.
