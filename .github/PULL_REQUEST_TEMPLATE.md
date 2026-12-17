## Summary

<!-- Briefly describe what this PR changes and why. -->

Closes #

## Type of Change

- [ ] Bug fix (non-breaking change that fixes an issue)
- [ ] New feature (non-breaking change that adds functionality)
- [ ] Security or supply-chain hardening
- [ ] Documentation or packaging update
- [ ] Breaking change (fix or feature that would change existing behavior or wire contracts)

## Security & Privacy Impact

<!-- Confirm how this change upholds THREAT_MODEL.md (zero server persistence, credential blocking, symlink containment, secret redaction, pure-Rust supply chain). -->

- [ ] Does not weaken `CREDENTIAL_IGNORE_PATTERNS`, `.kb-rag-ignore`, canonical symlink containment, or multi-root isolation.
- [ ] Does not persist raw note bodies, attachment blobs, or user credentials remotely or in unredacted logs/caches.
- [ ] No private notes, API keys, OAuth tokens, or `kbr_live_...` tokens are included in tests, fixtures, or commit messages.

## Verification

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace`
- [ ] `cargo deny check`
- [ ] Updated `README.md`, `THREAT_MODEL.md`, or `CHANGELOG.md` (`[Unreleased]`) where applicable

## Licensing

- [ ] I confirm that my contribution is submitted under the project's dual license (**MIT OR Apache-2.0**), per [CONTRIBUTING.md](https://github.com/knowledge-base-rag/kb-rag-agent/blob/main/CONTRIBUTING.md).
