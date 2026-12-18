//! Shared sync protocol DTOs, path/symlink safety, ignore rules, and XChaCha20-Poly1305 blob crypto.

pub mod constants;
pub mod crypto;
pub mod error;
pub mod ignore;
pub mod llm_cache;
pub mod mcp_contract;
pub mod paths;
pub mod protocol;
pub mod semver;
pub mod tunnel;

pub use error::SyncError;

#[cfg(test)]
mod tests {
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};

    use crate::crypto::{
        VaultCrypto, decrypt_blob, encrypt_blob, generate_agent_token, generate_wrapped_dek, hash_agent_token,
        hash_bytes_blake3, parse_master_key_b64, unwrap_dek,
    };
    use crate::paths::{
        IgnoreRules, detect_mime_type, is_allowed_attachment_mime, is_markdown_path, join_rel_path, normalize_rel_path,
    };
    use crate::protocol::{ActiveFileRecord, FileKind, ManifestEntry, plan_sync_diff};

    #[test]
    fn normalize_rel_path_rejects_traversal_leading_slash_null_empty_and_drive() {
        assert!(normalize_rel_path("").is_err());
        assert!(normalize_rel_path("/etc/passwd").is_err());
        assert!(normalize_rel_path("\\windows\\win.ini").is_err());
        assert!(normalize_rel_path("\\\\nas\\share\\note.md").is_err());
        assert!(normalize_rel_path("C:/notes/a.md").is_err());
        assert!(normalize_rel_path("C:\\notes\\a.md").is_err());
        assert!(normalize_rel_path("Z:notes\\a.md").is_err());
        assert!(normalize_rel_path("./C:/notes/a.md").is_err());
        assert!(normalize_rel_path("notes/A:").is_err());
        assert!(normalize_rel_path("notes/C:evil.md").is_err());
        assert!(normalize_rel_path("\u{11bc0}/A:").is_err());
        assert!(normalize_rel_path("../secret.md").is_err());
        assert!(normalize_rel_path("notes\\..\\..\\secret.md").is_err());
        assert!(normalize_rel_path("notes/../../secret.md").is_err());
        assert!(normalize_rel_path("notes/a\0b.md").is_err());
        assert!(normalize_rel_path("notes/a\nb.md").is_err());
        assert!(normalize_rel_path(".").is_err());
    }

    #[test]
    fn normalize_rel_path_converts_separators_and_applies_unicode_nfc() {
        // NFD: 'e' + U+0301 combining acute accent -> NFC: U+00E9 ('é')
        let nfd = "folder\\sub\\caf\u{0065}\u{0301}.md";
        let normalized = normalize_rel_path(nfd).expect("valid relative path");
        assert_eq!(normalized, "folder/sub/caf\u{00e9}.md");

        // Windows nested relative paths normalize to forward slashes.
        assert_eq!(
            normalize_rel_path("Projects\\2026\\中文筆記.md").unwrap(),
            "Projects/2026/中文筆記.md"
        );

        // Redundant slashes and `.` segments collapse cleanly.
        assert_eq!(
            normalize_rel_path("./notes//daily/2026.md").unwrap(),
            "notes/daily/2026.md"
        );
    }

    #[test]
    fn join_rel_path_pushes_each_segment_natively() {
        let root = std::path::Path::new("/vault");
        let joined = join_rel_path(root, "notes/sub/hello.md");
        assert_eq!(joined, root.join("notes").join("sub").join("hello.md"));

        let from_backslash = join_rel_path(root, "notes\\sub\\hello.md");
        assert_eq!(from_backslash, root.join("notes").join("sub").join("hello.md"));
    }

    #[cfg(unix)]
    #[test]
    fn verify_no_symlink_escape_blocks_outside_target() {
        use std::os::unix::fs::symlink;

        use crate::paths::verify_no_symlink_escape;

        let base = std::env::temp_dir().join(format!("kb_sync_symlink_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let vault_root = base.join("vault");
        let outside_dir = base.join("outside");
        std::fs::create_dir_all(&vault_root).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();

        let inside_file = vault_root.join("note.md");
        std::fs::write(&inside_file, "# Hello").unwrap();

        let outside_file = outside_dir.join("secret.md");
        std::fs::write(&outside_file, "top secret").unwrap();

        let escape_link = vault_root.join("escape.md");
        symlink(&outside_file, &escape_link).unwrap();

        let internal_link = vault_root.join("alias.md");
        symlink(&inside_file, &internal_link).unwrap();

        assert!(verify_no_symlink_escape(&vault_root, &inside_file).is_ok());
        assert!(verify_no_symlink_escape(&vault_root, &internal_link).is_ok());
        assert!(verify_no_symlink_escape(&vault_root, &escape_link).is_err());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn ignore_rules_cover_defaults_and_custom_kb_rag_ignore() {
        let rules = IgnoreRules::from_ignore_content("# comment line\nprivate/\n*.bak\ndrafts/wip.md\n")
            .expect("parse ignore content");

        // Defaults
        assert!(rules.is_ignored(".obsidian/workspace.json"));
        assert!(rules.is_ignored(".trash/deleted.md"));
        assert!(rules.is_ignored(".git/HEAD"));
        assert!(rules.is_ignored("_inbox"));
        assert!(rules.is_ignored("_Inbox"));
        assert!(rules.is_ignored("_inbox/raw_deck.pptx"));
        assert!(rules.is_ignored("_INBOX/nested/report.pdf"));
        assert!(rules.is_ignored("_staging"));
        assert!(rules.is_ignored("_Staging"));
        assert!(rules.is_ignored("_staging/CONVERSION_PROMPT.md"));
        assert!(rules.is_ignored("_staging/draft.md"));
        assert!(rules.is_ignored("_Staging/2026-q1/draft.md"));
        assert!(rules.is_ignored("notes/.DS_Store"));
        assert!(rules.is_ignored("assets/Thumbs.db"));
        assert!(rules.is_ignored("notes/scratch.tmp"));
        assert!(rules.is_ignored("notes/~lock.md"));

        // Normal folders whose names merely contain inbox/staging must NOT be ignored
        assert!(!rules.is_ignored("notes/inbox_summary.md"));
        assert!(!rules.is_ignored("docs/staging_guide.md"));

        // Custom rules
        assert!(rules.is_ignored("private/diary.md"));
        assert!(rules.is_ignored("nested/private/diary.md"));
        assert!(rules.is_ignored("notes/old.bak"));
        assert!(rules.is_ignored("drafts/wip.md"));

        // Repeatable CLI/runtime exclude globs combine with defaults and .kb-rag-ignore without disk writes
        let with_extra = IgnoreRules::from_ignore_content_with_extra(
            "private/\n",
            &[
                "_templates/**".to_owned(),
                "research/archive/**".to_owned(),
                "*.draft.md".to_owned(),
            ],
        )
        .expect("parse extra exclude globs");
        assert!(with_extra.is_ignored("private/diary.md"));
        assert!(with_extra.is_ignored("_templates"));
        assert!(with_extra.is_ignored("_templates/analyst-memo.md"));
        assert!(with_extra.is_ignored("_templates/sub/deep.md"));
        assert!(with_extra.is_ignored("research/archive"));
        assert!(with_extra.is_ignored("research/archive/2024.md"));
        assert!(with_extra.is_ignored("notes/idea.draft.md"));
        assert!(!with_extra.is_ignored("research/thesis.md"));

        assert!(
            IgnoreRules::from_ignore_content_with_extra("", &["   ".to_owned()]).is_err(),
            "empty extra exclude glob must be rejected"
        );

        // Allowed normal files
        assert!(!rules.is_ignored("notes/architecture.md"));
        assert!(!rules.is_ignored("assets/diagram.png"));

        // Default strict credential / secret / local DB exclusions
        for blocked in [
            ".env",
            ".env.local",
            ".env_local.md",
            ".env-prod.txt",
            "config/.env.production",
            "config/.envrc.txt",
            "certs/server.pem",
            "tls/private.key",
            "certs/bundle.p12",
            "certs/export.pfx",
            "passwords/vault.kdbx",
            "ssh/id_rsa",
            "ssh/id_rsa.pub",
            "ssh/id_ed25519",
            "aws_credentials.txt",
            "notes/my-credentials.md",
            "secrets/api_keys.md",
            "notes/top-secret-notes.md",
            "data/local.sqlite",
            "cache/index.db",
        ] {
            assert!(
                rules.is_ignored(blocked),
                "expected credential file '{blocked}' to be ignored"
            );
            assert!(
                rules.is_credential_file(blocked),
                "expected '{blocked}' to be flagged as credential file"
            );
        }
    }

    #[test]
    fn stable_file_id_is_deterministic_positive_and_js_safe() {
        let a1 = crate::tunnel::stable_file_id("notes/architecture.md");
        let a2 = crate::tunnel::stable_file_id("notes/architecture.md");
        let b = crate::tunnel::stable_file_id("notes/other.md");
        assert_eq!(a1, a2);
        assert_ne!(a1, b);
        assert!(a1 > 0);
        assert!(a1 <= 9_007_199_254_740_991);
    }

    #[test]
    fn mime_detection_and_attachment_allowlist() {
        assert!(is_markdown_path("notes/test.MD"));
        assert!(is_markdown_path("notes/test.markdown"));
        assert!(!is_markdown_path("assets/test.png"));

        let png_magic = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00];
        let detected_png = detect_mime_type("assets/fake.txt", &png_magic);
        assert_eq!(detected_png, "image/png");
        assert!(is_allowed_attachment_mime(&detected_png));

        let html_payload = b"<!DOCTYPE html><html><script>alert(1)</script></html>";
        let detected_html = detect_mime_type("assets/sneaky.png", html_payload);
        assert_eq!(detected_html, "text/html");
        assert!(!is_allowed_attachment_mime(&detected_html));
        assert!(!is_allowed_attachment_mime("application/javascript"));
        assert!(!is_allowed_attachment_mime("application/octet-stream"));
        assert!(is_allowed_attachment_mime("application/pdf"));
        assert!(is_allowed_attachment_mime("image/svg+xml"));
    }

    #[test]
    fn xchacha20_round_trip_and_aad_tamper_rejection() {
        let master_b64 = BASE64_STANDARD.encode([0x42u8; 32]);
        let master = parse_master_key_b64(&master_b64).expect("parse master key");
        let crypto = VaultCrypto::from_master_key_b64(&format!("base64:{master_b64}")).unwrap();

        let (dek, wrapped) = generate_wrapped_dek(&master, 7).expect("wrap dek");
        let unwrapped = unwrap_dek(&master, 7, &wrapped).expect("unwrap dek");
        // Wrong vault_id AAD must fail unwrap
        assert!(unwrap_dek(&master, 8, &wrapped).is_err());
        assert!(crypto.unwrap_dek(7, &wrapped).is_ok());

        let plaintext = b"confidential diagram bytes";
        let hash = hash_bytes_blake3(plaintext);
        let ct = encrypt_blob(&dek, 7, &hash, plaintext).expect("encrypt blob");
        assert_ne!(&ct[24..], plaintext);

        // Round-trip succeeds with exact vault_id and aad_context
        let decrypted = decrypt_blob(&unwrapped, 7, &hash, &ct).expect("decrypt blob");
        assert_eq!(decrypted, plaintext);

        // Tampering vault_id fails
        assert!(decrypt_blob(&unwrapped, 99, &hash, &ct).is_err());
        // Tampering aad_context fails
        assert!(decrypt_blob(&unwrapped, 7, "wrong-hash", &ct).is_err());
        // Tampering ciphertext byte fails
        let mut tampered = ct.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(decrypt_blob(&unwrapped, 7, &hash, &tampered).is_err());
    }

    #[test]
    fn agent_token_generation_and_hashing() {
        let (raw, prefix, hash) = generate_agent_token();
        assert!(raw.starts_with("kbr_live_"));
        assert_eq!(prefix, &raw[..16]);
        assert_eq!(hash.len(), 64);
        assert_eq!(hash, hash_agent_token(&raw));
        assert_ne!(hash, hash_agent_token("kbr_live_other"));
    }

    #[test]
    fn prefixed_api_tokens_and_pkce_s256_verification() {
        let (pat, pat_prefix, pat_hash) = crate::crypto::generate_prefixed_token(
            crate::constants::API_PAT_PREFIX,
            crate::constants::API_TOKEN_DISPLAY_PREFIX_LEN,
        );
        assert!(pat.starts_with("kbr_pat_"));
        assert_eq!(pat_prefix.len(), 12);
        assert_eq!(pat_hash, crate::crypto::hash_token_sha256(&pat));

        // RFC 7636 Appendix B test vector:
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let expected_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(crate::crypto::compute_pkce_s256_challenge(verifier), expected_challenge);
        assert!(crate::crypto::verify_pkce_s256(verifier, expected_challenge));
        assert!(!crate::crypto::verify_pkce_s256(
            "wrong_verifier_of_sufficient_length_0123456789abcdef",
            expected_challenge
        ));
        assert!(!crate::crypto::verify_pkce_s256("too-short", expected_challenge));
    }

    #[test]
    fn plan_sync_diff_strict_one_to_one_non_empty_rename_vs_duplicate_and_empty() {
        let active = vec![
            // Unique non-empty file -> should rename to renamed.md
            ActiveFileRecord {
                file_id: 1,
                rel_path: "old.md".into(),
                file_kind: FileKind::Markdown,
                size_bytes: 42,
                content_hash: "hash_unique".into(),
            },
            // Unchanged file -> skipped
            ActiveFileRecord {
                file_id: 2,
                rel_path: "keep.md".into(),
                file_kind: FileKind::Markdown,
                size_bytes: 100,
                content_hash: "hash_keep".into(),
            },
            // Modified file -> update
            ActiveFileRecord {
                file_id: 3,
                rel_path: "edit.md".into(),
                file_kind: FileKind::Markdown,
                size_bytes: 50,
                content_hash: "hash_old_v1".into(),
            },
            // Empty file (0 bytes) -> MUST NOT rename
            ActiveFileRecord {
                file_id: 4,
                rel_path: "empty_old.md".into(),
                file_kind: FileKind::Markdown,
                size_bytes: 0,
                content_hash: hash_bytes_blake3(b""),
            },
            // Duplicate hash deleted -> MUST NOT rename when two adds share hash
            ActiveFileRecord {
                file_id: 5,
                rel_path: "dup_old.md".into(),
                file_kind: FileKind::Markdown,
                size_bytes: 20,
                content_hash: "hash_dup".into(),
            },
        ];

        let incoming = vec![
            ManifestEntry {
                rel_path: "renamed.md".into(),
                file_kind: FileKind::Markdown,
                size_bytes: 42,
                remote_mtime: None,
                content_hash: "hash_unique".into(),
                mime_type: None,
            },
            ManifestEntry {
                rel_path: "keep.md".into(),
                file_kind: FileKind::Markdown,
                size_bytes: 100,
                remote_mtime: None,
                content_hash: "hash_keep".into(),
                mime_type: None,
            },
            ManifestEntry {
                rel_path: "edit.md".into(),
                file_kind: FileKind::Markdown,
                size_bytes: 55,
                remote_mtime: None,
                content_hash: "hash_new_v2".into(),
                mime_type: None,
            },
            ManifestEntry {
                rel_path: "empty_new.md".into(),
                file_kind: FileKind::Markdown,
                size_bytes: 0,
                remote_mtime: None,
                content_hash: hash_bytes_blake3(b""),
                mime_type: None,
            },
            ManifestEntry {
                rel_path: "dup_new_a.md".into(),
                file_kind: FileKind::Markdown,
                size_bytes: 20,
                remote_mtime: None,
                content_hash: "hash_dup".into(),
                mime_type: None,
            },
            ManifestEntry {
                rel_path: "dup_new_b.md".into(),
                file_kind: FileKind::Markdown,
                size_bytes: 20,
                remote_mtime: None,
                content_hash: "hash_dup".into(),
                mime_type: None,
            },
        ];

        let diff = plan_sync_diff(&active, &incoming, false);
        assert!(!diff.mass_delete_triggered);
        assert_eq!(diff.skipped_paths, vec!["keep.md"]);
        assert_eq!(diff.update_paths, vec!["edit.md"]);
        assert_eq!(diff.renames.len(), 1);
        assert_eq!(diff.renames[0].file_id, 1);
        assert_eq!(diff.renames[0].from_path, "old.md");
        assert_eq!(diff.renames[0].to_path, "renamed.md");

        // Empty file and ambiguous duplicate hash were NOT paired as renames:
        assert_eq!(diff.delete_paths, vec!["dup_old.md", "empty_old.md"]);
        assert_eq!(diff.add_paths, vec!["dup_new_a.md", "dup_new_b.md", "empty_new.md"]);
        assert_eq!(
            diff.upload_paths,
            vec!["dup_new_a.md", "dup_new_b.md", "edit.md", "empty_new.md"]
        );
    }

    #[test]
    fn plan_sync_diff_mass_delete_circuit_breaker() {
        let active: Vec<ActiveFileRecord> = (0..20)
            .map(|i| ActiveFileRecord {
                file_id: i + 1,
                rel_path: format!("note_{i:02}.md"),
                file_kind: FileKind::Markdown,
                size_bytes: 10,
                content_hash: format!("hash_{i:02}"),
            })
            .collect();

        // Keep 10 of 20 (exactly 50% deleted) -> should NOT trigger (>50% required)
        let keep_ten: Vec<ManifestEntry> = (0..10)
            .map(|i| ManifestEntry {
                rel_path: format!("note_{i:02}.md"),
                file_kind: FileKind::Markdown,
                size_bytes: 10,
                remote_mtime: None,
                content_hash: format!("hash_{i:02}"),
                mime_type: None,
            })
            .collect();
        let diff_half = plan_sync_diff(&active, &keep_ten, false);
        assert_eq!(diff_half.delete_paths.len(), 10);
        assert!(!diff_half.mass_delete_triggered);

        // Keep 9 of 20 (11/20 = 55% deleted) -> MUST trigger when force_approve_deletes=false
        let keep_nine = &keep_ten[..9];
        let diff_over_half = plan_sync_diff(&active, keep_nine, false);
        assert_eq!(diff_over_half.delete_paths.len(), 11);
        assert!(diff_over_half.mass_delete_triggered);

        // force_approve_deletes=true overrides the circuit breaker
        let diff_forced = plan_sync_diff(&active, keep_nine, true);
        assert_eq!(diff_forced.delete_paths.len(), 11);
        assert!(!diff_forced.mass_delete_triggered);

        // Fewer than 20 active files -> circuit breaker does NOT trigger even on 100% delete
        let small_active = &active[..19];
        let diff_small = plan_sync_diff(small_active, &[], false);
        assert_eq!(diff_small.delete_paths.len(), 19);
        assert!(!diff_small.mass_delete_triggered);
    }

    #[test]
    fn heartbeat_and_vault_tree_staged_note_count_serde_backwards_compatible() {
        let legacy_hb = r#"{"agent_version":"0.1.0","status":"online","vault_revision":2,"file_count":5}"#;
        let parsed: crate::protocol::HeartbeatRequest =
            serde_json::from_str(legacy_hb).expect("deserialize legacy heartbeat");
        assert_eq!(parsed.staged_note_count, None);
        assert!(parsed.recent_index_updates.is_empty());

        let event_id = crate::protocol::generate_update_event_id();
        assert_eq!(event_id.len(), 36);

        let hb_with_count = crate::protocol::HeartbeatRequest {
            agent_version: "0.1.0".to_owned(),
            status: "online".to_owned(),
            status_message: None,
            vault_revision: Some(3),
            file_count: Some(5),
            llm_relay_available: None,
            llm_provider_label: None,
            llm_model: None,
            llm_reasoning_effort: None,
            staged_note_count: Some(4),
            recent_index_updates: vec![crate::protocol::IndexUpdateSummary {
                event_id: event_id.clone(),
                base_revision: 2,
                target_revision: 3,
                files_scanned: 5,
                files_added: 1,
                files_updated: 0,
                files_renamed: 0,
                files_deleted: 0,
                duration_ms: 12,
                recorded_at: None,
            }],
        };
        let encoded = serde_json::to_string(&hb_with_count).expect("serialize heartbeat");
        assert!(encoded.contains("\"staged_note_count\":4"));
        assert!(encoded.contains("\"recent_index_updates\""));
        let roundtrip: crate::protocol::HeartbeatRequest =
            serde_json::from_str(&encoded).expect("roundtrip heartbeat with updates");
        assert_eq!(roundtrip.recent_index_updates.len(), 1);
        assert_eq!(roundtrip.recent_index_updates[0].event_id, event_id);

        let legacy_tree = r#"{
            "files": [],
            "tags": [],
            "vault_map_md": "",
            "vault_revision": 1,
            "total_bytes": 0,
            "markdown_count": 0,
            "attachment_count": 0
        }"#;
        let parsed_tree: crate::tunnel::VaultTreeResult =
            serde_json::from_str(legacy_tree).expect("deserialize legacy VaultTreeResult");
        assert_eq!(parsed_tree.staged_note_count, 0);
    }
}
