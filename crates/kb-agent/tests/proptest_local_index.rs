use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use kb_agent::local_index::{LocalVaultIndex, normalize_t2s, tokenize_bilingual};
use kb_sync::ignore::IgnoreRules;
use kb_sync::paths::{join_rel_path, normalize_rel_path};
use kb_sync::tunnel::{TunnelPayload, TunnelRequest, TunnelScope};
use proptest::prelude::*;

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempVault {
    root: PathBuf,
}

impl TempVault {
    fn new(label: &str) -> Self {
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("kb_agent_proptest_{label}_{}_{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("create temp vault dir");
        std::fs::write(root.join(".kb-rag-vault"), "proptest\n").expect("write vault sentinel");
        Self { root }
    }

    fn path(&self) -> &Path {
        &self.root
    }
}

impl Drop for TempVault {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn note_line_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        "[a-zA-Z0-9 ,\\.\\-\\u{4e00}-\\u{4e35}]{0,40}",
        Just("".to_string()),
        Just("---".to_string()),
        (3usize..=18).prop_map(|n| "~".repeat(n)),
        (3usize..=10).prop_map(|n| "`".repeat(n)),
        (1usize..=4, "[a-zA-Z0-9 \\u{4e00}-\\u{4e25}]{1,16}").prop_map(|(lvl, t)| format!("{} {}", "#".repeat(lvl), t)),
    ]
}

fn traversal_path_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        // Classic and nested parent traversal with mixed separators
        (
            prop::collection::vec("[a-zA-Z0-9_]{1,6}", 0..3),
            prop_oneof![Just("/"), Just("\\")],
            prop_oneof![Just(".."), Just("../.."), Just("..\\.."), Just("../..\\")],
            prop_oneof![Just("/"), Just("\\")],
            "[a-zA-Z0-9_\\.]{1,12}",
        )
            .prop_map(|(prefix, s1, dots, s2, tail)| {
                if prefix.is_empty() {
                    format!("{dots}{s2}{tail}")
                } else {
                    format!("{}{s1}{dots}{s2}{tail}", prefix.join(s1))
                }
            }),
        // Leading absolute Unix/Windows/UNC slashes
        (
            prop_oneof![Just("/"), Just("\\"), Just("\\\\server\\share\\")],
            "[a-zA-Z0-9_/\\.]{1,16}"
        )
            .prop_map(|(lead, rest)| format!("{lead}{rest}")),
        // Windows drive prefixes
        (
            "[a-zA-Z]",
            prop_oneof![Just(":/"), Just(":\\"), Just(":")],
            "[a-zA-Z0-9_/\\.]{0,16}"
        )
            .prop_map(|(drive, sep, rest)| format!("{drive}{sep}{rest}")),
        // Embedded NUL or CR/LF control characters
        (
            "[a-zA-Z0-9_/]{0,8}",
            prop_oneof![Just("\0"), Just("\r"), Just("\n")],
            "[a-zA-Z0-9_/\\.]{0,8}",
        )
            .prop_map(|(a, bad, b)| format!("{a}{bad}{b}")),
    ]
}

const CREDENTIAL_PATTERNS: &[&str] = &[
    ".env",
    ".env.local",
    ".ENV.production",
    "server.key",
    "TLS.PEM",
    "id_rsa",
    "id_ed25519.pub",
    "aws_credentials.json",
    "vault_secret.md",
    "local.sqlite",
    "prod.db",
];

fn credential_path_strategy() -> impl Strategy<Value = String> {
    (
        prop::collection::vec("[a-zA-Z0-9_\\-]{1,8}", 0..3),
        prop_oneof![Just("/"), Just("\\")],
        prop::sample::select(CREDENTIAL_PATTERNS),
    )
        .prop_map(|(dirs, sep, file)| {
            if dirs.is_empty() {
                file.to_string()
            } else {
                format!("{}{sep}{file}", dirs.join(sep))
            }
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn local_index_read_note_full_and_partial_slicing_round_trips(
        bom in any::<bool>(),
        lines in prop::collection::vec(note_line_strategy(), 0..30),
        sep in prop_oneof![Just("\n"), Just("\r\n"), Just("\r")],
        tail in prop_oneof![Just(""), Just("\n"), Just("\r\n"), Just("\n\n"), Just("\r\n\r\n")],
        req_start in prop::option::of(0u32..40),
        req_end in prop::option::of(0u32..40),
        req_max_lines in 0u32..40,
    ) {
        let mut raw = String::new();
        if bom {
            raw.push('\u{feff}');
        }
        raw.push_str(&lines.join(sep));
        raw.push_str(tail);

        let vault = TempVault::new("slice");
        std::fs::write(vault.path().join("note.md"), raw.as_bytes()).expect("write note");
        let index = LocalVaultIndex::load(vault.path(), false).expect("load index");
        let scope = TunnelScope::default();

        let normalized = kb_vault::normalize_line_endings(&raw);
        let expected_lines: Vec<&str> = normalized.lines().collect();
        let expected_total = expected_lines.len() as u32;

        // 1. Full-file read invariant: `end_line == total_lines` (and 0/0/0 for empty files).
        let full = match index.execute(&TunnelRequest::ReadNote {
            rel_path: "note.md".to_owned(),
            heading: None,
            start_line: None,
            end_line: None,
            max_lines: 1000,
            scope: scope.clone(),
        }) {
            TunnelPayload::ReadNote(res) => res,
            other => panic!("expected ReadNote payload, got {other:?}"),
        };

        prop_assert_eq!(full.total_lines, expected_total);
        prop_assert!(!full.truncated);
        if expected_total == 0 {
            prop_assert_eq!(full.start_line, 0);
            prop_assert_eq!(full.end_line, 0);
            prop_assert_eq!(full.content, "");
        } else {
            prop_assert_eq!(full.start_line, 1);
            prop_assert_eq!(full.end_line, full.total_lines);
            prop_assert_eq!(full.content, expected_lines.join("\n"));
        }

        // 2. Arbitrary 1-indexed partial slice round-trip & clamping.
        let partial = match index.execute(&TunnelRequest::ReadNote {
            rel_path: "note.md".to_owned(),
            heading: None,
            start_line: req_start,
            end_line: req_end,
            max_lines: req_max_lines,
            scope,
        }) {
            TunnelPayload::ReadNote(res) => res,
            other => panic!("expected ReadNote payload, got {other:?}"),
        };

        prop_assert_eq!(partial.total_lines, expected_total);
        if expected_total == 0 {
            prop_assert_eq!((partial.start_line, partial.end_line), (0, 0));
            prop_assert_eq!(partial.content, "");
            prop_assert!(!partial.truncated);
        } else {
            let expected_s = req_start.unwrap_or(1).clamp(1, expected_total);
            let mut expected_e = req_end.unwrap_or(expected_total).clamp(expected_s, expected_total);
            let max_span = req_max_lines.max(1);
            let expected_trunc = expected_e.saturating_sub(expected_s).saturating_add(1) > max_span;
            if expected_trunc {
                expected_e = expected_s.saturating_add(max_span - 1);
            }
            prop_assert_eq!(partial.start_line, expected_s);
            prop_assert_eq!(partial.end_line, expected_e);
            prop_assert_eq!(partial.truncated, expected_trunc);
            let expected_slice = expected_lines[(expected_s as usize - 1)..(expected_e as usize)].join("\n");
            prop_assert_eq!(partial.content, expected_slice);
        }
    }

    #[test]
    fn local_index_excludes_frontmatter_and_deep_fences_in_search_and_heading_reads(
        fence_char in prop_oneof![Just('~'), Just('`')],
        fence_len in 3usize..=18,
        sep in prop_oneof![Just("\n"), Just("\r\n")],
        filler_count in 0usize..8,
    ) {
        let fence = std::iter::repeat_n(fence_char, fence_len).collect::<String>();
        let mut lines = vec![
            "---".to_string(),
            "title: Compliance Guide".to_string(),
            "source_refs:".to_string(),
            "  - heading: TargetClauseSection".to_string(),
            "  - decoy: FRONTMATTER_ONLY_TOKEN_7721".to_string(),
            "---".to_string(),
        ];
        let fm_end = lines.len() as u32;
        lines.push("# Intro".to_string());
        lines.push(format!("{fence}markdown"));
        lines.push("## TargetClauseSection".to_string());
        lines.push("FENCED_DECOY_CONTENT_8832".to_string());
        lines.push(fence);
        for i in 0..filler_count {
            lines.push(format!("Filler body line {i} about 合同服务边际。"));
        }
        let real_heading_line = (lines.len() + 1) as u32;
        lines.push("## TargetClauseSection".to_string());
        lines.push("Real body rule: CSM摊销 uses coverage units.".to_string());
        lines.push("## NextSection".to_string());
        lines.push("Tail line.".to_string());

        let raw = lines.join(sep);
        let vault = TempVault::new("fm_fence");
        std::fs::write(vault.path().join("guide.md"), raw.as_bytes()).expect("write guide");
        let index = LocalVaultIndex::load(vault.path(), false).expect("load index");
        let scope = TunnelScope::default();

        prop_assert_eq!(index.frontmatter_end_line("guide.md"), fm_end);

        // Frontmatter-only decoy token must NOT match body search or emit a frontmatter snippet.
        let fm_search = match index.execute(&TunnelRequest::SearchNotes {
            query: "FRONTMATTER_ONLY_TOKEN_7721".to_owned(),
            prefix: None,
            tag: None,
            frontmatter: Vec::new(),
            as_of: None,
            as_of_field: None,
            strict_as_of: false,
            limit: Some(5),
            scope: scope.clone(),
        }) {
            TunnelPayload::ToolResult(res) => res,
            other => panic!("expected ToolResult, got {other:?}"),
        };
        prop_assert_eq!(fm_search.hit_count, 0, "frontmatter token leaked into search: {:?}", fm_search);

        // Heading jump must land on the REAL heading after frontmatter and deep fence.
        let heading_read = match index.execute(&TunnelRequest::ReadNote {
            rel_path: "guide.md".to_owned(),
            heading: Some("TargetClauseSection".to_owned()),
            start_line: None,
            end_line: None,
            max_lines: 100,
            scope: scope.clone(),
        }) {
            TunnelPayload::ReadNote(res) => res,
            other => panic!("expected ReadNote, got {other:?}"),
        };
        prop_assert_eq!(heading_read.start_line, real_heading_line);
        prop_assert!(heading_read.start_line > fm_end);
        prop_assert!(!heading_read.content.contains("FRONTMATTER_ONLY_TOKEN_7721"));
        prop_assert!(!heading_read.content.contains("FENCED_DECOY_CONTENT_8832"));
        prop_assert!(heading_read.content.contains("CSM摊销"));

        // Bilingual Traditional Chinese query retrieves the Simplified + mixed ASCII+CJK note.
        let t2s_search = match index.execute(&TunnelRequest::SearchNotes {
            query: "CSM攤銷 合約服務邊際".to_owned(),
            prefix: None,
            tag: None,
            frontmatter: Vec::new(),
            as_of: None,
            as_of_field: None,
            strict_as_of: false,
            limit: Some(5),
            scope,
        }) {
            TunnelPayload::ToolResult(res) => res,
            other => panic!("expected ToolResult, got {other:?}"),
        };
        prop_assert_eq!(t2s_search.hit_count, 1);
        prop_assert!(!t2s_search.text_for_llm.contains("FRONTMATTER_ONLY_TOKEN_7721"));
    }

    #[test]
    fn local_index_search_and_grep_never_panic_on_arbitrary_unicode(query in any::<String>()) {
        let vault = TempVault::new("unicode_query");
        std::fs::write(
            vault.path().join("doc.md"),
            "# 繁體測試\n合約服務邊際 CSM攤銷與RLRC錯配\n",
        )
        .expect("write doc");
        let index = LocalVaultIndex::load(vault.path(), false).expect("load index");
        let scope = TunnelScope::default();

        let _ = normalize_t2s(&query);
        let _ = tokenize_bilingual(&normalize_t2s(&query));

        let _ = index.execute(&TunnelRequest::SearchNotes {
            query: query.clone(),
            prefix: None,
            tag: None,
            frontmatter: Vec::new(),
            as_of: None,
            as_of_field: None,
            strict_as_of: false,
            limit: Some(5),
            scope: scope.clone(),
        });
        let _ = index.execute(&TunnelRequest::GrepNotes {
            pattern: query,
            literal: true,
            case_sensitive: false,
            prefix: None,
            tag: None,
            limit: Some(5),
            scope,
        });
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn normalize_rel_path_rejects_all_traversal_absolute_drive_and_control_paths(
        bad_path in traversal_path_strategy(),
    ) {
        prop_assert!(
            normalize_rel_path(&bad_path).is_err(),
            "normalize_rel_path unexpectedly accepted adversarial path: {:?}",
            bad_path
        );
    }

    #[test]
    fn normalize_rel_path_output_is_always_confined_inside_vault_root(raw in any::<String>()) {
        if let Ok(norm) = normalize_rel_path(&raw) {
            prop_assert!(!norm.is_empty());
            prop_assert!(!norm.starts_with('/'));
            prop_assert!(!norm.contains('\\'));
            prop_assert!(!norm.contains('\0'));
            prop_assert!(!norm.contains('\r'));
            prop_assert!(!norm.contains('\n'));
            for seg in norm.split('/') {
                prop_assert!(!seg.is_empty());
                prop_assert_ne!(seg, ".");
                prop_assert_ne!(seg, "..");
            }
            // Joining onto an arbitrary virtual root must only append Normal components.
            let fake_root = Path::new("/virtual-vault-root");
            let joined = join_rel_path(fake_root, &norm);
            let rel = joined.strip_prefix(fake_root).expect("must stay under vault root");
            for comp in rel.components() {
                prop_assert!(
                    matches!(comp, Component::Normal(_)),
                    "unexpected non-normal path component {:?} in {:?}",
                    comp,
                    joined
                );
            }
        }
    }

    #[test]
    fn default_ignore_rules_always_block_credential_and_secret_paths(path in credential_path_strategy()) {
        let rules = IgnoreRules::default_rules();
        prop_assert!(
            rules.is_ignored(&path),
            "credential path {:?} was not ignored by IgnoreRules",
            path
        );
        prop_assert!(
            rules.is_credential_file(&path),
            "credential path {:?} was not flagged as credential file",
            path
        );
    }
}

#[test]
fn local_index_rejects_traversal_and_credential_reads_against_live_vault() {
    let parent = TempVault::new("sandbox_parent");
    let vault_dir = parent.path().join("vault");
    std::fs::create_dir_all(&vault_dir).expect("create nested vault");
    std::fs::write(vault_dir.join(".kb-rag-vault"), "sentinel\n").expect("write sentinel");
    std::fs::write(vault_dir.join("ok.md"), "# OK\nSafe note.\n").expect("write ok note");
    std::fs::write(vault_dir.join(".env"), "TOP_SECRET=1\n").expect("write .env");
    std::fs::write(parent.path().join("outside.md"), "# Outside\nSECRET_OUTSIDE\n").expect("write outside");

    let index = LocalVaultIndex::load(&vault_dir, false).expect("load sandbox vault");
    let scope = TunnelScope::default();

    for attack in [
        "../outside.md",
        "..\\outside.md",
        "sub/../../outside.md",
        "sub\\..\\..\\outside.md",
        "/etc/passwd",
        "\\etc\\passwd",
        "ok.md\0.txt",
        "C:\\Windows\\win.ini",
        ".env",
        ".ENV",
    ] {
        let r_note = index.execute(&TunnelRequest::ReadNote {
            rel_path: attack.to_owned(),
            heading: None,
            start_line: None,
            end_line: None,
            max_lines: 100,
            scope: scope.clone(),
        });
        assert!(
            matches!(r_note, TunnelPayload::Error(_)),
            "ReadNote must reject `{attack}`, got {r_note:?}"
        );

        let r_file = index.execute(&TunnelRequest::ReadFile {
            rel_path: Some(attack.to_owned()),
            file_id: None,
        });
        assert!(
            matches!(r_file, TunnelPayload::Error(_)),
            "ReadFile must reject `{attack}`, got {r_file:?}"
        );

        let r_asset = index.execute(&TunnelRequest::ReadAsset {
            rel_path: Some(attack.to_owned()),
            file_id: None,
        });
        assert!(
            matches!(r_asset, TunnelPayload::Error(_)),
            "ReadAsset must reject `{attack}`, got {r_asset:?}"
        );
    }
}
