use std::collections::HashSet;

use kb_vault::{
    LinkKind, LinkResolver, frontmatter_end_line, normalize_line_endings, normalize_t2s, parse_markdown,
    resolve_wikilink, strip_cjk_question_boilerplate, token_matches_line, tokenize_bilingual,
    tokenize_bilingual_with_dups, tokenize_line_set,
};
use proptest::prelude::*;

/// Strategy producing rich UTF-8 + CJK + Markdown + YAML + fence characters.
fn markdown_line_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        any::<String>().prop_map(|s| s.replace(['\r', '\n'], " ")),
        "[a-zA-Z0-9 _#\\-\\*\\[\\]\\|\\!`~<>/:\\.\\u{4e00}-\\u{4e40}]{0,48}",
        Just("---".to_string()),
        Just("...".to_string()),
        Just("```rust".to_string()),
        Just("```".to_string()),
        (3usize..=20).prop_map(|n| "~".repeat(n)),
        (3usize..=20).prop_map(|n| format!("{}markdown", "~".repeat(n))),
        (3usize..=12).prop_map(|n| "`".repeat(n)),
        (1usize..=6, "[a-zA-Z0-9 \\u{4e00}-\\u{4e30}]{1,20}").prop_map(|(lvl, txt)| format!(
            "{} {}",
            "#".repeat(lvl),
            txt
        )),
        "[a-zA-Z0-9_\\u{4e00}-\\u{4e30}]{1,12}".prop_map(|t| format!("See [[{t}]] and ![[{t}.png]] #{t}/sub")),
        "[a-zA-Z0-9_\\-]{1,12}".prop_map(|t| format!("See [{t}](./{t}.md#sec) and [@{t}; -@other_{t}]")),
    ]
}

fn line_ending_strategy() -> impl Strategy<Value = &'static str> {
    prop_oneof![Just("\n"), Just("\r\n"), Just("\r")]
}

fn arbitrary_markdown_doc() -> impl Strategy<Value = String> {
    (
        any::<bool>(), // leading UTF-8 BOM
        prop::collection::vec(markdown_line_strategy(), 0..24),
        line_ending_strategy(),
        prop_oneof![Just(""), Just("\n"), Just("\r\n"), Just("\n\n"), Just("\r\n\r\n")],
    )
        .prop_map(|(bom, lines, sep, tail)| {
            let mut out = String::new();
            if bom {
                out.push('\u{feff}');
            }
            out.push_str(&lines.join(sep));
            out.push_str(tail);
            out
        })
}

fn safe_yaml_value() -> impl Strategy<Value = String> {
    "[a-zA-Z0-9 _\\u{4e00}-\\u{4e40}]{1,20}"
}

fn safe_plain_body_line() -> impl Strategy<Value = String> {
    "[a-zA-Z0-9 ,\\.\\u{4e00}-\\u{4e40}]{1,30}".prop_filter("avoid fence/heading/hr markers", |s| {
        let t = s.trim();
        !t.is_empty() && !t.starts_with('#') && !t.starts_with("```") && !t.starts_with("~~~") && t != "---"
    })
}

/// Curated (Traditional, Simplified) character and cross-strait phrase pairs from `kb-vault::text`.
const TRAD_SIMP_PAIRS: &[(&str, &str)] = &[
    ("合約", "合同"),
    ("服務", "服务"),
    ("邊際", "边际"),
    ("虧損", "亏损"),
    ("風險", "风险"),
    ("調整", "调整"),
    ("攤銷", "摊销"),
    ("適用", "适用"),
    ("條件", "条件"),
    ("負債", "负债"),
    ("餘額", "余额"),
    ("貼現", "贴现"),
    ("繁體", "繁体"),
    ("資料庫", "数据库"),
    ("軟體", "软件"),
    ("硬體", "硬件"),
    ("網路", "网络"),
    ("伺服器", "服务器"),
    ("記憶體", "内存"),
    ("非同步", "异步"),
    ("快取", "缓存"),
    ("專案", "项目"),
    ("模組", "模块"),
    ("欄位", "字段"),
    ("變數", "变量"),
    ("函式", "函数"),
    ("陣列", "数组"),
    ("遞回", "递归"),
    ("索引", "索引"),
    ("備份", "备份"),
    ("設計", "设计"),
    ("ＩＦＲＳ１７", "ifrs17"),
    ("ＣＳＭ", "csm"),
];

fn trad_simp_sentence_strategy() -> impl Strategy<Value = (String, String)> {
    prop::collection::vec(
        (
            prop::sample::select(TRAD_SIMP_PAIRS),
            prop_oneof![Just(""), Just(" "), Just("、"), Just("：")],
        ),
        1..=8,
    )
    .prop_map(|parts| {
        let mut trad = String::new();
        let mut simp = String::new();
        for ((t, s), sep) in parts {
            trad.push_str(t);
            trad.push_str(sep);
            simp.push_str(s);
            simp.push_str(sep);
        }
        (trad, simp)
    })
}

fn non_stopword_acronym() -> impl Strategy<Value = String> {
    "[A-Z][A-Z0-9]{1,6}".prop_filter("not a stopword", |s| !kb_vault::is_stopword(&s.to_ascii_lowercase()))
}

const CJK_NON_STOP_CHARS: &[char] = &[
    '摊', '销', '错', '配', '适', '用', '条', '件', '合', '同', '服', '务', '边', '际', '风', '险', '负', '债', '余',
    '额', '贴', '现', '率', '数', '据', '库', '备', '份', '索', '引',
];

fn cjk_compound_strategy() -> impl Strategy<Value = String> {
    prop::collection::vec(prop::sample::select(CJK_NON_STOP_CHARS), 2..=6)
        .prop_map(|chars| chars.into_iter().collect::<String>())
        .prop_filter("not a stopword bigram", |s| !kb_vault::is_stopword(s))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(192))]

    #[test]
    fn parse_markdown_is_panic_free_and_preserves_line_and_frontmatter_invariants(
        raw in arbitrary_markdown_doc(),
        rel_path in "[a-zA-Z0-9_\\-/\\u{4e00}-\\u{4e20}]{1,24}\\.md",
    ) {
        let parsed = parse_markdown(&rel_path, &raw);

        // Line endings are strictly LF-normalized (no CR) and leading single BOM is stripped.
        prop_assert!(!parsed.normalized_markdown.contains('\r'));

        // Exact line_count consistency with Rust `.lines().count()`.
        let expected_lines = parsed.normalized_markdown.lines().count();
        prop_assert_eq!(parsed.line_count, expected_lines);

        // `frontmatter_end_line` agrees between standalone helper and full parser.
        let standalone_fm = frontmatter_end_line(&raw);
        prop_assert_eq!(parsed.frontmatter_end_line, standalone_fm);
        prop_assert!(parsed.frontmatter_end_line <= parsed.line_count);

        // Every heading span stays strictly within 1..=line_count and strictly after YAML frontmatter.
        for heading in &parsed.outline {
            prop_assert!((1..=6).contains(&heading.level));
            prop_assert!(heading.start_line >= 1);
            prop_assert!(heading.start_line <= heading.end_line);
            prop_assert!(heading.end_line <= parsed.line_count);
            prop_assert!(
                heading.start_line > parsed.frontmatter_end_line,
                "heading {:?} leaked from frontmatter (fm_end={})",
                heading,
                parsed.frontmatter_end_line
            );
        }

        // Every extracted link stays strictly within 1..=line_count and after frontmatter.
        for link in &parsed.links {
            prop_assert!(link.line_no >= 1);
            prop_assert!(link.line_no <= parsed.line_count);
            prop_assert!(
                link.line_no > parsed.frontmatter_end_line,
                "link {:?} leaked from frontmatter (fm_end={})",
                link,
                parsed.frontmatter_end_line
            );
            if link.kind == LinkKind::Markdown {
                let normalized_body = link.raw_target.strip_prefix('/').unwrap_or(&link.raw_target);
                prop_assert!(
                    !normalized_body.is_empty(),
                    "markdown link target must not be empty: {:?}",
                    link
                );
                prop_assert!(
                    !normalized_body
                        .split('/')
                        .any(|seg| seg.is_empty() || seg == ".." || seg == "."),
                    "markdown link target must not retain empty or relative segments: {:?}",
                    link
                );
            }
        }
    }

    #[test]
    fn frontmatter_and_deep_fences_never_leak_into_body_outline_or_links(
        bom in any::<bool>(),
        sep in line_ending_strategy(),
        closing_delim in prop_oneof![Just("---"), Just("...")],
        malformed_yaml in any::<bool>(),
        fm_title in safe_yaml_value(),
        fence_char in prop_oneof![Just('~'), Just('`')],
        fence_len in 3usize..=20,
        pre_lines in prop::collection::vec(safe_plain_body_line(), 0..4),
        post_lines in prop::collection::vec(safe_plain_body_line(), 1..4),
        trailing_nl in any::<bool>(),
    ) {
        let mut lines: Vec<String> = Vec::new();
        lines.push("---".to_string());
        if malformed_yaml {
            lines.push("title: [unterminated_fm_token_FM_DECOY_991".to_string());
        } else {
            lines.push(format!("title: {fm_title}"));
            lines.push("secret_meta: FM_DECOY_991".to_string());
        }
        lines.push("# FM_DECOY_HEADING [[FMDecoyLink]]".to_string());
        lines.push(closing_delim.to_string());
        let expected_fm_end = lines.len();

        let real_h1_line = lines.len() + 1;
        lines.push("# RealBodyHeading".to_string());
        lines.extend(pre_lines);

        let fence = std::iter::repeat_n(fence_char, fence_len).collect::<String>();
        lines.push(format!("{fence}markdown"));
        lines.push("# FencedFakeHeading".to_string());
        if fence_char == '~' || fence_len >= 4 {
            lines.push("```sql".to_string());
            lines.push("SELECT 1; -- [[FencedFakeLink]]".to_string());
            lines.push("```".to_string());
        }
        lines.push("## NestedFencedHeading [[FencedFakeLink2]]".to_string());
        lines.push(fence);

        let real_h2_line = lines.len() + 1;
        lines.push("## SecondRealHeading".to_string());
        let real_link_line = lines.len() + 1;
        lines.push("Body mentions [[RealBodyTarget]] and REAL_BODY_TOKEN.".to_string());
        lines.extend(post_lines);

        let mut raw = String::new();
        if bom {
            raw.push('\u{feff}');
        }
        raw.push_str(&lines.join(sep));
        if trailing_nl {
            raw.push_str(sep);
        }

        let parsed = parse_markdown("docs/proptest.md", &raw);

        prop_assert_eq!(parsed.line_count, lines.len());
        prop_assert_eq!(parsed.frontmatter_end_line, expected_fm_end);
        prop_assert_eq!(frontmatter_end_line(&raw), expected_fm_end);

        // Zero frontmatter leakage into search body.
        prop_assert!(!parsed.search_body_s.contains("FM_DECOY_991"));
        prop_assert!(!parsed.search_body_s.contains("FM_DECOY_HEADING"));
        prop_assert!(!parsed.search_body_s.contains("FMDecoyLink"));
        prop_assert!(parsed.search_body_s.contains("REAL_BODY_TOKEN"));

        // Deep fences and frontmatter never produce outline headings or wikilinks.
        let heading_texts: Vec<&str> = parsed.outline.iter().map(|h| h.text.as_str()).collect();
        prop_assert_eq!(heading_texts, vec!["RealBodyHeading", "SecondRealHeading"]);
        prop_assert_eq!(parsed.outline[0].start_line, real_h1_line);
        prop_assert_eq!(parsed.outline[1].start_line, real_h2_line);
        prop_assert_eq!(parsed.outline[1].end_line, lines.len());

        prop_assert_eq!(parsed.links.len(), 1);
        prop_assert_eq!(parsed.links[0].raw_target.as_str(), "RealBodyTarget");
        prop_assert_eq!(parsed.links[0].line_no, real_link_line);
    }

    #[test]
    fn normalize_line_endings_removes_cr_and_is_idempotent_after_first_pass(raw in any::<String>()) {
        let once = normalize_line_endings(&raw);
        prop_assert!(!once.contains('\r'));
        let twice = normalize_line_endings(&once);
        // Strip at most one additional leading BOM if input started with repeated BOMs, then strictly idempotent.
        if !raw.starts_with("\u{feff}\u{feff}") {
            prop_assert_eq!(once, twice);
        }
    }

    #[test]
    fn bilingual_t2s_tokenizer_is_panic_free_deduplicated_and_idempotent(input in any::<String>()) {
        let norm1 = normalize_t2s(&input);
        let norm2 = normalize_t2s(&norm1);
        prop_assert_eq!(&norm1, &norm2, "normalize_t2s must be idempotent");

        let stripped = strip_cjk_question_boilerplate(&norm1);
        let dedup = tokenize_bilingual(&norm1);
        let with_dups = tokenize_bilingual_with_dups(&norm1);
        let line_set = tokenize_line_set(&norm1);
        let _ = tokenize_bilingual(&stripped);

        // Deduplicated list has no duplicates and matches `line_set`.
        let unique: HashSet<&String> = dedup.iter().collect();
        prop_assert_eq!(unique.len(), dedup.len());
        prop_assert_eq!(unique.len(), line_set.len());
        prop_assert!(dedup.len() <= with_dups.len());

        for tok in &dedup {
            prop_assert!(!tok.is_empty());
            prop_assert!(token_matches_line(tok, &norm1, &line_set));
        }
    }

    #[test]
    fn traditional_and_simplified_chinese_normalize_and_tokenize_identically(
        (trad, simp) in trad_simp_sentence_strategy(),
    ) {
        let norm_t = normalize_t2s(&trad);
        let norm_s = normalize_t2s(&simp);
        prop_assert_eq!(&norm_t, &norm_s);
        prop_assert_eq!(tokenize_bilingual(&norm_t), tokenize_bilingual(&norm_s));
    }

    #[test]
    fn mixed_ascii_and_cjk_boundaries_split_acronyms_from_cjk_bigrams(
        acr1 in non_stopword_acronym(),
        acr2 in non_stopword_acronym(),
        cjk in cjk_compound_strategy(),
        connector in prop_oneof![Just(""), Just("与"), Just("的")],
    ) {
        // Test attached patterns like `CSM摊销` and `RLRC与LC错配`.
        let combined = format!("{acr1}{connector}{acr2}{cjk}");
        let norm = normalize_t2s(&combined);
        let tokens = tokenize_bilingual(&norm);

        let acr1_lower = acr1.to_ascii_lowercase();
        let acr2_lower = acr2.to_ascii_lowercase();
        let expected_cjk_bigrams: Vec<String> = cjk
            .chars()
            .collect::<Vec<_>>()
            .windows(2)
            .map(|w| w.iter().collect::<String>())
            .filter(|b| !kb_vault::is_stopword(b))
            .collect();

        if connector.is_empty() {
            // Two adjacent ASCII acronyms merge into one ASCII token, strictly separated from CJK
            // (skip the stopword case when two short acronyms happen to concatenate into an English stopword).
            let merged = format!("{acr1_lower}{acr2_lower}");
            if !kb_vault::is_stopword(&merged) {
                prop_assert!(tokens.contains(&merged), "missing {merged} in {tokens:?}");
            }
        } else {
            prop_assert!(tokens.contains(&acr1_lower), "missing {acr1_lower} in {tokens:?}");
            prop_assert!(tokens.contains(&acr2_lower), "missing {acr2_lower} in {tokens:?}");
        }

        for bigram in expected_cjk_bigrams {
            prop_assert!(
                tokens.contains(&bigram),
                "missing CJK bigram {bigram} for `{combined}` in {tokens:?}"
            );
        }

        // No token may mix ASCII letters/digits with CJK ideographs.
        for tok in &tokens {
            let has_ascii_alnum = tok.chars().any(|c| c.is_ascii_alphanumeric());
            let has_cjk = tok.chars().any(kb_vault::is_cjk);
            prop_assert!(
                !(has_ascii_alnum && has_cjk),
                "mixed ASCII+CJK token `{tok}` was not split in `{combined}`"
            );
        }
    }

    #[test]
    fn link_resolver_is_panic_free_on_arbitrary_and_multibyte_utf8_targets(
        paths in prop::collection::vec(
            prop_oneof![
                any::<String>(),
                "[a-zA-Z0-9 _/\\-\\u{0621}-\\u{064a}\\u{0410}-\\u{044f}\\u{00c0}-\\u{00ff}\\u{4e00}-\\u{4e40}]{1,32}(\\.md|\\.MD)?",
            ],
            0..16,
        ),
        targets in prop::collection::vec(
            prop_oneof![
                any::<String>(),
                "[a-zA-Z0-9 _/\\-#\\u{0621}-\\u{064a}\\u{0410}-\\u{044f}\\u{00c0}-\\u{00ff}\\u{4e00}-\\u{4e40}🚀]{0,40}(\\.md|\\.MD)?",
            ],
            1..24,
        ),
    ) {
        let resolver = LinkResolver::new(&paths);
        for target in &targets {
            let resolved = resolver.resolve(target);
            if let Some(hit) = resolved {
                prop_assert!(
                    paths.iter().any(|p| p == hit),
                    "resolved target `{hit}` not present in active_paths"
                );
            }
            let resolved_one_shot = resolve_wikilink(target, &paths);
            prop_assert_eq!(resolved_one_shot.as_deref(), resolved);
            if let Some(exact) = resolver.resolve_exact(target) {
                prop_assert!(paths.iter().any(|p| p == exact));
            }
            if let Some(stem_hit) = resolver.resolve_note_stem(target) {
                prop_assert!(paths.iter().any(|p| p == stem_hit));
            }
        }
    }
}
