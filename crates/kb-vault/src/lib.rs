//! Pure-Rust Obsidian-Flavored Markdown (OFM) parser, outline/wikilink extractor, Vault Map, and regex grepper.

pub mod grep;
pub mod links;
pub mod parser;
pub mod text;
pub mod vault_map;

pub use grep::{
    DEFAULT_CONTEXT_LINES, DEFAULT_MAX_CHARS_PER_HIT, DEFAULT_MAX_HITS, GrepError, GrepFileInput, GrepFileRef,
    GrepMatch, GrepOptions, extract_literal_prefilter, grep_text, grep_text_refs,
};
pub use links::{LinkResolver, resolve_wikilink};
pub use parser::{
    ExtractedLink, HeadingSpan, LinkKind, ParseWarning, ParsedNote, frontmatter_end_line, normalize_line_endings,
    parse_markdown,
};
pub use text::{
    is_cjk, is_cjk_stop_char, is_compound_identifier, is_stopword, normalize_t2s, normalize_t2s_into,
    strip_cjk_question_boilerplate, token_matches_line, tokenize_bilingual, tokenize_bilingual_with_dups,
    tokenize_line_set,
};
pub use vault_map::{VaultMapEntry, build_vault_map};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_yaml_frontmatter_and_nested_tags() {
        let raw = "---\r\ntitle: System Architecture\r\naliases:\r\n  - Arch\r\n  - 系统架构\r\ntags:\r\n  - \"#eng/backend/rust\"\r\n  - design\r\nstatus: active\r\npriority: 1\r\n---\r\n# Intro\r\nSee [[Deployment#Rollout|Deploy Guide]] and ![[diagram.png]].\r\nTag inline: #项目/知识库 #12345\r\n";

        let parsed = parse_markdown("docs/arch.md", raw);

        assert!(parsed.warnings.is_empty(), "warnings: {:?}", parsed.warnings);
        assert_eq!(parsed.title, "System Architecture");
        assert_eq!(parsed.aliases, vec!["Arch", "系统架构"]);
        assert_eq!(parsed.frontmatter_json["status"], "active");
        assert_eq!(parsed.frontmatter_json["priority"], 1);

        // Nested tags expanded for both frontmatter and inline CJK tags; pure numeric #12345 excluded.
        for expected in [
            "eng",
            "eng/backend",
            "eng/backend/rust",
            "design",
            "项目",
            "项目/知识库",
        ] {
            assert!(
                parsed.tags.contains(&expected.to_owned()),
                "missing tag {expected} in {:?}",
                parsed.tags
            );
        }
        assert!(!parsed.tags.contains(&"12345".to_owned()));
        // Anchor inside wikilink must NOT become an inline tag.
        assert!(!parsed.tags.contains(&"Rollout".to_owned()));

        // Line numbers must match LF-normalized lines (1-indexed).
        assert!(!parsed.normalized_markdown.contains('\r'));
        assert_eq!(parsed.line_count, 14);
        assert_eq!(parsed.outline.len(), 1);
        assert_eq!(parsed.outline[0].start_line, 12);
        assert_eq!(parsed.outline[0].end_line, 14);

        assert_eq!(parsed.links.len(), 2);
        assert_eq!(
            parsed.links[0],
            ExtractedLink {
                raw_target: "Deployment".to_owned(),
                anchor: Some("Rollout".to_owned()),
                alias: Some("Deploy Guide".to_owned()),
                kind: LinkKind::Wikilink,
                line_no: 13,
            }
        );
        assert_eq!(
            parsed.links[1],
            ExtractedLink {
                raw_target: "diagram.png".to_owned(),
                anchor: None,
                alias: None,
                kind: LinkKind::Embed,
                line_no: 13,
            }
        );
    }

    #[test]
    fn emits_non_fatal_warning_on_malformed_yaml_frontmatter() {
        let raw = "---\ntitle: [unterminated\n  bad: : yaml\n---\n# Fallback Heading\nBody links to [[RealNote]].\n";
        let parsed = parse_markdown("notes/broken.md", raw);

        assert_eq!(parsed.warnings.len(), 1);
        assert_eq!(parsed.warnings[0].code, "invalid_frontmatter_yaml");
        assert_eq!(parsed.warnings[0].line_no, Some(1));
        assert_eq!(parsed.frontmatter_json, serde_json::json!({}));
        assert_eq!(parsed.title, "Fallback Heading");
        assert_eq!(parsed.links.len(), 1);
        assert_eq!(parsed.links[0].raw_target, "RealNote");
        assert_eq!(parsed.links[0].line_no, 6);
    }

    #[test]
    fn frontmatter_preserves_yaml12_scalars_dates_tags_non_string_keys_and_duplicates() {
        let raw = "\
---
title: Frontmatter Semantics
count: 42
negative: -7
ratio: 3.5
nan_val: .nan
inf_val: .inf
published: true
draft: false
yes_word: yes
no_word: no
mode: 0755
underscore_code: 1_000
date: 2025-03-15
timestamp: 2025-03-15T10:20:30Z
empty_null: ~
tagged_num: !custom 99
tagged_str: !!str 123
icon: !!binary R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7
published_ts: !!timestamp 2025-03-15T10:20:30Z
literal_ts_note: \"keep !!timestamp intact\"
nested:
  items:
    - alpha
    - 2
    - true
  2025: fiscal
  true: flag_key
  null: null_key
  !!timestamp 2025-03-15: ts_key
  [1, 2]: seq_key
dup_key: first
dup_key: second
---
Body text.
";
        let parsed = parse_markdown("notes/semantics.md", raw);
        assert!(parsed.warnings.is_empty(), "warnings: {:?}", parsed.warnings);

        let fm = &parsed.frontmatter_json;
        assert_eq!(fm["title"], "Frontmatter Semantics");
        assert_eq!(fm["count"], 42);
        assert_eq!(fm["negative"], -7);
        assert_eq!(fm["ratio"], 3.5);
        assert!(fm["nan_val"].is_null());
        assert!(fm["inf_val"].is_null());
        assert_eq!(fm["published"], true);
        assert_eq!(fm["draft"], false);
        // YAML 1.2 strict booleans: yes/no remain strings.
        assert_eq!(fm["yes_word"], "yes");
        assert_eq!(fm["no_word"], "no");
        // serde_yaml compatibility: leading-zero ints and underscored literals remain strings.
        assert_eq!(fm["mode"], "0755");
        assert_eq!(fm["underscore_code"], "1_000");
        // Dates and RFC 3339 timestamps remain strings.
        assert_eq!(fm["date"], "2025-03-15");
        assert_eq!(fm["timestamp"], "2025-03-15T10:20:30Z");
        assert!(fm["empty_null"].is_null());
        // Tagged values (custom, !!str, !!binary with non-UTF-8 bytes, and !!timestamp) unwrap cleanly.
        assert_eq!(fm["tagged_num"], 99);
        assert_eq!(fm["tagged_str"], "123");
        assert_eq!(fm["icon"], "R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7");
        assert_eq!(fm["published_ts"], "2025-03-15T10:20:30Z");
        assert_eq!(fm["literal_ts_note"], "keep !!timestamp intact");
        // Nested sequence & non-string mapping keys.
        assert_eq!(fm["nested"]["items"], serde_json::json!(["alpha", 2, true]));
        assert_eq!(fm["nested"]["2025"], "fiscal");
        assert_eq!(fm["nested"]["true"], "flag_key");
        assert_eq!(fm["nested"]["null"], "null_key");
        assert_eq!(fm["nested"]["2025-03-15"], "ts_key");
        assert_eq!(fm["nested"]["[1,2]"], "seq_key");
        // Duplicate keys keep last value cleanly.
        assert_eq!(fm["dup_key"], "second");

        // Non-mapping root emits non_mapping_frontmatter warning.
        let seq_root = parse_markdown("notes/list.md", "---\n- one\n- two\n---\n# Heading\n");
        assert_eq!(seq_root.warnings.len(), 1);
        assert_eq!(seq_root.warnings[0].code, "non_mapping_frontmatter");
        assert_eq!(seq_root.frontmatter_json, serde_json::json!({}));
    }

    #[test]
    fn excludes_code_fences_inline_code_and_raw_html_from_links_and_tags() {
        let raw = "\
# Real Note

```rust
let fake = \"[[FakeLink]] #fake/tag\";
```

Inline `[[InlineFake]] #inline_fake` and <code>[[HtmlCodeFake]] #html_code</code> and <!-- [[CommentFake]] #comment_fake -->.

<div>
[[HtmlBlockFake]] #html_block_fake
</div>

Outside [[RealTarget]] and #real/tag.
URL https://example.com/page#not-a-tag and [md](https://example.com#also-not).
";

        let parsed = parse_markdown("notes/code.md", raw);

        assert_eq!(parsed.links.len(), 1);
        assert_eq!(parsed.links[0].raw_target, "RealTarget");
        assert_eq!(parsed.links[0].line_no, 13);

        assert_eq!(parsed.tags, vec!["real", "real/tag"]);
    }

    #[test]
    fn computes_heading_line_spans_across_nested_levels() {
        let raw = "\
# Root Section
line 2
## Child A
line 4
### Grandchild A1
line 6
## Child B
line 8
# Second Root
line 10
line 11
";

        let parsed = parse_markdown("outline.md", raw);
        assert_eq!(parsed.line_count, 11);
        assert_eq!(
            parsed.outline,
            vec![
                HeadingSpan {
                    level: 1,
                    text: "Root Section".to_owned(),
                    start_line: 1,
                    end_line: 8,
                },
                HeadingSpan {
                    level: 2,
                    text: "Child A".to_owned(),
                    start_line: 3,
                    end_line: 6,
                },
                HeadingSpan {
                    level: 3,
                    text: "Grandchild A1".to_owned(),
                    start_line: 5,
                    end_line: 6,
                },
                HeadingSpan {
                    level: 2,
                    text: "Child B".to_owned(),
                    start_line: 7,
                    end_line: 8,
                },
                HeadingSpan {
                    level: 1,
                    text: "Second Root".to_owned(),
                    start_line: 9,
                    end_line: 11,
                },
            ]
        );
    }

    #[test]
    fn handles_cjk_headings_tags_and_table_escaped_wikilinks() {
        let raw = "\
---
tags: 技术/Rust, 知识库
aliases: 笔记别名
---
# 中文标题
| Column | Link |
| --- | --- |
| A | [[架构设计\\|架构]] |

正文中的 #部署/生产 标签。
";
        let parsed = parse_markdown("中文/笔记.md", raw);
        assert_eq!(parsed.title, "中文标题");
        assert_eq!(parsed.aliases, vec!["笔记别名"]);
        assert_eq!(parsed.links.len(), 1);
        assert_eq!(parsed.links[0].raw_target, "架构设计");
        assert_eq!(parsed.links[0].alias.as_deref(), Some("架构"));
        assert!(parsed.tags.contains(&"技术".to_owned()));
        assert!(parsed.tags.contains(&"技术/Rust".to_owned()));
        assert!(parsed.tags.contains(&"部署".to_owned()));
        assert!(parsed.tags.contains(&"部署/生产".to_owned()));
    }

    #[test]
    fn resolves_wikilinks_shortest_path_first_case_insensitively() {
        let paths = vec![
            "archive/2025/deep/Note.md".to_owned(),
            "projects/Note.md".to_owned(),
            "Note.md".to_owned(),
            "assets/Diagram.PNG".to_owned(),
            "team/sub/Guide.md".to_owned(),
        ];

        // Shortest-path basename wins
        assert_eq!(resolve_wikilink("note", &paths).as_deref(), Some("Note.md"));
        // Explicit path matches exact location
        assert_eq!(
            resolve_wikilink("projects/note", &paths).as_deref(),
            Some("projects/Note.md")
        );
        // Partial folder suffix match
        assert_eq!(
            resolve_wikilink("sub/guide", &paths).as_deref(),
            Some("team/sub/Guide.md")
        );
        // Attachment basename case-insensitive
        assert_eq!(
            resolve_wikilink("diagram.png", &paths).as_deref(),
            Some("assets/Diagram.PNG")
        );
        // Missing target returns None
        assert_eq!(resolve_wikilink("nonexistent", &paths), None);
    }

    #[test]
    fn builds_deterministic_structural_vault_map_and_stable_hash() {
        let a = VaultMapEntry {
            rel_path: "README.md".to_owned(),
            title: "Vault Home".to_owned(),
            tags: vec!["moc".to_owned(), "overview".to_owned()],
            incoming_links: 5,
            outgoing_links: 10,
        };
        let b = VaultMapEntry {
            rel_path: "eng/rust.md".to_owned(),
            title: "Rust Notes".to_owned(),
            tags: vec!["eng".to_owned(), "eng/rust".to_owned()],
            incoming_links: 3,
            outgoing_links: 1,
        };

        let (map1, hash1) = build_vault_map(&[a.clone(), b.clone()]);
        let (map2, hash2) = build_vault_map(&[b, a]);

        assert_eq!(map1, map2);
        assert_eq!(hash1, hash2);
        assert_eq!(hash1.len(), 64);
        assert!(map1.contains("## Folders"));
        assert!(map1.contains("- `/`\n"));
        assert!(map1.contains("- `eng`\n"));
        assert!(!map1.contains("- `eng` ("));
        assert!(map1.contains("## Top Tags"));
        assert!(map1.contains("- #eng\n"));
        assert!(map1.contains("## Key Notes"));
        assert!(map1.contains("`README.md` — Vault Home"));
    }

    #[test]
    fn vault_map_stays_stable_when_file_counts_change_in_existing_folder() {
        let mut entries: Vec<VaultMapEntry> = (0..26)
            .map(|i| VaultMapEntry {
                rel_path: format!("eng/hub-{i:02}.md"),
                title: format!("Hub {i:02}"),
                tags: vec!["eng".to_owned(), "architecture".to_owned()],
                incoming_links: 5,
                outgoing_links: 5,
            })
            .collect();
        entries.push(VaultMapEntry {
            rel_path: "ops/runbook.md".to_owned(),
            title: "Ops Runbook".to_owned(),
            tags: vec!["ops".to_owned()],
            incoming_links: 8,
            outgoing_links: 4,
        });

        let (map_before, hash_before) = build_vault_map(&entries);

        // Routine leaf-file additions inside existing folders should not alter vault_map_md or its hash.
        let mut with_extra_files = entries.clone();
        with_extra_files.push(VaultMapEntry {
            rel_path: "eng/scratch-note.md".to_owned(),
            title: "Scratch Note".to_owned(),
            tags: vec!["eng".to_owned()],
            incoming_links: 0,
            outgoing_links: 0,
        });
        with_extra_files.push(VaultMapEntry {
            rel_path: "ops/incident-log.md".to_owned(),
            title: "Incident Log".to_owned(),
            tags: vec!["ops".to_owned()],
            incoming_links: 0,
            outgoing_links: 0,
        });

        let (map_after, hash_after) = build_vault_map(&with_extra_files);
        assert_eq!(map_before, map_after);
        assert_eq!(hash_before, hash_after);
        assert!(map_after.contains("- `eng`\n"));
        assert!(map_after.contains("- `ops`\n"));
        assert!(!map_after.contains("- `eng` ("));

        // Adding a genuinely new folder still updates the structural map deterministically.
        let mut with_new_folder = with_extra_files;
        with_new_folder.push(VaultMapEntry {
            rel_path: "research/paper.md".to_owned(),
            title: "Paper".to_owned(),
            tags: vec![],
            incoming_links: 0,
            outgoing_links: 0,
        });
        let (map_new_folder, hash_new_folder) = build_vault_map(&with_new_folder);
        assert_ne!(hash_before, hash_new_folder);
        assert!(map_new_folder.contains("- `research`\n"));
    }

    #[test]
    fn grep_supports_literal_regex_cjk_two_char_and_redos_guard() {
        let files = vec![GrepFileInput {
            file_id: 42,
            rel_path: "ops/config.md".to_owned(),
            content: "Line 1 header\n配置项: timeout = 30s\nLine 3 footer\nTODO: fix_me_now\n".to_owned(),
        }];

        // 2-char CJK literal grep works and prefilter returns None (so pg_trgm isn't misused).
        assert_eq!(extract_literal_prefilter("配置", false), None);
        let cjk_hits = grep_text(
            &files,
            &GrepOptions {
                pattern: "配置".to_owned(),
                is_regex: false,
                case_insensitive: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(cjk_hits.len(), 1);
        assert_eq!(cjk_hits[0].line_no, 2);
        assert_eq!(cjk_hits[0].context_before, vec!["Line 1 header"]);
        assert_eq!(cjk_hits[0].context_after, vec!["Line 3 footer"]);

        // Regex grep + safe prefilter extraction.
        assert_eq!(
            extract_literal_prefilter("TODO:\\s+fix_me", true).as_deref(),
            Some("fix_me")
        );
        assert_eq!(extract_literal_prefilter("foo|bar", true), None);
        assert_eq!(extract_literal_prefilter("colou?r", true).as_deref(), Some("colo"));

        let re_hits = grep_text(
            &files,
            &GrepOptions {
                pattern: r"timeout\s*=\s*\d+s".to_owned(),
                is_regex: true,
                case_insensitive: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(re_hits.len(), 1);
        assert_eq!(re_hits[0].line_no, 2);

        // ReDoS / giant repetition regex is blocked by strict size_limit.
        let redos_err = grep_text(
            &files,
            &GrepOptions {
                pattern: "a{100000}".to_owned(),
                is_regex: true,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(matches!(redos_err, GrepError::RegexTooLarge(_)));
    }

    #[test]
    fn grep_enforces_max_hits_and_max_chars_around_match() {
        let long_line = format!("{}NEEDLE_TOKEN{}", "x".repeat(250), "y".repeat(250));
        let many_lines = (0..60)
            .map(|i| format!("hit line {i} NEEDLE_TOKEN"))
            .collect::<Vec<_>>()
            .join("\n");

        let files = vec![
            GrepFileInput {
                file_id: 1,
                rel_path: "long.md".to_owned(),
                content: long_line,
            },
            GrepFileInput {
                file_id: 2,
                rel_path: "many.md".to_owned(),
                content: many_lines,
            },
        ];

        let hits = grep_text(
            &files,
            &GrepOptions {
                pattern: "NEEDLE_TOKEN".to_owned(),
                max_hits: 10,
                max_chars_per_hit: 60,
                ..Default::default()
            },
        )
        .unwrap();

        assert_eq!(hits.len(), 10);
        assert!(hits[0].line_text.contains("NEEDLE_TOKEN"));
        assert!(hits[0].line_text.chars().count() <= 60);
    }

    #[test]
    fn falls_back_to_filename_stem_when_no_title_or_h1() {
        let parsed = parse_markdown("guides/Deploy Runbook.md", "## Step 1\nRun migrations.\n");
        assert_eq!(parsed.title, "Deploy Runbook");
        assert_eq!(parsed.frontmatter_end_line, 0);
        assert_eq!(parsed.line_count, 2);
        assert_eq!(parsed.outline.len(), 1);
        assert_eq!(parsed.outline[0].start_line, 1);
        assert_eq!(parsed.outline[0].end_line, 2);
    }

    #[test]
    fn ignores_headings_and_links_inside_16_tilde_fences_and_reports_frontmatter_end_line() {
        let raw = "\
---
title: Fenced Schedule
source_refs:
  - heading: Fake Frontmatter Heading
---
# Real Top Heading

~~~~~~~~~~~~~~~~markdown
# Fake Heading Inside 16-Tilde Fence
```sql
SELECT * FROM fake;
```
## Another Fake Heading [[FakeLink]]
~~~~~~~~~~~~~~~~

## Real Second Heading
Body text with [[RealTarget]].
";
        let parsed = parse_markdown("tables/fenced.md", raw);
        assert_eq!(parsed.frontmatter_end_line, 5);
        assert_eq!(frontmatter_end_line(raw), 5);
        let headings: Vec<&str> = parsed.outline.iter().map(|h| h.text.as_str()).collect();
        assert_eq!(headings, vec!["Real Top Heading", "Real Second Heading"]);
        assert_eq!(parsed.outline[0].start_line, 6);
        assert_eq!(parsed.outline[1].start_line, 16);
        assert_eq!(parsed.links.len(), 1);
        assert_eq!(parsed.links[0].raw_target, "RealTarget");
    }

    #[test]
    fn extracts_standard_markdown_relative_links_anchors_percent_encoding_and_skips_external_urls() {
        let raw = "\
# Research Overview

See [Sibling](sibling.md), [Dot Relative](./local_guide.md#setup),
[Parent](../architecture.md#Core%20Design),
[Cross Folder](../../research/thesis.md?raw=1#valuation),
[Root Relative](/README.md),
[Encoded CJK](./%E6%9E%B6%E6%9E%84%20%E8%AE%BE%E8%AE%A1.md#%E6%A6%82%E8%BF%B0),
[With `code` text](./config.markdown),
[Ref Style][ref-guide],
and Obsidian [[WikiTarget#Sec|Wiki Alias]].

Skip external and non-markdown links:
- [HTTPS](https://example.com/guide.md#top)
- [HTTP](http://example.com/page.md)
- [Mail](mailto:alice@example.com)
- [Obsidian URI](obsidian://open?vault=kb&file=note.md)
- [Protocol Relative](//cdn.example.com/doc.md)
- [Same File Anchor](#research-overview)
- [PDF Attachment](./report.pdf)
- [Image](![alt](./diagram.png))
- [Path Traversal Escape](../../../outside.md)
- [Encoded Escape](%2e%2e/%2e%2e/%2e%2e/outside.md)
- [Empty Stem](./.md)
- [Collapse Escape](./foo.md/..)

```markdown
[Fenced Link](./fenced.md)
```
Inline `[Inline Code](./inline.md)` and <code>[Html Code](./html_code.md)</code> and <!-- [Comment](./comment.md) -->.

[ref-guide]: ../guides/onboarding.md#day-1
";

        let parsed = parse_markdown("docs/sub/overview.md", raw);
        let actual: Vec<(&str, Option<&str>, Option<&str>, LinkKind)> = parsed
            .links
            .iter()
            .map(|l| (l.raw_target.as_str(), l.anchor.as_deref(), l.alias.as_deref(), l.kind))
            .collect();

        assert_eq!(
            actual,
            vec![
                ("docs/sub/sibling.md", None, Some("Sibling"), LinkKind::Markdown),
                (
                    "docs/sub/local_guide.md",
                    Some("setup"),
                    Some("Dot Relative"),
                    LinkKind::Markdown
                ),
                (
                    "docs/architecture.md",
                    Some("Core Design"),
                    Some("Parent"),
                    LinkKind::Markdown
                ),
                (
                    "research/thesis.md",
                    Some("valuation"),
                    Some("Cross Folder"),
                    LinkKind::Markdown
                ),
                ("/README.md", None, Some("Root Relative"), LinkKind::Markdown),
                (
                    "docs/sub/架构 设计.md",
                    Some("概述"),
                    Some("Encoded CJK"),
                    LinkKind::Markdown
                ),
                (
                    "docs/sub/config.markdown",
                    None,
                    Some("With code text"),
                    LinkKind::Markdown
                ),
                (
                    "docs/guides/onboarding.md",
                    Some("day-1"),
                    Some("Ref Style"),
                    LinkKind::Markdown
                ),
                ("WikiTarget", Some("Sec"), Some("Wiki Alias"), LinkKind::Wikilink),
            ]
        );
        // Line numbers reflect exact 1-indexed positions.
        assert_eq!(parsed.links[0].line_no, 3);
        assert_eq!(parsed.links[2].line_no, 4);
        assert_eq!(parsed.links[8].line_no, 10);
        // Anchors in Markdown links must never leak into inline tags.
        assert!(parsed.tags.is_empty(), "unexpected tags: {:?}", parsed.tags);
    }

    #[test]
    fn extracts_pandoc_citations_and_excludes_code_html_emails_and_markdown_links() {
        let raw = "\
---
title: Citation Note
notes: \"[@frontmatter_fake]\"
---
# Thesis

Single [@smith2024] and suppress-author [-@jones2023].
With prefix and locator [see @buffett_2023_letter, pp. 12-14].
Multi-cite [@alpha; -@beta, ch. 2; cf. @gamma.2025: sec. 3].
Curly brace [@{sources/yt-abc123}] and CJK [@论文2024].
Prose punctuation: Per [@colon_cite]: revenue doubled![@bang_cite]
- [@list_colon_cite]: list item citation followed by colon.
Mixed line: [@first_cite] then [[WikiMiddle]] then [Rel](./rel.md) then [@last_cite].

Must ignore:
- Bare email alice@example.com and bracketed [contact alice.bob@company.org]
- Hyphenated email [first-last@example.com] and [foo-@example.com] and [@user@example.com]
- Markdown link with @ label [@smith2024](./smith2024.md) and image ![@img](./pic.png)
- Reference link [@ref_cite][r] and ref def below
- Wikilink with @ [[@wiki_at]] and [[Target|[@alias_fake]]]
- Escaped \\[@escaped_bracket] and [\\@escaped_at]
- Inline code `[@inline_code]` and <code>[@html_code]</code> and <!-- [@comment_code] -->

```markdown
[@fenced_code; @another_fenced]
```

<div>
[@html_block_fake]
</div>

[r]: https://example.com/ref
[@ref_def_key]: https://example.com/def
";

        let parsed = parse_markdown("research/thesis.md", raw);
        let actual: Vec<(&str, LinkKind)> = parsed.links.iter().map(|l| (l.raw_target.as_str(), l.kind)).collect();

        assert_eq!(
            actual,
            vec![
                ("smith2024", LinkKind::PandocCitation),
                ("jones2023", LinkKind::PandocCitation),
                ("buffett_2023_letter", LinkKind::PandocCitation),
                ("alpha", LinkKind::PandocCitation),
                ("beta", LinkKind::PandocCitation),
                ("gamma.2025", LinkKind::PandocCitation),
                ("sources/yt-abc123", LinkKind::PandocCitation),
                ("论文2024", LinkKind::PandocCitation),
                ("colon_cite", LinkKind::PandocCitation),
                ("bang_cite", LinkKind::PandocCitation),
                ("list_colon_cite", LinkKind::PandocCitation),
                ("first_cite", LinkKind::PandocCitation),
                ("WikiMiddle", LinkKind::Wikilink),
                ("research/rel.md", LinkKind::Markdown),
                ("last_cite", LinkKind::PandocCitation),
                ("research/smith2024.md", LinkKind::Markdown),
                ("@wiki_at", LinkKind::Wikilink),
                ("Target", LinkKind::Wikilink),
            ]
        );
        // Exact 1-indexed lines after 4-line frontmatter.
        assert_eq!(parsed.links[0].line_no, 7);
        assert_eq!(parsed.links[1].line_no, 7);
        assert_eq!(parsed.links[3].line_no, 9);
        assert_eq!(parsed.links[5].line_no, 9);
    }

    #[test]
    fn resolves_markdown_exact_paths_and_pandoc_note_stems_across_named_mounts() {
        let paths = vec![
            "docs/index.md".to_owned(),
            "docs/issue#42.md".to_owned(),
            "docs/deep/secret.md".to_owned(),
            "research/thesis.md".to_owned(),
            "research/sources/smith2024.md".to_owned(),
            "research/sources/smith2024.pdf".to_owned(),
            "research/sources/essay.markdown".to_owned(),
        ];
        let resolver = LinkResolver::new(&paths);

        // Multi-mount relative Markdown link from `docs/index.md` to `../research/thesis.md`,
        // percent-encoded `#` filename (`%23`), and bare Pandoc citations with `.md`/`.markdown` extensions.
        let parsed = parse_markdown(
            "docs/index.md",
            "See [Thesis](../research/thesis.md#dcf), [Issue](./issue%2342.md#summary), [Escape](../secret.md), and [@smith2024; @smith2024.md; @essay; @{essay.markdown}; @missing_bib].",
        );
        assert_eq!(parsed.links.len(), 8);
        assert_eq!(parsed.links[0].raw_target, "research/thesis.md");
        assert_eq!(resolver.resolve_link(&parsed.links[0]), Some("research/thesis.md"));

        // Filename with literal `#` (encoded as `%23`) must resolve intact with `#summary` stripped as anchor.
        assert_eq!(parsed.links[1].raw_target, "docs/issue#42.md");
        assert_eq!(parsed.links[1].anchor.as_deref(), Some("summary"));
        assert_eq!(resolver.resolve_link(&parsed.links[1]), Some("docs/issue#42.md"));

        // Escaped `../secret.md` lands at virtual root `"secret.md"` and must NOT match `docs/deep/secret.md` via basename.
        assert_eq!(parsed.links[2].raw_target, "secret.md");
        assert_eq!(resolver.resolve_link(&parsed.links[2]), None);

        // Pandoc citations match `.md` and `.markdown` note stems (with or without explicit extension, never `.pdf`).
        assert_eq!(
            resolver.resolve_link(&parsed.links[3]),
            Some("research/sources/smith2024.md")
        );
        assert_eq!(
            resolver.resolve_link(&parsed.links[4]),
            Some("research/sources/smith2024.md")
        );
        assert_eq!(
            resolver.resolve_link(&parsed.links[5]),
            Some("research/sources/essay.markdown")
        );
        assert_eq!(
            resolver.resolve_link(&parsed.links[6]),
            Some("research/sources/essay.markdown")
        );
        assert_eq!(resolver.resolve_link(&parsed.links[7]), None);
    }
}
