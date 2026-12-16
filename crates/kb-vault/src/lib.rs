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
    is_cjk, is_cjk_stop_char, is_stopword, normalize_t2s, strip_cjk_question_boilerplate, token_matches_line,
    tokenize_bilingual, tokenize_bilingual_with_dups, tokenize_line_set,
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
}
