use std::collections::HashSet;
use std::fmt;
use std::ops::Range;

use pulldown_cmark::{Event, HeadingLevel, LinkType, Options, Parser, Tag, TagEnd};
use serde::de::{MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use unicode_normalization::UnicodeNormalization;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeadingSpan {
    pub level: u8,
    pub text: String,
    pub start_line: usize,
    pub end_line: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkKind {
    Wikilink,
    Embed,
    Markdown,
    PandocCitation,
}

impl LinkKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wikilink => "wikilink",
            Self::Embed => "embed",
            Self::Markdown => "markdown",
            Self::PandocCitation => "pandoc_citation",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedLink {
    pub raw_target: String,
    pub anchor: Option<String>,
    pub alias: Option<String>,
    pub kind: LinkKind,
    pub line_no: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParseWarning {
    pub code: String,
    pub message: String,
    pub line_no: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParsedNote {
    pub title: String,
    pub aliases: Vec<String>,
    pub tags: Vec<String>,
    pub frontmatter_json: serde_json::Value,
    /// 1-indexed inclusive closing line number of YAML frontmatter (`0` when no frontmatter block is present).
    pub frontmatter_end_line: usize,
    pub outline: Vec<HeadingSpan>,
    pub links: Vec<ExtractedLink>,
    pub line_count: usize,
    pub normalized_markdown: String,
    pub search_title_s: String,
    pub search_headings_s: String,
    pub search_aliases_tags_s: String,
    pub search_body_s: String,
    pub warnings: Vec<ParseWarning>,
}

/// Returns the 1-indexed inclusive closing line number (`---` or `...`) of a leading YAML frontmatter
/// block, or `0` if the note has no valid closed YAML frontmatter block starting at line 1.
#[must_use]
pub fn frontmatter_end_line(markdown: &str) -> usize {
    let normalized = normalize_line_endings(markdown);
    let mut lines = normalized.lines();
    let Some(first) = lines.next() else {
        return 0;
    };
    if first.trim_end_matches([' ', '\t']) != "---" {
        return 0;
    }
    for (idx, line) in lines.enumerate() {
        let trimmed = line.trim_end_matches([' ', '\t']);
        if trimmed == "---" || trimmed == "..." {
            // `idx` is 0-based after line 1, so closing line is `idx + 2`.
            return idx + 2;
        }
    }
    0
}

/// Normalize CRLF/CR line endings to LF (`\n`) and strip a leading UTF-8 BOM if present,
/// ensuring 1-indexed line numbers match identically across Windows, macOS, Linux, and Web.
pub fn normalize_line_endings(input: &str) -> String {
    let stripped = input.strip_prefix('\u{feff}').unwrap_or(input);
    if !stripped.contains('\r') {
        return stripped.to_owned();
    }

    let mut out = String::with_capacity(stripped.len());
    let mut chars = stripped.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            out.push('\n');
        } else {
            out.push(ch);
        }
    }
    out
}

/// Pure-Rust two-phase Obsidian-Flavored Markdown (OFM) + standard Markdown parser.
///
/// - Normalizes `\r\n` -> `\n` so 1-indexed line numbers are portable.
/// - Parses optional YAML frontmatter (`--- ... ---`), emitting a non-fatal `ParseWarning`
///   instead of failing on malformed YAML.
/// - Phase 1 (`pulldown-cmark` with byte offsets): extracts heading line spans, relative
///   standard Markdown `.md`/`.markdown` links (resolving `./` and `../` safely against
///   `rel_path`), and builds exclusion byte ranges for fenced/indented code blocks, inline
///   code, and raw HTML.
/// - Phase 2 (outside exclusion ranges): extracts `[[wikilinks]]`, `![[embeds]]`, Pandoc
///   citation keys (`[@key]`, `[@a; @b]`), and inline `#tags` (with CJK + nested `/` expansion).
pub fn parse_markdown(rel_path: &str, raw_markdown: &str) -> ParsedNote {
    let normalized = normalize_line_endings(raw_markdown);
    let line_starts = build_line_starts(&normalized);
    let line_count = line_starts.len();

    let mut warnings = Vec::new();
    let mut frontmatter_title: Option<String> = None;
    let mut aliases: Vec<String> = Vec::new();
    let mut tag_set: HashSet<String> = HashSet::new();
    let mut tags: Vec<String> = Vec::new();

    // Extract optional YAML frontmatter at the very start of the document.
    let (frontmatter_json, body_start_offset, fm_end_line) = extract_frontmatter(
        &normalized,
        &mut frontmatter_title,
        &mut aliases,
        &mut tags,
        &mut tag_set,
        &mut warnings,
    );

    let body = &normalized[body_start_offset..];

    // Phase 1: pulldown-cmark AST walk with byte offsets for headings & exclusion ranges.
    let mut options = Options::empty();
    options.insert(Options::ENABLE_TABLES);
    options.insert(Options::ENABLE_STRIKETHROUGH);
    options.insert(Options::ENABLE_TASKLISTS);
    options.insert(Options::ENABLE_FOOTNOTES);

    let mut raw_headings: Vec<(u8, String, usize)> = Vec::new();
    let mut exclusions: Vec<Range<usize>> = Vec::new();
    if body_start_offset > 0 {
        exclusions.push(0..body_start_offset);
    }

    let mut in_heading = false;
    let mut current_heading_level: u8 = 1;
    let mut current_heading_start_line: usize = 1;
    let mut current_heading_text = String::new();
    let mut code_block_start: Option<usize> = None;
    let mut html_block_start: Option<usize> = None;
    let mut raw_inline_html_tag: Option<(&'static str, usize)> = None;
    let mut md_link_stack: Vec<PendingMdLink> = Vec::new();
    let mut raw_md_links: Vec<PendingMdLink> = Vec::new();
    let mut non_citation_ranges: Vec<Range<usize>> = Vec::new();

    for (event, range) in Parser::new_ext(body, options).into_offset_iter() {
        let abs_start = body_start_offset + range.start;
        let abs_end = body_start_offset + range.end;

        match event {
            Event::Start(Tag::Heading { level, .. }) => {
                in_heading = true;
                current_heading_level = heading_level_to_u8(level);
                current_heading_start_line = byte_offset_to_line(&line_starts, abs_start);
                current_heading_text.clear();
            }
            Event::End(TagEnd::Heading(_)) => {
                if in_heading {
                    let text = normalize_whitespace(current_heading_text.trim());
                    raw_headings.push((current_heading_level, text, current_heading_start_line));
                    in_heading = false;
                    current_heading_text.clear();
                }
            }
            Event::Start(Tag::Link {
                link_type, dest_url, ..
            }) => {
                non_citation_ranges.push(abs_start..abs_end);
                md_link_stack.push(PendingMdLink {
                    start: abs_start,
                    end: abs_end,
                    link_type,
                    dest_url: dest_url.into_string(),
                    text: String::new(),
                });
            }
            Event::End(TagEnd::Link) => {
                if let Some(mut pending) = md_link_stack.pop() {
                    pending.end = pending.end.max(abs_end);
                    non_citation_ranges.push(pending.start..pending.end);
                    raw_md_links.push(pending);
                }
            }
            Event::Start(Tag::Image { .. }) => {
                non_citation_ranges.push(abs_start..abs_end);
            }
            Event::Start(Tag::CodeBlock(_)) => {
                code_block_start = Some(abs_start);
                exclusions.push(abs_start..abs_end);
            }
            Event::End(TagEnd::CodeBlock) => {
                if let Some(start) = code_block_start.take() {
                    exclusions.push(start..abs_end);
                }
            }
            Event::Start(Tag::HtmlBlock) => {
                html_block_start = Some(abs_start);
                exclusions.push(abs_start..abs_end);
            }
            Event::End(TagEnd::HtmlBlock) => {
                if let Some(start) = html_block_start.take() {
                    exclusions.push(start..abs_end);
                }
            }
            Event::Code(text) => {
                exclusions.push(abs_start..abs_end);
                if in_heading {
                    current_heading_text.push_str(&text);
                }
                if let Some(link) = md_link_stack.last_mut() {
                    link.text.push_str(&text);
                }
            }
            Event::Html(_) => {
                exclusions.push(abs_start..abs_end);
            }
            Event::InlineHtml(html) => {
                exclusions.push(abs_start..abs_end);
                if let Some((open_tag, open_start)) = raw_inline_html_tag {
                    if is_closing_raw_html_tag(&html, open_tag) {
                        exclusions.push(open_start..abs_end);
                        raw_inline_html_tag = None;
                    }
                } else if let Some(tag) = opening_raw_html_tag(&html) {
                    raw_inline_html_tag = Some((tag, abs_start));
                }
            }
            Event::Text(text) => {
                if in_heading {
                    current_heading_text.push_str(&text);
                }
                if let Some(link) = md_link_stack.last_mut() {
                    link.text.push_str(&text);
                }
            }
            Event::SoftBreak | Event::HardBreak => {
                if in_heading {
                    current_heading_text.push(' ');
                }
                if let Some(link) = md_link_stack.last_mut() {
                    link.text.push(' ');
                }
            }
            _ => {}
        }
    }

    let merged_exclusions = merge_ranges(exclusions);

    // Compute HeadingSpan end_line: spans to the line before the next heading of same/higher level, or EOF.
    let mut outline = Vec::with_capacity(raw_headings.len());
    for i in 0..raw_headings.len() {
        let (level, ref text, start_line) = raw_headings[i];
        let mut end_line = line_count.max(start_line);
        for &(next_level, _, next_start) in &raw_headings[(i + 1)..] {
            if next_level <= level {
                end_line = next_start.saturating_sub(1).max(start_line);
                break;
            }
        }
        outline.push(HeadingSpan {
            level,
            text: text.clone(),
            start_line,
            end_line,
        });
    }

    // Phase 1b: Convert captured standard Markdown links strictly outside exclusion ranges.
    let mut positioned_links: Vec<(usize, ExtractedLink)> = Vec::new();
    for pending in raw_md_links {
        if in_exclusions(&merged_exclusions, pending.start).is_some() {
            continue;
        }
        if let Some(link) = parse_markdown_link(
            rel_path,
            pending.link_type,
            &pending.dest_url,
            &pending.text,
            byte_offset_to_line(&line_starts, pending.start),
        ) {
            positioned_links.push((pending.start, link));
        }
    }

    // Phase 2: Extract wikilinks/embeds, Pandoc citations, and inline #tags strictly outside exclusion ranges.
    let (wikilinks, wikilink_ranges) = extract_wikilinks(&normalized, &merged_exclusions, &line_starts);
    positioned_links.extend(wikilinks);

    let mut citation_exclusions = merged_exclusions.clone();
    citation_exclusions.extend(wikilink_ranges.iter().cloned());
    citation_exclusions.extend(non_citation_ranges);
    let citation_exclusions = merge_ranges(citation_exclusions);

    let pandoc_citations = extract_pandoc_citations(&normalized, &citation_exclusions, &line_starts);
    positioned_links.extend(pandoc_citations);

    positioned_links.sort_by_key(|(pos, _)| *pos);
    let links: Vec<ExtractedLink> = positioned_links.into_iter().map(|(_, link)| link).collect();

    let mut tag_exclusions = merged_exclusions;
    tag_exclusions.extend(wikilink_ranges);
    let tag_exclusions = merge_ranges(tag_exclusions);

    extract_inline_tags(&normalized, &tag_exclusions, &mut tags, &mut tag_set);
    tags.sort();
    aliases.sort();
    aliases.dedup();

    // Determine note title: frontmatter title -> first H1 heading -> filename stem.
    let file_stem = filename_stem(rel_path);
    let title = frontmatter_title
        .filter(|t| !t.is_empty())
        .or_else(|| {
            outline
                .iter()
                .find(|h| h.level == 1 && !h.text.is_empty())
                .map(|h| h.text.clone())
        })
        .unwrap_or_else(|| file_stem.clone());

    let search_title_s = if !file_stem.is_empty() && !title.eq_ignore_ascii_case(&file_stem) {
        format!("{title} {file_stem}")
    } else {
        title.clone()
    };

    let search_headings_s = outline
        .iter()
        .map(|h| h.text.as_str())
        .filter(|t| !t.is_empty())
        .collect::<Vec<_>>()
        .join("\n");

    let mut aliases_and_tags = Vec::with_capacity(aliases.len() + tags.len());
    aliases_and_tags.extend(aliases.iter().cloned());
    aliases_and_tags.extend(tags.iter().cloned());
    let search_aliases_tags_s = aliases_and_tags.join(" ");

    let search_body_s = body.trim().to_owned();

    ParsedNote {
        title,
        aliases,
        tags,
        frontmatter_json,
        frontmatter_end_line: fm_end_line,
        outline,
        links,
        line_count,
        normalized_markdown: normalized,
        search_title_s,
        search_headings_s,
        search_aliases_tags_s,
        search_body_s,
        warnings,
    }
}

fn build_line_starts(text: &str) -> Vec<usize> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut starts = vec![0usize];
    for (idx, byte) in text.bytes().enumerate() {
        if byte == b'\n' && idx + 1 < text.len() {
            starts.push(idx + 1);
        }
    }
    starts
}

fn byte_offset_to_line(line_starts: &[usize], offset: usize) -> usize {
    if line_starts.is_empty() {
        return 1;
    }
    line_starts.partition_point(|&start| start <= offset).max(1)
}

fn heading_level_to_u8(level: HeadingLevel) -> u8 {
    match level {
        HeadingLevel::H1 => 1,
        HeadingLevel::H2 => 2,
        HeadingLevel::H3 => 3,
        HeadingLevel::H4 => 4,
        HeadingLevel::H5 => 5,
        HeadingLevel::H6 => 6,
    }
}

fn opening_raw_html_tag(html: &str) -> Option<&'static str> {
    let trimmed = html.trim();
    if trimmed.ends_with("/>") {
        return None;
    }
    let after_lt = trimmed.strip_prefix('<')?;
    if after_lt.starts_with('/') || after_lt.starts_with('!') {
        return None;
    }
    let name_end = after_lt
        .find(|c: char| !c.is_ascii_alphanumeric())
        .unwrap_or(after_lt.len());
    let name = &after_lt[..name_end];
    match name.to_ascii_lowercase().as_str() {
        "code" => Some("code"),
        "pre" => Some("pre"),
        "script" => Some("script"),
        "style" => Some("style"),
        _ => None,
    }
}

fn is_closing_raw_html_tag(html: &str, expected: &str) -> bool {
    let trimmed = html.trim();
    let Some(rest) = trimmed.strip_prefix("</") else {
        return false;
    };
    let name = rest.trim_end_matches('>').trim();
    name.eq_ignore_ascii_case(expected)
}

fn normalize_whitespace(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn filename_stem(rel_path: &str) -> String {
    let base = rel_path.rsplit('/').next().unwrap_or(rel_path);
    let stem = base
        .strip_suffix(".md")
        .or_else(|| base.strip_suffix(".MD"))
        .or_else(|| base.strip_suffix(".markdown"))
        .unwrap_or(base);
    stem.nfc().collect()
}

fn extract_frontmatter(
    normalized: &str,
    out_title: &mut Option<String>,
    out_aliases: &mut Vec<String>,
    out_tags: &mut Vec<String>,
    tag_set: &mut HashSet<String>,
    warnings: &mut Vec<ParseWarning>,
) -> (serde_json::Value, usize, usize) {
    // Opening delimiter must be the first line: `---` with optional horizontal whitespace.
    let Some(first_nl) = normalized.find('\n') else {
        return (serde_json::json!({}), 0, 0);
    };
    let first_line = &normalized[..first_nl];
    if first_line.trim_end_matches([' ', '\t']) != "---" {
        return (serde_json::json!({}), 0, 0);
    }

    let yaml_start = first_nl + 1;
    let mut cursor = yaml_start;
    let mut closing_line_start: Option<usize> = None;
    let mut closing_line_no: usize = 0;
    let mut current_line_no: usize = 2;
    let mut body_start: usize = 0;

    while cursor <= normalized.len() {
        let rest = &normalized[cursor..];
        let (line, next_cursor) = match rest.find('\n') {
            Some(pos) => (&rest[..pos], cursor + pos + 1),
            None => (rest, normalized.len() + 1),
        };

        let trimmed = line.trim_end_matches([' ', '\t']);
        if trimmed == "---" || trimmed == "..." {
            closing_line_start = Some(cursor);
            closing_line_no = current_line_no;
            body_start = next_cursor.min(normalized.len());
            break;
        }

        if next_cursor > normalized.len() {
            break;
        }
        cursor = next_cursor;
        current_line_no += 1;
    }

    let Some(yaml_end) = closing_line_start else {
        return (serde_json::json!({}), 0, 0);
    };

    let yaml_slice = &normalized[yaml_start..yaml_end];
    if yaml_slice.trim().is_empty() {
        return (serde_json::json!({}), body_start, closing_line_no);
    }

    let yaml_options = serde_saphyr::options! {
        duplicate_keys: serde_saphyr::DuplicateKeyPolicy::LastWins,
        strict_booleans: true,
        leading_zero_numbers_as_strings: true,
        allow_numeric_underscores: false,
        ignore_binary_tag_for_string: true,
        non_finite_float_policy: serde_saphyr::NonFiniteFloatPolicy::PassThrough,
        with_snippet: false,
    };
    let parsed_json = match serde_saphyr::from_str_with_options::<FrontmatterJson>(yaml_slice, yaml_options.clone()) {
        Ok(FrontmatterJson(val)) => Ok(val),
        Err(first_err) => {
            if let Some(stripped) = strip_yaml_timestamp_tags(yaml_slice) {
                serde_saphyr::from_str_with_options::<FrontmatterJson>(&stripped, yaml_options)
                    .map(|FrontmatterJson(val)| val)
                    .map_err(|_| first_err)
            } else {
                Err(first_err)
            }
        }
    };
    let json_val = match parsed_json {
        Ok(val) => val,
        Err(err) => {
            warnings.push(ParseWarning {
                code: "invalid_frontmatter_yaml".to_owned(),
                message: format!("Malformed YAML frontmatter: {err}"),
                line_no: Some(1),
            });
            return (serde_json::json!({}), body_start, closing_line_no);
        }
    };

    let Some(obj) = json_val.as_object() else {
        warnings.push(ParseWarning {
            code: "non_mapping_frontmatter".to_owned(),
            message: "YAML frontmatter root must be a key-value mapping".to_owned(),
            line_no: Some(1),
        });
        return (serde_json::json!({}), body_start, closing_line_no);
    };

    for (key, value) in obj {
        match key.to_ascii_lowercase().as_str() {
            "title" => {
                if let Some(s) = json_scalar_to_string(value) {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        *out_title = Some(trimmed.nfc().collect());
                    }
                }
            }
            "aliases" | "alias" => {
                collect_aliases(value, out_aliases);
            }
            "tags" | "tag" => {
                collect_frontmatter_tags(value, out_tags, tag_set);
            }
            _ => {}
        }
    }

    (json_val, body_start, closing_line_no)
}

/// Wrapper that deserializes arbitrary YAML values into [`serde_json::Value`],
/// tolerating non-string mapping keys, 128-bit integers, and non-finite floats.
struct FrontmatterJson(serde_json::Value);

impl<'de> Deserialize<'de> for FrontmatterJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct FrontmatterJsonVisitor;

        impl<'de> Visitor<'de> for FrontmatterJsonVisitor {
            type Value = FrontmatterJson;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("any valid YAML value")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(FrontmatterJson(serde_json::Value::Bool(v)))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(FrontmatterJson(serde_json::Value::from(v)))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(FrontmatterJson(serde_json::Value::from(v)))
            }

            fn visit_i128<E>(self, v: i128) -> Result<Self::Value, E> {
                if let Ok(i) = i64::try_from(v) {
                    Ok(FrontmatterJson(serde_json::Value::from(i)))
                } else if let Ok(u) = u64::try_from(v) {
                    Ok(FrontmatterJson(serde_json::Value::from(u)))
                } else {
                    Ok(FrontmatterJson(
                        serde_json::Number::from_f64(v as f64)
                            .map(serde_json::Value::Number)
                            .unwrap_or(serde_json::Value::Null),
                    ))
                }
            }

            fn visit_u128<E>(self, v: u128) -> Result<Self::Value, E> {
                if let Ok(u) = u64::try_from(v) {
                    Ok(FrontmatterJson(serde_json::Value::from(u)))
                } else {
                    Ok(FrontmatterJson(
                        serde_json::Number::from_f64(v as f64)
                            .map(serde_json::Value::Number)
                            .unwrap_or(serde_json::Value::Null),
                    ))
                }
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E> {
                Ok(FrontmatterJson(
                    serde_json::Number::from_f64(v)
                        .map(serde_json::Value::Number)
                        .unwrap_or(serde_json::Value::Null),
                ))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(FrontmatterJson(serde_json::Value::String(v.to_owned())))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(FrontmatterJson(serde_json::Value::String(v)))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(FrontmatterJson(serde_json::Value::Null))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(FrontmatterJson(serde_json::Value::Null))
            }

            fn visit_some<D2: Deserializer<'de>>(self, deserializer: D2) -> Result<Self::Value, D2::Error> {
                FrontmatterJson::deserialize(deserializer)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut items = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                while let Some(FrontmatterJson(elem)) = seq.next_element()? {
                    items.push(elem);
                }
                Ok(FrontmatterJson(serde_json::Value::Array(items)))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut obj = serde_json::Map::with_capacity(map.size_hint().unwrap_or(0));
                while let Some(FrontmatterJson(k)) = map.next_key()? {
                    let FrontmatterJson(v) = map.next_value()?;
                    obj.insert(frontmatter_key_to_string(k), v);
                }
                Ok(FrontmatterJson(serde_json::Value::Object(obj)))
            }
        }

        deserializer.deserialize_any(FrontmatterJsonVisitor)
    }
}

fn strip_yaml_timestamp_tags(yaml: &str) -> Option<String> {
    use serde_saphyr::granit_parser::{Event, Parser as YamlParser};

    let mut ranges = Vec::new();
    for item in YamlParser::new_from_str(yaml) {
        let (event, span) = item.ok()?;
        if let Event::Scalar { tag: Some(tag), .. } = event
            && tag.suffix_in_namespace("tag:yaml.org,2002:").as_deref() == Some("timestamp")
            && let Some(range) = span.tag_span().and_then(|ts| ts.byte_range())
        {
            ranges.push(range);
        }
    }
    if ranges.is_empty() {
        return None;
    }

    let bytes = yaml.as_bytes();
    let mut out = String::with_capacity(yaml.len());
    let mut cursor = 0usize;
    for range in ranges {
        if range.start < cursor || range.end > yaml.len() {
            continue;
        }
        out.push_str(&yaml[cursor..range.start]);
        let mut skip_end = range.end;
        // Preserve block indentation when a timestamp tag leads a line (e.g. `  !!timestamp 2025-03-15: val`).
        let line_start = yaml[..range.start].rfind('\n').map_or(0, |pos| pos + 1);
        if yaml[line_start..range.start].bytes().all(|b| matches!(b, b' ' | b'\t'))
            && bytes.get(skip_end) == Some(&b' ')
        {
            skip_end += 1;
        }
        cursor = skip_end;
    }
    out.push_str(&yaml[cursor..]);
    Some(out)
}

fn frontmatter_key_to_string(val: serde_json::Value) -> String {
    match val {
        serde_json::Value::String(s) => s,
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::Bool(b) => b.to_string(),
        serde_json::Value::Null => "null".to_owned(),
        other => serde_json::to_string(&other).unwrap_or_default(),
    }
}

fn json_scalar_to_string(val: &serde_json::Value) -> Option<String> {
    match val {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn collect_aliases(val: &serde_json::Value, out: &mut Vec<String>) {
    match val {
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.nfc().collect());
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                if let Some(s) = json_scalar_to_string(item) {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        out.push(trimmed.nfc().collect());
                    }
                }
            }
        }
        other => {
            if let Some(s) = json_scalar_to_string(other) {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    out.push(trimmed.nfc().collect());
                }
            }
        }
    }
}

fn collect_frontmatter_tags(val: &serde_json::Value, out_tags: &mut Vec<String>, tag_set: &mut HashSet<String>) {
    match val {
        serde_json::Value::String(s) => {
            for token in s.split(|c: char| c.is_whitespace() || c == ',') {
                push_expanded_tag(token, out_tags, tag_set);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                if let Some(s) = json_scalar_to_string(item) {
                    for token in s.split(|c: char| c.is_whitespace() || c == ',') {
                        push_expanded_tag(token, out_tags, tag_set);
                    }
                }
            }
        }
        _ => {}
    }
}

fn push_expanded_tag(raw: &str, out_tags: &mut Vec<String>, tag_set: &mut HashSet<String>) {
    let cleaned = raw.trim().trim_start_matches('#').trim_matches('/');
    if cleaned.is_empty() {
        return;
    }

    let normalized: String = cleaned.nfc().collect();
    if !is_valid_tag_body(&normalized) {
        return;
    }

    let mut prefix = String::new();
    for segment in normalized.split('/') {
        if segment.is_empty() {
            continue;
        }
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(segment);
        if tag_set.insert(prefix.clone()) {
            out_tags.push(prefix.clone());
        }
    }
}

fn is_tag_char(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_' || ch == '-' || ch == '/'
}

fn is_valid_tag_body(body: &str) -> bool {
    if body.is_empty() || body.starts_with('/') || body.ends_with('/') || body.contains("//") {
        return false;
    }
    if !body.chars().all(is_tag_char) {
        return false;
    }
    // Obsidian rule: a tag cannot be purely ASCII digits (e.g. #123 is not a tag).
    body.chars().any(|c| !c.is_ascii_digit() && c != '/' && c != '-')
}

fn merge_ranges(mut ranges: Vec<Range<usize>>) -> Vec<Range<usize>> {
    ranges.retain(|r| r.start < r.end);
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort_by_key(|r| (r.start, r.end));
    let mut merged: Vec<Range<usize>> = Vec::with_capacity(ranges.len());
    for range in ranges {
        if let Some(last) = merged.last_mut()
            && range.start <= last.end
        {
            if range.end > last.end {
                last.end = range.end;
            }
            continue;
        }
        merged.push(range);
    }
    merged
}

fn in_exclusions(exclusions: &[Range<usize>], pos: usize) -> Option<usize> {
    let idx = exclusions.partition_point(|r| r.end <= pos);
    if let Some(r) = exclusions.get(idx)
        && r.start <= pos
        && pos < r.end
    {
        return Some(r.end);
    }
    None
}

fn overlaps_exclusions(exclusions: &[Range<usize>], start: usize, end: usize) -> bool {
    let idx = exclusions.partition_point(|r| r.end <= start);
    if let Some(r) = exclusions.get(idx) {
        return r.start < end;
    }
    false
}

struct PendingMdLink {
    start: usize,
    end: usize,
    link_type: LinkType,
    dest_url: String,
    text: String,
}

fn parse_markdown_link(
    source_rel_path: &str,
    link_type: LinkType,
    dest_url: &str,
    link_text: &str,
    line_no: usize,
) -> Option<ExtractedLink> {
    if matches!(link_type, LinkType::Autolink | LinkType::Email) {
        return None;
    }

    let trimmed_dest = dest_url.trim();
    if trimmed_dest.is_empty() || has_uri_scheme_or_protocol_relative(trimmed_dest) {
        return None;
    }

    let (before_hash, anchor_raw) = match trimmed_dest.find('#') {
        Some(idx) => (&trimmed_dest[..idx], Some(&trimmed_dest[idx + 1..])),
        None => (trimmed_dest, None),
    };

    let path_without_query = before_hash.split('?').next().unwrap_or(before_hash).trim();
    if path_without_query.is_empty() {
        return None;
    }

    let decoded_path = percent_decode(path_without_query);
    let resolved_path = resolve_relative_markdown_path(source_rel_path, &decoded_path)?;

    let anchor = anchor_raw.and_then(|a| {
        let decoded = percent_decode(a.trim());
        let cleaned = decoded.trim();
        if cleaned.is_empty() {
            None
        } else {
            Some(cleaned.nfc().collect())
        }
    });

    let alias_norm = normalize_whitespace(link_text.trim());
    let alias = if alias_norm.is_empty() {
        None
    } else {
        Some(alias_norm.nfc().collect())
    };

    Some(ExtractedLink {
        raw_target: resolved_path,
        anchor,
        alias,
        kind: LinkKind::Markdown,
        line_no,
    })
}

fn has_uri_scheme_or_protocol_relative(dest: &str) -> bool {
    if dest.starts_with("//") {
        return true;
    }
    let Some(colon_idx) = dest.find(':') else {
        return false;
    };
    let prefix = &dest[..colon_idx];
    !prefix.is_empty()
        && prefix.as_bytes()[0].is_ascii_alphabetic()
        && prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(input: &str) -> String {
    if !input.contains('%') {
        return input.to_owned();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let run_start = i;
            let mut decoded_bytes = Vec::new();
            while i + 2 < bytes.len() && bytes[i] == b'%' {
                let Some(hi) = hex_val(bytes[i + 1]) else {
                    break;
                };
                let Some(lo) = hex_val(bytes[i + 2]) else {
                    break;
                };
                decoded_bytes.push((hi << 4) | lo);
                i += 3;
            }
            if decoded_bytes.is_empty() {
                out.push('%');
                i += 1;
            } else if let Ok(s) = std::str::from_utf8(&decoded_bytes) {
                out.push_str(s);
            } else {
                out.push_str(&input[run_start..i]);
            }
        } else {
            let ch = input[i..].chars().next().expect("valid UTF-8 boundary");
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn has_markdown_file_extension(filename: &str) -> bool {
    let bytes = filename.as_bytes();
    if bytes.len() > 3 && bytes[bytes.len() - 3..].eq_ignore_ascii_case(b".md") {
        return true;
    }
    bytes.len() > 9 && bytes[bytes.len() - 9..].eq_ignore_ascii_case(b".markdown")
}

/// Safely resolves a relative or root-relative Markdown `.md`/`.markdown` path against
/// `source_rel_path` (which carries any named mount prefix in multi-mount vaults).
/// Preserves a leading `/` for root-relative links (`[text](/README.md)`) so named-mount
/// resolvers can distinguish mount-root links from `../` paths that climb above a mount.
/// Returns `None` if the target is not a Markdown file or escapes above the vault root.
fn resolve_relative_markdown_path(source_rel_path: &str, href_path: &str) -> Option<String> {
    let href_norm = href_path.trim().replace('\\', "/");
    if href_norm.is_empty() {
        return None;
    }

    let is_root_relative = href_norm.starts_with('/');
    let mut stack: Vec<String> = Vec::new();
    if !is_root_relative {
        let src_norm = source_rel_path.trim().replace('\\', "/");
        let src_trimmed = src_norm.trim_start_matches("./").trim_start_matches('/');
        if let Some((parent, _)) = src_trimmed.rsplit_once('/') {
            for seg in parent.split('/') {
                if seg.is_empty() || seg == "." {
                    continue;
                }
                if seg == ".." {
                    stack.pop();
                } else {
                    stack.push(seg.to_owned());
                }
            }
        }
    }

    for seg in href_norm.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            stack.pop()?;
        } else {
            stack.push(seg.to_owned());
        }
    }

    let filename = stack.last()?;
    if !has_markdown_file_extension(filename) {
        return None;
    }

    let joined: String = stack.join("/").nfc().collect();
    if is_root_relative {
        Some(format!("/{joined}"))
    } else {
        Some(joined)
    }
}

const MAX_PANDOC_BRACKET_BYTES: usize = 512;

fn extract_pandoc_citations(
    text: &str,
    exclusions: &[Range<usize>],
    line_starts: &[usize],
) -> Vec<(usize, ExtractedLink)> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut links = Vec::new();
    let mut i = 0;

    while i < len {
        if let Some(skip_to) = in_exclusions(exclusions, i) {
            i = skip_to;
            continue;
        }

        if bytes[i] != b'[' {
            i += 1;
            continue;
        }

        // Skip escaped `\[` and wikilink/double `[[` prefixes.
        // Actual Markdown images `![alt](url)` / `![alt][ref]` are already covered by
        // `non_citation_ranges` and the `(`/`[` lookahead below, so prose like `doubled![@key]` works.
        if is_escaped(bytes, i) || (i > 0 && bytes[i - 1] == b'[') || (i + 1 < len && bytes[i + 1] == b'[') {
            i += 1;
            continue;
        }

        // Scan forward in O(1) amortized time up to matching `]`, stopping on nested `[`,
        // blank lines (`\n\n`), or the bracket byte cap.
        let inner_start = i + 1;
        let scan_limit = len.min(inner_start + MAX_PANDOC_BRACKET_BYTES);
        let mut j = inner_start;
        let mut close_pos: Option<usize> = None;
        let mut nested_open: Option<usize> = None;
        let mut saw_at = false;

        while j < scan_limit {
            if let Some(skip_to) = in_exclusions(exclusions, j) {
                j = skip_to;
                continue;
            }
            match bytes[j] {
                b']' if !is_escaped(bytes, j) => {
                    close_pos = Some(j);
                    break;
                }
                b'[' if !is_escaped(bytes, j) => {
                    nested_open = Some(j);
                    break;
                }
                b'\n' if j + 1 < len && bytes[j + 1] == b'\n' => {
                    break;
                }
                b'@' => {
                    saw_at = true;
                    j += 1;
                }
                _ => {
                    j += 1;
                }
            }
        }

        let Some(end_bracket) = close_pos else {
            // Advance directly past scanned bytes (or to inner `[`) to guarantee O(N) total time.
            i = nested_open.unwrap_or(j.max(inner_start));
            continue;
        };

        // Exclude Markdown inline links `[...](url)`, reference links `[...][ref]`,
        // and CommonMark reference definitions (`[label]: url` starting at line start with 0-3 spaces).
        let is_md_link_or_ref_def = match bytes.get(end_bracket + 1) {
            Some(b'(' | b'[') => true,
            Some(b':') => is_commonmark_ref_def_start(bytes, i),
            _ => false,
        };
        if is_md_link_or_ref_def {
            i = end_bracket + 1;
            continue;
        }

        if saw_at {
            parse_pandoc_bracket(text, inner_start, end_bracket, exclusions, line_starts, &mut links);
        }

        i = end_bracket + 1;
    }

    links
}

fn parse_pandoc_bracket(
    text: &str,
    inner_start: usize,
    inner_end: usize,
    exclusions: &[Range<usize>],
    line_starts: &[usize],
    out: &mut Vec<(usize, ExtractedLink)>,
) {
    let bytes = text.as_bytes();
    let mut k = inner_start;

    while k < inner_end {
        if let Some(skip_to) = in_exclusions(exclusions, k) {
            k = skip_to;
            continue;
        }
        if bytes[k] != b'@' {
            k += 1;
            continue;
        }

        // Verify the boundary before `@` so email addresses (`user@example.com`,
        // `foo-@domain.com`) and escaped `\@` are never mistaken for citations.
        if !is_valid_citation_at_boundary(text, inner_start, k) {
            k += 1;
            continue;
        }

        let after_at = k + 1;
        if after_at >= inner_end {
            break;
        }

        let (raw_key, key_end) = if bytes[after_at] == b'{' {
            // Pandoc curly-brace key syntax: `[@{key-name}]`.
            let brace_start = after_at + 1;
            let mut m = brace_start;
            while m < inner_end && bytes[m] != b'}' && !bytes[m].is_ascii_whitespace() {
                m += 1;
            }
            if m > brace_start && m < inner_end && bytes[m] == b'}' {
                (&text[brace_start..m], m + 1)
            } else {
                k += 1;
                continue;
            }
        } else {
            let rest = &text[after_at..inner_end];
            let mut chars = rest.char_indices();
            let Some((_, first_ch)) = chars.next() else {
                k += 1;
                continue;
            };
            if !is_pandoc_key_start(first_ch) {
                k += 1;
                continue;
            }
            let mut end_rel = first_ch.len_utf8();
            for (rel, ch) in chars {
                if is_pandoc_key_char(ch) {
                    end_rel = rel + ch.len_utf8();
                } else {
                    break;
                }
            }
            // Reject `@user@domain.com` where the candidate key is immediately followed by `@`.
            if rest.as_bytes().get(end_rel) == Some(&b'@') {
                k = after_at + end_rel + 1;
                continue;
            }
            let trimmed = rest[..end_rel].trim_end_matches(['.', ':', '/', '+']);
            if trimmed.is_empty() {
                k = after_at + end_rel;
                continue;
            }
            (trimmed, after_at + trimmed.len())
        };

        if !overlaps_exclusions(exclusions, k, key_end) {
            out.push((
                k,
                ExtractedLink {
                    raw_target: raw_key.nfc().collect(),
                    anchor: None,
                    alias: None,
                    kind: LinkKind::PandocCitation,
                    line_no: byte_offset_to_line(line_starts, k),
                },
            ));
        }

        k = key_end;
    }
}

fn is_commonmark_ref_def_start(bytes: &[u8], open_bracket_pos: usize) -> bool {
    let mut p = open_bracket_pos;
    let mut leading_spaces = 0usize;
    while p > 0 {
        match bytes[p - 1] {
            b'\n' => return true,
            b' ' => {
                leading_spaces += 1;
                if leading_spaces > 3 {
                    return false;
                }
                p -= 1;
            }
            _ => return false,
        }
    }
    true
}

fn is_valid_citation_at_boundary(text: &str, inner_start: usize, at_pos: usize) -> bool {
    if at_pos == inner_start {
        return true;
    }
    let prefix = &text[inner_start..at_pos];
    let Some(prev) = prefix.chars().next_back() else {
        return true;
    };
    if prev.is_whitespace() || matches!(prev, ';' | ',') {
        return true;
    }
    // Suppress-author syntax `[-@key]`, `[see -@key]`, `[@a; -@b]`.
    if prev == '-' {
        let before_dash = &prefix[..prefix.len() - 1];
        return match before_dash.chars().next_back() {
            None => true,
            Some(c) => c.is_whitespace() || matches!(c, ';' | ','),
        };
    }
    false
}

fn is_pandoc_key_start(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

fn is_pandoc_key_char(ch: char) -> bool {
    ch.is_alphanumeric() || matches!(ch, '_' | '-' | ':' | '.' | '+' | '/')
}

fn extract_wikilinks(
    text: &str,
    exclusions: &[Range<usize>],
    line_starts: &[usize],
) -> (Vec<(usize, ExtractedLink)>, Vec<Range<usize>>) {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut links = Vec::new();
    let mut matched_ranges = Vec::new();
    let mut i = 0;

    while i + 1 < len {
        if let Some(skip_to) = in_exclusions(exclusions, i) {
            i = skip_to;
            continue;
        }

        let (kind, open_start, inner_start) =
            if bytes[i] == b'!' && i + 2 < len && bytes[i + 1] == b'[' && bytes[i + 2] == b'[' {
                if is_escaped(bytes, i) {
                    i += 1;
                    continue;
                }
                (LinkKind::Embed, i, i + 3)
            } else if bytes[i] == b'[' && bytes[i + 1] == b'[' {
                if is_escaped(bytes, i) {
                    i += 1;
                    continue;
                }
                (LinkKind::Wikilink, i, i + 2)
            } else {
                i += 1;
                continue;
            };

        // Find matching `]]` on the same line (no newline allowed inside wikilinks).
        let mut j = inner_start;
        let mut close_pos: Option<usize> = None;
        while j + 1 < len {
            if bytes[j] == b'\n' {
                break;
            }
            if bytes[j] == b']' && bytes[j + 1] == b']' {
                close_pos = Some(j);
                break;
            }
            j += 1;
        }

        let Some(inner_end) = close_pos else {
            i = inner_start;
            continue;
        };

        let full_end = inner_end + 2;
        if overlaps_exclusions(exclusions, open_start, full_end) {
            i = inner_start;
            continue;
        }

        let inner = &text[inner_start..inner_end];
        if let Some(link) = parse_wikilink_inner(inner, kind, byte_offset_to_line(line_starts, open_start)) {
            links.push((open_start, link));
            matched_ranges.push(open_start..full_end);
        }

        i = full_end;
    }

    (links, matched_ranges)
}

fn is_escaped(bytes: &[u8], pos: usize) -> bool {
    let mut backslashes = 0usize;
    let mut p = pos;
    while p > 0 && bytes[p - 1] == b'\\' {
        backslashes += 1;
        p -= 1;
    }
    backslashes % 2 == 1
}

fn parse_wikilink_inner(inner: &str, kind: LinkKind, line_no: usize) -> Option<ExtractedLink> {
    // Support both standard `[[Target|Alias]]` and table-escaped `[[Target\|Alias]]`.
    let (target_part, alias_part) = if let Some(idx) = inner.find("\\|") {
        (&inner[..idx], Some(&inner[idx + 2..]))
    } else if let Some(idx) = inner.find('|') {
        (&inner[..idx], Some(&inner[idx + 1..]))
    } else {
        (inner, None)
    };

    let (raw_target, anchor) = match target_part.find('#') {
        Some(idx) => {
            let t = target_part[..idx].trim();
            let a = target_part[idx + 1..].trim();
            let anchor_opt = if a.is_empty() { None } else { Some(a.nfc().collect()) };
            (t.nfc().collect::<String>(), anchor_opt)
        }
        None => (target_part.trim().nfc().collect::<String>(), None),
    };

    if raw_target.is_empty() && anchor.is_none() {
        return None;
    }

    let alias = alias_part.and_then(|a| {
        let trimmed = a.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.nfc().collect())
        }
    });

    Some(ExtractedLink {
        raw_target,
        anchor,
        alias,
        kind,
        line_no,
    })
}

fn extract_inline_tags(
    text: &str,
    exclusions: &[Range<usize>],
    out_tags: &mut Vec<String>,
    tag_set: &mut HashSet<String>,
) {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        if let Some(skip_to) = in_exclusions(exclusions, i) {
            i = skip_to;
            continue;
        }

        if bytes[i] != b'#' {
            i += 1;
            continue;
        }

        // `#` must be at start of string or preceded by whitespace (not part of URL or word).
        if i > 0 {
            let prev_char = text[..i].chars().next_back();
            if !prev_char.is_some_and(char::is_whitespace) {
                i += 1;
                continue;
            }
        }

        // Skip Markdown ATX headings (`# Title`, `## Subtitle`) where `#` is followed by `#` or space.
        let rest = &text[i + 1..];
        let mut end_rel = 0usize;
        for (rel, ch) in rest.char_indices() {
            if is_tag_char(ch) {
                end_rel = rel + ch.len_utf8();
            } else {
                break;
            }
        }

        if end_rel > 0 {
            let tag_end = i + 1 + end_rel;
            if !overlaps_exclusions(exclusions, i, tag_end) {
                let candidate = &rest[..end_rel];
                push_expanded_tag(candidate, out_tags, tag_set);
            }
            i = tag_end;
        } else {
            i += 1;
        }
    }
}
