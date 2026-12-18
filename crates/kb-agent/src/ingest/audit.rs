use std::fmt;
use std::path::Path;

use kb_sync::mcp_contract::SourceLocator;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::staging::yaml_double_quoted;

/// Maximum accepted raw binary document size (50 MiB) for local `.pdf` / `.docx` ingestion.
pub const MAX_BINARY_DOC_BYTES: usize = 50 * 1024 * 1024;
/// Maximum number of PDF pages processed in one document.
pub const MAX_PDF_PAGES: usize = 1_000;
/// Maximum number of ZIP entries allowed in a DOCX container.
pub const MAX_DOCX_ENTRIES: usize = 2_048;
/// Maximum total uncompressed XML bytes read from a DOCX container (32 MiB).
pub const MAX_DOCX_UNCOMPRESSED_XML_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum uncompressed/compressed ratio allowed for DOCX containers (checked above 64 KiB uncompressed).
pub const MAX_DOCX_ZIP_RATIO: u64 = 100;
/// Minimum uncompressed XML volume before applying [`MAX_DOCX_ZIP_RATIO`] (64 KiB).
pub const DOCX_ZIP_RATIO_MIN_UNCOMPRESSED_BYTES: u64 = 64 * 1024;
/// Maximum rendered Markdown output size per ingested document (8 MiB).
pub const MAX_EXTRACTED_MD_BYTES: usize = 8 * 1024 * 1024;
/// Current schema version stamped into ingested Markdown frontmatter and BLAKE3 cache entries.
///
/// Bump whenever PDF or DOCX extraction formatting changes so stale on-disk cache entries
/// from older `kb-rag-agent` releases are automatically invalidated and re-extracted:
/// - `1`: initial PDF/DOCX extraction schema (through `v0.10.0`, including pre-`kb-rag-134` builds)
/// - `2`: post-`kb-rag-134` single-column PDF table sanitization + verbatim pipe-delimited DOCX
///   table rows without synthetic `| --- |` separator rows (`kb-rag-147`)
pub const INGEST_SCHEMA_VERSION: u32 = 2;
/// Prefix used by honest abstention stubs for unverified PDF pages / DOCX sections.
pub const UNVERIFIED_STUB_PREFIX: &str = "> [Unverified ";

/// Supported local binary document formats for Phase 1 ingestion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceDocType {
    Pdf,
    Docx,
}

impl SourceDocType {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pdf => "pdf",
            Self::Docx => "docx",
        }
    }

    #[must_use]
    pub fn from_extension(path: &str) -> Option<Self> {
        let ext = Path::new(path).extension().and_then(|e| e.to_str())?;
        if ext.eq_ignore_ascii_case("pdf") {
            Some(Self::Pdf)
        } else if ext.eq_ignore_ascii_case("docx") {
            Some(Self::Docx)
        } else {
            None
        }
    }

    #[must_use]
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pdf" => Some(Self::Pdf),
            "docx" => Some(Self::Docx),
            _ => None,
        }
    }
}

impl fmt::Display for SourceDocType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Deterministic trust grade assigned to each extracted PDF page, DOCX section, and overall document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PageTrustStatus {
    /// Passed every deterministic security, encoding, and layout check.
    Verified,
    /// Triggered one or more deterministic extraction-risk flags; never indexed as normal factual text.
    NeedsReview,
    /// Blocked by hard security/integrity gate (encryption, corrupt container, XXE, zip-bomb, panic, or secret).
    Rejected,
}

impl PageTrustStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::NeedsReview => "needs_review",
            Self::Rejected => "rejected",
        }
    }

    #[must_use]
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "verified" => Some(Self::Verified),
            "needs_review" => Some(Self::NeedsReview),
            "rejected" => Some(Self::Rejected),
            _ => None,
        }
    }
}

impl fmt::Display for PageTrustStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Machine-readable deterministic risk and rejection flags surfaced in frontmatter, anchors, and `vault_status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtractionRiskFlag {
    ImageOnlyOrScanned,
    CjkOrEncodingGarble,
    MultiColumnOrderUncertain,
    HiddenTextDetected,
    HiddenTextStripped,
    EmptyPage,
    EncryptedDocument,
    CorruptDocument,
    InvalidMagicBytes,
    ResourceCapExceeded,
    XxeRejected,
    ParserPanic,
    SecretContentDetected,
}

impl ExtractionRiskFlag {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ImageOnlyOrScanned => "image_only_or_scanned",
            Self::CjkOrEncodingGarble => "cjk_or_encoding_garble",
            Self::MultiColumnOrderUncertain => "multi_column_order_uncertain",
            Self::HiddenTextDetected => "hidden_text_detected",
            Self::HiddenTextStripped => "hidden_text_stripped",
            Self::EmptyPage => "empty_page",
            Self::EncryptedDocument => "encrypted_document",
            Self::CorruptDocument => "corrupt_document",
            Self::InvalidMagicBytes => "invalid_magic_bytes",
            Self::ResourceCapExceeded => "resource_cap_exceeded",
            Self::XxeRejected => "xxe_rejected",
            Self::ParserPanic => "parser_panic",
            Self::SecretContentDetected => "secret_content_detected",
        }
    }

    /// Returns `true` for hard rejection flags that must block both staging write and approval.
    #[must_use]
    pub const fn is_hard_rejection(self) -> bool {
        matches!(
            self,
            Self::EncryptedDocument
                | Self::CorruptDocument
                | Self::InvalidMagicBytes
                | Self::ResourceCapExceeded
                | Self::XxeRejected
                | Self::ParserPanic
                | Self::SecretContentDetected
        )
    }

    #[must_use]
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "image_only_or_scanned" => Some(Self::ImageOnlyOrScanned),
            "cjk_or_encoding_garble" => Some(Self::CjkOrEncodingGarble),
            "multi_column_order_uncertain" => Some(Self::MultiColumnOrderUncertain),
            "hidden_text_detected" => Some(Self::HiddenTextDetected),
            "hidden_text_stripped" => Some(Self::HiddenTextStripped),
            "empty_page" => Some(Self::EmptyPage),
            "encrypted_document" => Some(Self::EncryptedDocument),
            "corrupt_document" => Some(Self::CorruptDocument),
            "invalid_magic_bytes" => Some(Self::InvalidMagicBytes),
            "resource_cap_exceeded" => Some(Self::ResourceCapExceeded),
            "xxe_rejected" => Some(Self::XxeRejected),
            "parser_panic" => Some(Self::ParserPanic),
            "secret_content_detected" => Some(Self::SecretContentDetected),
            _ => None,
        }
    }
}

impl fmt::Display for ExtractionRiskFlag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One audited PDF page (`1..=N`) or DOCX section (`1..=N`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedUnit {
    /// 1-based page number (PDF) or section index (DOCX).
    pub index: u32,
    /// Optional heading label (DOCX sections).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heading: Option<String>,
    pub status: PageTrustStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flags: Vec<ExtractionRiskFlag>,
    /// Extracted Markdown content (only populated for `Verified` units; non-verified units emit stubs).
    pub markdown: String,
    /// Lowercase hex SHA-256 of `markdown` (or abstention stub text).
    pub content_sha256: String,
    pub visible_char_count: usize,
    pub hidden_text_stripped_count: usize,
}

/// Complete deterministic extraction + zero-trust audit output for one `.pdf` or `.docx` file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedDocument {
    pub source_rel_path: String,
    pub source_type: SourceDocType,
    pub source_blake3: String,
    pub title: String,
    pub overall_status: PageTrustStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub document_flags: Vec<ExtractionRiskFlag>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejection_reason: Option<String>,
    pub units: Vec<ExtractedUnit>,
    pub verified_units: Vec<u32>,
    pub needs_review_units: Vec<u32>,
    pub rejected_units: Vec<u32>,
    /// Rendered Markdown with YAML frontmatter and machine-readable page/section anchors.
    /// Empty when `overall_status == PageTrustStatus::Rejected`.
    pub rendered_markdown: String,
}

impl ExtractedDocument {
    /// Construct a hard-rejected extraction outcome with zero rendered Markdown.
    #[must_use]
    pub fn rejected(
        source_rel_path: String,
        source_type: SourceDocType,
        source_blake3: String,
        flag: ExtractionRiskFlag,
        reason: impl Into<String>,
    ) -> Self {
        let title = derive_document_title(&source_rel_path);
        Self {
            source_rel_path,
            source_type,
            source_blake3,
            title,
            overall_status: PageTrustStatus::Rejected,
            document_flags: vec![flag],
            rejection_reason: Some(reason.into()),
            units: Vec::new(),
            verified_units: Vec::new(),
            needs_review_units: Vec::new(),
            rejected_units: Vec::new(),
            rendered_markdown: String::new(),
        }
    }
}

/// Derive a clean human-readable default title from a document's vault-relative path.
#[must_use]
pub fn derive_document_title(source_rel_path: &str) -> String {
    let stem = Path::new(source_rel_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("Document");
    let words: Vec<&str> = stem.split(['-', '_']).filter(|s| !s.is_empty()).collect();
    if words.is_empty() {
        "Document".to_owned()
    } else {
        words.join(" ")
    }
}

/// Compute lowercase hex SHA-256 of UTF-8 text.
#[must_use]
pub fn sha256_hex(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

/// Deterministic garble / encoding-corruption detector for extracted PDF/DOCX text.
///
/// Triggers on:
/// - `U+FFFD` replacement characters (`>= 3` or `> 1%` of non-whitespace characters)
/// - Private Use Area glyphs (`U+E000..=U+F8FF`: `>= 2` and `> 2%` of non-whitespace characters)
/// - Control characters outside `\n`, `\r`, `\t` (`>= 5` or `> 2%` of non-whitespace characters)
/// - Literal `(cid:NNN)` extraction artifacts (`>= 3` occurrences)
/// - Significant `MappingProvenance::Fallback` glyph ratio (unmapped CID fonts)
#[must_use]
pub fn detect_encoding_garble(text: &str, fallback_char_count: usize, total_span_chars: usize) -> bool {
    let mut non_ws: usize = 0;
    let mut fffd_count: usize = 0;
    let mut pua_count: usize = 0;
    let mut ctrl_count: usize = 0;

    for ch in text.chars() {
        if ch == '\u{FFFD}' {
            fffd_count += 1;
            non_ws += 1;
            continue;
        }
        if ch.is_whitespace() {
            continue;
        }
        non_ws += 1;
        let cp = ch as u32;
        if (0xE000..=0xF8FF).contains(&cp) || (0xF0000..=0xFFFFD).contains(&cp) {
            pua_count += 1;
        } else if ch.is_control() {
            ctrl_count += 1;
        }
    }

    if fffd_count >= 3 || (non_ws > 0 && fffd_count * 100 > non_ws) {
        return true;
    }
    if pua_count >= 2 && non_ws > 0 && pua_count * 100 > non_ws * 2 {
        return true;
    }
    if ctrl_count >= 5 || (non_ws > 0 && ctrl_count * 100 > non_ws * 2) {
        return true;
    }
    if count_cid_literals(text) >= 3 {
        return true;
    }
    if fallback_char_count >= 5 && total_span_chars > 0 && fallback_char_count * 100 >= total_span_chars * 20 {
        return true;
    }
    false
}

fn count_cid_literals(text: &str) -> usize {
    let mut count = 0usize;
    let mut rest = text;
    while let Some(idx) = rest.find("(cid:") {
        let after = &rest[idx + 5..];
        let digits = after.bytes().take_while(u8::is_ascii_digit).count();
        if digits > 0 && after.as_bytes().get(digits) == Some(&b')') {
            count += 1;
            rest = &after[digits + 1..];
        } else {
            rest = after;
        }
    }
    count
}

/// Sanitize a single-line heading string for safe embedding inside an HTML comment attribute.
fn sanitize_anchor_heading(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if matches!(c, '\r' | '\n' | '"') { ' ' } else { c })
        .filter(|c| !c.is_control())
        .collect();
    let collapsed = cleaned.replace("--", "-").trim().to_owned();
    let truncated: String = collapsed.chars().take(120).collect();
    truncated.trim().to_owned()
}

/// Render an audited [`ExtractedDocument`] into deterministic Markdown with YAML frontmatter,
/// per-page/section anchors, and honest abstention stubs for any `NeedsReview`/`Rejected` unit.
///
/// `review_status` is `"pending"` for `_staging/` quarantine drafts or `"verified_cache"` for
/// opt-in `auto_verified_only` virtual notes.
pub fn render_extracted_markdown(
    source_rel_path: &str,
    source_type: SourceDocType,
    source_blake3: &str,
    title: &str,
    units: &[ExtractedUnit],
    document_flags: &[ExtractionRiskFlag],
    review_status: &str,
) -> Result<String, ExtractionRiskFlag> {
    let mut all_flags: Vec<ExtractionRiskFlag> = document_flags.to_vec();
    let mut verified_indices: Vec<u32> = Vec::new();
    let mut needs_review_indices: Vec<u32> = Vec::new();
    for unit in units {
        for &flag in &unit.flags {
            if !all_flags.contains(&flag) {
                all_flags.push(flag);
            }
        }
        match unit.status {
            PageTrustStatus::Verified => verified_indices.push(unit.index),
            PageTrustStatus::NeedsReview | PageTrustStatus::Rejected => needs_review_indices.push(unit.index),
        }
    }
    all_flags.sort();
    all_flags.dedup();

    let mut out = String::with_capacity(4096);
    out.push_str("---\n");
    out.push_str("title: ");
    out.push_str(&yaml_double_quoted(title));
    out.push('\n');
    out.push_str("source_file: ");
    out.push_str(&yaml_double_quoted(source_rel_path));
    out.push('\n');
    out.push_str("source_type: ");
    out.push_str(source_type.as_str());
    out.push('\n');
    out.push_str("source_blake3: ");
    out.push_str(&yaml_double_quoted(source_blake3));
    out.push('\n');
    out.push_str(&format!("ingest_schema_version: {INGEST_SCHEMA_VERSION}\n"));
    out.push_str("review_status: ");
    out.push_str(review_status);
    out.push('\n');

    let verified_key = match source_type {
        SourceDocType::Pdf => "verified_pages",
        SourceDocType::Docx => "verified_sections",
    };
    let review_key = match source_type {
        SourceDocType::Pdf => "needs_review_pages",
        SourceDocType::Docx => "needs_review_sections",
    };
    out.push_str(&format!(
        "{verified_key}: {}\n",
        format_u32_yaml_array(&verified_indices)
    ));
    out.push_str(&format!(
        "{review_key}: {}\n",
        format_u32_yaml_array(&needs_review_indices)
    ));
    if all_flags.is_empty() {
        out.push_str("extraction_risk_flags: []\n");
    } else {
        out.push_str("extraction_risk_flags:\n");
        for flag in &all_flags {
            out.push_str("  - ");
            out.push_str(flag.as_str());
            out.push('\n');
        }
    }
    out.push_str("---\n\n");

    for (idx, unit) in units.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let flags_csv = unit.flags.iter().map(|f| f.as_str()).collect::<Vec<_>>().join(",");
        match source_type {
            SourceDocType::Pdf => {
                if flags_csv.is_empty() {
                    out.push_str(&format!(
                        "<!-- kb-page:{} sha256:{} status:{} -->\n",
                        unit.index,
                        unit.content_sha256,
                        unit.status.as_str()
                    ));
                } else {
                    out.push_str(&format!(
                        "<!-- kb-page:{} sha256:{} status:{} flags:{} -->\n",
                        unit.index,
                        unit.content_sha256,
                        unit.status.as_str(),
                        flags_csv
                    ));
                }
                if unit.status == PageTrustStatus::Verified {
                    let body = unit.markdown.trim();
                    if !body.is_empty() {
                        out.push_str(body);
                        out.push('\n');
                    }
                } else {
                    let flag_label = if flags_csv.is_empty() {
                        "unverified"
                    } else {
                        flags_csv.as_str()
                    };
                    out.push_str(&format!(
                        "{UNVERIFIED_STUB_PREFIX}Page {} — {flag_label}: inspect original PDF before relying on this page]\n",
                        unit.index
                    ));
                }
            }
            SourceDocType::Docx => {
                let heading_attr = unit
                    .heading
                    .as_deref()
                    .map(sanitize_anchor_heading)
                    .filter(|h| !h.is_empty())
                    .map(|h| format!(" heading:\"{h}\""))
                    .unwrap_or_default();
                if flags_csv.is_empty() {
                    out.push_str(&format!(
                        "<!-- kb-section:{}{} sha256:{} status:{} -->\n",
                        unit.index,
                        heading_attr,
                        unit.content_sha256,
                        unit.status.as_str()
                    ));
                } else {
                    out.push_str(&format!(
                        "<!-- kb-section:{}{} sha256:{} status:{} flags:{} -->\n",
                        unit.index,
                        heading_attr,
                        unit.content_sha256,
                        unit.status.as_str(),
                        flags_csv
                    ));
                }
                if unit.status == PageTrustStatus::Verified {
                    let body = unit.markdown.trim();
                    if !body.is_empty() {
                        out.push_str(body);
                        out.push('\n');
                    }
                } else {
                    let flag_label = if flags_csv.is_empty() {
                        "unverified"
                    } else {
                        flags_csv.as_str()
                    };
                    out.push_str(&format!(
                        "{UNVERIFIED_STUB_PREFIX}Section {} — {flag_label}: inspect original DOCX before relying on this section]\n",
                        unit.index
                    ));
                }
            }
        }

        if out.len() > MAX_EXTRACTED_MD_BYTES {
            return Err(ExtractionRiskFlag::ResourceCapExceeded);
        }
    }

    Ok(out)
}

fn format_u32_yaml_array(items: &[u32]) -> String {
    if items.is_empty() {
        return "[]".to_owned();
    }
    let inner = items.iter().map(u32::to_string).collect::<Vec<_>>().join(", ");
    format!("[{inner}]")
}

/// Returns `true` when a Markdown line is a machine-generated honest abstention stub or anchor comment
/// that must not be indexed as factual search text in BM25.
#[must_use]
pub fn is_non_factual_ingest_line(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.starts_with(UNVERIFIED_STUB_PREFIX)
        || trimmed.starts_with("<!-- kb-page:")
        || trimmed.starts_with("<!-- kb-section:")
}

/// Kind of anchor marker embedded inside an ingested Markdown document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocumentAnchorKind {
    Page,
    Section,
}

/// Parsed page or section anchor with its 1-based inclusive line span inside the Markdown note.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDocumentAnchor {
    pub kind: DocumentAnchorKind,
    pub index: u32,
    pub heading: Option<String>,
    pub status: PageTrustStatus,
    pub flags: Vec<String>,
    /// 1-based line number of the anchor comment itself.
    pub start_line: u32,
    /// 1-based inclusive last line belonging to this page/section.
    pub end_line: u32,
}

/// Parse all `<!-- kb-page:N ... -->` and `<!-- kb-section:N ... -->` anchors from a Markdown document.
#[must_use]
pub fn parse_document_anchors(content: &str) -> Vec<ParsedDocumentAnchor> {
    let lines: Vec<&str> = content.lines().collect();
    let total_lines = lines.len() as u32;
    let mut anchors: Vec<ParsedDocumentAnchor> = Vec::new();

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        let Some(inner) = trimmed
            .strip_prefix("<!--")
            .and_then(|s| s.strip_suffix("-->"))
            .map(str::trim)
        else {
            continue;
        };

        let (kind, rest) = if let Some(r) = inner.strip_prefix("kb-page:") {
            (DocumentAnchorKind::Page, r)
        } else if let Some(r) = inner.strip_prefix("kb-section:") {
            (DocumentAnchorKind::Section, r)
        } else {
            continue;
        };

        let num_end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
        let Ok(index) = rest[..num_end].parse::<u32>() else {
            continue;
        };
        if index == 0 {
            continue;
        }
        let attrs = rest[num_end..].trim();
        let heading = extract_quoted_attr(attrs, "heading:");
        let status = extract_token_attr(attrs, "status:")
            .and_then(PageTrustStatus::parse_str)
            .unwrap_or(PageTrustStatus::Verified);
        let flags: Vec<String> = extract_token_attr(attrs, "flags:")
            .map(|raw| {
                raw.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        let line_no = (idx + 1) as u32;
        if let Some(prev) = anchors.last_mut() {
            prev.end_line = line_no.saturating_sub(1).max(prev.start_line);
        }
        anchors.push(ParsedDocumentAnchor {
            kind,
            index,
            heading,
            status,
            flags,
            start_line: line_no,
            end_line: total_lines.max(line_no),
        });
    }

    anchors
}

fn extract_quoted_attr(attrs: &str, key: &str) -> Option<String> {
    let pos = attrs.find(key)?;
    let after = &attrs[pos + key.len()..];
    let after_open = after.strip_prefix('"')?;
    let end_quote = after_open.find('"')?;
    let val = after_open[..end_quote].trim();
    if val.is_empty() { None } else { Some(val.to_owned()) }
}

fn extract_token_attr<'a>(attrs: &'a str, key: &str) -> Option<&'a str> {
    // Avoid matching `key` inside a quoted heading attribute by iterating char boundaries outside quotes.
    let mut in_quotes = false;
    for (byte_idx, ch) in attrs.char_indices() {
        if ch == '"' {
            in_quotes = !in_quotes;
            continue;
        }
        if !in_quotes && attrs[byte_idx..].starts_with(key) {
            let after = &attrs[byte_idx + key.len()..];
            let end = after.find(char::is_whitespace).unwrap_or(after.len());
            let token = after[..end].trim();
            return (!token.is_empty()).then_some(token);
        }
    }
    None
}

/// Resolve a typed [`SourceLocator`] and any overlapping extraction warnings for a line span inside `content`.
///
/// - When the note carries ingested PDF `kb-page:N` anchors (or `source_type: pdf`), returns
///   [`SourceLocator::DocumentPage`].
/// - When the note carries ingested DOCX `kb-section:N` anchors (or `source_type: docx`), returns
///   [`SourceLocator::DocumentSection`].
/// - Otherwise returns [`SourceLocator::MarkdownLines`].
#[must_use]
pub fn resolve_source_locator(
    rel_path: &str,
    frontmatter: &Value,
    content: &str,
    start_line: u32,
    end_line: u32,
    snippet_sha256: Option<String>,
) -> (SourceLocator, Vec<String>) {
    let anchors = parse_document_anchors(content);
    let source_blake3 = frontmatter
        .get("source_blake3")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let source_type = frontmatter
        .get("source_type")
        .and_then(Value::as_str)
        .and_then(SourceDocType::parse_str);

    if anchors.is_empty() {
        return (
            SourceLocator::markdown_lines(rel_path, start_line, end_line, snippet_sha256),
            Vec::new(),
        );
    }

    let mut overlapping: Vec<&ParsedDocumentAnchor> = anchors
        .iter()
        .filter(|a| a.start_line <= end_line && a.end_line >= start_line)
        .collect();
    if overlapping.is_empty() {
        // If start_line falls in frontmatter before the first anchor, attach to the first anchor when
        // the note is explicitly a PDF/DOCX source.
        if source_type.is_some()
            && let Some(first) = anchors.first()
        {
            overlapping.push(first);
        }
    }

    let mut warnings: Vec<String> = Vec::new();
    for anchor in &overlapping {
        let unit_label = match anchor.kind {
            DocumentAnchorKind::Page => format!("page {}", anchor.index),
            DocumentAnchorKind::Section => format!("section {}", anchor.index),
        };
        if anchor.status != PageTrustStatus::Verified {
            let flags_str = if anchor.flags.is_empty() {
                anchor.status.as_str().to_owned()
            } else {
                anchor.flags.join(", ")
            };
            warnings.push(format!(
                "{rel_path} {unit_label}: {} ({flags_str}) — inspect original document before relying on this span",
                anchor.status.as_str()
            ));
        } else if !anchor.flags.is_empty() {
            warnings.push(format!(
                "{rel_path} {unit_label}: verified with audit flags ({})",
                anchor.flags.join(", ")
            ));
        }
    }

    // Prefer the anchor containing `start_line` (or the first overlapping verified/matching anchor).
    let primary = overlapping
        .iter()
        .copied()
        .find(|a| a.start_line <= start_line && start_line <= a.end_line)
        .or_else(|| overlapping.first().copied());

    let locator = match primary {
        Some(anchor) if anchor.kind == DocumentAnchorKind::Page || source_type == Some(SourceDocType::Pdf) => {
            SourceLocator::document_page(
                rel_path,
                anchor.index,
                start_line,
                end_line,
                source_blake3,
                snippet_sha256,
            )
        }
        Some(anchor) if anchor.kind == DocumentAnchorKind::Section || source_type == Some(SourceDocType::Docx) => {
            SourceLocator::document_section(
                rel_path,
                anchor.index,
                anchor.heading.clone(),
                start_line,
                end_line,
                source_blake3,
                snippet_sha256,
            )
        }
        _ => SourceLocator::markdown_lines(rel_path, start_line, end_line, snippet_sha256),
    };

    (locator, warnings)
}

/// Collect document-level extraction warnings from frontmatter and embedded anchors for `vault_status`.
#[must_use]
pub fn collect_note_extraction_warnings(rel_path: &str, frontmatter: &Value, content: &str) -> Vec<String> {
    let mut warnings = Vec::new();
    let anchors = parse_document_anchors(content);
    for anchor in anchors {
        if anchor.status != PageTrustStatus::Verified {
            let unit_label = match anchor.kind {
                DocumentAnchorKind::Page => format!("page {}", anchor.index),
                DocumentAnchorKind::Section => format!("section {}", anchor.index),
            };
            let flags = if anchor.flags.is_empty() {
                anchor.status.as_str().to_owned()
            } else {
                anchor.flags.join(",")
            };
            warnings.push(format!("{rel_path} ({unit_label}): {flags}"));
        }
    }
    if warnings.is_empty()
        && let Some(flags) = frontmatter.get("extraction_risk_flags").and_then(Value::as_array)
    {
        let non_empty: Vec<&str> = flags.iter().filter_map(Value::as_str).collect();
        if !non_empty.is_empty() {
            warnings.push(format!("{rel_path}: {}", non_empty.join(",")));
        }
    }
    warnings
}
