use std::collections::HashSet;
use std::panic::{self, AssertUnwindSafe};

use kb_sync::crypto::hash_bytes_blake3;
use pdf_oxide::PdfDocument;
use pdf_oxide::converters::ConversionOptions;
use pdf_oxide::elements::PathContent;
use pdf_oxide::fonts::MappingProvenance;
use pdf_oxide::layout::{TextChar, TextSpan};
use pdf_oxide::structure::find_table_elements_all_pages;

use crate::ingest::audit::{
    ExtractedDocument, ExtractedUnit, ExtractionRiskFlag, MAX_BINARY_DOC_BYTES, MAX_EXTRACTED_MD_BYTES, MAX_PDF_PAGES,
    PageTrustStatus, SourceDocType, derive_document_title, detect_encoding_garble, render_extracted_markdown,
    sha256_hex,
};
use crate::staging::contains_secret_material;

/// Minimum non-whitespace characters required before a page with images/graphics is treated as
/// having a full native text layer rather than `image_only_or_scanned`.
const MIN_PRINTABLE_CHARS_WITH_IMAGES: usize = 24;
/// Minimum font size (pt) considered visible; smaller non-empty text runs trigger `hidden_text_detected`.
const MIN_VISIBLE_FONT_SIZE_PT: f32 = 2.0;
/// Tolerance outside the visible page box (points) before non-empty text is flagged as off-page hidden content.
const OFF_PAGE_TOLERANCE_PT: f32 = 50.0;

/// Zero-trust, 100% pure-Rust PDF extractor and deterministic per-page auditor.
///
/// Never calls any LLM or C/C++ FFI library. Enforces:
/// - size cap (`MAX_BINARY_DOC_BYTES = 50 MiB`)
/// - `%PDF-` magic-byte header verification (within first 1024 bytes)
/// - panic isolation (`std::panic::catch_unwind`)
/// - encryption rejection (`encrypted_document`)
/// - page count cap (`MAX_PDF_PAGES = 1_000`)
/// - per-page invisible text (`3 Tr` / `7 Tr`), micro-font (`< 2pt`), and off-page hidden-text detection
/// - per-page CJK/encoding garble and `MappingProvenance::Fallback` detection
/// - per-page scanned/image-only and multi-column reading-order uncertainty grading
/// - extracted secret-material quarantine (`secret_content_detected`)
#[must_use]
pub fn extract_pdf(source_rel_path: &str, bytes: &[u8], review_status: &str) -> ExtractedDocument {
    let source_blake3 = hash_bytes_blake3(bytes);

    if bytes.len() > MAX_BINARY_DOC_BYTES {
        return ExtractedDocument::rejected(
            source_rel_path.to_owned(),
            SourceDocType::Pdf,
            source_blake3,
            ExtractionRiskFlag::ResourceCapExceeded,
            format!(
                "PDF exceeds maximum size cap of {} bytes (got {} bytes)",
                MAX_BINARY_DOC_BYTES,
                bytes.len()
            ),
        );
    }

    if !has_pdf_magic_header(bytes) {
        return ExtractedDocument::rejected(
            source_rel_path.to_owned(),
            SourceDocType::Pdf,
            source_blake3,
            ExtractionRiskFlag::InvalidMagicBytes,
            "missing '%PDF-' header within first 1024 bytes",
        );
    }

    let rel_owned = source_rel_path.to_owned();
    let blake3_owned = source_blake3.clone();
    let review_owned = review_status.to_owned();
    let owned_bytes = bytes.to_vec();

    match panic::catch_unwind(AssertUnwindSafe(move || {
        extract_pdf_inner(&rel_owned, &blake3_owned, owned_bytes, &review_owned)
    })) {
        Ok(doc) => doc,
        Err(_) => ExtractedDocument::rejected(
            source_rel_path.to_owned(),
            SourceDocType::Pdf,
            source_blake3,
            ExtractionRiskFlag::ParserPanic,
            "PDF parser panicked on malformed or adversarial input",
        ),
    }
}

fn has_pdf_magic_header(bytes: &[u8]) -> bool {
    let window_len = bytes.len().min(1024);
    bytes[..window_len].windows(5).any(|w| w == b"%PDF-")
}

fn extract_pdf_inner(
    source_rel_path: &str,
    source_blake3: &str,
    bytes: Vec<u8>,
    review_status: &str,
) -> ExtractedDocument {
    // Reject obvious `/Encrypt` trailers even if a parser attempts empty-password fallback,
    // ensuring encrypted/password-protected PDFs fail closed in Zero-Trust mode.
    let doc = match PdfDocument::from_bytes(bytes) {
        Ok(d) => d,
        Err(err) => {
            let msg = err.to_string();
            let lower = msg.to_ascii_lowercase();
            let flag = if lower.contains("encrypt") || lower.contains("password") {
                ExtractionRiskFlag::EncryptedDocument
            } else {
                ExtractionRiskFlag::CorruptDocument
            };
            return ExtractedDocument::rejected(
                source_rel_path.to_owned(),
                SourceDocType::Pdf,
                source_blake3.to_owned(),
                flag,
                format!("failed to parse PDF: {msg}"),
            );
        }
    };

    if doc.is_encrypted() {
        return ExtractedDocument::rejected(
            source_rel_path.to_owned(),
            SourceDocType::Pdf,
            source_blake3.to_owned(),
            ExtractionRiskFlag::EncryptedDocument,
            "encrypted or password-protected PDF rejected by zero-trust policy",
        );
    }

    let page_count = match doc.page_count() {
        Ok(n) => n,
        Err(err) => {
            return ExtractedDocument::rejected(
                source_rel_path.to_owned(),
                SourceDocType::Pdf,
                source_blake3.to_owned(),
                ExtractionRiskFlag::CorruptDocument,
                format!("failed to determine PDF page count: {err}"),
            );
        }
    };

    if page_count == 0 {
        return ExtractedDocument::rejected(
            source_rel_path.to_owned(),
            SourceDocType::Pdf,
            source_blake3.to_owned(),
            ExtractionRiskFlag::CorruptDocument,
            "PDF contains zero pages",
        );
    }
    if page_count > MAX_PDF_PAGES {
        return ExtractedDocument::rejected(
            source_rel_path.to_owned(),
            SourceDocType::Pdf,
            source_blake3.to_owned(),
            ExtractionRiskFlag::ResourceCapExceeded,
            format!("PDF page count ({page_count}) exceeds cap of {MAX_PDF_PAGES} pages"),
        );
    }

    let tagged_table_pages: HashSet<u32> = doc
        .structure_tree()
        .ok()
        .flatten()
        .map(|tree| {
            find_table_elements_all_pages(&tree)
                .into_iter()
                .filter(|(_, elems)| !elems.is_empty())
                .map(|(page, _)| page)
                .collect()
        })
        .unwrap_or_default();

    let mut units: Vec<ExtractedUnit> = Vec::with_capacity(page_count);
    let mut cumulative_md_bytes: usize = 0;

    for page_idx in 0..page_count {
        let page_no = (page_idx + 1) as u32;
        let content_stream = doc.get_page_content_data(page_idx).unwrap_or_default();
        let stream_scan = scan_pdf_content_stream(&content_stream);

        let page_box = doc
            .get_page_visible_box(page_idx)
            .or_else(|_| doc.get_page_media_box(page_idx))
            .ok();

        let spans = doc.extract_spans(page_idx).unwrap_or_default();
        let chars = if !spans.is_empty() {
            doc.extract_chars(page_idx).unwrap_or_default()
        } else {
            Vec::new()
        };

        // Check raw extracted span text for secrets FIRST (catches secrets even in hidden/unverified text).
        let mut raw_span_text = String::new();
        let mut total_span_chars: usize = 0;
        let mut fallback_char_count: usize = 0;
        let mut micro_or_offpage_hidden = false;

        for span in &spans {
            let trimmed = span.text.trim();
            if trimmed.is_empty() {
                continue;
            }
            if !raw_span_text.is_empty() {
                raw_span_text.push('\n');
            }
            raw_span_text.push_str(trimmed);

            let char_count = trimmed.chars().count();
            total_span_chars += char_count;
            if span.provenance == Some(MappingProvenance::Fallback) {
                fallback_char_count += char_count;
            }
            if span.font_size >= 0.0 && span.font_size < MIN_VISIBLE_FONT_SIZE_PT {
                micro_or_offpage_hidden = true;
            }
            if let Some((min_x, min_y, max_x, max_y)) = page_box {
                let x0 = span.bbox.x;
                let y0 = span.bbox.y;
                let x1 = span.bbox.x + span.bbox.width.max(0.0);
                let y1 = span.bbox.y + span.bbox.height.max(0.0);
                if x1 < min_x - OFF_PAGE_TOLERANCE_PT
                    || x0 > max_x + OFF_PAGE_TOLERANCE_PT
                    || y1 < min_y - OFF_PAGE_TOLERANCE_PT
                    || y0 > max_y + OFF_PAGE_TOLERANCE_PT
                {
                    micro_or_offpage_hidden = true;
                }
            }
        }

        let has_tagged_table = tagged_table_pages.contains(&(page_idx as u32));
        let page_table_evidence = if spans.is_empty() {
            PageTableEvidence::default()
        } else if has_tagged_table {
            PageTableEvidence {
                has_tagged_table: true,
                ..PageTableEvidence::default()
            }
        } else {
            let page_rotation = doc.get_page_rotation(page_idx).unwrap_or(0).rem_euclid(360);
            let table_paths: Vec<PathContent> = doc
                .extract_paths(page_idx)
                .unwrap_or_default()
                .into_iter()
                .filter(PathContent::is_table_primitive)
                .collect();
            let row_chars: &[TextChar] = if page_rotation == 0 { &chars } else { &[] };
            analyze_page_table_evidence(false, page_rotation, &spans, row_chars, &table_paths)
        };
        let page_md_options = ConversionOptions {
            detect_headings: true,
            include_images: false,
            embed_images: false,
            extract_tables: page_table_evidence.should_extract_tables(),
            ..Default::default()
        };

        let extracted_md = doc
            .to_markdown(page_idx, &page_md_options)
            .or_else(|_| doc.extract_text(page_idx))
            .unwrap_or_default();
        let sanitized_md = if page_table_evidence.should_extract_tables() && !page_table_evidence.has_tagged_table {
            sanitize_spurious_markdown_tables(&extracted_md, &page_table_evidence)
        } else {
            extracted_md
        };
        let cleaned_md = normalize_extracted_page_markdown(&sanitized_md);

        // Secret quarantine across ALL extracted text AND raw content stream literal text.
        if contains_secret_material(&cleaned_md)
            || contains_secret_material(&raw_span_text)
            || contains_secret_material(&String::from_utf8_lossy(&content_stream))
        {
            return ExtractedDocument::rejected(
                source_rel_path.to_owned(),
                SourceDocType::Pdf,
                source_blake3.to_owned(),
                ExtractionRiskFlag::SecretContentDetected,
                format!("high-confidence secret or private key material detected on PDF page {page_no}"),
            );
        }

        let has_images = stream_scan.has_image_ops
            || doc
                .extract_images(page_idx)
                .map(|imgs| !imgs.is_empty())
                .unwrap_or(false);

        let visible_chars = cleaned_md.chars().filter(|c| !c.is_whitespace()).count();
        let mut flags: Vec<ExtractionRiskFlag> = Vec::new();

        if stream_scan.has_invisible_text_tr || stream_scan.has_micro_font_text || micro_or_offpage_hidden {
            flags.push(ExtractionRiskFlag::HiddenTextDetected);
        }
        if detect_encoding_garble(&cleaned_md, fallback_char_count, total_span_chars)
            || detect_encoding_garble(&raw_span_text, fallback_char_count, total_span_chars)
        {
            flags.push(ExtractionRiskFlag::CjkOrEncodingGarble);
        }
        if visible_chars == 0 {
            if has_images {
                flags.push(ExtractionRiskFlag::ImageOnlyOrScanned);
            } else {
                flags.push(ExtractionRiskFlag::EmptyPage);
            }
        } else if visible_chars < MIN_PRINTABLE_CHARS_WITH_IMAGES && (has_images || is_sparse_ocr_fragment(&cleaned_md))
        {
            flags.push(ExtractionRiskFlag::ImageOnlyOrScanned);
        }

        let multi_col_uncertain =
            detect_multi_column_uncertainty(&spans) || (!chars.is_empty() && detect_same_row_char_overlap(&chars));
        if multi_col_uncertain {
            flags.push(ExtractionRiskFlag::MultiColumnOrderUncertain);
        }

        flags.sort();
        flags.dedup();

        let status = if flags.is_empty() {
            PageTrustStatus::Verified
        } else {
            PageTrustStatus::NeedsReview
        };

        let unit_markdown = if status == PageTrustStatus::Verified {
            cumulative_md_bytes = cumulative_md_bytes.saturating_add(cleaned_md.len());
            if cumulative_md_bytes > MAX_EXTRACTED_MD_BYTES {
                return ExtractedDocument::rejected(
                    source_rel_path.to_owned(),
                    SourceDocType::Pdf,
                    source_blake3.to_owned(),
                    ExtractionRiskFlag::ResourceCapExceeded,
                    format!("extracted PDF Markdown exceeds {MAX_EXTRACTED_MD_BYTES} bytes cap"),
                );
            }
            cleaned_md
        } else {
            String::new()
        };

        let hash_input = if status == PageTrustStatus::Verified {
            unit_markdown.as_str()
        } else {
            ""
        };
        let content_sha256 = sha256_hex(hash_input);

        units.push(ExtractedUnit {
            index: page_no,
            heading: None,
            status,
            flags,
            markdown: unit_markdown,
            content_sha256,
            visible_char_count: visible_chars,
            hidden_text_stripped_count: 0,
        });
    }

    let verified_units: Vec<u32> = units
        .iter()
        .filter(|u| u.status == PageTrustStatus::Verified)
        .map(|u| u.index)
        .collect();
    let needs_review_units: Vec<u32> = units
        .iter()
        .filter(|u| u.status == PageTrustStatus::NeedsReview)
        .map(|u| u.index)
        .collect();
    let rejected_units: Vec<u32> = units
        .iter()
        .filter(|u| u.status == PageTrustStatus::Rejected)
        .map(|u| u.index)
        .collect();

    let mut document_flags: Vec<ExtractionRiskFlag> = Vec::new();
    for unit in &units {
        for &f in &unit.flags {
            if !document_flags.contains(&f) {
                document_flags.push(f);
            }
        }
    }
    document_flags.sort();

    let overall_status = if !rejected_units.is_empty() {
        PageTrustStatus::Rejected
    } else if !needs_review_units.is_empty() {
        PageTrustStatus::NeedsReview
    } else {
        PageTrustStatus::Verified
    };

    let title = derive_document_title(source_rel_path);
    let rendered_markdown = match render_extracted_markdown(
        source_rel_path,
        SourceDocType::Pdf,
        source_blake3,
        &title,
        &units,
        &document_flags,
        review_status,
    ) {
        Ok(md) => md,
        Err(flag) => {
            return ExtractedDocument::rejected(
                source_rel_path.to_owned(),
                SourceDocType::Pdf,
                source_blake3.to_owned(),
                flag,
                format!("rendered PDF Markdown exceeds {MAX_EXTRACTED_MD_BYTES} bytes cap"),
            );
        }
    };

    ExtractedDocument {
        source_rel_path: source_rel_path.to_owned(),
        source_type: SourceDocType::Pdf,
        source_blake3: source_blake3.to_owned(),
        title,
        overall_status,
        document_flags,
        rejection_reason: None,
        units,
        verified_units,
        needs_review_units,
        rejected_units,
        rendered_markdown,
    }
}

fn normalize_extracted_page_markdown(raw: &str) -> String {
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
    let mut lines: Vec<&str> = Vec::new();
    let mut consecutive_blank = 0usize;
    for line in normalized.lines() {
        let trimmed_end = line.trim_end();
        if trimmed_end.trim().is_empty() {
            consecutive_blank += 1;
            if consecutive_blank <= 1 && !lines.is_empty() {
                lines.push("");
            }
        } else {
            consecutive_blank = 0;
            lines.push(trimmed_end);
        }
    }
    while lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    lines.join("\n")
}

fn is_sparse_ocr_fragment(text: &str) -> bool {
    let non_ws: Vec<char> = text.chars().filter(|c| !c.is_whitespace()).collect();
    if non_ws.is_empty() {
        return true;
    }
    let alnum_or_cjk = non_ws
        .iter()
        .filter(|&&c| c.is_alphanumeric() || is_cjk_char(c))
        .count();
    // Mostly punctuation/noise or tiny fragment under 12 alphanumeric chars
    alnum_or_cjk < 12 || (alnum_or_cjk * 2 < non_ws.len())
}

fn is_cjk_char(c: char) -> bool {
    let cp = c as u32;
    (0x4E00..=0x9FFF).contains(&cp)
        || (0x3400..=0x4DBF).contains(&cp)
        || (0x3040..=0x30FF).contains(&cp)
        || (0xAC00..=0xD7AF).contains(&cp)
}

#[derive(Debug, Default)]
struct ContentStreamScan {
    has_invisible_text_tr: bool,
    has_micro_font_text: bool,
    has_image_ops: bool,
}

/// Lightweight PDF content-stream lexer scanning strictly for:
/// - `3 Tr` / `7 Tr` invisible text rendering modes paired with a text-showing operator (`Tj`, `TJ`, `'`, `"`)
/// - Micro-font text (`< 2pt` via `Tf`) paired with a text-showing operator
/// - Image drawing operators (`Do` for XObject or `BI`..`ID` inline image)
///
/// Properly skips PDF string literals `(...)` (with escapes and balanced parens), hex strings `<...>`,
/// and `%` line comments so prose text containing "3 Tr" never false-positives.
fn scan_pdf_content_stream(stream: &[u8]) -> ContentStreamScan {
    let mut scan = ContentStreamScan::default();
    let mut i = 0usize;
    let len = stream.len();
    let mut prev_num: Option<f32> = None;
    let mut render_mode: i32 = 0;
    let mut current_font_size: Option<f32> = None;
    // Track PDF graphics state stack (`q` / `Q`) since `Tr` and `Tf` persist across `BT`/`ET`
    // per ISO 32000-1 §9.3.1.
    let mut gstate_stack: Vec<(i32, Option<f32>)> = Vec::new();
    const MAX_GSTATE_DEPTH: usize = 64;

    while i < len {
        let b = stream[i];
        // Skip whitespace
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0C | 0x00) {
            i += 1;
            continue;
        }
        // Skip PDF comment until EOL
        if b == b'%' {
            while i < len && stream[i] != b'\n' && stream[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        // Skip literal string (...) with balanced parens & backslash escapes
        if b == b'(' {
            i += 1;
            let mut depth = 1usize;
            while i < len && depth > 0 {
                if stream[i] == b'\\' {
                    i = (i + 2).min(len);
                    continue;
                }
                if stream[i] == b'(' {
                    depth += 1;
                } else if stream[i] == b')' {
                    depth -= 1;
                }
                i += 1;
            }
            prev_num = None;
            continue;
        }
        // Skip dict <<...>> or hex string <...>
        if b == b'<' {
            if i + 1 < len && stream[i + 1] == b'<' {
                i += 2;
                prev_num = None;
                continue;
            }
            i += 1;
            while i < len && stream[i] != b'>' {
                i += 1;
            }
            if i < len {
                i += 1;
            }
            prev_num = None;
            continue;
        }
        if b == b'>' && i + 1 < len && stream[i + 1] == b'>' {
            i += 2;
            prev_num = None;
            continue;
        }
        // Delimiters [ ] /
        if matches!(b, b'[' | b']') {
            i += 1;
            prev_num = None;
            continue;
        }
        if b == b'/' {
            i += 1;
            while i < len && !is_pdf_delim_or_ws(stream[i]) {
                i += 1;
            }
            prev_num = None;
            continue;
        }

        // Single-char text showing operators `'` and `"`
        if b == b'\'' || b == b'"' {
            if matches!(render_mode, 3 | 7) {
                scan.has_invisible_text_tr = true;
            }
            if current_font_size.is_some_and(|sz| (0.0..MIN_VISIBLE_FONT_SIZE_PT).contains(&sz)) {
                scan.has_micro_font_text = true;
            }
            i += 1;
            prev_num = None;
            continue;
        }

        // Read regular token (number or operator)
        let start = i;
        while i < len && !is_pdf_delim_or_ws(stream[i]) {
            i += 1;
        }
        let token = &stream[start..i];
        if let Ok(tok_str) = std::str::from_utf8(token) {
            if let Ok(n) = tok_str.parse::<f32>()
                && n.is_finite()
            {
                prev_num = Some(n);
            } else {
                match tok_str {
                    "q" => {
                        if gstate_stack.len() < MAX_GSTATE_DEPTH {
                            gstate_stack.push((render_mode, current_font_size));
                        }
                    }
                    "Q" => {
                        if let Some((saved_tr, saved_tf)) = gstate_stack.pop() {
                            render_mode = saved_tr;
                            current_font_size = saved_tf;
                        }
                    }
                    "Tr" => {
                        if let Some(mode) = prev_num {
                            render_mode = mode.round() as i32;
                        }
                    }
                    "Tf" => {
                        if let Some(sz) = prev_num {
                            current_font_size = Some(sz.abs());
                        }
                    }
                    "Tj" | "TJ" => {
                        if matches!(render_mode, 3 | 7) {
                            scan.has_invisible_text_tr = true;
                        }
                        if current_font_size.is_some_and(|sz| (0.0..MIN_VISIBLE_FONT_SIZE_PT).contains(&sz)) {
                            scan.has_micro_font_text = true;
                        }
                    }
                    "Do" | "BI" => {
                        scan.has_image_ops = true;
                    }
                    _ => {}
                }
                prev_num = None;
            }
        } else {
            prev_num = None;
        }
    }

    scan
}

fn is_pdf_delim_or_ws(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t'
            | b'\r'
            | b'\n'
            | 0x0C
            | 0x00
            | b'('
            | b')'
            | b'<'
            | b'>'
            | b'['
            | b']'
            | b'{'
            | b'}'
            | b'/'
            | b'%'
    )
}

/// Heuristic detecting genuinely ambiguous / overlapping multi-column layouts where XY-Cut reading
/// order cannot be guaranteed with high confidence.
///
/// Clean 2-column academic layouts with a clear vertical gutter and non-overlapping column boxes
/// return `false` (so they pass as `Verified`), while pages with substantial horizontal bounding-box
/// overlap across same-row column spans or severe interleaved fragmentation return `true`.
fn detect_multi_column_uncertainty(spans: &[TextSpan]) -> bool {
    let visible: Vec<&TextSpan> = spans
        .iter()
        .filter(|s| !s.text.trim().is_empty() && s.bbox.width > 1.0 && s.bbox.height > 1.0)
        .collect();
    if visible.is_empty() {
        return false;
    }

    // 1. Detect overlapping text runs that the extractor merged into a single horizontal span:
    //    for LTR horizontal spans (`wmode == 0`, `!rtl_draw_logical`), a large backwards jump in
    //    `char_x_offsets` (> 15pt) indicates colliding columns fused into one line.
    let mut fused_overlap_spans = 0usize;
    for &span in &visible {
        if span.wmode == 0 && !span.rtl_draw_logical && span.char_x_offsets.len() >= 4 {
            let has_backwards_jump = span
                .char_x_offsets
                .windows(2)
                .any(|w| w[0].is_finite() && w[1].is_finite() && (w[0] - w[1]) > 15.0);
            if has_backwards_jump {
                fused_overlap_spans += 1;
            }
        }
    }
    if fused_overlap_spans >= 3 {
        return true;
    }

    if visible.len() < 6 {
        return false;
    }

    // 2. Group separate spans by approximate baseline row (within 5pt vertical band).
    let mut rows: Vec<(f32, Vec<&TextSpan>)> = Vec::new();
    for &span in &visible {
        if let Some((_, row)) = rows.iter_mut().find(|(y, _)| (*y - span.bbox.y).abs() <= 5.0) {
            row.push(span);
        } else {
            rows.push((span.bbox.y, vec![span]));
        }
    }

    let mut overlapping_column_rows = 0usize;
    let mut wide_interleaved_rows = 0usize;

    for (_, mut row) in rows {
        if row.len() < 2 {
            continue;
        }
        row.sort_by(|a, b| a.bbox.x.total_cmp(&b.bbox.x));

        let mut row_has_overlap = false;
        let mut distinct_segments = 1usize;
        for pair in row.windows(2) {
            let left = pair[0];
            let right = pair[1];
            let left_end = left.bbox.x + left.bbox.width;
            let overlap = left_end - right.bbox.x;
            let min_width = left.bbox.width.min(right.bbox.width);
            // Overlapping bounding boxes on the same visual row (not just kerning jitter)
            if min_width >= 15.0 && overlap > min_width * 0.25 {
                row_has_overlap = true;
            }
            if right.bbox.x - left_end > 20.0 {
                distinct_segments += 1;
            }
        }
        if row_has_overlap {
            overlapping_column_rows += 1;
        }
        // 4+ disjoint narrow text columns on the same row indicates dense table/multi-column ambiguity
        if distinct_segments >= 4 && row.iter().all(|s| s.bbox.width < 150.0) {
            wide_interleaved_rows += 1;
        }
    }

    overlapping_column_rows >= 3 || wide_interleaved_rows >= 6
}

/// Detect colliding/overlapping horizontal text columns on the same visual row from raw character
/// bounding boxes (catches overlapping columns even when `extract_spans` merges them into one span).
fn detect_same_row_char_overlap(chars: &[TextChar]) -> bool {
    let mut prev_vis: Option<&TextChar> = None;
    let mut collision_rows: Vec<f32> = Vec::new();

    for ch in chars {
        if ch.char.is_whitespace() {
            continue;
        }
        if let Some(prev) = prev_vis {
            let same_row = (prev.bbox.y - ch.bbox.y).abs() <= 5.0;
            // Large backwards x jump (> 20pt) on the same baseline means a second column/run
            // overwrote or collided into the horizontal extent of the first run.
            if same_row
                && (prev.bbox.x - ch.bbox.x) > 20.0
                && !collision_rows.iter().any(|&y| (y - ch.bbox.y).abs() <= 5.0)
            {
                collision_rows.push(ch.bbox.y);
            }
        }
        prev_vis = Some(ch);
    }

    collision_rows.len() >= 3
}

/// Minimum horizontal gap (in points) between adjacent visible glyphs on the same baseline
/// required to treat them as belonging to distinct unruled table columns (also scaled by font size).
const MIN_TABLE_COLUMN_GAP_PT: f32 = 12.0;
/// Multiplier of row font size for unruled column gutter detection (normal single word space is
/// ~0.25–0.55× font size; justified prose stays under ~0.9×; genuine table gutters exceed 1.4×).
const TABLE_COLUMN_GAP_FONT_FACTOR: f32 = 1.4;
/// Baseline vertical grouping tolerance (in points) when clustering characters/spans into rows.
const TABLE_ROW_Y_TOLERANCE_PT: f32 = 4.5;
/// Horizontal alignment tolerance (in points) for matching column edges across visual rows.
const TABLE_COLUMN_ALIGN_TOLERANCE_PT: f32 = 16.0;

#[derive(Debug, Clone)]
struct VisualPdfRow {
    y_min: f32,
    y_max: f32,
    x_min: f32,
    x_max: f32,
    segment_bounds: Vec<(f32, f32)>,
    compact_key: String,
    plain_text: String,
}

#[derive(Debug, Default)]
struct PageTableEvidence {
    has_tagged_table: bool,
    has_ruled_table_grid: bool,
    has_unruled_tabular_rows: bool,
    /// True when the page has a non-zero `/Rotate` (90/180/270), so unrotated path coordinates
    /// cannot be directly compared against rotated span bboxes.
    paths_unrotated_relative_to_rows: bool,
    visual_rows: Vec<VisualPdfRow>,
    /// Vertical divider segments `(x, y_min, y_max)` derived from vertical ruling lines and cell rects.
    vertical_dividers: Vec<(f32, f32, f32)>,
}

impl PageTableEvidence {
    fn should_extract_tables(&self) -> bool {
        self.has_tagged_table || self.has_ruled_table_grid || self.has_unruled_tabular_rows
    }

    fn row_has_vertical_rule_divider(&self, row: &VisualPdfRow) -> bool {
        if self.paths_unrotated_relative_to_rows && !self.vertical_dividers.is_empty() {
            return true;
        }
        let inner_left = row.x_min + 2.0;
        let inner_right = row.x_max - 2.0;
        if inner_left >= inner_right {
            return false;
        }
        self.vertical_dividers.iter().any(|&(vx, vy0, vy1)| {
            vx > inner_left && vx < inner_right && vy1 >= row.y_min - 3.0 && vy0 <= row.y_max + 3.0
        })
    }
}

/// Analyze a PDF page's geometry (tagged `/Table` elements, vector ruling paths, and visual row
/// column gutters) to decide whether `pdf_oxide`'s spatial table detector should run and to
/// post-validate emitted Markdown pipe tables against spurious single-column word splitting.
fn analyze_page_table_evidence(
    has_tagged_table: bool,
    page_rotation: i32,
    spans: &[TextSpan],
    chars: &[TextChar],
    table_paths: &[PathContent],
) -> PageTableEvidence {
    let mut h_lines = 0usize;
    let mut v_lines = 0usize;
    let mut rects = 0usize;
    let mut vertical_dividers: Vec<(f32, f32, f32)> = Vec::new();

    for path in table_paths {
        let bx = path.bbox;
        if !bx.x.is_finite() || !bx.y.is_finite() || !bx.width.is_finite() || !bx.height.is_finite() {
            continue;
        }
        // Normalize potentially negative width/height (e.g. Y-flipped CTM or negative `re`).
        let x0 = bx.x.min(bx.x + bx.width);
        let x1 = bx.x.max(bx.x + bx.width);
        let y0 = bx.y.min(bx.y + bx.height);
        let y1 = bx.y.max(bx.y + bx.height);
        let height = y1 - y0;

        // Classify thin ruling lines before general rectangles so thin filled-rectangle bars
        // (common in Chrome/Skia/Word PDFs) count accurately as horizontal/vertical rules.
        if path.is_horizontal_line(2.0) {
            h_lines += 1;
        } else if path.is_vertical_line(2.0) {
            v_lines += 1;
            if height >= 4.0 {
                vertical_dividers.push(((x0 + x1) * 0.5, y0, y1));
            }
        } else if path.is_rectangle() {
            rects += 1;
            if height >= 4.0 {
                vertical_dividers.push((x0, y0, y1));
                vertical_dividers.push((x1, y0, y1));
            }
        }
    }

    let has_ruled_table_grid = rects >= 2 || (h_lines >= 1 && v_lines >= 1) || h_lines >= 2;
    let visual_rows = build_visual_pdf_rows(spans, chars);
    let has_unruled_tabular_rows = detect_aligned_multi_column_rows(&visual_rows);

    PageTableEvidence {
        has_tagged_table,
        has_ruled_table_grid,
        has_unruled_tabular_rows,
        paths_unrotated_relative_to_rows: page_rotation != 0,
        visual_rows,
        vertical_dividers,
    }
}

fn build_visual_pdf_rows(spans: &[TextSpan], chars: &[TextChar]) -> Vec<VisualPdfRow> {
    let visible_chars: Vec<&TextChar> = chars
        .iter()
        .filter(|ch| {
            !ch.char.is_whitespace()
                && ch.bbox.x.is_finite()
                && ch.bbox.y.is_finite()
                && ch.bbox.width.is_finite()
                && ch.bbox.height.is_finite()
        })
        .collect();

    let visible_spans: Vec<&TextSpan> = spans
        .iter()
        .filter(|s| {
            !s.text.trim().is_empty()
                && s.bbox.x.is_finite()
                && s.bbox.y.is_finite()
                && s.bbox.width.is_finite()
                && s.bbox.height.is_finite()
        })
        .collect();

    if visible_chars.is_empty() {
        return build_visual_rows_from_spans(&visible_spans);
    }

    // Group visible characters by approximate visual row baseline `y`.
    let mut char_rows: Vec<(f32, Vec<&TextChar>)> = Vec::new();
    for ch in visible_chars {
        if let Some((row_y, row)) = char_rows
            .iter_mut()
            .find(|(y, _)| (*y - ch.bbox.y).abs() <= TABLE_ROW_Y_TOLERANCE_PT)
        {
            let n = row.len() as f32;
            *row_y = (*row_y * n + ch.bbox.y) / (n + 1.0);
            row.push(ch);
        } else {
            char_rows.push((ch.bbox.y, vec![ch]));
        }
    }

    let mut rows = Vec::with_capacity(char_rows.len());
    for (row_y, mut row_chars) in char_rows {
        row_chars.sort_by(|a, b| a.bbox.x.total_cmp(&b.bbox.x));

        let mut font_sizes: Vec<f32> = row_chars
            .iter()
            .filter_map(|c| (c.font_size.is_finite() && c.font_size > 0.0).then_some(c.font_size))
            .collect();
        font_sizes.sort_by(f32::total_cmp);
        let row_font_size = font_sizes
            .get(font_sizes.len() / 2)
            .copied()
            .unwrap_or(11.0)
            .clamp(6.0, 36.0);
        let col_gap_threshold = (row_font_size * TABLE_COLUMN_GAP_FONT_FACTOR).max(MIN_TABLE_COLUMN_GAP_PT);
        let word_space_threshold = (row_font_size * 0.18).max(1.5);

        let mut segment_bounds: Vec<(f32, f32)> = Vec::new();
        let mut char_plain = String::new();
        let mut y_min = f32::INFINITY;
        let mut y_max = f32::NEG_INFINITY;
        let mut seg_x0 = row_chars[0].bbox.x;
        let mut seg_x1 = row_chars[0].bbox.x + effective_char_width(row_chars[0], row_font_size);
        let mut prev_x1 = seg_x1;

        for (idx, ch) in row_chars.iter().enumerate() {
            let w = effective_char_width(ch, row_font_size);
            let ch_end = ch.bbox.x + w;
            y_min = y_min.min(ch.bbox.y);
            y_max = y_max.max(ch.bbox.y + ch.bbox.height.max(row_font_size * 0.8));

            if idx > 0 {
                let seg_gap = ch.bbox.x - seg_x1;
                let prev_gap = ch.bbox.x - prev_x1;
                if seg_gap >= col_gap_threshold {
                    segment_bounds.push((seg_x0, seg_x1));
                    seg_x0 = ch.bbox.x;
                    seg_x1 = ch_end;
                    char_plain.push(' ');
                } else {
                    if prev_gap >= word_space_threshold {
                        char_plain.push(' ');
                    }
                    seg_x1 = seg_x1.max(ch_end);
                }
            }
            char_plain.push(ch.char);
            prev_x1 = prev_x1.max(ch_end);
        }
        segment_bounds.push((seg_x0, seg_x1));

        let x_min = segment_bounds.first().map_or(0.0, |b| b.0);
        let x_max = segment_bounds.last().map_or(0.0, |b| b.1);

        // Prefer exact span text for verbatim spacing when spans align to this baseline row,
        // inserting spaces between adjacent spans only when separated by a real word gap so
        // touching/kerned spans like `"Dual-"` + `"Socket"` or `"$"` + `"14,400"` stay intact.
        let mut matching_spans: Vec<&TextSpan> = visible_spans
            .iter()
            .copied()
            .filter(|s| (s.bbox.y - row_y).abs() <= TABLE_ROW_Y_TOLERANCE_PT)
            .collect();
        let plain_text = if !matching_spans.is_empty() {
            matching_spans.sort_by(|a, b| a.bbox.x.total_cmp(&b.bbox.x));
            let joined = join_row_spans_with_spacing(&matching_spans, word_space_threshold);
            if compact_match_key(&joined) == compact_match_key(&char_plain) {
                joined
            } else {
                char_plain
            }
        } else {
            char_plain
        };

        let compact_key = compact_match_key(&plain_text);
        if compact_key.is_empty() {
            continue;
        }

        rows.push(VisualPdfRow {
            y_min,
            y_max,
            x_min,
            x_max,
            segment_bounds,
            compact_key,
            plain_text,
        });
    }

    rows
}

fn build_visual_rows_from_spans(visible_spans: &[&TextSpan]) -> Vec<VisualPdfRow> {
    let mut span_rows: Vec<(f32, Vec<&TextSpan>)> = Vec::new();
    for &span in visible_spans {
        if let Some((row_y, row)) = span_rows
            .iter_mut()
            .find(|(y, _)| (*y - span.bbox.y).abs() <= TABLE_ROW_Y_TOLERANCE_PT)
        {
            let n = row.len() as f32;
            *row_y = (*row_y * n + span.bbox.y) / (n + 1.0);
            row.push(span);
        } else {
            span_rows.push((span.bbox.y, vec![span]));
        }
    }

    let mut rows = Vec::with_capacity(span_rows.len());
    for (_, mut row_spans) in span_rows {
        row_spans.sort_by(|a, b| a.bbox.x.total_cmp(&b.bbox.x));
        let row_font_size = row_spans
            .iter()
            .find_map(|s| (s.font_size.is_finite() && s.font_size > 0.0).then_some(s.font_size))
            .unwrap_or(11.0)
            .clamp(6.0, 36.0);
        let col_gap_threshold = (row_font_size * TABLE_COLUMN_GAP_FONT_FACTOR).max(MIN_TABLE_COLUMN_GAP_PT);
        let word_space_threshold = (row_font_size * 0.18).max(1.5);

        let mut segment_bounds: Vec<(f32, f32)> = Vec::new();
        let mut y_min = f32::INFINITY;
        let mut y_max = f32::NEG_INFINITY;
        let mut seg_x0 = row_spans[0].bbox.x;
        let mut seg_x1 = row_spans[0].bbox.x + row_spans[0].bbox.width.max(0.0);

        for (idx, span) in row_spans.iter().enumerate() {
            let span_end = span.bbox.x + span.bbox.width.max(0.0);
            y_min = y_min.min(span.bbox.y);
            y_max = y_max.max(span.bbox.y + span.bbox.height.max(row_font_size * 0.8));
            if idx > 0 {
                if span.bbox.x - seg_x1 >= col_gap_threshold {
                    segment_bounds.push((seg_x0, seg_x1));
                    seg_x0 = span.bbox.x;
                    seg_x1 = span_end;
                } else {
                    seg_x1 = seg_x1.max(span_end);
                }
            }
        }
        segment_bounds.push((seg_x0, seg_x1));

        let plain_text = join_row_spans_with_spacing(&row_spans, word_space_threshold);
        let compact_key = compact_match_key(&plain_text);
        if compact_key.is_empty() {
            continue;
        }
        let x_min = segment_bounds.first().map_or(0.0, |b| b.0);
        let x_max = segment_bounds.last().map_or(0.0, |b| b.1);

        rows.push(VisualPdfRow {
            y_min,
            y_max,
            x_min,
            x_max,
            segment_bounds,
            compact_key,
            plain_text,
        });
    }

    rows
}

fn effective_char_width(ch: &TextChar, row_font_size: f32) -> f32 {
    if ch.bbox.width > 0.0 && ch.bbox.width.is_finite() {
        ch.bbox.width
    } else {
        row_font_size * 0.5
    }
}

/// Join baseline-aligned `TextSpan`s left-to-right while inserting an inter-word space ONLY when
/// separated by an explicit whitespace boundary or a horizontal gap >= `word_space_threshold`.
fn join_row_spans_with_spacing(sorted_spans: &[&TextSpan], word_space_threshold: f32) -> String {
    let mut out = String::new();
    let mut prev_end_x: Option<f32> = None;
    let mut prev_ended_ws = false;

    for &span in sorted_spans {
        let raw = span.text.as_str();
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let starts_ws = raw.chars().next().is_some_and(char::is_whitespace);
        let ends_ws = raw.chars().last().is_some_and(char::is_whitespace);

        if let Some(prev_x) = prev_end_x {
            let gap = span.bbox.x - prev_x;
            if prev_ended_ws || starts_ws || gap >= word_space_threshold {
                out.push(' ');
            }
        }
        out.push_str(trimmed);
        let span_end = span.bbox.x + span.bbox.width.max(0.0);
        prev_end_x = Some(prev_end_x.map_or(span_end, |p| p.max(span_end)));
        prev_ended_ws = ends_ws;
    }

    out
}

/// Returns `true` when at least two visual rows each have >= 2 column-gutter-separated segments
/// with >= 2 horizontally aligned columns (left, right, or center edge within tolerance).
fn detect_aligned_multi_column_rows(rows: &[VisualPdfRow]) -> bool {
    let multi_rows: Vec<&VisualPdfRow> = rows.iter().filter(|r| r.segment_bounds.len() >= 2).collect();
    if multi_rows.len() < 2 {
        return false;
    }

    for (i, row_a) in multi_rows.iter().enumerate() {
        for row_b in &multi_rows[i + 1..] {
            let mut aligned_cols = 0usize;
            let mut next_b_idx = 0usize;
            for &(ax0, ax1) in &row_a.segment_bounds {
                let a_center = (ax0 + ax1) * 0.5;
                if let Some(rel_idx) = row_b.segment_bounds[next_b_idx..].iter().position(|&(bx0, bx1)| {
                    let b_center = (bx0 + bx1) * 0.5;
                    (ax0 - bx0).abs() <= TABLE_COLUMN_ALIGN_TOLERANCE_PT
                        || (ax1 - bx1).abs() <= TABLE_COLUMN_ALIGN_TOLERANCE_PT
                        || (a_center - b_center).abs() <= TABLE_COLUMN_ALIGN_TOLERANCE_PT
                }) {
                    aligned_cols += 1;
                    next_b_idx += rel_idx + 1;
                    if aligned_cols >= 2 {
                        return true;
                    }
                }
            }
        }
    }

    false
}

fn compact_match_key(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_whitespace())
        .flat_map(char::to_lowercase)
        .collect()
}

/// Build a compact match key from Markdown-formatted text by stripping inline emphasis wrappers
/// (`**`, `__`, `*`, `_`, `` ` ``) that `pdf_oxide` may emit around bold/italic PDF runs.
fn markdown_compact_match_key(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_whitespace() && !matches!(c, '*' | '_' | '`'))
        .flat_map(char::to_lowercase)
        .collect()
}

/// Post-validate Markdown pipe tables emitted by `pdf_oxide` on mixed or ruled pages.
///
/// Genuine multi-column tables (aligned column gutters or vertical cell borders) are preserved
/// intact; spurious pipe tables whose rows correspond to single-column plain PDF lines with no
/// column gutters and no vertical ruling dividers are collapsed back into verbatim plain lines
/// (and any duplicate plain-paragraph echo emitted immediately beneath the table is deduplicated).
fn sanitize_spurious_markdown_tables(markdown: &str, evidence: &PageTableEvidence) -> String {
    let lines: Vec<&str> = markdown.lines().collect();
    if lines.len() < 2 {
        return markdown.to_owned();
    }

    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut i = 0usize;

    while i < lines.len() {
        if i + 1 < lines.len() && is_markdown_table_row(lines[i]) && is_markdown_table_separator(lines[i + 1]) {
            let mut end = i + 2;
            while end < lines.len() && is_markdown_table_row(lines[end]) {
                end += 1;
            }

            let mut data_rows: Vec<String> = Vec::with_capacity(end - i - 1);
            let mut plain_single_col_rows = 0usize;

            for &row_line in std::iter::once(&lines[i]).chain(lines[i + 2..end].iter()) {
                let joined = join_markdown_table_cells(row_line);
                let row_key = compact_match_key(&joined);
                let md_stripped_key = markdown_compact_match_key(&joined);
                if let Some(matched) = find_matching_visual_row(&row_key, &md_stripped_key, &evidence.visual_rows) {
                    if matched.segment_bounds.len() <= 1 && !evidence.row_has_vertical_rule_divider(matched) {
                        plain_single_col_rows += 1;
                    }
                    data_rows.push(matched.plain_text.clone());
                } else {
                    data_rows.push(joined);
                }
            }

            let total_data_rows = data_rows.len();
            let is_spurious =
                total_data_rows >= 2 && plain_single_col_rows >= 2 && plain_single_col_rows * 2 >= total_data_rows;

            if is_spurious {
                let combined_key = compact_match_key(&data_rows.join(" "));
                let combined_md_key = markdown_compact_match_key(&data_rows.join(" "));
                for plain in data_rows {
                    if !plain.trim().is_empty() {
                        out.push(plain);
                    }
                }
                i = end;
                // Skip optional blank line + duplicate concatenated paragraph that `pdf_oxide`
                // emits when single-span lines fail its table-bbox exclusion filter.
                let mut probe = i;
                while probe < lines.len() && lines[probe].trim().is_empty() {
                    probe += 1;
                }
                if probe < lines.len()
                    && !combined_key.is_empty()
                    && (compact_match_key(lines[probe]) == combined_key
                        || (!combined_md_key.is_empty() && markdown_compact_match_key(lines[probe]) == combined_md_key))
                {
                    i = probe + 1;
                }
                continue;
            }

            for &line in &lines[i..end] {
                out.push(line.to_owned());
            }
            i = end;
            continue;
        }

        out.push(lines[i].to_owned());
        i += 1;
    }

    out.join("\n")
}

fn is_markdown_table_row(line: &str) -> bool {
    let trimmed = line.trim();
    if !trimmed.starts_with('|') || !trimmed.ends_with('|') {
        return false;
    }
    count_unescaped_pipes(trimmed) >= 3
}

fn is_markdown_table_separator(line: &str) -> bool {
    let trimmed = line.trim();
    if !is_markdown_table_row(trimmed) {
        return false;
    }
    trimmed.contains('-') && trimmed.chars().all(|c| matches!(c, '|' | '-' | ':' | ' ' | '\t'))
}

fn count_unescaped_pipes(s: &str) -> usize {
    let mut count = 0usize;
    let mut escaped = false;
    for ch in s.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
        } else if ch == '|' {
            count += 1;
        }
    }
    count
}

fn join_markdown_table_cells(line: &str) -> String {
    let trimmed = line.trim();
    let inner = trimmed
        .strip_prefix('|')
        .unwrap_or(trimmed)
        .strip_suffix('|')
        .unwrap_or(trimmed);

    let mut cells: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut escaped = false;

    for ch in inner.chars() {
        if escaped {
            if ch == '|' {
                current.push('|');
            } else {
                current.push('\\');
                current.push(ch);
            }
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
        } else if ch == '|' {
            let trimmed_cell = current.trim();
            if !trimmed_cell.is_empty() {
                cells.push(trimmed_cell.to_owned());
            }
            current.clear();
        } else {
            current.push(ch);
        }
    }
    if escaped {
        current.push('\\');
    }
    let trimmed_cell = current.trim();
    if !trimmed_cell.is_empty() {
        cells.push(trimmed_cell.to_owned());
    }

    cells.join(" ")
}

fn find_matching_visual_row<'a>(
    row_key: &str,
    md_stripped_key: &str,
    visual_rows: &'a [VisualPdfRow],
) -> Option<&'a VisualPdfRow> {
    if row_key.is_empty() && md_stripped_key.is_empty() {
        return None;
    }
    if let Some(exact) = visual_rows.iter().find(|r| r.compact_key == row_key) {
        return Some(exact);
    }
    if !md_stripped_key.is_empty()
        && let Some(exact_md) = visual_rows
            .iter()
            .find(|r| markdown_compact_match_key(&r.plain_text) == md_stripped_key)
    {
        return Some(exact_md);
    }
    if md_stripped_key.len() < 8 {
        return None;
    }
    visual_rows.iter().find(|r| {
        let visual_md = markdown_compact_match_key(&r.plain_text);
        let min_len = visual_md.len().min(md_stripped_key.len());
        let max_len = visual_md.len().max(md_stripped_key.len());
        min_len * 10 >= max_len * 8 && (visual_md.contains(md_stripped_key) || md_stripped_key.contains(&visual_md))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn visual_row(y: f32, segments: Vec<(f32, f32)>, text: &str) -> VisualPdfRow {
        let x_min = segments.first().map_or(0.0, |s| s.0);
        let x_max = segments.last().map_or(0.0, |s| s.1);
        VisualPdfRow {
            y_min: y,
            y_max: y + 11.0,
            x_min,
            x_max,
            segment_bounds: segments,
            compact_key: compact_match_key(text),
            plain_text: text.to_owned(),
        }
    }

    #[test]
    fn sanitize_collapses_spurious_single_column_table_and_deduplicates_echo_while_keeping_real_table() {
        let evidence = PageTableEvidence {
            has_tagged_table: false,
            has_ruled_table_grid: false,
            has_unruled_tabular_rows: true,
            paths_unrotated_relative_to_rows: false,
            visual_rows: vec![
                // Genuine 3-column table rows (wide gutters)
                visual_row(
                    740.0,
                    vec![(54.0, 110.0), (280.0, 300.0), (380.0, 425.0)],
                    "Component Qty Subtotal",
                ),
                visual_row(
                    720.0,
                    vec![(54.0, 130.0), (280.0, 288.0), (380.0, 422.0)],
                    "EPYC Chassis 2 $14,400",
                ),
                // Plain single-column BOM lines (1 segment each, no column gutters)
                visual_row(
                    660.0,
                    vec![(54.0, 390.0)],
                    "Item 1: Dual-Socket EPYC Chassis (Qty 2) - Subtotal $14,400",
                ),
                visual_row(
                    645.0,
                    vec![(54.0, 385.0)],
                    "Item 2: Enterprise NVMe 7.68TB Drives (Qty 8) - Subtotal $9,600",
                ),
            ],
            vertical_dividers: Vec::new(),
        };

        let raw_md = "\
| Component | Qty | Subtotal |
|---|---|---|
| EPYC Chassis | 2 | $14,400 |

| Item | 1: | Dual-Socket | EPYC | Chassis (Qty | 2) - Subtotal | $14,400 |
|---|---|---|---|---|---|---|
| Item | 2: | Enterprise | NVMe | 7.68TB Drives | (Qty 8) - | Subtotal $9,600 |

Item 1: Dual-Socket EPYC Chassis (Qty 2) - Subtotal $14,400 Item 2: Enterprise NVMe 7.68TB Drives (Qty 8) - Subtotal $9,600";

        let cleaned = sanitize_spurious_markdown_tables(raw_md, &evidence);

        // Genuine 3-column table stays intact
        assert!(cleaned.contains("| Component | Qty | Subtotal |"), "got:\n{cleaned}");
        assert!(cleaned.contains("| EPYC Chassis | 2 | $14,400 |"), "got:\n{cleaned}");

        // Spurious pipe table collapsed back to verbatim single-column lines without duplicate echo
        assert!(
            !cleaned.contains("| Item | 1: |"),
            "spurious BOM pipe table must be collapsed, got:\n{cleaned}"
        );
        assert_eq!(
            cleaned
                .matches("Item 1: Dual-Socket EPYC Chassis (Qty 2) - Subtotal $14,400")
                .count(),
            1,
            "duplicate echo paragraph must be removed, got:\n{cleaned}"
        );
        assert_eq!(
            cleaned
                .matches("Item 2: Enterprise NVMe 7.68TB Drives (Qty 8) - Subtotal $9,600")
                .count(),
            1,
            "duplicate echo paragraph must be removed, got:\n{cleaned}"
        );
    }

    #[test]
    fn sanitize_preserves_tightly_padded_table_separated_by_vertical_rules() {
        let evidence = PageTableEvidence {
            has_tagged_table: false,
            has_ruled_table_grid: true,
            has_unruled_tabular_rows: false,
            paths_unrotated_relative_to_rows: false,
            visual_rows: vec![
                visual_row(740.0, vec![(54.0, 210.0)], "Key Value"),
                visual_row(720.0, vec![(54.0, 210.0)], "Region Tokyo"),
            ],
            vertical_dividers: vec![(120.0, 710.0, 755.0)],
        };

        let raw_md = "| Key | Value |\n|---|---|\n| Region | Tokyo |";
        let cleaned = sanitize_spurious_markdown_tables(raw_md, &evidence);
        assert_eq!(cleaned, raw_md);
    }

    #[test]
    fn detect_aligned_multi_column_rows_rejects_single_column_and_accepts_aligned_columns() {
        let single_col = vec![
            visual_row(740.0, vec![(54.0, 380.0)], "Item 1: EPYC Chassis"),
            visual_row(725.0, vec![(54.0, 375.0)], "Item 2: NVMe Drives"),
        ];
        assert!(!detect_aligned_multi_column_rows(&single_col));

        let aligned_table = vec![
            visual_row(
                740.0,
                vec![(54.0, 120.0), (280.0, 305.0), (380.0, 430.0)],
                "Item Qty Price",
            ),
            visual_row(
                720.0,
                vec![(54.0, 130.0), (295.0, 305.0), (386.0, 430.0)],
                "Chassis 2 $14,400",
            ),
        ];
        assert!(detect_aligned_multi_column_rows(&aligned_table));
    }

    #[test]
    fn sanitize_handles_bold_markdown_and_escaped_pipes_in_spurious_tables() {
        let evidence = PageTableEvidence {
            has_tagged_table: false,
            has_ruled_table_grid: true,
            has_unruled_tabular_rows: false,
            paths_unrotated_relative_to_rows: false,
            visual_rows: vec![
                visual_row(740.0, vec![(54.0, 340.0)], "Item 1: Mode A | Mode B - $14,400"),
                visual_row(725.0, vec![(54.0, 330.0)], "Item 2: Backup | Archive - $9,600"),
            ],
            vertical_dividers: Vec::new(),
        };

        let raw_md = "\
| **Item** | **1:** | Mode A \\| Mode B | - $14,400 |
|---|---|---|---|
| **Item** | **2:** | Backup \\| Archive | - $9,600 |";

        let cleaned = sanitize_spurious_markdown_tables(raw_md, &evidence);
        assert_eq!(
            cleaned,
            "Item 1: Mode A | Mode B - $14,400\nItem 2: Backup | Archive - $9,600"
        );
    }

    #[test]
    fn analyze_page_table_evidence_handles_negative_bbox_height_and_thin_filled_rect_dividers() {
        use pdf_oxide::elements::PathOperation;
        use pdf_oxide::geometry::Rect;

        let mut h_bar = PathContent::new(Rect::new(50.0, 750.0, 300.0, -1.0));
        h_bar.operations = vec![PathOperation::Rectangle(50.0, 750.0, 300.0, -1.0)];

        let mut v_bar = PathContent::new(Rect::new(180.0, 750.0, 1.0, -60.0));
        v_bar.operations = vec![PathOperation::Rectangle(180.0, 750.0, 1.0, -60.0)];

        let evidence = analyze_page_table_evidence(false, 0, &[], &[], &[h_bar, v_bar]);
        assert!(
            evidence.has_ruled_table_grid,
            "1 horizontal + 1 thin filled-rect vertical bar must be recognized as a ruled grid"
        );
        let row = visual_row(710.0, vec![(60.0, 300.0)], "Metric Value");
        assert!(
            evidence.row_has_vertical_rule_divider(&row),
            "negative-height vertical bar must normalize to [690..750] and divide row at y=710"
        );
    }

    #[test]
    fn join_row_spans_with_spacing_preserves_touching_word_fragments() {
        use pdf_oxide::geometry::Rect;
        use pdf_oxide::layout::{Color, FontWeight};

        let make_span = |text: &str, x: f32, width: f32| TextSpan {
            artifact_type: None,
            text: text.to_owned(),
            bbox: Rect::new(x, 700.0, width, 11.0),
            font_name: "Helvetica".to_owned(),
            font_size: 11.0,
            font_weight: FontWeight::Normal,
            is_italic: false,
            is_monospace: false,
            color: Color::black(),
            mcid: None,
            mcid_scope: None,
            sequence: 0,
            split_boundary_before: false,
            offset_semantic: false,
            char_spacing: 0.0,
            word_spacing: 0.0,
            horizontal_scaling: 100.0,
            primary_detected: false,
            char_widths: Vec::new(),
            char_x_offsets: Vec::new(),
            heading_level: None,
            wmode: 0,
            text_rise: 0.0,
            rtl_draw_logical: false,
            mirrored: false,
            page_rotation_applied: 0,
            rotation_degrees: 0.0,
            provenance: None,
        };

        let s1 = make_span("Dual-", 54.0, 26.0);
        let s2 = make_span("Socket", 80.2, 34.0); // touching span (gap 0.2pt) -> no bogus space!
        let s3 = make_span("$", 118.0, 6.0); // normal word gap (3.8pt) -> space before '$'
        let s4 = make_span("14,400", 124.1, 34.0); // touching span (gap 0.1pt) -> no bogus space!

        let joined = join_row_spans_with_spacing(&[&s1, &s2, &s3, &s4], 1.98);
        assert_eq!(joined, "Dual-Socket $14,400");
    }
}
