use std::panic::{self, AssertUnwindSafe};

use kb_sync::crypto::hash_bytes_blake3;
use pdf_oxide::PdfDocument;
use pdf_oxide::converters::ConversionOptions;
use pdf_oxide::fonts::MappingProvenance;
use pdf_oxide::layout::{TextChar, TextSpan};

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

    let md_options = ConversionOptions {
        detect_headings: true,
        include_images: false,
        embed_images: false,
        ..Default::default()
    };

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

        let extracted_md = doc
            .to_markdown(page_idx, &md_options)
            .or_else(|_| doc.extract_text(page_idx))
            .unwrap_or_default();
        let cleaned_md = normalize_extracted_page_markdown(&extracted_md);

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

        let multi_col_uncertain = detect_multi_column_uncertainty(&spans)
            || (!spans.is_empty()
                && doc
                    .extract_chars(page_idx)
                    .map(|chars| detect_same_row_char_overlap(&chars))
                    .unwrap_or(false));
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
