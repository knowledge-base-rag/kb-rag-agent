use std::collections::HashMap;
use std::io::{Cursor, Read};
use std::panic::{self, AssertUnwindSafe};

use kb_sync::crypto::hash_bytes_blake3;
use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};
use zip::ZipArchive;

use crate::ingest::audit::{
    DOCX_ZIP_RATIO_MIN_UNCOMPRESSED_BYTES, ExtractedDocument, ExtractedUnit, ExtractionRiskFlag, MAX_BINARY_DOC_BYTES,
    MAX_DOCX_ENTRIES, MAX_DOCX_UNCOMPRESSED_XML_BYTES, MAX_DOCX_ZIP_RATIO, MAX_EXTRACTED_MD_BYTES, PageTrustStatus,
    SourceDocType, derive_document_title, detect_encoding_garble, render_extracted_markdown, sha256_hex,
};
use crate::staging::contains_secret_material;

const DOCX_ZIP_MAGIC: &[u8; 4] = &[0x50, 0x4B, 0x03, 0x04];
/// Maximum headingless blocks per deterministic section chunk.
const MAX_HEADINGLESS_BLOCKS_PER_SECTION: usize = 60;

/// Zero-trust, 100% pure-Rust DOCX extractor using `zip` + streaming `quick-xml`.
///
/// Enforces:
/// - size cap (`MAX_BINARY_DOC_BYTES = 50 MiB`)
/// - ZIP magic-byte (`PK\x03\x04`) + required OOXML parts (`[Content_Types].xml`, `word/document.xml`)
/// - entry-count cap (`MAX_DOCX_ENTRIES = 2_048`)
/// - streaming bounded decompression (`MAX_DOCX_UNCOMPRESSED_XML_BYTES = 32 MiB`) + zip-bomb ratio cap (`100x`)
/// - XXE / entity-expansion rejection (`<!DOCTYPE`, `<!ENTITY`)
/// - panic isolation (`std::panic::catch_unwind`)
/// - tracked deletion stripping (`w:del`, `w:delText`, `w:moveFrom`)
/// - hidden text stripping (`w:vanish`, `w:webHidden`) + `hidden_text_stripped` risk flag
/// - clean GFM table (`w:tbl`), heading (`Heading1`..`Heading6`/`Title`), and list extraction
/// - deterministic `section_index` (`1..=N`) grouping and secret-material quarantine
#[must_use]
pub fn extract_docx(source_rel_path: &str, bytes: &[u8], review_status: &str) -> ExtractedDocument {
    let source_blake3 = hash_bytes_blake3(bytes);

    if bytes.len() > MAX_BINARY_DOC_BYTES {
        return ExtractedDocument::rejected(
            source_rel_path.to_owned(),
            SourceDocType::Docx,
            source_blake3,
            ExtractionRiskFlag::ResourceCapExceeded,
            format!(
                "DOCX exceeds maximum size cap of {} bytes (got {} bytes)",
                MAX_BINARY_DOC_BYTES,
                bytes.len()
            ),
        );
    }

    if !bytes.starts_with(DOCX_ZIP_MAGIC) {
        return ExtractedDocument::rejected(
            source_rel_path.to_owned(),
            SourceDocType::Docx,
            source_blake3,
            ExtractionRiskFlag::InvalidMagicBytes,
            "DOCX file does not start with ZIP magic bytes PK\\x03\\x04",
        );
    }

    let rel_owned = source_rel_path.to_owned();
    let blake3_owned = source_blake3.clone();
    let review_owned = review_status.to_owned();
    let owned_bytes = bytes.to_vec();

    match panic::catch_unwind(AssertUnwindSafe(move || {
        extract_docx_inner(&rel_owned, &blake3_owned, &owned_bytes, &review_owned)
    })) {
        Ok(doc) => doc,
        Err(_) => ExtractedDocument::rejected(
            source_rel_path.to_owned(),
            SourceDocType::Docx,
            source_blake3,
            ExtractionRiskFlag::ParserPanic,
            "DOCX parser panicked on malformed or adversarial input",
        ),
    }
}

fn extract_docx_inner(
    source_rel_path: &str,
    source_blake3: &str,
    bytes: &[u8],
    review_status: &str,
) -> ExtractedDocument {
    let mut archive = match ZipArchive::new(Cursor::new(bytes)) {
        Ok(a) => a,
        Err(err) => {
            return ExtractedDocument::rejected(
                source_rel_path.to_owned(),
                SourceDocType::Docx,
                source_blake3.to_owned(),
                ExtractionRiskFlag::CorruptDocument,
                format!("failed to open DOCX ZIP container: {err}"),
            );
        }
    };

    if archive.len() > MAX_DOCX_ENTRIES {
        return ExtractedDocument::rejected(
            source_rel_path.to_owned(),
            SourceDocType::Docx,
            source_blake3.to_owned(),
            ExtractionRiskFlag::ResourceCapExceeded,
            format!("DOCX entry count ({}) exceeds cap of {MAX_DOCX_ENTRIES}", archive.len()),
        );
    }

    // Verify required OOXML parts exist and inspect declared metadata sizes early.
    let mut has_content_types = false;
    let mut has_document_xml = false;
    let mut has_styles_xml = false;
    let mut has_numbering_xml = false;
    let mut declared_total_uncompressed: u64 = 0;

    for idx in 0..archive.len() {
        let entry = match archive.by_index_raw(idx) {
            Ok(e) => e,
            Err(err) => {
                return ExtractedDocument::rejected(
                    source_rel_path.to_owned(),
                    SourceDocType::Docx,
                    source_blake3.to_owned(),
                    ExtractionRiskFlag::CorruptDocument,
                    format!("failed to inspect DOCX ZIP entry {idx}: {err}"),
                );
            }
        };
        let name = match entry.name() {
            Ok(n) => n,
            Err(err) => {
                return ExtractedDocument::rejected(
                    source_rel_path.to_owned(),
                    SourceDocType::Docx,
                    source_blake3.to_owned(),
                    ExtractionRiskFlag::CorruptDocument,
                    format!("DOCX ZIP entry {idx} has invalid filename: {err}"),
                );
            }
        };
        if name.as_ref() == "[Content_Types].xml" {
            has_content_types = true;
        } else if name.as_ref() == "word/document.xml" {
            has_document_xml = true;
        } else if name.as_ref() == "word/styles.xml" {
            has_styles_xml = true;
        } else if name.as_ref() == "word/numbering.xml" {
            has_numbering_xml = true;
        }
        declared_total_uncompressed = declared_total_uncompressed.saturating_add(entry.size());
    }

    if !has_content_types || !has_document_xml {
        return ExtractedDocument::rejected(
            source_rel_path.to_owned(),
            SourceDocType::Docx,
            source_blake3.to_owned(),
            ExtractionRiskFlag::InvalidMagicBytes,
            "ZIP archive is missing required OOXML parts ([Content_Types].xml and word/document.xml)",
        );
    }

    let compressed_len = bytes.len() as u64;
    if declared_total_uncompressed > DOCX_ZIP_RATIO_MIN_UNCOMPRESSED_BYTES
        && compressed_len > 0
        && (declared_total_uncompressed / compressed_len) > MAX_DOCX_ZIP_RATIO
    {
        return ExtractedDocument::rejected(
            source_rel_path.to_owned(),
            SourceDocType::Docx,
            source_blake3.to_owned(),
            ExtractionRiskFlag::ResourceCapExceeded,
            format!(
                "DOCX zip-bomb ratio exceeded: declared {declared_total_uncompressed} bytes vs {compressed_len} compressed bytes"
            ),
        );
    }

    let mut total_xml_read: u64 = 0;

    // Validate `[Content_Types].xml` against XXE & zip bombs first.
    let content_types_xml =
        match read_bounded_xml_part(&mut archive, "[Content_Types].xml", &mut total_xml_read, compressed_len) {
            Ok(s) => s,
            Err((flag, msg)) => {
                return ExtractedDocument::rejected(
                    source_rel_path.to_owned(),
                    SourceDocType::Docx,
                    source_blake3.to_owned(),
                    flag,
                    msg,
                );
            }
        };
    if contains_xxe_declaration(&content_types_xml) {
        return ExtractedDocument::rejected(
            source_rel_path.to_owned(),
            SourceDocType::Docx,
            source_blake3.to_owned(),
            ExtractionRiskFlag::XxeRejected,
            "DOCTYPE or ENTITY declaration rejected in [Content_Types].xml",
        );
    }

    // Optional styles map (`styleId -> heading level 1..=6`)
    let style_headings = if has_styles_xml {
        match read_bounded_xml_part(&mut archive, "word/styles.xml", &mut total_xml_read, compressed_len) {
            Ok(styles_xml) => {
                if contains_xxe_declaration(&styles_xml) {
                    return ExtractedDocument::rejected(
                        source_rel_path.to_owned(),
                        SourceDocType::Docx,
                        source_blake3.to_owned(),
                        ExtractionRiskFlag::XxeRejected,
                        "DOCTYPE or ENTITY declaration rejected in word/styles.xml",
                    );
                }
                parse_styles_heading_map(&styles_xml)
            }
            Err((flag, msg)) => {
                return ExtractedDocument::rejected(
                    source_rel_path.to_owned(),
                    SourceDocType::Docx,
                    source_blake3.to_owned(),
                    flag,
                    msg,
                );
            }
        }
    } else {
        HashMap::new()
    };

    // Optional numbering map (`numId -> is_ordered`)
    let ordered_nums = if has_numbering_xml {
        match read_bounded_xml_part(&mut archive, "word/numbering.xml", &mut total_xml_read, compressed_len) {
            Ok(num_xml) => {
                if contains_xxe_declaration(&num_xml) {
                    return ExtractedDocument::rejected(
                        source_rel_path.to_owned(),
                        SourceDocType::Docx,
                        source_blake3.to_owned(),
                        ExtractionRiskFlag::XxeRejected,
                        "DOCTYPE or ENTITY declaration rejected in word/numbering.xml",
                    );
                }
                parse_numbering_ordered_map(&num_xml)
            }
            Err((flag, msg)) => {
                return ExtractedDocument::rejected(
                    source_rel_path.to_owned(),
                    SourceDocType::Docx,
                    source_blake3.to_owned(),
                    flag,
                    msg,
                );
            }
        }
    } else {
        HashMap::new()
    };

    let document_xml =
        match read_bounded_xml_part(&mut archive, "word/document.xml", &mut total_xml_read, compressed_len) {
            Ok(s) => s,
            Err((flag, msg)) => {
                return ExtractedDocument::rejected(
                    source_rel_path.to_owned(),
                    SourceDocType::Docx,
                    source_blake3.to_owned(),
                    flag,
                    msg,
                );
            }
        };
    if contains_xxe_declaration(&document_xml) {
        return ExtractedDocument::rejected(
            source_rel_path.to_owned(),
            SourceDocType::Docx,
            source_blake3.to_owned(),
            ExtractionRiskFlag::XxeRejected,
            "DOCTYPE or ENTITY declaration rejected in word/document.xml",
        );
    }

    let parsed = match parse_document_xml(&document_xml, &style_headings, &ordered_nums) {
        Ok(p) => p,
        Err((flag, msg)) => {
            return ExtractedDocument::rejected(
                source_rel_path.to_owned(),
                SourceDocType::Docx,
                source_blake3.to_owned(),
                flag,
                msg,
            );
        }
    };

    // Zero-trust secret quarantine across both visible and stripped/hidden text!
    if contains_secret_material(&parsed.all_raw_text) {
        return ExtractedDocument::rejected(
            source_rel_path.to_owned(),
            SourceDocType::Docx,
            source_blake3.to_owned(),
            ExtractionRiskFlag::SecretContentDetected,
            "high-confidence secret or private key material detected in DOCX content",
        );
    }

    let sections = group_blocks_into_sections(parsed.blocks);
    let mut units: Vec<ExtractedUnit> = Vec::with_capacity(sections.len().max(1));
    let mut cumulative_md_bytes = 0usize;

    if sections.is_empty() {
        let mut flags = vec![ExtractionRiskFlag::EmptyPage];
        if parsed.hidden_text_stripped_count > 0 {
            flags.push(ExtractionRiskFlag::HiddenTextStripped);
        }
        flags.sort();
        units.push(ExtractedUnit {
            index: 1,
            heading: None,
            status: PageTrustStatus::NeedsReview,
            flags,
            markdown: String::new(),
            content_sha256: sha256_hex(""),
            visible_char_count: 0,
            hidden_text_stripped_count: parsed.hidden_text_stripped_count,
        });
    } else {
        for (idx, sec) in sections.into_iter().enumerate() {
            let section_index = (idx + 1) as u32;
            let md = sec.markdown.trim().to_owned();
            let visible_chars = md.chars().filter(|c| !c.is_whitespace()).count();
            let mut flags = Vec::new();
            if sec.hidden_stripped > 0 {
                flags.push(ExtractionRiskFlag::HiddenTextStripped);
            }
            let status = if detect_encoding_garble(&md, 0, visible_chars) {
                flags.push(ExtractionRiskFlag::CjkOrEncodingGarble);
                PageTrustStatus::NeedsReview
            } else if visible_chars == 0 {
                flags.push(ExtractionRiskFlag::EmptyPage);
                PageTrustStatus::NeedsReview
            } else {
                PageTrustStatus::Verified
            };
            flags.sort();
            flags.dedup();

            let final_md = if status == PageTrustStatus::Verified {
                cumulative_md_bytes = cumulative_md_bytes.saturating_add(md.len());
                if cumulative_md_bytes > MAX_EXTRACTED_MD_BYTES {
                    return ExtractedDocument::rejected(
                        source_rel_path.to_owned(),
                        SourceDocType::Docx,
                        source_blake3.to_owned(),
                        ExtractionRiskFlag::ResourceCapExceeded,
                        format!("extracted DOCX Markdown exceeds {MAX_EXTRACTED_MD_BYTES} bytes cap"),
                    );
                }
                md
            } else {
                String::new()
            };

            let content_sha256 = sha256_hex(&final_md);
            units.push(ExtractedUnit {
                index: section_index,
                heading: sec.heading,
                status,
                flags,
                markdown: final_md,
                content_sha256,
                visible_char_count: visible_chars,
                hidden_text_stripped_count: sec.hidden_stripped,
            });
        }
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
    if parsed.hidden_text_stripped_count > 0 {
        document_flags.push(ExtractionRiskFlag::HiddenTextStripped);
    }
    for u in &units {
        for &f in &u.flags {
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

    let title = units
        .first()
        .and_then(|u| u.heading.clone())
        .filter(|h| !h.trim().is_empty())
        .unwrap_or_else(|| derive_document_title(source_rel_path));

    let rendered_markdown = match render_extracted_markdown(
        source_rel_path,
        SourceDocType::Docx,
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
                SourceDocType::Docx,
                source_blake3.to_owned(),
                flag,
                format!("rendered DOCX Markdown exceeds {MAX_EXTRACTED_MD_BYTES} bytes cap"),
            );
        }
    };

    ExtractedDocument {
        source_rel_path: source_rel_path.to_owned(),
        source_type: SourceDocType::Docx,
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

fn read_bounded_xml_part(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    part_name: &str,
    total_xml_read: &mut u64,
    compressed_archive_bytes: u64,
) -> Result<String, (ExtractionRiskFlag, String)> {
    let remaining = MAX_DOCX_UNCOMPRESSED_XML_BYTES.saturating_sub(*total_xml_read);
    let file = archive.by_name(part_name).map_err(|err| {
        (
            ExtractionRiskFlag::CorruptDocument,
            format!("failed to read DOCX part '{part_name}': {err}"),
        )
    })?;

    // Stream with hard `Read::take(remaining + 1)` cap so spoofed ZIP headers cannot cause OOM.
    let mut limited = file.take(remaining.saturating_add(1));
    let mut buf: Vec<u8> = Vec::new();
    limited.read_to_end(&mut buf).map_err(|err| {
        (
            ExtractionRiskFlag::CorruptDocument,
            format!("failed to decompress DOCX part '{part_name}': {err}"),
        )
    })?;

    if (buf.len() as u64) > remaining {
        return Err((
            ExtractionRiskFlag::ResourceCapExceeded,
            format!("DOCX uncompressed XML exceeds {MAX_DOCX_UNCOMPRESSED_XML_BYTES} bytes cap"),
        ));
    }

    *total_xml_read = total_xml_read.saturating_add(buf.len() as u64);
    if *total_xml_read > DOCX_ZIP_RATIO_MIN_UNCOMPRESSED_BYTES
        && compressed_archive_bytes > 0
        && (*total_xml_read / compressed_archive_bytes) > MAX_DOCX_ZIP_RATIO
    {
        return Err((
            ExtractionRiskFlag::ResourceCapExceeded,
            format!(
                "DOCX zip-bomb ratio exceeded during decompression ({} bytes vs {} compressed bytes)",
                *total_xml_read, compressed_archive_bytes
            ),
        ));
    }

    String::from_utf8(buf).map_err(|err| {
        (
            ExtractionRiskFlag::CorruptDocument,
            format!("DOCX part '{part_name}' is not valid UTF-8 XML: {err}"),
        )
    })
}

fn contains_xxe_declaration(xml: &str) -> bool {
    let lower = xml.to_ascii_lowercase();
    lower.contains("<!doctype") || lower.contains("<!entity")
}

fn local_name(raw: &str) -> &[u8] {
    let bytes = raw.as_bytes();
    match bytes.iter().rposition(|&b| b == b':') {
        Some(pos) => &bytes[pos + 1..],
        None => bytes,
    }
}

fn get_attr_value(e: &BytesStart<'_>, wanted_local: &[u8]) -> Option<String> {
    for attr in e.attributes().flatten() {
        if local_name(attr.key.as_ref()) == wanted_local {
            return Some(attr.value.into_owned());
        }
    }
    None
}

fn is_ooxml_bool_enabled(e: &BytesStart<'_>) -> bool {
    match get_attr_value(e, b"val") {
        None => true, // Empty `<w:vanish/>` enables the boolean property per OOXML spec.
        Some(v) => {
            let lower = v.trim().to_ascii_lowercase();
            !matches!(lower.as_str(), "0" | "false" | "off" | "none")
        }
    }
}

fn heading_level_from_style_id(style_id: &str) -> Option<u8> {
    let trimmed = style_id.trim();
    if trimmed.eq_ignore_ascii_case("title") {
        return Some(1);
    }
    let lower = trimmed.to_ascii_lowercase();
    let stripped = lower
        .strip_prefix("heading")
        .or_else(|| lower.strip_prefix("titre"))
        .or_else(|| lower.strip_prefix("überschrift"))?;
    let digits = stripped.trim().trim_start_matches(['-', '_', ' ']);
    match digits.parse::<u8>() {
        Ok(lvl @ 1..=6) => Some(lvl),
        _ => None,
    }
}

fn parse_styles_heading_map(xml: &str) -> HashMap<String, u8> {
    let mut map = HashMap::new();
    let mut reader = Reader::from_str(xml);
    let mut cur_style_id: Option<String> = None;
    let mut cur_level: Option<u8> = None;

    loop {
        match reader.read_event() {
            Ok(Event::Start(ref e)) => match local_name(e.name().as_ref()) {
                b"style" => {
                    cur_style_id = get_attr_value(e, b"styleId");
                    cur_level = cur_style_id.as_deref().and_then(heading_level_from_style_id);
                }
                b"name" if cur_style_id.is_some() => {
                    if let Some(val) = get_attr_value(e, b"val")
                        && let Some(lvl) = heading_level_from_style_id(&val)
                    {
                        cur_level = Some(lvl);
                    }
                }
                b"outlineLvl" if cur_style_id.is_some() => {
                    if let Some(val) = get_attr_value(e, b"val")
                        && let Ok(n) = val.trim().parse::<u8>()
                        && n < 6
                    {
                        cur_level = Some(n + 1);
                    }
                }
                _ => {}
            },
            Ok(Event::Empty(ref e)) => match local_name(e.name().as_ref()) {
                b"name" if cur_style_id.is_some() => {
                    if let Some(val) = get_attr_value(e, b"val")
                        && let Some(lvl) = heading_level_from_style_id(&val)
                    {
                        cur_level = Some(lvl);
                    }
                }
                b"outlineLvl" if cur_style_id.is_some() => {
                    if let Some(val) = get_attr_value(e, b"val")
                        && let Ok(n) = val.trim().parse::<u8>()
                        && n < 6
                    {
                        cur_level = Some(n + 1);
                    }
                }
                _ => {}
            },
            Ok(Event::End(ref e)) => {
                if local_name(e.name().as_ref()) == b"style"
                    && let (Some(id), Some(lvl)) = (cur_style_id.take(), cur_level.take())
                {
                    map.insert(id, lvl);
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }
    map
}

fn parse_numbering_ordered_map(xml: &str) -> HashMap<String, bool> {
    let mut abstract_ordered: HashMap<String, bool> = HashMap::new();
    let mut num_to_abstract: HashMap<String, String> = HashMap::new();

    let mut reader = Reader::from_str(xml);
    let mut cur_abstract_id: Option<String> = None;
    let mut cur_num_id: Option<String> = None;

    loop {
        match reader.read_event() {
            Ok(Event::Start(ref e)) => match local_name(e.name().as_ref()) {
                b"abstractNum" => cur_abstract_id = get_attr_value(e, b"abstractNumId"),
                b"num" => cur_num_id = get_attr_value(e, b"numId"),
                b"numFmt" if cur_abstract_id.is_some() => {
                    if let (Some(aid), Some(fmt)) = (cur_abstract_id.as_ref(), get_attr_value(e, b"val")) {
                        let is_ordered = !fmt.eq_ignore_ascii_case("bullet") && !fmt.eq_ignore_ascii_case("none");
                        abstract_ordered.entry(aid.clone()).or_insert(is_ordered);
                    }
                }
                b"abstractNumId" if cur_num_id.is_some() => {
                    if let (Some(nid), Some(aid)) = (cur_num_id.as_ref(), get_attr_value(e, b"val")) {
                        num_to_abstract.insert(nid.clone(), aid);
                    }
                }
                _ => {}
            },
            Ok(Event::Empty(ref e)) => match local_name(e.name().as_ref()) {
                b"numFmt" if cur_abstract_id.is_some() => {
                    if let (Some(aid), Some(fmt)) = (cur_abstract_id.as_ref(), get_attr_value(e, b"val")) {
                        let is_ordered = !fmt.eq_ignore_ascii_case("bullet") && !fmt.eq_ignore_ascii_case("none");
                        abstract_ordered.entry(aid.clone()).or_insert(is_ordered);
                    }
                }
                b"abstractNumId" if cur_num_id.is_some() => {
                    if let (Some(nid), Some(aid)) = (cur_num_id.as_ref(), get_attr_value(e, b"val")) {
                        num_to_abstract.insert(nid.clone(), aid);
                    }
                }
                _ => {}
            },
            Ok(Event::End(ref e)) => match local_name(e.name().as_ref()) {
                b"abstractNum" => cur_abstract_id = None,
                b"num" => cur_num_id = None,
                _ => {}
            },
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }

    let mut result = HashMap::new();
    for (nid, aid) in num_to_abstract {
        if let Some(&ordered) = abstract_ordered.get(&aid) {
            result.insert(nid, ordered);
        }
    }
    result
}

#[derive(Debug, Clone)]
enum DocxBlock {
    Heading {
        level: u8,
        text: String,
        hidden_stripped: usize,
    },
    Paragraph {
        text: String,
        list_prefix: Option<String>,
        hidden_stripped: usize,
    },
    Table {
        rows: Vec<Vec<String>>,
        hidden_stripped: usize,
    },
}

struct ParsedDocumentXml {
    blocks: Vec<DocxBlock>,
    all_raw_text: String,
    hidden_text_stripped_count: usize,
}

#[derive(Debug, Default)]
struct ParagraphState {
    in_ppr: bool,
    in_num_pr: bool,
    heading_level: Option<u8>,
    ilvl: Option<u8>,
    num_id: Option<String>,
    text: String,
    hidden_stripped: usize,
    in_run: bool,
    in_rpr: bool,
    run_hidden: bool,
    in_text_elem: bool,
}

fn parse_document_xml(
    xml: &str,
    style_headings: &HashMap<String, u8>,
    ordered_nums: &HashMap<String, bool>,
) -> Result<ParsedDocumentXml, (ExtractionRiskFlag, String)> {
    let mut reader = Reader::from_str(xml);

    let mut blocks: Vec<DocxBlock> = Vec::new();
    let mut all_raw_text = String::new();
    let mut total_hidden_stripped = 0usize;

    // Track tracked-deletion skipping depth (`w:del`, `w:delText`, `w:moveFrom`)
    let mut skip_deleted_depth = 0usize;

    // Stack of nested `<w:p>` states so inline drawings / text boxes (`<w:txbxContent><w:p>`)
    // never clear or truncate the enclosing outer paragraph.
    let mut para_stack: Vec<ParagraphState> = Vec::new();

    // Table state (supports top-level tables; nested tables flatten into cell text)
    let mut table_depth = 0usize;
    let mut cur_table_rows: Vec<Vec<String>> = Vec::new();
    let mut cur_table_hidden = 0usize;
    let mut cur_row_cells: Vec<String> = Vec::new();
    let mut cur_cell_paras: Vec<String> = Vec::new();

    // Per-list ordered counters
    let mut ordered_counters: HashMap<(String, u8), usize> = HashMap::new();

    loop {
        match reader.read_event() {
            Ok(Event::DocType(_)) => {
                return Err((
                    ExtractionRiskFlag::XxeRejected,
                    "XML DOCTYPE event rejected in word/document.xml".to_owned(),
                ));
            }
            Ok(Event::Start(ref e)) => {
                let qname = e.name();
                let name = local_name(qname.as_ref());
                if matches!(name, b"del" | b"delText" | b"moveFrom") {
                    skip_deleted_depth += 1;
                    continue;
                }
                if skip_deleted_depth > 0 {
                    continue;
                }

                match name {
                    b"tbl" => {
                        table_depth += 1;
                        if table_depth == 1 {
                            cur_table_rows.clear();
                            cur_table_hidden = 0;
                        }
                    }
                    b"tr" if table_depth == 1 => {
                        cur_row_cells.clear();
                    }
                    b"tc" if table_depth == 1 => {
                        cur_cell_paras.clear();
                    }
                    b"p" => {
                        para_stack.push(ParagraphState::default());
                    }
                    b"pPr" => {
                        if let Some(p) = para_stack.last_mut() {
                            p.in_ppr = true;
                        }
                    }
                    b"numPr" => {
                        if let Some(p) = para_stack.last_mut()
                            && p.in_ppr
                        {
                            p.in_num_pr = true;
                        }
                    }
                    b"pStyle" => {
                        if let Some(p) = para_stack.last_mut()
                            && p.in_ppr
                            && let Some(val) = get_attr_value(e, b"val")
                        {
                            p.heading_level = style_headings
                                .get(&val)
                                .copied()
                                .or_else(|| heading_level_from_style_id(&val));
                        }
                    }
                    b"outlineLvl" => {
                        if let Some(p) = para_stack.last_mut()
                            && p.in_ppr
                            && p.heading_level.is_none()
                            && let Some(val) = get_attr_value(e, b"val")
                            && let Ok(n) = val.trim().parse::<u8>()
                            && n < 6
                        {
                            p.heading_level = Some(n + 1);
                        }
                    }
                    b"ilvl" => {
                        if let Some(p) = para_stack.last_mut()
                            && p.in_num_pr
                            && let Some(val) = get_attr_value(e, b"val")
                        {
                            p.ilvl = val.trim().parse::<u8>().ok();
                        }
                    }
                    b"numId" => {
                        if let Some(p) = para_stack.last_mut()
                            && p.in_num_pr
                        {
                            p.num_id = get_attr_value(e, b"val");
                        }
                    }
                    b"r" => {
                        if let Some(p) = para_stack.last_mut() {
                            p.in_run = true;
                            p.in_rpr = false;
                            p.run_hidden = false;
                        }
                    }
                    b"rPr" => {
                        if let Some(p) = para_stack.last_mut()
                            && p.in_run
                        {
                            p.in_rpr = true;
                        }
                    }
                    b"vanish" | b"webHidden" => {
                        if let Some(p) = para_stack.last_mut()
                            && p.in_rpr
                            && is_ooxml_bool_enabled(e)
                        {
                            p.run_hidden = true;
                        }
                    }
                    b"t" => {
                        if let Some(p) = para_stack.last_mut()
                            && p.in_run
                        {
                            p.in_text_elem = true;
                        }
                    }
                    b"tab" => {
                        if let Some(p) = para_stack.last_mut()
                            && p.in_run
                            && !p.run_hidden
                        {
                            p.text.push(' ');
                        }
                    }
                    b"br" | b"cr" => {
                        if let Some(p) = para_stack.last_mut()
                            && p.in_run
                            && !p.run_hidden
                        {
                            p.text.push('\n');
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::Empty(ref e)) => {
                if skip_deleted_depth > 0 {
                    continue;
                }
                let qname = e.name();
                let name = local_name(qname.as_ref());
                match name {
                    b"pStyle" => {
                        if let Some(p) = para_stack.last_mut()
                            && p.in_ppr
                            && let Some(val) = get_attr_value(e, b"val")
                        {
                            p.heading_level = style_headings
                                .get(&val)
                                .copied()
                                .or_else(|| heading_level_from_style_id(&val));
                        }
                    }
                    b"outlineLvl" => {
                        if let Some(p) = para_stack.last_mut()
                            && p.in_ppr
                            && p.heading_level.is_none()
                            && let Some(val) = get_attr_value(e, b"val")
                            && let Ok(n) = val.trim().parse::<u8>()
                            && n < 6
                        {
                            p.heading_level = Some(n + 1);
                        }
                    }
                    b"ilvl" => {
                        if let Some(p) = para_stack.last_mut()
                            && p.in_num_pr
                            && let Some(val) = get_attr_value(e, b"val")
                        {
                            p.ilvl = val.trim().parse::<u8>().ok();
                        }
                    }
                    b"numId" => {
                        if let Some(p) = para_stack.last_mut()
                            && p.in_num_pr
                        {
                            p.num_id = get_attr_value(e, b"val");
                        }
                    }
                    b"vanish" | b"webHidden" => {
                        if let Some(p) = para_stack.last_mut()
                            && p.in_rpr
                            && is_ooxml_bool_enabled(e)
                        {
                            p.run_hidden = true;
                        }
                    }
                    b"tab" => {
                        if let Some(p) = para_stack.last_mut()
                            && p.in_run
                            && !p.run_hidden
                        {
                            p.text.push(' ');
                        }
                    }
                    b"br" | b"cr" => {
                        if let Some(p) = para_stack.last_mut()
                            && p.in_run
                            && !p.run_hidden
                        {
                            p.text.push('\n');
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::Text(ref t)) => {
                if skip_deleted_depth > 0 {
                    continue;
                }
                let Some(p) = para_stack.last_mut() else {
                    continue;
                };
                if !p.in_text_elem {
                    continue;
                }
                let decoded = t.xml10_content();
                all_raw_text.push_str(&decoded);
                if p.run_hidden {
                    if !decoded.trim().is_empty() {
                        p.hidden_stripped += 1;
                        total_hidden_stripped += 1;
                    }
                } else {
                    p.text.push_str(&decoded);
                }
            }
            Ok(Event::CData(ref c)) => {
                if skip_deleted_depth > 0 {
                    continue;
                }
                let Some(p) = para_stack.last_mut() else {
                    continue;
                };
                if !p.in_text_elem {
                    continue;
                }
                let decoded = c.xml10_content();
                all_raw_text.push_str(&decoded);
                if p.run_hidden {
                    if !decoded.trim().is_empty() {
                        p.hidden_stripped += 1;
                        total_hidden_stripped += 1;
                    }
                } else {
                    p.text.push_str(&decoded);
                }
            }
            Ok(Event::GeneralRef(ref r)) => {
                if skip_deleted_depth > 0 {
                    continue;
                }
                let Some(p) = para_stack.last_mut() else {
                    continue;
                };
                if !p.in_text_elem {
                    continue;
                }
                let resolved = if r.is_char_ref() {
                    r.resolve_char_ref().ok().flatten().map(|c| c.to_string())
                } else {
                    match r.as_ref() {
                        "amp" => Some("&".to_owned()),
                        "lt" => Some("<".to_owned()),
                        "gt" => Some(">".to_owned()),
                        "quot" => Some("\"".to_owned()),
                        "apos" => Some("'".to_owned()),
                        _ => None,
                    }
                };
                if let Some(s) = resolved {
                    all_raw_text.push_str(&s);
                    if p.run_hidden {
                        if !s.trim().is_empty() {
                            p.hidden_stripped += 1;
                            total_hidden_stripped += 1;
                        }
                    } else {
                        p.text.push_str(&s);
                    }
                }
            }
            Ok(Event::End(ref e)) => {
                let qname = e.name();
                let name = local_name(qname.as_ref());
                if matches!(name, b"del" | b"delText" | b"moveFrom") {
                    skip_deleted_depth = skip_deleted_depth.saturating_sub(1);
                    continue;
                }
                if skip_deleted_depth > 0 {
                    continue;
                }

                match name {
                    b"t" => {
                        if let Some(p) = para_stack.last_mut() {
                            p.in_text_elem = false;
                        }
                    }
                    b"rPr" => {
                        if let Some(p) = para_stack.last_mut() {
                            p.in_rpr = false;
                        }
                    }
                    b"r" => {
                        if let Some(p) = para_stack.last_mut() {
                            p.in_run = false;
                            p.in_rpr = false;
                            p.run_hidden = false;
                            p.in_text_elem = false;
                        }
                    }
                    b"numPr" => {
                        if let Some(p) = para_stack.last_mut() {
                            p.in_num_pr = false;
                        }
                    }
                    b"pPr" => {
                        if let Some(p) = para_stack.last_mut() {
                            p.in_ppr = false;
                            p.in_num_pr = false;
                        }
                    }
                    b"p" => {
                        if let Some(finished) = para_stack.pop() {
                            let cleaned = finished.text.trim().to_owned();
                            if let Some(parent) = para_stack.last_mut() {
                                // Nested paragraph (e.g. inside `<w:txbxContent>`): propagate hidden
                                // count and append visible text separated cleanly without clobbering parent.
                                parent.hidden_stripped += finished.hidden_stripped;
                                if !cleaned.is_empty() {
                                    if !parent.text.is_empty() && !parent.text.ends_with([' ', '\n']) {
                                        parent.text.push(' ');
                                    }
                                    parent.text.push_str(&cleaned);
                                }
                            } else if table_depth >= 1 {
                                cur_table_hidden += finished.hidden_stripped;
                                if !cleaned.is_empty() {
                                    cur_cell_paras.push(cleaned);
                                }
                            } else if !cleaned.is_empty() {
                                if let Some(level) = finished.heading_level {
                                    blocks.push(DocxBlock::Heading {
                                        level: level.clamp(1, 6),
                                        text: cleaned.replace('\n', " "),
                                        hidden_stripped: finished.hidden_stripped,
                                    });
                                } else {
                                    let list_prefix = if let Some(ref nid) = finished.num_id {
                                        let lvl = finished.ilvl.unwrap_or(0).min(4);
                                        let indent = "  ".repeat(lvl as usize);
                                        let is_ordered = ordered_nums.get(nid).copied().unwrap_or(false);
                                        if is_ordered {
                                            let counter = ordered_counters.entry((nid.clone(), lvl)).or_insert(0);
                                            *counter += 1;
                                            Some(format!("{indent}{counter}. "))
                                        } else {
                                            Some(format!("{indent}- "))
                                        }
                                    } else {
                                        None
                                    };
                                    blocks.push(DocxBlock::Paragraph {
                                        text: cleaned,
                                        list_prefix,
                                        hidden_stripped: finished.hidden_stripped,
                                    });
                                }
                            } else if finished.hidden_stripped > 0
                                && let Some(last) = blocks.last_mut()
                            {
                                match last {
                                    DocxBlock::Heading { hidden_stripped, .. }
                                    | DocxBlock::Paragraph { hidden_stripped, .. }
                                    | DocxBlock::Table { hidden_stripped, .. } => {
                                        *hidden_stripped += finished.hidden_stripped;
                                    }
                                }
                            }
                        }
                    }
                    b"tc" if table_depth == 1 => {
                        let cell_text = cur_cell_paras
                            .iter()
                            .map(|p| p.replace('\n', " "))
                            .collect::<Vec<_>>()
                            .join(" ");
                        cur_row_cells.push(cell_text);
                        cur_cell_paras.clear();
                    }
                    b"tr" if table_depth == 1 => {
                        if cur_row_cells.iter().any(|c| !c.trim().is_empty()) {
                            cur_table_rows.push(std::mem::take(&mut cur_row_cells));
                        } else {
                            cur_row_cells.clear();
                        }
                    }
                    b"tbl" => {
                        if table_depth == 1 && !cur_table_rows.is_empty() {
                            blocks.push(DocxBlock::Table {
                                rows: std::mem::take(&mut cur_table_rows),
                                hidden_stripped: cur_table_hidden,
                            });
                        }
                        table_depth = table_depth.saturating_sub(1);
                    }
                    _ => {}
                }
            }
            Ok(Event::Eof) => break,
            Err(err) => {
                return Err((
                    ExtractionRiskFlag::CorruptDocument,
                    format!("malformed OOXML in word/document.xml: {err}"),
                ));
            }
            _ => {}
        }
    }

    Ok(ParsedDocumentXml {
        blocks,
        all_raw_text,
        hidden_text_stripped_count: total_hidden_stripped,
    })
}

struct SectionDraft {
    heading: Option<String>,
    markdown: String,
    hidden_stripped: usize,
}

fn group_blocks_into_sections(blocks: Vec<DocxBlock>) -> Vec<SectionDraft> {
    if blocks.is_empty() {
        return Vec::new();
    }

    let has_any_heading = blocks.iter().any(|b| matches!(b, DocxBlock::Heading { .. }));
    let mut sections: Vec<SectionDraft> = Vec::new();
    let mut cur_heading: Option<String> = None;
    let mut cur_parts: Vec<String> = Vec::new();
    let mut cur_hidden: usize = 0;

    let flush = |sections: &mut Vec<SectionDraft>,
                 heading: &mut Option<String>,
                 parts: &mut Vec<String>,
                 hidden: &mut usize| {
        if !parts.is_empty() {
            sections.push(SectionDraft {
                heading: heading.take(),
                markdown: parts.join("\n\n"),
                hidden_stripped: *hidden,
            });
            parts.clear();
            *hidden = 0;
        }
    };

    for block in blocks {
        match block {
            DocxBlock::Heading {
                level,
                text,
                hidden_stripped,
            } => {
                flush(&mut sections, &mut cur_heading, &mut cur_parts, &mut cur_hidden);
                cur_heading = Some(text.clone());
                cur_hidden += hidden_stripped;
                let hashes = "#".repeat(level.clamp(1, 6) as usize);
                cur_parts.push(format!("{hashes} {text}"));
            }
            DocxBlock::Paragraph {
                text,
                list_prefix,
                hidden_stripped,
            } => {
                if !has_any_heading && cur_parts.len() >= MAX_HEADINGLESS_BLOCKS_PER_SECTION {
                    flush(&mut sections, &mut cur_heading, &mut cur_parts, &mut cur_hidden);
                }
                cur_hidden += hidden_stripped;
                if let Some(prefix) = list_prefix {
                    cur_parts.push(format!("{prefix}{text}"));
                } else {
                    cur_parts.push(text);
                }
            }
            DocxBlock::Table { rows, hidden_stripped } => {
                if !has_any_heading && cur_parts.len() >= MAX_HEADINGLESS_BLOCKS_PER_SECTION {
                    flush(&mut sections, &mut cur_heading, &mut cur_parts, &mut cur_hidden);
                }
                cur_hidden += hidden_stripped;
                let table_md = render_gfm_table(&rows);
                if !table_md.is_empty() {
                    cur_parts.push(table_md);
                }
            }
        }
    }

    flush(&mut sections, &mut cur_heading, &mut cur_parts, &mut cur_hidden);
    sections
}

fn render_gfm_table(rows: &[Vec<String>]) -> String {
    if rows.is_empty() {
        return String::new();
    }
    let col_count = rows.iter().map(Vec::len).max().unwrap_or(0);
    if col_count == 0 {
        return String::new();
    }

    let format_row = |row: &[String]| -> String {
        let mut line = String::from("|");
        for col in 0..col_count {
            let cell = row.get(col).map(String::as_str).unwrap_or("");
            let escaped = cell.trim().replace('|', "\\|");
            line.push(' ');
            line.push_str(&escaped);
            line.push_str(" |");
        }
        line
    };

    let mut out = Vec::with_capacity(rows.len() + 1);
    out.push(format_row(&rows[0]));
    let mut sep = String::from("|");
    for _ in 0..col_count {
        sep.push_str(" --- |");
    }
    out.push(sep);
    for row in &rows[1..] {
        out.push(format_row(row));
    }
    out.join("\n")
}
