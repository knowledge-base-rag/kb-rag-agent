use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

use anyhow::Result;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use jiff::Timestamp;
use kb_sync::constants::MAX_ATTACHMENT_BYTES;
use kb_sync::ignore::IgnoreRules;
use kb_sync::mcp_contract::SourceLocator;
use kb_sync::paths::{detect_mime_type, is_allowed_attachment_mime, join_rel_path, normalize_rel_path};
use kb_sync::protocol::{FileKind, IndexUpdateSummary, MAX_HEARTBEAT_INDEX_UPDATES, generate_update_event_id};
use kb_sync::tunnel::{
    ReadAssetResult, ReadFileResult, SEARCH_FILTERS_APPLIED_METADATA_KEY, TunnelErrorPayload, TunnelFileSummary,
    TunnelFrontmatterFilter, TunnelHeading, TunnelLinkInfo, TunnelParseWarning, TunnelPayload, TunnelReadNoteHeading,
    TunnelReadNoteOutlink, TunnelReadNoteResult, TunnelRequest, TunnelRequestEnvelope, TunnelResponse, TunnelScope,
    TunnelToolResult, VaultTreeResult, stable_file_id,
};
use kb_vault::{
    ExtractedLink, GrepFileRef, GrepOptions, HeadingSpan, LinkKind, LinkResolver, ParsedNote, VaultMapEntry,
    build_vault_map, grep_text_refs, is_compound_identifier, normalize_t2s_into, parse_markdown,
    strip_cjk_question_boilerplate, token_matches_line, tokenize_bilingual_with_dups, tokenize_line_set,
};
pub use kb_vault::{normalize_t2s, tokenize_bilingual};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::{Notify, watch};
use tracing::{debug, info, warn};

use crate::adaptation::{ADAPTATION_HUB_BOOST_MAX, VaultAdaptationState, vault_adaptation_fingerprint_from_pairs};
use crate::client::AGENT_VERSION;
use crate::config::{
    IngestMode, VaultMount, clean_canonical_vault_path, validate_mount_names, validate_non_overlapping_canonical_roots,
};
pub use crate::embeddings::DEFAULT_EMBEDDINGS_MIN_COSINE;
use crate::embeddings::{
    ChunkingOptions, DEFAULT_EMBED_BATCH_SIZE, DEFAULT_QUERY_EMBED_TIMEOUT, EmbeddingProvider, NoteChunk,
    QuantizedVector, VectorDiskCache, chunk_markdown_note, default_min_cosine_for_model, dot_f32_i8,
    quantize_unit_vector,
};
use crate::ingest::audit::PageTrustStatus;
use crate::ingest::cache::IngestDiskCache;
use crate::ingest::{
    collect_note_extraction_warnings, extract_or_load_cached_auto_verified, is_ingestable_doc_path,
    is_non_factual_ingest_line, requires_source_freshness_check, resolve_source_locator, verify_source_freshness,
};
use crate::query::{
    DateBoundKind, compare_optional_fm_sort, extract_note_date_ts, format_compact_frontmatter,
    is_superseded_only_after_as_of, lookup_frontmatter_key, matches_as_of_filter_with_strict,
    matches_frontmatter_filter, matches_tag_boolean_filters, parse_as_of_cutoff_with_strict, parse_flexible_timestamp,
    validate_frontmatter_filter,
};
#[cfg(test)]
use crate::scanner::scan_vault_for_index;
use crate::scanner::{
    CachedScanMeta, FileStamp, FrontmatterGate, ScanError, ScannedFileStatus, detect_case_collisions,
    normalize_line_endings, scan_mount_for_index,
};

const BM25_K1: f64 = 0.9;
const BM25_B: f64 = 0.55;
const MAX_SNIPPET_CHARS: usize = 160;
const MAX_CONTEXT_NEIGHBOR_CHARS: usize = 90;
const MAX_WINDOW_LINES: usize = 5;
const MAX_WINDOW_CHARS: usize = 380;
const MAX_SEARCH_LIMIT: u32 = 40;
const MAX_MCP_SEARCH_LIMIT: u32 = 20;
const DEFAULT_MCP_SEARCH_LIMIT: u32 = 8;
const DEFAULT_VERIFIED_READ_LINES: u32 = 100;
const MAX_VERIFIED_READ_LINES: u32 = 200;
const MAX_SEARCH_RESULT_BYTES: usize = 16_000;
const MAX_QUERY_RESULT_BYTES: usize = 16_000;
const MAX_PEEK_PATHS: usize = 15;
const MAX_PENDING_INDEX_UPDATES: usize = MAX_HEARTBEAT_INDEX_UPDATES;
const MAX_PEEK_RESULT_BYTES: usize = 16_000;
const MAX_PEEK_OUTLINKS: usize = 8;
const MAX_PEEK_HEADINGS: usize = 20;
const MAX_PEEK_FM_FIELDS: usize = 16;
const MAX_SEARCH_HIT_OUTLINKS: usize = 4;
const MAX_SEARCH_OUTLINK_CHAIN_DEPTH: usize = 3;
const MAX_SEARCH_CHAIN_BRANCH_DEGREE: usize = 2;
const MAX_READ_NOTE_OUTLINKS: usize = 20;
const MAX_READ_NOTE_HEADINGS: usize = 25;
const PPR_MAX_SEEDS: usize = 6;
const PPR_ITERATIONS: usize = 12;
const PPR_DAMPING: f64 = 0.60;
const PPR_OUTLINK_WEIGHT: f64 = 1.0;
const PPR_BACKLINK_WEIGHT: f64 = 0.65;
const PPR_MIN_ACTIVE_MASS: f64 = 1e-5;
const PPR_MAX_FRONTIER: usize = 512;
const PPR_MIN_RESULT_SCORE: f64 = 0.015;
const PPR_MAX_RESULTS: usize = 5;
/// Maximum total multiplicative link-authority + query-PPR boost on primary BM25 hits (`+35%`),
/// strictly bounded so irrelevant high-degree hub notes cannot crowd out genuinely matching notes.
const PRIMARY_LINK_BOOST_MAX: f64 = 0.35;
/// Tighter multiplicative link-authority cap for post-RRF hybrid semantic scores (`+8%`), whose
/// rank-reciprocal scores (`1 / (RRF_K + rank)`) have a compressed dynamic range.
const PRIMARY_RRF_LINK_BOOST_MAX: f64 = 0.08;
/// Maximum contribution from filtered distinct inbound link degree (`+15%`, log-saturated).
const PRIMARY_INBOUND_AUTH_WEIGHT: f64 = 0.15;
/// Distinct filtered inbound link count at which static inbound authority saturates.
const PRIMARY_INBOUND_AUTH_SATURATION: f64 = 20.0;
/// Maximum contribution from query-seeded PPR graph mass arriving from other notes (`+22%`).
const PRIMARY_PPR_MASS_WEIGHT: f64 = 0.22;
/// Half-saturation point for query-seeded graph PPR mass (`mass / (mass + half_sat)`).
const PRIMARY_PPR_HALF_SAT: f64 = 0.05;
/// Maximum length (chars) of a concise bold span or definition key prefix for definition-context boosts.
const MAX_DEFINITION_SPAN_CHARS: usize = 48;
/// Maximum whitespace-delimited word count of a concise bold span or definition key prefix.
const MAX_DEFINITION_SPAN_WORDS: usize = 5;

/// Relative cosine gap below the top semantic chunk allowed to enter RRF fusion.
const SEMANTIC_RELATIVE_GAP: f32 = 0.08;
/// Reciprocal Rank Fusion smoothing constant (`1 / (k + rank)`), tuned so top-ranked semantic
/// hits clearly outrank weak tail distractors while preserving smooth BM25+semantic fusion.
const RRF_K: f64 = 25.0;
/// Display scale factor applied to RRF scores so `[score={:.2}]` retains 2-decimal precision.
const RRF_SCORE_SCALE: f64 = 1000.0;
/// Maximum number of top semantic note candidates fused into RRF.
const SEMANTIC_MAX_CANDIDATE_NOTES: usize = 40;
/// Lexical IDF coverage below which a winning semantic chunk window overrides a weak lexical line.
const SEMANTIC_WINDOW_COVERAGE_OVERRIDE: f64 = 0.65;
/// Maximum byte length of a neighbor line that `best_matching_window` will absorb into `start_line..=end_line`
/// (prevents giant unwrapped haystack paragraphs from swallowing the matched line during `read_note`).
const MAX_NEIGHBOR_CONTEXT_LINE_BYTES: usize = 600;

#[derive(Debug, Clone)]
struct ResolvedMount {
    name: String,
    configured_root: PathBuf,
    canonical_root: PathBuf,
    ignore_rules: IgnoreRules,
}

impl ResolvedMount {
    fn from_configured(mount: &VaultMount) -> Self {
        Self {
            name: mount.name.clone(),
            configured_root: mount.path.clone(),
            canonical_root: mount.path.clone(),
            ignore_rules: IgnoreRules::default_rules(),
        }
    }

    fn as_vault_mount(&self) -> VaultMount {
        VaultMount {
            name: self.name.clone(),
            path: self.configured_root.clone(),
        }
    }

    fn display_label(&self) -> String {
        if self.name.is_empty() {
            format!("vault root '{}'", self.configured_root.display())
        } else {
            format!("mount '{}' ('{}')", self.name, self.configured_root.display())
        }
    }

    fn local_rel_path<'a>(&self, virtual_rel_path: &'a str) -> Option<&'a str> {
        if self.name.is_empty() {
            Some(virtual_rel_path)
        } else {
            virtual_rel_path
                .strip_prefix(self.name.as_str())
                .and_then(|rest| rest.strip_prefix('/'))
        }
    }

    fn virtual_rel_path(&self, local_rel_path: &str) -> String {
        if self.name.is_empty() {
            local_rel_path.to_owned()
        } else {
            format!("{}/{local_rel_path}", self.name)
        }
    }
}

#[derive(Debug, Clone)]
struct IndexedNote {
    mount_idx: usize,
    file_id: i64,
    rel_path: String,
    rel_path_norm: String,
    stem_spaced: String,
    abs_path: PathBuf,
    title: String,
    title_norm: String,
    aliases: Vec<String>,
    aliases_norm: Vec<String>,
    tags: Vec<String>,
    frontmatter: Value,
    frontmatter_end_line: u32,
    status_multiplier: f64,
    outline: Vec<HeadingSpan>,
    extracted_links: Vec<ExtractedLink>,
    note_parse_warnings: Vec<TunnelParseWarning>,
    content: String,
    content_hash: String,
    size_bytes: u64,
    line_count: u32,
    updated_at: Option<Timestamp>,
    is_virtual_ingested: bool,
    has_source_provenance: bool,
    has_ascii_folding_non_ascii: bool,
    has_non_factual_ingest_lines: bool,
}

impl IndexedNote {
    #[allow(clippy::too_many_arguments)]
    fn from_parsed(
        mount_idx: usize,
        file_id: i64,
        rel_path: String,
        abs_path: PathBuf,
        parsed: ParsedNote,
        content_hash: String,
        size_bytes: u64,
        updated_at: Option<Timestamp>,
    ) -> Self {
        Self::from_parsed_with_kind(
            mount_idx,
            file_id,
            rel_path,
            abs_path,
            parsed,
            content_hash,
            size_bytes,
            updated_at,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn from_parsed_with_kind(
        mount_idx: usize,
        file_id: i64,
        rel_path: String,
        abs_path: PathBuf,
        parsed: ParsedNote,
        content_hash: String,
        size_bytes: u64,
        updated_at: Option<Timestamp>,
        is_virtual_ingested: bool,
    ) -> Self {
        let rel_path_norm = normalize_t2s(&rel_path);
        let stem_spaced = normalize_stem_separators(normalized_file_stem(&rel_path_norm));
        let title_norm = normalize_t2s(&parsed.title);
        let aliases_norm = parsed.aliases.iter().map(|a| normalize_t2s(a)).collect();
        let status_multiplier = compute_status_ranking_multiplier(&parsed.frontmatter_json);
        let has_source_provenance =
            requires_source_freshness_check(&parsed.frontmatter_json, &parsed.normalized_markdown);
        let body_slice = body_for_search_slice(&parsed.normalized_markdown, parsed.frontmatter_end_line as u32);
        let has_ascii_folding_non_ascii = has_ascii_folding_non_ascii(body_slice);
        let has_non_factual_ingest_lines = is_virtual_ingested || body_slice.lines().any(is_non_factual_ingest_line);
        let note_parse_warnings = parsed
            .warnings
            .iter()
            .enumerate()
            .map(|(idx, w)| TunnelParseWarning {
                id: format!("parse-{file_id}-{idx}"),
                rel_path: rel_path.clone(),
                file_id: Some(file_id),
                warning_type: normalize_warning_type(&w.code),
                message: w.message.clone(),
                line: w.line_no.map(|n| n as u32),
            })
            .collect();

        Self {
            mount_idx,
            file_id,
            rel_path,
            rel_path_norm,
            stem_spaced,
            abs_path,
            title: parsed.title,
            title_norm,
            aliases: parsed.aliases,
            aliases_norm,
            tags: parsed.tags,
            frontmatter: parsed.frontmatter_json,
            frontmatter_end_line: parsed.frontmatter_end_line as u32,
            status_multiplier,
            outline: parsed.outline,
            extracted_links: parsed.links,
            note_parse_warnings,
            content: parsed.normalized_markdown,
            content_hash,
            size_bytes,
            line_count: parsed.line_count as u32,
            updated_at,
            is_virtual_ingested,
            has_source_provenance,
            has_ascii_folding_non_ascii,
            has_non_factual_ingest_lines,
        }
    }

    /// Zero-copy body slice (excluding leading YAML frontmatter lines), matching `ParsedNote::search_body_s`.
    fn body_for_search(&self) -> &str {
        body_for_search_slice(&self.content, self.frontmatter_end_line)
    }
}

fn body_for_search_slice(content: &str, frontmatter_end_line: u32) -> &str {
    if frontmatter_end_line == 0 {
        return content.trim();
    }
    let mut remaining = frontmatter_end_line;
    for (idx, b) in content.bytes().enumerate() {
        if b == b'\n' {
            remaining -= 1;
            if remaining == 0 {
                return content[idx + 1..].trim();
            }
        }
    }
    ""
}

#[derive(Debug, Clone)]
struct IndexedAttachment {
    mount_idx: usize,
    file_id: i64,
    rel_path: String,
    abs_path: PathBuf,
    title: String,
    mime_type: String,
    content_hash: String,
    size_bytes: u64,
    updated_at: Option<Timestamp>,
}

#[derive(Debug, Clone, Copy)]
enum FileRef {
    Note(usize),
    Attachment(usize),
}

#[derive(Debug, Clone)]
struct ResolvedLink {
    id: i64,
    src_note_slot: u32,
    src_path: String,
    src_file_id: i64,
    src_title: String,
    dst_note_slot: Option<u32>,
    dst_path: Option<String>,
    dst_file_id: Option<i64>,
    dst_title: Option<String>,
    raw_target: String,
    anchor: Option<String>,
    alias: Option<String>,
    line_no: u32,
}

#[derive(Debug, Default)]
struct Bm25Index {
    doc_count: usize,
    /// Robust median-based reference document length (harmonic midpoint for even `doc_count`)
    /// so outlier 400KB+ transcripts do not inflate length normalization for concise notes.
    ref_doc_len: f64,
    /// Deferred dirty flag so batch `add_doc`/`remove_doc` mutations inside `apply_delta`
    /// recompute `ref_doc_len` once via [`Self::refresh_ref_doc_len`] instead of per document.
    ref_doc_len_dirty: bool,
    /// Indexed by note slot (`doc_idx`). Vacant slots hold `0.0`.
    doc_lens: Vec<f64>,
    /// token -> Vec<(note_slot, weighted_tf)>
    ///
    /// Term weights are exact half-integers (`4.0, 2.0, 2.5, 3.5, 1.0`), so `f32` preserves exact
    /// sums up to `8,388,608` while halving posting-list memory compared to `(usize, f64)`.
    postings: HashMap<String, Vec<(u32, f32)>>,
}

/// Minimum normalized length ratio (`dl / ref_doc_len`) applied in BM25 so tiny stub/template
/// notes cannot unfairly outrank substantive documents with higher term frequency, while
/// preserving full length-normalization pressure on giant 400KB+ transcripts.
const BM25_MIN_LEN_RATIO: f64 = 0.75;

fn compute_ref_doc_len(doc_lens: &[f64]) -> f64 {
    let mut live: Vec<f64> = doc_lens.iter().copied().filter(|&len| len > 0.0).collect();
    let n = live.len();
    if n == 0 {
        return 0.0;
    }
    if n == 1 {
        return live[0].max(1.0);
    }
    let mid = n / 2;
    let (_, hi_ref, _) = live.select_nth_unstable_by(mid, f64::total_cmp);
    let hi = *hi_ref;
    let ref_len = if n % 2 == 1 {
        hi
    } else {
        let lo = live[..mid].iter().copied().fold(f64::NEG_INFINITY, f64::max);
        // Harmonic mean of the two middle elements prevents a 50/50 split with a 400KB+
        // transcript from dragging the reference length up by 100x while staying close to
        // the arithmetic midpoint for similar-length notes.
        if lo > 0.0 && hi > 0.0 {
            (2.0 * lo * hi) / (lo + hi)
        } else {
            0.5 * (lo + hi)
        }
    };
    ref_len.max(1.0)
}

fn compute_note_terms(note: &IndexedNote) -> (f64, HashMap<String, f32>) {
    let mut tf_map: HashMap<String, f32> = HashMap::new();
    let mut doc_len = 0.0_f64;

    for tok in tokenize_bilingual_with_dups(&note.title_norm) {
        *tf_map.entry(tok).or_insert(0.0) += 4.0;
        doc_len += 1.0;
    }

    for tok in tokenize_bilingual_with_dups(&note.rel_path_norm) {
        *tf_map.entry(tok).or_insert(0.0) += 2.0;
        doc_len += 0.5;
    }

    for heading in &note.outline {
        let h_norm = normalize_t2s(&heading.text);
        for tok in tokenize_bilingual_with_dups(&h_norm) {
            *tf_map.entry(tok).or_insert(0.0) += 2.5;
            doc_len += 1.0;
        }
    }

    for a_norm in &note.aliases_norm {
        for tok in tokenize_bilingual_with_dups(a_norm) {
            *tf_map.entry(tok).or_insert(0.0) += 3.5;
            doc_len += 1.0;
        }
    }

    for tag in &note.tags {
        let t_norm = normalize_t2s(tag);
        for tok in tokenize_bilingual_with_dups(&t_norm) {
            *tf_map.entry(tok).or_insert(0.0) += 2.5;
            doc_len += 1.0;
        }
    }

    // Index body only (excluding YAML frontmatter lines and non-factual abstention stubs/anchors)
    // so metadata keys and unverified-page abstention markers never pollute body TF or search snippets.
    let body = note.body_for_search();
    for line in body.lines() {
        if is_non_factual_ingest_line(line) {
            continue;
        }
        let line_norm = normalize_t2s(line);
        for tok in tokenize_bilingual_with_dups(&line_norm) {
            *tf_map.entry(tok).or_insert(0.0) += 1.0;
            doc_len += 1.0;
        }
    }

    // Boost concise Markdown key-value attribute values (e.g. Obsidian inline properties / spec rows
    // like `- Region: sa-east-1` or `- 主区域：ap-east-1`, outside fences, HTML comments, and blockquotes)
    // so primary declared attributes outrank passing mentions inside long prose cross-references.
    let mut tracker = MarkdownBodyLineTracker::default();
    for line in body.lines() {
        let trimmed = line.trim();
        if !tracker.next_line_is_plain_body(trimmed) {
            continue;
        }
        if !trimmed.contains(':') && !trimmed.contains('：') {
            continue;
        }
        if let Some(val) = extract_concise_kv_value(trimmed) {
            let val_norm = normalize_t2s(val);
            let val_tokens = tokenize_bilingual_with_dups(&val_norm);
            if val_tokens.len() <= 8 {
                for tok in val_tokens {
                    *tf_map.entry(tok).or_insert(0.0) += 3.5;
                }
            }
        }
    }

    (doc_len.max(1.0), tf_map)
}

/// Extracts the value portion of a concise Markdown key-value attribute line
/// (e.g. `- Primary Region: \`sa-east-1\``, `- 主区域：\`ap-east-1\``, `**Owner**: Platform`),
/// returning `None` for prose sentences, multi-item lists, headings, tables, or blockquotes.
fn extract_concise_kv_value(trimmed: &str) -> Option<&str> {
    if trimmed.is_empty()
        || trimmed.starts_with('#')
        || trimmed.starts_with('>')
        || trimmed.starts_with('|')
        || trimmed == "---"
    {
        return None;
    }

    let rest = if let Some(s) = trimmed
        .strip_prefix("- ")
        .or_else(|| trimmed.strip_prefix("* "))
        .or_else(|| trimmed.strip_prefix("+ "))
    {
        s.trim_start()
    } else {
        trimmed
    };

    let mut sep_pos: Option<(usize, usize)> = None;
    for (idx, ch) in rest.char_indices() {
        if ch == ':' {
            if rest[idx + 1..].starts_with("//") {
                continue;
            }
            sep_pos = Some((idx, 1));
            break;
        }
        if ch == '：' {
            sep_pos = Some((idx, ch.len_utf8()));
            break;
        }
    }
    let (pos, sep_len) = sep_pos?;
    let raw_key = rest[..pos].trim().trim_matches(['*', '_', '`']);
    if raw_key.is_empty() || raw_key.chars().count() > 40 || raw_key.split_whitespace().count() > 6 {
        return None;
    }

    let raw_val = rest[pos + sep_len..]
        .trim()
        .trim_end_matches(['.', '。', ';', '；'])
        .trim()
        .trim_matches(['`', '*', '_', '"', '\'']);
    if raw_val.is_empty() || raw_val.chars().count() > 40 {
        return None;
    }
    if raw_val.contains(" / ") || raw_val.contains([',', '，', ';', '；', '。']) {
        return None;
    }
    if raw_val.split_whitespace().count() > 3 {
        return None;
    }

    Some(raw_val)
}

impl Bm25Index {
    fn build(notes: &[Option<IndexedNote>]) -> Self {
        let mut doc_count = 0usize;
        let mut doc_lens = vec![0.0_f64; notes.len()];
        let mut postings: HashMap<String, Vec<(u32, f32)>> = HashMap::new();

        for (doc_idx, slot) in notes.iter().enumerate() {
            let Some(note) = slot.as_ref() else {
                continue;
            };
            let (effective_len, tf_map) = compute_note_terms(note);
            doc_lens[doc_idx] = effective_len;
            doc_count += 1;

            let doc_id = doc_idx as u32;
            for (tok, tf) in tf_map {
                postings.entry(tok).or_default().push((doc_id, tf));
            }
        }

        if doc_count == 0 {
            return Self::default();
        }

        for list in postings.values_mut() {
            list.shrink_to_fit();
        }
        postings.shrink_to_fit();

        let ref_doc_len = compute_ref_doc_len(&doc_lens);
        Self {
            doc_count,
            ref_doc_len,
            ref_doc_len_dirty: false,
            doc_lens,
            postings,
        }
    }

    fn refresh_ref_doc_len(&mut self) {
        if self.ref_doc_len_dirty {
            self.ref_doc_len = compute_ref_doc_len(&self.doc_lens);
            self.ref_doc_len_dirty = false;
        }
    }

    fn remove_doc(&mut self, doc_idx: usize, old_note: &IndexedNote) {
        if doc_idx >= self.doc_lens.len() || self.doc_count == 0 {
            return;
        }
        let stored_len = self.doc_lens[doc_idx];
        if stored_len == 0.0 {
            return;
        }
        let (_len, old_tf_map) = compute_note_terms(old_note);
        let target_id = doc_idx as u32;
        for tok in old_tf_map.keys() {
            let mut remove_key = false;
            if let Some(list) = self.postings.get_mut(tok) {
                if let Some(pos) = list.iter().position(|&(id, _)| id == target_id) {
                    list.swap_remove(pos);
                }
                if list.is_empty() {
                    remove_key = true;
                }
            }
            if remove_key {
                self.postings.remove(tok);
            }
        }

        self.doc_lens[doc_idx] = 0.0;
        self.doc_count = self.doc_count.saturating_sub(1);
        self.ref_doc_len_dirty = true;
    }

    fn add_doc(&mut self, doc_idx: usize, note: &IndexedNote) {
        let (effective_len, tf_map) = compute_note_terms(note);
        if doc_idx >= self.doc_lens.len() {
            self.doc_lens.resize(doc_idx + 1, 0.0);
        }
        self.doc_lens[doc_idx] = effective_len;
        self.doc_count += 1;
        self.ref_doc_len_dirty = true;

        let doc_id = doc_idx as u32;
        for (tok, tf) in tf_map {
            self.postings.entry(tok).or_default().push((doc_id, tf));
        }
    }

    fn has_postings(&self, tok: &str) -> bool {
        self.postings.get(tok).is_some_and(|p| !p.is_empty())
    }

    /// Returns `(per_doc_scores, total_query_idf)` where each entry is `(bm25_score, matched_idf, matched_primary_count)`.
    /// `matched_primary_count` counts how many distinct primary query tokens (`weight >= 0.99`) matched the document,
    /// both preventing redundant sub-tokens of an already-indexed atomic identifier (e.g. `cr`/`019` from `CR-019`)
    /// from OR-flooding unrelated notes and allowing exact-literal body scanning to skip partial matches in O(1).
    fn score_query_weighted(&self, weighted_tokens: &[(String, f64)]) -> (Vec<(f64, f64, u32)>, f64) {
        if self.doc_count == 0 || weighted_tokens.is_empty() {
            return (Vec::new(), 0.0);
        }

        let mut scores = vec![(0.0_f64, 0.0_f64, 0_u32); self.doc_lens.len()];
        let mut total_query_idf = 0.0_f64;
        let n = self.doc_count as f64;
        let ref_doc_len = self.ref_doc_len.max(1.0);
        for (tok, q_weight) in weighted_tokens {
            let weight = *q_weight;
            if weight <= 0.0 {
                continue;
            }
            let is_primary = weight >= 0.99;
            let Some(posting_list) = self.postings.get(tok) else {
                // Count unmatched query tokens in the coverage denominator so missing rare terms
                // still lower IDF coverage for partial matches.
                let miss_idf = ((n + 0.5) / 0.5 + 1.0).ln();
                total_query_idf += weight * miss_idf;
                continue;
            };
            let df = posting_list.len() as f64;
            let idf = ((n - df + 0.5) / (df + 0.5) + 1.0).ln();
            let weighted_idf = weight * idf;
            total_query_idf += weighted_idf;

            for &(doc_idx_u32, tf_f32) in posting_list {
                let doc_idx = doc_idx_u32 as usize;
                let tf = f64::from(tf_f32);
                let dl = self.doc_lens[doc_idx];
                let len_ratio = (dl / ref_doc_len).max(BM25_MIN_LEN_RATIO);
                let denom = tf + BM25_K1 * (1.0 - BM25_B + BM25_B * len_ratio);
                let term_score = weighted_idf * ((tf * (BM25_K1 + 1.0)) / denom);
                let entry = &mut scores[doc_idx];
                entry.0 += term_score;
                entry.1 += weighted_idf;
                if is_primary {
                    entry.2 = entry.2.saturating_add(1);
                }
            }
        }

        (scores, total_query_idf)
    }

    fn idf(&self, tok: &str) -> f64 {
        if self.doc_count == 0 {
            return 1.0;
        }
        let n = self.doc_count as f64;
        let df = self.postings.get(tok).map_or(0.0, |p| p.len() as f64);
        ((n - df + 0.5) / (df + 0.5) + 1.0).ln().max(0.25)
    }
}

#[derive(Debug, Clone)]
struct VectorChunkEntry {
    note_slot: usize,
    chunk_blake3: [u8; 32],
    start_line: u32,
    end_line: u32,
    heading_path: Option<String>,
    scale: f32,
}

#[derive(Debug, Clone)]
struct SemanticChunkMatch {
    cosine: f32,
    start_line: u32,
    end_line: u32,
    heading_path: Option<String>,
}

/// Compact in-memory scalar-`i8` vector index stored strictly on `kb-rag-agent`.
///
/// Allocates zero heap memory when embeddings are disabled.
#[derive(Debug, Default)]
struct VectorIndex {
    model_id: String,
    dims: usize,
    entries: Vec<VectorChunkEntry>,
    /// Contiguous flat `i8` matrix (`entries.len() * dims` bytes).
    vectors: Vec<i8>,
    /// `note_slot -> (rel_path, content_hash)` for notes whose chunks are currently indexed.
    indexed_note_keys: HashMap<usize, (String, String)>,
}

impl VectorIndex {
    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn dims(&self) -> usize {
        self.dims
    }

    fn chunk_count(&self) -> usize {
        self.entries.len()
    }

    fn note_count(&self) -> usize {
        self.indexed_note_keys.len()
    }

    fn clear(&mut self) {
        self.model_id.clear();
        self.dims = 0;
        self.entries.clear();
        self.vectors.clear();
        self.indexed_note_keys.clear();
    }

    fn evict_note(&mut self, slot: usize) {
        if self.indexed_note_keys.remove(&slot).is_none() {
            return;
        }
        if self.entries.is_empty() || self.dims == 0 {
            return;
        }
        let dims = self.dims;
        let mut write_idx = 0usize;
        for read_idx in 0..self.entries.len() {
            if self.entries[read_idx].note_slot == slot {
                continue;
            }
            if write_idx != read_idx {
                self.entries.swap(write_idx, read_idx);
                let src_start = read_idx * dims;
                let dst_start = write_idx * dims;
                self.vectors.copy_within(src_start..src_start + dims, dst_start);
            }
            write_idx += 1;
        }
        self.entries.truncate(write_idx);
        self.vectors.truncate(write_idx * dims);
    }

    fn remap_slots(&mut self, slot_map: &[Option<usize>]) {
        if self.entries.is_empty() && self.indexed_note_keys.is_empty() {
            return;
        }
        let dims = self.dims;
        let mut new_keys = HashMap::with_capacity(self.indexed_note_keys.len());
        for (old_slot, key) in self.indexed_note_keys.drain() {
            if let Some(Some(new_slot)) = slot_map.get(old_slot) {
                new_keys.insert(*new_slot, key);
            }
        }
        self.indexed_note_keys = new_keys;

        if dims == 0 {
            self.entries.clear();
            self.vectors.clear();
            return;
        }
        let mut write_idx = 0usize;
        for read_idx in 0..self.entries.len() {
            let old_slot = self.entries[read_idx].note_slot;
            let Some(Some(new_slot)) = slot_map.get(old_slot) else {
                continue;
            };
            self.entries[read_idx].note_slot = *new_slot;
            if write_idx != read_idx {
                self.entries.swap(write_idx, read_idx);
                let src_start = read_idx * dims;
                let dst_start = write_idx * dims;
                self.vectors.copy_within(src_start..src_start + dims, dst_start);
            }
            write_idx += 1;
        }
        self.entries.truncate(write_idx);
        self.vectors.truncate(write_idx * dims);
    }

    fn apply_batch(
        &mut self,
        model_id: &str,
        dims: usize,
        updates: Vec<EmbeddedNoteVectors>,
        live_notes: &[Option<IndexedNote>],
    ) -> usize {
        if dims == 0 {
            return 0;
        }
        if self.model_id != model_id || (self.dims != 0 && self.dims != dims) {
            self.clear();
            self.model_id = model_id.to_owned();
            self.dims = dims;
        } else if self.dims == 0 {
            self.model_id = model_id.to_owned();
            self.dims = dims;
        }

        let mut applied_notes = 0usize;
        for note_update in updates {
            let Some(live_note) = live_notes.get(note_update.note_slot).and_then(Option::as_ref) else {
                continue;
            };
            if live_note.rel_path != note_update.rel_path || live_note.content_hash != note_update.content_hash {
                continue;
            }
            self.evict_note(note_update.note_slot);
            for chunk in note_update.chunks {
                if chunk.vector.values.len() != dims {
                    continue;
                }
                self.vectors.extend_from_slice(&chunk.vector.values);
                self.entries.push(VectorChunkEntry {
                    note_slot: note_update.note_slot,
                    chunk_blake3: chunk.chunk_blake3,
                    start_line: chunk.start_line,
                    end_line: chunk.end_line,
                    heading_path: chunk.heading_path,
                    scale: chunk.vector.scale,
                });
            }
            self.indexed_note_keys
                .insert(note_update.note_slot, (note_update.rel_path, note_update.content_hash));
            applied_notes += 1;
        }
        applied_notes
    }
}

/// Chunked work snapshot extracted for one allowed note under a brief read lock.
#[derive(Debug, Clone)]
pub struct PendingNoteChunks {
    pub note_slot: usize,
    pub rel_path: String,
    pub content_hash: String,
    pub chunks: Vec<NoteChunk>,
}

/// Lock-free snapshot of un-embedded notes extracted from [`LocalVaultIndex`].
#[derive(Debug, Clone)]
pub struct PendingEmbeddingWork {
    pub model_id: String,
    pub notes: Vec<PendingNoteChunks>,
    pub all_live_hashes: HashSet<[u8; 32]>,
    pub already_indexed_notes: usize,
}

#[derive(Debug, Clone)]
pub struct EmbeddedChunkVector {
    pub chunk_blake3: [u8; 32],
    pub start_line: u32,
    pub end_line: u32,
    pub heading_path: Option<String>,
    pub vector: QuantizedVector,
}

#[derive(Debug, Clone)]
pub struct EmbeddedNoteVectors {
    pub note_slot: usize,
    pub rel_path: String,
    pub content_hash: String,
    pub chunks: Vec<EmbeddedChunkVector>,
}

/// Completed batch of scalar-`i8` quantized note vectors ready to swap into [`LocalVaultIndex`].
#[derive(Debug, Clone)]
pub struct EmbeddedWorkBatch {
    pub model_id: String,
    pub dims: usize,
    pub notes: Vec<EmbeddedNoteVectors>,
    pub cache_hits: usize,
    pub freshly_embedded: usize,
    pub cache_pruned: usize,
}

/// Summary returned after one background or synchronous embedding pass.
#[derive(Debug, Clone, Default)]
pub struct EmbeddingSyncReport {
    pub notes_applied: usize,
    pub cache_hits: usize,
    pub freshly_embedded: usize,
    pub cache_pruned: usize,
    pub total_chunks: usize,
    pub dims: usize,
}

/// Runtime handle for client-side embeddings attached to [`SharedVaultIndex`].
#[derive(Clone)]
pub struct EmbeddingRuntime {
    pub provider: Arc<dyn EmbeddingProvider>,
    pub cache_dir: Option<PathBuf>,
    pub min_cosine: f32,
    pub query_timeout: Duration,
}

impl EmbeddingRuntime {
    #[must_use]
    pub fn new(provider: Arc<dyn EmbeddingProvider>, cache_dir: Option<PathBuf>, min_cosine: Option<f32>) -> Self {
        let resolved_min_cosine = min_cosine
            .filter(|v| v.is_finite())
            .unwrap_or_else(|| default_min_cosine_for_model(provider.model_id()))
            .clamp(0.0, 1.0);
        Self {
            provider,
            cache_dir,
            min_cosine: resolved_min_cosine,
            query_timeout: DEFAULT_QUERY_EMBED_TIMEOUT,
        }
    }
}

async fn persist_disk_cache_blocking(cache: VectorDiskCache, dir: PathBuf, model_id: String) {
    let dir_log = dir.clone();
    let model_log = model_id.clone();
    match tokio::task::spawn_blocking(move || cache.save_atomic(&dir, &model_id)).await {
        Ok(Ok(_)) => {}
        Ok(Err(err)) => {
            warn!(
                cache_dir = %dir_log.display(),
                model = %model_log,
                error = %err,
                "failed to persist local vector cache; continuing with in-memory vectors"
            );
        }
        Err(err) => {
            warn!(
                cache_dir = %dir_log.display(),
                model = %model_log,
                error = %err,
                "local vector cache persistence task panicked"
            );
        }
    }
}

/// Embed all pending note chunks outside any [`LocalVaultIndex`] lock, consulting and updating
/// the vector-only `0600` local disk cache (`<cache_dir>/<model_hash>.bin`).
///
/// Streams missing chunks to the provider in small batches (`DEFAULT_EMBED_BATCH_SIZE`) and
/// quantizes each batch immediately to scalar `i8` so large vaults never allocate an entire
/// corpus of `f32` vectors simultaneously in RAM. Disk cache I/O is offloaded to
/// `tokio::task::spawn_blocking`.
pub async fn embed_pending_work(
    mut work: PendingEmbeddingWork,
    provider: &dyn EmbeddingProvider,
    cache_dir: Option<&Path>,
) -> Result<EmbeddedWorkBatch> {
    let cache_key = provider.cache_key().into_owned();
    let loaded_cache = if let Some(dir) = cache_dir {
        let dir_owned = dir.to_path_buf();
        let cache_key_owned = cache_key.clone();
        tokio::task::spawn_blocking(move || VectorDiskCache::load(&dir_owned, &cache_key_owned))
            .await
            .ok()
            .flatten()
    } else {
        None
    };

    let expected_dims = provider.dims().filter(|&d| d > 0);
    let mut dims_reset = false;
    let mut disk_cache = match (loaded_cache, expected_dims) {
        (Some(cache), Some(exp)) if cache.dims() > 0 && cache.dims() != exp => {
            warn!(
                model = %cache_key,
                cached_dims = cache.dims(),
                provider_dims = exp,
                "discarding stale local vector cache after embedding dimension change"
            );
            dims_reset = true;
            VectorDiskCache::new(&cache_key, exp)
        }
        (Some(cache), _) => cache,
        (None, exp) => VectorDiskCache::new(&cache_key, exp.unwrap_or(0)),
    };

    // If we loaded a pre-existing cache whose dimensionality hasn't been confirmed against live
    // provider output yet, keep `contextual_text` on cache-hit chunks until the first live
    // `embed_passages` confirms dimensions match; if they differ, reset the cache and re-embed all chunks.
    let mut cache_dims_verified = disk_cache.dims() == 0 || expected_dims.is_some();
    let mut cache_hits = 0usize;
    let mut freshly_embedded = 0usize;

    'embed_pass: loop {
        let mut batch_hashes: Vec<[u8; 32]> = Vec::with_capacity(DEFAULT_EMBED_BATCH_SIZE);
        let mut batch_texts: Vec<String> = Vec::with_capacity(DEFAULT_EMBED_BATCH_SIZE);
        let mut queued_hashes: HashSet<[u8; 32]> = HashSet::new();
        let mut restart_for_dim_change = false;

        for note in &mut work.notes {
            for chunk in &mut note.chunks {
                if disk_cache.get(&chunk.chunk_blake3).is_some() {
                    if cache_dims_verified {
                        chunk.contextual_text.clear();
                        chunk.contextual_text.shrink_to_fit();
                    }
                    cache_hits += 1;
                    continue;
                }
                let text = std::mem::take(&mut chunk.contextual_text);
                if queued_hashes.insert(chunk.chunk_blake3) {
                    batch_hashes.push(chunk.chunk_blake3);
                    batch_texts.push(text);
                    if batch_texts.len() >= DEFAULT_EMBED_BATCH_SIZE {
                        let embedded = match provider.embed_passages(&batch_texts).await {
                            Ok(v) => v,
                            Err(err) => {
                                if freshly_embedded > 0
                                    && disk_cache.dims() > 0
                                    && let Some(dir) = cache_dir
                                {
                                    persist_disk_cache_blocking(disk_cache, dir.to_path_buf(), cache_key).await;
                                }
                                return Err(err);
                            }
                        };
                        let returned_dims = embedded.first().map_or(0, Vec::len);
                        if !cache_dims_verified
                            && returned_dims > 0
                            && disk_cache.dims() > 0
                            && returned_dims != disk_cache.dims()
                        {
                            warn!(
                                model = %cache_key,
                                cached_dims = disk_cache.dims(),
                                returned_dims,
                                "embedding server dimensionality changed; resetting stale local vector cache"
                            );
                            disk_cache = VectorDiskCache::new(&cache_key, returned_dims);
                            cache_hits = 0;
                            dims_reset = true;
                            restart_for_dim_change = true;
                        }
                        cache_dims_verified = true;
                        for (hash, vec) in batch_hashes.drain(..).zip(embedded) {
                            disk_cache.insert(hash, quantize_unit_vector(&vec));
                            freshly_embedded += 1;
                        }
                        batch_texts.clear();
                        if restart_for_dim_change {
                            break;
                        }
                    }
                }
            }
            if restart_for_dim_change {
                break;
            }
        }

        if restart_for_dim_change {
            continue 'embed_pass;
        }

        if !batch_texts.is_empty() {
            let embedded = match provider.embed_passages(&batch_texts).await {
                Ok(v) => v,
                Err(err) => {
                    if freshly_embedded > 0
                        && disk_cache.dims() > 0
                        && let Some(dir) = cache_dir
                    {
                        persist_disk_cache_blocking(disk_cache, dir.to_path_buf(), cache_key).await;
                    }
                    return Err(err);
                }
            };
            let returned_dims = embedded.first().map_or(0, Vec::len);
            if !cache_dims_verified && returned_dims > 0 && disk_cache.dims() > 0 && returned_dims != disk_cache.dims()
            {
                warn!(
                    model = %cache_key,
                    cached_dims = disk_cache.dims(),
                    returned_dims,
                    "embedding server dimensionality changed; resetting stale local vector cache"
                );
                disk_cache = VectorDiskCache::new(&cache_key, returned_dims);
                cache_hits = 0;
                dims_reset = true;
                restart_for_dim_change = true;
            }
            cache_dims_verified = true;
            for (hash, vec) in batch_hashes.drain(..).zip(embedded) {
                disk_cache.insert(hash, quantize_unit_vector(&vec));
                freshly_embedded += 1;
            }
            batch_texts.clear();
            if restart_for_dim_change {
                continue 'embed_pass;
            }
        }
        break;
    }

    let cache_pruned = disk_cache.retain_live_hashes(&work.all_live_hashes);

    let dims = disk_cache.dims();
    let mut notes_out = Vec::with_capacity(work.notes.len());
    for note in work.notes {
        let mut chunks_out = Vec::with_capacity(note.chunks.len());
        for chunk in note.chunks {
            if let Some(qv) = disk_cache.get(&chunk.chunk_blake3) {
                chunks_out.push(EmbeddedChunkVector {
                    chunk_blake3: chunk.chunk_blake3,
                    start_line: chunk.start_line,
                    end_line: chunk.end_line,
                    heading_path: chunk.heading_path,
                    vector: qv.clone(),
                });
            }
        }
        notes_out.push(EmbeddedNoteVectors {
            note_slot: note.note_slot,
            rel_path: note.rel_path,
            content_hash: note.content_hash,
            chunks: chunks_out,
        });
    }

    if let Some(dir) = cache_dir
        && dims > 0
        && (freshly_embedded > 0 || cache_pruned > 0 || dims_reset)
    {
        persist_disk_cache_blocking(disk_cache, dir.to_path_buf(), cache_key.clone()).await;
    }

    Ok(EmbeddedWorkBatch {
        model_id: cache_key,
        dims,
        notes: notes_out,
        cache_hits,
        freshly_embedded,
        cache_pruned,
    })
}

/// Pure-Rust in-memory vault index serving live on-demand tunnel RPCs directly from the client's disk.
pub struct LocalVaultIndex {
    mounts: Vec<ResolvedMount>,
    vault_revision: i64,
    vault_fingerprint: String,
    previously_loaded: bool,
    mount_error: Option<String>,
    last_scan_started_at: Option<SystemTime>,
    scan_cache: Arc<HashMap<String, CachedScanMeta>>,
    scan_warnings: Vec<String>,
    notes: Vec<Option<IndexedNote>>,
    free_note_slots: Vec<usize>,
    note_order: Vec<usize>,
    attachments: Vec<Option<IndexedAttachment>>,
    free_attachment_slots: Vec<usize>,
    attachment_order: Vec<usize>,
    path_to_ref: HashMap<String, FileRef>,
    id_to_ref: HashMap<i64, FileRef>,
    link_resolver: LinkResolver,
    mount_link_resolvers: Vec<LinkResolver>,
    outlinks_by_path: HashMap<String, Vec<Arc<ResolvedLink>>>,
    backlinks_by_path: HashMap<String, Vec<Arc<ResolvedLink>>>,
    incoming_counts: HashMap<String, usize>,
    outgoing_counts: HashMap<String, usize>,
    next_link_seq: i64,
    vault_map_md: String,
    tag_counts: BTreeMap<String, usize>,
    tags_summary: Vec<String>,
    parse_warnings: Vec<TunnelParseWarning>,
    total_bytes: u64,
    total_links: usize,
    dangling_links: usize,
    staged_note_count: u64,
    excluded_secret_count: u64,
    pending_index_updates: VecDeque<IndexUpdateSummary>,
    bm25: Bm25Index,
    vector_index: VectorIndex,
    ingest_mode: IngestMode,
    ingest_cache_dir: Option<PathBuf>,
    extra_exclude_globs: Vec<String>,
    ingest_extraction_warnings: BTreeMap<String, String>,
    as_of_no_mtime_fallback: bool,
    adaptation: Option<VaultAdaptationState>,
}

/// Borrowed optional structured metadata and point-in-time `as_of` filters for hybrid search.
#[derive(Debug, Clone, Copy, Default)]
pub struct SearchFilters<'a> {
    pub frontmatter: &'a [TunnelFrontmatterFilter],
    pub as_of: Option<&'a str>,
    pub as_of_field: Option<&'a str>,
    pub strict_as_of: bool,
}

impl SearchFilters<'_> {
    #[must_use]
    pub fn is_active(&self) -> bool {
        !self.frontmatter.is_empty() || self.as_of.is_some() || self.as_of_field.is_some() || self.strict_as_of
    }
}

/// Owned version of [`SearchFilters`] for crossing `spawn_blocking` boundaries in async MCP search.
#[derive(Debug, Clone, Default)]
pub struct OwnedSearchFilters {
    pub frontmatter: Vec<TunnelFrontmatterFilter>,
    pub as_of: Option<String>,
    pub as_of_field: Option<String>,
    pub strict_as_of: bool,
}

impl OwnedSearchFilters {
    #[must_use]
    pub fn as_borrowed(&self) -> SearchFilters<'_> {
        SearchFilters {
            frontmatter: &self.frontmatter,
            as_of: self.as_of.as_deref(),
            as_of_field: self.as_of_field.as_deref(),
            strict_as_of: self.strict_as_of,
        }
    }
}

fn validate_search_filters(
    filters: &SearchFilters<'_>,
    default_strict_as_of: bool,
) -> Result<Option<i64>, TunnelErrorPayload> {
    for pred in filters.frontmatter {
        if let Err(msg) = validate_frontmatter_filter(pred) {
            return Err(TunnelErrorPayload::new("invalid_args", msg));
        }
    }
    let effective_strict = filters.strict_as_of || (filters.as_of.is_some() && default_strict_as_of);
    parse_as_of_cutoff_with_strict(filters.as_of, filters.as_of_field, effective_strict)
        .map_err(|msg| TunnelErrorPayload::new("invalid_args", msg))
}

fn matches_metadata_and_as_of(
    note: &IndexedNote,
    frontmatter: &[TunnelFrontmatterFilter],
    as_of_cutoff: Option<i64>,
    as_of_field: Option<&str>,
    strict_as_of: bool,
) -> bool {
    for pred in frontmatter {
        if !matches_frontmatter_filter(&note.frontmatter, pred) {
            return false;
        }
    }
    if let Some(cutoff_ts) = as_of_cutoff
        && !matches_as_of_filter_with_strict(&note.frontmatter, note.updated_at, as_of_field, cutoff_ts, strict_as_of)
    {
        return false;
    }
    true
}

impl LocalVaultIndex {
    /// Scan and build a fresh in-memory index from a single legacy unprefixed `vault_root`.
    pub fn load(vault_root: &Path, previously_loaded: bool) -> Result<Self, ScanError> {
        let single = [VaultMount {
            name: String::new(),
            path: vault_root.to_path_buf(),
        }];
        Self::load_mounts(&single, previously_loaded)
    }

    /// Scan and build a fresh in-memory index across one or more [`VaultMount`] roots.
    ///
    /// Each mount maintains its own independent `(canonical_root, ignore_rules)` security boundary.
    pub fn load_mounts(mounts: &[VaultMount], previously_loaded: bool) -> Result<Self, ScanError> {
        Self::load_mounts_with_ingest(mounts, previously_loaded, IngestMode::Quarantine, None)
    }

    /// Scan and build a fresh in-memory index with an explicit [`IngestMode`] and optional local
    /// BLAKE3 ingest cache directory.
    pub fn load_mounts_with_ingest(
        mounts: &[VaultMount],
        previously_loaded: bool,
        ingest_mode: IngestMode,
        ingest_cache_dir: Option<PathBuf>,
    ) -> Result<Self, ScanError> {
        Self::load_mounts_with_options(mounts, previously_loaded, ingest_mode, ingest_cache_dir, Vec::new())
    }

    /// Scan and build a fresh in-memory index with explicit [`IngestMode`], optional local
    /// BLAKE3 ingest cache directory, and repeatable CLI/runtime `--exclude-glob` patterns
    /// (evaluated in-memory without writing `.kb-rag-ignore` inside mounted folders).
    pub fn load_mounts_with_options(
        mounts: &[VaultMount],
        previously_loaded: bool,
        ingest_mode: IngestMode,
        ingest_cache_dir: Option<PathBuf>,
        extra_exclude_globs: Vec<String>,
    ) -> Result<Self, ScanError> {
        let validated = validate_mount_names(mounts).map_err(|err| ScanError::MountUnavailable(err.to_string()))?;
        let resolved_mounts: Vec<ResolvedMount> = validated.iter().map(ResolvedMount::from_configured).collect();

        let mut index = Self {
            mounts: resolved_mounts,
            vault_revision: 0,
            vault_fingerprint: String::new(),
            previously_loaded,
            mount_error: None,
            last_scan_started_at: None,
            scan_cache: Arc::new(HashMap::new()),
            scan_warnings: Vec::new(),
            notes: Vec::new(),
            free_note_slots: Vec::new(),
            note_order: Vec::new(),
            attachments: Vec::new(),
            free_attachment_slots: Vec::new(),
            attachment_order: Vec::new(),
            path_to_ref: HashMap::new(),
            id_to_ref: HashMap::new(),
            link_resolver: LinkResolver::new(&[]),
            mount_link_resolvers: Vec::new(),
            outlinks_by_path: HashMap::new(),
            backlinks_by_path: HashMap::new(),
            incoming_counts: HashMap::new(),
            outgoing_counts: HashMap::new(),
            next_link_seq: 1,
            vault_map_md: String::new(),
            tag_counts: BTreeMap::new(),
            tags_summary: Vec::new(),
            parse_warnings: Vec::new(),
            total_bytes: 0,
            total_links: 0,
            dangling_links: 0,
            staged_note_count: 0,
            excluded_secret_count: 0,
            pending_index_updates: VecDeque::new(),
            bm25: Bm25Index::default(),
            vector_index: VectorIndex::default(),
            ingest_mode,
            ingest_cache_dir,
            extra_exclude_globs,
            ingest_extraction_warnings: BTreeMap::new(),
            as_of_no_mtime_fallback: false,
            adaptation: None,
        };

        index.reload_inner()?;
        Ok(index)
    }

    /// Configure default strict point-in-time `as_of` mode (fail closed without filesystem mtime fallback).
    pub fn set_as_of_no_mtime_fallback(&mut self, enabled: bool) {
        self.as_of_no_mtime_fallback = enabled;
    }

    /// Returns whether default `as_of` filtering disables filesystem mtime fallback.
    #[must_use]
    pub fn as_of_no_mtime_fallback(&self) -> bool {
        self.as_of_no_mtime_fallback
    }

    /// Attach or clear opt-in local-only vault adaptation state (strictly on-device; 0 B uploaded).
    pub fn set_adaptation(&mut self, adaptation: Option<VaultAdaptationState>) {
        self.adaptation = adaptation.filter(|a| a.enabled);
    }

    /// Inspect active local-only vault adaptation state, if enabled.
    #[must_use]
    pub fn adaptation(&self) -> Option<&VaultAdaptationState> {
        self.adaptation.as_ref().filter(|a| a.enabled)
    }

    /// Compute the stable local adaptation fingerprint for this index's canonicalized mounts.
    #[must_use]
    pub fn adaptation_fingerprint(&self) -> String {
        let pairs: Vec<(&str, &Path)> = self
            .mounts
            .iter()
            .map(|m| (m.name.as_str(), m.canonical_root.as_path()))
            .collect();
        vault_adaptation_fingerprint_from_pairs(&pairs)
    }

    /// Runtime `--exclude-glob` patterns active on this index.
    #[must_use]
    pub fn extra_exclude_globs(&self) -> &[String] {
        &self.extra_exclude_globs
    }

    fn configured_mounts(&self) -> Vec<VaultMount> {
        self.mounts.iter().map(ResolvedMount::as_vault_mount).collect()
    }

    /// Re-scan all mounted vault directories on disk and incrementally bump `vault_revision` if anything changed.
    ///
    /// If any mount disappears, records `mount_error` so callers immediately receive `mount_unavailable`.
    pub fn reload(&mut self) -> Result<bool, ScanError> {
        let started = Instant::now();
        let configured = self.configured_mounts();
        let prev_cache = Arc::clone(&self.scan_cache);
        let outcome = Self::prepare_reload_delta(
            &configured,
            self.previously_loaded,
            &self.vault_fingerprint,
            self.mount_error.is_some(),
            self.last_scan_started_at,
            &prev_cache,
            self.ingest_mode,
            self.ingest_cache_dir.as_deref(),
            &self.extra_exclude_globs,
        );
        drop(prev_cache);

        match outcome {
            Ok(ReloadDeltaOutcome::Unchanged {
                mounts,
                scan_started_at,
                refreshed_files,
                staged_note_count,
                excluded_secret_count,
            }) => {
                self.apply_unchanged(
                    mounts,
                    scan_started_at,
                    refreshed_files,
                    staged_note_count,
                    excluded_secret_count,
                );
                Ok(false)
            }
            Ok(ReloadDeltaOutcome::Changed(delta)) => {
                self.apply_delta(*delta, started.elapsed().as_millis() as u64);
                Ok(true)
            }
            Err(ScanError::MountUnavailable(reason)) => {
                self.mount_error = Some(reason.clone());
                Err(ScanError::MountUnavailable(reason))
            }
            Err(err) => Err(err),
        }
    }

    fn reload_inner(&mut self) -> Result<bool, ScanError> {
        let started = Instant::now();
        let configured = self.configured_mounts();
        let prev_cache = Arc::clone(&self.scan_cache);
        let outcome = Self::prepare_reload_delta(
            &configured,
            self.previously_loaded,
            &self.vault_fingerprint,
            self.mount_error.is_some(),
            self.last_scan_started_at,
            &prev_cache,
            self.ingest_mode,
            self.ingest_cache_dir.as_deref(),
            &self.extra_exclude_globs,
        )?;
        drop(prev_cache);

        match outcome {
            ReloadDeltaOutcome::Unchanged {
                mounts,
                scan_started_at,
                refreshed_files,
                staged_note_count,
                excluded_secret_count,
            } => {
                self.apply_unchanged(
                    mounts,
                    scan_started_at,
                    refreshed_files,
                    staged_note_count,
                    excluded_secret_count,
                );
                Ok(false)
            }
            ReloadDeltaOutcome::Changed(delta) => {
                self.apply_delta(*delta, started.elapsed().as_millis() as u64);
                Ok(true)
            }
        }
    }

    #[inline]
    fn note_at(&self, slot: usize) -> &IndexedNote {
        self.notes[slot].as_ref().expect("live note slot must be occupied")
    }

    #[inline]
    fn attachment_at(&self, slot: usize) -> &IndexedAttachment {
        self.attachments[slot]
            .as_ref()
            .expect("live attachment slot must be occupied")
    }

    fn live_notes_in_order(&self) -> impl Iterator<Item = (usize, &IndexedNote)> {
        self.note_order.iter().copied().map(|slot| (slot, self.note_at(slot)))
    }

    fn live_attachments_in_order(&self) -> impl Iterator<Item = (usize, &IndexedAttachment)> {
        self.attachment_order
            .iter()
            .copied()
            .map(|slot| (slot, self.attachment_at(slot)))
    }

    fn apply_unchanged(
        &mut self,
        mounts: Vec<ResolvedMount>,
        scan_started_at: SystemTime,
        refreshed_files: Vec<(String, PathBuf, Option<Timestamp>, FileStamp)>,
        staged_note_count: u64,
        excluded_secret_count: u64,
    ) {
        self.mounts = mounts;
        self.last_scan_started_at = Some(scan_started_at);
        self.staged_note_count = staged_note_count;
        self.excluded_secret_count = excluded_secret_count;
        if refreshed_files.is_empty() {
            return;
        }
        let scan_cache = Arc::make_mut(&mut self.scan_cache);
        for (rel_path, abs_path, remote_mtime, stamp) in refreshed_files {
            if let Some(meta) = scan_cache.get_mut(&rel_path) {
                meta.abs_path = abs_path.clone();
                meta.remote_mtime = remote_mtime;
                meta.stamp = stamp;
            }
            match self.path_to_ref.get(&rel_path).copied() {
                Some(FileRef::Note(slot)) => {
                    if let Some(note) = self.notes[slot].as_mut() {
                        note.abs_path = abs_path;
                        note.updated_at = remote_mtime;
                    }
                }
                Some(FileRef::Attachment(slot)) => {
                    if let Some(att) = self.attachments[slot].as_mut() {
                        att.abs_path = abs_path;
                        att.updated_at = remote_mtime;
                    }
                }
                None => {}
            }
        }
    }

    fn evict_live_file(&mut self, rel_path: &str, bulk_bm25: bool) -> bool {
        if let Some(fref) = self.path_to_ref.remove(rel_path) {
            match fref {
                FileRef::Note(slot) => {
                    if let Some(old_note) = self.notes[slot].take() {
                        self.id_to_ref.remove(&old_note.file_id);
                        self.total_bytes = self.total_bytes.saturating_sub(old_note.size_bytes);
                        decrement_tags(&mut self.tag_counts, &old_note.tags);
                        if !bulk_bm25 {
                            self.bm25.remove_doc(slot, &old_note);
                        }
                        self.vector_index.evict_note(slot);
                        self.free_note_slots.push(slot);
                        return true;
                    }
                }
                FileRef::Attachment(slot) => {
                    if let Some(old_att) = self.attachments[slot].take() {
                        self.id_to_ref.remove(&old_att.file_id);
                        self.total_bytes = self.total_bytes.saturating_sub(old_att.size_bytes);
                        self.free_attachment_slots.push(slot);
                        return true;
                    }
                }
            }
        }
        false
    }

    fn apply_delta(&mut self, delta: ReloadDelta, duration_ms: u64) {
        let was_empty = self.vault_revision == 0;
        let base_revision = self.vault_revision;

        self.mounts = delta.mounts;
        self.vault_revision += 1;
        let target_revision = self.vault_revision;
        self.vault_fingerprint = delta.vault_fingerprint;
        self.previously_loaded = true;
        self.mount_error = None;
        self.last_scan_started_at = Some(delta.scan_started_at);
        self.scan_warnings = delta.scan_warnings;
        self.staged_note_count = delta.staged_note_count;
        self.excluded_secret_count = delta.excluded_secret_count;

        let mut files_added: u32 = 0;
        let mut files_updated: u32 = 0;
        let mut files_deleted: u32 = 0;

        // Refresh metadata stamps for hash-matched unchanged files.
        {
            let scan_cache = Arc::make_mut(&mut self.scan_cache);
            for (rel_path, abs_path, remote_mtime, stamp) in delta.refreshed_files {
                if let Some(meta) = scan_cache.get_mut(&rel_path) {
                    meta.abs_path = abs_path.clone();
                    meta.remote_mtime = remote_mtime;
                    meta.stamp = stamp;
                }
                match self.path_to_ref.get(&rel_path).copied() {
                    Some(FileRef::Note(slot)) => {
                        if let Some(note) = self.notes[slot].as_mut() {
                            note.abs_path = abs_path;
                            note.updated_at = remote_mtime;
                        }
                    }
                    Some(FileRef::Attachment(slot)) => {
                        if let Some(att) = self.attachments[slot].as_mut() {
                            att.abs_path = abs_path;
                            att.updated_at = remote_mtime;
                        }
                    }
                    None => {}
                }
            }
        }

        let changed_note_count = delta.updated_notes.len() + delta.removed_paths.len() + delta.excluded_notes.len();
        let mut bulk_bm25 = was_empty || changed_note_count > (self.note_order.len() / 3).max(64);
        if bulk_bm25 {
            // Drop old BM25 postings before allocating updated structures to keep peak RSS flat.
            self.bm25 = Bm25Index::default();
        }

        let mut vault_map_dirty = was_empty || delta.paths_changed;
        let mut edited_notes: Vec<(usize, bool, bool)> = Vec::new();

        // 1. Remove deleted / newly ignored paths.
        for rel_path in delta.removed_paths {
            self.ingest_extraction_warnings.remove(&rel_path);
            Arc::make_mut(&mut self.scan_cache).remove(&rel_path);
            if self.evict_live_file(&rel_path, bulk_bm25) {
                files_deleted = files_deleted.saturating_add(1);
            }
        }

        // 1b. Apply frontmatter-excluded notes (`review_status: pending|rejected` or `kb_rag_exclude: true`)
        //     and rejected/abstained auto-ingest binary documents so they never leak into `VaultTree` or `ReadAsset`.
        for (rel_path, cached_meta) in delta.excluded_notes {
            Arc::make_mut(&mut self.scan_cache).insert(rel_path.clone(), cached_meta);
            if self.evict_live_file(&rel_path, bulk_bm25) {
                files_deleted = files_deleted.saturating_add(1);
            }
        }

        // Merge incremental auto-ingest warnings (clearing entries for newly verified notes).
        for (rel_path, warning) in delta.ingest_extraction_warnings {
            self.ingest_extraction_warnings.insert(rel_path, warning);
        }

        // 2. Apply added or edited Markdown notes (and auto-verified-only virtual PDF/DOCX notes).
        for (new_note, stamp) in delta.updated_notes {
            let rel_path = new_note.rel_path.clone();
            self.ingest_extraction_warnings.remove(&rel_path);
            let cache_kind = if new_note.is_virtual_ingested {
                FileKind::Attachment
            } else {
                FileKind::Markdown
            };
            let cache_mime = if new_note.is_virtual_ingested {
                if rel_path.to_ascii_lowercase().ends_with(".pdf") {
                    "application/pdf".to_owned()
                } else {
                    "application/vnd.openxmlformats-officedocument.wordprocessingml.document".to_owned()
                }
            } else {
                "text/markdown; charset=utf-8".to_owned()
            };
            Arc::make_mut(&mut self.scan_cache).insert(
                rel_path.clone(),
                CachedScanMeta {
                    file_kind: cache_kind,
                    abs_path: new_note.abs_path.clone(),
                    size_bytes: new_note.size_bytes,
                    remote_mtime: new_note.updated_at,
                    content_hash: new_note.content_hash.clone(),
                    mime_type: cache_mime,
                    stamp,
                    frontmatter_gate: FrontmatterGate::Allowed,
                },
            );

            match self.path_to_ref.get(&rel_path).copied() {
                Some(FileRef::Note(slot)) => {
                    files_updated = files_updated.saturating_add(1);
                    let old_note = self.notes[slot].take().expect("occupied note slot");
                    let title_changed = old_note.title != new_note.title;
                    let tags_changed = old_note.tags != new_note.tags;
                    let links_changed = old_note.extracted_links != new_note.extracted_links;
                    if title_changed || tags_changed {
                        vault_map_dirty = true;
                    }
                    self.total_bytes = self
                        .total_bytes
                        .saturating_sub(old_note.size_bytes)
                        .saturating_add(new_note.size_bytes);
                    if tags_changed {
                        decrement_tags(&mut self.tag_counts, &old_note.tags);
                        increment_tags(&mut self.tag_counts, &new_note.tags);
                    }
                    if !bulk_bm25 {
                        self.bm25.remove_doc(slot, &old_note);
                    }
                    if !bulk_bm25 {
                        self.bm25.add_doc(slot, &new_note);
                    }
                    self.vector_index.evict_note(slot);
                    self.notes[slot] = Some(new_note);
                    if !delta.paths_changed && !was_empty && (title_changed || links_changed) {
                        edited_notes.push((slot, title_changed, links_changed));
                    }
                }
                existing => {
                    if let Some(FileRef::Attachment(att_slot)) = existing
                        && let Some(old_att) = self.attachments[att_slot].take()
                    {
                        files_updated = files_updated.saturating_add(1);
                        self.id_to_ref.remove(&old_att.file_id);
                        self.total_bytes = self.total_bytes.saturating_sub(old_att.size_bytes);
                        self.free_attachment_slots.push(att_slot);
                    } else {
                        files_added = files_added.saturating_add(1);
                    }
                    let slot = match self.free_note_slots.pop() {
                        Some(s) => s,
                        None => {
                            let s = self.notes.len();
                            self.notes.push(None);
                            s
                        }
                    };
                    self.total_bytes = self.total_bytes.saturating_add(new_note.size_bytes);
                    increment_tags(&mut self.tag_counts, &new_note.tags);
                    self.path_to_ref.insert(rel_path, FileRef::Note(slot));
                    self.id_to_ref.insert(new_note.file_id, FileRef::Note(slot));
                    if !bulk_bm25 {
                        self.bm25.add_doc(slot, &new_note);
                    }
                    self.vector_index.evict_note(slot);
                    self.notes[slot] = Some(new_note);
                }
            }
        }

        // 3. Apply added or edited attachments.
        for (new_att, stamp) in delta.updated_attachments {
            let rel_path = new_att.rel_path.clone();
            Arc::make_mut(&mut self.scan_cache).insert(
                rel_path.clone(),
                CachedScanMeta {
                    file_kind: FileKind::Attachment,
                    abs_path: new_att.abs_path.clone(),
                    size_bytes: new_att.size_bytes,
                    remote_mtime: new_att.updated_at,
                    content_hash: new_att.content_hash.clone(),
                    mime_type: new_att.mime_type.clone(),
                    stamp,
                    frontmatter_gate: FrontmatterGate::Allowed,
                },
            );

            match self.path_to_ref.get(&rel_path).copied() {
                Some(FileRef::Attachment(slot)) => {
                    files_updated = files_updated.saturating_add(1);
                    let old_att = self.attachments[slot].take().expect("occupied attachment slot");
                    self.total_bytes = self
                        .total_bytes
                        .saturating_sub(old_att.size_bytes)
                        .saturating_add(new_att.size_bytes);
                    self.attachments[slot] = Some(new_att);
                }
                existing => {
                    if let Some(FileRef::Note(note_slot)) = existing
                        && let Some(old_note) = self.notes[note_slot].take()
                    {
                        files_updated = files_updated.saturating_add(1);
                        self.id_to_ref.remove(&old_note.file_id);
                        self.total_bytes = self.total_bytes.saturating_sub(old_note.size_bytes);
                        decrement_tags(&mut self.tag_counts, &old_note.tags);
                        if !bulk_bm25 {
                            self.bm25.remove_doc(note_slot, &old_note);
                        }
                        self.vector_index.evict_note(note_slot);
                        self.free_note_slots.push(note_slot);
                    } else {
                        files_added = files_added.saturating_add(1);
                    }
                    let slot = match self.free_attachment_slots.pop() {
                        Some(s) => s,
                        None => {
                            let s = self.attachments.len();
                            self.attachments.push(None);
                            s
                        }
                    };
                    self.total_bytes = self.total_bytes.saturating_add(new_att.size_bytes);
                    self.path_to_ref.insert(rel_path, FileRef::Attachment(slot));
                    self.id_to_ref.insert(new_att.file_id, FileRef::Attachment(slot));
                    self.attachments[slot] = Some(new_att);
                }
            }
        }

        // 4. Compact vacant slots only after mass deletions (> 50% empty) and keep deterministic path order.
        let mut compacted_notes = false;
        if !was_empty && self.free_note_slots.len() > self.notes.len() / 2 && self.notes.len() > 64 {
            self.bm25 = Bm25Index::default();
            bulk_bm25 = true;
            compacted_notes = true;
            self.compact_note_slots();
        }
        if !was_empty && self.free_attachment_slots.len() > self.attachments.len() / 2 && self.attachments.len() > 64 {
            self.compact_attachment_slots();
        }
        if was_empty || delta.paths_changed || bulk_bm25 {
            self.rebuild_sorted_orders();
        }

        // 5. Build BM25 in bulk only for cold load or mass edits/compaction; otherwise refresh
        // the median reference document length once after all incremental mutations.
        if bulk_bm25 {
            self.bm25 = Bm25Index::build(&self.notes);
        } else {
            self.bm25.refresh_ref_doc_len();
        }

        // 6. Update wikilinks (full re-resolve when file path set or note slots changed; O(degree) incremental otherwise).
        if was_empty || delta.paths_changed || compacted_notes {
            self.rebuild_all_links();
            vault_map_dirty = true;
        } else {
            for (slot, title_changed, _links_changed) in edited_notes {
                if self.update_links_for_edited_note(slot, title_changed) {
                    vault_map_dirty = true;
                }
            }
        }

        // 7. Refresh top tags summary (tiny: <=200 unique tags) and parse/dangling warnings.
        self.rebuild_tags_summary();
        self.rebuild_parse_warnings();

        // 8. Rebuild compact structural vault map only when structure, titles, tags, or link degrees changed.
        if vault_map_dirty {
            self.rebuild_vault_map();
        }

        // 9. Record a count-only update summary (zero filenames/PII) for Connection & Vault Status.
        if files_added > 0 || files_updated > 0 || files_deleted > 0 {
            let files_scanned = (self.note_order.len() + self.attachment_order.len()).min(u32::MAX as usize) as u32;
            if self.pending_index_updates.len() >= MAX_PENDING_INDEX_UPDATES {
                self.pending_index_updates.pop_front();
            }
            self.pending_index_updates.push_back(IndexUpdateSummary {
                event_id: generate_update_event_id(),
                base_revision,
                target_revision,
                files_scanned,
                files_added,
                files_updated,
                files_renamed: 0,
                files_deleted,
                duration_ms,
                recorded_at: Some(Timestamp::now()),
            });
        }
    }

    fn compact_note_slots(&mut self) {
        let mut slot_map: Vec<Option<usize>> = vec![None; self.notes.len()];
        let mut compacted: Vec<Option<IndexedNote>> = Vec::with_capacity(self.notes.len() - self.free_note_slots.len());
        for (old_slot, maybe_note) in self.notes.drain(..).enumerate() {
            if let Some(note) = maybe_note {
                let new_slot = compacted.len();
                slot_map[old_slot] = Some(new_slot);
                self.path_to_ref.insert(note.rel_path.clone(), FileRef::Note(new_slot));
                self.id_to_ref.insert(note.file_id, FileRef::Note(new_slot));
                compacted.push(Some(note));
            }
        }
        self.notes = compacted;
        self.free_note_slots.clear();
        self.vector_index.remap_slots(&slot_map);
    }

    fn compact_attachment_slots(&mut self) {
        let mut compacted: Vec<Option<IndexedAttachment>> =
            Vec::with_capacity(self.attachments.len() - self.free_attachment_slots.len());
        for att in self.attachments.drain(..).flatten() {
            let new_slot = compacted.len();
            self.path_to_ref
                .insert(att.rel_path.clone(), FileRef::Attachment(new_slot));
            self.id_to_ref.insert(att.file_id, FileRef::Attachment(new_slot));
            compacted.push(Some(att));
        }
        self.attachments = compacted;
        self.free_attachment_slots.clear();
    }

    fn rebuild_sorted_orders(&mut self) {
        let mut note_order: Vec<usize> = self
            .notes
            .iter()
            .enumerate()
            .filter_map(|(i, n)| n.as_ref().map(|_| i))
            .collect();
        note_order.sort_by(|&a, &b| self.note_at(a).rel_path.cmp(&self.note_at(b).rel_path));
        self.note_order = note_order;

        let mut att_order: Vec<usize> = self
            .attachments
            .iter()
            .enumerate()
            .filter_map(|(i, a)| a.as_ref().map(|_| i))
            .collect();
        att_order.sort_by(|&a, &b| self.attachment_at(a).rel_path.cmp(&self.attachment_at(b).rel_path));
        self.attachment_order = att_order;
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_single_link(
        mounts: &[ResolvedMount],
        global_resolver: &LinkResolver,
        mount_resolvers: &[LinkResolver],
        path_to_ref: &HashMap<String, FileRef>,
        notes: &[Option<IndexedNote>],
        attachments: &[Option<IndexedAttachment>],
        src_slot: usize,
        src: &IndexedNote,
        link: &ExtractedLink,
        link_id: i64,
    ) -> Option<Arc<ResolvedLink>> {
        let targets_other_mount = |raw_target: &str| {
            let cleaned = raw_target
                .split('#')
                .next()
                .unwrap_or(raw_target)
                .trim()
                .replace('\\', "/");
            let trimmed = cleaned.trim_start_matches("./").trim_start_matches('/');
            trimmed.split_once('/').is_some_and(|(first, _)| {
                mounts
                    .iter()
                    .enumerate()
                    .any(|(idx, m)| idx != src.mount_idx && m.name.eq_ignore_ascii_case(first))
            })
        };

        let resolved_target = match link.kind {
            LinkKind::Markdown => {
                // Relative Markdown links are already resolved against the source note's
                // virtual path (including any named mount prefix), so require an exact path
                // match to prevent escaped or missing links from falsely resolving via basename.
                // Root-relative links preserve a leading `/` so named-mount vaults can resolve
                // both virtual-root paths (`/other_mount/doc.md`) and mount-root paths (`/README.md`).
                if let Some(root_rel) = link.raw_target.strip_prefix('/') {
                    global_resolver.resolve_exact(root_rel).or_else(|| {
                        let mount_name = mounts.get(src.mount_idx).map(|m| m.name.as_str()).unwrap_or("");
                        if mount_name.is_empty() {
                            None
                        } else {
                            global_resolver.resolve_exact(&format!("{mount_name}/{root_rel}"))
                        }
                    })
                } else {
                    global_resolver.resolve_exact(&link.raw_target)
                }
            }
            LinkKind::PandocCitation => {
                let candidate = if mounts.len() > 1 {
                    if targets_other_mount(&link.raw_target) {
                        global_resolver.resolve_note_stem(&link.raw_target).or_else(|| {
                            mount_resolvers
                                .get(src.mount_idx)
                                .and_then(|r| r.resolve_note_stem(&link.raw_target))
                        })
                    } else {
                        mount_resolvers
                            .get(src.mount_idx)
                            .and_then(|r| r.resolve_note_stem(&link.raw_target))
                            .or_else(|| global_resolver.resolve_note_stem(&link.raw_target))
                    }
                } else {
                    global_resolver.resolve_note_stem(&link.raw_target)
                };
                // Citations resolve only to Markdown notes, never attachments.
                candidate.filter(|dst| matches!(path_to_ref.get(*dst), Some(FileRef::Note(_))))
            }
            LinkKind::Wikilink | LinkKind::Embed => {
                if mounts.len() > 1 {
                    if targets_other_mount(&link.raw_target) {
                        global_resolver.resolve(&link.raw_target).or_else(|| {
                            mount_resolvers
                                .get(src.mount_idx)
                                .and_then(|r| r.resolve(&link.raw_target))
                        })
                    } else {
                        mount_resolvers
                            .get(src.mount_idx)
                            .and_then(|r| r.resolve(&link.raw_target))
                            .or_else(|| global_resolver.resolve(&link.raw_target))
                    }
                } else {
                    global_resolver.resolve(&link.raw_target)
                }
            }
        };
        let (dst_note_slot, dst_path, dst_file_id, dst_title) = match resolved_target {
            Some(dst) => match path_to_ref.get(dst) {
                Some(&FileRef::Note(di)) => {
                    let dn = notes[di].as_ref().expect("occupied note slot");
                    (
                        Some(di as u32),
                        Some(dn.rel_path.clone()),
                        Some(dn.file_id),
                        Some(dn.title.clone()),
                    )
                }
                Some(&FileRef::Attachment(ai)) => {
                    let da = attachments[ai].as_ref().expect("occupied attachment slot");
                    (
                        None,
                        Some(da.rel_path.clone()),
                        Some(da.file_id),
                        Some(da.title.clone()),
                    )
                }
                None => (None, None, None, None),
            },
            None => (None, None, None, None),
        };

        // Optional Pandoc citations that do not match any note in the vault are external
        // bibliography references, not dangling vault links.
        if link.kind == LinkKind::PandocCitation && dst_path.is_none() {
            return None;
        }

        Some(Arc::new(ResolvedLink {
            id: link_id,
            src_note_slot: src_slot as u32,
            src_path: src.rel_path.clone(),
            src_file_id: src.file_id,
            src_title: src.title.clone(),
            dst_note_slot,
            dst_path,
            dst_file_id,
            dst_title,
            raw_target: link.raw_target.clone(),
            anchor: link.anchor.clone(),
            alias: link.alias.clone(),
            line_no: link.line_no as u32,
        }))
    }

    fn rebuild_all_links(&mut self) {
        // Drop previous link maps first so old + new link tables do not coexist in RAM.
        self.outlinks_by_path.clear();
        self.backlinks_by_path.clear();
        self.incoming_counts.clear();
        self.outgoing_counts.clear();
        self.total_links = 0;
        self.dangling_links = 0;
        self.next_link_seq = 1;

        let all_paths: Vec<String> = self
            .note_order
            .iter()
            .map(|&s| self.note_at(s).rel_path.clone())
            .chain(
                self.attachment_order
                    .iter()
                    .map(|&s| self.attachment_at(s).rel_path.clone()),
            )
            .collect();
        self.link_resolver = LinkResolver::new(&all_paths);

        if self.mounts.len() > 1 {
            let mut per_mount_paths: Vec<Vec<String>> = vec![Vec::new(); self.mounts.len()];
            for &slot in &self.note_order {
                let note = self.note_at(slot);
                if let Some(bucket) = per_mount_paths.get_mut(note.mount_idx) {
                    bucket.push(note.rel_path.clone());
                }
            }
            for &slot in &self.attachment_order {
                let att = self.attachment_at(slot);
                if let Some(bucket) = per_mount_paths.get_mut(att.mount_idx) {
                    bucket.push(att.rel_path.clone());
                }
            }
            self.mount_link_resolvers = per_mount_paths.iter().map(|paths| LinkResolver::new(paths)).collect();
        } else {
            self.mount_link_resolvers.clear();
        }

        for &note_slot in &self.note_order {
            let src = self.notes[note_slot].as_ref().expect("occupied note slot");
            if src.extracted_links.is_empty() {
                continue;
            }
            let src_path = src.rel_path.clone();
            let mut note_outlinks = Vec::with_capacity(src.extracted_links.len());

            for link in &src.extracted_links {
                let Some(resolved) = Self::resolve_single_link(
                    &self.mounts,
                    &self.link_resolver,
                    &self.mount_link_resolvers,
                    &self.path_to_ref,
                    &self.notes,
                    &self.attachments,
                    note_slot,
                    src,
                    link,
                    self.next_link_seq,
                ) else {
                    continue;
                };
                self.next_link_seq += 1;
                self.total_links += 1;

                if let Some(ref dp) = resolved.dst_path {
                    *self.incoming_counts.entry(dp.clone()).or_insert(0) += 1;
                    self.backlinks_by_path
                        .entry(dp.clone())
                        .or_default()
                        .push(Arc::clone(&resolved));
                } else {
                    self.dangling_links += 1;
                }
                *self.outgoing_counts.entry(src_path.clone()).or_insert(0) += 1;
                note_outlinks.push(resolved);
            }

            if !note_outlinks.is_empty() {
                self.outlinks_by_path.insert(src_path, note_outlinks);
            }
        }
    }

    /// Incrementally re-resolve links for a single content-edited note (when the vault's path set is unchanged).
    /// Returns `true` if any note's incoming/outgoing link degree changed.
    fn update_links_for_edited_note(&mut self, note_slot: usize, title_changed: bool) -> bool {
        let src_path = self.note_at(note_slot).rel_path.clone();
        let new_title = self.note_at(note_slot).title.clone();
        let mut degree_changed = false;

        // If this note's title changed, refresh `dst_title` on every backlinking note's outlinks.
        if title_changed && let Some(backlinks) = self.backlinks_by_path.get_mut(&src_path) {
            let mut linking_sources: HashSet<String> = HashSet::new();
            for bl in backlinks.iter_mut() {
                linking_sources.insert(bl.src_path.clone());
                let mut updated = (**bl).clone();
                updated.dst_title = Some(new_title.clone());
                *bl = Arc::new(updated);
            }
            for other_src in linking_sources {
                if let Some(outlinks) = self.outlinks_by_path.get_mut(&other_src) {
                    for ol in outlinks.iter_mut() {
                        if ol.dst_path.as_deref() == Some(src_path.as_str()) {
                            let mut updated = (**ol).clone();
                            updated.dst_title = Some(new_title.clone());
                            *ol = Arc::new(updated);
                        }
                    }
                }
            }
        }

        let prev_out_deg = self.outgoing_counts.remove(&src_path).unwrap_or(0);
        let mut affected_targets: HashMap<String, usize> = HashMap::new();

        if let Some(old_outlinks) = self.outlinks_by_path.remove(&src_path) {
            for old in old_outlinks {
                self.total_links = self.total_links.saturating_sub(1);
                if let Some(ref dp) = old.dst_path {
                    affected_targets
                        .entry(dp.clone())
                        .or_insert_with(|| self.incoming_counts.get(dp).copied().unwrap_or(0));
                    if let Some(cnt) = self.incoming_counts.get_mut(dp) {
                        *cnt = cnt.saturating_sub(1);
                        if *cnt == 0 {
                            self.incoming_counts.remove(dp);
                        }
                    }
                    if let Some(bl_list) = self.backlinks_by_path.get_mut(dp) {
                        bl_list.retain(|l| l.src_path != src_path);
                        if bl_list.is_empty() {
                            self.backlinks_by_path.remove(dp);
                        }
                    }
                } else {
                    self.dangling_links = self.dangling_links.saturating_sub(1);
                }
            }
        }

        let src = self.notes[note_slot].as_ref().expect("occupied note slot");
        let mut new_out_deg = 0usize;
        let mut targets_to_sort: HashSet<String> = HashSet::new();
        if !src.extracted_links.is_empty() {
            let mut new_outlinks = Vec::with_capacity(src.extracted_links.len());
            for link in &src.extracted_links {
                let Some(resolved) = Self::resolve_single_link(
                    &self.mounts,
                    &self.link_resolver,
                    &self.mount_link_resolvers,
                    &self.path_to_ref,
                    &self.notes,
                    &self.attachments,
                    note_slot,
                    src,
                    link,
                    self.next_link_seq,
                ) else {
                    continue;
                };
                self.next_link_seq += 1;
                self.total_links += 1;

                if let Some(ref dp) = resolved.dst_path {
                    affected_targets
                        .entry(dp.clone())
                        .or_insert_with(|| self.incoming_counts.get(dp).copied().unwrap_or(0));
                    *self.incoming_counts.entry(dp.clone()).or_insert(0) += 1;
                    self.backlinks_by_path
                        .entry(dp.clone())
                        .or_default()
                        .push(Arc::clone(&resolved));
                    targets_to_sort.insert(dp.clone());
                } else {
                    self.dangling_links += 1;
                }
                new_outlinks.push(resolved);
            }
            new_out_deg = new_outlinks.len();
            if new_out_deg > 0 {
                self.outgoing_counts.insert(src_path.clone(), new_out_deg);
                self.outlinks_by_path.insert(src_path, new_outlinks);
            }
        }

        // Preserve deterministic `(src_path ASC, line_no ASC, id ASC)` backlink order matching cold load.
        for dp in targets_to_sort {
            if let Some(list) = self.backlinks_by_path.get_mut(&dp) {
                list.sort_by(|a, b| {
                    a.src_path
                        .cmp(&b.src_path)
                        .then_with(|| a.line_no.cmp(&b.line_no))
                        .then_with(|| a.id.cmp(&b.id))
                });
            }
        }

        if prev_out_deg != new_out_deg {
            degree_changed = true;
        } else {
            for (dp, old_in) in affected_targets {
                let new_in = self.incoming_counts.get(&dp).copied().unwrap_or(0);
                if new_in != old_in {
                    degree_changed = true;
                    break;
                }
            }
        }

        degree_changed
    }

    fn rebuild_tags_summary(&mut self) {
        let mut tag_pairs: Vec<(String, usize)> = self.tag_counts.iter().map(|(k, &v)| (k.clone(), v)).collect();
        tag_pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        self.tags_summary = tag_pairs.into_iter().take(200).map(|(t, _)| t).collect();
    }

    fn rebuild_parse_warnings(&mut self) {
        let mut warnings: Vec<TunnelParseWarning> = Vec::with_capacity(self.scan_warnings.len());
        for (w_idx, warn_msg) in self.scan_warnings.iter().enumerate() {
            warnings.push(TunnelParseWarning {
                id: format!("scan-{w_idx}"),
                rel_path: String::new(),
                file_id: None,
                warning_type: "skipped_file".to_owned(),
                message: warn_msg.clone(),
                line: None,
            });
        }
        // Compute case-collision warnings only over live (indexed) paths so excluded/pending note names never leak.
        let live_paths: Vec<String> = self
            .note_order
            .iter()
            .map(|&slot| self.note_at(slot).rel_path.clone())
            .chain(
                self.attachment_order
                    .iter()
                    .map(|&slot| self.attachment_at(slot).rel_path.clone()),
            )
            .collect();
        for (c_idx, (first, second)) in detect_case_collisions(&live_paths).into_iter().enumerate() {
            warnings.push(TunnelParseWarning {
                id: format!("collision-{c_idx}"),
                rel_path: first.clone(),
                file_id: None,
                warning_type: "skipped_file".to_owned(),
                message: format!("case-insensitive path collision detected: '{first}' vs '{second}'"),
                line: None,
            });
        }
        for &slot in &self.note_order {
            let note = self.note_at(slot);
            if !note.note_parse_warnings.is_empty() {
                warnings.extend(note.note_parse_warnings.iter().cloned());
            }
        }
        if self.dangling_links > 0 && warnings.len() < 200 {
            'outer: for &slot in &self.note_order {
                let note = self.note_at(slot);
                let Some(links) = self.outlinks_by_path.get(&note.rel_path) else {
                    continue;
                };
                for link in links {
                    if link.dst_path.is_none() {
                        warnings.push(TunnelParseWarning {
                            id: format!("dangling-{}", link.id),
                            rel_path: note.rel_path.clone(),
                            file_id: Some(note.file_id),
                            warning_type: "dangling_wikilink".to_owned(),
                            message: format!("Unresolved link target: [[{}]]", link.raw_target),
                            line: Some(link.line_no),
                        });
                        if warnings.len() >= 200 {
                            break 'outer;
                        }
                    }
                }
            }
        }
        self.parse_warnings = warnings;
    }

    fn rebuild_vault_map(&mut self) {
        let map_entries: Vec<VaultMapEntry> = self
            .note_order
            .iter()
            .map(|&slot| {
                let n = self.note_at(slot);
                VaultMapEntry {
                    rel_path: n.rel_path.clone(),
                    title: n.title.clone(),
                    tags: n.tags.clone(),
                    incoming_links: self.incoming_counts.get(&n.rel_path).copied().unwrap_or(0),
                    outgoing_links: self.outgoing_counts.get(&n.rel_path).copied().unwrap_or(0),
                }
            })
            .collect();
        let (vault_map_md, _hash) = build_vault_map(&map_entries);
        self.vault_map_md = vault_map_md;
    }

    /// Perform all disk scanning, BLAKE3 hashing, and Markdown parsing of changed files
    /// WITHOUT holding any lock on [`SharedVaultIndex`].
    #[allow(clippy::too_many_arguments)]
    fn prepare_reload_delta(
        configured_mounts: &[VaultMount],
        previously_loaded: bool,
        prev_fingerprint: &str,
        had_mount_error: bool,
        prev_scan_started_at: Option<SystemTime>,
        prev_cache: &HashMap<String, CachedScanMeta>,
        ingest_mode: IngestMode,
        ingest_cache_dir: Option<&Path>,
        extra_exclude_globs: &[String],
    ) -> Result<ReloadDeltaOutcome, ScanError> {
        let validated_mounts =
            validate_mount_names(configured_mounts).map_err(|err| ScanError::MountUnavailable(err.to_string()))?;

        let auto_ingest_binary_docs = ingest_mode == IngestMode::AutoVerifiedOnly;
        let disk_cache = ingest_cache_dir.map(|d| IngestDiskCache::new(d.to_path_buf()));

        let mut scan_started_at = SystemTime::now();
        let mut parsed_notes_by_path: HashMap<String, IndexedNote> = HashMap::new();
        let mut parsed_gates_by_path: HashMap<String, FrontmatterGate> = HashMap::new();
        let mut resolved_mounts: Vec<ResolvedMount> = Vec::with_capacity(validated_mounts.len());
        let mut canonical_for_overlap: Vec<VaultMount> = Vec::with_capacity(validated_mounts.len());
        let mut all_files: Vec<(usize, crate::scanner::IndexedScanEntry)> = Vec::with_capacity(prev_cache.len());
        let mut all_warnings: Vec<String> = Vec::new();
        let mut ingest_extraction_warnings: BTreeMap<String, String> = BTreeMap::new();
        let mut rejected_auto_ingest_paths: HashSet<String> = HashSet::new();
        let mut total_staging_dir_note_count: u64 = 0;
        let mut total_excluded_secret_count: u64 = 0;

        for (mount_idx, mount) in validated_mounts.iter().enumerate() {
            let mount_name = mount.name.clone();
            let scan = scan_mount_for_index(
                &mount.name,
                &mount.path,
                previously_loaded,
                prev_scan_started_at,
                prev_cache,
                auto_ingest_binary_docs,
                extra_exclude_globs,
                |entry, abs_path, raw_bytes| {
                    if entry.file_kind == FileKind::Markdown {
                        let raw_text = String::from_utf8_lossy(raw_bytes);
                        let normalized = normalize_line_endings(&raw_text);
                        let parsed = parse_markdown(&entry.rel_path, &normalized);
                        let gate = classify_frontmatter_gate(
                            &parsed.frontmatter_json,
                            &normalized,
                            parsed.frontmatter_end_line,
                        );
                        parsed_gates_by_path.insert(entry.rel_path.clone(), gate);
                        if gate == FrontmatterGate::Allowed {
                            let file_id = stable_file_id(&entry.rel_path);
                            let note = IndexedNote::from_parsed(
                                mount_idx,
                                file_id,
                                entry.rel_path.clone(),
                                abs_path.to_path_buf(),
                                parsed,
                                entry.content_hash.clone(),
                                entry.size_bytes,
                                entry.remote_mtime,
                            );
                            parsed_notes_by_path.insert(entry.rel_path.clone(), note);
                        }
                    } else if auto_ingest_binary_docs && is_ingestable_doc_path(&entry.rel_path) {
                        let local_rel = if mount_name.is_empty() {
                            entry.rel_path.as_str()
                        } else {
                            entry
                                .rel_path
                                .strip_prefix(mount_name.as_str())
                                .and_then(|rest| rest.strip_prefix('/'))
                                .unwrap_or(entry.rel_path.as_str())
                        };
                        let extracted = extract_or_load_cached_auto_verified(local_rel, raw_bytes, disk_cache.as_ref());
                        if extracted.overall_status == PageTrustStatus::Rejected {
                            let reason = extracted
                                .rejection_reason
                                .unwrap_or_else(|| "rejected by zero-trust ingestion policy".to_owned());
                            ingest_extraction_warnings.insert(
                                entry.rel_path.clone(),
                                format!("{}: rejected ({reason})", entry.rel_path),
                            );
                            rejected_auto_ingest_paths.insert(entry.rel_path.clone());
                        } else if extracted.verified_units.is_empty() {
                            let flags: Vec<&str> = extracted.document_flags.iter().map(|f| f.as_str()).collect();
                            ingest_extraction_warnings.insert(
                                entry.rel_path.clone(),
                                format!(
                                    "{}: abstained (zero verified pages/sections; flags={})",
                                    entry.rel_path,
                                    flags.join(",")
                                ),
                            );
                            rejected_auto_ingest_paths.insert(entry.rel_path.clone());
                        } else {
                            let parsed = parse_markdown(&entry.rel_path, &extracted.rendered_markdown);
                            let file_id = stable_file_id(&entry.rel_path);
                            let note = IndexedNote::from_parsed_with_kind(
                                mount_idx,
                                file_id,
                                entry.rel_path.clone(),
                                abs_path.to_path_buf(),
                                parsed,
                                entry.content_hash.clone(),
                                entry.size_bytes,
                                entry.remote_mtime,
                                true,
                            );
                            parsed_notes_by_path.insert(entry.rel_path.clone(), note);
                        }
                    }
                },
            )?;

            if scan.scan_started_at < scan_started_at {
                scan_started_at = scan.scan_started_at;
            }
            canonical_for_overlap.push(VaultMount {
                name: mount.name.clone(),
                path: clean_canonical_vault_path(scan.canonical_root.clone()),
            });
            resolved_mounts.push(ResolvedMount {
                name: mount.name.clone(),
                configured_root: mount.path.clone(),
                canonical_root: scan.canonical_root,
                ignore_rules: scan.ignore_rules,
            });
            total_staging_dir_note_count = total_staging_dir_note_count.saturating_add(scan.staging_dir_note_count);
            total_excluded_secret_count = total_excluded_secret_count.saturating_add(scan.excluded_secret_count);
            all_warnings.extend(scan.warnings);
            for file in scan.files {
                all_files.push((mount_idx, file));
            }
        }

        // Enforce duplicate/nested canonical root rejection even if symlinks or hand-edited configs
        // caused two mounts to overlap on disk.
        validate_non_overlapping_canonical_roots(&canonical_for_overlap)
            .map_err(|err| ScanError::MountUnavailable(err.to_string()))?;

        all_files.sort_by(|a, b| a.1.entry.rel_path.cmp(&b.1.entry.rel_path));

        // Compute deterministic fingerprint over mount names + (rel_path, content_hash, file_kind) so
        // unchanged reloads do not needlessly bump `vault_revision`.
        let mut hasher = blake3::Hasher::new();
        for mount in &resolved_mounts {
            hasher.update(mount.name.as_bytes());
            hasher.update(b"\x1f");
        }
        hasher.update(b"\n");
        for (_, f) in &all_files {
            hasher.update(f.entry.rel_path.as_bytes());
            hasher.update(b"\0");
            hasher.update(f.entry.content_hash.as_bytes());
            hasher.update(b"\0");
            hasher.update(f.entry.file_kind.as_str().as_bytes());
            hasher.update(b"\n");
        }
        let fingerprint = hasher.finalize().to_hex().to_string();

        if previously_loaded && !had_mount_error && fingerprint == prev_fingerprint {
            let pending_frontmatter_count = prev_cache
                .values()
                .filter(|m| m.file_kind == FileKind::Markdown && m.frontmatter_gate == FrontmatterGate::ReviewPending)
                .count() as u64;
            let staged_note_count = total_staging_dir_note_count.saturating_add(pending_frontmatter_count);
            let refreshed_files = all_files
                .into_iter()
                .filter(|(_, f)| f.status == ScannedFileStatus::HashMatched)
                .map(|(_, f)| (f.entry.rel_path, f.abs_path, f.entry.remote_mtime, f.stamp))
                .collect();
            return Ok(ReloadDeltaOutcome::Unchanged {
                mounts: resolved_mounts,
                scan_started_at,
                refreshed_files,
                staged_note_count,
                excluded_secret_count: total_excluded_secret_count,
            });
        }

        let mut seen_paths: HashSet<String> = HashSet::with_capacity(all_files.len());
        let mut updated_notes: Vec<(IndexedNote, FileStamp)> = Vec::with_capacity(parsed_notes_by_path.len());
        let mut excluded_notes: Vec<(String, CachedScanMeta)> = Vec::new();
        let mut updated_attachments: Vec<(IndexedAttachment, FileStamp)> = Vec::new();
        let mut refreshed_files: Vec<(String, PathBuf, Option<Timestamp>, FileStamp)> = Vec::new();
        let mut paths_changed = false;
        let mut pending_frontmatter_count: u64 = 0;

        for (mount_idx, scanned) in all_files {
            let rel_path = scanned.entry.rel_path;
            seen_paths.insert(rel_path.clone());

            let prev_entry = prev_cache.get(&rel_path);
            let prev_was_live = prev_entry.is_some_and(|prev| {
                prev.file_kind == FileKind::Attachment || prev.frontmatter_gate == FrontmatterGate::Allowed
            });

            match scanned.status {
                ScannedFileStatus::StatCacheHit => {
                    if scanned.entry.file_kind == FileKind::Markdown
                        && prev_entry.is_some_and(|p| p.frontmatter_gate == FrontmatterGate::ReviewPending)
                    {
                        pending_frontmatter_count = pending_frontmatter_count.saturating_add(1);
                    }
                }
                ScannedFileStatus::HashMatched => {
                    if scanned.entry.file_kind == FileKind::Markdown
                        && prev_entry.is_some_and(|p| p.frontmatter_gate == FrontmatterGate::ReviewPending)
                    {
                        pending_frontmatter_count = pending_frontmatter_count.saturating_add(1);
                    }
                    refreshed_files.push((rel_path, scanned.abs_path, scanned.entry.remote_mtime, scanned.stamp));
                }
                ScannedFileStatus::Updated => match scanned.entry.file_kind {
                    FileKind::Markdown => {
                        let gate = parsed_gates_by_path
                            .remove(&rel_path)
                            .unwrap_or(FrontmatterGate::Allowed);
                        if gate == FrontmatterGate::ReviewPending {
                            pending_frontmatter_count = pending_frontmatter_count.saturating_add(1);
                        }
                        if gate == FrontmatterGate::Allowed {
                            if !prev_was_live || prev_entry.is_some_and(|p| p.file_kind != FileKind::Markdown) {
                                paths_changed = true;
                            }
                            if let Some(note) = parsed_notes_by_path.remove(&rel_path) {
                                updated_notes.push((note, scanned.stamp));
                            }
                        } else {
                            if prev_was_live {
                                paths_changed = true;
                            }
                            excluded_notes.push((
                                rel_path,
                                CachedScanMeta {
                                    file_kind: FileKind::Markdown,
                                    abs_path: scanned.abs_path,
                                    size_bytes: scanned.entry.size_bytes,
                                    remote_mtime: scanned.entry.remote_mtime,
                                    content_hash: scanned.entry.content_hash,
                                    mime_type: "text/markdown; charset=utf-8".to_owned(),
                                    stamp: scanned.stamp,
                                    frontmatter_gate: gate,
                                },
                            ));
                        }
                    }
                    FileKind::Attachment => {
                        if let Some(virtual_note) = parsed_notes_by_path.remove(&rel_path) {
                            paths_changed = true;
                            updated_notes.push((virtual_note, scanned.stamp));
                        } else if rejected_auto_ingest_paths.remove(&rel_path) {
                            // Never fall through to live `updated_attachments` (which would expose secret/XXE/
                            // oversized docs in `VaultTree` and `ReadAsset`). Evict and cache as Excluded!
                            if prev_was_live {
                                paths_changed = true;
                            }
                            let mime_type = scanned
                                .entry
                                .mime_type
                                .unwrap_or_else(|| "application/octet-stream".to_owned());
                            excluded_notes.push((
                                rel_path,
                                CachedScanMeta {
                                    file_kind: FileKind::Attachment,
                                    abs_path: scanned.abs_path,
                                    size_bytes: scanned.entry.size_bytes,
                                    remote_mtime: scanned.entry.remote_mtime,
                                    content_hash: scanned.entry.content_hash,
                                    mime_type,
                                    stamp: scanned.stamp,
                                    frontmatter_gate: FrontmatterGate::Excluded,
                                },
                            ));
                        } else {
                            if !prev_was_live || prev_entry.is_some_and(|p| p.file_kind != FileKind::Attachment) {
                                paths_changed = true;
                            }
                            let file_id = stable_file_id(&rel_path);
                            let title = Path::new(&rel_path)
                                .file_name()
                                .and_then(|s| s.to_str())
                                .unwrap_or(&rel_path)
                                .to_owned();
                            let mime_type = scanned
                                .entry
                                .mime_type
                                .unwrap_or_else(|| "application/octet-stream".to_owned());
                            updated_attachments.push((
                                IndexedAttachment {
                                    mount_idx,
                                    file_id,
                                    rel_path,
                                    abs_path: scanned.abs_path,
                                    title,
                                    mime_type,
                                    content_hash: scanned.entry.content_hash,
                                    size_bytes: scanned.entry.size_bytes,
                                    updated_at: scanned.entry.remote_mtime,
                                },
                                scanned.stamp,
                            ));
                        }
                    }
                },
            }
        }

        let mut removed_paths: Vec<String> = Vec::new();
        for (old_path, old_meta) in prev_cache {
            if !seen_paths.contains(old_path) {
                removed_paths.push(old_path.clone());
                if old_meta.file_kind == FileKind::Attachment || old_meta.frontmatter_gate == FrontmatterGate::Allowed {
                    paths_changed = true;
                }
            }
        }

        let staged_note_count = total_staging_dir_note_count.saturating_add(pending_frontmatter_count);

        Ok(ReloadDeltaOutcome::Changed(Box::new(ReloadDelta {
            mounts: resolved_mounts,
            vault_fingerprint: fingerprint,
            scan_started_at,
            scan_warnings: all_warnings,
            ingest_extraction_warnings,
            updated_notes,
            excluded_notes,
            updated_attachments,
            refreshed_files,
            removed_paths,
            paths_changed,
            staged_note_count,
            excluded_secret_count: total_excluded_secret_count,
        })))
    }

    pub fn vault_revision(&self) -> i64 {
        self.vault_revision
    }

    /// Advance the local monotonic revision floor to match the server's authoritative revision
    /// (for example after an agent restart) so subsequent live watcher edits keep incrementing cleanly.
    pub fn sync_revision_floor(&mut self, server_revision: i64) {
        if server_revision > self.vault_revision {
            self.vault_revision = server_revision;
        }
    }

    pub fn pending_index_updates(&self) -> Vec<IndexUpdateSummary> {
        self.pending_index_updates.iter().cloned().collect()
    }

    pub fn acknowledge_index_updates(&mut self, event_ids: &[String]) {
        if event_ids.is_empty() || self.pending_index_updates.is_empty() {
            return;
        }
        let acked: HashSet<&str> = event_ids.iter().map(String::as_str).collect();
        self.pending_index_updates
            .retain(|entry| !acked.contains(entry.event_id.as_str()));
    }

    pub fn total_file_count(&self) -> u64 {
        (self.note_order.len() + self.attachment_order.len()) as u64
    }

    /// Count-only tally of local excluded `_staging/` and `review_status: pending` notes.
    pub fn staged_note_count(&self) -> u64 {
        self.staged_note_count
    }

    /// Count-only tally of local files excluded by credential/secret rules (`.env`, `*.pem`, `*.key`, etc.).
    pub fn excluded_secret_count(&self) -> u64 {
        self.excluded_secret_count
    }

    /// Canonical filesystem path of the primary indexed vault root (`mounts[0]`).
    pub fn canonical_root(&self) -> &Path {
        &self.mounts[0].canonical_root
    }

    /// Canonical filesystem paths of all mounted roots (for multi-root filesystem watchers).
    pub fn canonical_roots(&self) -> Vec<PathBuf> {
        self.mounts
            .iter()
            .map(|m| clean_canonical_vault_path(m.canonical_root.clone()))
            .collect()
    }

    fn find_mount_for_virtual_path<'a>(&self, virtual_norm: &'a str) -> Option<(usize, &'a str)> {
        if self.mounts.len() == 1 && self.mounts[0].name.is_empty() {
            return Some((0, virtual_norm));
        }
        match virtual_norm.split_once('/') {
            Some((first, rest)) => self
                .mounts
                .iter()
                .position(|m| m.name.eq_ignore_ascii_case(first))
                .map(|idx| (idx, rest)),
            None => self
                .mounts
                .iter()
                .position(|m| m.name.eq_ignore_ascii_case(virtual_norm))
                .map(|idx| (idx, "")),
        }
    }

    fn is_virtual_path_credential(&self, virtual_norm: &str) -> bool {
        if let Some((idx, local)) = self.find_mount_for_virtual_path(virtual_norm) {
            return !local.is_empty() && self.mounts[idx].ignore_rules.is_credential_file(local);
        }
        IgnoreRules::default_rules().is_credential_file(virtual_norm)
    }

    fn is_virtual_path_ignored(&self, virtual_norm: &str) -> bool {
        if let Some((idx, local)) = self.find_mount_for_virtual_path(virtual_norm) {
            return !local.is_empty() && self.mounts[idx].ignore_rules.is_ignored(local);
        }
        if !self.extra_exclude_globs.is_empty()
            && let Ok(rules) = IgnoreRules::from_ignore_content_with_extra("", &self.extra_exclude_globs)
        {
            return rules.is_ignored(virtual_norm);
        }
        IgnoreRules::default_rules().is_ignored(virtual_norm)
    }

    fn is_note_ignored(&self, note: &IndexedNote) -> bool {
        let Some(mount) = self.mounts.get(note.mount_idx) else {
            return true;
        };
        match mount.local_rel_path(&note.rel_path) {
            Some(local) => mount.ignore_rules.is_ignored(local),
            None => true,
        }
    }

    fn verify_live_target(
        &self,
        mount_idx: usize,
        virtual_rel_path: &str,
        indexed_abs_path: &Path,
    ) -> Result<PathBuf, (&'static str, String)> {
        let Some(mount) = self.mounts.get(mount_idx) else {
            return Err(("forbidden", "owning mount is not available".to_owned()));
        };
        let Some(local_rel) = mount.local_rel_path(virtual_rel_path) else {
            return Err(("forbidden", "path does not belong to its owning mount".to_owned()));
        };
        if mount.ignore_rules.is_credential_file(local_rel) {
            return Err((
                "secret_file_blocked",
                format!("access denied: '{virtual_rel_path}' matches credential/secret exclusion rules"),
            ));
        }
        if mount.ignore_rules.is_ignored(local_rel) {
            return Err((
                "excluded_path",
                format!("access denied: '{virtual_rel_path}' is excluded by vault ignore rules"),
            ));
        }
        let live_path = join_rel_path(&mount.canonical_root, local_rel);
        let safe_abs = mount
            .ignore_rules
            .verify_allowed_target(&mount.canonical_root, &live_path)
            .map_err(|_| ("forbidden", "path is excluded or escapes vault root".to_owned()))?;
        mount
            .ignore_rules
            .verify_allowed_target(&mount.canonical_root, indexed_abs_path)
            .map_err(|_| ("forbidden", "path is excluded or escapes vault root".to_owned()))?;
        Ok(safe_abs)
    }

    /// Number of currently indexed Markdown notes.
    pub fn indexed_note_count(&self) -> u64 {
        self.note_order.len() as u64
    }

    /// Number of currently indexed attachments.
    pub fn indexed_attachment_count(&self) -> u64 {
        self.attachment_order.len() as u64
    }

    pub fn vector_chunk_count(&self) -> usize {
        self.vector_index.chunk_count()
    }

    pub fn vector_note_count(&self) -> usize {
        self.vector_index.note_count()
    }

    pub fn vector_dims(&self) -> usize {
        self.vector_index.dims()
    }

    pub fn clear_vectors(&mut self) {
        self.vector_index.clear();
    }

    /// Extract heading-aware contextual chunks for all allowed live notes not yet embedded
    /// under `model_id`, WITHOUT performing any network or disk I/O.
    ///
    /// Notes excluded by `.kb-rag-ignore`, secrets (`.env`, `*.pem`, `*.key`), `_staging/`,
    /// or `review_status: pending` are never present in `self.notes` and therefore never chunked.
    #[must_use]
    pub fn extract_pending_embedding_work(&self, model_id: &str) -> PendingEmbeddingWork {
        let same_model = self.vector_index.model_id == model_id;
        let mut all_live_hashes: HashSet<[u8; 32]> = HashSet::new();
        let mut pending_notes: Vec<PendingNoteChunks> = Vec::new();
        let mut already_indexed_notes = 0usize;
        let mut already_indexed_slots: HashSet<usize> = HashSet::new();

        for (slot, note) in self.live_notes_in_order() {
            if same_model
                && self
                    .vector_index
                    .indexed_note_keys
                    .get(&slot)
                    .is_some_and(|(p, h)| p == &note.rel_path && h == &note.content_hash)
            {
                already_indexed_notes += 1;
                already_indexed_slots.insert(slot);
                continue;
            }
            let chunks = chunk_markdown_note(
                &note.rel_path,
                &note.title,
                &note.content,
                note.frontmatter_end_line as usize,
                &note.outline,
                ChunkingOptions::default(),
            );
            for c in &chunks {
                all_live_hashes.insert(c.chunk_blake3);
            }
            pending_notes.push(PendingNoteChunks {
                note_slot: slot,
                rel_path: note.rel_path.clone(),
                content_hash: note.content_hash.clone(),
                chunks,
            });
        }

        if !already_indexed_slots.is_empty() {
            for entry in &self.vector_index.entries {
                if already_indexed_slots.contains(&entry.note_slot) {
                    all_live_hashes.insert(entry.chunk_blake3);
                }
            }
        }

        PendingEmbeddingWork {
            model_id: model_id.to_owned(),
            notes: pending_notes,
            all_live_hashes,
            already_indexed_notes,
        }
    }

    /// Swap a completed background [`EmbeddedWorkBatch`] into the in-memory `VectorIndex`,
    /// discarding any note whose content changed or was evicted while HTTP embedding ran.
    pub fn apply_embedded_work(&mut self, batch: EmbeddedWorkBatch) -> usize {
        self.vector_index
            .apply_batch(&batch.model_id, batch.dims, batch.notes, &self.notes)
    }

    /// Return a lightweight, zero-content metadata snapshot for local MCP `vault_status`.
    pub fn mcp_status(&self) -> VaultStatusSnapshot {
        let vault_roots: Vec<String> = self
            .mounts
            .iter()
            .map(|m| {
                clean_canonical_vault_path(m.canonical_root.clone())
                    .display()
                    .to_string()
            })
            .collect();
        let vault_root = vault_roots.first().cloned().unwrap_or_default();
        let mount_count = self.mounts.len();
        let include_mounts = self.mounts.len() > 1 || !self.mounts[0].name.is_empty();
        match self.check_mount_live() {
            Ok(()) => {
                let mounts = if include_mounts {
                    let mut note_counts = vec![0u64; self.mounts.len()];
                    for (_, note) in self.live_notes_in_order() {
                        if let Some(c) = note_counts.get_mut(note.mount_idx) {
                            *c = c.saturating_add(1);
                        }
                    }
                    let mut att_counts = vec![0u64; self.mounts.len()];
                    for (_, att) in self.live_attachments_in_order() {
                        if let Some(c) = att_counts.get_mut(att.mount_idx) {
                            *c = c.saturating_add(1);
                        }
                    }
                    self.mounts
                        .iter()
                        .enumerate()
                        .map(|(idx, m)| VaultMountStatus {
                            name: m.name.clone(),
                            root: vault_roots[idx].clone(),
                            indexed_note_count: note_counts[idx],
                            indexed_attachment_count: att_counts[idx],
                        })
                        .collect()
                } else {
                    Vec::new()
                };
                let extraction_warnings = self.collect_all_extraction_warnings();
                VaultStatusSnapshot {
                    status: "online".to_owned(),
                    status_message: None,
                    vault_root,
                    vault_roots,
                    mount_count,
                    mounts,
                    vault_revision: self.vault_revision,
                    indexed_note_count: self.indexed_note_count(),
                    indexed_attachment_count: self.indexed_attachment_count(),
                    total_indexed_file_count: self.total_file_count(),
                    excluded_secret_file_count: self.excluded_secret_count,
                    staging_file_count: self.staged_note_count,
                    tag_count: self.tag_counts.len(),
                    link_count: self.total_links,
                    extraction_warnings,
                }
            }
            Err(reason) => {
                let mounts = if include_mounts {
                    self.mounts
                        .iter()
                        .enumerate()
                        .map(|(idx, m)| VaultMountStatus {
                            name: m.name.clone(),
                            root: vault_roots[idx].clone(),
                            indexed_note_count: 0,
                            indexed_attachment_count: 0,
                        })
                        .collect()
                } else {
                    Vec::new()
                };
                VaultStatusSnapshot {
                    status: "mount_unavailable".to_owned(),
                    status_message: Some(reason),
                    vault_root,
                    vault_roots,
                    mount_count,
                    mounts,
                    vault_revision: self.vault_revision,
                    indexed_note_count: 0,
                    indexed_attachment_count: 0,
                    total_indexed_file_count: 0,
                    excluded_secret_file_count: 0,
                    staging_file_count: 0,
                    tag_count: 0,
                    link_count: 0,
                    extraction_warnings: Vec::new(),
                }
            }
        }
    }

    /// Count live indexed notes matching optional structured frontmatter and point-in-time `as_of` filters.
    ///
    /// Fails closed if any mount is unavailable or if any filter is invalid.
    pub fn count_matching_notes(&self, filters: SearchFilters<'_>) -> Result<u64, TunnelErrorPayload> {
        if let Err(reason) = self.check_mount_live() {
            return Err(TunnelErrorPayload::new("mount_unavailable", reason));
        }
        let strict_as_of = filters.strict_as_of || (filters.as_of.is_some() && self.as_of_no_mtime_fallback);
        let as_of_cutoff = validate_search_filters(&filters, self.as_of_no_mtime_fallback)?;
        let count = self
            .live_notes_in_order()
            .filter(|(_, note)| {
                matches_metadata_and_as_of(
                    note,
                    filters.frontmatter,
                    as_of_cutoff,
                    filters.as_of_field,
                    strict_as_of,
                )
            })
            .count() as u64;
        Ok(count)
    }

    fn verify_note_source_freshness(&self, note: &IndexedNote) -> Result<(), String> {
        if !note.has_source_provenance {
            return Ok(());
        }
        let Some(mount) = self.mounts.get(note.mount_idx) else {
            return Err("stale_source_needs_reverify: note mount unavailable".to_owned());
        };
        verify_source_freshness(
            &mount.canonical_root,
            &mount.ignore_rules,
            &note.frontmatter,
            &note.content,
        )
    }

    fn collect_all_extraction_warnings(&self) -> Vec<String> {
        let mut warnings: Vec<String> = self.ingest_extraction_warnings.values().cloned().collect();
        for (_, note) in self.live_notes_in_order() {
            if let Err(stale_msg) = self.verify_note_source_freshness(note) {
                warnings.push(format!("{}: {stale_msg}", note.rel_path));
            }
            warnings.extend(collect_note_extraction_warnings(
                &note.rel_path,
                &note.frontmatter,
                &note.content,
            ));
        }
        warnings.truncate(100);
        warnings
    }

    #[allow(clippy::too_many_arguments)]
    fn rank_notes_for_search<'a, F>(
        &'a self,
        raw_query: &str,
        limit: usize,
        scope: &TunnelScope,
        query_embedding: Option<&[f32]>,
        min_cosine: f32,
        as_of_cutoff: Option<i64>,
        matches_filter: F,
    ) -> SearchRanking<'a>
    where
        F: Fn(&IndexedNote) -> bool,
    {
        let query_norm = normalize_t2s(raw_query);
        let stripped_query = if query_norm.is_ascii() {
            None
        } else {
            Some(strip_cjk_question_boilerplate(&query_norm))
        };
        let mut query_tokens = tokenize_bilingual(stripped_query.as_deref().unwrap_or(&query_norm));
        let effective_query = if query_tokens.is_empty() {
            query_tokens = tokenize_bilingual(&query_norm);
            query_norm.as_str()
        } else {
            stripped_query.as_deref().unwrap_or(&query_norm)
        };
        let weighted_query_tokens = build_weighted_query_tokens(effective_query, &query_tokens, &self.bm25);
        let expanded_query_tokens: Vec<(String, f64)> = self
            .adaptation
            .as_ref()
            .filter(|a| a.enabled && !a.glossary.is_empty())
            .map(|a| a.expand_query_tokens(effective_query, &query_tokens, |tok| self.bm25.has_postings(tok)))
            .unwrap_or_default();
        let primary_query_tokens: Vec<String> = weighted_query_tokens
            .iter()
            .filter(|(_, w)| *w >= 0.99)
            .map(|(tok, _)| tok.clone())
            .collect();
        let primary_token_count = primary_query_tokens.len();
        let has_primary_tokens = primary_token_count > 0;
        let literal_needle = collapse_ascii_whitespace(&query_norm);
        let spaced_query = normalize_stem_separators(&literal_needle);
        let stem_matcher = QueryStemMatcher::new(&literal_needle, &spaced_query);
        let literal_matcher = LiteralNeedleMatcher::new(&literal_needle);
        let check_exact_literal = is_phrase_or_literal_query(&literal_needle, &weighted_query_tokens);
        let asks_for_historical = query_asks_for_draft_or_historical(&query_norm);

        let (bm25_scores, total_query_idf) = self.bm25.score_query_weighted(&weighted_query_tokens);
        let exp_bm25_scores = if expanded_query_tokens.is_empty() {
            Vec::new()
        } else {
            self.bm25.score_query_weighted(&expanded_query_tokens).0
        };
        struct Bm25Candidate<'b> {
            doc_idx: usize,
            base_score: f64,
            status_mult: f64,
            score: f64,
            bm25_matched: bool,
            coverage: f64,
            can_be_exact_literal: bool,
            exact_literal: ExactLiteralMatch,
            stem_matched: bool,
            note: &'b IndexedNote,
        }
        let mut bm25_candidates: Vec<Bm25Candidate<'_>> = Vec::new();
        let mut literal_scratch = String::new();
        let mut t2s_scratch = String::new();
        let mut visible_buf = String::new();

        for (doc_idx, slot) in self.notes.iter().enumerate() {
            let Some(note) = slot.as_ref() else {
                continue;
            };
            if !matches_filter(note) {
                continue;
            }

            let mut score = 0.0_f64;
            let mut matched_idf = 0.0_f64;
            let mut bm25_matched = false;
            let mut matched_primary_count = 0_u32;

            if let Some(&(bm25_val, m_idf, primary_hits)) = bm25_scores.get(doc_idx)
                && m_idf > 0.0
                && (!has_primary_tokens || primary_hits > 0)
            {
                score += bm25_val;
                matched_idf = m_idf;
                bm25_matched = true;
                matched_primary_count = primary_hits;
            }

            if let Some(&(exp_bm25_val, exp_m_idf, _)) = exp_bm25_scores.get(doc_idx)
                && exp_m_idf > 0.0
            {
                score += exp_bm25_val;
                matched_idf = (matched_idf + exp_m_idf).min(total_query_idf.max(exp_m_idf));
                bm25_matched = true;
            }

            let stem_match = evaluate_filename_stem_match(note, &stem_matcher, &self.bm25, total_query_idf);
            let stem_matched = !matches!(stem_match, StemMatch::None);

            if note.title_norm == query_norm {
                score += 12.0;
            } else if matches!(stem_match, StemMatch::Exact) {
                score += 10.0;
            } else if contains_literal_with_boundaries(&note.title_norm, &literal_needle)
                || contains_literal_with_boundaries(&note.rel_path_norm, &literal_needle)
            {
                score += 6.0;
            } else if note.aliases_norm.iter().any(|a| a == &query_norm) {
                score += 10.0;
            }

            if score > 0.0 || matches!(stem_match, StemMatch::Phrase(_)) {
                // Only run cryptographic freshness verification on matched provenance-bearing candidates.
                if self.verify_note_source_freshness(note).is_err() {
                    continue;
                }
                let coverage = if total_query_idf > 0.0 {
                    (matched_idf / total_query_idf).clamp(0.0, 1.0)
                } else {
                    1.0
                };
                if total_query_idf > 0.0 {
                    score *= 0.40 + 0.95 * coverage * coverage;
                }
                if let StemMatch::Phrase(stem_boost) = stem_match {
                    score += stem_boost;
                }
                // A verbatim match of `literal_needle` must contain every primary query token,
                // so skip full-body line scans in O(1) for partial-token matches.
                let can_be_exact_literal = check_exact_literal
                    && (!has_primary_tokens || (matched_primary_count as usize) >= primary_token_count);
                let status_mult = if !asks_for_historical {
                    effective_status_multiplier(note, as_of_cutoff)
                } else {
                    1.0
                };
                bm25_candidates.push(Bm25Candidate {
                    doc_idx,
                    base_score: score,
                    status_mult,
                    score: score * status_mult,
                    bm25_matched,
                    coverage,
                    can_be_exact_literal,
                    exact_literal: ExactLiteralMatch::None,
                    stem_matched,
                    note,
                });
            }
        }

        // Pre-filtered semantic chunk scoring (filter by scope/prefix/tag/mount BEFORE top-K scoring).
        let mut semantic_candidates: Vec<(usize, SemanticChunkMatch)> = Vec::new();
        if let Some(q_emb) = query_embedding
            && !self.vector_index.is_empty()
            && q_emb.len() == self.vector_index.dims()
        {
            let dims = self.vector_index.dims();
            let floor = min_cosine.clamp(0.0, 1.0);
            let mut best_by_slot: HashMap<usize, SemanticChunkMatch> = HashMap::new();

            for (idx, entry) in self.vector_index.entries.iter().enumerate() {
                let Some(note) = self.notes.get(entry.note_slot).and_then(Option::as_ref) else {
                    continue;
                };
                if !matches_filter(note) {
                    continue;
                }
                let vec_start = idx * dims;
                let chunk_vec = &self.vector_index.vectors[vec_start..vec_start + dims];
                let cos = dot_f32_i8(q_emb, chunk_vec, entry.scale);
                if cos < floor {
                    continue;
                }
                match best_by_slot.get_mut(&entry.note_slot) {
                    Some(prev) => {
                        if cos > prev.cosine {
                            prev.cosine = cos;
                            prev.start_line = entry.start_line;
                            prev.end_line = entry.end_line;
                            prev.heading_path.clone_from(&entry.heading_path);
                        }
                    }
                    None => {
                        best_by_slot.insert(
                            entry.note_slot,
                            SemanticChunkMatch {
                                cosine: cos,
                                start_line: entry.start_line,
                                end_line: entry.end_line,
                                heading_path: entry.heading_path.clone(),
                            },
                        );
                    }
                }
            }

            if !best_by_slot.is_empty() {
                semantic_candidates = best_by_slot
                    .into_iter()
                    .filter(|(slot, _)| {
                        self.notes
                            .get(*slot)
                            .and_then(Option::as_ref)
                            .is_some_and(|n| self.verify_note_source_freshness(n).is_ok())
                    })
                    .collect();
                if !semantic_candidates.is_empty() {
                    semantic_candidates.sort_by(|a, b| {
                        b.1.cosine
                            .partial_cmp(&a.1.cosine)
                            .unwrap_or(std::cmp::Ordering::Equal)
                            .then_with(|| self.note_at(a.0).rel_path.cmp(&self.note_at(b.0).rel_path))
                    });
                    let top_cos = semantic_candidates[0].1.cosine;
                    let gap_floor = (top_cos - SEMANTIC_RELATIVE_GAP).max(floor);
                    semantic_candidates.retain(|(_, m)| m.cosine >= gap_floor);
                    let sem_cap = (limit * 3).clamp(24, SEMANTIC_MAX_CANDIDATE_NOTES);
                    if semantic_candidates.len() > sem_cap {
                        semantic_candidates.truncate(sem_cap);
                    }
                }
            }
        }

        struct FusedEntry {
            rrf_score: f64,
            bm25_matched: bool,
            coverage: f64,
            exact_literal: ExactLiteralMatch,
            stem_matched: bool,
            sem_match: Option<SemanticChunkMatch>,
        }
        struct FinalCandidate<'b> {
            doc_idx: usize,
            score: f64,
            bm25_matched: bool,
            bm25_coverage: f64,
            exact_literal: ExactLiteralMatch,
            stem_matched: bool,
            link_authority_boosted: bool,
            sem_match: Option<SemanticChunkMatch>,
            note: &'b IndexedNote,
        }
        let mut engine = "local_bm25_t2s";
        let mut scored: Vec<FinalCandidate<'_>> = Vec::new();
        let def_exact_add = (3.8 * total_query_idf).max(16.5);
        let plain_exact_add = (3.0 * total_query_idf).max(12.0);
        let fence_exact_add = (2.2 * total_query_idf).max(9.0);
        let adaptation_hub_active = self
            .adaptation
            .as_ref()
            .is_some_and(|a| a.enabled && !a.hub_notes.is_empty());

        if !semantic_candidates.is_empty() {
            engine = "local_hybrid_bm25_vec";
            for cand in &mut bm25_candidates {
                if cand.can_be_exact_literal {
                    cand.exact_literal = note_exact_literal_match_fast(
                        cand.note,
                        &literal_matcher,
                        &mut literal_scratch,
                        &mut t2s_scratch,
                        &mut visible_buf,
                    );
                    let boosted = apply_exact_literal_score(
                        cand.base_score,
                        cand.exact_literal,
                        def_exact_add,
                        plain_exact_add,
                        fence_exact_add,
                    );
                    cand.score = boosted * cand.status_mult;
                }
            }
            bm25_candidates.sort_by(|a, b| {
                b.score
                    .partial_cmp(&a.score)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| a.note.rel_path.cmp(&b.note.rel_path))
            });

            // Reciprocal Rank Fusion (`1 / (k + rank)`) across BM25 and pre-filtered dense semantic ranks.
            let mut fused: HashMap<usize, FusedEntry> =
                HashMap::with_capacity(bm25_candidates.len() + semantic_candidates.len());

            for (rank0, cand) in bm25_candidates.iter().enumerate() {
                let mut contrib = RRF_SCORE_SCALE / (RRF_K + (rank0 + 1) as f64);
                match cand.exact_literal {
                    ExactLiteralMatch::Definition => {
                        contrib += 0.50 * RRF_SCORE_SCALE / (RRF_K + 1.0);
                    }
                    ExactLiteralMatch::Plain => {
                        contrib += 0.35 * RRF_SCORE_SCALE / (RRF_K + 1.0);
                    }
                    ExactLiteralMatch::CodeFence => {
                        contrib += 0.20 * RRF_SCORE_SCALE / (RRF_K + 1.0);
                    }
                    ExactLiteralMatch::None => {}
                }
                fused.insert(
                    cand.doc_idx,
                    FusedEntry {
                        rrf_score: contrib,
                        bm25_matched: cand.bm25_matched,
                        coverage: cand.coverage,
                        exact_literal: cand.exact_literal,
                        stem_matched: cand.stem_matched,
                        sem_match: None,
                    },
                );
            }

            for (rank0, (doc_idx, sem_match)) in semantic_candidates.into_iter().enumerate() {
                let contrib = RRF_SCORE_SCALE / (RRF_K + (rank0 + 1) as f64);
                fused
                    .entry(doc_idx)
                    .and_modify(|entry| {
                        entry.rrf_score += contrib;
                        entry.sem_match = Some(sem_match.clone());
                    })
                    .or_insert(FusedEntry {
                        rrf_score: contrib,
                        bm25_matched: false,
                        coverage: 0.0,
                        exact_literal: ExactLiteralMatch::None,
                        stem_matched: false,
                        sem_match: Some(sem_match),
                    });
            }

            scored = fused
                .into_iter()
                .filter_map(|(doc_idx, mut entry)| {
                    let note = self.notes.get(doc_idx).and_then(Option::as_ref)?;
                    if !asks_for_historical {
                        entry.rrf_score *= effective_status_multiplier(note, as_of_cutoff);
                    }
                    Some(FinalCandidate {
                        doc_idx,
                        score: entry.rrf_score,
                        bm25_matched: entry.bm25_matched,
                        bm25_coverage: entry.coverage,
                        exact_literal: entry.exact_literal,
                        stem_matched: entry.stem_matched,
                        link_authority_boosted: false,
                        sem_match: entry.sem_match,
                        note,
                    })
                })
                .collect();
        } else if !bm25_candidates.is_empty() {
            // Exact branch-and-bound for body exact-literal scanning in BM25-only mode:
            // evaluate `note_exact_literal_match` in descending order of maximum possible pre-link
            // score and stop once remaining candidates cannot reach either the top `PPR_MAX_SEEDS`
            // pre-link seeds or the top `limit` final hits even under maximum link + hub boosts.
            let max_link_mult = if self.total_links > 0 {
                1.0 + PRIMARY_LINK_BOOST_MAX
            } else {
                1.0
            };
            let max_hub_mult = if adaptation_hub_active {
                1.0 + ADAPTATION_HUB_BOOST_MAX
            } else {
                1.0
            };
            let max_post_boost = max_link_mult * max_hub_mult;

            let mut exact_queue: Vec<(usize, f64)> = Vec::new();
            let mut top_seeds: Vec<(f64, usize)> = Vec::with_capacity(PPR_MAX_SEEDS);
            let mut top_limit: Vec<(f64, usize)> = Vec::with_capacity(limit);

            for (idx, cand) in bm25_candidates.iter().enumerate() {
                if self.total_links > 0 {
                    upsert_top_k_floor(&mut top_seeds, PPR_MAX_SEEDS, idx, cand.score);
                }
                upsert_top_k_floor(&mut top_limit, limit, idx, cand.score);
                if cand.can_be_exact_literal {
                    let max_pre_link = (cand.base_score * 1.65 + def_exact_add) * cand.status_mult;
                    exact_queue.push((idx, max_pre_link));
                }
            }

            if !exact_queue.is_empty() {
                exact_queue.sort_by(|a, b| {
                    b.1.partial_cmp(&a.1)
                        .unwrap_or(std::cmp::Ordering::Equal)
                        .then_with(|| {
                            bm25_candidates[a.0]
                                .note
                                .rel_path
                                .cmp(&bm25_candidates[b.0].note.rel_path)
                        })
                });
                for (cand_idx, max_pre_link) in exact_queue {
                    let seed_floor = if self.total_links > 0 {
                        top_k_min_score(&top_seeds, PPR_MAX_SEEDS)
                    } else {
                        f64::INFINITY
                    };
                    let limit_floor = top_k_min_score(&top_limit, limit);
                    if max_pre_link < seed_floor - 1e-9 && max_pre_link * max_post_boost < limit_floor - 1e-9 {
                        break;
                    }
                    let cand = &mut bm25_candidates[cand_idx];
                    cand.exact_literal = note_exact_literal_match_fast(
                        cand.note,
                        &literal_matcher,
                        &mut literal_scratch,
                        &mut t2s_scratch,
                        &mut visible_buf,
                    );
                    if cand.exact_literal != ExactLiteralMatch::None {
                        let boosted = apply_exact_literal_score(
                            cand.base_score,
                            cand.exact_literal,
                            def_exact_add,
                            plain_exact_add,
                            fence_exact_add,
                        );
                        cand.score = boosted * cand.status_mult;
                        if self.total_links > 0 {
                            upsert_top_k_floor(&mut top_seeds, PPR_MAX_SEEDS, cand_idx, cand.score);
                        }
                        upsert_top_k_floor(&mut top_limit, limit, cand_idx, cand.score);
                    }
                }
            }

            scored = bm25_candidates
                .into_iter()
                .map(|cand| FinalCandidate {
                    doc_idx: cand.doc_idx,
                    score: cand.score,
                    bm25_matched: cand.bm25_matched,
                    bm25_coverage: cand.coverage,
                    exact_literal: cand.exact_literal,
                    stem_matched: cand.stem_matched,
                    link_authority_boosted: false,
                    sem_match: None,
                    note: cand.note,
                })
                .collect();
        } else {
            // Substring fallback when query is punctuation-heavy or very short (enforce identifier
            // boundaries and HTML comment suppression so filtered atomic queries never leak substrings).
            engine = "local_substring_fallback";
            for (doc_idx, note) in self.live_notes_in_order() {
                if !matches_filter(note) {
                    continue;
                }
                collapse_ascii_whitespace_into(&note.title_norm, &mut literal_scratch);
                let title_hit = contains_literal_with_boundaries(&literal_scratch, &literal_needle);
                let body_hit = !title_hit
                    && note_exact_literal_match_fast(
                        note,
                        &literal_matcher,
                        &mut literal_scratch,
                        &mut t2s_scratch,
                        &mut visible_buf,
                    ) != ExactLiteralMatch::None;
                if (title_hit || body_hit) && self.verify_note_source_freshness(note).is_ok() {
                    let mut score = if title_hit { 6.0 } else { 1.0 };
                    if !asks_for_historical {
                        score *= effective_status_multiplier(note, as_of_cutoff);
                    }
                    scored.push(FinalCandidate {
                        doc_idx,
                        score,
                        bm25_matched: false,
                        bm25_coverage: 0.0,
                        exact_literal: ExactLiteralMatch::None,
                        stem_matched: false,
                        link_authority_boosted: false,
                        sem_match: None,
                        note,
                    });
                }
            }
        }

        // Fuse bounded, deterministic in-memory link authority + query-seeded PPR graph mass
        // strictly over notes passing `scope` and `matches_filter` (preserving strict PIT `as_of`
        // and frontmatter invariance so excluded/future notes never influence primary rankings).
        let boost_scale = if engine == "local_hybrid_bm25_vec" {
            PRIMARY_RRF_LINK_BOOST_MAX / PRIMARY_LINK_BOOST_MAX
        } else {
            1.0
        };
        let max_post_boost_after_ppr = (if self.total_links > 0 {
            1.0 + PRIMARY_LINK_BOOST_MAX * boost_scale
        } else {
            1.0
        }) * (if adaptation_hub_active {
            1.0 + ADAPTATION_HUB_BOOST_MAX * boost_scale
        } else {
            1.0
        });
        // Exact pre-boost cutoff: any candidate whose score * max_post_boost_after_ppr is strictly
        // below the `limit`-th largest unboosted score can never reach the final top `limit`.
        let post_boost_min_score =
            if limit > 0 && (self.total_links > 0 || adaptation_hub_active) && scored.len() > limit {
                let mut raw_scores: Vec<f64> = scored.iter().map(|c| c.score).collect();
                let kth_idx = limit - 1;
                let (_, kth_ref, _) = raw_scores.select_nth_unstable_by(kth_idx, |a, b| b.total_cmp(a));
                (*kth_ref / max_post_boost_after_ppr) - 1e-9
            } else {
                0.0
            };

        if self.total_links > 0 && !scored.is_empty() {
            let mut seed_indices: Vec<usize> = (0..scored.len()).collect();
            let seed_count = seed_indices.len().min(PPR_MAX_SEEDS);
            let seed_cmp = |&a: &usize, &b: &usize| {
                scored[b]
                    .score
                    .partial_cmp(&scored[a].score)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| scored[a].note.rel_path.cmp(&scored[b].note.rel_path))
            };
            if seed_indices.len() > seed_count {
                seed_indices.select_nth_unstable_by(seed_count, seed_cmp);
                seed_indices.truncate(seed_count);
            }
            seed_indices.sort_by(seed_cmp);
            let ppr_seeds: Vec<(usize, f64)> = seed_indices
                .into_iter()
                .map(|idx| (scored[idx].doc_idx, scored[idx].score))
                .collect();
            let graph_ppr = self.compute_primary_ppr_graph_mass(&ppr_seeds, scope, &matches_filter);
            let mut seen_marks: Vec<u32> = vec![0; self.notes.len()];
            let mut mark_gen: u32 = 0;
            let log_sat = (1.0 + PRIMARY_INBOUND_AUTH_SATURATION).ln();

            for cand in &mut scored {
                if cand.score < post_boost_min_score {
                    continue;
                }
                let note = cand.note;
                mark_gen = mark_gen.wrapping_add(1);
                if mark_gen == 0 {
                    seen_marks.fill(0);
                    mark_gen = 1;
                }
                let in_deg = self.filtered_inbound_degree_slot(
                    cand.doc_idx,
                    &note.rel_path,
                    scope,
                    &matches_filter,
                    &mut seen_marks,
                    mark_gen,
                );
                if in_deg == 0 {
                    continue;
                }
                let inbound_term = PRIMARY_INBOUND_AUTH_WEIGHT * ((1.0 + in_deg as f64).ln() / log_sat).min(1.0);
                let ppr_mass = graph_ppr.get(cand.doc_idx).copied().unwrap_or(0.0);
                let ppr_term = if ppr_mass >= PPR_MIN_RESULT_SCORE {
                    PRIMARY_PPR_MASS_WEIGHT * (ppr_mass / (ppr_mass + PRIMARY_PPR_HALF_SAT))
                } else {
                    0.0
                };
                let link_boost = (inbound_term + ppr_term).min(PRIMARY_LINK_BOOST_MAX) * boost_scale;
                if link_boost > 0.0 {
                    cand.score *= 1.0 + link_boost;
                    cand.link_authority_boosted = true;
                }
            }
        }

        // Apply opt-in local citation-hub weighting strictly to surviving matched candidates
        // (which already passed scope, path_prefix, tag, frontmatter, as_of, strict_as_of,
        // ignore/exclude-glob, secret-file, and source-freshness checks).
        if let Some(adaptation) = self
            .adaptation
            .as_ref()
            .filter(|a| a.enabled && !a.hub_notes.is_empty())
            && !scored.is_empty()
        {
            for cand in &mut scored {
                if cand.score < post_boost_min_score {
                    continue;
                }
                let hub_boost = adaptation.hub_boost_for_path(&cand.note.rel_path) * boost_scale;
                if hub_boost > 0.0 {
                    cand.score *= 1.0 + hub_boost;
                }
            }
        }

        let cmp = |a: &FinalCandidate<'_>, b: &FinalCandidate<'_>| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.note.rel_path.cmp(&b.note.rel_path))
        };

        let total_matches = scored.len();
        let truncated = total_matches > limit;
        if scored.len() > limit {
            scored.select_nth_unstable_by(limit, cmp);
            scored.truncate(limit);
        }
        scored.sort_by(cmp);

        // Precompute weighted token IDFs once for snippet scoring across the final top `limit` hits.
        let mut snippet_tokens = query_tokens.clone();
        let mut token_idfs: Vec<f64> = weighted_query_tokens
            .iter()
            .map(|(tok, weight)| self.bm25.idf(tok) * *weight)
            .collect();
        for (tok, weight) in &expanded_query_tokens {
            snippet_tokens.push(tok.clone());
            token_idfs.push(self.bm25.idf(tok) * *weight);
        }

        // Compute contextual snippet windows only for the top `limit` hits to avoid full-file scans on discarded matches.
        let hits: Vec<ScoredRankedNote<'_>> = scored
            .into_iter()
            .map(|cand| {
                let note = cand.note;
                let lexical_window = best_matching_window(
                    &note.content,
                    note.frontmatter_end_line as usize,
                    &note.outline,
                    &snippet_tokens,
                    &token_idfs,
                    &query_norm,
                );
                let (window, semantic_chunk_matched, semantic_score) = match cand.sem_match {
                    Some(sem) => {
                        let sem_start = sem.start_line as usize;
                        let sem_end = sem.end_line as usize;
                        let lexical_overlaps_sem = lexical_window
                            .as_ref()
                            .is_some_and(|w| w.start_line <= sem_end && w.end_line >= sem_start);
                        let lexical_hit_is_giant_line = lexical_window.as_ref().is_some_and(|w| {
                            note.content
                                .lines()
                                .nth(w.match_line.saturating_sub(1))
                                .is_some_and(|l| l.len() > MAX_NEIGHBOR_CONTEXT_LINE_BYTES)
                        });
                        let prefer_semantic_span = lexical_window.is_none()
                            || !cand.bm25_matched
                            || (!lexical_overlaps_sem
                                && (cand.bm25_coverage < SEMANTIC_WINDOW_COVERAGE_OVERRIDE
                                    || lexical_hit_is_giant_line));
                        let chosen = if prefer_semantic_span {
                            build_semantic_chunk_window(
                                &note.content,
                                note.frontmatter_end_line as usize,
                                sem_start,
                                sem_end,
                                sem.heading_path,
                                &note.outline,
                            )
                            .or(lexical_window)
                        } else {
                            lexical_window
                        };
                        (chosen, true, Some(sem.cosine))
                    }
                    None => (lexical_window, false, None),
                };
                let status_label = effective_status_label(&note.frontmatter, as_of_cutoff);
                let (outlinks, total_outlinks) = self.search_hit_outlinks(&note.rel_path, scope, &matches_filter);
                ScoredRankedNote {
                    score: cand.score,
                    bm25_matched: cand.bm25_matched,
                    exact_literal: cand.exact_literal,
                    stem_matched: cand.stem_matched,
                    link_authority_boosted: cand.link_authority_boosted,
                    semantic_chunk_matched,
                    semantic_score,
                    note,
                    window,
                    status_label,
                    outlinks,
                    total_outlinks,
                }
            })
            .collect();

        let match_tokens = if primary_query_tokens.is_empty() {
            query_tokens.clone()
        } else {
            primary_query_tokens
        };

        SearchRanking {
            engine,
            query_norm,
            primary_query_tokens: match_tokens,
            asks_for_historical,
            total_matches,
            truncated,
            hits,
        }
    }

    /// Execute a compact, high-recall local search for MCP `vault_search`, sharing the exact
    /// bilingual BM25 + T2S + heading/tag/alias + snippet window + wikilink PPR ranking core
    /// used by `handle_search_notes`.
    pub fn mcp_search(
        &self,
        query: &str,
        path_prefix: Option<&str>,
        tag: Option<&str>,
        limit: Option<u32>,
    ) -> Result<VaultSearchOutput, TunnelErrorPayload> {
        self.mcp_search_with_filters(
            query,
            path_prefix,
            tag,
            limit,
            SearchFilters::default(),
            None,
            DEFAULT_EMBEDDINGS_MIN_COSINE,
        )
    }

    /// Execute local MCP `vault_search` with an optional pre-computed L2-normalized query embedding
    /// (computed asynchronously before acquiring any `LocalVaultIndex` lock).
    pub fn mcp_search_with_query_embedding(
        &self,
        query: &str,
        path_prefix: Option<&str>,
        tag: Option<&str>,
        limit: Option<u32>,
        query_embedding: Option<&[f32]>,
        min_cosine: f32,
    ) -> Result<VaultSearchOutput, TunnelErrorPayload> {
        self.mcp_search_with_filters(
            query,
            path_prefix,
            tag,
            limit,
            SearchFilters::default(),
            query_embedding,
            min_cosine,
        )
    }

    /// Execute local MCP `vault_search` with optional structured frontmatter partitioning,
    /// point-in-time `as_of` filtering, and an optional pre-computed query embedding.
    #[allow(clippy::too_many_arguments)]
    pub fn mcp_search_with_filters(
        &self,
        query: &str,
        path_prefix: Option<&str>,
        tag: Option<&str>,
        limit: Option<u32>,
        filters: SearchFilters<'_>,
        query_embedding: Option<&[f32]>,
        min_cosine: f32,
    ) -> Result<VaultSearchOutput, TunnelErrorPayload> {
        if let Err(reason) = self.check_mount_live() {
            return Err(TunnelErrorPayload::new("mount_unavailable", reason));
        }

        let raw_query = query.trim();
        if raw_query.is_empty() {
            return Err(TunnelErrorPayload::new("invalid_args", "query must not be empty"));
        }

        let as_of_cutoff = validate_search_filters(&filters, self.as_of_no_mtime_fallback)?;
        let strict_as_of = filters.strict_as_of || self.as_of_no_mtime_fallback;

        let normalized_prefix = match path_prefix.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw_prefix) => {
                let trailing_slash = raw_prefix.ends_with('/') || raw_prefix.ends_with('\\');
                let norm = normalize_rel_path(raw_prefix)
                    .map_err(|err| TunnelErrorPayload::new("path_traversal_denied", err.to_string()))?;
                if self.is_virtual_path_credential(&norm) {
                    return Err(TunnelErrorPayload::new(
                        "secret_file_blocked",
                        format!("access denied: path_prefix '{norm}' matches credential/secret exclusion rules"),
                    ));
                }
                if self.is_virtual_path_ignored(&norm) {
                    return Err(TunnelErrorPayload::new(
                        "excluded_path",
                        format!("access denied: path_prefix '{norm}' is excluded by vault ignore rules"),
                    ));
                }
                let dir_prefix = format!("{norm}/");
                Some((norm, dir_prefix, trailing_slash))
            }
            None => None,
        };

        let arg_tag = match tag.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw_tag) => {
                let cleaned = raw_tag.trim_start_matches('#').trim();
                if cleaned.is_empty() {
                    return Err(TunnelErrorPayload::new(
                        "invalid_args",
                        "tag must contain at least one character after '#'",
                    ));
                }
                Some(cleaned)
            }
            None => None,
        };

        let limit = limit.unwrap_or(DEFAULT_MCP_SEARCH_LIMIT).clamp(1, MAX_MCP_SEARCH_LIMIT) as usize;
        let empty_scope = TunnelScope::default();

        let matches_prefix = |rel_path: &str| -> bool {
            let Some((ref norm, ref dir_prefix, trailing_slash)) = normalized_prefix else {
                return true;
            };
            if trailing_slash {
                rel_path.starts_with(dir_prefix.as_str())
            } else {
                rel_path == norm.as_str() || rel_path.starts_with(dir_prefix.as_str())
            }
        };

        let matches_extra = |note: &IndexedNote| -> bool {
            matches_metadata_and_as_of(
                note,
                filters.frontmatter,
                as_of_cutoff,
                filters.as_of_field,
                strict_as_of,
            )
        };

        let ranking = self.rank_notes_for_search(
            raw_query,
            limit,
            &empty_scope,
            query_embedding,
            min_cosine,
            as_of_cutoff,
            |note| {
                if !matches_prefix(&note.rel_path) {
                    return false;
                }
                if let Some(needle) = arg_tag
                    && !note.tags.iter().any(|t| t.eq_ignore_ascii_case(needle))
                {
                    return false;
                }
                matches_extra(note)
            },
        );

        let mut hits: Vec<VaultSearchHit> = Vec::with_capacity(ranking.hits.len());
        let mut ppr_seeds: Vec<(&IndexedNote, f64)> = Vec::new();
        let mut exclude_paths: HashSet<&str> = HashSet::new();

        let literal_needle = collapse_ascii_whitespace(&ranking.query_norm);
        for (idx, ranked) in ranking.hits.into_iter().enumerate() {
            let note = ranked.note;
            let matched_headings: Vec<String> = note
                .outline
                .iter()
                .filter(|h| {
                    let h_norm = normalize_t2s(&h.text);
                    let h_tokens = tokenize_line_set(&h_norm);
                    contains_literal_with_boundaries(&h_norm, &literal_needle)
                        || ranking
                            .primary_query_tokens
                            .iter()
                            .any(|t| token_matches_line(t, &h_norm, &h_tokens))
                })
                .take(5)
                .map(|h| h.text.clone())
                .collect();

            let title_tokens = tokenize_line_set(&note.title_norm);
            let mut match_reasons: Vec<String> = Vec::new();
            if note.title_norm == ranking.query_norm {
                match_reasons.push("title_exact".to_owned());
            } else if contains_literal_with_boundaries(&note.title_norm, &literal_needle)
                || ranking
                    .primary_query_tokens
                    .iter()
                    .any(|t| token_matches_line(t, &note.title_norm, &title_tokens))
            {
                match_reasons.push("title_match".to_owned());
            }
            if note.aliases_norm.iter().any(|a| {
                if a == &ranking.query_norm || contains_literal_with_boundaries(a, &literal_needle) {
                    return true;
                }
                let a_tokens = tokenize_line_set(a);
                ranking
                    .primary_query_tokens
                    .iter()
                    .any(|t| token_matches_line(t, a, &a_tokens))
            }) {
                match_reasons.push("alias_match".to_owned());
            }
            if contains_literal_with_boundaries(&note.rel_path_norm, &literal_needle) {
                match_reasons.push("path_match".to_owned());
            }
            if ranked.stem_matched {
                match_reasons.push("stem_match".to_owned());
            }
            if !matched_headings.is_empty() {
                match_reasons.push("heading_match".to_owned());
            }
            if arg_tag.is_some()
                || note.tags.iter().any(|tag_val| {
                    let t_norm = normalize_t2s(tag_val);
                    if contains_literal_with_boundaries(&t_norm, &literal_needle) {
                        return true;
                    }
                    let t_tokens = tokenize_line_set(&t_norm);
                    ranking
                        .primary_query_tokens
                        .iter()
                        .any(|tok| token_matches_line(tok, &t_norm, &t_tokens))
                })
            {
                match_reasons.push("tag_match".to_owned());
            }
            if ranked.exact_literal != ExactLiteralMatch::None {
                match_reasons.push("exact_literal".to_owned());
                if ranked.exact_literal == ExactLiteralMatch::Definition {
                    match_reasons.push("definition_match".to_owned());
                }
            }
            if ranked.link_authority_boosted {
                match_reasons.push("link_authority".to_owned());
            }
            if ranking.engine == "local_substring_fallback" {
                match_reasons.push("substring_fallback".to_owned());
            } else if ranked.bm25_matched {
                match_reasons.push("body_bm25".to_owned());
            }
            if ranked.semantic_chunk_matched {
                match_reasons.push("semantic_chunk".to_owned());
            }

            let (start_line, end_line, heading_path, snippet) = match ranked.window {
                Some(w) => (
                    Some(w.start_line as u32),
                    Some(w.end_line as u32),
                    w.heading_path,
                    w.snippet,
                ),
                None => {
                    let (fallback_start, fallback_end) = if note.line_count == 0 {
                        (None, None)
                    } else {
                        let s = note.frontmatter_end_line.saturating_add(1).min(note.line_count).max(1);
                        let e = s.saturating_add(4).min(note.line_count);
                        (Some(s), Some(e))
                    };
                    let fallback_snippet = note
                        .body_for_search()
                        .lines()
                        .map(str::trim)
                        .find(|l| !l.is_empty())
                        .unwrap_or(&note.title);
                    let snippet = if fallback_snippet.chars().count() > MAX_SNIPPET_CHARS {
                        let prefix: String = fallback_snippet
                            .chars()
                            .take(MAX_SNIPPET_CHARS.saturating_sub(1))
                            .collect();
                        format!("{prefix}…")
                    } else {
                        fallback_snippet.to_owned()
                    };
                    (fallback_start, fallback_end, None, snippet)
                }
            };

            let (locator, source_locator, extraction_warnings) = match (start_line, end_line) {
                (Some(s), Some(e)) => {
                    let (sl, warns) =
                        resolve_source_locator(&note.rel_path, &note.frontmatter, &note.content, s, e, None);
                    let compact = sl.format_compact();
                    (compact, Some(sl), warns)
                }
                _ => (format!("{}:0-0", note.rel_path), None, Vec::new()),
            };
            if ppr_seeds.len() < PPR_MAX_SEEDS {
                ppr_seeds.push((note, ranked.score));
            }
            exclude_paths.insert(note.rel_path.as_str());

            hits.push(VaultSearchHit {
                rank: idx + 1,
                file_path: note.rel_path.clone(),
                title: note.title.clone(),
                score: (ranked.score * 100.0).round() / 100.0,
                start_line,
                end_line,
                locator,
                source_locator,
                heading_path,
                matched_headings,
                tags: note.tags.iter().take(8).cloned().collect(),
                match_reasons,
                snippet,
                outlinks: ranked.outlinks,
                status: ranked.status_label,
                extraction_warnings,
            });
        }

        let related_via_wikilinks = if !ppr_seeds.is_empty() && self.total_links > 0 {
            let ppr_prefix =
                normalized_prefix.as_ref().map(
                    |(norm, dir_prefix, trailing)| {
                        if *trailing { dir_prefix.as_str() } else { norm.as_str() }
                    },
                );
            self.compute_wikilink_ppr(
                &ppr_seeds,
                &exclude_paths,
                &empty_scope,
                ppr_prefix,
                arg_tag,
                ranking.asks_for_historical,
                as_of_cutoff,
                &matches_extra,
            )
            .into_iter()
            .filter(|ppr| matches_prefix(&ppr.note.rel_path))
            .map(|ppr| VaultSearchRelated {
                file_path: ppr.note.rel_path.clone(),
                title: ppr.note.title.clone(),
                ppr_score: (ppr.score * 1000.0).round() / 1000.0,
                via: ppr.via_path,
                status: ppr.status_label,
            })
            .collect()
        } else {
            Vec::new()
        };

        let returned = hits.len();
        Ok(VaultSearchOutput {
            query: raw_query.to_owned(),
            vault_revision: self.vault_revision,
            engine: ranking.engine.to_owned(),
            total_matches: ranking.total_matches,
            returned,
            truncated: ranking.truncated,
            hits,
            related_via_wikilinks,
        })
    }

    /// Read a bounded line range from an allowed Markdown note with deterministic `[E#]`
    /// citation locator and SHA-256 + BLAKE3 snippet digests for mechanical quote verification.
    pub fn mcp_read_verified(
        &self,
        raw_path: &str,
        start_line: Option<u32>,
        end_line: Option<u32>,
        evidence_id: Option<&str>,
    ) -> Result<VaultVerifiedReadOutput, TunnelErrorPayload> {
        if let Err(reason) = self.check_mount_live() {
            return Err(TunnelErrorPayload::new("mount_unavailable", reason));
        }

        let trimmed_path = raw_path.trim();
        if trimmed_path.is_empty() {
            return Err(TunnelErrorPayload::new("invalid_args", "path must not be empty"));
        }

        let normalized = normalize_rel_path(trimmed_path)
            .map_err(|err| TunnelErrorPayload::new("path_traversal_denied", err.to_string()))?;

        if self.is_virtual_path_credential(&normalized) {
            return Err(TunnelErrorPayload::new(
                "secret_file_blocked",
                format!("access denied: '{normalized}' matches credential/secret exclusion rules"),
            ));
        }

        if self.is_virtual_path_ignored(&normalized) {
            return Err(TunnelErrorPayload::new(
                "excluded_path",
                format!("access denied: '{normalized}' is excluded by vault ignore rules"),
            ));
        }

        let ev_id = match evidence_id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                let stripped = raw.strip_prefix('[').unwrap_or(raw);
                let stripped = stripped.strip_suffix(']').unwrap_or(stripped).trim();
                if stripped.is_empty()
                    || stripped.len() > 16
                    || !stripped
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                {
                    return Err(TunnelErrorPayload::new(
                        "invalid_args",
                        "evidence_id must be 1..=16 ASCII alphanumeric, '_' or '-' characters (e.g. 'E1')",
                    ));
                }
                stripped.to_owned()
            }
            None => "E1".to_owned(),
        };

        if start_line == Some(0) {
            return Err(TunnelErrorPayload::new(
                "invalid_args",
                "start_line is 1-based and must be >= 1",
            ));
        }
        if end_line == Some(0) {
            return Err(TunnelErrorPayload::new(
                "invalid_args",
                "end_line is 1-based and must be >= 1",
            ));
        }
        if let (Some(s), Some(e)) = (start_line, end_line)
            && e < s
        {
            return Err(TunnelErrorPayload::new(
                "invalid_args",
                format!("end_line ({e}) must be >= start_line ({s})"),
            ));
        }

        let fref = self.resolve_file_ref(Some(&normalized), None)?;
        let FileRef::Note(idx) = fref else {
            return Err(TunnelErrorPayload::new(
                "invalid_args",
                format!("'{normalized}' is not a Markdown note"),
            ));
        };
        let note = self.note_at(idx);

        // Re-verify per-mount ignore rules, symlink containment, and canonical target exclusion live on disk.
        if let Err((code, msg)) = self.verify_live_target(note.mount_idx, &note.rel_path, &note.abs_path) {
            if code == "secret_file_blocked" {
                return Err(TunnelErrorPayload::new(code, msg));
            }
            return Err(TunnelErrorPayload::new(
                "access_denied",
                "note is not accessible or failed path-safety verification",
            ));
        }

        // Cryptographic stale-source fail-closed check for ingested PDF/DOCX artifacts.
        if let Err(stale_msg) = self.verify_note_source_freshness(note) {
            return Err(TunnelErrorPayload::new("stale_source_needs_reverify", stale_msg));
        }

        let empty_scope = TunnelScope::default();
        let outlinks = self.compact_read_note_outlinks(&note.rel_path, &empty_scope);
        let headings = compact_read_note_headings(&note.outline);
        let all_lines: Vec<&str> = note.content.lines().collect();

        if all_lines.is_empty() {
            if let Some(s) = start_line {
                return Err(TunnelErrorPayload::new(
                    "out_of_range",
                    format!("start_line ({s}) exceeds note length (0 lines)"),
                ));
            }
            if let Some(e) = end_line {
                return Err(TunnelErrorPayload::new(
                    "out_of_range",
                    format!("end_line ({e}) exceeds note length (0 lines)"),
                ));
            }
            let empty_sha256 = hex::encode(Sha256::digest(b""));
            let empty_blake3 = blake3::hash(b"").to_hex().to_string();
            let source_locator = SourceLocator::markdown_lines(note.rel_path.clone(), 0, 0, Some(empty_sha256.clone()));
            let locator = source_locator.format_compact();
            let citation = format!("[{ev_id}]");
            let citation_locator = source_locator.format_citation(&ev_id);
            return Ok(VaultVerifiedReadOutput {
                citation,
                locator,
                citation_locator,
                source_locator,
                file_path: note.rel_path.clone(),
                title: note.title.clone(),
                vault_revision: self.vault_revision,
                start_line: 0,
                end_line: 0,
                total_lines: 0,
                truncated: false,
                hash_scope: "verbatim_lines_lf",
                sha256: empty_sha256,
                blake3: empty_blake3,
                note_content_blake3: note.content_hash.clone(),
                numbered_content: String::new(),
                headings,
                outlinks,
                extraction_warnings: Vec::new(),
            });
        }

        let total_lines = all_lines.len() as u32;
        let s_line = start_line.unwrap_or(1);
        if s_line > total_lines {
            return Err(TunnelErrorPayload::new(
                "out_of_range",
                format!("start_line ({s_line}) exceeds note length ({total_lines} lines)"),
            ));
        }

        let requested_end = match end_line {
            Some(e) => e.min(total_lines),
            None => s_line.saturating_add(DEFAULT_VERIFIED_READ_LINES - 1).min(total_lines),
        };
        let mut e_line = requested_end.max(s_line);
        let mut truncated = end_line.is_none() && e_line < total_lines;
        if e_line.saturating_sub(s_line).saturating_add(1) > MAX_VERIFIED_READ_LINES {
            e_line = s_line.saturating_add(MAX_VERIFIED_READ_LINES - 1);
            truncated = true;
        }

        let start_idx = (s_line as usize).saturating_sub(1);
        let end_idx = (e_line as usize).min(all_lines.len());
        let slice_lines = &all_lines[start_idx..end_idx];
        let raw_slice = slice_lines.join("\n");

        let sha256 = hex::encode(Sha256::digest(raw_slice.as_bytes()));
        let blake3_hex = blake3::hash(raw_slice.as_bytes()).to_hex().to_string();

        let mut numbered_content = String::with_capacity(raw_slice.len() + slice_lines.len() * 8);
        for (offset, line) in slice_lines.iter().enumerate() {
            if offset > 0 {
                numbered_content.push('\n');
            }
            let line_no = s_line as usize + offset;
            use std::fmt::Write as _;
            let _ = write!(&mut numbered_content, "{line_no}| {line}");
        }

        let (source_locator, extraction_warnings) = resolve_source_locator(
            &note.rel_path,
            &note.frontmatter,
            &note.content,
            s_line,
            e_line,
            Some(sha256.clone()),
        );
        let locator = source_locator.format_compact();
        let citation = format!("[{ev_id}]");
        let citation_locator = source_locator.format_citation(&ev_id);

        Ok(VaultVerifiedReadOutput {
            citation,
            locator,
            citation_locator,
            source_locator,
            file_path: note.rel_path.clone(),
            title: note.title.clone(),
            vault_revision: self.vault_revision,
            start_line: s_line,
            end_line: e_line,
            total_lines,
            truncated,
            hash_scope: "verbatim_lines_lf",
            sha256,
            blake3: blake3_hex,
            note_content_blake3: note.content_hash.clone(),
            numbered_content,
            headings,
            outlinks,
            extraction_warnings,
        })
    }

    pub fn mount_error(&self) -> Option<&str> {
        self.mount_error.as_deref()
    }

    pub fn vault_map_md(&self) -> &str {
        &self.vault_map_md
    }

    pub fn frontmatter_end_line(&self, rel_path: &str) -> u32 {
        match self.path_to_ref.get(rel_path) {
            Some(&FileRef::Note(idx)) => self.note_at(idx).frontmatter_end_line,
            _ => 0,
        }
    }

    /// Perform a fast live mount-sentinel check before answering RPCs so ANY unmounted share
    /// immediately fails closed with `mount_unavailable` instead of serving stale or partial results.
    pub fn check_mount_live(&self) -> Result<(), String> {
        if let Some(ref err) = self.mount_error {
            return Err(err.clone());
        }
        for (mount_idx, mount) in self.mounts.iter().enumerate() {
            if !mount.configured_root.exists() || !mount.configured_root.is_dir() {
                return Err(format!("{} is unavailable or unmounted", mount.display_label()));
            }
            let has_obsidian = mount.configured_root.join(".obsidian").exists();
            let has_kb_sentinel = mount.configured_root.join(".kb-rag-vault").exists();
            if !has_obsidian && !has_kb_sentinel {
                // Confirm at least one indexed note belonging to this mount still exists on disk.
                let mut saw_any = false;
                let mut any_present = false;
                for (_, n) in self
                    .live_notes_in_order()
                    .filter(|(_, n)| n.mount_idx == mount_idx)
                    .take(5)
                {
                    saw_any = true;
                    if n.abs_path.exists() {
                        any_present = true;
                        break;
                    }
                }
                if saw_any && !any_present {
                    return Err(format!(
                        "{}: files are no longer accessible on disk (possible unmounted share)",
                        mount.display_label()
                    ));
                }
            }
        }
        Ok(())
    }

    /// Execute a single typed [`TunnelRequest`] locally and return its [`TunnelPayload`].
    pub fn execute(&self, req: &TunnelRequest) -> TunnelPayload {
        self.execute_with_query_embedding(req, None, DEFAULT_EMBEDDINGS_MIN_COSINE)
    }

    /// Execute a single typed [`TunnelRequest`] locally with an optional pre-computed L2-normalized
    /// query embedding (always computed asynchronously BEFORE acquiring any lock on this index).
    pub fn execute_with_query_embedding(
        &self,
        req: &TunnelRequest,
        query_embedding: Option<&[f32]>,
        min_cosine: f32,
    ) -> TunnelPayload {
        if let Err(reason) = self.check_mount_live() {
            return TunnelPayload::Error(TunnelErrorPayload::new("mount_unavailable", reason));
        }

        match req {
            TunnelRequest::VaultTree => self.handle_vault_tree(),
            TunnelRequest::ReadFile { rel_path, file_id } => self.handle_read_file(rel_path.as_deref(), *file_id),
            TunnelRequest::ReadAsset { rel_path, file_id } => self.handle_read_asset(rel_path.as_deref(), *file_id),
            TunnelRequest::ListVault {
                prefix,
                tag,
                limit,
                scope,
            } => self.handle_list_vault(prefix.as_deref(), tag.as_deref(), *limit, scope),
            TunnelRequest::SearchNotes {
                query,
                prefix,
                tag,
                frontmatter,
                as_of,
                as_of_field,
                strict_as_of,
                limit,
                scope,
            } => self.handle_search_notes(
                query,
                prefix.as_deref(),
                tag.as_deref(),
                SearchFilters {
                    frontmatter,
                    as_of: as_of.as_deref(),
                    as_of_field: as_of_field.as_deref(),
                    strict_as_of: *strict_as_of,
                },
                *limit,
                scope,
                query_embedding,
                min_cosine,
            ),
            TunnelRequest::QueryNotes {
                prefix,
                tags_all,
                tags_any,
                tags_not,
                frontmatter,
                date_field,
                date_after,
                date_before,
                sort_by,
                sort_order,
                include_fields,
                limit,
                scope,
            } => self.handle_query_notes(
                prefix.as_deref(),
                tags_all,
                tags_any,
                tags_not,
                frontmatter,
                date_field.as_deref(),
                date_after.as_deref(),
                date_before.as_deref(),
                sort_by.as_deref(),
                sort_order.as_deref(),
                include_fields,
                *limit,
                scope,
            ),
            TunnelRequest::PeekNotes {
                paths,
                include_frontmatter,
                include_headings,
                include_links,
                scope,
            } => self.handle_peek_notes(paths, *include_frontmatter, *include_headings, *include_links, scope),
            TunnelRequest::GrepNotes {
                pattern,
                literal,
                case_sensitive,
                prefix,
                tag,
                limit,
                scope,
            } => self.handle_grep_notes(
                pattern,
                *literal,
                *case_sensitive,
                prefix.as_deref(),
                tag.as_deref(),
                *limit,
                scope,
            ),
            TunnelRequest::ReadNote {
                rel_path,
                heading,
                start_line,
                end_line,
                max_lines,
                scope,
            } => self.handle_read_note(rel_path, heading.as_deref(), *start_line, *end_line, *max_lines, scope),
            TunnelRequest::GetLinks {
                rel_path,
                direction,
                scope,
            } => self.handle_get_links(rel_path, direction, scope),
            TunnelRequest::WriteStagingDraft {
                filename,
                title,
                content_markdown,
                overwrite,
            } => {
                let primary = &self.mounts[0];
                let local_filename = if !primary.name.is_empty()
                    && let Some((first, rest)) = filename.trim().split_once(['/', '\\'])
                    && first.eq_ignore_ascii_case(&primary.name)
                    && !rest.is_empty()
                {
                    rest
                } else {
                    filename.as_str()
                };
                match crate::staging::write_staging_draft(
                    &primary.canonical_root,
                    &primary.ignore_rules,
                    local_filename,
                    title.as_deref(),
                    content_markdown,
                    *overwrite,
                ) {
                    Ok(mut written) => {
                        if !primary.name.is_empty() {
                            written.rel_path = primary.virtual_rel_path(&written.rel_path);
                        }
                        TunnelPayload::StagingDraftWritten(written)
                    }
                    Err(err) => TunnelPayload::Error(err),
                }
            }
            TunnelRequest::LlmComplete(_)
            | TunnelRequest::CancelRpc { .. }
            | TunnelRequest::TriggerUpdate { .. }
            | TunnelRequest::UpdateLlmSettings { .. } => TunnelPayload::Error(TunnelErrorPayload::new(
                "unsupported_local_index_rpc",
                "RPC is handled by the async tunnel client",
            )),
        }
    }

    fn handle_vault_tree(&self) -> TunnelPayload {
        let mut files: Vec<TunnelFileSummary> = Vec::with_capacity(self.note_order.len() + self.attachment_order.len());
        for (_, note) in self.live_notes_in_order() {
            files.push(TunnelFileSummary {
                id: note.file_id,
                rel_path: note.rel_path.clone(),
                title: note.title.clone(),
                kind: FileKind::Markdown,
                mime_type: Some("text/markdown; charset=utf-8".to_owned()),
                size_bytes: note.size_bytes,
                tags: note.tags.clone(),
                aliases: note.aliases.clone(),
                line_count: note.line_count,
                updated_at: note.updated_at,
            });
        }
        for (_, att) in self.live_attachments_in_order() {
            files.push(TunnelFileSummary {
                id: att.file_id,
                rel_path: att.rel_path.clone(),
                title: att.title.clone(),
                kind: FileKind::Attachment,
                mime_type: Some(att.mime_type.clone()),
                size_bytes: att.size_bytes,
                tags: Vec::new(),
                aliases: Vec::new(),
                line_count: 0,
                updated_at: att.updated_at,
            });
        }
        files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

        TunnelPayload::VaultTree(VaultTreeResult {
            files,
            tags: self.tags_summary.clone(),
            vault_map_md: self.vault_map_md.clone(),
            vault_revision: self.vault_revision,
            total_bytes: self.total_bytes,
            markdown_count: self.note_order.len(),
            attachment_count: self.attachment_order.len(),
            total_links: self.total_links,
            dangling_links: self.dangling_links,
            parse_warnings: self.parse_warnings.clone(),
            agent_version: AGENT_VERSION.to_owned(),
            staged_note_count: self.staged_note_count,
        })
    }

    fn resolve_file_ref(&self, rel_path: Option<&str>, file_id: Option<i64>) -> Result<FileRef, TunnelErrorPayload> {
        if let Some(raw_path) = rel_path.map(str::trim).filter(|p| !p.is_empty()) {
            let normalized =
                normalize_rel_path(raw_path).map_err(|err| TunnelErrorPayload::new("invalid_args", err.to_string()))?;
            if self.is_virtual_path_ignored(&normalized) {
                return Err(TunnelErrorPayload::new(
                    "not_found",
                    format!("file not accessible: {normalized}"),
                ));
            }
            if let Some(&fref) = self.path_to_ref.get(&normalized) {
                return Ok(fref);
            }
            // Case-insensitive or `.md`-omitted fallback.
            let with_md = if normalized.ends_with(".md") {
                normalized.clone()
            } else {
                format!("{normalized}.md")
            };
            if let Some((slot, _)) = self.live_notes_in_order().find(|(_, n)| {
                n.rel_path.eq_ignore_ascii_case(&normalized) || n.rel_path.eq_ignore_ascii_case(&with_md)
            }) {
                return Ok(FileRef::Note(slot));
            }
            if let Some((slot, _)) = self
                .live_attachments_in_order()
                .find(|(_, a)| a.rel_path.eq_ignore_ascii_case(&normalized))
            {
                return Ok(FileRef::Attachment(slot));
            }
            return Err(TunnelErrorPayload::new(
                "not_found",
                format!("file not found: {normalized}"),
            ));
        }

        if let Some(fid) = file_id {
            if let Some(&fref) = self.id_to_ref.get(&fid) {
                return Ok(fref);
            }
            return Err(TunnelErrorPayload::new(
                "not_found",
                format!("file id not found: {fid}"),
            ));
        }

        Err(TunnelErrorPayload::new(
            "invalid_args",
            "either rel_path or file_id must be provided",
        ))
    }

    fn handle_read_file(&self, rel_path: Option<&str>, file_id: Option<i64>) -> TunnelPayload {
        let fref = match self.resolve_file_ref(rel_path, file_id) {
            Ok(r) => r,
            Err(err) => return TunnelPayload::Error(err),
        };

        match fref {
            FileRef::Note(idx) => {
                let note = self.note_at(idx);
                // Re-enforce per-mount ignore rules, symlink-escape guard, and canonical target exclusion on every read.
                if let Err((code, msg)) = self.verify_live_target(note.mount_idx, &note.rel_path, &note.abs_path) {
                    let err_code = if code == "excluded_path" { "not_found" } else { code };
                    return TunnelPayload::Error(TunnelErrorPayload::new(err_code, msg));
                }
                if let Err(stale_msg) = self.verify_note_source_freshness(note) {
                    return TunnelPayload::Error(TunnelErrorPayload::new("stale_source_needs_reverify", stale_msg));
                }

                let headings = note
                    .outline
                    .iter()
                    .map(|h| TunnelHeading {
                        level: h.level,
                        text: h.text.clone(),
                        line: h.start_line,
                    })
                    .collect();

                let backlinks = self
                    .backlinks_by_path
                    .get(&note.rel_path)
                    .map(|links| {
                        links
                            .iter()
                            .map(|l| TunnelLinkInfo {
                                id: l.id,
                                file_id: Some(l.src_file_id),
                                rel_path: l.src_path.clone(),
                                title: l.src_title.clone(),
                                raw_target: Some(l.raw_target.clone()),
                                line: Some(l.line_no),
                                is_resolved: true,
                            })
                            .collect()
                    })
                    .unwrap_or_default();

                let outlinks = self
                    .outlinks_by_path
                    .get(&note.rel_path)
                    .map(|links| {
                        links
                            .iter()
                            .map(|l| TunnelLinkInfo {
                                id: l.id,
                                file_id: l.dst_file_id,
                                rel_path: l.dst_path.clone().unwrap_or_else(|| l.raw_target.clone()),
                                title: l.dst_title.clone().unwrap_or_else(|| l.raw_target.clone()),
                                raw_target: Some(l.raw_target.clone()),
                                line: Some(l.line_no),
                                is_resolved: l.dst_file_id.is_some(),
                            })
                            .collect()
                    })
                    .unwrap_or_default();

                TunnelPayload::ReadFile(ReadFileResult {
                    id: note.file_id,
                    rel_path: note.rel_path.clone(),
                    title: note.title.clone(),
                    kind: FileKind::Markdown,
                    mime_type: Some("text/markdown; charset=utf-8".to_owned()),
                    size_bytes: note.size_bytes,
                    tags: note.tags.clone(),
                    aliases: note.aliases.clone(),
                    line_count: note.line_count,
                    updated_at: note.updated_at,
                    content: note.content.clone(),
                    frontmatter: note.frontmatter.clone(),
                    headings,
                    content_hash: note.content_hash.clone(),
                    backlinks,
                    outlinks,
                })
            }
            FileRef::Attachment(idx) => {
                let att = self.attachment_at(idx);
                if let Err((code, msg)) = self.verify_live_target(att.mount_idx, &att.rel_path, &att.abs_path) {
                    let err_code = if code == "excluded_path" { "not_found" } else { code };
                    return TunnelPayload::Error(TunnelErrorPayload::new(err_code, msg));
                }
                TunnelPayload::ReadFile(ReadFileResult {
                    id: att.file_id,
                    rel_path: att.rel_path.clone(),
                    title: att.title.clone(),
                    kind: FileKind::Attachment,
                    mime_type: Some(att.mime_type.clone()),
                    size_bytes: att.size_bytes,
                    tags: Vec::new(),
                    aliases: Vec::new(),
                    line_count: 0,
                    updated_at: att.updated_at,
                    content: String::new(),
                    frontmatter: json!({}),
                    headings: Vec::new(),
                    content_hash: att.content_hash.clone(),
                    backlinks: self
                        .backlinks_by_path
                        .get(&att.rel_path)
                        .map(|links| {
                            links
                                .iter()
                                .map(|l| TunnelLinkInfo {
                                    id: l.id,
                                    file_id: Some(l.src_file_id),
                                    rel_path: l.src_path.clone(),
                                    title: l.src_title.clone(),
                                    raw_target: Some(l.raw_target.clone()),
                                    line: Some(l.line_no),
                                    is_resolved: true,
                                })
                                .collect()
                        })
                        .unwrap_or_default(),
                    outlinks: Vec::new(),
                })
            }
        }
    }

    fn handle_read_asset(&self, rel_path: Option<&str>, file_id: Option<i64>) -> TunnelPayload {
        let fref = match self.resolve_file_ref(rel_path, file_id) {
            Ok(r) => r,
            Err(err) => return TunnelPayload::Error(err),
        };

        let (mount_idx, fid, rel, abs) = match fref {
            FileRef::Attachment(idx) => {
                let att = self.attachment_at(idx);
                (att.mount_idx, att.file_id, &att.rel_path, &att.abs_path)
            }
            FileRef::Note(_) => {
                return TunnelPayload::Error(TunnelErrorPayload::new(
                    "unsupported_media_type",
                    "requested file is a Markdown note, not a binary attachment",
                ));
            }
        };

        // Re-verify per-mount ignore rules (incl. credential patterns), normalization, and symlink + canonical target on EVERY read.
        let Ok(clean_rel) = normalize_rel_path(rel) else {
            return TunnelPayload::Error(TunnelErrorPayload::new("invalid_args", "invalid asset path"));
        };
        let safe_abs = match self.verify_live_target(mount_idx, &clean_rel, abs) {
            Ok(p) => p,
            Err((code, msg)) => {
                let err_code = if code == "excluded_path" { "not_found" } else { code };
                return TunnelPayload::Error(TunnelErrorPayload::new(err_code, msg));
            }
        };

        let meta = match std::fs::metadata(&safe_abs) {
            Ok(m) if m.is_file() => m,
            _ => return TunnelPayload::Error(TunnelErrorPayload::new("not_found", "asset missing on disk")),
        };
        if meta.len() > MAX_ATTACHMENT_BYTES as u64 {
            return TunnelPayload::Error(TunnelErrorPayload::new(
                "payload_too_large",
                format!("asset exceeds {MAX_ATTACHMENT_BYTES} bytes limit"),
            ));
        }

        let bytes = match std::fs::read(&safe_abs) {
            Ok(b) => b,
            Err(err) => {
                return TunnelPayload::Error(TunnelErrorPayload::new(
                    "not_found",
                    format!("failed to read asset: {err}"),
                ));
            }
        };
        if bytes.len() > MAX_ATTACHMENT_BYTES {
            return TunnelPayload::Error(TunnelErrorPayload::new(
                "payload_too_large",
                format!("asset exceeds {MAX_ATTACHMENT_BYTES} bytes limit"),
            ));
        }

        let mime_type = detect_mime_type(&clean_rel, &bytes);
        if !is_allowed_attachment_mime(&mime_type) {
            return TunnelPayload::Error(TunnelErrorPayload::new(
                "unsupported_media_type",
                format!("disallowed attachment MIME type '{mime_type}'"),
            ));
        }

        let size_bytes = bytes.len() as u64;
        let content_base64 = BASE64_STANDARD.encode(&bytes);
        TunnelPayload::ReadAsset(ReadAssetResult {
            file_id: fid,
            rel_path: clean_rel,
            mime_type,
            size_bytes,
            content_base64,
        })
    }

    fn matches_scope(note: &IndexedNote, scope: &TunnelScope, arg_prefix: Option<&str>, arg_tag: Option<&str>) -> bool {
        if let Some(p) = scope.path_prefix.as_deref().map(str::trim).filter(|s| !s.is_empty())
            && !matches_path_prefix(&note.rel_path, p)
        {
            return false;
        }
        if let Some(p) = arg_prefix.map(str::trim).filter(|s| !s.is_empty())
            && !matches_path_prefix(&note.rel_path, p)
        {
            return false;
        }
        if let Some(t) = scope.tag.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let needle = t.trim_start_matches('#');
            if !note.tags.iter().any(|tag| tag.eq_ignore_ascii_case(needle)) {
                return false;
            }
        }
        if let Some(t) = arg_tag.map(str::trim).filter(|s| !s.is_empty()) {
            let needle = t.trim_start_matches('#');
            if !note.tags.iter().any(|tag| tag.eq_ignore_ascii_case(needle)) {
                return false;
            }
        }
        true
    }

    fn handle_list_vault(
        &self,
        prefix: Option<&str>,
        tag: Option<&str>,
        limit: Option<u32>,
        scope: &TunnelScope,
    ) -> TunnelPayload {
        let limit = limit.unwrap_or(40).clamp(1, 100) as usize;
        let matching: Vec<&IndexedNote> = self
            .live_notes_in_order()
            .map(|(_, n)| n)
            .filter(|n| Self::matches_scope(n, scope, prefix, tag))
            .collect();

        let total = matching.len();
        let truncated = total > limit;
        let shown: Vec<&IndexedNote> = matching.into_iter().take(limit).collect();

        let text = if shown.is_empty() {
            "No Markdown notes matched the requested filters.".to_owned()
        } else {
            shown
                .iter()
                .map(|r| {
                    let tags = if r.tags.is_empty() {
                        String::new()
                    } else {
                        format!(" | tags: [{}]", r.tags.join(", "))
                    };
                    format!(
                        "- {} | title: {} | lines: {}{}",
                        r.rel_path, r.title, r.line_count, tags
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")
        };

        TunnelPayload::ToolResult(TunnelToolResult {
            text_for_llm: text,
            hit_count: shown.len() as u32,
            truncated,
            metadata: json!({
                "total": total,
                "returned": shown.len(),
                "truncated": truncated,
                "engine": "local_index",
            }),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_search_notes(
        &self,
        query: &str,
        prefix: Option<&str>,
        tag: Option<&str>,
        filters: SearchFilters<'_>,
        limit: Option<u32>,
        scope: &TunnelScope,
        query_embedding: Option<&[f32]>,
        min_cosine: f32,
    ) -> TunnelPayload {
        let raw_query = query.trim();
        if raw_query.is_empty() {
            return TunnelPayload::Error(TunnelErrorPayload::new("invalid_args", "query must not be empty"));
        }

        let as_of_cutoff = match validate_search_filters(&filters, self.as_of_no_mtime_fallback) {
            Ok(ts) => ts,
            Err(err) => return TunnelPayload::Error(err),
        };
        let strict_as_of = filters.strict_as_of || self.as_of_no_mtime_fallback;

        let limit = limit.unwrap_or(10).clamp(1, MAX_SEARCH_LIMIT) as usize;

        let scope_prefix = scope.path_prefix.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let arg_prefix = prefix.map(str::trim).filter(|s| !s.is_empty());
        let scope_tag = scope
            .tag
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|t| t.trim_start_matches('#'));
        let arg_tag = tag
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|t| t.trim_start_matches('#'));
        let has_scope_filter =
            scope_prefix.is_some() || arg_prefix.is_some() || scope_tag.is_some() || arg_tag.is_some();

        let matches_extra = |note: &IndexedNote| -> bool {
            matches_metadata_and_as_of(
                note,
                filters.frontmatter,
                as_of_cutoff,
                filters.as_of_field,
                strict_as_of,
            )
        };

        let matches_precomputed_scope = |note: &IndexedNote| -> bool {
            if has_scope_filter {
                if let Some(p) = scope_prefix
                    && !matches_path_prefix(&note.rel_path, p)
                {
                    return false;
                }
                if let Some(p) = arg_prefix
                    && !matches_path_prefix(&note.rel_path, p)
                {
                    return false;
                }
                if let Some(needle) = scope_tag
                    && !note.tags.iter().any(|t| t.eq_ignore_ascii_case(needle))
                {
                    return false;
                }
                if let Some(needle) = arg_tag
                    && !note.tags.iter().any(|t| t.eq_ignore_ascii_case(needle))
                {
                    return false;
                }
            }
            matches_extra(note)
        };

        let ranking = self.rank_notes_for_search(
            raw_query,
            limit,
            scope,
            query_embedding,
            min_cosine,
            as_of_cutoff,
            matches_precomputed_scope,
        );
        let engine = ranking.engine;
        let asks_for_historical = ranking.asks_for_historical;
        let total = ranking.total_matches;
        let mut truncated = ranking.truncated;
        let top = ranking.hits;

        let mut shown_count = 0usize;
        let mut body = String::new();
        let mut byte_capped = false;
        if top.is_empty() {
            body = format!("No matching notes found for query \"{raw_query}\".");
        } else {
            for (idx, hit) in top.iter().enumerate() {
                let snip = hit
                    .window
                    .as_ref()
                    .map(|w| {
                        let (loc, _) = resolve_source_locator(
                            &hit.note.rel_path,
                            &hit.note.frontmatter,
                            &hit.note.content,
                            w.start_line as u32,
                            w.end_line as u32,
                            None,
                        );
                        let loc_prefix = match loc {
                            SourceLocator::DocumentPage { page, .. } => format!("p.{page} "),
                            SourceLocator::DocumentSection { section_index, .. } => format!("§{section_index} "),
                            SourceLocator::MarkdownLines { .. } => String::new(),
                        };
                        let span = if w.start_line == w.end_line {
                            format!("{loc_prefix}L{}", w.start_line)
                        } else {
                            format!("{loc_prefix}L{}-L{}", w.start_line, w.end_line)
                        };
                        match w.heading_path.as_deref() {
                            Some(hp) => format!(" | {span} | § {hp} | {}", w.snippet),
                            None => format!(" | {span}: {}", w.snippet),
                        }
                    })
                    .unwrap_or_default();
                let status_part = hit
                    .status_label
                    .as_deref()
                    .map(|s| format!(", status={s}"))
                    .unwrap_or_default();
                let links_part = if hit.outlinks.is_empty() {
                    String::new()
                } else if hit.total_outlinks <= hit.outlinks.len() {
                    format!(" | outlinks: [{}]", hit.outlinks.join(", "))
                } else {
                    let extra = hit.total_outlinks - hit.outlinks.len();
                    format!(" | outlinks: [{}, +{extra} more]", hit.outlinks.join(", "))
                };
                let line = format!(
                    "{}. {} ({}) [score={:.2}{status_part}]{snip}{links_part}",
                    idx + 1,
                    hit.note.rel_path,
                    hit.note.title,
                    hit.score
                );
                let extra_bytes = usize::from(!body.is_empty()) + line.len();
                if shown_count > 0 && body.len() + extra_bytes > MAX_SEARCH_RESULT_BYTES {
                    byte_capped = true;
                    truncated = true;
                    break;
                }
                if !body.is_empty() {
                    body.push('\n');
                }
                body.push_str(&line);
                shown_count += 1;
            }
            if truncated {
                if byte_capped {
                    body.push_str(&format!(
                        "\n[Showing {shown_count} of {total} matching notes (output budget reached); refine query/prefix/tag to narrow results.]",
                    ));
                } else {
                    body.push_str(&format!(
                        "\n[Showing {shown_count} of {total} matching notes; pass limit={} or refine query/prefix/tag to see more.]",
                        total.min(MAX_SEARCH_LIMIT as usize),
                    ));
                }
            }
        }

        let shown_hits = &top[..shown_count];
        let mut ppr_related_meta: Vec<Value> = Vec::new();
        if !shown_hits.is_empty() && self.total_links > 0 {
            let seeds: Vec<(&IndexedNote, f64)> = shown_hits
                .iter()
                .take(PPR_MAX_SEEDS)
                .map(|h| (h.note, h.score))
                .collect();
            // Exclude notes already shown as BM25 hits OR already explicitly printed in their
            // visible `outlinks` previews so PPR slots surface genuinely new multi-hop/backlink/overflow notes.
            let mut exclude_paths: HashSet<&str> = shown_hits.iter().map(|h| h.note.rel_path.as_str()).collect();
            for hit in shown_hits {
                for chain in &hit.outlinks {
                    for seg in chain.split(" -> ") {
                        let inner = seg.trim().trim_start_matches('{').trim_end_matches('}');
                        for item in inner.split(", ") {
                            let p = item.trim();
                            if !p.is_empty() {
                                exclude_paths.insert(p);
                            }
                        }
                    }
                }
            }
            let ppr_hits = self.compute_wikilink_ppr(
                &seeds,
                &exclude_paths,
                scope,
                arg_prefix,
                arg_tag,
                asks_for_historical,
                as_of_cutoff,
                &matches_extra,
            );
            if !ppr_hits.is_empty() {
                let header = "\n\nRelated multi-hop notes via [[wikilinks]] (PPR):";
                let mut appended_header = false;
                for ppr in ppr_hits {
                    let status_part = ppr
                        .status_label
                        .as_deref()
                        .map(|s| format!(", status={s}"))
                        .unwrap_or_default();
                    let via_part = ppr
                        .via_path
                        .as_deref()
                        .map(|v| format!(", via={v}"))
                        .unwrap_or_default();
                    let line = format!(
                        "- {} ({}) [ppr={:.3}{status_part}{via_part}]",
                        ppr.note.rel_path, ppr.note.title, ppr.score
                    );
                    let needed = if appended_header {
                        1 + line.len()
                    } else {
                        header.len() + 1 + line.len()
                    };
                    if body.len() + needed > MAX_SEARCH_RESULT_BYTES {
                        break;
                    }
                    if !appended_header {
                        body.push_str(header);
                        appended_header = true;
                    }
                    body.push('\n');
                    body.push_str(&line);
                    ppr_related_meta.push(json!({
                        "rel_path": ppr.note.rel_path,
                        "title": ppr.note.title,
                        "ppr_score": (ppr.score * 1000.0).round() / 1000.0,
                        "via": ppr.via_path,
                        "status": ppr.status_label,
                    }));
                }
            }
        }

        let text = body;
        let paths: Vec<&str> = shown_hits.iter().map(|hit| hit.note.rel_path.as_str()).collect();
        let hits_detail: Vec<Value> = shown_hits
            .iter()
            .map(|hit| {
                let mut match_reasons: Vec<&'static str> = Vec::new();
                if hit.stem_matched {
                    match_reasons.push("stem_match");
                }
                if hit.exact_literal != ExactLiteralMatch::None {
                    match_reasons.push("exact_literal");
                    if hit.exact_literal == ExactLiteralMatch::Definition {
                        match_reasons.push("definition_match");
                    }
                }
                if hit.link_authority_boosted {
                    match_reasons.push("link_authority");
                }
                if engine == "local_substring_fallback" {
                    match_reasons.push("substring_fallback");
                } else if hit.bm25_matched {
                    match_reasons.push("body_bm25");
                }
                if hit.semantic_chunk_matched {
                    match_reasons.push("semantic_chunk");
                }
                let mut obj = json!({
                    "rel_path": hit.note.rel_path,
                    "title": hit.note.title,
                    "score": (hit.score * 100.0).round() / 100.0,
                    "status": hit.status_label,
                    "match_line": hit.window.as_ref().map(|w| w.match_line),
                    "start_line": hit.window.as_ref().map(|w| w.start_line),
                    "end_line": hit.window.as_ref().map(|w| w.end_line),
                    "heading_path": hit.window.as_ref().and_then(|w| w.heading_path.as_deref()),
                    "match_reasons": match_reasons,
                });
                if let Some(sem_score) = hit.semantic_score
                    && let Some(map) = obj.as_object_mut()
                {
                    map.insert(
                        "semantic_score".to_owned(),
                        json!((f64::from(sem_score) * 1000.0).round() / 1000.0),
                    );
                }
                obj
            })
            .collect();
        let mut metadata = json!({
            "hits": total,
            "returned": shown_count,
            "paths": paths,
            "hits_detail": hits_detail,
            "ppr_related": ppr_related_meta,
            "engine": engine,
        });
        if filters.is_active()
            && let Some(map) = metadata.as_object_mut()
        {
            map.insert(SEARCH_FILTERS_APPLIED_METADATA_KEY.to_owned(), json!(true));
        }
        TunnelPayload::ToolResult(TunnelToolResult {
            text_for_llm: text,
            hit_count: total as u32,
            truncated,
            metadata,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_query_notes(
        &self,
        prefix: Option<&str>,
        tags_all: &[String],
        tags_any: &[String],
        tags_not: &[String],
        frontmatter: &[TunnelFrontmatterFilter],
        date_field: Option<&str>,
        date_after: Option<&str>,
        date_before: Option<&str>,
        sort_by: Option<&str>,
        sort_order: Option<&str>,
        include_fields: &[String],
        limit: Option<u32>,
        scope: &TunnelScope,
    ) -> TunnelPayload {
        for filter in frontmatter {
            if let Err(msg) = validate_frontmatter_filter(filter) {
                return TunnelPayload::Error(TunnelErrorPayload::new("invalid_args", msg));
            }
        }

        let after_ts = match date_after.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => match parse_flexible_timestamp(raw, DateBoundKind::Start) {
                Some(ts) => Some(ts),
                None => {
                    return TunnelPayload::Error(TunnelErrorPayload::new(
                        "invalid_args",
                        format!("invalid date_after '{raw}'; expected YYYY-MM-DD, YYYY-MM, YYYY, or RFC3339"),
                    ));
                }
            },
            None => None,
        };
        let before_ts = match date_before.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => match parse_flexible_timestamp(raw, DateBoundKind::End) {
                Some(ts) => Some(ts),
                None => {
                    return TunnelPayload::Error(TunnelErrorPayload::new(
                        "invalid_args",
                        format!("invalid date_before '{raw}'; expected YYYY-MM-DD, YYYY-MM, YYYY, or RFC3339"),
                    ));
                }
            },
            None => None,
        };
        if let (Some(a), Some(b)) = (after_ts, before_ts)
            && a > b
        {
            return TunnelPayload::Error(TunnelErrorPayload::new(
                "invalid_args",
                "date_after must be less than or equal to date_before",
            ));
        }

        let sort_key_raw = sort_by.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("path");
        let sort_key_lower = sort_key_raw.to_ascii_lowercase();
        let sort_desc = match sort_order.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            Some("desc") => true,
            Some("asc") => false,
            Some("") | None => matches!(sort_key_lower.as_str(), "updated_at" | "recency" | "modified" | "mtime"),
            Some(other) => {
                return TunnelPayload::Error(TunnelErrorPayload::new(
                    "invalid_args",
                    format!("invalid sort_order '{other}'; expected 'asc' or 'desc'"),
                ));
            }
        };

        let limit = limit.unwrap_or(40).clamp(1, 100) as usize;
        let mut matching: Vec<&IndexedNote> = self
            .live_notes_in_order()
            .map(|(_, n)| n)
            .filter(|n| {
                if self.is_note_ignored(n) {
                    return false;
                }
                if !Self::matches_scope(n, scope, prefix, None) {
                    return false;
                }
                if !matches_tag_boolean_filters(&n.tags, tags_all, tags_any, tags_not) {
                    return false;
                }
                if !frontmatter
                    .iter()
                    .all(|f| matches_frontmatter_filter(&n.frontmatter, f))
                {
                    return false;
                }
                if after_ts.is_some() || before_ts.is_some() {
                    let Some(ts) = extract_note_date_ts(&n.frontmatter, n.updated_at, date_field) else {
                        return false;
                    };
                    if let Some(a) = after_ts
                        && ts < a
                    {
                        return false;
                    }
                    if let Some(b) = before_ts
                        && ts > b
                    {
                        return false;
                    }
                }
                self.verify_note_source_freshness(n).is_ok()
            })
            .collect();

        match sort_key_lower.as_str() {
            "path" => {
                matching.sort_by(|a, b| {
                    let ord = a.rel_path.cmp(&b.rel_path);
                    if sort_desc { ord.reverse() } else { ord }
                });
            }
            "title" => {
                matching.sort_by(|a, b| {
                    let ord = a.title_norm.cmp(&b.title_norm);
                    let ord = if sort_desc { ord.reverse() } else { ord };
                    ord.then_with(|| a.rel_path.cmp(&b.rel_path))
                });
            }
            "line_count" | "lines" => {
                matching.sort_by(|a, b| {
                    let ord = a.line_count.cmp(&b.line_count);
                    let ord = if sort_desc { ord.reverse() } else { ord };
                    ord.then_with(|| a.rel_path.cmp(&b.rel_path))
                });
            }
            "updated_at" | "modified" | "mtime" => {
                matching.sort_by(|a, b| {
                    let a_ts = a.updated_at.map(Timestamp::as_second);
                    let b_ts = b.updated_at.map(Timestamp::as_second);
                    let ord = match (a_ts, b_ts) {
                        (Some(ta), Some(tb)) => {
                            if sort_desc {
                                tb.cmp(&ta)
                            } else {
                                ta.cmp(&tb)
                            }
                        }
                        (Some(_), None) => std::cmp::Ordering::Less,
                        (None, Some(_)) => std::cmp::Ordering::Greater,
                        (None, None) => std::cmp::Ordering::Equal,
                    };
                    ord.then_with(|| a.rel_path.cmp(&b.rel_path))
                });
            }
            "recency" => {
                matching.sort_by(|a, b| {
                    let a_ts = extract_note_date_ts(&a.frontmatter, a.updated_at, date_field);
                    let b_ts = extract_note_date_ts(&b.frontmatter, b.updated_at, date_field);
                    let ord = match (a_ts, b_ts) {
                        (Some(ta), Some(tb)) => {
                            if sort_desc {
                                tb.cmp(&ta)
                            } else {
                                ta.cmp(&tb)
                            }
                        }
                        (Some(_), None) => std::cmp::Ordering::Less,
                        (None, Some(_)) => std::cmp::Ordering::Greater,
                        (None, None) => std::cmp::Ordering::Equal,
                    };
                    ord.then_with(|| a.rel_path.cmp(&b.rel_path))
                });
            }
            _ => {
                let fm_key = if sort_key_lower.starts_with("frontmatter:") {
                    sort_key_raw["frontmatter:".len()..].trim()
                } else {
                    sort_key_raw
                };
                if fm_key.is_empty() {
                    return TunnelPayload::Error(TunnelErrorPayload::new(
                        "invalid_args",
                        "sort_by frontmatter key must not be empty",
                    ));
                }
                matching.sort_by(|a, b| {
                    let va = lookup_frontmatter_key(&a.frontmatter, fm_key);
                    let vb = lookup_frontmatter_key(&b.frontmatter, fm_key);
                    compare_optional_fm_sort(va, vb, sort_desc).then_with(|| a.rel_path.cmp(&b.rel_path))
                });
            }
        }

        let total = matching.len();
        let mut truncated = total > limit;
        let candidates: Vec<&IndexedNote> = matching.into_iter().take(limit).collect();

        let mut display_fields: Vec<String> = include_fields.to_vec();
        if !display_fields.is_empty() {
            for f in frontmatter {
                if !display_fields.iter().any(|k| k.eq_ignore_ascii_case(&f.key)) {
                    display_fields.push(f.key.clone());
                }
            }
            if let Some(df) = date_field
                && !matches!(df, "updated_at" | "modified" | "mtime")
                && !display_fields.iter().any(|k| k.eq_ignore_ascii_case(df))
            {
                display_fields.push(df.to_owned());
            }
        }

        let mut shown_paths: Vec<String> = Vec::new();
        let mut body = String::new();
        let mut byte_capped = false;

        if candidates.is_empty() {
            body = "No Markdown notes matched the requested query_notes filters.".to_owned();
        } else {
            for (idx, note) in candidates.iter().enumerate() {
                let updated = note
                    .updated_at
                    .map(|dt| format!(" | updated: {}", dt.strftime("%Y-%m-%d")))
                    .unwrap_or_default();
                let tags = if note.tags.is_empty() {
                    String::new()
                } else {
                    format!(" | tags: [{}]", note.tags.join(", "))
                };
                let fm_pairs = format_compact_frontmatter(&note.frontmatter, &display_fields, 8, 80);
                let fm_part = if fm_pairs.is_empty() {
                    String::new()
                } else {
                    let rendered = fm_pairs
                        .into_iter()
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!(" | fm: {{{rendered}}}")
                };
                let line = format!(
                    "{}. {} | title: {} | lines: {}{}{}{}",
                    idx + 1,
                    note.rel_path,
                    note.title,
                    note.line_count,
                    updated,
                    tags,
                    fm_part
                );
                let extra_bytes = usize::from(!body.is_empty()) + line.len();
                if !shown_paths.is_empty() && body.len() + extra_bytes > MAX_QUERY_RESULT_BYTES {
                    byte_capped = true;
                    truncated = true;
                    break;
                }
                if !body.is_empty() {
                    body.push('\n');
                }
                body.push_str(&line);
                shown_paths.push(note.rel_path.clone());
            }
            if truncated {
                if byte_capped {
                    body.push_str(&format!(
                        "\n[Showing {} of {total} matching notes (output budget reached); narrow filters or prefix.]",
                        shown_paths.len()
                    ));
                } else {
                    body.push_str(&format!(
                        "\n[Showing {} of {total} matching notes; pass limit={} or narrow filters to see more.]",
                        shown_paths.len(),
                        total.min(100)
                    ));
                }
            }
        }

        TunnelPayload::ToolResult(TunnelToolResult {
            text_for_llm: body,
            hit_count: total as u32,
            truncated,
            metadata: json!({
                "total": total,
                "returned": shown_paths.len(),
                "truncated": truncated,
                "paths": shown_paths,
                "sort_by": sort_key_raw,
                "sort_order": if sort_desc { "desc" } else { "asc" },
                "engine": "local_query_notes",
            }),
        })
    }

    fn handle_peek_notes(
        &self,
        paths: &[String],
        include_frontmatter: bool,
        include_headings: bool,
        include_links: bool,
        scope: &TunnelScope,
    ) -> TunnelPayload {
        if paths.is_empty() {
            return TunnelPayload::Error(TunnelErrorPayload::new(
                "invalid_args",
                "paths must contain at least one vault-relative path",
            ));
        }

        let mut deduped: Vec<&str> = Vec::new();
        let mut seen: HashSet<&str> = HashSet::new();
        let mut truncated = false;
        for raw in paths {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if seen.insert(trimmed) {
                if deduped.len() >= MAX_PEEK_PATHS {
                    truncated = true;
                    break;
                }
                deduped.push(trimmed);
            }
        }
        if deduped.is_empty() {
            return TunnelPayload::Error(TunnelErrorPayload::new(
                "invalid_args",
                "paths must contain at least one non-empty path",
            ));
        }

        let mut sections: Vec<String> = Vec::new();
        let mut found_paths: Vec<String> = Vec::new();
        let mut missing_paths: Vec<String> = Vec::new();
        let mut total_bytes = 0usize;

        for raw_path in deduped {
            let resolved_note = match self.resolve_file_ref(Some(raw_path), None) {
                Ok(FileRef::Note(idx)) => {
                    let note = self.note_at(idx);
                    let allowed = Self::matches_scope(note, scope, None, None)
                        && self
                            .verify_live_target(note.mount_idx, &note.rel_path, &note.abs_path)
                            .is_ok()
                        && self.verify_note_source_freshness(note).is_ok();
                    allowed.then_some(note)
                }
                _ => None,
            };

            let (block, resolved_path) = if let Some(note) = resolved_note {
                let updated = note
                    .updated_at
                    .map(|dt| format!(" | updated: {}", dt.strftime("%Y-%m-%d")))
                    .unwrap_or_default();
                let tags = if note.tags.is_empty() {
                    String::new()
                } else {
                    format!(" | tags: [{}]", note.tags.join(", "))
                };
                let mut lines = vec![format!(
                    "=== {} | title: {} | lines: {}{}{} ===",
                    note.rel_path, note.title, note.line_count, updated, tags
                )];

                if include_frontmatter {
                    let fm_pairs = format_compact_frontmatter(&note.frontmatter, &[], MAX_PEEK_FM_FIELDS, 120);
                    if !fm_pairs.is_empty() {
                        let rendered = fm_pairs
                            .into_iter()
                            .map(|(k, v)| format!("{k}: {v}"))
                            .collect::<Vec<_>>()
                            .join("; ");
                        lines.push(format!("frontmatter: {rendered}"));
                    }
                }

                if include_headings {
                    if note.outline.is_empty() {
                        lines.push("headings: (none)".to_owned());
                    } else {
                        let items: Vec<String> = note
                            .outline
                            .iter()
                            .take(MAX_PEEK_HEADINGS)
                            .map(|h| {
                                let hashes = "#".repeat(usize::from(h.level.clamp(1, 6)));
                                format!("{hashes} {} (L{}-L{})", h.text.trim(), h.start_line, h.end_line)
                            })
                            .collect();
                        let extra = note.outline.len().saturating_sub(MAX_PEEK_HEADINGS);
                        let suffix = if extra > 0 {
                            format!(" (+{extra} more)")
                        } else {
                            String::new()
                        };
                        lines.push(format!("headings: {}{}", items.join("; "), suffix));
                    }
                }

                if include_links {
                    let direct = self.resolved_in_scope_outlinks(&note.rel_path, scope, &|_| true);
                    if !direct.is_empty() {
                        let shown: Vec<&str> = direct.iter().copied().take(MAX_PEEK_OUTLINKS).collect();
                        let extra = direct.len().saturating_sub(shown.len());
                        let suffix = if extra > 0 {
                            format!(", +{extra} more")
                        } else {
                            String::new()
                        };
                        lines.push(format!("outlinks: [{}{}]", shown.join(", "), suffix));
                    }
                }

                (lines.join("\n"), Some(note.rel_path.clone()))
            } else {
                (format!("=== {raw_path} ===\n(not found or outside active scope)"), None)
            };

            let extra = usize::from(!sections.is_empty()) * 2 + block.len();
            if !sections.is_empty() && total_bytes + extra > MAX_PEEK_RESULT_BYTES {
                truncated = true;
                break;
            }
            if let Some(found_rel) = resolved_path {
                found_paths.push(found_rel);
            } else {
                missing_paths.push(raw_path.to_owned());
            }
            total_bytes += extra;
            sections.push(block);
        }

        let mut text = sections.join("\n\n");
        if truncated {
            text.push_str("\n\n[Peek output truncated to budget; peek remaining paths in a separate call.]");
        }

        TunnelPayload::ToolResult(TunnelToolResult {
            text_for_llm: text,
            hit_count: found_paths.len() as u32,
            truncated,
            metadata: json!({
                "requested": paths.len(),
                "found": found_paths.len(),
                "missing": missing_paths,
                "paths": found_paths,
                "truncated": truncated,
                "engine": "local_peek_notes",
            }),
        })
    }

    fn ppr_neighbors_slots<F>(&self, slot: usize, scope: &TunnelScope, matches_extra: &F) -> Vec<(usize, f64)>
    where
        F: Fn(&IndexedNote) -> bool,
    {
        let rel_path = self.note_at(slot).rel_path.as_str();
        let mut raw_edges: Vec<(usize, f64)> = Vec::new();

        if let Some(outlinks) = self.outlinks_by_path.get(rel_path) {
            for link in outlinks {
                let Some(dst_slot_u32) = link.dst_note_slot else {
                    continue;
                };
                let dst_slot = dst_slot_u32 as usize;
                if dst_slot == slot {
                    continue;
                }
                let Some(dst_note) = self.notes.get(dst_slot).and_then(Option::as_ref) else {
                    continue;
                };
                debug_assert!(!self.is_note_ignored(dst_note));
                if !Self::matches_scope(dst_note, scope, None, None) || !matches_extra(dst_note) {
                    continue;
                }
                raw_edges.push((dst_slot, PPR_OUTLINK_WEIGHT));
            }
        }

        if let Some(backlinks) = self.backlinks_by_path.get(rel_path) {
            for link in backlinks {
                let src_slot = link.src_note_slot as usize;
                if src_slot == slot {
                    continue;
                }
                let Some(src_note) = self.notes.get(src_slot).and_then(Option::as_ref) else {
                    continue;
                };
                debug_assert!(!self.is_note_ignored(src_note));
                if !Self::matches_scope(src_note, scope, None, None) || !matches_extra(src_note) {
                    continue;
                }
                raw_edges.push((src_slot, PPR_BACKLINK_WEIGHT));
            }
        }

        if raw_edges.is_empty() {
            return Vec::new();
        }
        // Coalesce parallel edges to the same neighbor slot without HashMap allocation.
        raw_edges.sort_unstable_by_key(|&(s, _)| s);
        let mut coalesced: Vec<(usize, f64)> = Vec::with_capacity(raw_edges.len());
        let mut total_w = 0.0_f64;
        for (s, w) in raw_edges {
            total_w += w;
            if let Some(last) = coalesced.last_mut()
                && last.0 == s
            {
                last.1 += w;
            } else {
                coalesced.push((s, w));
            }
        }
        if total_w <= 0.0 {
            return Vec::new();
        }
        for (_, w) in &mut coalesced {
            *w /= total_w;
        }
        coalesced.sort_by(|a, b| self.note_at(a.0).rel_path.cmp(&self.note_at(b.0).rel_path));
        coalesced
    }

    /// Counts distinct in-filter notes that link into `slot` (excluding self-links, ignored
    /// notes, out-of-scope notes, and notes excluded by `matches_filter` such as future `as_of` notes).
    fn filtered_inbound_degree_slot<F>(
        &self,
        slot: usize,
        rel_path: &str,
        scope: &TunnelScope,
        matches_filter: &F,
        seen_marks: &mut [u32],
        mark_gen: u32,
    ) -> usize
    where
        F: Fn(&IndexedNote) -> bool,
    {
        let Some(backlinks) = self.backlinks_by_path.get(rel_path) else {
            return 0;
        };
        let mut count = 0usize;
        for link in backlinks {
            let src_slot = link.src_note_slot as usize;
            if src_slot == slot || seen_marks.get(src_slot).copied() == Some(mark_gen) {
                continue;
            }
            let Some(src_note) = self.notes.get(src_slot).and_then(Option::as_ref) else {
                continue;
            };
            debug_assert!(!self.is_note_ignored(src_note));
            if !Self::matches_scope(src_note, scope, None, None) || !matches_filter(src_note) {
                continue;
            }
            seen_marks[src_slot] = mark_gen;
            count += 1;
        }
        count
    }

    /// Runs the shared damped Personalized PageRank random walk over the filtered link graph.
    /// Every traversed node and edge strictly satisfies `scope` and `matches_extra` (including
    /// PIT `as_of` / `strict_as_of` and frontmatter predicates).
    fn run_wikilink_ppr_walk<F>(
        &self,
        seed_notes: &[(&IndexedNote, f64)],
        scope: &TunnelScope,
        matches_extra: &F,
    ) -> Option<PprWalkResult>
    where
        F: Fn(&IndexedNote) -> bool,
    {
        if seed_notes.is_empty() || self.total_links == 0 {
            return None;
        }

        let seed_sum: f64 = seed_notes.iter().map(|(_, s)| s.max(0.0)).sum();
        if seed_sum <= 0.0 {
            return None;
        }

        let num_slots = self.notes.len();
        let mut seed_dist: Vec<(usize, f64)> = Vec::with_capacity(seed_notes.len());
        for &(note, score) in seed_notes {
            let w = score.max(0.0) / seed_sum;
            if w <= 0.0 {
                continue;
            }
            let Some(&FileRef::Note(slot)) = self.path_to_ref.get(&note.rel_path) else {
                continue;
            };
            if let Some(existing) = seed_dist.iter_mut().find(|(s, _)| *s == slot) {
                existing.1 += w;
            } else {
                seed_dist.push((slot, w));
            }
        }
        if seed_dist.is_empty() {
            return None;
        }

        let mut ranks: Vec<f64> = vec![0.0; num_slots];
        let mut touched: Vec<usize> = Vec::with_capacity(PPR_MAX_FRONTIER);
        for &(slot, w) in &seed_dist {
            ranks[slot] = w;
            touched.push(slot);
        }

        let mut next_ranks: Vec<f64> = vec![0.0; num_slots];
        let mut next_touched: Vec<usize> = Vec::with_capacity(PPR_MAX_FRONTIER * 2);
        let mut neighbors_cache: Vec<Option<Vec<(usize, f64)>>> = vec![None; num_slots];
        let mut best_via: Vec<Option<(usize, f64)>> = vec![None; num_slots];

        for iter in 0..PPR_ITERATIONS {
            for &(seed_slot, seed_w) in &seed_dist {
                if next_ranks[seed_slot] == 0.0 {
                    next_touched.push(seed_slot);
                }
                next_ranks[seed_slot] += (1.0 - PPR_DAMPING) * seed_w;
            }

            let is_final_iter = iter + 1 == PPR_ITERATIONS;
            let mut active: Vec<(usize, f64)> = Vec::with_capacity(touched.len());
            for slot in touched.drain(..) {
                let mass = ranks[slot];
                ranks[slot] = 0.0;
                if mass >= PPR_MIN_ACTIVE_MASS {
                    active.push((slot, mass));
                }
            }
            if active.len() > PPR_MAX_FRONTIER || is_final_iter {
                active.sort_by(|a, b| {
                    b.1.partial_cmp(&a.1)
                        .unwrap_or(std::cmp::Ordering::Equal)
                        .then_with(|| self.note_at(a.0).rel_path.cmp(&self.note_at(b.0).rel_path))
                });
                if active.len() > PPR_MAX_FRONTIER {
                    active.truncate(PPR_MAX_FRONTIER);
                }
            }

            for (u_slot, mass) in active {
                let neighbors = neighbors_cache[u_slot]
                    .get_or_insert_with(|| self.ppr_neighbors_slots(u_slot, scope, matches_extra));
                if neighbors.is_empty() {
                    continue;
                }
                let u_path = if is_final_iter {
                    Some(self.note_at(u_slot).rel_path.as_str())
                } else {
                    None
                };
                for &(v_slot, prob) in neighbors.iter() {
                    let delta = PPR_DAMPING * mass * prob;
                    if next_ranks[v_slot] == 0.0 && delta > 0.0 {
                        next_touched.push(v_slot);
                    }
                    next_ranks[v_slot] += delta;
                    if let Some(u_p) = u_path
                        && u_slot != v_slot
                    {
                        match best_via[v_slot] {
                            Some((cur_slot, cur_delta)) => {
                                if delta > cur_delta + 1e-12
                                    || ((delta - cur_delta).abs() <= 1e-12
                                        && u_p < self.note_at(cur_slot).rel_path.as_str())
                                {
                                    best_via[v_slot] = Some((u_slot, delta));
                                }
                            }
                            None => {
                                best_via[v_slot] = Some((u_slot, delta));
                            }
                        }
                    }
                }
            }

            std::mem::swap(&mut ranks, &mut next_ranks);
            std::mem::swap(&mut touched, &mut next_touched);
        }

        let final_ranks: Vec<(usize, f64)> = touched.into_iter().map(|slot| (slot, ranks[slot])).collect();
        Some(PprWalkResult {
            ranks: final_ranks,
            best_via,
        })
    }

    /// Returns the graph-propagated PPR mass arriving at each note slot from strictly *other*
    /// query-matching seeds (`s != v`), tracking per-seed channels across a single walk so
    /// neither direct teleportation nor 2-hop/multi-hop self-bounce (`A -> X -> A`) can inflate
    /// a seed note's own link-authority score.
    fn compute_primary_ppr_graph_mass<F>(
        &self,
        seed_notes: &[(usize, f64)],
        scope: &TunnelScope,
        matches_filter: &F,
    ) -> Vec<f64>
    where
        F: Fn(&IndexedNote) -> bool,
    {
        let num_slots = self.notes.len();
        if seed_notes.is_empty() || self.total_links == 0 || num_slots == 0 {
            return Vec::new();
        }
        let mut seed_slots: Vec<usize> = Vec::with_capacity(seed_notes.len().min(PPR_MAX_SEEDS));
        let mut seed_weights: Vec<f64> = Vec::with_capacity(seed_notes.len().min(PPR_MAX_SEEDS));
        for &(slot, score) in seed_notes.iter().take(PPR_MAX_SEEDS) {
            let s = score.max(0.0);
            if s <= 0.0 {
                continue;
            }
            if let Some(idx) = seed_slots.iter().position(|&p| p == slot) {
                seed_weights[idx] += s;
            } else {
                seed_slots.push(slot);
                seed_weights.push(s);
            }
        }
        let seed_sum: f64 = seed_weights.iter().sum();
        if seed_slots.is_empty() || seed_sum <= 0.0 {
            return Vec::new();
        }
        let num_seeds = seed_slots.len();
        for w in &mut seed_weights {
            *w /= seed_sum;
        }

        let mut ranks: Vec<[f64; PPR_MAX_SEEDS]> = vec![[0.0; PPR_MAX_SEEDS]; num_slots];
        let mut touched: Vec<usize> = Vec::with_capacity(PPR_MAX_FRONTIER);
        for (idx, (&slot, &w)) in seed_slots.iter().zip(&seed_weights).enumerate() {
            ranks[slot][idx] = w;
            touched.push(slot);
        }

        let mut next_ranks: Vec<[f64; PPR_MAX_SEEDS]> = vec![[0.0; PPR_MAX_SEEDS]; num_slots];
        let mut next_touched_marks: Vec<u32> = vec![0; num_slots];
        let mut next_touched: Vec<usize> = Vec::with_capacity(PPR_MAX_FRONTIER * 2);
        let mut neighbors_cache: Vec<Option<Vec<(usize, f64)>>> = vec![None; num_slots];

        for iter in 0..PPR_ITERATIONS {
            let gen_mark = (iter + 1) as u32;
            for (idx, (&slot, &w)) in seed_slots.iter().zip(&seed_weights).enumerate() {
                if next_touched_marks[slot] != gen_mark {
                    next_touched_marks[slot] = gen_mark;
                    next_touched.push(slot);
                }
                next_ranks[slot][idx] += (1.0 - PPR_DAMPING) * w;
            }

            let mut active: Vec<(usize, f64, [f64; PPR_MAX_SEEDS])> = Vec::with_capacity(touched.len());
            for slot in touched.drain(..) {
                let channels = ranks[slot];
                ranks[slot] = [0.0; PPR_MAX_SEEDS];
                let total: f64 = channels[..num_seeds].iter().sum();
                if total >= PPR_MIN_ACTIVE_MASS {
                    active.push((slot, total, channels));
                }
            }
            if active.len() > PPR_MAX_FRONTIER {
                active.sort_by(|a, b| {
                    b.1.partial_cmp(&a.1)
                        .unwrap_or(std::cmp::Ordering::Equal)
                        .then_with(|| self.note_at(a.0).rel_path.cmp(&self.note_at(b.0).rel_path))
                });
                active.truncate(PPR_MAX_FRONTIER);
            }

            for (u_slot, _total, channels) in active {
                let neighbors = neighbors_cache[u_slot]
                    .get_or_insert_with(|| self.ppr_neighbors_slots(u_slot, scope, matches_filter));
                if neighbors.is_empty() {
                    continue;
                }
                for &(v_slot, prob) in neighbors.iter() {
                    if next_touched_marks[v_slot] != gen_mark {
                        next_touched_marks[v_slot] = gen_mark;
                        next_touched.push(v_slot);
                    }
                    let dst = &mut next_ranks[v_slot];
                    let factor = PPR_DAMPING * prob;
                    for (dst_c, &src_c) in dst[..num_seeds].iter_mut().zip(&channels[..num_seeds]) {
                        *dst_c += factor * src_c;
                    }
                }
            }

            std::mem::swap(&mut ranks, &mut next_ranks);
            std::mem::swap(&mut touched, &mut next_touched);
        }

        let mut graph_mass: Vec<f64> = vec![0.0; num_slots];
        for slot in touched {
            let self_seed_idx = seed_slots.iter().position(|&s| s == slot);
            let external: f64 = ranks[slot][..num_seeds]
                .iter()
                .enumerate()
                .filter(|&(idx, _)| self_seed_idx != Some(idx))
                .map(|(_, &m)| m)
                .sum();
            if external >= PPR_MIN_RESULT_SCORE {
                graph_mass[slot] = external;
            }
        }
        graph_mass
    }

    /// Runs lightweight zero-LLM HippoRAG-style Personalized PageRank over the resolved `[[wikilink]]`
    /// graph seeded from top BM25 hits to surface multi-hop connected notes without GraphRAG LLM indexing.
    #[allow(clippy::too_many_arguments)]
    fn compute_wikilink_ppr<'a, F>(
        &'a self,
        seed_notes: &[(&'a IndexedNote, f64)],
        exclude_paths: &HashSet<&str>,
        scope: &TunnelScope,
        arg_prefix: Option<&str>,
        arg_tag: Option<&str>,
        asks_for_historical: bool,
        as_of_cutoff: Option<i64>,
        matches_extra: &F,
    ) -> Vec<PprRelatedHit<'a>>
    where
        F: Fn(&IndexedNote) -> bool,
    {
        let Some(walk) = self.run_wikilink_ppr_walk(seed_notes, scope, matches_extra) else {
            return Vec::new();
        };

        let mut scored: Vec<(f64, &'a IndexedNote, Option<&'a str>)> = Vec::new();
        for (slot, raw_ppr) in walk.ranks {
            if raw_ppr < PPR_MIN_RESULT_SCORE {
                continue;
            }
            let Some(note) = self.notes.get(slot).and_then(Option::as_ref) else {
                continue;
            };
            if exclude_paths.contains(note.rel_path.as_str()) {
                continue;
            }
            debug_assert!(!self.is_note_ignored(note));
            if !Self::matches_scope(note, scope, arg_prefix, arg_tag) || !matches_extra(note) {
                continue;
            }
            let adjusted = if asks_for_historical {
                raw_ppr
            } else {
                raw_ppr * effective_status_multiplier(note, as_of_cutoff)
            };
            if adjusted < PPR_MIN_RESULT_SCORE {
                continue;
            }
            let via = walk.best_via[slot].map(|(u_slot, _)| self.note_at(u_slot).rel_path.as_str());
            scored.push((adjusted, note, via));
        }

        scored.sort_by(|a, b| {
            b.0.partial_cmp(&a.0)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.1.rel_path.cmp(&b.1.rel_path))
        });
        scored.truncate(PPR_MAX_RESULTS);

        scored
            .into_iter()
            .map(|(score, note, via_path)| {
                let status_label = effective_status_label(&note.frontmatter, as_of_cutoff);
                PprRelatedHit {
                    score,
                    note,
                    via_path: via_path.map(str::to_owned),
                    status_label,
                }
            })
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_grep_notes(
        &self,
        pattern: &str,
        literal: bool,
        case_sensitive: bool,
        prefix: Option<&str>,
        tag: Option<&str>,
        limit: Option<u32>,
        scope: &TunnelScope,
    ) -> TunnelPayload {
        let pat = pattern.trim();
        if pat.is_empty() {
            return TunnelPayload::Error(TunnelErrorPayload::new("invalid_args", "grep pattern cannot be empty"));
        }

        let limit = limit.unwrap_or(25).clamp(1, 50) as usize;
        let opts = GrepOptions {
            pattern: pat.to_owned(),
            is_regex: !literal,
            case_insensitive: !case_sensitive,
            max_hits: limit + 1,
            context_lines: 0,
            max_chars_per_hit: MAX_SNIPPET_CHARS,
        };

        let hits = match grep_text_refs(
            self.live_notes_in_order()
                .map(|(_, n)| n)
                .filter(|n| !self.is_note_ignored(n) && Self::matches_scope(n, scope, prefix, tag))
                .map(|n| GrepFileRef {
                    file_id: n.file_id,
                    rel_path: &n.rel_path,
                    content: &n.content,
                }),
            &opts,
        ) {
            Ok(h) => h,
            Err(err) => {
                return TunnelPayload::Error(TunnelErrorPayload::new("invalid_args", err.to_string()));
            }
        };

        // Re-verify owning-mount path safety on every matched file (O(hits) TOCTOU protection).
        let mut live_verified: HashMap<i64, bool> = HashMap::new();
        let safe_hits: Vec<_> = hits
            .into_iter()
            .filter(|m| {
                *live_verified.entry(m.file_id).or_insert_with(|| {
                    let Some(&FileRef::Note(slot)) = self.id_to_ref.get(&m.file_id) else {
                        return false;
                    };
                    let note = self.note_at(slot);
                    self.verify_live_target(note.mount_idx, &note.rel_path, &note.abs_path)
                        .is_ok()
                        && self.verify_note_source_freshness(note).is_ok()
                })
            })
            .collect();

        let truncated = safe_hits.len() > limit;
        let shown: Vec<_> = safe_hits.into_iter().take(limit).collect();
        let mut matched_files: HashSet<String> = HashSet::new();

        let lines: Vec<String> = shown
            .iter()
            .map(|m| {
                matched_files.insert(m.rel_path.clone());
                format!("{}:{}: {}", m.rel_path, m.line_no, m.line_text.trim())
            })
            .collect();

        let text = if lines.is_empty() {
            format!("No grep matches for pattern \"{pat}\".")
        } else {
            lines.join("\n")
        };

        let mut files_sorted: Vec<String> = matched_files.into_iter().collect();
        files_sorted.sort();

        TunnelPayload::ToolResult(TunnelToolResult {
            text_for_llm: text,
            hit_count: shown.len() as u32,
            truncated,
            metadata: json!({
                "hits": shown.len(),
                "truncated": truncated,
                "matched_files": files_sorted,
                "engine": "local_kb_vault_grep",
            }),
        })
    }

    fn handle_read_note(
        &self,
        rel_path: &str,
        heading: Option<&str>,
        start_line: Option<u32>,
        end_line: Option<u32>,
        max_lines: u32,
        scope: &TunnelScope,
    ) -> TunnelPayload {
        let fref = match self.resolve_file_ref(Some(rel_path), None) {
            Ok(r) => r,
            Err(err) => return TunnelPayload::Error(err),
        };
        let FileRef::Note(idx) = fref else {
            return TunnelPayload::Error(TunnelErrorPayload::new(
                "not_found",
                format!("'{rel_path}' is not a Markdown note"),
            ));
        };
        let note = self.note_at(idx);
        if !Self::matches_scope(note, scope, None, None) {
            return TunnelPayload::Error(TunnelErrorPayload::new(
                "not_found",
                format!("note outside active scope: {}", note.rel_path),
            ));
        }

        // Re-verify per-mount ignore rules, symlink containment, and canonical target exclusion on every live read.
        if self
            .verify_live_target(note.mount_idx, &note.rel_path, &note.abs_path)
            .is_err()
        {
            return TunnelPayload::Error(TunnelErrorPayload::new("not_found", "note not accessible"));
        }

        // Cryptographic stale-source fail-closed check for ingested PDF/DOCX artifacts.
        if let Err(stale_msg) = self.verify_note_source_freshness(note) {
            return TunnelPayload::Error(TunnelErrorPayload::new("stale_source_needs_reverify", stale_msg));
        }

        let outlinks = self.compact_read_note_outlinks(&note.rel_path, scope);
        let headings = compact_read_note_headings(&note.outline);

        let all_lines: Vec<&str> = note.content.lines().collect();
        if all_lines.is_empty() {
            return TunnelPayload::ReadNote(TunnelReadNoteResult {
                file_id: note.file_id,
                rel_path: note.rel_path.clone(),
                start_line: 0,
                end_line: 0,
                total_lines: 0,
                content: String::new(),
                truncated: false,
                outlinks,
                headings,
                source_locator: None,
                extraction_warnings: Vec::new(),
            });
        }

        let total_lines = all_lines.len() as u32;

        let (s_line, mut e_line) = if let Some(target_heading) = heading.map(str::trim).filter(|h| !h.is_empty()) {
            let (raw_s, raw_e) = find_heading_span_in_outline(&note.outline, target_heading)
                .or_else(|| find_heading_span_in_lines(&all_lines, target_heading))
                .unwrap_or((1, total_lines));
            let s = raw_s.clamp(1, total_lines);
            let e = raw_e.clamp(s, total_lines);
            (s, e)
        } else {
            let s = start_line.unwrap_or(1).clamp(1, total_lines);
            let e = end_line.unwrap_or(total_lines).clamp(s, total_lines);
            (s, e)
        };

        let max_span = max_lines.max(1);
        let mut truncated = false;
        if e_line.saturating_sub(s_line).saturating_add(1) > max_span {
            e_line = s_line.saturating_add(max_span - 1);
            truncated = true;
        }

        let start_idx = (s_line as usize).saturating_sub(1).min(all_lines.len());
        let end_idx = (e_line as usize).min(all_lines.len());
        let selected = &all_lines[start_idx..end_idx];

        // Guard multi-line reads against single mega-lines (e.g. 400 KB unwrapped paragraphs/JSON blobs)
        // that would otherwise exhaust downstream read-byte budgets and hide normal lines later in the span.
        const MULTI_LINE_READ_SOFT_BYTES: usize = 32 * 1024;
        const MEGA_LINE_CAP_BYTES: usize = 2048;
        let total_selected_bytes: usize = selected.iter().map(|l| l.len() + 1).sum();
        let slice = if selected.len() > 1 && total_selected_bytes > MULTI_LINE_READ_SOFT_BYTES {
            let mut capped_lines = Vec::with_capacity(selected.len());
            for &line in selected {
                if line.len() > MEGA_LINE_CAP_BYTES {
                    let mut cut = MEGA_LINE_CAP_BYTES;
                    while cut > 0 && !line.is_char_boundary(cut) {
                        cut -= 1;
                    }
                    capped_lines.push(format!(
                        "{} … [truncated long line: {} bytes]",
                        &line[..cut],
                        line.len()
                    ));
                    truncated = true;
                } else {
                    capped_lines.push(line.to_owned());
                }
            }
            capped_lines.join("\n")
        } else {
            selected.join("\n")
        };

        let snippet_sha256 = hex::encode(Sha256::digest(slice.as_bytes()));
        let (resolved_locator, extraction_warnings) = resolve_source_locator(
            &note.rel_path,
            &note.frontmatter,
            &note.content,
            s_line,
            e_line,
            Some(snippet_sha256),
        );

        TunnelPayload::ReadNote(TunnelReadNoteResult {
            file_id: note.file_id,
            rel_path: note.rel_path.clone(),
            start_line: s_line,
            end_line: e_line,
            total_lines,
            content: slice,
            truncated,
            outlinks,
            headings,
            source_locator: Some(resolved_locator),
            extraction_warnings,
        })
    }

    fn resolved_in_scope_outlinks<'a, F>(
        &'a self,
        rel_path: &str,
        scope: &TunnelScope,
        matches_extra: &F,
    ) -> Vec<&'a str>
    where
        F: Fn(&IndexedNote) -> bool,
    {
        let Some(links) = self.outlinks_by_path.get(rel_path) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut seen: HashSet<&str> = HashSet::new();
        for link in links {
            let Some(ref dst_path) = link.dst_path else {
                continue;
            };
            if !seen.insert(dst_path.as_str()) {
                continue;
            }
            let Some(&FileRef::Note(dst_idx)) = self.path_to_ref.get(dst_path) else {
                continue;
            };
            let dst_note = self.note_at(dst_idx);
            if dst_note.rel_path == rel_path
                || self.is_note_ignored(dst_note)
                || !Self::matches_scope(dst_note, scope, None, None)
                || !matches_extra(dst_note)
            {
                continue;
            }
            out.push(dst_note.rel_path.as_str());
        }
        out
    }

    /// Formats up to [`MAX_SEARCH_HIT_OUTLINKS`] direct resolved outlinks for a `search_notes` hit.
    /// Along narrow chains (`out_degree <= MAX_SEARCH_CHAIN_BRANCH_DEGREE`), previews up to
    /// [`MAX_SEARCH_OUTLINK_CHAIN_DEPTH`] hops (`a.md -> b.md -> c.md`) with cycle protection so
    /// multi-hop wikilink chains can be batch-read in parallel without blowing up dense hubs.
    fn search_hit_outlinks<F>(&self, rel_path: &str, scope: &TunnelScope, matches_extra: &F) -> (Vec<String>, usize)
    where
        F: Fn(&IndexedNote) -> bool,
    {
        let direct = self.resolved_in_scope_outlinks(rel_path, scope, matches_extra);
        let total = direct.len();
        if total == 0 {
            return (Vec::new(), 0);
        }

        let mut shown = Vec::with_capacity(total.min(MAX_SEARCH_HIT_OUTLINKS));
        for &first in direct.iter().take(MAX_SEARCH_HIT_OUTLINKS) {
            let mut visited: HashSet<&str> = HashSet::new();
            visited.insert(rel_path);
            visited.insert(first);

            let mut chain = String::from(first);
            let mut cur = first;
            for _depth in 1..MAX_SEARCH_OUTLINK_CHAIN_DEPTH {
                let next_all = self.resolved_in_scope_outlinks(cur, scope, matches_extra);
                let next_unvisited: Vec<&str> = next_all.into_iter().filter(|p| !visited.contains(p)).collect();
                if next_unvisited.len() == 1 {
                    let nxt = next_unvisited[0];
                    visited.insert(nxt);
                    chain.push_str(" -> ");
                    chain.push_str(nxt);
                    cur = nxt;
                } else if next_unvisited.len() <= MAX_SEARCH_CHAIN_BRANCH_DEGREE && !next_unvisited.is_empty() {
                    chain.push_str(" -> {");
                    chain.push_str(&next_unvisited.join(", "));
                    chain.push('}');
                    break;
                } else {
                    break;
                }
            }
            shown.push(chain);
        }

        (shown, total)
    }

    fn compact_read_note_outlinks(&self, rel_path: &str, scope: &TunnelScope) -> Vec<TunnelReadNoteOutlink> {
        let Some(links) = self.outlinks_by_path.get(rel_path) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut seen: HashSet<(String, Option<String>)> = HashSet::new();
        for link in links {
            let Some(ref dst_path) = link.dst_path else {
                continue;
            };
            // Only surface resolved Markdown note targets within the active scope.
            let Some(&FileRef::Note(dst_idx)) = self.path_to_ref.get(dst_path) else {
                continue;
            };
            let dst_note = self.note_at(dst_idx);
            if dst_note.rel_path == rel_path
                || self.is_note_ignored(dst_note)
                || !Self::matches_scope(dst_note, scope, None, None)
            {
                continue;
            }
            if !seen.insert((dst_path.clone(), link.anchor.clone())) {
                continue;
            }
            out.push(TunnelReadNoteOutlink {
                raw_target: link.raw_target.clone(),
                resolved_path: Some(dst_path.clone()),
                anchor: link.anchor.clone(),
                line: link.line_no,
            });
            if out.len() >= MAX_READ_NOTE_OUTLINKS {
                break;
            }
        }
        out
    }

    fn handle_get_links(&self, rel_path: &str, direction: &str, scope: &TunnelScope) -> TunnelPayload {
        let fref = match self.resolve_file_ref(Some(rel_path), None) {
            Ok(r) => r,
            Err(err) => return TunnelPayload::Error(err),
        };
        let FileRef::Note(idx) = fref else {
            return TunnelPayload::Error(TunnelErrorPayload::new(
                "not_found",
                format!("'{rel_path}' is not a Markdown note"),
            ));
        };
        let note = self.note_at(idx);
        if !Self::matches_scope(note, scope, None, None) {
            return TunnelPayload::Error(TunnelErrorPayload::new(
                "not_found",
                format!("note outside active scope: {}", note.rel_path),
            ));
        }
        if self
            .verify_live_target(note.mount_idx, &note.rel_path, &note.abs_path)
            .is_err()
        {
            return TunnelPayload::Error(TunnelErrorPayload::new("not_found", "note not accessible"));
        }

        let include_out = matches!(direction, "both" | "outlinks");
        let include_in = matches!(direction, "both" | "backlinks");

        let mut lines = Vec::new();
        let mut out_paths = Vec::new();
        let mut in_paths = Vec::new();

        if include_out && let Some(links) = self.outlinks_by_path.get(&note.rel_path) {
            for link in links {
                let target_display = link.dst_path.as_deref().unwrap_or(&link.raw_target);
                if let Some(ref dp) = link.dst_path {
                    out_paths.push(dp.clone());
                }
                let anchor_suffix = link.anchor.as_deref().map(|a| format!("#{a}")).unwrap_or_default();
                let alias_suffix = link.alias.as_deref().map(|a| format!("|{a}")).unwrap_or_default();
                lines.push(format!(
                    "OUTLINK (L{}): {} -> {} (raw: [[{}{}{}]])",
                    link.line_no, note.rel_path, target_display, link.raw_target, anchor_suffix, alias_suffix
                ));
            }
        }

        if include_in && let Some(links) = self.backlinks_by_path.get(&note.rel_path) {
            for link in links {
                in_paths.push(link.src_path.clone());
                lines.push(format!(
                    "BACKLINK (L{}): {} -> {} (raw: [[{}]])",
                    link.line_no, link.src_path, note.rel_path, link.raw_target
                ));
            }
        }

        let hits = lines.len() as u32;
        let text = if lines.is_empty() {
            format!("No links found for {}.", note.rel_path)
        } else {
            lines.join("\n")
        };

        TunnelPayload::ToolResult(TunnelToolResult {
            text_for_llm: text,
            hit_count: hits,
            truncated: false,
            metadata: json!({
                "rel_path": note.rel_path,
                "outlinks": out_paths,
                "backlinks": in_paths,
                "engine": "local_index",
            }),
        })
    }
}

fn matches_path_prefix(rel_path: &str, raw_prefix: &str) -> bool {
    let trimmed = raw_prefix.trim();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.ends_with('/') {
        rel_path.starts_with(trimmed)
    } else if let Some(rest) = rel_path.strip_prefix(trimmed) {
        rest.is_empty() || rest.starts_with('/')
    } else {
        false
    }
}

fn increment_tags(tag_counts: &mut BTreeMap<String, usize>, tags: &[String]) {
    for tag in tags {
        *tag_counts.entry(tag.clone()).or_insert(0) += 1;
    }
}

fn decrement_tags(tag_counts: &mut BTreeMap<String, usize>, tags: &[String]) {
    for tag in tags {
        if let Some(cnt) = tag_counts.get_mut(tag) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                tag_counts.remove(tag);
            }
        }
    }
}

struct ReloadDelta {
    mounts: Vec<ResolvedMount>,
    vault_fingerprint: String,
    scan_started_at: SystemTime,
    scan_warnings: Vec<String>,
    ingest_extraction_warnings: BTreeMap<String, String>,
    updated_notes: Vec<(IndexedNote, FileStamp)>,
    excluded_notes: Vec<(String, CachedScanMeta)>,
    updated_attachments: Vec<(IndexedAttachment, FileStamp)>,
    refreshed_files: Vec<(String, PathBuf, Option<Timestamp>, FileStamp)>,
    removed_paths: Vec<String>,
    paths_changed: bool,
    staged_note_count: u64,
    excluded_secret_count: u64,
}

enum ReloadDeltaOutcome {
    Unchanged {
        mounts: Vec<ResolvedMount>,
        scan_started_at: SystemTime,
        refreshed_files: Vec<(String, PathBuf, Option<Timestamp>, FileStamp)>,
        staged_note_count: u64,
        excluded_secret_count: u64,
    },
    Changed(Box<ReloadDelta>),
}

/// Per-mount metadata reported by local MCP `vault_status` in named/multi-root mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VaultMountStatus {
    pub name: String,
    pub root: String,
    pub indexed_note_count: u64,
    pub indexed_attachment_count: u64,
}

/// Zero-content metadata snapshot returned by local MCP `vault_status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VaultStatusSnapshot {
    pub status: String,
    pub status_message: Option<String>,
    /// Primary (first) canonical vault root path, preserved for backwards compatibility.
    pub vault_root: String,
    /// Ordered list of all active canonical vault root paths (1 entry in single-root mode, N in multi-mount mode).
    pub vault_roots: Vec<String>,
    /// Number of active vault mounts (`vault_roots.len()`).
    pub mount_count: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub mounts: Vec<VaultMountStatus>,
    pub vault_revision: i64,
    pub indexed_note_count: u64,
    pub indexed_attachment_count: u64,
    pub total_indexed_file_count: u64,
    pub excluded_secret_file_count: u64,
    pub staging_file_count: u64,
    pub tag_count: usize,
    pub link_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extraction_warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExactLiteralMatch {
    None,
    CodeFence,
    Plain,
    Definition,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum StemMatch {
    None,
    Exact,
    Phrase(f64),
}

struct PprWalkResult {
    ranks: Vec<(usize, f64)>,
    best_via: Vec<Option<(usize, f64)>>,
}

struct ScoredRankedNote<'a> {
    score: f64,
    bm25_matched: bool,
    exact_literal: ExactLiteralMatch,
    stem_matched: bool,
    link_authority_boosted: bool,
    semantic_chunk_matched: bool,
    semantic_score: Option<f32>,
    note: &'a IndexedNote,
    window: Option<SearchHitWindow>,
    status_label: Option<String>,
    outlinks: Vec<String>,
    total_outlinks: usize,
}

struct SearchRanking<'a> {
    engine: &'static str,
    query_norm: String,
    primary_query_tokens: Vec<String>,
    asks_for_historical: bool,
    total_matches: usize,
    truncated: bool,
    hits: Vec<ScoredRankedNote<'a>>,
}

/// Compact ranked hit returned by local MCP `vault_search`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct VaultSearchHit {
    pub rank: usize,
    pub file_path: String,
    pub title: String,
    pub score: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_line: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_line: Option<u32>,
    pub locator: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_locator: Option<SourceLocator>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub heading_path: Option<String>,
    pub matched_headings: Vec<String>,
    pub tags: Vec<String>,
    pub match_reasons: Vec<String>,
    pub snippet: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub outlinks: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extraction_warnings: Vec<String>,
}

/// Multi-hop wikilink-related note returned alongside `vault_search` hits.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct VaultSearchRelated {
    pub file_path: String,
    pub title: String,
    pub ppr_score: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
}

/// Structured output payload for local MCP `vault_search`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct VaultSearchOutput {
    pub query: String,
    pub vault_revision: i64,
    pub engine: String,
    pub total_matches: usize,
    pub returned: usize,
    pub truncated: bool,
    pub hits: Vec<VaultSearchHit>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub related_via_wikilinks: Vec<VaultSearchRelated>,
}

/// Verified line-range read payload returned by local MCP `vault_read_verified`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VaultVerifiedReadOutput {
    pub citation: String,
    pub locator: String,
    pub citation_locator: String,
    pub source_locator: SourceLocator,
    pub file_path: String,
    pub title: String,
    pub vault_revision: i64,
    pub start_line: u32,
    pub end_line: u32,
    pub total_lines: u32,
    pub truncated: bool,
    pub hash_scope: &'static str,
    pub sha256: String,
    pub blake3: String,
    pub note_content_blake3: String,
    pub numbered_content: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub headings: Vec<TunnelReadNoteHeading>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub outlinks: Vec<TunnelReadNoteOutlink>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extraction_warnings: Vec<String>,
}

/// Atomic status snapshot reported in `kb-rag-agent` heartbeats and tunnel handshakes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeartbeatSnapshot {
    pub status: String,
    pub status_message: Option<String>,
    pub vault_revision: i64,
    pub file_count: u64,
    pub staged_note_count: u64,
    pub pending_index_updates: Vec<IndexUpdateSummary>,
}

/// Thread-safe handle around [`LocalVaultIndex`] shared across concurrent tunnel RPC tasks and the filesystem watcher.
#[derive(Clone)]
pub struct SharedVaultIndex {
    inner: Arc<RwLock<LocalVaultIndex>>,
    reload_lock: Arc<Mutex<()>>,
    embeddings: Arc<RwLock<Option<EmbeddingRuntime>>>,
    vector_chunk_count: Arc<AtomicUsize>,
    embed_notify: Arc<Notify>,
}

impl SharedVaultIndex {
    pub fn load(vault_root: &Path) -> Result<Self, ScanError> {
        let index = LocalVaultIndex::load(vault_root, false)?;
        Ok(Self {
            inner: Arc::new(RwLock::new(index)),
            reload_lock: Arc::new(Mutex::new(())),
            embeddings: Arc::new(RwLock::new(None)),
            vector_chunk_count: Arc::new(AtomicUsize::new(0)),
            embed_notify: Arc::new(Notify::new()),
        })
    }

    pub fn load_mounts(mounts: &[VaultMount]) -> Result<Self, ScanError> {
        Self::load_mounts_with_ingest(mounts, IngestMode::Quarantine, None)
    }

    pub fn load_mounts_with_ingest(
        mounts: &[VaultMount],
        ingest_mode: IngestMode,
        ingest_cache_dir: Option<PathBuf>,
    ) -> Result<Self, ScanError> {
        Self::load_mounts_with_options(mounts, ingest_mode, ingest_cache_dir, Vec::new())
    }

    pub fn load_mounts_with_options(
        mounts: &[VaultMount],
        ingest_mode: IngestMode,
        ingest_cache_dir: Option<PathBuf>,
        extra_exclude_globs: Vec<String>,
    ) -> Result<Self, ScanError> {
        let index = LocalVaultIndex::load_mounts_with_options(
            mounts,
            false,
            ingest_mode,
            ingest_cache_dir,
            extra_exclude_globs,
        )?;
        Ok(Self {
            inner: Arc::new(RwLock::new(index)),
            reload_lock: Arc::new(Mutex::new(())),
            embeddings: Arc::new(RwLock::new(None)),
            vector_chunk_count: Arc::new(AtomicUsize::new(0)),
            embed_notify: Arc::new(Notify::new()),
        })
    }

    /// Runtime `--exclude-glob` patterns configured on this shared vault index.
    pub fn extra_exclude_globs(&self) -> Vec<String> {
        let guard = self.inner.read().unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.extra_exclude_globs().to_vec()
    }

    /// Attach or replace the optional client-side [`EmbeddingRuntime`].
    #[must_use]
    pub fn with_embeddings(self, runtime: Option<EmbeddingRuntime>) -> Self {
        self.set_embeddings(runtime);
        self
    }

    /// Configure default strict point-in-time `as_of` mode (fail closed without filesystem mtime fallback).
    #[must_use]
    pub fn with_as_of_no_mtime_fallback(self, enabled: bool) -> Self {
        self.set_as_of_no_mtime_fallback(enabled);
        self
    }

    /// Update default strict point-in-time `as_of` mode on this index.
    pub fn set_as_of_no_mtime_fallback(&self, enabled: bool) {
        let mut guard = self.inner.write().unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.set_as_of_no_mtime_fallback(enabled);
    }

    /// Returns whether default `as_of` filtering disables filesystem mtime fallback.
    #[must_use]
    pub fn as_of_no_mtime_fallback(&self) -> bool {
        let guard = self.inner.read().unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.as_of_no_mtime_fallback()
    }

    /// Attach opt-in local-only vault adaptation state (strictly on-device; 0 B uploaded).
    #[must_use]
    pub fn with_adaptation(self, adaptation: Option<VaultAdaptationState>) -> Self {
        self.set_adaptation(adaptation);
        self
    }

    /// Update or clear opt-in local-only vault adaptation state on this index.
    pub fn set_adaptation(&self, adaptation: Option<VaultAdaptationState>) {
        let mut guard = self.inner.write().unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.set_adaptation(adaptation);
    }

    /// Compute the stable local adaptation fingerprint for this index's canonicalized mounts.
    #[must_use]
    pub fn adaptation_fingerprint(&self) -> String {
        let guard = self.inner.read().unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.adaptation_fingerprint()
    }

    /// Update the active [`EmbeddingRuntime`] (clearing in-memory vectors if disabled or model/prefix changed)
    /// and notify any background embedding worker.
    pub fn set_embeddings(&self, runtime: Option<EmbeddingRuntime>) {
        let next_cache_key = runtime.as_ref().map(|r| r.provider.cache_key().into_owned());
        {
            // Strict lock order: `embeddings` before `inner` so in-flight `sync_embeddings_once`
            // cannot commit stale vectors after `set_embeddings` disables or swaps providers.
            let mut emb_guard = self.embeddings.write().unwrap_or_else(|p| p.into_inner());
            *emb_guard = runtime;
            let mut idx = self.inner.write().unwrap_or_else(|p| p.into_inner());
            match next_cache_key.as_deref() {
                None => idx.clear_vectors(),
                Some(k) if idx.vector_index.model_id != k => idx.clear_vectors(),
                Some(_) => {}
            }
            self.vector_chunk_count
                .store(idx.vector_chunk_count(), Ordering::Relaxed);
        }
        if next_cache_key.is_some() {
            self.embed_notify.notify_one();
        }
    }

    /// Current number of scalar-`i8` semantic chunks loaded in RAM (`0` when disabled or warming up).
    #[must_use]
    pub fn vector_chunk_count(&self) -> usize {
        self.vector_chunk_count.load(Ordering::Relaxed)
    }

    /// Trigger an asynchronous background embedding pass (debounced by the worker).
    pub fn notify_embeddings_dirty(&self) {
        self.embed_notify.notify_one();
    }

    /// Run one lock-free embedding synchronization pass for any un-embedded allowed notes.
    ///
    /// Disk cache reads/writes and HTTP `/v1/embeddings` calls run completely outside the
    /// [`LocalVaultIndex`] lock; only brief snapshots and in-memory swaps touch the `RwLock`.
    pub async fn sync_embeddings_once(&self) -> Result<EmbeddingSyncReport> {
        let runtime = {
            let guard = self.embeddings.read().unwrap_or_else(|p| p.into_inner());
            guard.clone()
        };
        let Some(runtime) = runtime else {
            return Ok(EmbeddingSyncReport::default());
        };

        let cache_key = runtime.provider.cache_key().into_owned();
        let work = {
            let guard = self.inner.read().unwrap_or_else(|p| p.into_inner());
            guard.extract_pending_embedding_work(&cache_key)
        };

        if work.notes.is_empty() {
            let cache_pruned = if let Some(dir) = runtime.cache_dir.clone() {
                let cache_key_owned = cache_key.clone();
                let live_hashes = work.all_live_hashes;
                tokio::task::spawn_blocking(move || {
                    let Some(mut cache) = VectorDiskCache::load(&dir, &cache_key_owned) else {
                        return 0usize;
                    };
                    let pruned = cache.retain_live_hashes(&live_hashes);
                    if pruned > 0
                        && cache.dims() > 0
                        && let Err(err) = cache.save_atomic(&dir, &cache_key_owned)
                    {
                        warn!(
                            cache_dir = %dir.display(),
                            model = %cache_key_owned,
                            error = %err,
                            "failed to persist pruned local vector cache"
                        );
                    }
                    pruned
                })
                .await
                .unwrap_or(0)
            } else {
                0
            };

            let (total_chunks, dims) = {
                let guard = self.inner.read().unwrap_or_else(|p| p.into_inner());
                (guard.vector_chunk_count(), guard.vector_dims())
            };
            self.vector_chunk_count.store(total_chunks, Ordering::Relaxed);
            return Ok(EmbeddingSyncReport {
                cache_pruned,
                total_chunks,
                dims,
                ..EmbeddingSyncReport::default()
            });
        }

        let batch = embed_pending_work(work, runtime.provider.as_ref(), runtime.cache_dir.as_deref()).await?;
        let cache_hits = batch.cache_hits;
        let freshly_embedded = batch.freshly_embedded;
        let cache_pruned = batch.cache_pruned;

        let (notes_applied, total_chunks, dims) = {
            let emb_guard = self.embeddings.read().unwrap_or_else(|p| p.into_inner());
            let still_active = emb_guard.as_ref().is_some_and(|live| {
                Arc::ptr_eq(&live.provider, &runtime.provider) && live.provider.cache_key() == cache_key
            });
            let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
            if still_active {
                let applied = guard.apply_embedded_work(batch);
                (applied, guard.vector_chunk_count(), guard.vector_dims())
            } else {
                (0, guard.vector_chunk_count(), guard.vector_dims())
            }
        };
        self.vector_chunk_count.store(total_chunks, Ordering::Relaxed);

        Ok(EmbeddingSyncReport {
            notes_applied,
            cache_hits,
            freshly_embedded,
            cache_pruned,
            total_chunks,
            dims,
        })
    }

    /// Spawn a debounced background worker that keeps the local vector index synchronized after
    /// initial load and file-watcher reloads without ever blocking `load()`, `reload()`, or BM25 search.
    pub fn spawn_embedding_worker(&self, shutdown_rx: watch::Receiver<bool>) -> tokio::task::JoinHandle<()> {
        self.spawn_embedding_worker_with_observer(shutdown_rx, |_| {})
    }

    /// Spawn a debounced background embedding sync worker that notifies `on_outcome` after each
    /// completed or failed sync pass (used by [`crate::runtime::ManagedVaultRuntime`] to emit
    /// structured lifecycle events).
    pub fn spawn_embedding_worker_with_observer<F>(
        &self,
        mut shutdown_rx: watch::Receiver<bool>,
        mut on_outcome: F,
    ) -> tokio::task::JoinHandle<()>
    where
        F: FnMut(Result<&EmbeddingSyncReport, &anyhow::Error>) + Send + 'static,
    {
        let index = self.clone();
        tokio::spawn(async move {
            let mut retry_backoff = Duration::from_secs(5);
            const MAX_RETRY_BACKOFF: Duration = Duration::from_secs(120);
            let mut pending_sync = true;

            loop {
                if *shutdown_rx.borrow() {
                    break;
                }

                if pending_sync {
                    pending_sync = false;
                    let has_runtime = index.embeddings.read().unwrap_or_else(|p| p.into_inner()).is_some();
                    if has_runtime {
                        let sync_outcome = tokio::select! {
                            biased;
                            _ = shutdown_rx.changed() => {
                                if *shutdown_rx.borrow() {
                                    break;
                                }
                                pending_sync = true;
                                continue;
                            }
                            res = index.sync_embeddings_once() => res,
                        };
                        match sync_outcome {
                            Ok(report) => {
                                retry_backoff = Duration::from_secs(5);
                                on_outcome(Ok(&report));
                                if report.notes_applied > 0 || report.freshly_embedded > 0 || report.cache_pruned > 0 {
                                    info!(
                                        notes_applied = report.notes_applied,
                                        freshly_embedded = report.freshly_embedded,
                                        cache_hits = report.cache_hits,
                                        cache_pruned = report.cache_pruned,
                                        total_chunks = report.total_chunks,
                                        dims = report.dims,
                                        "local hybrid semantic vector index synchronized"
                                    );
                                }
                            }
                            Err(err) => {
                                on_outcome(Err(&err));
                                warn!(
                                    error = %err,
                                    retry_secs = retry_backoff.as_secs(),
                                    "background embedding sync failed (falling back to BM25); will retry"
                                );
                                tokio::select! {
                                    biased;
                                    _ = shutdown_rx.changed() => {
                                        if *shutdown_rx.borrow() {
                                            break;
                                        }
                                    }
                                    _ = index.embed_notify.notified() => {
                                        // Coalesce burst file edits before re-embedding.
                                        tokio::select! {
                                            _ = shutdown_rx.changed() => {
                                                if *shutdown_rx.borrow() {
                                                    break;
                                                }
                                            }
                                            _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                                        }
                                        pending_sync = true;
                                    }
                                    _ = tokio::time::sleep(retry_backoff) => {
                                        pending_sync = true;
                                        retry_backoff = (retry_backoff * 2).min(MAX_RETRY_BACKOFF);
                                    }
                                }
                                continue;
                            }
                        }
                    }
                }

                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = index.embed_notify.notified() => {
                        // Brief debounce so rapid file-watcher bursts coalesce into one batch.
                        tokio::select! {
                            _ = shutdown_rx.changed() => {
                                if *shutdown_rx.borrow() {
                                    break;
                                }
                            }
                            _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                        }
                        pending_sync = true;
                    }
                }
            }
        })
    }

    async fn embed_query_best_effort(&self, raw_query: &str) -> (Option<Vec<f32>>, f32) {
        if self.vector_chunk_count.load(Ordering::Relaxed) == 0 {
            return (None, DEFAULT_EMBEDDINGS_MIN_COSINE);
        }
        let runtime = {
            let guard = self.embeddings.read().unwrap_or_else(|p| p.into_inner());
            guard.clone()
        };
        let Some(runtime) = runtime else {
            return (None, DEFAULT_EMBEDDINGS_MIN_COSINE);
        };
        let trimmed = raw_query.trim();
        if trimmed.is_empty() {
            return (None, runtime.min_cosine);
        }
        let expanded_query = {
            let guard = self.inner.read().unwrap_or_else(|p| p.into_inner());
            guard.adaptation().map(|a| a.expand_query_for_embedding(trimmed))
        };
        let embed_input = expanded_query.as_deref().unwrap_or(trimmed);

        match tokio::time::timeout(runtime.query_timeout, runtime.provider.embed_query(embed_input)).await {
            Ok(Ok(vec)) => (Some(vec), runtime.min_cosine),
            Ok(Err(err)) => {
                debug!(error = %err, "query embedding failed; falling back silently to pure BM25");
                (None, runtime.min_cosine)
            }
            Err(_) => {
                debug!(
                    timeout_ms = runtime.query_timeout.as_millis() as u64,
                    "query embedding timed out; falling back silently to pure BM25"
                );
                (None, runtime.min_cosine)
            }
        }
    }

    /// Canonical filesystem roots for all mounted folders (for multi-root filesystem watchers).
    pub fn canonical_roots(&self) -> Vec<PathBuf> {
        let guard = self.inner.read().unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.canonical_roots()
    }

    /// Re-scan and parse changed files WITHOUT holding the `RwLock` write lock across disk I/O,
    /// BLAKE3 hashing, or Markdown parsing, then apply only the incremental delta in-place so
    /// live RPC readers never stall and peak RAM does not double.
    pub fn reload(&self) -> Result<bool, ScanError> {
        let started = Instant::now();
        let _reload_guard = self.reload_lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());

        let (
            configured_mounts,
            previously_loaded,
            prev_fingerprint,
            had_mount_error,
            prev_scan_started_at,
            prev_cache,
            ingest_mode,
            ingest_cache_dir,
            extra_exclude_globs,
        ) = {
            let guard = self.inner.read().unwrap_or_else(|poisoned| poisoned.into_inner());
            (
                guard.configured_mounts(),
                guard.previously_loaded,
                guard.vault_fingerprint.clone(),
                guard.mount_error.is_some(),
                guard.last_scan_started_at,
                Arc::clone(&guard.scan_cache),
                guard.ingest_mode,
                guard.ingest_cache_dir.clone(),
                guard.extra_exclude_globs.clone(),
            )
        };

        let outcome = LocalVaultIndex::prepare_reload_delta(
            &configured_mounts,
            previously_loaded,
            &prev_fingerprint,
            had_mount_error,
            prev_scan_started_at,
            &prev_cache,
            ingest_mode,
            ingest_cache_dir.as_deref(),
            &extra_exclude_globs,
        );
        // Drop our read-side Arc reference before acquiring the write lock so `Arc::make_mut`
        // mutates `scan_cache` in place without cloning.
        drop(prev_cache);

        let mut guard = self.inner.write().unwrap_or_else(|poisoned| poisoned.into_inner());
        match outcome {
            Ok(ReloadDeltaOutcome::Unchanged {
                mounts,
                scan_started_at,
                refreshed_files,
                staged_note_count,
                excluded_secret_count,
            }) => {
                guard.apply_unchanged(
                    mounts,
                    scan_started_at,
                    refreshed_files,
                    staged_note_count,
                    excluded_secret_count,
                );
                Ok(false)
            }
            Ok(ReloadDeltaOutcome::Changed(delta)) => {
                guard.apply_delta(*delta, started.elapsed().as_millis() as u64);
                let vec_count = guard.vector_chunk_count();
                drop(guard);
                self.vector_chunk_count.store(vec_count, Ordering::Relaxed);
                self.embed_notify.notify_one();
                Ok(true)
            }
            Err(ScanError::MountUnavailable(reason)) => {
                guard.mount_error = Some(reason.clone());
                Err(ScanError::MountUnavailable(reason))
            }
            Err(err) => Err(err),
        }
    }

    pub fn sync_revision_floor(&self, server_revision: i64) {
        let mut guard = self.inner.write().unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.sync_revision_floor(server_revision);
    }

    pub fn acknowledge_index_updates(&self, event_ids: &[String]) {
        if event_ids.is_empty() {
            return;
        }
        let mut guard = self.inner.write().unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.acknowledge_index_updates(event_ids);
    }

    pub fn has_mount_error(&self) -> bool {
        let guard = self.inner.read().unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.mount_error().is_some()
    }

    pub fn status_snapshot(&self) -> (String, Option<String>, i64, u64) {
        let snap = self.heartbeat_snapshot();
        (snap.status, snap.status_message, snap.vault_revision, snap.file_count)
    }

    pub fn heartbeat_snapshot(&self) -> HeartbeatSnapshot {
        let guard = self.inner.read().unwrap_or_else(|poisoned| poisoned.into_inner());
        let pending_index_updates = guard.pending_index_updates();
        match guard.check_mount_live() {
            Ok(()) => HeartbeatSnapshot {
                status: "online".to_owned(),
                status_message: None,
                vault_revision: guard.vault_revision(),
                file_count: guard.total_file_count(),
                staged_note_count: guard.staged_note_count(),
                pending_index_updates,
            },
            Err(reason) => HeartbeatSnapshot {
                status: "mount_unavailable".to_owned(),
                status_message: Some(reason),
                vault_revision: guard.vault_revision(),
                file_count: 0,
                staged_note_count: 0,
                pending_index_updates: Vec::new(),
            },
        }
    }

    pub fn staged_note_count(&self) -> u64 {
        self.heartbeat_snapshot().staged_note_count
    }

    pub fn mcp_status(&self) -> VaultStatusSnapshot {
        let guard = self.inner.read().unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.mcp_status()
    }

    pub fn count_matching_notes(&self, filters: SearchFilters<'_>) -> Result<u64, TunnelErrorPayload> {
        let guard = self.inner.read().unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.count_matching_notes(filters)
    }

    pub fn mcp_search(
        &self,
        query: &str,
        path_prefix: Option<&str>,
        tag: Option<&str>,
        limit: Option<u32>,
    ) -> Result<VaultSearchOutput, TunnelErrorPayload> {
        let guard = self.inner.read().unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.mcp_search(query, path_prefix, tag, limit)
    }

    pub fn mcp_search_with_filters(
        &self,
        query: &str,
        path_prefix: Option<&str>,
        tag: Option<&str>,
        limit: Option<u32>,
        filters: SearchFilters<'_>,
    ) -> Result<VaultSearchOutput, TunnelErrorPayload> {
        let guard = self.inner.read().unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.mcp_search_with_filters(
            query,
            path_prefix,
            tag,
            limit,
            filters,
            None,
            DEFAULT_EMBEDDINGS_MIN_COSINE,
        )
    }

    /// Execute MCP `vault_search` asynchronously: embeds the query BEFORE acquiring any read lock
    /// on [`LocalVaultIndex`], falling back seamlessly to BM25 when embeddings are disabled/offline.
    pub async fn mcp_search_async(
        &self,
        query: &str,
        path_prefix: Option<&str>,
        tag: Option<&str>,
        limit: Option<u32>,
    ) -> Result<VaultSearchOutput, TunnelErrorPayload> {
        self.mcp_search_async_with_filters(query, path_prefix, tag, limit, OwnedSearchFilters::default())
            .await
    }

    /// Execute MCP `vault_search` asynchronously with optional structured frontmatter partitioning
    /// and point-in-time `as_of` filtering.
    pub async fn mcp_search_async_with_filters(
        &self,
        query: &str,
        path_prefix: Option<&str>,
        tag: Option<&str>,
        limit: Option<u32>,
        filters: OwnedSearchFilters,
    ) -> Result<VaultSearchOutput, TunnelErrorPayload> {
        // Validate structured filters & as_of before spending an embedding call.
        validate_search_filters(&filters.as_borrowed(), self.as_of_no_mtime_fallback())?;
        let (query_embedding, min_cosine) = self.embed_query_best_effort(query).await;
        let index = self.clone();
        let query_owned = query.to_owned();
        let prefix_owned = path_prefix.map(str::to_owned);
        let tag_owned = tag.map(str::to_owned);
        tokio::task::spawn_blocking(move || {
            let guard = index.inner.read().unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.mcp_search_with_filters(
                &query_owned,
                prefix_owned.as_deref(),
                tag_owned.as_deref(),
                limit,
                filters.as_borrowed(),
                query_embedding.as_deref(),
                min_cosine,
            )
        })
        .await
        .map_err(|err| TunnelErrorPayload::new("internal_error", format!("search worker panicked: {err}")))?
    }

    pub fn mcp_read_verified(
        &self,
        path: &str,
        start_line: Option<u32>,
        end_line: Option<u32>,
        evidence_id: Option<&str>,
    ) -> Result<VaultVerifiedReadOutput, TunnelErrorPayload> {
        let guard = self.inner.read().unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.mcp_read_verified(path, start_line, end_line, evidence_id)
    }

    /// Execute one RPC envelope synchronously (pure BM25), measuring exact `agent_local_ms`.
    pub fn handle_envelope(&self, envelope: TunnelRequestEnvelope) -> TunnelResponse {
        let started = Instant::now();
        let guard = self.inner.read().unwrap_or_else(|poisoned| poisoned.into_inner());
        let payload = guard.execute(&envelope.request);
        let agent_local_ms = ((started.elapsed().as_secs_f64() * 1000.0) * 100.0).round() / 100.0;

        TunnelResponse {
            rpc_id: envelope.rpc_id,
            agent_local_ms,
            payload,
        }
    }

    /// Execute one RPC envelope asynchronously: for `SearchNotes`, validates query/filters BEFORE
    /// embedding the query, and embeds BEFORE acquiring the `LocalVaultIndex` read lock so network
    /// I/O never contends with readers/reloads.
    pub async fn handle_envelope_async(&self, envelope: TunnelRequestEnvelope) -> TunnelResponse {
        let started = Instant::now();
        if let TunnelRequest::SearchNotes {
            query,
            frontmatter,
            as_of,
            as_of_field,
            strict_as_of,
            ..
        } = &envelope.request
        {
            if query.trim().is_empty() {
                let agent_local_ms = ((started.elapsed().as_secs_f64() * 1000.0) * 100.0).round() / 100.0;
                return TunnelResponse {
                    rpc_id: envelope.rpc_id,
                    agent_local_ms,
                    payload: TunnelPayload::Error(TunnelErrorPayload::new("invalid_args", "query must not be empty")),
                };
            }
            let filters = SearchFilters {
                frontmatter,
                as_of: as_of.as_deref(),
                as_of_field: as_of_field.as_deref(),
                strict_as_of: *strict_as_of,
            };
            if let Err(err) = validate_search_filters(&filters, self.as_of_no_mtime_fallback()) {
                let agent_local_ms = ((started.elapsed().as_secs_f64() * 1000.0) * 100.0).round() / 100.0;
                return TunnelResponse {
                    rpc_id: envelope.rpc_id,
                    agent_local_ms,
                    payload: TunnelPayload::Error(err),
                };
            }
        }
        let (query_embedding, min_cosine) = match &envelope.request {
            TunnelRequest::SearchNotes { query, .. } => self.embed_query_best_effort(query).await,
            _ => (None, DEFAULT_EMBEDDINGS_MIN_COSINE),
        };
        let index = self.clone();
        let rpc_id = envelope.rpc_id.clone();
        let payload = tokio::task::spawn_blocking(move || {
            let guard = index.inner.read().unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.execute_with_query_embedding(&envelope.request, query_embedding.as_deref(), min_cosine)
        })
        .await
        .unwrap_or_else(|err| {
            TunnelPayload::Error(TunnelErrorPayload::new(
                "internal_error",
                format!("local index worker panicked: {err}"),
            ))
        });
        let agent_local_ms = ((started.elapsed().as_secs_f64() * 1000.0) * 100.0).round() / 100.0;

        TunnelResponse {
            rpc_id,
            agent_local_ms,
            payload,
        }
    }
}

fn find_heading_span_in_outline(outline: &[HeadingSpan], target_heading: &str) -> Option<(u32, u32)> {
    let needle = normalize_t2s(target_heading.trim_start_matches('#').trim());
    if needle.is_empty() {
        return None;
    }
    outline
        .iter()
        .find(|h| {
            let h_norm = normalize_t2s(&h.text);
            h_norm == needle || h_norm.contains(&needle)
        })
        .map(|h| (h.start_line as u32, h.end_line as u32))
}

/// Shared Markdown body line-state tracker that suppresses fenced code blocks and HTML comments
/// (including mid-line `<!--` and fences inside comments).
#[derive(Default)]
struct MarkdownBodyLineTracker {
    in_html_comment: bool,
    active_fence: Option<(u8, usize)>,
}

impl MarkdownBodyLineTracker {
    /// Advances state for `trimmed` and returns `true` iff this line is plain Markdown body text
    /// outside code fences and HTML comments.
    fn next_line_is_plain_body(&mut self, trimmed: &str) -> bool {
        if let Some((f_char, f_len)) = self.active_fence {
            if let Some((c, len, is_only_fence)) = parse_fence_run(trimmed)
                && c == f_char
                && len >= f_len
                && is_only_fence
            {
                self.active_fence = None;
            }
            return false;
        }
        if self.in_html_comment {
            if let Some(close_pos) = trimmed.rfind("-->") {
                let after = &trimmed[close_pos + 3..];
                self.in_html_comment = after.contains("<!--");
            }
            return false;
        }
        if let Some((c, len, _)) = parse_fence_run(trimmed) {
            self.active_fence = Some((c, len));
            return false;
        }
        if let Some(open_pos) = trimmed.rfind("<!--") {
            let after = &trimmed[open_pos + 4..];
            if !after.contains("-->") {
                self.in_html_comment = true;
            }
            return false;
        }
        true
    }
}

/// Parses a CommonMark opening/closing code fence delimiter (`>= 3` backticks or tildes).
fn parse_fence_run(trimmed: &str) -> Option<(u8, usize, bool)> {
    let first = *trimmed.as_bytes().first()?;
    if first != b'`' && first != b'~' {
        return None;
    }
    let count = trimmed.bytes().take_while(|&b| b == first).count();
    if count < 3 {
        return None;
    }
    let rest = trimmed[count..].trim();
    // CommonMark: backtick fence info strings cannot contain backticks.
    if first == b'`' && rest.contains('`') {
        return None;
    }
    Some((first, count, rest.is_empty()))
}

fn find_heading_span_in_lines(lines: &[&str], target_heading: &str) -> Option<(u32, u32)> {
    let needle = normalize_t2s(target_heading.trim_start_matches('#').trim());
    if needle.is_empty() {
        return None;
    }

    // Detect YAML frontmatter lines so `---` / comments inside frontmatter are skipped.
    let fm_end = if lines.first().is_some_and(|l| l.trim_end_matches([' ', '\t']) == "---") {
        lines
            .iter()
            .enumerate()
            .skip(1)
            .find(|(_, l)| {
                let t = l.trim_end_matches([' ', '\t']);
                t == "---" || t == "..."
            })
            .map(|(i, _)| i + 1)
            .unwrap_or(0)
    } else {
        0
    };

    let mut found_idx: Option<(usize, usize)> = None;
    let mut active_fence: Option<(u8, usize)> = None;

    for (idx, line) in lines.iter().enumerate() {
        if idx < fm_end {
            continue;
        }
        let trimmed = line.trim_start();
        if let Some((f_char, f_len)) = active_fence {
            if let Some((c, len, is_only_fence)) = parse_fence_run(trimmed)
                && c == f_char
                && len >= f_len
                && is_only_fence
            {
                active_fence = None;
            }
            continue;
        }
        if let Some((c, len, _)) = parse_fence_run(trimmed) {
            active_fence = Some((c, len));
            continue;
        }
        if trimmed.starts_with('#') {
            let level = trimmed.bytes().take_while(|&b| b == b'#').count();
            if level <= 6 && trimmed[level..].starts_with([' ', '\t']) {
                let title = normalize_t2s(trimmed[level..].trim());
                if title == needle || title.contains(&needle) {
                    found_idx = Some((idx, level));
                    break;
                }
            }
        }
    }

    let (start_idx, level) = found_idx?;
    let mut end_idx = lines.len().saturating_sub(1);
    let mut fence_after: Option<(u8, usize)> = None;

    for (idx, line) in lines.iter().enumerate().skip(start_idx + 1) {
        let trimmed = line.trim_start();
        if let Some((f_char, f_len)) = fence_after {
            if let Some((c, len, is_only_fence)) = parse_fence_run(trimmed)
                && c == f_char
                && len >= f_len
                && is_only_fence
            {
                fence_after = None;
            }
            continue;
        }
        if let Some((c, len, _)) = parse_fence_run(trimmed) {
            fence_after = Some((c, len));
            continue;
        }
        if trimmed.starts_with('#') {
            let next_level = trimmed.bytes().take_while(|&b| b == b'#').count();
            if next_level <= 6 && trimmed[next_level..].starts_with([' ', '\t']) && next_level <= level {
                end_idx = idx.saturating_sub(1);
                break;
            }
        }
    }

    Some(((start_idx + 1) as u32, (end_idx + 1) as u32))
}

fn is_markdown_table_separator(trimmed: &str) -> bool {
    if !trimmed.contains('-') {
        return false;
    }
    trimmed.chars().all(|c| matches!(c, '|' | '-' | ':' | ' ' | '\t'))
}

fn compact_read_note_headings(outline: &[HeadingSpan]) -> Vec<TunnelReadNoteHeading> {
    outline
        .iter()
        .take(MAX_READ_NOTE_HEADINGS)
        .map(|h| TunnelReadNoteHeading {
            level: h.level,
            text: h.text.clone(),
            start_line: h.start_line as u32,
            end_line: h.end_line as u32,
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SearchHitWindow {
    match_line: usize,
    start_line: usize,
    end_line: usize,
    heading_path: Option<String>,
    snippet: String,
}

struct PprRelatedHit<'a> {
    score: f64,
    note: &'a IndexedNote,
    via_path: Option<String>,
    status_label: Option<String>,
}

fn heading_path_for_line(outline: &[HeadingSpan], line_no: usize) -> Option<String> {
    let mut stack: Vec<&HeadingSpan> = Vec::new();
    for h in outline {
        if h.start_line > line_no {
            break;
        }
        if line_no <= h.end_line {
            while stack.last().is_some_and(|prev| prev.level >= h.level) {
                stack.pop();
            }
            stack.push(h);
        }
    }
    if stack.is_empty() {
        return None;
    }
    let parts: Vec<String> = stack
        .into_iter()
        .map(|h| {
            let hashes = "#".repeat(usize::from(h.level.clamp(1, 6)));
            format!("{hashes} {}", h.text)
        })
        .collect();
    Some(parts.join(" > "))
}

fn is_safe_context_line(line: &str) -> bool {
    let trimmed = line.trim();
    !trimmed.is_empty()
        && trimmed != "---"
        && !is_markdown_table_separator(trimmed)
        && !trimmed.contains("<!--")
        && !trimmed.contains("-->")
}

fn best_matching_window(
    content: &str,
    frontmatter_end_line: usize,
    outline: &[HeadingSpan],
    tokens: &[String],
    token_idfs: &[f64],
    query_norm: &str,
) -> Option<SearchHitWindow> {
    let all_lines: Vec<&str> = content.lines().collect();
    let (match_line, match_txt) =
        best_matching_line_in_lines(&all_lines, frontmatter_end_line, tokens, token_idfs, query_norm)?;
    let heading_path = heading_path_for_line(outline, match_line);

    // Track HTML comment / code fence state only up through the farthest potential window line
    // so neighbor context lines never leak comment/fenced decoys (including mid-line `<!--` and fences inside comments).
    let scan_end = (match_line + MAX_WINDOW_LINES - 1).min(all_lines.len());
    let mut safe_body_mask = vec![false; scan_end];
    let mut tracker = MarkdownBodyLineTracker::default();
    for (idx, line) in all_lines.iter().take(scan_end).enumerate() {
        let line_no = idx + 1;
        if line_no <= frontmatter_end_line {
            continue;
        }
        let trimmed = line.trim();
        if !tracker.next_line_is_plain_body(trimmed) {
            continue;
        }
        if is_safe_context_line(line) && !trimmed.starts_with('#') && line.len() <= MAX_NEIGHBOR_CONTEXT_LINE_BYTES {
            safe_body_mask[idx] = true;
        }
    }

    let match_idx = match_line - 1;
    let mut lo = match_idx;
    let mut hi = match_idx;
    let mut used_chars = match_txt.chars().count();
    let mut before_parts: Vec<String> = Vec::with_capacity(MAX_WINDOW_LINES - 1);
    let mut after_parts: Vec<String> = Vec::with_capacity(MAX_WINDOW_LINES - 1);

    // Greedily expand outward within the same contiguous safe-body block (list/table/paragraph)
    // up to `MAX_WINDOW_LINES` and `MAX_WINDOW_CHARS` so multi-line attribute blocks disambiguate
    // candidates directly from `search_notes` without leaking comments, fences, or headings.
    let mut prefer_prev = true;
    while (hi - lo + 1) < MAX_WINDOW_LINES {
        let can_prev = lo > 0 && safe_body_mask[lo - 1];
        let can_next = hi + 1 < scan_end && safe_body_mask[hi + 1];
        if !can_prev && !can_next {
            break;
        }

        let pick_prev = if can_prev && can_next { prefer_prev } else { can_prev };
        prefer_prev = !prefer_prev;

        let next_idx = if pick_prev { lo - 1 } else { hi + 1 };
        let clipped: String = all_lines[next_idx]
            .trim()
            .chars()
            .take(MAX_CONTEXT_NEIGHBOR_CHARS)
            .collect();
        let add_chars = clipped.chars().count() + 3; // " / " separator
        if used_chars + add_chars > MAX_WINDOW_CHARS {
            // If the preferred side exceeded remaining budget, try the opposite side once if smaller.
            let alt_available = if pick_prev { can_next } else { can_prev };
            if alt_available {
                let alt_idx = if pick_prev { hi + 1 } else { lo - 1 };
                let alt_clipped: String = all_lines[alt_idx]
                    .trim()
                    .chars()
                    .take(MAX_CONTEXT_NEIGHBOR_CHARS)
                    .collect();
                let alt_add = alt_clipped.chars().count() + 3;
                if used_chars + alt_add <= MAX_WINDOW_CHARS {
                    used_chars += alt_add;
                    if pick_prev {
                        hi = alt_idx;
                        after_parts.push(alt_clipped);
                    } else {
                        lo = alt_idx;
                        before_parts.push(alt_clipped);
                    }
                    continue;
                }
            }
            break;
        }
        used_chars += add_chars;
        if pick_prev {
            lo = next_idx;
            before_parts.push(clipped);
        } else {
            hi = next_idx;
            after_parts.push(clipped);
        }
    }

    before_parts.reverse();
    let mut parts: Vec<String> = Vec::with_capacity(before_parts.len() + 1 + after_parts.len());
    parts.extend(before_parts);
    parts.push(match_txt);
    parts.extend(after_parts);

    Some(SearchHitWindow {
        match_line,
        start_line: lo + 1,
        end_line: hi + 1,
        heading_path,
        snippet: parts.join(" / "),
    })
}

/// Build a [`SearchHitWindow`] directly from a winning semantic chunk's exact 1-based line span
/// (`start_line..=end_line`), ensuring zero-lexical-overlap matches propagate both accurate
/// line bounds (span recall) and a clean readable snippet to the agent without leaking HTML comments.
fn build_semantic_chunk_window(
    content: &str,
    frontmatter_end_line: usize,
    start_line: usize,
    end_line: usize,
    chunk_heading_path: Option<String>,
    outline: &[HeadingSpan],
) -> Option<SearchHitWindow> {
    let all_lines: Vec<&str> = content.lines().collect();
    if all_lines.is_empty() {
        return None;
    }
    let clamped_start = start_line.clamp(1, all_lines.len());
    let clamped_end = end_line.clamp(clamped_start, all_lines.len());
    let heading_path = chunk_heading_path.or_else(|| heading_path_for_line(outline, clamped_start));

    let mut plain_body_mask = vec![false; clamped_end];
    let mut non_comment_mask = vec![false; clamped_end];
    let mut tracker = MarkdownBodyLineTracker::default();
    for (idx, line) in all_lines.iter().take(clamped_end).enumerate() {
        let line_no = idx + 1;
        if line_no <= frontmatter_end_line {
            continue;
        }
        let trimmed = line.trim();
        let was_in_comment = tracker.in_html_comment;
        let is_plain_body = tracker.next_line_is_plain_body(trimmed);
        plain_body_mask[idx] = is_plain_body;
        non_comment_mask[idx] = is_plain_body || (!was_in_comment && !tracker.in_html_comment);
    }

    let mut parts: Vec<String> = Vec::new();
    let mut used_chars = 0usize;
    let mut first_body_line: Option<usize> = None;

    for (idx, line) in all_lines.iter().enumerate().take(clamped_end).skip(clamped_start - 1) {
        if !plain_body_mask[idx] {
            continue;
        }
        let trimmed = line.trim();
        if !is_safe_context_line(trimmed) {
            continue;
        }
        if first_body_line.is_none() {
            first_body_line = Some(idx + 1);
        }
        let sep_len = if parts.is_empty() { 0 } else { 3 };
        let remaining = MAX_WINDOW_CHARS.saturating_sub(used_chars + sep_len);
        if remaining == 0 {
            break;
        }
        let line_chars = trimmed.chars().count();
        if line_chars <= remaining {
            parts.push(trimmed.to_owned());
            used_chars += sep_len + line_chars;
        } else {
            let take = remaining.saturating_sub(1);
            if take >= 16 || parts.is_empty() {
                let prefix: String = trimmed.chars().take(take.max(1)).collect();
                parts.push(format!("{prefix}…"));
            }
            break;
        }
    }

    // Fallback for code-only semantic chunks: allow safe non-comment lines (never HTML comment interiors).
    if parts.is_empty() {
        for (idx, line) in all_lines.iter().enumerate().take(clamped_end).skip(clamped_start - 1) {
            if !non_comment_mask[idx] {
                continue;
            }
            let trimmed = line.trim();
            if !is_safe_context_line(trimmed) {
                continue;
            }
            first_body_line = Some(idx + 1);
            let snippet: String = trimmed.chars().take(MAX_WINDOW_CHARS).collect();
            parts.push(snippet);
            break;
        }
    }

    if parts.is_empty() {
        return None;
    }

    Some(SearchHitWindow {
        match_line: first_body_line.unwrap_or(clamped_start),
        start_line: clamped_start,
        end_line: clamped_end,
        heading_path,
        snippet: parts.join(" / "),
    })
}

#[cfg(test)]
fn best_matching_line(
    content: &str,
    frontmatter_end_line: usize,
    tokens: &[String],
    query_norm: &str,
    bm25: &Bm25Index,
) -> Option<(usize, String)> {
    let all_lines: Vec<&str> = content.lines().collect();
    let token_idfs: Vec<f64> = tokens.iter().map(|tok| bm25.idf(tok)).collect();
    best_matching_line_in_lines(&all_lines, frontmatter_end_line, tokens, &token_idfs, query_norm)
}

fn best_matching_line_in_lines(
    all_lines: &[&str],
    frontmatter_end_line: usize,
    tokens: &[String],
    token_idfs: &[f64],
    query_norm: &str,
) -> Option<(usize, String)> {
    let mut best: Option<(f64, usize, &str)> = None;
    let mut in_html_comment = false;
    let mut active_fence: Option<(u8, usize)> = None;

    let literal_needle = collapse_ascii_whitespace(query_norm);
    let total_token_idf: f64 = token_idfs.iter().sum();
    let mut norm_collapsed = String::new();

    for (idx, line) in all_lines.iter().enumerate() {
        let line_no = idx + 1;
        if line_no <= frontmatter_end_line {
            continue;
        }
        let trimmed = line.trim();
        if let Some((f_char, f_len)) = active_fence {
            if let Some((c, len, is_only_fence)) = parse_fence_run(trimmed)
                && c == f_char
                && len >= f_len
                && is_only_fence
            {
                active_fence = None;
                continue;
            }
        } else if let Some((c, len, _)) = parse_fence_run(trimmed) {
            active_fence = Some((c, len));
            continue;
        }

        let in_code_fence = active_fence.is_some();
        if !in_code_fence {
            if in_html_comment {
                if trimmed.contains("-->") {
                    in_html_comment = false;
                }
                continue;
            }
            if trimmed.starts_with("<!--") {
                if !trimmed.contains("-->") {
                    in_html_comment = true;
                }
                continue;
            }
        }
        if trimmed.is_empty() || trimmed == "---" || is_markdown_table_separator(trimmed) {
            continue;
        }

        let norm = normalize_t2s(trimmed);
        let line_tokens = tokenize_line_set(&norm);
        let mut score = 0.0_f64;
        for (tok, &idf) in tokens.iter().zip(token_idfs.iter()) {
            if token_matches_line(tok, &norm, &line_tokens) {
                score += idf;
            }
        }
        if !literal_needle.is_empty() {
            collapse_ascii_whitespace_into(&norm, &mut norm_collapsed);
            if contains_literal_with_boundaries(&norm_collapsed, &literal_needle) {
                score += (total_token_idf * 2.0).max(6.0);
            }
        }
        if in_code_fence {
            score *= 0.35;
        }
        if score > 0.0 && best.is_none_or(|(b_score, _, _)| score > b_score + 1e-9) {
            best = Some((score, line_no, trimmed));
        }
    }
    best.map(|(_, ln, txt)| {
        let truncated: String = txt.chars().take(MAX_SNIPPET_CHARS).collect();
        (ln, truncated)
    })
}

fn query_asks_for_draft_or_historical(query_norm: &str) -> bool {
    const HINTS: &[&str] = &[
        "draft",
        "superseded",
        "deprecated",
        "archived",
        "obsolete",
        "historical",
        "previous version",
        "old version",
        "草案",
        "草稿",
        "废止",
        "旧版",
        "历史版",
    ];
    HINTS.iter().any(|h| query_norm.contains(h))
}

/// Classify whether a Markdown note's YAML frontmatter excludes it from indexing.
///
/// Precedence (fail-closed on malformed YAML or mixed-case keys):
/// 1. `kb_rag_exclude: true` -> [`FrontmatterGate::Excluded`] (permanent exclusion; never inflates `staged_note_count`)
/// 2. `review_status: rejected` -> [`FrontmatterGate::Excluded`]
/// 3. `review_status: pending` -> [`FrontmatterGate::ReviewPending`] (excluded + counted in `staged_note_count`)
/// 4. Everything else (including `status: draft` / `status: superseded` / `review_status: approved`) -> [`FrontmatterGate::Allowed`]
fn classify_frontmatter_gate(
    frontmatter: &Value,
    normalized_markdown: &str,
    frontmatter_end_line: usize,
) -> FrontmatterGate {
    if let Some(obj) = frontmatter.as_object()
        && !obj.is_empty()
    {
        if let Some((_, val)) = obj.iter().find(|(k, _)| k.eq_ignore_ascii_case("kb_rag_exclude"))
            && frontmatter_val_is_true(val)
        {
            return FrontmatterGate::Excluded;
        }
        if let Some((_, val)) = obj.iter().find(|(k, _)| k.eq_ignore_ascii_case("review_status"))
            && let Some(status) = val.as_str()
        {
            let lowered = status.trim().to_ascii_lowercase();
            if lowered == "rejected" {
                return FrontmatterGate::Excluded;
            }
            if lowered == "pending" {
                return FrontmatterGate::ReviewPending;
            }
        }
        return FrontmatterGate::Allowed;
    }

    // Fail-closed fallback: if a YAML frontmatter block exists but failed strict YAML parsing
    // (e.g. an unquoted colon in `title: IFRS 17: VFA Draft`), scan top-level frontmatter lines directly
    // so `kb_rag_exclude: true` and `review_status: pending|rejected` never leak into Q&A.
    classify_raw_frontmatter_lines(normalized_markdown, frontmatter_end_line)
}

fn frontmatter_val_is_true(val: &Value) -> bool {
    match val {
        Value::Bool(b) => *b,
        Value::String(s) => s.trim().eq_ignore_ascii_case("true"),
        _ => false,
    }
}

fn classify_raw_frontmatter_lines(normalized_markdown: &str, frontmatter_end_line: usize) -> FrontmatterGate {
    let mut lines = normalized_markdown.lines();
    let Some(first) = lines.next() else {
        return FrontmatterGate::Allowed;
    };
    if first.trim_end_matches([' ', '\t']) != "---" {
        return FrontmatterGate::Allowed;
    }

    let mut found_pending = false;
    let mut found_rejected = false;
    let max_lines = if frontmatter_end_line > 1 {
        frontmatter_end_line - 1
    } else {
        200
    };

    for line in lines.take(max_lines) {
        let trimmed_end = line.trim_end_matches([' ', '\t']);
        if trimmed_end == "---" || trimmed_end == "..." {
            break;
        }
        // Only inspect top-level YAML keys (no leading indentation).
        if line.starts_with([' ', '\t']) {
            continue;
        }
        let Some((raw_key, raw_val)) = line.split_once(':') else {
            continue;
        };
        let key = raw_key.trim();
        let val_no_comment = raw_val.split('#').next().unwrap_or(raw_val).trim();
        let val = val_no_comment.trim_matches(['"', '\'']).trim();

        if key.eq_ignore_ascii_case("kb_rag_exclude") && val.eq_ignore_ascii_case("true") {
            return FrontmatterGate::Excluded;
        }
        if key.eq_ignore_ascii_case("review_status") {
            if val.eq_ignore_ascii_case("rejected") {
                found_rejected = true;
            } else if val.eq_ignore_ascii_case("pending") {
                found_pending = true;
            }
        }
    }

    if found_rejected {
        FrontmatterGate::Excluded
    } else if found_pending {
        FrontmatterGate::ReviewPending
    } else {
        FrontmatterGate::Allowed
    }
}

#[inline]
fn is_ascii_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn collapse_ascii_whitespace_into(input: &str, out: &mut String) {
    out.clear();
    let mut prev_space = true;
    for ch in input.chars() {
        if ch.is_ascii_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
}

fn collapse_ascii_whitespace(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    collapse_ascii_whitespace_into(input, &mut out);
    out
}

fn collapse_ascii_ws_lowercase_into(input: &str, out: &mut String) {
    out.clear();
    let mut prev_space = true;
    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(b.to_ascii_lowercase() as char);
            prev_space = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
}

/// Returns `true` if `needle` appears in `haystack` with ASCII word-boundary checks at any
/// edge of `needle` that starts or ends with an ASCII identifier character (`[A-Za-z0-9_]`),
/// so `"cr-019"` matches `"(cr-019)"` and ``"`cr-019`"`` without false-matching `"cr-0190"` or `"xcr-019"`,
/// and `"019"` never false-matches `"2019"`.
fn contains_literal_with_boundaries(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    let needle_bytes = needle.as_bytes();
    let check_left = is_ascii_ident_byte(needle_bytes[0]);
    let check_right = is_ascii_ident_byte(needle_bytes[needle_bytes.len() - 1]);
    let hay_bytes = haystack.as_bytes();

    let mut start = 0usize;
    while let Some(rel) = haystack[start..].find(needle) {
        let pos = start + rel;
        let end = pos + needle.len();
        let left_ok = !check_left || pos == 0 || !is_ascii_ident_byte(hay_bytes[pos - 1]);
        let right_ok = !check_right || end >= hay_bytes.len() || !is_ascii_ident_byte(hay_bytes[end]);
        if left_ok && right_ok {
            return true;
        }
        let step = haystack[pos..].chars().next().map_or(1, char::len_utf8);
        start = pos + step;
        if start >= haystack.len() {
            break;
        }
    }
    false
}

/// Returns `true` when `literal_needle` represents a multi-token phrase, expression, or atomic
/// identifier where verbatim contiguous matches should strictly outrank partial-token matches.
fn is_phrase_or_literal_query(literal_needle: &str, weighted_tokens: &[(String, f64)]) -> bool {
    if literal_needle.chars().count() < 3 {
        return false;
    }
    if literal_needle.contains(' ') {
        return true;
    }
    if weighted_tokens.iter().filter(|(_, w)| *w >= 0.99).count() >= 2 {
        return true;
    }
    literal_needle
        .bytes()
        .any(|b| matches!(b, b'-' | b'_' | b'=' | b':' | b'/' | b'.'))
}

struct QueryStemMatcher<'a> {
    literal_needle: &'a str,
    spaced_query: &'a str,
    hyphen_underscore_tokens_spaced: Vec<String>,
}

impl<'a> QueryStemMatcher<'a> {
    fn new(literal_needle: &'a str, spaced_query: &'a str) -> Self {
        let hyphen_underscore_tokens_spaced: Vec<String> = literal_needle
            .split_whitespace()
            .filter_map(|tok| {
                let trimmed = tok.trim_matches(|c: char| !c.is_alphanumeric() && c != '_' && c != '-');
                trimmed.contains(['-', '_']).then(|| normalize_stem_separators(trimmed))
            })
            .collect();
        Self {
            literal_needle,
            spaced_query,
            hyphen_underscore_tokens_spaced,
        }
    }
}

struct LiteralNeedleMatcher<'a> {
    needle: &'a str,
    is_ascii: bool,
    ascii_anchor: Option<&'a str>,
}

impl<'a> LiteralNeedleMatcher<'a> {
    fn new(needle: &'a str) -> Self {
        let is_ascii = needle.is_ascii();
        let bytes = needle.as_bytes();
        let mut best_start = 0usize;
        let mut best_len = 0usize;
        let mut idx = 0usize;
        while idx < bytes.len() {
            if bytes[idx].is_ascii_alphanumeric() {
                let start = idx;
                while idx < bytes.len() && bytes[idx].is_ascii_alphanumeric() {
                    idx += 1;
                }
                let len = idx - start;
                if len > best_len {
                    best_start = start;
                    best_len = len;
                }
            } else {
                idx += 1;
            }
        }
        let ascii_anchor = (best_len >= 2).then(|| &needle[best_start..best_start + best_len]);
        Self {
            needle,
            is_ascii,
            ascii_anchor,
        }
    }
}

#[inline]
fn apply_exact_literal_score(
    base_score: f64,
    exact_literal: ExactLiteralMatch,
    def_add: f64,
    plain_add: f64,
    fence_add: f64,
) -> f64 {
    match exact_literal {
        ExactLiteralMatch::Definition => base_score * 1.65 + def_add,
        ExactLiteralMatch::Plain => base_score * 1.5 + plain_add,
        ExactLiteralMatch::CodeFence => base_score * 1.25 + fence_add,
        ExactLiteralMatch::None => base_score,
    }
}

#[inline]
fn upsert_top_k_floor(top_k: &mut Vec<(f64, usize)>, cap: usize, cand_idx: usize, score: f64) {
    if cap == 0 {
        return;
    }
    if let Some(existing) = top_k.iter_mut().find(|(_, idx)| *idx == cand_idx) {
        if score > existing.0 {
            existing.0 = score;
        }
        return;
    }
    if top_k.len() < cap {
        top_k.push((score, cand_idx));
        return;
    }
    let mut min_pos = 0usize;
    let mut min_score = top_k[0].0;
    for (i, &(s, _)) in top_k.iter().enumerate().skip(1) {
        if s < min_score {
            min_score = s;
            min_pos = i;
        }
    }
    if score > min_score {
        top_k[min_pos] = (score, cand_idx);
    }
}

#[inline]
fn top_k_min_score(top_k: &[(f64, usize)], cap: usize) -> f64 {
    if cap == 0 || top_k.len() < cap {
        return 0.0;
    }
    top_k.iter().map(|&(s, _)| s).fold(f64::INFINITY, f64::min)
}

#[inline]
fn contains_ascii_ci(haystack: &str, needle_lower_ascii: &str) -> bool {
    let hay = haystack.as_bytes();
    let ned = needle_lower_ascii.as_bytes();
    if ned.is_empty() {
        return true;
    }
    if hay.len() < ned.len() {
        return false;
    }
    let first = ned[0];
    let last_start = hay.len() - ned.len();
    for i in 0..=last_start {
        if hay[i].eq_ignore_ascii_case(&first) && hay[i + 1..i + ned.len()].eq_ignore_ascii_case(&ned[1..]) {
            return true;
        }
    }
    false
}

/// Returns `true` if `s` contains any non-ASCII character that [`normalize_t2s`] can map into an
/// ASCII alphanumeric character (`\u{0130}` dotted `İ`, `\u{212A}` Kelvin `K`, or fullwidth
/// ASCII digits/letters `\u{FF10}..=\u{FF19}`, `\u{FF21}..=\u{FF3A}`, `\u{FF41}..=\u{FF5A}`).
#[inline]
fn has_ascii_folding_non_ascii(s: &str) -> bool {
    if s.is_ascii() {
        return false;
    }
    s.chars().any(|ch| {
        matches!(
            ch,
            '\u{0130}' | '\u{212A}' | '\u{FF10}'..='\u{FF19}' | '\u{FF21}'..='\u{FF3A}' | '\u{FF41}'..='\u{FF5A}'
        )
    })
}

fn line_matches_literal_fast(
    trimmed: &str,
    matcher: &LiteralNeedleMatcher<'_>,
    may_have_ascii_folding_non_ascii: bool,
    scratch: &mut String,
    t2s_scratch: &mut String,
) -> bool {
    if !matcher.is_ascii && trimmed.is_ascii() {
        return false;
    }
    if let Some(anchor) = matcher.ascii_anchor
        && !contains_ascii_ci(trimmed, anchor)
        && (!may_have_ascii_folding_non_ascii || !has_ascii_folding_non_ascii(trimmed))
    {
        return false;
    }
    if matcher.is_ascii && trimmed.is_ascii() {
        if trimmed.len() < matcher.needle.len() {
            return false;
        }
        collapse_ascii_ws_lowercase_into(trimmed, scratch);
        contains_literal_with_boundaries(scratch, matcher.needle)
    } else {
        normalize_t2s_into(trimmed, t2s_scratch);
        collapse_ascii_whitespace_into(t2s_scratch, scratch);
        contains_literal_with_boundaries(scratch, matcher.needle)
    }
}

/// Strips `<!-- ... -->` HTML comment segments from `trimmed` while maintaining multi-line
/// `in_html_comment` state across lines. Writes visible non-comment text into `out`.
fn strip_html_comments_into(trimmed: &str, in_html_comment: &mut bool, out: &mut String) {
    out.clear();
    let mut rest = trimmed;
    while !rest.is_empty() {
        if *in_html_comment {
            if let Some(close_pos) = rest.find("-->") {
                rest = &rest[close_pos + 3..];
                *in_html_comment = false;
            } else {
                break;
            }
        } else if let Some(open_pos) = rest.find("<!--") {
            let before = &rest[..open_pos];
            if !before.is_empty() {
                if !out.is_empty() && !out.ends_with(' ') && !before.starts_with(char::is_whitespace) {
                    out.push(' ');
                }
                out.push_str(before);
            }
            rest = &rest[open_pos + 4..];
            *in_html_comment = true;
        } else {
            if !out.is_empty() && !out.ends_with(' ') && !rest.starts_with(char::is_whitespace) {
                out.push(' ');
            }
            out.push_str(rest);
            break;
        }
    }
}

/// Normalizes ASCII whitespace and filename separators (`_`, `-`) into single spaces for
/// deterministic filename-stem phrase matching (e.g. `closed_routes` -> `closed routes`).
fn normalize_stem_separators(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_space = true;
    for ch in input.chars() {
        if ch.is_ascii_whitespace() || matches!(ch, '_' | '-') {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn normalized_file_stem(rel_path_norm: &str) -> &str {
    let base = rel_path_norm.rsplit('/').next().unwrap_or(rel_path_norm);
    match base.rsplit_once('.') {
        Some((stem, _)) if !stem.is_empty() => stem,
        _ => base,
    }
}

#[inline]
fn is_compound_ident_byte(b: u8) -> bool {
    is_ascii_ident_byte(b) || b == b'-' || b == b'.'
}

/// Returns `true` if `needle` appears in `haystack` bounded on both sides so it is not a prefix
/// or suffix of a longer compound identifier (e.g., `"us-east"` does not match `"us-east-1"`,
/// and `"2024-01"` does not match `"2024-01-15"`).
fn contains_compound_literal_with_boundaries(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    let hay_bytes = haystack.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = haystack[start..].find(needle) {
        let pos = start + rel;
        let end = pos + needle.len();
        let left_ok = pos == 0 || !is_compound_ident_byte(hay_bytes[pos - 1]);
        let right_ok = end >= hay_bytes.len() || !is_compound_ident_byte(hay_bytes[end]);
        if left_ok && right_ok {
            return true;
        }
        let step = haystack[pos..].chars().next().map_or(1, char::len_utf8);
        start = pos + step;
        if start >= haystack.len() {
            break;
        }
    }
    false
}

/// Evaluates whether a note's filename stem matches the query either verbatim (`Exact`, e.g.
/// `CLOSED_ROUTES.md` for `"closed routes"`) or as a named multi-token / compound-identifier
/// topic inside a longer synthesis query (`Phrase`, e.g. `CLOSED_ROUTES.md` for
/// `"Red-Team Referee blind audit checklist and closed routes governance"`).
fn evaluate_filename_stem_match(
    note: &IndexedNote,
    matcher: &QueryStemMatcher<'_>,
    bm25: &Bm25Index,
    total_query_idf: f64,
) -> StemMatch {
    let literal_needle = matcher.literal_needle;
    if literal_needle.is_empty() {
        return StemMatch::None;
    }
    let raw_stem = normalized_file_stem(&note.rel_path_norm);
    if raw_stem.chars().count() < 3 {
        return StemMatch::None;
    }
    let spaced_stem = note.stem_spaced.as_str();
    if raw_stem == literal_needle || (!spaced_stem.is_empty() && spaced_stem == matcher.spaced_query) {
        return StemMatch::Exact;
    }
    if literal_needle.len() >= raw_stem.len()
        && is_compound_identifier(raw_stem)
        && raw_stem.chars().count() >= 4
        && raw_stem.chars().any(|c| c.is_alphabetic() || !c.is_ascii())
        && contains_compound_literal_with_boundaries(literal_needle, raw_stem)
    {
        return StemMatch::Phrase((1.5 * bm25.idf(raw_stem)).max(0.28 * total_query_idf).clamp(4.0, 12.0));
    }
    if spaced_stem.is_empty() {
        return StemMatch::None;
    }
    let matches_in_query = contains_compound_literal_with_boundaries(literal_needle, spaced_stem)
        || matcher
            .hyphen_underscore_tokens_spaced
            .iter()
            .any(|tok| tok.as_str() == spaced_stem);
    if !matches_in_query {
        return StemMatch::None;
    }
    let word_count = spaced_stem.split_whitespace().count();
    let non_ascii_chars = spaced_stem.chars().filter(|c| !c.is_ascii()).count();
    let qualifies = (word_count >= 2 && spaced_stem.chars().count() >= 6) || non_ascii_chars >= 3;
    if !qualifies {
        return StemMatch::None;
    }
    let stem_tokens = tokenize_bilingual(spaced_stem);
    let min_tokens = if non_ascii_chars >= 3 { 1 } else { 2 };
    if stem_tokens.len() < min_tokens || stem_tokens.iter().all(|t| t.bytes().all(|b| b.is_ascii_digit())) {
        return StemMatch::None;
    }
    let stem_idf: f64 = stem_tokens.iter().map(|t| bm25.idf(t)).sum();
    StemMatch::Phrase((1.5 * stem_idf).max(0.28 * total_query_idf).clamp(4.0, 12.0))
}

fn has_concise_bold_literal(
    text: &str,
    matcher: &LiteralNeedleMatcher<'_>,
    may_have_ascii_folding_non_ascii: bool,
    scratch: &mut String,
    t2s_scratch: &mut String,
) -> bool {
    for delim in ["**", "__"] {
        let check_ident_edges = delim == "__";
        let bytes = text.as_bytes();
        let mut offset = 0usize;
        while let Some(rel_open) = text[offset..].find(delim) {
            let open = offset + rel_open;
            let open_ok = !check_ident_edges || open == 0 || !is_ascii_ident_byte(bytes[open - 1]);
            let after_open = open + 2;
            if !open_ok {
                offset = after_open;
                continue;
            }
            let Some(rel_close) = text[after_open..].find(delim) else {
                break;
            };
            let close = after_open + rel_close;
            let after_close = close + 2;
            let close_ok = !check_ident_edges || after_close >= bytes.len() || !is_ascii_ident_byte(bytes[after_close]);
            if !close_ok {
                offset = after_open;
                continue;
            }
            let inner = text[after_open..close].trim();
            if !inner.is_empty()
                && inner.chars().count() <= MAX_DEFINITION_SPAN_CHARS
                && inner.split_whitespace().count() <= MAX_DEFINITION_SPAN_WORDS
                && line_matches_literal_fast(inner, matcher, may_have_ascii_folding_non_ascii, scratch, t2s_scratch)
            {
                return true;
            }
            offset = after_close;
        }
    }
    false
}

fn strip_list_item_prefix(trimmed: &str) -> &str {
    if let Some(rest) = trimmed
        .strip_prefix("- ")
        .or_else(|| trimmed.strip_prefix("* "))
        .or_else(|| trimmed.strip_prefix("+ "))
    {
        return rest.trim_start();
    }
    let digit_count = trimmed.bytes().take_while(u8::is_ascii_digit).count();
    if digit_count > 0 && digit_count <= 4 {
        let after_digits = &trimmed[digit_count..];
        if let Some(rest) = after_digits
            .strip_prefix(". ")
            .or_else(|| after_digits.strip_prefix(") "))
        {
            return rest.trim_start();
        }
    }
    trimmed
}

/// Returns `true` when `visible` (an already-verified plain-body line matching `matcher.needle`)
/// presents `matcher.needle` in a Markdown definition context:
/// - a Markdown heading (`# ...` through `###### ...`),
/// - a concise Markdown table key cell (column 0 or exact/bold key in columns 0..2),
/// - a concise bold span (`**...**` / `__...__`), or
/// - a concise definition/list key prefix before `:`, `：`, ` — `, ` – `, or ` - `.
fn line_is_definition_context(
    visible: &str,
    matcher: &LiteralNeedleMatcher<'_>,
    may_have_ascii_folding_non_ascii: bool,
    scratch: &mut String,
    t2s_scratch: &mut String,
) -> bool {
    let literal_needle = matcher.needle;
    // 1. Markdown heading (`# ...` .. `###### ...`)
    let hash_count = visible.bytes().take_while(|&b| b == b'#').count();
    if (1..=6).contains(&hash_count) {
        let rest = &visible[hash_count..];
        if rest.is_empty() || rest.starts_with([' ', '\t']) {
            let heading_text = rest.trim().trim_end_matches('#').trim();
            if line_matches_literal_fast(
                heading_text,
                matcher,
                may_have_ascii_folding_non_ascii,
                scratch,
                t2s_scratch,
            ) {
                return true;
            }
        }
    }

    // 2. Markdown table key cell (`| **CR-008** | ... |`, `| CR-008 | ... |`, `| 8 | **CR-008** | ... |`)
    if visible.starts_with('|') && visible.bytes().filter(|&b| b == b'|').count() >= 2 {
        let inner = visible.trim_matches('|');
        let is_separator = !inner.is_empty() && inner.bytes().all(|b| matches!(b, b'|' | b'-' | b':' | b' ' | b'\t'));
        if !is_separator {
            for (col_idx, raw_cell) in inner.split('|').take(2).enumerate() {
                let cell = raw_cell.trim();
                if cell.is_empty() {
                    continue;
                }
                let stripped = cell.trim_matches(|c: char| matches!(c, '*' | '_' | '`') || c.is_whitespace());
                if stripped.is_empty() {
                    continue;
                }
                if stripped.chars().count() <= 64 {
                    if matcher.is_ascii && stripped.is_ascii() {
                        collapse_ascii_ws_lowercase_into(stripped, scratch);
                    } else {
                        normalize_t2s_into(stripped, t2s_scratch);
                        collapse_ascii_whitespace_into(t2s_scratch, scratch);
                    }
                    if scratch == literal_needle {
                        return true;
                    }
                }
                if col_idx == 0
                    && stripped.chars().count() <= MAX_DEFINITION_SPAN_CHARS
                    && stripped.split_whitespace().count() <= MAX_DEFINITION_SPAN_WORDS
                    && line_matches_literal_fast(
                        stripped,
                        matcher,
                        may_have_ascii_folding_non_ascii,
                        scratch,
                        t2s_scratch,
                    )
                {
                    return true;
                }
                if has_concise_bold_literal(cell, matcher, may_have_ascii_folding_non_ascii, scratch, t2s_scratch) {
                    return true;
                }
            }
        }
        return false;
    }

    if visible.starts_with('>') {
        return false;
    }

    // 3. Concise bold emphasis span (`**CR-008**`, `__CR-008__`)
    if has_concise_bold_literal(visible, matcher, may_have_ascii_folding_non_ascii, scratch, t2s_scratch) {
        return true;
    }

    // 4. Concise key prefix before `:`, `：`, ` — `, ` – `, or ` - ` (requiring whitespace/EOL after ASCII `:` so identifiers like `CR:008` and URLs `https://` stay intact)
    let rest = strip_list_item_prefix(visible);
    let mut sep_pos: Option<usize> = None;
    for (idx, ch) in rest.char_indices() {
        if ch == ':' {
            let after = &rest[idx + 1..];
            if !after.is_empty() && !after.starts_with([' ', '\t']) {
                continue;
            }
            sep_pos = Some(idx);
            break;
        }
        if ch == '：' {
            sep_pos = Some(idx);
            break;
        }
    }
    for dash_sep in [" — ", " – ", " - "] {
        if let Some(pos) = rest.find(dash_sep)
            && sep_pos.is_none_or(|prev| pos < prev)
        {
            sep_pos = Some(pos);
        }
    }
    if let Some(pos) = sep_pos {
        let key = rest[..pos]
            .trim()
            .trim_matches(|c: char| matches!(c, '*' | '_' | '`') || c.is_whitespace());
        if !key.is_empty()
            && key.chars().count() <= MAX_DEFINITION_SPAN_CHARS
            && key.split_whitespace().count() <= MAX_DEFINITION_SPAN_WORDS
            && line_matches_literal_fast(key, matcher, may_have_ascii_folding_non_ascii, scratch, t2s_scratch)
        {
            return true;
        }
    }

    false
}

/// Checks whether `note` contains `matcher.needle` verbatim (case/T2S-normalized, ASCII-whitespace-collapsed,
/// with ASCII identifier boundary checks) in its title, aliases, or searchable body (excluding YAML frontmatter,
/// HTML comments — including mid-line comments and commented-out code fences — and non-factual ingest stubs),
/// distinguishing canonical Markdown definition contexts (`Definition`) from plain prose (`Plain`) and fenced code (`CodeFence`).
fn note_exact_literal_match_fast(
    note: &IndexedNote,
    matcher: &LiteralNeedleMatcher<'_>,
    scratch: &mut String,
    t2s_scratch: &mut String,
    visible_buf: &mut String,
) -> ExactLiteralMatch {
    let literal_needle = matcher.needle;
    if literal_needle.is_empty() {
        return ExactLiteralMatch::None;
    }

    collapse_ascii_whitespace_into(&note.title_norm, scratch);
    if contains_literal_with_boundaries(scratch, literal_needle) {
        return ExactLiteralMatch::Definition;
    }
    for alias_norm in &note.aliases_norm {
        collapse_ascii_whitespace_into(alias_norm, scratch);
        if contains_literal_with_boundaries(scratch, literal_needle) {
            return ExactLiteralMatch::Definition;
        }
    }

    let body = note.body_for_search();
    if body.is_empty() {
        return ExactLiteralMatch::None;
    }
    if !matcher.is_ascii && body.is_ascii() {
        return ExactLiteralMatch::None;
    }
    let may_fold_ascii = note.has_ascii_folding_non_ascii;
    if let Some(anchor) = matcher.ascii_anchor
        && !may_fold_ascii
        && !contains_ascii_ci(body, anchor)
    {
        return ExactLiteralMatch::None;
    }

    let check_ingest = note.has_non_factual_ingest_lines;
    let may_have_comments = body.contains("<!--");
    let may_have_fences = body.contains("```") || body.contains("~~~");

    let mut found_in_plain = false;
    let mut found_in_fence = false;
    let mut in_html_comment = false;
    let mut active_fence: Option<(u8, usize)> = None;

    for line in body.lines() {
        if check_ingest && is_non_factual_ingest_line(line) {
            continue;
        }
        let trimmed = line.trim();
        if let Some((f_char, f_len)) = active_fence {
            if let Some((c, len, is_only_fence)) = parse_fence_run(trimmed)
                && c == f_char
                && len >= f_len
                && is_only_fence
            {
                active_fence = None;
                continue;
            }
            if !found_in_plain
                && !found_in_fence
                && !trimmed.is_empty()
                && line_matches_literal_fast(trimmed, matcher, may_fold_ascii, scratch, t2s_scratch)
            {
                found_in_fence = true;
            }
            continue;
        }

        // Outside code fences, resolve HTML comments BEFORE checking for opening code fences so
        // commented-out fences (e.g. `<!--\n```python\n...\n-->`) never enter or stick fence state.
        let visible = if may_have_comments && (in_html_comment || trimmed.contains("<!--")) {
            strip_html_comments_into(trimmed, &mut in_html_comment, visible_buf);
            visible_buf.trim()
        } else {
            trimmed
        };

        if visible.is_empty() {
            continue;
        }
        if may_have_fences && let Some((c, len, _)) = parse_fence_run(visible) {
            active_fence = Some((c, len));
            continue;
        }
        if line_matches_literal_fast(visible, matcher, may_fold_ascii, scratch, t2s_scratch) {
            if line_is_definition_context(visible, matcher, may_fold_ascii, scratch, t2s_scratch) {
                return ExactLiteralMatch::Definition;
            }
            found_in_plain = true;
        }
    }

    if found_in_plain {
        ExactLiteralMatch::Plain
    } else if found_in_fence {
        ExactLiteralMatch::CodeFence
    } else {
        ExactLiteralMatch::None
    }
}

/// Assigns full weight (`1.0`) to primary query tokens and reduced weight (`0.2`) to sub-parts
/// that were only generated by splitting an indexed compound identifier (e.g. `sa-east-1` -> `sa`, `east`),
/// preventing compound over-weighting and partial-attribute decoy leakage while preserving full fuzzy
/// fallback whenever the compound itself does not exist in the index.
fn build_weighted_query_tokens(cleaned_query: &str, query_tokens: &[String], bm25: &Bm25Index) -> Vec<(String, f64)> {
    let standalone_ascii: HashSet<&str> = cleaned_query
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.'))
        .map(|s| s.trim_matches(['.', '-', '_']))
        .filter(|s| s.len() >= 2)
        .collect();

    // Collect sub-parts of unindexed compounds so fuzzy fallback for an unindexed compound
    // (e.g. `eu-east-2`) is never weakened by an unrelated indexed compound (`us-east-1`).
    let mut unindexed_compound_subparts: HashSet<&str> = HashSet::new();
    for tok in query_tokens {
        if is_compound_identifier(tok) && !bm25.has_postings(tok) {
            for part in tok.split(['-', '_', '.']) {
                if part.len() >= 2 && part != tok {
                    unindexed_compound_subparts.insert(part);
                }
            }
        }
    }

    let mut redundant_subparts: HashSet<&str> = HashSet::new();
    for tok in query_tokens {
        if is_compound_identifier(tok) && bm25.has_postings(tok) {
            for part in tok.split(['-', '_', '.']) {
                if part.len() >= 2
                    && part != tok
                    && !standalone_ascii.contains(part)
                    && !unindexed_compound_subparts.contains(part)
                {
                    redundant_subparts.insert(part);
                }
            }
        }
    }

    query_tokens
        .iter()
        .map(|tok| {
            let weight = if redundant_subparts.contains(tok.as_str()) {
                0.2
            } else {
                1.0
            };
            (tok.clone(), weight)
        })
        .collect()
}

fn extract_status_label(frontmatter: &Value) -> Option<String> {
    let raw = frontmatter.get("status").and_then(Value::as_str)?.trim();
    if raw.is_empty() || raw.len() > 32 {
        return None;
    }
    if !raw.chars().all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | ' ')) {
        return None;
    }
    Some(raw.to_owned())
}

/// Returns the status label visible at `as_of_cutoff`, suppressing future supersession labels
/// (e.g. `status=superseded` when `superseded_at > as_of_cutoff`) so historical replay does not
/// leak future supersession state.
fn effective_status_label(frontmatter: &Value, as_of_cutoff: Option<i64>) -> Option<String> {
    if as_of_cutoff.is_some_and(|cutoff| is_superseded_only_after_as_of(frontmatter, cutoff)) {
        return None;
    }
    extract_status_label(frontmatter)
}

/// Returns the ranking status multiplier effective at `as_of_cutoff`.
///
/// A note marked `superseded` *today* with `superseded_at > as_of_cutoff` receives a neutral `1.0`
/// multiplier during historical replay, while `draft` notes remain demoted (`0.72`) and
/// `approved`/`effective` notes remain boosted (`1.12`).
fn effective_status_multiplier(note: &IndexedNote, as_of_cutoff: Option<i64>) -> f64 {
    if as_of_cutoff.is_some_and(|cutoff| is_superseded_only_after_as_of(&note.frontmatter, cutoff)) {
        return 1.0;
    }
    note.status_multiplier
}

fn compute_status_ranking_multiplier(frontmatter: &Value) -> f64 {
    let status = frontmatter
        .get("status")
        .and_then(Value::as_str)
        .map(normalize_t2s)
        .unwrap_or_default();

    if matches!(
        status.as_str(),
        "draft" | "superseded" | "deprecated" | "archived" | "obsolete" | "草案" | "草稿" | "已废止" | "废止"
    ) {
        return 0.72;
    }
    if matches!(
        status.as_str(),
        "effective" | "active" | "approved" | "current" | "生效" | "现行" | "现行生效"
    ) {
        return 1.12;
    }
    1.0
}

fn normalize_warning_type(code: &str) -> String {
    match code {
        "invalid_frontmatter_yaml" | "non_mapping_frontmatter" => "malformed_yaml".to_owned(),
        "dangling_link" => "dangling_wikilink".to_owned(),
        other => other.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_heading_span_in_lines_ignores_headings_inside_16_tilde_fences() {
        let content = "\
---
title: Fenced Guide
heading: Fake Frontmatter Heading
---
# Top Section
Intro line.

~~~~~~~~~~~~~~~~markdown
## Target Section
Fake fenced line.
```sql
SELECT 1;
```
## Next Section
~~~~~~~~~~~~~~~~

## Target Section
Real line inside target section.

## Next Section
Real next section.";
        let lines: Vec<&str> = content.lines().collect();
        let span = find_heading_span_in_lines(&lines, "Target Section").expect("should locate real heading");
        assert_eq!(span, (17, 19));
    }

    #[test]
    fn best_matching_line_skips_frontmatter_and_prefers_rare_deep_offset_line() {
        let mut content = String::from(
            "---\n\
title: Long Manual\n\
source_refs:\n\
  - heading: 流动性溢价调整系数\n\
---\n\
# Long Manual\n",
        );
        for i in 1..=320 {
            content.push_str(&format!("- Routine line {i}: 保险合同 负债计量 复核。\n"));
        }
        content.push_str("- Deep answer: 保险合同 极端情景流动性溢价调整系数为 42 bps。\n");

        let parsed = kb_vault::parse_markdown("long.md", &content);
        let note = IndexedNote::from_parsed(
            0,
            1,
            "long.md".to_owned(),
            PathBuf::from("long.md"),
            parsed,
            String::new(),
            0,
            None,
        );
        let bm25 = Bm25Index::build(&[Some(note.clone())]);
        let q_norm = normalize_t2s("保险合同 流动性溢价调整系数");
        let q_tokens = tokenize_bilingual(&q_norm);
        let (ln, txt) = best_matching_line(
            &note.content,
            note.frontmatter_end_line as usize,
            &q_tokens,
            &q_norm,
            &bm25,
        )
        .expect("should match deep line");

        assert!(
            ln > note.frontmatter_end_line as usize,
            "must not match frontmatter line {ln}"
        );
        assert!(ln > 320, "expected deep line > 320, got L{ln}: {txt}");
        assert!(txt.contains("42 bps"), "expected 42 bps snippet, got: {txt}");
    }

    #[test]
    fn read_note_handles_trailing_newlines_partial_ranges_and_empty_files() {
        let dir = std::env::temp_dir().join(format!("kb-agent-read-note-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp vault dir");
        std::fs::write(dir.join(".kb-rag-vault"), "test\n").expect("write sentinel");

        std::fs::write(dir.join("with_trailing_nl.md"), "# Title\nLine two\nLine three\n").expect("write file");
        std::fs::write(dir.join("with_blank_tail.md"), "# Title\nLine two\n\n").expect("write file");
        std::fs::write(dir.join("with_crlf_blank_tail.md"), "# Title\r\nLine two\r\n\r\n").expect("write file");
        std::fs::write(dir.join("no_trailing_nl.md"), "# Title\nLine two\nLine three").expect("write file");
        std::fs::write(dir.join("empty.md"), "").expect("write empty file");

        let index = LocalVaultIndex::load(&dir, false).expect("load local index");
        let scope = TunnelScope::default();

        let read = |path: &str, start_line: Option<u32>, end_line: Option<u32>, max_lines: u32| match index.execute(
            &TunnelRequest::ReadNote {
                rel_path: path.to_owned(),
                heading: None,
                start_line,
                end_line,
                max_lines,
                scope: scope.clone(),
            },
        ) {
            TunnelPayload::ReadNote(res) => res,
            other => panic!("expected ReadNote for {path}, got {other:?}"),
        };

        let r1 = read("with_trailing_nl.md", None, None, 250);
        assert_eq!((r1.start_line, r1.end_line, r1.total_lines), (1, 3, 3));
        assert!(!r1.truncated);
        assert_eq!(r1.content, "# Title\nLine two\nLine three");

        let r2 = read("with_blank_tail.md", None, None, 250);
        assert_eq!((r2.start_line, r2.end_line, r2.total_lines), (1, 3, 3));
        assert!(!r2.truncated);
        assert_eq!(r2.content, "# Title\nLine two\n");

        let r3 = read("with_crlf_blank_tail.md", None, None, 250);
        assert_eq!((r3.start_line, r3.end_line, r3.total_lines), (1, 3, 3));
        assert!(!r3.truncated);
        assert_eq!(r3.content, "# Title\nLine two\n");

        let r4 = read("no_trailing_nl.md", None, None, 250);
        assert_eq!((r4.start_line, r4.end_line, r4.total_lines), (1, 3, 3));
        assert!(!r4.truncated);
        assert_eq!(r4.content, "# Title\nLine two\nLine three");

        // Partial range including one ending on a blank line.
        let r5 = read("with_trailing_nl.md", Some(2), Some(3), 250);
        assert_eq!((r5.start_line, r5.end_line, r5.total_lines), (2, 3, 3));
        assert_eq!(r5.content, "Line two\nLine three");

        let r6 = read("with_blank_tail.md", Some(2), Some(3), 250);
        assert_eq!((r6.start_line, r6.end_line, r6.total_lines), (2, 3, 3));
        assert_eq!(r6.content, "Line two\n");

        // Empty 0-line file stays consistent with line_count == 0.
        let r_empty = read("empty.md", None, None, 250);
        assert_eq!((r_empty.start_line, r_empty.end_line, r_empty.total_lines), (0, 0, 0));
        assert_eq!(r_empty.content, "");
        assert!(!r_empty.truncated);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_note_returns_resolved_outlinks_and_headings_and_search_returns_heading_path_window() {
        let dir = std::env::temp_dir().join(format!("kb-agent-rich-tools-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("standards")).expect("create standards dir");
        std::fs::create_dir_all(dir.join("tables")).expect("create tables dir");
        std::fs::create_dir_all(dir.join("private")).expect("create private dir");
        std::fs::write(dir.join(".kb-rag-vault"), "test\n").expect("write sentinel");

        let mut long_doc = String::from(
            "---\n\
title: IFRS17 Models\n\
---\n\
# IFRS17 Models\n\
Overview paragraph referencing [[discount-curve#5Y]] and [[secret-out-of-scope]] and [[missing-note]].\n\
\n\
## GMM\n",
        );
        for i in 1..=350 {
            long_doc.push_str(&format!("- Routine GMM line {i}.\n"));
        }
        long_doc.push_str(
            "\n## VFA\n\
Intro to variable fee approach.\n\
\n\
### 适用条件\n\
合同条款明确规定保单持有人参与分享基础项目池回报。\n\
VFA 要求企业预期向保单持有人支付相当大部分基础项目公允价值变动收益，参见 [[discount-curve]]。\n\
若不满足三项条件，应回退至 GMM 通用模型计量。\n",
        );

        std::fs::write(dir.join("standards/models.md"), &long_doc).expect("write long doc");
        std::fs::write(
            dir.join("tables/discount-curve.md"),
            "# Discount Curve\n## 5Y\n5Y locked rate is 3.65%.\n",
        )
        .expect("write target doc");
        std::fs::write(
            dir.join("private/secret-out-of-scope.md"),
            "# Secret\nPrivate note outside standards/tables.\n",
        )
        .expect("write private doc");

        let index = LocalVaultIndex::load(&dir, false).expect("load local index");

        // 1. read_note returns compact headings outline + deduplicated resolved outlinks.
        let read_res = match index.execute(&TunnelRequest::ReadNote {
            rel_path: "standards/models.md".to_owned(),
            heading: None,
            start_line: Some(1),
            end_line: Some(20),
            max_lines: 250,
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ReadNote(res) => res,
            other => panic!("expected ReadNote, got {other:?}"),
        };
        assert_eq!(read_res.headings.len(), 4);
        assert_eq!(read_res.headings[2].text, "VFA");
        assert_eq!(read_res.headings[3].text, "适用条件");
        assert!(read_res.headings[3].start_line > 355);
        assert!(
            read_res
                .outlinks
                .iter()
                .any(|l| l.resolved_path.as_deref() == Some("tables/discount-curve.md")
                    && l.anchor.as_deref() == Some("5Y")),
            "expected resolved outlink with anchor: {:?}",
            read_res.outlinks
        );
        assert!(
            !read_res.outlinks.iter().any(|l| l.raw_target == "missing-note"),
            "unresolved dangling links should not appear in compact resolved outlinks"
        );

        // Scope filter hides out-of-scope resolved outlinks.
        let scoped_read = match index.execute(&TunnelRequest::ReadNote {
            rel_path: "standards/models.md".to_owned(),
            heading: None,
            start_line: Some(1),
            end_line: Some(20),
            max_lines: 250,
            scope: TunnelScope {
                path_prefix: Some("standards/".to_owned()),
                tag: None,
            },
        }) {
            TunnelPayload::ReadNote(res) => res,
            other => panic!("expected scoped ReadNote, got {other:?}"),
        };
        assert!(
            scoped_read.outlinks.is_empty(),
            "outlinks outside active path_prefix scope must be filtered out: {:?}",
            scoped_read.outlinks
        );

        // 2. search_notes returns heading_path, line span, contextual snippet window, and hits_detail metadata.
        let search_res = match index.execute(&TunnelRequest::SearchNotes {
            query: "VFA 基础项目公允价值变动收益".to_owned(),
            prefix: None,
            tag: None,
            frontmatter: Vec::new(),
            as_of: None,
            as_of_field: None,
            strict_as_of: false,
            limit: Some(5),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(res) => res,
            other => panic!("expected ToolResult, got {other:?}"),
        };
        assert!(
            search_res.text_for_llm.contains("## VFA > ### 适用条件"),
            "expected hierarchical heading_path in search_notes hit, got:\n{}",
            search_res.text_for_llm
        );
        assert!(
            search_res.text_for_llm.contains("保单持有人参与分享基础项目池回报")
                && search_res.text_for_llm.contains("若不满足三项条件"),
            "expected contextual before/after window lines around match, got:\n{}",
            search_res.text_for_llm
        );
        let detail = &search_res.metadata["hits_detail"][0];
        assert_eq!(detail["rel_path"].as_str(), Some("standards/models.md"));
        let start_ln = detail["start_line"].as_u64().expect("start_line present");
        let end_ln = detail["end_line"].as_u64().expect("end_line present");
        assert!(
            start_ln > 355 && end_ln > start_ln,
            "expected deep multi-line window, got {start_ln}-{end_ln}"
        );
        assert!(
            detail["heading_path"]
                .as_str()
                .is_some_and(|hp| hp.contains("## VFA > ### 适用条件")),
            "expected heading_path in hits_detail: {detail}"
        );

        // 3. Mid-line HTML comments and code fences inside comments must not leak into snippet context.
        std::fs::write(
            dir.join("standards/comment-guard.md"),
            "# Comment Guard\n\
Intro <!--\n\
```md\n\
SECRET_DECOY_INSIDE_COMMENT\n\
-->\n\
Real matched fact for comment guard verification.\n\
Safe trailing context line.\n",
        )
        .expect("write comment guard note");
        let index2 = LocalVaultIndex::load(&dir, false).expect("reload local index");
        let comment_search = match index2.execute(&TunnelRequest::SearchNotes {
            query: "comment guard verification".to_owned(),
            prefix: None,
            tag: None,
            frontmatter: Vec::new(),
            as_of: None,
            as_of_field: None,
            strict_as_of: false,
            limit: Some(5),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(res) => res,
            other => panic!("expected ToolResult, got {other:?}"),
        };
        assert!(
            !comment_search.text_for_llm.contains("SECRET_DECOY_INSIDE_COMMENT"),
            "HTML comment decoy leaked into snippet:\n{}",
            comment_search.text_for_llm
        );
        assert!(
            comment_search.text_for_llm.contains("Safe trailing context line."),
            "fence inside HTML comment must not suppress safe lines after comment closes:\n{}",
            comment_search.text_for_llm
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn body_for_search_slice_matches_parse_markdown_search_body_s() {
        let samples = [
            "---\ntitle: Standard\ntags: [a]\n---\n\n# Heading\nBody line.\n",
            "---\ntitle: DotEnd\n...\nBody after dots.\n",
            "---\n---\nBody after empty frontmatter.\n",
            "---\ntitle: OnlyFrontmatter\n---",
            "# Plain Note\nNo frontmatter here.\n",
            "---\r\ntitle: Crlf\r\n---\r\nLine 1\r\nLine 2\r\n",
            "",
        ];
        for (idx, raw) in samples.iter().enumerate() {
            let parsed = kb_vault::parse_markdown(&format!("sample_{idx}.md"), raw);
            let derived = body_for_search_slice(&parsed.normalized_markdown, parsed.frontmatter_end_line as u32);
            assert_eq!(
                derived, parsed.search_body_s,
                "body_for_search_slice diverged from parse_markdown on sample {idx}"
            );
        }
    }

    #[test]
    fn incremental_reload_matches_cold_load_across_edits_same_size_writes_adds_deletes_and_ignore() {
        let dir = std::env::temp_dir().join(format!("kb-agent-inc-reload-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("notes")).expect("create notes dir");
        std::fs::create_dir_all(dir.join("sub/nested")).expect("create sub/nested dir");
        std::fs::write(dir.join(".kb-rag-vault"), "test\n").expect("write sentinel");

        std::fs::write(
            dir.join("notes/alpha.md"),
            "---\ntitle: Alpha Effective\nstatus: effective\naliases:\n  - 繁體別名甲\ntags:\n  - policy\n---\n# Alpha\nSee [[beta]] and [[missing-doc]].\nMarker ALPHA_1111 in body.\n",
        )
        .expect("write alpha");
        std::fs::write(
            dir.join("notes/beta.md"),
            "---\ntitle: Beta Original\nstatus: draft\ntags:\n  - guide\n---\n# Beta Original\nBeta body references [[alpha]].\n",
        )
        .expect("write beta");
        std::fs::write(
            dir.join("sub/nested/beta.md"),
            "---\ntitle: Nested Beta\n---\n# Nested Beta\nNested fallback note.\n",
        )
        .expect("write sub/nested/beta");

        let assert_matches_cold = |inc: &LocalVaultIndex, dir: &Path, queries: &[&str]| {
            let cold = LocalVaultIndex::load(dir, false).expect("cold load");
            assert_eq!(inc.total_file_count(), cold.total_file_count(), "file count mismatch");
            assert_eq!(inc.vault_map_md(), cold.vault_map_md(), "vault_map_md mismatch");

            let inc_tree = match inc.execute(&TunnelRequest::VaultTree) {
                TunnelPayload::VaultTree(t) => t,
                other => panic!("expected VaultTree, got {other:?}"),
            };
            let cold_tree = match cold.execute(&TunnelRequest::VaultTree) {
                TunnelPayload::VaultTree(t) => t,
                other => panic!("expected VaultTree, got {other:?}"),
            };
            assert_eq!(inc_tree.markdown_count, cold_tree.markdown_count);
            assert_eq!(inc_tree.total_bytes, cold_tree.total_bytes);
            assert_eq!(inc_tree.total_links, cold_tree.total_links);
            assert_eq!(inc_tree.dangling_links, cold_tree.dangling_links);
            assert_eq!(inc_tree.tags, cold_tree.tags);

            for q in queries {
                let req = TunnelRequest::SearchNotes {
                    query: (*q).to_owned(),
                    prefix: None,
                    tag: None,
                    frontmatter: Vec::new(),
                    as_of: None,
                    as_of_field: None,
                    strict_as_of: false,
                    limit: Some(10),
                    scope: TunnelScope::default(),
                };
                let inc_res = match inc.execute(&req) {
                    TunnelPayload::ToolResult(r) => r,
                    other => panic!("expected ToolResult for '{q}', got {other:?}"),
                };
                let cold_res = match cold.execute(&req) {
                    TunnelPayload::ToolResult(r) => r,
                    other => panic!("expected ToolResult for '{q}', got {other:?}"),
                };
                assert_eq!(inc_res.hit_count, cold_res.hit_count, "hit_count mismatch for '{q}'");
                assert_eq!(
                    inc_res.metadata["paths"], cold_res.metadata["paths"],
                    "ranked paths mismatch for '{q}'"
                );
                assert_eq!(
                    inc_res.metadata["hits_detail"], cold_res.metadata["hits_detail"],
                    "hits_detail mismatch for '{q}'"
                );
                assert_eq!(
                    inc_res.text_for_llm, cold_res.text_for_llm,
                    "rendered search text mismatch for '{q}'"
                );
            }
        };

        let mut index = LocalVaultIndex::load(&dir, false).expect("initial load");
        assert_eq!(index.vault_revision(), 1);

        // 1. Unchanged reload returns Ok(false) without bumping revision.
        assert!(!index.reload().expect("unchanged reload"));
        assert_eq!(index.vault_revision(), 1);

        // 2. Same-size immediate in-place overwrite (within racy-stat window) must be detected via BLAKE3.
        std::fs::write(
            dir.join("notes/alpha.md"),
            "---\ntitle: Alpha Effective\nstatus: effective\naliases:\n  - 繁體別名甲\ntags:\n  - policy\n---\n# Alpha\nSee [[beta]] and [[missing-doc]].\nMarker OMEGA_9999 in body.\n",
        )
        .expect("same-size overwrite alpha");
        assert!(index.reload().expect("same-size edit reload"));
        assert_eq!(index.vault_revision(), 2);
        assert_matches_cold(&index, &dir, &["ALPHA_1111", "OMEGA_9999", "繁体别名甲", "Beta"]);

        // 3. Title + tag + link edit on beta updates dst_title in alpha's outlinks and vault_map_md.
        std::fs::write(
            dir.join("notes/beta.md"),
            "---\ntitle: Beta Renamed\nstatus: effective\ntags:\n  - guide\n  - updated\n---\n# Beta Renamed\nNow links to [[alpha]] and [[still-dangling]].\n",
        )
        .expect("edit beta title/tags/links");
        assert!(index.reload().expect("beta edit reload"));
        assert_eq!(index.vault_revision(), 3);
        let alpha_file = match index.execute(&TunnelRequest::ReadFile {
            rel_path: Some("notes/alpha.md".to_owned()),
            file_id: None,
        }) {
            TunnelPayload::ReadFile(r) => r,
            other => panic!("expected ReadFile, got {other:?}"),
        };
        assert!(
            alpha_file
                .outlinks
                .iter()
                .any(|l| l.rel_path == "notes/beta.md" && l.title == "Beta Renamed"),
            "expected updated dst_title on backlinking note's outlink: {:?}",
            alpha_file.outlinks
        );
        assert_matches_cold(&index, &dir, &["Beta Renamed", "OMEGA_9999", "updated"]);

        // 4. Add a new note and delete notes/beta.md so [[beta]] re-resolves to sub/beta.md.
        std::fs::remove_file(dir.join("notes/beta.md")).expect("remove notes/beta.md");
        std::fs::write(
            dir.join("notes/gamma.md"),
            "---\ntitle: Gamma Added\ntags:\n  - fresh\n---\n# Gamma Added\nUnique GAMMA_TOKEN_XYZ.\n",
        )
        .expect("write gamma");
        assert!(index.reload().expect("add+delete reload"));
        assert_eq!(index.vault_revision(), 4);
        assert_matches_cold(&index, &dir, &["Beta Renamed", "Nested Beta", "GAMMA_TOKEN_XYZ"]);

        // 5. Adding a pattern to .kb-rag-ignore evicts the ignored note on reload.
        std::fs::write(dir.join(".kb-rag-ignore"), "notes/gamma.md\n").expect("write ignore");
        assert!(index.reload().expect("ignore reload"));
        assert_eq!(index.vault_revision(), 5);
        assert_matches_cold(&index, &dir, &["GAMMA_TOKEN_XYZ", "OMEGA_9999"]);

        // 6. Mount error recovery bumps revision even when vault contents return unchanged.
        let moved = dir.with_extension("moved");
        let _ = std::fs::remove_dir_all(&moved);
        std::fs::rename(&dir, &moved).expect("simulate unmount");
        assert!(matches!(index.reload(), Err(ScanError::MountUnavailable(_))));
        assert!(index.mount_error().is_some());
        std::fs::rename(&moved, &dir).expect("simulate remount");
        assert!(index.reload().expect("remount recovery reload"));
        assert!(index.mount_error().is_none());
        assert_eq!(index.vault_revision(), 6);
        assert_matches_cold(&index, &dir, &["OMEGA_9999", "Nested Beta"]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shared_vault_index_incremental_reload_updates_revision_and_search() {
        let dir = std::env::temp_dir().join(format!("kb-agent-shared-inc-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        std::fs::write(dir.join(".kb-rag-vault"), "test\n").expect("write sentinel");
        std::fs::write(dir.join("doc.md"), "# Doc\nInitial SHARED_OLD_TOKEN.\n").expect("write doc");

        let shared = SharedVaultIndex::load(&dir).expect("load shared index");
        assert!(!shared.reload().expect("unchanged reload"));
        let (_, _, rev1, cnt1) = shared.status_snapshot();
        assert_eq!((rev1, cnt1), (1, 1));

        std::fs::write(dir.join("doc.md"), "# Doc\nUpdated SHARED_NEW_TOKEN.\n").expect("update doc");
        assert!(shared.reload().expect("changed reload"));
        let (_, _, rev2, cnt2) = shared.status_snapshot();
        assert_eq!((rev2, cnt2), (2, 1));

        let resp = shared.handle_envelope(TunnelRequestEnvelope {
            rpc_id: "r1".to_owned(),
            request: TunnelRequest::SearchNotes {
                query: "SHARED_NEW_TOKEN".to_owned(),
                prefix: None,
                tag: None,
                frontmatter: Vec::new(),
                as_of: None,
                as_of_field: None,
                strict_as_of: false,
                limit: Some(5),
                scope: TunnelScope::default(),
            },
        });
        match resp.payload {
            TunnelPayload::ToolResult(r) => assert_eq!(r.hit_count, 1),
            other => panic!("expected ToolResult, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn incremental_reload_exercises_stat_cache_hit_backlink_order_compaction_attachments_and_empty_previously_loaded() {
        let dir = std::env::temp_dir().join(format!("kb-agent-inc-edges-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        std::fs::write(dir.join(".kb-rag-vault"), "test\n").expect("write sentinel");

        // 1. Empty vault loaded with `previously_loaded = true` still renders initial Vault Map.
        let empty_prev = LocalVaultIndex::load(&dir, true).expect("load empty vault with previously_loaded=true");
        let empty_fresh = LocalVaultIndex::load(&dir, false).expect("load empty vault with previously_loaded=false");
        assert_eq!(empty_prev.vault_map_md(), empty_fresh.vault_map_md());
        assert!(empty_prev.vault_map_md().contains("# Vault Map"));

        // 2. Backlink order stays deterministic `[a.md, c.md]` after editing `a.md` in place.
        std::fs::write(dir.join("a.md"), "# A One\nLinks to [[b]].\n").expect("write a");
        std::fs::write(dir.join("b.md"), "# B Target\nTarget body.\n").expect("write b");
        std::fs::write(dir.join("c.md"), "# C Two\nAlso links to [[b]].\n").expect("write c");

        // Also seed 70 extra notes + an attachment to exercise StatCacheHit, attachment deltas, and >64 slot compaction.
        for i in 0..70 {
            std::fs::write(
                dir.join(format!("bulk_{i:02}.md")),
                format!("# Bulk {i:02}\nToken BULK_NOTE_{i:02}.\n"),
            )
            .expect("write bulk note");
        }
        std::fs::write(dir.join("diagram.txt"), "initial attachment bytes").expect("write attachment");

        // Sleep past the 50ms subsecond racy-stat window so subsequent load + reload hits StatCacheHit.
        std::thread::sleep(std::time::Duration::from_millis(80));
        let mut index = LocalVaultIndex::load(&dir, false).expect("load populated vault");

        // Verify direct scanner returns StatCacheHit for unmodified files outside the racy window.
        let scan_check = scan_vault_for_index(&dir, true, index.last_scan_started_at, &index.scan_cache, |_, _, _| {})
            .expect("incremental scan check");
        let stat_hits = scan_check
            .files
            .iter()
            .filter(|f| f.status == ScannedFileStatus::StatCacheHit)
            .count();
        assert_eq!(
            stat_hits,
            scan_check.files.len(),
            "expected all unchanged aged files to take StatCacheHit"
        );

        // Edit `a.md` title & link line in place (paths unchanged) and verify `b.md` backlinks stay `[a.md, c.md]`.
        std::fs::write(dir.join("a.md"), "# A Renamed\nIntro.\nLinks again to [[b]].\n").expect("edit a");
        assert!(index.reload().expect("reload after editing a.md"));
        let b_links = match index.execute(&TunnelRequest::GetLinks {
            rel_path: "b.md".to_owned(),
            direction: "backlinks".to_owned(),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(r) => r,
            other => panic!("expected ToolResult, got {other:?}"),
        };
        assert_eq!(b_links.metadata["backlinks"], json!(["a.md", "c.md"]));

        // Update attachment content, then delete attachment + >50% of bulk notes to trigger slot compaction + bulk BM25.
        std::fs::write(dir.join("diagram.txt"), "updated attachment payload v2").expect("edit attachment");
        assert!(index.reload().expect("reload after attachment edit"));
        let att_file = match index.execute(&TunnelRequest::ReadFile {
            rel_path: Some("diagram.txt".to_owned()),
            file_id: None,
        }) {
            TunnelPayload::ReadFile(r) => r,
            other => panic!("expected ReadFile for attachment, got {other:?}"),
        };
        assert_eq!(att_file.size_bytes, "updated attachment payload v2".len() as u64);

        std::fs::remove_file(dir.join("diagram.txt")).expect("remove attachment");
        for i in 0..50 {
            std::fs::remove_file(dir.join(format!("bulk_{i:02}.md"))).expect("remove bulk note");
        }
        assert!(index.reload().expect("reload after mass delete + compaction"));
        assert!(
            index.free_note_slots.is_empty(),
            "expected note slots to compact after deleting >50% of >64 notes"
        );

        let cold = LocalVaultIndex::load(&dir, false).expect("cold load after compaction");
        assert_eq!(index.total_file_count(), cold.total_file_count());
        assert_eq!(index.vault_map_md(), cold.vault_map_md());
        for q in ["BULK_NOTE_00", "BULK_NOTE_65", "A Renamed"] {
            let req = TunnelRequest::SearchNotes {
                query: q.to_owned(),
                prefix: None,
                tag: None,
                frontmatter: Vec::new(),
                as_of: None,
                as_of_field: None,
                strict_as_of: false,
                limit: Some(10),
                scope: TunnelScope::default(),
            };
            let inc_res = match index.execute(&req) {
                TunnelPayload::ToolResult(r) => r,
                other => panic!("expected ToolResult, got {other:?}"),
            };
            let cold_res = match cold.execute(&req) {
                TunnelPayload::ToolResult(r) => r,
                other => panic!("expected ToolResult, got {other:?}"),
            };
            assert_eq!(inc_res.hit_count, cold_res.hit_count, "hit_count mismatch for {q}");
            assert_eq!(
                inc_res.metadata["paths"], cold_res.metadata["paths"],
                "paths mismatch for {q}"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn staging_folders_and_frontmatter_review_gate_exclude_unreviewed_notes_and_track_count_incrementally() {
        let dir = std::env::temp_dir().join(format!(
            "kb-agent-staging-review-gate-{}-{}",
            std::process::id(),
            Timestamp::now().as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("notes")).expect("create notes dir");
        std::fs::create_dir_all(dir.join("_inbox/raw")).expect("create _inbox dir");
        std::fs::create_dir_all(dir.join("_staging/batch1")).expect("create _staging dir");
        std::fs::write(dir.join(".kb-rag-vault"), "test\n").expect("write sentinel");

        // Built-in prompt template inside `_staging/` must be ignored AND not counted as a pending draft.
        std::fs::write(
            dir.join("_staging/CONVERSION_PROMPT.md"),
            crate::staging::CONVERSION_PROMPT_TEMPLATE,
        )
        .expect("write prompt template");

        // Raw files in `_inbox/` and draft notes in `_staging/` must never leak into any RPC.
        std::fs::write(dir.join("_inbox/raw/board_deck.md"), "# Raw Inbox\nINBOXTOK111\n").expect("write inbox file");
        std::fs::write(
            dir.join("_staging/draft_policy.md"),
            "---\ntitle: Staged Policy\nreview_status: pending\n---\n# Staged Policy\nSTGTOK222\n",
        )
        .expect("write staging draft");
        std::fs::write(
            dir.join("_staging/batch1/second_draft.md"),
            "# Nested Staged\nNESTEDSTG333\n",
        )
        .expect("write nested staging draft");

        // Normal folder notes gated by frontmatter.
        std::fs::write(
            dir.join("notes/pending_note.md"),
            "---\ntitle: Pending Review Note\nreview_status: pending\ntags:\n  - review\n---\n# Pending\nPENDGATE444\n",
        )
        .expect("write pending note");
        std::fs::write(
            dir.join("notes/rejected_note.md"),
            "---\ntitle: Rejected Note\nreview_status: rejected\n---\n# Rejected\nREJGATE555\n",
        )
        .expect("write rejected note");
        std::fs::write(
            dir.join("notes/excluded_note.md"),
            "---\ntitle: Explicitly Excluded\nkb_rag_exclude: true\n---\n# Excluded\nKBEXCL666\n",
        )
        .expect("write excluded note");

        // Backwards-compatible `status: draft` and `status: superseded` + `review_status: approved` MUST stay indexed!
        std::fs::write(
            dir.join("notes/legacy_draft.md"),
            "---\ntitle: Legacy Draft Policy\nstatus: draft\n---\n# Legacy Draft\nLEGACYSTATUSDRAFT777\n",
        )
        .expect("write legacy draft");
        std::fs::write(
            dir.join("notes/legacy_superseded.md"),
            "---\ntitle: Legacy Superseded\nstatus: superseded\n---\n# Superseded\nLEGACYSTATUSSUPER888\n",
        )
        .expect("write legacy superseded");
        std::fs::write(
            dir.join("notes/approved_note.md"),
            "---\ntitle: Approved Note\nreview_status: approved\n---\n# Approved\nAPPROVEDLIVE999\n",
        )
        .expect("write approved note");

        let mut index = LocalVaultIndex::load(&dir, false).expect("load local index");

        // 1. Only legacy_draft, legacy_superseded, and approved_note are indexed.
        //    staged_note_count = 2 (_staging drafts excluding CONVERSION_PROMPT.md) + 1 (pending_note.md) = 3.
        assert_eq!(index.total_file_count(), 3);
        assert_eq!(index.staged_note_count(), 3);

        let tree = match index.execute(&TunnelRequest::VaultTree) {
            TunnelPayload::VaultTree(t) => t,
            other => panic!("expected VaultTree, got {other:?}"),
        };
        let tree_paths: Vec<&str> = tree.files.iter().map(|f| f.rel_path.as_str()).collect();
        assert_eq!(
            tree_paths,
            vec![
                "notes/approved_note.md",
                "notes/legacy_draft.md",
                "notes/legacy_superseded.md",
            ]
        );
        assert_eq!(tree.staged_note_count, 3);

        // Privacy check: serialized VaultTree JSON contains zero `_inbox/` or `_staging/` or excluded note filenames/bodies!
        let tree_json = serde_json::to_string(&tree).expect("serialize VaultTree");
        for forbidden in [
            "_inbox",
            "_staging",
            "board_deck",
            "draft_policy",
            "second_draft",
            "pending_note",
            "rejected_note",
            "excluded_note",
            "CONVERSION_PROMPT",
        ] {
            assert!(
                !tree_json.contains(forbidden),
                "VaultTree leaked forbidden staged/excluded identifier '{forbidden}': {tree_json}"
            );
        }

        // Verify none of the excluded sentinels appear in SearchNotes, GrepNotes, ReadNote, ReadFile, or vault_map_md.
        for sentinel in [
            "INBOXTOK111",
            "STGTOK222",
            "NESTEDSTG333",
            "PENDGATE444",
            "REJGATE555",
            "KBEXCL666",
        ] {
            match index.execute(&TunnelRequest::SearchNotes {
                query: sentinel.to_owned(),
                prefix: None,
                tag: None,
                frontmatter: Vec::new(),
                as_of: None,
                as_of_field: None,
                strict_as_of: false,
                limit: Some(10),
                scope: TunnelScope::default(),
            }) {
                TunnelPayload::ToolResult(r) => assert_eq!(r.hit_count, 0, "search leaked {sentinel}"),
                other => panic!("expected ToolResult, got {other:?}"),
            }
            match index.execute(&TunnelRequest::GrepNotes {
                pattern: sentinel.to_owned(),
                literal: true,
                case_sensitive: false,
                prefix: None,
                tag: None,
                limit: Some(10),
                scope: TunnelScope::default(),
            }) {
                TunnelPayload::ToolResult(r) => assert_eq!(r.hit_count, 0, "grep leaked {sentinel}"),
                other => panic!("expected ToolResult, got {other:?}"),
            }
        }
        for blocked_path in [
            "_inbox/raw/board_deck.md",
            "_staging/draft_policy.md",
            "notes/pending_note.md",
            "notes/rejected_note.md",
            "notes/excluded_note.md",
        ] {
            assert!(
                matches!(
                    index.execute(&TunnelRequest::ReadNote {
                        rel_path: blocked_path.to_owned(),
                        heading: None,
                        start_line: None,
                        end_line: None,
                        max_lines: 50,
                        scope: TunnelScope::default(),
                    }),
                    TunnelPayload::Error(_)
                ),
                "read_note should reject {blocked_path}"
            );
            assert!(
                matches!(
                    index.execute(&TunnelRequest::ReadFile {
                        rel_path: Some(blocked_path.to_owned()),
                        file_id: None,
                    }),
                    TunnelPayload::Error(_)
                ),
                "read_file should reject {blocked_path}"
            );
            assert!(
                !index.vault_map_md().contains(blocked_path),
                "vault_map_md should omit {blocked_path}"
            );
        }

        // Backwards-compatible `status: draft` and `status: superseded` ARE searchable!
        for allowed in ["LEGACYSTATUSDRAFT777", "LEGACYSTATUSSUPER888"] {
            match index.execute(&TunnelRequest::SearchNotes {
                query: allowed.to_owned(),
                prefix: None,
                tag: None,
                frontmatter: Vec::new(),
                as_of: None,
                as_of_field: None,
                strict_as_of: false,
                limit: Some(5),
                scope: TunnelScope::default(),
            }) {
                TunnelPayload::ToolResult(r) => assert_eq!(r.hit_count, 1, "expected {allowed} to stay indexed"),
                other => panic!("expected ToolResult, got {other:?}"),
            }
        }

        // 2. Flip `notes/pending_note.md` from `review_status: pending` -> `approved`: immediately indexed!
        std::fs::write(
            dir.join("notes/pending_note.md"),
            "---\ntitle: Pending Review Note\nreview_status: approved\ntags:\n  - review\n---\n# Approved Now\nPENDGATE444\n",
        )
        .expect("approve pending note");
        assert!(index.reload().expect("reload after approval"));
        assert_eq!(index.total_file_count(), 4);
        assert_eq!(index.staged_note_count(), 2);
        assert!(index.vault_map_md().contains("notes/pending_note.md"));
        match index.execute(&TunnelRequest::SearchNotes {
            query: "PENDGATE444".to_owned(),
            prefix: None,
            tag: None,
            frontmatter: Vec::new(),
            as_of: None,
            as_of_field: None,
            strict_as_of: false,
            limit: Some(5),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(r) => assert_eq!(r.hit_count, 1),
            other => panic!("expected ToolResult, got {other:?}"),
        }

        // 3. Move `_staging/draft_policy.md` into `notes/draft_policy.md` and approve it: immediately indexed!
        std::fs::remove_file(dir.join("_staging/draft_policy.md")).expect("remove staging draft");
        std::fs::write(
            dir.join("notes/draft_policy.md"),
            "---\ntitle: Staged Policy\nreview_status: approved\n---\n# Staged Policy\nSTGTOK222\n",
        )
        .expect("promote staged draft");
        assert!(index.reload().expect("reload after moving out of _staging"));
        assert_eq!(index.total_file_count(), 5);
        assert_eq!(index.staged_note_count(), 1);
        match index.execute(&TunnelRequest::SearchNotes {
            query: "STGTOK222".to_owned(),
            prefix: None,
            tag: None,
            frontmatter: Vec::new(),
            as_of: None,
            as_of_field: None,
            strict_as_of: false,
            limit: Some(5),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(r) => assert_eq!(r.hit_count, 1),
            other => panic!("expected ToolResult, got {other:?}"),
        }

        // 4. Flip `notes/approved_note.md` back to `review_status: pending`: immediately evicted and counted!
        std::fs::write(
            dir.join("notes/approved_note.md"),
            "---\ntitle: Approved Note\nreview_status: pending\n---\n# Re-pending\nAPPROVEDLIVE999\n",
        )
        .expect("demote approved note to pending");
        assert!(index.reload().expect("reload after demotion to pending"));
        assert_eq!(index.total_file_count(), 4);
        assert_eq!(index.staged_note_count(), 2);
        assert!(!index.vault_map_md().contains("notes/approved_note.md"));
        match index.execute(&TunnelRequest::SearchNotes {
            query: "APPROVEDLIVE999".to_owned(),
            prefix: None,
            tag: None,
            frontmatter: Vec::new(),
            as_of: None,
            as_of_field: None,
            strict_as_of: false,
            limit: Some(5),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(r) => assert_eq!(r.hit_count, 0),
            other => panic!("expected ToolResult, got {other:?}"),
        }

        // 5. Flip `notes/approved_note.md` from `pending` -> `rejected`: stays excluded, staged_note_count drops!
        std::fs::write(
            dir.join("notes/approved_note.md"),
            "---\ntitle: Approved Note\nreview_status: rejected\n---\n# Rejected\nAPPROVEDLIVE999\n",
        )
        .expect("reject note");
        assert!(index.reload().expect("reload after rejection"));
        assert_eq!(index.total_file_count(), 4);
        assert_eq!(index.staged_note_count(), 1);

        // 6. Adding a new draft inside `_staging/` updates `staged_note_count` even on unchanged indexed reload!
        let rev_before = index.vault_revision();
        std::fs::write(dir.join("_staging/third_draft.md"), "# Third Draft\n").expect("add third staging draft");
        assert!(!index.reload().expect("staging-only reload should not bump revision"));
        assert_eq!(index.vault_revision(), rev_before);
        assert_eq!(index.staged_note_count(), 2);

        // Cold load parity check at the end of all transitions.
        let cold = LocalVaultIndex::load(&dir, false).expect("cold load parity");
        assert_eq!(index.total_file_count(), cold.total_file_count());
        assert_eq!(index.staged_note_count(), cold.staged_note_count());
        assert_eq!(index.vault_map_md(), cold.vault_map_md());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn review_gate_fails_closed_on_malformed_yaml_mixed_case_keys_and_exclude_precedence() {
        let dir = std::env::temp_dir().join(format!(
            "kb-agent-review-gate-edge-{}-{}",
            std::process::id(),
            Timestamp::now().as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("notes")).expect("create notes dir");
        std::fs::create_dir_all(dir.join("_Staging")).expect("create mixed-case _Staging dir");
        std::fs::write(dir.join(".kb-rag-vault"), "test\n").expect("write sentinel");

        // 1. Malformed YAML (unquoted colon in title) with `review_status: pending` MUST fail closed and be counted.
        std::fs::write(
            dir.join("notes/malformed_pending.md"),
            "---\ntitle: IFRS 17: VFA Draft\nreview_status: pending\n---\n# Malformed\nMALFORMEDPEND111\n",
        )
        .expect("write malformed pending");

        // 2. Mixed-case YAML keys MUST fail closed.
        std::fs::write(
            dir.join("notes/mixed_case_pending.md"),
            "---\nTitle: Mixed Case\nReview_Status: Pending\n---\n# Mixed\nMIXEDCASEPEND222\n",
        )
        .expect("write mixed case pending");
        std::fs::write(
            dir.join("notes/mixed_case_exclude.md"),
            "---\nKB_RAG_EXCLUDE: true\nreview_status: pending\n---\n# Both Exclude And Pending\nBOTHFLAGS333\n",
        )
        .expect("write both exclude and pending");

        // 3. Mixed-case `_Staging/` directory MUST be excluded AND counted consistently.
        std::fs::write(dir.join("_Staging/upper_draft.md"), "# Upper\nUPPERSTAGING444\n").expect("write upper staging");

        // 4. Normal live note.
        std::fs::write(dir.join("notes/live.md"), "# Live\nLIVEOK555\n").expect("write live");

        let index = LocalVaultIndex::load(&dir, false).expect("load local index");
        assert_eq!(index.total_file_count(), 1);
        // Count = malformed_pending (1) + mixed_case_pending (1) + _Staging/upper_draft.md (1) = 3.
        // mixed_case_exclude has `KB_RAG_EXCLUDE: true` which takes precedence -> NOT counted as pending!
        assert_eq!(index.staged_note_count(), 3);

        for blocked in [
            "MALFORMEDPEND111",
            "MIXEDCASEPEND222",
            "BOTHFLAGS333",
            "UPPERSTAGING444",
        ] {
            match index.execute(&TunnelRequest::SearchNotes {
                query: blocked.to_owned(),
                prefix: None,
                tag: None,
                frontmatter: Vec::new(),
                as_of: None,
                as_of_field: None,
                strict_as_of: false,
                limit: Some(5),
                scope: TunnelScope::default(),
            }) {
                TunnelPayload::ToolResult(r) => assert_eq!(r.hit_count, 0, "leaked {blocked}"),
                other => panic!("expected ToolResult, got {other:?}"),
            }
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn search_notes_strips_cjk_boilerplate_and_downweights_compound_subparts() {
        let dir = std::env::temp_dir().join(format!(
            "kb-agent-bm25-compound-{}-{}",
            std::process::id(),
            Timestamp::now().as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("specs")).expect("create specs dir");
        std::fs::write(dir.join(".kb-rag-vault"), "test\n").expect("write sentinel");

        // Exact multi-attribute match.
        std::fs::write(
            dir.join("specs/exact.md"),
            "---\ntitle: Gateway Spec A\nstatus: active\n---\n# Gateway Spec A\n\n## Scope\n- Service: `GatewayAlpha`\n- Region: `sa-east-1`\n- Tier: `tier-sovereign`\n- Quarter: `2026-Q1`\n- Limit: `385 req/s`\n",
        )
        .expect("write exact");

        // High-TF partial decoy sharing sub-parts (`east`, `tier`, `2026`) but wrong exact compounds.
        std::fs::write(
            dir.join("specs/decoy.md"),
            "---\ntitle: Gateway Spec B\nstatus: active\n---\n# Gateway Spec B\n\n## Scope\n- Service: `GatewayAlpha` `GatewayAlpha` `GatewayAlpha`\n- Region: `us-east-1` `us-east-1`\n- Tier: `tier-gold` `tier-gold`\n- Quarter: `2026-Q2` `2026-Q2`\n",
        )
        .expect("write decoy");

        // Chinese note to verify CJK question boilerplate stripping does not dilute ranking.
        std::fs::write(
            dir.join("specs/zh.md"),
            "---\ntitle: 限流规格\nstatus: active\n---\n# 限流规格\n\n- 服务：`玄枢网关`\n- 区域：`ap-south-1`\n- 突发限流值：`507 QPS`\n",
        )
        .expect("write zh");

        let index = LocalVaultIndex::load(&dir, false).expect("load index");

        match index.execute(&TunnelRequest::SearchNotes {
            query: "GatewayAlpha sa-east-1 tier-sovereign 2026-Q1".to_owned(),
            prefix: None,
            tag: None,
            frontmatter: Vec::new(),
            as_of: None,
            as_of_field: None,
            strict_as_of: false,
            limit: Some(5),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(res) => {
                let paths = res.metadata["paths"].as_array().expect("paths array");
                assert_eq!(paths[0].as_str(), Some("specs/exact.md"), "got:\n{}", res.text_for_llm);
            }
            other => panic!("expected ToolResult, got {other:?}"),
        }

        match index.execute(&TunnelRequest::SearchNotes {
            query: "玄枢网关在ap-south-1的突发限流值是多少？".to_owned(),
            prefix: None,
            tag: None,
            frontmatter: Vec::new(),
            as_of: None,
            as_of_field: None,
            strict_as_of: false,
            limit: Some(5),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(res) => {
                let paths = res.metadata["paths"].as_array().expect("paths array");
                assert_eq!(paths[0].as_str(), Some("specs/zh.md"), "got:\n{}", res.text_for_llm);
            }
            other => panic!("expected ToolResult, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn search_notes_emits_multiline_block_snippet_status_outlinks_and_truncation_footer() {
        let dir = std::env::temp_dir().join(format!(
            "kb-agent-search-disambig-{}-{}",
            std::process::id(),
            Timestamp::now().as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("specs")).expect("create specs dir");
        std::fs::write(dir.join(".kb-rag-vault"), "test\n").expect("write sentinel");

        std::fs::write(
            dir.join("specs/target.md"),
            "---\ntitle: Target Note\nstatus: active\n---\n# Target Note\n\nFollow-up annex.\n",
        )
        .expect("write target");

        std::fs::write(
            dir.join("specs/spec1.md"),
            "---\ntitle: Spec 1\nstatus: active\n---\n# Spec 1\n\n## Scope Matrix\n- Service: `CobaltMesh`\n- Primary Region: `eu-central-1`\n- Primary Tier: `tier-platinum`\n- Billing Quarter: `2025-Q4`\n<!-- hidden comment should never leak -->\n\nSee [[target]] for annex.\n",
        )
        .expect("write spec1");

        std::fs::write(
            dir.join("specs/spec2.md"),
            "---\ntitle: Spec 2\nstatus: draft\n---\n# Spec 2\n\n- Service: `CobaltMesh`\n",
        )
        .expect("write spec2");

        let index = LocalVaultIndex::load(&dir, false).expect("load index");
        match index.execute(&TunnelRequest::SearchNotes {
            query: "CobaltMesh eu-central-1".to_owned(),
            prefix: None,
            tag: None,
            frontmatter: Vec::new(),
            as_of: None,
            as_of_field: None,
            strict_as_of: false,
            limit: Some(1),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(res) => {
                assert!(res.truncated, "expected truncated=true when limit=1 and 2 notes match");
                assert!(res.text_for_llm.contains("status=active"), "got:\n{}", res.text_for_llm);
                assert!(
                    res.text_for_llm.contains("tier-platinum"),
                    "expected multi-line block context, got:\n{}",
                    res.text_for_llm
                );
                assert!(
                    res.text_for_llm.contains("2025-Q4"),
                    "expected 4th line in block context, got:\n{}",
                    res.text_for_llm
                );
                assert!(
                    !res.text_for_llm.contains("hidden comment"),
                    "must not leak HTML comment"
                );
                assert!(
                    res.text_for_llm.contains("outlinks: [specs/target.md]"),
                    "expected resolved outlinks hint, got:\n{}",
                    res.text_for_llm
                );
                assert!(
                    res.text_for_llm.contains("[Showing 1 of 2 matching notes"),
                    "expected truncation footer, got:\n{}",
                    res.text_for_llm
                );
            }
            other => panic!("expected ToolResult, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn search_notes_ranks_exact_structured_kv_match_above_peer_reference_decoys() {
        let dir = std::env::temp_dir().join(format!(
            "kb-agent-kv-haystack-{}-{}",
            std::process::id(),
            Timestamp::now().as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("specs")).expect("create specs dir");
        std::fs::write(dir.join(".kb-rag-vault"), "test\n").expect("write sentinel");

        // Gold note declares all 4 primary attributes in concise key-value rows.
        std::fs::write(
            dir.join("specs/rec-gold.md"),
            "---\ntitle: OrbisFabric Spec #946\nstatus: active\n---\n# OrbisFabric Spec #946\n\n## Scope\n- Service: `OrbisFabric`\n- Primary Region: `sa-east-1`\n- Primary Tier: `tier-sovereign`\n- Billing Quarter: `2026-Q1`\n\n## Quota\n- Limit: `385 req/s`\n",
        )
        .expect("write gold");

        // 1-diff near-duplicate decoys repeat 2 gold attributes in their own KV rows AND mention
        // all 3 gold attributes in a long peer-comparison sentence (higher raw TF than gold).
        for (idx, (r, t, q)) in [
            ("sa-east-1", "tier-sovereign", "2025-Q4"),
            ("sa-east-1", "tier-gold", "2026-Q1"),
            ("us-east-1", "tier-sovereign", "2026-Q1"),
            ("eu-west-1", "tier-gold", "2026-Q1"),
        ]
        .iter()
        .enumerate()
        {
            std::fs::write(
                dir.join(format!("specs/rec-decoy-{idx}.md")),
                format!(
                    "---\ntitle: OrbisFabric Spec #{idx}\nstatus: active\n---\n# OrbisFabric Spec #{idx}\n\n## Scope\n- Service: `OrbisFabric`\n- Primary Region: `{r}`\n- Primary Tier: `{t}`\n- Billing Quarter: `{q}`\n- Comparison Note: cross-check separately against `sa-east-1` / `tier-sovereign` / `2026-Q1` sibling specs.\n\n## Quota\n- Limit: `199 req/s`\n"
                ),
            )
            .expect("write decoy");
        }

        // Also ensure fenced/commented KV lines do NOT get boosted.
        std::fs::write(
            dir.join("specs/rec-fenced.md"),
            "---\ntitle: OrbisFabric Spec #999\nstatus: active\n---\n# OrbisFabric Spec #999\n\n```yaml\nService: OrbisFabric\nPrimary Region: sa-east-1\nPrimary Tier: tier-sovereign\nBilling Quarter: 2026-Q1\n```\n",
        )
        .expect("write fenced");

        let index = LocalVaultIndex::load(&dir, false).expect("load index");
        match index.execute(&TunnelRequest::SearchNotes {
            query: "OrbisFabric sa-east-1 tier-sovereign 2026-Q1".to_owned(),
            prefix: None,
            tag: None,
            frontmatter: Vec::new(),
            as_of: None,
            as_of_field: None,
            strict_as_of: false,
            limit: Some(5),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(res) => {
                let paths = res.metadata["paths"].as_array().expect("paths array");
                assert_eq!(
                    paths[0].as_str(),
                    Some("specs/rec-gold.md"),
                    "gold note must rank #1 above peer-reference and fenced decoys:\n{}",
                    res.text_for_llm
                );
            }
            other => panic!("expected ToolResult, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn search_notes_previews_narrow_multihop_outlink_chains_safely_and_ranks_zh_kv_gold_first() {
        let dir = std::env::temp_dir().join(format!(
            "kb-agent-chain-zh-kv-{}-{}",
            std::process::id(),
            Timestamp::now().as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("chains")).expect("create chains dir");
        std::fs::create_dir_all(dir.join("specs")).expect("create specs dir");
        std::fs::write(dir.join(".kb-rag-vault"), "test\n").expect("write sentinel");

        // 4-hop chain with cycle at leaf + hub node to verify bounded chain preview & cycle guard.
        std::fs::write(dir.join("chains/entry.md"), "# Helios Entry\nSee [[a1]] and [[b1]].\n").expect("entry");
        std::fs::write(dir.join("chains/a1.md"), "# A1\nNext [[a2]].\n").expect("a1");
        std::fs::write(dir.join("chains/a2.md"), "# A2\nNext [[a3]].\n").expect("a2");
        std::fs::write(dir.join("chains/a3.md"), "# A3\nCycle back [[entry]].\n").expect("a3");
        std::fs::write(dir.join("chains/b1.md"), "# B1\nCycle back [[entry]].\n").expect("b1");

        // Chinese KV gold vs decoy repeating Chinese metric phrase in peer benchmark prose.
        std::fs::write(
            dir.join("specs/zh-gold.md"),
            "---\ntitle: 景明朔光 入口限流规格 #145\nstatus: active\n---\n# 景明朔光 入口限流规格 #145\n\n## 生效范围\n- 服务：`景明朔光`\n- 主区域：`ap-east-1`\n- 主等级：`tier-gold`\n- 计费季度：`2025-Q4`\n\n## 限流阈值\n- 本规格生效突发入口限流值为 `363 QPS`。\n",
        )
        .expect("zh gold");
        std::fs::write(
            dir.join("specs/zh-decoy.md"),
            "---\ntitle: 景明朔光 入口限流规格 #1001\nstatus: active\n---\n# 景明朔光 入口限流规格 #1001\n\n## 生效范围\n- 服务：`景明朔光`\n- 主区域：`ap-east-1`\n- 主等级：`tier-gold`\n- 计费季度：`2026-Q1`\n- 对标备注：突发入口限流值需与 `ap-east-1` / `tier-gold` / `2025-Q4` 兄弟规格分别核对。\n\n## 限流阈值\n- 本规格生效突发入口限流值为 `999 QPS`。\n",
        )
        .expect("zh decoy");

        let index = LocalVaultIndex::load(&dir, false).expect("load index");

        match index.execute(&TunnelRequest::SearchNotes {
            query: "Helios Entry".to_owned(),
            prefix: None,
            tag: None,
            frontmatter: Vec::new(),
            as_of: None,
            as_of_field: None,
            strict_as_of: false,
            limit: Some(5),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(res) => {
                assert!(
                    res.text_for_llm
                        .contains("chains/a1.md -> chains/a2.md -> chains/a3.md"),
                    "expected 3-hop chain preview without cycle:\n{}",
                    res.text_for_llm
                );
                assert!(
                    res.text_for_llm.contains("chains/b1.md"),
                    "expected second branch:\n{}",
                    res.text_for_llm
                );
            }
            other => panic!("expected ToolResult, got {other:?}"),
        }

        match index.execute(&TunnelRequest::SearchNotes {
            query: "景明朔光 ap-east-1 tier-gold 2025-Q4 突发入口限流值".to_owned(),
            prefix: None,
            tag: None,
            frontmatter: Vec::new(),
            as_of: None,
            as_of_field: None,
            strict_as_of: false,
            limit: Some(5),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(res) => {
                let paths = res.metadata["paths"].as_array().expect("paths array");
                assert_eq!(
                    paths[0].as_str(),
                    Some("specs/zh-gold.md"),
                    "ZH KV gold must rank #1 above prose-repeating decoy:\n{}",
                    res.text_for_llm
                );
            }
            other => panic!("expected ToolResult, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn search_hit_outlinks_excludes_self_links_enforces_multihop_scope_and_formats_branching_hubs_and_overflow() {
        let dir = std::env::temp_dir().join(format!(
            "kb-agent-outlink-edges-{}-{}",
            std::process::id(),
            Timestamp::now().as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("in_scope")).expect("create in_scope");
        std::fs::create_dir_all(dir.join("out_scope")).expect("create out_scope");
        std::fs::write(dir.join(".kb-rag-vault"), "test\n").expect("write sentinel");

        // Self-link + 2-way branch + dense hub + 5 direct links (+1 more) + out-of-scope hop2 target.
        std::fs::write(
            dir.join("in_scope/guide.md"),
            "# AlphaGuide\nSelf [[guide#Intro]], branch [[fork]], hub [[hub]], hop [[hop1]], extra1 [[extra1]], extra2 [[extra2]].\n",
        )
        .expect("guide");
        std::fs::write(dir.join("in_scope/fork.md"), "# Fork\nSee [[b1]] and [[b2]].\n").expect("fork");
        std::fs::write(dir.join("in_scope/b1.md"), "# B1\nLeaf.\n").expect("b1");
        std::fs::write(dir.join("in_scope/b2.md"), "# B2\nLeaf.\n").expect("b2");
        std::fs::write(dir.join("in_scope/hub.md"), "# Hub\nSee [[h1]], [[h2]], [[h3]].\n").expect("hub");
        std::fs::write(dir.join("in_scope/h1.md"), "# H1\nLeaf.\n").expect("h1");
        std::fs::write(dir.join("in_scope/h2.md"), "# H2\nLeaf.\n").expect("h2");
        std::fs::write(dir.join("in_scope/h3.md"), "# H3\nLeaf.\n").expect("h3");
        std::fs::write(
            dir.join("in_scope/hop1.md"),
            "# Hop1\nPoints to [[out_scope/secret]] and [[hop2_ok]].\n",
        )
        .expect("hop1");
        std::fs::write(dir.join("out_scope/secret.md"), "# Secret\nOut of scope.\n").expect("secret");
        std::fs::write(dir.join("in_scope/hop2_ok.md"), "# Hop2Ok\nIn scope.\n").expect("hop2_ok");
        std::fs::write(dir.join("in_scope/extra1.md"), "# Extra1\nLeaf.\n").expect("extra1");
        std::fs::write(dir.join("in_scope/extra2.md"), "# Extra2\nLeaf.\n").expect("extra2");

        let index = LocalVaultIndex::load(&dir, false).expect("load index");
        let scope = TunnelScope {
            path_prefix: Some("in_scope/".to_owned()),
            tag: None,
        };
        match index.execute(&TunnelRequest::SearchNotes {
            query: "AlphaGuide".to_owned(),
            prefix: None,
            tag: None,
            frontmatter: Vec::new(),
            as_of: None,
            as_of_field: None,
            strict_as_of: false,
            limit: Some(5),
            scope,
        }) {
            TunnelPayload::ToolResult(res) => {
                assert!(
                    !res.text_for_llm.contains("in_scope/guide.md ->"),
                    "self-link must be excluded:\n{}",
                    res.text_for_llm
                );
                assert!(
                    res.text_for_llm
                        .contains("in_scope/fork.md -> {in_scope/b1.md, in_scope/b2.md}"),
                    "expected 2-way branching preview:\n{}",
                    res.text_for_llm
                );
                assert!(
                    !res.text_for_llm.contains("in_scope/h1.md"),
                    "dense hub (>2 outlinks) must stop expansion:\n{}",
                    res.text_for_llm
                );
                assert!(
                    res.text_for_llm.contains("in_scope/hop1.md -> in_scope/hop2_ok.md"),
                    "in-scope hop2 must be preserved while out-of-scope hop2 is excluded:\n{}",
                    res.text_for_llm
                );
                assert!(
                    !res.text_for_llm.contains("out_scope/secret.md"),
                    "out-of-scope hop2 must never leak:\n{}",
                    res.text_for_llm
                );
                assert!(
                    res.text_for_llm.contains("+1 more"),
                    "5 direct in-scope outlinks must report +1 more:\n{}",
                    res.text_for_llm
                );
            }
            other => panic!("expected ToolResult, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn weighted_query_tokens_preserves_subpart_weight_for_unindexed_compound_and_search_respects_byte_budget() {
        let dir = std::env::temp_dir().join(format!(
            "kb-agent-weight-budget-{}-{}",
            std::process::id(),
            Timestamp::now().as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("notes")).expect("create notes");
        std::fs::write(dir.join(".kb-rag-vault"), "test\n").expect("write sentinel");

        // Index `us-east-1` (indexed compound), but NOT `eu-east-2` (unindexed compound sharing `east`).
        for i in 0..40 {
            let filler = "alpha beta gamma delta epsilon zeta ".repeat(4);
            std::fs::write(
                dir.join(format!("notes/doc-{i:02}.md")),
                format!(
                    "---\ntitle: BudgetCheck Note {i:02} with a very descriptive long title for byte cap testing\nstatus: active\n---\n# BudgetCheck Note {i:02}\n\n- Region: `us-east-1`\n- Detail A: {filler}\n- Detail B: {filler}\n- Detail C: {filler}\n- Detail D: {filler}\n"
                ),
            )
            .expect("write doc");
        }

        let index = LocalVaultIndex::load(&dir, false).expect("load index");
        let q_norm = normalize_t2s("us-east-1 eu-east-2");
        let q_tokens = tokenize_bilingual(&q_norm);
        let weighted = build_weighted_query_tokens(&q_norm, &q_tokens, &index.bm25);
        let weight_of = |t: &str| weighted.iter().find(|(k, _)| k == t).map(|(_, w)| *w);
        assert_eq!(weight_of("us-east-1"), Some(1.0));
        assert_eq!(weight_of("us"), Some(0.2));
        // `east` is shared with unindexed compound `eu-east-2`, so it MUST retain full fuzzy weight 1.0!
        assert_eq!(weight_of("east"), Some(1.0));
        assert_eq!(weight_of("eu"), Some(1.0));

        // Requesting limit=40 with verbose snippets must enforce MAX_SEARCH_RESULT_BYTES and report truncation cleanly.
        match index.execute(&TunnelRequest::SearchNotes {
            query: "BudgetCheck us-east-1".to_owned(),
            prefix: None,
            tag: None,
            frontmatter: Vec::new(),
            as_of: None,
            as_of_field: None,
            strict_as_of: false,
            limit: Some(40),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(res) => {
                assert!(res.truncated, "byte-capped search must set truncated=true");
                let returned = res.metadata["returned"].as_u64().expect("returned count") as usize;
                let paths = res.metadata["paths"].as_array().expect("paths").len();
                assert_eq!(returned, paths);
                assert!(
                    returned < 40,
                    "expected byte budget to cap returned hits below 40, got {returned}"
                );
                assert!(
                    res.text_for_llm.contains("output budget reached"),
                    "expected byte budget footer:\n{}",
                    res.text_for_llm
                );
                assert!(
                    res.text_for_llm.len() <= MAX_SEARCH_RESULT_BYTES + 256,
                    "response len {} exceeded budget",
                    res.text_for_llm.len()
                );
            }
            other => panic!("expected ToolResult, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn query_notes_filters_frontmatter_dates_boolean_tags_and_enforces_scope() {
        let dir = std::env::temp_dir().join(format!("kb-rag-query-notes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("policies")).expect("create policies");
        std::fs::create_dir_all(dir.join("finance")).expect("create finance");
        std::fs::create_dir_all(dir.join("_staging")).expect("create staging");
        std::fs::write(dir.join(".kb-rag-vault"), "test\n").expect("write sentinel");

        std::fs::write(
            dir.join("policies/active-2025.md"),
            "---\ntitle: Active Reserve Policy 2025\nstatus: active\nowner: Alice\neffective_date: 2025-06-01\npriority: 2\ntags: [policy, reserve, actuarial]\n---\n# Active Reserve Policy 2025\nBody.\n",
        )
        .expect("write active-2025");
        std::fs::write(
            dir.join("policies/active-2026.md"),
            "---\ntitle: Active Reserve Policy 2026\nstatus: active\nowner: Bob\neffective_date: 2026-01-15\npriority: 1\ntags: [policy, reserve, finance]\n---\n# Active Reserve Policy 2026\nBody.\n",
        )
        .expect("write active-2026");
        std::fs::write(
            dir.join("policies/draft-2026.md"),
            "---\ntitle: Draft Policy 2026\nstatus: draft\nowner: Alice\neffective_date: 2026-02-01\ntags: [policy, reserve, draft]\n---\n# Draft Policy 2026\nBody.\n",
        )
        .expect("write draft-2026");
        std::fs::write(
            dir.join("finance/other.md"),
            "---\ntitle: Other Finance Note\nstatus: active\neffective_date: 2026-01-20\ntags: [finance]\n---\n# Other Finance Note\nBody.\n",
        )
        .expect("write other");
        std::fs::write(
            dir.join("_staging/secret-draft.md"),
            "---\nstatus: active\neffective_date: 2026-01-25\ntags: [policy, reserve]\n---\n# Staged\n",
        )
        .expect("write staging");

        let index = LocalVaultIndex::load(&dir, false).expect("load index");

        // Filter: status=active, effective_date >= 2025-01-01, tags_all=[policy, reserve], tags_not=[draft], sort by frontmatter:effective_date desc.
        match index.execute(&TunnelRequest::QueryNotes {
            prefix: Some("policies/".to_owned()),
            tags_all: vec!["policy".to_owned(), "#reserve".to_owned()],
            tags_any: vec!["actuarial".to_owned(), "finance".to_owned()],
            tags_not: vec!["draft".to_owned()],
            frontmatter: vec![
                TunnelFrontmatterFilter {
                    key: "status".to_owned(),
                    op: "eq".to_owned(),
                    value: Some(json!("active")),
                },
                TunnelFrontmatterFilter {
                    key: "superseded_by".to_owned(),
                    op: "not_exists".to_owned(),
                    value: None,
                },
            ],
            date_field: Some("effective_date".to_owned()),
            date_after: Some("2025-01-01".to_owned()),
            date_before: Some("2026-12-31".to_owned()),
            sort_by: Some("frontmatter:effective_date".to_owned()),
            sort_order: Some("desc".to_owned()),
            include_fields: vec!["status".to_owned(), "owner".to_owned(), "effective_date".to_owned()],
            limit: Some(10),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(res) => {
                assert_eq!(res.hit_count, 2);
                let paths: Vec<&str> = res.metadata["paths"]
                    .as_array()
                    .expect("paths")
                    .iter()
                    .filter_map(Value::as_str)
                    .collect();
                assert_eq!(paths, vec!["policies/active-2026.md", "policies/active-2025.md"]);
                assert!(res.text_for_llm.contains("owner=Bob"));
                assert!(res.text_for_llm.contains("effective_date=2026-01-15"));
                assert!(!res.text_for_llm.contains("_staging"));
                assert!(!res.text_for_llm.contains("draft-2026"));
            }
            other => panic!("expected ToolResult, got {other:?}"),
        }

        // ScopeFilter isolation: restricting scope to `finance/` hides `policies/`.
        match index.execute(&TunnelRequest::QueryNotes {
            prefix: None,
            tags_all: vec![],
            tags_any: vec![],
            tags_not: vec![],
            frontmatter: vec![],
            date_field: None,
            date_after: None,
            date_before: None,
            sort_by: None,
            sort_order: None,
            include_fields: vec![],
            limit: Some(10),
            scope: TunnelScope {
                path_prefix: Some("finance/".to_owned()),
                tag: None,
            },
        }) {
            TunnelPayload::ToolResult(res) => {
                assert_eq!(res.hit_count, 1);
                assert_eq!(res.metadata["paths"], json!(["finance/other.md"]));
            }
            other => panic!("expected ToolResult, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn peek_notes_returns_frontmatter_headings_outlinks_and_blocks_excluded_files() {
        let dir = std::env::temp_dir().join(format!("kb-rag-peek-notes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("notes")).expect("create notes");
        std::fs::write(dir.join(".kb-rag-vault"), "test\n").expect("write sentinel");
        std::fs::write(dir.join(".env"), "SECRET_KEY=SHOULD_NEVER_LEAK\n").expect("write .env");

        std::fs::write(
            dir.join("notes/alpha.md"),
            "---\ntitle: Alpha Overview\nstatus: active\nowner: Platform\n---\n# Alpha Overview\nIntro line.\n\n## Architecture\nSee [[notes/beta|Beta]].\n\n## Metrics\nLatency: 12ms.\n",
        )
        .expect("write alpha");
        std::fs::write(
            dir.join("notes/beta.md"),
            "---\ntitle: Beta Detail\nstatus: active\n---\n# Beta Detail\nDetails here.\n",
        )
        .expect("write beta");

        let index = LocalVaultIndex::load(&dir, false).expect("load index");
        match index.execute(&TunnelRequest::PeekNotes {
            paths: vec![
                "notes/alpha.md".to_owned(),
                "notes/beta.md".to_owned(),
                "notes/alpha.md".to_owned(), // duplicate should be deduped
                ".env".to_owned(),           // ignored credential file must be hidden
                "notes/missing.md".to_owned(),
            ],
            include_frontmatter: true,
            include_headings: true,
            include_links: true,
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(res) => {
                assert_eq!(res.hit_count, 2);
                assert_eq!(res.metadata["paths"], json!(["notes/alpha.md", "notes/beta.md"]));
                assert!(res.text_for_llm.contains("owner: Platform"));
                assert!(res.text_for_llm.contains("## Architecture (L"));
                assert!(res.text_for_llm.contains("outlinks: [notes/beta.md]"));
                assert!(!res.text_for_llm.contains("SHOULD_NEVER_LEAK"));
                assert!(res.text_for_llm.contains("(not found or outside active scope)"));
            }
            other => panic!("expected ToolResult, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn search_notes_runs_hipporag_wikilink_ppr_for_multihop_and_damps_hubs() {
        let dir = std::env::temp_dir().join(format!("kb-rag-wikilink-ppr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("graph")).expect("create graph");
        std::fs::create_dir_all(dir.join("other")).expect("create other");
        std::fs::write(dir.join(".kb-rag-vault"), "test\n").expect("write sentinel");

        // Multi-hop graph + backlink bridge + dense hub where query ONLY lexically matches hop1 (`quantum_seed_token`):
        // - `backlink-bridge` links INTO `hop1` and out to `remote-target` (invisible to forward outlink previews)
        // - `hop2` branches to 3 targets (`branch-a`, `branch-b`, `branch-c`, stopping narrow chain preview)
        // - `hub` links to `hop1` and 70 unrelated noise notes (degree normalization damps hub noise below threshold)
        std::fs::write(
            dir.join("graph/hop1.md"),
            "---\ntitle: Hop One\nstatus: active\n---\n# Hop One\nContains quantum_seed_token and links to [[graph/hop2]].\n",
        )
        .expect("write hop1");
        std::fs::write(
            dir.join("graph/hop2.md"),
            "---\ntitle: Hop Two Bridge\nstatus: active\n---\n# Hop Two Bridge\nBranches to [[graph/branch-a]], [[graph/branch-b]], and [[graph/branch-c]].\n",
        )
        .expect("write hop2");
        for name in ["branch-a", "branch-b", "branch-c"] {
            std::fs::write(
                dir.join(format!("graph/{name}.md")),
                format!("---\ntitle: {name}\nstatus: active\n---\n# {name}\nMulti-hop leaf.\n"),
            )
            .expect("write branch");
        }
        std::fs::write(
            dir.join("graph/backlink-bridge.md"),
            "---\ntitle: Backlink Bridge\nstatus: active\n---\n# Backlink Bridge\nReferences [[graph/hop1]] and [[graph/remote-target]].\n",
        )
        .expect("write backlink-bridge");
        std::fs::write(
            dir.join("graph/remote-target.md"),
            "---\ntitle: Remote Target\nstatus: active\n---\n# Remote Target\nReached via backlink bridge.\n",
        )
        .expect("write remote-target");

        // Out-of-scope note linked from hop1 must NEVER leak when scope restricts to `graph/`.
        std::fs::write(
            dir.join("other/private.md"),
            "---\ntitle: Private Note\nstatus: active\n---\n# Private Note\nLinks back to [[graph/hop1]].\n",
        )
        .expect("write private");

        // Dense hub noise: links to hop1 + 70 unrelated notes; degree normalization damps noise below threshold.
        let mut hub_links = String::from("---\ntitle: Dense Hub\n---\n# Dense Hub\nLinks: [[graph/hop1]] ");
        for i in 0..70 {
            let p = format!("graph/noise-{i:02}.md");
            std::fs::write(dir.join(&p), format!("# Noise {i:02}\nUnrelated filler.\n")).expect("write noise");
            hub_links.push_str(&format!("[[{p}]] "));
        }
        std::fs::write(dir.join("graph/hub.md"), hub_links).expect("write hub");

        let index = LocalVaultIndex::load(&dir, false).expect("load index");

        match index.execute(&TunnelRequest::SearchNotes {
            query: "quantum_seed_token".to_owned(),
            prefix: None,
            tag: None,
            frontmatter: Vec::new(),
            as_of: None,
            as_of_field: None,
            strict_as_of: false,
            limit: Some(5),
            scope: TunnelScope {
                path_prefix: Some("graph/".to_owned()),
                tag: None,
            },
        }) {
            TunnelPayload::ToolResult(res) => {
                // BM25 hits ONLY hop1 (hit_count stays pure BM25 count = 1).
                assert_eq!(res.hit_count, 1);
                let ppr = res.metadata["ppr_related"].as_array().expect("ppr_related array");
                let ppr_paths: Vec<&str> = ppr.iter().filter_map(|v| v["rel_path"].as_str()).collect();
                assert!(
                    ppr_paths.contains(&"graph/backlink-bridge.md"),
                    "expected backlink-connected PPR hit graph/backlink-bridge.md, got: {ppr_paths:?}"
                );
                assert!(
                    ppr_paths.contains(&"graph/remote-target.md"),
                    "expected 2-hop backlink-bridge PPR hit graph/remote-target.md, got: {ppr_paths:?}"
                );
                assert!(
                    ppr_paths.contains(&"graph/branch-a.md"),
                    "expected 2-hop branching PPR hit graph/branch-a.md, got: {ppr_paths:?}"
                );
                assert!(
                    !ppr_paths.iter().any(|p| p.starts_with("graph/noise-")),
                    "dense hub noise must be damped out: {ppr_paths:?}"
                );
                assert!(
                    !ppr_paths.contains(&"other/private.md"),
                    "out-of-scope note must never appear in PPR results: {ppr_paths:?}"
                );
                assert!(
                    res.text_for_llm
                        .contains("Related multi-hop notes via [[wikilinks]] (PPR):"),
                    "expected PPR section in search_notes output:\n{}",
                    res.text_for_llm
                );
            }
            other => panic!("expected ToolResult, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pending_index_updates_track_deltas_ack_and_sync_revision_floor() {
        let dir = std::env::temp_dir().join(format!("kb-rag-pending-updates-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp vault");
        std::fs::write(dir.join("a.md"), "# A\nFirst.\n").unwrap();
        std::fs::write(dir.join("b.md"), "# B\nSecond.\n").unwrap();

        let shared = SharedVaultIndex::load(&dir).expect("load vault");
        let snap1 = shared.heartbeat_snapshot();
        assert_eq!(snap1.vault_revision, 1);
        assert_eq!(snap1.pending_index_updates.len(), 1);
        assert_eq!(snap1.pending_index_updates[0].base_revision, 0);
        assert_eq!(snap1.pending_index_updates[0].target_revision, 1);
        assert_eq!(snap1.pending_index_updates[0].files_added, 2);
        assert_eq!(snap1.pending_index_updates[0].files_updated, 0);
        assert_eq!(snap1.pending_index_updates[0].files_deleted, 0);

        // Simulate syncing revision floor from server after restart and acknowledging sent updates.
        shared.sync_revision_floor(5);
        let ack_ids: Vec<String> = snap1.pending_index_updates.iter().map(|u| u.event_id.clone()).collect();
        shared.acknowledge_index_updates(&ack_ids);
        let snap2 = shared.heartbeat_snapshot();
        assert_eq!(snap2.vault_revision, 5);
        assert!(snap2.pending_index_updates.is_empty());

        // Add c.md, edit a.md, delete b.md -> bumps revision 5 -> 6 with exact delta counts.
        std::fs::write(dir.join("c.md"), "# C\nThird.\n").unwrap();
        std::fs::write(dir.join("a.md"), "# A\nEdited content.\n").unwrap();
        std::fs::remove_file(dir.join("b.md")).unwrap();
        assert!(shared.reload().expect("reload delta"));

        let snap3 = shared.heartbeat_snapshot();
        assert_eq!(snap3.vault_revision, 6);
        assert_eq!(snap3.file_count, 2);
        assert_eq!(snap3.pending_index_updates.len(), 1);
        let delta = &snap3.pending_index_updates[0];
        assert_eq!(delta.base_revision, 5);
        assert_eq!(delta.target_revision, 6);
        assert_eq!(delta.files_scanned, 2);
        assert_eq!(delta.files_added, 1);
        assert_eq!(delta.files_updated, 1);
        assert_eq!(delta.files_deleted, 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn multi_root_mounts_enforce_per_root_ignore_secrets_staging_prefix_scoping_and_wikilinks() {
        let base = std::env::temp_dir().join(format!(
            "kb_multi_root_unit_{}_{}",
            std::process::id(),
            Timestamp::now().as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let notes_dir = base.join("notes_root");
        let papers_dir = base.join("papers_root");
        let papers2_dir = base.join("papers2_root");
        let outside_dir = base.join("outside_root");

        // Intentionally NO `.obsidian` folders — any standard Markdown folder must work cleanly.
        std::fs::create_dir_all(notes_dir.join("drafts")).unwrap();
        std::fs::create_dir_all(notes_dir.join("archive")).unwrap();
        std::fs::create_dir_all(notes_dir.join("_staging")).unwrap();
        std::fs::create_dir_all(papers_dir.join("drafts")).unwrap();
        std::fs::create_dir_all(papers_dir.join("archive")).unwrap();
        std::fs::create_dir_all(papers_dir.join("_staging")).unwrap();
        std::fs::create_dir_all(&papers2_dir).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();

        // Per-root `.kb-rag-ignore` isolation:
        // - `notes` ignores `drafts/` (must NOT hide `papers/drafts/`)
        // - `papers` ignores `archive/` (must NOT hide `notes/archive/`)
        std::fs::write(notes_dir.join(".kb-rag-ignore"), "drafts/\n").unwrap();
        std::fs::write(papers_dir.join(".kb-rag-ignore"), "archive/\n").unwrap();

        // Per-root secrets & staging
        std::fs::write(notes_dir.join(".env"), "NOTES_SECRET_CANARY=1111\n").unwrap();
        std::fs::write(papers_dir.join("tls.pem"), "PAPERS_PEM_CANARY=2222\n").unwrap();
        std::fs::write(papers_dir.join("service.key"), "PAPERS_KEY_CANARY=3333\n").unwrap();
        std::fs::write(notes_dir.join("_staging/draft1.md"), "# Notes Staging\n").unwrap();
        std::fs::write(papers_dir.join("_staging/draft2.md"), "# Papers Staging\n").unwrap();

        // Notes with ambiguous `Overview.md` in both mounts + cross-mount & fallback wikilinks
        std::fs::write(notes_dir.join("Overview.md"), "# Notes Overview\nShared term alpha.\n").unwrap();
        std::fs::write(
            notes_dir.join("Index.md"),
            "# Notes Index\nSame mount: [[Overview]]\nExplicit other: [[papers/Overview]]\nFallback: [[UniquePaper]]\n",
        )
        .unwrap();
        std::fs::write(notes_dir.join("drafts/hidden_in_notes.md"), "# Hidden Draft\n").unwrap();
        std::fs::write(notes_dir.join("archive/kept_in_notes.md"), "# Kept Notes Archive\n").unwrap();

        std::fs::write(
            papers_dir.join("Overview.md"),
            "# Papers Overview\nShared term alpha.\n",
        )
        .unwrap();
        std::fs::write(
            papers_dir.join("Index.md"),
            "# Papers Index\nSame mount: [[Overview]]\n",
        )
        .unwrap();
        std::fs::write(
            papers_dir.join("UniquePaper.md"),
            "# Unique Paper\nPaper-specific details.\n",
        )
        .unwrap();
        std::fs::write(papers_dir.join("drafts/kept_in_papers.md"), "# Kept Papers Draft\n").unwrap();
        std::fs::write(
            papers_dir.join("archive/hidden_in_papers.md"),
            "# Hidden Papers Archive\n",
        )
        .unwrap();

        std::fs::write(papers2_dir.join("Other.md"), "# Papers2 Note\nShared term alpha.\n").unwrap();
        std::fs::write(outside_dir.join("external.md"), "# Outside\nOUTSIDE_ESCAPE_CANARY\n").unwrap();

        // Cross-root symlink & outside-root symlink MUST be rejected during scan!
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink(
                papers_dir.join("UniquePaper.md"),
                notes_dir.join("cross_root_escape.md"),
            )
            .unwrap();
            symlink(outside_dir.join("external.md"), papers_dir.join("outside_escape.md")).unwrap();
        }

        let mounts = vec![
            VaultMount {
                name: "notes".to_owned(),
                path: notes_dir.clone(),
            },
            VaultMount {
                name: "papers".to_owned(),
                path: papers_dir.clone(),
            },
            VaultMount {
                name: "papers2".to_owned(),
                path: papers2_dir.clone(),
            },
        ];

        let mut index = LocalVaultIndex::load_mounts(&mounts, false).expect("load multi-root index");

        // 1. VaultTree exposes exact virtual paths and sums per-root staged & secret counts.
        match index.execute(&TunnelRequest::VaultTree) {
            TunnelPayload::VaultTree(tree) => {
                let paths: Vec<&str> = tree.files.iter().map(|f| f.rel_path.as_str()).collect();
                assert_eq!(
                    paths,
                    vec![
                        "notes/Index.md",
                        "notes/Overview.md",
                        "notes/archive/kept_in_notes.md",
                        "papers/Index.md",
                        "papers/Overview.md",
                        "papers/UniquePaper.md",
                        "papers/drafts/kept_in_papers.md",
                        "papers2/Other.md",
                    ]
                );
                assert_eq!(tree.staged_note_count, 2, "must sum _staging/ across all mounts");
            }
            other => panic!("expected VaultTree, got {other:?}"),
        }
        assert_eq!(
            index.excluded_secret_count(),
            3,
            "must sum excluded secrets (.env, tls.pem, service.key) across all mounts"
        );

        // 2. Prefix scoping (`prefix = "papers"`) returns ONLY `papers/...` (never `notes/...` or `papers2/...`).
        match index.execute(&TunnelRequest::SearchNotes {
            query: "alpha".to_owned(),
            prefix: Some("papers".to_owned()),
            tag: None,
            frontmatter: Vec::new(),
            as_of: None,
            as_of_field: None,
            strict_as_of: false,
            limit: Some(10),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(res) => {
                assert_eq!(res.hit_count, 1);
                assert!(res.text_for_llm.contains("papers/Overview.md"));
                assert!(!res.text_for_llm.contains("notes/Overview.md"));
                assert!(!res.text_for_llm.contains("papers2/Other.md"));
            }
            other => panic!("expected ToolResult, got {other:?}"),
        }

        // MCP search with `path_prefix = "papers"` also stays strictly inside `papers/`.
        let mcp_res = index
            .mcp_search("alpha", Some("papers"), None, Some(10))
            .expect("mcp search papers");
        let mcp_paths: Vec<&str> = mcp_res.hits.iter().map(|h| h.file_path.as_str()).collect();
        assert_eq!(mcp_paths, vec!["papers/Overview.md"]);

        // MCP status preserves `vault_root` (primary mount) and reports per-mount breakdown in `mounts`.
        let status = index.mcp_status();
        assert_eq!(status.status, "online");
        assert_eq!(status.mounts.len(), 3);
        assert_eq!(status.mounts[0].name, "notes");
        assert_eq!(status.mounts[0].indexed_note_count, 3);
        assert_eq!(status.mounts[1].name, "papers");
        assert_eq!(status.mounts[1].indexed_note_count, 4);
        assert_eq!(status.mounts[2].name, "papers2");
        assert_eq!(status.mounts[2].indexed_note_count, 1);

        // 3. Same-mount wikilink disambiguation + explicit cross-mount + cross-mount fallback.
        match index.execute(&TunnelRequest::GetLinks {
            rel_path: "notes/Index.md".to_owned(),
            direction: "outlinks".to_owned(),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(res) => {
                let out = res.metadata["outlinks"].as_array().expect("outlinks array");
                let out_strs: Vec<&str> = out.iter().map(|v| v.as_str().unwrap()).collect();
                assert_eq!(
                    out_strs,
                    vec!["notes/Overview.md", "papers/Overview.md", "papers/UniquePaper.md"]
                );
            }
            other => panic!("expected ToolResult, got {other:?}"),
        }
        match index.execute(&TunnelRequest::GetLinks {
            rel_path: "papers/Index.md".to_owned(),
            direction: "outlinks".to_owned(),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(res) => {
                let out = res.metadata["outlinks"].as_array().expect("outlinks array");
                let out_strs: Vec<&str> = out.iter().map(|v| v.as_str().unwrap()).collect();
                assert_eq!(out_strs, vec!["papers/Overview.md"]);
            }
            other => panic!("expected ToolResult, got {other:?}"),
        }

        // 4. WriteStagingDraft writes strictly to primary `mounts[0]/_staging/` and prefixes returned path
        //    (including stripping optional leading primary mount name with either `/` or `\`).
        match index.execute(&TunnelRequest::WriteStagingDraft {
            filename: "new-summary.md".to_owned(),
            title: Some("Summary".to_owned()),
            content_markdown: "# Draft\nBody.\n".to_owned(),
            overwrite: false,
        }) {
            TunnelPayload::StagingDraftWritten(written) => {
                assert_eq!(written.rel_path, "notes/_staging/new-summary.md");
                assert!(notes_dir.join("_staging/new-summary.md").is_file());
                assert!(!papers_dir.join("_staging/new-summary.md").exists());
            }
            other => panic!("expected StagingDraftWritten, got {other:?}"),
        }
        match index.execute(&TunnelRequest::WriteStagingDraft {
            filename: r"notes\win-summary.md".to_owned(),
            title: Some("Win Summary".to_owned()),
            content_markdown: "# Win Draft\nBody.\n".to_owned(),
            overwrite: false,
        }) {
            TunnelPayload::StagingDraftWritten(written) => {
                assert_eq!(written.rel_path, "notes/_staging/win-summary.md");
                assert!(notes_dir.join("_staging/win-summary.md").is_file());
            }
            other => panic!("expected StagingDraftWritten for Windows separator, got {other:?}"),
        }

        // 5. TOCTOU cross-root symlink swap on a live indexed note MUST be blocked across all read paths!
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let live_note = notes_dir.join("archive/kept_in_notes.md");
            std::fs::remove_file(&live_note).unwrap();
            symlink(papers_dir.join("UniquePaper.md"), &live_note).unwrap();

            assert!(matches!(
                index.execute(&TunnelRequest::ReadFile {
                    rel_path: Some("notes/archive/kept_in_notes.md".to_owned()),
                    file_id: None,
                }),
                TunnelPayload::Error(_)
            ));
            assert!(matches!(
                index.execute(&TunnelRequest::ReadNote {
                    rel_path: "notes/archive/kept_in_notes.md".to_owned(),
                    heading: None,
                    start_line: None,
                    end_line: None,
                    max_lines: 50,
                    scope: TunnelScope::default(),
                }),
                TunnelPayload::Error(_)
            ));
            assert!(matches!(
                index.execute(&TunnelRequest::GetLinks {
                    rel_path: "notes/archive/kept_in_notes.md".to_owned(),
                    direction: "both".to_owned(),
                    scope: TunnelScope::default(),
                }),
                TunnelPayload::Error(_)
            ));
            match index.execute(&TunnelRequest::PeekNotes {
                paths: vec!["notes/archive/kept_in_notes.md".to_owned()],
                include_frontmatter: false,
                include_headings: false,
                include_links: false,
                scope: TunnelScope::default(),
            }) {
                TunnelPayload::ToolResult(res) => assert_eq!(res.hit_count, 0),
                other => panic!("expected ToolResult, got {other:?}"),
            }
            match index.execute(&TunnelRequest::GrepNotes {
                pattern: "Kept Notes Archive".to_owned(),
                literal: true,
                case_sensitive: false,
                prefix: None,
                tag: None,
                limit: Some(10),
                scope: TunnelScope::default(),
            }) {
                TunnelPayload::ToolResult(res) => assert_eq!(res.hit_count, 0),
                other => panic!("expected ToolResult, got {other:?}"),
            }
            assert!(
                index
                    .mcp_read_verified("notes/archive/kept_in_notes.md", None, None, None)
                    .is_err()
            );
        }

        // 6. Fail-closed `mount_unavailable` when ONE mount disappears (naming that specific mount!).
        std::fs::remove_dir_all(&papers2_dir).unwrap();
        let live_err = index
            .check_mount_live()
            .expect_err("missing mount must fail closed on check_mount_live");
        assert!(
            live_err.contains("papers2"),
            "mount_unavailable error should name missing mount 'papers2', got: {live_err}"
        );
        match index.execute(&TunnelRequest::VaultTree) {
            TunnelPayload::Error(err) => {
                assert_eq!(err.code, "mount_unavailable");
                assert!(err.message.contains("papers2"));
            }
            other => panic!("expected mount_unavailable error, got {other:?}"),
        }
        match index.reload() {
            Err(ScanError::MountUnavailable(msg)) => {
                assert!(msg.contains("papers2"), "reload error should name 'papers2': {msg}");
            }
            other => panic!("expected MountUnavailable from reload, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn single_root_legacy_mode_keeps_unprefixed_paths_and_omits_mcp_status_mounts() {
        let dir = std::env::temp_dir().join(format!(
            "kb_single_root_legacy_{}_{}",
            std::process::id(),
            Timestamp::now().as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("hello.md"), "# Hello\nPlain folder without .obsidian.\n").unwrap();

        let index = LocalVaultIndex::load(&dir, false).expect("load plain markdown folder");
        let status = index.mcp_status();
        assert_eq!(status.status, "online");
        assert!(status.mounts.is_empty(), "legacy single-root must omit mounts[]");
        let json = serde_json::to_string(&status).expect("serialize status");
        assert!(!json.contains("\"mounts\""));

        match index.execute(&TunnelRequest::VaultTree) {
            TunnelPayload::VaultTree(tree) => {
                assert_eq!(tree.files.len(), 1);
                assert_eq!(tree.files[0].rel_path, "hello.md");
                assert_eq!(tree.files[0].id, stable_file_id("hello.md"));
            }
            other => panic!("expected VaultTree, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn hybrid_semantic_search_propagates_chunk_spans_enforces_cosine_floor_multi_root_and_eviction() {
        use crate::embeddings::MockEmbeddingProvider;

        let base = std::env::temp_dir().join(format!(
            "kb_hybrid_semantic_{}_{}",
            std::process::id(),
            Timestamp::now().as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let notes_dir = base.join("notes");
        let papers_dir = base.join("papers");
        let cache_dir = base.join("vector_cache");
        std::fs::create_dir_all(notes_dir.join("_staging")).unwrap();
        std::fs::create_dir_all(&papers_dir).unwrap();

        // Excluded secrets, ignored file, staging file, and review_status: pending note MUST NEVER be embedded.
        std::fs::write(notes_dir.join(".kb-rag-ignore"), "ignored.md\n").unwrap();
        std::fs::write(
            notes_dir.join("ignored.md"),
            "# Ignored\nKiasma museum secret ignored.\n",
        )
        .unwrap();
        std::fs::write(notes_dir.join(".env"), "SECRET_KEY=Kiasma_env_secret\n").unwrap();
        std::fs::write(notes_dir.join("cert.pem"), "Kiasma_pem_secret\n").unwrap();
        std::fs::write(
            notes_dir.join("_staging/draft.md"),
            "# Staged Draft\nKiasma museum in staging.\n",
        )
        .unwrap();
        std::fs::write(
            notes_dir.join("pending.md"),
            "---\nreview_status: pending\n---\n# Pending Note\nKiasma museum pending review.\n",
        )
        .unwrap();

        // Long haystack note in `notes` with a zero-lexical-overlap needle buried under a deep heading!
        let mut haystack = String::from("# Long Chronicle\n\n");
        for i in 1..=35 {
            haystack.push_str(&format!(
                "Paragraph {i}: mundane maritime shipping ledger entry about timber and grain.\n"
            ));
        }
        haystack.push_str("\n## Northern Art Stops\n\nAlex toured Kiasma contemporary art gallery on Tuesday.\n");
        haystack.push_str("\n## Epilogue\n\nClosing remarks about autumn tides.\n");
        std::fs::write(notes_dir.join("chronicle.md"), &haystack).unwrap();

        // Competing stronger semantic hit inside `papers` mount to verify multi-root pre-filtering.
        std::fs::write(
            papers_dir.join("nordic_architecture.md"),
            "---\ntags: [architecture]\n---\n# Nordic Architecture\n\nKiasma museum curved zinc pavilion study.\n",
        )
        .unwrap();

        // Concept vectors: "Helsinki" (query) and "Kiasma" (needle) share identical concept axis [1, 0, 0, ...],
        // while "Mars rover" (unanswerable) lives on orthogonal axis [0, 0, 0, 1, ...] -> cosine ~0.0 < floor!
        let provider: Arc<dyn EmbeddingProvider> =
            Arc::new(MockEmbeddingProvider::new("mock-bge-m3", 8).with_concept_rules(vec![
                ("helsinki".to_owned(), vec![1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]),
                ("kiasma".to_owned(), vec![1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]),
                ("mars rover".to_owned(), vec![0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0]),
            ]));

        let mounts = vec![
            VaultMount {
                name: "notes".to_owned(),
                path: notes_dir.clone(),
            },
            VaultMount {
                name: "papers".to_owned(),
                path: papers_dir.clone(),
            },
        ];
        let shared = SharedVaultIndex::load_mounts(&mounts)
            .expect("load multi-root mounts")
            .with_embeddings(Some(EmbeddingRuntime::new(
                Arc::clone(&provider),
                Some(cache_dir.clone()),
                Some(0.45),
            )));

        // Sync embeddings (zero excluded notes should ever enter vector index).
        let report = shared.sync_embeddings_once().await.expect("sync embeddings");
        assert_eq!(report.notes_applied, 2, "only the 2 allowed notes may be embedded");
        assert!(report.total_chunks >= 3);
        assert!(shared.vector_chunk_count() >= 3);

        // 1. Zero-lexical-overlap query ("Which character visited Helsinki?") finds Kiasma span in `notes/chronicle.md`!
        let envelope = TunnelRequestEnvelope {
            rpc_id: "rpc-sem-1".to_owned(),
            request: TunnelRequest::SearchNotes {
                query: "Which character visited Helsinki?".to_owned(),
                prefix: Some("notes".to_owned()),
                tag: None,
                frontmatter: Vec::new(),
                as_of: None,
                as_of_field: None,
                strict_as_of: false,
                limit: Some(5),
                scope: TunnelScope::default(),
            },
        };
        let resp = shared.handle_envelope_async(envelope).await;
        match resp.payload {
            TunnelPayload::ToolResult(res) => {
                assert_eq!(res.metadata["engine"], "local_hybrid_bm25_vec");
                let hits = res.metadata["hits_detail"].as_array().expect("hits_detail array");
                assert_eq!(hits.len(), 1, "prefix='notes' must pre-filter out papers/ hit");
                assert_eq!(hits[0]["rel_path"], "notes/chronicle.md");
                let start_line = hits[0]["start_line"].as_u64().expect("start_line");
                let end_line = hits[0]["end_line"].as_u64().expect("end_line");
                // The needle line is line 41 (after 35 paragraphs + heading); span MUST pinpoint that section!
                assert!(
                    (38..=42).contains(&start_line) && (40..=44).contains(&end_line),
                    "expected winning semantic chunk span around L39-L41, got L{start_line}-L{end_line}"
                );
                assert!(
                    hits[0]["match_reasons"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|r| r == "semantic_chunk"),
                    "expected semantic_chunk match_reason"
                );
                assert!(
                    res.text_for_llm.contains("Kiasma contemporary art gallery"),
                    "snippet must propagate semantic chunk text, got:\n{}",
                    res.text_for_llm
                );
            }
            other => panic!("expected ToolResult, got {other:?}"),
        }

        // 2. MCP async search also returns `semantic_chunk` + `local_hybrid_bm25_vec` and respects prefix/tag pre-filtering.
        let mcp_res = shared
            .mcp_search_async("Helsinki museum", Some("papers"), Some("architecture"), Some(5))
            .await
            .expect("mcp_search_async");
        assert_eq!(mcp_res.engine, "local_hybrid_bm25_vec");
        assert_eq!(mcp_res.hits.len(), 1);
        assert_eq!(mcp_res.hits[0].file_path, "papers/nordic_architecture.md");
        assert!(mcp_res.hits[0].match_reasons.iter().any(|r| r == "semantic_chunk"));

        // 3. Unanswerable query ("Mars rover soil assay") is rejected by cosine floor -> 0 distractors pulled in!
        let unanswerable = shared
            .mcp_search_async("Mars rover soil assay", None, None, Some(5))
            .await
            .expect("unanswerable search");
        assert!(
            unanswerable.hits.is_empty(),
            "cosine floor must prevent unanswerable query from pulling distractors, got: {:?}",
            unanswerable.hits
        );

        // 4. Eviction: flipping `notes/chronicle.md` to `review_status: pending` immediately evicts its vectors on reload!
        std::fs::write(
            notes_dir.join("chronicle.md"),
            "---\nreview_status: pending\n---\n# Long Chronicle\n\nAlex toured Kiasma.\n",
        )
        .unwrap();
        assert!(shared.reload().expect("reload after pending gate"));
        let post_evict = shared
            .mcp_search_async("Helsinki", Some("notes"), None, Some(5))
            .await
            .expect("search after eviction");
        assert!(
            post_evict.hits.is_empty(),
            "evicted pending note MUST NOT appear in semantic search"
        );

        // 5. Graceful fallback when embedding server is unreachable: pure BM25 still answers lexical queries cleanly!
        let failing_provider: Arc<dyn EmbeddingProvider> =
            Arc::new(MockEmbeddingProvider::failing("mock-bge-m3", "connection refused"));
        // Keep existing vectors loaded by passing same model_id so query embedding actually attempts and fails.
        shared.set_embeddings(Some(EmbeddingRuntime::new(failing_provider, None, Some(0.45))));
        let fallback = shared
            .mcp_search_async("zinc pavilion", Some("papers"), None, Some(5))
            .await
            .expect("fallback search succeeds");
        assert_eq!(fallback.engine, "local_bm25_t2s");
        assert_eq!(fallback.hits.len(), 1);
        assert_eq!(fallback.hits[0].file_path, "papers/nordic_architecture.md");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn read_note_caps_single_mega_line_in_large_multiline_span_preserving_subsequent_lines() {
        let dir = std::env::temp_dir().join(format!(
            "kb_read_note_megaline_{}_{}",
            std::process::id(),
            Timestamp::now().as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mega_line = "Long unwrapped haystack sentence. ".repeat(1400); // ~47 KB
        let needle = "Actually, Stuart lives next to the European Central Bank.";
        let content = format!("# Chronicle\n\n## Observation Log\n{mega_line}\n{needle}\n");
        std::fs::write(dir.join("chronicle.md"), &content).unwrap();

        let index = LocalVaultIndex::load(&dir, false).expect("load vault");
        match index.execute(&TunnelRequest::ReadNote {
            rel_path: "chronicle.md".to_owned(),
            heading: Some("Observation Log".to_owned()),
            start_line: None,
            end_line: None,
            max_lines: 100,
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ReadNote(res) => {
                assert!(res.truncated, "expected truncated=true when mega-line is capped");
                assert!(
                    res.content.contains(needle),
                    "normal needle line after mega-line must remain verbatim"
                );
                assert!(
                    res.content.len() < 4096,
                    "capped multi-line read must stay compact, got {} bytes",
                    res.content.len()
                );
            }
            other => panic!("expected ReadNote, got {other:?}"),
        }

        // Single-line targeted read of line 5 returns exact verbatim needle with truncated=false.
        match index.execute(&TunnelRequest::ReadNote {
            rel_path: "chronicle.md".to_owned(),
            heading: None,
            start_line: Some(5),
            end_line: Some(5),
            max_lines: 100,
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ReadNote(res) => {
                assert!(!res.truncated);
                assert_eq!(res.content, needle);
            }
            other => panic!("expected ReadNote, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_semantic_chunk_window_suppresses_multiline_html_comment_interior() {
        let md = "\
# Notes
<!--
SECRET_DECOY_LINE_INSIDE_COMMENT
-->
Actual visible finding on line 5.
";
        let window = build_semantic_chunk_window(md, 0, 2, 5, Some("# Notes".to_owned()), &[])
            .expect("expected semantic window");
        assert!(!window.snippet.contains("SECRET_DECOY_LINE_INSIDE_COMMENT"));
        assert!(window.snippet.contains("Actual visible finding on line 5."));
        assert_eq!(window.match_line, 5);
    }

    struct DynamicDimsMockProvider {
        model_id: String,
        dims: usize,
        delay: Duration,
    }

    impl EmbeddingProvider for DynamicDimsMockProvider {
        fn model_id(&self) -> &str {
            &self.model_id
        }

        fn dims(&self) -> Option<usize> {
            None
        }

        fn embed_batch<'a>(
            &'a self,
            inputs: &'a [String],
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<Vec<Vec<f32>>>> + Send + 'a>> {
            let dims = self.dims;
            let delay = self.delay;
            Box::pin(async move {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                Ok(inputs
                    .iter()
                    .map(|_| {
                        let mut v = vec![0.0f32; dims];
                        v[0] = 1.0;
                        v
                    })
                    .collect())
            })
        }
    }

    #[tokio::test]
    async fn embeddings_prune_cache_on_delete_handle_dim_change_and_in_flight_disable() {
        let base = std::env::temp_dir().join(format!(
            "kb_hybrid_review_regressions_{}_{}",
            std::process::id(),
            Timestamp::now().as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let vault_dir = base.join("vault");
        let cache_dir = base.join("cache");
        std::fs::create_dir_all(&vault_dir).unwrap();
        std::fs::create_dir_all(&cache_dir).unwrap();

        let shared_body = "# Alpha\n\nIdentical body content for rename test.\n";
        std::fs::write(vault_dir.join("alpha.md"), shared_body).unwrap();
        std::fs::write(vault_dir.join("beta.md"), "# Beta\n\nSecond note to delete.\n").unwrap();

        let provider4: Arc<dyn EmbeddingProvider> = Arc::new(DynamicDimsMockProvider {
            model_id: "dynamic-model".to_owned(),
            dims: 4,
            delay: Duration::ZERO,
        });
        let index = SharedVaultIndex::load(&vault_dir)
            .expect("load vault")
            .with_embeddings(Some(EmbeddingRuntime::new(
                Arc::clone(&provider4),
                Some(cache_dir.clone()),
                Some(0.42),
            )));

        let r1 = index.sync_embeddings_once().await.expect("initial sync");
        assert_eq!(r1.notes_applied, 2);
        assert_eq!(r1.dims, 4);

        // 1. Deletion-only reload + sync prunes deleted note's hash from disk cache even with 0 pending notes.
        std::fs::remove_file(vault_dir.join("beta.md")).unwrap();
        assert!(index.reload().expect("reload after delete"));
        let r2 = index.sync_embeddings_once().await.expect("prune-only sync");
        assert_eq!(r2.notes_applied, 0);
        assert!(
            r2.cache_pruned >= 1,
            "expected deleted note hash to be pruned from disk cache"
        );
        let on_disk = VectorDiskCache::load(&cache_dir, "dynamic-model").expect("load pruned cache");
        assert_eq!(on_disk.len(), 1);

        // 2. Rename-to-reused-slot with identical content invalidates contextual path prefix and re-embeds.
        std::fs::remove_file(vault_dir.join("alpha.md")).unwrap();
        std::fs::write(vault_dir.join("renamed.md"), shared_body).unwrap();
        assert!(index.reload().expect("reload after rename"));
        let r3 = index.sync_embeddings_once().await.expect("sync after rename");
        assert_eq!(r3.notes_applied, 1, "renamed note in reused slot must re-embed");

        // 3. Dimensionality change behind same model_id (dims() == None) discards stale 4d cache and re-embeds at 8d.
        std::fs::write(vault_dir.join("gamma.md"), "# Gamma\n\nTriggers dim check.\n").unwrap();
        let provider8: Arc<dyn EmbeddingProvider> = Arc::new(DynamicDimsMockProvider {
            model_id: "dynamic-model".to_owned(),
            dims: 8,
            delay: Duration::ZERO,
        });
        let fresh_index = SharedVaultIndex::load(&vault_dir)
            .expect("reload fresh")
            .with_embeddings(Some(EmbeddingRuntime::new(
                provider8,
                Some(cache_dir.clone()),
                Some(0.42),
            )));
        let r4 = fresh_index.sync_embeddings_once().await.expect("sync with new dims");
        assert_eq!(r4.dims, 8);
        assert_eq!(r4.notes_applied, 2);
        let reloaded_cache = VectorDiskCache::load(&cache_dir, "dynamic-model").expect("reload 8d cache");
        assert_eq!(reloaded_cache.dims(), 8);
        assert_eq!(reloaded_cache.len(), 2);

        // 4. Disabling embeddings via `set_embeddings(None)` mid-flight prevents stale vectors from being applied.
        let slow_provider: Arc<dyn EmbeddingProvider> = Arc::new(DynamicDimsMockProvider {
            model_id: "slow-model".to_owned(),
            dims: 8,
            delay: Duration::from_millis(80),
        });
        let race_index = SharedVaultIndex::load(&vault_dir)
            .expect("load race vault")
            .with_embeddings(Some(EmbeddingRuntime::new(slow_provider, None, Some(0.42))));
        let race_clone = race_index.clone();
        let sync_task = tokio::spawn(async move { race_clone.sync_embeddings_once().await });
        tokio::time::sleep(Duration::from_millis(15)).await;
        race_index.set_embeddings(None);
        let race_report = sync_task.await.unwrap().expect("in-flight sync finished");
        assert_eq!(race_report.notes_applied, 0);
        assert_eq!(race_index.vector_chunk_count(), 0);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn embedding_runtime_selects_per_family_min_cosine_and_invalidates_e5_cache() {
        use crate::config::{AgentEmbeddingsConfig, EmbeddingPrefixMode};
        use crate::embeddings::{E5_DEFAULT_EMBEDDINGS_MIN_COSINE, HttpEmbeddingProvider, MockEmbeddingProvider};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // 1. Per-family default min_cosine in EmbeddingRuntime::new + explicit override preservation.
        let e5_mock: Arc<dyn EmbeddingProvider> =
            Arc::new(MockEmbeddingProvider::new("intfloat/multilingual-e5-small", 8));
        assert_eq!(
            EmbeddingRuntime::new(Arc::clone(&e5_mock), None, None).min_cosine,
            E5_DEFAULT_EMBEDDINGS_MIN_COSINE
        );
        assert_eq!(
            EmbeddingRuntime::new(Arc::clone(&e5_mock), None, Some(0.65)).min_cosine,
            0.65
        );

        let bge_mock: Arc<dyn EmbeddingProvider> = Arc::new(MockEmbeddingProvider::new("bge-m3", 8));
        assert_eq!(
            EmbeddingRuntime::new(Arc::clone(&bge_mock), None, None).min_cosine,
            DEFAULT_EMBEDDINGS_MIN_COSINE
        );
        assert_eq!(
            EmbeddingRuntime::new(Arc::clone(&bge_mock), None, Some(0.55)).min_cosine,
            0.55
        );

        // 2. End-to-end E5 cache invalidation + prefixing through SharedVaultIndex.
        let base = std::env::temp_dir().join(format!(
            "kb_e5_runtime_{}_{}",
            std::process::id(),
            Timestamp::now().as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let vault_dir = base.join("vault");
        let cache_dir = base.join("cache");
        std::fs::create_dir_all(&vault_dir).unwrap();
        std::fs::create_dir_all(&cache_dir).unwrap();

        let note_md = "# Nordic Guide\n\nKiasma contemporary art museum sits in Helsinki.\n";
        std::fs::write(vault_dir.join("nordic.md"), note_md).unwrap();

        // Seed a pre-kb-rag-116 unprefixed disk cache under the raw E5 model ID.
        let parsed = parse_markdown("nordic.md", note_md);
        let chunks = chunk_markdown_note(
            "nordic.md",
            &parsed.title,
            &parsed.normalized_markdown,
            parsed.frontmatter_end_line,
            &parsed.outline,
            ChunkingOptions::default(),
        );
        let mut legacy_cache = VectorDiskCache::new("intfloat/multilingual-e5-small", 4);
        for c in &chunks {
            legacy_cache.insert(c.chunk_blake3, quantize_unit_vector(&[0.0, 1.0, 0.0, 0.0]));
        }
        legacy_cache
            .save_atomic(&cache_dir, "intfloat/multilingual-e5-small")
            .expect("save legacy unprefixed E5 cache");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock e5 server");
        let addr = listener.local_addr().unwrap();
        let received = Arc::new(std::sync::Mutex::new(Vec::<Vec<String>>::new()));
        let received_srv = Arc::clone(&received);

        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let mut header_end: Option<usize> = None;
                let mut content_len: usize = 0;
                loop {
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if header_end.is_none()
                        && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        let end = pos + 4;
                        let headers = String::from_utf8_lossy(&raw[..end]);
                        content_len = headers
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim()
                                    .eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse().ok())?
                            })
                            .unwrap_or(0);
                        header_end = Some(end);
                    }
                    if let Some(end) = header_end
                        && raw.len() >= end + content_len
                    {
                        break;
                    }
                }
                let body_start = header_end.unwrap_or(raw.len());
                let body_end = (body_start + content_len).min(raw.len());
                let req_json: Value = serde_json::from_slice(&raw[body_start..body_end]).unwrap_or(json!({}));
                let inputs: Vec<String> = req_json["input"]
                    .as_array()
                    .map(|arr| arr.iter().filter_map(|v| v.as_str().map(ToOwned::to_owned)).collect())
                    .unwrap_or_default();
                let count = inputs.len();
                received_srv.lock().unwrap().push(inputs);
                let data: Vec<Value> = (0..count)
                    .map(|idx| json!({ "index": idx, "embedding": [1.0, 0.0, 0.0, 0.0] }))
                    .collect();
                let resp_body = json!({ "data": data }).to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let e5_provider: Arc<dyn EmbeddingProvider> = Arc::new(
            HttpEmbeddingProvider::new(&AgentEmbeddingsConfig {
                provider: "custom".to_owned(),
                base_url: format!("http://{addr}/v1"),
                model: "intfloat/multilingual-e5-small".to_owned(),
                api_key: String::new(),
                min_cosine: None,
                prefix_mode: None,
                idle_unload_secs: None,
            })
            .expect("build e5 http provider"),
        );

        let shared = SharedVaultIndex::load(&vault_dir)
            .expect("load vault")
            .with_embeddings(Some(EmbeddingRuntime::new(
                Arc::clone(&e5_provider),
                Some(cache_dir.clone()),
                None,
            )));

        let report = shared.sync_embeddings_once().await.expect("sync e5 embeddings");
        assert_eq!(
            report.cache_hits, 0,
            "legacy unprefixed E5 disk cache must not be reused for prefixed E5"
        );
        assert_eq!(report.freshly_embedded, chunks.len());
        assert!(
            VectorDiskCache::load(&cache_dir, "intfloat/multilingual-e5-small|prefix=e5").is_some(),
            "prefixed E5 disk cache must be persisted under distinct cache key"
        );

        let search = shared
            .mcp_search_async("Nordic contemporary gallery", None, None, Some(5))
            .await
            .expect("hybrid e5 search");
        assert_eq!(search.engine, "local_hybrid_bm25_vec");
        assert_eq!(search.hits.len(), 1);

        let _ = srv.await;
        let calls = received.lock().unwrap().clone();
        assert_eq!(calls.len(), 2);
        assert!(
            calls[0].iter().all(|s| s.starts_with("passage: ")),
            "all indexed chunks must be sent with E5 passage prefix, got {:?}",
            calls[0]
        );
        assert_eq!(calls[1], vec!["query: Nordic contemporary gallery".to_owned()]);

        // Switching prefix_mode on the same E5 model ID clears stale in-memory vectors immediately.
        let unprefixed_same_model: Arc<dyn EmbeddingProvider> = Arc::new(
            HttpEmbeddingProvider::new(&AgentEmbeddingsConfig {
                provider: "custom".to_owned(),
                base_url: format!("http://{addr}/v1"),
                model: "intfloat/multilingual-e5-small".to_owned(),
                api_key: String::new(),
                min_cosine: None,
                prefix_mode: Some(EmbeddingPrefixMode::None),
                idle_unload_secs: None,
            })
            .expect("build unprefixed same-model provider"),
        );
        shared.set_embeddings(Some(EmbeddingRuntime::new(
            unprefixed_same_model,
            Some(cache_dir),
            None,
        )));
        assert_eq!(
            shared.vector_chunk_count(),
            0,
            "switching prefix_mode on same model must evict incompatible in-memory vectors"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn search_notes_enforces_frontmatter_partition_and_as_of_version_valid_filtering_across_bm25_outlinks_and_ppr() {
        let base = std::env::temp_dir().join(format!(
            "kb_agent_search_partition_as_of_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(base.join("filings")).expect("mkdir filings");

        // Original 2024 10-K for AAPL: marked status: superseded *today* with superseded_at in 2025.
        // Links to both a 2024 peer memo (valid in 2024) and the 2025 amendment (future in 2024!).
        std::fs::write(
            base.join("filings/aapl_2024_10k.md"),
            "---\ncompany: AAPL\ndoc_type: 10-K\nstatus: superseded\nknown_at_ts: \"2024-02-15T21:14:00Z\"\nsuperseded_at: \"2025-03-01T16:30:00Z\"\n---\n# AAPL FY2023 10-K\nInventory reserve footnote details for WidgetX. See [[aapl_2024_note]] and [[aapl_2025_10ka]] and [[msft_2024_10k]].\n",
        )
        .expect("write aapl 2024");

        // Related 2024 AAPL note (connected via wikilink; should surface via PPR/outlinks at 2024-06-30).
        std::fs::write(
            base.join("filings/aapl_2024_note.md"),
            "---\ncompany: AAPL\ndoc_type: memo\nknown_at_ts: \"2024-03-01T10:00:00Z\"\n---\n# AAPL 2024 Supplier Audit\nFollow-up supplier capacity check linked from filing.\n",
        )
        .expect("write aapl 2024 note");

        // Restated 2025 10-K/A amendment for AAPL (future on 2024-06-30, authoritative on 2025-03-15).
        std::fs::write(
            base.join("filings/aapl_2025_10ka.md"),
            "---\ncompany: AAPL\ndoc_type: 10-K/A\nstatus: active\nknown_at_ts: \"2025-03-01T16:30:00Z\"\n---\n# AAPL FY2023 10-K/A Amendment\nRestated inventory reserve footnote details for WidgetX after audit adjustment.\n",
        )
        .expect("write aapl 2025");

        // Same query terms for MSFT in 2024 (must be excluded when partitioned by company=AAPL, even in PPR!).
        std::fs::write(
            base.join("filings/msft_2024_10k.md"),
            "---\ncompany: MSFT\ndoc_type: 10-K\nknown_at_ts: \"2024-02-20T12:00:00Z\"\n---\n# MSFT FY2023 10-K\nInventory reserve footnote details for WidgetX at Microsoft.\n",
        )
        .expect("write msft 2024");

        // Undated note (explicit as_of_field: known_at_ts must fail-closed and exclude it).
        std::fs::write(
            base.join("filings/aapl_undated.md"),
            "---\ncompany: AAPL\ndoc_type: 10-K\n---\n# AAPL Undated Draft\nInventory reserve footnote details for WidgetX without timestamp.\n",
        )
        .expect("write undated");

        let index = LocalVaultIndex::load(&base, false).expect("load index");
        let aapl_filter = vec![TunnelFrontmatterFilter {
            key: "company".to_owned(),
            op: "eq".to_owned(),
            value: Some(json!("AAPL")),
        }];

        // 1. Historical replay as_of 2024-06-30 with company=AAPL partition:
        //    - Returns aapl_2024_10k.md (valid on 2024-06-30 even though superseded in 2025)
        //    - Excludes aapl_2025_10ka.md (future), aapl_undated.md (missing known_at_ts), and msft_2024_10k.md (other company)
        //    - Neither outlinks nor PPR leak aapl_2025_10ka.md or msft_2024_10k.md!
        match index.execute(&TunnelRequest::SearchNotes {
            query: "inventory reserve WidgetX".to_owned(),
            prefix: Some("filings/".to_owned()),
            tag: None,
            frontmatter: aapl_filter.clone(),
            as_of: Some("2024-06-30".to_owned()),
            as_of_field: Some("known_at_ts".to_owned()),
            strict_as_of: false,
            limit: Some(10),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(res) => {
                let paths: Vec<&str> = res.metadata["paths"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(Value::as_str)
                    .collect();
                assert_eq!(paths, vec!["filings/aapl_2024_10k.md"]);
                assert!(
                    !res.text_for_llm.contains("aapl_2025_10ka.md"),
                    "future amendment leaked via hits/outlinks/PPR:\n{}",
                    res.text_for_llm
                );
                assert!(
                    !res.text_for_llm.contains("msft_2024_10k.md"),
                    "cross-company note leaked via hits/PPR:\n{}",
                    res.text_for_llm
                );
                assert!(
                    !res.text_for_llm.contains("aapl_undated.md"),
                    "undated note leaked under explicit as_of_field:\n{}",
                    res.text_for_llm
                );
                // Valid 2024 AAPL linked note remains visible in outlinks.
                assert!(
                    res.text_for_llm.contains("aapl_2024_note.md"),
                    "valid 2024 outlink should remain visible:\n{}",
                    res.text_for_llm
                );
                // Historical replay must NOT leak future `status=superseded` on a note superseded only in 2025.
                assert!(
                    !res.text_for_llm.contains("status=superseded"),
                    "historical replay leaked future status=superseded:\n{}",
                    res.text_for_llm
                );
            }
            other => panic!("expected ToolResult for 2024 replay, got {other:?}"),
        }

        // 2. Post-amendment replay as_of 2025-03-15 with company=AAPL:
        //    - Returns aapl_2025_10ka.md and excludes aapl_2024_10k.md (superseded_at <= 2025-03-15)!
        match index.execute(&TunnelRequest::SearchNotes {
            query: "inventory reserve WidgetX".to_owned(),
            prefix: Some("filings/".to_owned()),
            tag: None,
            frontmatter: aapl_filter.clone(),
            as_of: Some("2025-03-15".to_owned()),
            as_of_field: Some("known_at_ts".to_owned()),
            strict_as_of: false,
            limit: Some(10),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(res) => {
                let paths: Vec<&str> = res.metadata["paths"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(Value::as_str)
                    .collect();
                assert_eq!(paths, vec!["filings/aapl_2025_10ka.md"]);
                assert!(
                    !res.text_for_llm.contains("aapl_2024_10k.md"),
                    "superseded filing should be excluded after superseded_at:\n{}",
                    res.text_for_llm
                );
            }
            other => panic!("expected ToolResult for 2025 replay, got {other:?}"),
        }

        // 3. Invalid filter op, blank as_of/as_of_field, and as_of_field without as_of return invalid_args errors.
        match index.execute(&TunnelRequest::SearchNotes {
            query: "WidgetX".to_owned(),
            prefix: None,
            tag: None,
            frontmatter: vec![TunnelFrontmatterFilter {
                key: "company".to_owned(),
                op: "bogus_op".to_owned(),
                value: Some(json!("AAPL")),
            }],
            as_of: None,
            as_of_field: None,
            strict_as_of: false,
            limit: Some(5),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::Error(err) => assert_eq!(err.code, "invalid_args"),
            other => panic!("expected invalid_args for bogus_op, got {other:?}"),
        }

        match index.execute(&TunnelRequest::SearchNotes {
            query: "WidgetX".to_owned(),
            prefix: None,
            tag: None,
            frontmatter: Vec::new(),
            as_of: None,
            as_of_field: Some("known_at_ts".to_owned()),
            strict_as_of: false,
            limit: Some(5),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::Error(err) => assert_eq!(err.code, "invalid_args"),
            other => panic!("expected invalid_args for as_of_field without as_of, got {other:?}"),
        }

        match index.execute(&TunnelRequest::SearchNotes {
            query: "WidgetX".to_owned(),
            prefix: None,
            tag: None,
            frontmatter: Vec::new(),
            as_of: Some("   ".to_owned()),
            as_of_field: None,
            strict_as_of: false,
            limit: Some(5),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::Error(err) => assert_eq!(err.code, "invalid_args"),
            other => panic!("expected invalid_args for blank as_of, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn search_filters_cover_semantic_rrf_substring_fallback_2hop_ppr_bridges_and_status_ranking() {
        let base = std::env::temp_dir().join(format!(
            "kb_agent_search_full_paths_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(base.join("filings")).expect("mkdir filings");

        // 2024 AAPL seed note (approved) + identical-text draft note to confirm draft stays demoted under as_of.
        std::fs::write(
            base.join("filings/aapl_2024_approved.md"),
            "---\ncompany: AAPL\nstatus: approved\nknown_at_ts: \"2024-02-15T21:14:00Z\"\n---\n# AAPL Approved Memo\nMargin covenant review @@! See [[aapl_2024_hop1]] and [[aapl_2025_bridge]].\n",
        )
        .expect("write approved");
        std::fs::write(
            base.join("filings/aapl_2024_draft.md"),
            "---\ncompany: AAPL\nstatus: draft\nknown_at_ts: \"2024-02-15T21:14:00Z\"\n---\n# AAPL Draft Memo\nMargin covenant review.\n",
        )
        .expect("write draft");

        // Valid 2-hop AAPL 2024 chain: approved -> hop1 -> hop2 (hop2 should surface via PPR).
        std::fs::write(
            base.join("filings/aapl_2024_hop1.md"),
            "---\ncompany: AAPL\nknown_at_ts: \"2024-02-20T10:00:00Z\"\n---\n# AAPL Hop1\nLinked from approved memo; points to [[aapl_2024_hop2]].\n",
        )
        .expect("write hop1");
        std::fs::write(
            base.join("filings/aapl_2024_hop2.md"),
            "---\ncompany: AAPL\nknown_at_ts: \"2024-02-21T10:00:00Z\"\n---\n# AAPL Hop2\nDeep 2024 supplier detail reachable via 2024 hop1.\n",
        )
        .expect("write hop2");

        // Future 2025 bridge note linking to an otherwise-valid 2024 AAPL note (`aapl_2024_behind_future`):
        // at as_of=2024-06-30, PPR MUST NOT traverse through aapl_2025_bridge to reach aapl_2024_behind_future!
        std::fs::write(
            base.join("filings/aapl_2025_bridge.md"),
            "---\ncompany: AAPL\nknown_at_ts: \"2025-02-01T10:00:00Z\"\n---\n# AAPL 2025 Future Bridge\nFuture note @@! linking to [[aapl_2024_behind_future]] and back to [[aapl_2024_approved]].\n",
        )
        .expect("write future bridge");
        std::fs::write(
            base.join("filings/aapl_2024_behind_future.md"),
            "---\ncompany: AAPL\nknown_at_ts: \"2024-02-22T10:00:00Z\"\n---\n# AAPL Hidden Behind Future Bridge\nOnly linked from the 2025 bridge note.\n",
        )
        .expect("write behind future");

        // Future backlinker pointing into aapl_2024_approved (must not surface via backlink PPR).
        std::fs::write(
            base.join("filings/aapl_2025_backlinker.md"),
            "---\ncompany: AAPL\nknown_at_ts: \"2025-03-01T10:00:00Z\"\n---\n# AAPL 2025 Backlinker\nRetrospective commentary on [[aapl_2024_approved]].\n",
        )
        .expect("write backlinker");

        // Cross-company 2024 MSFT note with identical substring token `@@!`.
        std::fs::write(
            base.join("filings/msft_2024.md"),
            "---\ncompany: MSFT\nknown_at_ts: \"2024-02-15T21:14:00Z\"\n---\n# MSFT 2024\nCross-company covenant note @@! referencing [[aapl_2024_approved]].\n",
        )
        .expect("write msft");

        let mut index = LocalVaultIndex::load(&base, false).expect("load index");
        let aapl_filter = vec![TunnelFrontmatterFilter {
            key: "company".to_owned(),
            op: "eq".to_owned(),
            value: Some(json!("AAPL")),
        }];

        // A. Status ranking + 2-hop/backlink PPR isolation under as_of=2024-06-30:
        match index.execute(&TunnelRequest::SearchNotes {
            query: "Margin covenant review".to_owned(),
            prefix: Some("filings/".to_owned()),
            tag: None,
            frontmatter: aapl_filter.clone(),
            as_of: Some("2024-06-30".to_owned()),
            as_of_field: Some("known_at_ts".to_owned()),
            strict_as_of: false,
            limit: Some(10),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(res) => {
                let paths: Vec<&str> = res.metadata["paths"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(Value::as_str)
                    .collect();
                assert_eq!(
                    paths,
                    vec!["filings/aapl_2024_approved.md", "filings/aapl_2024_draft.md"],
                    "approved note must outrank draft note under as_of replay"
                );
                assert!(
                    res.text_for_llm.contains("aapl_2024_hop2.md"),
                    "valid 2-hop 2024 PPR neighbor should surface:\n{}",
                    res.text_for_llm
                );
                assert!(
                    !res.text_for_llm.contains("aapl_2025_bridge.md")
                        && !res.text_for_llm.contains("aapl_2025_backlinker.md")
                        && !res.text_for_llm.contains("aapl_2024_behind_future.md")
                        && !res.text_for_llm.contains("msft_2024.md"),
                    "future bridge, future backlinker, 2-hop node behind future bridge, and MSFT note must NOT leak:\n{}",
                    res.text_for_llm
                );
            }
            other => panic!("expected ToolResult for 2-hop PPR/status test, got {other:?}"),
        }

        // B. Substring fallback (`@@!` produces zero BM25 tokens, forcing `local_substring_fallback`):
        match index.execute(&TunnelRequest::SearchNotes {
            query: "@@!".to_owned(),
            prefix: Some("filings/".to_owned()),
            tag: None,
            frontmatter: aapl_filter.clone(),
            as_of: Some("2024-06-30".to_owned()),
            as_of_field: Some("known_at_ts".to_owned()),
            strict_as_of: false,
            limit: Some(10),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(res) => {
                assert_eq!(res.metadata["engine"], json!("local_substring_fallback"));
                let paths: Vec<&str> = res.metadata["paths"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(Value::as_str)
                    .collect();
                assert_eq!(paths, vec!["filings/aapl_2024_approved.md"]);
            }
            other => panic!("expected ToolResult for substring fallback test, got {other:?}"),
        }

        // C. Pre-filtered semantic embeddings + RRF (`local_hybrid_bm25_vec`):
        // Give future `aapl_2025_bridge.md` and out-of-partition `msft_2024.md` cosine 1.0 with the
        // query vector `[1.0, 0.0]`, and `aapl_2024_approved.md` cosine ~0.89; assert ONLY the valid
        // 2024 AAPL note is returned and engine is `local_hybrid_bm25_vec`.
        index.vector_index.model_id = "test-emb".to_owned();
        index.vector_index.dims = 2;
        for (rel_path, raw_vec) in [
            ("filings/aapl_2025_bridge.md", [1.0_f32, 0.0_f32]),
            ("filings/msft_2024.md", [1.0_f32, 0.0_f32]),
            ("filings/aapl_2024_approved.md", [0.894_427_2_f32, 0.447_213_6_f32]),
        ] {
            let FileRef::Note(slot) = index.path_to_ref[rel_path] else {
                panic!("missing slot for {rel_path}");
            };
            let qv = quantize_unit_vector(&raw_vec);
            index.vector_index.entries.push(VectorChunkEntry {
                note_slot: slot,
                chunk_blake3: [0u8; 32],
                start_line: 1,
                end_line: 2,
                heading_path: None,
                scale: qv.scale,
            });
            index.vector_index.vectors.extend_from_slice(&qv.values);
        }
        let query_vec = [1.0_f32, 0.0_f32];
        match index.execute_with_query_embedding(
            &TunnelRequest::SearchNotes {
                query: "semantic query without lexical overlap".to_owned(),
                prefix: Some("filings/".to_owned()),
                tag: None,
                frontmatter: aapl_filter,
                as_of: Some("2024-06-30".to_owned()),
                as_of_field: Some("known_at_ts".to_owned()),
                strict_as_of: false,
                limit: Some(10),
                scope: TunnelScope::default(),
            },
            Some(&query_vec),
            0.5,
        ) {
            TunnelPayload::ToolResult(res) => {
                assert_eq!(res.metadata["engine"], json!("local_hybrid_bm25_vec"));
                let paths: Vec<&str> = res.metadata["paths"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(Value::as_str)
                    .collect();
                assert_eq!(
                    paths,
                    vec!["filings/aapl_2024_approved.md"],
                    "semantic vector index must pre-filter future and out-of-partition chunks before top-K/RRF"
                );
            }
            other => panic!("expected ToolResult for semantic RRF filter test, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn search_notes_echoes_filters_applied_metadata_only_when_filters_are_active() {
        let base = std::env::temp_dir().join(format!(
            "kb_rag_search_filters_ack_test_{}_{}",
            std::process::id(),
            Timestamp::now().as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join(".obsidian")).unwrap();
        std::fs::write(
            base.join("aapl_2024.md"),
            "---\ncompany: AAPL\nknown_at_ts: 2024-05-01\n---\n# AAPL 2024\nLiquidity schedule.\n",
        )
        .unwrap();
        std::fs::write(
            base.join("aapl_2025.md"),
            "---\ncompany: AAPL\nknown_at_ts: 2025-05-01\n---\n# AAPL 2025\nLiquidity schedule.\n",
        )
        .unwrap();

        let index = LocalVaultIndex::load(&base, false).expect("load index");

        // Unfiltered search omits filters_applied.
        match index.execute(&TunnelRequest::SearchNotes {
            query: "liquidity".to_owned(),
            prefix: None,
            tag: None,
            frontmatter: Vec::new(),
            as_of: None,
            as_of_field: None,
            strict_as_of: false,
            limit: Some(10),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(res) => {
                assert!(!res.has_search_filters_applied());
                assert!(res.metadata.get(SEARCH_FILTERS_APPLIED_METADATA_KEY).is_none());
            }
            other => panic!("expected ToolResult, got {other:?}"),
        }

        // Frontmatter-filtered search (with hits) echoes filters_applied: true.
        match index.execute(&TunnelRequest::SearchNotes {
            query: "liquidity".to_owned(),
            prefix: None,
            tag: None,
            frontmatter: vec![TunnelFrontmatterFilter {
                key: "company".to_owned(),
                op: "eq".to_owned(),
                value: Some(json!("AAPL")),
            }],
            as_of: None,
            as_of_field: None,
            strict_as_of: false,
            limit: Some(10),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(res) => {
                assert!(res.has_search_filters_applied());
                assert_eq!(res.hit_count, 2);
            }
            other => panic!("expected ToolResult, got {other:?}"),
        }

        // Frontmatter-filtered search with ZERO hits still echoes filters_applied: true.
        match index.execute(&TunnelRequest::SearchNotes {
            query: "liquidity".to_owned(),
            prefix: None,
            tag: None,
            frontmatter: vec![TunnelFrontmatterFilter {
                key: "company".to_owned(),
                op: "eq".to_owned(),
                value: Some(json!("NVDA")),
            }],
            as_of: None,
            as_of_field: None,
            strict_as_of: false,
            limit: Some(10),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(res) => {
                assert!(res.has_search_filters_applied());
                assert_eq!(res.hit_count, 0);
            }
            other => panic!("expected ToolResult, got {other:?}"),
        }

        // Point-in-time as_of search echoes filters_applied: true and excludes future notes.
        match index.execute(&TunnelRequest::SearchNotes {
            query: "liquidity".to_owned(),
            prefix: None,
            tag: None,
            frontmatter: Vec::new(),
            as_of: Some("2024-12-31".to_owned()),
            as_of_field: Some("known_at_ts".to_owned()),
            strict_as_of: false,
            limit: Some(10),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(res) => {
                assert!(res.has_search_filters_applied());
                assert_eq!(res.metadata["paths"], json!(["aapl_2024.md"]));
            }
            other => panic!("expected ToolResult, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn non_obsidian_standard_markdown_and_pandoc_citations_activate_hipporag_ppr_and_outlinks() {
        let base = std::env::temp_dir().join(format!("kb-rag-std-md-ppr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("docs")).unwrap();
        std::fs::create_dir_all(base.join("research")).unwrap();
        std::fs::create_dir_all(base.join("sources/youtube")).unwrap();

        // Zero Obsidian `[[wikilinks]]` anywhere in this repo — purely standard Markdown links + Pandoc citations.
        std::fs::write(
            base.join("docs/overview.md"),
            "# Semiconductor Thesis\n\
             Unique anchor query token: WAFER_SYNTHESIS_901.\n\
             See [Valuation Model](../research/valuation.md#dcf-assumptions) and primary sources [@smith2024; @unmatched_bib_key].\n\
             External ref [SEC](https://www.sec.gov/edgar.md) and email [contact analyst@firm.com].\n",
        )
        .unwrap();
        std::fs::write(
            base.join("research/valuation.md"),
            "# Valuation Analysis\n\
             Discounted cash flow bridge linking to [Capex Schedule](./capex_schedule.md) and [Overview](../docs/overview.md).\n",
        )
        .unwrap();
        std::fs::write(
            base.join("research/capex_schedule.md"),
            "# Capex Schedule\n\
             2-hop downstream fab spending breakdown.\n",
        )
        .unwrap();
        std::fs::write(
            base.join("sources/youtube/smith2024.md"),
            "# Smith 2024 Keynote\n\
             Transcript summary referencing [Key Takeaways](../../research/key_takeaways.md#summary).\n",
        )
        .unwrap();
        std::fs::write(
            base.join("research/key_takeaways.md"),
            "# Key Takeaways\n\
             2-hop insights reachable via Pandoc citation -> relative Markdown link.\n",
        )
        .unwrap();
        // Backlink-connected Markdown bridge (not shown in forward `outlinks:`, so surfaced via `SearchNotes` PPR).
        std::fs::write(
            base.join("research/peer_review.md"),
            "# Peer Review\n\
             Critiques [Thesis Overview](../docs/overview.md) and cites [Appendix](./peer_appendix.md).\n",
        )
        .unwrap();
        std::fs::write(
            base.join("research/peer_appendix.md"),
            "# Peer Appendix\n\
             2-hop note behind backlink bridge.\n",
        )
        .unwrap();

        let mut index = LocalVaultIndex::load(&base, false).expect("load standard markdown repo");

        // 1. vault_status counts resolved Markdown + Pandoc links without flagging external BibTeX keys as dangling.
        let status = index.mcp_status();
        assert_eq!(status.link_count, 7, "expected 7 resolved non-wikilink edges");
        assert_eq!(
            index.dangling_links, 0,
            "unmatched Pandoc citation keys must not be counted as dangling links"
        );

        // 2. MCP search activates HippoRAG PPR (`related_via_wikilinks`) across both 1-hop and 2-hop notes.
        let mcp_res = index
            .mcp_search("WAFER_SYNTHESIS_901", None, None, Some(5))
            .expect("mcp_search on standard markdown repo");
        assert_eq!(mcp_res.hits.len(), 1);
        assert_eq!(mcp_res.hits[0].file_path, "docs/overview.md");
        assert_eq!(
            mcp_res.hits[0].outlinks,
            vec![
                "research/valuation.md -> research/capex_schedule.md".to_owned(),
                "sources/youtube/smith2024.md -> research/key_takeaways.md".to_owned(),
            ],
            "expected expanded Markdown + Pandoc outlink chains: {:?}",
            mcp_res.hits[0].outlinks
        );
        let related_paths: Vec<&str> = mcp_res
            .related_via_wikilinks
            .iter()
            .map(|r| r.file_path.as_str())
            .collect();
        for expected in [
            "research/valuation.md",
            "sources/youtube/smith2024.md",
            "research/peer_review.md",
            "research/capex_schedule.md",
            "research/key_takeaways.md",
        ] {
            assert!(
                related_paths.contains(&expected),
                "expected HippoRAG PPR hit `{expected}`, got: {related_paths:?}"
            );
        }

        // 3. Tunnel SearchNotes surfaces forward chains in `outlinks:` and backlink-bridge notes in `ppr_related`.
        match index.execute(&TunnelRequest::SearchNotes {
            query: "WAFER_SYNTHESIS_901".to_owned(),
            prefix: None,
            tag: None,
            frontmatter: Vec::new(),
            as_of: None,
            as_of_field: None,
            strict_as_of: false,
            limit: Some(5),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(res) => {
                assert!(
                    res.text_for_llm
                        .contains("outlinks: [research/valuation.md -> research/capex_schedule.md, sources/youtube/smith2024.md -> research/key_takeaways.md]"),
                    "expected expanded Markdown + Pandoc outlinks hint in SearchNotes:\n{}",
                    res.text_for_llm
                );
                let ppr = res.metadata["ppr_related"].as_array().expect("ppr_related array");
                let ppr_paths: Vec<&str> = ppr.iter().filter_map(|v| v["rel_path"].as_str()).collect();
                assert!(
                    ppr_paths.contains(&"research/peer_review.md"),
                    "expected backlink-bridge Markdown PPR hit: {ppr_paths:?}"
                );
                assert!(
                    ppr_paths.contains(&"research/peer_appendix.md"),
                    "expected 2-hop backlink-bridge Markdown PPR hit: {ppr_paths:?}"
                );
            }
            other => panic!("expected ToolResult, got {other:?}"),
        }

        match index.execute(&TunnelRequest::ReadNote {
            rel_path: "docs/overview.md".to_owned(),
            heading: None,
            start_line: Some(1),
            end_line: Some(20),
            max_lines: 100,
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ReadNote(note) => {
                assert!(note.outlinks.iter().any(|o| {
                    o.resolved_path.as_deref() == Some("research/valuation.md")
                        && o.anchor.as_deref() == Some("dcf-assumptions")
                }));
                assert!(note.outlinks.iter().any(|o| {
                    o.resolved_path.as_deref() == Some("sources/youtube/smith2024.md") && o.anchor.is_none()
                }));
            }
            other => panic!("expected ReadNote, got {other:?}"),
        }

        // 4. In-place edit removing Pandoc citation and Markdown link cleanly updates counts & backlinks.
        std::fs::write(
            base.join("docs/overview.md"),
            "# Semiconductor Thesis\nWAFER_SYNTHESIS_901.\nOnly external [@unmatched_bib_key].\n",
        )
        .unwrap();
        assert!(index.reload().expect("reload after edit"));
        assert_eq!(index.mcp_status().link_count, 5);
        assert_eq!(index.dangling_links, 0);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn multi_mount_resolves_relative_markdown_cross_links_and_pandoc_citations_safely() {
        let base = std::env::temp_dir().join(format!("kb-rag-multimount-md-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let docs_dir = base.join("docs_repo");
        let research_dir = base.join("research_repo");
        std::fs::create_dir_all(docs_dir.join("deep")).unwrap();
        std::fs::create_dir_all(research_dir.join("sources")).unwrap();

        std::fs::write(
            docs_dir.join("index.md"),
            "# Docs Index\n\
             QUANTUMFOOBAR777.\n\
             Same mount [Guide](./guide.md#intro) and mount-root [MountRoot](/README.md).\n\
             Cross mount [Thesis](../research/thesis.md#model).\n\
             Escaped mount [Orphan](../secret.md) and [TooFar](../../outside.md).\n\
             Citations: [@shared_stem; @unique_source; @external_only].\n",
        )
        .unwrap();
        std::fs::write(docs_dir.join("README.md"), "# Docs README\nMount root file.\n").unwrap();
        std::fs::write(docs_dir.join("guide.md"), "# Guide\nSame-mount guide.\n").unwrap();
        std::fs::write(
            docs_dir.join("shared_stem.md"),
            "# Docs Shared Stem\nPrefer same-mount stem.\n",
        )
        .unwrap();
        std::fs::write(
            docs_dir.join("deep/secret.md"),
            "# Nested Secret\nMust NOT be matched by escaped `../secret.md`.\n",
        )
        .unwrap();

        std::fs::write(
            research_dir.join("thesis.md"),
            "# Research Thesis\nBack to [Docs](../docs/guide.md) and source [Video](./sources/unique_source.md).\n",
        )
        .unwrap();
        std::fs::write(
            research_dir.join("shared_stem.md"),
            "# Research Shared Stem\nOther mount stem.\n",
        )
        .unwrap();
        std::fs::write(
            research_dir.join("sources/unique_source.md"),
            "# Unique Source\nCross-mount Pandoc citation target.\n",
        )
        .unwrap();

        let mounts = vec![
            VaultMount {
                name: "docs".to_owned(),
                path: docs_dir.clone(),
            },
            VaultMount {
                name: "research".to_owned(),
                path: research_dir.clone(),
            },
        ];

        let index = LocalVaultIndex::load_mounts(&mounts, false).expect("load multi-mount standard markdown vaults");

        match index.execute(&TunnelRequest::GetLinks {
            rel_path: "docs/index.md".to_owned(),
            direction: "outlinks".to_owned(),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(res) => {
                let out: Vec<&str> = res.metadata["outlinks"]
                    .as_array()
                    .expect("outlinks array")
                    .iter()
                    .map(|v| v.as_str().unwrap())
                    .collect();
                assert_eq!(
                    out,
                    vec![
                        "docs/guide.md",
                        "docs/README.md",
                        "research/thesis.md",
                        "docs/shared_stem.md",
                        "research/sources/unique_source.md",
                    ],
                    "expected same-mount relative, mount-root `/README.md`, cross-mount ../, same-mount citation preference, and cross-mount citation fallback; got {out:?}"
                );
                assert!(
                    !out.contains(&"docs/deep/secret.md"),
                    "escaped `../secret.md` must never resolve to nested `docs/deep/secret.md`"
                );
            }
            other => panic!("expected ToolResult, got {other:?}"),
        }

        // Cross-mount HippoRAG PPR activates from `docs/index.md` into `research/` notes.
        let mcp_res = index
            .mcp_search("QUANTUMFOOBAR777", None, None, Some(5))
            .expect("multi-mount mcp_search");
        let related_paths: Vec<&str> = mcp_res
            .related_via_wikilinks
            .iter()
            .map(|r| r.file_path.as_str())
            .collect();
        assert!(
            related_paths.contains(&"research/thesis.md"),
            "expected cross-mount PPR hit research/thesis.md, got: {related_paths:?}"
        );
        assert!(
            related_paths.contains(&"research/sources/unique_source.md"),
            "expected cross-mount citation PPR hit research/sources/unique_source.md, got: {related_paths:?}"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn as_of_matches_year_and_upload_date_with_fresh_mtime_and_strict_pit_excludes_undated_notes() {
        let base = std::env::temp_dir().join(format!("kb_agent_as_of_year_strict_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("create temp vault");

        // Freshly written files simulate a git clone whose filesystem mtime is "today" (e.g. 2026).
        std::fs::write(
            base.join("paper_2017.md"),
            "---\ntitle: Momentum Factor Paper\nyear: 2017\n---\n# Momentum Factor Paper\nFactor alpha persistence across regimes. Related: [[undated_memo]].\n",
        )
        .expect("write paper_2017");
        std::fs::write(
            base.join("paper_2022.md"),
            "---\ntitle: Post-2020 Factor Paper\nyear: 2022\n---\n# Post-2020 Factor Paper\nFactor alpha persistence in post-2020 regimes.\n",
        )
        .expect("write paper_2022");
        std::fs::write(
            base.join("video_2018.md"),
            "---\ntitle: Conference Talk\nupload_date: \"2018-05-10\"\ncreated: \"2026-12-18\"\n---\n# Conference Talk\nFactor alpha persistence lecture notes.\n",
        )
        .expect("write video_2018");
        std::fs::write(
            base.join("undated_memo.md"),
            "# Undated Memo\nFactor alpha persistence scratchpad with no frontmatter timestamp.\n",
        )
        .expect("write undated_memo");

        let mut index = LocalVaultIndex::load(&base, false).expect("load index");

        // 1. Default `as_of='2018-12-31'` (no explicit `as_of_field`) finds `year: 2017` and
        //    `upload_date: 2018-05-10` notes despite fresh filesystem mtime, excluding 2022 & undated.
        match index.execute(&TunnelRequest::SearchNotes {
            query: "Factor alpha persistence".to_owned(),
            prefix: None,
            tag: None,
            frontmatter: Vec::new(),
            as_of: Some("2018-12-31".to_owned()),
            as_of_field: None,
            strict_as_of: false,
            limit: Some(10),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(res) => {
                assert!(res.has_search_filters_applied());
                let paths: Vec<&str> = res.metadata["paths"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(Value::as_str)
                    .collect();
                assert!(
                    paths.contains(&"paper_2017.md"),
                    "expected paper_2017.md, got {paths:?}"
                );
                assert!(
                    paths.contains(&"video_2018.md"),
                    "expected video_2018.md, got {paths:?}"
                );
                assert!(!paths.contains(&"paper_2022.md"), "future 2022 paper leaked: {paths:?}");
                assert!(!paths.contains(&"undated_memo.md"), "undated note leaked: {paths:?}");
                assert!(!res.text_for_llm.contains("undated_memo.md"));
            }
            other => panic!("expected ToolResult, got {other:?}"),
        }

        // 2. With a future cutoff (2099-01-01), default mode falls back to mtime and includes undated_memo.md,
        //    while per-request `strict_as_of: true` fails closed and excludes undated_memo.md from both hits & PPR.
        match index.execute(&TunnelRequest::SearchNotes {
            query: "Factor alpha persistence".to_owned(),
            prefix: None,
            tag: None,
            frontmatter: Vec::new(),
            as_of: Some("2099-01-01".to_owned()),
            as_of_field: None,
            strict_as_of: false,
            limit: Some(10),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(res) => {
                assert!(
                    res.text_for_llm.contains("undated_memo.md"),
                    "default mode should preserve mtime fallback for undated notes"
                );
            }
            other => panic!("expected ToolResult, got {other:?}"),
        }

        match index.execute(&TunnelRequest::SearchNotes {
            query: "Factor alpha persistence".to_owned(),
            prefix: None,
            tag: None,
            frontmatter: Vec::new(),
            as_of: Some("2099-01-01".to_owned()),
            as_of_field: None,
            strict_as_of: true,
            limit: Some(10),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(res) => {
                assert!(res.has_search_filters_applied());
                assert!(res.text_for_llm.contains("paper_2017.md"));
                assert!(res.text_for_llm.contains("video_2018.md"));
                assert!(res.text_for_llm.contains("paper_2022.md"));
                assert!(
                    !res.text_for_llm.contains("undated_memo.md"),
                    "strict_as_of leaked undated note into hits/outlinks/PPR:\n{}",
                    res.text_for_llm
                );
            }
            other => panic!("expected ToolResult, got {other:?}"),
        }

        // 3. Index-level `--as-of-no-mtime-fallback` mode preserves normal non-as_of search,
        //    enforces strict PIT when `as_of` is supplied, rejects explicit mtime `as_of_field`,
        //    and survives `reload()`.
        index.set_as_of_no_mtime_fallback(true);
        assert!(index.as_of_no_mtime_fallback());
        let _ = index.reload().expect("reload preserves flag");
        assert!(index.as_of_no_mtime_fallback());

        match index.execute(&TunnelRequest::SearchNotes {
            query: "Factor alpha persistence".to_owned(),
            prefix: None,
            tag: None,
            frontmatter: Vec::new(),
            as_of: None,
            as_of_field: None,
            strict_as_of: false,
            limit: Some(10),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(res) => {
                assert!(
                    res.text_for_llm.contains("undated_memo.md"),
                    "non-as_of search must still return undated notes under --as-of-no-mtime-fallback"
                );
            }
            other => panic!("expected ToolResult, got {other:?}"),
        }

        match index.execute(&TunnelRequest::SearchNotes {
            query: "Factor alpha persistence".to_owned(),
            prefix: None,
            tag: None,
            frontmatter: Vec::new(),
            as_of: Some("2099-01-01".to_owned()),
            as_of_field: None,
            strict_as_of: false,
            limit: Some(10),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(res) => {
                assert!(
                    !res.text_for_llm.contains("undated_memo.md"),
                    "index-level --as-of-no-mtime-fallback must exclude undated note"
                );
                assert!(res.text_for_llm.contains("paper_2017.md"));
            }
            other => panic!("expected ToolResult, got {other:?}"),
        }

        match index.execute(&TunnelRequest::SearchNotes {
            query: "Factor alpha persistence".to_owned(),
            prefix: None,
            tag: None,
            frontmatter: Vec::new(),
            as_of: Some("2099-01-01".to_owned()),
            as_of_field: Some("mtime".to_owned()),
            strict_as_of: false,
            limit: Some(10),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::Error(err) => assert_eq!(err.code, "invalid_args"),
            other => panic!("expected invalid_args for mtime as_of_field under strict index mode, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn search_notes_exact_atomic_identifier_cr_019_precision_avoids_subpart_and_2019_flood() {
        let dir = std::env::temp_dir().join(format!(
            "kb-agent-atomic-id-precision-{}-{}",
            std::process::id(),
            Timestamp::now().as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("_templates")).expect("create templates");
        std::fs::create_dir_all(dir.join("research")).expect("create research");
        std::fs::write(dir.join(".kb-rag-vault"), "test\n").expect("write sentinel");

        // Exactly 2 notes contain CR-019.
        std::fs::write(
            dir.join("research/CLOSED_ROUTES.md"),
            "---\ntitle: Closed Routes\nstatus: active\n---\n# Closed Routes\n\n## 2019 Context\nHistorical baseline.\n\n## CR-019\nCR-019 closed the levered FX carry route after backtest failure.\n",
        )
        .expect("write closed routes");
        std::fs::write(
            dir.join("research/CONSTRAINTS.md"),
            "---\ntitle: Portfolio Constraints\nstatus: active\n---\n# Portfolio Constraints\n\nEnforce CR-019 and jp_new_nisa eligibility rules on all sleeves.\n",
        )
        .expect("write constraints");

        // 12 unrelated notes containing CR-001..CR-012, '2019' headings, 'CR-XXX' template, and 'new'/'nisa'/'floor'.
        for i in 1..=10 {
            std::fs::write(
                dir.join(format!("research/note-{i:02}.md")),
                format!(
                    "---\ntitle: Review {i:02}\nstatus: active\n---\n# Review {i:02}\n\n## 2019 Annual Review\nSee CR-{i:03} for unrelated credit analysis and new floor pricing.\n"
                ),
            )
            .expect("write decoy");
        }
        std::fs::write(
            dir.join("_templates/analyst-memo.md"),
            "---\ntitle: Analyst Memo Template\n---\n# Template\n\nReference: CR-XXX\n",
        )
        .expect("write template");
        std::fs::write(
            dir.join("research/nisa-overview.md"),
            "---\ntitle: NISA Overview\nstatus: active\n---\n# NISA Overview\n\nJapan launched new NISA tax-free investment accounts.\n",
        )
        .expect("write nisa overview");

        let index = LocalVaultIndex::load(&dir, false).expect("load index");

        // 1. Querying CR-019 returns ONLY the 2 notes containing CR-019 (zero OR-flood from CR-001..CR-010/CR-XXX).
        let mcp_cr = index
            .mcp_search("CR-019", None, None, Some(20))
            .expect("mcp search CR-019");
        assert_eq!(
            mcp_cr.total_matches,
            2,
            "CR-019 must match only the 2 verbatim notes, got: {:?}",
            mcp_cr.hits.iter().map(|h| &h.file_path).collect::<Vec<_>>()
        );
        let cr_paths: HashSet<&str> = mcp_cr.hits.iter().map(|h| h.file_path.as_str()).collect();
        assert!(cr_paths.contains("research/CLOSED_ROUTES.md"));
        assert!(cr_paths.contains("research/CONSTRAINTS.md"));

        // Heading "2019 Context" must NOT falsely match "019" sub-token.
        let closed_hit = mcp_cr
            .hits
            .iter()
            .find(|h| h.file_path == "research/CLOSED_ROUTES.md")
            .expect("CLOSED_ROUTES hit");
        assert!(
            !closed_hit.matched_headings.iter().any(|h| h.contains("2019")),
            "'2019' heading must not false-match CR-019: {:?}",
            closed_hit.matched_headings
        );
        assert!(
            closed_hit.matched_headings.iter().any(|h| h.contains("CR-019")),
            "expected CR-019 heading match: {:?}",
            closed_hit.matched_headings
        );

        // Tunnel SearchNotes shares the exact same precision.
        match index.execute(&TunnelRequest::SearchNotes {
            query: "CR-019".to_owned(),
            prefix: None,
            tag: None,
            frontmatter: Vec::new(),
            as_of: None,
            as_of_field: None,
            strict_as_of: false,
            limit: Some(20),
            scope: TunnelScope::default(),
        }) {
            TunnelPayload::ToolResult(res) => {
                assert_eq!(res.hit_count, 2, "got:\n{}", res.text_for_llm);
            }
            other => panic!("expected ToolResult, got {other:?}"),
        }

        // 2. Querying jp_new_nisa matches ONLY CONSTRAINTS.md (not nisa-overview.md with separate 'new'+'nisa').
        let mcp_nisa_id = index
            .mcp_search("jp_new_nisa", None, None, Some(10))
            .expect("mcp search jp_new_nisa");
        assert_eq!(mcp_nisa_id.total_matches, 1);
        assert_eq!(mcp_nisa_id.hits[0].file_path, "research/CONSTRAINTS.md");

        // 3. Sub-tokens remain indexed: querying bare "nisa" still recalls BOTH nisa-overview.md and CONSTRAINTS.md.
        let mcp_nisa_sub = index.mcp_search("nisa", None, None, Some(10)).expect("mcp search nisa");
        let nisa_paths: HashSet<&str> = mcp_nisa_sub.hits.iter().map(|h| h.file_path.as_str()).collect();
        assert!(nisa_paths.contains("research/CONSTRAINTS.md"));
        assert!(nisa_paths.contains("research/nisa-overview.md"));

        // 4. Filtered CR-019 search into a folder that only has CR-0190 / XCR-019 must abstain (not leak via substring fallback).
        std::fs::create_dir_all(dir.join("filtered")).expect("create filtered");
        std::fs::write(
            dir.join("filtered/superstring.md"),
            "# Superstring Decoy\nSee CR-0190 and XCR-019.\n",
        )
        .expect("write superstring decoy");
        let index2 = LocalVaultIndex::load(&dir, false).expect("reload index with filtered folder");
        let filtered_cr = index2
            .mcp_search("CR-019", Some("filtered/"), None, Some(10))
            .expect("filtered CR-019 search");
        assert_eq!(
            filtered_cr.total_matches,
            0,
            "filtered CR-019 must not match CR-0190/XCR-019 via substring fallback: {:?}",
            filtered_cr.hits.iter().map(|h| &h.file_path).collect::<Vec<_>>()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn search_notes_exact_literal_boost_ranks_v_floor_equation_above_partial_and_scattered() {
        let dir = std::env::temp_dir().join(format!(
            "kb-agent-exact-literal-boost-{}-{}",
            std::process::id(),
            Timestamp::now().as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("notes")).expect("create notes");
        std::fs::write(dir.join(".kb-rag-vault"), "test\n").expect("write sentinel");

        // Short high-TF partial decoy: mentions V_floor in title, heading, and body 8x, NEVER 0.120.
        std::fs::write(
            dir.join("notes/vfloor-only.md"),
            "---\ntitle: V_floor Methodology\nstatus: active\n---\n# V_floor Methodology\n\n## V_floor Calibration\nV_floor sets downside sizing. V_floor V_floor V_floor V_floor V_floor.\n",
        )
        .expect("write vfloor-only");

        // Scattered non-verbatim decoy: has both V_floor and 0.120 on unrelated lines.
        let spacer = "Neutral commentary line on portfolio construction and risk parity.\n".repeat(25);
        std::fs::write(
            dir.join("notes/scattered.md"),
            format!(
                "---\ntitle: Scattered Params\nstatus: active\n---\n# Scattered Params\n\nWe review V_floor = 0.080 in section one.\n{spacer}\nDividend yield floor was 0.120 in historical sample.\n"
            ),
        )
        .expect("write scattered");

        // HTML comment decoys: mid-line comment AND commented-out code fence must NEVER trigger exact_literal.
        std::fs::write(
            dir.join("notes/comment-decoy.md"),
            "---\ntitle: Comment Decoy\nstatus: active\n---\n# Comment Decoy\n\nV_floor is discussed here. <!-- V_floor = 0.120 -->\n<!--\n```python\nV_floor = 0.120\n```\n-->\n",
        )
        .expect("write comment decoy");

        // Code-fence verbatim match.
        std::fs::write(
            dir.join("notes/fenced-verbatim.md"),
            "---\ntitle: Fenced Config\nstatus: active\n---\n# Fenced Config\n\n```python\nV_floor = 0.120\n```\n",
        )
        .expect("write fenced verbatim");

        // 3 longer notes containing verbatim `V_floor = 0.120` in plain body (including extra spaces,
        // inline backticks, and an earlier unclosed fence inside an HTML comment that must not stick).
        let long_prose = "Detailed macroeconomic background and multi-regime sensitivity analysis.\n".repeat(40);
        std::fs::write(
            dir.join("notes/model-a.md"),
            format!(
                "---\ntitle: Regime Model A\n---\n# Regime Model A\n\n{long_prose}\nPrimary threshold: `V_floor = 0.120` for defensive drawdown control.\n"
            ),
        )
        .expect("write model-a");
        std::fs::write(
            dir.join("notes/model-b.md"),
            format!(
                "---\ntitle: Regime Model B\n---\n# Regime Model B\n\n{long_prose}\n| Parameter | Value |\n| --- | --- |\n| Floor | V_floor  =  0.120 |\n"
            ),
        )
        .expect("write model-b");
        std::fs::write(
            dir.join("notes/model-c.md"),
            format!(
                "---\ntitle: Regime Model C\n---\n# Regime Model C\n\n<!--\n```python\nunclosed fence inside comment\n-->\n{long_prose}\nWe enforce V_floor = 0.120 across all equity mandates.\n"
            ),
        )
        .expect("write model-c");

        // Unrelated note containing "120" (must NOT match decimal "0.120") and "floor" (must NOT match "V_floor").
        std::fs::write(
            dir.join("notes/unrelated-120.md"),
            "---\ntitle: Lease Terms\n---\n# Lease Terms\n\nGround floor notice period is 120 days.\n",
        )
        .expect("write unrelated 120");

        let index = LocalVaultIndex::load(&dir, false).expect("load index");
        let res = index
            .mcp_search("V_floor = 0.120", None, None, Some(10))
            .expect("mcp search V_floor = 0.120");

        let paths: Vec<&str> = res.hits.iter().map(|h| h.file_path.as_str()).collect();
        assert!(
            !paths.contains(&"notes/unrelated-120.md"),
            "unrelated 'floor'/'120' note must not match V_floor = 0.120: {paths:?}"
        );

        let top3: HashSet<&str> = paths.iter().take(3).copied().collect();
        assert_eq!(
            top3,
            HashSet::from(["notes/model-a.md", "notes/model-b.md", "notes/model-c.md"]),
            "all 3 plain-body verbatim matches must occupy ranks 1..=3, got: {paths:?}"
        );
        assert_eq!(
            paths.get(3).copied(),
            Some("notes/fenced-verbatim.md"),
            "code-fence verbatim match must rank #4 ahead of partial/scattered/comment decoys, got: {paths:?}"
        );

        for hit in res.hits.iter().take(3) {
            assert!(
                hit.match_reasons.iter().any(|r| r == "exact_literal"),
                "expected exact_literal reason on {}: {:?}",
                hit.file_path,
                hit.match_reasons
            );
            assert!(
                hit.snippet.contains("0.120") && hit.snippet.contains("V_floor"),
                "expected verbatim equation snippet on {}, got: {}",
                hit.file_path,
                hit.snippet
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn search_notes_mixed_length_corpus_prevents_400kb_transcript_and_tiny_stub_bias() {
        let dir = std::env::temp_dir().join(format!(
            "kb-agent-mixed-length-{}-{}",
            std::process::id(),
            Timestamp::now().as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("research")).expect("create research");
        std::fs::create_dir_all(dir.join("transcripts")).expect("create transcripts");
        std::fs::create_dir_all(dir.join("_templates")).expect("create templates");
        std::fs::write(dir.join(".kb-rag-vault"), "test\n").expect("write sentinel");

        // 3 concise research notes (~200 words each) directly about Japan NISA dividend withholding tax.
        let filler_research =
            "Asset allocation governance, portfolio rebalancing discipline, and currency hedging policy notes. "
                .repeat(12);
        std::fs::write(
            dir.join("research/jp-nisa-tax.md"),
            format!(
                "---\ntitle: Japan NISA Dividend Tax\nstatus: active\n---\n# Japan NISA Dividend Tax\n\nJapan NISA accounts exempt domestic dividend withholding tax for qualifying retail investors.\n{filler_research}\n"
            ),
        )
        .expect("write jp-nisa-tax");
        std::fs::write(
            dir.join("research/dividend-treaty.md"),
            format!(
                "---\ntitle: US-Japan Dividend Treaty\nstatus: active\n---\n# US-Japan Dividend Treaty\n\nCross-border US dividend withholding tax applies inside Japan NISA accounts unless treaty relief applies.\n{filler_research}\n"
            ),
        )
        .expect("write dividend-treaty");
        std::fs::write(
            dir.join("research/withholding-summary.md"),
            format!(
                "---\ntitle: Withholding Summary\nstatus: active\n---\n# Withholding Summary\n\nSummary of Japan dividend withholding tax rates under NISA and taxable brokerage accounts.\n{filler_research}\n"
            ),
        )
        .expect("write withholding-summary");

        // 2 giant 420KB+ YouTube transcripts casually mentioning all 5 query words 40 times across unrelated chatter.
        let chatter_chunk = "Welcome back everyone to the livestream where we answer random macro questions about bonds, real estate, coffee shops, travel updates, and weekly viewer polls across global markets. ".repeat(60);
        let mut transcript_body = String::with_capacity(430_000);
        transcript_body
            .push_str("---\ntitle: Livestream Q&A Transcript\nstatus: active\n---\n# Livestream Q&A Transcript\n\n");
        for i in 0..40 {
            transcript_body.push_str(&format!(
                "Segment {i}: Somebody asked about japan, another viewer asked about dividend, later we touched on tax, then nisa came up, and withholding was mentioned briefly.\n"
            ));
            transcript_body.push_str(&chatter_chunk);
            transcript_body.push('\n');
        }
        assert!(
            transcript_body.len() > 400_000,
            "synthetic transcript must exceed 400KB, got {} bytes",
            transcript_body.len()
        );
        std::fs::write(dir.join("transcripts/yt-420kb-a.md"), &transcript_body).expect("write yt a");
        std::fs::write(dir.join("transcripts/yt-420kb-b.md"), &transcript_body).expect("write yt b");

        // Tiny 20-word template stub mentioning CR-008 once vs substantive ~1000-word CLOSED_ROUTES.md mentioning CR-008 in heading + body.
        std::fs::write(
            dir.join("_templates/analyst-memo.md"),
            "---\ntitle: Memo Template\n---\n# Memo\n\nUse this template for memos (e.g. cite CR-008 when noting a closed route).\n",
        )
        .expect("write template");
        let route_prose = "Historical validation details, drawdown distribution, liquidity stress tests, and execution slippage checks. ".repeat(75);
        std::fs::write(
            dir.join("research/CLOSED_ROUTES.md"),
            format!(
                "---\ntitle: Closed Routes\n---\n# Closed Routes\n\n## CR-008 Leverage Cap\nCR-008 prohibits unhedged overnight margin borrowing.\nPer CR-008 audit review, all sleeves remain unlevered.\n{route_prose}\n"
            ),
        )
        .expect("write closed routes");

        let index = LocalVaultIndex::load(&dir, false).expect("load index");

        // 1. All 3 concise research notes must rank strictly ahead of the 420KB+ YouTube transcripts.
        let sem_res = index
            .mcp_search("japan dividend withholding tax nisa", None, None, Some(5))
            .expect("mcp search mixed length");
        let top3: HashSet<&str> = sem_res.hits.iter().take(3).map(|h| h.file_path.as_str()).collect();
        assert_eq!(
            top3,
            HashSet::from([
                "research/jp-nisa-tax.md",
                "research/dividend-treaty.md",
                "research/withholding-summary.md",
            ]),
            "concise research notes must outrank 420KB+ transcripts, got: {:?}",
            sem_res.hits.iter().map(|h| (&h.file_path, h.score)).collect::<Vec<_>>()
        );

        // 2. Substantive CLOSED_ROUTES.md must outrank tiny template stub for CR-008.
        let cr008 = index
            .mcp_search("CR-008", None, None, Some(5))
            .expect("mcp search CR-008");
        assert_eq!(
            cr008.hits[0].file_path,
            "research/CLOSED_ROUTES.md",
            "substantive note must outrank tiny stub for CR-008, got: {:?}",
            cr008.hits.iter().map(|h| (&h.file_path, h.score)).collect::<Vec<_>>()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_mounts_with_options_enforces_repeatable_exclude_globs_across_reload_without_touching_vault() {
        let dir = std::env::temp_dir().join(format!(
            "kb-agent-exclude-glob-{}-{}",
            std::process::id(),
            Timestamp::now().as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("_templates")).expect("create templates");
        std::fs::create_dir_all(dir.join("archive/2024")).expect("create archive");
        std::fs::create_dir_all(dir.join("research")).expect("create research");
        std::fs::write(dir.join(".kb-rag-vault"), "test\n").expect("write sentinel");

        std::fs::write(
            dir.join("_templates/analyst-memo.md"),
            "# Template\nTEMPLATE_ONLY_MARKER CR-008\n",
        )
        .expect("write template");
        std::fs::write(
            dir.join("archive/2024/old.md"),
            "# Archived\nARCHIVE_ONLY_MARKER CR-008\n",
        )
        .expect("write archived");
        std::fs::write(
            dir.join("research/CLOSED_ROUTES.md"),
            "# Closed Routes\nCR-008 is active in research.\n",
        )
        .expect("write research");

        let mounts = [VaultMount {
            name: String::new(),
            path: dir.clone(),
        }];
        let mut index = LocalVaultIndex::load_mounts_with_options(
            &mounts,
            false,
            IngestMode::Quarantine,
            None,
            vec!["_templates/**".to_owned(), "archive/**".to_owned()],
        )
        .expect("load index with exclude globs");

        assert!(
            !dir.join(".kb-rag-ignore").exists(),
            "--exclude-glob must never create .kb-rag-ignore inside the vault"
        );
        assert_eq!(index.indexed_note_count(), 1);
        assert!(index.is_virtual_path_ignored("_templates"));
        assert!(index.is_virtual_path_ignored("_templates/analyst-memo.md"));
        assert!(index.is_virtual_path_ignored("archive/2024/old.md"));

        let res = index.mcp_search("CR-008", None, None, Some(10)).expect("search CR-008");
        assert_eq!(res.total_matches, 1);
        assert_eq!(res.hits[0].file_path, "research/CLOSED_ROUTES.md");

        let prefix_err = index
            .mcp_search("CR-008", Some("_templates"), None, Some(5))
            .expect_err("excluded prefix must fail");
        assert_eq!(prefix_err.code, "excluded_path");

        // Reloading after adding a new excluded file and a new allowed file preserves exclude globs.
        std::fs::write(dir.join("_templates/new-template.md"), "# New Template\nCR-008\n").expect("write new tpl");
        std::fs::write(dir.join("research/CONSTRAINTS.md"), "# Constraints\nCR-008\n").expect("write constraints");
        assert!(index.reload().expect("reload index"));
        assert!(!dir.join(".kb-rag-ignore").exists());
        assert_eq!(index.indexed_note_count(), 2);

        let after = index
            .mcp_search("CR-008", None, None, Some(10))
            .expect("search after reload");
        assert_eq!(after.total_matches, 2);
        assert!(
            after
                .hits
                .iter()
                .all(|h| !h.file_path.starts_with("_templates/") && !h.file_path.starts_with("archive/"))
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn search_notes_primary_hits_fuse_definition_context_and_link_authority_for_cr_008_and_synthesis() {
        let dir = std::env::temp_dir().join(format!(
            "kb-agent-ppr-def-boost-{}-{}",
            std::process::id(),
            Timestamp::now().as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("research/_templates")).expect("create templates");
        std::fs::write(dir.join(".kb-rag-vault"), "test\n").expect("write sentinel");

        // 1. Canonical long registry table `research/CLOSED_ROUTES.md` (~1800 words) defining `| **CR-008** |`
        //    once inside a markdown table (NOT in title/heading), plus governance prose for synthesis query.
        let mut table_rows = String::new();
        for i in 1..=45 {
            if i == 8 {
                table_rows.push_str(
                    "| **CR-008** | Unhedged overnight FX carry sleeve | Rejected after tail drawdown stress test and liquidity governance review |\n",
                );
            } else {
                table_rows.push_str(&format!(
                    "| **CR-{i:03}** | Historical route {i:03} | Archived hypothesis with detailed empirical slippage, turnover, capacity, and execution diagnostics across historical regimes |\n"
                ));
            }
        }
        std::fs::write(
            dir.join("research/CLOSED_ROUTES.md"),
            format!(
                "---\ntitle: Closed Routes Registry\nstatus: active\n---\n# Closed Routes Registry\n\nCanonical governance ledger for closed routes and permanently rejected trading hypotheses.\n\n| Route ID | Strategy | Governance Disposition |\n| --- | --- | --- |\n{table_rows}"
            ),
        )
        .expect("write CLOSED_ROUTES.md");

        // 2. 10 short passing-mention notes (templates & memos) that cite CR-008 once in plain prose
        //    and link to CLOSED_ROUTES.md (mirroring investment-58 id-05).
        std::fs::write(
            dir.join("research/_templates/analyst-memo.md"),
            "---\ntitle: Analyst Memo Template\nstatus: active\n---\n# Analyst Memo Template\n\nTemplate reminder: cite closed routes (e.g. CR-008) from [Closed Routes](../CLOSED_ROUTES.md).\n",
        )
        .expect("write analyst-memo");
        std::fs::write(
            dir.join("research/1997-whalley.md"),
            "---\ntitle: 1997 Whalley Currency Note\nstatus: active\n---\n# 1997 Whalley\n\nHistorical note with a passing mention of CR-008; see [Closed Routes](CLOSED_ROUTES.md).\n",
        )
        .expect("write whalley");
        for i in 1..=8 {
            std::fs::write(
                dir.join(format!("research/memo-{i:02}.md")),
                format!(
                    "---\ntitle: Quick Memo {i:02}\nstatus: active\n---\n# Quick Memo {i:02}\n\nBrief check referencing CR-008 in passing; canonical ledger is [[CLOSED_ROUTES]].\n"
                ),
            )
            .expect("write memo");
        }

        // 3. Synthesis-query notes (mirroring investment-58 syn-01):
        //    2 canonical Red-Team Referee blind audit docs + 5 short partial governance memos
        //    that would otherwise push long CLOSED_ROUTES.md outside top 5.
        for i in 1..=2 {
            std::fs::write(
                dir.join(format!("research/red-team-audit-{i:02}.md")),
                format!(
                    "---\ntitle: Red-Team Referee Blind Audit Checklist {i:02}\nstatus: active\n---\n# Red-Team Referee Blind Audit Checklist {i:02}\n\nThe Red-Team Referee blind audit checklist requires governance sign-off against [Closed Routes](CLOSED_ROUTES.md).\n"
                ),
            )
            .expect("write audit note");
        }
        for i in 1..=5 {
            std::fs::write(
                dir.join(format!("research/governance-memo-{i:02}.md")),
                format!(
                    "---\ntitle: Quarterly Governance Audit Note {i:02}\nstatus: active\n---\n# Quarterly Governance Audit Note {i:02}\n\nBrief blind audit governance reminder for quarterly committee sign-off; consult [[CLOSED_ROUTES]].\n"
                ),
            )
            .expect("write governance memo");
        }

        // 4. Irrelevant high-degree hub (25 inbound links) + outlink-only MOC (25 outlinks, 0 inbound)
        //    vs genuinely matching leaf note with 0 inbound links.
        std::fs::write(
            dir.join("research/MEGA_HUB.md"),
            "---\ntitle: Workspace Glossary Hub\nstatus: active\n---\n# Workspace Glossary Hub\n\nCentral index covering general governance terminology across departments.\n",
        )
        .expect("write MEGA_HUB");
        let mut moc_body = String::from(
            "---\ntitle: Outlink Only MOC\nstatus: active\n---\n# Outlink Only MOC\n\nDirectory of governance notes:\n",
        );
        let filler_note = "Standard operating notes covering quarterly portfolio accounting, settlement verification, custody reconciliation, and benchmark reporting procedures across regional books. ".repeat(2);
        for i in 1..=25 {
            let rel = format!("research/hub-ref-{i:02}.md");
            std::fs::write(
                dir.join(&rel),
                format!("# Ref {i:02}\n\n{filler_note}\nBacklink to [[MEGA_HUB]].\n"),
            )
            .expect("write hub ref");
            moc_body.push_str(&format!("- [[hub-ref-{i:02}]]\n"));
        }
        std::fs::write(dir.join("research/OUTLINK_MOC.md"), moc_body).expect("write OUTLINK_MOC");

        std::fs::write(
            dir.join("research/quantum-buffer.md"),
            "---\ntitle: Quantum Arbitrage Liquidity Buffer\nstatus: active\n---\n# Quantum Arbitrage Liquidity Buffer\n\nSpecifies the quantum arbitrage liquidity buffer thresholds and daily governance checks.\n",
        )
        .expect("write quantum-buffer");

        let index = LocalVaultIndex::load(&dir, false).expect("load index");

        // Assertion A (id-05): CLOSED_ROUTES.md must rank #1 for `CR-008` ahead of all 10 short templates/memos.
        let cr_res = index.mcp_search("CR-008", None, None, Some(10)).expect("search CR-008");
        assert_eq!(
            cr_res.hits.first().map(|h| h.file_path.as_str()),
            Some("research/CLOSED_ROUTES.md"),
            "canonical table definition hub CLOSED_ROUTES.md must rank #1 for CR-008, got: {:?}",
            cr_res
                .hits
                .iter()
                .map(|h| (&h.file_path, h.score, &h.match_reasons))
                .collect::<Vec<_>>()
        );
        assert!(
            cr_res.hits[0].match_reasons.iter().any(|r| r == "exact_literal"),
            "expected exact_literal on CLOSED_ROUTES.md: {:?}",
            cr_res.hits[0].match_reasons
        );
        assert!(
            cr_res.hits[0].match_reasons.iter().any(|r| r == "definition_match"),
            "expected definition_match on CLOSED_ROUTES.md: {:?}",
            cr_res.hits[0].match_reasons
        );
        assert!(
            cr_res.hits[0].match_reasons.iter().any(|r| r == "link_authority"),
            "expected link_authority on CLOSED_ROUTES.md: {:?}",
            cr_res.hits[0].match_reasons
        );

        // Assertion B (syn-01): CLOSED_ROUTES.md must enter top 5 on synthesis query via filename stem + inbound links.
        let syn_res = index
            .mcp_search(
                "Red-Team Referee blind audit checklist and closed routes governance",
                None,
                None,
                Some(8),
            )
            .expect("search syn-01");
        let syn_top5: Vec<&str> = syn_res.hits.iter().take(5).map(|h| h.file_path.as_str()).collect();
        assert!(
            syn_top5.contains(&"research/CLOSED_ROUTES.md"),
            "CLOSED_ROUTES.md must rank in top 5 on synthesis query, got: {:?}",
            syn_res
                .hits
                .iter()
                .map(|h| (&h.file_path, h.score, &h.match_reasons))
                .collect::<Vec<_>>()
        );
        let closed_syn = syn_res
            .hits
            .iter()
            .find(|h| h.file_path == "research/CLOSED_ROUTES.md")
            .expect("CLOSED_ROUTES hit in syn-01");
        assert!(
            closed_syn.match_reasons.iter().any(|r| r == "stem_match"),
            "expected stem_match on CLOSED_ROUTES.md: {:?}",
            closed_syn.match_reasons
        );

        // Assertion C (Boundedness): genuinely matching 0-link note must strictly outrank 25-backlink MEGA_HUB.md,
        // and outlink-only OUTLINK_MOC.md must receive zero link_authority boost.
        let bound_res = index
            .mcp_search("quantum arbitrage liquidity buffer governance", None, None, Some(10))
            .expect("search boundedness");
        assert_eq!(
            bound_res.hits.first().map(|h| h.file_path.as_str()),
            Some("research/quantum-buffer.md"),
            "genuinely matching 0-link note must beat high-degree hub MEGA_HUB.md, got: {:?}",
            bound_res
                .hits
                .iter()
                .map(|h| (&h.file_path, h.score, &h.match_reasons))
                .collect::<Vec<_>>()
        );
        if let Some(moc_hit) = bound_res.hits.iter().find(|h| h.file_path == "research/OUTLINK_MOC.md") {
            assert!(
                !moc_hit.match_reasons.iter().any(|r| r == "link_authority"),
                "outlink-only MOC with 0 inbound citations must not get link_authority boost: {:?}",
                moc_hit.match_reasons
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn search_notes_primary_link_authority_and_ppr_enforce_strict_pit_as_of_and_frontmatter_invariance() {
        let dir = std::env::temp_dir().join(format!(
            "kb-agent-pit-link-auth-{}-{}",
            std::process::id(),
            Timestamp::now().as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("research")).expect("create research");
        std::fs::write(dir.join(".kb-rag-vault"), "test\n").expect("write sentinel");

        // Two identical pre-2024 notes in sector=macro mentioning CR-042 once in plain prose.
        // Without external links, alphabetical tie-break puts `alpha-note.md` ahead of `beta-note.md` with equal scores.
        std::fs::write(
            dir.join("research/alpha-note.md"),
            "---\ntitle: Macro Note\nsector: macro\nstatus: active\npublished_at: 2023-06-01\n---\n# Macro Note\n\nObserved signal CR-042 during quarterly review.\n",
        )
        .expect("write alpha");
        std::fs::write(
            dir.join("research/beta-note.md"),
            "---\ntitle: Macro Note\nsector: macro\nstatus: active\npublished_at: 2023-06-01\n---\n# Macro Note\n\nObserved signal CR-042 during quarterly review.\n",
        )
        .expect("write beta");

        // 10 future notes (2025), 10 undated notes (fresh mtime), and 10 different-sector notes (2023, sector=biotech)
        // that all cite CR-042 and link heavily into `research/beta-note.md`.
        for i in 1..=10 {
            std::fs::write(
                dir.join(format!("research/future-{i:02}.md")),
                format!(
                    "---\ntitle: Future Review {i:02}\nsector: macro\nstatus: active\npublished_at: 2025-02-01\n---\n# Future Review {i:02}\n\nRetrospective on CR-042 citing [[research/beta-note]].\n"
                ),
            )
            .expect("write future");
            std::fs::write(
                dir.join(format!("research/undated-{i:02}.md")),
                format!(
                    "---\ntitle: Undated Review {i:02}\nsector: macro\nstatus: active\n---\n# Undated Review {i:02}\n\nUndated mention of CR-042 citing [[research/beta-note]].\n"
                ),
            )
            .expect("write undated");
            std::fs::write(
                dir.join(format!("research/biotech-{i:02}.md")),
                format!(
                    "---\ntitle: Biotech Review {i:02}\nsector: biotech\nstatus: active\npublished_at: 2023-05-01\n---\n# Biotech Review {i:02}\n\nCross-sector mention of CR-042 citing [[research/beta-note]].\n"
                ),
            )
            .expect("write biotech");
        }

        let index = LocalVaultIndex::load(&dir, false).expect("load index");
        let sector_filter = [TunnelFrontmatterFilter {
            key: "sector".to_owned(),
            op: "eq".to_owned(),
            value: Some(json!("macro")),
        }];

        // 1. Strict PIT `as_of=2024-01-01` + `strict_as_of=true` + `sector=macro`:
        //    Future, undated, and biotech links MUST NOT boost `beta-note.md` or leak into hits/PPR.
        let pit_res = index
            .mcp_search_with_filters(
                "CR-042",
                None,
                None,
                Some(10),
                SearchFilters {
                    frontmatter: &sector_filter,
                    as_of: Some("2024-01-01"),
                    as_of_field: None,
                    strict_as_of: true,
                },
                None,
                DEFAULT_EMBEDDINGS_MIN_COSINE,
            )
            .expect("PIT search CR-042");

        let pit_paths: Vec<&str> = pit_res.hits.iter().map(|h| h.file_path.as_str()).collect();
        assert_eq!(
            pit_paths,
            vec!["research/alpha-note.md", "research/beta-note.md"],
            "PIT filter must exclude future/undated/biotech notes AND prevent them from boosting beta-note.md: {:?}",
            pit_res
                .hits
                .iter()
                .map(|h| (&h.file_path, h.score, &h.match_reasons))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            pit_res.hits[0].score, pit_res.hits[1].score,
            "beta-note.md must receive zero link-authority boost from future/undated/biotech backlinks"
        );
        assert!(
            !pit_res.hits[1].match_reasons.iter().any(|r| r == "link_authority"),
            "beta-note.md must not report link_authority under strict PIT filter: {:?}",
            pit_res.hits[1].match_reasons
        );
        assert!(
            pit_res.related_via_wikilinks.is_empty(),
            "no filtered-out notes may leak into related_via_wikilinks: {:?}",
            pit_res.related_via_wikilinks
        );

        // 2. Unfiltered (present-day) view: all 30 backlinks are now visible, so `beta-note.md`
        //    receives bounded link-authority/PPR boost and ranks strictly ahead of `alpha-note.md`.
        let present_res = index
            .mcp_search("CR-042", None, None, Some(10))
            .expect("present search CR-042");
        let beta_rank = present_res
            .hits
            .iter()
            .position(|h| h.file_path == "research/beta-note.md")
            .expect("beta-note in present search");
        let alpha_rank = present_res
            .hits
            .iter()
            .position(|h| h.file_path == "research/alpha-note.md");
        assert_eq!(
            beta_rank,
            0,
            "with visible backlinks, beta-note.md must outrank unlinked notes: {:?}",
            present_res
                .hits
                .iter()
                .map(|h| (&h.file_path, h.score, &h.match_reasons))
                .collect::<Vec<_>>()
        );
        if let Some(a_rank) = alpha_rank {
            assert!(beta_rank < a_rank);
        }
        assert!(
            present_res.hits[0].match_reasons.iter().any(|r| r == "link_authority"),
            "expected link_authority on beta-note.md in present view: {:?}",
            present_res.hits[0].match_reasons
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn line_is_definition_context_distinguishes_definitions_from_passing_mentions() {
        let mut scratch = String::new();
        let mut t2s_scratch = String::new();
        let cr_008_matcher = LiteralNeedleMatcher::new("cr-008");
        let cr_colon_matcher = LiteralNeedleMatcher::new("cr:008");
        let err_timeout_matcher = LiteralNeedleMatcher::new("err:timeout");
        for def_line in [
            "## CR-008 Leverage Cap",
            "| **CR-008** | FX carry | Closed |",
            "| CR-008 | FX carry | Closed |",
            "| 8 | **CR-008** | Closed |",
            "| 8 | `CR-008` | Closed |",
            "- **CR-008**: Prohibits unhedged FX carry.",
            "- CR-008: Prohibits unhedged FX carry.",
            "1. CR-008 — Closed leverage route",
            "See **CR-008** for canonical rule.",
            "See __CR-008__ for canonical rule.",
            "See foo__bar and __CR-008__ for the canonical rule.",
        ] {
            assert!(
                line_is_definition_context(def_line, &cr_008_matcher, true, &mut scratch, &mut t2s_scratch),
                "expected definition context for: {def_line}"
            );
        }

        // Colon-containing identifiers must not split prematurely on internal `:` without whitespace.
        assert!(line_is_definition_context(
            "- CR:008 — Closed leverage route",
            &cr_colon_matcher,
            true,
            &mut scratch,
            &mut t2s_scratch,
        ));
        assert!(line_is_definition_context(
            "- err:timeout: Connection timed out",
            &err_timeout_matcher,
            true,
            &mut scratch,
            &mut t2s_scratch,
        ));

        for non_def_line in [
            "Use this template (e.g. cite CR-008 when noting a closed route).",
            "Reference: CR-008",
            "Example: see CR-008 in appendix",
            "| Notes | See CR-008 in appendix for additional historical context |",
            "| --- | --- |",
            "> **CR-008** quoted inside a blockquote",
            "Identifier foo__CR-008__bar inside underscore token",
            "**This entire long bolded sentence casually mentions CR-008 among many other unrelated words**",
        ] {
            assert!(
                !line_is_definition_context(non_def_line, &cr_008_matcher, true, &mut scratch, &mut t2s_scratch),
                "expected non-definition context for: {non_def_line}"
            );
        }
    }

    #[test]
    fn ascii_folding_prefilter_guard_is_exhaustive_across_unicode_scalar_values() {
        let mut buf = String::new();
        for ch in '\u{0080}'..=char::MAX {
            buf.clear();
            buf.push(ch);
            let normalized = normalize_t2s(&buf);
            let folds_to_ascii_alnum = normalized.chars().any(|c| c.is_ascii_alphanumeric());
            if folds_to_ascii_alnum {
                assert!(
                    has_ascii_folding_non_ascii(&buf),
                    "Unicode char U+{:04X} ({ch:?}) folds to {normalized:?} but was missed by has_ascii_folding_non_ascii",
                    ch as u32
                );
            }
        }
    }

    #[test]
    fn branch_and_bound_pruning_matches_unpruned_top_k_and_handles_ascii_folding_and_zero_limit() {
        use std::collections::BTreeMap;

        use crate::adaptation::{HubNoteEntry, VaultAdaptationState};

        let dir = std::env::temp_dir().join(format!(
            "kb-agent-bnb-equiv-{}-{}",
            std::process::id(),
            Timestamp::now().as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("notes")).expect("create notes dir");
        std::fs::write(dir.join(".kb-rag-vault"), "test\n").expect("write sentinel");

        // 1. 28 filler notes mentioning both query tokens separately (no verbatim phrase) with varying lengths.
        for i in 0..28 {
            let pad = " filler_word".repeat(i * 4);
            let link = if i < 12 { "[[notes/borderline-hub]]" } else { "" };
            std::fs::write(
                dir.join(format!("notes/filler-{i:02}.md")),
                format!(
                    "---\ntitle: Filler {i:02}\nstatus: active\n---\n# Filler {i:02}\n\nAlpha protocol overview.{pad} Mentioned separately from beacon.{pad}\n{link}\n"
                ),
            )
            .expect("write filler");
        }

        // 2. Borderline candidate with lower base BM25 (long body) that overtakes top-3 via exact literal +
        //    12 inbound links + pinned adaptation hub boost (`limit = 3 < PPR_MAX_SEEDS = 6`).
        let long_pad = " background_context".repeat(45);
        std::fs::write(
            dir.join("notes/borderline-hub.md"),
            format!(
                "---\ntitle: Borderline Hub\nstatus: active\n---\n# Borderline Hub\n\n{long_pad}\n- **alpha beacon**: canonical specification.\n"
            ),
        )
        .expect("write borderline-hub");

        // 3. Fullwidth + Kelvin/dotted-I ASCII-folding body match (`Ｆｕｌｌｗｉｄｔｈ` / `Kelvin` / `İstanbul`).
        std::fs::write(
            dir.join("notes/fullwidth-folding.md"),
            "---\ntitle: Folding Test\nstatus: active\n---\n# Folding Test\n\n- **ＡＬＰＨＡ ＢＥＡＣＯＮ**: fullwidth match and Kelvin İstanbul check.\n",
        )
        .expect("write fullwidth-folding");

        let mut index = LocalVaultIndex::load(&dir, false).expect("load index");
        let fp = index.adaptation_fingerprint();
        let mut hub_notes = BTreeMap::new();
        hub_notes.insert(
            "notes/borderline-hub.md".to_owned(),
            HubNoteEntry {
                pinned: true,
                weight: 1.0,
                citation_count: 15,
                note: None,
            },
        );
        index.set_adaptation(Some(VaultAdaptationState {
            enabled: true,
            hub_notes,
            ..VaultAdaptationState::new(fp)
        }));

        let scope = TunnelScope::default();
        // Compare pruned `limit = 3` against unpruned `limit = 40` (larger than total note count 30).
        let pruned = index.rank_notes_for_search(
            "alpha beacon",
            3,
            &scope,
            None,
            DEFAULT_EMBEDDINGS_MIN_COSINE,
            None,
            |_| true,
        );
        let unpruned = index.rank_notes_for_search(
            "alpha beacon",
            40,
            &scope,
            None,
            DEFAULT_EMBEDDINGS_MIN_COSINE,
            None,
            |_| true,
        );
        assert_eq!(pruned.total_matches, unpruned.total_matches);
        assert_eq!(pruned.hits.len(), 3);
        let pruned_paths: Vec<&str> = pruned.hits.iter().map(|h| h.note.rel_path.as_str()).collect();
        let unpruned_top3: Vec<&str> = unpruned.hits.iter().take(3).map(|h| h.note.rel_path.as_str()).collect();
        assert_eq!(
            pruned_paths, unpruned_top3,
            "branch-and-bound top-3 must match unpruned top-3 exactly"
        );
        assert!(
            pruned_paths.contains(&"notes/borderline-hub.md"),
            "borderline hub with exact literal + link + adaptation boost must enter top-3: {pruned_paths:?}"
        );
        assert!(
            pruned_paths.contains(&"notes/fullwidth-folding.md"),
            "fullwidth ASCII-folding note must match exact literal and enter top-3: {pruned_paths:?}"
        );

        // Verify Kelvin (`K` -> `k`) and dotted-I (`İ` -> `i`) body exact-literal matching works via fallback guard.
        let kelvin_rank = index.rank_notes_for_search(
            "kelvin istanbul",
            5,
            &scope,
            None,
            DEFAULT_EMBEDDINGS_MIN_COSINE,
            None,
            |_| true,
        );
        assert!(
            kelvin_rank
                .hits
                .iter()
                .any(|h| h.note.rel_path == "notes/fullwidth-folding.md" && h.exact_literal != ExactLiteralMatch::None),
            "Kelvin/dotted-I exact literal match must succeed"
        );

        // Verify `limit == 0` never panics or underflows.
        let zero_limit = index.rank_notes_for_search(
            "alpha beacon",
            0,
            &scope,
            None,
            DEFAULT_EMBEDDINGS_MIN_COSINE,
            None,
            |_| true,
        );
        assert!(zero_limit.hits.is_empty());
        assert_eq!(zero_limit.total_matches, unpruned.total_matches);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stem_match_and_primary_ppr_edge_cases_prevent_prefix_false_matches_and_self_bounce() {
        let dir = std::env::temp_dir().join(format!(
            "kb-agent-stem-ppr-edges-{}-{}",
            std::process::id(),
            Timestamp::now().as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("research")).expect("create research");
        std::fs::write(dir.join(".kb-rag-vault"), "test\n").expect("write sentinel");

        // Finding #2: date stem `2024-01.md` and prefix stem `us-east.md` must NOT get StemMatch::Phrase
        // on longer tokens `"2024-01-15 earnings"` or `"us-east-1 outage"`.
        std::fs::write(
            dir.join("research/2024-01.md"),
            "---\ntitle: January Notes\n---\n# January Notes\n\nMonthly earnings summary.\n",
        )
        .expect("write 2024-01");
        std::fs::write(
            dir.join("research/us-east.md"),
            "---\ntitle: East Region Overview\n---\n# East Region Overview\n\nGeneral outage playbook.\n",
        )
        .expect("write us-east");

        // Finding #3: `research/CR-008.md` omits `CR-008` in title/body while another note indexes `CR-008`.
        std::fs::write(
            dir.join("research/CR-008.md"),
            "---\ntitle: Sleeve Governance\n---\n# Sleeve Governance\n\nUnhedged overnight margin rules.\n",
        )
        .expect("write CR-008.md");
        std::fs::write(
            dir.join("research/other.md"),
            "---\ntitle: Other Note\n---\n# Other Note\n\nMentioning CR-008 briefly.\n",
        )
        .expect("write other");

        // Finding #4: Seed `seed-a.md` has a single backlink from an isolated non-matching leaf `isolated-x.md`.
        // `compute_primary_ppr_graph_mass` must NOT self-bounce `seed-a -> isolated-x -> seed-a`.
        std::fs::write(
            dir.join("research/seed-a.md"),
            "---\ntitle: Seed Alpha\n---\n# Seed Alpha\n\nUnique token selfbounce_probe_token.\n",
        )
        .expect("write seed-a");
        std::fs::write(
            dir.join("research/isolated-x.md"),
            "---\ntitle: Isolated Leaf\n---\n# Isolated Leaf\n\nLinks once to [[research/seed-a]].\n",
        )
        .expect("write isolated-x");

        let index = LocalVaultIndex::load(&dir, false).expect("load index");

        // Verify Finding #2: no stem_match on prefix/date filenames.
        let date_res = index
            .mcp_search("2024-01-15 earnings", None, None, Some(10))
            .expect("search date");
        if let Some(hit) = date_res.hits.iter().find(|h| h.file_path == "research/2024-01.md") {
            assert!(
                !hit.match_reasons.iter().any(|r| r == "stem_match"),
                "date stem 2024-01.md must not stem_match 2024-01-15: {:?}",
                hit.match_reasons
            );
        }
        let region_res = index
            .mcp_search("us-east-1 outage", None, None, Some(10))
            .expect("search region");
        if let Some(hit) = region_res.hits.iter().find(|h| h.file_path == "research/us-east.md") {
            assert!(
                !hit.match_reasons.iter().any(|r| r == "stem_match"),
                "prefix stem us-east.md must not stem_match us-east-1: {:?}",
                hit.match_reasons
            );
        }

        // Verify Finding #3: `research/CR-008.md` is recalled for `"review CR-008"` with `stem_match`.
        let cr_stem_res = index
            .mcp_search("review CR-008", None, None, Some(10))
            .expect("search review CR-008");
        let cr_file_hit = cr_stem_res
            .hits
            .iter()
            .find(|h| h.file_path == "research/CR-008.md")
            .unwrap_or_else(|| {
                panic!(
                    "research/CR-008.md must be recalled via compound filename stem even when body omits CR-008: {:?}",
                    cr_stem_res.hits.iter().map(|h| &h.file_path).collect::<Vec<_>>()
                )
            });
        assert!(
            cr_file_hit.match_reasons.iter().any(|r| r == "stem_match"),
            "expected stem_match on research/CR-008.md: {:?}",
            cr_file_hit.match_reasons
        );

        // Verify Finding #4: 2-hop self-bounce `seed-a -> isolated-x -> seed-a` yields zero external PPR mass on seed-a.
        let seed_a_slot = match index.path_to_ref.get("research/seed-a.md") {
            Some(FileRef::Note(slot)) => *slot,
            other => panic!("expected seed-a note slot, got {other:?}"),
        };
        let graph_mass =
            index.compute_primary_ppr_graph_mass(&[(seed_a_slot, 10.0)], &TunnelScope::default(), &|_| true);
        assert_eq!(
            graph_mass.get(seed_a_slot).copied().unwrap_or(0.0),
            0.0,
            "single seed must never self-bounce PPR mass back onto itself: {graph_mass:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn hybrid_rrf_mode_bounds_link_authority_and_rewards_definition_context() {
        use crate::embeddings::MockEmbeddingProvider;

        let base = std::env::temp_dir().join(format!(
            "kb_hybrid_rrf_link_def_{}_{}",
            std::process::id(),
            Timestamp::now().as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let vault_dir = base.join("vault");
        let cache_dir = base.join("vector_cache");
        std::fs::create_dir_all(&vault_dir).unwrap();
        std::fs::write(vault_dir.join(".kb-rag-vault"), "test\n").unwrap();

        // 1. Boundedness in hybrid RRF:
        //    `target.md` is #1 BM25 + #1 semantic (cosine 1.0, 0 inbound links).
        //    `mid-1..3.md` sit at ranks 2..4 (cosine ~0.98).
        //    `hub.md` is a weaker rank #5 candidate (cosine ~0.95) with 25 inbound links.
        //    Under PRIMARY_RRF_LINK_BOOST_MAX (+8%), `hub.md` MUST NOT crowd out `target.md`.
        std::fs::write(
            vault_dir.join("target.md"),
            "---\ntitle: Quantum Arbitrage Protocol\nstatus: active\n---\n# Quantum Arbitrage Protocol\n\nQuantum arbitrage liquidity protocol primary specification for settlement.\n",
        )
        .unwrap();
        for i in 1..=3 {
            std::fs::write(
                vault_dir.join(format!("mid-{i}.md")),
                format!(
                    "---\ntitle: Mid Note {i}\nstatus: active\n---\n# Mid Note {i}\n\nQuantum arbitrage commentary {i} (mid_tier_marker).\n"
                ),
            )
            .unwrap();
        }
        std::fs::write(
            vault_dir.join("hub.md"),
            "---\ntitle: Central Directory\nstatus: active\n---\n# Central Directory\n\nBrief mention of settlement (hub_tier_marker).\n",
        )
        .unwrap();
        for i in 1..=25 {
            std::fs::write(
                vault_dir.join(format!("ref-{i:02}.md")),
                format!("# Ref {i:02}\nUnrelated operational log linking to [[hub]].\n"),
            )
            .unwrap();
        }

        // 2. Definition vs Plain exact-literal in hybrid RRF:
        //    `cr99-plain.md` and `cr99-def.md` have equal semantic similarity; `cr99-def.md` defines `| **CR-099** |`
        //    while `cr99-plain.md` has a plain passing mention.
        std::fs::write(
            vault_dir.join("cr99-plain.md"),
            "---\ntitle: Memo A\nstatus: active\n---\n# Memo A\n\nPassing prose reference to CR-099 in discussion (cr99_sem).\n",
        )
        .unwrap();
        std::fs::write(
            vault_dir.join("cr99-def.md"),
            "---\ntitle: Memo B\nstatus: active\n---\n# Memo B\n\n| **CR-099** | Canonical table definition (cr99_sem) |\n",
        )
        .unwrap();

        let provider: Arc<dyn EmbeddingProvider> =
            Arc::new(MockEmbeddingProvider::new("mock-bge-m3", 8).with_concept_rules(vec![
                (
                    "quantum arbitrage liquidity protocol".to_owned(),
                    vec![1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
                ),
                (
                    "mid_tier_marker".to_owned(),
                    vec![0.98, 0.199, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
                ),
                (
                    "hub_tier_marker".to_owned(),
                    vec![0.95, 0.312, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
                ),
                ("cr-099".to_owned(), vec![0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0]),
                ("cr99_sem".to_owned(), vec![0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0]),
            ]));

        let shared = SharedVaultIndex::load(&vault_dir)
            .expect("load vault")
            .with_embeddings(Some(EmbeddingRuntime::new(
                Arc::clone(&provider),
                Some(cache_dir),
                Some(0.45),
            )));
        shared.sync_embeddings_once().await.expect("sync embeddings");

        // Test 1: Top BM25 + semantic leaf `target.md` must stay #1 ahead of 25-backlink `hub.md` in hybrid RRF.
        let rrf_res = shared
            .mcp_search_async("quantum arbitrage liquidity protocol", None, None, Some(10))
            .await
            .expect("hybrid rrf search");
        assert_eq!(rrf_res.engine, "local_hybrid_bm25_vec");
        assert_eq!(
            rrf_res.hits.first().map(|h| h.file_path.as_str()),
            Some("target.md"),
            "weak 25-backlink hub must not crowd out #1 BM25+#1 semantic leaf in hybrid RRF: {:?}",
            rrf_res
                .hits
                .iter()
                .map(|h| (&h.file_path, h.score, &h.match_reasons))
                .collect::<Vec<_>>()
        );

        // Test 2: ExactLiteralMatch::Definition outranks Plain in hybrid RRF mode.
        let def_res = shared
            .mcp_search_async("CR-099", None, None, Some(10))
            .await
            .expect("hybrid rrf CR-099");
        assert_eq!(def_res.engine, "local_hybrid_bm25_vec");
        assert_eq!(
            def_res.hits.first().map(|h| h.file_path.as_str()),
            Some("cr99-def.md"),
            "definition-context note must outrank plain mention in hybrid RRF: {:?}",
            def_res
                .hits
                .iter()
                .map(|h| (&h.file_path, h.score, &h.match_reasons))
                .collect::<Vec<_>>()
        );
        assert!(
            def_res.hits[0].match_reasons.iter().any(|r| r == "definition_match"),
            "expected definition_match in hybrid RRF: {:?}",
            def_res.hits[0].match_reasons
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
