//! Opt-in, 100% on-device local vault adaptation state for `kb-rag-agent`.
//!
//! Stores user-inspectable, vault-local adaptation signals strictly on the user's disk under
//! `~/.cache/kb-rag-agent/adaptation/<vault-fingerprint>.json` (or a configured local directory):
//!
//! 1. **Vault-local acronym & synonym glossary** (`glossary`): bounded, single-hop deterministic
//!    query expansion during local BM25 and hybrid semantic search (never mutates vault files).
//! 2. **Local citation-hub weighting** (`hub_notes`): bounded, deterministic multiplicative boost
//!    for user-confirmed / frequently cited hub notes that already match the query and every active
//!    `scope`, `path_prefix`, `tag`, `frontmatter`, `as_of`, and `strict_as_of` filter.
//!
//! Adaptation is **OFF by default** (`enabled: false`), written atomically with `0600` permissions
//! on Unix, and **0 bytes** of adaptation state are ever uploaded over the tunnel or emitted in
//! tunnel/MCP wire payloads.

use std::collections::{BTreeMap, HashSet};
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, bail};
use chrono::Utc;
use kb_sync::ignore::IgnoreRules;
use kb_sync::paths::normalize_rel_path;
use kb_vault::{is_compound_identifier, normalize_t2s, tokenize_bilingual};
use serde::{Deserialize, Serialize};

use crate::config::{AgentAdaptationConfig, VaultMount, clean_canonical_vault_path};
use crate::staging::contains_secret_material;

/// Current on-disk schema version for local vault adaptation JSON files.
pub const ADAPTATION_SCHEMA_VERSION: u32 = 1;
/// Hard cap on the serialized local adaptation state file size (`512 KiB`).
pub const MAX_ADAPTATION_FILE_BYTES: usize = 512 * 1024;
/// Maximum number of glossary entries persisted per vault.
pub const MAX_GLOSSARY_ENTRIES: usize = 256;
/// Maximum number of expansion targets stored for a single glossary term.
pub const MAX_GLOSSARY_EXPANSIONS_PER_TERM: usize = 8;
/// Maximum character length of a normalized glossary key.
pub const MAX_GLOSSARY_TERM_CHARS: usize = 64;
/// Maximum character length of a single glossary expansion target.
pub const MAX_GLOSSARY_EXPANSION_CHARS: usize = 96;
/// Maximum number of local hub note entries persisted per vault.
pub const MAX_HUB_NOTES: usize = 256;
/// Maximum character length of an optional human note attached to a pinned hub entry.
pub const MAX_HUB_NOTE_CHARS: usize = 160;
/// Maximum expansion targets activated per matched glossary key during a single query.
pub const MAX_QUERY_EXPANSIONS_PER_TERM: usize = 4;
/// Maximum total newly-added expansion tokens injected into a single query.
pub const MAX_QUERY_EXPANSION_TOKENS: usize = 12;
/// Maximum extra characters appended to a query string for optional semantic query embedding.
const MAX_EMBEDDING_EXPANSION_CHARS: usize = 256;
/// BM25 query weight assigned to deterministic glossary expansion tokens (strictly `< 1.0` so
/// verbatim user query terms retain priority over expanded synonyms).
pub const GLOSSARY_EXPANSION_WEIGHT: f64 = 0.85;
/// Reduced fallback weight for compound subparts when an expanded compound identifier itself is
/// not present verbatim in the BM25 index.
const GLOSSARY_COMPOUND_FALLBACK_WEIGHT: f64 = 0.45;
/// Maximum BM25 multiplicative boost from a user-pinned hub note (`+20%`).
pub const ADAPTATION_HUB_PIN_WEIGHT: f64 = 0.20;
/// Maximum BM25 multiplicative boost from log-saturated local citation counts (`+10%`).
pub const ADAPTATION_HUB_CITATION_WEIGHT: f64 = 0.10;
/// Local citation count at which the log-saturated citation boost reaches full weight.
pub const ADAPTATION_HUB_CITATION_SATURATION: f64 = 15.0;
/// Total multiplicative boost cap from local adaptation hub weighting on BM25 (`+25%`; scaled down
/// proportionally for post-RRF hybrid semantic scores).
pub const ADAPTATION_HUB_BOOST_MAX: f64 = 0.25;

static ADAPTATION_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn default_hub_weight() -> f64 {
    1.0
}

/// Per-note local citation-hub weighting entry stored inside [`VaultAdaptationState`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HubNoteEntry {
    /// Whether the user explicitly pinned/confirmed this note as a local hub.
    #[serde(default)]
    pub pinned: bool,
    /// Bounded weight in `0.0..=1.0` scaling [`ADAPTATION_HUB_PIN_WEIGHT`] (default `1.0`).
    #[serde(default = "default_hub_weight")]
    pub weight: f64,
    /// Optional local citation count (log-saturated, bounded by [`ADAPTATION_HUB_CITATION_WEIGHT`]).
    #[serde(default)]
    pub citation_count: u32,
    /// Optional short local annotation explaining why this hub was pinned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Complete on-device adaptation state for a single vault mount configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VaultAdaptationState {
    pub schema_version: u32,
    pub vault_fingerprint: String,
    /// Opt-in gate (OFF by default). When `false`, zero glossary or hub boosts are applied.
    #[serde(default)]
    pub enabled: bool,
    /// Normalized source term/acronym -> bounded deduplicated list of expansion phrases.
    #[serde(default)]
    pub glossary: BTreeMap<String, Vec<String>>,
    /// Normalized vault-relative note path -> local citation-hub entry.
    #[serde(default)]
    pub hub_notes: BTreeMap<String, HubNoteEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

impl VaultAdaptationState {
    /// Construct a fresh disabled adaptation state for `vault_fingerprint`.
    #[must_use]
    pub fn new(vault_fingerprint: String) -> Self {
        Self {
            schema_version: ADAPTATION_SCHEMA_VERSION,
            vault_fingerprint,
            enabled: false,
            glossary: BTreeMap::new(),
            hub_notes: BTreeMap::new(),
            updated_at: None,
        }
    }

    /// Returns `true` when adaptation is opted-in and has at least one active signal.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.enabled && (!self.glossary.is_empty() || !self.hub_notes.is_empty())
    }

    /// Touch `updated_at` with an RFC3339 UTC timestamp.
    pub fn touch(&mut self) {
        self.updated_at = Some(Utc::now().to_rfc3339());
    }

    /// Validate and insert one or more glossary expansion targets for `term`.
    ///
    /// Returns `(canonical_term, newly_added_count)`.
    pub fn add_glossary_expansions(&mut self, term: &str, expansions: &[String]) -> Result<(String, usize)> {
        let key = normalize_glossary_term(term)?;
        if expansions.is_empty() {
            bail!("at least one glossary expansion target is required");
        }
        if !self.glossary.contains_key(&key) && self.glossary.len() >= MAX_GLOSSARY_ENTRIES {
            bail!("local glossary reached maximum capacity ({MAX_GLOSSARY_ENTRIES} entries)");
        }

        let mut cleaned_targets = Vec::with_capacity(expansions.len());
        for raw in expansions {
            let cleaned = normalize_glossary_expansion(raw)?;
            if normalize_match_text(&cleaned) == key {
                bail!("glossary expansion '{cleaned}' cannot be identical to term '{key}'");
            }
            cleaned_targets.push(cleaned);
        }

        let entry = self.glossary.entry(key.clone()).or_default();
        let mut added = 0usize;
        for target in cleaned_targets {
            let target_norm = normalize_match_text(&target);
            if entry
                .iter()
                .any(|existing| normalize_match_text(existing) == target_norm)
            {
                continue;
            }
            if entry.len() >= MAX_GLOSSARY_EXPANSIONS_PER_TERM {
                bail!("glossary term '{key}' reached maximum capacity ({MAX_GLOSSARY_EXPANSIONS_PER_TERM} expansions)");
            }
            entry.push(target);
            added += 1;
        }
        if added > 0 {
            self.touch();
        }
        Ok((key, added))
    }

    /// Remove a specific expansion or the entire glossary entry for `term`.
    ///
    /// Returns `true` when the state changed.
    pub fn remove_glossary(&mut self, term: &str, expansion: Option<&str>) -> Result<bool> {
        let key = normalize_glossary_term(term)?;
        let changed = match expansion {
            None => self.glossary.remove(&key).is_some(),
            Some(raw_exp) => {
                let target_norm = normalize_match_text(raw_exp);
                if target_norm.is_empty() {
                    bail!("glossary expansion to remove cannot be empty");
                }
                let mut removed = false;
                let mut remove_key = false;
                if let Some(list) = self.glossary.get_mut(&key) {
                    let before = list.len();
                    list.retain(|item| normalize_match_text(item) != target_norm);
                    removed = list.len() != before;
                    remove_key = list.is_empty();
                }
                if remove_key {
                    self.glossary.remove(&key);
                }
                removed
            }
        };
        if changed {
            self.touch();
        }
        Ok(changed)
    }

    /// Pin or update a vault-relative note path as a local citation hub.
    ///
    /// Enforces path traversal rejection, hardcoded secret-file rejection, `_staging/` exclusion,
    /// bounded weights (`0.0..=1.0`), and maximum entry count.
    pub fn pin_hub_note(
        &mut self,
        rel_path: &str,
        weight: Option<f64>,
        citations: Option<u32>,
        note: Option<String>,
    ) -> Result<String> {
        let norm_path = validate_hub_rel_path(rel_path)?;
        if !self.hub_notes.contains_key(&norm_path) && self.hub_notes.len() >= MAX_HUB_NOTES {
            bail!("local hub notes reached maximum capacity ({MAX_HUB_NOTES} entries)");
        }
        let resolved_weight = match weight {
            Some(w) => {
                if !w.is_finite() || !(0.0..=1.0).contains(&w) {
                    bail!("hub weight must be a finite number between 0.0 and 1.0 (got {w})");
                }
                w
            }
            None => self.hub_notes.get(&norm_path).map_or(1.0, |e| e.weight.clamp(0.0, 1.0)),
        };
        let cleaned_note = match note {
            Some(raw) => {
                let trimmed = collapse_whitespace(&raw);
                if trimmed.is_empty() {
                    None
                } else {
                    if trimmed.chars().count() > MAX_HUB_NOTE_CHARS {
                        bail!("hub note exceeds {MAX_HUB_NOTE_CHARS} characters");
                    }
                    if trimmed.chars().any(char::is_control) {
                        bail!("hub note must not contain control characters");
                    }
                    if contains_secret_material(&trimmed) {
                        bail!("refusing to store secret-like material in local adaptation state");
                    }
                    Some(trimmed)
                }
            }
            None => self.hub_notes.get(&norm_path).and_then(|e| e.note.clone()),
        };

        let existing_citations = self.hub_notes.get(&norm_path).map_or(0, |e| e.citation_count);
        let entry = HubNoteEntry {
            pinned: true,
            weight: resolved_weight,
            citation_count: citations.unwrap_or(existing_citations),
            note: cleaned_note,
        };
        self.hub_notes.insert(norm_path.clone(), entry);
        self.touch();
        Ok(norm_path)
    }

    /// Remove a pinned hub note entry by vault-relative path.
    ///
    /// Returns `true` if an entry was removed.
    pub fn unpin_hub_note(&mut self, rel_path: &str) -> Result<bool> {
        let norm_path =
            normalize_rel_path(rel_path).map_err(|err| anyhow::anyhow!("invalid hub note path '{rel_path}': {err}"))?;
        let removed = self.hub_notes.remove(&norm_path).is_some();
        if removed {
            self.touch();
        }
        Ok(removed)
    }

    /// Compute bounded, single-hop deterministic glossary expansion tokens for BM25 scoring.
    ///
    /// Returns an empty `Vec` immediately when adaptation is disabled or no glossary entries match.
    /// Preserves compound-identifier precision: when an expansion target produces a compound token
    /// (e.g. `jp_new_nisa`) that exists verbatim in the BM25 index, redundant subparts (`jp`, `new`)
    /// are omitted so unrelated notes are never OR-flooded.
    #[must_use]
    pub fn expand_query_tokens<F>(
        &self,
        effective_query: &str,
        query_tokens: &[String],
        has_postings: F,
    ) -> Vec<(String, f64)>
    where
        F: Fn(&str) -> bool,
    {
        if !self.enabled || self.glossary.is_empty() {
            return Vec::new();
        }
        let norm_query = normalize_match_text(effective_query);
        if norm_query.is_empty() {
            return Vec::new();
        }

        let mut seen: HashSet<String> = query_tokens.iter().cloned().collect();
        let mut expanded: Vec<(String, f64)> = Vec::new();

        for (key, targets) in &self.glossary {
            if expanded.len() >= MAX_QUERY_EXPANSION_TOKENS {
                break;
            }
            if !contains_phrase_with_boundaries(&norm_query, key) {
                continue;
            }
            for target in targets.iter().take(MAX_QUERY_EXPANSIONS_PER_TERM) {
                if expanded.len() >= MAX_QUERY_EXPANSION_TOKENS {
                    break;
                }
                let target_t2s = normalize_t2s(target);
                let target_tokens = tokenize_bilingual(&target_t2s);

                // Collect redundant subparts of compound identifiers that exist verbatim in BM25
                // (e.g. `jp_new_nisa` -> skip `jp`, `new`) and track fallback subparts when the
                // compound itself is absent from BM25.
                let mut indexed_compound_subparts: HashSet<&str> = HashSet::new();
                let mut unindexed_compound_subparts: HashSet<&str> = HashSet::new();
                for tok in &target_tokens {
                    if is_compound_identifier(tok) {
                        let target_set = if has_postings(tok) {
                            &mut indexed_compound_subparts
                        } else {
                            &mut unindexed_compound_subparts
                        };
                        for part in tok.split(['-', '_', '.']) {
                            if part.len() >= 2 && part != tok {
                                target_set.insert(part);
                            }
                        }
                    }
                }

                for tok in &target_tokens {
                    if expanded.len() >= MAX_QUERY_EXPANSION_TOKENS {
                        break;
                    }
                    if indexed_compound_subparts.contains(tok.as_str())
                        && !unindexed_compound_subparts.contains(tok.as_str())
                    {
                        continue;
                    }
                    if !seen.insert(tok.clone()) {
                        continue;
                    }
                    let weight = if unindexed_compound_subparts.contains(tok.as_str()) {
                        GLOSSARY_COMPOUND_FALLBACK_WEIGHT
                    } else {
                        GLOSSARY_EXPANSION_WEIGHT
                    };
                    expanded.push((tok.clone(), weight));
                }
            }
        }

        expanded
    }

    /// Deterministically expand a raw query string for optional local semantic embedding when
    /// adaptation is enabled and glossary entries match.
    #[must_use]
    pub fn expand_query_for_embedding(&self, raw_query: &str) -> String {
        if !self.enabled || self.glossary.is_empty() {
            return raw_query.to_owned();
        }
        let norm_query = normalize_match_text(raw_query);
        if norm_query.is_empty() {
            return raw_query.to_owned();
        }

        let mut aliases: Vec<&str> = Vec::new();
        let mut seen_norm: HashSet<String> = HashSet::new();
        let mut added_chars = 0usize;

        'outer: for (key, targets) in &self.glossary {
            if !contains_phrase_with_boundaries(&norm_query, key) {
                continue;
            }
            for target in targets.iter().take(MAX_QUERY_EXPANSIONS_PER_TERM) {
                let target_norm = normalize_match_text(target);
                if target_norm.is_empty()
                    || contains_phrase_with_boundaries(&norm_query, &target_norm)
                    || !seen_norm.insert(target_norm)
                {
                    continue;
                }
                let cost = target.chars().count() + 2;
                if added_chars + cost > MAX_EMBEDDING_EXPANSION_CHARS || aliases.len() >= MAX_QUERY_EXPANSION_TOKENS {
                    break 'outer;
                }
                added_chars += cost;
                aliases.push(target.as_str());
            }
        }

        if aliases.is_empty() {
            raw_query.to_owned()
        } else {
            format!("{} ({})", raw_query.trim(), aliases.join(", "))
        }
    }

    /// Compute the bounded deterministic BM25 multiplicative boost for a candidate note path.
    ///
    /// Returns `0.0` whenever adaptation is disabled or `rel_path` has no hub entry.
    #[must_use]
    pub fn hub_boost_for_path(&self, rel_path: &str) -> f64 {
        if !self.enabled {
            return 0.0;
        }
        let Some(entry) = self.hub_notes.get(rel_path) else {
            return 0.0;
        };
        let pin_term = if entry.pinned && entry.weight.is_finite() {
            ADAPTATION_HUB_PIN_WEIGHT * entry.weight.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let citation_term = if entry.citation_count > 0 {
            let log_sat = (1.0 + ADAPTATION_HUB_CITATION_SATURATION).ln();
            ADAPTATION_HUB_CITATION_WEIGHT * ((1.0 + f64::from(entry.citation_count)).ln() / log_sat).min(1.0)
        } else {
            0.0
        };
        (pin_term + citation_term).min(ADAPTATION_HUB_BOOST_MAX)
    }

    /// Sanitize a deserialized state loaded from disk, enforcing schema version, fingerprint match,
    /// bounds, path safety, and secret-material rejection.
    fn sanitize_loaded(mut self, expected_fingerprint: &str) -> Option<Self> {
        if self.schema_version != ADAPTATION_SCHEMA_VERSION || self.vault_fingerprint != expected_fingerprint {
            return None;
        }

        let mut clean_glossary = BTreeMap::new();
        for (raw_key, raw_targets) in std::mem::take(&mut self.glossary) {
            if clean_glossary.len() >= MAX_GLOSSARY_ENTRIES {
                break;
            }
            let Ok(key) = normalize_glossary_term(&raw_key) else {
                continue;
            };
            let mut clean_targets = Vec::new();
            for raw_target in raw_targets {
                if clean_targets.len() >= MAX_GLOSSARY_EXPANSIONS_PER_TERM {
                    break;
                }
                let Ok(cleaned) = normalize_glossary_expansion(&raw_target) else {
                    continue;
                };
                let target_norm = normalize_match_text(&cleaned);
                if target_norm == key
                    || clean_targets
                        .iter()
                        .any(|existing: &String| normalize_match_text(existing) == target_norm)
                {
                    continue;
                }
                clean_targets.push(cleaned);
            }
            if !clean_targets.is_empty() {
                clean_glossary.insert(key, clean_targets);
            }
        }
        self.glossary = clean_glossary;

        let mut clean_hubs = BTreeMap::new();
        for (raw_path, mut entry) in std::mem::take(&mut self.hub_notes) {
            if clean_hubs.len() >= MAX_HUB_NOTES {
                break;
            }
            let Ok(norm_path) = validate_hub_rel_path(&raw_path) else {
                continue;
            };
            entry.weight = if entry.weight.is_finite() {
                entry.weight.clamp(0.0, 1.0)
            } else if entry.pinned {
                1.0
            } else {
                0.0
            };
            entry.note = entry.note.and_then(|raw| {
                let trimmed = collapse_whitespace(&raw);
                if trimmed.is_empty()
                    || trimmed.chars().count() > MAX_HUB_NOTE_CHARS
                    || trimmed.chars().any(char::is_control)
                    || contains_secret_material(&trimmed)
                {
                    None
                } else {
                    Some(trimmed)
                }
            });
            if entry.pinned || entry.citation_count > 0 {
                clean_hubs.insert(norm_path, entry);
            }
        }
        self.hub_notes = clean_hubs;
        Some(self)
    }
}

/// On-device atomic store for per-vault adaptation JSON files (`<dir>/<vault-fingerprint>.json`).
#[derive(Debug, Clone)]
pub struct AdaptationStore {
    dir: PathBuf,
}

impl AdaptationStore {
    #[must_use]
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Resolve the on-disk JSON path for `vault_fingerprint`, validating fingerprint format strictly.
    pub fn state_path(&self, vault_fingerprint: &str) -> Result<PathBuf> {
        if !is_valid_adaptation_fingerprint(vault_fingerprint) {
            bail!(
                "invalid vault adaptation fingerprint '{vault_fingerprint}': expected 32 or 64 lowercase hex characters"
            );
        }
        Ok(self.dir.join(format!("{vault_fingerprint}.json")))
    }

    fn ensure_dir_not_symlink(&self) -> Result<()> {
        match fs::symlink_metadata(&self.dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    bail!(
                        "refusing to use symlinked adaptation directory '{}'",
                        self.dir.display()
                    );
                }
                if !meta.is_dir() {
                    bail!("adaptation directory path '{}' is not a directory", self.dir.display());
                }
                Ok(())
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => {
                Err(err).with_context(|| format!("failed to inspect adaptation directory '{}'", self.dir.display()))
            }
        }
    }

    /// Load and strictly validate the local adaptation state for `vault_fingerprint`.
    ///
    /// Returns `Ok(None)` strictly when no state file exists yet (`NotFound`). Refuses symlinks
    /// (both on `self.dir` and the state file with Unix `dev`/`ino` TOCTOU verification), enforces
    /// bounded reads (`<= MAX_ADAPTATION_FILE_BYTES`), and returns `Err` on unreadable, corrupted,
    /// mismatched-fingerprint, or unsupported-schema files so mutating CLI commands never wipe state.
    pub fn load_strict(&self, vault_fingerprint: &str) -> Result<Option<VaultAdaptationState>> {
        self.ensure_dir_not_symlink()?;
        let path = self.state_path(vault_fingerprint)?;
        let link_meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(err).with_context(|| format!("failed to inspect adaptation state '{}'", path.display()));
            }
        };
        if link_meta.file_type().is_symlink() {
            bail!("refusing to read symlinked adaptation state '{}'", path.display());
        }
        if !link_meta.is_file() {
            bail!("adaptation state path '{}' is not a regular file", path.display());
        }
        if link_meta.len() > MAX_ADAPTATION_FILE_BYTES as u64 {
            bail!(
                "adaptation state '{}' exceeds maximum size ({} > {MAX_ADAPTATION_FILE_BYTES} bytes)",
                path.display(),
                link_meta.len()
            );
        }

        let file = OpenOptions::new()
            .read(true)
            .open(&path)
            .with_context(|| format!("failed to open adaptation state '{}'", path.display()))?;
        let opened_meta = file
            .metadata()
            .with_context(|| format!("failed to stat opened adaptation state '{}'", path.display()))?;
        if !opened_meta.is_file() {
            bail!("opened adaptation state '{}' is not a regular file", path.display());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if link_meta.dev() != opened_meta.dev() || link_meta.ino() != opened_meta.ino() {
                bail!(
                    "adaptation state '{}' changed concurrently while opening (TOCTOU guard)",
                    path.display()
                );
            }
        }
        if opened_meta.len() > MAX_ADAPTATION_FILE_BYTES as u64 {
            bail!(
                "adaptation state '{}' exceeds maximum size ({} > {MAX_ADAPTATION_FILE_BYTES} bytes)",
                path.display(),
                opened_meta.len()
            );
        }

        let mut buf = Vec::with_capacity(opened_meta.len().min(MAX_ADAPTATION_FILE_BYTES as u64) as usize);
        file.take((MAX_ADAPTATION_FILE_BYTES as u64) + 1)
            .read_to_end(&mut buf)
            .with_context(|| format!("failed to read adaptation state '{}'", path.display()))?;
        if buf.len() > MAX_ADAPTATION_FILE_BYTES {
            bail!(
                "adaptation state '{}' exceeded maximum size ({MAX_ADAPTATION_FILE_BYTES} bytes) during read",
                path.display()
            );
        }

        let raw = String::from_utf8(buf)
            .with_context(|| format!("adaptation state '{}' is not valid UTF-8", path.display()))?;
        let parsed: VaultAdaptationState = serde_json::from_str(&raw).with_context(|| {
            format!(
                "failed to parse adaptation state '{}' (fix the JSON or run `kb-rag-agent adaptation reset`)",
                path.display()
            )
        })?;
        if parsed.schema_version != ADAPTATION_SCHEMA_VERSION {
            bail!(
                "unsupported adaptation state schema_version {} in '{}' (expected {ADAPTATION_SCHEMA_VERSION})",
                parsed.schema_version,
                path.display()
            );
        }
        if parsed.vault_fingerprint != vault_fingerprint {
            bail!(
                "adaptation state '{}' fingerprint mismatch (expected '{vault_fingerprint}', found '{}')",
                path.display(),
                parsed.vault_fingerprint
            );
        }
        let sanitized = parsed
            .sanitize_loaded(vault_fingerprint)
            .context("adaptation state failed sanitization")?;
        Ok(Some(sanitized))
    }

    /// Load and sanitize the local adaptation state for `vault_fingerprint`.
    ///
    /// Returns `None` fail-closed when no state file exists or when an unreadable, symlinked,
    /// oversized, corrupted, or mismatched file is ignored during live search/startup.
    #[must_use]
    pub fn load(&self, vault_fingerprint: &str) -> Option<VaultAdaptationState> {
        self.load_strict(vault_fingerprint).ok().flatten()
    }

    /// Atomically persist `state` under `self.dir/<vault-fingerprint>.json` with `0600` permissions on Unix.
    pub fn save_atomic(&self, state: &VaultAdaptationState) -> Result<PathBuf> {
        self.ensure_dir_not_symlink()?;
        let target_path = self.state_path(&state.vault_fingerprint)?;
        if let Ok(meta) = fs::symlink_metadata(&target_path)
            && meta.file_type().is_symlink()
        {
            bail!(
                "refusing to write adaptation state through symlink '{}'",
                target_path.display()
            );
        }

        let payload = serde_json::to_string_pretty(state).context("failed to serialize vault adaptation state")?;
        if payload.len() > MAX_ADAPTATION_FILE_BYTES {
            bail!(
                "refusing to persist oversized adaptation state ({} > {MAX_ADAPTATION_FILE_BYTES} bytes)",
                payload.len()
            );
        }
        if contains_secret_material(&payload) {
            bail!("refusing to persist secret-like material into local adaptation state");
        }

        fs::create_dir_all(&self.dir)
            .with_context(|| format!("failed to create adaptation directory '{}'", self.dir.display()))?;
        self.ensure_dir_not_symlink()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700));
        }

        let seq = ADAPTATION_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = self.dir.join(format!(
            ".adaptation-{}-{seq}-{}.tmp",
            std::process::id(),
            &state.vault_fingerprint[..12]
        ));

        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::OpenOptionsExt;
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&tmp_path)
                .with_context(|| format!("failed to create temp adaptation file '{}'", tmp_path.display()))?
        };
        #[cfg(not(unix))]
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)
            .with_context(|| format!("failed to create temp adaptation file '{}'", tmp_path.display()))?;

        if let Err(err) = file.write_all(payload.as_bytes()).and_then(|()| file.sync_all()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err).with_context(|| format!("failed to write adaptation file '{}'", tmp_path.display()));
        }
        drop(file);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(err) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)) {
                let _ = fs::remove_file(&tmp_path);
                return Err(err).with_context(|| format!("failed to enforce 0600 mode on '{}'", tmp_path.display()));
            }
        }

        if let Err(err) = fs::rename(&tmp_path, &target_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err).with_context(|| format!("failed to finalize adaptation file '{}'", target_path.display()));
        }

        Ok(target_path)
    }

    /// Delete the local adaptation state file for `vault_fingerprint` without touching any vault files.
    ///
    /// Returns `Ok(true)` if a state file existed and was deleted, `Ok(false)` if already absent.
    pub fn reset(&self, vault_fingerprint: &str) -> Result<bool> {
        self.ensure_dir_not_symlink()?;
        let target_path = self.state_path(vault_fingerprint)?;
        match fs::symlink_metadata(&target_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    bail!(
                        "refusing to remove symlinked adaptation path '{}'",
                        target_path.display()
                    );
                }
                fs::remove_file(&target_path)
                    .with_context(|| format!("failed to delete adaptation state '{}'", target_path.display()))?;
                Ok(true)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(err).with_context(|| {
                format!(
                    "failed to inspect adaptation state '{}' for reset",
                    target_path.display()
                )
            }),
        }
    }
}

/// Resolve the default local vault adaptation state directory:
/// - `$XDG_CACHE_HOME/kb-rag-agent/adaptation` when `XDG_CACHE_HOME` is set and non-empty
/// - `%LOCALAPPDATA%\kb-rag-agent\cache\adaptation` on Windows when `LOCALAPPDATA` is set and non-empty
/// - `$HOME/.cache/kb-rag-agent/adaptation` (or `%USERPROFILE%\.cache\kb-rag-agent\adaptation`)
pub fn default_adaptation_dir() -> Result<PathBuf> {
    default_adaptation_dir_from_env(
        cfg!(windows),
        std::env::var_os("XDG_CACHE_HOME"),
        std::env::var_os("LOCALAPPDATA"),
        std::env::var_os("HOME"),
        std::env::var_os("USERPROFILE"),
    )
}

/// Pure helper backing [`default_adaptation_dir`] for deterministic cross-platform testing.
pub fn default_adaptation_dir_from_env(
    is_windows: bool,
    xdg_cache_home: Option<OsString>,
    local_app_data: Option<OsString>,
    home: Option<OsString>,
    userprofile: Option<OsString>,
) -> Result<PathBuf> {
    if let Some(xdg) = xdg_cache_home
        && !xdg.is_empty()
    {
        return Ok(PathBuf::from(xdg).join("kb-rag-agent").join("adaptation"));
    }

    if is_windows
        && let Some(local_data) = local_app_data
        && !local_data.is_empty()
    {
        return Ok(PathBuf::from(local_data)
            .join("kb-rag-agent")
            .join("cache")
            .join("adaptation"));
    }

    let base_home = home
        .filter(|v| !v.is_empty())
        .or_else(|| userprofile.filter(|v| !v.is_empty()))
        .context("could not determine cache home directory (XDG_CACHE_HOME/LOCALAPPDATA/HOME/USERPROFILE unset)")?;

    Ok(PathBuf::from(base_home)
        .join(".cache")
        .join("kb-rag-agent")
        .join("adaptation"))
}

/// Resolve the effective local adaptation directory honoring:
/// 1. explicit CLI `--adaptation-dir`
/// 2. `KB_RAG_ADAPTATION_DIR` environment variable
/// 3. `config.json` `adaptation.state_dir`
/// 4. [`default_adaptation_dir`]
pub fn resolve_adaptation_dir(explicit: Option<&Path>, config_state_dir: Option<&Path>) -> Result<PathBuf> {
    if let Some(dir) = explicit
        && !dir.as_os_str().is_empty()
    {
        return Ok(dir.to_path_buf());
    }
    if let Some(env_dir) = std::env::var_os("KB_RAG_ADAPTATION_DIR")
        && !env_dir.is_empty()
    {
        return Ok(PathBuf::from(env_dir));
    }
    if let Some(dir) = config_state_dir
        && !dir.as_os_str().is_empty()
    {
        return Ok(dir.to_path_buf());
    }
    default_adaptation_dir()
}

/// Parse an optional boolean environment variable (`true`/`1`/`yes`/`on` vs `false`/`0`/`no`/`off`).
#[must_use]
pub fn parse_env_bool(raw: Option<&str>) -> Option<bool> {
    let trimmed = raw?.trim().to_ascii_lowercase();
    match trimmed.as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

/// Compute a stable, deterministic 32-char lowercase hex BLAKE3 identity fingerprint for a vault
/// mount configuration (independent of note contents or `--vault` argument ordering).
#[must_use]
pub fn vault_adaptation_fingerprint(mounts: &[VaultMount]) -> String {
    let mut normalized: Vec<(String, PathBuf)> = mounts
        .iter()
        .map(|m| {
            let canon = fs::canonicalize(&m.path)
                .map(clean_canonical_vault_path)
                .unwrap_or_else(|_| clean_canonical_vault_path(m.path.clone()));
            (m.name.trim().to_ascii_lowercase(), canon)
        })
        .collect();
    normalized.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let pairs: Vec<(&str, &Path)> = normalized.iter().map(|(n, p)| (n.as_str(), p.as_path())).collect();
    vault_adaptation_fingerprint_from_pairs(&pairs)
}

/// Compute a stable 32-char lowercase hex BLAKE3 adaptation fingerprint from `(mount_name, canonical_root)` pairs.
#[must_use]
pub fn vault_adaptation_fingerprint_from_pairs(pairs: &[(&str, &Path)]) -> String {
    let mut normalized: Vec<(String, String)> = pairs
        .iter()
        .map(|(name, path)| {
            let clean = clean_canonical_vault_path((*path).to_path_buf());
            (name.trim().to_ascii_lowercase(), clean.to_string_lossy().into_owned())
        })
        .collect();
    normalized.sort();

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"kb-rag-agent:adaptation:v1\0");
    for (name, path_str) in normalized {
        hasher.update(&(name.len() as u64).to_le_bytes());
        hasher.update(name.as_bytes());
        hasher.update(b"\0");
        hasher.update(&(path_str.len() as u64).to_le_bytes());
        hasher.update(path_str.as_bytes());
        hasher.update(b"\0");
    }
    let hex = hasher.finalize().to_hex().to_string();
    hex[..32].to_owned()
}

/// Returns `true` when `raw` is a valid 32- or 64-character lowercase hex adaptation fingerprint.
#[must_use]
pub fn is_valid_adaptation_fingerprint(raw: &str) -> bool {
    (raw.len() == 32 || raw.len() == 64) && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Load the effective runtime adaptation state for `mounts`, enforcing the opt-in-by-default gate:
///
/// 1. `KB_RAG_ADAPTATION_ENABLED=false` -> immediately disabled (`None`).
/// 2. `KB_RAG_ADAPTATION_ENABLED=true` -> enabled (applies loaded state entries if present).
/// 3. Otherwise, `config.adaptation.enabled == false` -> immediately disabled (`None`).
/// 4. Otherwise -> enabled only when the local state file exists and has `enabled == true`.
#[must_use]
pub fn load_effective_adaptation(
    mounts: &[VaultMount],
    config_adaptation: Option<&AgentAdaptationConfig>,
    adaptation_dir: &Path,
) -> Option<VaultAdaptationState> {
    let env_override = parse_env_bool(std::env::var("KB_RAG_ADAPTATION_ENABLED").ok().as_deref());
    load_effective_adaptation_with_override(mounts, config_adaptation, adaptation_dir, env_override)
}

/// Pure helper backing [`load_effective_adaptation`] for deterministic unit testing without global env mutation.
#[must_use]
pub fn load_effective_adaptation_with_override(
    mounts: &[VaultMount],
    config_adaptation: Option<&AgentAdaptationConfig>,
    adaptation_dir: &Path,
    env_override: Option<bool>,
) -> Option<VaultAdaptationState> {
    if env_override == Some(false) {
        return None;
    }
    if env_override.is_none() && config_adaptation.is_some_and(|cfg| !cfg.enabled) {
        return None;
    }

    let fingerprint = vault_adaptation_fingerprint(mounts);
    let store = AdaptationStore::new(adaptation_dir.to_path_buf());
    let mut state = store.load(&fingerprint)?;
    if env_override == Some(true) {
        state.enabled = true;
    }
    if state.enabled { Some(state) } else { None }
}

/// Normalize and validate a glossary term/acronym key.
pub fn normalize_glossary_term(raw: &str) -> Result<String> {
    let collapsed = collapse_whitespace(raw);
    if collapsed.is_empty() {
        bail!("glossary term cannot be empty");
    }
    if collapsed.chars().count() > MAX_GLOSSARY_TERM_CHARS {
        bail!("glossary term exceeds {MAX_GLOSSARY_TERM_CHARS} characters");
    }
    if collapsed.chars().any(char::is_control) {
        bail!("glossary term must not contain control characters");
    }
    if contains_secret_material(&collapsed) {
        bail!("refusing to store secret-like material in local glossary");
    }
    Ok(normalize_match_text(&collapsed))
}

/// Normalize and validate a glossary expansion target while preserving readable casing.
pub fn normalize_glossary_expansion(raw: &str) -> Result<String> {
    let collapsed = collapse_whitespace(raw);
    if collapsed.is_empty() {
        bail!("glossary expansion cannot be empty");
    }
    if collapsed.chars().count() > MAX_GLOSSARY_EXPANSION_CHARS {
        bail!("glossary expansion exceeds {MAX_GLOSSARY_EXPANSION_CHARS} characters");
    }
    if collapsed.chars().any(char::is_control) {
        bail!("glossary expansion must not contain control characters");
    }
    if contains_secret_material(&collapsed) {
        bail!("refusing to store secret-like material in local glossary");
    }
    let tokens = tokenize_bilingual(&normalize_t2s(&collapsed));
    if tokens.is_empty() {
        bail!("glossary expansion '{collapsed}' must contain at least one indexable term");
    }
    Ok(collapsed)
}

/// Validate a vault-relative note path for local hub pinning.
pub fn validate_hub_rel_path(raw: &str) -> Result<String> {
    let norm = normalize_rel_path(raw).map_err(|err| anyhow::anyhow!("invalid hub note path '{raw}': {err}"))?;
    if norm.is_empty() {
        bail!("hub note path cannot be empty");
    }
    if norm.chars().any(char::is_control) {
        bail!("hub note path must not contain control characters");
    }
    if contains_secret_material(&norm) {
        bail!("refusing to store secret-like material in local hub note path");
    }
    if norm.split('/').any(|seg| seg.eq_ignore_ascii_case("_staging")) {
        bail!("refusing to pin quarantined staging path '{norm}' as a hub note");
    }
    if IgnoreRules::default_rules().is_credential_file(&norm) {
        bail!("refusing to pin secret/credential path '{norm}' as a hub note");
    }
    Ok(norm)
}

fn collapse_whitespace(input: &str) -> String {
    input.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn normalize_match_text(input: &str) -> String {
    collapse_whitespace(&normalize_t2s(input)).to_ascii_lowercase()
}

#[inline]
fn is_ascii_ident_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_' || ch == '-'
}

/// Returns `true` when `needle` occurs in `haystack` respecting ASCII identifier boundaries
/// (`[a-z0-9_-]`) on ASCII edges while allowing natural substring matching on CJK edges.
///
/// Ensures e.g. acronym `"cr"` matches `"cr policy"` or `"(cr)"` while never matching `"crash"`
/// or the atomic identifier `"cr-019"`.
#[must_use]
pub fn contains_phrase_with_boundaries(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    let starts_ascii_ident = needle.chars().next().is_some_and(is_ascii_ident_char);
    let ends_ascii_ident = needle.chars().next_back().is_some_and(is_ascii_ident_char);

    let mut search_from = 0usize;
    while let Some(rel_idx) = haystack[search_from..].find(needle) {
        let start = search_from + rel_idx;
        let end = start + needle.len();

        let left_ok = !starts_ascii_ident
            || haystack[..start]
                .chars()
                .next_back()
                .is_none_or(|c| !is_ascii_ident_char(c));
        let right_ok = !ends_ascii_ident || haystack[end..].chars().next().is_none_or(|c| !is_ascii_ident_char(c));
        if left_ok && right_ok {
            return true;
        }

        let Some(first_ch) = haystack[start..].chars().next() else {
            break;
        };
        search_from = start + first_ch.len_utf8();
    }
    false
}

/// Returns `true` when `persisted_cfg` targets the exact same canonical vault mount set as `mounts`.
///
/// Prevents per-vault CLI commands targeting an ad-hoc `--vault` from reading or mutating an
/// unrelated host `config.json`.
#[must_use]
pub fn config_matches_vault_mounts(persisted_cfg: &crate::config::AgentConfig, target_fingerprint: &str) -> bool {
    let Ok(cfg_mounts) = persisted_cfg.resolved_mounts() else {
        return false;
    };
    vault_adaptation_fingerprint(&cfg_mounts) == target_fingerprint
}

/// Summary snapshot returned by `kb-rag-agent adaptation status` / `inspect` / mutating subcommands.
#[derive(Debug, Clone, Serialize)]
pub struct AdaptationStatusReport {
    pub vault_fingerprint: String,
    pub state_path: String,
    pub state_exists: bool,
    pub enabled: bool,
    pub state_file_enabled: bool,
    pub config_enabled: Option<bool>,
    pub env_override: Option<bool>,
    pub glossary_count: usize,
    pub hub_note_count: usize,
    pub updated_at: Option<String>,
    pub local_only: bool,
    pub server_retention_bytes: u64,
}

/// Build an [`AdaptationStatusReport`] describing the exact local adaptation status for a vault.
#[must_use]
pub fn build_status_report(
    vault_fingerprint: &str,
    state_path: &Path,
    state: Option<&VaultAdaptationState>,
    config_adaptation: Option<&AgentAdaptationConfig>,
    env_override: Option<bool>,
) -> AdaptationStatusReport {
    let state_file_enabled = state.is_some_and(|s| s.enabled);
    let config_enabled = config_adaptation.map(|c| c.enabled);
    let effective_enabled = match env_override {
        Some(false) => false,
        Some(true) => state.is_some(),
        None => {
            if config_enabled == Some(false) {
                false
            } else {
                state_file_enabled
            }
        }
    };
    AdaptationStatusReport {
        vault_fingerprint: vault_fingerprint.to_owned(),
        state_path: state_path.display().to_string(),
        state_exists: state.is_some(),
        enabled: effective_enabled,
        state_file_enabled,
        config_enabled,
        env_override,
        glossary_count: state.map_or(0, |s| s.glossary.len()),
        hub_note_count: state.map_or(0, |s| s.hub_notes.len()),
        updated_at: state.and_then(|s| s.updated_at.clone()),
        local_only: true,
        server_retention_bytes: 0,
    }
}

/// Format an [`AdaptationStatusReport`] as concise human-readable text.
#[must_use]
pub fn format_adaptation_status_human(report: &AdaptationStatusReport) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Local Vault Adaptation: {} (local-only, 0 B uploaded)",
        if report.enabled {
            "ENABLED"
        } else {
            "DISABLED (default)"
        }
    );
    let _ = writeln!(out, "  Vault fingerprint: {}", report.vault_fingerprint);
    let _ = writeln!(
        out,
        "  State file:        {} ({})",
        report.state_path,
        if report.state_exists { "present" } else { "absent" }
    );
    let _ = writeln!(out, "  Glossary entries:  {}", report.glossary_count);
    let _ = writeln!(out, "  Hub notes:         {}", report.hub_note_count);
    if let Some(env_val) = report.env_override {
        let _ = writeln!(out, "  Env override:      KB_RAG_ADAPTATION_ENABLED={env_val}");
    }
    if let Some(ref ts) = report.updated_at {
        let _ = writeln!(out, "  Updated at:        {ts}");
    }
    out
}

/// Format a full user-inspectable local adaptation report (status + glossary + hub notes).
#[must_use]
pub fn format_adaptation_inspect_human(
    report: &AdaptationStatusReport,
    state: Option<&VaultAdaptationState>,
) -> String {
    use std::fmt::Write as _;
    let mut out = format_adaptation_status_human(report);
    let Some(state) = state else {
        let _ = writeln!(out, "\nNo local adaptation state file exists for this vault.");
        return out;
    };
    let _ = writeln!(out, "\nGlossary ({}):", state.glossary.len());
    if state.glossary.is_empty() {
        let _ = writeln!(out, "  (none)");
    } else {
        for (term, targets) in &state.glossary {
            let _ = writeln!(out, "  {term} -> {}", targets.join(", "));
        }
    }
    let _ = writeln!(out, "\nHub Notes ({}):", state.hub_notes.len());
    if state.hub_notes.is_empty() {
        let _ = writeln!(out, "  (none)");
    } else {
        for (path, entry) in &state.hub_notes {
            let note_part = entry.note.as_deref().map(|n| format!(" — {n}")).unwrap_or_default();
            let _ = writeln!(
                out,
                "  {path} [pinned={}, weight={:.2}, citations={}]{note_part}",
                entry.pinned, entry.weight, entry.citation_count
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "kb_rag_adaptation_{label}_{}_{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn default_adaptation_dir_follows_xdg_windows_and_home_precedence() {
        let xdg = default_adaptation_dir_from_env(
            false,
            Some(OsString::from("/tmp/xdg-cache")),
            None,
            Some(OsString::from("/home/alice")),
            None,
        )
        .expect("xdg dir");
        assert_eq!(xdg, PathBuf::from("/tmp/xdg-cache/kb-rag-agent/adaptation"));

        let win = default_adaptation_dir_from_env(
            true,
            None,
            Some(OsString::from(r"C:\Users\alice\AppData\Local")),
            None,
            Some(OsString::from(r"C:\Users\alice")),
        )
        .expect("windows dir");
        assert_eq!(
            win,
            PathBuf::from(r"C:\Users\alice\AppData\Local")
                .join("kb-rag-agent")
                .join("cache")
                .join("adaptation")
        );

        let home = default_adaptation_dir_from_env(false, None, None, Some(OsString::from("/home/alice")), None)
            .expect("home dir");
        assert_eq!(home, PathBuf::from("/home/alice/.cache/kb-rag-agent/adaptation"));
    }

    #[test]
    fn fingerprint_is_stable_across_mount_order() {
        let dir = temp_dir("fp");
        let a = dir.join("notes");
        let b = dir.join("papers");
        fs::create_dir_all(&a).expect("mkdir a");
        fs::create_dir_all(&b).expect("mkdir b");

        let fp1 = vault_adaptation_fingerprint(&[
            VaultMount {
                name: "notes".to_owned(),
                path: a.clone(),
            },
            VaultMount {
                name: "papers".to_owned(),
                path: b.clone(),
            },
        ]);
        let fp2 = vault_adaptation_fingerprint(&[
            VaultMount {
                name: "papers".to_owned(),
                path: b,
            },
            VaultMount {
                name: "notes".to_owned(),
                path: a,
            },
        ]);
        assert_eq!(fp1, fp2);
        assert!(is_valid_adaptation_fingerprint(&fp1));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn glossary_expansion_respects_boundaries_compounds_and_single_hop() {
        let mut state = VaultAdaptationState::new("0123456789abcdef0123456789abcdef".to_owned());
        state.enabled = true;
        state
            .add_glossary_expansions("K8S", &["kubernetes".to_owned()])
            .expect("add K8S");
        state
            .add_glossary_expansions("NISA", &["jp_new_nisa".to_owned()])
            .expect("add NISA");
        state
            .add_glossary_expansions("CR", &["closed route".to_owned()])
            .expect("add CR");
        state
            .add_glossary_expansions("kubernetes", &["container_orchestrator".to_owned()])
            .expect("add chained rule");

        // Single-hop only: K8S -> kubernetes, does NOT chain into container_orchestrator.
        let k8s_exp = state.expand_query_tokens("K8S ingress", &["k8s".to_owned(), "ingress".to_owned()], |_| true);
        assert_eq!(k8s_exp, vec![("kubernetes".to_owned(), GLOSSARY_EXPANSION_WEIGHT)]);

        // Compound identifier present in BM25: emits `jp_new_nisa` without flooding `jp` / `new`.
        let nisa_exp = state.expand_query_tokens("NISA limit", &["nisa".to_owned(), "limit".to_owned()], |t| {
            t == "jp_new_nisa"
        });
        assert_eq!(nisa_exp, vec![("jp_new_nisa".to_owned(), GLOSSARY_EXPANSION_WEIGHT)]);

        // Boundary safety: `CR-019` and `crash` do NOT trigger `CR -> closed route`.
        assert!(
            state
                .expand_query_tokens("CR-019 crash", &["cr-019".to_owned(), "crash".to_owned()], |_| true)
                .is_empty()
        );
        // Standalone `CR` DOES trigger `closed route`.
        let cr_exp = state.expand_query_tokens("CR policy", &["cr".to_owned(), "policy".to_owned()], |_| true);
        assert_eq!(
            cr_exp,
            vec![
                ("closed".to_owned(), GLOSSARY_EXPANSION_WEIGHT),
                ("route".to_owned(), GLOSSARY_EXPANSION_WEIGHT),
            ]
        );

        // Disabled state yields zero expansions.
        state.enabled = false;
        assert!(
            state
                .expand_query_tokens(
                    "K8S NISA CR",
                    &["k8s".to_owned(), "nisa".to_owned(), "cr".to_owned()],
                    |_| true
                )
                .is_empty()
        );
    }

    #[test]
    fn store_roundtrip_enforces_0600_and_rejects_secrets_and_symlinks() {
        let dir = temp_dir("store");
        let store = AdaptationStore::new(dir.clone());
        let fp = "abcdef0123456789abcdef0123456789".to_owned();
        let mut state = VaultAdaptationState::new(fp.clone());
        state.enabled = true;
        state
            .add_glossary_expansions("K8S", &["kubernetes".to_owned()])
            .expect("add glossary");
        state
            .pin_hub_note(
                "architecture/k8s_hub.md",
                Some(0.9),
                Some(5),
                Some("Core hub".to_owned()),
            )
            .expect("pin hub");

        // Secret material and unsafe paths are rejected.
        assert!(
            state
                .add_glossary_expansions("KEY", &["sk-proj-secret1234567890".to_owned()])
                .is_err()
        );
        assert!(state.pin_hub_note(".env", None, None, None).is_err());
        assert!(state.pin_hub_note("_staging/draft.md", None, None, None).is_err());
        assert!(state.pin_hub_note("_STAGING/draft.md", None, None, None).is_err());
        assert!(state.pin_hub_note("notes/_staging/draft.md", None, None, None).is_err());
        assert!(
            state
                .pin_hub_note("notes/sk-proj-secret1234567890.md", None, None, None)
                .is_err()
        );
        assert!(state.pin_hub_note("notes/bad\npath.md", None, None, None).is_err());
        assert!(state.pin_hub_note("../escape.md", None, None, None).is_err());

        let saved = store.save_atomic(&state).expect("save atomic");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&saved).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "adaptation file must be 0600 on Unix");
        }

        let loaded = store.load(&fp).expect("load state");
        assert_eq!(loaded.glossary, state.glossary);
        assert_eq!(loaded.hub_notes, state.hub_notes);
        assert!(loaded.enabled);

        assert!(store.reset(&fp).expect("reset deletes file"));
        assert!(!saved.exists());
        assert!(store.load(&fp).is_none());
        assert!(!store.reset(&fp).expect("idempotent second reset"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn store_rejects_symlink_targets_fail_closed() {
        use std::os::unix::fs::symlink;

        let dir = temp_dir("symlink");
        let store = AdaptationStore::new(dir.clone());
        let fp = "11112222333344445555666677778888".to_owned();
        let decoy = dir.join("decoy.json");
        fs::write(&decoy, "{}").expect("write decoy");
        let target = store.state_path(&fp).expect("state path");
        symlink(&decoy, &target).expect("create symlink");

        assert!(store.load(&fp).is_none(), "load must refuse symlinked state files");
        assert!(
            store.load_strict(&fp).is_err(),
            "load_strict must error on symlinked state files"
        );
        let state = VaultAdaptationState::new(fp.clone());
        assert!(
            store.save_atomic(&state).is_err(),
            "save_atomic must refuse overwriting a symlink"
        );
        assert!(store.reset(&fp).is_err(), "reset must refuse removing a symlink");

        // Symlinked adaptation directory itself must also be rejected across all operations.
        let real_dir = dir.join("real_dir");
        fs::create_dir_all(&real_dir).expect("mkdir real_dir");
        let sym_dir = dir.join("sym_dir");
        symlink(&real_dir, &sym_dir).expect("symlink dir");
        let sym_store = AdaptationStore::new(sym_dir);
        assert!(sym_store.load(&fp).is_none());
        assert!(sym_store.load_strict(&fp).is_err());
        assert!(sym_store.save_atomic(&state).is_err());
        assert!(sym_store.reset(&fp).is_err());

        // Corrupted JSON must fail closed in load_strict instead of returning Ok(None).
        let corrupt_fp = "99998888777766665555444433332222".to_owned();
        let corrupt_path = store.state_path(&corrupt_fp).expect("corrupt path");
        fs::write(&corrupt_path, "{ not valid json").expect("write corrupt json");
        assert!(store.load(&corrupt_fp).is_none());
        assert!(store.load_strict(&corrupt_fp).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn embedding_expansion_and_effective_precedence_gates_work() {
        let dir = temp_dir("precedence");
        let vault_dir = dir.join("vault");
        let adapt_dir = dir.join("adapt");
        fs::create_dir_all(&vault_dir).expect("mkdir vault");
        let mounts = vec![VaultMount {
            name: String::new(),
            path: vault_dir,
        }];
        let fp = vault_adaptation_fingerprint(&mounts);
        let store = AdaptationStore::new(adapt_dir.clone());

        let mut state = VaultAdaptationState::new(fp.clone());
        state.enabled = true;
        state
            .add_glossary_expansions("K8S", &["kubernetes".to_owned()])
            .expect("add K8S");
        assert_eq!(
            state.expand_query_for_embedding("K8S ingress"),
            "K8S ingress (kubernetes)"
        );
        // Already contains expansion -> unchanged
        assert_eq!(
            state.expand_query_for_embedding("K8S kubernetes ingress"),
            "K8S kubernetes ingress"
        );
        state.enabled = false;
        assert_eq!(state.expand_query_for_embedding("K8S ingress"), "K8S ingress");

        // Persist disabled state
        store.save_atomic(&state).expect("save disabled");
        assert!(load_effective_adaptation_with_override(&mounts, None, &adapt_dir, None).is_none());
        // Env=true activates stored state entries
        assert!(
            load_effective_adaptation_with_override(&mounts, None, &adapt_dir, Some(true))
                .is_some_and(|s| s.enabled && s.glossary.contains_key("k8s"))
        );

        // Persist enabled state
        state.enabled = true;
        store.save_atomic(&state).expect("save enabled");
        assert!(load_effective_adaptation_with_override(&mounts, None, &adapt_dir, None).is_some());
        // Config kill-switch disables
        let cfg_off = AgentAdaptationConfig {
            enabled: false,
            state_dir: None,
        };
        assert!(load_effective_adaptation_with_override(&mounts, Some(&cfg_off), &adapt_dir, None).is_none());
        // Env=false kill-switch disables even when config+state enabled
        let cfg_on = AgentAdaptationConfig {
            enabled: true,
            state_dir: None,
        };
        assert!(load_effective_adaptation_with_override(&mounts, Some(&cfg_on), &adapt_dir, Some(false)).is_none());

        let _ = fs::remove_dir_all(&dir);
    }
}
