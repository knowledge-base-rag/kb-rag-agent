use std::cmp::Ordering;

use jiff::tz::Offset;
use jiff::{Timestamp, civil};
use kb_sync::tunnel::TunnelFrontmatterFilter;
use kb_vault::normalize_t2s;
use serde_json::Value;

/// Priority frontmatter keys automatically surfaced in compact `query_notes` rows when `include_fields` is omitted.
const DEFAULT_SURFACED_FM_KEYS: &[&str] = &[
    "status",
    "effective_date",
    "date",
    "updated",
    "created",
    "owner",
    "author",
    "company",
    "document",
    "category",
    "region",
    "tier",
    "version",
    "superseded_by",
    "priority",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DateBoundKind {
    Start,
    End,
}

fn parse_rfc3339_timestamp(s: &str) -> Option<Timestamp> {
    // Require strict RFC 3339 syntax (`YYYY-MM-DD[T|t| ]HH:MM:SS[.frac](Z|z|±HH:MM)`)
    // so ISO 8601 coarse timestamps (`2024-06-30T09Z`, `2024-06-30T09:30Z`), basic
    // offsets (`+0000`), and RFC 9557 `[Zone]` annotations continue to fail closed.
    let b = s.as_bytes();
    if b.len() < 20 {
        return None;
    }
    let is_digits = |slice: &[u8]| slice.iter().all(u8::is_ascii_digit);
    if !is_digits(&b[0..4])
        || b[4] != b'-'
        || !is_digits(&b[5..7])
        || b[7] != b'-'
        || !is_digits(&b[8..10])
        || !matches!(b[10], b'T' | b't' | b' ')
        || !is_digits(&b[11..13])
        || b[13] != b':'
        || !is_digits(&b[14..16])
        || b[16] != b':'
        || !is_digits(&b[17..19])
    {
        return None;
    }
    let mut tz_start = 19;
    if b.get(tz_start) == Some(&b'.') {
        tz_start += 1;
        let frac_start = tz_start;
        while tz_start < b.len() && b[tz_start].is_ascii_digit() {
            tz_start += 1;
        }
        if tz_start == frac_start {
            return None;
        }
    }
    let tz = &b[tz_start..];
    let valid_tz = matches!(tz, [b'Z' | b'z'])
        || (tz.len() == 6
            && matches!(tz[0], b'+' | b'-')
            && is_digits(&tz[1..3])
            && tz[3] == b':'
            && is_digits(&tz[4..6]));
    if !valid_tz {
        return None;
    }
    s.parse::<Timestamp>().ok()
}

fn utc_date_bound_ts(d: civil::Date, bound: DateBoundKind) -> Option<i64> {
    let dt = match bound {
        DateBoundKind::Start => d.at(0, 0, 0, 0),
        DateBoundKind::End => d.at(23, 59, 59, 0),
    };
    Offset::UTC.to_timestamp(dt).ok().map(Timestamp::as_second)
}

/// Parses an ISO/Obsidian date or timestamp string into UTC epoch seconds.
///
/// Accepts RFC3339 (`2025-03-14T10:30:00Z`), `YYYY-MM-DD`, `YYYY/MM/DD`, `YYYY-MM`, and `YYYY`.
/// When `bound` is [`DateBoundKind::End`], date-only precision expands to the inclusive end of that
/// day/month/year so `date_before: "2025-03-14"` matches timestamps anywhere on `2025-03-14`.
pub fn parse_flexible_timestamp(raw: &str, bound: DateBoundKind) -> Option<i64> {
    let trimmed = raw.trim().trim_matches(['"', '\'']);
    if trimmed.is_empty() {
        return None;
    }

    if let Some(ts) = parse_rfc3339_timestamp(trimmed) {
        return Some(ts.as_second());
    }
    if let Ok(ndt) = civil::DateTime::strptime("%Y-%m-%d %H:%M:%S", trimmed)
        .or_else(|_| civil::DateTime::strptime("%Y-%m-%dT%H:%M:%S", trimmed))
        .or_else(|_| civil::DateTime::strptime("%Y-%m-%d %H:%M", trimmed))
    {
        return Offset::UTC.to_timestamp(ndt).ok().map(Timestamp::as_second);
    }

    let normalized = trimmed.replace('/', "-");
    if let Ok(d) = civil::Date::strptime("%Y-%m-%d", &normalized) {
        return utc_date_bound_ts(d, bound);
    }

    // YYYY-MM
    let parts: Vec<&str> = normalized.split('-').collect();
    if parts.len() == 2
        && parts[0].len() == 4
        && parts[1].len() == 2
        && let (Ok(y), Ok(m)) = (parts[0].parse::<i16>(), parts[1].parse::<i8>())
    {
        let start = civil::Date::new(y, m, 1).ok()?;
        let target = match bound {
            DateBoundKind::Start => start,
            DateBoundKind::End => civil::Date::new(y, m, start.days_in_month()).ok()?,
        };
        return utc_date_bound_ts(target, bound);
    }

    // Compact YYYYMMDD (e.g. yt-dlp `upload_date: "20250601"`).
    if normalized.len() == 8
        && normalized.bytes().all(|b| b.is_ascii_digit())
        && let Ok(d) = civil::Date::strptime("%Y%m%d", &normalized)
    {
        return utc_date_bound_ts(d, bound);
    }

    // YYYY
    if normalized.len() == 4
        && normalized.bytes().all(|b| b.is_ascii_digit())
        && let Ok(y) = normalized.parse::<i16>()
    {
        let target = match bound {
            DateBoundKind::Start => civil::Date::new(y, 1, 1).ok()?,
            DateBoundKind::End => civil::Date::new(y, 12, 31).ok()?,
        };
        return utc_date_bound_ts(target, bound);
    }

    None
}

/// Resolves a dotted frontmatter key path (e.g. `"status"` or `"review.owner"`) with case-insensitive fallback.
pub fn lookup_frontmatter_key<'a>(fm: &'a Value, key_path: &str) -> Option<&'a Value> {
    let mut current = fm;
    for segment in key_path.split('.').map(str::trim).filter(|s| !s.is_empty()) {
        let obj = current.as_object()?;
        if let Some(exact) = obj.get(segment) {
            current = exact;
        } else if let Some((_, val)) = obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(segment)) {
            current = val;
        } else {
            return None;
        }
    }
    Some(current)
}

/// Extracts a UTC epoch timestamp from either `updated_at` (when `date_field` is `None` or `"updated_at"`)
/// or a YAML frontmatter key.
pub fn extract_note_date_ts(fm: &Value, updated_at: Option<Timestamp>, date_field: Option<&str>) -> Option<i64> {
    match date_field.map(str::trim).filter(|s| !s.is_empty()) {
        None | Some("updated_at") | Some("modified") | Some("mtime") => updated_at.map(Timestamp::as_second),
        Some(field) => {
            let val = lookup_frontmatter_key(fm, field)?;
            parse_fm_timestamp_value(val, DateBoundKind::Start)
        }
    }
}

/// Priority frontmatter timestamp keys checked in order by `as_of` when `as_of_field` is omitted.
///
/// Full-precision date/timestamp fields (`known_at_ts` through `created`) are checked before coarse
/// 4-digit `year`, which is checked before falling back to filesystem mtime (`updated_at`) unless
/// strict no-mtime-fallback mode is enabled.
pub const DEFAULT_AS_OF_FM_KEYS: &[&str] = &[
    "known_at_ts",
    "effective_date",
    "published_at",
    "published",
    "upload_date",
    "date",
    "updated",
    "created",
    "year",
];

/// Returns `true` when an explicit `as_of_field` refers to filesystem mtime (`updated_at` / `modified` / `mtime`).
fn is_mtime_as_of_field(field: &str) -> bool {
    matches!(field, "updated_at" | "modified" | "mtime")
}

/// Returns `true` when a frontmatter value is explicitly null or blank whitespace.
fn is_empty_fm_value(val: &Value) -> bool {
    matches!(val, Value::Null) || val.as_str().is_some_and(|s| s.trim().is_empty())
}

/// Parses an optional `as_of` cutoff timestamp into an inclusive UTC end-of-period epoch second.
///
/// Rejects explicit blank `as_of` or `as_of_field` values as well as `as_of_field` without
/// `as_of`, so callers never silently fall back to unfiltered search or default timestamp columns.
pub fn parse_as_of_cutoff(as_of: Option<&str>, as_of_field: Option<&str>) -> Result<Option<i64>, String> {
    parse_as_of_cutoff_with_strict(as_of, as_of_field, false)
}

/// Parses an optional `as_of` cutoff timestamp with explicit strict PIT (`strict_as_of`) validation.
///
/// In addition to [`parse_as_of_cutoff`] checks, rejects:
/// - `strict_as_of = true` when `as_of` is omitted, and
/// - `strict_as_of = true` combined with a filesystem mtime `as_of_field` (`updated_at`,
///   `modified`, or `mtime`).
pub fn parse_as_of_cutoff_with_strict(
    as_of: Option<&str>,
    as_of_field: Option<&str>,
    strict_as_of: bool,
) -> Result<Option<i64>, String> {
    let field_clean = match as_of_field {
        None => None,
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err("as_of_field must be a non-empty frontmatter key".to_string());
            }
            Some(trimmed)
        }
    };
    let as_of_clean = match as_of {
        None => None,
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err("as_of must be a non-empty YYYY-MM-DD, YYYY-MM, YYYY, or RFC3339 timestamp".to_string());
            }
            Some(trimmed)
        }
    };
    match as_of_clean {
        None => {
            if field_clean.is_some() {
                return Err("as_of_field requires a non-empty 'as_of' cutoff timestamp".to_string());
            }
            if strict_as_of {
                return Err("strict_as_of requires a non-empty 'as_of' cutoff timestamp".to_string());
            }
            Ok(None)
        }
        Some(raw) => {
            if strict_as_of && let Some(field) = field_clean.filter(|f| is_mtime_as_of_field(f)) {
                return Err(format!(
                    "strict_as_of cannot be combined with filesystem mtime as_of_field '{field}'"
                ));
            }
            parse_flexible_timestamp(raw, DateBoundKind::End)
                .map(Some)
                .ok_or_else(|| format!("invalid as_of '{raw}'; expected YYYY-MM-DD, YYYY-MM, YYYY, or RFC3339"))
        }
    }
}

/// Extracts the conservative point-in-time note timestamp used for `as_of` evaluation.
///
/// Coarse frontmatter dates (`YYYY`, `YYYY-MM`, `YYYY-MM-DD`) resolve using [`DateBoundKind::End`]
/// (fail-closed) so a year-only `"2024"` note cannot leak into `as_of: "2024-02-01"` and a
/// day-only `"2024-06-30"` note cannot leak into an intraday `as_of: "2024-06-30T09:30:00Z"`.
///
/// When `as_of_field` is explicit, uses only that field (or file `updated_at` for `updated_at`/
/// `modified`/`mtime`). Otherwise checks [`DEFAULT_AS_OF_FM_KEYS`] in priority order, failing
/// closed (no fallthrough) if a higher-priority key is present and non-empty but unparseable, and
/// falling back to file `updated_at` only when no priority key is populated.
pub fn extract_as_of_note_ts(fm: &Value, updated_at: Option<Timestamp>, as_of_field: Option<&str>) -> Option<i64> {
    extract_as_of_note_ts_with_strict(fm, updated_at, as_of_field, false)
}

/// Extracts the conservative point-in-time note timestamp used for `as_of` evaluation, optionally
/// failing closed without filesystem mtime fallback when `strict_as_of` is `true`.
///
/// When `strict_as_of` is `true`:
/// - Notes lacking any populated key in [`DEFAULT_AS_OF_FM_KEYS`] return `None` instead of falling
///   back to mutable filesystem mtime (`updated_at`).
/// - Explicit filesystem mtime fields (`updated_at`, `modified`, `mtime`) also return `None`
///   (defense-in-depth fail-closed).
pub fn extract_as_of_note_ts_with_strict(
    fm: &Value,
    updated_at: Option<Timestamp>,
    as_of_field: Option<&str>,
    strict_as_of: bool,
) -> Option<i64> {
    if let Some(field) = as_of_field.map(str::trim).filter(|s| !s.is_empty()) {
        if is_mtime_as_of_field(field) {
            if strict_as_of {
                return None;
            }
            return updated_at.map(Timestamp::as_second);
        }
        let val = lookup_frontmatter_key(fm, field)?;
        if is_empty_fm_value(val) {
            return None;
        }
        return parse_fm_timestamp_value(val, DateBoundKind::End);
    }
    for key in DEFAULT_AS_OF_FM_KEYS {
        if let Some(val) = lookup_frontmatter_key(fm, key)
            && !is_empty_fm_value(val)
        {
            // Many Obsidian/Hugo/Quartz/Jekyll vaults use boolean `published: true/false` flags
            // alongside `date`/`created`/`year`; skip boolean `published` flags during default
            // key discovery so those notes continue to resolve via their date fields.
            if *key == "published" && val.is_boolean() {
                continue;
            }
            return parse_fm_timestamp_value(val, DateBoundKind::End);
        }
    }
    if strict_as_of {
        None
    } else {
        updated_at.map(Timestamp::as_second)
    }
}

/// Parses a frontmatter timestamp value using the requested day/month/year boundary.
///
/// Supports ISO/compact date strings, 4-digit integer years (`YYYY`), 8-digit compact integer
/// dates (`YYYYMMDD`, e.g. `yt-dlp` `upload_date`), and genuine Unix epoch seconds (`>= 100_000_000`).
/// Small malformed integers (e.g. `year: 25`) and invalid 8-digit dates fail closed (`None`) so they
/// cannot decode as 1970-era timestamps and leak future notes into historical `as_of` queries.
fn parse_fm_timestamp_value(val: &Value, bound: DateBoundKind) -> Option<i64> {
    match val {
        Value::String(s) => parse_flexible_timestamp(s, bound),
        Value::Number(n) => {
            let i = n.as_i64()?;
            if (1000..=9999).contains(&i) || (10_000_000..=99_999_999).contains(&i) {
                parse_flexible_timestamp(&i.to_string(), bound)
            } else if i >= 100_000_000 {
                Some(i)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Returns `true` when a note's `status` is a supersession/obsolescence state (`superseded`,
/// `deprecated`, `archived`, `obsolete`, `已废止`, `废止`) AND its `superseded_at` timestamp is
/// strictly after `cutoff_ts` (meaning the note was NOT yet superseded at the `as_of` cutoff).
///
/// Draft notes (`status: draft`) return `false` so drafts remain demoted during historical replay.
pub fn is_superseded_only_after_as_of(fm: &Value, cutoff_ts: i64) -> bool {
    let status = fm
        .get("status")
        .and_then(Value::as_str)
        .map(normalize_t2s)
        .unwrap_or_default();
    if !matches!(
        status.as_str(),
        "superseded" | "deprecated" | "archived" | "obsolete" | "已废止" | "废止"
    ) {
        return false;
    }
    lookup_frontmatter_key(fm, "superseded_at")
        .filter(|val| !is_empty_fm_value(val))
        .and_then(|val| parse_fm_timestamp_value(val, DateBoundKind::Start))
        .is_some_and(|sup_ts| sup_ts > cutoff_ts)
}

/// Fail-closed point-in-time version-valid predicate for `as_of` retrieval.
///
/// Returns `true` iff:
/// 1. The note has a parseable timestamp `note_ts` (undated or malformed-priority notes are
///    excluded to prevent leakage),
/// 2. `note_ts <= cutoff_ts` (coarse dates resolve to end-of-period to prevent look-ahead),
/// 3. If the note declares a non-empty `superseded_at`, it is parseable and strictly `> cutoff_ts`
///    (malformed values fail closed; notes already superseded on or before `as_of` are excluded,
///    while notes superseded *after* `as_of` remain visible during historical replay), and
/// 4. If the note declares a non-empty `valid_until`, it is parseable and `>= cutoff_ts`
///    (malformed values fail closed; inclusive of date-only `valid_until: "2024-06-30"` on
///    `as_of: "2024-06-30"`, excluded on `2024-07-01`).
pub fn matches_as_of_filter(
    fm: &Value,
    updated_at: Option<Timestamp>,
    as_of_field: Option<&str>,
    cutoff_ts: i64,
) -> bool {
    matches_as_of_filter_with_strict(fm, updated_at, as_of_field, cutoff_ts, false)
}

/// Fail-closed point-in-time version-valid predicate for `as_of` retrieval with explicit
/// `strict_as_of` (no filesystem mtime fallback) control.
pub fn matches_as_of_filter_with_strict(
    fm: &Value,
    updated_at: Option<Timestamp>,
    as_of_field: Option<&str>,
    cutoff_ts: i64,
    strict_as_of: bool,
) -> bool {
    let Some(note_ts) = extract_as_of_note_ts_with_strict(fm, updated_at, as_of_field, strict_as_of) else {
        return false;
    };
    if note_ts > cutoff_ts {
        return false;
    }
    if let Some(val) = lookup_frontmatter_key(fm, "superseded_at")
        && !is_empty_fm_value(val)
    {
        let Some(sup_ts) = parse_fm_timestamp_value(val, DateBoundKind::Start) else {
            return false;
        };
        if sup_ts <= cutoff_ts {
            return false;
        }
    }
    if let Some(val) = lookup_frontmatter_key(fm, "valid_until")
        && !is_empty_fm_value(val)
    {
        let Some(valid_until_ts) = parse_fm_timestamp_value(val, DateBoundKind::End) else {
            return false;
        };
        if valid_until_ts < cutoff_ts {
            return false;
        }
    }
    true
}

/// Checks multi-tag boolean filters (`tags_all` AND, `tags_any` OR, `tags_not` NOT).
pub fn matches_tag_boolean_filters(
    note_tags: &[String],
    tags_all: &[String],
    tags_any: &[String],
    tags_not: &[String],
) -> bool {
    let has_tag = |needle_raw: &str| -> bool {
        let needle = needle_raw.trim().trim_start_matches('#');
        if needle.is_empty() {
            return true;
        }
        note_tags.iter().any(|t| t.eq_ignore_ascii_case(needle))
    };

    for req in tags_all {
        let cleaned = req.trim().trim_start_matches('#');
        if !cleaned.is_empty() && !has_tag(cleaned) {
            return false;
        }
    }

    let active_any: Vec<&str> = tags_any
        .iter()
        .map(|s| s.trim().trim_start_matches('#'))
        .filter(|s| !s.is_empty())
        .collect();
    if !active_any.is_empty() && !active_any.iter().any(|t| has_tag(t)) {
        return false;
    }

    for excl in tags_not {
        let cleaned = excl.trim().trim_start_matches('#');
        if !cleaned.is_empty() && has_tag(cleaned) {
            return false;
        }
    }

    true
}

/// Validates a [`TunnelFrontmatterFilter`] before running against all notes.
pub fn validate_frontmatter_filter(filter: &TunnelFrontmatterFilter) -> Result<(), String> {
    if filter.key.trim().is_empty() {
        return Err("frontmatter filter 'key' must not be empty".to_string());
    }
    let op = filter.op.trim().to_ascii_lowercase();
    match op.as_str() {
        "exists" | "not_exists" => Ok(()),
        "eq" | "ne" | "contains" | "in" | "gt" | "gte" | "lt" | "lte" => {
            if filter.value.is_none() {
                return Err(format!(
                    "frontmatter filter on '{}' with op '{}' requires 'value'",
                    filter.key, op
                ));
            }
            Ok(())
        }
        other => Err(format!(
            "unsupported frontmatter filter op '{other}'; allowed: eq, ne, contains, in, gt, gte, lt, lte, exists, not_exists"
        )),
    }
}

/// Evaluates a single structured frontmatter predicate against a note's parsed YAML JSON.
pub fn matches_frontmatter_filter(fm: &Value, filter: &TunnelFrontmatterFilter) -> bool {
    let op = filter.op.trim().to_ascii_lowercase();
    let found = lookup_frontmatter_key(fm, filter.key.trim());

    match op.as_str() {
        "exists" => found.is_some_and(is_present_value),
        "not_exists" => !found.is_some_and(is_present_value),
        "eq" => {
            let Some(actual) = found else {
                return false;
            };
            let Some(expected) = filter.value.as_ref() else {
                return false;
            };
            value_matches_eq(actual, expected)
        }
        "ne" => {
            let Some(expected) = filter.value.as_ref() else {
                return false;
            };
            match found {
                Some(actual) => !value_matches_eq(actual, expected),
                None => true,
            }
        }
        "contains" => {
            let Some(actual) = found else {
                return false;
            };
            let Some(expected) = filter.value.as_ref() else {
                return false;
            };
            let needle = normalize_t2s(&value_to_plain_string(expected)).to_lowercase();
            if needle.is_empty() {
                return false;
            }
            match actual {
                Value::Array(items) => items.iter().any(|item| {
                    normalize_t2s(&value_to_plain_string(item))
                        .to_lowercase()
                        .contains(&needle)
                }),
                _ => normalize_t2s(&value_to_plain_string(actual))
                    .to_lowercase()
                    .contains(&needle),
            }
        }
        "in" => {
            let Some(actual) = found else {
                return false;
            };
            let Some(expected) = filter.value.as_ref() else {
                return false;
            };
            match expected {
                Value::Array(items) => items.iter().any(|item| value_matches_eq(actual, item)),
                Value::String(csv) => csv
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .any(|item| value_matches_eq(actual, &Value::String(item.to_string()))),
                other => value_matches_eq(actual, other),
            }
        }
        "gt" | "gte" | "lt" | "lte" => {
            let Some(actual) = found else {
                return false;
            };
            let Some(expected) = filter.value.as_ref() else {
                return false;
            };
            let Some(ord) = compare_frontmatter_values(actual, expected, op.as_str()) else {
                return false;
            };
            match op.as_str() {
                "gt" => ord == Ordering::Greater,
                "gte" => ord != Ordering::Less,
                "lt" => ord == Ordering::Less,
                "lte" => ord != Ordering::Greater,
                _ => false,
            }
        }
        _ => false,
    }
}

fn is_present_value(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::String(s) => !s.trim().is_empty(),
        Value::Array(a) => !a.is_empty(),
        _ => true,
    }
}

fn value_matches_eq(actual: &Value, expected: &Value) -> bool {
    if let Value::Array(items) = actual {
        return items.iter().any(|item| value_matches_eq(item, expected));
    }
    if let (Some(a), Some(b)) = (value_as_f64(actual), value_as_f64(expected)) {
        return (a - b).abs() <= 1e-9 * a.abs().max(b.abs()).max(1.0);
    }
    if let (Some(a), Some(b)) = (value_as_bool(actual), value_as_bool(expected)) {
        return a == b;
    }
    let a_str = normalize_t2s(value_to_plain_string(actual).trim()).to_lowercase();
    let b_str = normalize_t2s(value_to_plain_string(expected).trim()).to_lowercase();
    !a_str.is_empty() && a_str == b_str
}

/// Compares two YAML frontmatter values (numbers -> dates -> case-insensitive strings).
pub fn compare_frontmatter_values(actual: &Value, expected: &Value, op_hint: &str) -> Option<Ordering> {
    // Prefer date comparison when strings look like ISO dates (e.g. "2025-01-15") before bare number parsing.
    let bound = match op_hint {
        "lte" | "gt" => DateBoundKind::End,
        _ => DateBoundKind::Start,
    };
    if let (Value::String(a_s), Value::String(b_s)) = (actual, expected)
        && let (Some(a_ts), Some(b_ts)) = (
            parse_flexible_timestamp(a_s, DateBoundKind::Start),
            parse_flexible_timestamp(b_s, bound),
        )
    {
        return Some(a_ts.cmp(&b_ts));
    }
    if let (Some(a), Some(b)) = (value_as_f64(actual), value_as_f64(expected)) {
        return a.partial_cmp(&b);
    }
    if let (Some(a_ts), Some(b_ts)) = (
        parse_flexible_timestamp(&value_to_plain_string(actual), DateBoundKind::Start),
        parse_flexible_timestamp(&value_to_plain_string(expected), bound),
    ) {
        return Some(a_ts.cmp(&b_ts));
    }
    let a_str = normalize_t2s(value_to_plain_string(actual).trim()).to_lowercase();
    let b_str = normalize_t2s(value_to_plain_string(expected).trim()).to_lowercase();
    if a_str.is_empty() && b_str.is_empty() {
        return None;
    }
    Some(a_str.cmp(&b_str))
}

#[derive(Debug, Clone)]
enum FmSortKey {
    Date(i64),
    Number(f64),
    Bool(bool),
    Text(String),
}

impl FmSortKey {
    fn from_value(v: &Value) -> Self {
        match v {
            Value::String(s) => {
                if let Some(ts) = parse_flexible_timestamp(s, DateBoundKind::Start) {
                    return Self::Date(ts);
                }
                if let Ok(n) = s.trim().parse::<f64>()
                    && n.is_finite()
                {
                    return Self::Number(n);
                }
                Self::Text(normalize_t2s(s.trim()).to_lowercase())
            }
            Value::Number(n) => match n.as_f64().filter(|f| f.is_finite()) {
                Some(f) => Self::Number(f),
                None => Self::Text(n.to_string()),
            },
            Value::Bool(b) => Self::Bool(*b),
            other => Self::Text(normalize_t2s(value_to_plain_string(other).trim()).to_lowercase()),
        }
    }

    const fn discriminant_rank(&self) -> u8 {
        match self {
            Self::Date(_) => 0,
            Self::Number(_) => 1,
            Self::Bool(_) => 2,
            Self::Text(_) => 3,
        }
    }

    fn cmp_total(&self, other: &Self) -> Ordering {
        self.discriminant_rank()
            .cmp(&other.discriminant_rank())
            .then_with(|| match (self, other) {
                (Self::Date(a), Self::Date(b)) => a.cmp(b),
                (Self::Number(a), Self::Number(b)) => a.total_cmp(b),
                (Self::Bool(a), Self::Bool(b)) => a.cmp(b),
                (Self::Text(a), Self::Text(b)) => a.cmp(b),
                _ => Ordering::Equal,
            })
    }
}

/// Compares optional frontmatter values using a mathematically total order (`None` always sorts last).
pub fn compare_optional_fm_sort(a: Option<&Value>, b: Option<&Value>, desc: bool) -> Ordering {
    match (a, b) {
        (Some(va), Some(vb)) => {
            let ord = FmSortKey::from_value(va).cmp_total(&FmSortKey::from_value(vb));
            if desc { ord.reverse() } else { ord }
        }
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

fn value_as_f64(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64().filter(|f| f.is_finite()),
        Value::String(s) => s.trim().parse::<f64>().ok().filter(|f| f.is_finite()),
        _ => None,
    }
}

fn value_as_bool(v: &Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

pub fn value_to_plain_string(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        Value::Array(items) => items
            .iter()
            .map(value_to_plain_string)
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(", "),
        Value::Object(_) => v.to_string(),
    }
}

/// Formats a compact, bounded inline frontmatter summary for `query_notes` or `peek_notes`.
pub fn format_compact_frontmatter(
    fm: &Value,
    requested_fields: &[String],
    max_fields: usize,
    max_val_chars: usize,
) -> Vec<(String, String)> {
    let Some(obj) = fm.as_object() else {
        return Vec::new();
    };
    if obj.is_empty() {
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut seen_keys = Vec::new();

    if !requested_fields.is_empty() {
        for key in requested_fields {
            let trimmed = key.trim();
            if trimmed.is_empty() || seen_keys.iter().any(|k: &String| k.eq_ignore_ascii_case(trimmed)) {
                continue;
            }
            if let Some(val) = lookup_frontmatter_key(fm, trimmed)
                && is_present_value(val)
            {
                out.push((
                    trimmed.to_string(),
                    truncate_compact(&value_to_plain_string(val), max_val_chars),
                ));
                seen_keys.push(trimmed.to_string());
                if out.len() >= max_fields {
                    break;
                }
            }
        }
        return out;
    }

    for &priority in DEFAULT_SURFACED_FM_KEYS {
        if let Some((actual_k, val)) = obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(priority))
            && is_present_value(val)
        {
            out.push((
                actual_k.clone(),
                truncate_compact(&value_to_plain_string(val), max_val_chars),
            ));
            seen_keys.push(actual_k.clone());
            if out.len() >= max_fields {
                return out;
            }
        }
    }

    // Include remaining scalar/short keys (excluding `tags`/`aliases` already shown separately).
    let mut extra_keys: Vec<&String> = obj.keys().collect();
    extra_keys.sort();
    for k in extra_keys {
        if k.eq_ignore_ascii_case("tags")
            || k.eq_ignore_ascii_case("aliases")
            || seen_keys.iter().any(|s| s.eq_ignore_ascii_case(k))
        {
            continue;
        }
        if let Some(val) = obj.get(k)
            && is_present_value(val)
        {
            out.push((k.clone(), truncate_compact(&value_to_plain_string(val), max_val_chars)));
            if out.len() >= max_fields {
                break;
            }
        }
    }

    out
}

fn truncate_compact(raw: &str, max_chars: usize) -> String {
    let single_line: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut chars = single_line.chars();
    let prefix: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{prefix}...")
    } else {
        prefix
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn parses_flexible_iso_dates_and_bounds() {
        let start = parse_flexible_timestamp("2025-03-14", DateBoundKind::Start).expect("start date");
        let end = parse_flexible_timestamp("2025-03-14", DateBoundKind::End).expect("end date");
        assert_eq!(end - start, 86_399);

        let month_end = parse_flexible_timestamp("2024-02", DateBoundKind::End).expect("leap feb end");
        let feb29_end = parse_flexible_timestamp("2024-02-29", DateBoundKind::End).expect("feb 29 end");
        assert_eq!(month_end, feb29_end);

        let year_start = parse_flexible_timestamp("2026", DateBoundKind::Start).expect("year start");
        let jan1 = parse_flexible_timestamp("2026-01-01", DateBoundKind::Start).expect("jan1");
        assert_eq!(year_start, jan1);

        // Strict RFC 3339 offsets, fractional seconds, separators, and naive UTC formats.
        let utc_ts = parse_flexible_timestamp("2025-03-14T10:30:00Z", DateBoundKind::Start).expect("utc Z");
        assert_eq!(
            parse_flexible_timestamp("2025-03-14T19:30:00+09:00", DateBoundKind::Start),
            Some(utc_ts)
        );
        assert_eq!(
            parse_flexible_timestamp("2025-03-14t05:30:00.500-05:00", DateBoundKind::End),
            Some(utc_ts)
        );
        assert_eq!(
            parse_flexible_timestamp("2025-03-14 10:30:00z", DateBoundKind::Start),
            Some(utc_ts)
        );
        assert_eq!(
            parse_flexible_timestamp("2025-03-14 10:30:00", DateBoundKind::Start),
            Some(utc_ts)
        );
        assert_eq!(
            parse_flexible_timestamp("2025-03-14T10:30:00", DateBoundKind::Start),
            Some(utc_ts)
        );
        assert_eq!(
            parse_flexible_timestamp("2025-03-14 10:30", DateBoundKind::Start),
            Some(utc_ts)
        );
        assert_eq!(
            parse_flexible_timestamp("2025/03/14", DateBoundKind::Start),
            Some(start)
        );
        assert_eq!(parse_flexible_timestamp("20250314", DateBoundKind::End), Some(end));

        // Non-RFC-3339 forms (coarse hour/minute, basic offsets, RFC 9557 zone annotations,
        // compact timestamps, trailing dot) must fail closed.
        for rejected in [
            "2024-06-30T09Z",
            "2024-06-30T09:30Z",
            "2024-06-30T09:30+00:00",
            "2025-03-01 16:30:00+0000",
            "2025-03-14T10:30:00Z[UTC]",
            "2025-03-14T10:30:00+09:00[Asia/Tokyo]",
            "20250314T103000Z",
            "2025-03-14T10:30:00.Z",
            "2025-03-14T10:30:00,5Z",
        ] {
            assert_eq!(
                parse_flexible_timestamp(rejected, DateBoundKind::End),
                None,
                "expected {rejected:?} to fail closed"
            );
        }
    }

    #[test]
    fn evaluates_frontmatter_predicates_and_boolean_tags() {
        let fm = json!({
            "status": "Active",
            "effective_date": "2025-06-01",
            "page": 57,
            "owners": ["Alice", "Bob"],
            "review": { "tier": "gold" }
        });

        assert!(matches_frontmatter_filter(
            &fm,
            &TunnelFrontmatterFilter {
                key: "status".into(),
                op: "eq".into(),
                value: Some(json!("active")),
            }
        ));
        assert!(matches_frontmatter_filter(
            &fm,
            &TunnelFrontmatterFilter {
                key: "owners".into(),
                op: "eq".into(),
                value: Some(json!("bob")),
            }
        ));
        assert!(matches_frontmatter_filter(
            &fm,
            &TunnelFrontmatterFilter {
                key: "review.tier".into(),
                op: "in".into(),
                value: Some(json!(["silver", "gold"])),
            }
        ));
        assert!(matches_frontmatter_filter(
            &fm,
            &TunnelFrontmatterFilter {
                key: "page".into(),
                op: "gte".into(),
                value: Some(json!(50)),
            }
        ));
        assert!(matches_frontmatter_filter(
            &fm,
            &TunnelFrontmatterFilter {
                key: "effective_date".into(),
                op: "gt".into(),
                value: Some(json!("2025-01-01")),
            }
        ));
        assert!(matches_frontmatter_filter(
            &fm,
            &TunnelFrontmatterFilter {
                key: "superseded_by".into(),
                op: "not_exists".into(),
                value: None,
            }
        ));

        let tags = vec!["finance".into(), "sec-filing".into(), "active".into()];
        assert!(matches_tag_boolean_filters(
            &tags,
            &["finance".into(), "#active".into()],
            &["sec-filing".into(), "other".into()],
            &["draft".into()],
        ));
        assert!(!matches_tag_boolean_filters(
            &tags,
            &["finance".into()],
            &[],
            &["sec-filing".into()],
        ));
    }

    #[test]
    fn compare_optional_fm_sort_is_total_order_across_mixed_types() {
        let mut vals = [
            Some(json!("2")),
            Some(json!("10")),
            Some(json!("1a")),
            Some(json!("2025-01-01")),
            Some(json!(true)),
            None,
            Some(json!(3.5)),
            Some(json!("2024-12-31")),
        ];
        vals.sort_by(|a, b| compare_optional_fm_sort(a.as_ref(), b.as_ref(), false));
        // Verify transitivity across every triple (no driftsort cycle possible).
        for i in 0..vals.len() {
            for j in i..vals.len() {
                assert_ne!(
                    compare_optional_fm_sort(vals[i].as_ref(), vals[j].as_ref(), false),
                    Ordering::Greater
                );
            }
        }
        assert!(vals.last().unwrap().is_none(), "None must sort last");
    }

    #[test]
    fn as_of_filter_enforces_point_in_time_and_supersession_semantics() {
        assert_eq!(parse_as_of_cutoff(None, None).unwrap(), None);
        assert!(parse_as_of_cutoff(None, Some("known_at_ts")).is_err());
        assert!(parse_as_of_cutoff(Some("not-a-date"), None).is_err());

        let cutoff_2024_06_30 = parse_as_of_cutoff(Some("2024-06-30"), None).unwrap().unwrap();
        let cutoff_2025_03_15 = parse_as_of_cutoff(Some("2025-03-15"), None).unwrap().unwrap();

        // 1. Fail-closed on completely undated notes (no frontmatter date, no file mtime).
        assert!(!matches_as_of_filter(&json!({}), None, None, cutoff_2025_03_15));

        // 2. Default priority prefers known_at_ts over effective_date and file mtime.
        let filing_v1 = json!({
            "known_at_ts": "2024-02-15T21:14:00Z",
            "effective_date": "2023-12-31",
            "superseded_at": "2025-03-01T16:30:00Z",
        });
        let mtime_2026: Timestamp = "2026-01-01T00:00:00Z".parse().unwrap();
        // Visible on 2024-06-30 (before the 2025-03-01 amendment), hidden on 2025-03-15 (after amendment).
        assert!(matches_as_of_filter(
            &filing_v1,
            Some(mtime_2026),
            None,
            cutoff_2024_06_30
        ));
        assert!(!matches_as_of_filter(
            &filing_v1,
            Some(mtime_2026),
            None,
            cutoff_2025_03_15
        ));

        // 3. Future filing (2025-03-01) is hidden on 2024-06-30 and visible on 2025-03-15.
        let filing_v2 = json!({
            "known_at_ts": "2025-03-01T16:30:00Z",
        });
        assert!(!matches_as_of_filter(
            &filing_v2,
            Some(mtime_2026),
            None,
            cutoff_2024_06_30
        ));
        assert!(matches_as_of_filter(
            &filing_v2,
            Some(mtime_2026),
            None,
            cutoff_2025_03_15
        ));

        // 4. Explicit as_of_field is fail-closed when missing on a note even if other dates exist.
        assert!(!matches_as_of_filter(
            &json!({"date": "2024-01-01"}),
            Some(mtime_2026),
            Some("known_at_ts"),
            cutoff_2025_03_15
        ));

        // 5. valid_until is inclusive on its own day and exclusive the day after.
        let policy = json!({
            "effective_date": "2024-01-01",
            "valid_until": "2024-06-30",
        });
        let cutoff_2024_07_01 = parse_as_of_cutoff(Some("2024-07-01"), None).unwrap().unwrap();
        assert!(matches_as_of_filter(&policy, None, None, cutoff_2024_06_30));
        assert!(!matches_as_of_filter(&policy, None, None, cutoff_2024_07_01));

        // 6. Explicit blank `as_of` or `as_of_field` is rejected instead of silently disabling filtering.
        assert!(parse_as_of_cutoff(Some(""), None).is_err());
        assert!(parse_as_of_cutoff(Some("   "), None).is_err());
        assert!(parse_as_of_cutoff(Some("2024-06-30"), Some("")).is_err());
        assert!(parse_as_of_cutoff(Some("2024-06-30"), Some("   ")).is_err());

        // 7. Coarse note dates resolve fail-closed to end-of-period to prevent look-ahead leakage.
        let cutoff_2024_02_01 = parse_as_of_cutoff(Some("2024-02-01"), None).unwrap().unwrap();
        let cutoff_2024_06_30_am = parse_as_of_cutoff(Some("2024-06-30T09:30:00Z"), None).unwrap().unwrap();
        assert!(!matches_as_of_filter(
            &json!({"date": "2024"}),
            None,
            None,
            cutoff_2024_02_01
        ));
        assert!(!matches_as_of_filter(
            &json!({"date": 2024}),
            None,
            None,
            cutoff_2024_02_01
        ));
        assert!(!matches_as_of_filter(
            &json!({"known_at_ts": "2024-06-30"}),
            None,
            None,
            cutoff_2024_06_30_am
        ));
        assert!(matches_as_of_filter(
            &json!({"known_at_ts": "2024-06-30"}),
            None,
            None,
            cutoff_2024_06_30
        ));

        // 8. Malformed higher-priority timestamp key fails closed without falling back to lower keys or mtime.
        let bad_known_at = json!({
            "known_at_ts": "2025-03-01 16:30:00+0000",
            "effective_date": "2023-12-31",
        });
        assert!(!matches_as_of_filter(
            &bad_known_at,
            Some(mtime_2026),
            None,
            cutoff_2024_06_30
        ));

        // 9. Malformed non-empty `superseded_at` or `valid_until` fails closed instead of failing open.
        assert!(!matches_as_of_filter(
            &json!({
                "known_at_ts": "2024-02-15T21:14:00Z",
                "superseded_at": "2025-03-01 16:30 UTC",
            }),
            None,
            None,
            cutoff_2024_06_30
        ));
        assert!(!matches_as_of_filter(
            &json!({
                "known_at_ts": "2024-02-15T21:14:00Z",
                "valid_until": "June 30, 2024",
            }),
            None,
            None,
            cutoff_2024_06_30
        ));

        // 10. `is_superseded_only_after_as_of` distinguishes future-superseded notes from drafts.
        let future_superseded = json!({
            "status": "superseded",
            "superseded_at": "2025-03-01T16:30:00Z",
        });
        assert!(is_superseded_only_after_as_of(&future_superseded, cutoff_2024_06_30));
        assert!(!is_superseded_only_after_as_of(&future_superseded, cutoff_2025_03_15));
        assert!(!is_superseded_only_after_as_of(
            &json!({"status": "draft", "superseded_at": "2025-03-01T16:30:00Z"}),
            cutoff_2024_06_30
        ));
        assert!(!is_superseded_only_after_as_of(
            &json!({"status": "superseded"}),
            cutoff_2024_06_30
        ));
    }

    #[test]
    fn as_of_default_keys_include_year_published_upload_date_and_strict_pit_blocks_mtime() {
        let cutoff_2018_06_30 = parse_as_of_cutoff(Some("2018-06-30"), None).unwrap().unwrap();
        let cutoff_2018_12_31 = parse_as_of_cutoff(Some("2018-12-31"), None).unwrap().unwrap();
        let cutoff_2027_01_01 = parse_as_of_cutoff(Some("2027-01-01"), None).unwrap().unwrap();
        let mtime_2026: Timestamp = "2026-12-18T00:00:00Z".parse().unwrap();
        let mtime_2017: Timestamp = "2017-06-01T00:00:00Z".parse().unwrap();

        // 1. Git-cloned academic paper notes with `year: 2017` and a 2026 checkout mtime match
        //    `as_of='2018-12-31'` WITHOUT passing explicit `as_of_field`.
        assert!(matches_as_of_filter(
            &json!({"year": 2017}),
            Some(mtime_2026),
            None,
            cutoff_2018_12_31
        ));
        assert!(matches_as_of_filter(
            &json!({"year": "2017"}),
            Some(mtime_2026),
            None,
            cutoff_2018_12_31
        ));
        // Coarse `year: 2018` still expands fail-closed to end-of-year (2018-12-31T23:59:59Z).
        assert!(!matches_as_of_filter(
            &json!({"year": 2018}),
            Some(mtime_2026),
            None,
            cutoff_2018_06_30
        ));
        assert!(matches_as_of_filter(
            &json!({"year": 2018}),
            Some(mtime_2026),
            None,
            cutoff_2018_12_31
        ));

        // 2. Full-precision date keys (`published_at` > `published` > `upload_date` > `date` >
        //    `updated` > `created`) take precedence over coarse `year` and 2026 mtime.
        assert!(matches_as_of_filter(
            &json!({"published": "2018-05-01", "created": "2026-12-18", "year": 2018}),
            Some(mtime_2026),
            None,
            cutoff_2018_06_30
        ));
        assert!(matches_as_of_filter(
            &json!({"upload_date": "2018-05-01", "created": "2026-12-18", "year": 2018}),
            Some(mtime_2026),
            None,
            cutoff_2018_06_30
        ));
        assert!(matches_as_of_filter(
            &json!({"date": "2018-03-15", "year": 2018}),
            Some(mtime_2026),
            None,
            cutoff_2018_06_30
        ));
        assert!(matches_as_of_filter(
            &json!({"created": "2018-03-15", "year": 2018}),
            Some(mtime_2026),
            None,
            cutoff_2018_06_30
        ));

        // Verify strict priority ordering among `published_at`, `published`, `upload_date`, `date`.
        assert!(!matches_as_of_filter(
            &json!({"published_at": "2019-01-15T00:00:00Z", "published": "2018-01-01"}),
            Some(mtime_2026),
            None,
            cutoff_2018_12_31
        ));
        assert!(!matches_as_of_filter(
            &json!({"published": "2019-01-15", "upload_date": "2018-01-01"}),
            Some(mtime_2026),
            None,
            cutoff_2018_12_31
        ));
        assert!(!matches_as_of_filter(
            &json!({"upload_date": "2019-01-15", "date": "2018-01-01"}),
            Some(mtime_2026),
            None,
            cutoff_2018_12_31
        ));

        // Malformed higher-priority `published` / `upload_date` fails closed without falling back to `year`.
        assert!(!matches_as_of_filter(
            &json!({"published": "not-a-date", "year": 2017}),
            Some(mtime_2017),
            None,
            cutoff_2018_12_31
        ));
        assert!(!matches_as_of_filter(
            &json!({"upload_date": "not-a-date", "year": 2017}),
            Some(mtime_2017),
            None,
            cutoff_2018_12_31
        ));

        // 3. Strict PIT mode (`strict_as_of = true`) fails closed on undated notes instead of
        //    falling back to mutable filesystem mtime, while default mode preserves mtime fallback.
        assert!(matches_as_of_filter_with_strict(
            &json!({}),
            Some(mtime_2017),
            None,
            cutoff_2018_12_31,
            false
        ));
        assert!(!matches_as_of_filter_with_strict(
            &json!({}),
            Some(mtime_2017),
            None,
            cutoff_2018_12_31,
            true
        ));
        assert!(!matches_as_of_filter_with_strict(
            &json!({}),
            Some(mtime_2026),
            None,
            cutoff_2027_01_01,
            true
        ));
        // Notes with explicit frontmatter `year: 2017` still match under strict mode.
        assert!(matches_as_of_filter_with_strict(
            &json!({"year": 2017}),
            Some(mtime_2026),
            None,
            cutoff_2018_12_31,
            true
        ));

        // 4. Strict cutoff validation rejects `strict_as_of` without `as_of` and mtime `as_of_field`.
        assert!(parse_as_of_cutoff_with_strict(None, None, true).is_err());
        assert!(parse_as_of_cutoff_with_strict(Some("2018-12-31"), Some("mtime"), true).is_err());
        assert!(parse_as_of_cutoff_with_strict(Some("2018-12-31"), Some("updated_at"), true).is_err());
        assert!(parse_as_of_cutoff_with_strict(Some("2018-12-31"), Some("modified"), true).is_err());
        assert!(parse_as_of_cutoff_with_strict(Some("2018-12-31"), Some("mtime"), false).is_ok());
        assert!(parse_as_of_cutoff_with_strict(Some("2018-12-31"), Some("year"), true).is_ok());
        // Defense-in-depth: direct extractor also refuses filesystem mtime when `strict_as_of = true`.
        assert_eq!(
            extract_as_of_note_ts_with_strict(&json!({}), Some(mtime_2017), Some("mtime"), true),
            None
        );
        assert!(extract_as_of_note_ts_with_strict(&json!({}), Some(mtime_2017), Some("mtime"), false).is_some());

        // 5. Boolean `published: true/false` flags (Obsidian Digital Garden/Hugo/Quartz/Jekyll)
        //    are skipped during default key resolution so `date`/`year` still resolve, while
        //    explicit `as_of_field: "published"` still fails closed on boolean values.
        assert!(matches_as_of_filter(
            &json!({"published": true, "date": "2017-06-01"}),
            Some(mtime_2026),
            None,
            cutoff_2018_12_31
        ));
        assert!(!matches_as_of_filter(
            &json!({"published": true, "date": "2017-06-01"}),
            Some(mtime_2026),
            Some("published"),
            cutoff_2018_12_31
        ));

        // 6. Compact `YYYYMMDD` `upload_date` (unquoted integer or quoted string, e.g. yt-dlp)
        //    parses as a calendar date rather than 1970s epoch seconds, and malformed small integers
        //    or invalid 8-digit dates fail closed instead of leaking into historical queries.
        assert!(!matches_as_of_filter(
            &json!({"upload_date": 20250601}),
            Some(mtime_2026),
            None,
            cutoff_2018_12_31
        ));
        assert!(matches_as_of_filter(
            &json!({"upload_date": 20180510}),
            Some(mtime_2026),
            None,
            cutoff_2018_06_30
        ));
        assert!(matches_as_of_filter(
            &json!({"upload_date": "20180510"}),
            Some(mtime_2026),
            None,
            cutoff_2018_06_30
        ));
        assert!(!matches_as_of_filter(
            &json!({"year": 25}),
            Some(mtime_2026),
            None,
            cutoff_2018_12_31
        ));
        assert!(!matches_as_of_filter(
            &json!({"upload_date": 20251345}),
            Some(mtime_2026),
            None,
            cutoff_2018_12_31
        ));
        // Genuine 10-digit Unix epoch seconds (e.g. 2017-07-14T02:40:00Z) still resolve cleanly.
        assert!(matches_as_of_filter(
            &json!({"known_at_ts": 1_500_000_000}),
            Some(mtime_2026),
            None,
            cutoff_2018_12_31
        ));
    }
}
