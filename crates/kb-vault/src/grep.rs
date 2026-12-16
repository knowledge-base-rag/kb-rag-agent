use aho_corasick::AhoCorasickBuilder;
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};

pub const DEFAULT_MAX_HITS: usize = 40;
pub const DEFAULT_MAX_CHARS_PER_HIT: usize = 200;
pub const DEFAULT_CONTEXT_LINES: usize = 1;
pub const REGEX_SIZE_LIMIT_BYTES: usize = 256 * 1024;
pub const REGEX_DFA_SIZE_LIMIT_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrepFileInput {
    pub file_id: i64,
    pub rel_path: String,
    pub content: String,
}

/// Zero-copy borrowed input for [`grep_text_refs`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrepFileRef<'a> {
    pub file_id: i64,
    pub rel_path: &'a str,
    pub content: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrepOptions {
    pub pattern: String,
    pub is_regex: bool,
    pub case_insensitive: bool,
    pub max_hits: usize,
    pub max_chars_per_hit: usize,
    pub context_lines: usize,
}

impl Default for GrepOptions {
    fn default() -> Self {
        Self {
            pattern: String::new(),
            is_regex: false,
            case_insensitive: true,
            max_hits: DEFAULT_MAX_HITS,
            max_chars_per_hit: DEFAULT_MAX_CHARS_PER_HIT,
            context_lines: DEFAULT_CONTEXT_LINES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrepMatch {
    pub file_id: i64,
    pub rel_path: String,
    pub line_no: usize,
    pub line_text: String,
    pub context_before: Vec<String>,
    pub context_after: Vec<String>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum GrepError {
    #[error("Grep pattern cannot be empty")]
    EmptyPattern,
    #[error("Invalid regex pattern: {0}")]
    InvalidRegex(String),
    #[error("Regex exceeded safety size limits: {0}")]
    RegexTooLarge(String),
    #[error("Literal matcher construction failed: {0}")]
    MatcherBuild(String),
}

enum Matcher {
    Literal(aho_corasick::AhoCorasick),
    Regex(regex::Regex),
}

impl Matcher {
    fn find_span(&self, line: &str) -> Option<(usize, usize)> {
        match self {
            Self::Literal(ac) => ac.find(line).map(|m| (m.start(), m.end())),
            Self::Regex(re) => re.find(line).map(|m| (m.start(), m.end())),
        }
    }
}

/// Pure-Rust in-memory literal (`aho-corasick`) and bounded regex (`regex::RegexBuilder`) grepper.
///
/// Enforces strict NFA/DFA size limits against ReDoS, returns exact 1-indexed line numbers with
/// `±context_lines` surrounding context, and caps both total hit count and characters per hit.
pub fn grep_text(files: &[GrepFileInput], opts: &GrepOptions) -> Result<Vec<GrepMatch>, GrepError> {
    grep_text_refs(
        files.iter().map(|f| GrepFileRef {
            file_id: f.file_id,
            rel_path: &f.rel_path,
            content: &f.content,
        }),
        opts,
    )
}

/// Borrowed zero-copy variant of [`grep_text`] that avoids cloning note contents.
pub fn grep_text_refs<'a>(
    files: impl IntoIterator<Item = GrepFileRef<'a>>,
    opts: &GrepOptions,
) -> Result<Vec<GrepMatch>, GrepError> {
    if opts.pattern.is_empty() {
        return Err(GrepError::EmptyPattern);
    }

    let max_hits = if opts.max_hits == 0 {
        DEFAULT_MAX_HITS
    } else {
        opts.max_hits
    };
    let max_chars = if opts.max_chars_per_hit == 0 {
        DEFAULT_MAX_CHARS_PER_HIT
    } else {
        opts.max_chars_per_hit
    };

    let matcher = if opts.is_regex {
        let re = RegexBuilder::new(&opts.pattern)
            .case_insensitive(opts.case_insensitive)
            .size_limit(REGEX_SIZE_LIMIT_BYTES)
            .dfa_size_limit(REGEX_DFA_SIZE_LIMIT_BYTES)
            .build()
            .map_err(|err| match err {
                regex::Error::CompiledTooBig(_) => GrepError::RegexTooLarge(err.to_string()),
                other => GrepError::InvalidRegex(other.to_string()),
            })?;
        Matcher::Regex(re)
    } else {
        let ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(opts.case_insensitive)
            .build([&opts.pattern])
            .map_err(|err| GrepError::MatcherBuild(err.to_string()))?;
        Matcher::Literal(ac)
    };

    let mut matches = Vec::new();

    'outer: for file in files {
        let lines: Vec<&str> = file
            .content
            .split('\n')
            .map(|l| l.strip_suffix('\r').unwrap_or(l))
            .collect();

        for (idx, line) in lines.iter().enumerate() {
            let Some((match_start, match_end)) = matcher.find_span(line) else {
                continue;
            };

            let before_start = idx.saturating_sub(opts.context_lines);
            let context_before = lines[before_start..idx]
                .iter()
                .map(|l| truncate_prefix(l, max_chars))
                .collect();

            let after_end = (idx + 1 + opts.context_lines).min(lines.len());
            let context_after = lines[(idx + 1)..after_end]
                .iter()
                .map(|l| truncate_prefix(l, max_chars))
                .collect();

            let line_text = truncate_around_match(line, match_start, match_end, max_chars);

            matches.push(GrepMatch {
                file_id: file.file_id,
                rel_path: file.rel_path.to_owned(),
                line_no: idx + 1,
                line_text,
                context_before,
                context_after,
            });

            if matches.len() >= max_hits {
                break 'outer;
            }
        }
    }

    Ok(matches)
}

/// Extract an optional safe literal substring for Postgres `pg_trgm` pre-filtering.
///
/// Returns `Some(literal)` ONLY when a guaranteed-required literal run contains at least 3
/// alphanumeric/word characters. Short queries (including 1-2 char CJK terms) and regexes with
/// top-level alternation (`|`) return `None` so Postgres never drops valid candidates.
pub fn extract_literal_prefilter(pattern: &str, is_regex: bool) -> Option<String> {
    if pattern.is_empty() {
        return None;
    }

    if !is_regex {
        return if count_word_chars(pattern) >= 3 {
            Some(pattern.to_owned())
        } else {
            None
        };
    }

    // Sound conservative extraction for regex patterns:
    // 1. Any top-level `|` alternation means no single literal is guaranteed across all branches.
    // 2. Only accumulate literals at group depth 0 outside `[...]` classes.
    // 3. Drop the immediately preceding literal char if followed by an optional quantifier (`?`, `*`, `{0...`).
    let chars: Vec<char> = pattern.chars().collect();
    let len = chars.len();
    let mut i = 0usize;
    let mut paren_depth = 0usize;
    let mut in_char_class = false;
    let mut runs: Vec<String> = Vec::new();
    let mut current = String::new();

    while i < len {
        let ch = chars[i];

        if in_char_class {
            if ch == '\\' && i + 1 < len {
                i += 2;
                continue;
            }
            if ch == ']' {
                in_char_class = false;
            }
            i += 1;
            continue;
        }

        if ch == '\\' {
            if i + 1 >= len {
                break;
            }
            let escaped = chars[i + 1];
            if paren_depth == 0 && is_literal_escape(escaped) {
                if is_optional_quantifier(&chars, i + 2) {
                    flush_run(&mut current, &mut runs);
                } else {
                    current.push(escaped);
                }
            } else {
                flush_run(&mut current, &mut runs);
            }
            i += 2;
            continue;
        }

        match ch {
            '[' => {
                flush_run(&mut current, &mut runs);
                in_char_class = true;
                i += 1;
            }
            '(' => {
                flush_run(&mut current, &mut runs);
                paren_depth += 1;
                i += 1;
            }
            ')' => {
                flush_run(&mut current, &mut runs);
                paren_depth = paren_depth.saturating_sub(1);
                i += 1;
            }
            '|' => {
                if paren_depth == 0 {
                    return None;
                }
                flush_run(&mut current, &mut runs);
                i += 1;
            }
            '.' | '^' | '$' | '+' | '*' | '?' => {
                flush_run(&mut current, &mut runs);
                i += 1;
            }
            '{' => {
                flush_run(&mut current, &mut runs);
                // Skip quantifier body `{m,n}` if closed.
                if let Some(close_rel) = chars[i + 1..].iter().position(|&c| c == '}') {
                    i += close_rel + 2;
                } else {
                    i += 1;
                }
            }
            _ => {
                if paren_depth == 0 {
                    if is_optional_quantifier(&chars, i + 1) {
                        flush_run(&mut current, &mut runs);
                    } else {
                        current.push(ch);
                    }
                }
                i += 1;
            }
        }
    }

    flush_run(&mut current, &mut runs);

    runs.into_iter()
        .filter(|run| count_word_chars(run) >= 3)
        .max_by_key(|run| (count_word_chars(run), run.chars().count()))
}

fn is_literal_escape(ch: char) -> bool {
    matches!(
        ch,
        '.' | '-' | '_' | '/' | ':' | '[' | ']' | '(' | ')' | '{' | '}' | '+' | '*' | '?' | '^' | '$' | '|' | '\\'
    )
}

fn is_optional_quantifier(chars: &[char], next_idx: usize) -> bool {
    let Some(&next) = chars.get(next_idx) else {
        return false;
    };
    if next == '?' || next == '*' {
        return true;
    }
    if next == '{' {
        // `{0}` or `{0,n}` makes the atom optional.
        return chars.get(next_idx + 1) == Some(&'0');
    }
    false
}

fn flush_run(current: &mut String, runs: &mut Vec<String>) {
    if !current.is_empty() {
        runs.push(std::mem::take(current));
    }
}

fn count_word_chars(s: &str) -> usize {
    s.chars().filter(|c| c.is_alphanumeric() || *c == '_').count()
}

fn truncate_prefix(s: &str, max_chars: usize) -> String {
    let total = s.chars().count();
    if total <= max_chars {
        return s.to_owned();
    }
    if max_chars <= 1 {
        return s.chars().take(max_chars).collect();
    }
    let mut out: String = s.chars().take(max_chars - 1).collect();
    out.push('…');
    out
}

fn truncate_around_match(line: &str, match_start_byte: usize, match_end_byte: usize, max_chars: usize) -> String {
    let chars: Vec<(usize, char)> = line.char_indices().collect();
    if chars.len() <= max_chars {
        return line.to_owned();
    }

    let match_start_char = chars
        .partition_point(|&(byte_idx, _)| byte_idx < match_start_byte)
        .min(chars.len().saturating_sub(1));
    let match_end_char = chars
        .partition_point(|&(byte_idx, _)| byte_idx < match_end_byte)
        .max(match_start_char + 1)
        .min(chars.len());

    let match_mid = (match_start_char + match_end_char) / 2;
    let half = max_chars / 2;
    let mut start_char = match_mid.saturating_sub(half);
    let mut end_char = (start_char + max_chars).min(chars.len());
    if end_char - start_char < max_chars {
        start_char = end_char.saturating_sub(max_chars);
    }

    let has_leading_ellipsis = start_char > 0;
    let has_trailing_ellipsis = end_char < chars.len();
    let reserve = usize::from(has_leading_ellipsis) + usize::from(has_trailing_ellipsis);
    if reserve > 0 && end_char - start_char > reserve {
        if has_leading_ellipsis {
            start_char += 1;
        }
        if has_trailing_ellipsis {
            end_char -= 1;
        }
    }

    let start_byte = chars[start_char].0;
    let end_byte = if end_char < chars.len() {
        chars[end_char].0
    } else {
        line.len()
    };

    let mut out = String::with_capacity(end_byte - start_byte + 6);
    if has_leading_ellipsis {
        out.push('…');
    }
    out.push_str(&line[start_byte..end_byte]);
    if has_trailing_ellipsis {
        out.push('…');
    }
    out
}
