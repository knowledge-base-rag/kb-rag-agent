use std::collections::HashMap;

use unicode_normalization::UnicodeNormalization;

use crate::parser::{ExtractedLink, LinkKind};

/// Resolve an Obsidian wikilink target against active vault paths using
/// shortest-path-first resolution (matching exact relative path, with `.md`,
/// path suffix, or basename case-insensitively).
pub fn resolve_wikilink(raw_target: &str, active_paths: &[String]) -> Option<String> {
    let resolver = LinkResolver::new(active_paths);
    resolver.resolve(raw_target).map(str::to_owned)
}

/// Pre-indexed shortest-path-first Obsidian link resolver for O(1) resolution
/// across large vaults during full re-indexing.
#[derive(Debug, Clone)]
pub struct LinkResolver {
    exact_case: HashMap<String, String>,
    exact_lower: HashMap<String, Vec<String>>,
    basename_lower: HashMap<String, Vec<String>>,
    stem_lower: HashMap<String, Vec<String>>,
    all_paths: Vec<(String, String)>,
}

impl LinkResolver {
    pub fn new(active_paths: &[String]) -> Self {
        let mut exact_case = HashMap::with_capacity(active_paths.len());
        let mut exact_lower: HashMap<String, Vec<String>> = HashMap::with_capacity(active_paths.len());
        let mut basename_lower: HashMap<String, Vec<String>> = HashMap::with_capacity(active_paths.len());
        let mut stem_lower: HashMap<String, Vec<String>> = HashMap::with_capacity(active_paths.len());
        let mut all_paths = Vec::with_capacity(active_paths.len());

        for path in active_paths {
            let norm = normalize_path(path);
            let lower = norm.to_lowercase();

            exact_case.entry(norm.clone()).or_insert_with(|| path.clone());
            exact_lower.entry(lower.clone()).or_default().push(path.clone());

            let base = lower.rsplit('/').next().unwrap_or(&lower).to_owned();
            basename_lower.entry(base.clone()).or_default().push(path.clone());

            if let Some(stem) = strip_md_extension(&base)
                && !stem.is_empty()
            {
                stem_lower.entry(stem.to_owned()).or_default().push(path.clone());
            }

            all_paths.push((lower, path.clone()));
        }

        for list in exact_lower.values_mut() {
            sort_shortest_first(list);
        }
        for list in basename_lower.values_mut() {
            sort_shortest_first(list);
        }
        for list in stem_lower.values_mut() {
            sort_shortest_first(list);
        }

        Self {
            exact_case,
            exact_lower,
            basename_lower,
            stem_lower,
            all_paths,
        }
    }

    pub fn resolve(&self, raw_target: &str) -> Option<&str> {
        let cleaned = normalize_target(raw_target);
        if cleaned.is_empty() {
            return None;
        }

        let cleaned_md = if has_md_extension(&cleaned) {
            None
        } else {
            Some(format!("{cleaned}.md"))
        };

        // 1. Exact relative path (exact case first).
        if let Some(found) = self.exact_case.get(&cleaned) {
            return Some(found.as_str());
        }
        if let Some(ref with_md) = cleaned_md
            && let Some(found) = self.exact_case.get(with_md)
        {
            return Some(found.as_str());
        }

        // 2. Exact relative path (case-insensitive).
        let lower = cleaned.to_lowercase();
        let lower_md = cleaned_md.as_ref().map(|s| s.to_lowercase());

        if let Some(candidates) = self.exact_lower.get(&lower)
            && let Some(best) = candidates.first()
        {
            return Some(best.as_str());
        }
        if let Some(ref lmd) = lower_md
            && let Some(candidates) = self.exact_lower.get(lmd)
            && let Some(best) = candidates.first()
        {
            return Some(best.as_str());
        }

        // 3. Partial path suffix match (when target includes a folder separator, e.g. `sub/note`).
        if lower.contains('/') {
            let suffix = format!("/{lower}");
            let suffix_md = lower_md.as_ref().map(|s| format!("/{s}"));
            let mut matches: Vec<&str> = self
                .all_paths
                .iter()
                .filter_map(|(path_lower, orig)| {
                    if path_lower.ends_with(&suffix)
                        || suffix_md.as_ref().is_some_and(|sm| path_lower.ends_with(sm.as_str()))
                    {
                        Some(orig.as_str())
                    } else {
                        None
                    }
                })
                .collect();

            if !matches.is_empty() {
                matches.sort_by(|a, b| shortest_path_cmp(a, b));
                return matches.first().copied();
            }
            return None;
        }

        // 4. Shortest-path-first basename match (case-insensitive, preferring exact case if present).
        if let Some(candidates) = self.basename_lower.get(&lower) {
            return pick_best_candidate(candidates, &cleaned, false);
        }
        if let Some(candidates) = self.stem_lower.get(&lower) {
            return pick_best_candidate(candidates, &cleaned, true);
        }

        None
    }

    /// Resolve an already-normalized relative Markdown path by exact vault path only
    /// (exact case first, then case-insensitive), without basename or suffix fallbacks.
    /// Preserves literal `#` characters in decoded filenames (anchors are stripped during parsing).
    pub fn resolve_exact(&self, raw_target: &str) -> Option<&str> {
        let cleaned = normalize_path(raw_target);
        if cleaned.is_empty() {
            return None;
        }
        if let Some(found) = self.exact_case.get(&cleaned) {
            return Some(found.as_str());
        }
        let lower = cleaned.to_lowercase();
        self.exact_lower
            .get(&lower)
            .and_then(|candidates| candidates.first())
            .map(String::as_str)
    }

    /// Resolve a Pandoc citation key (e.g. `smith2024` or `sources/smith2024`) to a matching
    /// Markdown note (`.md` / `.markdown`) stem when present in the vault.
    pub fn resolve_note_stem(&self, key: &str) -> Option<&str> {
        let cleaned = normalize_target(key);
        if cleaned.is_empty() {
            return None;
        }

        if cleaned.contains('/') {
            let candidates_exact = if strip_md_extension(&cleaned).is_some() {
                vec![cleaned.clone()]
            } else {
                vec![format!("{cleaned}.md"), format!("{cleaned}.markdown")]
            };
            for candidate in &candidates_exact {
                if let Some(found) = self.exact_case.get(candidate)
                    && strip_md_extension(found).is_some()
                {
                    return Some(found.as_str());
                }
            }
            let lower_variants: Vec<String> = candidates_exact.iter().map(|s| s.to_lowercase()).collect();
            for lv in &lower_variants {
                if let Some(candidates) = self.exact_lower.get(lv)
                    && let Some(best) = candidates.iter().find(|p| strip_md_extension(p).is_some())
                {
                    return Some(best.as_str());
                }
            }
            let suffixes: Vec<String> = lower_variants.iter().map(|s| format!("/{s}")).collect();
            let mut matches: Vec<&str> = self
                .all_paths
                .iter()
                .filter_map(|(path_lower, orig)| {
                    if strip_md_extension(orig).is_some()
                        && suffixes.iter().any(|suf| path_lower.ends_with(suf.as_str()))
                    {
                        Some(orig.as_str())
                    } else {
                        None
                    }
                })
                .collect();
            if !matches.is_empty() {
                matches.sort_by(|a, b| shortest_path_cmp(a, b));
                return matches.first().copied();
            }
            return None;
        }

        let stem = strip_md_extension(&cleaned).unwrap_or(&cleaned);
        if stem.is_empty() {
            return None;
        }
        let lower = stem.to_lowercase();
        if let Some(candidates) = self.stem_lower.get(&lower) {
            return pick_best_candidate(candidates, stem, true);
        }
        None
    }

    /// Resolve an [`ExtractedLink`] according to its [`LinkKind`].
    pub fn resolve_link(&self, link: &ExtractedLink) -> Option<&str> {
        match link.kind {
            LinkKind::Wikilink | LinkKind::Embed => self.resolve(&link.raw_target),
            LinkKind::Markdown => self.resolve_exact(&link.raw_target),
            LinkKind::PandocCitation => self.resolve_note_stem(&link.raw_target),
        }
    }
}

fn normalize_path(path: &str) -> String {
    let mut s = path.trim().replace('\\', "/");
    while let Some(rest) = s.strip_prefix("./") {
        s = rest.to_owned();
    }
    let s = s.trim_start_matches('/');
    s.nfc().collect()
}

fn normalize_target(raw_target: &str) -> String {
    let without_anchor = raw_target.split('#').next().unwrap_or(raw_target);
    let mut s = without_anchor.trim().replace('\\', "/");
    while let Some(rest) = s.strip_prefix("./") {
        s = rest.to_owned();
    }
    let s = s.trim_start_matches('/');
    s.nfc().collect()
}

fn has_md_extension(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 3 && bytes[bytes.len() - 3..].eq_ignore_ascii_case(b".md")
}

fn strip_md_extension(s: &str) -> Option<&str> {
    let bytes = s.as_bytes();
    if bytes.len() >= 3 && bytes[bytes.len() - 3..].eq_ignore_ascii_case(b".md") {
        return Some(&s[..s.len() - 3]);
    }
    if bytes.len() >= 9 && bytes[bytes.len() - 9..].eq_ignore_ascii_case(b".markdown") {
        return Some(&s[..s.len() - 9]);
    }
    None
}

fn sort_shortest_first(paths: &mut [String]) {
    paths.sort_by(|a, b| shortest_path_cmp(a, b));
}

fn shortest_path_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    let depth_a = a.bytes().filter(|&c| c == b'/').count();
    let depth_b = b.bytes().filter(|&c| c == b'/').count();
    depth_a
        .cmp(&depth_b)
        .then_with(|| a.len().cmp(&b.len()))
        .then_with(|| a.cmp(b))
}

fn pick_best_candidate<'a>(candidates: &'a [String], target: &str, strip_md: bool) -> Option<&'a str> {
    if candidates.is_empty() {
        return None;
    }
    // Prefer exact-case filename match among shortest candidates when available.
    if let Some(exact) = candidates.iter().find(|path| {
        let base = path.rsplit('/').next().unwrap_or(path.as_str());
        let cmp = if strip_md {
            strip_md_extension(base).unwrap_or(base)
        } else {
            base
        };
        cmp == target
    }) {
        // Still respect strictly shallower depth if an exact-case match is deeply nested while a root file matches.
        let best = &candidates[0];
        let best_depth = best.bytes().filter(|&c| c == b'/').count();
        let exact_depth = exact.bytes().filter(|&c| c == b'/').count();
        if exact_depth <= best_depth {
            return Some(exact.as_str());
        }
    }
    Some(candidates[0].as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn has_md_extension_handles_multibyte_utf8_without_panicking() {
        for valid in [
            ".md",
            ".MD",
            ".Md",
            ".mD",
            "note.md",
            "العربية.md",
            "中文笔记.MD",
            "Кириллица.Md",
            "café.mD",
            "🚀.md",
        ] {
            assert!(has_md_extension(valid), "expected .md extension for {valid:?}");
        }

        // Inputs whose byte index `len - 3` falls inside a multi-byte UTF-8 character,
        // plus short boundary lengths.
        for non_md in [
            "",
            "a",
            "ab",
            ".m",
            "ا",
            "中",
            "اab",
            "العربية",
            "دليل ا",
            "تثبيت ا",
            "架构a",
            "中文",
            "日本語x",
            "Привет",
            "Документ",
            "файлa",
            "café",
            "résumé",
            "über",
            "naïve",
            "🚀a",
            "note 🚀",
        ] {
            assert!(!has_md_extension(non_md), "expected non-.md for {non_md:?}");
        }
    }

    #[test]
    fn resolves_multibyte_utf8_wikilinks_without_panicking() {
        let paths = vec![
            "ar/دليل البداية.md".to_owned(),
            "ar/الارتباطات الداخلية.md".to_owned(),
            "zh/架构设计.md".to_owned(),
            "zh/中文a.md".to_owned(),
            "ru/Руководство.md".to_owned(),
            "fr/Résumé.md".to_owned(),
            "de/Überblick.MD".to_owned(),
            "emoji/Launch 🚀.md".to_owned(),
        ];

        let resolver = LinkResolver::new(&paths);

        assert_eq!(resolver.resolve("دليل البداية"), Some("ar/دليل البداية.md"));
        assert_eq!(
            resolver.resolve("ar/الارتباطات الداخلية#قسم"),
            Some("ar/الارتباطات الداخلية.md")
        );
        assert_eq!(resolver.resolve("架构设计"), Some("zh/架构设计.md"));
        assert_eq!(resolver.resolve("中文a"), Some("zh/中文a.md"));
        assert_eq!(resolver.resolve("руководство"), Some("ru/Руководство.md"));
        assert_eq!(resolver.resolve("résumé"), Some("fr/Résumé.md"));
        assert_eq!(resolver.resolve("überblick"), Some("de/Überblick.MD"));
        assert_eq!(resolver.resolve("de/Überblick.MD"), Some("de/Überblick.MD"));
        assert_eq!(resolver.resolve("Launch 🚀"), Some("emoji/Launch 🚀.md"));

        // Non-matching multi-byte targets whose `len - 3` is not a char boundary must return None, never panic.
        for missing in ["دليل ا", "اab", "架构a", "Привет", "café", "naïve", "🚀a"] {
            assert_eq!(resolver.resolve(missing), None, "unexpected match for {missing:?}");
        }
    }
}
