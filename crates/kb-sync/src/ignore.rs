use std::path::Path;

use globset::{Glob, GlobBuilder, GlobSet, GlobSetBuilder};

use crate::error::SyncError;
use crate::paths::{normalize_rel_path, verify_no_symlink_escape};

/// Default Obsidian, OS metadata, and local human-review staging glob patterns ignored across every vault.
pub const DEFAULT_IGNORE_PATTERNS: &[&str] = &[
    ".obsidian",
    ".obsidian/**",
    ".trash",
    ".trash/**",
    ".git",
    ".git/**",
    "_inbox",
    "_inbox/**",
    "_staging",
    "_staging/**",
    ".DS_Store",
    "**/.DS_Store",
    "Thumbs.db",
    "**/Thumbs.db",
    "*.tmp",
    "**/*.tmp",
    "~*",
    "**/~*",
];

/// Strict default credential, secret, key, and local database exclusion patterns
/// enforced on every vault scan AND every on-demand file/asset read.
/// Matched case-insensitively so variants like `.ENV`, `Server.KEY`, or `AWS_CREDENTIALS.txt`
/// are never exposed over the live tunnel.
pub const CREDENTIAL_IGNORE_PATTERNS: &[&str] = &[
    ".env",
    "**/.env",
    ".env*",
    "**/.env*",
    ".env*/**",
    "**/.env*/**",
    "*.pem",
    "**/*.pem",
    "*.key",
    "**/*.key",
    "*.p12",
    "**/*.p12",
    "*.pfx",
    "**/*.pfx",
    "*.kdbx",
    "**/*.kdbx",
    "id_rsa*",
    "**/id_rsa*",
    "id_ed25519*",
    "**/id_ed25519*",
    "*credentials*",
    "**/*credentials*",
    "*credentials*/**",
    "**/*credentials*/**",
    "*secret*",
    "**/*secret*",
    "*secret*/**",
    "**/*secret*/**",
    "*.sqlite",
    "**/*.sqlite",
    "*.db",
    "**/*.db",
];

/// Compiled globset combining default Obsidian/OS ignore rules, strict credential/secret
/// exclusions, and optional `.kb-rag-ignore` user rules.
#[derive(Debug, Clone)]
pub struct IgnoreRules {
    matcher: GlobSet,
    credential_matcher: GlobSet,
}

impl Default for IgnoreRules {
    fn default() -> Self {
        Self::default_rules()
    }
}

impl IgnoreRules {
    /// Build ignore rules containing only the default + credential ignore patterns.
    #[must_use]
    pub fn default_rules() -> Self {
        Self::from_ignore_content("").expect("default ignore patterns are statically valid")
    }

    /// Build ignore rules combining defaults, strict credential exclusions, and the lines of a `.kb-rag-ignore` file.
    pub fn from_ignore_content(content: &str) -> Result<Self, SyncError> {
        Self::from_ignore_content_with_extra(content, &[])
    }

    /// Build ignore rules combining defaults, strict credential exclusions, `.kb-rag-ignore` lines,
    /// and additional CLI/runtime exclude glob patterns (e.g. `--exclude-glob '_templates/**'`).
    pub fn from_ignore_content_with_extra(content: &str, extra_patterns: &[String]) -> Result<Self, SyncError> {
        let mut builder = GlobSetBuilder::new();
        let mut cred_builder = GlobSetBuilder::new();

        for pattern in DEFAULT_IGNORE_PATTERNS {
            let case_insensitive = pattern.starts_with("_inbox") || pattern.starts_with("_staging");
            add_glob(&mut builder, pattern, case_insensitive)?;
        }

        for pattern in CREDENTIAL_IGNORE_PATTERNS {
            add_glob(&mut builder, pattern, true)?;
            add_glob(&mut cred_builder, pattern, true)?;
        }

        for raw_line in content.lines() {
            add_ignore_pattern(&mut builder, raw_line, true)?;
        }

        for raw_pattern in extra_patterns {
            add_ignore_pattern(&mut builder, raw_pattern, false)?;
        }

        let matcher = builder.build().map_err(|err| SyncError::IgnoreRule(err.to_string()))?;
        let credential_matcher = cred_builder
            .build()
            .map_err(|err| SyncError::IgnoreRule(err.to_string()))?;

        Ok(Self {
            matcher,
            credential_matcher,
        })
    }

    /// Load default + credential rules plus `<root>/.kb-rag-ignore` if the file exists.
    pub fn from_vault_root(root: &Path) -> Result<Self, SyncError> {
        Self::from_vault_root_with_extra(root, &[])
    }

    /// Load default + credential rules, `<root>/.kb-rag-ignore` if it exists (read-only), and
    /// additional CLI/runtime exclude glob patterns without creating or modifying files inside `root`.
    pub fn from_vault_root_with_extra(root: &Path, extra_patterns: &[String]) -> Result<Self, SyncError> {
        let ignore_path = root.join(".kb-rag-ignore");
        if ignore_path.exists() {
            verify_no_symlink_escape(root, &ignore_path)?;
            let content = std::fs::read_to_string(&ignore_path)?;
            Self::from_ignore_content_with_extra(&content, extra_patterns)
        } else if extra_patterns.is_empty() {
            Ok(Self::default_rules())
        } else {
            Self::from_ignore_content_with_extra("", extra_patterns)
        }
    }

    /// Returns `true` when `rel_path` matches any default, credential, or `.kb-rag-ignore` rule.
    #[must_use]
    pub fn is_ignored(&self, rel_path: &str) -> bool {
        if !rel_path.contains('\\') {
            let trimmed = rel_path.trim_start_matches('/');
            return !trimmed.is_empty() && self.matcher.is_match(trimmed);
        }
        let candidate = rel_path.replace('\\', "/");
        let trimmed = candidate.trim_start_matches('/');
        if trimmed.is_empty() {
            return false;
        }
        self.matcher.is_match(trimmed)
    }

    /// Returns `true` specifically when `rel_path` matches a default credential/secret exclusion rule.
    #[must_use]
    pub fn is_credential_file(&self, rel_path: &str) -> bool {
        if !rel_path.contains('\\') {
            let trimmed = rel_path.trim_start_matches('/');
            return !trimmed.is_empty() && self.credential_matcher.is_match(trimmed);
        }
        let candidate = rel_path.replace('\\', "/");
        let trimmed = candidate.trim_start_matches('/');
        if trimmed.is_empty() {
            return false;
        }
        self.credential_matcher.is_match(trimmed)
    }

    /// Resolve `candidate` safely inside `canonical_root` (rejecting symlink escapes) AND verify
    /// that the canonical target's vault-relative path is not ignored or credential-excluded.
    ///
    /// This closes the in-vault symlink bypass where a benignly named link (e.g. `notes/leak.md`)
    /// points to an excluded file inside the vault (e.g. `../.env` or `../id_rsa`).
    pub fn verify_allowed_target(
        &self,
        canonical_root: &Path,
        candidate: &Path,
    ) -> Result<std::path::PathBuf, SyncError> {
        let safe_abs = verify_no_symlink_escape(canonical_root, candidate)?;
        let target_rel_os = safe_abs
            .strip_prefix(canonical_root)
            .map_err(|_| SyncError::SymlinkEscape {
                path: candidate.display().to_string(),
            })?;
        let target_rel_raw = target_rel_os.to_str().ok_or_else(|| SyncError::InvalidPath {
            path: safe_abs.display().to_string(),
            reason: "non-UTF-8 canonical target path".to_owned(),
        })?;
        let target_rel = normalize_rel_path(target_rel_raw)?;
        if self.is_ignored(&target_rel) {
            return Err(SyncError::IgnoreRule(format!(
                "canonical target '{target_rel}' is excluded by ignore/credential rules"
            )));
        }
        Ok(safe_abs)
    }
}

fn add_ignore_pattern(builder: &mut GlobSetBuilder, raw_pattern: &str, allow_comments: bool) -> Result<(), SyncError> {
    let line = raw_pattern.trim();
    if line.is_empty() {
        return if allow_comments {
            Ok(())
        } else {
            Err(SyncError::IgnoreRule(
                "exclude glob pattern must not be empty".to_owned(),
            ))
        };
    }
    if allow_comments && line.starts_with('#') {
        return Ok(());
    }

    let normalized = line.replace('\\', "/");
    let trimmed = normalized.trim_start_matches('/');
    if trimmed.is_empty() {
        return if allow_comments {
            Ok(())
        } else {
            Err(SyncError::IgnoreRule(format!(
                "invalid exclude glob pattern '{raw_pattern}'"
            )))
        };
    }

    if let Some(dir) = trimmed.strip_suffix('/') {
        if dir.is_empty() {
            return if allow_comments {
                Ok(())
            } else {
                Err(SyncError::IgnoreRule(format!(
                    "invalid exclude glob pattern '{raw_pattern}'"
                )))
            };
        }
        add_glob(builder, dir, false)?;
        add_glob(builder, &format!("{dir}/**"), false)?;
        if !dir.contains('/') {
            add_glob(builder, &format!("**/{dir}"), false)?;
            add_glob(builder, &format!("**/{dir}/**"), false)?;
        }
    } else if !trimmed.contains('/') {
        add_glob(builder, trimmed, false)?;
        add_glob(builder, &format!("**/{trimmed}"), false)?;
        if !trimmed.contains('*') && !trimmed.contains('?') && !trimmed.contains('[') {
            add_glob(builder, &format!("{trimmed}/**"), false)?;
            add_glob(builder, &format!("**/{trimmed}/**"), false)?;
        }
    } else {
        add_glob(builder, trimmed, false)?;
        if let Some(dir) = trimmed.strip_suffix("/**") {
            if !dir.is_empty() {
                add_glob(builder, dir, false)?;
            }
        } else if !trimmed.ends_with('*') {
            add_glob(builder, &format!("{trimmed}/**"), false)?;
        }
    }
    Ok(())
}

fn add_glob(builder: &mut GlobSetBuilder, pattern: &str, case_insensitive: bool) -> Result<(), SyncError> {
    let glob = if case_insensitive {
        GlobBuilder::new(pattern)
            .case_insensitive(true)
            .build()
            .map_err(|err| SyncError::IgnoreRule(err.to_string()))?
    } else {
        Glob::new(pattern).map_err(|err| SyncError::IgnoreRule(err.to_string()))?
    };
    builder.add(glob);
    Ok(())
}
