use std::cmp::Ordering;
use std::fmt;
use std::str::FromStr;

/// Single dot-separated prerelease identifier under SemVer 2.0.0 §11.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreReleaseIdent {
    Numeric(u64),
    Alpha(String),
}

impl Ord for PreReleaseIdent {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => a.cmp(b),
            (Self::Numeric(_), Self::Alpha(_)) => Ordering::Less,
            (Self::Alpha(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::Alpha(a), Self::Alpha(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PreReleaseIdent {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for PreReleaseIdent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Numeric(n) => write!(f, "{n}"),
            Self::Alpha(s) => f.write_str(s),
        }
    }
}

/// Strict SemVer 2.0.0 version for `kb-rag-agent` release comparison.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentSemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: Vec<PreReleaseIdent>,
}

impl AgentSemVer {
    /// Parse a SemVer string, accepting optional `agent-v` or `v` tag prefixes and ignoring `+build` metadata.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let stripped = trimmed
            .strip_prefix("agent-v")
            .or_else(|| trimmed.strip_prefix("agent-V"))
            .or_else(|| trimmed.strip_prefix('v'))
            .or_else(|| trimmed.strip_prefix('V'))
            .unwrap_or(trimmed);

        if stripped.is_empty() {
            return None;
        }

        let (without_build, build) = match stripped.split_once('+') {
            Some((left, right)) => (left, Some(right)),
            None => (stripped, None),
        };
        if let Some(build_meta) = build
            && !is_valid_build_metadata(build_meta)
        {
            return None;
        }

        let (core, pre_str) = match without_build.split_once('-') {
            Some((left, right)) => (left, Some(right)),
            None => (without_build, None),
        };

        let mut parts = core.split('.');
        let major = parse_numeric_ident(parts.next()?)?;
        let minor = parse_numeric_ident(parts.next()?)?;
        let patch = parse_numeric_ident(parts.next()?)?;
        if parts.next().is_some() {
            return None;
        }

        let pre = match pre_str {
            None => Vec::new(),
            Some(raw_pre) => {
                if raw_pre.is_empty() {
                    return None;
                }
                let mut idents = Vec::new();
                for part in raw_pre.split('.') {
                    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                        return None;
                    }
                    if part.bytes().all(|b| b.is_ascii_digit()) {
                        idents.push(PreReleaseIdent::Numeric(parse_numeric_ident(part)?));
                    } else {
                        idents.push(PreReleaseIdent::Alpha(part.to_owned()));
                    }
                }
                idents
            }
        };

        Some(Self {
            major,
            minor,
            patch,
            pre,
        })
    }

    /// Canonical stripped version string (without `agent-v` or `v` prefix).
    #[must_use]
    pub fn canonical(&self) -> String {
        self.to_string()
    }
}

impl Ord for AgentSemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => {
                    for (a, b) in self.pre.iter().zip(other.pre.iter()) {
                        let ord = a.cmp(b);
                        if ord != Ordering::Equal {
                            return ord;
                        }
                    }
                    self.pre.len().cmp(&other.pre.len())
                }
            })
    }
}

impl PartialOrd for AgentSemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for AgentSemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if !self.pre.is_empty() {
            f.write_str("-")?;
            for (idx, ident) in self.pre.iter().enumerate() {
                if idx > 0 {
                    f.write_str(".")?;
                }
                write!(f, "{ident}")?;
            }
        }
        Ok(())
    }
}

impl FromStr for AgentSemVer {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| format!("invalid agent semantic version: '{s}'"))
    }
}

/// Returns `true` strictly when both `current` and `candidate` parse as valid SemVer
/// and `candidate > current` under SemVer 2.0.0 precedence rules.
#[must_use]
pub fn is_newer_version(current: &str, candidate: &str) -> bool {
    let (Some(cur), Some(cand)) = (AgentSemVer::parse(current), AgentSemVer::parse(candidate)) else {
        return false;
    };
    cand > cur
}

fn parse_numeric_ident(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse::<u64>().ok()
}

fn is_valid_build_metadata(s: &str) -> bool {
    !s.is_empty()
        && s.split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plain_v_prefixed_agent_tag_and_prerelease_versions() {
        let a = AgentSemVer::parse("0.2.0").expect("plain");
        assert_eq!(a.canonical(), "0.2.0");

        let b = AgentSemVer::parse("v0.2.0").expect("v prefix");
        assert_eq!(a, b);

        let c = AgentSemVer::parse("agent-v0.2.0-rc.1+build.42").expect("agent tag");
        assert_eq!(c.canonical(), "0.2.0-rc.1");
        assert_eq!(c.major, 0);
        assert_eq!(c.minor, 2);
        assert_eq!(c.patch, 0);

        for invalid in [
            "",
            "unknown",
            "0.2",
            "0.2.0.1",
            "01.2.0",
            "0.02.0",
            "0.2.0-",
            "0.2.0+",
            "0.2.0-rc..1",
            "0.2.0-01",
            "0.2.0-rc 1",
        ] {
            assert!(
                AgentSemVer::parse(invalid).is_none(),
                "expected '{invalid}' to be rejected"
            );
        }
    }

    #[test]
    fn compares_versions_per_semver_precedence() {
        assert!(is_newer_version("0.1.0", "0.2.0"));
        assert!(is_newer_version("0.1.0", "0.1.1"));
        assert!(is_newer_version("0.2.0-rc.1", "0.2.0"));
        assert!(is_newer_version("0.2.0-rc.2", "0.2.0-rc.10"));
        assert!(is_newer_version("0.2.0-rc1", "0.2.0-rc2"));
        assert!(is_newer_version("0.2.0-1", "0.2.0-alpha"));
        assert!(is_newer_version("0.2.0-alpha", "0.2.0-alpha.1"));
        assert!(is_newer_version("0.1.0", "agent-v0.2.0"));

        // Equal, downgrade, build-metadata-only, or unparseable must return false.
        assert!(!is_newer_version("0.2.0", "0.2.0"));
        assert!(!is_newer_version("0.2.0", "0.2.0+build.2"));
        assert!(!is_newer_version("0.2.0", "0.2.0-rc.1"));
        assert!(!is_newer_version("0.2.0", "0.1.9"));
        assert!(!is_newer_version("unknown", "0.2.0"));
        assert!(!is_newer_version("0.1.0", "not-a-version"));
    }
}
