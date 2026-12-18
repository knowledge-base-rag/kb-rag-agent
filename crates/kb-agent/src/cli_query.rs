use std::fmt::Write as _;

use anyhow::{Result, bail};
use kb_sync::tunnel::TunnelFrontmatterFilter;
use serde_json::Value;

use crate::local_index::{VaultSearchOutput, VaultStatusSnapshot};
use crate::query::validate_frontmatter_filter;

/// Parse a CLI `--frontmatter` predicate spec (`KEY=VALUE`, `KEY!=VALUE`, `KEY>=VALUE`,
/// `KEY<=VALUE`, `KEY>VALUE`, `KEY<VALUE`, or `KEY~=VALUE` for substring/contains) into a
/// validated [`TunnelFrontmatterFilter`].
///
/// Scans left-to-right for the earliest operator so values containing `=` or comparison tokens
/// (for example `url=https://example.com?a=1` or `formula=a>=b`) remain intact.
pub fn parse_frontmatter_filter_spec(raw: &str) -> Result<TunnelFrontmatterFilter> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("--frontmatter value must not be empty; expected KEY=VALUE");
    }

    let bytes = trimmed.as_bytes();
    let mut found: Option<(usize, usize, &'static str)> = None;
    let mut idx = 0usize;
    while idx < bytes.len() {
        if idx + 1 < bytes.len() {
            let two = &bytes[idx..idx + 2];
            let op = match two {
                b"!=" => Some("ne"),
                b">=" => Some("gte"),
                b"<=" => Some("lte"),
                b"~=" => Some("contains"),
                _ => None,
            };
            if let Some(op_name) = op {
                found = Some((idx, 2, op_name));
                break;
            }
        }
        let op = match bytes[idx] {
            b'=' => Some("eq"),
            b'>' => Some("gt"),
            b'<' => Some("lt"),
            _ => None,
        };
        if let Some(op_name) = op {
            found = Some((idx, 1, op_name));
            break;
        }
        idx += 1;
    }

    let Some((op_start, op_len, op)) = found else {
        bail!("invalid --frontmatter '{trimmed}': expected KEY=VALUE (supported operators: =, !=, >=, <=, >, <, ~=)");
    };

    let key = trimmed[..op_start].trim();
    let val = trimmed[op_start + op_len..].trim();
    if key.is_empty() {
        bail!("invalid --frontmatter '{trimmed}': key before operator must not be empty");
    }
    if val.is_empty() {
        bail!("invalid --frontmatter '{trimmed}': value after operator must not be empty");
    }

    let filter = TunnelFrontmatterFilter {
        key: key.to_owned(),
        op: op.to_owned(),
        value: Some(Value::String(val.to_owned())),
    };
    validate_frontmatter_filter(&filter).map_err(|msg| anyhow::anyhow!("invalid --frontmatter '{trimmed}': {msg}"))?;
    Ok(filter)
}

/// Parse a list of repeatable `--frontmatter` CLI arguments.
pub fn parse_frontmatter_filter_specs(specs: &[String]) -> Result<Vec<TunnelFrontmatterFilter>> {
    specs.iter().map(|s| parse_frontmatter_filter_spec(s)).collect()
}

/// Validate and normalize repeatable `--exclude-glob <GLOB>` CLI arguments, matching
/// `kb-rag-agent mcp --exclude-glob` semantics across one-shot `search` and `status` commands.
pub fn parse_exclude_globs(specs: &[String]) -> Result<Vec<String>> {
    specs
        .iter()
        .map(|raw| {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                bail!("--exclude-glob must not be empty");
            }
            Ok(trimmed.to_owned())
        })
        .collect()
}

/// Format [`VaultSearchOutput`] as compact, deterministic human-readable text for CLI stdout.
#[must_use]
pub fn format_search_human(result: &VaultSearchOutput) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Found {}/{} hit(s) for {:?} (engine: {}, revision: {}){}",
        result.returned,
        result.total_matches,
        result.query,
        result.engine,
        result.vault_revision,
        if result.truncated { " [truncated]" } else { "" }
    );
    for hit in &result.hits {
        let _ = writeln!(
            out,
            "  #{} [{:.3}] {} — {}",
            hit.rank, hit.score, hit.locator, hit.title
        );
        if let Some(ref heading) = hit.heading_path {
            let _ = writeln!(out, "     heading: {heading}");
        }
        let preview = hit
            .snippet
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .unwrap_or("");
        if !preview.is_empty() {
            let _ = writeln!(out, "     {preview}");
        }
    }
    if !result.related_via_wikilinks.is_empty() {
        let _ = writeln!(out, "Related via wikilinks:");
        for rel in &result.related_via_wikilinks {
            let _ = writeln!(out, "  - {} ({}, ppr={:.3})", rel.file_path, rel.title, rel.ppr_score);
        }
    }
    out
}

/// Format [`VaultStatusSnapshot`] as deterministic human-readable text for CLI stdout.
#[must_use]
pub fn format_status_human(
    snap: &VaultStatusSnapshot,
    agent_version: &str,
    filtered_note_count: Option<u64>,
) -> String {
    let mut out = String::new();
    match snap.status_message.as_deref() {
        Some(msg) if !msg.is_empty() => {
            let _ = writeln!(out, "Status:        {} ({msg})", snap.status);
        }
        _ => {
            let _ = writeln!(out, "Status:        {}", snap.status);
        }
    }
    let _ = writeln!(out, "Agent Version: {agent_version}");
    if !snap.mounts.is_empty() {
        let _ = writeln!(out, "Mounts ({}):", snap.mount_count);
        for mount in &snap.mounts {
            let label = if mount.name.is_empty() {
                "<default>"
            } else {
                mount.name.as_str()
            };
            let _ = writeln!(
                out,
                "  - {label}: {} ({} notes, {} attachments)",
                mount.root, mount.indexed_note_count, mount.indexed_attachment_count
            );
        }
    } else if snap.vault_roots.len() > 1 {
        let _ = writeln!(out, "Vault Roots ({}):", snap.mount_count);
        for root in &snap.vault_roots {
            let _ = writeln!(out, "  - {root}");
        }
    } else {
        let _ = writeln!(out, "Vault Root:    {}", snap.vault_root);
    }
    let _ = writeln!(
        out,
        "Indexed:       {} notes, {} attachments ({} total files, revision {})",
        snap.indexed_note_count, snap.indexed_attachment_count, snap.total_indexed_file_count, snap.vault_revision
    );
    if let Some(filtered) = filtered_note_count {
        let _ = writeln!(out, "Filtered:      {filtered} notes match active filters");
    }
    let _ = writeln!(
        out,
        "Metadata:      {} tags, {} links, {} staging, {} excluded secrets",
        snap.tag_count, snap.link_count, snap.staging_file_count, snap.excluded_secret_file_count
    );
    if !snap.extraction_warnings.is_empty() {
        let _ = writeln!(out, "Warnings ({}):", snap.extraction_warnings.len());
        for warn in &snap.extraction_warnings {
            let _ = writeln!(out, "  - {warn}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use kb_sync::semver::is_newer_version;

    use super::*;
    use crate::client::AGENT_VERSION;
    use crate::local_index::VaultMountStatus;

    #[test]
    fn parse_frontmatter_filter_spec_handles_eq_and_operators() {
        let eq = parse_frontmatter_filter_spec("status=active").expect("eq");
        assert_eq!(eq.key, "status");
        assert_eq!(eq.op, "eq");
        assert_eq!(eq.value, Some(Value::String("active".to_owned())));

        let nested = parse_frontmatter_filter_spec(" review.owner = Alice ").expect("nested");
        assert_eq!(nested.key, "review.owner");
        assert_eq!(nested.op, "eq");
        assert_eq!(nested.value, Some(Value::String("Alice".to_owned())));

        // Value containing '=' and '>=' must not be split on inner operators.
        let inner_ops = parse_frontmatter_filter_spec("formula=a>=b=c").expect("inner ops");
        assert_eq!(inner_ops.key, "formula");
        assert_eq!(inner_ops.op, "eq");
        assert_eq!(inner_ops.value, Some(Value::String("a>=b=c".to_owned())));

        let ne = parse_frontmatter_filter_spec("status!=draft").expect("ne");
        assert_eq!(ne.op, "ne");
        assert_eq!(ne.value, Some(Value::String("draft".to_owned())));

        let gte = parse_frontmatter_filter_spec("year>=2024").expect("gte");
        assert_eq!(gte.op, "gte");
        assert_eq!(gte.value, Some(Value::String("2024".to_owned())));

        let lte = parse_frontmatter_filter_spec("score<=95").expect("lte");
        assert_eq!(lte.op, "lte");
        assert_eq!(lte.value, Some(Value::String("95".to_owned())));

        let gt = parse_frontmatter_filter_spec("priority>1").expect("gt");
        assert_eq!(gt.op, "gt");
        assert_eq!(gt.value, Some(Value::String("1".to_owned())));

        let lt = parse_frontmatter_filter_spec("priority<5").expect("lt");
        assert_eq!(lt.op, "lt");
        assert_eq!(lt.value, Some(Value::String("5".to_owned())));

        let contains = parse_frontmatter_filter_spec("tags~=macro").expect("contains");
        assert_eq!(contains.op, "contains");
        assert_eq!(contains.value, Some(Value::String("macro".to_owned())));
    }

    #[test]
    fn parse_frontmatter_filter_spec_rejects_malformed_inputs() {
        for bad in ["", "   ", "status", "=active", "status=", "status!=", ">=2024"] {
            assert!(
                parse_frontmatter_filter_spec(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn parse_exclude_globs_trims_and_rejects_empty() {
        let parsed =
            parse_exclude_globs(&[" _templates/** ".to_owned(), "archive/**".to_owned()]).expect("valid exclude globs");
        assert_eq!(parsed, vec!["_templates/**".to_owned(), "archive/**".to_owned()]);

        for bad in [
            vec!["".to_owned()],
            vec!["   ".to_owned()],
            vec!["_templates/**".to_owned(), " \t ".to_owned()],
        ] {
            assert!(
                parse_exclude_globs(&bad).is_err(),
                "expected empty exclude-glob {bad:?} to fail"
            );
        }
    }

    #[test]
    fn format_status_human_lists_all_mounts_and_filtered_count() {
        let snap = VaultStatusSnapshot {
            status: "online".to_owned(),
            status_message: None,
            vault_root: "/vaults/notes".to_owned(),
            vault_roots: vec!["/vaults/notes".to_owned(), "/vaults/papers".to_owned()],
            mount_count: 2,
            mounts: vec![
                VaultMountStatus {
                    name: "notes".to_owned(),
                    root: "/vaults/notes".to_owned(),
                    indexed_note_count: 4,
                    indexed_attachment_count: 1,
                },
                VaultMountStatus {
                    name: "papers".to_owned(),
                    root: "/vaults/papers".to_owned(),
                    indexed_note_count: 7,
                    indexed_attachment_count: 2,
                },
            ],
            vault_revision: 3,
            indexed_note_count: 11,
            indexed_attachment_count: 3,
            total_indexed_file_count: 14,
            excluded_secret_file_count: 1,
            staging_file_count: 0,
            tag_count: 5,
            link_count: 8,
            extraction_warnings: Vec::new(),
        };

        let rendered = format_status_human(&snap, "0.10.0", Some(6));
        assert!(rendered.contains("Agent Version: 0.10.0"));
        assert!(rendered.contains("Mounts (2):"));
        assert!(rendered.contains("notes: /vaults/notes (4 notes, 1 attachments)"));
        assert!(rendered.contains("papers: /vaults/papers (7 notes, 2 attachments)"));
        assert!(rendered.contains("Filtered:      6 notes match active filters"));
    }

    #[test]
    fn workspace_manifest_version_is_synced_and_not_behind_changelog() {
        let pkg_ver = env!("CARGO_PKG_VERSION");
        assert!(
            !is_newer_version(pkg_ver, "0.10.0"),
            "kb-agent Cargo.toml version ({pkg_ver}) must be >= 0.10.0"
        );
        if let Some(release_override) = option_env!("KB_RAG_AGENT_RELEASE_VERSION").filter(|s| !s.is_empty()) {
            assert_eq!(AGENT_VERSION, release_override);
        } else {
            assert_eq!(AGENT_VERSION, pkg_ver);
        }

        let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root");
        let root_toml = std::fs::read_to_string(workspace_root.join("Cargo.toml")).expect("read root Cargo.toml");
        assert!(
            root_toml.contains(&format!("version = \"{pkg_ver}\"")),
            "root Cargo.toml [workspace.package] must declare version = \"{pkg_ver}\""
        );

        for crate_name in ["kb-sync", "kb-vault", "kb-agent"] {
            let manifest = std::fs::read_to_string(workspace_root.join("crates").join(crate_name).join("Cargo.toml"))
                .expect("read crate Cargo.toml");
            assert!(
                manifest.contains("version.workspace = true") || manifest.contains(&format!("version = \"{pkg_ver}\"")),
                "crates/{crate_name}/Cargo.toml must match workspace version {pkg_ver}"
            );
        }

        let agent_toml = std::fs::read_to_string(workspace_root.join("crates/kb-agent/Cargo.toml"))
            .expect("read kb-agent Cargo.toml");
        assert!(
            agent_toml.contains(&format!(
                "kb-sync = {{ version = \"{pkg_ver}\", path = \"../kb-sync\" }}"
            )),
            "kb-agent dependency on kb-sync must match workspace version {pkg_ver}"
        );
        assert!(
            agent_toml.contains(&format!(
                "kb-vault = {{ version = \"{pkg_ver}\", path = \"../kb-vault\" }}"
            )),
            "kb-agent dependency on kb-vault must match workspace version {pkg_ver}"
        );

        let changelog = std::fs::read_to_string(workspace_root.join("CHANGELOG.md")).expect("read CHANGELOG.md");
        let latest_released = changelog.lines().find_map(|line| {
            let rest = line.strip_prefix("## [")?;
            let ver = rest.split(']').next()?.trim();
            if ver.eq_ignore_ascii_case("unreleased") || ver.is_empty() {
                None
            } else {
                Some(ver)
            }
        });
        if let Some(released) = latest_released {
            assert!(
                !is_newer_version(pkg_ver, released),
                "Cargo.toml version ({pkg_ver}) lags behind latest CHANGELOG.md release ({released})"
            );
        }
    }
}
