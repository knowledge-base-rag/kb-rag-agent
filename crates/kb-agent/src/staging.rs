use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, bail};
pub use kb_sync::constants::MAX_STAGING_DRAFT_BYTES;
use kb_sync::constants::{
    AGENT_TOKEN_PREFIX, API_PAT_PREFIX, OAUTH_ACCESS_TOKEN_PREFIX, OAUTH_AUTH_CODE_PREFIX, OAUTH_REFRESH_TOKEN_PREFIX,
};
use kb_sync::ignore::IgnoreRules;
use kb_sync::paths::{join_rel_path, normalize_rel_path};
use kb_sync::tunnel::{StagingDraftWrittenResult, TunnelErrorPayload};
use kb_vault::parse_markdown;
use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::config::clean_canonical_vault_path;

/// Default folder inside an Obsidian vault for raw unreviewed source files (PDF/Word/PPTX/etc.).
pub const INBOX_DIR_NAME: &str = "_inbox";
/// Default folder inside an Obsidian vault for converted draft `.md` notes awaiting human review.
pub const STAGING_DIR_NAME: &str = "_staging";
/// Built-in bilingual prompt template created inside `_staging/` by `kb-rag-agent init-staging`.
pub const CONVERSION_PROMPT_FILE_NAME: &str = "CONVERSION_PROMPT.md";

static STAGING_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Bilingual EN/ZH Markdown conversion prompt template for ChatGPT, Obsidian, or local AI agents.
pub const CONVERSION_PROMPT_TEMPLATE: &str = r#"---
title: KB-RAG Local Document Conversion Prompt
kb_rag_exclude: true
---

# Local Document Conversion Prompt / 本地文档转换提示词

> This template lives in `_staging/` and is automatically excluded from KB-RAG Q&A.
> Drop raw PDF / Word / PPTX / Excel files into `_inbox/`, convert them into Markdown drafts in `_staging/` with your preferred AI tool (ChatGPT, Claude, Codex, Obsidian Copilot, etc.), review them in Obsidian, and move approved notes into your normal vault folders.
>
> 本模板位于 `_staging/`，已自动从 KB-RAG 问答索引中排除。将原始 PDF / Word / PPTX / Excel 文件放入 `_inbox/`，使用您习惯的 AI 工具（ChatGPT、Claude、Codex、Obsidian Copilot 等）转换为 Markdown 草稿存入 `_staging/`，在 Obsidian 中审阅无误后移入常规笔记目录即可在 ~65ms 内生效。

---

## Prompt to Copy (English)

```text
Convert the attached document into clean, citation-ready Obsidian Markdown for a technical/business knowledge base.

Follow these strict rules:
1. Start with YAML frontmatter containing:
   ---
   title: "<Clear descriptive title>"
   source_file: "<exact original filename, e.g. Q3_Policy_Manual.pdf>"
   source_type: "<pdf | docx | pptx | xlsx | other>"
   source_date: "<YYYY-MM-DD if known, otherwise omit>"
   tags:
     - "<topic-tag>"
   review_status: pending
   ---
2. Preserve exact source locations inline so every fact can be cross-checked:
   - For PDFs/Word docs: add `**[Page N]**` (or `<!-- p.N -->`) at each page boundary or major section.
   - For PowerPoint decks: use `## Slide N: <Slide Title>` headings and capture speaker notes if present.
3. Structure with clean hierarchical headings (`#`, `##`, `###`) — one clear topic per section so line citations (`[E#]`) stay precise.
4. Preserve all numbers, rates, formulas, dates, units, thresholds, and exceptions verbatim. Do NOT summarize away details or invent missing values.
5. Convert tables into standard GitHub-Flavored Markdown tables (`| Col A | Col B |`). Flatten merged cells explicitly so every row is self-contained.
6. Keep original bilingual terms intact (e.g. `Variable Fee Approach (VFA) / 浮动收费法`).
7. Mark anything unclear, OCR-garbled, or visual-only (charts/diagrams) with `[TODO: verify against Page/Slide N]` so I can double-check it during review.
```

---

## 复制即用提示词（中文）

```text
请将附件文档转换为结构清晰、可直接用于知识库逐行引用（[E#]）的 Obsidian Markdown 草稿。

请严格遵守以下规则：
1. 顶部必须包含有效的 YAML Frontmatter：
   ---
   title: "<清晰准确的文档标题>"
   source_file: "<原始文件名，例如 2026_产品条款说明.pdf>"
   source_type: "<pdf | docx | pptx | xlsx | other>"
   source_date: "<YYYY-MM-DD，若文档中无日期可省略>"
   tags:
     - "<主题标签>"
   review_status: pending
   ---
2. 保留原始页码/幻灯片定位，方便人工复核与溯源：
   - PDF / Word 文档：在换页或主要章节处标注 `**[第 N 页]**`（或 `**[Page N]**`）。
   - PPT / 演示文稿：使用 `## Slide N: <页标题>` 作为二级标题，并保留备注栏重要信息。
3. 使用清晰的层级标题（`#`、`##`、`###`），每个小节聚焦单一主题，确保问答引用精准定位。
4. 完整、准确保留所有数字、费率、公式、日期、单位、阈值及例外条款，切勿概括省略，严禁编造原文不存在的信息。
5. 将表格转换为标准 Markdown 表格（`| 列1 | 列2 |`）；如遇合并单元格，请展开补全每行内容，避免错列。
6. 保留原有专业术语及中英文对照（例如 `IFRS 17 / 国际财务报告准则第17号`）。
7. 遇到扫描模糊、图表无法识别或存疑内容时，明确标记 `[TODO: 核对第 N 页原文]`，便于我审阅时快速定位。
```

---

## Human Review Checklist / 人工审阅清单

1. **Drop raw files** into `_inbox/` (never indexed by `kb-rag-agent`).
   将原始文件放入 `_inbox/`（代理默认完全忽略）。
2. **Save AI draft** as `_staging/<topic>.md` with `review_status: pending` and review in Obsidian (verify tables, numbers, and any `[TODO: ...]` markers).
   将 AI 转换后的草稿保存至 `_staging/<主题>.md`（保留 `review_status: pending`），在 Obsidian 中核对表格、数字与 `[TODO]` 标记。
3. **Publish to KB-RAG**: change `review_status: pending` → `review_status: approved` (or remove the line) and move the `.md` file out of `_staging/` into your normal vault folder. `kb-rag-agent` detects the move automatically and indexes it in ~65ms!
   **发布生效**：将 `review_status: pending` 改为 `review_status: approved`（或删除该行），并将 `.md` 文件从 `_staging/` 移入常规笔记目录，`kb-rag-agent` 会在约 65ms 内自动完成增量索引，立即可在问答中检索与引用。
"#;

/// Summary of directories and template file checked/created by [`init_staging`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitStagingReport {
    pub vault_root: PathBuf,
    pub inbox_dir: PathBuf,
    pub staging_dir: PathBuf,
    pub prompt_path: PathBuf,
    pub inbox_created: bool,
    pub staging_created: bool,
    pub prompt_written: bool,
}

/// Idempotently initialize `_inbox/`, `_staging/`, and `_staging/CONVERSION_PROMPT.md`
/// inside an existing Obsidian vault root.
///
/// Unless `force` is `true`, an existing `_staging/CONVERSION_PROMPT.md` is preserved untouched
/// so user customizations are never overwritten.
pub fn init_staging(vault_root: &Path, force: bool) -> Result<InitStagingReport> {
    if !vault_root.exists() || !vault_root.is_dir() {
        bail!(
            "vault path '{}' does not exist or is not a directory",
            vault_root.display()
        );
    }

    let canonical_root = clean_canonical_vault_path(
        fs::canonicalize(vault_root)
            .with_context(|| format!("failed to canonicalize vault path '{}'", vault_root.display()))?,
    );

    let inbox_dir = canonical_root.join(INBOX_DIR_NAME);
    let staging_dir = canonical_root.join(STAGING_DIR_NAME);
    let prompt_path = staging_dir.join(CONVERSION_PROMPT_FILE_NAME);

    let inbox_created = ensure_local_subdir(&canonical_root, &inbox_dir, INBOX_DIR_NAME)?;
    let staging_created = ensure_local_subdir(&canonical_root, &staging_dir, STAGING_DIR_NAME)?;

    if let Ok(meta) = fs::symlink_metadata(&prompt_path)
        && (meta.file_type().is_symlink() || meta.is_dir())
    {
        bail!(
            "'{}' exists as a symlink or directory; refusing to overwrite",
            prompt_path.display()
        );
    }

    let prompt_written = if force {
        fs::write(&prompt_path, CONVERSION_PROMPT_TEMPLATE.as_bytes())
            .with_context(|| format!("failed to write '{}'", prompt_path.display()))?;
        true
    } else {
        match OpenOptions::new().write(true).create_new(true).open(&prompt_path) {
            Ok(mut file) => {
                file.write_all(CONVERSION_PROMPT_TEMPLATE.as_bytes())
                    .with_context(|| format!("failed to write '{}'", prompt_path.display()))?;
                true
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => false,
            Err(err) => {
                return Err(err).with_context(|| format!("failed to create '{}'", prompt_path.display()));
            }
        }
    };

    Ok(InitStagingReport {
        vault_root: canonical_root,
        inbox_dir,
        staging_dir,
        prompt_path,
        inbox_created,
        staging_created,
        prompt_written,
    })
}

/// Safely write a human-reviewed Markdown draft strictly inside `<vault>/_staging/<sanitized>.md`.
///
/// Enforces:
/// - strict `_staging/` containment (never mutates live vault notes),
/// - path-traversal, Windows-drive, dotfile, non-Markdown, and symlink-escape rejection,
/// - credential/secret filename and raw-secret payload rejection,
/// - mandatory `review_status: pending` YAML frontmatter (overriding any caller-supplied status),
/// - atomic non-clobbering creation unless `overwrite = true`.
pub fn write_staging_draft(
    vault_root: &Path,
    ignore_rules: &IgnoreRules,
    filename: &str,
    title: Option<&str>,
    content_markdown: &str,
    overwrite: bool,
) -> Result<StagingDraftWrittenResult, TunnelErrorPayload> {
    if !vault_root.exists() || !vault_root.is_dir() {
        return Err(TunnelErrorPayload::new(
            "mount_unavailable",
            format!(
                "vault root '{}' is unavailable or not a directory",
                vault_root.display()
            ),
        ));
    }

    if content_markdown.contains('\0') {
        return Err(TunnelErrorPayload::new(
            "invalid_args",
            "content_markdown must not contain null bytes",
        ));
    }
    if content_markdown.trim().is_empty() {
        return Err(TunnelErrorPayload::new(
            "invalid_args",
            "content_markdown must not be empty",
        ));
    }
    if content_markdown.len() > MAX_STAGING_DRAFT_BYTES {
        return Err(TunnelErrorPayload::new(
            "payload_too_large",
            format!("content_markdown exceeds maximum size of {MAX_STAGING_DRAFT_BYTES} bytes"),
        ));
    }
    if let Some(raw_title) = title
        && (raw_title.contains('\0') || raw_title.len() > 240)
    {
        return Err(TunnelErrorPayload::new(
            "invalid_args",
            "title must be <= 240 bytes and contain no null bytes",
        ));
    }

    if contains_secret_material(content_markdown) || title.is_some_and(contains_secret_material) {
        return Err(TunnelErrorPayload::new(
            "secret_content_blocked",
            "refusing to write staging draft containing high-confidence secret or private key material",
        ));
    }

    let subpath = sanitize_staging_subpath(filename, ignore_rules)?;
    let rel_path = format!("{STAGING_DIR_NAME}/{subpath}");

    let canonical_root =
        clean_canonical_vault_path(fs::canonicalize(vault_root).map_err(|err| {
            TunnelErrorPayload::new("mount_unavailable", format!("failed to canonicalize vault: {err}"))
        })?);

    let staging_dir = canonical_root.join(STAGING_DIR_NAME);
    ensure_local_subdir(&canonical_root, &staging_dir, STAGING_DIR_NAME)
        .map_err(|err| TunnelErrorPayload::new("symlink_denied", err.to_string()))?;
    let canonical_staging = clean_canonical_vault_path(
        fs::canonicalize(&staging_dir)
            .map_err(|err| TunnelErrorPayload::new("io_error", format!("failed to canonicalize _staging: {err}")))?,
    );
    if !canonical_staging.starts_with(&canonical_root) {
        return Err(TunnelErrorPayload::new(
            "symlink_denied",
            "_staging resolves outside vault root",
        ));
    }

    let segments: Vec<&str> = subpath.split('/').collect();
    let mut cur_dir = canonical_staging.clone();
    for dir_seg in &segments[..segments.len().saturating_sub(1)] {
        cur_dir = cur_dir.join(dir_seg);
        ensure_local_subdir(&canonical_staging, &cur_dir, dir_seg)
            .map_err(|err| TunnelErrorPayload::new("symlink_denied", err.to_string()))?;
    }

    let target_path = join_rel_path(&canonical_staging, &subpath);
    match fs::symlink_metadata(&target_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(TunnelErrorPayload::new(
                    "symlink_denied",
                    format!("target '{rel_path}' is a symlink; refusing to write"),
                ));
            }
            if meta.is_dir() {
                return Err(TunnelErrorPayload::new(
                    "invalid_path",
                    format!("target '{rel_path}' is a directory"),
                ));
            }
            let canon_target = clean_canonical_vault_path(
                fs::canonicalize(&target_path)
                    .map_err(|err| TunnelErrorPayload::new("io_error", format!("failed to inspect target: {err}")))?,
            );
            if !canon_target.starts_with(&canonical_staging) {
                return Err(TunnelErrorPayload::new(
                    "symlink_denied",
                    format!("target '{rel_path}' resolves outside _staging"),
                ));
            }
            if !overwrite {
                return Err(TunnelErrorPayload::new(
                    "already_exists",
                    format!("staging draft '{rel_path}' already exists; pass overwrite=true to replace it"),
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(TunnelErrorPayload::new(
                "io_error",
                format!("failed to inspect staging target '{rel_path}': {err}"),
            ));
        }
    }

    let derived_title = title
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| derive_title_from_subpath(&subpath));
    let final_markdown = enforce_pending_frontmatter(content_markdown, &derived_title)?;
    let final_bytes = final_markdown.as_bytes();
    if final_bytes.len() > MAX_STAGING_DRAFT_BYTES + 4096 {
        return Err(TunnelErrorPayload::new(
            "payload_too_large",
            "formatted staging draft exceeds maximum allowed size",
        ));
    }

    if overwrite {
        let parent_dir = target_path.parent().unwrap_or(&canonical_staging);
        let seq = STAGING_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let rand_suffix = rand::rng().next_u64();
        let tmp_name = format!(".kb-staging-{}-{seq}-{rand_suffix:016x}.tmp", std::process::id());
        let tmp_path = parent_dir.join(tmp_name);
        let mut tmp_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|err| TunnelErrorPayload::new("io_error", format!("failed to create staging temp file: {err}")))?;
        if let Err(err) = tmp_file.write_all(final_bytes).and_then(|()| tmp_file.sync_all()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(TunnelErrorPayload::new(
                "io_error",
                format!("failed to write staging draft '{rel_path}': {err}"),
            ));
        }
        drop(tmp_file);
        if let Ok(meta) = fs::symlink_metadata(&target_path)
            && (meta.file_type().is_symlink() || meta.is_dir())
        {
            let _ = fs::remove_file(&tmp_path);
            return Err(TunnelErrorPayload::new(
                "symlink_denied",
                format!("target '{rel_path}' changed to a symlink or directory"),
            ));
        }
        if let Err(err) = fs::rename(&tmp_path, &target_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(TunnelErrorPayload::new(
                "io_error",
                format!("failed to finalize staging draft '{rel_path}': {err}"),
            ));
        }
    } else {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target_path)
            .map_err(|err| {
                if err.kind() == std::io::ErrorKind::AlreadyExists {
                    TunnelErrorPayload::new(
                        "already_exists",
                        format!("staging draft '{rel_path}' already exists; pass overwrite=true to replace it"),
                    )
                } else {
                    TunnelErrorPayload::new(
                        "io_error",
                        format!("failed to create staging draft '{rel_path}': {err}"),
                    )
                }
            })?;
        file.write_all(final_bytes)
            .and_then(|()| file.sync_all())
            .map_err(|err| {
                TunnelErrorPayload::new("io_error", format!("failed to write staging draft '{rel_path}': {err}"))
            })?;
    }

    let sha256 = hex::encode(Sha256::digest(final_bytes));
    Ok(StagingDraftWrittenResult {
        rel_path,
        bytes_written: final_bytes.len() as u64,
        sha256,
    })
}

fn sanitize_staging_subpath(raw_filename: &str, ignore_rules: &IgnoreRules) -> Result<String, TunnelErrorPayload> {
    let trimmed = raw_filename.trim();
    if trimmed.is_empty() || trimmed.len() > 240 {
        return Err(TunnelErrorPayload::new(
            "invalid_path",
            "filename must be 1..=240 characters",
        ));
    }

    let normalized =
        normalize_rel_path(trimmed).map_err(|err| TunnelErrorPayload::new("path_traversal_denied", err.to_string()))?;

    if ignore_rules.is_credential_file(&normalized) {
        return Err(TunnelErrorPayload::new(
            "secret_file_blocked",
            format!("refusing to write credential/secret filename '{normalized}'"),
        ));
    }

    // Strip a single optional leading `_staging/` prefix so callers passing either
    // `draft.md` or `_staging/draft.md` land strictly inside `_staging/`.
    let stripped = match normalized.split_once('/') {
        Some((first, rest)) if first.eq_ignore_ascii_case(STAGING_DIR_NAME) => rest,
        _ => {
            if normalized.eq_ignore_ascii_case(STAGING_DIR_NAME) {
                return Err(TunnelErrorPayload::new(
                    "invalid_path",
                    "filename must name a Markdown file inside _staging/",
                ));
            }
            normalized.as_str()
        }
    };

    if stripped.is_empty() {
        return Err(TunnelErrorPayload::new(
            "invalid_path",
            "filename must name a Markdown file inside _staging/",
        ));
    }

    let mut segments: Vec<String> = Vec::new();
    for segment in stripped.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(TunnelErrorPayload::new(
                "path_traversal_denied",
                "invalid path segment in staging filename",
            ));
        }
        if segment.starts_with('.') {
            return Err(TunnelErrorPayload::new(
                "invalid_path",
                format!("hidden dot-prefixed segment '{segment}' is forbidden in _staging/"),
            ));
        }
        if segment.ends_with('.') || segment.ends_with(' ') {
            return Err(TunnelErrorPayload::new(
                "invalid_path",
                format!("segment '{segment}' cannot end with a dot or space"),
            ));
        }
        if segment
            .chars()
            .any(|c| c.is_control() || matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|'))
        {
            return Err(TunnelErrorPayload::new(
                "invalid_path",
                format!("segment '{segment}' contains forbidden filename characters"),
            ));
        }
        segments.push(segment.to_owned());
    }

    if segments.len() > 6 {
        return Err(TunnelErrorPayload::new(
            "invalid_path",
            "staging path nesting depth exceeds maximum of 6 segments",
        ));
    }

    let last = segments.last_mut().expect("segments is non-empty");
    if let Some(ext) = Path::new(last.as_str()).extension().and_then(|e| e.to_str()) {
        if !ext.eq_ignore_ascii_case("md") {
            return Err(TunnelErrorPayload::new(
                "invalid_path",
                format!("staging drafts must use the .md extension (got '.{ext}')"),
            ));
        }
    } else {
        last.push_str(".md");
    }

    let subpath = segments.join("/");
    if subpath.eq_ignore_ascii_case(CONVERSION_PROMPT_FILE_NAME) {
        return Err(TunnelErrorPayload::new(
            "invalid_path",
            "refusing to overwrite built-in _staging/CONVERSION_PROMPT.md",
        ));
    }

    let full_rel = format!("{STAGING_DIR_NAME}/{subpath}");
    if ignore_rules.is_credential_file(&subpath) || ignore_rules.is_credential_file(&full_rel) {
        return Err(TunnelErrorPayload::new(
            "secret_file_blocked",
            format!("refusing to write credential/secret filename '{full_rel}'"),
        ));
    }

    Ok(subpath)
}

pub fn contains_secret_material(text: &str) -> bool {
    if text.contains("-----BEGIN ") && text.contains("PRIVATE KEY-----") {
        return true;
    }
    for prefix in [
        AGENT_TOKEN_PREFIX,
        API_PAT_PREFIX,
        OAUTH_ACCESS_TOKEN_PREFIX,
        OAUTH_REFRESH_TOKEN_PREFIX,
        OAUTH_AUTH_CODE_PREFIX,
        "sk-proj-",
        "sk-ant-",
        "github_pat_",
    ] {
        if text.contains(prefix) {
            return true;
        }
    }
    if has_prefixed_token_run(text, "ghp_", 20, |b| b.is_ascii_alphanumeric()) {
        return true;
    }
    if has_prefixed_token_run(text, "AKIA", 16, |b| b.is_ascii_uppercase() || b.is_ascii_digit()) {
        return true;
    }
    false
}

fn has_prefixed_token_run(text: &str, prefix: &str, min_tail_len: usize, pred: fn(u8) -> bool) -> bool {
    let mut rest = text;
    while let Some(idx) = rest.find(prefix) {
        let tail = &rest[idx + prefix.len()..];
        let run_len = tail.bytes().take_while(|&b| pred(b)).count();
        if run_len >= min_tail_len {
            return true;
        }
        rest = tail;
    }
    false
}

fn derive_title_from_subpath(subpath: &str) -> String {
    let stem = Path::new(subpath)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("Staging Draft");
    let words: Vec<&str> = stem.split(['-', '_']).filter(|s| !s.is_empty()).collect();
    if words.is_empty() {
        "Staging Draft".to_owned()
    } else {
        words.join(" ")
    }
}

pub(crate) fn yaml_double_quoted(raw: &str) -> String {
    let single_line: String = raw
        .chars()
        .map(|c| if matches!(c, '\r' | '\n') { ' ' } else { c })
        .filter(|c| !c.is_control())
        .collect();
    let escaped = single_line.trim().replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

fn extract_top_level_yaml_key(line: &str) -> Option<String> {
    if line.is_empty() || line.starts_with([' ', '\t', '#', '-']) {
        return None;
    }
    let (raw_key, _) = line.split_once(':')?;
    let key = raw_key.trim();
    let unquoted = if (key.starts_with('"') && key.ends_with('"') && key.len() >= 2)
        || (key.starts_with('\'') && key.ends_with('\'') && key.len() >= 2)
    {
        &key[1..key.len() - 1]
    } else {
        key
    };
    Some(unquoted.trim().to_ascii_lowercase())
}

fn enforce_pending_frontmatter(raw_markdown: &str, title: &str) -> Result<String, TunnelErrorPayload> {
    let normalized = raw_markdown.replace("\r\n", "\n").replace('\r', "\n");
    let lines: Vec<&str> = normalized.lines().collect();

    let has_fm = lines.first().is_some_and(|l| l.trim_end_matches([' ', '\t']) == "---");
    let fm_close_idx = if has_fm {
        lines
            .iter()
            .enumerate()
            .skip(1)
            .find(|(_, l)| {
                let t = l.trim_end_matches([' ', '\t']);
                t == "---" || t == "..."
            })
            .map(|(i, _)| i)
    } else {
        None
    };

    let mut out = String::with_capacity(normalized.len() + 128);
    if let Some(close_idx) = fm_close_idx {
        let parsed_in = parse_markdown("staging_probe.md", &normalized);
        if parsed_in.warnings.iter().any(|w| w.code == "invalid_frontmatter_yaml") {
            return Err(TunnelErrorPayload::new(
                "invalid_args",
                "staging draft contains malformed YAML frontmatter",
            ));
        }

        out.push_str("---\n");
        let mut has_title = false;
        let mut skipping_review_status_block = false;
        for line in &lines[1..close_idx] {
            let is_top_level_line = !line.is_empty() && !line.starts_with([' ', '\t']);
            if skipping_review_status_block {
                if is_top_level_line {
                    skipping_review_status_block = false;
                } else {
                    continue;
                }
            }

            if let Some(key_lower) = extract_top_level_yaml_key(line) {
                if key_lower == "review_status" {
                    skipping_review_status_block = true;
                    continue;
                }
                if key_lower == "title" {
                    has_title = true;
                }
            }
            out.push_str(line);
            out.push('\n');
        }
        if !has_title {
            out.push_str("title: ");
            out.push_str(&yaml_double_quoted(title));
            out.push('\n');
        }
        out.push_str("review_status: pending\n---\n");
        let body = lines[close_idx + 1..].join("\n");
        let trimmed_body = body.trim_start_matches('\n');
        if !trimmed_body.is_empty() {
            out.push('\n');
            out.push_str(trimmed_body);
            out.push('\n');
        }
    } else {
        out.push_str("---\ntitle: ");
        out.push_str(&yaml_double_quoted(title));
        out.push_str("\nreview_status: pending\n---\n\n");
        out.push_str(normalized.trim_start_matches('\n'));
        if !out.ends_with('\n') {
            out.push('\n');
        }
    }

    // Mechanical post-condition check via real YAML parser: reject any YAML trick (such as
    // flow mappings `{review_status: approved}`) that failed to yield `review_status == "pending"`.
    let verified = parse_markdown("staging_verify.md", &out);
    let status_ok = verified
        .frontmatter_json
        .get("review_status")
        .and_then(serde_json::Value::as_str)
        == Some("pending");
    let has_yaml_err = verified.warnings.iter().any(|w| w.code == "invalid_frontmatter_yaml");
    if !status_ok || has_yaml_err {
        return Err(TunnelErrorPayload::new(
            "invalid_args",
            "staging draft frontmatter must be a valid YAML mapping with review_status: pending",
        ));
    }

    Ok(out)
}

pub(crate) fn ensure_local_subdir(canonical_root: &Path, dir: &Path, name: &str) -> Result<bool> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!(
                    "'{name}' at '{}' is a symlink; refusing to modify staging folder",
                    dir.display()
                );
            }
            if !meta.is_dir() {
                bail!("'{name}' at '{}' exists and is not a directory", dir.display());
            }
            let canon_dir = clean_canonical_vault_path(
                fs::canonicalize(dir).with_context(|| format!("failed to canonicalize '{}'", dir.display()))?,
            );
            if !canon_dir.starts_with(canonical_root) {
                bail!("'{name}' at '{}' resolves outside vault root", dir.display());
            }
            Ok(false)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir).with_context(|| format!("failed to create '{}'", dir.display()))?;
            Ok(true)
        }
        Err(err) => Err(err).with_context(|| format!("failed to inspect '{}'", dir.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "kb_agent_staging_{name}_{}_{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn init_staging_is_idempotent_and_preserves_user_edits_unless_forced() {
        let vault = make_temp_dir("idempotent");

        let first = init_staging(&vault, false).expect("first init_staging");
        assert!(first.inbox_created);
        assert!(first.staging_created);
        assert!(first.prompt_written);
        assert!(first.inbox_dir.is_dir());
        assert!(first.staging_dir.is_dir());
        assert!(first.prompt_path.is_file());

        let initial_content = fs::read_to_string(&first.prompt_path).unwrap();
        assert!(initial_content.contains("review_status: pending"));
        assert!(initial_content.contains("kb_rag_exclude: true"));
        assert!(initial_content.contains("本地文档转换提示词"));

        // User customizes template; re-running init_staging without --force must NOT overwrite it.
        fs::write(&first.prompt_path, "# My Custom Prompt\n").unwrap();
        let second = init_staging(&vault, false).expect("second init_staging");
        assert!(!second.inbox_created);
        assert!(!second.staging_created);
        assert!(!second.prompt_written);
        assert_eq!(fs::read_to_string(&second.prompt_path).unwrap(), "# My Custom Prompt\n");

        // Re-running with --force restores the default template.
        let forced = init_staging(&vault, true).expect("forced init_staging");
        assert!(!forced.inbox_created);
        assert!(!forced.staging_created);
        assert!(forced.prompt_written);
        assert!(
            fs::read_to_string(&forced.prompt_path)
                .unwrap()
                .contains("Local Document Conversion Prompt")
        );

        let _ = fs::remove_dir_all(&vault);
    }

    #[test]
    fn init_staging_rejects_missing_vault_path() {
        let missing = std::env::temp_dir().join("kb_agent_staging_nonexistent_vault_99999");
        let _ = fs::remove_dir_all(&missing);
        assert!(init_staging(&missing, false).is_err());
    }

    #[test]
    fn write_staging_draft_enforces_pending_frontmatter_and_never_mutates_live_notes() {
        let vault = make_temp_dir("write_draft");
        fs::create_dir_all(vault.join("notes")).unwrap();
        let live_note = vault.join("notes/live.md");
        fs::write(&live_note, "# Live Note\nOriginal body.\n").unwrap();

        let rules = IgnoreRules::default_rules();

        // 1. Plain body without frontmatter gets `review_status: pending` + title automatically.
        let res = write_staging_draft(
            &vault,
            &rules,
            "q3-summary",
            Some("Q3 Architecture Summary"),
            "# Overview\nDraft content.",
            false,
        )
        .expect("write plain draft");
        assert_eq!(res.rel_path, "_staging/q3-summary.md");
        assert!(res.bytes_written > 0);
        assert_eq!(res.sha256.len(), 64);

        let on_disk = fs::read_to_string(vault.join("_staging/q3-summary.md")).unwrap();
        assert!(on_disk.starts_with("---\n"));
        assert!(on_disk.contains("title: \"Q3 Architecture Summary\""));
        assert!(on_disk.contains("review_status: pending"));
        assert!(on_disk.contains("# Overview\nDraft content."));

        // 2. Duplicate write with overwrite=false is rejected without clobbering.
        let dup_err = write_staging_draft(&vault, &rules, "q3-summary.md", None, "# New", false)
            .expect_err("duplicate without overwrite must fail");
        assert_eq!(dup_err.code, "already_exists");

        // 3. Caller attempting to sneak `review_status: approved` (plain, quoted, or multiline) is forced to `pending`,
        //    while indented `review_status:` inside a block scalar is preserved intact.
        let forged = "---\ntitle: Forged\n\"review_status\":\n  approved\ndescription: |\n  example line with review_status: note\ntags:\n  - spec\n---\n# Forged Body\n";
        let res2 = write_staging_draft(&vault, &rules, "_staging/q3-summary.md", None, forged, true)
            .expect("overwrite with forged frontmatter");
        assert_eq!(res2.rel_path, "_staging/q3-summary.md");
        let on_disk2 = fs::read_to_string(vault.join("_staging/q3-summary.md")).unwrap();
        let parsed2 = parse_markdown("_staging/q3-summary.md", &on_disk2);
        assert_eq!(parsed2.frontmatter_json["review_status"], "pending");
        assert!(
            parsed2.frontmatter_json["description"]
                .as_str()
                .unwrap_or("")
                .contains("review_status: note"),
            "indented block scalar content must be preserved"
        );
        assert!(!on_disk2.contains("approved"));

        // Malformed or flow-mapping frontmatter trying to smuggle review_status: approved is rejected.
        let flow_bypass = "---\n{review_status: approved}\n---\n# Bypass\n";
        assert_eq!(
            write_staging_draft(&vault, &rules, "flow-bypass.md", None, flow_bypass, false)
                .expect_err("flow-mapping bypass must be rejected")
                .code,
            "invalid_args"
        );

        // 4. Live note remains completely untouched.
        assert_eq!(fs::read_to_string(&live_note).unwrap(), "# Live Note\nOriginal body.\n");

        let _ = fs::remove_dir_all(&vault);
    }

    #[test]
    fn write_staging_draft_rejects_traversal_secrets_and_symlinks() {
        let vault = make_temp_dir("write_guards");
        let outside = make_temp_dir("write_guards_outside");
        let rules = IgnoreRules::default_rules();

        for bad_path in [
            "../escape.md",
            "_staging/../live.md",
            "/etc/passwd.md",
            "C:/evil.md",
            ".env.md",
            "my-secret-keys.md",
            "aws_credentials.md",
            "private.key",
            "CONVERSION_PROMPT.md",
            "notes/.hidden.md",
            "script.sh",
        ] {
            let err = write_staging_draft(&vault, &rules, bad_path, None, "# Test", true)
                .expect_err(&format!("expected '{bad_path}' to be rejected"));
            assert!(
                matches!(
                    err.code.as_str(),
                    "path_traversal_denied" | "secret_file_blocked" | "invalid_path"
                ),
                "unexpected error code '{}' for '{bad_path}'",
                err.code
            );
        }

        // Secret content in markdown body must be rejected.
        for bad_body in [
            "Leaked token kbr_pat_0123456789abcdef0123456789abcdef",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----",
            "AWS key AKIAIOSFODNN7EXAMPLE",
        ] {
            let err = write_staging_draft(&vault, &rules, "ok-draft.md", None, bad_body, false)
                .expect_err("expected secret content to be rejected");
            assert_eq!(err.code, "secret_content_blocked");
        }

        // Symlink inside _staging pointing outside must be rejected even with overwrite=true.
        #[cfg(unix)]
        {
            fs::create_dir_all(vault.join("_staging")).unwrap();
            let outside_target = outside.join("victim.md");
            fs::write(&outside_target, "DO NOT OVERWRITE").unwrap();
            std::os::unix::fs::symlink(&outside_target, vault.join("_staging/link.md")).unwrap();

            let err = write_staging_draft(&vault, &rules, "link.md", None, "# Overwrite attempt", true)
                .expect_err("symlink target must be rejected");
            assert_eq!(err.code, "symlink_denied");
            assert_eq!(fs::read_to_string(&outside_target).unwrap(), "DO NOT OVERWRITE");

            // Symlink subdirectory inside _staging pointing outside must also be rejected.
            std::os::unix::fs::symlink(&outside, vault.join("_staging/escape_dir")).unwrap();
            let err_dir = write_staging_draft(&vault, &rules, "escape_dir/pwn.md", None, "# Body", true)
                .expect_err("symlink parent dir must be rejected");
            assert_eq!(err_dir.code, "symlink_denied");
            assert!(!outside.join("pwn.md").exists());
        }

        let _ = fs::remove_dir_all(&vault);
        let _ = fs::remove_dir_all(&outside);
    }
}
