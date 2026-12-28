use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

/// Line-oriented input abstraction for [`run_setup_wizard`] so production stdin only locks
/// `std::io::stdin()` for the duration of a single `read_line` call (preventing deadlocks when
/// nested interactive flows like manual Codex OAuth read stdin themselves).
pub trait SetupInput {
    fn read_line(&mut self, buf: &mut String) -> io::Result<usize>;
}

/// Production stdin reader that acquires and releases `io::stdin().lock()` per line.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemStdin;

impl SetupInput for SystemStdin {
    fn read_line(&mut self, buf: &mut String) -> io::Result<usize> {
        io::stdin().read_line(buf)
    }
}

/// Adapter allowing any `BufRead` (e.g. `std::io::Cursor` in tests) to drive [`run_setup_wizard`].
pub struct BufReadInput<R>(pub R);

impl<R: BufRead> SetupInput for BufReadInput<R> {
    fn read_line(&mut self, buf: &mut String) -> io::Result<usize> {
        self.0.read_line(buf)
    }
}

use crate::codex_oauth::{CodexLoginOptions, run_codex_oauth_login};
use crate::config::{
    AgentConfig, AgentLlmConfig, OPENAI_CODEX_DEFAULT_BASE_URL, OPENAI_CODEX_DEFAULT_MODEL,
    OPENAI_CODEX_DEFAULT_REASONING_EFFORT, OPENAI_CODEX_PROVIDER_ID, VaultMount, canonicalize_and_validate_mounts,
    clean_canonical_vault_path, find_llm_provider_preset, load_config, parse_vault_mount_arg, provider_display_label,
    resolve_vault_mount_specs, save_config, validate_agent_llm_api_key, validate_agent_llm_base_url,
    validate_agent_llm_model, validate_codex_reasoning_effort,
};
use crate::service::{CommandRunner, ServiceInstallReport, ServiceLayout, install_service};

pub const DEFAULT_HOSTED_SERVER_URL: &str = "https://kb-rag.syzroy.com";

/// Standard BYOK API-key and local provider presets shown ahead of optional third-party Codex OAuth
/// in Step 3/4 of the interactive `kb-rag-agent setup` wizard.
const SETUP_STANDARD_PROVIDER_IDS: &[&str] = &[
    "deepseek",
    "bailian-intl",
    "bailian-cn",
    "tencent-tokenhub",
    "volcano-ark",
    "openrouter",
    "fireworks",
    "glm",
    "openai",
    "ollama",
    "custom",
];

/// Input options for `kb-rag-agent setup`.
#[derive(Debug, Clone)]
pub struct SetupOptions {
    pub server: String,
    pub ask_server: bool,
    pub token: Option<String>,
    pub vault_path: Option<PathBuf>,
    pub vault_specs: Vec<String>,
    pub skip_llm: bool,
    pub install_service: Option<bool>,
    pub non_interactive: bool,
    pub device_oauth: bool,
    pub manual_oauth: bool,
    pub no_browser: bool,
}

impl Default for SetupOptions {
    fn default() -> Self {
        Self {
            server: DEFAULT_HOSTED_SERVER_URL.to_owned(),
            ask_server: false,
            token: None,
            vault_path: None,
            vault_specs: Vec::new(),
            skip_llm: false,
            install_service: None,
            non_interactive: false,
            device_oauth: false,
            manual_oauth: false,
            no_browser: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SetupReport {
    pub server: String,
    pub vault_path: PathBuf,
    pub mounts: Vec<VaultMount>,
    pub config_path: PathBuf,
    pub llm_configured: bool,
    pub llm_summary: Option<String>,
    pub service_installed: Option<ServiceInstallReport>,
}

/// Validate a KB-RAG server URL (`http://` or `https://` with host).
pub fn validate_server_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("server URL cannot be empty");
    }
    let parsed = reqwest::Url::parse(trimmed).context("invalid server URL")?;
    if !matches!(parsed.scheme(), "https" | "http") || !parsed.has_host() {
        bail!("server URL must be an absolute https:// or http:// URL");
    }
    Ok(trimmed.trim_end_matches('/').to_owned())
}

/// Validate a revocable `kbr_live_...` agent token.
#[must_use]
pub fn is_valid_agent_token(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.starts_with("kbr_live_") && trimmed.len() >= 16 && !trimmed.chars().any(char::is_whitespace)
}

/// Normalize a user-entered vault path: strip matching surrounding quotes (from Finder/Explorer drag-and-drop),
/// unescape shell-escaped spaces on Unix, and expand a leading `~` against `home_dir`.
#[must_use]
pub fn normalize_user_vault_input(raw: &str, home_dir: Option<&Path>) -> PathBuf {
    let mut s = raw.trim();
    if s.len() >= 2 && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\''))) {
        s = &s[1..s.len() - 1];
    }
    let unescaped = if cfg!(unix) && !raw.trim().starts_with('\'') && !raw.trim().starts_with('"') {
        s.replace("\\ ", " ")
    } else {
        s.to_owned()
    };

    if let Some(home) = home_dir {
        if unescaped == "~" {
            return home.to_path_buf();
        }
        if let Some(rest) = unescaped.strip_prefix("~/").or_else(|| unescaped.strip_prefix("~\\")) {
            return home.join(rest);
        }
    }

    PathBuf::from(unescaped)
}

/// Run the interactive (or scripted `--non-interactive`) guided setup wizard:
/// token -> vault folder -> optional zero-knowledge LLM relay -> background service install.
pub async fn run_setup_wizard<R: SetupInput, W: Write>(
    options: SetupOptions,
    layout: &ServiceLayout,
    home_dir: Option<&Path>,
    runner: &dyn CommandRunner,
    reader: &mut R,
    writer: &mut W,
) -> Result<SetupReport> {
    writeln!(writer)?;
    writeln!(writer, "============================================================")?;
    writeln!(writer, "  KB-RAG Live Tunnel Agent — Guided Setup")?;
    writeln!(writer, "  Zero-retention: notes and keys stay strictly on this device")?;
    writeln!(writer, "============================================================")?;
    writeln!(writer)?;

    let existing_cfg = if layout.config_path.exists() {
        load_config(&layout.config_path).ok()
    } else {
        None
    };

    // 1. Server URL
    let mut server_candidate = options.server.trim().to_owned();
    if server_candidate.is_empty() {
        server_candidate = existing_cfg
            .as_ref()
            .map(|c| c.server.clone())
            .unwrap_or_else(|| DEFAULT_HOSTED_SERVER_URL.to_owned());
    }
    if options.ask_server && !options.non_interactive {
        let entered = prompt_line(
            reader,
            writer,
            &format!("KB-RAG Server URL [Enter for {server_candidate}]: "),
        )?;
        if !entered.is_empty() {
            server_candidate = entered;
        }
    }
    let server = loop {
        match validate_server_url(&server_candidate) {
            Ok(valid) => break valid,
            Err(err) => {
                if options.non_interactive {
                    return Err(err);
                }
                writeln!(writer, "  Invalid server URL: {err}")?;
                let entered = prompt_line(
                    reader,
                    writer,
                    &format!("KB-RAG Server URL [Enter for {DEFAULT_HOSTED_SERVER_URL}]: "),
                )?;
                server_candidate = if entered.is_empty() {
                    DEFAULT_HOSTED_SERVER_URL.to_owned()
                } else {
                    entered
                };
            }
        }
    };
    if !options.ask_server {
        writeln!(writer, "  Server: {server} (override with --server or --ask-server)")?;
    }

    // 2. Step 1/4: Agent Token (kbr_live_...)
    let mut token_candidate = options.token.unwrap_or_default().trim().to_owned();
    let token = loop {
        if is_valid_agent_token(&token_candidate) {
            break token_candidate;
        }
        if !token_candidate.is_empty() {
            writeln!(
                writer,
                "  Invalid token. Copy the full one-time key starting with kbr_live_ from KB-RAG."
            )?;
        }
        if options.non_interactive {
            bail!("missing or invalid --token (expected kbr_live_...) in --non-interactive mode");
        }
        token_candidate = prompt_line(reader, writer, "Step 1/4 — Paste Agent Token (kbr_live_...): ")?;
    };

    // 3. Step 2/4: Local Notes / Markdown Folder(s)
    let mut specs_candidate = options.vault_specs;
    let mut path_candidate = options.vault_path;
    let resolved_mounts: Vec<VaultMount> = loop {
        if !specs_candidate.is_empty() {
            let specs = std::mem::take(&mut specs_candidate);
            let spec_result = (|| -> Result<Vec<VaultMount>> {
                let mut normalized_specs = Vec::with_capacity(specs.len());
                for raw_spec in &specs {
                    let parsed = parse_vault_mount_arg(raw_spec)?;
                    let norm_path = normalize_user_vault_input(&parsed.path.to_string_lossy(), home_dir);
                    match parsed.explicit_name {
                        Some(name) => normalized_specs.push(format!("{name}={}", norm_path.display())),
                        None => normalized_specs.push(norm_path.display().to_string()),
                    }
                }
                resolve_vault_mount_specs(&normalized_specs)
            })();
            match spec_result {
                Ok(valid) => break valid,
                Err(err) => {
                    if options.non_interactive {
                        return Err(err);
                    }
                    writeln!(
                        writer,
                        "  Invalid --vault specification: {err}. Check the path (you can drag any Markdown folder here)."
                    )?;
                    continue;
                }
            }
        }

        match path_candidate.take() {
            Some(p) => {
                if !p.as_os_str().is_empty() && p.exists() && p.is_dir() {
                    let canon = clean_canonical_vault_path(
                        std::fs::canonicalize(&p)
                            .with_context(|| format!("failed to canonicalize '{}'", p.display()))?,
                    );
                    break vec![VaultMount {
                        name: String::new(),
                        path: canon,
                    }];
                }
                if options.non_interactive {
                    bail!("folder '{}' does not exist or is not a directory", p.display());
                }
                writeln!(
                    writer,
                    "  Folder not found or not a directory: '{}'. Check the path (you can drag any Markdown folder here).",
                    p.display()
                )?;
            }
            None => {
                if options.non_interactive {
                    if let Some(ref prev) = existing_cfg {
                        let valid = prev
                            .resolved_mounts()
                            .and_then(|m| canonicalize_and_validate_mounts(&m))
                            .context("saved folder configuration is no longer valid; pass --path or --vault")?;
                        break valid;
                    }
                    bail!("missing --path or --vault (local notes folder) in --non-interactive mode");
                }
                let default_hint = existing_cfg
                    .as_ref()
                    .map(|c| {
                        if c.mounts.is_empty() {
                            format!(" [Enter for {}]", c.vault_path.display())
                        } else {
                            let summary = c
                                .mounts
                                .iter()
                                .map(|m| format!("{}={}", m.name, m.path.display()))
                                .collect::<Vec<_>>()
                                .join(", ");
                            format!(" [Enter for {summary}]")
                        }
                    })
                    .unwrap_or_default();
                let raw = prompt_line(
                    reader,
                    writer,
                    &format!(
                        "Step 2/4 — Local notes / Markdown folder path (Obsidian vault or any folder){default_hint}: "
                    ),
                )?;
                if raw.is_empty() {
                    if let Some(ref prev) = existing_cfg {
                        match prev
                            .resolved_mounts()
                            .and_then(|m| canonicalize_and_validate_mounts(&m))
                        {
                            Ok(valid) => break valid,
                            Err(err) => {
                                writeln!(writer, "  Previous folder configuration is no longer valid: {err}")?;
                                continue;
                            }
                        }
                    } else {
                        writeln!(
                            writer,
                            "  Please enter a local folder path (any Markdown folder or Obsidian vault)."
                        )?;
                        continue;
                    }
                }

                match parse_vault_mount_arg(&raw) {
                    Ok(parsed) => {
                        let norm_path = normalize_user_vault_input(&parsed.path.to_string_lossy(), home_dir);
                        let spec = match parsed.explicit_name {
                            Some(name) => format!("{name}={}", norm_path.display()),
                            None => norm_path.display().to_string(),
                        };
                        match resolve_vault_mount_specs(&[spec]) {
                            Ok(valid) => break valid,
                            Err(err) => {
                                writeln!(
                                    writer,
                                    "  Invalid folder: {err}. Check the path (you can drag any Markdown folder here)."
                                )?;
                            }
                        }
                    }
                    Err(err) => {
                        writeln!(writer, "  Invalid folder specification: {err}")?;
                    }
                }
            }
        }
    };
    let canonical_vault = resolved_mounts[0].path.clone();

    let mut cfg = AgentConfig {
        server: server.clone(),
        token,
        vault_path: canonical_vault.clone(),
        mounts: Vec::new(),
        previously_synced: false,
        llm: existing_cfg.as_ref().and_then(|c| c.llm.clone()),
        embeddings: existing_cfg.as_ref().and_then(|c| c.embeddings.clone()),
        auto_update: existing_cfg.as_ref().and_then(|c| c.auto_update),
        ingest_mode: existing_cfg.as_ref().and_then(|c| c.ingest_mode),
        as_of_no_mtime_fallback: existing_cfg.as_ref().and_then(|c| c.as_of_no_mtime_fallback),
        adaptation: existing_cfg.as_ref().and_then(|c| c.adaptation.clone()),
    };
    cfg.apply_mounts(resolved_mounts.clone())?;
    save_config(&layout.config_path, &cfg)?;
    writeln!(
        writer,
        "  Saved folder configuration (0600) to {}",
        layout.config_path.display()
    )?;

    // 4. Step 3/4 (Optional): Local Zero-Knowledge Agent LLM Relay
    let mut llm_configured = cfg.llm.is_some();
    let mut llm_summary = cfg
        .llm
        .as_ref()
        .map(|l| format!("{} ({})", provider_display_label(&l.provider), l.model));

    if !options.skip_llm && !options.non_interactive {
        writeln!(writer)?;
        writeln!(writer, "Step 3/4 (Optional) — Local Zero-Knowledge Agent LLM Relay:")?;
        writeln!(
            writer,
            "  Configure an AI provider once on this device so phones and browsers chat with no key pasting."
        )?;
        writeln!(
            writer,
            "  Credentials stay strictly in your local config.json (0600 / NTFS ACL, never uploaded)."
        )?;
        writeln!(writer, "  Standard BYOK API keys & local models (recommended):")?;
        for (idx, preset_id) in SETUP_STANDARD_PROVIDER_IDS.iter().enumerate() {
            if let Some(preset) = find_llm_provider_preset(preset_id) {
                writeln!(writer, "  [{:>2}] {:<26} — {}", idx + 1, preset.label, preset.hint)?;
            }
        }
        let codex_option_num = SETUP_STANDARD_PROVIDER_IDS.len() + 1;
        writeln!(writer, "  Optional third-party subscription login:")?;
        writeln!(
            writer,
            "  [{codex_option_num:>2}] ChatGPT (Codex OAuth — optional browser/device login under OpenAI Terms of Use)"
        )?;
        loop {
            let choice = prompt_line(
                reader,
                writer,
                &format!(
                    "  Type a number (1-{codex_option_num}, e.g. {codex_option_num} for ChatGPT Codex login) and press Enter [Enter to skip / keep current]: "
                ),
            )?;
            if choice.is_empty() {
                break;
            }
            let Some(provider_id) = resolve_setup_llm_choice(&choice) else {
                writeln!(
                    writer,
                    "  Unrecognized selection '{choice}'. Type a number 1-{codex_option_num} (e.g. {codex_option_num} for ChatGPT Codex login) and press Enter, or press Enter to skip."
                )?;
                continue;
            };
            match prompt_optional_llm(
                provider_id,
                &server,
                options.device_oauth,
                options.manual_oauth,
                options.no_browser,
                reader,
                writer,
            )
            .await
            {
                Ok(Some(new_llm)) => {
                    let valid = new_llm.normalized_and_validated()?;
                    llm_summary = Some(format!("{} ({})", provider_display_label(&valid.provider), valid.model));
                    cfg.llm = Some(valid);
                    save_config(&layout.config_path, &cfg)?;
                    llm_configured = true;
                    writeln!(
                        writer,
                        "  Saved local LLM relay settings to {}",
                        layout.config_path.display()
                    )?;
                }
                Ok(None) => {}
                Err(err) => {
                    writeln!(
                        writer,
                        "  LLM setup did not complete ({err}). Continuing vault setup — you can run `kb-rag-agent login-openai` (or `--device`) or `kb-rag-agent configure-llm` anytime later."
                    )?;
                }
            }
            break;
        }
    }

    // 5. Step 4/4: Background Service Install (zero sudo)
    let should_install_service = match options.install_service {
        Some(v) => v,
        None if options.non_interactive => false,
        None => {
            writeln!(writer)?;
            let reply = prompt_line(
                reader,
                writer,
                &format!(
                    "Step 4/4 — Install & start {} background service (auto-start on login, zero sudo)? [Y/n]: ",
                    layout.platform.display_name()
                ),
            )?;
            reply.is_empty() || matches!(reply.to_ascii_lowercase().as_str(), "y" | "yes")
        }
    };

    let service_installed = if should_install_service {
        let report = install_service(layout, true, runner)?;
        writeln!(
            writer,
            "  Installed and started background service '{}' ({}).",
            report.service_id,
            report.definition_path.display()
        )?;
        Some(report)
    } else {
        writeln!(
            writer,
            "  Skipped background service install. Run `kb-rag-agent run` directly or `kb-rag-agent service install` anytime."
        )?;
        None
    };

    writeln!(writer)?;
    writeln!(writer, "Setup complete!")?;
    if cfg.mounts.is_empty() {
        writeln!(writer, "  Vault:   {}", canonical_vault.display())?;
    } else {
        let mount_list = cfg
            .mounts
            .iter()
            .map(|m| format!("{}={}", m.name, m.path.display()))
            .collect::<Vec<_>>()
            .join(", ");
        writeln!(writer, "  Vault:   {}", canonical_vault.display())?;
        writeln!(writer, "  Mounts:  {mount_list}")?;
    }
    writeln!(writer, "  Config:  {}", layout.config_path.display())?;
    if let Some(ref summary) = llm_summary {
        writeln!(writer, "  LLM:     {summary}")?;
    }
    if let Some(ref svc) = service_installed {
        writeln!(
            writer,
            "  Service: {} (logs: {})",
            svc.service_id,
            svc.log_path.display()
        )?;
        writeln!(
            writer,
            "  Manage:  `kb-rag-agent service status` | `kb-rag-agent service logs` | `kb-rag-agent service uninstall`"
        )?;
    }

    Ok(SetupReport {
        server,
        vault_path: canonical_vault,
        mounts: resolved_mounts,
        config_path: layout.config_path.clone(),
        llm_configured,
        llm_summary,
        service_installed,
    })
}

fn resolve_setup_llm_choice(choice: &str) -> Option<&'static str> {
    let cleaned = choice
        .trim()
        .trim_start_matches('[')
        .trim_end_matches([']', '.', ')', ':'])
        .trim();
    if cleaned.is_empty() {
        return None;
    }
    let codex_option_num = SETUP_STANDARD_PROVIDER_IDS.len() + 1;
    if let Ok(num) = cleaned.parse::<usize>() {
        if num >= 1 && num <= SETUP_STANDARD_PROVIDER_IDS.len() {
            return Some(SETUP_STANDARD_PROVIDER_IDS[num - 1]);
        }
        if num == codex_option_num {
            return Some(OPENAI_CODEX_PROVIDER_ID);
        }
        return None;
    }
    find_llm_provider_preset(cleaned).map(|preset| preset.id)
}

async fn prompt_optional_llm<R: SetupInput, W: Write>(
    provider_id: &str,
    server: &str,
    device_oauth: bool,
    manual_oauth: bool,
    no_browser: bool,
    reader: &mut R,
    writer: &mut W,
) -> Result<Option<AgentLlmConfig>> {
    if provider_id == OPENAI_CODEX_PROVIDER_ID {
        let model_in = prompt_line(
            reader,
            writer,
            &format!("  Codex model ID [Enter for {OPENAI_CODEX_DEFAULT_MODEL}]: "),
        )?;
        let model = validate_agent_llm_model(if model_in.is_empty() {
            OPENAI_CODEX_DEFAULT_MODEL
        } else {
            &model_in
        })?;
        let effort_in = prompt_line(
            reader,
            writer,
            &format!("  Reasoning effort [low/medium/high/xhigh, Enter for {OPENAI_CODEX_DEFAULT_REASONING_EFFORT}]: "),
        )?;
        let effort = validate_codex_reasoning_effort(if effort_in.is_empty() {
            OPENAI_CODEX_DEFAULT_REASONING_EFFORT
        } else {
            &effort_in
        })?;

        let oauth = run_codex_oauth_login(CodexLoginOptions {
            device_code: device_oauth,
            manual: manual_oauth,
            no_browser,
            server_url: Some(server.to_owned()),
            model: Some(model.clone()),
            reasoning_effort: Some(effort.clone()),
            ..CodexLoginOptions::default()
        })
        .await?;

        return Ok(Some(AgentLlmConfig {
            provider: OPENAI_CODEX_PROVIDER_ID.to_owned(),
            base_url: OPENAI_CODEX_DEFAULT_BASE_URL.to_owned(),
            model,
            reasoning_effort: Some(effort),
            api_key: String::new(),
            oauth: Some(oauth),
        }));
    }

    let preset = find_llm_provider_preset(provider_id);
    let default_url = preset.map(|p| p.default_base_url).unwrap_or("");
    let default_model = preset.map(|p| p.default_model).unwrap_or("");
    let requires_key = preset.is_some_and(|p| p.requires_api_key);

    let url_prompt = if default_url.is_empty() {
        "  OpenAI-compatible Base URL: ".to_owned()
    } else {
        format!("  Base URL [Enter for {default_url}]: ")
    };
    let entered_url = prompt_line(reader, writer, &url_prompt)?;
    let raw_url = if entered_url.is_empty() {
        default_url.to_owned()
    } else {
        entered_url
    };
    let base_url = match validate_agent_llm_base_url(&raw_url) {
        Ok(u) => u,
        Err(err) => {
            writeln!(writer, "  Invalid Base URL ({err}) — skipping LLM setup.")?;
            return Ok(None);
        }
    };

    let model_prompt = if default_model.is_empty() {
        "  Model ID (e.g. deepseek-flash, qwen2.5:14b): ".to_owned()
    } else {
        format!("  Model ID [Enter for {default_model}]: ")
    };
    let entered_model = prompt_line(reader, writer, &model_prompt)?;
    let raw_model = if entered_model.is_empty() {
        default_model.to_owned()
    } else {
        entered_model
    };
    let model = match validate_agent_llm_model(&raw_model) {
        Ok(m) => m,
        Err(err) => {
            writeln!(writer, "  Invalid model ID ({err}) — skipping LLM setup.")?;
            return Ok(None);
        }
    };

    let key_prompt = if requires_key {
        "  API Key (stored locally only): "
    } else {
        "  API Key [optional for local endpoint — Enter to skip]: "
    };
    let raw_key = prompt_line(reader, writer, key_prompt)?;
    let api_key = match validate_agent_llm_api_key(&raw_key, provider_id) {
        Ok(k) => k,
        Err(err) => {
            writeln!(
                writer,
                "  {err} — skipping LLM setup (run `kb-rag-agent configure-llm` later)."
            )?;
            return Ok(None);
        }
    };

    Ok(Some(AgentLlmConfig {
        provider: provider_id.to_owned(),
        base_url,
        model,
        reasoning_effort: None,
        api_key,
        oauth: None,
    }))
}

fn prompt_line<R: SetupInput, W: Write>(reader: &mut R, writer: &mut W, prompt: &str) -> Result<String> {
    write!(writer, "{prompt}")?;
    writer.flush()?;
    let mut line = String::new();
    let n = reader.read_line(&mut line).context("failed to read setup input")?;
    if n == 0 {
        bail!("unexpected end of input while running setup wizard");
    }
    Ok(line.trim().to_owned())
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::sync::Mutex;

    use super::*;
    use crate::service::{CommandOutput, ServicePlatform};

    struct RecordingRunner {
        calls: Mutex<Vec<(String, Vec<String>)>>,
    }

    impl RecordingRunner {
        fn new() -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
            }
        }
    }

    impl CommandRunner for RecordingRunner {
        fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
            self.calls
                .lock()
                .unwrap()
                .push((program.to_owned(), args.iter().map(|s| (*s).to_owned()).collect()));
            Ok(CommandOutput {
                success: true,
                exit_code: Some(0),
                stdout: String::new(),
                stderr: String::new(),
            })
        }
    }

    fn make_temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "kb_setup_test_{label}_{}_{}",
            std::process::id(),
            jiff::Timestamp::now().as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn normalize_user_vault_input_expands_tilde_and_strips_quotes() {
        let home = Path::new("/Users/tester");
        assert_eq!(
            normalize_user_vault_input("  ~/Documents/Vault  ", Some(home)),
            PathBuf::from("/Users/tester/Documents/Vault")
        );
        assert_eq!(
            normalize_user_vault_input("'/Users/tester/My Notes'", Some(home)),
            PathBuf::from("/Users/tester/My Notes")
        );
        assert_eq!(
            normalize_user_vault_input("\"/Users/tester/My Notes\"", Some(home)),
            PathBuf::from("/Users/tester/My Notes")
        );
    }

    #[tokio::test]
    async fn interactive_setup_wizard_links_vault_configures_ollama_and_installs_service() {
        let dir = make_temp_dir("interactive");
        let vault = dir.join("My Vault");
        std::fs::create_dir_all(&vault).unwrap();

        let cfg_path = dir.join(".config").join("kb-rag-agent").join("config.json");
        let layout = ServiceLayout::resolve_from_env(
            ServicePlatform::MacosLaunchd,
            dir.join("bin").join("kb-rag-agent"),
            cfg_path.clone(),
            Some(dir.clone().into_os_string()),
            None,
            None,
            None,
            None,
            Some(501),
        )
        .unwrap();

        // Scripted stdin:
        // 1. bad token -> retry with valid token
        // 2. tilde vault path
        // 3. LLM choice: 10 (Ollama), Enter (default URL), Enter (default model), Enter (no key)
        // 4. Service install: y
        let scripted = "bad_token\nkbr_live_valid_token_9876543210\n~/My Vault\n10\n\n\n\ny\n";
        let mut reader = BufReadInput(Cursor::new(scripted.as_bytes()));
        let mut out = Vec::new();
        let runner = RecordingRunner::new();

        let report = run_setup_wizard(
            SetupOptions::default(),
            &layout,
            Some(&dir),
            &runner,
            &mut reader,
            &mut out,
        )
        .await
        .expect("interactive setup succeeds");

        assert_eq!(report.server, DEFAULT_HOSTED_SERVER_URL);
        assert!(report.llm_configured);
        assert!(report.service_installed.is_some());
        assert!(layout.definition_path.exists());

        let saved = load_config(&cfg_path).expect("saved config readable");
        assert_eq!(saved.token, "kbr_live_valid_token_9876543210");
        assert_eq!(saved.llm.as_ref().map(|l| l.provider.as_str()), Some("ollama"));

        let printed = String::from_utf8(out).unwrap();
        assert!(printed.contains("Setup complete!"));
        assert!(
            printed.contains("Standard BYOK API keys & local models (recommended):"),
            "setup menu should lead with standard BYOK API keys & local models: {printed}"
        );
        let deepseek_pos = printed.find("[ 1] DeepSeek").expect("DeepSeek listed first");
        let bailian_pos = printed
            .find("[ 2] Alibaba Bailian (Global)")
            .expect("Alibaba Bailian (Global) listed with ZDR hint");
        let ollama_pos = printed
            .find("[10] Ollama (Local)")
            .expect("Ollama listed ahead of Codex");
        let codex_pos = printed
            .find("[12] ChatGPT (Codex OAuth")
            .expect("Codex listed as optional");
        assert!(
            deepseek_pos < bailian_pos && bailian_pos < ollama_pos && ollama_pos < codex_pos,
            "BYOK & Ollama options must appear before optional ChatGPT (Codex OAuth)"
        );
        assert!(
            printed.contains("No data retention · Singapore/Global")
                && printed.contains("Tencent TokenHub")
                && printed.contains("Volcano Engine Ark")
                && printed.contains("Fireworks AI"),
            "setup wizard should display CN & Global ZDR provider presets with region/privacy hints: {printed}"
        );
        assert!(
            !printed.contains("kbr_live_valid_token_9876543210"),
            "wizard output must never echo secret token back"
        );
        assert!(
            !runner.calls.lock().unwrap().is_empty(),
            "service install must invoke mocked runner"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn non_interactive_setup_validates_inputs_and_respects_no_service() {
        let dir = make_temp_dir("noninteractive");
        let vault = dir.join("vault");
        std::fs::create_dir_all(&vault).unwrap();

        let cfg_path = dir.join("config.json");
        let layout = ServiceLayout::resolve_from_env(
            ServicePlatform::LinuxSystemd,
            dir.join("kb-rag-agent"),
            cfg_path.clone(),
            Some(dir.clone().into_os_string()),
            Some(dir.join("xdg_cfg").into_os_string()),
            Some(dir.join("xdg_state").into_os_string()),
            None,
            None,
            None,
        )
        .unwrap();

        let mut reader = BufReadInput(Cursor::new(b"" as &[u8]));
        let mut out = Vec::new();
        let runner = RecordingRunner::new();

        // Missing token fails closed
        let err = run_setup_wizard(
            SetupOptions {
                non_interactive: true,
                vault_path: Some(vault.clone()),
                ..SetupOptions::default()
            },
            &layout,
            Some(&dir),
            &runner,
            &mut reader,
            &mut out,
        )
        .await
        .expect_err("missing token must fail");
        assert!(err.to_string().contains("--token"));

        // Complete non-interactive succeeds without invoking service manager when install_service=Some(false)
        let report = run_setup_wizard(
            SetupOptions {
                server: "https://kb.example.com".to_owned(),
                token: Some("kbr_live_scripted_token_123456".to_owned()),
                vault_path: Some(vault.clone()),
                skip_llm: true,
                install_service: Some(false),
                non_interactive: true,
                ..SetupOptions::default()
            },
            &layout,
            Some(&dir),
            &runner,
            &mut reader,
            &mut out,
        )
        .await
        .expect("complete non-interactive setup succeeds");

        assert!(report.service_installed.is_none());
        assert!(runner.calls.lock().unwrap().is_empty());
        assert!(!layout.definition_path.exists());
        assert!(cfg_path.exists());

        // Multi-root non-interactive setup persists mounts[] while keeping vault_path == mounts[0].path
        let notes_dir = dir.join("notes_folder");
        let papers_dir = dir.join("papers_folder");
        std::fs::create_dir_all(&notes_dir).unwrap();
        std::fs::create_dir_all(&papers_dir).unwrap();
        let multi_report = run_setup_wizard(
            SetupOptions {
                server: "https://kb.example.com".to_owned(),
                token: Some("kbr_live_scripted_token_123456".to_owned()),
                vault_specs: vec![
                    format!("notes={}", notes_dir.display()),
                    format!("papers={}", papers_dir.display()),
                ],
                skip_llm: true,
                install_service: Some(false),
                non_interactive: true,
                ..SetupOptions::default()
            },
            &layout,
            Some(&dir),
            &runner,
            &mut reader,
            &mut out,
        )
        .await
        .expect("multi-root non-interactive setup succeeds");
        assert_eq!(multi_report.mounts.len(), 2);
        let saved_multi = load_config(&cfg_path).expect("load multi config");
        assert_eq!(saved_multi.mounts.len(), 2);
        assert_eq!(saved_multi.mounts[0].name, "notes");
        assert_eq!(saved_multi.mounts[1].name, "papers");
        assert_eq!(saved_multi.vault_path, saved_multi.mounts[0].path);

        // Token-only non-interactive re-link reuses saved mounts without re-specifying --path/--vault.
        let relink_report = run_setup_wizard(
            SetupOptions {
                server: "https://kb.example.com".to_owned(),
                token: Some("kbr_live_rotated_token_999999".to_owned()),
                skip_llm: true,
                install_service: Some(false),
                non_interactive: true,
                ..SetupOptions::default()
            },
            &layout,
            Some(&dir),
            &runner,
            &mut reader,
            &mut out,
        )
        .await
        .expect("token-only non-interactive relink reuses existing mounts");
        assert_eq!(relink_report.mounts.len(), 2);
        let saved_relink = load_config(&cfg_path).expect("load relinked config");
        assert_eq!(saved_relink.token, "kbr_live_rotated_token_999999");
        assert_eq!(saved_relink.mounts.len(), 2);
        assert_eq!(saved_relink.mounts[0].name, "notes");
        assert_eq!(saved_relink.mounts[1].name, "papers");

        // Interactive setup with a typo in --vault retries interactively instead of aborting.
        let retry_input = format!("{}\n", vault.display());
        let mut retry_reader = BufReadInput(Cursor::new(retry_input.as_bytes()));
        let mut retry_out = Vec::new();
        let retry_report = run_setup_wizard(
            SetupOptions {
                server: "https://kb.example.com".to_owned(),
                token: Some("kbr_live_scripted_token_123456".to_owned()),
                vault_specs: vec![dir.join("missing_typo_dir").display().to_string()],
                skip_llm: true,
                install_service: Some(false),
                non_interactive: false,
                ..SetupOptions::default()
            },
            &layout,
            Some(&dir),
            &runner,
            &mut retry_reader,
            &mut retry_out,
        )
        .await
        .expect("interactive setup should retry after bad --vault");
        assert_eq!(retry_report.mounts.len(), 1);
        assert!(retry_report.mounts[0].is_unprefixed());
        assert!(String::from_utf8(retry_out).unwrap().contains("Invalid --vault"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn interactive_setup_supports_zdr_presets_and_legacy_qwen_alias() {
        let dir = make_temp_dir("zdr_presets");
        let vault = dir.join("vault");
        std::fs::create_dir_all(&vault).unwrap();

        let cfg_path = dir.join("config.json");
        let layout = ServiceLayout::resolve_from_env(
            ServicePlatform::MacosLaunchd,
            dir.join("bin").join("kb-rag-agent"),
            cfg_path.clone(),
            Some(dir.clone().into_os_string()),
            None,
            None,
            None,
            None,
            Some(501),
        )
        .unwrap();

        // 1. Select Tencent TokenHub by menu number [4], accept default URL & model, supply API key.
        let scripted_tokenhub = format!(
            "kbr_live_zdr_token_12345678\n{}\n4\n\n\nsk-tokenhub-test-key\nn\n",
            vault.display()
        );
        let mut reader = BufReadInput(Cursor::new(scripted_tokenhub.as_bytes()));
        let mut out = Vec::new();
        let runner = RecordingRunner::new();
        let report = run_setup_wizard(
            SetupOptions::default(),
            &layout,
            Some(&dir),
            &runner,
            &mut reader,
            &mut out,
        )
        .await
        .expect("tencent-tokenhub setup succeeds");
        assert!(report.llm_configured);
        let saved = load_config(&cfg_path).expect("saved tokenhub config");
        let llm = saved.llm.expect("llm configured");
        assert_eq!(llm.provider, "tencent-tokenhub");
        assert_eq!(llm.base_url, "https://api.lkeap.cloud.tencent.com/v1");
        assert_eq!(llm.model, "deepseek-flash");
        assert_eq!(llm.api_key, "sk-tokenhub-test-key");

        // 2. Select legacy `qwen` alias by name -> resolves cleanly to `bailian-intl`.
        let scripted_qwen = format!(
            "kbr_live_zdr_token_12345678\n{}\nqwen\n\n\nsk-bailian-test-key\nn\n",
            vault.display()
        );
        let mut reader2 = BufReadInput(Cursor::new(scripted_qwen.as_bytes()));
        let mut out2 = Vec::new();
        run_setup_wizard(
            SetupOptions::default(),
            &layout,
            Some(&dir),
            &runner,
            &mut reader2,
            &mut out2,
        )
        .await
        .expect("legacy qwen alias setup succeeds");
        let saved_qwen = load_config(&cfg_path).expect("saved qwen alias config");
        let llm_qwen = saved_qwen.llm.expect("llm configured via qwen alias");
        assert_eq!(llm_qwen.provider, "bailian-intl");
        assert_eq!(
            llm_qwen.base_url,
            "https://dashscope-intl.aliyuncs.com/compatible-mode/v1"
        );
        assert_eq!(llm_qwen.model, "qwen-flash");

        // 3. Bracketed/punctuated menu numbers & codex-login aliases resolve cleanly to openai-codex.
        assert_eq!(resolve_setup_llm_choice("12"), Some(OPENAI_CODEX_PROVIDER_ID));
        assert_eq!(resolve_setup_llm_choice("[12]"), Some(OPENAI_CODEX_PROVIDER_ID));
        assert_eq!(resolve_setup_llm_choice("12."), Some(OPENAI_CODEX_PROVIDER_ID));
        assert_eq!(resolve_setup_llm_choice("codex-login"), Some(OPENAI_CODEX_PROVIDER_ID));
        assert_eq!(resolve_setup_llm_choice("login-openai"), Some(OPENAI_CODEX_PROVIDER_ID));
        assert_eq!(resolve_setup_llm_choice("codex"), Some(OPENAI_CODEX_PROVIDER_ID));
        assert_eq!(resolve_setup_llm_choice("99"), None);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
