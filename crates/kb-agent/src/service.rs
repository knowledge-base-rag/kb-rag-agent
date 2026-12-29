use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::Serialize;

use crate::config::{default_config_path, load_config};

pub const LAUNCHD_LABEL: &str = "com.kbrag.agent";
pub const SYSTEMD_UNIT_NAME: &str = "kb-rag-agent.service";
pub const WINDOWS_TASK_NAME: &str = "KB-RAG-Agent";

/// Supported OS user-level service managers (all zero-sudo).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ServicePlatform {
    MacosLaunchd,
    LinuxSystemd,
    WindowsTaskScheduler,
}

impl ServicePlatform {
    /// Detect the current host's user-level service manager.
    pub fn current() -> Result<Self> {
        #[cfg(target_os = "macos")]
        {
            Ok(Self::MacosLaunchd)
        }
        #[cfg(target_os = "linux")]
        {
            Ok(Self::LinuxSystemd)
        }
        #[cfg(target_os = "windows")]
        {
            Ok(Self::WindowsTaskScheduler)
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        {
            bail!("unsupported operating system for `kb-rag-agent service`")
        }
    }

    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::MacosLaunchd => "macOS launchd (LaunchAgent)",
            Self::LinuxSystemd => "Linux systemd --user",
            Self::WindowsTaskScheduler => "Windows Task Scheduler (per-user)",
        }
    }

    #[must_use]
    pub const fn service_identifier(self) -> &'static str {
        match self {
            Self::MacosLaunchd => LAUNCHD_LABEL,
            Self::LinuxSystemd => SYSTEMD_UNIT_NAME,
            Self::WindowsTaskScheduler => WINDOWS_TASK_NAME,
        }
    }
}

/// Output captured from invoking an external service management CLI (`launchctl`, `systemctl`, `schtasks`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub success: bool,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

/// Injectable command runner so tests never touch the host's live `launchctl`, `systemctl`, or `schtasks`.
pub trait CommandRunner: Send + Sync {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput>;
}

/// Default production command runner backed by `std::process::Command`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemCommandRunner;

impl CommandRunner for SystemCommandRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
        let output = Command::new(program)
            .args(args)
            .output()
            .with_context(|| format!("failed to execute `{program}`"))?;
        Ok(CommandOutput {
            success: output.status.success(),
            exit_code: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

/// Concrete filesystem paths and identifiers for managing the user-level background service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceLayout {
    pub platform: ServicePlatform,
    pub exe_path: PathBuf,
    pub config_path: PathBuf,
    /// Plist path (macOS), unit path (Linux), or runner script path (Windows).
    pub definition_path: PathBuf,
    pub log_path: PathBuf,
    /// Numeric Unix UID for `launchctl gui/<uid>` (macOS only).
    pub macos_uid: Option<u32>,
}

impl ServiceLayout {
    /// Resolve default per-user paths for the active OS using current environment variables.
    pub fn resolve_current(exe_path: PathBuf, config_path: PathBuf, runner: &dyn CommandRunner) -> Result<Self> {
        let platform = ServicePlatform::current()?;
        let uid = if platform == ServicePlatform::MacosLaunchd {
            Some(resolve_current_uid(runner)?)
        } else {
            None
        };
        Self::resolve_from_env(
            platform,
            exe_path,
            config_path,
            std::env::var_os("HOME"),
            std::env::var_os("XDG_CONFIG_HOME"),
            std::env::var_os("XDG_STATE_HOME"),
            std::env::var_os("LOCALAPPDATA"),
            std::env::var_os("USERPROFILE"),
            uid,
        )
    }

    /// Pure path resolver backing [`Self::resolve_current`] for deterministic cross-platform tests.
    #[allow(clippy::too_many_arguments)]
    pub fn resolve_from_env(
        platform: ServicePlatform,
        exe_path: PathBuf,
        config_path: PathBuf,
        home: Option<OsString>,
        xdg_config_home: Option<OsString>,
        xdg_state_home: Option<OsString>,
        local_appdata: Option<OsString>,
        userprofile: Option<OsString>,
        macos_uid: Option<u32>,
    ) -> Result<Self> {
        match platform {
            ServicePlatform::MacosLaunchd => {
                let home_dir = home
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
                    .context("HOME environment variable is not set")?;
                let definition_path = home_dir
                    .join("Library")
                    .join("LaunchAgents")
                    .join(format!("{LAUNCHD_LABEL}.plist"));
                let log_path = home_dir
                    .join("Library")
                    .join("Logs")
                    .join("kb-rag-agent")
                    .join("agent.log");
                Ok(Self {
                    platform,
                    exe_path,
                    config_path,
                    definition_path,
                    log_path,
                    macos_uid,
                })
            }
            ServicePlatform::LinuxSystemd => {
                let home_dir = home.filter(|v| !v.is_empty()).map(PathBuf::from);
                let config_base = xdg_config_home
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
                    .or_else(|| home_dir.as_ref().map(|h| h.join(".config")))
                    .context("neither XDG_CONFIG_HOME nor HOME is set")?;
                let state_base = xdg_state_home
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
                    .or_else(|| home_dir.as_ref().map(|h| h.join(".local").join("state")))
                    .context("neither XDG_STATE_HOME nor HOME is set")?;
                let definition_path = config_base.join("systemd").join("user").join(SYSTEMD_UNIT_NAME);
                let log_path = state_base.join("kb-rag-agent").join("agent.log");
                Ok(Self {
                    platform,
                    exe_path,
                    config_path,
                    definition_path,
                    log_path,
                    macos_uid: None,
                })
            }
            ServicePlatform::WindowsTaskScheduler => {
                let base = local_appdata
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
                    .or_else(|| {
                        userprofile
                            .filter(|v| !v.is_empty())
                            .or_else(|| home.filter(|v| !v.is_empty()))
                            .map(|h| PathBuf::from(h).join("AppData").join("Local"))
                    })
                    .context("neither LOCALAPPDATA nor USERPROFILE is set")?;
                let install_dir = base.join("kb-rag-agent");
                let definition_path = install_dir.join("run-agent-hidden.ps1");
                let log_path = install_dir.join("logs").join("agent.log");
                Ok(Self {
                    platform,
                    exe_path,
                    config_path,
                    definition_path,
                    log_path,
                    macos_uid: None,
                })
            }
        }
    }
}

fn resolve_current_uid(runner: &dyn CommandRunner) -> Result<u32> {
    if let Ok(raw) = std::env::var("UID")
        && let Ok(parsed) = raw.trim().parse::<u32>()
    {
        return Ok(parsed);
    }
    let out = runner.run("id", &["-u"])?;
    if !out.success {
        bail!(
            "failed to determine current user UID via `id -u`: {}",
            out.stderr.trim()
        );
    }
    out.stdout
        .trim()
        .parse::<u32>()
        .with_context(|| format!("invalid UID returned by `id -u`: '{}'", out.stdout.trim()))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ServiceInstallReport {
    pub platform: ServicePlatform,
    pub service_id: String,
    pub definition_path: PathBuf,
    pub log_path: PathBuf,
    pub config_path: PathBuf,
    pub started: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ServiceUninstallReport {
    pub platform: ServicePlatform,
    pub service_id: String,
    pub definition_removed: bool,
    pub config_removed: bool,
    pub config_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ServiceStatusReport {
    pub platform: ServicePlatform,
    pub service_id: String,
    pub installed: bool,
    pub running: bool,
    pub pid: Option<u32>,
    pub detail: String,
    pub definition_path: PathBuf,
    pub config_path: PathBuf,
    pub config_exists: bool,
    pub log_path: PathBuf,
}

/// Escape text for XML element bodies (plist `<string>` entries).
#[must_use]
pub fn xml_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

/// Quote a path/argument for a `systemd` `ExecStart=` line (escaping `\`, `"`, and `%`).
#[must_use]
pub fn systemd_quote(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

/// Render the macOS `launchd` user LaunchAgent plist (`KeepAlive = true` for automatic restart on self-update).
#[must_use]
pub fn render_launchd_plist(layout: &ServiceLayout) -> String {
    let exe = xml_escape(&layout.exe_path.to_string_lossy());
    let cfg = xml_escape(&layout.config_path.to_string_lossy());
    let log = xml_escape(&layout.log_path.to_string_lossy());

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LAUNCHD_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{exe}</string>
        <string>--config</string>
        <string>{cfg}</string>
        <string>run</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ThrottleInterval</key>
    <integer>5</integer>
    <key>ProcessType</key>
    <string>Background</string>
    <key>EnvironmentVariables</key>
    <dict>
        <key>RUST_LOG</key>
        <string>info</string>
        <key>KB_RAG_SERVICE_MANAGER</key>
        <string>launchd</string>
    </dict>
    <key>StandardOutPath</key>
    <string>{log}</string>
    <key>StandardErrorPath</key>
    <string>{log}</string>
</dict>
</plist>
"#
    )
}

/// Render the Linux `systemd --user` service unit (`Restart=always` for automatic restart on self-update).
#[must_use]
pub fn render_systemd_unit(layout: &ServiceLayout) -> String {
    let exe = systemd_quote(&layout.exe_path.to_string_lossy());
    let cfg = systemd_quote(&layout.config_path.to_string_lossy());
    let log = layout.log_path.to_string_lossy().replace('%', "%%");

    format!(
        r#"[Unit]
Description=KB-RAG Zero-Retention Live Tunnel Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart={exe} --config {cfg} run
Restart=always
RestartSec=5
Environment="RUST_LOG=info"
Environment="KB_RAG_SERVICE_MANAGER=systemd"
StandardOutput=append:{log}
StandardError=append:{log}

[Install]
WantedBy=default.target
"#
    )
}

/// Render the Windows per-user hidden PowerShell supervisor script used by the Scheduled Task.
#[must_use]
pub fn render_windows_runner_script(layout: &ServiceLayout) -> String {
    let exe = layout.exe_path.to_string_lossy().replace('\'', "''");
    let cfg = layout.config_path.to_string_lossy().replace('\'', "''");
    let log = layout.log_path.to_string_lossy().replace('\'', "''");

    format!(
        r#"$ErrorActionPreference = 'SilentlyContinue'
$exe = '{exe}'
$oldExe = "$exe.old"
$failedExe = "$exe.failed"
$targetMarker = "$exe.last-update-target"
$failedVersionsFile = "$exe.failed-versions"
$cfg = '{cfg}'
$log = '{log}'
$logDir = Split-Path -Parent $log
if (-not (Test-Path -LiteralPath $logDir)) {{
    New-Item -ItemType Directory -Path $logDir -Force | Out-Null
}}
$existing = Get-Process -Name 'kb-rag-agent' -ErrorAction SilentlyContinue
if ($existing) {{
    exit 0
}}
$env:RUST_LOG = 'info'
$env:KB_RAG_SUPERVISOR = '1'
$backoffSecs = 5

while ($true) {{
    if ((Test-Path -LiteralPath $log) -and ((Get-Item -LiteralPath $log).Length -gt 5MB)) {{
        Move-Item -LiteralPath $log -Destination ("$log.old") -Force
    }}

    $startedAt = Get-Date
    $global:LASTEXITCODE = 1
    $exitCode = 1
    try {{
        & $exe --config $cfg run *>> $log
        if ($null -ne $LASTEXITCODE) {{
            $exitCode = [int]$LASTEXITCODE
        }}
    }} catch {{
        $exitCode = 1
    }}
    $elapsedSecs = ((Get-Date) - $startedAt).TotalSeconds
    $ts = (Get-Date).ToString('o')
    $rounded = [math]::Round($elapsedSecs, 1)

    if ($exitCode -eq 42) {{
        "[$ts] supervisor: kb-rag-agent exited with code 42 (self-update applied); relaunching immediately" | Out-File -LiteralPath $log -Append -Encoding UTF8
        $backoffSecs = 5
        Start-Sleep -Milliseconds 300
        continue
    }}

    if ($exitCode -eq 0) {{
        exit 0
    }}

    if (($elapsedSecs -lt 15) -and (Test-Path -LiteralPath $oldExe)) {{
        "[$ts] supervisor: kb-rag-agent crashed with exit code $exitCode after ${{rounded}}s following update; rolling back to previous binary" | Out-File -LiteralPath $log -Append -Encoding UTF8
        if (Test-Path -LiteralPath $targetMarker) {{
            $failedVer = (Get-Content -LiteralPath $targetMarker -Raw -ErrorAction SilentlyContinue)
            if (-not [string]::IsNullOrWhiteSpace($failedVer)) {{
                $failedVer.Trim() | Out-File -LiteralPath $failedVersionsFile -Append -Encoding UTF8
            }}
            Remove-Item -LiteralPath $targetMarker -Force -ErrorAction SilentlyContinue
        }}
        if (Test-Path -LiteralPath $exe) {{
            Move-Item -LiteralPath $exe -Destination $failedExe -Force
        }}
        Move-Item -LiteralPath $oldExe -Destination $exe -Force
        $backoffSecs = 5
        Start-Sleep -Seconds 2
        continue
    }}

    if ($elapsedSecs -ge 60) {{
        $backoffSecs = 5
    }}
    "[$ts] supervisor: kb-rag-agent exited with code $exitCode after ${{rounded}}s; restarting in ${{backoffSecs}}s" | Out-File -LiteralPath $log -Append -Encoding UTF8
    Start-Sleep -Seconds $backoffSecs
    $backoffSecs = [math]::Min($backoffSecs * 2, 60)
}}
"#
    )
}

/// Install (and optionally start) the per-user background service without requiring sudo/admin.
pub fn install_service(
    layout: &ServiceLayout,
    start_now: bool,
    runner: &dyn CommandRunner,
) -> Result<ServiceInstallReport> {
    if !layout.config_path.exists() {
        bail!(
            "agent config not found at '{}'; run `kb-rag-agent setup` or `kb-rag-agent link` first",
            layout.config_path.display()
        );
    }
    load_config(&layout.config_path).with_context(|| {
        format!(
            "agent config at '{}' is invalid; run `kb-rag-agent setup` to fix it before installing the service",
            layout.config_path.display()
        )
    })?;

    if let Some(log_dir) = layout.log_path.parent() {
        std::fs::create_dir_all(log_dir)
            .with_context(|| format!("failed to create log directory '{}'", log_dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(log_dir, std::fs::Permissions::from_mode(0o700));
        }
    }

    if let Some(def_dir) = layout.definition_path.parent() {
        std::fs::create_dir_all(def_dir)
            .with_context(|| format!("failed to create service directory '{}'", def_dir.display()))?;
    }

    match layout.platform {
        ServicePlatform::MacosLaunchd => {
            let uid = layout.macos_uid.context("missing macOS UID for launchd domain")?;
            let plist = render_launchd_plist(layout);
            write_atomic_file(&layout.definition_path, plist.as_bytes(), 0o644)?;

            let domain = format!("gui/{uid}");
            let target = format!("{domain}/{LAUNCHD_LABEL}");
            let plist_str = layout.definition_path.to_string_lossy().into_owned();

            // Unload any previous registration (best-effort if not currently loaded).
            let _ = runner.run("launchctl", &["bootout", &target]);

            if start_now {
                let bootstrap = runner.run("launchctl", &["bootstrap", &domain, &plist_str])?;
                if !bootstrap.success {
                    bail!(
                        "launchctl bootstrap failed (exit {:?}): {}",
                        bootstrap.exit_code,
                        non_empty_output(&bootstrap)
                    );
                }
                let _ = runner.run("launchctl", &["kickstart", "-k", &target]);
            }
        }
        ServicePlatform::LinuxSystemd => {
            let unit = render_systemd_unit(layout);
            write_atomic_file(&layout.definition_path, unit.as_bytes(), 0o644)?;

            let reload = runner.run("systemctl", &["--user", "daemon-reload"])?;
            if !reload.success {
                bail!(
                    "systemctl --user daemon-reload failed (exit {:?}): {}",
                    reload.exit_code,
                    non_empty_output(&reload)
                );
            }

            let enable = runner.run("systemctl", &["--user", "enable", SYSTEMD_UNIT_NAME])?;
            if !enable.success {
                bail!(
                    "systemctl --user enable failed (exit {:?}): {}",
                    enable.exit_code,
                    non_empty_output(&enable)
                );
            }

            if start_now {
                // Always `restart` (not `enable --now`) so re-running setup/install picks up
                // rotated tokens, updated vault paths, or newly installed binaries immediately.
                let restart = runner.run("systemctl", &["--user", "restart", SYSTEMD_UNIT_NAME])?;
                if !restart.success {
                    bail!(
                        "systemctl --user restart failed (exit {:?}): {}",
                        restart.exit_code,
                        non_empty_output(&restart)
                    );
                }
            }
        }
        ServicePlatform::WindowsTaskScheduler => {
            let script = render_windows_runner_script(layout);
            write_atomic_file(&layout.definition_path, script.as_bytes(), 0o644)?;

            let escaped_runner = layout.definition_path.to_string_lossy().replace('\'', "''");
            let install_dir = layout
                .definition_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .to_string_lossy()
                .replace('\'', "''");
            let start_flag = if start_now { "$true" } else { "$false" };

            // Stop any running supervisor/agent first, then register a per-user Scheduled Task
            // with zero execution limit & battery tolerance (falling back to HKCU Run on
            // non-elevated Windows accounts denied TASK_TRIGGER_LOGON).
            let ps_script = format!(
                r#"$ErrorActionPreference = 'Stop'
$taskName = '{WINDOWS_TASK_NAME}'
$runner = '{escaped_runner}'
$workDir = '{install_dir}'
$actionArgs = "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$runner`""

try {{
    Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" -ErrorAction SilentlyContinue |
        Where-Object {{ $_.CommandLine -and $_.CommandLine -like '*run-agent-hidden.ps1*' }} |
        ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }}
}} catch {{}}
Get-Process -Name 'kb-rag-agent' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

$method = 'ScheduledTask'
try {{
    $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $actionArgs -WorkingDirectory $workDir
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $currentUser
    $principal = New-ScheduledTaskPrincipal -UserId $currentUser -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew
    $existing = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    if ($existing) {{ Unregister-ScheduledTask -TaskName $taskName -Confirm:$false }}
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'KB-RAG Zero-Retention Live Tunnel Agent' -ErrorAction Stop | Out-Null
}} catch {{
    $method = 'HKCURun'
    $runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
    if (-not (Test-Path -LiteralPath $runKey)) {{ New-Item -Path $runKey -Force | Out-Null }}
    Set-ItemProperty -Path $runKey -Name $taskName -Value "powershell.exe $actionArgs"
}}

if ({start_flag}) {{
    if ($method -eq 'ScheduledTask') {{
        Start-ScheduledTask -TaskName $taskName
    }} else {{
        Start-Process -FilePath 'powershell.exe' -ArgumentList $actionArgs -WorkingDirectory $workDir -WindowStyle Hidden
    }}
}}
Write-Output "METHOD=$method"
"#
            );

            let install_out = runner.run(
                "powershell.exe",
                &[
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    &ps_script,
                ],
            )?;
            if !install_out.success {
                bail!(
                    "Windows service installation failed (exit {:?}): {}",
                    install_out.exit_code,
                    non_empty_output(&install_out)
                );
            }
        }
    }

    Ok(ServiceInstallReport {
        platform: layout.platform,
        service_id: layout.platform.service_identifier().to_owned(),
        definition_path: layout.definition_path.clone(),
        log_path: layout.log_path.clone(),
        config_path: layout.config_path.clone(),
        started: start_now,
    })
}

/// Stop and remove the user-level background service.
///
/// Safety guarantee: NEVER touches the user's Obsidian vault directory or notes.
/// Keeps `config.json` intact unless `purge_config` is explicitly `true`.
pub fn uninstall_service(
    layout: &ServiceLayout,
    purge_config: bool,
    runner: &dyn CommandRunner,
) -> Result<ServiceUninstallReport> {
    let mut definition_removed = false;

    match layout.platform {
        ServicePlatform::MacosLaunchd => {
            if let Some(uid) = layout.macos_uid {
                let target = format!("gui/{uid}/{LAUNCHD_LABEL}");
                let _ = runner.run("launchctl", &["bootout", &target]);
            }
            if layout.definition_path.exists() {
                std::fs::remove_file(&layout.definition_path).with_context(|| {
                    format!("failed to remove launchd plist '{}'", layout.definition_path.display())
                })?;
                definition_removed = true;
            }
        }
        ServicePlatform::LinuxSystemd => {
            let _ = runner.run("systemctl", &["--user", "disable", "--now", SYSTEMD_UNIT_NAME]);
            if layout.definition_path.exists() {
                std::fs::remove_file(&layout.definition_path)
                    .with_context(|| format!("failed to remove systemd unit '{}'", layout.definition_path.display()))?;
                definition_removed = true;
            }
            let _ = runner.run("systemctl", &["--user", "daemon-reload"]);
        }
        ServicePlatform::WindowsTaskScheduler => {
            // Unregister Scheduled Task, remove HKCU Run fallback, and terminate both the
            // PowerShell supervisor and any running kb-rag-agent.exe child processes.
            let ps_uninstall = format!(
                r#"$ErrorActionPreference = 'SilentlyContinue'
$taskName = '{WINDOWS_TASK_NAME}'
$removed = $false
$task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
if ($task) {{
    Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
    $removed = $true
}}
$runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
if ((Test-Path -LiteralPath $runKey) -and ($null -ne (Get-ItemProperty -Path $runKey -Name $taskName -ErrorAction SilentlyContinue))) {{
    Remove-ItemProperty -Path $runKey -Name $taskName -ErrorAction SilentlyContinue
    $removed = $true
}}
try {{
    Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" -ErrorAction SilentlyContinue |
        Where-Object {{ $_.CommandLine -and $_.CommandLine -like '*run-agent-hidden.ps1*' }} |
        ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }}
}} catch {{}}
Get-Process -Name 'kb-rag-agent' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
if ($removed) {{ Write-Output 'REMOVED=1' }} else {{ Write-Output 'REMOVED=0' }}
"#
            );
            let out = runner.run(
                "powershell.exe",
                &[
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    &ps_uninstall,
                ],
            );
            if out
                .as_ref()
                .is_ok_and(|o| o.success && o.stdout.lines().any(|l| l.trim() == "REMOVED=1"))
            {
                definition_removed = true;
            }
            if layout.definition_path.exists() {
                std::fs::remove_file(&layout.definition_path).with_context(|| {
                    format!(
                        "failed to remove Windows runner script '{}'",
                        layout.definition_path.display()
                    )
                })?;
                definition_removed = true;
            }
        }
    }

    let mut config_removed = false;
    if purge_config && layout.config_path.exists() {
        std::fs::remove_file(&layout.config_path)
            .with_context(|| format!("failed to remove config file '{}'", layout.config_path.display()))?;
        config_removed = true;
        if let Some(parent) = layout.config_path.parent() {
            // Only remove empty config directory (never recursive delete).
            let _ = std::fs::remove_dir(parent);
        }
    }

    Ok(ServiceUninstallReport {
        platform: layout.platform,
        service_id: layout.platform.service_identifier().to_owned(),
        definition_removed,
        config_removed,
        config_path: layout.config_path.clone(),
    })
}

/// Inspect installation and live running state of the user-level background service.
pub fn service_status(layout: &ServiceLayout, runner: &dyn CommandRunner) -> Result<ServiceStatusReport> {
    let config_exists = layout.config_path.exists();
    let mut installed = layout.definition_path.exists();
    let mut running = false;
    let mut pid = None;
    let detail: String;

    match layout.platform {
        ServicePlatform::MacosLaunchd => {
            if let Some(uid) = layout.macos_uid {
                let target = format!("gui/{uid}/{LAUNCHD_LABEL}");
                match runner.run("launchctl", &["print", &target]) {
                    Ok(out) if out.success => {
                        running = out
                            .stdout
                            .lines()
                            .any(|l| l.trim().eq_ignore_ascii_case("state = running"));
                        pid = parse_launchctl_pid(&out.stdout);
                        if !installed {
                            installed = true;
                        }
                        detail = if running {
                            match pid {
                                Some(p) => format!("running (pid {p})"),
                                None => "running".to_owned(),
                            }
                        } else {
                            "loaded (not currently running)".to_owned()
                        };
                    }
                    Ok(_) => {
                        detail = if installed {
                            "installed (not loaded)".to_owned()
                        } else {
                            "not installed".to_owned()
                        };
                    }
                    Err(err) => {
                        detail = format!("unable to query launchctl: {err}");
                    }
                }
            } else {
                detail = if installed {
                    "installed".to_owned()
                } else {
                    "not installed".to_owned()
                };
            }
        }
        ServicePlatform::LinuxSystemd => match runner.run("systemctl", &["--user", "is-active", SYSTEMD_UNIT_NAME]) {
            Ok(out) => {
                let state = out.stdout.trim();
                running = out.success && state == "active";
                if running {
                    installed = true;
                    detail = "active (running)".to_owned();
                } else if !installed {
                    detail = "not installed".to_owned();
                } else if !state.is_empty() {
                    detail = format!("installed ({state})");
                } else {
                    detail = "installed (inactive)".to_owned();
                }
            }
            Err(err) => {
                detail = format!("unable to query systemctl --user: {err}");
            }
        },
        ServicePlatform::WindowsTaskScheduler => {
            // Locale-independent PowerShell probe so localized Windows (e.g. zh-CN) reports
            // accurate ScheduledTask, HKCU Run fallback, and running kb-rag-agent PID state.
            let ps_status = format!(
                r#"$ErrorActionPreference = 'SilentlyContinue'
$taskName = '{WINDOWS_TASK_NAME}'
$task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
$taskState = if ($task) {{ [string]$task.State }} else {{ 'Absent' }}
$runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$hkcu = if ((Test-Path -LiteralPath $runKey) -and ($null -ne (Get-ItemProperty -Path $runKey -Name $taskName -ErrorAction SilentlyContinue))) {{ '1' }} else {{ '0' }}
$proc = Get-Process -Name 'kb-rag-agent' -ErrorAction SilentlyContinue | Select-Object -First 1
$procPid = if ($proc) {{ [string]$proc.Id }} else {{ 'none' }}
Write-Output "TASK=$taskState"
Write-Output "HKCU=$hkcu"
Write-Output "PID=$procPid"
"#
            );
            match runner.run(
                "powershell.exe",
                &[
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    &ps_status,
                ],
            ) {
                Ok(out) if out.success => {
                    let mut task_state = "Absent".to_owned();
                    let mut hkcu_registered = false;
                    for line in out.stdout.lines() {
                        if let Some(val) = line.trim().strip_prefix("TASK=") {
                            task_state = val.trim().to_owned();
                        } else if let Some(val) = line.trim().strip_prefix("HKCU=") {
                            hkcu_registered = val.trim() == "1";
                        } else if let Some(val) = line.trim().strip_prefix("PID=") {
                            pid = val.trim().parse::<u32>().ok();
                        }
                    }
                    let task_present = !task_state.eq_ignore_ascii_case("Absent") && !task_state.is_empty();
                    if task_present || hkcu_registered {
                        installed = true;
                    }
                    running = pid.is_some() || task_state.eq_ignore_ascii_case("Running");
                    detail = if running {
                        match pid {
                            Some(p) => format!("running (pid {p})"),
                            None => "running".to_owned(),
                        }
                    } else if task_present {
                        format!("registered ({task_state})")
                    } else if hkcu_registered {
                        "registered (HKCU Run, not currently running)".to_owned()
                    } else if installed {
                        "runner script present (startup entry not registered)".to_owned()
                    } else {
                        "not installed".to_owned()
                    };
                }
                Ok(_) => {
                    detail = if installed {
                        "runner script present (unable to inspect startup registration)".to_owned()
                    } else {
                        "not installed".to_owned()
                    };
                }
                Err(err) => {
                    detail = format!("unable to query Windows service status: {err}");
                }
            }
        }
    }

    Ok(ServiceStatusReport {
        platform: layout.platform,
        service_id: layout.platform.service_identifier().to_owned(),
        installed,
        running,
        pid,
        detail,
        definition_path: layout.definition_path.clone(),
        config_path: layout.config_path.clone(),
        config_exists,
        log_path: layout.log_path.clone(),
    })
}

/// Inspect the current host's installed CLI background service (`launchd` / `systemd --user` /
/// Windows Task Scheduler) using [`SystemCommandRunner`].
///
/// Designed for embedded callers (such as the Desktop app) that need to detect whether an
/// independent CLI background service is already installed or running before enabling an
/// in-process tunnel or offering to pause/take over cleanly.
pub fn detect_cli_service_status(config_path: Option<&Path>) -> Result<ServiceStatusReport> {
    detect_cli_service_status_with_runner(config_path, &SystemCommandRunner)
}

/// Pure/injectable variant of [`detect_cli_service_status`] backed by an arbitrary [`CommandRunner`].
pub fn detect_cli_service_status_with_runner(
    config_path: Option<&Path>,
    runner: &dyn CommandRunner,
) -> Result<ServiceStatusReport> {
    let resolved_config = match config_path {
        Some(path) => path.to_path_buf(),
        None => default_config_path()?,
    };
    let exe_path = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("kb-rag-agent"));
    let layout = ServiceLayout::resolve_current(exe_path, resolved_config, runner)?;
    service_status(&layout, runner)
}

/// Convenience best-effort check returning `true` iff the host's CLI background service is
/// currently detected as running. Never errors or panics if service inspection is unavailable.
#[must_use]
pub fn is_cli_service_running(config_path: Option<&Path>) -> bool {
    detect_cli_service_status(config_path)
        .map(|report| report.running)
        .unwrap_or(false)
}

/// Read the last `max_lines` lines from `log_path` without loading huge files unboundedly into memory.
pub fn read_tail_lines(log_path: &Path, max_lines: usize) -> Result<Vec<String>> {
    if max_lines == 0 {
        return Ok(Vec::new());
    }
    let file = File::open(log_path)
        .with_context(|| format!("service log file '{}' does not exist yet", log_path.display()))?;
    let reader = BufReader::new(file);
    let mut ring: VecDeque<String> = VecDeque::with_capacity(max_lines.min(1024));
    for line_res in reader.lines() {
        let line = line_res.with_context(|| format!("failed reading log file '{}'", log_path.display()))?;
        if ring.len() == max_lines {
            ring.pop_front();
        }
        ring.push_back(line);
    }
    Ok(ring.into_iter().collect())
}

/// Print the last `lines` of the service log to `writer` and optionally follow appended output.
pub async fn stream_service_logs<W: Write>(log_path: &Path, lines: usize, follow: bool, writer: &mut W) -> Result<()> {
    if !log_path.exists() {
        writeln!(
            writer,
            "No service log file found at '{}' yet. Start the service with `kb-rag-agent service install` first.",
            log_path.display()
        )?;
        return Ok(());
    }

    for line in read_tail_lines(log_path, lines)? {
        writeln!(writer, "{line}")?;
    }
    writer.flush()?;

    if !follow {
        return Ok(());
    }

    let mut pos = std::fs::metadata(log_path).map(|m| m.len()).unwrap_or(0);
    let mut buf = Vec::new();
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                break;
            }
            _ = tokio::time::sleep(Duration::from_millis(350)) => {
                let Ok(mut file) = File::open(log_path) else {
                    continue;
                };
                let len = file.metadata().map(|m| m.len()).unwrap_or(0);
                if len < pos {
                    // Log file rotated/truncated.
                    pos = 0;
                }
                if len > pos {
                    file.seek(SeekFrom::Start(pos))?;
                    buf.clear();
                    file.read_to_end(&mut buf)?;
                    pos += buf.len() as u64;
                    writer.write_all(&buf)?;
                    writer.flush()?;
                }
            }
        }
    }

    Ok(())
}

fn parse_launchctl_pid(stdout: &str) -> Option<u32> {
    stdout.lines().find_map(|line| {
        let trimmed = line.trim();
        let rest = trimmed.strip_prefix("pid = ")?;
        rest.trim().parse::<u32>().ok()
    })
}

fn non_empty_output(out: &CommandOutput) -> String {
    let err = out.stderr.trim();
    if !err.is_empty() {
        return err.to_owned();
    }
    let std = out.stdout.trim();
    if !std.is_empty() {
        return std.to_owned();
    }
    "no output".to_owned()
}

fn write_atomic_file(path: &Path, bytes: &[u8], _unix_mode: u32) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("service");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));

    let write_res = (|| -> Result<()> {
        let mut f =
            File::create(&tmp_path).with_context(|| format!("failed to create temp file '{}'", tmp_path.display()))?;
        f.write_all(bytes)
            .with_context(|| format!("failed to write temp file '{}'", tmp_path.display()))?;
        f.sync_all()
            .with_context(|| format!("failed to sync temp file '{}'", tmp_path.display()))?;
        drop(f);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(_unix_mode))
                .with_context(|| format!("failed to set permissions on '{}'", tmp_path.display()))?;
        }
        std::fs::rename(&tmp_path, path)
            .with_context(|| format!("failed to place service file '{}'", path.display()))?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::config::{AgentConfig, save_config};

    struct MockRunner {
        calls: Mutex<Vec<(String, Vec<String>)>>,
        responses: Mutex<VecDeque<CommandOutput>>,
    }

    impl MockRunner {
        fn new(responses: Vec<CommandOutput>) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                responses: Mutex::new(responses.into()),
            }
        }

        fn ok(stdout: &str) -> CommandOutput {
            CommandOutput {
                success: true,
                exit_code: Some(0),
                stdout: stdout.to_owned(),
                stderr: String::new(),
            }
        }

        fn err(stderr: &str) -> CommandOutput {
            CommandOutput {
                success: false,
                exit_code: Some(1),
                stdout: String::new(),
                stderr: stderr.to_owned(),
            }
        }

        fn recorded_calls(&self) -> Vec<(String, Vec<String>)> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl CommandRunner for MockRunner {
        fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
            self.calls
                .lock()
                .unwrap()
                .push((program.to_owned(), args.iter().map(|s| (*s).to_owned()).collect()));
            Ok(self
                .responses
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| Self::ok("")))
        }
    }

    fn make_temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "kb_service_test_{label}_{}_{}",
            std::process::id(),
            jiff::Timestamp::now().as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn seed_vault_and_config(base: &Path) -> (PathBuf, PathBuf, PathBuf) {
        let vault = base.join("vault");
        std::fs::create_dir_all(&vault).unwrap();
        let note = vault.join("important.md");
        std::fs::write(&note, "# Never delete user notes\n").unwrap();

        let cfg_path = base.join("config").join("kb-rag-agent").join("config.json");
        save_config(
            &cfg_path,
            &AgentConfig {
                server: "https://kb-rag.syzroy.com".to_owned(),
                token: "kbr_live_testtoken1234567890".to_owned(),
                vault_path: vault.clone(),
                mounts: Vec::new(),
                previously_synced: false,
                llm: None,
                embeddings: None,
                auto_update: Some(true),
                ingest_mode: None,
                as_of_no_mtime_fallback: None,
                adaptation: None,
            },
        )
        .unwrap();
        (vault, note, cfg_path)
    }

    #[test]
    fn macos_launchd_install_status_uninstall_uses_temp_dir_and_never_touches_vault() {
        let dir = make_temp_dir("macos");
        let (_vault, note, cfg_path) = seed_vault_and_config(&dir);
        let exe = dir.join("bin").join("kb-rag-agent");
        let layout = ServiceLayout::resolve_from_env(
            ServicePlatform::MacosLaunchd,
            exe,
            cfg_path.clone(),
            Some(dir.clone().into_os_string()),
            None,
            None,
            None,
            None,
            Some(501),
        )
        .unwrap();

        assert!(
            layout
                .definition_path
                .ends_with("Library/LaunchAgents/com.kbrag.agent.plist")
        );
        assert!(layout.log_path.ends_with("Library/Logs/kb-rag-agent/agent.log"));

        let runner = MockRunner::new(vec![
            MockRunner::err("not loaded"), // bootout before install
            MockRunner::ok(""),            // bootstrap
            MockRunner::ok(""),            // kickstart
        ]);
        let installed = install_service(&layout, true, &runner).expect("install macOS service");
        assert!(installed.started);
        assert!(layout.definition_path.exists());

        let plist = std::fs::read_to_string(&layout.definition_path).unwrap();
        assert!(plist.contains("<string>com.kbrag.agent</string>"));
        assert!(plist.contains("<key>KeepAlive</key>\n    <true/>"));
        assert!(plist.contains("<key>KB_RAG_SERVICE_MANAGER</key>\n        <string>launchd</string>"));
        assert!(plist.contains(&xml_escape(&cfg_path.to_string_lossy())));

        let calls = runner.recorded_calls();
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[0].0, "launchctl");
        assert_eq!(calls[0].1, vec!["bootout", "gui/501/com.kbrag.agent"]);
        assert_eq!(calls[1].1[0], "bootstrap");
        assert_eq!(calls[1].1[1], "gui/501");
        assert_eq!(calls[2].1, vec!["kickstart", "-k", "gui/501/com.kbrag.agent"]);

        // Status parses running state + PID
        let status_runner = MockRunner::new(vec![MockRunner::ok(
            "gui/501/com.kbrag.agent = {\n\tstate = running\n\tpid = 4242\n}\n",
        )]);
        let st = service_status(&layout, &status_runner).unwrap();
        assert!(st.installed);
        assert!(st.running);
        assert_eq!(st.pid, Some(4242));

        // Default uninstall preserves config.json AND vault notes
        let un_runner = MockRunner::new(vec![MockRunner::ok("")]);
        let un = uninstall_service(&layout, false, &un_runner).unwrap();
        assert!(un.definition_removed);
        assert!(!un.config_removed);
        assert!(!layout.definition_path.exists());
        assert!(cfg_path.exists());
        assert!(note.exists());

        // Uninstall with --purge-config removes config.json but STILL never touches vault notes
        let un_purge = uninstall_service(&layout, true, &un_runner).unwrap();
        assert!(un_purge.config_removed);
        assert!(!cfg_path.exists());
        assert!(note.exists());
        assert_eq!(std::fs::read_to_string(&note).unwrap(), "# Never delete user notes\n");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn linux_systemd_install_status_uninstall_generates_restart_always_unit() {
        let dir = make_temp_dir("linux");
        let (_vault, note, cfg_path) = seed_vault_and_config(&dir);
        let exe = dir.join("my dir").join("kb-rag-agent");
        let layout = ServiceLayout::resolve_from_env(
            ServicePlatform::LinuxSystemd,
            exe,
            cfg_path.clone(),
            Some(dir.clone().into_os_string()),
            Some(dir.join("xdg_cfg").into_os_string()),
            Some(dir.join("xdg_state").into_os_string()),
            None,
            None,
            None,
        )
        .unwrap();

        assert!(layout.definition_path.ends_with("systemd/user/kb-rag-agent.service"));
        assert!(layout.log_path.ends_with("kb-rag-agent/agent.log"));

        let runner = MockRunner::new(vec![MockRunner::ok(""), MockRunner::ok(""), MockRunner::ok("")]);
        install_service(&layout, true, &runner).expect("install linux systemd unit");

        let unit = std::fs::read_to_string(&layout.definition_path).unwrap();
        assert!(unit.contains("Restart=always"));
        assert!(unit.contains("Environment=\"KB_RAG_SERVICE_MANAGER=systemd\""));
        assert!(unit.contains("StandardOutput=append:"));
        assert!(unit.contains(&systemd_quote(&layout.exe_path.to_string_lossy())));

        let calls = runner.recorded_calls();
        assert_eq!(
            calls[0],
            ("systemctl".into(), vec!["--user".into(), "daemon-reload".into()])
        );
        assert_eq!(
            calls[1],
            (
                "systemctl".into(),
                vec!["--user".into(), "enable".into(), "kb-rag-agent.service".into()]
            )
        );
        assert_eq!(
            calls[2],
            (
                "systemctl".into(),
                vec!["--user".into(), "restart".into(), "kb-rag-agent.service".into()]
            )
        );

        let st_runner = MockRunner::new(vec![MockRunner::ok("active\n")]);
        let st = service_status(&layout, &st_runner).unwrap();
        assert!(st.installed);
        assert!(st.running);

        let un_runner = MockRunner::new(vec![MockRunner::ok(""), MockRunner::ok("")]);
        let un = uninstall_service(&layout, false, &un_runner).unwrap();
        assert!(un.definition_removed);
        assert!(!layout.definition_path.exists());
        assert!(cfg_path.exists());
        assert!(note.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn windows_task_scheduler_install_status_uninstall_uses_limited_per_user_task() {
        let dir = make_temp_dir("windows");
        let (_vault, note, cfg_path) = seed_vault_and_config(&dir);
        let exe = dir.join("kb-rag-agent.exe");
        let layout = ServiceLayout::resolve_from_env(
            ServicePlatform::WindowsTaskScheduler,
            exe,
            cfg_path.clone(),
            None,
            None,
            None,
            Some(dir.join("LocalAppData").into_os_string()),
            None,
            None,
        )
        .unwrap();

        let runner = MockRunner::new(vec![MockRunner::ok("METHOD=ScheduledTask\n")]);
        install_service(&layout, true, &runner).expect("install windows task");
        assert!(layout.definition_path.exists());
        let script = std::fs::read_to_string(&layout.definition_path).unwrap();
        assert!(script.contains("$env:KB_RAG_SUPERVISOR = '1'"));
        assert!(script.contains("if ($exitCode -eq 42)"));

        let calls = runner.recorded_calls();
        assert_eq!(calls[0].0, "powershell.exe");
        let cmd = calls[0].1.last().expect("ps command");
        assert!(cmd.contains("Register-ScheduledTask"));
        assert!(cmd.contains("-AllowStartIfOnBatteries"));
        assert!(cmd.contains("HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"));
        assert!(cmd.contains("Stop-Process"));

        // Locale-independent status parsing (ScheduledTask + PID, and HKCU Run fallback)
        let st_runner = MockRunner::new(vec![MockRunner::ok("TASK=Ready\nHKCU=0\nPID=7331\n")]);
        let st = service_status(&layout, &st_runner).unwrap();
        assert!(st.installed);
        assert!(st.running);
        assert_eq!(st.pid, Some(7331));

        let hkcu_runner = MockRunner::new(vec![MockRunner::ok("TASK=Absent\nHKCU=1\nPID=none\n")]);
        let st_hkcu = service_status(&layout, &hkcu_runner).unwrap();
        assert!(st_hkcu.installed);
        assert!(!st_hkcu.running);
        assert!(st_hkcu.detail.contains("HKCU Run"));

        let un_runner = MockRunner::new(vec![MockRunner::ok("REMOVED=1\n")]);
        let un = uninstall_service(&layout, false, &un_runner).unwrap();
        assert!(un.definition_removed);
        assert!(cfg_path.exists());
        assert!(note.exists());
        let un_cmd = un_runner.recorded_calls()[0].1.last().unwrap().clone();
        assert!(un_cmd.contains("Unregister-ScheduledTask"));
        assert!(un_cmd.contains("Remove-ItemProperty"));
        assert!(un_cmd.contains("Stop-Process"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tail_lines_reads_bounded_suffix_and_xml_escaping_handles_special_chars() {
        let dir = make_temp_dir("logs");
        let log = dir.join("agent.log");
        std::fs::write(&log, "line 1\nline 2\nline 3\nline 4\nline 5\n").unwrap();

        let tail = read_tail_lines(&log, 2).unwrap();
        assert_eq!(tail, vec!["line 4", "line 5"]);
        assert_eq!(xml_escape("a&b<c>\"d'"), "a&amp;b&lt;c&gt;&quot;d&apos;");
        assert_eq!(systemd_quote("/tmp/100% \"vault\""), "\"/tmp/100%% \\\"vault\\\"\"");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn detect_cli_service_status_with_runner_reports_running_and_stopped_states() {
        let dir = make_temp_dir("detect_cli");
        let cfg_path = dir.join("config.json");
        std::fs::write(&cfg_path, "{}").unwrap();

        #[cfg(target_os = "macos")]
        let (running_responses, stopped_responses) = {
            let mut run_vec = Vec::new();
            let mut stop_vec = Vec::new();
            if std::env::var("UID")
                .ok()
                .and_then(|v| v.trim().parse::<u32>().ok())
                .is_none()
            {
                run_vec.push(MockRunner::ok("501\n"));
                stop_vec.push(MockRunner::ok("501\n"));
            }
            run_vec.push(MockRunner::ok(
                "gui/501/com.kbrag.agent = {\n\tstate = running\n\tpid = 4242\n}\n",
            ));
            stop_vec.push(MockRunner::err("Could not find service"));
            (run_vec, stop_vec)
        };

        #[cfg(target_os = "linux")]
        let (running_responses, stopped_responses) =
            (vec![MockRunner::ok("active\n")], vec![MockRunner::err("inactive\n")]);

        #[cfg(target_os = "windows")]
        let (running_responses, stopped_responses) = (
            vec![MockRunner::ok("TASK=Running\nHKCU=0\nPID=4242\n")],
            vec![MockRunner::ok("TASK=Absent\nHKCU=0\nPID=none\n")],
        );

        let running_runner = MockRunner::new(running_responses);
        let report = detect_cli_service_status_with_runner(Some(&cfg_path), &running_runner)
            .expect("detect running CLI service");
        assert!(report.installed);
        assert!(report.running);
        assert!(report.config_exists);
        assert_eq!(report.config_path, cfg_path);

        let stopped_runner = MockRunner::new(stopped_responses);
        let report_stopped = detect_cli_service_status_with_runner(Some(&cfg_path), &stopped_runner)
            .expect("detect stopped CLI service");
        assert!(!report_stopped.running);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
