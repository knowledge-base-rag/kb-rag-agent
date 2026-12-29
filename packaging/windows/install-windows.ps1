<#
.SYNOPSIS
    Zero-friction Windows installer & launcher for kb-rag-agent.
.DESCRIPTION
    Links a local or NAS-mapped Obsidian vault to a KB-RAG server, saves configuration
    under %APPDATA%\kb-rag-agent\config.json, optionally registers a per-user AtLogOn
    Scheduled Task (zero UAC/Admin prompt required), and starts kb-rag-agent in the background.
.EXAMPLE
    .\install-windows.ps1
.EXAMPLE
    .\install-windows.ps1 -Token 'kbr_live_...' -VaultPath 'Z:\ObsidianVault' -InstallAutoStart -RunNow
.EXAMPLE
    .\install-windows.ps1 -Server 'http://127.0.0.1:8000' -Token 'kbr_live_...' -VaultPath 'C:\Users\You\ObsidianVault' -InstallAutoStart -RunNow
#>
[CmdletBinding()]
param(
    [Parameter()]
    [string]$Server = 'https://kb-rag.syzroy.com',

    [Parameter()]
    [switch]$AskServer,

    [Parameter()]
    [string]$Token = '',

    [Parameter()]
    [string]$VaultPath = '',

    [Parameter()]
    [string]$LlmProvider = '',

    [Parameter()]
    [string]$LlmBaseUrl = '',

    [Parameter()]
    [string]$LlmModel = '',

    [Parameter()]
    [string]$LlmReasoningEffort = '',

    [Parameter()]
    [string]$LlmApiKey = '',

    [Parameter()]
    [switch]$DeviceOAuth,

    [Parameter()]
    [switch]$ManualOAuth,

    [Parameter()]
    [switch]$SkipLlm,

    [Parameter()]
    [switch]$InstallAutoStart,

    [Parameter()]
    [switch]$RunNow,

    [Parameter()]
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'kb-rag-agent'),

    [Parameter()]
    [string]$ConfigPath = (Join-Path $env:APPDATA 'kb-rag-agent\config.json'),

    [Parameter()]
    [string]$TaskName = 'KB-RAG-Agent'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$DefaultServer = 'https://kb-rag.syzroy.com'
$TaskName = if ($null -eq $TaskName) { '' } else { $TaskName.Trim() }
if ([string]::IsNullOrWhiteSpace($TaskName)) {
    throw 'Invalid -TaskName parameter. Must be a non-empty task/startup name.'
}
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$SourceExe = Join-Path $ScriptDir 'kb-rag-agent.exe'
$InstalledExe = Join-Path $InstallDir 'kb-rag-agent.exe'
$RunnerScript = Join-Path $InstallDir 'run-agent-hidden.ps1'
$LogDir = Join-Path $InstallDir 'logs'
$LogFile = Join-Path $LogDir 'agent.log'

# Detect existing config.json up front so non-interactive relink calls omitting -VaultPath can reuse saved mounts
$ExistingVaultPath = ''
$ExistingHasMultiMounts = $false
$ExistingLlmSummary = ''
if (Test-Path -LiteralPath $ConfigPath -PathType Leaf) {
    try {
        $existingJson = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($null -ne $existingJson.PSObject.Properties['vault_path'] -and (-not [string]::IsNullOrWhiteSpace([string]$existingJson.vault_path))) {
            $candidateVault = ([string]$existingJson.vault_path).Trim()
            if (Test-Path -LiteralPath $candidateVault -PathType Container) {
                $ExistingVaultPath = $candidateVault
            }
        }
        if ($null -ne $existingJson.PSObject.Properties['mounts'] -and @($existingJson.mounts).Count -gt 0) {
            $ExistingHasMultiMounts = $true
        }
        if ($null -ne $existingJson.PSObject.Properties['llm'] -and $null -ne $existingJson.llm -and (-not [string]::IsNullOrWhiteSpace([string]$existingJson.llm.provider))) {
            $ExistingLlmSummary = "$($existingJson.llm.provider) ($($existingJson.llm.model))"
        }
    } catch {
        # Ignore malformed existing config; user will re-enter values cleanly below.
    }
}

$ReuseExistingMounts = $false
$IsInteractive = $AskServer.IsPresent -or [string]::IsNullOrWhiteSpace($Token) -or ([string]::IsNullOrWhiteSpace($VaultPath) -and [string]::IsNullOrWhiteSpace($ExistingVaultPath))

function Write-Header {
    Write-Host ''
    Write-Host '============================================================' -ForegroundColor Cyan
    Write-Host '  KB-RAG Live Tunnel Agent - Windows Setup' -ForegroundColor Cyan
    Write-Host '  Zero-retention: your notes stay on your PC / NAS' -ForegroundColor DarkCyan
    Write-Host '============================================================' -ForegroundColor Cyan
    Write-Host ''
}

function Test-ValidServerUrl {
    param([string]$Url)
    if ([string]::IsNullOrWhiteSpace($Url)) { return $false }
    $uri = $null
    if (-not [System.Uri]::TryCreate($Url.Trim(), [System.UriKind]::Absolute, [ref]$uri)) {
        return $false
    }
    return ($uri.Scheme -eq 'https' -or $uri.Scheme -eq 'http') -and (-not [string]::IsNullOrWhiteSpace($uri.Host))
}

function Test-ValidAgentToken {
    param([string]$Candidate)
    if ([string]::IsNullOrWhiteSpace($Candidate)) { return $false }
    $trimmed = $Candidate.Trim()
    return $trimmed.StartsWith('kbr_live_') -and $trimmed.Length -ge 16 -and ($trimmed -notmatch '\s')
}

function Select-VaultFolderDialog {
    $owner = $null
    $dialog = $null
    try {
        Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
        $owner = New-Object System.Windows.Forms.Form
        $owner.TopMost = $true
        $owner.StartPosition = [System.Windows.Forms.FormStartPosition]::CenterScreen
        $owner.WindowState = [System.Windows.Forms.FormWindowState]::Minimized
        $owner.ShowInTaskbar = $false
        $dialog = New-Object System.Windows.Forms.FolderBrowserDialog
        $dialog.Description = 'Select your Obsidian Vault or Markdown folder (local drive or mapped share)'
        $dialog.ShowNewFolderButton = $false
        if ($dialog.ShowDialog($owner) -eq [System.Windows.Forms.DialogResult]::OK) {
            return $dialog.SelectedPath
        }
    } catch {
        # Headless or non-interactive session: fall back cleanly to console prompt.
    } finally {
        if ($null -ne $dialog) { $dialog.Dispose() }
        if ($null -ne $owner) { $owner.Dispose() }
        try {
            if (-not ('KbRagWin32Focus' -as [type])) {
                Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class KbRagWin32Focus {
    [DllImport("kernel32.dll")] public static extern IntPtr GetConsoleWindow();
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
}
'@ -ErrorAction SilentlyContinue
            }
            $hwnd = [KbRagWin32Focus]::GetConsoleWindow()
            if ($hwnd -ne [IntPtr]::Zero) {
                [void][KbRagWin32Focus]::SetForegroundWindow($hwnd)
            }
        } catch {
            # Best-effort focus restoration back to the setup console window.
        }
    }
    return ''
}

function Add-DirToUserPath {
    param([string]$DirPath)
    try {
        $normalized = $DirPath.TrimEnd('\')
        $currentUserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
        $entries = @()
        if (-not [string]::IsNullOrWhiteSpace($currentUserPath)) {
            $entries = @($currentUserPath.Split(';') | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        }
        $alreadyPresent = $false
        foreach ($entry in $entries) {
            if ($entry.Trim().TrimEnd('\').Equals($normalized, [System.StringComparison]::OrdinalIgnoreCase)) {
                $alreadyPresent = $true
                break
            }
        }
        if (-not $alreadyPresent) {
            $nextPath = if ($entries.Count -gt 0) { ($entries -join ';') + ';' + $normalized } else { $normalized }
            [Environment]::SetEnvironmentVariable('Path', $nextPath, 'User')
        }
        $sessionEntries = @()
        if (-not [string]::IsNullOrWhiteSpace($env:Path)) {
            $sessionEntries = @($env:Path.Split(';') | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        }
        $inSession = $false
        foreach ($entry in $sessionEntries) {
            if ($entry.Trim().TrimEnd('\').Equals($normalized, [System.StringComparison]::OrdinalIgnoreCase)) {
                $inSession = $true
                break
            }
        }
        if (-not $inSession) {
            $env:Path = if ($sessionEntries.Count -eq 0) { $normalized } else { "$env:Path;$normalized" }
        }
    } catch {
        Write-Warning "Could not add '$DirPath' to user PATH: $($_.Exception.Message)"
    }
}

function Set-OwnerOnlyAcl {
    param(
        [Parameter(Mandatory = $true)]
        [string]$TargetPath,

        [Parameter(Mandatory = $true)]
        [bool]$IsDirectory
    )
    $cleanTarget = if ($TargetPath.Length -gt 3) { $TargetPath.TrimEnd('\') } else { $TargetPath }
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $currentSid = $identity.User
    $currentSidValue = $currentSid.Value

    # Collect existing non-owner SIDs so icacls strips both inherited (/inheritance:r) and explicit (/remove) ACEs.
    $nonOwnerSids = @{}
    $scannedExisting = $false
    try {
        $existingAcl = Get-Acl -LiteralPath $cleanTarget
        foreach ($existingRule in @($existingAcl.Access)) {
            if ($null -eq $existingRule) { continue }
            try {
                $ruleSid = $existingRule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
                if (-not [string]::IsNullOrWhiteSpace($ruleSid) -and ($ruleSid -cne $currentSidValue)) {
                    $nonOwnerSids[$ruleSid.ToUpperInvariant()] = $ruleSid
                }
            } catch {
                # Ignore unresolvable principals; post-check and .NET fallback handle any residual ACE.
            }
        }
        $scannedExisting = $true
    } catch {
        $scannedExisting = $false
    }
    if (-not $scannedExisting) {
        foreach ($wellKnownSid in @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-32-545', 'S-1-5-11', 'S-1-1-0')) {
            if ($wellKnownSid -cne $currentSidValue) {
                $nonOwnerSids[$wellKnownSid] = $wellKnownSid
            }
        }
    }

    $grantSpec = if ($IsDirectory) { "*${currentSidValue}:(OI)(CI)F" } else { "*${currentSidValue}:F" }
    $icaclsArgs = @($cleanTarget, '/inheritance:r', '/grant:r', $grantSpec)
    foreach ($otherSid in @($nonOwnerSids.Values)) {
        $icaclsArgs += @('/remove', "*$otherSid")
    }

    $icaclsExit = 1
    $prevErrAction = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $null = & icacls.exe @icaclsArgs 2>&1
        $icaclsExit = if ($null -ne $LASTEXITCODE) { [int]$LASTEXITCODE } else { 0 }
    } catch {
        $icaclsExit = 1
    } finally {
        $ErrorActionPreference = $prevErrAction
        $global:LASTEXITCODE = 0
    }

    $aclVerified = ($icaclsExit -eq 0)
    if ($aclVerified) {
        try {
            $verifyAcl = Get-Acl -LiteralPath $cleanTarget
            $verifyRules = @($verifyAcl.Access)
            if ((-not $verifyAcl.AreAccessRulesProtected) -or ($verifyRules.Count -lt 1)) {
                $aclVerified = $false
            } else {
                foreach ($verifyRule in $verifyRules) {
                    $verifySid = $verifyRule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
                    if ($verifySid -cne $currentSidValue) {
                        $aclVerified = $false
                        break
                    }
                }
            }
        } catch {
            $aclVerified = $false
        }
    }

    if (-not $aclVerified) {
        # Fallback: write a clean DACL-only SecurityDescriptor without touching Owner/Group
        # (avoids the Windows PowerShell 5.1 Get-Acl | Set-Acl Owner-rewrite failure).
        $newAcl = if ($IsDirectory) {
            New-Object System.Security.AccessControl.DirectorySecurity
        } else {
            New-Object System.Security.AccessControl.FileSecurity
        }
        $newAcl.SetAccessRuleProtection($true, $false)
        $inheritFlags = if ($IsDirectory) {
            [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
        } else {
            [System.Security.AccessControl.InheritanceFlags]::None
        }
        $ownerRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            $currentSid,
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            $inheritFlags,
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow
        )
        $newAcl.SetAccessRule($ownerRule)
        Set-Acl -LiteralPath $cleanTarget -AclObject $newAcl
    }
}

function Protect-ConfigDirAcl {
    param([string]$DirPath)
    try {
        if (-not (Test-Path -LiteralPath $DirPath -PathType Container)) {
            return
        }
        Set-OwnerOnlyAcl -TargetPath $DirPath -IsDirectory $true
    } catch {
        Write-Warning "Could not tighten NTFS permissions on config directory: $($_.Exception.Message)"
    }
}

function Protect-ConfigFileAcl {
    param([string]$Path)
    try {
        $parentDir = Split-Path -Parent $Path
        if (-not [string]::IsNullOrWhiteSpace($parentDir)) {
            Protect-ConfigDirAcl -DirPath $parentDir
        }
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
            return
        }
        Set-OwnerOnlyAcl -TargetPath $Path -IsDirectory $false
    } catch {
        Write-Warning "Could not tighten NTFS permissions on config file: $($_.Exception.Message)"
    }
}

function Stop-ExistingSupervisorAndAgent {
    try {
        $supervisors = Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" -ErrorAction SilentlyContinue |
            Where-Object { $_.CommandLine -and $_.CommandLine -like '*run-agent-hidden.ps1*' }
        $supIds = @()
        foreach ($sup in @($supervisors)) {
            if ($null -ne $sup) {
                $supIds += [int]$sup.ProcessId
                Stop-Process -Id $sup.ProcessId -Force -ErrorAction SilentlyContinue
            }
        }
        if ($supIds.Count -gt 0) {
            Wait-Process -Id $supIds -Timeout 5 -ErrorAction SilentlyContinue
        }
    } catch {
        # Best-effort supervisor cleanup when CIM is unavailable.
    }
    $running = @(Get-Process -Name 'kb-rag-agent' -ErrorAction SilentlyContinue)
    if ($running.Count -gt 0) {
        Write-Host 'Stopping existing kb-rag-agent instance...' -ForegroundColor DarkGray
        $runningIds = @($running | ForEach-Object { $_.Id })
        $running | Stop-Process -Force -ErrorAction SilentlyContinue
        Wait-Process -Id $runningIds -Timeout 5 -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 200
    }
}

function Write-HiddenRunnerScript {
    param(
        [string]$ExePath,
        [string]$CfgPath,
        [string]$LogPath
    )
    $escapedExe = $ExePath.Replace("'", "''")
    $escapedCfg = $CfgPath.Replace("'", "''")
    $escapedLog = $LogPath.Replace("'", "''")

    $content = @"
`$ErrorActionPreference = 'SilentlyContinue'
`$exe = '$escapedExe'
`$oldExe = "`$exe.old"
`$failedExe = "`$exe.failed"
`$targetMarker = "`$exe.last-update-target"
`$failedVersionsFile = "`$exe.failed-versions"
`$cfg = '$escapedCfg'
`$log = '$escapedLog'
`$logDir = Split-Path -Parent `$log
if (-not (Test-Path -LiteralPath `$logDir)) {
    New-Item -ItemType Directory -Path `$logDir -Force | Out-Null
}
`$existing = Get-Process -Name 'kb-rag-agent' -ErrorAction SilentlyContinue
if (`$existing) {
    exit 0
}
`$env:RUST_LOG = 'info'
`$env:KB_RAG_SUPERVISOR = '1'
`$backoffSecs = 5

while (`$true) {
    if ((Test-Path -LiteralPath `$log) -and ((Get-Item -LiteralPath `$log).Length -gt 5MB)) {
        Move-Item -LiteralPath `$log -Destination ("`$log.old") -Force
    }

    `$startedAt = Get-Date
    `$global:LASTEXITCODE = 1
    `$exitCode = 1
    try {
        & `$exe --config `$cfg run *>> `$log
        if (`$null -ne `$LASTEXITCODE) {
            `$exitCode = [int]`$LASTEXITCODE
        }
    } catch {
        `$exitCode = 1
    }
    `$elapsedSecs = ((Get-Date) - `$startedAt).TotalSeconds
    `$ts = (Get-Date).ToString('o')
    `$rounded = [math]::Round(`$elapsedSecs, 1)

    if (`$exitCode -eq 42) {
        "[`$ts] supervisor: kb-rag-agent exited with code 42 (self-update applied); relaunching immediately" | Out-File -LiteralPath `$log -Append -Encoding UTF8
        `$backoffSecs = 5
        Start-Sleep -Milliseconds 300
        continue
    }

    if (`$exitCode -eq 0) {
        exit 0
    }

    if ((`$elapsedSecs -lt 15) -and (Test-Path -LiteralPath `$oldExe)) {
        "[`$ts] supervisor: kb-rag-agent crashed with exit code `$exitCode after `${rounded}s following update; rolling back to previous binary" | Out-File -LiteralPath `$log -Append -Encoding UTF8
        if (Test-Path -LiteralPath `$targetMarker) {
            `$failedVer = (Get-Content -LiteralPath `$targetMarker -Raw -ErrorAction SilentlyContinue)
            if (-not [string]::IsNullOrWhiteSpace(`$failedVer)) {
                `$failedVer.Trim() | Out-File -LiteralPath `$failedVersionsFile -Append -Encoding UTF8
            }
            Remove-Item -LiteralPath `$targetMarker -Force -ErrorAction SilentlyContinue
        }
        if (Test-Path -LiteralPath `$exe) {
            Move-Item -LiteralPath `$exe -Destination `$failedExe -Force
        }
        Move-Item -LiteralPath `$oldExe -Destination `$exe -Force
        `$backoffSecs = 5
        Start-Sleep -Seconds 2
        continue
    }

    if (`$elapsedSecs -ge 60) {
        `$backoffSecs = 5
    }
    "[`$ts] supervisor: kb-rag-agent exited with code `$exitCode after `${rounded}s; restarting in `${backoffSecs}s" | Out-File -LiteralPath `$log -Append -Encoding UTF8
    Start-Sleep -Seconds `$backoffSecs
    `$backoffSecs = [math]::Min(`$backoffSecs * 2, 60)
}
"@
    Set-Content -LiteralPath $RunnerScript -Value $content -Encoding UTF8
}

Write-Header

# 1. Locate kb-rag-agent.exe (guard against launching from inside an unextracted Explorer ZIP preview)
$IsZipPreviewDir = (-not [string]::IsNullOrWhiteSpace($ScriptDir)) -and ($ScriptDir -match '(?i)[\\/]Temp\d+_[^\\/]+\.zip([\\/]|$)')
if (-not (Test-Path -LiteralPath $SourceExe -PathType Leaf)) {
    if ((-not $IsZipPreviewDir) -and (Test-Path -LiteralPath $InstalledExe -PathType Leaf)) {
        $SourceExe = $InstalledExe
    } else {
        $utf8Out = $null
        if ([Console]::IsOutputRedirected) {
            try {
                $utf8Out = New-Object System.IO.StreamWriter([Console]::OpenStandardOutput(), (New-Object System.Text.UTF8Encoding($false)))
                $utf8Out.AutoFlush = $true
            } catch {
                $utf8Out = $null
            }
        } else {
            try {
                [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
            } catch {
                # Best-effort UTF-8 console encoding for bilingual output under Windows PowerShell 5.1.
            }
        }
        function Write-ZipGuardLine {
            param(
                [string]$Text = '',
                [string]$Color = 'White'
            )
            if ($null -ne $utf8Out) {
                $utf8Out.WriteLine($Text)
            } else {
                Write-Host $Text -ForegroundColor $Color
            }
        }
        Write-ZipGuardLine ''
        Write-ZipGuardLine '============================================================' 'Yellow'
        Write-ZipGuardLine '  Please extract the ZIP file first / 请先解压整个 ZIP 压缩包' 'Yellow'
        Write-ZipGuardLine '============================================================' 'Yellow'
        Write-ZipGuardLine ''
        Write-ZipGuardLine '[EN] kb-rag-agent.exe was not found next to install-windows.ps1.'
        Write-ZipGuardLine '     It looks like this script was launched from inside an unextracted ZIP preview.'
        Write-ZipGuardLine '     1. Close this window.'
        Write-ZipGuardLine '     2. Right-click kb-rag-agent-windows-x86_64.zip -> click "Extract All...".'
        Write-ZipGuardLine '     3. Open the extracted folder and double-click Start-KB-RAG-Agent.cmd.'
        Write-ZipGuardLine ''
        Write-ZipGuardLine '[中文] 未在 install-windows.ps1 同目录下找到 kb-rag-agent.exe。'
        Write-ZipGuardLine '     您可能正在未解压的 ZIP 压缩包预览窗口中直接运行脚本。'
        Write-ZipGuardLine '     1. 关闭此窗口。'
        Write-ZipGuardLine '     2. 右键点击 kb-rag-agent-windows-x86_64.zip -> 选择「全部解压缩...」。'
        Write-ZipGuardLine '     3. 打开解压后的文件夹，再双击运行 Start-KB-RAG-Agent.cmd。'
        Write-ZipGuardLine ''
        if ($null -ne $utf8Out) {
            $utf8Out.Flush()
        }
        if ($IsInteractive -and ($env:KB_RAG_NO_PAUSE -ne '1') -and (-not [Console]::IsInputRedirected)) {
            try {
                [void](Read-Host 'Press Enter to close / 按回车键关闭')
            } catch {
                # Non-interactive host without console input.
            }
        }
        exit 1
    }
}

# 2. Resolve & validate Server URL (defaults to https://kb-rag.syzroy.com unless -Server or -AskServer is given)
if ($AskServer) {
    $promptDefault = if (Test-ValidServerUrl $Server) { $Server.Trim().TrimEnd('/') } else { $DefaultServer }
    $enteredServer = (Read-Host "KB-RAG Server URL [Press Enter for $promptDefault]").Trim()
    $Server = if ([string]::IsNullOrWhiteSpace($enteredServer)) { $promptDefault } else { $enteredServer }
}
while (-not (Test-ValidServerUrl $Server)) {
    if (-not [string]::IsNullOrWhiteSpace($Server)) {
        Write-Host 'Invalid Server URL. Expected https://kb-rag.syzroy.com (or http://127.0.0.1:8000 for local testing).' -ForegroundColor Yellow
    }
    if (-not $IsInteractive) {
        throw 'Invalid -Server parameter. Must be an absolute http:// or https:// URL.'
    }
    $enteredServer = (Read-Host "KB-RAG Server URL [Press Enter for $DefaultServer]").Trim()
    $Server = if ([string]::IsNullOrWhiteSpace($enteredServer)) { $DefaultServer } else { $enteredServer }
}
$Server = $Server.Trim().TrimEnd('/')
if (-not $AskServer -and $IsInteractive) {
    Write-Host "  Server: $Server (auto-configured; override with -Server '...' or -AskServer)" -ForegroundColor DarkGray
    Write-Host ''
}

# 3. Collect & validate Agent Token (never printed to stdout/logs)
while (-not (Test-ValidAgentToken $Token)) {
    if (-not [string]::IsNullOrWhiteSpace($Token)) {
        Write-Host 'Invalid token. Copy the full one-time token starting with kbr_live_ from the KB-RAG web UI.' -ForegroundColor Yellow
    }
    if (-not $IsInteractive) {
        throw 'Invalid -Token parameter. Expected a non-empty kbr_live_... token.'
    }
    $secureToken = Read-Host 'Step 1/3 - Paste Agent Token (kbr_live_..., input hidden)' -AsSecureString
    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureToken)
    try {
        $Token = ([System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)).Trim()
    } finally {
        if ($bstr -ne [IntPtr]::Zero) {
            [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
    }
}
$Token = $Token.Trim()

# 4. Collect & validate Vault Folder (reuse existing config.json when re-linking, or show foreground folder picker)
if ([string]::IsNullOrWhiteSpace($VaultPath) -and (-not [string]::IsNullOrWhiteSpace($ExistingVaultPath))) {
    if ($IsInteractive) {
        Write-Host "Step 2/3 - Existing notes folder found: $ExistingVaultPath" -ForegroundColor Green
        $keepReply = (Read-Host '  Press Enter to keep this folder, or type a new path / "c" to browse').Trim().Trim('"')
        if ([string]::IsNullOrWhiteSpace($keepReply)) {
            $VaultPath = $ExistingVaultPath
            $ReuseExistingMounts = $true
        } elseif ($keepReply -notin @('c', 'C', 'choose', 'browse')) {
            $VaultPath = $keepReply
        }
    } else {
        $VaultPath = $ExistingVaultPath
        $ReuseExistingMounts = $true
    }
}
while ([string]::IsNullOrWhiteSpace($VaultPath) -or -not (Test-Path -LiteralPath $VaultPath -PathType Container)) {
    if (-not [string]::IsNullOrWhiteSpace($VaultPath)) {
        Write-Host "Folder not found: '$VaultPath'. Check drive letter or UNC share (e.g. Z:\ObsidianVault or \\nas\obsidian)." -ForegroundColor Yellow
    }
    if (-not $IsInteractive) {
        throw "Invalid -VaultPath '$VaultPath'. Directory does not exist or is not accessible."
    }
    Write-Host 'Step 2/3 - Choose your Obsidian Vault or Markdown folder...' -ForegroundColor White
    $picked = Select-VaultFolderDialog
    if (-not [string]::IsNullOrWhiteSpace($picked)) {
        $VaultPath = $picked.Trim()
        Write-Host "  Selected: $VaultPath" -ForegroundColor Green
    } else {
        $VaultPath = (Read-Host '  Enter Vault folder path (local, mapped Z:\..., or UNC \\nas\share)').Trim().Trim('"')
    }
}

# 4b. Optional Step 3/3: Configure local Agent LLM Relay (stored ONLY in ACL-protected config.json on this PC)
$LlmPresets = @{
    '1'  = @{ id = 'deepseek';         label = 'DeepSeek';                  hint = 'Official API - deepseek-flash';         url = 'https://api.deepseek.com/v1';                              model = 'deepseek-flash';                         reasoningEffort = '';       requiresKey = $true;  usesOAuth = $false }
    '2'  = @{ id = 'bailian-intl';     label = 'Alibaba Bailian (Global)';  hint = 'No data retention - Singapore/Global';  url = 'https://dashscope-intl.aliyuncs.com/compatible-mode/v1';   model = 'qwen-flash';                             reasoningEffort = '';       requiresKey = $true;  usesOAuth = $false }
    '3'  = @{ id = 'bailian-cn';       label = 'Alibaba Bailian (China)';   hint = 'Mainland China - Qwen & DeepSeek';      url = 'https://dashscope.aliyuncs.com/compatible-mode/v1';        model = 'qwen-flash';                             reasoningEffort = '';       requiresKey = $true;  usesOAuth = $false }
    '4'  = @{ id = 'tencent-tokenhub'; label = 'Tencent TokenHub';          hint = 'No data retention - China & Global';    url = 'https://api.lkeap.cloud.tencent.com/v1';                   model = 'deepseek-flash';                         reasoningEffort = '';       requiresKey = $true;  usesOAuth = $false }
    '5'  = @{ id = 'volcano-ark';      label = 'Volcano Engine Ark';        hint = 'Mainland China - High throughput';      url = 'https://ark.cn-beijing.volces.com/api/v3';                 model = 'deepseek-flash';                         reasoningEffort = '';       requiresKey = $true;  usesOAuth = $false }
    '6'  = @{ id = 'openrouter';       label = 'OpenRouter';                hint = 'No data retention option - Global';     url = 'https://openrouter.ai/api/v1';                             model = 'deepseek/deepseek-chat';                 reasoningEffort = '';       requiresKey = $true;  usesOAuth = $false }
    '7'  = @{ id = 'fireworks';        label = 'Fireworks AI';              hint = 'No data retention - US & Europe';       url = 'https://api.fireworks.ai/inference/v1';                    model = 'accounts/fireworks/models/deepseek-v3';  reasoningEffort = '';       requiresKey = $true;  usesOAuth = $false }
    '8'  = @{ id = 'glm';              label = 'Zhipu GLM';                 hint = 'Mainland China - glm-4.7-flash';        url = 'https://open.bigmodel.cn/api/paas/v4';                     model = 'glm-4.7-flash';                          reasoningEffort = '';       requiresKey = $true;  usesOAuth = $false }
    '9'  = @{ id = 'openai';           label = 'OpenAI (API Key)';          hint = 'Official API - Global';                 url = 'https://api.openai.com/v1';                                model = 'gpt-4o-mini';                            reasoningEffort = '';       requiresKey = $true;  usesOAuth = $false }
    '10' = @{ id = 'ollama';           label = 'Ollama (Local PC)';         hint = 'Runs locally - 127.0.0.1';              url = 'http://127.0.0.1:11434/v1';                                model = 'qwen2.5:14b';                            reasoningEffort = '';       requiresKey = $false; usesOAuth = $false }
    '11' = @{ id = 'custom';           label = 'Custom OpenAI URL';         hint = 'vLLM / LM Studio / custom gateway';     url = '';                                                         model = '';                                       reasoningEffort = '';       requiresKey = $false; usesOAuth = $false }
    '12' = @{ id = 'openai-codex';     label = 'ChatGPT (Codex OAuth)';     hint = 'Optional browser/device OAuth login';   url = 'https://chatgpt.com/backend-api/codex';                    model = 'gpt-6.3-astra';                          reasoningEffort = 'medium'; requiresKey = $false; usesOAuth = $true  }
}
$LlmProviderAliases = @{
    'qwen'             = 'bailian-intl'
    'dashscope'        = 'bailian-intl'
    'dashscope-intl'   = 'bailian-intl'
    'bailian_intl'     = 'bailian-intl'
    'bailian_cn'       = 'bailian-cn'
    'dashscope-cn'     = 'bailian-cn'
    'tencent_tokenhub' = 'tencent-tokenhub'
    'tokenhub'         = 'tencent-tokenhub'
    'lkeap'            = 'tencent-tokenhub'
    'volcano_ark'      = 'volcano-ark'
    'volcengine'       = 'volcano-ark'
    'ark'              = 'volcano-ark'
    'fireworks-ai'     = 'fireworks'
    'codex'            = 'openai-codex'
    'chatgpt'          = 'openai-codex'
    'chatgpt-codex'    = 'openai-codex'
    'codex-login'      = 'openai-codex'
    'codex_login'      = 'openai-codex'
    'login-openai'     = 'openai-codex'
    'login_openai'     = 'openai-codex'
    'codex-oauth'      = 'openai-codex'
    'codex_oauth'      = 'openai-codex'
    'openai-oauth'     = 'openai-codex'
    'openai_oauth'     = 'openai-codex'
}
$UseCodexOAuth = $false
$LlmSummaryLabel = ''
if (-not [string]::IsNullOrWhiteSpace($LlmProvider)) {
    $normalizedLlmProv = $LlmProvider.Trim().ToLowerInvariant()
    if ($LlmProviderAliases.ContainsKey($normalizedLlmProv)) {
        $normalizedLlmProv = $LlmProviderAliases[$normalizedLlmProv]
        $LlmProvider = $normalizedLlmProv
    }
    if ($normalizedLlmProv -eq 'openai-codex') {
        $LlmProvider = 'openai-codex'
        $UseCodexOAuth = $true
        $LlmSummaryLabel = 'ChatGPT (Codex OAuth)'
        if ([string]::IsNullOrWhiteSpace($LlmModel)) {
            $LlmModel = 'gpt-6.3-astra'
        }
        if ([string]::IsNullOrWhiteSpace($LlmReasoningEffort)) {
            $LlmReasoningEffort = 'medium'
        }
    }
}
$ConfigureLlm = (-not $SkipLlm) -and (
    $UseCodexOAuth -or
    (-not [string]::IsNullOrWhiteSpace($LlmProvider)) -or
    (-not [string]::IsNullOrWhiteSpace($LlmBaseUrl)) -or
    (-not [string]::IsNullOrWhiteSpace($LlmApiKey))
)

if ($IsInteractive -and (-not $SkipLlm) -and (-not $ConfigureLlm)) {
    Write-Host ''
    Write-Host 'Step 3/3 (Optional) - Cross-Device Zero-Knowledge LLM Relay:' -ForegroundColor White
    if (-not [string]::IsNullOrWhiteSpace($ExistingLlmSummary)) {
        Write-Host "  Current saved LLM Relay: $ExistingLlmSummary (press Enter to keep it)." -ForegroundColor Green
    }
    Write-Host '  Enter an LLM API key once here (or configure local Ollama / optional ChatGPT Codex OAuth)' -ForegroundColor DarkGray
    Write-Host '  so your phone, iPad & all browsers chat automatically. Credentials stay strictly on this PC.' -ForegroundColor DarkGray
    Write-Host '  Standard BYOK API keys & local models (recommended):' -ForegroundColor White
    foreach ($key in @('1','2','3','4','5','6','7','8','9','10','11')) {
        $p = $LlmPresets[$key]
        Write-Host ("  [{0,2}] {1,-26} - {2}" -f $key, $p.label, $p.hint) -ForegroundColor DarkCyan
    }
    Write-Host '  Optional third-party subscription login:' -ForegroundColor White
    Write-Host '  [12] ChatGPT (Codex OAuth)      - Optional browser/device login under OpenAI Terms of Use' -ForegroundColor Green
    $llmPrompt = if (-not [string]::IsNullOrWhiteSpace($ExistingLlmSummary)) {
        "  Type a number (1-12, e.g. 12 for ChatGPT Codex login) and press Enter [Enter to keep $ExistingLlmSummary]"
    } else {
        '  Type a number (1-12, e.g. 12 for ChatGPT Codex login) and press Enter [Enter to skip]'
    }
    $chosenPreset = $null
    while ($true) {
        $llmChoice = (Read-Host $llmPrompt).Trim()
        if ([string]::IsNullOrWhiteSpace($llmChoice)) {
            break
        }
        $normalizedChoice = $llmChoice.Trim().TrimStart('[').TrimEnd(']', '.', ')', ':').Trim()
        $choiceLower = $normalizedChoice.ToLowerInvariant()
        if ($LlmProviderAliases.ContainsKey($choiceLower)) {
            $choiceLower = $LlmProviderAliases[$choiceLower]
        }
        if ($LlmPresets.ContainsKey($normalizedChoice)) {
            $chosenPreset = $LlmPresets[$normalizedChoice]
            break
        }
        foreach ($entry in $LlmPresets.Values) {
            if ($entry.id -eq $choiceLower) {
                $chosenPreset = $entry
                break
            }
        }
        if ($null -ne $chosenPreset) {
            break
        }
        Write-Host "  Unrecognized selection '$llmChoice'. Type a number 1-12 (for example: 12) and press Enter, or press Enter to skip." -ForegroundColor Yellow
    }
    if ($null -ne $chosenPreset) {

        $LlmProvider = $chosenPreset.id
        $LlmSummaryLabel = $chosenPreset.label

        if ($chosenPreset.usesOAuth) {
            $UseCodexOAuth = $true
            $enteredModel = (Read-Host "  Codex Model ID [Enter for $($chosenPreset.model), or e.g. gpt-5.4]").Trim()
            $LlmModel = if ([string]::IsNullOrWhiteSpace($enteredModel)) { $chosenPreset.model } else { $enteredModel }
            $enteredEffort = (Read-Host "  Reasoning Effort [low/medium/high/xhigh, Enter for $($chosenPreset.reasoningEffort)]").Trim().ToLowerInvariant()
            $LlmReasoningEffort = if ([string]::IsNullOrWhiteSpace($enteredEffort)) { $chosenPreset.reasoningEffort } else { $enteredEffort }
            $ConfigureLlm = $true
        } else {
            if ([string]::IsNullOrWhiteSpace($chosenPreset.url)) {
                $LlmBaseUrl = (Read-Host '  OpenAI-compatible Base URL (e.g. https://api.deepseek.com/v1 or http://127.0.0.1:11434/v1)').Trim()
            } else {
                $enteredUrl = (Read-Host "  Base URL [Enter for $($chosenPreset.url)]").Trim()
                $LlmBaseUrl = if ([string]::IsNullOrWhiteSpace($enteredUrl)) { $chosenPreset.url } else { $enteredUrl }
            }

            if ([string]::IsNullOrWhiteSpace($chosenPreset.model)) {
                $LlmModel = (Read-Host '  Model ID (e.g. deepseek-flash, qwen2.5:14b)').Trim()
            } else {
                $enteredModel = (Read-Host "  Model ID [Enter for $($chosenPreset.model)]").Trim()
                $LlmModel = if ([string]::IsNullOrWhiteSpace($enteredModel)) { $chosenPreset.model } else { $enteredModel }
            }

            $keyPrompt = if ($chosenPreset.requiresKey) {
                "  Paste $($chosenPreset.label) API Key (input hidden)"
            } else {
                "  API Key (input hidden; press Enter if local endpoint needs no key)"
            }
            $secureLlmKey = Read-Host $keyPrompt -AsSecureString
            $llmBstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureLlmKey)
            try {
                $LlmApiKey = ([System.Runtime.InteropServices.Marshal]::PtrToStringAuto($llmBstr)).Trim()
            } finally {
                if ($llmBstr -ne [IntPtr]::Zero) {
                    [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($llmBstr)
                }
            }

            if ((-not [string]::IsNullOrWhiteSpace($LlmBaseUrl)) -and (-not [string]::IsNullOrWhiteSpace($LlmModel))) {
                if ($chosenPreset.requiresKey -and [string]::IsNullOrWhiteSpace($LlmApiKey)) {
                    Write-Host '  No API key entered — skipping Agent LLM Relay (you can run kb-rag-agent configure-llm later).' -ForegroundColor Yellow
                    $ConfigureLlm = $false
                } else {
                    $ConfigureLlm = $true
                }
            } else {
                Write-Host '  Incomplete LLM settings — skipping Agent LLM Relay (you can run kb-rag-agent configure-llm later).' -ForegroundColor Yellow
                $ConfigureLlm = $false
            }
        }
    }
}

# 5. Ask interactive preferences for auto-start and immediate start
if ($IsInteractive) {
    if (-not $PSBoundParameters.ContainsKey('InstallAutoStart')) {
        $autoReply = (Read-Host 'Auto-start kb-rag-agent automatically when you sign in to Windows? [Y/n]').Trim()
        if ([string]::IsNullOrWhiteSpace($autoReply) -or $autoReply -match '^(y|yes)$') {
            $InstallAutoStart = $true
        }
    }
    if (-not $PSBoundParameters.ContainsKey('RunNow')) {
        $runReply = (Read-Host 'Start kb-rag-agent now in the background? [Y/n]').Trim()
        if ([string]::IsNullOrWhiteSpace($runReply) -or $runReply -match '^(y|yes)$') {
            $RunNow = $true
        }
    }
}

# 6. Stop any currently running supervisor and kb-rag-agent before updating binary/config
Stop-ExistingSupervisorAndAgent

# 7. Install binary and helper scripts into per-user LocalAppData folder
New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
New-Item -ItemType Directory -Path $LogDir -Force | Out-Null

if ((Resolve-Path -LiteralPath $SourceExe).Path -ne (Join-Path (Resolve-Path -LiteralPath $InstallDir).Path 'kb-rag-agent.exe')) {
    Copy-Item -LiteralPath $SourceExe -Destination $InstalledExe -Force
}
foreach ($helperName in @('install-windows.ps1', 'Start-KB-RAG-Agent.cmd', 'uninstall-windows.ps1')) {
    $helperSrc = Join-Path $ScriptDir $helperName
    if ((Test-Path -LiteralPath $helperSrc -PathType Leaf) -and ((Split-Path -Parent $helperSrc) -ne $InstallDir)) {
        Copy-Item -LiteralPath $helperSrc -Destination (Join-Path $InstallDir $helperName) -Force
    }
}
Add-DirToUserPath -DirPath $InstallDir

# 8. Link vault via kb-rag-agent.exe using environment variable so token never appears in CLI args/logs
Write-Host ''
Write-Host 'Linking vault configuration...' -ForegroundColor White
$prevEnvToken = $env:KB_RAG_TOKEN
try {
    $env:KB_RAG_TOKEN = $Token
    $linkArgs = @('--config', $ConfigPath, 'link', '--server', $Server)
    if (-not ($ReuseExistingMounts -and $ExistingHasMultiMounts)) {
        $linkArgs += @('--path', $VaultPath)
    }
    & $InstalledExe @linkArgs
    if ($LASTEXITCODE -ne 0) {
        throw "kb-rag-agent link failed with exit code $LASTEXITCODE."
    }
} finally {
    if ($null -eq $prevEnvToken) {
        Remove-Item Env:KB_RAG_TOKEN -ErrorAction SilentlyContinue
    } else {
        $env:KB_RAG_TOKEN = $prevEnvToken
    }
    $Token = ''
}

if (Test-Path -LiteralPath $ConfigPath -PathType Leaf) {
    Protect-ConfigFileAcl -Path $ConfigPath
}

# 8b. Optionally sign in with ChatGPT (Codex OAuth) or save local Agent LLM Relay config
if ($ConfigureLlm) {
    if ($UseCodexOAuth) {
        Write-Host 'Signing in with ChatGPT (Codex OAuth — tokens stay strictly on this PC)...' -ForegroundColor White
        $oauthArgs = @('--config', $ConfigPath, 'login-openai')
        if (-not [string]::IsNullOrWhiteSpace($LlmModel)) {
            $oauthArgs += @('--model', $LlmModel.Trim())
        }
        if (-not [string]::IsNullOrWhiteSpace($LlmReasoningEffort)) {
            $oauthArgs += @('--reasoning-effort', $LlmReasoningEffort.Trim())
        }
        if (-not [string]::IsNullOrWhiteSpace($LlmBaseUrl)) {
            $oauthArgs += @('--base-url', $LlmBaseUrl.Trim())
        }
        if ($DeviceOAuth) {
            $oauthArgs += '--device'
        }
        if ($ManualOAuth) {
            $oauthArgs += '--manual'
        }
        & $InstalledExe @oauthArgs
        if ($LASTEXITCODE -ne 0) {
            if (-not $IsInteractive) {
                throw "kb-rag-agent login-openai failed with exit code $LASTEXITCODE."
            }
            Write-Warning "ChatGPT (Codex OAuth) sign-in did not finish (exit code $LASTEXITCODE). Continuing to start kb-rag-agent so your vault comes online — run '`"$InstalledExe`" login-openai --device' anytime later (hot-reloads automatically)."
            $ConfigureLlm = $false
            $global:LASTEXITCODE = 0
        }
    } else {
        Write-Host 'Saving local Agent LLM Relay configuration (key stays strictly on this PC)...' -ForegroundColor White
        $prevEnvLlmKey = $env:KB_RAG_AGENT_LLM_API_KEY
        try {
            $llmArgs = @('--config', $ConfigPath, 'configure-llm')
            if (-not [string]::IsNullOrWhiteSpace($LlmProvider)) {
                $llmArgs += @('--provider', $LlmProvider.Trim())
            }
            if (-not [string]::IsNullOrWhiteSpace($LlmBaseUrl)) {
                $llmArgs += @('--base-url', $LlmBaseUrl.Trim())
            }
            if (-not [string]::IsNullOrWhiteSpace($LlmModel)) {
                $llmArgs += @('--model', $LlmModel.Trim())
            }
            if (-not [string]::IsNullOrWhiteSpace($LlmApiKey)) {
                $env:KB_RAG_AGENT_LLM_API_KEY = $LlmApiKey.Trim()
            } else {
                Remove-Item Env:KB_RAG_AGENT_LLM_API_KEY -ErrorAction SilentlyContinue
            }
            & $InstalledExe @llmArgs
            if ($LASTEXITCODE -ne 0) {
                if (-not $IsInteractive) {
                    throw "kb-rag-agent configure-llm failed with exit code $LASTEXITCODE."
                }
                Write-Warning "Local Agent LLM Relay configuration did not finish (exit code $LASTEXITCODE). Continuing to start kb-rag-agent — run '`"$InstalledExe`" configure-llm' anytime later."
                $ConfigureLlm = $false
                $global:LASTEXITCODE = 0
            }
        } finally {
            if ($null -eq $prevEnvLlmKey) {
                Remove-Item Env:KB_RAG_AGENT_LLM_API_KEY -ErrorAction SilentlyContinue
            } else {
                $env:KB_RAG_AGENT_LLM_API_KEY = $prevEnvLlmKey
            }
            $LlmApiKey = ''
        }
    }

    if (Test-Path -LiteralPath $ConfigPath -PathType Leaf) {
        Protect-ConfigFileAcl -Path $ConfigPath
    }
}

Write-HiddenRunnerScript -ExePath $InstalledExe -CfgPath $ConfigPath -LogPath $LogFile

# 9. Optionally register per-user logon auto-start (no Admin/UAC required)
$autoStartMethod = ''
if ($InstallAutoStart) {
    $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    $actionArgs = "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$RunnerScript`""
    Write-Host "Registering per-user logon startup '$TaskName' for $currentUser (no Administrator prompt required)..." -ForegroundColor White

    try {
        $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $actionArgs -WorkingDirectory $InstallDir
        $trigger = New-ScheduledTaskTrigger -AtLogOn -User $currentUser
        $principal = New-ScheduledTaskPrincipal -UserId $currentUser -LogonType Interactive -RunLevel Limited
        $settings = New-ScheduledTaskSettingsSet `
            -AllowStartIfOnBatteries `
            -DontStopIfGoingOnBatteries `
            -ExecutionTimeLimit ([TimeSpan]::Zero) `
            -RestartCount 3 `
            -RestartInterval (New-TimeSpan -Minutes 1) `
            -MultipleInstances IgnoreNew

        $existingTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        if ($existingTask) {
            Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        }
        Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'KB-RAG Zero-Retention Live Tunnel Agent' -ErrorAction Stop | Out-Null
        $autoStartMethod = 'ScheduledTask'
        Write-Host "  Scheduled task '$TaskName' registered for $currentUser." -ForegroundColor Green
    } catch {
        # Standard non-elevated Windows accounts may be denied TASK_TRIGGER_LOGON (0x80070005).
        # Fall back cleanly to the standard per-user HKCU Run key (zero UAC required).
        Write-Host "  Task Scheduler logon trigger unavailable without elevation ($($_.Exception.Message)); falling back to HKCU Run key..." -ForegroundColor DarkYellow
        $runKeyPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
        if (-not (Test-Path -LiteralPath $runKeyPath)) {
            New-Item -Path $runKeyPath -Force | Out-Null
        }
        $runCommand = "powershell.exe $actionArgs"
        Set-ItemProperty -Path $runKeyPath -Name $TaskName -Value $runCommand
        $autoStartMethod = 'HKCURun'
        Write-Host "  Registered per-user HKCU Run startup entry '$TaskName'." -ForegroundColor Green
    }
}

# 10. Optionally start agent now in background
if ($RunNow) {
    Write-Host 'Starting kb-rag-agent in the background...' -ForegroundColor White
    $startedViaTask = $false
    if ($autoStartMethod -eq 'ScheduledTask') {
        try {
            Start-ScheduledTask -TaskName $TaskName -ErrorAction Stop
            Start-Sleep -Seconds 2
            $proc = Get-Process -Name 'kb-rag-agent' -ErrorAction SilentlyContinue | Select-Object -First 1
            $supRunning = $false
            if (-not $proc) {
                try {
                    $supMatch = Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" -ErrorAction SilentlyContinue |
                        Where-Object { $_.CommandLine -and $_.CommandLine -like "*$RunnerScript*" } |
                        Select-Object -First 1
                    $supRunning = ($null -ne $supMatch)
                } catch {
                    $supRunning = $false
                }
            }
            if ($proc -or $supRunning) {
                $startedViaTask = $true
            } else {
                Write-Host "  Scheduled Task '$TaskName' did not spawn in this session; launching background runner directly..." -ForegroundColor DarkYellow
            }
        } catch {
            Write-Host "  Could not start Scheduled Task '$TaskName' immediately ($($_.Exception.Message)); launching background runner directly..." -ForegroundColor DarkYellow
        }
    }
    if (-not $startedViaTask) {
        Start-Process -FilePath 'powershell.exe' `
            -ArgumentList @('-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-ExecutionPolicy', 'Bypass', '-File', $RunnerScript) `
            -WorkingDirectory $InstallDir `
            -WindowStyle Hidden
        Start-Sleep -Seconds 2
    }
    $proc = Get-Process -Name 'kb-rag-agent' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($proc) {
        Write-Host "  kb-rag-agent is running (PID $($proc.Id))." -ForegroundColor Green
    } else {
        Write-Host "  kb-rag-agent is starting. Check logs if it does not appear online shortly." -ForegroundColor Yellow
    }
}

Write-Host ''
Write-Host '============================================================' -ForegroundColor Green
Write-Host '  Setup Complete!' -ForegroundColor Green
Write-Host '============================================================' -ForegroundColor Green
Write-Host "  Server:   $Server"
Write-Host "  Vault:    $VaultPath"
Write-Host "  Binary:   $InstalledExe"
Write-Host "  Config:   $ConfigPath"
Write-Host "  Logs:     $LogFile"
if ($ConfigureLlm) {
    $displayLlm = if ([string]::IsNullOrWhiteSpace($LlmSummaryLabel)) { $LlmProvider } else { $LlmSummaryLabel }
    $effortNote = if ($UseCodexOAuth -and (-not [string]::IsNullOrWhiteSpace($LlmReasoningEffort))) { ", reasoning: $($LlmReasoningEffort.Trim())" } else { '' }
    Write-Host "  LLM Relay: $displayLlm ($LlmModel$effortNote) — active across phone, iPad & all browsers" -ForegroundColor Green
} elseif (-not [string]::IsNullOrWhiteSpace($ExistingLlmSummary)) {
    Write-Host "  LLM Relay: $ExistingLlmSummary (preserved from existing config)" -ForegroundColor Green
} else {
    Write-Host '  LLM Relay: Not configured (use browser Model Settings or run configure-llm later)' -ForegroundColor DarkGray
}
if ($autoStartMethod -eq 'ScheduledTask') {
    Write-Host "  Startup:  Windows Scheduled Task '$TaskName' (AtLogOn, current user)"
} elseif ($autoStartMethod -eq 'HKCURun') {
    Write-Host "  Startup:  Per-user Windows Run key (HKCU\...\Run\$TaskName)"
}
Write-Host ''
Write-Host "Return to your KB-RAG web workspace — your vault will show 'Online' within a few seconds." -ForegroundColor Cyan
Write-Host "To uninstall later, run: powershell -ExecutionPolicy Bypass -File `"$InstallDir\uninstall-windows.ps1`"" -ForegroundColor DarkGray
Write-Host ''
$global:LASTEXITCODE = 0
