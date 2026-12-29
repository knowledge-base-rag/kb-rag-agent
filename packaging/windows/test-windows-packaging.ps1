<#
.SYNOPSIS
    Offline syntax and behavioral test suite for Windows packaging scripts.
.DESCRIPTION
    Runs under both Windows PowerShell 5.1 (powershell.exe) and PowerShell 7 (pwsh)
    in CI without external network access. Verifies:
      1. AST syntax of all packaging/windows/*.ps1 scripts.
      2. File encoding invariants (no BOM on .cmd/.ps1 bootstrap, UTF-8 BOM on install-windows.ps1).
      3. bootstrap.ps1 SHA-256 verification (valid, mismatch abort before extract, missing entry abort).
      4. bootstrap.ps1 parameter forwarding via both direct -File and one-liner `iex "& { $(...) } ..."`.
      5. bootstrap.ps1 HTTPS enforcement (rejects non-loopback HTTP) and temp directory cleanup in finally.
      6. Start-KB-RAG-Agent.cmd and install-windows.ps1 bilingual EN/ZH Extract All guard for unextracted ZIP previews.
      7. When -AgentExe is supplied, live end-to-end Windows install, launch, loopback tunnel/heartbeat, ACL,
         startup registration, and uninstall tests for both bootstrap.ps1 and Start-KB-RAG-Agent.cmd.
#>
[CmdletBinding()]
param(
    [Parameter()]
    [string]$AgentExe = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$BootstrapPath = Join-Path $ScriptDir 'bootstrap.ps1'
$InstallPath = Join-Path $ScriptDir 'install-windows.ps1'
$UninstallPath = Join-Path $ScriptDir 'uninstall-windows.ps1'
$StartCmdPath = Join-Path $ScriptDir 'Start-KB-RAG-Agent.cmd'
$ReadmePath = Join-Path $ScriptDir 'README-Windows.txt'
$SelfPath = Join-Path $ScriptDir 'test-windows-packaging.ps1'

$ResolvedAgentExe = ''
if (-not [string]::IsNullOrWhiteSpace($AgentExe)) {
    if (-not (Test-Path -LiteralPath $AgentExe -PathType Leaf)) {
        throw "Specified -AgentExe does not exist: '$AgentExe'"
    }
    $ResolvedAgentExe = (Resolve-Path -LiteralPath $AgentExe).Path
}

# Construct expected Chinese text via Unicode code points so this test file stays pure ASCII on all locales.
$ZhExtractAll = -join [char[]]@(0x5168, 0x90E8, 0x89E3, 0x538B, 0x7F29) # Chinese Extract All

function Assert-True {
    param(
        [bool]$Condition,
        [string]$Message
    )
    if (-not $Condition) {
        throw "ASSERTION FAILED: $Message"
    }
}

function Invoke-ProcessCapture {
    param(
        [Parameter(Mandatory = $true)]
        [string]$FileName,

        [Parameter(Mandatory = $true)]
        [string]$Arguments,

        [hashtable]$ExtraEnv = @{},

        [int]$TimeoutMs = 60000
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FileName
    $psi.Arguments = $Arguments
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8

    foreach ($k in $ExtraEnv.Keys) {
        $psi.EnvironmentVariables[$k] = [string]$ExtraEnv[$k]
    }

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    [void]$proc.Start()
    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()
    if (-not $proc.WaitForExit($TimeoutMs)) {
        try { $proc.Kill() } catch {}
        throw "Process timed out after ${TimeoutMs}ms: $FileName $Arguments"
    }
    [void]$stdoutTask.Wait(5000)
    [void]$stderrTask.Wait(5000)
    $stdOut = if ($stdoutTask.IsCompleted) { $stdoutTask.Result } else { '' }
    $stdErr = if ($stderrTask.IsCompleted) { $stderrTask.Result } else { '' }
    return [PSCustomObject]@{
        ExitCode = $proc.ExitCode
        StdOut   = $stdOut
        StdErr   = $stdErr
    }
}

function Get-BootstrapTempDirCount {
    $tmp = [System.IO.Path]::GetTempPath()
    return [int](@(Get-ChildItem -LiteralPath $tmp -Directory -Filter 'kb-rag-agent-bootstrap-*' -ErrorAction SilentlyContinue).Count)
}

function Get-DirectoryFileHashes {
    param(
        [Parameter(Mandatory = $true)]
        [string]$RootDir
    )
    $map = @{}
    $prefix = $RootDir.TrimEnd('\') + '\'
    $files = @(Get-ChildItem -LiteralPath $RootDir -Recurse -File | Sort-Object FullName)
    foreach ($f in $files) {
        $rel = if ($f.FullName.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
            $f.FullName.Substring($prefix.Length)
        } else {
            $f.Name
        }
        $map[$rel] = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    return $map
}

function Assert-VaultUntouched {
    param(
        [Parameter(Mandatory = $true)]
        [string]$VaultDir,

        [Parameter(Mandatory = $true)]
        [hashtable]$ExpectedHashes,

        [Parameter(Mandatory = $true)]
        [string]$Label
    )
    Assert-True (Test-Path -LiteralPath $VaultDir -PathType Container) "${Label}: vault directory missing after uninstall."
    $actual = Get-DirectoryFileHashes -RootDir $VaultDir
    Assert-True ($actual.Count -eq $ExpectedHashes.Count) "${Label}: vault file count changed (expected $($ExpectedHashes.Count), got $($actual.Count))."
    foreach ($k in $ExpectedHashes.Keys) {
        Assert-True ($actual.ContainsKey($k)) "${Label}: vault file '$k' missing after uninstall."
        Assert-True ($actual[$k] -ceq $ExpectedHashes[$k]) "${Label}: vault file '$k' content hash changed after uninstall."
    }
}

function Test-UserPathContainsDir {
    param(
        [Parameter(Mandatory = $true)]
        [string]$DirPath
    )
    $normalized = $DirPath.TrimEnd('\')
    $currentUserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if ([string]::IsNullOrWhiteSpace($currentUserPath)) {
        return $false
    }
    foreach ($entry in @($currentUserPath.Split(';') | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })) {
        if ($entry.Trim().TrimEnd('\').Equals($normalized, [System.StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
    }
    return $false
}

function Assert-OwnerOnlyConfigAcl {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ConfigPath,

        [Parameter(Mandatory = $true)]
        [string]$Label,

        [string]$ContextOutput = ''
    )
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $currentSid = $identity.User.Value
    $currentName = $identity.Name
    $parentDir = Split-Path -Parent $ConfigPath

    $icaclsRes = Invoke-ProcessCapture -FileName 'icacls.exe' -Arguments "`"$ConfigPath`"" -TimeoutMs 15000
    $icaclsOut = ($icaclsRes.StdOut + "`n" + $icaclsRes.StdErr).Trim()
    $dirIcaclsRes = Invoke-ProcessCapture -FileName 'icacls.exe' -Arguments "`"$parentDir`"" -TimeoutMs 15000
    $dirIcaclsOut = ($dirIcaclsRes.StdOut + "`n" + $dirIcaclsRes.StdErr).Trim()
    $diagSuffix = "`n[icacls config.json (exit=$($icaclsRes.ExitCode))]`n$icaclsOut`n[icacls config dir (exit=$($dirIcaclsRes.ExitCode))]`n$dirIcaclsOut"
    if (-not [string]::IsNullOrWhiteSpace($ContextOutput)) {
        $diagSuffix += "`n[installer output]`n$($ContextOutput.Trim())"
    }

    $acl = Get-Acl -LiteralPath $ConfigPath
    Assert-True $acl.AreAccessRulesProtected "${Label}: config.json must disable inherited NTFS ACLs.${diagSuffix}"
    $rules = @($acl.Access)
    Assert-True ($rules.Count -ge 1) "${Label}: config.json must have at least one owner ACE.${diagSuffix}"
    foreach ($rule in $rules) {
        $sid = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
        Assert-True ($sid -ceq $currentSid) "${Label}: unexpected non-owner ACE on config.json: $($rule.IdentityReference) ($sid != $currentSid).${diagSuffix}"
    }

    Assert-True ($icaclsRes.ExitCode -eq 0) "${Label}: icacls failed with exit code $($icaclsRes.ExitCode).${diagSuffix}"
    Assert-True ($icaclsOut -match [regex]::Escape($env:USERNAME)) "${Label}: icacls output did not list current user '$currentName'.${diagSuffix}"
    Assert-True ($icaclsOut -notmatch '(?i)(BUILTIN\\Users|Everyone|Authenticated Users)') "${Label}: icacls output grants broad/world read permission on config.json.${diagSuffix}"

    $dirAcl = Get-Acl -LiteralPath $parentDir
    Assert-True $dirAcl.AreAccessRulesProtected "${Label}: config parent directory must disable inherited NTFS ACLs.${diagSuffix}"
    $dirRules = @($dirAcl.Access)
    Assert-True ($dirRules.Count -ge 1) "${Label}: config parent directory must have at least one owner ACE.${diagSuffix}"
    foreach ($rule in $dirRules) {
        $sid = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
        Assert-True ($sid -ceq $currentSid) "${Label}: unexpected non-owner ACE on config directory: $($rule.IdentityReference) ($sid != $currentSid).${diagSuffix}"
    }
}

function Assert-LiveInstallState {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Label,

        [Parameter(Mandatory = $true)]
        [string]$InstallDir,

        [Parameter(Mandatory = $true)]
        [string]$ConfigPath,

        [Parameter(Mandatory = $true)]
        [string]$TaskName,

        [Parameter(Mandatory = $true)]
        [string]$Token,

        [Parameter(Mandatory = $true)]
        [string]$MarkerFile,

        [Parameter(Mandatory = $true)]
        [string]$ExpectedExeHash,

        [Parameter(Mandatory = $true)]
        [string]$ExpectedServerUrl,

        [Parameter(Mandatory = $true)]
        [object]$ApiQueue,

        [Parameter(Mandatory = $true)]
        [string]$RunId,

        [string]$ContextOutput = ''
    )
    $installedExe = Join-Path $InstallDir 'kb-rag-agent.exe'
    $runnerScript = Join-Path $InstallDir 'run-agent-hidden.ps1'

    foreach ($expectedFile in @('kb-rag-agent.exe', 'install-windows.ps1', 'Start-KB-RAG-Agent.cmd', 'uninstall-windows.ps1', 'run-agent-hidden.ps1')) {
        $p = Join-Path $InstallDir $expectedFile
        Assert-True (Test-Path -LiteralPath $p -PathType Leaf) "${Label}: expected installed file '$p' to exist."
    }

    $actualExeHash = (Get-FileHash -LiteralPath $installedExe -Algorithm SHA256).Hash.ToLowerInvariant()
    Assert-True ($actualExeHash -ceq $ExpectedExeHash) "${Label}: installed kb-rag-agent.exe SHA-256 mismatch."

    $verRes = Invoke-ProcessCapture -FileName $installedExe -Arguments '--version' -TimeoutMs 15000
    $verOut = ($verRes.StdOut + "`n" + $verRes.StdErr).Trim()
    Assert-True ($verRes.ExitCode -eq 0) "${Label}: installed kb-rag-agent.exe --version exited with $($verRes.ExitCode). Output: $verOut"
    Assert-True ($verOut -match 'kb-rag-agent') "${Label}: unexpected --version output: '$verOut'."

    Assert-True (Test-Path -LiteralPath $ConfigPath -PathType Leaf) "${Label}: config.json not created at '$ConfigPath'."
    $cfgJson = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
    Assert-True ([string]$cfgJson.server -ceq $ExpectedServerUrl) "${Label}: expected config.json server '$ExpectedServerUrl', got '$($cfgJson.server)'."
    Assert-True ([string]$cfgJson.token -ceq $Token) "${Label}: config.json token did not match expected token."
    $cfgVaultPath = [string]$cfgJson.vault_path
    Assert-True (-not [string]::IsNullOrWhiteSpace($cfgVaultPath)) "${Label}: config.json vault_path is empty."
    Assert-True (Test-Path -LiteralPath (Join-Path $cfgVaultPath $MarkerFile) -PathType Leaf) "${Label}: config.json vault_path '$cfgVaultPath' does not resolve to synthetic vault."

    Assert-OwnerOnlyConfigAcl -ConfigPath $ConfigPath -Label $Label -ContextOutput $ContextOutput
    Assert-True (Test-UserPathContainsDir -DirPath $InstallDir) "${Label}: InstallDir '$InstallDir' was not added to per-user PATH."

    $schedTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    $runKeyPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
    $runProp = if (Test-Path -LiteralPath $runKeyPath) {
        Get-ItemProperty -Path $runKeyPath -Name $TaskName -ErrorAction SilentlyContinue
    } else {
        $null
    }
    $hasSchedTask = ($null -ne $schedTask)
    $hasRunKey = ($null -ne $runProp -and $null -ne $runProp.PSObject.Properties[$TaskName])
    Assert-True ($hasSchedTask -or $hasRunKey) "${Label}: neither ScheduledTask '$TaskName' nor HKCU Run fallback was registered."
    if ($hasSchedTask) {
        Assert-True ([string]$schedTask.Principal.RunLevel -ceq 'Limited') "${Label}: ScheduledTask '$TaskName' must use Limited (non-elevated) RunLevel, got '$($schedTask.Principal.RunLevel)'."
        $taskArgs = [string](@($schedTask.Actions)[0].Arguments)
        Assert-True ($taskArgs -match 'run-agent-hidden\.ps1') "${Label}: ScheduledTask '$TaskName' action arguments did not reference run-agent-hidden.ps1: '$taskArgs'."
    }
    if ($hasRunKey) {
        $runVal = [string]$runProp.PSObject.Properties[$TaskName].Value
        Assert-True ($runVal -match 'run-agent-hidden\.ps1') "${Label}: HKCU Run entry '$TaskName' did not reference run-agent-hidden.ps1: '$runVal'."
    }

    $deadline = (Get-Date).AddSeconds(25)
    $agentRunning = $false
    $hasHeartbeat = $false
    $hasTunnel = $false
    $expectedAuth = "Bearer $Token"

    $installLeaf = Split-Path -Leaf $InstallDir
    while ((Get-Date) -lt $deadline) {
        $procs = @(Get-Process -Name 'kb-rag-agent' -ErrorAction SilentlyContinue)
        if ($procs.Count -gt 0) {
            try {
                $cimProcs = @(Get-CimInstance Win32_Process -Filter "Name = 'kb-rag-agent.exe'" -ErrorAction SilentlyContinue)
                $matchedPath = @($cimProcs | Where-Object { $_.ExecutablePath -and $_.ExecutablePath -like "*$RunId*$installLeaf*kb-rag-agent.exe" })
                $agentRunning = ($matchedPath.Count -gt 0) -or ($cimProcs.Count -eq 0)
            } catch {
                $agentRunning = $true
            }
        } else {
            $agentRunning = $false
        }

        $reqs = @($ApiQueue.ToArray())
        $hasHeartbeat = (@($reqs | Where-Object { $_.Method -ceq 'POST' -and $_.Path -ceq '/api/agent/v1/heartbeat' -and $_.Auth -ceq $expectedAuth }).Count -gt 0)
        $hasTunnel = (@($reqs | Where-Object { $_.Method -ceq 'GET' -and $_.Path -ceq '/api/agent/v1/tunnel/events' -and $_.Auth -ceq $expectedAuth }).Count -gt 0)

        if ($agentRunning -and $hasHeartbeat -and $hasTunnel) {
            break
        }
        Start-Sleep -Milliseconds 250
    }

    if (-not ($agentRunning -and $hasHeartbeat -and $hasTunnel)) {
        $logPath = Join-Path $InstallDir 'logs\agent.log'
        $logTail = if (Test-Path -LiteralPath $logPath -PathType Leaf) {
            (Get-Content -LiteralPath $logPath -Tail 40 -ErrorAction SilentlyContinue) -join "`n"
        } else {
            '(no agent.log)'
        }
        $taskDiag = if ($hasSchedTask) {
            try {
                $ti = Get-ScheduledTaskInfo -TaskName $TaskName -ErrorAction SilentlyContinue
                "LastTaskResult=$($ti.LastTaskResult) LastRunTime=$($ti.LastRunTime)"
            } catch {
                '(task info unavailable)'
            }
        } else {
            '(HKCU Run)'
        }
        $reqSummary = (@($ApiQueue.ToArray()) | ForEach-Object { "$($_.Method) $($_.Path)" }) -join ', '
        throw "ASSERTION FAILED: ${Label}: live kb-rag-agent.exe check failed (agentRunning=$agentRunning, hasHeartbeat=$hasHeartbeat, hasTunnel=$hasTunnel, task=$taskDiag, apiRequests=[$reqSummary]). Log tail:`n$logTail"
    }

    Assert-True (Test-Path -LiteralPath $runnerScript -PathType Leaf) "${Label}: expected runner script '$runnerScript'."
}

function Assert-CleanUninstallState {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Label,

        [Parameter(Mandatory = $true)]
        [string]$InstallDir,

        [Parameter(Mandatory = $true)]
        [string]$ConfigDir,

        [Parameter(Mandatory = $true)]
        [string]$TaskName,

        [Parameter(Mandatory = $true)]
        [bool]$ExpectInstallDirRemoved,

        [Parameter(Mandatory = $true)]
        [string]$VaultDir,

        [Parameter(Mandatory = $true)]
        [hashtable]$ExpectedVaultHashes
    )
    $deadline = (Get-Date).AddSeconds(5)
    while ((Get-Date) -lt $deadline) {
        $remainingAgents = @(Get-Process -Name 'kb-rag-agent' -ErrorAction SilentlyContinue)
        if ($remainingAgents.Count -eq 0) {
            break
        }
        Start-Sleep -Milliseconds 200
    }
    Start-Sleep -Milliseconds 600
    $remainingAgentsAfterWait = @(Get-Process -Name 'kb-rag-agent' -ErrorAction SilentlyContinue)
    Assert-True ($remainingAgentsAfterWait.Count -eq 0) "${Label}: kb-rag-agent process still running or respawned after uninstall."

    $remainingSups = @()
    try {
        $remainingSups = @(Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" -ErrorAction SilentlyContinue |
            Where-Object { $_.CommandLine -and $_.CommandLine -like "*$InstallDir*run-agent-hidden.ps1*" })
    } catch {
        $remainingSups = @()
    }
    Assert-True ($remainingSups.Count -eq 0) "${Label}: run-agent-hidden.ps1 supervisor still running after uninstall."

    $schedTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Assert-True ($null -eq $schedTask) "${Label}: ScheduledTask '$TaskName' was not removed by uninstall-windows.ps1."

    $runKeyPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
    $runProp = if (Test-Path -LiteralPath $runKeyPath) {
        Get-ItemProperty -Path $runKeyPath -Name $TaskName -ErrorAction SilentlyContinue
    } else {
        $null
    }
    $hasRunKey = ($null -ne $runProp -and $null -ne $runProp.PSObject.Properties[$TaskName])
    Assert-True (-not $hasRunKey) "${Label}: HKCU Run entry '$TaskName' was not removed by uninstall-windows.ps1."

    Assert-True (-not (Test-Path -LiteralPath (Join-Path $InstallDir 'run-agent-hidden.ps1'))) "${Label}: run-agent-hidden.ps1 still exists after uninstall."
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $InstallDir 'kb-rag-agent.exe'))) "${Label}: kb-rag-agent.exe still exists after uninstall."
    Assert-True (-not (Test-Path -LiteralPath $ConfigDir)) "${Label}: config directory '$ConfigDir' still exists after uninstall."
    if ($ExpectInstallDirRemoved) {
        Assert-True (-not (Test-Path -LiteralPath $InstallDir)) "${Label}: install directory '$InstallDir' was not removed by external uninstall-windows.ps1."
    }
    Assert-True (-not (Test-UserPathContainsDir -DirPath $InstallDir)) "${Label}: InstallDir '$InstallDir' was not removed from per-user PATH."

    Assert-VaultUntouched -VaultDir $VaultDir -ExpectedHashes $ExpectedVaultHashes -Label $Label
}

Write-Host "Running Windows packaging tests under PowerShell $($PSVersionTable.PSVersion) ($($PSVersionTable.PSEdition))..." -ForegroundColor Cyan

# 1. PowerShell AST parser validation
foreach ($script in @($BootstrapPath, $InstallPath, $UninstallPath, $SelfPath)) {
    $tokens = $null
    $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($script, [ref]$tokens, [ref]$errors)
    if (@($errors).Count -gt 0) {
        $msg = ($errors | ForEach-Object { $_.ToString() }) -join '; '
        throw "PowerShell syntax error in ${script}: $msg"
    }
    Write-Host "  [PASS] Syntax OK: $(Split-Path -Leaf $script)" -ForegroundColor Green
}

# 2. Encoding invariants
$cmdBytes = [System.IO.File]::ReadAllBytes($StartCmdPath)
$cmdHasBom = ($cmdBytes.Length -ge 3 -and $cmdBytes[0] -eq 0xEF -and $cmdBytes[1] -eq 0xBB -and $cmdBytes[2] -eq 0xBF)
Assert-True (-not $cmdHasBom) 'Start-KB-RAG-Agent.cmd must NOT have a UTF-8 BOM (cmd.exe fails on BOM).'

$bootstrapBytes = [System.IO.File]::ReadAllBytes($BootstrapPath)
$bootstrapHasBom = ($bootstrapBytes.Length -ge 3 -and $bootstrapBytes[0] -eq 0xEF -and $bootstrapBytes[1] -eq 0xBB -and $bootstrapBytes[2] -eq 0xBF)
Assert-True (-not $bootstrapHasBom) 'bootstrap.ps1 must NOT have a UTF-8 BOM.'
$bootstrapNonAscii = @($bootstrapBytes | Where-Object { $_ -ge 128 }).Count
Assert-True ($bootstrapNonAscii -eq 0) "bootstrap.ps1 must remain pure ASCII for PS 5.1 irm/iex compatibility (found $bootstrapNonAscii non-ASCII bytes)."

$installBytes = [System.IO.File]::ReadAllBytes($InstallPath)
$installHasBom = ($installBytes.Length -ge 3 -and $installBytes[0] -eq 0xEF -and $installBytes[1] -eq 0xBB -and $installBytes[2] -eq 0xBF)
Assert-True $installHasBom 'install-windows.ps1 must keep its UTF-8 BOM so Windows PowerShell 5.1 decodes bilingual ZH text cleanly.'
Write-Host '  [PASS] Encoding invariants OK' -ForegroundColor Green

# 3. Build offline fixture ZIP + SHA256SUMS.txt and start local 127.0.0.1 HttpListener
$runId = [System.Guid]::NewGuid().ToString('N').Substring(0, 8)
$workRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("kb-rag-pkg-test-$runId")
$listener = $null
$serverPs = $null
$serverRunspace = $null
$serverAsync = $null
$prevCaptureEnv = $env:KB_RAG_TEST_CAPTURE_FILE
$createdTaskNames = New-Object 'System.Collections.Generic.List[string]'
$createdInstallDirs = New-Object 'System.Collections.Generic.List[string]'
$apiRequests = New-Object 'System.Collections.Concurrent.ConcurrentQueue[object]'

try {
    New-Item -ItemType Directory -Path $workRoot -Force | Out-Null
    $stageDir = Join-Path $workRoot 'zip-stage'
    New-Item -ItemType Directory -Path $stageDir -Force | Out-Null

    # Dummy binary + stub installer that records every forwarded parameter to JSON
    [System.IO.File]::WriteAllText((Join-Path $stageDir 'kb-rag-agent.exe'), 'dummy-exe', [System.Text.Encoding]::ASCII)
    $stubInstaller = @'
[CmdletBinding()]
param(
    [string]$Server = '',
    [string]$Token = '',
    [string]$VaultPath = '',
    [string]$InstallDir = '',
    [string]$ConfigPath = '',
    [string]$TaskName = '',
    [switch]$InstallAutoStart,
    [switch]$RunNow,
    [switch]$SkipLlm
)
$payload = [ordered]@{
    server           = $Server
    token            = $Token
    vaultPath        = $VaultPath
    installDir       = $InstallDir
    configPath       = $ConfigPath
    taskName         = $TaskName
    installAutoStart = [bool]$InstallAutoStart.IsPresent
    runNow           = [bool]$RunNow.IsPresent
    skipLlm          = [bool]$SkipLlm.IsPresent
    boundKeys        = @($PSBoundParameters.Keys | Sort-Object)
    exeExists        = (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'kb-rag-agent.exe') -PathType Leaf)
} | ConvertTo-Json -Depth 4
[System.IO.File]::WriteAllText($env:KB_RAG_TEST_CAPTURE_FILE, $payload, [System.Text.Encoding]::UTF8)
'@
    [System.IO.File]::WriteAllText((Join-Path $stageDir 'install-windows.ps1'), $stubInstaller, [System.Text.Encoding]::ASCII)

    $validZipPath = Join-Path $workRoot 'kb-rag-agent-windows-x86_64.zip'
    Compress-Archive -Path (Join-Path $stageDir '*') -DestinationPath $validZipPath -Force
    $validZipBytes = [System.IO.File]::ReadAllBytes($validZipPath)
    $validHash = (Get-FileHash -LiteralPath $validZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $wrongHash = if ($validHash.StartsWith('a')) { 'b' + $validHash.Substring(1) } else { 'a' + $validHash.Substring(1) }

    $validSumsBytes = [System.Text.Encoding]::UTF8.GetBytes("0000000000000000000000000000000000000000000000000000000000000000  kb-rag-agent-linux-x86_64.tar.gz`n$validHash  kb-rag-agent-windows-x86_64.zip`n")
    $badSumsBytes = [System.Text.Encoding]::UTF8.GetBytes("$wrongHash  kb-rag-agent-windows-x86_64.zip`n")
    $missingEntrySumsBytes = [System.Text.Encoding]::UTF8.GetBytes("$validHash  kb-rag-agent-linux-x86_64.tar.gz`n")

    # Additional fixture ZIPs for installer exit-code propagation and soft-recovered $LASTEXITCODE reset
    $failStageDir = Join-Path $workRoot 'zip-stage-fail'
    New-Item -ItemType Directory -Path $failStageDir -Force | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $failStageDir 'kb-rag-agent.exe'), 'dummy-exe', [System.Text.Encoding]::ASCII)
    [System.IO.File]::WriteAllText((Join-Path $failStageDir 'install-windows.ps1'), "param([string]`$Server = '', [string]`$Token = '')`nexit 1`n", [System.Text.Encoding]::ASCII)
    $failZipPath = Join-Path $workRoot 'fail.zip'
    Compress-Archive -Path (Join-Path $failStageDir '*') -DestinationPath $failZipPath -Force
    $failZipBytes = [System.IO.File]::ReadAllBytes($failZipPath)
    $failHash = (Get-FileHash -LiteralPath $failZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $failSumsBytes = [System.Text.Encoding]::UTF8.GetBytes("$failHash  kb-rag-agent-windows-x86_64.zip`n")

    $recoverStageDir = Join-Path $workRoot 'zip-stage-recover'
    New-Item -ItemType Directory -Path $recoverStageDir -Force | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $recoverStageDir 'kb-rag-agent.exe'), 'dummy-exe', [System.Text.Encoding]::ASCII)
    $recoverStub = @'
param([string]$Server = '', [string]$Token = '')
& cmd.exe /c 'exit 7'
if ($LASTEXITCODE -ne 7) {
    throw "Expected cmd.exe to set LASTEXITCODE=7, got $LASTEXITCODE"
}
$global:LASTEXITCODE = 0
[System.IO.File]::WriteAllText($env:KB_RAG_TEST_CAPTURE_FILE, 'recovered', [System.Text.Encoding]::ASCII)
$global:LASTEXITCODE = 0
'@
    [System.IO.File]::WriteAllText((Join-Path $recoverStageDir 'install-windows.ps1'), $recoverStub, [System.Text.Encoding]::ASCII)
    $recoverZipPath = Join-Path $workRoot 'recover.zip'
    Compress-Archive -Path (Join-Path $recoverStageDir '*') -DestinationPath $recoverZipPath -Force
    $recoverZipBytes = [System.IO.File]::ReadAllBytes($recoverZipPath)
    $recoverHash = (Get-FileHash -LiteralPath $recoverZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $recoverSumsBytes = [System.Text.Encoding]::UTF8.GetBytes("$recoverHash  kb-rag-agent-windows-x86_64.zip`n")

    $routes = @{
        '/valid/kb-rag-agent-windows-x86_64.zip'         = $validZipBytes
        '/valid/SHA256SUMS.txt'                          = $validSumsBytes
        '/bad-hash/kb-rag-agent-windows-x86_64.zip'      = $validZipBytes
        '/bad-hash/SHA256SUMS.txt'                       = $badSumsBytes
        '/missing-entry/kb-rag-agent-windows-x86_64.zip' = $validZipBytes
        '/missing-entry/SHA256SUMS.txt'                  = $missingEntrySumsBytes
        '/installer-fail/kb-rag-agent-windows-x86_64.zip' = $failZipBytes
        '/installer-fail/SHA256SUMS.txt'                  = $failSumsBytes
        '/installer-recover/kb-rag-agent-windows-x86_64.zip' = $recoverZipBytes
        '/installer-recover/SHA256SUMS.txt'                  = $recoverSumsBytes
    }

    $liveZipPath = ''
    $expectedExeHash = ''
    if (-not [string]::IsNullOrWhiteSpace($ResolvedAgentExe)) {
        $liveStageDir = Join-Path $workRoot 'live-release-stage'
        New-Item -ItemType Directory -Path $liveStageDir -Force | Out-Null
        Copy-Item -LiteralPath $ResolvedAgentExe -Destination (Join-Path $liveStageDir 'kb-rag-agent.exe') -Force
        Copy-Item -LiteralPath $StartCmdPath -Destination (Join-Path $liveStageDir 'Start-KB-RAG-Agent.cmd') -Force
        Copy-Item -LiteralPath $InstallPath -Destination (Join-Path $liveStageDir 'install-windows.ps1') -Force
        Copy-Item -LiteralPath $UninstallPath -Destination (Join-Path $liveStageDir 'uninstall-windows.ps1') -Force
        if (Test-Path -LiteralPath $ReadmePath -PathType Leaf) {
            Copy-Item -LiteralPath $ReadmePath -Destination (Join-Path $liveStageDir 'README-Windows.txt') -Force
        }

        $expectedExeHash = (Get-FileHash -LiteralPath $ResolvedAgentExe -Algorithm SHA256).Hash.ToLowerInvariant()
        $liveZipPath = Join-Path $workRoot 'live-kb-rag-agent-windows-x86_64.zip'
        Compress-Archive -Path (Join-Path $liveStageDir '*') -DestinationPath $liveZipPath -Force
        $liveZipBytes = [System.IO.File]::ReadAllBytes($liveZipPath)
        $liveZipHash = (Get-FileHash -LiteralPath $liveZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
        $liveSumsBytes = [System.Text.Encoding]::UTF8.GetBytes("$liveZipHash  kb-rag-agent-windows-x86_64.zip`n")

        $routes['/live-e2e/kb-rag-agent-windows-x86_64.zip'] = $liveZipBytes
        $routes['/live-e2e/SHA256SUMS.txt'] = $liveSumsBytes
    }

    $tcp = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
    $tcp.Start()
    $port = $tcp.LocalEndpoint.Port
    $tcp.Stop()

    $baseUrl = "http://127.0.0.1:$port"
    $listener = New-Object System.Net.HttpListener
    $listener.Prefixes.Add("$baseUrl/")
    $listener.Start()

    $serverRunspace = [runspacefactory]::CreateRunspace()
    $serverRunspace.Open()
    $serverPs = [powershell]::Create()
    $serverPs.Runspace = $serverRunspace
    [void]$serverPs.AddScript({
        param($HttpListener, $RouteTable, $ApiQueue)
        $hbBody = [System.Text.Encoding]::UTF8.GetBytes('{"ok":true,"vault_id":42,"vault_revision":1}')
        $sseBody = [System.Text.Encoding]::UTF8.GetBytes("event: connected`ndata: {`"vault_id`":42}`n`n")
        while ($HttpListener.IsListening) {
            $ctx = $null
            try {
                $ctx = $HttpListener.GetContext()
            } catch {
                break
            }
            try {
                $path = $ctx.Request.Url.AbsolutePath
                $method = $ctx.Request.HttpMethod
                $auth = [string]$ctx.Request.Headers['Authorization']

                if ($path -ceq '/api/agent/v1/heartbeat' -and $method -ceq 'POST') {
                    try {
                        if ($ctx.Request.HasEntityBody) {
                            $reader = New-Object System.IO.StreamReader($ctx.Request.InputStream, [System.Text.Encoding]::UTF8)
                            [void]$reader.ReadToEnd()
                            $reader.Dispose()
                        }
                    } catch {}
                    $ApiQueue.Enqueue([PSCustomObject]@{
                        Method = $method
                        Path   = $path
                        Auth   = $auth
                    })
                    $ctx.Response.StatusCode = 200
                    $ctx.Response.ContentType = 'application/json'
                    $ctx.Response.ContentLength64 = $hbBody.Length
                    $ctx.Response.OutputStream.Write($hbBody, 0, $hbBody.Length)
                } elseif ($path -ceq '/api/agent/v1/tunnel/events' -and $method -ceq 'GET') {
                    $ApiQueue.Enqueue([PSCustomObject]@{
                        Method = $method
                        Path   = $path
                        Auth   = $auth
                    })
                    $ctx.Response.StatusCode = 200
                    $ctx.Response.ContentType = 'text/event-stream'
                    $ctx.Response.ContentLength64 = $sseBody.Length
                    $ctx.Response.OutputStream.Write($sseBody, 0, $sseBody.Length)
                } elseif ($RouteTable.ContainsKey($path)) {
                    $data = [byte[]]$RouteTable[$path]
                    $ctx.Response.StatusCode = 200
                    $ctx.Response.ContentLength64 = $data.Length
                    $ctx.Response.OutputStream.Write($data, 0, $data.Length)
                } else {
                    $ctx.Response.StatusCode = 404
                }
            } catch {
                # Ignore transient client disconnect during agent teardown.
            } finally {
                if ($null -ne $ctx) {
                    try { $ctx.Response.OutputStream.Close() } catch {}
                    try { $ctx.Response.Close() } catch {}
                }
            }
        }
    }).AddArgument($listener).AddArgument($routes).AddArgument($apiRequests)
    $serverAsync = $serverPs.BeginInvoke()

    # Test 1: Direct -File invocation + full parameter forwarding + temp cleanup
    $beforeDirCount = Get-BootstrapTempDirCount
    $capture1 = Join-Path $workRoot 'capture-file.json'
    $env:KB_RAG_TEST_CAPTURE_FILE = $capture1
    & $BootstrapPath `
        -ReleaseBaseUrl "$baseUrl/valid" `
        -Token 'kbr_live_directfile123456' `
        -Server 'https://selfhosted.example.com/' `
        -VaultPath 'C:\Obsidian\MyVault' `
        -InstallDir 'C:\Temp\KbRagInstall' `
        -ConfigPath 'C:\Temp\KbRagConfig\config.json' `
        -TaskName 'KB-RAG-Agent-Custom' `
        -InstallAutoStart `
        -RunNow `
        -SkipLlm

    Assert-True (Test-Path -LiteralPath $capture1 -PathType Leaf) 'Direct -File bootstrap did not invoke install-windows.ps1.'
    $c1 = Get-Content -LiteralPath $capture1 -Raw -Encoding UTF8 | ConvertFrom-Json
    Assert-True ($c1.token -ceq 'kbr_live_directfile123456') "Expected forwarded Token, got '$($c1.token)'."
    Assert-True ($c1.server -ceq 'https://selfhosted.example.com') "Expected normalized Server, got '$($c1.server)'."
    Assert-True ($c1.vaultPath -ceq 'C:\Obsidian\MyVault') "Expected forwarded VaultPath, got '$($c1.vaultPath)'."
    Assert-True ($c1.installDir -ceq 'C:\Temp\KbRagInstall') "Expected forwarded InstallDir, got '$($c1.installDir)'."
    Assert-True ($c1.configPath -ceq 'C:\Temp\KbRagConfig\config.json') "Expected forwarded ConfigPath, got '$($c1.configPath)'."
    Assert-True ($c1.taskName -ceq 'KB-RAG-Agent-Custom') "Expected forwarded TaskName, got '$($c1.taskName)'."
    Assert-True ($c1.installAutoStart -eq $true) 'Expected InstallAutoStart=$true.'
    Assert-True ($c1.runNow -eq $true) 'Expected RunNow=$true.'
    Assert-True ($c1.skipLlm -eq $true) 'Expected SkipLlm=$true.'
    Assert-True ($c1.exeExists -eq $true) 'Expected kb-rag-agent.exe alongside extracted install-windows.ps1.'
    $afterDirCount1 = Get-BootstrapTempDirCount
    Assert-True ($afterDirCount1 -eq $beforeDirCount) "bootstrap.ps1 left a temporary directory behind after direct -File run (before=$beforeDirCount, after=$afterDirCount1)."
    Write-Host '  [PASS] bootstrap.ps1 direct -File execution, checksum verification, parameter forwarding & cleanup' -ForegroundColor Green

    # Test 2: One-liner `iex "& { $(...) } ..."` invocation matching ConnectVaultModal.tsx
    $capture2 = Join-Path $workRoot 'capture-oneliner.json'
    $env:KB_RAG_TEST_CAPTURE_FILE = $capture2
    Invoke-Expression "& { $(Get-Content -LiteralPath $BootstrapPath -Raw) } -ReleaseBaseUrl '$baseUrl/valid' -Token 'kbr_live_oneliner123456' -InstallAutoStart -RunNow"

    Assert-True (Test-Path -LiteralPath $capture2 -PathType Leaf) 'One-liner iex bootstrap did not invoke install-windows.ps1.'
    $c2 = Get-Content -LiteralPath $capture2 -Raw -Encoding UTF8 | ConvertFrom-Json
    Assert-True ($c2.token -ceq 'kbr_live_oneliner123456') "Expected one-liner Token, got '$($c2.token)'."
    Assert-True ($c2.server -ceq 'https://kb-rag.syzroy.com') "Expected default Server, got '$($c2.server)'."
    Assert-True ($c2.installAutoStart -eq $true) 'Expected one-liner InstallAutoStart=$true.'
    Assert-True ($c2.runNow -eq $true) 'Expected one-liner RunNow=$true.'
    Assert-True ($c2.skipLlm -eq $false) 'Expected SkipLlm=$false when omitted.'
    Assert-True (-not (@($c2.boundKeys) -contains 'SkipLlm')) 'Omitted -SkipLlm switch should not be bound on install-windows.ps1.'
    Assert-True (-not (@($c2.boundKeys) -contains 'InstallDir')) 'Omitted -InstallDir should not be bound on install-windows.ps1.'
    Assert-True (-not (@($c2.boundKeys) -contains 'ConfigPath')) 'Omitted -ConfigPath should not be bound on install-windows.ps1.'
    Assert-True (-not (@($c2.boundKeys) -contains 'TaskName')) 'Omitted -TaskName should not be bound on install-windows.ps1.'
    $afterDirCount2 = Get-BootstrapTempDirCount
    Assert-True ($afterDirCount2 -eq $beforeDirCount) "bootstrap.ps1 left a temporary directory behind after one-liner run (before=$beforeDirCount, after=$afterDirCount2)."
    Write-Host '  [PASS] bootstrap.ps1 one-liner iex "& { $(...) } ..." execution & default server forwarding' -ForegroundColor Green

    # Test 3: Strict SHA-256 mismatch aborts BEFORE extraction and cleans up temp dir
    $capture3 = Join-Path $workRoot 'capture-bad-hash.json'
    $env:KB_RAG_TEST_CAPTURE_FILE = $capture3
    $mismatchError = ''
    try {
        & $BootstrapPath -ReleaseBaseUrl "$baseUrl/bad-hash" -Token 'kbr_live_badhash123456'
    } catch {
        $mismatchError = $_.Exception.Message
    }
    Assert-True ($mismatchError -match 'SHA-256 checksum mismatch') "Expected SHA-256 mismatch error, got: '$mismatchError'."
    Assert-True (-not (Test-Path -LiteralPath $capture3)) 'Stub installer must NEVER execute on SHA-256 checksum mismatch.'
    $afterDirCount3 = Get-BootstrapTempDirCount
    Assert-True ($afterDirCount3 -eq $beforeDirCount) "bootstrap.ps1 left a temporary directory behind after checksum failure (before=$beforeDirCount, after=$afterDirCount3)."
    Write-Host '  [PASS] bootstrap.ps1 aborts before extraction on SHA-256 mismatch & cleans temp dir' -ForegroundColor Green

    # Test 4: Missing archive entry in SHA256SUMS.txt aborts BEFORE extraction
    $capture4 = Join-Path $workRoot 'capture-missing-entry.json'
    $env:KB_RAG_TEST_CAPTURE_FILE = $capture4
    $missingEntryError = ''
    try {
        & $BootstrapPath -ReleaseBaseUrl "$baseUrl/missing-entry" -Token 'kbr_live_missing123456'
    } catch {
        $missingEntryError = $_.Exception.Message
    }
    Assert-True ($missingEntryError -match 'not found in SHA256SUMS\.txt') "Expected missing SHA256SUMS entry error, got: '$missingEntryError'."
    Assert-True (-not (Test-Path -LiteralPath $capture4)) 'Stub installer must NEVER execute when archive entry is absent from SHA256SUMS.txt.'
    $afterDirCount4 = Get-BootstrapTempDirCount
    Assert-True ($afterDirCount4 -eq $beforeDirCount) "bootstrap.ps1 left a temporary directory behind after missing checksum entry (before=$beforeDirCount, after=$afterDirCount4)."
    Write-Host '  [PASS] bootstrap.ps1 refuses archive missing from SHA256SUMS.txt & cleans temp dir' -ForegroundColor Green

    # Test 5: Rejects non-HTTPS remote ReleaseBaseUrl
    $httpError = ''
    try {
        & $BootstrapPath -ReleaseBaseUrl 'http://downloads.example.com/releases'
    } catch {
        $httpError = $_.Exception.Message
    }
    Assert-True ($httpError -match 'Must be an HTTPS URL') "Expected HTTPS-only rejection, got: '$httpError'."
    Write-Host '  [PASS] bootstrap.ps1 rejects remote non-HTTPS ReleaseBaseUrl' -ForegroundColor Green

    # Test 6: Start-KB-RAG-Agent.cmd unextracted ZIP-preview guard (both files missing)
    $cmdOnlyDir = Join-Path $workRoot 'zip-preview-cmd-only'
    New-Item -ItemType Directory -Path $cmdOnlyDir -Force | Out-Null
    $cmdCopy = Join-Path $cmdOnlyDir 'Start-KB-RAG-Agent.cmd'
    Copy-Item -LiteralPath $StartCmdPath -Destination $cmdCopy -Force
    $res6 = Invoke-ProcessCapture -FileName 'cmd.exe' -Arguments "/c `"$cmdCopy`"" -ExtraEnv @{ KB_RAG_NO_PAUSE = '1' }
    $out6 = $res6.StdOut + "`n" + $res6.StdErr
    Assert-True ($res6.ExitCode -eq 1) "Expected Start-KB-RAG-Agent.cmd exit code 1, got $($res6.ExitCode). Output: $out6"
    Assert-True ($out6 -match 'Extract All') "Expected English 'Extract All' instruction in Start-KB-RAG-Agent.cmd output. Output: $out6"
    Assert-True ($out6.Contains($ZhExtractAll)) "Expected Chinese Extract All instruction in Start-KB-RAG-Agent.cmd output. Output: $out6"
    Assert-True ($out6 -match 'install-windows\.ps1') "Expected missing install-windows.ps1 mention. Output: $out6"
    Assert-True ($out6 -match 'kb-rag-agent\.exe') "Expected missing kb-rag-agent.exe mention. Output: $out6"
    Write-Host '  [PASS] Start-KB-RAG-Agent.cmd detects missing files in ZIP preview (EN/ZH)' -ForegroundColor Green

    # Test 7: Start-KB-RAG-Agent.cmd unextracted ZIP-preview guard (only kb-rag-agent.exe missing)
    $cmdPsDir = Join-Path $workRoot 'zip-preview-cmd-and-ps'
    New-Item -ItemType Directory -Path $cmdPsDir -Force | Out-Null
    $cmdCopy2 = Join-Path $cmdPsDir 'Start-KB-RAG-Agent.cmd'
    Copy-Item -LiteralPath $StartCmdPath -Destination $cmdCopy2 -Force
    Copy-Item -LiteralPath $InstallPath -Destination (Join-Path $cmdPsDir 'install-windows.ps1') -Force
    $res7 = Invoke-ProcessCapture -FileName 'cmd.exe' -Arguments "/c `"$cmdCopy2`"" -ExtraEnv @{ KB_RAG_NO_PAUSE = '1' }
    $out7 = $res7.StdOut + "`n" + $res7.StdErr
    Assert-True ($res7.ExitCode -eq 1) "Expected exit code 1 when kb-rag-agent.exe is missing, got $($res7.ExitCode)."
    Assert-True ($out7 -match 'Extract All') "Expected English 'Extract All' instruction. Output: $out7"
    Assert-True ($out7.Contains($ZhExtractAll)) "Expected Chinese Extract All instruction. Output: $out7"
    Write-Host '  [PASS] Start-KB-RAG-Agent.cmd detects missing kb-rag-agent.exe (EN/ZH)' -ForegroundColor Green

    # Test 8: install-windows.ps1 unextracted ZIP-preview guard (fresh machine, no InstalledExe)
    $shellExe = (Get-Process -Id $PID).Path
    $psOnlyDir = Join-Path $workRoot 'zip-preview-ps-only'
    $emptyInstallDir = Join-Path $workRoot 'empty-install-dir'
    New-Item -ItemType Directory -Path $psOnlyDir -Force | Out-Null
    New-Item -ItemType Directory -Path $emptyInstallDir -Force | Out-Null
    $psCopy = Join-Path $psOnlyDir 'install-windows.ps1'
    Copy-Item -LiteralPath $InstallPath -Destination $psCopy -Force
    $psArgs8 = "-NoProfile -ExecutionPolicy Bypass -File `"$psCopy`" -InstallDir `"$emptyInstallDir`" -Token `"kbr_live_testtoken123456`" -VaultPath `"$psOnlyDir`""
    $res8 = Invoke-ProcessCapture -FileName $shellExe -Arguments $psArgs8 -ExtraEnv @{ KB_RAG_NO_PAUSE = '1' }
    $out8 = $res8.StdOut + "`n" + $res8.StdErr
    Assert-True ($res8.ExitCode -eq 1) "Expected install-windows.ps1 exit code 1 when kb-rag-agent.exe is missing, got $($res8.ExitCode). Output: $out8"
    Assert-True ($out8 -match 'Extract All') "Expected English 'Extract All' instruction from install-windows.ps1. Output: $out8"
    Assert-True ($out8.Contains($ZhExtractAll)) "Expected Chinese Extract All instruction from install-windows.ps1. Output: $out8"
    Write-Host '  [PASS] install-windows.ps1 detects missing kb-rag-agent.exe (EN/ZH)' -ForegroundColor Green

    # Test 9: install-windows.ps1 detects Explorer Temp1_*.zip preview even when an older InstalledExe exists
    $explorerPreviewDir = Join-Path $workRoot 'Temp1_kb-rag-agent-windows-x86_64.zip'
    $populatedInstallDir = Join-Path $workRoot 'existing-install-dir'
    New-Item -ItemType Directory -Path $explorerPreviewDir -Force | Out-Null
    New-Item -ItemType Directory -Path $populatedInstallDir -Force | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $populatedInstallDir 'kb-rag-agent.exe'), 'old-exe', [System.Text.Encoding]::ASCII)
    $psCopy9 = Join-Path $explorerPreviewDir 'install-windows.ps1'
    Copy-Item -LiteralPath $InstallPath -Destination $psCopy9 -Force
    $psArgs9 = "-NoProfile -ExecutionPolicy Bypass -File `"$psCopy9`" -InstallDir `"$populatedInstallDir`" -Token `"kbr_live_testtoken123456`" -VaultPath `"$explorerPreviewDir`""
    $res9 = Invoke-ProcessCapture -FileName $shellExe -Arguments $psArgs9 -ExtraEnv @{ KB_RAG_NO_PAUSE = '1' }
    $out9 = $res9.StdOut + "`n" + $res9.StdErr
    Assert-True ($res9.ExitCode -eq 1) "Expected install-windows.ps1 exit code 1 in Explorer Temp1_*.zip preview dir, got $($res9.ExitCode). Output: $out9"
    Assert-True ($out9 -match 'Extract All') "Expected English 'Extract All' instruction in Temp1_*.zip preview dir. Output: $out9"
    Assert-True ($out9.Contains($ZhExtractAll)) "Expected Chinese Extract All instruction in Temp1_*.zip preview dir. Output: $out9"
    Write-Host '  [PASS] install-windows.ps1 detects Explorer Temp1_*.zip preview even with prior install (EN/ZH)' -ForegroundColor Green

    # Test 10: bootstrap.ps1 propagates non-zero exit from install-windows.ps1 and succeeds when $global:LASTEXITCODE is reset
    $failError = ''
    try {
        & $BootstrapPath -ReleaseBaseUrl "$baseUrl/installer-fail" -Token 'kbr_live_failtest123456'
    } catch {
        $failError = $_.Exception.Message
    }
    Assert-True ($failError -match 'install-windows\.ps1 exited with code 1') "Expected installer exit code 1 error, got: '$failError'."
    $afterDirCount10a = Get-BootstrapTempDirCount
    Assert-True ($afterDirCount10a -eq $beforeDirCount) "bootstrap.ps1 left a temporary directory behind after installer failure (before=$beforeDirCount, after=$afterDirCount10a)."

    $captureRecover = Join-Path $workRoot 'capture-recover.txt'
    $env:KB_RAG_TEST_CAPTURE_FILE = $captureRecover
    & $BootstrapPath -ReleaseBaseUrl "$baseUrl/installer-recover" -Token 'kbr_live_recover123456'
    Assert-True (Test-Path -LiteralPath $captureRecover -PathType Leaf) 'Soft-recovered installer did not complete.'
    Assert-True ((Get-Content -LiteralPath $captureRecover -Raw).Trim() -ceq 'recovered') 'Unexpected capture content from soft-recovered installer.'
    $afterDirCount10b = Get-BootstrapTempDirCount
    Assert-True ($afterDirCount10b -eq $beforeDirCount) "bootstrap.ps1 left a temporary directory behind after soft-recovered installer (before=$beforeDirCount, after=$afterDirCount10b)."

    # Verify real install-windows.ps1 resets $global:LASTEXITCODE = 0 on both interactive LLM soft-recovery paths and normal completion
    $installText = Get-Content -LiteralPath $InstallPath -Raw -Encoding UTF8
    $resetMatches = [regex]::Matches($installText, '\$global:LASTEXITCODE\s*=\s*0')
    Assert-True ($resetMatches.Count -ge 3) "Expected at least 3 `$global:LASTEXITCODE = 0 resets in install-windows.ps1 (login-openai recovery, configure-llm recovery, normal completion); found $($resetMatches.Count)."
    Assert-True ($installText -match '(?s)ChatGPT \(Codex OAuth\) sign-in did not finish.*?\$ConfigureLlm\s*=\s*\$false\s+\$global:LASTEXITCODE\s*=\s*0') 'Expected $global:LASTEXITCODE = 0 in login-openai interactive recovery path.'
    Assert-True ($installText -match '(?s)Local Agent LLM Relay configuration did not finish.*?\$ConfigureLlm\s*=\s*\$false\s+\$global:LASTEXITCODE\s*=\s*0') 'Expected $global:LASTEXITCODE = 0 in configure-llm interactive recovery path.'
    Assert-True ($installText -match '\$global:LASTEXITCODE\s*=\s*0\s*$') 'Expected $global:LASTEXITCODE = 0 at normal completion of install-windows.ps1.'
    Write-Host '  [PASS] bootstrap.ps1 exit-code propagation & install-windows.ps1 $global:LASTEXITCODE reset on soft-recovery paths' -ForegroundColor Green

    if (-not [string]::IsNullOrWhiteSpace($ResolvedAgentExe)) {
        # Prepare a synthetic vault whose files must remain completely untouched through install + uninstall
        $vaultDir = Join-Path $workRoot 'synthetic-vault'
        $notesDir = Join-Path $vaultDir 'notes'
        New-Item -ItemType Directory -Path $notesDir -Force | Out-Null
        $markerFile = "e2e-marker-$runId.md"
        [System.IO.File]::WriteAllText((Join-Path $vaultDir $markerFile), "# Synthetic Vault`nRun: $runId`n", [System.Text.Encoding]::UTF8)
        [System.IO.File]::WriteAllText((Join-Path $notesDir 'sample.md'), "# Sample Note`nZero-retention Windows E2E check.`n", [System.Text.Encoding]::UTF8)
        $expectedVaultHashes = Get-DirectoryFileHashes -RootDir $vaultDir

        # Test 11: Live E2E via bootstrap.ps1 -> loopback release ZIP + SHA256SUMS.txt -> install-windows.ps1 -> real kb-rag-agent.exe -> uninstall-windows.ps1
        $installDirBoot = Join-Path $workRoot 'live-install-bootstrap'
        $configDirBoot = Join-Path $workRoot 'live-config-bootstrap'
        $configPathBoot = Join-Path $configDirBoot 'config.json'
        $taskNameBoot = "KB-RAG-Agent-CI-Boot-$runId"
        $tokenBoot = "kbr_live_ci_boot_$runId"
        [void]$createdTaskNames.Add($taskNameBoot)
        [void]$createdInstallDirs.Add($installDirBoot)

        $beforeBootDirCount = Get-BootstrapTempDirCount
        & $BootstrapPath `
            -ReleaseBaseUrl "$baseUrl/live-e2e" `
            -Server $baseUrl `
            -Token $tokenBoot `
            -VaultPath $vaultDir `
            -InstallDir $installDirBoot `
            -ConfigPath $configPathBoot `
            -TaskName $taskNameBoot `
            -SkipLlm `
            -InstallAutoStart `
            -RunNow

        $afterBootDirCount = Get-BootstrapTempDirCount
        Assert-True ($afterBootDirCount -eq $beforeBootDirCount) "Live bootstrap.ps1 E2E left a temporary directory behind (before=$beforeBootDirCount, after=$afterBootDirCount)."

        Assert-LiveInstallState `
            -Label 'Live E2E (bootstrap.ps1)' `
            -InstallDir $installDirBoot `
            -ConfigPath $configPathBoot `
            -TaskName $taskNameBoot `
            -Token $tokenBoot `
            -MarkerFile $markerFile `
            -ExpectedExeHash $expectedExeHash `
            -ExpectedServerUrl $baseUrl `
            -ApiQueue $apiRequests `
            -RunId $runId

        # Uninstall via the installed copy of uninstall-windows.ps1 (matching the user-facing instructions)
        $installedUninstallBoot = Join-Path $installDirBoot 'uninstall-windows.ps1'
        & $installedUninstallBoot -InstallDir $installDirBoot -ConfigDir $configDirBoot -TaskName $taskNameBoot

        Assert-CleanUninstallState `
            -Label 'Live E2E (bootstrap.ps1)' `
            -InstallDir $installDirBoot `
            -ConfigDir $configDirBoot `
            -TaskName $taskNameBoot `
            -ExpectInstallDirRemoved $false `
            -VaultDir $vaultDir `
            -ExpectedVaultHashes $expectedVaultHashes

        Write-Host '  [PASS] Live E2E: bootstrap.ps1 + real kb-rag-agent.exe + ACL + auto-start + loopback tunnel + uninstall' -ForegroundColor Green

        # Test 12: Live E2E via extracted Start-KB-RAG-Agent.cmd -> install-windows.ps1 -> real kb-rag-agent.exe -> external uninstall-windows.ps1
        $extractedBundleDir = Join-Path $workRoot 'live-extracted-bundle'
        Expand-Archive -LiteralPath $liveZipPath -DestinationPath $extractedBundleDir -Force
        $extractedCmd = Join-Path $extractedBundleDir 'Start-KB-RAG-Agent.cmd'
        Assert-True (Test-Path -LiteralPath $extractedCmd -PathType Leaf) 'Extracted live bundle is missing Start-KB-RAG-Agent.cmd.'

        $installDirCmd = Join-Path $workRoot 'live-install-cmd'
        $configDirCmd = Join-Path $workRoot 'live-config-cmd'
        $configPathCmd = Join-Path $configDirCmd 'config.json'
        $taskNameCmd = "KB-RAG-Agent-CI-Cmd-$runId"
        $tokenCmd = "kbr_live_ci_cmd_$runId"
        [void]$createdTaskNames.Add($taskNameCmd)
        [void]$createdInstallDirs.Add($installDirCmd)

        $cmdArgs = "/d /c `"`"$extractedCmd`" -Server `"$baseUrl`" -Token `"$tokenCmd`" -VaultPath `"$vaultDir`" -InstallDir `"$installDirCmd`" -ConfigPath `"$configPathCmd`" -TaskName `"$taskNameCmd`" -SkipLlm -InstallAutoStart -RunNow`""
        $cmdRes = Invoke-ProcessCapture -FileName 'cmd.exe' -Arguments $cmdArgs -ExtraEnv @{ KB_RAG_NO_PAUSE = '1' } -TimeoutMs 90000
        $cmdOut = $cmdRes.StdOut + "`n" + $cmdRes.StdErr
        Assert-True ($cmdRes.ExitCode -eq 0) "Live E2E (Start-KB-RAG-Agent.cmd) exited with code $($cmdRes.ExitCode). Output:`n$cmdOut"

        Assert-LiveInstallState `
            -Label 'Live E2E (Start-KB-RAG-Agent.cmd)' `
            -InstallDir $installDirCmd `
            -ConfigPath $configPathCmd `
            -TaskName $taskNameCmd `
            -Token $tokenCmd `
            -MarkerFile $markerFile `
            -ExpectedExeHash $expectedExeHash `
            -ExpectedServerUrl $baseUrl `
            -ApiQueue $apiRequests `
            -RunId $runId `
            -ContextOutput $cmdOut

        # Uninstall via external uninstall-windows.ps1 so InstallDir itself is removed completely
        & $UninstallPath -InstallDir $installDirCmd -ConfigDir $configDirCmd -TaskName $taskNameCmd

        Assert-CleanUninstallState `
            -Label 'Live E2E (Start-KB-RAG-Agent.cmd)' `
            -InstallDir $installDirCmd `
            -ConfigDir $configDirCmd `
            -TaskName $taskNameCmd `
            -ExpectInstallDirRemoved $true `
            -VaultDir $vaultDir `
            -ExpectedVaultHashes $expectedVaultHashes

        Write-Host '  [PASS] Live E2E: Start-KB-RAG-Agent.cmd + real kb-rag-agent.exe + ACL + auto-start + loopback tunnel + uninstall' -ForegroundColor Green
    }

    Write-Host "All Windows packaging tests PASSED under PowerShell $($PSVersionTable.PSVersion)!" -ForegroundColor Green
} finally {
    if ($null -eq $prevCaptureEnv) {
        Remove-Item Env:KB_RAG_TEST_CAPTURE_FILE -ErrorAction SilentlyContinue
    } else {
        $env:KB_RAG_TEST_CAPTURE_FILE = $prevCaptureEnv
    }

    # Strict OS side-effect cleanup so the runner stays clean even on test failure
    foreach ($tName in @($createdTaskNames)) {
        try {
            $t = Get-ScheduledTask -TaskName $tName -ErrorAction SilentlyContinue
            if ($null -ne $t) {
                Stop-ScheduledTask -TaskName $tName -ErrorAction SilentlyContinue
                Unregister-ScheduledTask -TaskName $tName -Confirm:$false -ErrorAction SilentlyContinue
            }
        } catch {}
        try {
            $runKeyPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
            if (Test-Path -LiteralPath $runKeyPath) {
                $p = Get-ItemProperty -Path $runKeyPath -Name $tName -ErrorAction SilentlyContinue
                if ($null -ne $p -and $null -ne $p.PSObject.Properties[$tName]) {
                    Remove-ItemProperty -Path $runKeyPath -Name $tName -ErrorAction SilentlyContinue
                }
            }
        } catch {}
    }

    try {
        $lingeringSups = @(Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" -ErrorAction SilentlyContinue |
            Where-Object { $_.CommandLine -and $_.CommandLine -like "*$runId*run-agent-hidden.ps1*" })
        $supIds = @()
        foreach ($sup in $lingeringSups) {
            if ($null -ne $sup) {
                $supIds += [int]$sup.ProcessId
                Stop-Process -Id $sup.ProcessId -Force -ErrorAction SilentlyContinue
            }
        }
        if ($supIds.Count -gt 0) {
            Wait-Process -Id $supIds -Timeout 5 -ErrorAction SilentlyContinue
        }
    } catch {}

    if (-not [string]::IsNullOrWhiteSpace($ResolvedAgentExe)) {
        try {
            $lingeringAgents = @(Get-CimInstance Win32_Process -Filter "Name = 'kb-rag-agent.exe'" -ErrorAction SilentlyContinue |
                Where-Object { $_.ExecutablePath -and $_.ExecutablePath -like "*$runId*kb-rag-agent.exe" })
            $agentIds = @()
            foreach ($ag in $lingeringAgents) {
                if ($null -ne $ag) {
                    $agentIds += [int]$ag.ProcessId
                    Stop-Process -Id $ag.ProcessId -Force -ErrorAction SilentlyContinue
                }
            }
            if ($agentIds.Count -gt 0) {
                Wait-Process -Id $agentIds -Timeout 5 -ErrorAction SilentlyContinue
            }
        } catch {}
    }

    if ($createdInstallDirs.Count -gt 0) {
        try {
            $normSet = @($createdInstallDirs | ForEach-Object { $_.TrimEnd('\') })
            $currentUserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
            if (-not [string]::IsNullOrWhiteSpace($currentUserPath)) {
                $entries = @($currentUserPath.Split(';') | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
                $filtered = @($entries | Where-Object {
                    $cand = $_.Trim().TrimEnd('\')
                    $keep = $true
                    foreach ($rm in $normSet) {
                        if ($cand.Equals($rm, [System.StringComparison]::OrdinalIgnoreCase)) {
                            $keep = $false
                            break
                        }
                    }
                    $keep
                })
                if ($filtered.Count -ne $entries.Count) {
                    [Environment]::SetEnvironmentVariable('Path', ($filtered -join ';'), 'User')
                }
            }
        } catch {}
    }

    if ($null -ne $listener) {
        try { $listener.Stop() } catch {}
        try { $listener.Close() } catch {}
    }
    if ($null -ne $serverPs) {
        try {
            if ($null -ne $serverAsync) {
                [void]$serverAsync.AsyncWaitHandle.WaitOne(2000)
            }
        } catch {}
        try { $serverPs.Dispose() } catch {}
    }
    if ($null -ne $serverRunspace) {
        try { $serverRunspace.Close() } catch {}
        try { $serverRunspace.Dispose() } catch {}
    }
    if (Test-Path -LiteralPath $workRoot) {
        for ($attempt = 0; $attempt -lt 5; $attempt++) {
            try {
                Remove-Item -LiteralPath $workRoot -Recurse -Force -ErrorAction Stop
                break
            } catch {
                Start-Sleep -Milliseconds 300
            }
        }
        if (Test-Path -LiteralPath $workRoot) {
            Remove-Item -LiteralPath $workRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
