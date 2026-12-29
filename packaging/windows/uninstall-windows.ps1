<#
.SYNOPSIS
    Cleanly stops and removes kb-rag-agent on Windows without touching your Obsidian vault.
.DESCRIPTION
    Stops any running kb-rag-agent.exe processes, removes the per-user Scheduled Task
    'KB-RAG-Agent', and cleans up installed agent files and config (unless -KeepConfig is set).
    Your Obsidian vault folder and notes are NEVER modified or deleted.
.EXAMPLE
    .\uninstall-windows.ps1
.EXAMPLE
    .\uninstall-windows.ps1 -KeepConfig
#>
[CmdletBinding()]
param(
    [Parameter()]
    [switch]$KeepConfig,

    [Parameter()]
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'kb-rag-agent'),

    [Parameter()]
    [string]$ConfigDir = (Join-Path $env:APPDATA 'kb-rag-agent'),

    [Parameter()]
    [string]$TaskName = 'KB-RAG-Agent'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$TaskName = if ($null -eq $TaskName) { '' } else { $TaskName.Trim() }
if ([string]::IsNullOrWhiteSpace($TaskName)) {
    throw 'Invalid -TaskName parameter. Must be a non-empty task/startup name.'
}

Write-Host ''
Write-Host 'Uninstalling KB-RAG Live Tunnel Agent...' -ForegroundColor Cyan
Write-Host '(Your Obsidian vault folder will NOT be touched.)' -ForegroundColor DarkCyan
Write-Host ''

# 1. Remove per-user scheduled task and HKCU Run entry (if present)
$existingTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($existingTask) {
    try {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    } catch {
        # Task may not currently be running.
    }
    try {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction Stop
        Write-Host "  Removed Scheduled Task '$TaskName'." -ForegroundColor Green
    } catch {
        Write-Warning "Could not unregister Scheduled Task '$TaskName': $($_.Exception.Message)"
    }
} else {
    Write-Host "  Scheduled Task '$TaskName' not found (already removed)." -ForegroundColor DarkGray
}

$runKeyPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
if (Test-Path -LiteralPath $runKeyPath) {
    $runEntry = Get-ItemProperty -Path $runKeyPath -Name $TaskName -ErrorAction SilentlyContinue
    if ($null -ne $runEntry) {
        Remove-ItemProperty -Path $runKeyPath -Name $TaskName -ErrorAction SilentlyContinue
        Write-Host "  Removed per-user HKCU Run startup entry '$TaskName'." -ForegroundColor Green
    }
}

# 2. Stop running supervisor and kb-rag-agent processes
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

$procs = @(Get-Process -Name 'kb-rag-agent' -ErrorAction SilentlyContinue)
if ($procs.Count -gt 0) {
    $procIds = @($procs | ForEach-Object { $_.Id })
    $procs | Stop-Process -Force -ErrorAction SilentlyContinue
    Wait-Process -Id $procIds -Timeout 5 -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 200
    Write-Host '  Stopped running kb-rag-agent process(es).' -ForegroundColor Green
} else {
    Write-Host '  No running kb-rag-agent process found.' -ForegroundColor DarkGray
}

# 3. Remove config directory unless -KeepConfig is specified
if (-not $KeepConfig) {
    if (Test-Path -LiteralPath $ConfigDir -PathType Container) {
        Remove-Item -LiteralPath $ConfigDir -Recurse -Force
        Write-Host "  Removed config directory: $ConfigDir" -ForegroundColor Green
    }
} else {
    Write-Host "  Kept config directory: $ConfigDir" -ForegroundColor DarkGray
}

# 4. Remove installed binary & logs (if script is not running directly from inside $InstallDir, remove directory cleanly)
if (Test-Path -LiteralPath $InstallDir -PathType Container) {
    $exePath = Join-Path $InstallDir 'kb-rag-agent.exe'
    $oldExePath = Join-Path $InstallDir 'kb-rag-agent.exe.old'
    $newExePath = Join-Path $InstallDir 'kb-rag-agent.new.exe'
    $failedExePath = Join-Path $InstallDir 'kb-rag-agent.exe.failed'
    $targetMarkerPath = Join-Path $InstallDir 'kb-rag-agent.exe.last-update-target'
    $failedVersionsPath = Join-Path $InstallDir 'kb-rag-agent.exe.failed-versions'
    $runnerPath = Join-Path $InstallDir 'run-agent-hidden.ps1'
    $installScriptPath = Join-Path $InstallDir 'install-windows.ps1'
    $startCmdPath = Join-Path $InstallDir 'Start-KB-RAG-Agent.cmd'
    $logsPath = Join-Path $InstallDir 'logs'
    foreach ($item in @($exePath, $oldExePath, $newExePath, $failedExePath, $targetMarkerPath, $failedVersionsPath, $runnerPath, $installScriptPath, $startCmdPath, $logsPath)) {
        if (Test-Path -LiteralPath $item) {
            Remove-Item -LiteralPath $item -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    $scriptPath = $MyInvocation.MyCommand.Path
    $insideInstallDir = $scriptPath -and $scriptPath.StartsWith($InstallDir, [System.StringComparison]::OrdinalIgnoreCase)
    if (-not $insideInstallDir) {
        Remove-Item -LiteralPath $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "  Removed install directory: $InstallDir" -ForegroundColor Green
    } else {
        Write-Host "  Cleaned kb-rag-agent files from: $InstallDir" -ForegroundColor Green
    }
}

# 5. Remove $InstallDir from per-user PATH if present
try {
    $normalizedInstallDir = $InstallDir.TrimEnd('\')
    $currentUserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (-not [string]::IsNullOrWhiteSpace($currentUserPath)) {
        $entries = @($currentUserPath.Split(';') | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        $filtered = @($entries | Where-Object { -not $_.Trim().TrimEnd('\').Equals($normalizedInstallDir, [System.StringComparison]::OrdinalIgnoreCase) })
        if ($filtered.Count -ne $entries.Count) {
            [Environment]::SetEnvironmentVariable('Path', ($filtered -join ';'), 'User')
            Write-Host "  Removed '$InstallDir' from user PATH." -ForegroundColor Green
        }
    }
} catch {
    Write-Warning "Could not remove '$InstallDir' from user PATH: $($_.Exception.Message)"
}

Write-Host ''
Write-Host 'KB-RAG Agent has been uninstalled cleanly. Your vault files were never modified.' -ForegroundColor Green
Write-Host ''
