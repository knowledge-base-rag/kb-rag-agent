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
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$BootstrapPath = Join-Path $ScriptDir 'bootstrap.ps1'
$InstallPath = Join-Path $ScriptDir 'install-windows.ps1'
$UninstallPath = Join-Path $ScriptDir 'uninstall-windows.ps1'
$StartCmdPath = Join-Path $ScriptDir 'Start-KB-RAG-Agent.cmd'
$SelfPath = Join-Path $ScriptDir 'test-windows-packaging.ps1'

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

        [hashtable]$ExtraEnv = @{}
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
    if (-not $proc.WaitForExit(30000)) {
        try { $proc.Kill() } catch {}
        throw "Process timed out: $FileName $Arguments"
    }
    return [PSCustomObject]@{
        ExitCode = $proc.ExitCode
        StdOut   = $stdoutTask.Result
        StdErr   = $stderrTask.Result
    }
}

function Get-BootstrapTempDirCount {
    $tmp = [System.IO.Path]::GetTempPath()
    return [int](@(Get-ChildItem -LiteralPath $tmp -Directory -Filter 'kb-rag-agent-bootstrap-*' -ErrorAction SilentlyContinue).Count)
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

# 3. Build offline fixture ZIP + SHA256SUMS.txt and start local HttpListener
$workRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('kb-rag-pkg-test-' + [System.Guid]::NewGuid().ToString('N'))
$listener = $null
$serverPs = $null
$serverRunspace = $null
$serverAsync = $null
$prevCaptureEnv = $env:KB_RAG_TEST_CAPTURE_FILE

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
    [switch]$InstallAutoStart,
    [switch]$RunNow,
    [switch]$SkipLlm
)
$payload = [ordered]@{
    server           = $Server
    token            = $Token
    vaultPath        = $VaultPath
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

    $tcp = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
    $tcp.Start()
    $port = $tcp.LocalEndpoint.Port
    $tcp.Stop()

    $baseUrl = "http://localhost:$port"
    $listener = New-Object System.Net.HttpListener
    $listener.Prefixes.Add("$baseUrl/")
    $listener.Start()

    $serverRunspace = [runspacefactory]::CreateRunspace()
    $serverRunspace.Open()
    $serverPs = [powershell]::Create()
    $serverPs.Runspace = $serverRunspace
    [void]$serverPs.AddScript({
        param($HttpListener, $RouteTable)
        while ($HttpListener.IsListening) {
            try {
                $ctx = $HttpListener.GetContext()
            } catch {
                break
            }
            try {
                $path = $ctx.Request.Url.AbsolutePath
                if ($RouteTable.ContainsKey($path)) {
                    $data = [byte[]]$RouteTable[$path]
                    $ctx.Response.StatusCode = 200
                    $ctx.Response.ContentLength64 = $data.Length
                    $ctx.Response.OutputStream.Write($data, 0, $data.Length)
                } else {
                    $ctx.Response.StatusCode = 404
                }
            } finally {
                try { $ctx.Response.OutputStream.Close() } catch {}
            }
        }
    }).AddArgument($listener).AddArgument($routes)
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
        -InstallAutoStart `
        -RunNow `
        -SkipLlm

    Assert-True (Test-Path -LiteralPath $capture1 -PathType Leaf) 'Direct -File bootstrap did not invoke install-windows.ps1.'
    $c1 = Get-Content -LiteralPath $capture1 -Raw -Encoding UTF8 | ConvertFrom-Json
    Assert-True ($c1.token -ceq 'kbr_live_directfile123456') "Expected forwarded Token, got '$($c1.token)'."
    Assert-True ($c1.server -ceq 'https://selfhosted.example.com') "Expected normalized Server, got '$($c1.server)'."
    Assert-True ($c1.vaultPath -ceq 'C:\Obsidian\MyVault') "Expected forwarded VaultPath, got '$($c1.vaultPath)'."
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

    Write-Host "All Windows packaging tests PASSED under PowerShell $($PSVersionTable.PSVersion)!" -ForegroundColor Green
} finally {
    if ($null -eq $prevCaptureEnv) {
        Remove-Item Env:KB_RAG_TEST_CAPTURE_FILE -ErrorAction SilentlyContinue
    } else {
        $env:KB_RAG_TEST_CAPTURE_FILE = $prevCaptureEnv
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
        Remove-Item -LiteralPath $workRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
