<#
.SYNOPSIS
    Zero-unzip, SHA-256-verified one-line Windows bootstrapper for kb-rag-agent.
.DESCRIPTION
    Downloads kb-rag-agent-windows-x86_64.zip and SHA256SUMS.txt over HTTPS (TLS 1.2+)
    into a clean temporary directory via Invoke-WebRequest (avoiding browser
    Mark-of-the-Web prompts), verifies the SHA-256 checksum strictly before
    extraction, extracts via Expand-Archive, runs defensive Unblock-File, invokes
    install-windows.ps1 forwarding setup parameters, and cleans up the temporary
    directory in finally.

    Supports both Windows PowerShell 5.1 and PowerShell 7+.
.EXAMPLE
    iex "& { $(irm 'https://raw.githubusercontent.com/knowledge-base-rag/kb-rag-agent/v0.12.7/packaging/windows/bootstrap.ps1') } -Token 'kbr_live_...' -InstallAutoStart -RunNow"
.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\bootstrap.ps1 -Token 'kbr_live_...' -InstallAutoStart -RunNow
#>
[CmdletBinding()]
param(
    [Parameter()]
    [string]$Token = '',

    [Parameter()]
    [string]$Server = 'https://kb-rag.syzroy.com',

    [Parameter()]
    [string]$Version = 'latest',

    [Parameter()]
    [string]$Repo = 'knowledge-base-rag/kb-rag-agent',

    [Parameter()]
    [string]$VaultPath = '',

    [Parameter()]
    [switch]$InstallAutoStart,

    [Parameter()]
    [switch]$RunNow,

    [Parameter()]
    [switch]$SkipLlm,

    [Parameter()]
    [string]$InstallDir = '',

    [Parameter()]
    [string]$ConfigPath = '',

    [Parameter()]
    [string]$TaskName = '',

    [Parameter()]
    [string]$ReleaseBaseUrl = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Enforce TLS 1.2+ on Windows PowerShell 5.1 while preserving TLS 1.3 where supported.
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}

$ArchiveName = 'kb-rag-agent-windows-x86_64.zip'
$SumsName = 'SHA256SUMS.txt'

function Test-ValidServerUrl {
    param([string]$Url)
    if ([string]::IsNullOrWhiteSpace($Url)) { return $false }
    $uri = $null
    if (-not [System.Uri]::TryCreate($Url.Trim(), [System.UriKind]::Absolute, [ref]$uri)) {
        return $false
    }
    return ($uri.Scheme -eq 'https' -or $uri.Scheme -eq 'http') -and (-not [string]::IsNullOrWhiteSpace($uri.Host))
}

function Test-ValidReleaseBaseUrl {
    param([string]$Url)
    if ([string]::IsNullOrWhiteSpace($Url)) { return $false }
    $uri = $null
    if (-not [System.Uri]::TryCreate($Url.Trim(), [System.UriKind]::Absolute, [ref]$uri)) {
        return $false
    }
    if ([string]::IsNullOrWhiteSpace($uri.Host)) {
        return $false
    }
    if ($uri.Scheme -eq 'https') {
        return $true
    }
    if ($uri.Scheme -eq 'http' -and ($uri.Host -eq '127.0.0.1' -or $uri.Host -eq 'localhost' -or $uri.Host -eq '::1')) {
        return $true
    }
    return $false
}

function Invoke-BootstrapDownload {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Uri,

        [Parameter(Mandatory = $true)]
        [string]$OutFile
    )
    $prevProgress = $ProgressPreference
    try {
        $ProgressPreference = 'SilentlyContinue'
        Invoke-WebRequest -Uri $Uri -OutFile $OutFile -UseBasicParsing -Headers @{
            'User-Agent' = 'kb-rag-agent-bootstrap'
        }
    } finally {
        $ProgressPreference = $prevProgress
    }
}

function Resolve-LatestReleaseTag {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Repository,

        [Parameter(Mandatory = $true)]
        [string]$AssetName
    )
    $apiUrl = "https://api.github.com/repos/$Repository/releases?per_page=10"
    $headers = @{
        'Accept'     = 'application/vnd.github+json'
        'User-Agent' = 'kb-rag-agent-bootstrap'
    }
    $prevProgress = $ProgressPreference
    try {
        $ProgressPreference = 'SilentlyContinue'
        $releases = Invoke-RestMethod -Uri $apiUrl -Headers $headers -UseBasicParsing
    } finally {
        $ProgressPreference = $prevProgress
    }

    foreach ($release in @($releases)) {
        if ($null -eq $release) { continue }
        $draftProp = $release.PSObject.Properties['draft']
        if ($null -ne $draftProp -and [bool]$draftProp.Value) { continue }
        $assetsProp = $release.PSObject.Properties['assets']
        if ($null -eq $assetsProp) { continue }
        foreach ($asset in @($assetsProp.Value)) {
            if ($null -eq $asset) { continue }
            $nameProp = $asset.PSObject.Properties['name']
            if ($null -ne $nameProp -and ([string]$nameProp.Value -ceq $AssetName)) {
                $tagProp = $release.PSObject.Properties['tag_name']
                if ($null -ne $tagProp -and (-not [string]::IsNullOrWhiteSpace([string]$tagProp.Value))) {
                    return ([string]$tagProp.Value).Trim()
                }
            }
        }
    }
    return ''
}

function Get-ExpectedSha256 {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ChecksumsPath,

        [Parameter(Mandatory = $true)]
        [string]$AssetName
    )
    $lines = Get-Content -LiteralPath $ChecksumsPath -Encoding UTF8
    foreach ($line in @($lines)) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?(\./)?(.+?)\s*$') {
            $candidateHash = $Matches[1].ToLowerInvariant()
            $candidateFile = $Matches[3]
            if ($candidateFile -ceq $AssetName) {
                return $candidateHash
            }
        }
    }
    return ''
}

$Repo = $Repo.Trim()
if ($Repo -notmatch '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$') {
    throw "Invalid -Repo '$Repo'. Expected GitHub 'owner/repo' format."
}

$Version = if ([string]::IsNullOrWhiteSpace($Version)) { 'latest' } else { $Version.Trim() }
if (($Version -ne 'latest') -and ($Version -notmatch '^(agent-)?v?[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$')) {
    throw "Invalid -Version '$Version'. Expected 'latest' or a release tag like 'v0.12.7'."
}

if (-not (Test-ValidServerUrl $Server)) {
    throw "Invalid -Server '$Server'. Expected an absolute https:// or http:// URL."
}
$Server = $Server.Trim().TrimEnd('/')

if (-not [string]::IsNullOrWhiteSpace($ReleaseBaseUrl)) {
    if (-not (Test-ValidReleaseBaseUrl $ReleaseBaseUrl)) {
        throw "Invalid -ReleaseBaseUrl '$ReleaseBaseUrl'. Must be an HTTPS URL (or loopback HTTP for local testing)."
    }
    $ReleaseBaseUrl = $ReleaseBaseUrl.Trim().TrimEnd('/')
}

$tempRoot = ''
$installerParams = $null

try {
    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('kb-rag-agent-bootstrap-' + [System.Guid]::NewGuid().ToString('N'))
    $extractDir = Join-Path $tempRoot 'extract'
    $zipPath = Join-Path $tempRoot $ArchiveName
    $sumsPath = Join-Path $tempRoot $SumsName

    New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null

    $resolvedBase = ''
    if (-not [string]::IsNullOrWhiteSpace($ReleaseBaseUrl)) {
        $resolvedBase = $ReleaseBaseUrl
        Write-Host "Downloading $ArchiveName..." -ForegroundColor White
        Invoke-BootstrapDownload -Uri "$resolvedBase/$ArchiveName" -OutFile $zipPath
    } elseif ($Version -eq 'latest') {
        $resolvedBase = "https://github.com/$Repo/releases/latest/download"
        Write-Host "Downloading kb-rag-agent (windows-x86_64, latest)..." -ForegroundColor White
        try {
            Invoke-BootstrapDownload -Uri "$resolvedBase/$ArchiveName" -OutFile $zipPath
        } catch {
            # Prerelease-only repositories return 404 on /releases/latest; fall back to recent non-draft releases.
            $resolvedTag = Resolve-LatestReleaseTag -Repository $Repo -AssetName $ArchiveName
            if ([string]::IsNullOrWhiteSpace($resolvedTag)) {
                throw "Unable to download or locate a published $ArchiveName release in ${Repo}: $($_.Exception.Message)"
            }
            Write-Host "Resolved latest published release tag: $resolvedTag" -ForegroundColor DarkGray
            $resolvedBase = "https://github.com/$Repo/releases/download/$resolvedTag"
            Invoke-BootstrapDownload -Uri "$resolvedBase/$ArchiveName" -OutFile $zipPath
        }
    } else {
        $resolvedBase = "https://github.com/$Repo/releases/download/$Version"
        Write-Host "Downloading kb-rag-agent (windows-x86_64, $Version)..." -ForegroundColor White
        Invoke-BootstrapDownload -Uri "$resolvedBase/$ArchiveName" -OutFile $zipPath
    }

    Write-Host "Verifying SHA-256 checksum from $SumsName..." -ForegroundColor White
    Invoke-BootstrapDownload -Uri "$resolvedBase/$SumsName" -OutFile $sumsPath

    $expectedHash = Get-ExpectedSha256 -ChecksumsPath $sumsPath -AssetName $ArchiveName
    if ([string]::IsNullOrWhiteSpace($expectedHash)) {
        throw "Entry '$ArchiveName' not found in $SumsName; refusing to extract unverified archive."
    }

    $actualHash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -cne $expectedHash) {
        throw "SHA-256 checksum mismatch for $ArchiveName (expected $expectedHash, got $actualHash). Aborting before extraction."
    }
    Write-Host "Verified SHA-256 checksum ($actualHash)." -ForegroundColor Green

    Write-Host 'Extracting kb-rag-agent archive...' -ForegroundColor White
    Expand-Archive -LiteralPath $zipPath -DestinationPath $extractDir -Force

    # Defensively clear any Mark-of-the-Web zone identifiers on extracted files.
    Get-ChildItem -LiteralPath $extractDir -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object {
        try {
            Unblock-File -LiteralPath $_.FullName -ErrorAction SilentlyContinue
        } catch {
            # Best-effort: ignore filesystems without NTFS Alternate Data Streams.
        }
    }

    $installerScript = Join-Path $extractDir 'install-windows.ps1'
    $agentExe = Join-Path $extractDir 'kb-rag-agent.exe'
    if (-not (Test-Path -LiteralPath $installerScript -PathType Leaf)) {
        throw "Extracted archive is missing 'install-windows.ps1'."
    }
    if (-not (Test-Path -LiteralPath $agentExe -PathType Leaf)) {
        throw "Extracted archive is missing 'kb-rag-agent.exe'."
    }

    $installerParams = @{
        Server = $Server
    }
    if (-not [string]::IsNullOrWhiteSpace($Token)) {
        $installerParams['Token'] = $Token.Trim()
    }
    if (-not [string]::IsNullOrWhiteSpace($VaultPath)) {
        $installerParams['VaultPath'] = $VaultPath.Trim()
    }
    if ($PSBoundParameters.ContainsKey('InstallAutoStart')) {
        $installerParams['InstallAutoStart'] = $InstallAutoStart.IsPresent
    }
    if ($PSBoundParameters.ContainsKey('RunNow')) {
        $installerParams['RunNow'] = $RunNow.IsPresent
    }
    if ($PSBoundParameters.ContainsKey('SkipLlm')) {
        $installerParams['SkipLlm'] = $SkipLlm.IsPresent
    }
    if (-not [string]::IsNullOrWhiteSpace($InstallDir)) {
        $installerParams['InstallDir'] = $InstallDir.Trim()
    }
    if (-not [string]::IsNullOrWhiteSpace($ConfigPath)) {
        $installerParams['ConfigPath'] = $ConfigPath.Trim()
    }
    if (-not [string]::IsNullOrWhiteSpace($TaskName)) {
        $installerParams['TaskName'] = $TaskName.Trim()
    }

    $global:LASTEXITCODE = 0
    & $installerScript @installerParams
    if ($global:LASTEXITCODE -ne 0) {
        throw "install-windows.ps1 exited with code $global:LASTEXITCODE."
    }
} finally {
    $Token = ''
    if ($null -ne $installerParams -and $installerParams.ContainsKey('Token')) {
        $installerParams['Token'] = ''
        $installerParams.Remove('Token')
    }
    if (-not [string]::IsNullOrWhiteSpace($tempRoot) -and (Test-Path -LiteralPath $tempRoot)) {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
