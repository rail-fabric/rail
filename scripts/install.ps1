# SPDX-FileCopyrightText: 2026 Rail Contributors
# SPDX-License-Identifier: Apache-2.0
#
# Native checksum-verifying Windows installer for the Rail CLI.
# Always verifies the downloaded archive against SHA256SUMS.txt before install.
# There is no switch or environment variable to skip checksum verification.

[CmdletBinding()]
param(
    [string]$Version = '0.2.3',
    [string]$InstallDir = (Join-Path $env:USERPROFILE '.local\bin'),
    [string]$BaseUrl = '',
    [string]$ReleaseDir = ''
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Get-ExpectedHash {
    param(
        [string]$SumsPath,
        [string]$AssetName
    )
    $lines = @(Get-Content -LiteralPath $SumsPath -ErrorAction Stop)
    $hashes = @()
    foreach ($raw in $lines) {
        $line = $raw.TrimEnd("`r")
        if ($line.Trim() -eq '' -or $line.TrimStart().StartsWith('#')) {
            continue
        }
        $m = [regex]::Match($line, '^([0-9A-Fa-f]{64})[ \t]+\*?(.+?)\s*$')
        if (-not $m.Success) {
            throw 'malformed checksum line in SHA256SUMS.txt'
        }
        $hash = $m.Groups[1].Value.ToLowerInvariant()
        $name = $m.Groups[2].Value.Trim()
        if ($name -ceq $AssetName) {
            $hashes += $hash
        }
    }
    if ($hashes.Count -ne 1) {
        throw "SHA256SUMS.txt must contain exactly one entry for $AssetName (found $($hashes.Count))"
    }
    $expected = $hashes[0]
    if ($expected -eq ('0' * 64)) {
        throw 'refusing zero checksum'
    }
    return $expected
}

function Get-Sha256Hex {
    param([string]$Path)
    $stream = $null
    $hasher = $null
    try {
        $stream = [System.IO.File]::OpenRead($Path)
        $hasher = [System.Security.Cryptography.SHA256]::Create()
        $bytes = $hasher.ComputeHash($stream)
        return ([BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant())
    } finally {
        if ($hasher) { $hasher.Dispose() }
        if ($stream) { $stream.Dispose() }
    }
}

function Save-RemoteFile {
    param(
        [string]$Url,
        [string]$OutFile,
        [string]$Label
    )
    try {
        Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing -ErrorAction Stop
    } catch {
        throw "download failed for $Label"
    }
}

function Test-DirOnPath {
    param(
        [string]$Dir,
        [string]$PathValue
    )
    if ([string]::IsNullOrWhiteSpace($PathValue)) {
        return $false
    }
    $clean = $Dir.TrimEnd([char[]]@('\', '/'))
    foreach ($entry in $PathValue.Split(';')) {
        $candidate = $entry.Trim().Trim('"').TrimEnd([char[]]@('\', '/'))
        if ($candidate -ne '' -and $candidate -ieq $clean) {
            return $true
        }
    }
    return $false
}

$tempDir = $null
$failed = $false
try {
    if ($Version.StartsWith('v')) {
        $Version = $Version.Substring(1)
    }
    if ($Version -notmatch '^[0-9A-Za-z._-]+$') {
        throw "invalid version: $Version"
    }
    if ([string]::IsNullOrWhiteSpace($InstallDir)) {
        throw 'install directory is empty'
    }
    if ($ReleaseDir -ne '' -and $BaseUrl -ne '') {
        throw '-ReleaseDir and -BaseUrl are mutually exclusive'
    }

    $archRaw = $env:PROCESSOR_ARCHITECTURE
    if ($env:PROCESSOR_ARCHITEW6432) {
        $archRaw = $env:PROCESSOR_ARCHITEW6432
    }
    try {
        $runtimeArch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
        if ($runtimeArch) {
            $archRaw = $runtimeArch
        }
    } catch {
    }
    $arch = ''
    switch ($archRaw.ToLowerInvariant()) {
        'amd64' { $arch = 'amd64' }
        'x64' { $arch = 'amd64' }
        'arm64' { $arch = 'arm64' }
        default { throw "unsupported architecture: $archRaw" }
    }

    $asset = "rail_${Version}_windows_${arch}.zip"
    $sumsName = 'SHA256SUMS.txt'
    $tempRoot = [System.IO.Path]::GetTempPath()
    $tempDir = Join-Path $tempRoot ('rail-install-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tempDir -Force | Out-Null

    $sourceDir = $null
    if ($ReleaseDir -ne '') {
        if (-not (Test-Path -LiteralPath $ReleaseDir -PathType Container)) {
            throw "release directory not found: $ReleaseDir"
        }
        $sourceDir = (Resolve-Path -LiteralPath $ReleaseDir).Path
    } elseif ($BaseUrl -ne '') {
        $uri = $null
        if (-not [Uri]::TryCreate($BaseUrl, [UriKind]::Absolute, [ref]$uri)) {
            throw "invalid base URL: $BaseUrl"
        }
        if ($uri.Scheme -eq 'https') {
        } elseif ($uri.Scheme -eq 'http' -and ($uri.Host -eq '127.0.0.1' -or $uri.Host -eq 'localhost' -or $uri.Host -eq '::1')) {
        } elseif ($uri.Scheme -eq 'file') {
            $sourceDir = $uri.LocalPath
            if (-not (Test-Path -LiteralPath $sourceDir -PathType Container)) {
                throw "file URL directory not found: $sourceDir"
            }
        } else {
            throw 'insecure or unsupported base URL; use https:// (loopback http:// is allowed for local tests)'
        }
    } else {
        $BaseUrl = "https://github.com/rail-fabric/rail/releases/download/v${Version}"
    }

    $zipPath = Join-Path $tempDir $asset
    $sumsPath = Join-Path $tempDir $sumsName
    if ($sourceDir) {
        $srcZip = Join-Path $sourceDir $asset
        $srcSums = Join-Path $sourceDir $sumsName
        if (-not (Test-Path -LiteralPath $srcSums -PathType Leaf)) {
            throw 'SHA256SUMS.txt is required; refusing to install without verification'
        }
        if (-not (Test-Path -LiteralPath $srcZip -PathType Leaf)) {
            throw "release asset not found: $asset"
        }
        Copy-Item -LiteralPath $srcSums -Destination $sumsPath -Force
        Copy-Item -LiteralPath $srcZip -Destination $zipPath -Force
    } else {
        $base = $BaseUrl.TrimEnd('/')
        Save-RemoteFile -Url "$base/$sumsName" -OutFile $sumsPath -Label $sumsName
        Save-RemoteFile -Url "$base/$asset" -OutFile $zipPath -Label $asset
    }

    $expected = Get-ExpectedHash -SumsPath $sumsPath -AssetName $asset
    $actual = Get-Sha256Hex -Path $zipPath
    if ($actual -ne $expected) {
        throw "checksum mismatch for $asset (expected $expected, got $actual)"
    }

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [System.IO.Compression.ZipFile]::OpenRead($zipPath)
    try {
        $entries = @($archive.Entries | Where-Object { $_.Name -ieq 'rail.exe' -and $_.FullName -notmatch '[\\/]' })
        if ($entries.Count -ne 1) {
            throw "archive $asset must contain exactly one rail.exe"
        }
        $extracted = Join-Path $tempDir 'rail.exe'
        [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entries[0], $extracted, $true)
    } finally {
        $archive.Dispose()
    }

    if (-not (Test-Path -LiteralPath $InstallDir -PathType Container)) {
        New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    }
    $dest = Join-Path $InstallDir 'rail.exe'
    $staging = Join-Path $InstallDir ('.rail-install-' + [Guid]::NewGuid().ToString('N') + '.tmp')
    Copy-Item -LiteralPath $extracted -Destination $staging -Force
    if (Test-Path -LiteralPath $dest -PathType Leaf) {
        $backup = Join-Path $tempDir 'rail.exe.bak'
        [System.IO.File]::Replace($staging, $dest, $backup)
    } else {
        [System.IO.File]::Move($staging, $dest)
    }

    $versionOut = @(& $dest version)
    if ($LASTEXITCODE -ne 0) {
        throw "installed binary failed version check (exit $LASTEXITCODE)"
    }
    Write-Output "installed $dest"
    Write-Output "version $($versionOut -join ' ')"
    Write-Output "sha256 $actual"

    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $onPath = (Test-DirOnPath -Dir $InstallDir -PathValue $env:Path) -or (Test-DirOnPath -Dir $InstallDir -PathValue $userPath)
    if (-not $onPath) {
        $cleanDir = $InstallDir.TrimEnd([char[]]@('\', '/'))
        $posixDir = $cleanDir -replace '\\', '/'
        Write-Output ''
        Write-Output "warning: $InstallDir is not on PATH"
        Write-Output 'Add Rail to PATH, then open a new shell:'
        Write-Output '  PowerShell (current session):'
        Write-Output ('    $env:Path = "' + $cleanDir + ';$env:Path"')
        Write-Output '  PowerShell (persist for current user):'
        Write-Output ('    [Environment]::SetEnvironmentVariable("Path", "' + $cleanDir + ';" + [Environment]::GetEnvironmentVariable("Path","User"), "User")')
        Write-Output '  cmd.exe (current session):'
        Write-Output ('    set "PATH=' + $cleanDir + ';%PATH%"')
        Write-Output '  POSIX shells (Git Bash / WSL):'
        Write-Output ('    export PATH="' + $posixDir + ':$PATH"')
    }
} catch {
    [Console]::Error.WriteLine("install.ps1: $($_.Exception.Message)")
    $failed = $true
} finally {
    if ($tempDir -and (Test-Path -LiteralPath $tempDir)) {
        Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
if ($failed) {
    exit 1
}
exit 0
