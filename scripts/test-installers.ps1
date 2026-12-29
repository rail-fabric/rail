# SPDX-FileCopyrightText: 2026 Rail Contributors
# SPDX-License-Identifier: Apache-2.0
#
# Offline installer verification for scripts/install.ps1 (Windows PowerShell)
# and scripts/install.sh (Git Bash / POSIX) using a loopback mock HTTP server.
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$work = Join-Path ([System.IO.Path]::GetTempPath()) ('rail-installer-test-' + [Guid]::NewGuid().ToString('N'))
$server = $null
$failed = $false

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

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

try {
    New-Item -ItemType Directory -Path $work -Force | Out-Null
    $stage = Join-Path $work 'stage'
    New-Item -ItemType Directory -Path $stage -Force | Out-Null
    $railExe = Join-Path $stage 'rail.exe'
    Push-Location (Join-Path $root 'cmd\rail')
    try {
        & go build -trimpath -buildvcs=false -o $railExe .
        if ($LASTEXITCODE -ne 0) { throw 'go build rail.exe failed' }
    } finally {
        Pop-Location
    }

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $assetName = 'rail_0.2.2_windows_amd64.zip'
    $zipPath = Join-Path $work $assetName
    [System.IO.Compression.ZipFile]::CreateFromDirectory($stage, $zipPath)
    $hash = Get-Sha256Hex -Path $zipPath

    $assets = Join-Path $work 'assets'
    New-Item -ItemType Directory -Path $assets -Force | Out-Null
    Copy-Item -LiteralPath $zipPath -Destination (Join-Path $assets $assetName)
    Set-Content -LiteralPath (Join-Path $assets 'SHA256SUMS.txt') -Value "$hash  $assetName" -Encoding Ascii

    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $listener.Start()
    $port = $listener.LocalEndpoint.Port
    $listener.Stop()
    $server = Start-Process -FilePath 'python' -ArgumentList @('-m', 'http.server', "$port", '--bind', '127.0.0.1', '--directory', $assets) -PassThru -WindowStyle Hidden
    $ready = $false
    for ($i = 0; $i -lt 50; $i++) {
        try {
            $client = [System.Net.Sockets.TcpClient]::new()
            $client.Connect('127.0.0.1', $port)
            $client.Close()
            $ready = $true
            break
        } catch {
            Start-Sleep -Milliseconds 100
        }
    }
    Assert-True $ready 'mock HTTP server did not start'

    $installer = Join-Path $root 'scripts\install.ps1'
    $installDir = Join-Path $work 'install dir with spaces'
    $out = @(& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $installer -Version 0.2.2 -InstallDir $installDir -BaseUrl "http://127.0.0.1:$port" 2>&1)
    $code = $LASTEXITCODE
    $text = ($out | ForEach-Object { $_.ToString() }) -join "`n"
    Assert-True ($code -eq 0) "valid install exit $code`: $text"
    Assert-True (Test-Path -LiteralPath (Join-Path $installDir 'rail.exe')) 'valid install did not write rail.exe'
    Assert-True ($text -match '\$env:Path') 'missing PowerShell PATH warning'
    Assert-True ($text -match '\[Environment\]::SetEnvironmentVariable') 'missing persistent PATH warning'
    Assert-True ($text -match 'export PATH=') 'missing POSIX PATH warning'

    # When the directory is already on PATH, no warning is printed.
    $oldPath = $env:Path
    try {
        $env:Path = "$installDir;$oldPath"
        $out = @(& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $installer -Version 0.2.2 -InstallDir $installDir -BaseUrl "http://127.0.0.1:$port" 2>&1)
        $code = $LASTEXITCODE
        $text = ($out | ForEach-Object { $_.ToString() }) -join "`n"
        Assert-True ($code -eq 0) "PATH-present install exit $code`: $text"
        Assert-True ($text -notmatch 'is not on PATH') "unexpected PATH warning: $text"
    } finally {
        $env:Path = $oldPath
    }

    # Bad checksum must fail closed and not install.
    $badDir = Join-Path $work 'bad-assets'
    New-Item -ItemType Directory -Path $badDir -Force | Out-Null
    Copy-Item -LiteralPath $zipPath -Destination (Join-Path $badDir $assetName)
    Set-Content -LiteralPath (Join-Path $badDir 'SHA256SUMS.txt') -Value (('0' * 63) + '1' + "  $assetName") -Encoding Ascii
    $badInstall = Join-Path $work 'bad-install'
    $out = @(& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $installer -Version 0.2.2 -InstallDir $badInstall -ReleaseDir $badDir 2>&1)
    $code = $LASTEXITCODE
    $text = ($out | ForEach-Object { $_.ToString() }) -join "`n"
    Assert-True ($code -ne 0) "bad checksum unexpectedly succeeded: $text"
    Assert-True ($text -match 'checksum mismatch') "bad checksum missing diagnostic: $text"
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $badInstall 'rail.exe'))) 'bad checksum installed a binary'

    # Missing SHA256SUMS entry must fail closed.
    $missingDir = Join-Path $work 'missing-assets'
    New-Item -ItemType Directory -Path $missingDir -Force | Out-Null
    Copy-Item -LiteralPath $zipPath -Destination (Join-Path $missingDir $assetName)
    Set-Content -LiteralPath (Join-Path $missingDir 'SHA256SUMS.txt') -Value "$hash  other_asset.zip" -Encoding Ascii
    $out = @(& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $installer -Version 0.2.2 -InstallDir (Join-Path $work 'missing-install') -ReleaseDir $missingDir 2>&1)
    $code = $LASTEXITCODE
    $text = ($out | ForEach-Object { $_.ToString() }) -join "`n"
    Assert-True ($code -ne 0) "missing checksum entry unexpectedly succeeded: $text"
    Assert-True ($text -match 'must contain exactly one entry') "missing entry diagnostic: $text"

    # install.sh PATH warning + zip extraction on Windows Git Bash.
    $bashExe = $null
    foreach ($candidate in @((Join-Path $env:ProgramFiles 'Git\bin\bash.exe'), (Join-Path $env:ProgramFiles 'Git\usr\bin\bash.exe'))) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) { $bashExe = $candidate; break }
    }
    Assert-True ($null -ne $bashExe) 'Git Bash not found for install.sh test'
    $gitUsrBin = Join-Path (Split-Path -Parent (Split-Path -Parent $bashExe)) 'usr\bin'
    $shInstallRoot = Join-Path $work 'home'
    $shInstallDir = Join-Path $shInstallRoot '.local\bin'
    $oldHome = $env:HOME
    $oldPath = $env:Path
    try {
        $env:HOME = $shInstallRoot
        $env:Path = "$gitUsrBin;$env:ProgramFiles\Git\bin;C:\Windows\System32;C:\Windows"
        $shOut = @(& $bashExe (Join-Path $root 'scripts\install.sh') --version 0.2.2 --release-dir $assets 2>&1)
        $shCode = $LASTEXITCODE
        $shText = ($shOut | ForEach-Object { $_.ToString() }) -join "`n"
        Assert-True ($shCode -eq 0) "install.sh exit $shCode`: $shText"
        Assert-True (Test-Path -LiteralPath (Join-Path $shInstallDir 'rail.exe')) 'install.sh did not install rail.exe from zip'
        Assert-True ($shText -match 'export PATH="\$HOME/\.local/bin:\$PATH"') 'install.sh missing POSIX PATH line'
        Assert-True ($shText -match '\$env:Path') 'install.sh missing PowerShell PATH line'
        Assert-True ($shText -match '\[Environment\]::SetEnvironmentVariable') 'install.sh missing persistent PATH line'
    } finally {
        $env:HOME = $oldHome
        $env:Path = $oldPath
    }

    Write-Output 'installer tests PASS'
} catch {
    [Console]::Error.WriteLine("installer tests FAIL: $($_.Exception.Message)")
    $failed = $true
} finally {
    if ($server) {
        try { Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue } catch {}
    }
    if (Test-Path -LiteralPath $work) {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}
if ($failed) { exit 1 }
exit 0
