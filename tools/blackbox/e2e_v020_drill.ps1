# SPDX-FileCopyrightText: 2026 Rail Contributors
# SPDX-License-Identifier: Apache-2.0
# Windows entry point for the enterprise v0.2.0 lifecycle drill. Delegates to
# the POSIX bash harness under Git Bash so both platforms execute the exact
# same 11 stages.
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
if (-not $env:RUSTUP_TOOLCHAIN) { $env:RUSTUP_TOOLCHAIN = "1.90.0-x86_64-pc-windows-gnu" }
$env:CARGO_HTTP_TIMEOUT = if ($env:CARGO_HTTP_TIMEOUT) { $env:CARGO_HTTP_TIMEOUT } else { "20" }
$env:CARGO_NET_RETRY = if ($env:CARGO_NET_RETRY) { $env:CARGO_NET_RETRY } else { "1" }
$winlibs = "C://Users//kreat//AppData//Local//Microsoft//WinGet//Packages//BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe//mingw64//bin"
if (Test-Path $winlibs) { $env:PATH = "$winlibs;$env:PATH" }
$candidates = @()
if ($env:RAIL_BASH) { $candidates += $env:RAIL_BASH }
$gitCmd = Get-Command git -ErrorAction SilentlyContinue
if ($gitCmd -and $gitCmd.Source) {
    $gitRoot = Split-Path (Split-Path $gitCmd.Source -Parent) -Parent
    $candidates += (Join-Path $gitRoot "bin\bash.exe")
    $candidates += (Join-Path $gitRoot "usr\bin\bash.exe")
}
$candidates += (Join-Path $env:ProgramFiles "Git\bin\bash.exe")
$candidates += (Get-ChildItem "$env:USERPROFILE\.workbuddy-ai\binaries\PortableGit\versions\*\bin\bash.exe" -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
$bash = $candidates | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
if (-not $bash) {
    throw "Git Bash is required to run the enterprise lifecycle drill (set RAIL_BASH to bash.exe)"
}
& $bash (Join-Path $PSScriptRoot "e2e_v020_drill.sh")
if ($LASTEXITCODE -ne 0) {
    throw "enterprise v0.2.2 drill failed (exit $LASTEXITCODE)"
}
