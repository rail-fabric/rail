# SPDX-FileCopyrightText: 2026 Rail Contributors
# SPDX-License-Identifier: Apache-2.0
# Unified cross-language conformance suite for specs/vectors/phase1..phase4.json.
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

function Invoke-Step([string]$Label, [scriptblock]$Block) {
    Write-Host "[conformance] $Label"
    & $Block
    if ($LASTEXITCODE -ne 0) { throw "conformance step failed: $Label (exit $LASTEXITCODE)" }
}

$env:CARGO_HTTP_TIMEOUT = if ($env:CARGO_HTTP_TIMEOUT) { $env:CARGO_HTTP_TIMEOUT } else { "20" }
$env:CARGO_NET_RETRY = if ($env:CARGO_NET_RETRY) { $env:CARGO_NET_RETRY } else { "1" }
if (-not $env:RUSTUP_TOOLCHAIN) { $env:RUSTUP_TOOLCHAIN = "1.90.0-x86_64-pc-windows-gnu" }
$winlibs = "C:/Users/kreat/AppData/Local/Microsoft/WinGet/Packages/BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe/mingw64/bin"
if (Test-Path $winlibs) { $env:PATH = "$winlibs;$env:PATH" }

Invoke-Step "Go phase1-phase4 vectors" {
    Push-Location core
    go test -count=1 -run 'TestPhase1EnvelopeVector|TestPhase3WebhookVectors|TestPhase4EgressGuardVectors|TestPhase4PolicyV3CompileAndParse|TestPhase4RecoveryInspectionAndRepair' .
    if ($LASTEXITCODE -ne 0) { Pop-Location; throw "go core vectors failed" }
    go test -count=1 -run 'TestPhase4EgressGuardPolicyCompileJSONAndTOML' ./policyfile
    if ($LASTEXITCODE -ne 0) { Pop-Location; throw "go policyfile vectors failed" }
    Pop-Location
}
Invoke-Step "Rust phase1-phase4 vectors" {
    Push-Location packages/rust/rail-verify
    cargo test --locked
    if ($LASTEXITCODE -ne 0) { Pop-Location; throw "rust rail-verify failed" }
    Pop-Location
    Push-Location packages/rust/rail-sdk
    cargo test --locked
    if ($LASTEXITCODE -ne 0) { Pop-Location; throw "rust rail-sdk failed" }
    Pop-Location
}
Invoke-Step "Node.js phase1-phase4 vectors" {
    Push-Location packages/npm/sdk
    npm test
    if ($LASTEXITCODE -ne 0) { Pop-Location; throw "node sdk failed" }
    Pop-Location
}
Invoke-Step "Python phase1-phase4 vectors" {
    Push-Location packages/python
    python -m unittest test_conformance_vectors test_rail_agent
    if ($LASTEXITCODE -ne 0) { Pop-Location; throw "python vectors failed" }
    Pop-Location
}
Write-Host "[conformance] PASS: all shared golden vectors agree across Go, Rust, Node.js, and Python"
