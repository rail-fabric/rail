# SPDX-FileCopyrightText: 2026 Rail Contributors
# SPDX-License-Identifier: Apache-2.0
#
# Cross-OS developer-experience smoke test (Windows PowerShell).
# Builds rail.exe into a temp folder with spaces, verifies scripts/install.ps1
# against a loopback mock release server, then runs the blind SKILL.md-only
# cold-start journey: init, doctor, policy compile/test, exec, hybrid receipt
# verify, escrow approve, and ephemeral-port serve + trust-bundle verify.

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$Repo = Split-Path -Parent $PSScriptRoot
$Root = Join-Path ([System.IO.Path]::GetTempPath()) ('rail user smoke ' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
$Bin = Join-Path $Root 'rail user test\bin'
$Ws = Join-Path $Root 'workspace with spaces'
$Assets = Join-Path $Root 'mock release'
$InstallDir = Join-Path $Root 'install bin'
$MockDir = Join-Path $Root 'mockserver'
$serveProc = $null
$mockProc = $null
$failed = $false

function Fail([string]$Message) {
    throw $Message
}

function Write-Utf8NoBom([string]$Path, [string]$Text) {
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Text, $enc)
}

function Invoke-Rail {
    param([string[]]$RailArgs)
    $outFile = Join-Path $Root ('out-' + [Guid]::NewGuid().ToString('N') + '.txt')
    $errFile = Join-Path $Root ('err-' + [Guid]::NewGuid().ToString('N') + '.txt')
    & rail @RailArgs > $outFile 2> $errFile
    $code = $LASTEXITCODE
    $stdout = ''
    $stderr = ''
    if (Test-Path -LiteralPath $outFile) {
        $raw = Get-Content -LiteralPath $outFile -Raw -ErrorAction SilentlyContinue
        if ($null -ne $raw) { $stdout = [string]$raw }
        Remove-Item -LiteralPath $outFile -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $errFile) {
        $raw = Get-Content -LiteralPath $errFile -Raw -ErrorAction SilentlyContinue
        if ($null -ne $raw) { $stderr = [string]$raw }
        Remove-Item -LiteralPath $errFile -Force -ErrorAction SilentlyContinue
    }
    return @{ Code = $code; Out = $stdout; Err = $stderr }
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

function Get-SkillBlock {
    param([string]$Path, [string]$Marker, [string]$Lang)
    $lines = @(Get-Content -LiteralPath $Path)
    $found = $false
    $inBlock = $false
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($line in $lines) {
        if (-not $found) {
            if ($line.Contains($Marker)) { $found = $true }
            continue
        }
        if (-not $inBlock) {
            if ($line.Trim() -eq ('```' + $Lang)) { $inBlock = $true }
            continue
        }
        if ($line.Trim() -eq '```') { break }
        $out.Add($line)
    }
    return ($out -join "`n")
}

try {
    New-Item -ItemType Directory -Path $Bin -Force | Out-Null
    New-Item -ItemType Directory -Path $Ws -Force | Out-Null
    New-Item -ItemType Directory -Path $Assets -Force | Out-Null
    New-Item -ItemType Directory -Path $MockDir -Force | Out-Null

    # 1. Build rail.exe into a temp folder with spaces, not yet on PATH.
    Push-Location (Join-Path $Repo 'cmd\rail')
    try {
        & go build -trimpath -buildvcs=false -o (Join-Path $Bin 'rail.exe') .
        if ($LASTEXITCODE -ne 0) { Fail 'go build rail.exe failed' }
    } finally {
        Pop-Location
    }

    # 2. Loopback mock release server on an OS-assigned port.
    $mockSource = @'
package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		os.Exit(1)
	}
	fmt.Println(ln.Addr().String())
	srv := &http.Server{Handler: http.FileServer(http.Dir(os.Args[1]))}
	go srv.Serve(ln)
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	<-ch
	_ = srv.Close()
}
'@
    Write-Utf8NoBom (Join-Path $MockDir 'main.go') $mockSource
    Write-Utf8NoBom (Join-Path $MockDir 'go.mod') "module mockserver`n`ngo 1.22`n"
    Push-Location $MockDir
    try {
        & go build -trimpath -buildvcs=false -o (Join-Path $MockDir 'mockserver.exe') .
        if ($LASTEXITCODE -ne 0) { Fail 'go build mockserver failed' }
    } finally {
        Pop-Location
    }
    $mockOut = Join-Path $Root 'mock.out'
    $mockErr = Join-Path $Root 'mock.err'
    $mockProc = Start-Process -FilePath (Join-Path $MockDir 'mockserver.exe') -ArgumentList @(('"' + $Assets + '"')) -PassThru -RedirectStandardOutput $mockOut -RedirectStandardError $mockErr
    $mockAddr = ''
    for ($i = 0; $i -lt 100; $i++) {
        if (Test-Path -LiteralPath $mockOut) {
            $raw = Get-Content -LiteralPath $mockOut -Raw -ErrorAction SilentlyContinue
            if ($raw -and $raw.Trim() -ne '') {
                $mockAddr = ($raw.Trim() -split "`r?`n")[0].Trim()
                if ($mockAddr) { break }
            }
        }
        if ($mockProc.HasExited) { break }
        Start-Sleep -Milliseconds 100
    }
    if ($mockAddr -notmatch '^127\.0\.0\.1:\d+$') {
        Fail "mock server did not report a loopback address: $mockAddr"
    }

    # 3. Verify scripts/install.ps1 against the mock server and PATH warning.
    $archRaw = $env:PROCESSOR_ARCHITECTURE
    if ($env:PROCESSOR_ARCHITEW6432) { $archRaw = $env:PROCESSOR_ARCHITEW6432 }
    try {
        $runtimeArch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
        if ($runtimeArch) { $archRaw = $runtimeArch }
    } catch {
    }
    $arch = ''
    switch ($archRaw.ToLowerInvariant()) {
        'amd64' { $arch = 'amd64' }
        'x64' { $arch = 'amd64' }
        'arm64' { $arch = 'arm64' }
        default { Fail "unsupported architecture: $archRaw" }
    }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $stage = Join-Path $Root 'zip stage'
    New-Item -ItemType Directory -Path $stage -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $Bin 'rail.exe') -Destination (Join-Path $stage 'rail.exe') -Force
    $asset = "rail_0.3.0_windows_${arch}.zip"
    $zipPath = Join-Path $Assets $asset
    [System.IO.Compression.ZipFile]::CreateFromDirectory($stage, $zipPath)
    $hash = Get-Sha256Hex -Path $zipPath
    Write-Utf8NoBom (Join-Path $Assets 'SHA256SUMS.txt') ("$hash  $asset`n")

    $installScript = Join-Path $Repo 'scripts\install.ps1'
    $installOut = Join-Path $Root 'install.out'
    $installErr = Join-Path $Root 'install.err'
    $installProc = Start-Process -FilePath 'powershell.exe' -ArgumentList @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $installScript + '"'),
        '-Version', '0.3.0', '-InstallDir', ('"' + $InstallDir + '"'), '-BaseUrl', ('"http://' + $mockAddr + '"')
    ) -Wait -PassThru -RedirectStandardOutput $installOut -RedirectStandardError $installErr
    $installText = ''
    if (Test-Path -LiteralPath $installOut) { $installText += [string](Get-Content -LiteralPath $installOut -Raw -ErrorAction SilentlyContinue) }
    if (Test-Path -LiteralPath $installErr) { $installText += [string](Get-Content -LiteralPath $installErr -Raw -ErrorAction SilentlyContinue) }
    if ($installProc.ExitCode -ne 0) { Fail "install.ps1 failed ($($installProc.ExitCode)): $installText" }
    $installedExe = Join-Path $InstallDir 'rail.exe'
    if (-not (Test-Path -LiteralPath $installedExe -PathType Leaf)) { Fail 'install.ps1 did not install rail.exe' }
    $installedVersion = @(& $installedExe version 2>&1)
    if ($LASTEXITCODE -ne 0) { Fail 'installed rail.exe version failed' }
    if ($installText -notmatch '\$env:Path') { Fail "install.ps1 missing PowerShell PATH warning: $installText" }
    if ($installText -notmatch '\[Environment\]::SetEnvironmentVariable') { Fail "install.ps1 missing persistent PATH warning: $installText" }
    if ($installText -notmatch 'export PATH=') { Fail "install.ps1 missing POSIX PATH warning: $installText" }

    $env:Path = "$Bin;$env:Path"

    # 4. Blind SKILL.md-only cold-start journey.
    $r = Invoke-Rail @('version')
    if ($r.Code -ne 0 -or $r.Out -notmatch '^[0-9]+\.[0-9]+\.[0-9]+') { Fail "rail version failed: $($r.Out) $($r.Err)" }

    $r = Invoke-Rail @('init', '--workspace', $Ws)
    if ($r.Code -ne 0) { Fail "rail init failed ($($r.Code)): $($r.Out) $($r.Err)" }

    $r = Invoke-Rail @('doctor', '--workspace', $Ws, '--json')
    if ($r.Code -ne 0 -and $r.Code -ne 2) { Fail "rail doctor failed ($($r.Code)): $($r.Out) $($r.Err)" }
    try {
        $doc = $r.Out | ConvertFrom-Json
        if (-not $doc.checks -or @($doc.checks).Count -lt 1) { Fail 'rail doctor JSON has no checks' }
    } catch {
        Fail "rail doctor did not emit valid JSON: $($r.Out)"
    }

    $skillPath = Join-Path $Repo 'SKILL.md'
    $wsBlock = Get-SkillBlock -Path $skillPath -Marker '### 1. `rail.workspace.json`' -Lang 'json'
    $tomlBlock = Get-SkillBlock -Path $skillPath -Marker '### 2. `rail.toml`' -Lang 'toml'
    $casesBlock = Get-SkillBlock -Path $skillPath -Marker '### 3. `policy-cases.json`' -Lang 'json'
    if ([string]::IsNullOrWhiteSpace($wsBlock)) { Fail 'SKILL.md rail.workspace.json block missing' }
    if ([string]::IsNullOrWhiteSpace($tomlBlock)) { Fail 'SKILL.md rail.toml block missing' }
    if ([string]::IsNullOrWhiteSpace($casesBlock)) { Fail 'SKILL.md policy-cases.json block missing' }

    $initCfg = Get-Content -LiteralPath (Join-Path $Ws 'rail.workspace.json') -Raw | ConvertFrom-Json
    $wsBlock = $wsBlock.Replace('<workload_id from rail init>', [string]$initCfg.workload_id)
    $wsBlock = $wsBlock.Replace('<verifier_pub_hex from rail init>', [string]$initCfg.verifier_pub_hex)
    $wsBlock = $wsBlock.Replace('<reference_measurement_hex from rail init>', [string]$initCfg.reference_measurement_hex)
    $wsBlock = $wsBlock.Replace('<approver_id from rail init>', [string]$initCfg.approver_id)
    if ($wsBlock -match 'from rail init>') { Fail 'unresolved placeholder in SKILL.md workspace block' }
    Write-Utf8NoBom (Join-Path $Ws 'rail.workspace.json') ($wsBlock + "`n")
    Write-Utf8NoBom (Join-Path $Ws 'rail.toml') ($tomlBlock + "`n")
    Write-Utf8NoBom (Join-Path $Ws 'policy-cases.json') ($casesBlock + "`n")

    $r = Invoke-Rail @('policy', 'compile', '--file', (Join-Path $Ws 'rail.toml'), '--out', (Join-Path $Ws '.rail\policy.bin'))
    if ($r.Code -ne 0) { Fail "policy compile failed ($($r.Code)): $($r.Out) $($r.Err)" }
    $r = Invoke-Rail @('policy', 'test', '--file', (Join-Path $Ws '.rail\policy.bin'), '--cases', (Join-Path $Ws 'policy-cases.json'), '--json')
    if ($r.Code -ne 0) { Fail "policy test failed ($($r.Code)): $($r.Out) $($r.Err)" }
    $pt = $r.Out | ConvertFrom-Json
    if (-not $pt.passed) { Fail "policy test not passed: $($r.Out)" }

    $r = Invoke-Rail @('exec', '--workspace', $Ws, '--idempotency-key', '11111111111111111111111111111111', '--', 'cmd', '/c', 'echo', 'ok')
    if ($r.Code -ne 0 -or $r.Out -notmatch 'ok') { Fail "exec failed ($($r.Code)): $($r.Out) $($r.Err)" }

    $r = Invoke-Rail @('exec', '--workspace', $Ws, '--idempotency-key', '22222222222222222222222222222222', '--json', '--', 'cmd', '/c', 'echo', 'CHILD_STDOUT_SENTINEL')
    if ($r.Code -ne 0) { Fail "exec --json failed ($($r.Code)): $($r.Out) $($r.Err)" }
    try { $execJson = $r.Out | ConvertFrom-Json } catch { Fail "exec --json stdout is not valid JSON: $($r.Out)" }
    if (-not $execJson.child_stdout -or -not ([string]$execJson.child_stdout).Contains('CHILD_STDOUT_SENTINEL')) { Fail "exec --json child_stdout missing sentinel: $($r.Out)" }
    if ($null -eq $execJson.PSObject.Properties['child_stderr']) { Fail "exec --json missing child_stderr: $($r.Out)" }
    if (-not $r.Err.Contains('CHILD_STDOUT_SENTINEL')) { Fail 'child output missing from stderr' }

    $receipts = Join-Path $Ws '.rail\receipts'
    $r = Invoke-Rail @('verify', 'receipt',
        '--receipt', (Join-Path $receipts 'receipt.bin'),
        '--entry', (Join-Path $receipts 'entry.bin'),
        '--pub-file', (Join-Path $receipts 'log.pub'),
        '--mldsa-pub-file', (Join-Path $receipts 'mldsa.pub'),
        '--alg', 'both', '--pretty')
    if ($r.Code -ne 0 -or $r.Out -notmatch 'RAIL RECEIPT VERIFIED') {
        Fail "verify receipt failed ($($r.Code)): $($r.Out) $($r.Err)"
    }

    $r = Invoke-Rail @('exec', '--workspace', $Ws, '--amount', '600', '--idempotency-key', '33333333333333333333333333333333', '--', 'cmd', '/c', 'echo', 'escrow-demo')
    if ($r.Code -ne 2) { Fail "escrow exec exit $($r.Code) (want 2): $($r.Out) $($r.Err)" }
    $pending = @(Get-ChildItem -LiteralPath (Join-Path $Ws '.rail\pending') -Filter '*.json' -ErrorAction SilentlyContinue | Sort-Object Name)
    if ($pending.Count -lt 1) { Fail 'no pending escrow id written' }
    $escrowId = $pending[0].BaseName
    $r = Invoke-Rail @('approve', '--workspace', $Ws, '--escrow-id', $escrowId, '--json')
    if ($r.Code -ne 0) { Fail "approve failed ($($r.Code)): $($r.Out) $($r.Err)" }
    try { $appr = $r.Out | ConvertFrom-Json } catch { Fail "approve JSON invalid: $($r.Out)" }
    if (-not $appr.approved) { Fail "approve not approved: $($r.Out)" }

    # 5. Ephemeral-port serve, HTTP checks, trust-bundle verify, clean termination.
    $serveOut = Join-Path $Root 'serve.out'
    $serveErr = Join-Path $Root 'serve.err'
    $railExe = Join-Path $Bin 'rail.exe'
    $serveProc = Start-Process -FilePath $railExe -ArgumentList @(
        'serve', '--workspace', ('"' + $Ws + '"'), '--listen', '127.0.0.1:0', '--json'
    ) -PassThru -RedirectStandardOutput $serveOut -RedirectStandardError $serveErr
    $listen = ''
    for ($i = 0; $i -lt 200; $i++) {
        if (Test-Path -LiteralPath $serveOut) {
            $raw = Get-Content -LiteralPath $serveOut -Raw -ErrorAction SilentlyContinue
            if ($raw -and $raw.Trim() -ne '') {
                try {
                    $diag = $raw | ConvertFrom-Json
                    if ($diag.listening) { $listen = [string]$diag.listening; break }
                } catch {
                }
            }
        }
        if ($serveProc.HasExited) { break }
        Start-Sleep -Milliseconds 100
    }
    if (-not $listen) {
        $serveErrText = ''
        if (Test-Path -LiteralPath $serveErr) { $serveErrText = [string](Get-Content -LiteralPath $serveErr -Raw -ErrorAction SilentlyContinue) }
        Fail "serve did not report listening: $serveErrText"
    }
    if ($listen -notmatch '^127\.0\.0\.1:\d+$' -or $listen.EndsWith(':0')) {
        Fail "serve reported bad listening address: $listen"
    }

    $health = Invoke-WebRequest -Uri "http://$listen/healthz" -UseBasicParsing -ErrorAction Stop
    if ($health.StatusCode -ne 200 -or $health.Content -notmatch '"status":"ok"') { Fail "unexpected /healthz: $($health.StatusCode) $($health.Content)" }
    $disc = Invoke-WebRequest -Uri "http://$listen/.well-known/agent-plugin.json" -UseBasicParsing -ErrorAction Stop
    if ($disc.StatusCode -ne 200 -or $disc.Content -notmatch '"echo"') { Fail "discovery missing echo tool: $($disc.Content)" }
    $trustPath = Join-Path $Ws 'trust-bundle.json'
    Invoke-WebRequest -Uri "http://$listen/.well-known/rail-trust-bundle.json" -OutFile $trustPath -UseBasicParsing -ErrorAction Stop

    $r = Invoke-Rail @('verify', 'trust-bundle', '--bundle', $trustPath, '--allow-embedded-keys', '--json')
    if ($r.Code -ne 0) { Fail "verify trust-bundle failed ($($r.Code)): $($r.Out) $($r.Err)" }
    if ($r.Out -notmatch '"verified":true') { Fail "trust-bundle output not verified: $($r.Out)" }
    try { $tb = $r.Out | ConvertFrom-Json } catch { Fail "trust-bundle JSON invalid: $($r.Out)" }
    if (-not $tb.verified) { Fail "trust-bundle not verified: $($r.Out)" }

    # Standard MCP JSON-RPC 2.0 discovery (initialize + tools/list, no Mcp-Method header).
    $initBody = '{"jsonrpc":"2.0","id":"smoke-init","method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"dx-smoke","version":"1"}}}'
    $initResp = Invoke-WebRequest -Uri "http://$listen/mcp" -Method Post -ContentType 'application/json' -Body $initBody -UseBasicParsing -ErrorAction Stop
    if ($initResp.StatusCode -ne 200) { Fail "POST /mcp initialize status $($initResp.StatusCode)" }
    try { $initJson = $initResp.Content | ConvertFrom-Json } catch { Fail "initialize response not JSON: $($initResp.Content)" }
    if ($initJson.result.protocolVersion -ne '2026-07-28' -or $initJson.result.serverInfo.name -ne 'rail-mcp-gateway' -or $initJson.result.serverInfo.version -ne '0.3.0' -or $null -eq $initJson.result.capabilities.tools) {
        Fail "unexpected initialize result: $($initResp.Content)"
    }
    $listBody = '{"jsonrpc":"2.0","id":"smoke-list","method":"tools/list"}'
    $listResp = Invoke-WebRequest -Uri "http://$listen/mcp" -Method Post -ContentType 'application/json' -Body $listBody -UseBasicParsing -ErrorAction Stop
    if ($listResp.StatusCode -ne 200) { Fail "POST /mcp tools/list status $($listResp.StatusCode)" }
    try { $listJson = $listResp.Content | ConvertFrom-Json } catch { Fail "tools/list response not JSON: $($listResp.Content)" }
    $toolNames = @($listJson.result.tools | ForEach-Object { $_.name })
    if ($toolNames -notcontains 'echo') { Fail "tools/list missing echo: $($listResp.Content)" }
    # Fail-closed tools/call validation: missing tool name and malformed JSON-RPC.
    $badBody = '{"jsonrpc":"2.0","id":"smoke-bad","method":"tools/call","params":{"arguments":{}}}'
    $badResp = Invoke-WebRequest -Uri "http://$listen/mcp" -Method Post -ContentType 'application/json' -Body $badBody -UseBasicParsing -ErrorAction Stop
    if ($badResp.StatusCode -ne 200) { Fail "fail-closed tools/call status $($badResp.StatusCode)" }
    try { $badJson = $badResp.Content | ConvertFrom-Json } catch { Fail "tools/call error not JSON: $($badResp.Content)" }
    if ($badJson.error.code -ne -32602 -and $badJson.error.code -ne -32600) { Fail "missing tool name not rejected fail-closed: $($badResp.Content)" }
    $malBody = '{"jsonrpc":'
    $malResp = Invoke-WebRequest -Uri "http://$listen/mcp" -Method Post -ContentType 'application/json' -Body $malBody -UseBasicParsing -ErrorAction Stop
    try { $malJson = $malResp.Content | ConvertFrom-Json } catch { Fail "malformed response not JSON: $($malResp.Content)" }
    if ($malJson.error.code -ne -32600 -and $malJson.error.code -ne -32602) { Fail "malformed JSON-RPC not rejected fail-closed: $($malResp.Content)" }

    if ($serveProc -and -not $serveProc.HasExited) {
        try { $serveProc.Kill() } catch {
        }
        [void]$serveProc.WaitForExit(5000)
    }
    if ($serveProc -and -not $serveProc.HasExited) { Fail 'serve did not stop' }
    $serveProc = $null

    Write-Output 'dx-smoke: PASS'
} catch {
    [Console]::Error.WriteLine("dx-smoke: $($_.Exception.Message)")
    $failed = $true
} finally {
    if ($serveProc) {
        try { if (-not $serveProc.HasExited) { $serveProc.Kill() } } catch {
        }
    }
    if ($mockProc) {
        try { if (-not $mockProc.HasExited) { $mockProc.Kill() } } catch {
        }
    }
    if (Test-Path -LiteralPath $Root) {
        Remove-Item -LiteralPath $Root -Recurse -Force -ErrorAction SilentlyContinue
    }
}
if ($failed) { exit 1 }
exit 0
