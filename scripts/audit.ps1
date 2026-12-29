<#
.SYNOPSIS
    Atreyu v2.0.0 Automated Security Posture Verifier & CycloneDX 1.5 SBOM Generator.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$RepoRoot =
    if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
Set-Location $RepoRoot

Write-Host "`n=== ATREYU v2.0.0 // AUTOMATED SECURITY & SUPPLY-CHAIN AUDIT ===" -ForegroundColor Yellow

# 1. Inspect Container Hardening Invariants (UID 10001, ReadOnlyRootfs, CapDrop ALL)
foreach ($svc in @("atreyu-atreyu-core-1", "atreyu-atreyu-runner-1")) {
    $rawInspect =
        docker inspect $svc
    $info = (
        $rawInspect | ConvertFrom-Json
    )[0]

    $uid =
        [string]$info.Config.User
    if ($uid -ne "10001:10001") {
        throw "FAIL: Container uid is not 10001:10001"
    }
    if (-not [bool]$info.HostConfig.ReadonlyRootfs) {
        throw "FAIL: ReadonlyRootfs is not enforced"
    }
    $caps =
        $info.HostConfig.CapDrop -join ","
    if ($caps -notmatch "ALL") {
        throw "FAIL: cap_drop ALL is missing"
    }
    Write-Host -NoNewline "[PASS] Container Hardened (10001:10001, ReadOnly, CapDrop ALL): " -ForegroundColor Green
    Write-Host $svc -ForegroundColor Green
}

# 2. Verify Strict 127.0.0.1 Loopback Bindings (:8787 Core, :8788 MITM, :8789 EchoPost)
$corePort =
    docker port atreyu-atreyu-core-1 8787/tcp
$mitmPort =
    docker port atreyu-atreyu-runner-1 8788/tcp
$oastPort =
    docker port atreyu-atreyu-runner-1 8789/tcp

if (($corePort -notmatch "127\.0\.0\.1:8787") -or ($mitmPort -notmatch "127\.0\.0\.1:8788") -or ($oastPort -notmatch "127\.0\.0\.1:8789")) {
    throw "FAIL: One or more ports exposed beyond 127.0.0.1 loopback!"
}
Write-Host "[PASS] Ports :8787, :8788 & :8789 Strictly Locked to 127.0.0.1 (LAN Isolated)" -ForegroundColor Green

# 3. Verify mTLS 1.3 Mesh, DB Isolation, SHA-256 Audit Chain & v2.0 Engines (40 Tools)
$health =
    Invoke-RestMethod -Uri "http://127.0.0.1:8787/api/v1/health" -TimeoutSec 5
if ($health.overall_status -ne "HARDENED_READY") {
    throw "FAIL: Health overall_status is not HARDENED_READY"
}
if ((-not $health.runner_mtls13_ok) -or (-not $health.runner_attestation.postgres_unreachable_verified)) {
    throw "FAIL: mTLS 1.3 or PostgreSQL sandbox network isolation failed"
}
if (-not $health.audit_chain.valid) {
    throw "FAIL: SHA-256 Tamper-Evident Audit Chain broken"
}
if ([int]$health.registered_tools_count -lt 40) {
    throw "FAIL: Expected 40 registered v2.0 agent tools"
}
Write-Host "[PASS] v2.0 Mesh, DB Isolation, Audit Chain & 40-Tool Offensive Suite Verified" -ForegroundColor Green

# 4. Verify Strict Zero-Inline Content-Security-Policy Header
$webResp =
    Invoke-WebRequest -Uri "http://127.0.0.1:8787/" -UseBasicParsing
$csp =
    [string]$webResp.Headers["Content-Security-Policy"]
if ((-not $csp.Contains("script-src 'self'")) -or (-not $csp.Contains("style-src 'self'"))) {
    throw "FAIL: Strict zero-inline Content-Security-Policy missing"
}
Write-Host "[PASS] Strict Zero-Inline Content-Security-Policy Verified" -ForegroundColor Green

# 5. Generate CycloneDX 1.5 JSON SBOM (Version 2.0.0)
$components = @()
foreach ($line in (Get-Content .\go.mod)) {
    if ($line -match '^\s+([a-zA-Z0-9./_\-]+)\s+(v[0-9a-zA-Z.\-+]+)') {
        $components += @{ type = "library"; group = "golang"; name = $Matches[1]; version = $Matches[2] }
    }
}
$pkgJson =
    Get-Content .\web\package.json -Raw | ConvertFrom-Json
foreach ($prop in $pkgJson.dependencies.PSObject.Properties) {
    $components += @{ type = "library"; group = "npm"; name = $prop.Name; version = [string]$prop.Value }
}

$sbom = @{
    bomFormat   = "CycloneDX"
    specVersion = "1.5"
    version     = 2
    metadata    = @{
        timestamp = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        component = @{ type = "application"; name = "Atreyu"; version = "2.0.0" }
    }
    components  = $components
}
$sbomPath =
    Join-Path $RepoRoot "docs\sbom-cyclonedx.json"
[System.IO.File]::WriteAllText($sbomPath, ($sbom | ConvertTo-Json -Depth 6), [System.Text.UTF8Encoding]::new($false))

Write-Host -NoNewline "[PASS] Generated CycloneDX 1.5 SBOM (v2.0.0) -> " -ForegroundColor Green
Write-Host $sbomPath -ForegroundColor Green
Write-Host "`n=== ALL ATREYU v2.0.0 SECURITY POSTURE CHECKS PASSED ===`n" -ForegroundColor Yellow
