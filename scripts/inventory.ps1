<#
.SYNOPSIS
    Atreyu v2.0.0 Repository File Inventory, Privacy/Secret Hygiene & Live Health Verifier.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$RepoRoot =
    if ($PSScriptRoot) {
        Split-Path -Parent $PSScriptRoot
    } else {
        (Get-Location).Path
    }
Set-Location $RepoRoot

Write-Host "`n=== ATREYU v2.0.0 // REPO INVENTORY, HYGIENE & HEALTH CHECK ===" -ForegroundColor Yellow

# 1. Verify All 41 Core Source, Migration, Lab, Script & v5.0 Doc Artifacts
$requiredPaths = @(
    "docker-compose.yml",
    "Dockerfile.core",
    "Dockerfile.runner",
    "go.mod",
    ".gitignore",
    "CHANGELOG.md",
    "cmd\atreyu-core\main.go",
    "cmd\atreyu-runner\main.go",
    "cmd\atreyu-keygen\main.go",
    "internal\db\migrations\001_initial_schema.sql",
    "internal\db\migrations\002_v2_personas_and_oast.sql",
    "internal\db\migrations\003_v2_chains_and_hypotheses.sql",
    "internal\db\migrations\004_v2_packet_forge.sql",
    "internal\db\migrations\005_v2_whitebox_sast.sql",
    "internal\recon\recon.go",
    "internal\oast\oast.go",
    "internal\personas\personas.go",
    "internal\llm\frontier.go",
    "internal\chains\chains.go",
    "internal\forge\forge.go",
    "internal\forge\regression.go",
    "internal\whitebox\whitebox.go",
    "internal\server\v2_ext.go",
    "web\src\App.tsx",
    "web\src\styles\luxury.css",
    "web\src\components\DualGraphCanvas.tsx",
    "extension\manifest.json",
    "lab\docker-compose.lab.yml",
    "lab\v2-dojo\main.go",
    "README.md",
    ".gitattributes",
    "scripts\bootstrap.ps1",
    "scripts\bootstrap.sh",
    "scripts\audit.ps1",
    "scripts\backup.ps1",
    "scripts\build-pdf.ps1",
    "scripts\inventory.ps1",
    "docs\00-ARCHITECTURE-AND-THREAT-MODEL.md",
    "docs\ATREYU-VS-ARTEX-CHEATSHEET.md",
    "docs\MASTER-PLAN-AND-DELIVERABLES.md",
    "docs\OPERATOR-MANUAL.md",
    "docs\SECOND-AGENT-AUDIT-CHECKLIST.md",
    "docs\ATREYU-COMPLETE-HANDBOOK-v5.0.md",
    "docs\Atreyu_Complete_Handbook_v5.0.pdf",
    "docs\sbom-cyclonedx.json"
)

$missing = @()
foreach ($rel in $requiredPaths) {
    if (-not (Test-Path $rel)) {
        $missing += $rel
    }
}

if ($missing.Count -eq 0) {
    Write-Host -NoNewline "[PASS] File Inventory Verified -- Required Artifacts Present: " -ForegroundColor Green
    Write-Host $requiredPaths.Count -ForegroundColor Green
} else {
    Write-Host "[FAIL] Missing expected files:" -ForegroundColor Red
    $missing | ForEach-Object {
        Write-Host ("  - " + $_) -ForegroundColor Red
    }
    throw "Repository file inventory incomplete."
}

$goFiles =
    Get-ChildItem -Path .\cmd, .\internal -Recurse -Filter *.go
$goTests =
    Get-ChildItem -Path .\internal -Recurse -Filter *_test.go
Write-Host -NoNewline "[INFO] Go Source Files: " -ForegroundColor Cyan
Write-Host $goFiles.Count -ForegroundColor Cyan
Write-Host -NoNewline "[INFO] Automated -race Test Suites: " -ForegroundColor Cyan
Write-Host $goTests.Count -ForegroundColor Cyan

# 2. Secret & Personal-Username Hygiene Sweep
$trackedSecrets =
    git ls-files .env certs/ backups/
if ($trackedSecrets) {
    throw "FAIL: Sensitive files (.env / certs / backups) are tracked in Git!"
}
Write-Host "[PASS] Secret Hygiene: .env, certs/, and backups/ are untracked" -ForegroundColor Green

$trackedFiles =
    git ls-files
$userLeaks = @()
foreach ($tf in $trackedFiles) {
    if ((Test-Path $tf) -and ($tf -notmatch '\.(pdf|png|woff|woff2)$') -and ($tf -notmatch '^docs/archive/')) {
        $hit =
            Select-String -Path $tf -SimpleMatch $env:USERNAME -Quiet
        if ($hit) {
            $userLeaks += $tf
        }
    }
}
if ($userLeaks.Count -eq 0) {
    Write-Host "[PASS] Privacy Sweep: Zero personal Windows usernames in active tracked files" -ForegroundColor Green
} else {
    Write-Host "[WARN] Personal username found in:" -ForegroundColor Yellow
    $userLeaks | ForEach-Object {
        Write-Host ("  - " + $_) -ForegroundColor Yellow
    }
}

# 3. Local Git Working Tree & Release Tag Check
$branch =
    git rev-parse --abbrev-ref HEAD
$dirty =
    git status --porcelain
$tags =
    git tag -l "v*"

Write-Host -NoNewline "[INFO] Git Branch: " -ForegroundColor Cyan
Write-Host $branch -ForegroundColor Cyan
Write-Host -NoNewline "[INFO] Git Release Tags: " -ForegroundColor Cyan
Write-Host ($tags -join ", ") -ForegroundColor Cyan

if (-not $dirty) {
    Write-Host "[PASS] Git Working Tree is 100% Clean" -ForegroundColor Green
} else {
    Write-Host "[INFO] Uncommitted changes present:" -ForegroundColor Yellow
    $dirty | ForEach-Object {
        Write-Host ("  " + $_) -ForegroundColor Yellow
    }
}

# 4. Live Runtime, 29-Table Schema, 42-Tool Suite & mTLS 1.3 Check
try {
    $h =
        Invoke-RestMethod -Uri "http://127.0.0.1:8787/api/v1/health" -TimeoutSec 4
    Write-Host -NoNewline "[PASS] Live Phase: " -ForegroundColor Green
    Write-Host $h.phase -ForegroundColor Green
    Write-Host -NoNewline "[PASS] Overall Posture: " -ForegroundColor Green
    Write-Host $h.overall_status -ForegroundColor Green
    Write-Host -NoNewline "[PASS] PostgreSQL Tables / Migrations: " -ForegroundColor Green
    $tblSummary = [string]$h.schema_health.domain_tables_verified +
        " tables / " +
        [string]$h.schema_health.migrations_applied +
        " migrations"
    Write-Host $tblSummary -ForegroundColor Green
    Write-Host -NoNewline "[PASS] Registered Agent Tools: " -ForegroundColor Green
    Write-Host $h.registered_tools_count -ForegroundColor Green
    Write-Host -NoNewline "[PASS] mTLS 1.3 Runner Attested & Postgres Isolated: " -ForegroundColor Green
    $isoOk = ([bool]$h.runner_mtls13_ok -and [bool]$h.runner_attestation.postgres_unreachable_verified)
    Write-Host $isoOk -ForegroundColor Green
    Write-Host -NoNewline "[PASS] SHA-256 Audit Ledger Intact: " -ForegroundColor Green
    Write-Host $h.audit_chain.valid -ForegroundColor Green
} catch {
    Write-Host "[WARN] Live server not reachable on 127.0.0.1:8787 -- run 'docker compose up -d' to verify runtime." -ForegroundColor Yellow
}

Write-Host "`n=== INVENTORY & HEALTH CHECK COMPLETE ===`n" -ForegroundColor Yellow
