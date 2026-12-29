<#
.SYNOPSIS
    Atreyu Phase 0 Cryptographic & Enterprise CA Bootstrapper for Windows PowerShell.
#>
[CmdletBinding()]
param(
    [switch]$ForceRotateSecrets
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

function New-HexSecret {
    param([int]$ByteLength = 32)
    $bytes = New-Object byte[] $ByteLength
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    return ([System.BitConverter]::ToString($bytes)).Replace("-", "").ToLowerInvariant()
}

Write-Host "`n=== ATREYU // HARDENED WINDOWS BOOTSTRAP ===" -ForegroundColor Yellow

# 1. Verify Docker Desktop Linux daemon is running
$dockerOs = docker info --format '{{.OSType}}' 2>$null
if ($LASTEXITCODE -ne 0 -or $dockerOs -ne "linux") {
    throw "Docker Desktop with Linux containers is not running. Start Docker Desktop and re-run."
}
Write-Host "[OK] Docker Desktop Linux container engine detected." -ForegroundColor Green

# 2. Export Windows Trusted Root & Intermediate CAs for Enterprise TLS Gateways (Zscaler/DoW)
$certsDir = Join-Path $RepoRoot "certs"
New-Item -ItemType Directory -Path $certsDir -Force | Out-Null
$bundlePath = Join-Path $certsDir "host-roots.bundle"

$now = Get-Date
$pemBuilder = New-Object System.Text.StringBuilder
$seenThumbprints = @{}
$certCount = 0

foreach ($storePath in @("Cert:\LocalMachine\Root", "Cert:\LocalMachine\CA")) {
    if (Test-Path $storePath) {
        Get-ChildItem -Path $storePath | Where-Object { $_.NotAfter -gt $now } | ForEach-Object {
            if (-not $seenThumbprints.ContainsKey($_.Thumbprint)) {
                $seenThumbprints[$_.Thumbprint] = $true
                $b64 = [System.Convert]::ToBase64String($_.RawData, [System.Base64FormattingOptions]::InsertLineBreaks).Replace("`r`n", "`n")
                [void]$pemBuilder.Append("-----BEGIN CERTIFICATE-----`n")
                [void]$pemBuilder.Append($b64)
                [void]$pemBuilder.Append("`n-----END CERTIFICATE-----`n")
                $certCount++
            }
        }
    }
}

[System.IO.File]::WriteAllBytes($bundlePath, [System.Text.Encoding]::ASCII.GetBytes($pemBuilder.ToString()))
Write-Host "[OK] Exported $certCount Windows Root/Intermediate CAs -> certs\host-roots.bundle" -ForegroundColor Green

# 3. Ensure embedded dist directory exists for local Windows Go tooling
$embedDist = Join-Path $RepoRoot "internal\webui\dist"
if (-not (Test-Path $embedDist)) {
    New-Item -ItemType Directory -Path $embedDist -Force | Out-Null
    Set-Content -Path (Join-Path $embedDist "index.html") -Value "<!doctype html><title>Atreyu Dev Stub</title>" -Encoding UTF8
}

# 4. Provision cryptographic .env secrets idempotently
$envPath = Join-Path $RepoRoot ".env"
if ((Test-Path $envPath) -and (-not $ForceRotateSecrets)) {
    Write-Host "[OK] Existing .env preserved (use -ForceRotateSecrets to regenerate)." -ForegroundColor Cyan
} else {
    $pgPass        = New-HexSecret -ByteLength 24
    $masterKey     = New-HexSecret -ByteLength 32
    $sessionKey    = New-HexSecret -ByteLength 32
    $bootstrapTok  = "atreyu-init-" + (New-HexSecret -ByteLength 16)

    $envContent = @"
# =============================================================================
# ATREYU LOCAL CRYPTOGRAPHIC SECRETS (AUTO-GENERATED — NEVER COMMIT)
# =============================================================================
POSTGRES_PASSWORD=$pgPass
ATREYU_MASTER_KEY=$masterKey
ATREYU_SESSION_KEY=$sessionKey
ATREYU_BOOTSTRAP_TOKEN=$bootstrapTok

# Default Operation Budgets
ATREYU_TASK_BUDGET_TOKENS=300000
ATREYU_TASK_BUDGET_TURNS=50
ATREYU_INTENT_BUDGET_TOKENS=80000
ATREYU_INTENT_BUDGET_TURNS=10
"@
    Set-Content -Path $envPath -Value $envContent -Encoding ASCII
    Write-Host "[OK] Generated 256-bit cryptographic secrets in .env" -ForegroundColor Green
    Write-Host "     First-Admin Bootstrap Token: $bootstrapTok" -ForegroundColor Yellow
}

# 5. Validate docker-compose.yml syntax
docker compose config -q
Write-Host "[OK] docker-compose.yml schema & secret interpolation verified." -ForegroundColor Green
Write-Host "`nNext Step: Run 'docker compose up -d --build' then open http://127.0.0.1:8787`n" -ForegroundColor Yellow
