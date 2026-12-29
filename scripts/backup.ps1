<#
.SYNOPSIS
    Exports Atreyu PostgreSQL 16 database into a timestamped UTF-8 SQL backup.
#>
[CmdletBinding()]
param()
$ErrorActionPreference = "Stop"
$RepoRoot =
    if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
$BackupDir =
    Join-Path $RepoRoot "backups"
New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null
$stamp =
    (Get-Date).ToUniversalTime().ToString("yyyyMMdd-HHmmss")
$outFile =
    Join-Path $BackupDir ("atreyu-pg16-" + $stamp + ".sql")
$sqlDump =
    docker exec atreyu-postgres-1 pg_dump -U atreyu -d atreyu
if ($LASTEXITCODE -ne 0) {
    throw "Database backup failed -- ensure atreyu-postgres-1 is running."
}
[System.IO.File]::WriteAllLines($outFile, $sqlDump, [System.Text.UTF8Encoding]::new($false))
Write-Host -NoNewline "[OK] PostgreSQL 16 UTF-8 backup written to: " -ForegroundColor Green
Write-Host $outFile -ForegroundColor Green
Write-Host "Keep your .env file alongside this SQL dump when migrating to a new PC." -ForegroundColor Cyan
