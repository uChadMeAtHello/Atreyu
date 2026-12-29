## 4. Repo Inventory, Security Auditing, SBOM, PDF Build & Backups

* **Run Full Repo File Inventory, Hygiene Sweep & Live Health Check (`41` Artifacts):**
  ```powershell
  & ([ScriptBlock]::Create((Get-Content .\scripts\inventory.ps1 -Raw)))
  ```
* **Run `v2.0.0` Container/mTLS/CSP Audit & Generate CycloneDX 1.5 SBOM (`docs\sbom-cyclonedx.json`):**
  ```powershell
  & ([ScriptBlock]::Create((Get-Content .\scripts\audit.ps1 -Raw)))
  ```
* **Recompile Clickable-TOC Handbook PDF (`docs\Atreyu_Complete_Handbook_v5.0.pdf`):**
  ```powershell
  & ([ScriptBlock]::Create((Get-Content .\scripts\build-pdf.ps1 -Raw)))
  ```
* **Create & Restore UTF-8 PostgreSQL 16 Backups (`backups\`):**
  ```powershell
  powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\backup.ps1
  Get-Content .\backups\atreyu-pg16-YYYYMMDD-HHMMSS.sql -Raw | docker exec -i atreyu-postgres-1 psql -U atreyu -d atreyu
  ```
