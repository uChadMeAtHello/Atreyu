# Atreyu Changelog

All notable architectural, security, and offensive capability changes to **Atreyu** are documented in this file.

---

## [v2.0.0] - 2026-12-18 — Full-Spectrum Offensive Suite (8 of 8 Upgrades)

### Added
- **Passive JS/OpenAPI/GraphQL & Token Auditor (`internal/recon`):** Zero-packet RE2 route unpacker plus passive `alg: none` JWT (`CWE-347`), header-injection (`CWE-345`), non-expiring token (`CWE-613`), cookie flag (`CWE-1004`), and masked secret-leak (`CWE-798`) detection.
- **Auth-Twin Multi-Persona BOLA Matrix (`internal/personas`):** `AES-256-GCM` Row-AAD persona vault and differential replay engine using Jaccard JSON schema similarity and Shannon entropy (`CWE-639` / `CWE-284`).
- **EchoPost Blind OAST Verifier (`internal/oast`):** Loopback-bound `:8789` listener using `HMAC-SHA256` correlation tokens (`/c/<nonce>.<hmac>`) drained over Mutual TLS 1.3 (`CWE-918`).
- **Frontier OpenAI & Attack-Path Engine (`internal/llm/frontier.go`, `internal/chains`):** Dynamic `reasoning.effort` routing, `strict: true` JSON Schemas, SSRF-safe `data:image/*` Vision diagram extraction, and multi-hop **MITRE ATT&CK / OWASP** Kill-Chains.
- **Packet Forge & Developer Regression Exporter (`internal/forge`):** ROE-locked HTTP repeater with LCS `+`/`-` line diffing, 1-click *Promote to Finding*, Stage-3 gated `2..8` barrier-synchronized race checks, and quote-escaped `verify-fix.ps1` / `verify-fix.sh` exports.
- **Hybrid Source-to-Surface SAST + DAST (`internal/whitebox`):** Native Go `go/ast` and multi-language (`Express/TS`, `Python FastAPI/Flask`, `Spring`, `ASP.NET`) route, auth-gap (`CWE-306`), and SAST sink fusion into Attack Surface.
- **Training Range & Documentation (`lab/v2-dojo`, Handbook `v5.0`):** Added deterministic local Go target (`:3003`), `scripts/inventory.ps1`, `scripts/build-pdf.ps1` (clickable TOC), 16 real-world playbooks, and 8 dual-track labs.

---

## [v1.1.0] - 2026-12-17 — Obsidian & Liquid Platinum Studio

### Added & Changed
- **Studio UI Overhaul (`web/`):** Redesigned React 19 + TypeScript interface in the *Obsidian & Liquid Platinum* aesthetic with self-hosted `Plus Jakarta Sans` & `IBM Plex Mono` fonts, fullscreen Bezier Constellation Topology (`G`), `Ctrl+K` Spotlight, and live Argon2id passphrase rotation.
- **Multi-Target Local Lab Stack (`lab/`):** Added `127.0.0.1`-isolated OWASP Juice Shop (`:3000`), VAmPI (`:3001`), and DVWA (`:3002`) training targets.

---

## [v1.0.0] - 2026-12-16 — Clean-Room Hardened Baseline (Phases 0–8)

### Added
- **Dual-Network & mTLS 1.3 Isolation:** Segregated `control-net` (`postgres:16`) from `sandbox-net` (`atreyu-runner`, `UID 10001`, `read_only`, `cap_drop: ALL`) over ECDSA P-256 Mutual TLS 1.3 (`:9443`).
- **Cryptography, Auth & Audit Ledger:** `pg_advisory_xact_lock` single-use bootstrap (`CVE-2026-140422` fix), Argon2id (`64 MiB`), `AES-256-GCM` + `HKDF` envelope encryption, and SQL-trigger-enforced `SHA-256` hash-chained `audit_logs`.
- **Containment & Core Engines:** Socket-level `net.Dialer.Control` SSRF firewall (`CVE-2026-145662` fix), per-origin `:8788` MITM proxy (`CVE-2026-138591` fix), 3-Stage Zero-TOCTOU Guard, CWE Case clustering, SARIF v2.1.0 export, Manifest V3 scoped extension, and CycloneDX 1.5 SBOM audit suite.