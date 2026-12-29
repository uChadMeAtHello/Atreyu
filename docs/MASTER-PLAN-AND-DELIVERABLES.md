# Atreyu v2.0.0 — Master Build Plan & Project Tracker Deliverables

## Executive Summary
**Atreyu v2.0.0** is a 100% clean-room, US-supply-chain autonomous penetration testing, hybrid SAST+DAST, and attack-surface verification studio built in memory-safe Go (`CGO_ENABLED=0`), PostgreSQL 16 (`29` normalized tables), and React 19 + TypeScript (*Obsidian & Liquid Platinum Studio*).

---

## Phase Rollup (Phases 0–14 — All Complete)

| Phase | Milestone Name | Status | Core Capability / Security Milestone |
|---|---|---|---|
| **Phase 0** | Clean-Room Foundation & mTLS Stack | **COMPLETE** | Dual Docker networks, mTLS 1.3, Enterprise CA bridge |
| **Phase 1** | Schema, Envelope Crypto & Auth | **COMPLETE** | PG16 schema, AES-256-GCM+AAD, Argon2id, Hash Audit |
| **Phase 2** | Universal LLM Gateway & SSRF Shield | **COMPLETE** | Multi-vendor adapters, Socket SSRF firewall, Budgets |
| **Phase 3** | Dual-Graph, 32 Tools & Swarm Engine | **COMPLETE** | Custom multi-agent loop, 32 tools, 128-bit Canary |
| **Phase 4** | 3-Stage Guard, Sandbox & MITM Proxy | **COMPLETE** | ROE `host:port` lock, Zero-TOCTOU Judge, `:8788` Proxy |
| **Phase 5** | Cases, Windows & US Integrations | **COMPLETE** | CWE deduplication, SARIF v2.1.0, Nmap/Nuclei ingest |
| **Phase 6** | REST Control Plane & Live SSE Hub | **COMPLETE** | Multiplexed real-time telemetry stream & full REST API |
| **Phase 7** | Studio v1 UI & Bezier Dual-Graph | **COMPLETE** | React 19 + Vite Studio + interactive `G` Topology |
| **Phase 8** | Scoped Ext, Multi-Lab & Audit Kit | **COMPLETE** | Manifest V3 extension, local lab range, SBOM/Audit kit |
| **Phase 9** | Passive JS/OpenAPI & Token Auditor | **COMPLETE** | RE2 SPA route unpacker + JWT `alg:none`/cookie/key audit |
| **Phase 10** | Auth-Twin BOLA & EchoPost OAST | **COMPLETE** | Multi-persona BOLA matrix + `:8789` HMAC blind callbacks |
| **Phase 11** | Frontier OpenAI, Vision & Kill-Chains | **COMPLETE** | `strict` schemas, `reasoning.effort`, Vision & ATT&CK paths |
| **Phase 12** | Packet Forge, Race Gate & Fix PoCs | **COMPLETE** | HTTP repeater/differ, Stage-3 race burst & `.ps1`/`.sh` PoCs |
| **Phase 13** | Obsidian & Platinum Studio v2.0 UI | **COMPLETE** | Forge, Auth-Twin, OAST & Kill-Chain Studio islands |
| **Phase 14** | Hybrid Source-to-Surface SAST+DAST | **COMPLETE** | Go AST + multi-lang route/sink fusion (8/8 Matrix Complete) |

---

## v1.x Foundation Deliverables (`DELIV-0.1` – `DELIV-8.3`) [COMPLETE]

* **Phase 0 (Foundation & mTLS Mesh):** Establishes location-independent Windows Docker Desktop containers (`UID 10001`, `read_only`, `cap_drop: ALL`), isolates PostgreSQL on internal `control-net`, provisions ECDSA P-256 mTLS 1.3 certificates (`DELIV-0.1`, `0.2`), and automates `.env` + Windows Enterprise CA export (`DELIV-0.3`, `0.4`).
* **Phase 1 (Database, Crypto & Auth):** Deploys checksum-verified PostgreSQL 16 migrations (`DELIV-1.2`), `AES-256-GCM` + `HKDF` Row-AAD envelope encryption (`DELIV-1.1`), SQL-trigger-enforced `SHA-256` hash-chained `audit_logs` (`DELIV-1.3`), and advisory-locked Argon2id bootstrap/session/CSRF auth (`DELIV-1.4`).
* **Phase 2 (Universal LLM Gateway):** Enforces connect-time `net.Dialer.Control` SSRF blocking (`DELIV-2.1`), stdlib adapters for OpenAI/Anthropic/Gemini/Bedrock/Ollama (`DELIV-2.2`), circuit-breaker failover + secret scrubbing (`DELIV-2.3`), and token/turn budget governors (`DELIV-2.4`).
* **Phase 3 (Dual-Graph & Swarm Engine):** Implements `FOR UPDATE SKIP LOCKED` Dual-Graph repositories (`DELIV-3.1`), role-locked tools with 128-bit Crypto-Canary taint framing (`DELIV-3.2`), and the race-tested multi-agent orchestrator (`DELIV-3.3`).
* **Phase 4 (3-Stage Guard & MITM Proxy):** Delivers Stage-1 ROE + `.mil`/`.gov`/`.edu` blocks, Stage-2 zero-tool Judge, Stage-3 `SHA-256` Review Gate (`DELIV-4.1`), RAM-verified `0500` runner execution (`DELIV-4.2`), and per-origin isolated `:8788` MITM capture (`DELIV-4.3`).
* **Phase 5–8 (Cases, SSE, Studio & Audit):** Adds CWE Case clustering + SARIF 2.1 (`DELIV-5.1`), UTC Operation Windows (`DELIV-5.2`), XXE-shielded Nmap/Nuclei/HAR/Burp ingest + HMAC webhooks (`DELIV-5.3`), non-blocking SSE (`DELIV-6.1`, `6.2`), Obsidian & Platinum Studio (`DELIV-7.1`, `7.2`), Scoped Extension, Local Labs, and CycloneDX 1.5 SBOM audit scripts (`DELIV-8.1`–`8.3`).

---

## v2.0 Offensive Suite Deliverables (`DELIV-9.1` – `DELIV-14.2`) [COMPLETE]

### Phase 9: Passive Attack-Surface Unpacker & Cryptographic Token Auditor [COMPLETE]
**Overall Phase Description:** Upgrades `:8788` MITM capture and traffic ingestion with zero-packet passive intelligence extraction (`internal/recon`), unpacking hidden SPA/API endpoints and auditing authentication tokens and client bundles in flight.
* **DELIV-9.1 — Linear-Time SPA, OpenAPI & GraphQL Route Unpacker:** Extracts `/api/*`, `/rest/*`, `/graphql`, `/admin/*`, and OpenAPI paths using Go RE2 (ReDoS-immune) directly into `Attack Surface`.
* **DELIV-9.2 — Passive JWT, Cookie & Leaked-Secret Auditor:** Flags `alg: none` JWTs (`CWE-347`), `jku`/`kid` traversal (`CWE-345`), missing `exp` (`CWE-613`), missing `HttpOnly`/`SameSite` cookies (`CWE-1004`), and masked cloud/API keys (`CWE-798`).

### Phase 10: "Auth-Twin" Multi-Persona BOLA Engine & "EchoPost" OAST Verifier [COMPLETE]
**Overall Phase Description:** Delivers deterministic verification engines for Broken Object/Function Level Authorization and Blind Out-of-Band vulnerabilities (`internal/personas`, `internal/oast`), operating with or without an LLM.
* **DELIV-10.1 — Encrypted Persona Vault & Differential BOLA Matrix:** Seals High/Low/Anonymous headers under `AES-256-GCM` + Row AAD and compares status codes, Jaccard JSON key-tree similarity, soft-403 wrappers, and Shannon entropy (`CWE-284` / `CWE-639`).
* **DELIV-10.2 — HMAC-Authenticated `:8789` EchoPost Callback Listener:** Embeds a `127.0.0.1:8789` listener in `atreyu-runner` using `<nonce>.<hmac>` tokens drained every `5s` over mTLS 1.3 to confirm blind SSRF/RCE (`CWE-918`).

### Phase 11: Frontier OpenAI Reasoning, Multimodal Vision & Kill-Chain Engine [COMPLETE]
**Overall Phase Description:** Harnesses OpenAI `/v1/responses` reasoning models, grammar-locked `strict` JSON schemas, prompt caching, and multimodal Vision (`internal/llm/frontier.go`, `internal/chains`) while maintaining deterministic Zero-LLM fallbacks.
* **DELIV-11.1 — Frontier OpenAI Adapter & Vision Surface Guard:** Implements dynamic role-based `reasoning.effort` (`low`/`medium`/`high`), `strict: true` JSON schemas, prefix-hoisted prompt caching, episodic context compaction, and `data:image/*` SSRF-safe Vision parsing.
* **DELIV-11.2 — Multi-Hop `ChainSynthesizer` & `HypothesisEngine`:** Correlates Dual-Graph findings into **MITRE ATT&CK & OWASP** multi-hop attack paths and semantic BOLA/BFLA test plans.

### Phase 12: "Packet Forge" Repeater/Differ, Concurrency Gate & Fix PoCs [COMPLETE]
**Overall Phase Description:** Embeds interactive manual HTTP tampering, bounded race-window testing, and developer CI/CD regression script generation (`internal/forge`) directly inside Atreyu.
* **DELIV-12.1 — ROE-Locked Packet Forge & Stage-3 Race Cannon:** Replays edited requests with LCS line-by-line diffing, 1-click *Promote to Finding*, and Stage-3 `SHA-256`-gated `2..8` barrier-synchronized concurrency bursts.
* **DELIV-12.2 — Secret-Scrubbed Regression Exporter:** Generates quote-escaped `verify-fix.ps1` and `verify-fix.sh` remediation verification scripts per Case or Workspace.

### Phase 13 & Phase 14: Studio v2.0 UI & Hybrid Source-to-Surface SAST+DAST [COMPLETE]
**Overall Phase Description:** Exposes all v2.0 engines in the *Obsidian & Liquid Platinum Studio* and completes **8 of 8** roadmap upgrades with multi-language white-box code-to-DAST fusion (`internal/whitebox`, `42` total agent tools).
* **DELIV-13.1 — Studio v2.0 Islands:** Adds *Packet Forge*, *Auth-Twin & OAST*, *Attack Paths*, *Vision Upload*, and glowing Kill-Chain highlights on `Topology (G)`.
* **DELIV-14.1 — Go AST & Multi-Language Source-to-Surface Analyzer (`Source Fusion`):** Parses Go (`go/ast`), Express/TS, Python FastAPI/Flask, Spring, and C# ASP.NET to extract routes, missing auth middleware (`CWE-306`), and SAST sinks (`CWE-89`, `CWE-78`, `CWE-918`, `CWE-502`, `CWE-798`), fusing ROE-approved routes directly into `Attack Surface` and Packet Forge.
* **DELIV-14.2 — `v2-dojo` Lab Target & `v2.0.0` Audit Release:** Adds the deterministic `:3003` Go training target, updates `audit.ps1` (`:8787`/`:8788`/`:8789` + `42` tools + CycloneDX 1.5 SBOM v2), and ships Handbook `v5.0`.
