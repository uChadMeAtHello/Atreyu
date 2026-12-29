# Phase 4 Reference: 3-Stage Guard, Zero-TOCTOU Sandbox & Per-Origin MITM Proxy

## 1. Fail-Closed 3-Stage Interception Pipeline (`internal/guard`)
* **Stage 1 (Deterministic ROE & Sovereign Safeguards):** Unconditionally blocks `.mil`, `.gov`, and `.edu` domains, enforces default-deny `host:port` port locks (`host.docker.internal:3000` blocks `:3001+`), and rejects unallowlisted binaries or destructive flags (`DELETE`, `rm -rf`, `--flood`).
* **Stage 2 (Zero-Tool Judge + Immutable `SHA-256` Snapshot):** Freezes exact payload bytes into `evidence_blobs` keyed by `SHA-256` and evaluates via `RoleJudge` (`Tools: nil`) wrapped in 128-bit Crypto-Canary framing.
* **Stage 3 (Fail-Closed Human Approval Queue):** Any Judge uncertainty, malformed response, or unreachable LLM escalates fail-closed to `approval_requests` (`pending`).

## 2. Zero-TOCTOU mTLS 1.3 Sandbox Runner (`cmd/atreyu-runner`)
* Streams frozen `evidence_blobs` bytes over Mutual TLS 1.3 and verifies `SHA-256` in RAM *before* writing to an ephemeral `0500` read/execute-only directory, eliminating Time-of-Check to Time-of-Use disk tampering while keeping PostgreSQL 100% unreachable from `sandbox-net`.

## 3. Clean-Room `:8788` MITM Recording Proxy (`internal/proxy`)
* **Eliminates `CVE-2026-138591`:** Enforces `DisableKeepAlives: true` and hard-locked single-origin socket dialing so plain-HTTP or TLS connections never share sockets across target hosts.
* **Sensitive Header Encryption:** Strips `Authorization`/`Cookie` headers from wire dumps (`[ENCRYPTED_AT_REST]`) and seals them in `traffic_records.sensitive_headers_enc` using `AES-256-GCM` + Row AAD.
