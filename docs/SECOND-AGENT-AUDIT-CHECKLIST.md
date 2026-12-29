# Atreyu v2.0.0 — Independent Second-Agent Security & Clean-Room Audit Guide

Copy and paste the prompt below into your secondary coding agent (Claude Code, Cursor, Codex, Windsurf) pointed at the `Atreyu` repository to perform an independent 15-point adversarial security audit of `v2.0.0`.

---

## Copy-Paste Prompt for Your Secondary Coding Agent

> You are conducting an independent adversarial security, cryptography, and supply-chain audit of **Atreyu v2.0.0**. Do not modify files; produce a severity-ranked findings report verifying all **15 architectural invariants** below against the actual source code:
>
> 1. **Clean-Room & US Supply-Chain Purity (`go.mod`, `web/package.json`):** Verify zero AGPL-3.0 code from `ARTEX`, zero `norma` SDK, zero `go-mitmproxy`, zero `ScopeSentry`/`DingTalk`/`Feishu`/`WeCom`, only 2 direct Go deps (`pgx/v5`, `x/crypto`), `CGO_ENABLED=0`, and `--ignore-scripts` npm builds.
> 2. **Dual-Network, Loopback & mTLS 1.3 Isolation (`docker-compose.yml`, `internal/mtls/`):** Verify `:8787`, `:8788`, and `:8789` bind strictly to `127.0.0.1`, `postgres` sits exclusively on internal `control-net` (zero route from `atreyu-runner`), both services enforce `10001:10001`, `read_only: true`, and `cap_drop: ALL`, and `:9443` enforces `tls.VersionTLS13` + `tls.RequireAndVerifyClientCert`.
> 3. **Envelope Encryption + Row AAD (`internal/crypto/envelope.go`):** Verify `HKDF-SHA256` subkey derivation and `AES-256-GCM` sealing bind `purpose:recordID` as AAD across `llm_profiles`, `traffic_records`, and `workspace_personas`.
> 4. **Bootstrap Seal, Argon2id & Audit Chain (`internal/auth/`, `internal/db/audit.go`):** Verify `CVE-2026-140422` immunity via `pg_advisory_xact_lock`, Argon2id (`64 MiB`), session revocation on passphrase rotation, constant-time `X-CSRF-Token` checks, and SQL-trigger-enforced `SHA-256` hash chaining on `audit_logs`.
> 5. **Socket-Level SSRF Firewall (`internal/llm/dialer.go`):** Verify `CVE-2026-145662` immunity inside `net.Dialer.Control` (unconditional `169.254.0.0/16` & `0.0.0.0` blocks, `ip.Unmap()` IPv4-in-IPv6 handling, HTTP redirect blocking, and exact `host:port` lock when `allow_pinned_local_host` is true).
> 6. **Prompt-Injection Canary & Capability Locks (`internal/tools/`, `internal/guard/`):** Verify 128-bit CSPRNG `<untrusted_data_<hex>>` canary stripping/wrapping, `WorkerAgent` inability to call `add_intent`, and Stage-2 `RoleJudge` receiving `Tools: nil` while failing closed to `ESCALATE`.
> 7. **Zero-TOCTOU Script Execution (`internal/guard/pipeline.go`, `cmd/atreyu-runner/main.go`):** Verify Stage-2 freezes raw bytes in `evidence_blobs` by `SHA-256` and `atreyu-runner` re-verifies `SHA-256` in RAM before writing to an ephemeral `0500` directory.
> 8. **MITM Proxy Cross-Host Isolation (`internal/proxy/proxy.go`):** Verify `CVE-2026-138591` immunity via `DisableKeepAlives: true`, locked single-origin dialing, connect-time DNS-rebinding checks, and `[ENCRYPTED_AT_REST]` header scrubbing.
> 9. **XXE & Secret-Redacted Exports (`internal/ingest/`, `internal/cases/`):** Verify pre-parse `<!DOCTYPE` / `<!ENTITY` rejection and `llm.ScrubString` redaction across SARIF v2.1.0, Markdown, logs, and transcripts.
> 10. **Strict Zero-Inline CSP & Extension Scoping (`internal/server/`, `web/src/`, `extension/`):** Verify `script-src 'self'; style-src 'self'`, zero `dangerouslySetInnerHTML`, zero inline React `style={{}}` props, offline bundled fonts, and dual client+server ROE filtering.
> 11. **v2.0 Passive Recon ReDoS & Leak Safety (`internal/recon/recon.go`):** Verify linear-time Go RE2 regexes, `512 KiB` payload inspection cap, and immediate masking/redaction of detected AWS/API keys before storing `CWE-798` findings.
> 12. **v2.0 Auth-Twin BOLA & EchoPost OAST (`internal/personas/`, `internal/oast/`):** Verify ROE scope check prior to differential replay, Row-AAD encryption of persona headers, and constant-time `HMAC-SHA256` verification on `:8789` `/c/<nonce>.<hmac>` callbacks.
> 13. **v2.0 Frontier OpenAI Vision SSRF Guard (`internal/llm/frontier.go`, `internal/chains/`):** Verify `ValidateImageDataURI` blocks remote `http(s)://` image URLs (`4 MiB` max base64 `data:image/*` only) and filters Vision-extracted URLs through `guard.EvaluateTargetScope`.
> 14. **v2.0 Packet Forge & Concurrency Gate (`internal/forge/`):** Verify `SendAndDiff` blocks `DELETE` and out-of-scope URLs, `QueueConcurrencyVerify` clamps bursts strictly to `2..8` behind Stage-3 Human Approval (`SHA-256` verified), and `BuildRegressionScripts` escapes single quotes in `.ps1`/`.sh` outputs.
> 15. **v2.0 Hybrid White-Box SAST+DAST (`internal/whitebox/whitebox.go`):** Verify `512 KiB` source file bound, `llm.ScrubString` redaction on SAST code snippets, and strict `guard.EvaluateTargetScope` enforcement before fusing extracted code routes into `assets`.
