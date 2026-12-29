# Phase 1 Reference: 22-Table Schema, Envelope Encryption & Fail-Closed Auth

## 1. Envelope Encryption (`internal/crypto`)
* **Key Hierarchy:** `ATREYU_MASTER_KEY` (256-bit CSPRNG) $\xrightarrow{\text{HKDF-SHA256}}$ Domain-Separated Subkeys (`llm_profiles.api_key`, `traffic_records.sensitive_headers`, etc.).
* **Row-Bound AAD:** Every `AES-256-GCM` seal binds `purpose + ":" + recordID` as Additional Authenticated Data, preventing cross-row or cross-table ciphertext substitution even under full database compromise.

## 2. Normalized 22-Table PostgreSQL 16 Schema (`internal/db`)
Replaces ARTEX's 60-table + SQLite sprawl with 22 strictly typed relational + JSONB tables:
* **Security & Governance (6):** `system_settings`, `users`, `sessions`, `audit_logs` (immutable trigger + SHA-256 hash chain), `workspaces`, `scope_rules` (pre-seeded with US sovereign `*.mil`, `*.gov`, `*.edu` deny guardrails).
* **Dual-Graph Memory (5):** `assets` (Global Asset Graph), `exploration_nodes`, `exploration_edges`, `anchors` (Asset $\leftrightarrow$ Exploration bridge), `planner_todolists`.
* **Swarm & Evidence (8):** `operations`, `operation_windows`, `worker_runs`, `worker_traces` (GIN full-text indexed), `llm_profiles`, `llm_transcripts`, `evidence_blobs` (content-addressed SHA-256), `traffic_records`.
* **Approvals & Reporting (3):** `approval_requests`, `finding_cases`, `findings`.

## 3. Authentication & `CVE-2026-140422` Elimination (`internal/auth`)
* **Atomic Single-Use Bootstrap:** `pg_advisory_xact_lock` serializes `/api/v1/auth/bootstrap`, checking both `users` count and `system_settings`. Any subsequent call fails closed (`403 Forbidden`) and appends `BOOTSTRAP_REPLAY_BLOCKED` to the hash-chained `audit_logs`.
* **Password & Session Storage:** OWASP Argon2id (`64 MiB`, `t=3`, `p=2`); `sessions` stores only `SHA-256(token)` and enforces `HttpOnly; SameSite=Strict` + constant-time `X-CSRF-Token` verification on all state-changing cookie requests.
