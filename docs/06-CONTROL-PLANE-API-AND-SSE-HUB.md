# Phase 6 Reference: Unified Control Plane REST API & Multiplexed SSE Hub

## 1. Multiplexed Server-Sent Events Hub (`internal/server/sse.go`)
* **Slow-Client DoS Immunity:** Every SSE subscriber receives an isolated `64`-slot buffered channel capped at `64` concurrent streams; `Publish` uses non-blocking ring-drop semantics so stalled clients never stall the Swarm Engine.
* **Connection Lifecycle:** Clears `http.ResponseController` write deadlines exclusively on authenticated `GET /api/v1/events/stream` requests, replays up to `25` recent events on connect, and sends `15s` keep-alive comments.

## 2. Scoped Browser Extension Ingestion (`internal/server/extension.go`)
* **Hashed Token Auth:** `POST /api/v1/extension/tokens` generates CSPRNG `atreyu-ext-...` tokens and stores **only** `SHA-256(token)` bound to a specific `workspace_id`.
* **Server-Side ROE Re-Verification:** `POST /api/v1/traffic/ingest` validates every submitted URL against `guard.EvaluateTargetScope` (blocking sibling host ports and `.mil`/`.gov`/`.edu` tabs), scrubs `Cookie`/`Authorization` headers from wire dumps, and seals them under `AES-256-GCM` + Row AAD.

## 3. Phase 7 SPA Support Endpoints (`internal/server/router.go`)
* `GET /api/v1/operations/{id}/graph`: Atomic Dual-Graph topology payload (`nodes`, `edges`, `anchors`, `assets`, `todolist`, `worker_runs`, `findings`).
* `GET /api/v1/approvals/{id}/blob` & `GET /api/v1/traffic/{id}/exchange`: Self-XSS-safe JSON text/hex payload viewers.
