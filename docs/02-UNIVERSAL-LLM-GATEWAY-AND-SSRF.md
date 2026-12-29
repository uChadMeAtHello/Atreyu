# Phase 2 Reference: Universal LLM Gateway, SSRF Firewall & Budget Governor

## 1. Socket-Level SSRF & DNS-Rebinding Firewall (`internal/llm/dialer.go`)
Eliminates `CVE-2026-145662` and `TTL=0` DNS-rebinding attacks:
* **Unconditional Deny:** `169.254.0.0/16` (cloud metadata IMDS), `fe80::/10`, `0.0.0.0`, and multicast addresses are blocked in `net.Dialer.Control` even when local model pinning is enabled.
* **Default Private/Loopback Deny:** Blocks `127.0.0.0/8`, `::1`, RFC1918 (`10/8`, `172.16/12`, `192.168/16`), `fc00::/7`, CGNAT (`100.64.0.0/10`), and IPv4-mapped IPv6 (`::ffff:127.0.0.1`).
* **Single-Port Local GPU Pin (`allow_pinned_local_host`):** Permits dialing a single configured `host:port` (e.g., `host.docker.internal:11434` for local Ollama/vLLM) while mathematically blocking sibling ports on the host (`:3000`, `:5432`) and blocking all HTTP `3xx` redirects.

## 2. Vendor-Neutral Wire Adapters (`internal/llm/adapters.go`)
* `openai` & `local_openai`: Supports `/v1/chat/completions` and `/v1/responses`.
* `anthropic`: `/v1/messages` with system prompt and `tool_use`/`tool_result` blocks.
* `gemini`: `/v1beta/models/{model}:generateContent` (`x-goog-api-key` header only).
* `bedrock`: Optional adapter supporting either `/openai/v1` Bearer tokens or native `/model/{id}/converse` signed with stdlib AWS SigV4 (`internal/llm/sigv4.go`), with zero dependency on `/models` discovery.

## 3. Resilience, Encryption & Budget Governance (`pool.go` & `budget.go`)
* **Secrets at Rest & In Logs:** API keys are sealed via `AES-256-GCM` with Row AAD `llm_profiles.api_key:<uuid>` and scrubbed by `ScrubString`/`ScrubJSON` before writing to `llm_transcripts`.
* **Circuit Breaker:** Trips open for `60s` after `3` consecutive failures, automatically routing turns to backup profiles.
* **Wrap-Up Reserve:** Triggers `BudgetWrapUpRequired` when remaining tokens $\le \max(5\%, 20{,}000)$ or remaining turns $\le 2$, preventing abrupt mid-scan cutoffs.
