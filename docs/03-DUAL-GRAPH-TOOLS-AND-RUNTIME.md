# Phase 3 Reference: Dual-Graph Engine, 32-Tool Suite & Zero-Dependency Swarm Runtime

## 1. Zero-Dependency `norma` SDK Replacement (`internal/runtime`)
* **Event-Driven `800ms` Debounce:** Graph writes trigger non-blocking signals coalesced over an `800ms` window before waking `PlannerAgent`, preventing redundant LLM calls when $N$ workers finish intents simultaneously.
* **Atomic Prerequisite-Gated Claiming:** `ClaimNextIntent` combines PostgreSQL `FOR UPDATE SKIP LOCKED` with `PrerequisitesSatisfied`, guaranteeing parallel workers never double-claim an intent or execute downstream exploitation before prerequisite facts exist.
* **5 Specialized Agent Roles:** `GoalsAgent`, `PlannerAgent` (sole intent creator + persistent `todolist`), `WorkerAgent` ($\times N$ with live operator steering inboxes), `MainAgent` (with read-only `/btw` side-query isolation), and `RetesterAgent`.

## 2. Role-Locked 32-Tool Suite & Crypto-Canary Framing (`internal/tools`)
* **Strict Capability Matrix:** `WorkerAgent` is mathematically blocked from calling `add_intent` or `prove_goal`; `RoleMainBTW` is restricted to read-only inspection; Stage-2 `RoleJudge` receives **zero** callable tools.
* **128-Bit Crypto-Canary Taint Framing:** Untrusted outputs are wrapped in per-turn CSPRNG `<untrusted_data_<32-hex>>` tags with pre-existing hex occurrences stripped so XML tag-closing prompt injection is impossible.
