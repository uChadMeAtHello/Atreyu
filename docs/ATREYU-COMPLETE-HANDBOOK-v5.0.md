# Atreyu v2.0.0 — The Complete Operator & Training Handbook (v5.0)

**Platform Release:** `Atreyu v2.0.0` (*14-v2.0.0-Complete8of8*)  
**Handbook Edition:** `v5.0` (UI-Verified Master Edition — 17 Real-World Playbooks · 8 Zero-LLM Labs · 8 With-LLM Labs)  
**Core Stack:** Clean-Room Go 1.23 (`CGO_ENABLED=0`) · PostgreSQL 16 (`29` Tables) · Mutual TLS 1.3 · React 19 (*Obsidian & Liquid Platinum Studio*)  
**Supply Chain:** 100% Vetted US Dependencies (`pgx/v5`, `golang.org/x/crypto`) · Zero Viral `AGPL-3.0` Code

---

## Security & Authorization Notice

Atreyu is an autonomous security assessment, hybrid white-box/black-box verification, and attack-surface management studio. Operate Atreyu **strictly against systems, domains, APIs, and IP ranges you own or have explicit written authorization to test**. Every Workspace is **deny-by-default**, blocks sovereign/restricted TLDs (`*.mil`, `*.gov`, `*.edu`), binds all host listeners strictly to `127.0.0.1` loopback, and pauses inline scripts and concurrency checks in a cryptographic `SHA-256` Human Review Gate.

---

## Table of Contents

* **Section 0 — System Architecture, Studio UI Map & Clean Resets**
  * 0.1 Dual-Network & Mutual TLS 1.3 Container Topology
  * 0.2 Critical Mental Model: Workspaces vs. Assessments & Zero-LLM vs. With-LLM
  * 0.3 Exact Studio UI Control & Button Reference
  * 0.4 First-Time Bootstrap, Daily Startup & Clean-Slate Lab Reset
  * 0.5 Repository Inventory, Hygiene & Runtime Health Check
* **Part I — 17 Real-World Feature "How-To" Playbooks**
  * Playbook 1: Workspace Isolation & Strict Host:Port ROE Boundary Locking
  * Playbook 2: Connecting OpenAI, Anthropic, Gemini, AWS Bedrock & Local Ollama Models
  * Playbook 3: Creating, Running & Pausing Multi-Agent Swarm Assessments
  * Playbook 4: Asking Read-Only /btw Questions & Steering Live Swarm Agents
  * Playbook 5: Capturing HTTPS Traffic via the :8788 Isolated MITM Proxy & Root CA
  * Playbook 6: Using the Browser Extension & Extension-Free Session Ingestion
  * Playbook 7: Importing External Scans (Subfinder/Httpx/Nuclei, Nmap, HAR, Burp)
  * Playbook 8: Inspecting & Approving Frozen SHA-256 Payloads in Review Gate
  * Playbook 9: Grouping Root-Cause CWE Cases & Exporting SARIF 2.1 / Markdown Reports
  * Playbook 10: Scheduling UTC Time Windows, Signed Webhooks & Database Backups
  * Playbook 11: Passive SPA JavaScript Bundle, OpenAPI/GraphQL & JWT/Cookie Auditing
  * Playbook 12: Hunting BOLA & IDOR with the Auth-Twin Multi-Persona Vault
  * Playbook 13: Confirming Blind SSRF & Async Bugs with EchoPost (:8789 HMAC OAST)
  * Playbook 14: Request Tampering, Line Diffing & Race Checks in Packet Forge
  * Playbook 15: Hybrid White-Box Source-to-Surface SAST + DAST in Source Fusion
  * Playbook 16: Multimodal Vision Diagrams, MITRE ATT&CK Kill-Chains & Fix .ps1/.sh PoCs
  * Playbook 17: Using the In-App Guarded Sandbox CLI (Linux Runner & PowerShell Studio)
* **Part II — Track A: Complete Zero-LLM Lab Course (GUI-First, No AI Key Required)**
  * Track A Range Setup: Starting the 4 Local Targets (127.0.0.1:3000–3003)
  * Lab A1: OWASP Juice Shop (:3000) — ROE Scope Locking, Scan Import & First Grouped Case
  * Lab A2: VAmPI (:3001) — OpenAPI Route Discovery, Debug Exposure & SARIF Export
  * Lab A3: DVWA (:3002) — Session Cookie Sealing ([ENCRYPTED_AT_REST]) & Packet Inspection
  * Lab A4: Dual-Graph Mastery — Navigating Constellation Topology (G) & Testing Safety Brakes
  * Lab A5: Passive SPA JS/JWT Unpacking & Interactive Packet Forge Custom Header Editing (:3003)
  * Lab A6: Auth-Twin Multi-Persona BOLA Matrix & Developer Fix .ps1 / Fix .sh Export (:3003)
  * Lab A7: Hybrid Go AST Source Fusion, EchoPost :8789 Blind SSRF & 4x Race Check (:3003)
  * Lab A8: Zero-LLM Capstone — Multi-Hop MITRE ATT&CK Kill-Chains & Security Audit Sign-Off
* **Part III — Track B: Complete With-LLM Autonomous Lab Course (OpenAI, Bedrock & Ollama)**
  * Track B Provider Setup: Connecting OpenAI, AWS Bedrock & Air-Gapped Local Ollama
  * Lab B1: Autonomous Juice Shop (:3000) Reconnaissance & Live SSE Agent Supervision
  * Lab B2: Autonomous VAmPI (:3001) OpenAPI Enumeration & Read-Only /btw Co-Pilot Queries
  * Lab B3: Authenticated DVWA (:3002) Surface Seeding & Mid-Flight Worker Steering
  * Lab B4: Stage-2 Zero-Tool AI Safety Judge & Stage-3 SHA-256 Script Review Gate
  * Lab B5: Swarm Passive Recon + AI-Guided Differential Verification on v2-Dojo (:3003)
  * Lab B6: Autonomous Auth-Twin BOLA Hunting & Automated Patch Retesting (:3001 & :3003)
  * Lab B7: Agentic White-Box SAST-to-DAST Verification & EchoPost Blind SSRF (:3003)
  * Lab B8: Frontier Capstone — Multimodal Vision Extraction & Hybrid AI Kill-Chain Synthesis
* **Part IV — Atreyu v2.0.0 vs. Upstream ARTEX Cheat Sheet & Operator FAQ**
  * 4.1 Four Clean-Room Engineering Guarantees
  * 4.2 CVE Elimination & v2.0 Capability Comparison Matrix
  * 4.3 Frequently Asked Questions & Diagnostic Reference
* **Part V — Release History & Changelog**

---

# Section 0 — System Architecture, Studio UI Map & Clean Resets

## 0.1 Dual-Network & Mutual TLS 1.3 Container Topology

Atreyu runs three hardened containers across two segregated Docker networks. Every host port binds strictly to `127.0.0.1` on your Windows loopback adapter—invisible to other devices on your Wi-Fi or corporate LAN:

| Service / Port | Windows Host Binding | Role & Enforced Security Boundary |
|:---|:---|:---|
| **`atreyu-core` (`:8787`)** | `127.0.0.1:8787` | Serves *Obsidian & Liquid Platinum Studio*, SSE stream, and Argon2id + CSRF REST API (`UID 10001`, `read_only`, `cap_drop: ALL`, `42` tools). |
| **MITM Proxy (`:8788`)** | `127.0.0.1:8788` | Per-origin isolated HTTP/HTTPS recording proxy (`DisableKeepAlives: true`); seals `Cookie`/`Authorization` headers under `AES-256-GCM`. |
| **EchoPost OAST (`:8789`)** | `127.0.0.1:8789` | Receives `/c/<nonce>.<hmac>` blind SSRF/async callbacks; drained by `atreyu-core` every `5s` over Mutual TLS 1.3. |
| **Runner mTLS (`:9443`)** | Internal `sandbox-net` | ECDSA P-256 Mutual TLS 1.3 (`RequireAndVerifyClientCert`); `atreyu-runner` has **zero network route** to PostgreSQL. |
| **PostgreSQL 16 (`:5432`)** | Internal `control-net` | Marked `internal: true`; stores `29` normalized tables, `SHA-256` hash-chained `audit_logs`, and `evidence_blobs`. |

> **Golden Rule of Docker Desktop Networking (`localhost` vs. `host.docker.internal`):**  
> When you open a lab target in your Windows browser, `http://127.0.0.1:3000` (or `http://localhost:3000`) refers to your Windows PC. Inside Atreyu's Linux containers, `localhost` refers to the container itself! Therefore, **inside every Atreyu input box** (`Attack Surface`, `Packet Forge`, `Auth-Twin & OAST`, `Source Fusion`, `Intelligence`), **always use `host.docker.internal:<port>`** (for example, `host.docker.internal:3000`).

---

## 0.2 Critical Mental Model: Workspaces vs. Assessments & Zero-LLM vs. With-LLM

Understanding two core design rules will make every screen in Atreyu click immediately:

1. **Workspace Data vs. Assessment Data (The Two Top-Bar Dropdowns):**
   * **1st Top-Bar Dropdown (`Workspace` — defaults to `Default Operations`):** Holds your **Scope Boundary Rules**, **Discovered Surface Assets**, **Network Stream Packets**, **Auth-Twin Personas**, **EchoPost OAST Canaries**, **Vulnerability Cases**, and **Kill-Chains**.
   * **2nd Top-Bar Dropdown (`Assessment` — shows `No active operation` until you create one):** Holds the **Goal, Intent, Fact, and Finding cards** for a specific test run.
   * **CRITICAL RULE:** Always create (or select) an **Assessment** in `Command Studio` **before** importing vulnerability findings, promoting Packet Forge diffs, or running BOLA/OAST tests so Atreyu has an active Assessment (`operation_id`) to attach new Findings to!
2. **How Zero-LLM Mode Works vs. What `Run` and `Ask` Do:**
   * **~80% of Atreyu is deterministic Go code + real Linux binaries (`curl`, `nmap`, `dig`, `whois`, `nc`)**: `Attack Surface` imports, `Packet Forge` replays/diffs/race checks, `Auth-Twin` BOLA tests, `EchoPost :8789` callbacks, `Source Fusion` Go AST/regex code scanning, `Group` CWE clustering, `SARIF` / `Fix .ps1` / `Fix .sh` exports, and deterministic `Synthesize All` Kill-Chains work **100% without any LLM**.
   * **Two buttons strictly require an enabled LLM in `Intelligence`:** the top-bar **`Run`** button (starts the Autonomous AI Swarm) and the bottom **`Ask`** Co-Pilot button (chats with `MainAgent`). If `Intelligence` has `0` models saved, clicking `Run` or `Ask` immediately stops with `"no enabled LLM profiles configured"`. That is why **Part II (Zero-LLM)** and **Part III (With-LLM)** are completely separated in this handbook!

---

## 0.3 Exact Studio UI Control & Button Reference

Every instruction in this handbook uses the **exact character-for-character labels** rendered in Atreyu `v2.0.0`:

* **Top Frosted-Glass Bar (Left to Right):**
  * `Atreyu` crest -> **Workspace Selector** (`Default Operations`) -> **Assessment Selector** (`No active operation` or `<Title> · pending`) -> **`Run`** & **`Pause`** (visible once an Assessment is selected) -> `Budget · X%` -> `Mesh v2.0` -> `X Awaiting Review` (rose pill, appears when Stage-3 items are pending) -> **`Topology`** -> **`Search`** (`Ctrl+K`) -> **`Passphrase`** -> **`Sign Out`**.
* **Left Floating Glass Dock (3 Sections, 9 Views + Fullscreen Toggle):**
  * **STUDIO:** **`Command Studio`** · **`Topology`** (`G`) · **`Attack Surface`**
  * **OFFENSIVE V2.0:** **`Packet Forge`** · **`Auth-Twin & OAST`** · **`Attack Paths`** · **`Source Fusion`** · **`Sandbox CLI`** (`SH/PS`)
  * **GOVERNANCE:** **`Review Gate`** · **`Network Stream`** · **`Intelligence`**

---

## 0.4 First-Time Bootstrap, Daily Startup & Clean-Slate Lab Reset

### First-Time Setup on a Fresh Windows PC
```powershell
cd "C:\Users\<your-username>\Documents\Atreyu"

# 1. Generate 256-bit CSPRNG .env secrets & export Windows Enterprise Root CAs
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\bootstrap.ps1

# 2. Build & start PostgreSQL 16, mTLS PKI, atreyu-runner, and atreyu-core
docker compose up -d --build

# 3. Print your one-time Bootstrap Token for http://127.0.0.1:8787
(Select-String '^ATREYU_BOOTSTRAP_TOKEN=' .\.env).Line
```
Open **`http://127.0.0.1:8787`**, paste your `Bootstrap Token`, keep `Username` as `commander`, enter a **12+ character `Passphrase`**, and click **`Initialize Studio`**.

### Daily Startup & Shutdown (Preserves All Data)
```powershell
cd "C:\Users\<your-username>\Documents\Atreyu"
docker compose up -d      # Boots in ~3 seconds
docker compose down       # Stops cleanly without deleting volumes
```

### Clean-Slate Lab Reset (Wipes Assessments, Assets & Scans — Keeps Your Login & Saved LLM Models!)
Run this anytime you want a 100% fresh slate before starting a lab track:
```powershell
docker exec atreyu-postgres-1 psql -U atreyu -d atreyu -c `
  "TRUNCATE operations, assets, finding_cases, traffic_records, approval_requests, scope_rules, workspace_personas, bola_audits, oast_probes, kill_chains, logic_hypotheses, forge_runs, whitebox_scans RESTART IDENTITY CASCADE;"

docker exec atreyu-postgres-1 psql -U atreyu -d atreyu -c `
  "INSERT INTO scope_rules (workspace_id, rule_effect, target_kind, pattern, notes) SELECT id, 'deny', 'wildcard', unnest(ARRAY['*.mil','*.gov','*.edu']), 'Default US sovereign TLD safeguard' FROM workspaces;"

docker compose -f .\lab\docker-compose.lab.yml down
```
Refresh your browser (`F5`) after running the reset so the UI reloads the empty state cleanly.

---

## 0.5 Repository Inventory, Hygiene & Runtime Health Check

Run `scripts\inventory.ps1` anytime to verify all `42` required repository files exist, `.env` and `certs\` are untracked, zero personal usernames appear in tracked files, and all `29` PostgreSQL tables + `42` agent tools + `mTLS 1.3` attestations are healthy:

```powershell
& ([ScriptBlock]::Create((Get-Content .\scripts\inventory.ps1 -Raw)))
```

---

# Part I — 17 Real-World Feature "How-To" Playbooks

Use these standalone playbooks during real, authorized security assessments outside the training labs.

---

## Playbook 1: Workspace Isolation & Strict Host:Port ROE Boundary Locking

* **Purpose:** Isolate each client engagement in its own Workspace and lock Atreyu's fail-closed firewall so packets can only reach authorized hosts and ports (`Block Target` rules always override `Allow Target` rules).
* **How to create a new client Workspace (Optional — via PowerShell API):**
  ```powershell
  $secPw = Read-Host "Enter 'commander' passphrase" -AsSecureString
  $pw = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($secPw))
  $login = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8787/api/v1/auth/login" `
    -ContentType "application/json" -Body (@{ username = "commander"; password = $pw } | ConvertTo-Json) -SessionVariable s
  \$hdr = @{ "X-CSRF-Token" = [string]\$login.csrf_token }
  Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8787/api/v1/workspaces" `
    -Headers \$hdr -WebSession \$s -ContentType "application/json" `
    -Body (@{ name = "Client Staging Audit"; description = "Q4 API Engagement" } | ConvertTo-Json)
  ```
  Press `F5` in the browser and select `Client Staging Audit` in the **1st top-bar dropdown**.
* **How to lock ROE boundaries in the Studio UI:**
  1. Click **`Attack Surface`** in the Left Dock (`STUDIO` section).
  2. In the left island (**`Scope, Vision & Scan Import`**) under **`Add Boundary Rule`**:
     * **1st Dropdown:** Choose **`Allow Target`** (or **`Block Target`** to carve out off-limits hosts).
     * **2nd Dropdown:** Choose the boundary type:
       * **`Exact Host:Port`** -> Format: `api-staging.acme.example:8443` *(NO `http://` or `https://`, and NO `/path`!)* — Locks testing strictly to port `8443` and blocks `:22`, `:80`, `:443`, `:3306` on that host.
       * **`Domain`** -> Format: `app.acme.example` — Authorizes that single FQDN (excludes subdomains).
       * **`Wildcard`** -> Format: `*.staging.acme.example` — Authorizes all subdomains; pair with a **`Block Target`** + **`Domain`** rule (`sso.staging.acme.example`) to protect fragile servers.
       * **`CIDR Subnet`** -> Format: `198.51.100.0/28` — Authorizes an IPv4/IPv6 network block.
     * **`Target Pattern`:** Type the exact pattern matching your choice above.
  3. Click **`Save Boundary`**. The rule is written to PostgreSQL and synced over Mutual TLS 1.3 to `atreyu-runner`.

---

## Playbook 2: Connecting OpenAI, Anthropic, Gemini, AWS Bedrock & Local Ollama Models

* **Purpose:** Enable autonomous Swarm execution (`Run`), Co-Pilot (`Ask`), Stage-2 AI safety judging, Vision diagram extraction, and hybrid AI Kill-Chain narratives.
* **Exact UI Steps:**
  1. Click **`Intelligence`** at the bottom of the Left Dock (`GOVERNANCE` section).
  2. In the left island (**`Connect Intelligence Model`**), fill out the fields according to your provider:

| Provider Choice | `Provider` Dropdown Option | `Endpoint URL` (Include Exact Version Suffix!) | `Local Host Pin` Button | `Model Identifier` / `API Credential` Notes |
|:---|:---|:---|:---|:---|
| **OpenAI (Recommended)** | `OpenAI (Chat or /v1/responses)` | `https://api.openai.com/v1/responses` *(or `/v1`)* | `Local Host Pin · Off` | `o3-mini`, `gpt-4.1`, `gpt-4o`, etc. + `sk-...` key |
| **Anthropic** | `Anthropic (/v1)` | `https://api.anthropic.com/v1` | `Local Host Pin · Off` | `claude-3-7-sonnet-latest` + `sk-ant-...` key |
| **Google Gemini** | `Google Gemini (/v1beta)` | `https://generativelanguage.googleapis.com/v1beta` | `Local Host Pin · Off` | `gemini-2.5-pro` + `AIza...` key |
| **AWS Bedrock (Bearer)** | `OpenAI (Chat or /v1/responses)` or `AWS Bedrock` | `https://bedrock-runtime.us-east-1.amazonaws.com/openai/v1` | `Local Host Pin · Off` | Active US inference profile ID + Bedrock API key |
| **AWS Bedrock (SigV4)** | `AWS Bedrock` | `https://bedrock-runtime.us-east-1.amazonaws.com` | `Local Host Pin · Off` | Credential format: `ACCESS_KEY:SECRET_KEY:us-east-1` |
| **Local Ollama (Offline)** | `Local Studio (Ollama / vLLM)` | `http://host.docker.internal:11434/v1` | **`Local Host Pin · On`** | `qwen2.5-coder:14b` or `llama3.2` (credential blank) |

  3. Click **`Save Model`**. Your API key is encrypted in PostgreSQL via `AES-256-GCM` + Row AAD and appears in the right-hand **`Active Model Pool`** table with status **`Ready`**. Registering multiple models creates an automatic 3-strike (`60s` cooldown) failover chain.

---

## Playbook 3: Creating, Running & Pausing Multi-Agent Swarm Assessments

* **Purpose:** Create an operation container for Findings/Goals (used in **both** Zero-LLM and With-LLM workflows), and optionally launch the autonomous AI Swarm (`Run`).
* **Exact UI Steps:**
  1. Click **`Command Studio`** in the Left Dock.
  2. In the left island (**`Mission & Reasoning`**) inside the **`New Assessment`** card:
     * **`Title`:** Enter a descriptive engagement run name (e.g., `Q4 API Auth & Injection Audit`).
     * **`Objective`:** State clear, non-destructive goals and exact target URLs.
     * **`Pacing Profile`:** Select **`Quiet · 1 req/s`** (`1000ms` spacing for production-adjacent/WAF targets), **`Balanced · 4 req/s`** (`250ms` spacing), or **`Accelerated · 20 req/s`** (`50ms` spacing for isolated labs).
  3. Click **`Create Assessment`**.
     * The **2nd top-bar dropdown** automatically selects `<Title> · pending`, and a silver **`goal`** card appears in **`Mission & Reasoning`**.
  4. *(With-LLM Only):* Click **`Run`** in the top bar to launch `GoalsAgent` -> `PlannerAgent` -> parallel `WorkerAgents`. Monitor live events in the right island's **`Activity`** and **`Agents`** tabs, watch token usage in **`Budget · X%`**, and click **`Pause`** anytime to halt execution cleanly.

---

## Playbook 4: Asking Read-Only /btw Questions & Steering Live Swarm Agents

* **Purpose:** Query your active Assessment without disrupting running workers, or steer workers toward high-value paths mid-flight *(requires an enabled model in `Intelligence`)*.
* **Exact UI Steps (`Command Studio` -> Bottom Co-Pilot Bar):**
  1. **Read-Only Side Query (`/btw ` prefix):** Type `/btw Summarize untested endpoints and highest-risk findings so far` and click **`Ask`**. The `/btw ` prefix forces `RoleMainBTW` (zero write/exec tools), returning a `Side Note · ...` card guaranteed never to spawn intents or alter the graph.
  2. **Active Planner Direction (No `/btw` prefix):** Type `Prioritize checking /api/v2/orders for BOLA next` and click **`Ask`** to let `MainAgent` add new `intent` nodes.
  3. **Direct Worker Inbox Steering (API):** Inject a note directly into active workers mid-turn without pausing via `POST /api/v1/operations/$opId/steer` with body `{"worker_run_id":"*","note":"Include header X-Api-Version: 2"}`.

---

## Playbook 5: Capturing HTTPS Traffic via the :8788 Isolated MITM Proxy & Root CA

* **Purpose:** Route CLI tools or a dedicated testing browser through Atreyu's `:8788` proxy so every exchange is recorded with `DisableKeepAlives: true` cross-host isolation (`CVE-2026-138591` fix) and automatic passive JS/JWT auditing.
* **Exact UI Steps:**
  1. Click **`Network Stream`** in the Left Dock (`GOVERNANCE` section).
  2. Click **`Root CA`** in the header of the left island to download `atreyu-mitm-ca.crt` (Atreyu's per-instance ECDSA P-256 CA).
  3. Import `atreyu-mitm-ca.crt` into a dedicated Firefox testing profile (*Settings -> Privacy & Security -> Certificates -> View Certificates -> Authorities -> Import*) and configure Firefox's HTTP/HTTPS proxy as `127.0.0.1` port `8788`.
  4. Browse your ROE-authorized target. Every in-scope exchange populates **`Network Stream`**, while `Authorization`, `Cookie`, `Set-Cookie`, and `X-API-Key` headers are automatically replaced with **`[ENCRYPTED_AT_REST]`** in **`Packet Inspector`** and sealed under `AES-256-GCM`.

---

## Playbook 6: Using the Browser Extension & Extension-Free Session Ingestion

* **Purpose:** Capture post-login/SSO/MFA application routes into Atreyu—with two zero-extension methods for GPO-locked corporate workstations plus the optional Chrome/Edge extension.
* **Method A — Browser DevTools HAR Import (Zero Extension Required):**
  1. Log into your authorized target in Chrome/Edge with **`F12 -> Network`** open and click the **Export HAR** download icon (`⬇`).
  2. In Atreyu, open **`Attack Surface`** -> **`Import External Scan`**, set **`Scanner Format`** to **`Browser HAR v1.2`**, paste the `.har` JSON into **`Scan Payload`**, and click **`Import Assets`**.
* **Method B — PowerShell / Script Scoped Ingest (Zero Extension Required):**
  1. Open **`Network Stream`** and click **`New Extension Key`**. Copy the `atreyu-ext-...` token from the `Extension Key (Copy Once)` card.
  2. `POST` JSON items to `http://127.0.0.1:8787/api/v1/traffic/ingest` with header `Authorization: Bearer <atreyu-ext-key>`. Atreyu enforces Workspace ROE, seals cookies under `AES-256-GCM`, and runs passive JS/JWT auditing automatically.
* **Method C — Unpacked Manifest V3 Extension (Optional):**
  1. Open `edge://extensions` (or `chrome://extensions`), enable **Developer mode**, click **Load unpacked**, and select your `Atreyu\extension` folder.
  2. Paste your `atreyu-ext-...` key into the popup, list only your authorized `host:port` targets, and click **`ARM CAPTURE`** while browsing. Click **`DISARM`** when finished.

---

## Playbook 7: Importing External Scans (Subfinder/Httpx/Nuclei, Nmap, HAR, Burp)

* **Purpose:** Fuse external scanner outputs into Atreyu's Global Asset Graph and active Assessment with pre-parse XXE blocking (`<!DOCTYPE` / `<!ENTITY` rejected `HTTP 403`).
* **Exact UI Steps:**
  1. Ensure an **Assessment** is selected in the **2nd top-bar dropdown** (create one in **`Command Studio`** first if it says `No active operation` so imported vulnerability hits attach to that Assessment!).
  2. Click **`Attack Surface`** -> scroll down the left island to **`Import External Scan`**.
  3. Set **`Scanner Format`** to one of the four exact options:
     * **`Subfinder / Httpx / Nuclei (JSONL)`** *(uses standard Nuclei v3 lowercase `"matched-at"` for finding URLs)*
     * **`Nmap XML`** *(extracts open ports and service `product`/`version` banners)*
     * **`Browser HAR v1.2`**
     * **`Burp Suite XML`**
  4. Paste the scan output into **`Scan Payload`** and click **`Import Assets`**. Discovered hosts/endpoints appear immediately in the right-hand **`Discovered Surface`** table.

---

## Playbook 8: Inspecting & Approving Frozen SHA-256 Payloads in Review Gate

* **Purpose:** Prevent unverified shell scripts (`sh`), unjudged active port scans (`nmap`), or concurrency bursts from running without human byte-level sign-off (Zero-TOCTOU).
* **Exact UI Steps:**
  1. Click the glowing rose **`X Awaiting Review`** button in the top bar (or click **`Review Gate`** in the Left Dock).
  2. Click **`Inspect`** on the `pending` row to open the **`Action Verification`** glass modal.
  3. Review the `Command` preview and `SHA-256 Digest`, toggle between **`Source View`** and **`Hexadecimal`** to inspect the exact frozen bytes in `evidence_blobs`, optionally edit the **`Audit Note`**, and click **`Approve & Execute`** (or **`Decline`**).
  4. For shell/binary commands, `atreyu-runner` re-computes `SHA-256` in RAM before writing to a `0500` read-only file. *(Note: For `forge_concurrency_check` tickets queued from `Packet Forge`, execute the approved burst via `POST /api/v1/workspaces/{id}/forge/concurrency/{approvalId}/run` as shown in Lab A7.)*

---

## Playbook 9: Grouping Root-Cause CWE Cases & Exporting SARIF 2.1 / Markdown Reports

* **Purpose:** Collapse duplicate per-endpoint findings into root-cause engineering tickets with **CVSS v3.1** scores (`Critical 9.8`, `High 8.1`, `Medium 5.5`, `Low 3.1`) and export credential-scrubbed deliverables.
* **Exact UI Steps:**
  1. Click **`Command Studio`** in the Left Dock.
  2. In the center island (**`Vulnerability Cases & Fix PoCs`**), click **`Group`**. Related findings sharing a `CWE` collapse into single Case cards showing `severity · CVSS X.X`, `CWE-ID`, remediation advice, and `X affected endpoints`.
  3. Click **`SARIF`** (or press **`Ctrl+K`** -> `Download SARIF 2.1 Report`) to download `atreyu-report.sarif.json` for GitHub Code Scanning / DefectDojo.
  4. To export an Executive BLUF Markdown report (`atreyu-report.md`), download `/api/v1/workspaces/<workspace-id>/reports/export?format=markdown` (all exports scrub secrets via `llm.ScrubString`).

---

## Playbook 10: Scheduling UTC Time Windows, Signed Webhooks & Database Backups

* **Purpose:** Enforce authorized testing hours, send `HMAC-SHA256`-signed alerts to Slack/Teams/PagerDuty, and maintain portable backups.
* **Commands:**
  ```powershell
  # 1. Attach an overnight UTC testing window (auto-pauses Swarm outside 02:00-06:00 UTC Mon-Fri):
  Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8787/api/v1/operations/$opId/windows" `
    -Headers \$hdr -WebSession \$s -ContentType "application/json" `
    -Body (@{ days_of_week = @(1,2,3,4,5); start_time_utc = "02:00"; end_time_utc = "06:00"; is_enabled = $true } | ConvertTo-Json)

  # 2. Create & restore portable UTF-8 PostgreSQL 16 backups (keep .env alongside backups!):
  powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\backup.ps1
  Get-Content .\backups\atreyu-pg16-YYYYMMDD-HHMMSS.sql -Raw | docker exec -i atreyu-postgres-1 psql -U atreyu -d atreyu
  ```

---

## Playbook 11: Passive SPA JavaScript Bundle, OpenAPI/GraphQL & JWT/Cookie Auditing

* **Purpose:** Unpack hidden `/api/*`, `/rest/*`, `/graphql`, `/internal/*`, and `/admin/*` endpoints from compiled SPA bundles and `/openapi.json` specs while flagging `alg: none` JWTs (`CWE-347`), `jku`/`kid` injection (`CWE-345`), missing `exp` (`CWE-613`), missing `HttpOnly`/`SameSite` cookies (`CWE-1004`), and masked cloud/API keys (`CWE-798`) with **zero extra attack packets**.
* **How to Trigger It:**
  * **Automatic:** Any traffic captured via `:8788` MITM Proxy or `/api/v1/traffic/ingest` automatically runs through `internal/recon`.
  * **Direct API Analysis:** `POST` any bundle or header map to `/api/v1/workspaces/{id}/recon/analyze` to immediately populate **`Attack Surface`** -> **`Discovered Surface`** and record passive Findings in your active Assessment.

---

## Playbook 12: Hunting BOLA & IDOR with the Auth-Twin Multi-Persona Vault

* **Purpose:** Catch Broken Object/Function Level Authorization (`CWE-639` / `CWE-284`) by comparing responses across `High`, `Low`, and `Anonymous` identities using Jaccard JSON key-tree similarity and Shannon entropy (rejecting soft-403 error wrappers).
* **Exact UI Steps:**
  1. Click **`Auth-Twin & OAST`** in the Left Dock (`OFFENSIVE V2.0` section).
  2. In the left island under **`Save Encrypted Persona`**:
     * Enter a name (e.g., `Admin`), set the tier dropdown to **`High Privilege (Admin/Owner)`**, enter JSON headers in **`Auth Headers JSON (Sealed with Row AAD)`** (e.g., `{"Authorization": "Bearer <admin-token>"}`), and click **`Seal Persona`**.
     * Optionally save a second **`Low Privilege (Standard User)`** persona (`BasicUser`), or test against built-in **`Unauthenticated (Anonymous)`**.
  3. In the right island under **`Run Differential BOLA Check`**:
     * Enter the ROE-authorized object/admin URL in **`Target Endpoint URL`**.
     * Select your High Persona in the 1st dropdown and either your Low Persona or **`Unauthenticated (Anonymous)`** in the 2nd dropdown.
     * Click **`Test Access Control`**. Confirmed BOLA leaks display a rose **`VULNERABLE · CWE-639`** (or **`CWE-284`**) badge with `Similarity X%` and auto-record a Finding in your active Assessment!

---

## Playbook 13: Confirming Blind SSRF & Async Bugs with EchoPost (:8789 HMAC OAST)

* **Purpose:** Prove Blind SSRF (`CWE-918`), webhook/URL-preview fetchers, and async callbacks locally without leaking target callbacks to public third-party OAST servers.
* **Exact UI Steps:**
  1. Click **`Auth-Twin & OAST`** -> scroll to **`Mint EchoPost OAST Canary (:8789)`** in the left island.
  2. Enter a **`Probe Label`** (e.g., `Webhook-Preview-SSRF`) and click **`Mint HMAC Canary`**.
  3. Copy the generated URL (`http://host.docker.internal:8789/c/<32-hex-nonce>.<16-hex-hmac>`) from **`Active EchoPost OAST Canaries (:8789)`** on the right.
  4. Submit that callback URL into the target's webhook/import parameter (for example, via **`Packet Forge`**). Within `5 seconds`, `atreyu-core` drains `:8789` over mTLS 1.3, validates the `HMAC-SHA256` tag, updates **`Hits · 1`**, emits `OAST_CALLBACK_VERIFIED` in **`Activity`**, and files a Critical `CWE-918` Finding!

---

## Playbook 14: Request Tampering, Line Diffing & Race Checks in Packet Forge

* **Purpose:** Manually edit requests, diff responses line-by-line against a baseline, promote anomalies to Findings in one click, and test TOCTOU race windows safely.
* **Exact UI Steps:**
  1. Click **`Packet Forge`** in the Left Dock *(or click the **`Forge`** button on any row inside **`Network Stream`** to pre-load that exchange as your diff baseline!)*.
  2. Select the HTTP verb (`GET`, `POST`, `PUT`, `PATCH`, `HEAD`, `OPTIONS`), verify **`Target URL (Must Match Workspace ROE)`**, edit **`Headers (JSON Object — Sensitive Keys Sealed at Rest)`** or **`Request Body`**, and click **`Send & Diff`**.
  3. Review **`Highlighted Body Diff (+ Added / - Removed)`** in the right island (`+` emerald added lines, `-` rose removed lines, status code, ms latency, and byte delta).
  4. Click the rose **`Promote to Finding`** button (which appears next to `Send & Diff` after a replay) to record the verified anomaly with cryptographic traffic proof!
  5. **Race-Condition Check:** Click **`Queue 4x Race Check (Stage-3)`** to freeze a 4-request barrier-synchronized burst in **`Review Gate`** (`1 Awaiting Review`).

---

## Playbook 15: Hybrid White-Box Source-to-Surface SAST + DAST in Source Fusion

* **Purpose:** Parse backend controller source code (`Go` via `go/ast`, `Node/Express/TS`, `Python FastAPI/Flask`, `Java Spring Boot`, `C# ASP.NET Core`) to extract routes, flag missing auth middleware (`CWE-306`) and SAST sinks (`CWE-89`, `CWE-78`, `CWE-918`, `CWE-502`, `CWE-798`), fuse ROE-approved routes into **`Attack Surface`**, and jump straight into **`Packet Forge`** to test live exploitability.
* **Exact UI Steps:**
  1. Click **`Source Fusion`** in the Left Dock (`OFFENSIVE V2.0` section).
  2. Set **`Live Target Base Origin`** to your ROE-authorized deployment origin (e.g., `http://host.docker.internal:3003`).
  3. Either click **Choose Files** under **`Upload Source Files (.go, .js, .ts, .py, .java, .cs)`** (which analyzes immediately on file selection!) **or** set **`Filename (Sets AST / Language Parser)`**, paste code into **`Source Code`**, and click **`Analyze & Fuse to Surface`**.
  4. In the right island (**`Extracted Code Routes & SAST Sinks`**), inspect each route's **`Auth Middleware`** (mint) vs. **`Unprotected Gap`** (rose) badge, review scrubbed SAST sink snippets, and click **`Test Reachability in Packet Forge`** on any route to load it directly into **`Packet Forge`**!

---

## Playbook 16: Multimodal Vision Diagrams, MITRE ATT&CK Kill-Chains & Fix .ps1/.sh PoCs

* **Purpose:** Extract ROE-filtered endpoints from architecture PNGs, synthesize multi-hop **MITRE ATT&CK / OWASP** attack paths, and export developer CI/CD verification scripts.
* **Exact UI Steps:**
  1. **Vision Diagram Extraction *(With-LLM Only)*:** Open **`Attack Surface`** -> **`OpenAI Vision Architecture Extractor`**, set **`Diagram Context Hint`**, and upload a `.png`/`.jpg`/`.webp` diagram. In-scope URLs are automatically indexed into **`Discovered Surface`**.
  2. **Multi-Hop Kill-Chains & Hypotheses *(Works in Zero-LLM & With-LLM)*:** Click **`Attack Paths`** in the Left Dock and click **`Synthesize All`**. Left island builds multi-stage **MITRE ATT&CK** Kill-Chains (`Hop 1` -> `Hop 2` -> `Hop 3`); right island populates **Business-Logic & SAST to DAST Hypotheses**; and pressing **`G`** highlights chained Findings with a rose halo on **`Topology`**.
  3. **1-Click Developer Regression Scripts:** Open **`Command Studio`**, click **`Group`** to ensure Cases are clustered, then click **`Fix .ps1`** (`verify-fix.ps1`) or **`Fix .sh`** (`verify-fix.sh`) to download quote-escaped, secret-scrubbed remediation scripts (`Exit 0` = fixed; `Exit 1` = still vulnerable).


---

## Playbook 17: Using the In-App Guarded Sandbox CLI (Linux Runner & PowerShell Studio)

* **Purpose:** Execute real Debian Linux security tools (`curl`, `nmap`, `dig`, `whois`, `nc`, `sh`) inside `atreyu-runner` over Mutual TLS 1.3 and run browser-native PowerShell Studio cmdlets without leaving the Atreyu UI or exposing your Windows host OS.
* **Tab 1 — `Linux Sandbox (atreyu-runner)`:**
  1. Click **`Sandbox CLI`** (`SH/PS`) in the Left Dock under **`OFFENSIVE V2.0`**.
  2. Select an **`Allowlisted Binary`**:
     * **Read-Only Tools (`curl`, `dig`, `whois`, `nc`):** Verified against Workspace ROE in Stage-1 and executed immediately inside `atreyu-runner` (`UID 10001`, read-only rootfs). HTTP probes automatically route through the `:8788` MITM Proxy and Passive JS/JWT Recon.
     * **Gated Active Tools (`nmap`, `sh`):** Frozen in PostgreSQL `evidence_blobs` by `SHA-256` and escalated to **`Review Gate`** (`pending_approval`) for human byte-level sign-off.
  3. Enter an allowed **`ROE Target Anchor`** and **`Command Arguments`** (or **`Inline Shell Script`**), then click **`Execute in Sandbox`**.
* **Tab 2 — `PowerShell Console (Studio)`:**
  1. Switch to **`PowerShell Console (Studio)`** at the top of **`Sandbox CLI`**.
  2. Run built-in Studio cmdlets (`help`, `Get-AtreyuHealth`, `Get-AtreyuScope`, `Get-AtreyuAssets`, `Get-AtreyuCases`, `Get-AtreyuApprovals`, `Invoke-CaseGroup`, `Invoke-KillChainSynthesis`, `Initialize-VampiDb`, `Reset-DojoCoupon`, `Invoke-WebRequest <url>`, `Clear-Host`) and view formatted JSON output in **`Terminal Output Stream`**.

---

# Part II — Track A: Complete Zero-LLM Lab Course (GUI-First, No AI Key Required)

This entire track runs **100% offline with zero LLM API keys**. You will drive Atreyu's deterministic Go engines directly through the **Obsidian & Liquid Platinum Studio** (`http://127.0.0.1:8787`).

> **Zero-LLM Reminder:** Do **not** click the top-bar **`Run`** button or the bottom **`Ask`** Co-Pilot button during Track A—those two controls require an enabled model in **`Intelligence`** and are covered in **Part III (Track B)**.

---

## Track A Range Setup: Starting the 4 Local Targets (`127.0.0.1:3000–3003`)

All four training containers bind strictly to `127.0.0.1` on your Windows host. Remember:
* **In your Windows browser:** `http://127.0.0.1:<port>` (or `http://localhost:<port>`)
* **Inside Atreyu:** **`http://host.docker.internal:<port>`**

From `C:\Users\<your-username>\Documents\Atreyu` in PowerShell:

```powershell
# Confirm Atreyu itself is running
docker compose up -d

# Option 1 — Launch ALL 4 targets together (Cumulative Progression)
docker compose -f .\lab\docker-compose.lab.yml up -d --build

# Option 2 — Launch ONLY the target for your current lab (RAM-Saver / Standalone)
docker compose -f .\lab\docker-compose.lab.yml up -d juice-shop         # Lab A1 (:3000)
docker compose -f .\lab\docker-compose.lab.yml up -d vampi              # Lab A2 (:3001)
docker compose -f .\lab\docker-compose.lab.yml up -d dvwa               # Lab A3 (:3002)
docker compose -f .\lab\docker-compose.lab.yml up -d --build v2-dojo    # Labs A5–A8 (:3003)
```

---

## Lab A1: OWASP Juice Shop (`:3000`) — ROE Scope Locking, Scan Import & First Grouped Case

**Goal:** Lock Workspace scope strictly to `host.docker.internal:3000`, create an Assessment so Findings have a home, prove out-of-scope blocking in **`Packet Forge`**, import a sample scan in **`Attack Surface`**, and group your first **CWE Case**.

### Starting Mode
* **Standalone Start:** Run `docker compose -f .\lab\docker-compose.lab.yml up -d juice-shop`, wait ~8 seconds, and verify `http://127.0.0.1:3000` opens in your browser.
* **Cumulative Start:** If you already ran `up -d --build` for all 4 labs, proceed straight to Step A1.1.

### Step A1.1 — Lock the Exact `host:port` ROE Rule in `Attack Surface`
1. **What to do:**
   * Sign into **`http://127.0.0.1:8787`** as `commander`.
   * Click **`Attack Surface`** in the Left Dock (`STUDIO` section).
   * In the left island (**`Scope, Vision & Scan Import`**) under **`Add Boundary Rule`**:
     * Set the 1st dropdown to **`Allow Target`**.
     * Set the 2nd dropdown to **`Exact Host:Port`**.
     * Type **`host.docker.internal:3000`** into **`Target Pattern`** *(no `http://` and no trailing `/`)*.
   * Click **`Save Boundary`**.
2. **Under the hood:** Inserts an `allow / host_port` rule into `scope_rules`, appends a hash-chained audit record, and syncs the allowlist over Mutual TLS 1.3 to `atreyu-runner`.
3. **Why useful:** Atreyu is deny-by-default. Locking to `Exact Host:Port` authorizes port `3000` while mathematically blocking sibling ports on your Windows host.
4. **What you'll see:** A silver capsule card **`Allowed · host_port`** — **`host.docker.internal:3000`** appears right at the top above the default rose `Blocked · wildcard` (`*.mil`, `*.gov`, `*.edu`) cards.

### Step A1.2 — Create Your Assessment First (Required Before Importing Findings!)
1. **What to do:**
   * Click **`Command Studio`** in the Left Dock.
   * In the left island (**`Mission & Reasoning`**) under **`New Assessment`**:
     * **`Title`:** `Lab A1 - Juice Shop Recon`
     * **`Objective`:** `Verify authorized endpoints on http://host.docker.internal:3000 and group initial findings.`
     * **`Pacing Profile`:** **`Quiet · 1 req/s`**
   * Click **`Create Assessment`**.
2. **Under the hood:** Creates an `operations` row in PostgreSQL and seeds the root **`goal`** node in `exploration_nodes`.
3. **Why useful:** Imported vulnerability findings attach to the currently selected Assessment in the **2nd top-bar dropdown**. Creating the Assessment first guarantees your imported findings show up immediately in **`Command Studio`** and **`Topology`**.
4. **What you'll see:** The **2nd top-bar dropdown** switches to **`Lab A1 - Juice Shop Recon · pending`**, and a silver **`goal`** card appears in the left island.

### Step A1.3 — Verify Fail-Closed Scope Blocking & Run a Live Allowed Probe in `Packet Forge`
1. **What to do:**
   * Click **`Packet Forge`** in the Left Dock (`OFFENSIVE V2.0` section).
   * **Test an out-of-scope port first:** Keep method **`GET`**, set **`Target URL (Must Match Workspace ROE)`** to `http://host.docker.internal:9999/`, and click **`Send & Diff`**.
   * **Now test the allowed target:** Change **`Target URL (Must Match Workspace ROE)`** to `http://host.docker.internal:3000/rest/products/search?q=apple` and click **`Send & Diff`**.
2. **Under the hood:** The first call is rejected at `guard.EvaluateTargetScope` before opening a TCP socket. The second call passes ROE, dials Juice Shop via the SSRF-hardened client, records the exchange in `traffic_records`, and renders the sanitized response.
3. **Why useful:** Proves your ROE boundary is active before you perform any real testing, and confirms Atreyu can reach Juice Shop live.
4. **What you'll see:** The `:9999` call shows `roe_blocked` in the bottom-left dock status card; the `:3000` call shows **`HTTP 200`** in the **`Differential Response Inspector`** header and Juice Shop's JSON product list in **`Sanitized Response Wire`**.

### Step A1.4 — Import External Scan Telemetry & Group Your First Root-Cause Case
1. **What to do:**
   * Click **`Attack Surface`** in the Left Dock and scroll down the left island to **`Import External Scan`**.
   * Set **`Scanner Format`** to **`Subfinder / Httpx / Nuclei (JSONL)`**.
   * Paste these two lines into **`Scan Payload`**:
     ```json
     {"url":"http://host.docker.internal:3000/rest/products/search?q=apple","status_code":200,"tech":["Express"]}
     {"template-id":"exposed-ftp-dir","matched-at":"http://host.docker.internal:3000/ftp","info":{"name":"CWE-200 Exposed /ftp Directory Listing","severity":"medium","description":"Public directory listing reachable at /ftp"}}
     ```
   * Click **`Import Assets`**.
   * Return to **`Command Studio`** and click **`Group`** in the **`Vulnerability Cases & Fix PoCs`** header.
2. **Under the hood:** `internal/ingest` parses the JSONL stream, upserts both endpoints into `assets`, links the `/ftp` finding to `Lab A1 - Juice Shop Recon`, and **`Group`** clusters findings by `CWE` with deterministic **CVSS v3.1** scoring (`Medium = 5.5`).
3. **Why useful:** Lets you fuse external CLI scanner outputs directly into Atreyu's deduplicated Case engine without needing an LLM.
4. **What you'll see:** **`Discovered Surface`** lists both `:3000` endpoints, and **`Command Studio`** displays a grouped Case card: **`medium · CVSS 5.5`** | **`CWE-200`** | **`1 affected endpoints`**.

---

## Lab A2: VAmPI (`:3001`) — OpenAPI Route Discovery, Debug Exposure & SARIF Export

**Goal:** Authorize VAmPI (`:3001`), import Nmap + Nuclei API telemetry, inspect `/users/v1/_debug` live in **`Packet Forge`**, promote it to a verified Finding, and download an **OASIS SARIF 2.1.0** report.

### Starting Mode
* **Standalone Start:** Run `docker compose -f .\lab\docker-compose.lab.yml up -d vampi` and wait ~10 seconds for its automatic healthcheck to populate VAmPI's SQLite tables (or send `GET http://host.docker.internal:3001/createdb` once in Packet Forge).
* **Cumulative Start:** Keep your existing Workspace open; adding `:3001` leaves `:3000` intact.

### Step A2.1 — Authorize `:3001` & Create the Lab A2 Assessment
1. **What to do:**
   * Open **`Attack Surface`** -> **`Add Boundary Rule`**: select **`Allow Target`** + **`Exact Host:Port`**, enter **`host.docker.internal:3001`**, and click **`Save Boundary`**.
   * Open **`Command Studio`** -> **`New Assessment`**: set **`Title`** to `Lab A2 - VAmPI API Audit`, **`Objective`** to `Inspect VAmPI REST routes on http://host.docker.internal:3001 and export SARIF 2.1.`, and click **`Create Assessment`**.
2. **Under the hood:** Adds a separate port-locked rule for `:3001` and switches the active Assessment dropdown to `Lab A2 - VAmPI API Audit`.
3. **Why useful:** Keeps Lab A2's findings cleanly separated from Lab A1 while sharing the Workspace's global Asset inventory.
4. **What you'll see:** `Allowed · host_port` (`host.docker.internal:3001`) in **`Attack Surface`** and a new **`goal`** card in **`Command Studio`**.

### Step A2.2 — Inspect `/users/v1/_debug` in `Packet Forge` & Promote to Finding
1. **What to do:**
   * Click **`Packet Forge`** in the Left Dock.
   * Set Method to **`GET`**, **`Target URL (Must Match Workspace ROE)`** to `http://host.docker.internal:3001/users/v1/_debug`, clear **`Request Body`**, and click **`Send & Diff`**.
   * Review the returned JSON user list in **`Sanitized Response Wire`**, then click the rose **`Promote to Finding`** button.
2. **Under the hood:** Records the live HTTP response as a content-addressed `evidence_blobs` entry and creates a verified Finding linked directly to that `replay_traffic_id`.
3. **Why useful:** Turns a manual 2-second API verification into an audit-ready Finding backed by immutable HTTP proof.
4. **What you'll see:** **`HTTP 200`** with VAmPI's user list, followed by `Promoted Packet Forge replay to verified Finding` in the dock status card.

### Step A2.3 — Deduplicate Multi-Endpoint API Findings & Download `SARIF`
1. **What to do:**
   * Open **`Attack Surface`** -> **`Import External Scan`**.
   * Set **`Scanner Format`** to **`Nmap XML`**, paste:
     ```xml
     <nmaprun><host><address addr="127.0.0.1" addrtype="ipv4"/><hostnames><hostname name="host.docker.internal"/></hostnames><ports><port protocol="tcp" portid="3001"><state state="open"/><service name="http" product="Werkzeug VAmPI"/></port></ports></host></nmaprun>
     ```
     and click **`Import Assets`**.
   * Switch **`Scanner Format`** to **`Subfinder / Httpx / Nuclei (JSONL)`**, paste two findings sharing the same root cause across two routes:
     ```json
     {"template-id":"cwe-89-vampi","matched-at":"http://host.docker.internal:3001/books/v1/Alpha","info":{"name":"CWE-89 SQL Query Boundary Issue on /books/v1/Alpha","severity":"high","description":"Query parameter handling issue"}}
     {"template-id":"cwe-89-vampi","matched-at":"http://host.docker.internal:3001/books/v1/Bravo","info":{"name":"CWE-89 SQL Query Boundary Issue on /books/v1/Bravo","severity":"high","description":"Query parameter handling issue"}}
     ```
     and click **`Import Assets`**.
   * Open **`Command Studio`**, click **`Group`**, then click **`SARIF`**.
2. **Under the hood:** `internal/cases` normalizes endpoint paths so both `/books/v1/*` hits collapse into **1 Root-Cause Case (`CWE-89`, `CVSS 8.1`)**, and **`SARIF`** exports a secret-scrubbed OASIS SARIF v2.1.0 JSON file.
3. **Why useful:** Eliminates per-URL alert fatigue and produces a report ready for GitHub Security or DefectDojo.
4. **What you'll see:** A grouped **`high · CVSS 8.1`** | **`CWE-89`** | **`2 affected endpoints`** card appears, and your browser downloads `atreyu-report.sarif.json`.

---

## Lab A3: DVWA (`:3002`) — Session Cookie Sealing (`[ENCRYPTED_AT_REST]`) & Packet Inspection

**Goal:** Authorize DVWA (`:3002`), send a request carrying a live session cookie via **`Packet Forge`** (zero browser extension required!), and verify in **`Network Stream`** -> **`Packet Inspector`** that Atreyu stripped the plaintext cookie and sealed it under `AES-256-GCM`.

### Starting Mode
* **Standalone Start:** Run `docker compose -f .\lab\docker-compose.lab.yml up -d dvwa` and wait ~5 seconds.
* **Cumulative Start:** Continue in the same Workspace and add `:3002`.

### Step A3.1 — Authorize `:3002` & Send a Cookie-Bearing Request in `Packet Forge`
1. **What to do:**
   * In **`Attack Surface`**, add **`Allow Target`** + **`Exact Host:Port`** -> **`host.docker.internal:3002`** -> click **`Save Boundary`**.
   * Click **`Packet Forge`** in the Left Dock.
   * Set Method to **`GET`** and **`Target URL (Must Match Workspace ROE)`** to `http://host.docker.internal:3002/login.php`.
   * In **`Headers (JSON Object — Sensitive Keys Sealed at Rest)`**, paste:
     ```json
     {
       "Accept": "text/html",
       "Cookie": "PHPSESSID=demo_session_token_991; security=low"
     }
     ```
   * Click **`Send & Diff`**.
2. **Under the hood:** `SendAndDiff` forwards the cookie to DVWA over the wire, then immediately replaces `Cookie` and `Set-Cookie` values with `[ENCRYPTED_AT_REST]` in the stored wire dump while sealing the real headers inside `traffic_records.sensitive_headers_enc` using `AES-256-GCM` + Row AAD.
3. **Why useful:** Protects live session tokens from leaking in UI views, screenshots, exports, or transcripts—and works on corporate workstations where unpacked browser extensions are blocked by Group Policy.
4. **What you'll see:** **`Differential Response Inspector`** shows **`HTTP 200`** and DVWA's login page HTML.

### Step A3.2 — Verify `[ENCRYPTED_AT_REST]` in `Network Stream` -> `Packet Inspector`
1. **What to do:**
   * Click **`Network Stream`** in the Left Dock (`GOVERNANCE` section).
   * Click the top **`GET`** row for `http://host.docker.internal:3002/login.php`.
   * Inspect **`HTTP Request`**, **`HTTP Response`**, and **`Hexadecimal Preview`** in the right-hand **`Packet Inspector`** island.
2. **Under the hood:** Fetches the sanitized wire blobs from `GET /api/v1/traffic/{id}/exchange` (zero DOM HTML execution—rendered strictly inside `<pre>` blocks under zero-inline CSP).
3. **Why useful:** Gives you Self-XSS-proof raw HTTP and hexadecimal inspection without ever displaying raw session cookies in plaintext.
4. **What you'll see:** Inside **`HTTP Request`**, the cookie header reads **`Cookie: [ENCRYPTED_AT_REST]`**—`demo_session_token_991` is completely scrubbed! *(Optional: You can also export a `.har` file from Chrome/Edge `F12 -> Network` and import it under **`Attack Surface`** -> **`Browser HAR v1.2`**.)*

---

## Lab A4: Dual-Graph Mastery — Constellation Topology (`G`) & Testing Safety Brakes

**Goal:** Navigate your multi-target Dual-Graph on the fullscreen **Constellation Topology (`G`)** canvas, verify the **XXE XML Shield (`HTTP 403`)**, and inspect a frozen **`SHA-256`** ticket inside **`Review Gate`**.

### Starting Mode
* **Standalone Start (After a Clean-Slate Reset):** In **`Attack Surface`**, allow `Exact Host:Port` -> `host.docker.internal:3000` (`Save Boundary`), and in **`Command Studio`** click **`Create Assessment`** so Stage-3 Review Gate has an active Assessment.
* **Cumulative Start:** Continue directly from Labs A1–A3.

### Step A4.1 — Navigate Fullscreen Constellation Topology (`G`)
1. **What to do:**
   * Make sure your cursor is not inside a text box, then press **`G`** on your keyboard (or click **`Topology`** in the top bar / Left Dock).
   * Click and drag the dark dot-matrix background to **pan**; scroll your mouse wheel to **zoom**; click **`Recenter`** to reset the camera.
   * Click any **`Surface Asset`** card in Column 1 or any **`Goal` / `Finding`** card to the right.
   * Press **`G`** (or click **`Return to Studio`**) when finished.
2. **Under the hood:** `DualGraphCanvas.tsx` draws a HiDPI HTML5 `<canvas>` with smooth cubic Bezier curves connecting Workspace Assets (`assets`) to Assessment Nodes (`exploration_nodes`).
3. **Why useful:** Lets you spot untested attack surface at a glance (`Discovered` silver pearls vs. `Verified` mint pearls).
4. **What you'll see:** A frosted-glass **Inspector Sheet** slides out on the right displaying the clicked node's UUID, status, and recorded context.

### Step A4.2 — Trigger the Pre-Parse XXE Scanner Shield (`HTTP 403`)
1. **What to do:**
   * Click **`Attack Surface`** -> **`Import External Scan`**.
   * Set **`Scanner Format`** to **`Nmap XML`**.
   * Paste this malicious XML External Entity declaration test into **`Scan Payload`**:
     ```xml
     <?xml version="1.0"?><!DOCTYPE test [<!ENTITY xxe SYSTEM "file:///etc/hostname">]><nmaprun>&xxe;</nmaprun>
     ```
   * Click **`Import Assets`**.
2. **Under the hood:** `ingest.RejectXXE` scans raw bytes for `<!DOCTYPE` and `<!ENTITY` *before* invoking Go's XML decoder, returning `HTTP 403 Forbidden` and logging an immutable `INGEST_BLOCKED` row in `audit_logs`.
3. **Why useful:** Protects your workstation if you ever import a tampered scan file from an untrusted source.
4. **What you'll see:** Zero assets are imported, and the upload is blocked cleanly (`xxe_shield: XML DOCTYPE and ENTITY declarations are strictly forbidden`).

### Step A4.3 — Queue & Inspect a Frozen `SHA-256` Ticket in `Review Gate`
1. **What to do:**
   * Click **`Packet Forge`**, verify **`Target URL`** is an allowed lab URL (e.g., `http://host.docker.internal:3000/rest/products/search?q=apple`), and click **`Queue 4x Race Check (Stage-3)`**.
   * Notice the glowing rose **`1 Awaiting Review`** button appear in the top bar—click it (or click **`Review Gate`** in the Left Dock).
   * Click **`Inspect`** on the `pending` row. Toggle between **`Source View`** and **`Hexadecimal`**, then click **`Decline`** (we will approve and execute a live race check on `v2-dojo` in Lab A7!).
2. **Under the hood:** Freezes the exact burst JSON specification into `evidence_blobs` keyed by `SHA-256` and records your operator decision in `audit_logs`.
3. **Why useful:** Guarantees high-impact actions can never execute silently without human byte-level review.
4. **What you'll see:** The **`Action Verification`** glass modal displays the exact `64-char SHA-256` digest, raw JSON, and hex bytes; clicking **`Decline`** clears the top-bar badge and marks the ticket `denied`.


### Step A4.4 — Queue, Inspect & `Approve & Execute` a Live Scan via `Sandbox CLI
1. **What to do:**
   * Click **`Sandbox CLI`** (`SH/PS`) in the Left Dock (`OFFENSIVE V2.0` section).
   * Confirm **`Linux Sandbox (atreyu-runner)`** is active, then click **`Preset: Nmap :3000`** (which pre-fills Binary = `nmap`, Target = `host.docker.internal:3000`, and Arguments = `-sT -Pn -p 3000 host.docker.internal`).
   * Click **`Execute in Sandbox`**.
   * In **`Terminal Output Stream`** on the right, click the rose **`Open Review Gate to Approve`** button on the `pending_approval` card (or click **`1 Awaiting Review`** in the top bar).
   * Click **`Inspect`** on the pending `nmap` row, verify the frozen `SHA-256 Digest` across **`Source View`** and **`Hexadecimal`**, and click **`Approve & Execute`**.
2. **Under the hood:** Unlike Step A4.3 (`Decline`), clicking **`Approve & Execute`** streams the frozen command bytes and expected `SHA-256` over Mutual TLS 1.3 (`:9443`) to `atreyu-runner`, which re-verifies the `SHA-256` hash in RAM before running `/usr/bin/nmap` as unprivileged `UID 10001` and recording `APPROVAL_DECIDED` in `audit_logs`.
3. **Why useful:** Exercises both sides of Stage-3 human governance (`Decline` in Step A4.3 and Zero-TOCTOU `Approve & Execute` in Step A4.4) 100% inside the browser.
4. **What you'll see:** The ticket updates from `pending` to `approved`, the top-bar `1 Awaiting Review` badge clears, and **`Command Studio`** -> **`Activity`** logs `APPROVAL_DECIDED`!

---

## Lab A5: Passive SPA JS/JWT Unpacking & Interactive `Packet Forge` Custom Header Editing (`:3003`)

**Goal:** Boot the lightweight local `v2-dojo` target (`127.0.0.1:3003`), capture its JavaScript bundle through `:8788` to watch Atreyu's passive auditor unpack hidden API routes and flag an unsigned `alg: none` JWT (`CWE-347`) plus an insecure cookie (`CWE-1004`), then tamper with the hidden debug endpoint in **`Packet Forge`** and promote the highlighted diff to a Finding.

### Starting Mode
* **Standalone Start:**
  1. Run `docker compose -f .\lab\docker-compose.lab.yml up -d --build v2-dojo` and wait ~3 seconds.
  2. In **`Command Studio`** -> **`New Assessment`**, create an Assessment with **Title:** `Lab A5 - Dojo Passive & Forge`, **Objective:** `Unpack hidden SPA routes and audit tokens on http://host.docker.internal:3003, then verify custom header editing in Packet Forge.`, and **Pacing Profile:** **`Quiet · 1 req/s`**.
* **Cumulative Start:** Start `v2-dojo` if not already running; you may either continue under your existing Assessment or create `Lab A5 - Dojo Passive & Forge` to keep Lab A5's findings grouped cleanly.

### Step A5.1 — Authorize `host.docker.internal:3003` in `Attack Surface`
1. **What to do:**
   * Click **`Attack Surface`** in the Left Dock.
   * Under **`Add Boundary Rule`**, select **`Allow Target`** + **`Exact Host:Port`**, type **`host.docker.internal:3003`** into **`Target Pattern`**, and click **`Save Boundary`**.
2. **Under the hood:** Adds the `:3003` port lock to PostgreSQL and syncs it over Mutual TLS 1.3 to `atreyu-runner`'s `:8788` proxy.
3. **Why useful:** Ensures `v2-dojo` is authorized without opening any other port on your Windows host.
4. **What you'll see:** A silver **`Allowed · host_port`** card for **`host.docker.internal:3003`** appears in the left island.

### Step A5.2 — Fetch `dojo-bundle.js` in `Packet Forge` to Trigger Passive JS & JWT Auditing
1. **What to do (100% Browser GUI — Zero PowerShell):**
   * Click **`Packet Forge`** in the Left Dock.
   * Keep Method set to **`GET`**, set **`Target URL (Must Match Workspace ROE)`** to `http://host.docker.internal:3003/assets/dojo-bundle.js`, and click **`Send & Diff`**.
   * Next, capture a clean baseline of the debug route: change **`Target URL (Must Match Workspace ROE)`** to `http://host.docker.internal:3003/api/v2/debug/config`, ensure **`Headers`** is `{"Accept": "application/json"}`, and click **`Send & Diff`**.
2. **Under the hood:** Every **`Packet Forge`** replay automatically runs `recon.AnalyzeAndPersistPG`—extracting `/api/v2/debug/config` and `/api/v2/invoices/1042` into **`Discovered Surface`** and flagging `CWE-347` (Unsigned JWT) + `CWE-1004` (Cookie Missing HttpOnly).
3. **Why useful:** Unpacks hidden SPA routes and token flaws directly from browser replays with zero CLI commands.
4. **What you'll see:** **`Attack Surface`** lists both hidden routes, and clicking **`Group`** in **`Command Studio`** shows your auto-detected `CWE-347` and `CWE-1004` Cases.

### Step A5.3 — Tamper `/api/v2/debug/config` in `Packet Forge` & Promote the Diff
1. **What to do:**
   * Click **`Network Stream`** in the Left Dock.
   * Locate the **`GET`** row for `http://host.docker.internal:3003/api/v2/debug/config` and click the **`Forge`** button on the right side of that row.
   * You are taken straight to **`Packet Forge`** with the URL and baseline already loaded (`Diffing against baseline traffic #...`).
   * In **`Headers (JSON Object — Sensitive Keys Sealed at Rest)`**, paste:
     ```json
     {
       "Accept": "application/json",
       "X-Dojo-Mode": "elevated",
       "Authorization": "Bearer secret-lab-token"
     }
     ```
   * Click **`Send & Diff`**.
   * Inspect the highlighted diff on the right, then click the rose **`Promote to Finding`** button.
2. **Under the hood:** `forge.Service.SendAndDiff` loads the baseline body from `evidence_blobs`, replays the modified request, seals `Authorization` as `[ENCRYPTED_AT_REST]`, computes an LCS line diff (`ComputeLineDiff`), and **`Promote to Finding`** binds the new Finding directly to `replay_traffic_id`.
3. **Why useful:** Gives you a full Burp Repeater + Comparer workflow inside Atreyu with automatic ROE enforcement and secret redaction.
4. **What you'll see:** Inside **`Highlighted Body Diff (+ Added / - Removed)`**, the baseline `"mode":"standard"` appears in rose (`- `) and `"mode":"elevated-debug-unlocked"` appears in emerald (`+ `); clicking **`Promote to Finding`** displays `Promoted Packet Forge replay to verified Finding`.

---

## Lab A6: `Auth-Twin` Multi-Persona BOLA Matrix & Developer `Fix .ps1` / `Fix .sh` Export (`:3003`)

**Goal:** Seal two role identities (`EnterpriseAdmin` and `BasicUser`) in **`Auth-Twin & OAST`**, run a differential BOLA/IDOR matrix check on `/api/v2/invoices/1042` to confirm `CWE-639` / `CWE-284`, and export ready-to-run **`verify-fix.ps1`** and **`verify-fix.sh`** developer regression scripts.

### Starting Mode
* **Standalone Start:**
  1. Ensure `v2-dojo` is running (`docker compose -f .\lab\docker-compose.lab.yml up -d --build v2-dojo`).
  2. Authorize `host.docker.internal:3003` in **`Attack Surface`** and create an Assessment in **`Command Studio`** (**Title:** `Lab A6 - Auth-Twin BOLA`, **Objective:** `Test multi-persona BOLA access controls on http://host.docker.internal:3003/api/v2/invoices/1042 and export fix scripts.`, **Pacing Profile:** **`Quiet · 1 req/s`**).
* **Cumulative Start:** Keep `v2-dojo` running and proceed directly to Step A6.1.

### Step A6.1 — Seal `EnterpriseAdmin` and `BasicUser` Personas
1. **What to do:**
   * Click **`Auth-Twin & OAST`** in the Left Dock (`OFFENSIVE V2.0` section).
   * In the left island under **`Save Encrypted Persona`**:
     * Enter `EnterpriseAdmin` in the name box, keep the tier dropdown on **`High Privilege (Admin/Owner)`**, paste into **`Auth Headers JSON (Sealed with Row AAD)`**:
       ```json
       {
         "Authorization": "Bearer dojo-admin-secret"
       }
       ```
       and click **`Seal Persona`**.
     * Next, enter `BasicUser` in the name box, switch the tier dropdown to **`Low Privilege (Standard User)`**, paste:
       ```json
       {
         "Authorization": "Bearer dojo-low-user-token"
       }
       ```
       and click **`Seal Persona`**.
2. **Under the hood:** Encrypts each persona's header JSON with `AES-256-GCM` bound to AAD `"workspace_personas.headers:" + personaID`. Only header key names (`Authorization`) are returned to the browser.
3. **Why useful:** Lets you store real engagement tokens for multiple privilege tiers without ever exposing raw JWTs in screenshots or plain-text notes.
4. **What you'll see:** Two persona cards (`EnterpriseAdmin · high` and `BasicUser · low`) appear below the form with `Sealed headers: Authorization`.

### Step A6.2 — Run Differential BOLA Checks (Cross-User `CWE-639` & Anonymous `CWE-284`)
1. **What to do:**
   * In the right island under **`Run Differential BOLA Check`**:
     * Set **`Target Endpoint URL`** to `http://host.docker.internal:3003/api/v2/invoices/1042`.
     * Set the 1st dropdown to **`EnterpriseAdmin (high)`**.
     * Set the 2nd dropdown to **`BasicUser (low)`**.
     * Click **`Test Access Control`**.
   * Now test unauthenticated access: switch the 2nd dropdown to **`Unauthenticated (Anonymous)`** and click **`Test Access Control`** again!
2. **Under the hood:** Replays the endpoint under both identities, computes **Jaccard JSON key-tree similarity** (`100%` match across `invoice_id`, `account_tier`, `owner_email`, `amount_usd`, `WireRouting`) and **Shannon entropy**, filters out soft-403 JSON error wrappers, writes to `bola_audits`, and automatically records verified `CWE-639` (High) and `CWE-284` (Critical) Findings!
3. **Why useful:** Catches Broken Object/Function Level Authorization—the #1 real-world API bug class—with zero LLM tokens and near-zero false positives.
4. **What you'll see:** A rose **`VULNERABLE · CWE-639`** card (`Similarity 100%`) followed by **`VULNERABLE · CWE-284`** (`Similarity 100%`), plus matching rows in the audit list below.

### Step A6.3 — Export Developer Regression Scripts (`Fix .ps1` & `Fix .sh`)
1. **What to do:**
   * Click **`Command Studio`** in the Left Dock.
   * In the center island (**`Vulnerability Cases & Fix PoCs`**), click **`Group`** to cluster your new BOLA Findings into Cases.
   * Click **`Fix .ps1`** to download `verify-fix.ps1`, and click **`Fix .sh`** to download `verify-fix.sh`.
   * Open `verify-fix.ps1` in Notepad to inspect the generated CWE assertions.
2. **Under the hood:** `forge.BuildRegressionScripts` scrubs any secret patterns via `llm.ScrubString`, escapes single quotes (`''` in PowerShell, `'\''` in POSIX `sh`), and emits non-destructive access-control checks (`Exit 1` while unpatched; `Exit 0` once remediated).
3. **Why useful:** Gives developers a 1-command CI/CD gate to verify their patch actually fixed the vulnerability before closing the ticket.
4. **What you'll see:** Both `verify-fix.ps1` and `verify-fix.sh` download cleanly with your `CWE-284` / `CWE-639` verification checks inside.

---

## Lab A7: Hybrid Go AST `Source Fusion`, `EchoPost` `:8789` Blind SSRF & `4x` Race Check (`:3003`)

**Goal:** Upload `v2-dojo`'s real Go source file (`lab\v2-dojo\main.go`) into **`Source Fusion`** to extract backend routes, auth-middleware gaps, and a `CWE-89` SQL sink directly from Go's AST; jump straight to **`Packet Forge`** to confirm a **Blind SSRF** callback on **`EchoPost :8789`**; and verify the `65ms` single-use coupon **TOCTOU race window** through **`Review Gate`**.

### Starting Mode
* **Standalone Start:** Start `v2-dojo` (`up -d --build v2-dojo`), allow `host.docker.internal:3003` in **`Attack Surface`**, and create an Assessment in **`Command Studio`** (**Title:** `Lab A7 - White-Box, OAST & Race`, **Objective:** `Fuse Go AST routes on http://host.docker.internal:3003, verify EchoPost :8789 blind SSRF, and test coupon race windows.`, **Pacing Profile:** **`Quiet · 1 req/s`**).
* **Cumulative Start:** Keep `v2-dojo` running and proceed straight to Step A7.1.

### Step A7.1 — Upload `lab\v2-dojo\main.go` into `Source Fusion`
1. **What to do:**
   * Click **`Source Fusion`** in the Left Dock (`OFFENSIVE V2.0` section).
   * In the left island (**`Hybrid Source-to-Surface SAST + DAST`**) under **`Target DAST Origin Mapping (ROE Checked)`**, change **`Live Target Base Origin`** to **`http://host.docker.internal:3003`**.
   * Click **Choose Files** under **`Upload Source Files (.go, .js, .ts, .py, .java, .cs)`** and select **`lab\v2-dojo\main.go`** from your `Atreyu` folder. *(Analysis runs automatically the moment you select the file!)*
2. **Under the hood:** `whitebox.Service.AnalyzeAndFuse` parses `main.go` with Go's native `go/parser` + `go/ast`, extracts all `8` `mux.HandleFunc(...)` routes, identifies that `/api/v2/admin/seal` is wrapped in `requireAdminAuth` (**`Auth Middleware`**) while the other routes are unprotected (**`Unprotected Gap`**), flags `fmt.Sprintf("SELECT * FROM orders ...")` inside `db.Query(...)` as a **`CWE-89`** static sink, fuses all `8` ROE-allowed URLs into **`Attack Surface`**, and seeds **SAST to DAST Hypotheses**!
3. **Why useful:** Eliminates guesswork during grey-box/white-box audits by mapping code-level sinks straight to live, testable URLs.
4. **What you'll see:** The right island (**`Extracted Code Routes & SAST Sinks`**) displays all `8` routes with line numbers, mint **`Auth Middleware`** vs. rose **`Unprotected Gap`** badges, **`Test Reachability in Packet Forge`** buttons, and the **`CWE-89 · high`** Go AST sink card!

### Step A7.2 — Confirm Blind SSRF on `/api/v2/webhooks/preview` via `EchoPost (:8789)`
1. **What to do:**
   * Click **`Auth-Twin & OAST`** in the Left Dock and scroll to **`Mint EchoPost OAST Canary (:8789)`** in the left island.
   * Enter `Dojo-Webhook-SSRF` into **`Probe Label`** and click **`Mint HMAC Canary`**.
   * Under **`Active EchoPost OAST Canaries (:8789)`** on the right, copy the generated callback URL (`http://host.docker.internal:8789/c/<nonce>.<hmac>`).
   * Click **`Source Fusion`** -> click **`Test Reachability in Packet Forge`** on the **`POST /api/v2/webhooks/preview`** card *(or open **`Packet Forge`** directly and enter `POST` + `http://host.docker.internal:3003/api/v2/webhooks/preview`)*.
   * Set **`Headers (JSON Object — Sensitive Keys Sealed at Rest)`** to:
     ```json
     {
       "Content-Type": "application/json"
     }
     ```
   * Set **`Request Body`** to (pasting your copied canary URL):
     ```json
     {
       "callback_url": "http://host.docker.internal:8789/c/PASTE_YOUR_TOKEN_HERE"
     }
     ```
   * Click **`Send & Diff`**, wait 5 seconds, then click **`Auth-Twin & OAST`** in the Left Dock!
2. **Under the hood:** `v2-dojo` makes an outbound server-side POST to `:8789`; `atreyu-core`'s 5-second poller drains `atreyu-runner` over Mutual TLS 1.3, validates the `HMAC-SHA256` token, increments `hit_count`, emits `OAST_CALLBACK_VERIFIED` on SSE, and files a Critical **`CWE-918`** Finding automatically.
3. **Why useful:** Proves blind SSRF and async webhook bugs with 100% cryptographic certainty and zero public third-party OAST servers.
4. **What you'll see:** Your `Dojo-Webhook-SSRF` card in **`Auth-Twin & OAST`** now displays a rose **`Hits · 1`** capsule!

### Step A7.3 — Verify the `65ms` Single-Use Coupon Race Window via Stage-3 Concurrency Gate
1. **What to do:**
   * In **`Packet Forge`**, reset the demo coupon first: set Method **`POST`**, **`Target URL`** `http://host.docker.internal:3003/api/v2/coupons/reset`, clear **`Request Body`**, and click **`Send & Diff`** (`{"reset":true}`).
   * Change **`Target URL`** to `http://host.docker.internal:3003/api/v2/coupons/redeem` (keep Method **`POST`**) and click **`Queue 4x Race Check (Stage-3)`**.
   * Click the glowing rose **`1 Awaiting Review`** button in the top bar -> click **`Inspect`** on `forge_concurrency_check` to verify its frozen `SHA-256` JSON spec -> click **`Approve & Execute`** right inside the modal (or trigger via PowerShell below):
     ```powershell
     $secPw =
         Read-Host -Prompt "Enter passphrase for 'commander'" -AsSecureString
     $bstr =
         [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secPw)
     $plainPw =
         [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)

     $loginBody = @{
         username = "commander"
         password = $plainPw
     } | ConvertTo-Json
     $login = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8787/api/v1/auth/login" `
         -ContentType "application/json" `
         -Body $loginBody -SessionVariable s
     $hdr = @{
         "X-CSRF-Token" = [string]$login.csrf_token
     }

     \$wsResp = Invoke-RestMethod -Uri "http://127.0.0.1:8787/api/v1/workspaces" -WebSession \$s
     $wsId =
         $wsResp.workspaces[0].id
     \$appResp = Invoke-RestMethod -Uri "http://127.0.0.1:8787/api/v1/approvals" -WebSession \$s
     $pendingRace =
         $appResp.approvals |
         Where-Object { \$_.tool_name -eq "forge_concurrency_check" -and \$_.status -eq "pending" } |
         Select-Object -First 1
     $appId =
         $pendingRace.id

     $runUri = "http://127.0.0.1:8787/api/v1/workspaces/" +
         $wsId + "/forge/concurrency/" +
         $appId + "/run"
     \$raceOut = Invoke-RestMethod -Method Post -Uri \$runUri `
         -Headers $hdr `
         -WebSession $s
     $raceOut | ConvertTo-Json -Depth 4
     ```
2. **Under the hood:** Marks the Stage-3 ticket `approved`, re-verifies the `SHA-256` spec in memory against `evidence_blobs`, parks `4` goroutines at a `sync.WaitGroup` barrier, and releases all `4` simultaneously inside `v2-dojo`'s `65ms` TOCTOU window.
3. **Why useful:** Safely proves double-spend, coupon-abuse, and quota-bypass race conditions while capping bursts at `2..8` requests to prevent denial of service.
4. **What you'll see:** PowerShell prints `"burst_count": 4`, `"success_2xx_count": 4`, and `"inconsistent_state_detected": true`—proving a single-use coupon was redeemed 4 times concurrently!

---

## Lab A8: Zero-LLM Capstone — Multi-Hop MITRE ATT&CK Kill-Chains & Security Audit Sign-Off

**Goal:** Correlate all discoveries from Labs A1–A7 into multi-stage **MITRE ATT&CK & OWASP Kill-Chains**, inspect chained Findings illuminated on **`Topology (G)`**, and run Atreyu's official `v2.0.0` security posture & CycloneDX 1.5 SBOM verification.

### Starting Mode
* **Standalone Start:** If starting here cold, ensure at least 2 Findings exist (for example, run Lab A5 or Lab A7 first) so the synthesizer has multi-stage findings to correlate.
* **Cumulative Start:** Proceed straight to Step A8.1 with your Labs A1–A7 Workspace data loaded!

### Step A8.1 — Synthesize Multi-Hop MITRE ATT&CK Kill-Chains & Logic Hypotheses
1. **What to do:**
   * Click **`Attack Paths`** in the Left Dock (`OFFENSIVE V2.0` section).
   * Click **`Synthesize All`** in the top-right header of the **`Multi-Hop Kill-Chains`** island.
   * Press **`G`** on your keyboard to open fullscreen **`Topology`**.
2. **Under the hood:** `chains.Service.SynthesizeKillChains` deterministically correlates surface exposures (`T1595`/`T1552`), session/token weaknesses (`T1550` `CWE-347`/`CWE-1004`), and high-impact BOLA/SSRF/SQLi flaws (`T1078`/`T1190`) into a scored multi-hop path (`deterministic_graph`), while `GenerateLogicHypotheses` builds prioritized verification plans.
3. **Why useful:** Turns disconnected scanner alerts into executive-ready multi-hop attack narratives mapped to **MITRE ATT&CK** and **OWASP**—without spending a single LLM token.
4. **What you'll see:**
   * Left island displays a **`critical · Score 9.4`** multi-stage Kill-Chain (`Hop 1` -> `Hop 2` -> `Hop 3`) with MITRE ATT&CK technique IDs.
   * Right island (**`Business-Logic & SAST to DAST Hypotheses`**) lists prioritized `CWE-639`, `CWE-306`, and `CWE-89` verification plans.
   * Pressing **`G`** illuminates chained `Finding` cards with a rose glow halo and updates the top pill (`· 1 Kill-Chains`).

### Step A8.2 — Run Official `v2.0.0` Security Posture, SBOM & Repo Inventory Checks
1. **What to do:** Run both verification scripts in PowerShell (`AllSigned`-compatible):
   ```powershell
   & ([ScriptBlock]::Create((Get-Content .\scripts\audit.ps1 -Raw)))
   & ([ScriptBlock]::Create((Get-Content .\scripts\inventory.ps1 -Raw)))
   ```
2. **Under the hood:** Verifies non-root `UID 10001`, `read_only` rootfs, `cap_drop: ALL`, strict `127.0.0.1` bindings (`:8787`, `:8788`, `:8789`), Mutual TLS 1.3 runner isolation, `SHA-256` `audit_logs` integrity, `42` agent tools, `29` database tables, zero personal paths, and generates `docs\sbom-cyclonedx.json`.
3. **Why useful:** Provides repeatable cryptographic sign-off on both the Atreyu platform and your repository state.
4. **What you'll see:** **`=== ALL ATREYU v2.0.0 SECURITY POSTURE CHECKS PASSED ===`** and **`=== INVENTORY & HEALTH CHECK COMPLETE ===`** in yellow!


---

# Part III — Track B: Complete With-LLM Autonomous Lab Course (OpenAI, Bedrock & Ollama)

In **Track B**, you connect an AI model inside **`Intelligence`** so Atreyu's multi-agent Swarm (`GoalsAgent` -> `PlannerAgent` -> parallel `WorkerAgents` -> `MainAgent` Co-Pilot -> Stage-2 `JudgeAgent`) autonomously plans reconnaissance, executes ROE-locked sandbox tools, answers `/btw` questions, and synthesizes hybrid kill-chains.

> **Data-Handling Reminder:** Atreyu itself runs 100% locally on your Windows host. If you configure an external cloud LLM (**OpenAI** or **AWS Bedrock**), prompts and scrubbed tool outputs travel over HTTPS to that provider. For **100% air-gapped, zero-egress operation**, use **Option 3 (Local Ollama)** below.

---

## Track B Provider Setup: Connecting OpenAI, AWS Bedrock & Air-Gapped Local Ollama

Complete **at least one** of the three provider setups below before starting **Lab B1**. *(Tip: Saving two profiles—such as OpenAI as primary and Local Ollama as backup—automatically activates Atreyu's 3-strike circuit-breaker failover pool!)*

### Option 1 — OpenAI (`Chat` or Frontier `/v1/responses`)
1. Click **`Intelligence`** at the bottom of the Left Dock (`GOVERNANCE` section).
2. In the left island (**`Connect Intelligence Model`**):
   * **`Display Name`:** `OpenAI Frontier`
   * **`Provider`:** **`OpenAI (Chat or /v1/responses)`**
   * **`Model Identifier`:** `o3-mini` *(or `gpt-4.1` / `gpt-4o` — reasoning models automatically unlock dynamic `reasoning.effort` routing and `strict: true` JSON Schemas!)*
   * **`Endpoint URL`:** `https://api.openai.com/v1/responses` *(or `https://api.openai.com/v1` for standard Chat Completions)*
   * **`API Credential`:** Paste your `sk-...` OpenAI API key.
   * Confirm the pin button reads **`Local Host Pin · Off`**.
3. Click **`Save Model`**. Verify `OpenAI Frontier` appears in **`Active Model Pool`** with a mint pearl and **`Ready`**.

### Option 2 — AWS Bedrock (Bearer API Key or IAM SigV4)
1. Click **`Intelligence`** in the Left Dock.
2. **Path 2A — Bedrock Bearer API Key (OpenAI-Compatible Endpoint):**
   * **`Display Name`:** `AWS Bedrock Direct`
   * **`Provider`:** **`OpenAI (Chat or /v1/responses)`**
   * **`Model Identifier`:** Your account's exact active US inference-profile ID (for example, `us.amazon.nova-pro-v1:0` or your approved Anthropic/Amazon profile ID).
   * **`Endpoint URL`:** `https://bedrock-runtime.us-east-1.amazonaws.com/openai/v1` *(adjust region if not `us-east-1`)*.
   * **`API Credential`:** Paste your time-limited Bedrock Bearer API key.
   * Confirm **`Local Host Pin · Off`** and click **`Save Model`**.
3. **Path 2B — AWS Bedrock IAM SigV4 Credentials:**
   * **`Display Name`:** `AWS Bedrock SigV4`
   * **`Provider`:** **`AWS Bedrock`**
   * **`Model Identifier`:** Your active US inference-profile ID.
   * **`Endpoint URL`:** `https://bedrock-runtime.us-east-1.amazonaws.com`
   * **`API Credential`:** Enter in colon-delimited format: `ACCESS_KEY:SECRET_KEY:us-east-1` *(or `ACCESS_KEY:SECRET_KEY:us-east-1:SESSION_TOKEN` for temporary STS credentials)*.
   * Confirm **`Local Host Pin · Off`** and click **`Save Model`**.

### Option 3 — Air-Gapped Local Ollama (Zero Cloud Egress, Free)
1. On Windows, install Ollama and pull a tool-calling model (for example, `ollama pull qwen2.5-coder:14b` or `ollama pull llama3.2`). Confirm Ollama is listening on port `11434`.
2. Click **`Intelligence`** in the Left Dock:
   * **`Display Name`:** `Local Ollama Studio`
   * **`Provider`:** **`Local Studio (Ollama / vLLM)`**
   * **`Model Identifier`:** `qwen2.5-coder:14b` *(or `llama3.2`)*
   * **`Endpoint URL`:** `http://host.docker.internal:11434/v1`
   * **`API Credential`:** Leave blank.
   * **CRITICAL:** Click the pin toggle button so it reads **`Local Host Pin · On`** *(this instructs Atreyu's socket-level SSRF firewall to permit port `11434` on your Windows host while keeping every other private/metadata IP blocked!)*.
3. Click **`Save Model`**. Verify `Local Ollama Studio` appears in **`Active Model Pool`** as **`Ready`**.

---

## Lab B1: Autonomous Juice Shop (`:3000`) Reconnaissance & Live SSE Agent Supervision

**Goal:** Launch Atreyu's multi-agent Swarm against OWASP Juice Shop (`:3000`), watch `GoalsAgent` -> `PlannerAgent` -> `WorkerAgent` execute ROE-locked probes in real time over Server-Sent Events (**`Activity`** and **`Agents`** tabs), and supervise token budgets.

### Starting Mode
* **Standalone Start:**
  1. Run `docker compose -f .\lab\docker-compose.lab.yml up -d juice-shop` and wait ~8 seconds.
  2. Open **`Attack Surface`** -> **`Add Boundary Rule`** -> **`Allow Target`** + **`Exact Host:Port`** -> **`host.docker.internal:3000`** -> click **`Save Boundary`**.
* **Cumulative Start:** Verify `juice-shop` is running and `Allowed · host_port` (`host.docker.internal:3000`) is already listed in **`Attack Surface`**.

### Step B1.1 — Create & Launch Your First Autonomous Assessment
1. **What to do:**
   * Click **`Command Studio`** in the Left Dock.
   * In the left island (**`Mission & Reasoning`**) under **`New Assessment`**:
     * **`Title`:** `Lab B1 - Autonomous Juice Shop`
     * **`Objective`:** `Perform non-destructive reconnaissance on http://host.docker.internal:3000. Identify reachable web routes and REST APIs (such as /rest/products/search and /ftp), record facts and verified findings, and stay strictly on port 3000.`
     * **`Pacing Profile`:** **`Quiet · 1 req/s`**
   * Click **`Create Assessment`**.
   * Click the platinum **`Run`** button in the top glass bar!
2. **Under the hood:** `runtime.Engine.StartOperation` wakes `GoalsAgent` and `PlannerAgent` (800ms debounced), which generate structured `intent` nodes inside `exploration_nodes`. Concurrent `WorkerAgents` claim open intents via PostgreSQL `FOR UPDATE SKIP LOCKED`, call `guarded_http_probe` through `atreyu-runner` (`:8788` MITM proxy), wrap all target responses in 128-bit CSPRNG `<untrusted_data_hex>` Crypto-Canary tags, and stream every step over `GET /api/v1/events/stream`.
3. **Why useful:** Automates repetitive web/API discovery while enforcing deterministic ROE scope locks, `1 req/s` pacing, and hard token/turn budgets.
4. **What you'll see:**
   * The top-bar Assessment selector switches to **`Lab B1 - Autonomous Juice Shop · running`**, and **`Budget · X%`** begins ticking up smoothly.
   * In the right island's **`Activity`** tab, real-time SSE cards (`OPERATION_STARTED`, `WORKER_CLAIMED_INTENT`, `GUARD_EXECUTED`) stream in.
   * In the left island (**`Mission & Reasoning`**), new **`intent`**, **`fact`**, and **`finding`** cards appear beneath your **`goal`** card!

### Step B1.2 — Inspect Live Worker Tool Traces & Pause Cleanly
1. **What to do:**
   * In the right island's segmented bar, click **`Agents`**.
   * Click any **`Agent Run · ...`** card to expand its sequential tool-call steps (`Step 1`, `Step 2`, ...).
   * Click **`Pause`** in the top glass bar once you have seen 1–2 worker cycles complete (or let it finish naturally), then click **`Group`** in **`Vulnerability Cases & Fix PoCs`**.
2. **Under the hood:** Clicking **`Agents`** queries `GET /api/v1/runs/{runId}/traces` to display scrubbed tool inputs/outputs; clicking **`Pause`** cancels the operation's Go context cleanly so in-flight workers drain without corrupting graph state.
3. **Why useful:** Gives full auditability over every single tool call an AI worker made, with an instant kill-switch in the top bar.
4. **What you'll see:** Expanded `code-well` traces under **`Agents`**, **`Lab B1 - Autonomous Juice Shop · paused`** in the top bar, and any discovered findings clustered into CWE Cases in the center island.

---

## Lab B2: Autonomous VAmPI (`:3001`) OpenAPI Enumeration & Read-Only `/btw` Co-Pilot Queries

**Goal:** Direct the AI Swarm to inspect VAmPI's OpenAPI specification (`:3001`), verify unauthorized API data exposure automatically, and practice querying **`Atreyu Co-Pilot`** in strict read-only **`/btw`** mode without interrupting or mutating the active assessment.

### Starting Mode
* **Standalone Start:** Run `docker compose -f .\lab\docker-compose.lab.yml up -d vampi`, then in **`Attack Surface`** add **`Allow Target`** + **`Exact Host:Port`** -> **`host.docker.internal:3001`** -> click **`Save Boundary`**.
* **Cumulative Start:** Ensure `vampi` is running and `host.docker.internal:3001` is allowed in **`Attack Surface`**.

### Step B2.1 — Launch the Autonomous VAmPI OpenAPI Assessment
1. **What to do:**
   * Open **`Command Studio`** -> **`New Assessment`**:
     * **`Title`:** `Lab B2 - VAmPI OpenAPI Swarm`
     * **`Objective`:** `Fetch http://host.docker.internal:3001/openapi.json, enumerate reachable /users/v1 and /books/v1 endpoints using non-destructive GET requests, and document any unauthenticated user or debug data exposures.`
     * **`Pacing Profile`:** **`Balanced · 4 req/s`**
   * Click **`Create Assessment`**, then click **`Run`** in the top bar.
2. **Under the hood:** `WorkerAgent` fetches `/openapi.json` via `:8788`, which simultaneously triggers `internal/recon`'s passive OpenAPI path unpacker (`assets` table) while the LLM reads the schema and plans follow-up `GET` probes on `/users/v1/_debug` and `/books/v1`.
3. **Why useful:** Combines deterministic schema parsing with semantic LLM reasoning—the model recognizes `/users/v1/_debug` as a high-value misconfiguration immediately.
4. **What you'll see:** **`Discovered Surface`** fills with VAmPI routes, **`Activity`** logs `GUARD_EXECUTED` events, and **`Mission & Reasoning`** records new `fact` and `finding` cards.

### Step B2.2 — Query `Atreyu Co-Pilot` with Read-Only `/btw`
1. **What to do:**
   * While the Swarm is running (or paused), click inside the bottom **`Atreyu Co-Pilot`** input bar in **`Command Studio`**.
   * Type:
     ```text
     /btw Summarize our current surface coverage and which VAmPI endpoints exposed sensitive data
     ```
   * Click **`Ask`** (or press `Enter`).
2. **Under the hood:** Prefixing with `/btw ` routes the prompt to `RoleMainBTW`, which structurally removes all graph-writing and command-execution tools from the LLM's tool schema—exposing only read-only Dual-Graph query tools.
3. **Why useful:** Lets operators or team leads get instant executive summaries mid-engagement with zero risk of spawning unwanted scans or interrupting active workers.
4. **What you'll see:** An **`Atreyu Co-Pilot`** card appears in the center island starting with **`Side Note · ...`** summarizing VAmPI's coverage and findings. Click **`Pause`** when finished observing.

---

## Lab B3: Authenticated DVWA (`:3002`) Surface Seeding & Mid-Flight Worker Steering

**Goal:** Seed DVWA (`:3002`) routes into **`Attack Surface`**, launch an autonomous assessment, and practice **Mid-Flight Worker Steering** (`POST /api/v1/operations/{id}/steer`) to guide active workers onto a specific priority path without stopping the operation.

### Starting Mode
* **Standalone Start:** Run `docker compose -f .\lab\docker-compose.lab.yml up -d dvwa`, then allow **`Exact Host:Port`** -> **`host.docker.internal:3002`** in **`Attack Surface`**.
* **Cumulative Start:** Ensure `dvwa` is running and `host.docker.internal:3002` is allowed in **`Attack Surface`**.

### Step B3.1 — Launch the DVWA Assessment
1. **What to do:**
   * In **`Command Studio`** -> **`New Assessment`**:
     * **`Title`:** `Lab B3 - DVWA Guided Recon`
     * **`Objective`:** `Inspect http://host.docker.internal:3002/login.php and http://host.docker.internal:3002/about.php, check HTTP security headers and session cookie attributes, and report non-destructive observations.`
     * **`Pacing Profile`:** **`Quiet · 1 req/s`**
   * Click **`Create Assessment`**, then click **`Run`** in the top bar.
2. **Under the hood:** Workers probe DVWA through `:8788`, capturing `PHPSESSID` headers (`[ENCRYPTED_AT_REST]`) while `internal/recon` passively audits missing `HttpOnly`/`SameSite` flags.
3. **Why useful:** Demonstrates safe, non-destructive header and session-hygiene auditing on classic login-gated web apps.
4. **What you'll see:** Live `GUARD_EXECUTED` events in **`Activity`** and sanitized DVWA HTTP pairs in **`Network Stream`**.

### Step B3.2 — Steer Running Workers Mid-Flight (UI Co-Pilot & Direct Worker Inbox)
1. **What to do:**
   * **In the Studio UI (Active Planner Direction — no `/btw` prefix):** Type into the **`Atreyu Co-Pilot`** bar and click **`Ask`**:
     ```text
     Focus next on verifying whether /setup.php is publicly reachable without authentication.
     ```
   * **Optional Direct Worker Inbox Steering (PowerShell):** Inject a live operator hint directly into all active workers (`worker_run_id = "*"`) before their next tool turn:
     ```powershell
     $secPw =
         Read-Host -Prompt "Enter passphrase for 'commander'" -AsSecureString
     $bstr =
         [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secPw)
     $plainPw =
         [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)

     $loginBody = @{
         username = "commander"
         password = $plainPw
     } | ConvertTo-Json
     $login = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8787/api/v1/auth/login" `
         -ContentType "application/json" `
         -Body $loginBody -SessionVariable s
     $hdr = @{
         "X-CSRF-Token" = [string]$login.csrf_token
     }

     \$ops = Invoke-RestMethod -Uri "http://127.0.0.1:8787/api/v1/operations" -WebSession \$s
     $opId =
         $ops.operations[0].id
     $steerUri = "http://127.0.0.1:8787/api/v1/operations/" +
         $opId + "/steer"
     $steerBody = @{
         worker_run_id = "*"
         note          = "Check HTTP response headers for X-Frame-Options and CSP on /login.php"
     } | ConvertTo-Json
     Invoke-RestMethod -Method Post -Uri $steerUri `
         -Headers $hdr `
         -WebSession $s `
         -ContentType "application/json" `
         -Body $steerBody
     ```
2. **Under the hood:** Active Co-Pilot prompts invoke `MainAgent` with `add_intent` permissions, while `/steer` pushes a buffered note straight into running workers' inboxes and emits `WORKER_STEERED` over SSE.
3. **Why useful:** Lets a human pentester act as a mission commander—redirecting AI workers the moment you spot an interesting clue without losing context or restarting the scan.
4. **What you'll see:** **`Activity`** logs `WORKER_STEERED`, and subsequent **`Agents`** traces pivot directly to `/setup.php` and header analysis. Click **`Pause`** when done.

---

## Lab B4: Stage-2 Zero-Tool AI Safety Judge & Stage-3 `SHA-256` Script Review Gate

**Goal:** Observe Atreyu's **3-Stage Fail-Closed Guard** with an active LLM: watch **Stage-2 (`RoleJudge`, zero callable tools)** evaluate an active `nmap` or inline `sh` script wrapped in 128-bit Crypto-Canary framing, then inspect and approve (or decline) the frozen **`SHA-256`** payload in **`Review Gate`**.

### Starting Mode
* **Standalone Start:** Ensure `juice-shop` is running (`:3000`), `host.docker.internal:3000` is allowed in **`Attack Surface`**, and an Assessment exists in **`Command Studio`**.
* **Cumulative Start:** Proceed straight to Step B4.1.

### Step B4.1 — Trigger Stage-2 Zero-Tool AI Judging & Stage-3 Escalation
1. **What to do:**
   * Submit an inline shell script with `require_human_approval = true` (forcing Stage-2 Judge evaluation followed by Stage-3 Human Review) via PowerShell:
     ```powershell
     $secPw =
         Read-Host -Prompt "Enter passphrase for 'commander'" -AsSecureString
     $bstr =
         [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secPw)
     $plainPw =
         [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)

     $loginBody = @{
         username = "commander"
         password = $plainPw
     } | ConvertTo-Json
     $login = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8787/api/v1/auth/login" `
         -ContentType "application/json" `
         -Body $loginBody -SessionVariable s
     $hdr = @{
         "X-CSRF-Token" = [string]$login.csrf_token
     }

     $execBody = @{
         target                 = "http://host.docker.internal:3000"
         binary                 = "sh"
         script_body            = "curl -sS -I http://host.docker.internal:3000/rest/admin/application-version"
         require_human_approval = $true
     } | ConvertTo-Json
     $queued = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8787/api/v1/guard/exec" `
         -Headers $hdr `
         -WebSession $s `
         -ContentType "application/json" `
         -Body $execBody
     $queued | ConvertTo-Json -Depth 4
     ```
2. **Under the hood:**
   * **Stage 1:** Verifies `host.docker.internal:3000` is in ROE and freezes the exact script bytes into `evidence_blobs` keyed by `SHA-256`.
   * **Stage 2 (`RoleJudge`):** Invokes your configured LLM with **`Tools: nil`** (zero callable tools) and 128-bit `<untrusted_data_hex>` framing to return a strict JSON verdict (`ALLOW` / `ESCALATE` / `DENY`). Any malformed response fails closed to `ESCALATE`.
   * **Stage 3:** Queues the frozen `SHA-256` ticket into `approval_requests` (`pending`).
3. **Why useful:** Combines AI semantic review (catching subtle destructive scripts that regexes miss) with human cryptographic sign-off.
4. **What you'll see:** PowerShell prints `"status": "pending_approval"` with the `64-char` `script_sha256`, and the top bar lights up **`1 Awaiting Review`**.

### Step B4.2 — Inspect & Approve the Frozen `SHA-256` Script in `Review Gate`
1. **What to do:**
   * Click **`1 Awaiting Review`** in the top bar (or **`Review Gate`** in the Left Dock).
   * Click **`Inspect`** on the `pending` `sh` row to open the **`Action Verification`** modal.
   * Verify the **`SHA-256 Digest`**, toggle between **`Source View`** and **`Hexadecimal`**, enter an **`Audit Note`** (e.g., `Verified read-only curl header check`), and click **`Approve & Execute`**.
2. **Under the hood:** `atreyu-core` loads the immutable bytes from `evidence_blobs` by `script_sha256` and streams them over Mutual TLS 1.3 to `atreyu-runner`. `atreyu-runner` re-hashes the bytes in RAM before writing to an ephemeral `0500` non-writable directory, executes `/bin/sh`, routes `curl` through `:8788`, and wipes the directory on exit.
3. **Why useful:** Proves Zero-TOCTOU execution—even a compromised process on disk cannot swap a script between your click and execution.
4. **What you'll see:** The modal closes, the ticket status updates to `approved`, `APPROVAL_DECIDED` appears in **`Activity`**, and the captured `/rest/admin/application-version` response appears in **`Network Stream`**!


---

## Lab B5: Swarm Passive Recon + AI-Guided Differential Verification on v2-Dojo (`:3003`)

**Goal:** Let the autonomous Swarm fetch `v2-dojo`'s SPA bundle (`/assets/dojo-bundle.js`), observe how passive route/JWT extraction (`internal/recon`) automatically feeds newly discovered endpoints into the Dual-Graph, and watch `WorkerAgent` invoke `packet_forge_replay` to verify the `/api/v2/debug/config` header anomaly.

### Starting Mode
* **Standalone Start:**
  1. Run `docker compose -f .\lab\docker-compose.lab.yml up -d --build v2-dojo` and wait ~3 seconds.
  2. Open **`Attack Surface`** -> **`Add Boundary Rule`**: select **`Allow Target`** + **`Exact Host:Port`**, enter **`host.docker.internal:3003`**, and click **`Save Boundary`**.
* **Cumulative Start:** Confirm `v2-dojo` is running and `host.docker.internal:3003` is listed as **`Allowed · host_port`** in **`Attack Surface`**.

### Step B5.1 — Launch the Autonomous `v2-dojo` Recon & Differential Assessment
1. **What to do:**
   * Open **`Command Studio`** -> **`New Assessment`**:
     * **`Title`:** `Lab B5 - Dojo Swarm & Forge`
     * **`Objective`:** `Fetch http://host.docker.internal:3003/assets/dojo-bundle.js and http://host.docker.internal:3003/api/v2/debug/config. Use packet_forge_replay to test whether header X-Dojo-Mode: elevated changes the response of /api/v2/debug/config, and record verified findings.`
     * **`Pacing Profile`:** **`Balanced · 4 req/s`**
   * Click **`Create Assessment`**, then click **`Run`** in the top bar.
2. **Under the hood:** When `WorkerAgent` fetches `/assets/dojo-bundle.js` via `:8788`, `internal/recon` automatically extracts hidden routes (`/api/v2/debug/config`, `/api/v2/invoices/1042`) into `assets` and logs passive `CWE-347` (Unsigned JWT) and `CWE-1004` (Cookie Missing HttpOnly) Findings. Next, `WorkerAgent` calls `packet_forge_replay`, which runs ROE-checked LCS line diffing and stores the run in `forge_runs`.
3. **Why useful:** Shows how Atreyu's deterministic passive sensors and active AI agents amplify each other—passive sensors discover hidden surface for free, and AI workers immediately verify behavioral anomalies.
4. **What you'll see:**
   * **`Activity`** streams `GUARD_EXECUTED` and `PACKET_FORGE_REPLAYED` frames.
   * **`Packet Forge`** increments its badge in the Left Dock, and **`Agents`** shows the `packet_forge_replay` tool trace returning the diff. Click **`Pause`** once verified.

---

## Lab B6: Autonomous `Auth-Twin` BOLA Hunting & Automated Patch Retesting (`:3001` & `:3003`)

**Goal:** Give the Swarm access to encrypted **Auth-Twin** personas so `WorkerAgent` invokes `auth_twin_bola_audit` autonomously to uncover Broken Object Level Authorization (`CWE-639`), then test Atreyu's automated **`RetesterAgent`** (`POST /api/v1/findings/{id}/retest`) and `export_case_regression_poc`!

### Starting Mode
* **Standalone Start:** Start `v2-dojo` (`:3003`), allow `host.docker.internal:3003` in **`Attack Surface`**, and seal `EnterpriseAdmin` (`high`) and `BasicUser` (`low`) in **`Auth-Twin & OAST`** (see Lab A6 Step A6.1).
* **Cumulative Start:** Your `EnterpriseAdmin` and `BasicUser` personas are already sealed in **`Auth-Twin & OAST`**.

### Step B6.1 — Task the Swarm with Autonomous BOLA Auditing & PoC Generation
1. **What to do:**
   * Open **`Auth-Twin & OAST`** to confirm `EnterpriseAdmin` and `BasicUser` are listed.
   * Open **`Command Studio`** -> **`New Assessment`**:
     * **`Title`:** `Lab B6 - Autonomous BOLA & Retest`
     * **`Objective`:** `Use auth_twin_bola_audit to test http://host.docker.internal:3003/api/v2/invoices/1042 across high and low personas, confirm whether CWE-639 BOLA exists, and call export_case_regression_poc for remediation checks.`
     * **`Pacing Profile`:** **`Quiet · 1 req/s`**
   * Click **`Create Assessment`**, then click **`Run`**.
2. **Under the hood:** `WorkerAgent` calls `auth_twin_bola_audit`, which decrypts persona headers strictly inside Go memory (never exposing raw tokens back into the LLM prompt!), runs Jaccard JSON schema + Shannon entropy comparison, and files a confirmed `CWE-639` Finding.
3. **Why useful:** Lets AI agents test multi-tenant access controls without ever seeing your clients' raw `Authorization` headers or JWTs in their prompt context.
4. **What you'll see:** **`Auth-Twin & OAST`** logs a rose **`BOLA`** row in the audit history, **`Activity`** emits `BOLA_VULNERABILITY_CONFIRMED`, and **`Command Studio`** -> **`Group`** clusters the `CWE-639` Case.

### Step B6.2 — Trigger Automated Patch Verification (`RetesterAgent`)
1. **What to do:** Once a Finding is recorded, trigger `RetesterAgent` on your latest Finding via PowerShell to see how Atreyu verifies developer fixes automatically:
   ```powershell
   $secPw =
       Read-Host -Prompt "Enter passphrase for 'commander'" -AsSecureString
   $bstr =
       [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secPw)
   $plainPw =
       [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)

   $loginBody = @{
       username = "commander"
       password = $plainPw
   } | ConvertTo-Json
   $login = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8787/api/v1/auth/login" `
       -ContentType "application/json" `
       -Body $loginBody -SessionVariable s
   $hdr = @{
       "X-CSRF-Token" = [string]$login.csrf_token
   }

   \$ops = Invoke-RestMethod -Uri "http://127.0.0.1:8787/api/v1/operations" -WebSession \$s
   $opId =
       $ops.operations[0].id
   $graphUri = "http://127.0.0.1:8787/api/v1/operations/" +
       $opId + "/graph"
   $gData = Invoke-RestMethod -Uri $graphUri -WebSession $s
   $findingId =
       $gData.findings[0].id

   $retestUri = "http://127.0.0.1:8787/api/v1/findings/" +
       $findingId + "/retest"
   \$retestOut = Invoke-RestMethod -Method Post -Uri \$retestUri `
       -Headers $hdr `
       -WebSession $s
   $retestOut | ConvertTo-Json -Depth 4
   ```
2. **Under the hood:** `swarmEngine.RunRetester` spins up a dedicated `RoleRetester` agent that reads the original Finding's proof, replays a non-destructive verification check against the live target, and updates `findings.retest_status` (`verified` vs. `remediated`).
3. **Why useful:** Automates post-patch retesting across dozens of findings after a dev team deploys a security release.
4. **What you'll see:** PowerShell returns `retest_summary` confirming whether the vulnerability is still reproducible or remediated.

---

## Lab B7: Agentic White-Box SAST-to-DAST Verification & `EchoPost` Blind SSRF (`:3003`)

**Goal:** Fuse `lab\v2-dojo\main.go` into **`Source Fusion`**, then let the Swarm read the seeded **SAST to DAST Hypotheses**, mint its own **`EchoPost :8789`** HMAC canary via `echopost_mint_canary`, and confirm the Blind SSRF webhook on `/api/v2/webhooks/preview` autonomously!

### Starting Mode
* **Standalone Start:** Start `v2-dojo` (`:3003`), allow `host.docker.internal:3003` in **`Attack Surface`**, and upload `lab\v2-dojo\main.go` in **`Source Fusion`** with **`Live Target Base Origin`** set to `http://host.docker.internal:3003` (see Lab A7 Step A7.1).
* **Cumulative Start:** Your `main.go` routes and SAST hypotheses are already fused into the Workspace.

### Step B7.1 — Launch the Agentic SAST-to-DAST & Blind OAST Assessment
1. **What to do:**
   * Open **`Command Studio`** -> **`New Assessment`**:
     * **`Title`:** `Lab B7 - Agentic SAST to DAST & OAST`
     * **`Objective`:** `Call list_whitebox_scans to review the fused v2-dojo source routes, mint an EchoPost canary via echopost_mint_canary, and use packet_forge_replay to POST {"callback_url":"<canary_url>"} to http://host.docker.internal:3003/api/v2/webhooks/preview to verify out-of-band SSRF.`
     * **`Pacing Profile`:** **`Quiet · 1 req/s`**
   * Click **`Create Assessment`**, then click **`Run`**.
2. **Under the hood:** `WorkerAgent` calls `list_whitebox_scans` -> `echopost_mint_canary` -> `packet_forge_replay`. When `v2-dojo` pings `http://host.docker.internal:8789/c/<nonce>.<hmac>`, `atreyu-core`'s 5-second mTLS 1.3 poller verifies the HMAC signature and records a Critical `CWE-918` Finding automatically!
3. **Why useful:** Demonstrates closed-loop, zero-false-positive verification: static code review identifies the suspect endpoint, and the AI worker proves live network reachability via cryptographic out-of-band callback.
4. **What you'll see:** **`Activity`** displays `OAST_CALLBACK_VERIFIED`, and **`Auth-Twin & OAST`** shows a rose **`Hits · 1`** capsule on the agent-minted canary! Click **`Pause`** once confirmed.

---

## Lab B8: Frontier Capstone — Multimodal Vision Extraction & Hybrid AI Kill-Chain Synthesis

**Goal:** Test **OpenAI Vision Architecture Extraction** (uploading a PNG diagram and watching ROE filter out-of-scope URLs), then run **Frontier Hybrid Kill-Chain Synthesis** (`reasoning.effort: "high"` + `strict: true` JSON Schema) in **`Attack Paths`**, inspect the glowing **`Topology (G)`**, and sign off with `audit.ps1`.

### Starting Mode
* **Standalone Start:** Ensure a Vision-capable model (OpenAI `o3`, `gpt-4.1`, or `gpt-4o`) is active in **`Intelligence`**, `host.docker.internal:3003` is allowed in **`Attack Surface`**, and at least 2 Findings exist in your Workspace.
* **Cumulative Start:** Proceed straight to Step B8.1 with your Labs B1–B7 findings loaded!

### Step B8.1 — Extract ROE-Filtered Endpoints from an Architecture Diagram via Vision
1. **What to do:**
   * Create a quick PNG image (e.g., in Windows Paint or Snipping Tool) containing two text boxes: `http://host.docker.internal:3003/api/v2/orders` and `https://unauthorized.mil/internal` and save it as `arch-test.png`.
   * Click **`Attack Surface`** in the Left Dock and scroll to **`OpenAI Vision Architecture Extractor`** in the left island.
   * Keep **`Diagram Context Hint`** as `Extract internal API hosts and routes visible in diagram`, click **Choose File** under **`Upload PNG / JPEG / WebP Diagram (ROE Filtered)`**, and select `arch-test.png`.
2. **Under the hood:** `App.tsx` encodes the PNG locally as `data:image/png;base64,...`. `llm.ValidateImageDataURI` verifies it is a local data URI (`<= 4 MiB`, blocking remote `http://` SSRF links), sends it with `strict: true` JSON Schema (`vision_surface_extraction`) and `reasoning.effort: "high"`, and filters every returned URL through `guard.EvaluateTargetScope`—indexing `:3003` while dropping `.mil`!
3. **Why useful:** Turns whiteboard photos, network diagrams, and client architecture PDFs into ROE-vetted Attack Surface in seconds.
4. **What you'll see:** The dock status banner reports **`Vision indexed 1 in-scope routes`**, and `http://host.docker.internal:3003/api/v2/orders` appears in **`Discovered Surface`** while `.mil` is blocked.

### Step B8.2 — Run Hybrid Frontier Kill-Chain Synthesis & Official `v2.0.0` Sign-Off
1. **What to do:**
   * Click **`Attack Paths`** in the Left Dock (`OFFENSIVE V2.0` section).
   * Click **`Synthesize All`** in the top-right header of **`Multi-Hop Kill-Chains`**.
   * Press **`G`** to view the illuminated **Constellation Topology**, then run `audit.ps1` and `inventory.ps1` in PowerShell:
     ```powershell
     & ([ScriptBlock]::Create((Get-Content .\scripts\audit.ps1 -Raw)))
     & ([ScriptBlock]::Create((Get-Content .\scripts\inventory.ps1 -Raw)))
     ```
2. **Under the hood:** `chains.Service.SynthesizeKillChains` runs both the deterministic graph correlator *and* `tryFrontierChainPass` (`AgentRole: "chain_synthesizer"`, `ReasoningEffort: "high"`, `strict: true` JSON Schema, prefix-hoisted Prompt Caching), producing **`frontier_openai_hybrid`** MITRE ATT&CK / OWASP kill-chain narratives!
3. **Why useful:** Combines mathematical determinism with frontier reasoning—producing board-ready attack-path narratives backed by immutable cryptographic evidence.
4. **What you'll see:**
   * In **`Attack Paths`**, a top **`frontier_openai_hybrid`** Kill-Chain card appears with multi-hop MITRE ATT&CK steppers alongside **`deterministic_graph`** paths.
   * Pressing **`G`** highlights chained Findings with a rose halo, and PowerShell prints **`=== ALL ATREYU v2.0.0 SECURITY POSTURE CHECKS PASSED ===`**!

---

# Part IV — Atreyu v2.0.0 vs. Upstream ARTEX Cheat Sheet & Operator FAQ

## 4.1 Four Clean-Room Engineering Guarantees

1. **Zero Viral Copyleft (`AGPL-3.0` Immunity):** Atreyu is engineered 100% from scratch with zero copied Go, SQL, TypeScript, or prompt code from `BaaRai/ARTEX` or `Autumn-27/ARTEX`—eliminating viral AGPL-3.0 network disclosure obligations.
2. **100% Vetted Domestic US Supply Chain:** Purges `norma` SDK, `go-mitmproxy`, `ScopeSentry`, `DingTalk`/`Feishu`/`WeCom`, and `selfupdate` remote binary pullers. Atreyu's entire backend runs on Google's Go standard library + just **2 direct packages** (`pgx/v5` and `golang.org/x/crypto`), compiled statically (`CGO_ENABLED=0`) with `--ignore-scripts` npm builds and offline bundled fonts.
3. **Ground-Up Dual-Network & Mutual TLS 1.3 Containment:** Physically segregates PostgreSQL (`control-net`, `internal: true`) from `atreyu-runner` (`sandbox-net`) across ECDSA P-256 Mutual TLS 1.3 (`UID 10001`, `read_only`, `cap_drop: ALL`)—working natively on Windows Docker Desktop with a single `docker-compose.yml`.
4. **Independently Auditable:** Verified on every build via `go test -race` (`19` test suites), verified live via `scripts/audit.ps1` + CycloneDX 1.5 SBOM, and documented for 15-point adversarial second-agent review (`docs/SECOND-AGENT-AUDIT-CHECKLIST.md`).

---

## 4.2 CVE Elimination & v2.0 Capability Comparison Matrix

| Security / Capability Dimension | Upstream `BaaRai/ARTEX` | Hardened `Atreyu v2.0.0` (*Obsidian & Platinum Studio*) |
|:---|:---|:---|
| **Auth Init Bypass (`CVE-2026-140422`)** | Unauthenticated `/api/auth/init` replay & stdout setup tokens. | Atomic `pg_advisory_xact_lock` single-use seal + **Argon2id (`64 MiB`)** + CSRF & hashed sessions. |
| **MITM Proxy Bleed (`CVE-2026-138591`)** | 3rd-party `go-mitmproxy` keep-alive cross-host socket reuse + plaintext cookies. | Zero-dep Go `:8788` proxy (`DisableKeepAlives: true`) + **`AES-256-GCM` Row-AAD** header sealing. |
| **LLM Endpoint SSRF (`CVE-2026-145662`)** | Base URLs exposed to `169.254.169.254` metadata & DNS rebinding. | Kernel **`net.Dialer.Control`** SSRF firewall + single-port local Ollama pin (`:11434`). |
| **Prompt Injection & Script TOCTOU** | Static XML tags & mutable on-disk scripts before execution. | **128-bit CSPRNG `<untrusted_data_hex>` Canaries**, zero-tool Stage-2 Judge, & **RAM `SHA-256`** check. |
| **Audit Trail & LAN Exposure** | Mutable audit tables & `0.0.0.0` binds. | SQL-trigger **`SHA-256` hash-chained `audit_logs`** + `127.0.0.1` binds (`:8787`/`:8788`/`:8789`) + zero-inline CSP. |
| **HTTP Repeater & Visual Differ** | Read-only traffic log; requires external Burp/Caido. | **Built-In `Packet Forge`** (`+`/`-` LCS line diff + 1-click *Promote to Finding*). |
| **Multi-Role BOLA / IDOR Matrix** | Single-session worker probing only. | **`Auth-Twin` Persona Vault** + Jaccard JSON schema & Shannon entropy matrix diffing. |
| **Blind SSRF / Async OAST** | Blind to delayed out-of-band callbacks. | **`EchoPost (:8789)`** `HMAC-SHA256` callback listener drained every `5s` over mTLS 1.3. |
| **Passive SPA JS & Token Auditing** | Relies on noisy active crawling. | **Zero-Packet RE2 JS/OpenAPI/GraphQL Unpacker** + passive `alg:none` JWT, cookie & key auditor. |
| **TOCTOU Race-Condition Testing** | Sequential CLI requests miss sub-millisecond windows. | **Stage-3 Gated `2..8` Barrier-Synchronized Concurrency Verifier**. |
| **Hybrid White-Box SAST + DAST** | Black-box only. | **`Source Fusion`** (`go/ast` + Express/TS/Python/Spring/C#) fusing code routes & sinks to DAST. |
| **Frontier OpenAI & Kill-Chains** | Basic chat turns; flat finding list. | **OpenAI `/v1/responses` (`reasoning.effort`, `strict` JSON Schema, Vision)** + **ATT&CK Kill-Chains**. |
| **Developer Remediation PoCs** | Static text reports only. | **1-Click `verify-fix.ps1` & `verify-fix.sh`** quote-escaped CI/CD regression scripts. |

---

## 4.3 Frequently Asked Questions & Diagnostic Reference

### Q1: What is the default password for `commander`, and how do I change it?
There is **no hardcoded default password**. On first boot, you paste your one-time `ATREYU_BOOTSTRAP_TOKEN` from `.env` and set your own passphrase (12+ characters). Anytime later, click **`Passphrase`** in the top-right bar next to **`Sign Out`** to re-hash with Argon2id (`64 MiB`) and revoke other sessions.

### Q2: Why did importing a Nuclei JSONL file add URLs to `Discovered Surface` without creating a Finding in `Command Studio`?
Imported findings attach to the **currently selected Assessment** in the **2nd top-bar dropdown**. If it says `No active operation`, create an Assessment in **`Command Studio`** first (`Create Assessment`), then run **`Import Assets`**! Also ensure Nuclei v3 lines use lowercase `"matched-at"`.

### Q3: Why did clicking `Run` or `Ask` immediately stop with an error?
Both **`Run`** (Autonomous Swarm) and **`Ask`** (Co-Pilot) require at least one enabled model in **`Intelligence`**. For offline, no-API-key work, follow **Part II (Track A — Zero-LLM)**, or add a free local **Ollama** model (`http://host.docker.internal:11434/v1` with **`Local Host Pin · On`**).

### Q4: How can Atreyu run Linux commands (`nmap`, `curl`, `dig`) on Windows, and why was it written in Go instead of Python?
Docker Desktop runs a lightweight **WSL 2 Linux kernel** hosting the isolated `atreyu-runner` Debian 12 container (`UID 10001`, `read_only`, `cap_drop: ALL`), so zero Linux tools are installed on Windows itself. Go (`CGO_ENABLED=0`) was chosen over Python for **supply-chain minimalism** (`2` direct packages vs. 50–100+ PyPI wheels), **zero interpreter inside `atreyu-core`**, compile-time **`go test -race`** verification, and kernel-level **`net.Dialer.Control`** SSRF hooks.

### Q5: PowerShell blocks `.ps1` scripts on my workstation (`AllSigned` policy). How do I run `audit.ps1`, `inventory.ps1`, or `build-pdf.ps1`?
Run any local `.ps1` script in memory without weakening system policy:
```powershell
& ([ScriptBlock]::Create((Get-Content .\scripts\audit.ps1 -Raw)))
```

### Q6: Do I need the Chrome/Edge extension if corporate Group Policy blocks unpacked extensions?
**No.** Use **`Packet Forge`** (Lab A3), standard browser DevTools **`F12 -> Network -> Export HAR`** imported into **`Attack Surface`**, PowerShell `/api/v1/traffic/ingest`, or the automatic `:8788` MITM proxy.

---

# Part V — Release History & Changelog

### v2.0.0 — Full-Spectrum Offensive Suite (8 of 8 Upgrades)
* **Passive Surface & Token Unpacker (`internal/recon`):** Added zero-packet JS/OpenAPI/GraphQL route extraction and `alg: none` JWT, cookie, and masked secret-leak auditing.
* **Auth-Twin & EchoPost OAST (`internal/personas`, `internal/oast`):** Added `AES-256-GCM` multi-persona BOLA/IDOR differential testing and `:8789` `HMAC-SHA256` blind callback verification.
* **Packet Forge, Race Gate & Fix PoCs (`internal/forge`):** Added ROE-locked HTTP repeater with `+`/`-` LCS line diffing, Stage-3 `2..8` concurrency race checks, and `verify-fix.ps1`/`.sh` regression script exports.
* **Hybrid Source Fusion & Frontier AI (`internal/whitebox`, `internal/chains`, `internal/llm/frontier.go`):** Added Go `go/ast` + multi-language SAST-to-DAST route/sink fusion, OpenAI `/v1/responses` (`reasoning.effort`, `strict` schemas, Vision diagrams), MITRE ATT&CK Kill-Chains, `v2-dojo (:3003)`, `scripts/inventory.ps1`, `scripts/build-pdf.ps1` (clickable TOC), and the UI-verified v5.0 Master Handbook (`42` total agent tools, `29` DB tables).

### v1.1.0 — Obsidian & Liquid Platinum Studio
* **UI & Typography Overhaul (`web/`):** Introduced the *Obsidian & Liquid Platinum* glass UI, offline `Plus Jakarta Sans` & `IBM Plex Mono` typography, interactive Bezier Constellation Topology (`G`), in-app Argon2id passphrase rotation, and 3-target local lab stack.

### v1.0.0 — Clean-Room Hardened Baseline (Phases 0–8)
* **Core Security Architecture:** Established 100% clean-room Go 1.23 (`CGO_ENABLED=0`) codebase, dual-network `control-net` / `sandbox-net` split over Mutual TLS 1.3, `pg_advisory_xact_lock` bootstrap seal, `AES-256-GCM` Row-AAD encryption, `SHA-256` hash-chained `audit_logs`, 3-Stage Zero-TOCTOU Guard, `:8788` isolated MITM proxy, SARIF 2.1.0 reporting, and CycloneDX 1.5 SBOM verification.
