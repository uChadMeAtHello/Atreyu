# Atreyu v2.0.0 — Autonomous Security & Hybrid SAST+DAST Studio

**Atreyu** is a local-first, clean-room autonomous security assessment, hybrid white-box/black-box verification, and attack-surface management platform built in Go 1.23 (
`
CGO_ENABLED=0
`
), PostgreSQL 16 (
`
29
`
 tables), Mutual TLS 1.3, and React 19 (*Obsidian & Liquid Platinum Studio*).

> **Authorization Notice:** Operate Atreyu strictly against systems, domains, and IP ranges you own or have explicit written authorization to test. All host ports bind exclusively to 
`
127.0.0.1
`
 loopback, and every Workspace is **deny-by-default**.

---

## Key Capabilities (v2.0.0)

* **Dual-Network Mutual TLS 1.3 Isolation:** Segregates PostgreSQL 16 (
`
control-net
`
, 
`
internal: true
`
) from the unprivileged execution sandbox (
`
atreyu-runner
`
, 
`
UID 10001
`
, 
`
read_only
`
, 
`
cap_drop: ALL
`
) over ECDSA P-256 mTLS 1.3.
* **Zero-LLM & Multi-Vendor AI Modes:** Every deterministic offensive engine works 100% offline with zero API keys, or connects to OpenAI (
`
/v1/responses
`
), Anthropic, Google Gemini, AWS Bedrock, or air-gapped local **Ollama**.
* **Packet Forge & Stage-3 Race Verifier:** ROE-locked HTTP repeater with line-by-line (
`
+
`
/
`
-
`
) diffing, 1-click *Promote to Finding*, and 
`
SHA-256
`
-gated concurrency checks.
* **Auth-Twin BOLA Matrix & EchoPost OAST:** 
`
AES-256-GCM
`
 multi-persona authorization diffing (
`
CWE-639
`
/
`
CWE-284
`
) and 
`
:8789
`
 
`
HMAC-SHA256
`
 blind SSRF callback verification.
* **Passive JS/OpenAPI Unpacker & Source Fusion:** Zero-packet SPA route/JWT/cookie auditing plus Go AST, Express/TS, Python, Spring, and ASP.NET static-to-dynamic route fusion.
* **In-App Guarded Sandbox CLI:** Built-in Linux runner (
`
curl
`
, 
`
nmap
`
, 
`
dig
`
, 
`
whois
`
, 
`
nc
`
, 
`
sh
`
) and PowerShell Studio console.
* **CWE Case Clustering, Kill-Chains & CI/CD PoCs:** MITRE ATT&CK / OWASP attack paths, SARIF v2.1.0 exports, and 
`
verify-fix.ps1
`
 / 
`
verify-fix.sh
`
 developer regression scripts.

---

## Prerequisites

* **Windows 10/11** or **macOS:** [Docker Desktop](https://www.docker.com/products/docker-desktop/) running Linux containers
* **Linux:** Docker Engine 24+ with the 
`
docker compose
`
 v2 plugin
* *(No host Go, Node.js, or PostgreSQL installation is required — everything compiles inside multi-stage Docker builds.)*

---

## Quick Start — Windows (PowerShell)

```powershell
# 1. Generate CSPRNG .env secrets & export Windows Root CAs (run once)
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\bootstrap.ps1

# (If corporate AllSigned policy blocks .ps1 files, run this line instead:)
# & ([ScriptBlock]::Create((Get-Content .\scripts\bootstrap.ps1 -Raw)))

# 2. Build & start all containers
docker compose up -d --build

# 3. Copy your one-time Bootstrap Token
(Select-String '^ATREYU_BOOTSTRAP_TOKEN=' .\.env).Line
```

Open **http://127.0.0.1:8787**, paste your 
`
ATREYU_BOOTSTRAP_TOKEN
`
, set username 
`
commander
`
 and a **12+ character passphrase**, and click **Initialize Studio**.

---

## Quick Start — macOS & Linux (Bash / Zsh)

```bash
# 1. Generate CSPRNG .env secrets & export system Root CAs (run once)
chmod +x ./scripts/bootstrap.sh
./scripts/bootstrap.sh

# 2. Build & start all containers
docker compose up -d --build

# 3. Copy your one-time Bootstrap Token
grep '^ATREYU_BOOTSTRAP_TOKEN=' .env
```

Open **http://127.0.0.1:8787** and seal the studio with your bootstrap token and passphrase.

---

## Optional Safe 4-Target Local Training Range (127.0.0.1:3000–3003)

To walk through the 16 hands-on labs (8 Zero-LLM + 8 With-LLM) in the Handbook:

```bash
# Start OWASP Juice Shop (:3000), VAmPI (:3001), DVWA (:3002), and v2-Dojo (:3003)
docker compose -f ./lab/docker-compose.lab.yml up -d --build

# Tear down training targets when finished
docker compose -f ./lab/docker-compose.lab.yml down
```

> Inside Atreyu UI fields, address local containers via **
`
http://host.docker.internal:<port>
`
** (e.g., 
`
host.docker.internal:3000
`
).

---

## Documentation Index

* **Complete Handbook (Clickable PDF):** 
`
docs/Atreyu_Complete_Handbook_v5.0.pdf
`
* **Complete Handbook (Markdown):** 
`
docs/ATREYU-COMPLETE-HANDBOOK-v5.0.md
`
* **Daily Operator Command Sheet:** 
`
docs/OPERATOR-MANUAL.md
`
* **Architecture & Threat Model:** 
`
docs/00-ARCHITECTURE-AND-THREAT-MODEL.md
`
* **Atreyu vs. ARTEX Security Comparison:** 
`
docs/ATREYU-VS-ARTEX-CHEATSHEET.md
`
* **Independent Second-Agent Audit Guide:** 
`
docs/SECOND-AGENT-AUDIT-CHECKLIST.md
`
* **Release History:** 
`
CHANGELOG.md
`
