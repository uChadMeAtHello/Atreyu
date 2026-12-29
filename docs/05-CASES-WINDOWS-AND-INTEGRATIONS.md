# Phase 5 Reference: Finding Cases, Operation Windows & US Security Integrations

## 1. Root-Cause Finding Cases & Secret-Redacted Exports (`internal/cases`)
* **Automated Deduplication:** Normalizes endpoint paths and numeric IDs so identical vulnerability classes across sibling endpoints cluster into a single root-cause **Finding Case** with CWE mapping and **FIRST.org CVSS v3.1** scoring.
* **OASIS SARIF v2.1.0 & Markdown Reports:** Passes every title, proof, and remediation block through `llm.ScrubString` before export so captured API keys or Bearer tokens never leak into reports.

## 2. Operation Time-Window Scheduler (`internal/scheduler`)
* Enforces UTC day-of-week (`0=Sun..6=Sat`) and `HH:MM` windows (supporting both daytime and overnight midnight-wrapping windows), automatically pausing active swarms on window exit and resuming on window entry.

## 3. XXE-Hardened US Recon Importers & Outbound Alerts (`ingest`, `enrich`, `notify`)
* **ScopeSentry Replacement (`internal/ingest`):** Native parsers for **Nmap XML**, **ProjectDiscovery (`subfinder`/`httpx`/`nuclei` JSONL)**, **HAR v1.2**, and **Burp XML** protected by `RejectXXE` (`<!DOCTYPE`/`<!ENTITY` hard block).
* **DingTalk/Feishu/WeCom Replacement (`internal/notify`):** SSRF-guarded **Slack, Microsoft Teams, Discord, PagerDuty v2, and `HMAC-SHA256` Signed Webhooks** (`X-Atreyu-Signature-256`).
