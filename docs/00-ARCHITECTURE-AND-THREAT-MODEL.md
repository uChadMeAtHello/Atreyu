# Atreyu v2.0.0 — Architecture & Adversarial Threat Model

## 1. Mission & Design Mandate
**Atreyu v2.0.0** is a 100% clean-room, US-supply-chain autonomous security studio built in memory-safe Go (`CGO_ENABLED=0`), PostgreSQL 16 (`29` tables across 5 checksummed migrations), and React 19 + TypeScript (*Obsidian & Liquid Platinum Studio*).

Every boundary in Atreyu assumes target HTTP responses, JavaScript bundles, XML scan files, and uploaded source snippets are actively attempting **RCE, SSRF, DNS rebinding, XXE, TOCTOU tampering, ReDoS, Self-XSS, and Indirect Prompt Injection**.

---

## 2. Dual-Network & Mutual TLS 1.3 Container Topology

```text
Windows Host (127.0.0.1 Loopback Only — Invisible to Wi-Fi / LAN)
  │
  ├── 127.0.0.1:8787 ──► [atreyu-core] (UID 10001, read_only, cap_drop: ALL, 42 Tools)
  │                         ├── control-net (internal: true) ──► [postgres:16] (29 Tables)
  │                         └── sandbox-net (mTLS 1.3 :9443) ──► [atreyu-runner]
  │                                                                 │ (UID 10001, cap_drop: ALL)
  ├── 127.0.0.1:8788 ◄──────────────────────────────────────────────┤ (:8788 Isolated MITM Proxy)
  └── 127.0.0.1:8789 ◄──────────────────────────────────────────────┘ (:8789 HMAC EchoPost OAST)
```

---

## 3. Core `v2.0.0` Security Invariants

1. **Database Network Isolation (`control-net`):** Marked `internal: true`. `atreyu-runner` sits exclusively on `sandbox-net` and physically cannot open TCP sockets to `postgres:5432` (live-tested on every `/api/v1/health` poll).
2. **Mutual TLS 1.3 Mesh (`atreyu_mtls_pki`):** Ephemeral ECDSA P-256 certificates enforce `tls.VersionTLS13` + `tls.RequireAndVerifyClientCert` on all `:9443` exec, ROE sync, `:8788` MITM drain, and `:8789` EchoPost OAST drain RPCs.
3. **Envelope Encryption (`AES-256-GCM` + `HKDF` + Row `AAD`):** Seals LLM API keys, captured `Cookie`/`Authorization` headers, and `Auth-Twin` persona credentials with row-bound AAD so ciphertexts cannot be swapped across rows or tables.
4. **Zero-TOCTOU Execution & Stage-3 Race Gate:** Inline scripts (`sh`), unjudged active scans (`nmap`), and Packet Forge `2..8` concurrency checks freeze exact payload bytes in `evidence_blobs` by `SHA-256` and require explicit Stage-3 operator approval before `atreyu-runner` re-hashes them in RAM.
5. **HMAC-Authenticated Out-of-Band Verification (`EchoPost :8789`):** Callback URLs use `<128-bit-nonce>.<64-bit-hmac>` tokens derived from `ATREYU_MASTER_KEY`, preventing stray scanners from spoofing blind SSRF/RCE confirmations.
6. **Hybrid SAST+DAST & Vision ROE Gating:** Candidate URLs extracted from Go AST / Express / Python / Spring / C# source files (`internal/whitebox`) or OpenAI Vision diagrams (`internal/chains`) must pass `guard.EvaluateTargetScope` before entering the Asset Graph.
