# AUDIT CORE METHODOLOGY, SEVERITY ENGINE & EVIDENCE STANDARDS
### Universal Rules for Evidence Verification, Finding IDs, Qualitative Severity Adjustment, and Non-Destructive Auditing

---

## 1. EVIDENCE CONTRACT & VERDICT STATE MACHINE FOR AI AGENTS

An autonomous AI agent must never report a candidate weakness as **Confirmed** from superficial pattern matching or unverified assumptions. Every **`confirmed`** finding requires all four pillars:

1. **Concrete Asset & Location:** Exact source file path + line number, API route (`METHOD /path`), socket (`IP:Port`), cloud ARN, Kubernetes resource, or OS configuration directive.
2. **Flaw Mechanism & Parent Taxonomy:** Clear explanation of the violated trust boundary (`Interpreter Confusion`, `State Desynchronization`, `Identity Decoupling`, or `Environmental Divergence`) plus intended invariant mapped cleanly to **at most 2–3 high-level parent weakness classes or tactics**.
3. **Safe Reproducibility:** Non-destructive read-only diagnostic command output, configuration diff, or sandboxed bounded local reproduction demonstrating reachability (`execution.observed_result`) without harming production systems.
4. **Impacted Security Objective & Calibration:** Direct impact on Confidentiality, Integrity, Availability, Accountability, or Privacy; overall severity **MUST NOT exceed demonstrated `impact`**.

### 1.1 Independent Verification, `needs_validation` & `rejected` Gates
- **Strict Separation of Roles:** The hunting agent discovering a candidate **never** certifies its own claim (`AUDIT-HUNTING-AND-VALIDATION.md`). Fresh verifier agents attempt adversarial refutation first.
- **`needs_validation` (Unresolved Blocker — NO Severity):** When a source-grounded vulnerability path depends on deployed proxy configs, cloud IAM/network attachments, external IdP settings, browser policies, or runtime packaging absent from source, record verdict **`needs_validation`** with exact `blockers[]` and safe owner-observed `validation_plan`. **NEVER assign a severity tier (`CRITICAL`–`INFORMATIONAL`) to `needs_validation` items**, and never downgrade an unverified critical guess into a fake `LOW` finding.
- **`rejected` (Refuted Candidate):** Document refuting guards cleanly with `reason` so unchanged paths are not wasted in future passes.
- **Machine Schema Verification:** Validate structured JSON runs using `node validators/validate-findings.cjs <findings.json>` and `node validators/validate-coverage-ledger.cjs <coverage-ledger.json>`.

---

## 2. STANDARDIZED FINDING ID CONVENTION

Every finding reported in an audit MUST carry a globally unique, deterministic Finding Identifier:

```text
{PROJECT}-{DOMAIN}-{SEQ}
```

- **`{PROJECT}`:** 2–5 character uppercase target identifier defined at intake (e.g., `SS22`, `PAY`, `KUBE`, `CORP`).
- **`{DOMAIN}`:** Exact 3-letter domain code from the official directory below:

| Domain Code | Domain / Audit Module Scope |
| :--- | :--- |
| **`WEB`** | Web Applications, REST/GraphQL/gRPC APIs, Browsers & HTTP Edge |
| **`NET`** | Network Services, Layer 2/3 Switching/Routing, Firewalls & OS Sockets |
| **`OS`** / **`SVR`** | Linux, Windows, macOS, BSD Host OS & SSH Port 22 |
| **`BIN`** | Native C/C++/Rust/Go Desktop Binaries, Electron/Tauri, Installers & COM/DLLs |
| **`DOT`** | .NET, C#, F#, VB.NET, WinForms, WPF, Blazor, ASP.NET Core & EF Core |
| **`FRN`** | Frontend Languages & Meta-Frameworks (JS, TS, React/Next, Angular, Vue, Svelte, WASM) |
| **`BCK`** | Backend, JVM, BEAM, Scripting, Legacy & Database Procedural Languages |
| **`CLD`** | Cloud-Native (AWS/GCP/Azure IAM, Storage), Kubernetes, Service Mesh & Serverless |
| **`CRY`** | Cryptography, TLS/PKI, Password Storage, CSPRNGs & Post-Quantum Agility |
| **`MOB`** | Mobile (Android/iOS/Flutter/MAUI) & Embedded IoT Firmware/Hardware Protocols |
| **`ICS`** | Industrial Control Systems (Modbus/DNP3/S7/OPC UA), Automotive CAN & Avionics |
| **`TEL`** | Telecommunications (3G/4G/5G Core), Wi-Fi, Bluetooth & Short-Range RF |
| **`HWR`** | Silicon, UEFI/BIOS, TPM Root-of-Trust, CPU Speculative Mitigations & Glitching |
| **`AIL`** | AI, LLMs, RAG Pipelines, Vector Stores & Model Context Protocol (MCP) |
| **`SUP`** | Software Supply Chain, Dependencies, SBOM, SLSA & CI/CD Pipelines |
| **`ADI`** | Active Directory, Kerberos, NTLM, AD CS, Entra ID & Enterprise Identity |
| **`PRV`** | Privacy, Data Protection, GDPR/CCPA Erasure, Logs/PII & Data Residency |
| **`AVA`** | Resource Exhaustion, Algorithmic Amplification, Leaks, Quotas & Availability Recovery |
| **`THM`** | Architectural Threat Modeling, Sharp Edges, Dimensional Analysis & Spec Compliance |
| **`BLK`** | Blockchain, Smart Contracts (Solidity/Vyper/Move/Anchor/Cairo) & Web3 Wallets |
| **`EXO`** | Air-Gap Governance, TEMPEST & Physical Side-Channel Containment |

- **`{SEQ}`:** Zero-padded 3-digit counter (`001`, `002`, `003`...) unique within `{PROJECT}-{DOMAIN}`.
- **Examples:** `SS22-DOT-001`, `ACME-WEB-004`, `CORP-ADI-012`, `BANK-CLD-007`.

---

## 3. QUALITATIVE SEVERITY ENGINE & CONTEXTUAL ADJUSTMENT RULES

### 3.1 Qualitative Severity Tiers (Use Without Exact CVSS Vector Strings)
| Severity Tier | Operational Definition & Blast Radius | Remediation SLA |
| :--- | :--- | :--- |
| **CRITICAL** | Unauthenticated remote code execution, complete multi-tenant/database compromise, unauthenticated Tier-0/cluster-admin takeover, or full authentication bypass. | Immediate (`< 24 Hours`) |
| **HIGH** | Significant unauthorized data disclosure, authenticated privilege escalation, reachable memory corruption, SSRF into internal metadata/control planes, or client-side stored XSS in admin UIs. | Urgent (`< 7 Days`) |
| **MEDIUM** | Conditional authorization/CSRF weaknesses, missing rate limiting on sensitive actions, legacy TLS/cipher support, race conditions requiring narrow timing, or moderate PII exposure. | Planned (`< 30 Days`) |
| **LOW** | Verbose diagnostics, missing secondary browser defense headers, informational version leaks, or low-impact configuration drift. | Routine (`< 90 Days`) |
| **INFORMATIONAL** | Architectural hardening opportunities, dead code, defense-in-depth recommendations without a direct exploit path. | Backlog / Next Cycle |

### 3.2 Mandatory Contextual Severity Adjustment Rules
Base vulnerability severity MUST be calibrated to the actual deployment architecture and preconditions:
1. **Local-Only Desktop Utility Adjustment:** Reduce unauthenticated network-assumption severities by **1 tier** when a component binds strictly to localhost (`127.0.0.1` authenticated) or operates offline without remote ingestion, UNLESS untrusted shared files/URIs trigger arbitrary execution.
2. **Internal-Only / VPN-Gated Intranet Adjustment:** Reduce internet-exposed network severity by **1 tier** only if strong network segmentation AND secondary authentication protect access; keep **HIGH/CRITICAL** if accessible to any compromised employee workstation on a flat LAN.
3. **Air-Gapped Environment Adjustment:** Demote purely internet-vector exposure findings to **LOW / INFORMATIONAL**, while elevating physical media, supply-chain attestation, and covert channel containment deviations by **+1 tier**.
4. **Multi-Tenant SaaS & Tier-0 / Safety-Critical Escalation:** Elevate cross-tenant authorization gaps (`IDOR`/`BOLA`, RLS bleed, KMS/IAM confused deputy), Tier-0 identity control-plane weaknesses, and ICS/vehicle safety-bus flaws by **+1 tier** (up to **CRITICAL**).

---

## 4. HIGH-LEVEL TAXONOMY CAPPING RULE

To keep executive summaries and triage tables clear, uniform, and signal-focused:
- Assign **at most 2 to 3 high-level parent weakness classes or tactics** per finding (for example: `Injection`, `Broken Access Control`, `Cryptographic Failure`, `Privilege Escalation`, `Credential Access`, `Supply Chain Compromise`, `Outdated / Unsupported Component`, `Known Vulnerable Component`, `Memory Corruption`, `Insecure Configuration`, `State Desynchronization`, `Information Disclosure`, `Denial of Service`, `Privacy Violation`).
- Never claim a library/runtime is "latest" or vulnerable to a specific CVE from memory—verify deterministically via `scripts/check_versions_eol.py`, local offline advisory DBs, native CLI tools, or explicit `--allow-online` public metadata queries (otherwise mark `needs_validation`).
- Avoid sprawling sub-technique ID chains, exhaustive OS event-ID listings, or exact CVSS mathematical vector strings inside findings or tables.

---

## 5. EVIDENCE COLLECTION, REDACTION & STORAGE STANDARDS

- **Credential Redaction Mandate:** Immediately redact any discovered live API keys, private keys, JWT signatures, database passwords, or raw PII/PHI before persisting evidence into audit reports (retain only prefix/suffix length markers such as `AKIA************9Q` + exact file path and line number).
- **Exact Code Traceability:** Include file paths, line numbers, affected symbol names, and concise `< 15`-line vulnerable snippet + hardened replacement diff examples.
- **Chain-of-Custody & Executive PDF Compilation:** Save final Markdown audit reports directly in the audited project's root or designated output folder (`{ProjectName}_Security_Audit_Report_YYYY-MM-DD.md`), and compile to branded A4 PDF using `python scripts/generate_pdf_report.py --target-dir "<target>" --input-file "<markdown-report>"` (`<ProjectName>_Security_Audit_Report_YYYY-MM-DD_HH-mm-ss.pdf`).

---

## 6. NON-DESTRUCTIVE TESTING & AUDIT GUARDRAILS

AI audit agents MUST operate strictly within non-destructive, read-only boundaries:
1. **Zero Data Mutation / Destruction:** Never execute `DROP`, `TRUNCATE`, `UPDATE`, `DELETE`, production write requests, state-changing webhooks, or file-overwriting checks against live targets.
2. **Zero Exploitation Payloads:** Do not synthesize, store, or transmit weaponized payloads, reverse shells, ransomware simulations, crash inputs, brute-force password sprays, or denial-of-service floods.
3. **Read-Only Verification Primitives:** Confirm vulnerabilities via static source taint tracing, dependency/SBOM manifests, read-only configuration inspection (`sshd -T`, `kubectl get`, `aws describe-*`, `Get-ADUser`), safe header/TLS handshakes, and authorization boundary code audits.
4. **Lockout & Rate Preservation:** Never run high-rate automated scanners against fragile production APIs, AD Domain Controllers, or OT/ICS safety networks without explicit maintenance windows and throttling.
5. **Zero Outbound Telemetry & Data-Exfiltration Prohibition:** During any codebase or private-target audit, **NEVER transmit source code, audit artifacts, discovered secrets, or scan metrics to external third-party servers**. Enforce strictly offline flags (`SEMGREP_SEND_METRICS=off` + `--metrics=off --offline`, `trufflehog --no-verification` or local `gitleaks`, SkillSpector `--no-llm`, `--skip-db-update`), ban `--config auto` / remote SaaS uploads / unapproved external API probes (`gh api`, remote Firebase endpoints), and mark unobservable remote settings `needs_validation`.
