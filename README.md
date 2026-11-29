<div align="center">

<img src="assets/logo.svg" width="108" height="108" alt="Security Audit Skill All Logo" />

# Security Audit Skill All

**Universal Multi-Harness AI Security Audit Plugin & 28-Domain Defensive Harness**

[![CI](https://github.com/sanyog9294/Security-Audit-Skill-All/actions/workflows/ci.yml/badge.svg)](https://github.com/sanyog9294/Security-Audit-Skill-All/actions/workflows/ci.yml)
[![Version](https://img.shields.io/badge/version-3.0.3-0F766E?style=flat-square)](CHANGELOG.md)
[![Domains](https://img.shields.io/badge/domains-28-1E3A8A?style=flat-square)](Universal_Cybersecurity_Attack_Encyclopedia.md)
[![Catalog](https://img.shields.io/badge/catalog%20entries-532-0F766E?style=flat-square)](CROSS-REFERENCE-MATRIX.md)
[![Zero Runtime Deps](https://img.shields.io/badge/runtime%20deps-0-16A34A?style=flat-square)](docs/ARCHITECTURE.md)
[![License: MIT](https://img.shields.io/badge/license-MIT-2563EB?style=flat-square)](LICENSE)

*One zero-dependency repository powering deterministic, non-destructive security audits across **Google Antigravity**, **OpenAI Codex**, **OpenCode**, **Claude Code**, **Cursor**, and **Gemini CLI**.*

[Quick Install](#-1-quick-install) · [Supported Harnesses](#-2-supported-ai-harnesses) · [Architecture](#-3-six-stage-audit-architecture) · [Tooling & Tests](#-4-executable-tooling--verification) · [Module Inventory](#-5-complete-suite-inventory) · [Security Policy](SECURITY.md)

<br />

<img src="assets/social-preview.jpg" width="840" alt="Security-Audit-Skill-All Banner — Universal Cross-Agent Security Audit Suite" />

</div>

---

## Why Security-Audit-Skill-All?

| Pillar | What It Guarantees |
| :--- | :--- |
| **Zero External Dependencies** | Pure Node.js (`>= 22`) and Python (`>= 3.12`) standard libraries — zero `npm` or `PyPI` runtime packages for air-gapped & sandboxed environments. |
| **Offline-First & Zero Telemetry** | Local EOL/CVE baseline ([`data/eol-baseline.json`](data/eol-baseline.json)), private-package filtering (`PRIVATE_PKG_PATTERNS`), zero `--config auto` or SaaS uploads. |
| **Adversarial Verification** | Hunters never grade their own findings; fresh verifiers classify `confirmed`, `needs_validation` *(no severity)*, or `rejected` backed by exact file/line evidence. |
| **Machine-Validated Output** | Deterministic JSON schemas enforced by [`validators/`](validators/report-schema.json), populating Markdown reports + executive A4 PDFs. |

---

## 1. Quick Install

Clone and run the cross-platform installer once to wire all detected AI harnesses safely (using directory junctions/symlinks or standalone filtered copies):

<table>
<tr>
<th>Windows (PowerShell)</th>
<th>macOS / Linux / WSL (Bash)</th>
</tr>
<tr>
<td>

```powershell
git clone https://github.com/sanyog9294/Security-Audit-Skill-All.git
cd Security-Audit-Skill-All
.\install.ps1                # Auto-detect installed agents
.\install.ps1 -Target all    # Pre-install for every harness
.\install.ps1 -Copy          # Standalone copy mode
```

</td>
<td>

```bash
git clone https://github.com/sanyog9294/Security-Audit-Skill-All.git
cd Security-Audit-Skill-All
bash install.sh              # Auto-detect installed agents
bash install.sh --target all # Pre-install for every harness
bash install.sh --copy       # Standalone copy mode
```

</td>
</tr>
</table>

> **More installation options:** GitHub `npx skills`, OpenCode `opencode.jsonc`, Claude Code marketplace, and `--dry-run` / uninstall instructions are covered in [`INSTALL.md`](INSTALL.md).

---

## 2. Supported AI Harnesses

Reload your AI agent session after installing, then invoke `/security-audit-skill-all` from any project workspace:

| Harness | Discovery & Manifests Included | Invocation |
| :--- | :--- | :--- |
| **Google Antigravity** | [`plugin.json`](plugin.json), [`skills/security-audit-skill-all/SKILL.md`](skills/security-audit-skill-all/SKILL.md), [`agents/security-auditor.md`](agents/security-auditor.md), [`rules/AGENTS.md`](rules/AGENTS.md) | `/security-audit-skill-all <target>` |
| **OpenAI Codex** | [`.codex-plugin/plugin.json`](.codex-plugin/plugin.json), [`.agents/plugins/marketplace.json`](.agents/plugins/marketplace.json), [`.codex/prompts/security-audit-skill-all.md`](.codex/prompts/security-audit-skill-all.md) | `$security-audit-skill-all` or `/prompts:security-audit-skill-all <target>` |
| **OpenCode** | [`.opencode/commands/security-audit-skill-all.md`](.opencode/commands/security-audit-skill-all.md), [`.opencode/plugin.js`](.opencode/plugin.js), [`package.json`](package.json) | `/security-audit-skill-all <target>` |
| **Claude Code** | [`.claude-plugin/plugin.json`](.claude-plugin/plugin.json), [`.claude-plugin/marketplace.json`](.claude-plugin/marketplace.json), [`commands/security-audit-skill-all.md`](commands/security-audit-skill-all.md) | `/security-audit-skill-all <target>` |
| **Gemini CLI** | [`.gemini/commands/security-audit-skill-all.toml`](.gemini/commands/security-audit-skill-all.toml) + [`SKILL.md`](SKILL.md) | `/security-audit-skill-all <target>` |
| **Cursor / Generic Agent Skills** | [`skills/security-audit-skill-all/SKILL.md`](skills/security-audit-skill-all/SKILL.md), `~/.agents/skills/` | `/security-audit-skill-all` |

---

## 3. Six-Stage Audit Architecture

```mermaid
flowchart TD
    S["SKILL.md — Master Orchestrator & 6-Stage Engine"] --> M["AUDIT-CORE-METHODOLOGY.md<br/>Verdicts · Severity Caps · Zero-Telemetry Rules"]
    S --> RECON["RECONNAISSANCE & HUNTING<br/>4-Track Recon · RFC 3986 Coverage Ledger · Critic Waves"]
    S --> THM["ARCHITECTURE & DIFFERENTIAL<br/>STRIDE DFDs · Sharp Edges · Offline Variant SAST"]
    S --> CAT["Universal_Cybersecurity_Attack_Encyclopedia.md<br/>28 Domains + Addenda · 532 Entries · Cross-Reference Matrix"]

    S --> LANG["Multi-Language White-Box Suite<br/>Frontend · Backend/Systems · .NET · Grep Patterns"]
    S --> DOM["17 Specialized Domain Modules<br/>Web · OS/SSH · Cloud/K8s · Crypto · Desktop · AD/IAM · AI/MCP<br/>Supply Chain · Deps/EOL · DB/Privacy · Availability · Web3 · Mobile/IoT · ICS · RF · Hardware · Air-Gap"]

    LANG --> VAL["validators/*.cjs + report-schema.json"]
    DOM --> VAL
    VAL --> OUT["REPORT-TEMPLATE.md → Markdown & Executive A4 PDF"]
```

For deep design details, trust boundaries, and installer containment guarantees, see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## 4. Executable Tooling & Verification

| Tool / Script | Purpose | Security Hardening Built In |
| :--- | :--- | :--- |
| [`scripts/check_versions_eol.py`](scripts/check_versions_eol.py) | Extracts polyglot manifests, Docker/CI runtimes & host OS against [`data/eol-baseline.json`](data/eol-baseline.json) | `_safe_which()` excludes CWD/target `PATH`; `PRIVATE_PKG_PATTERNS` blocks internal package egress; `10 MiB` file cap; offline by default |
| [`scripts/generate_pdf_report.py`](scripts/generate_pdf_report.py) | Compiles audit Markdown into an A4 PDF via headless Chromium/Edge | Rejects `javascript:`, UNC, & `file://///` links; hardened browser `PATH` resolution; multi-page pagination CSS |
| [`validators/validate-findings.cjs`](validators/validate-findings.cjs) | Validates structured `findings.json` output & severity caps | Strict `report-schema.json` checks, `WeakSet` cyclic schema guard, `O_NOFOLLOW \| O_NONBLOCK` FIFO/symlink rejection |
| [`validators/validate-coverage-ledger.cjs`](validators/validate-coverage-ledger.cjs) | Validates deterministic RFC 3986 `coverage-ledger.json` completeness | Text preflight limits, canonical ID collision & sorting checks, safe path enforcement |

### Run Automated Tests Locally

```bash
npm test
# Runs Node.js validator suites + Python EOL & suite-integrity tests
```

---

## 5. Complete Suite Inventory

<details open>
<summary><strong>Orchestration, Governance & Language Suites (15 Core Files)</strong></summary>

| File | Category | Coverage Summary |
| :--- | :--- | :--- |
| [`SKILL.md`](SKILL.md) | Orchestrator | Entry point (`name: security-audit-skill-all`), operating modes, 6-stage engine & routing |
| [`INSTALL.md`](INSTALL.md) | Setup Guide | Windows/macOS/Linux installers, GitHub marketplace & CLI commands |
| [`AUDIT-CORE-METHODOLOGY.md`](AUDIT-CORE-METHODOLOGY.md) | Governance | Evidence rules, zero-telemetry mandate, verdict state machine, `{PROJECT}-{DOMAIN}-{SEQ}` IDs, severity caps, safety rules |
| [`AUDIT-RECONNAISSANCE-AND-LEDGER.md`](AUDIT-RECONNAISSANCE-AND-LEDGER.md) | Orchestration | 4-track recon, `architecture.md`, RFC 3986 `coverage-ledger.json`, profiles (`quick`/`standard`/`deep`/`scoped`), budget & prior-run delta rules |
| [`AUDIT-HUNTING-AND-VALIDATION.md`](AUDIT-HUNTING-AND-VALIDATION.md) | Verification | OS sandbox isolation, `scratch/` -> `artifacts/` promotion, 9-part hunter prompt, Wildcard/Feature-Abuse/Chain classes, critic waves & verifier separation |
| [`AUDIT-THREAT-MODELING-AND-ARCHITECTURE.md`](AUDIT-THREAT-MODELING-AND-ARCHITECTURE.md) | Architecture / Design | Code-first STRIDE/LINDDUN DFDs, assumption dossiers, Spec-to-Code compliance, Sharp Edges & Dimensional `[PRECISION]{UNIT}` analysis |
| [`AUDIT-DIFFERENTIAL-AND-VARIANT-ANALYSIS.md`](AUDIT-DIFFERENTIAL-AND-VARIANT-ANALYSIS.md) | Diff / Variant / SAST | Git PR/commit differential security review, incomplete-patch regression hunt, strictly offline Semgrep/CodeQL variant analysis & `fp-check` |
| [`REPORT-TEMPLATE.md`](REPORT-TEMPLATE.md) | Reporting | Standardized executive/technical Markdown skeleton, separated `needs_validation` section & PDF spec |
| [`CROSS-REFERENCE-MATRIX.md`](CROSS-REFERENCE-MATRIX.md) | Traceability | Maps Domains 1–28 + Addenda (`532` entries) and 40+ languages/frameworks to audit modules |
| [`Universal_Cybersecurity_Attack_Encyclopedia.md`](Universal_Cybersecurity_Attack_Encyclopedia.md) | Catalog | Master index (28 Domains + Addenda, 532 entries) + §19 Continuous Discovery Methodology |
| [`LANGUAGE-GREP-PATTERNS.md`](LANGUAGE-GREP-PATTERNS.md) | Source Audit | Universal secrets scan + fast per-language regex sink cheat sheet |
| [`AUDIT-FRONTEND-LANGUAGES-AND-FRAMEWORKS.md`](AUDIT-FRONTEND-LANGUAGES-AND-FRAMEWORKS.md) | Languages | JS, TS, React/Next/Remix, Angular, Vue/Nuxt, Svelte, Solid/Qwik/Astro/HTMX/Alpine/Lit, HTML/CSS/SVG, WASM, Extensions, Hybrid UIs |
| [`AUDIT-BACKEND-AND-SYSTEMS-LANGUAGES.md`](AUDIT-BACKEND-AND-SYSTEMS-LANGUAGES.md) | Languages | Python, Node/Deno/Bun, Java/Kotlin/Scala/Groovy/Clojure, .NET, Go, Rust, C/C++, Zig/Nim/Crystal/Ada/COBOL, PHP, Ruby, Elixir/Erlang, Swift/Dart, Shells & SQL Engines |
| [`AUDIT-DOTNET-AND-MANAGED-CODE.md`](AUDIT-DOTNET-AND-MANAGED-CODE.md) | Languages / Desktop | C#, F#, VB.NET, WinForms, WPF, WebView2, Blazor, ASP.NET Core, EF Core, DPAPI |
| [`README.md`](README.md) | Documentation | Project overview, quick install, architecture & suite catalog |

</details>

<details>
<summary><strong>17 Specialized Security Domain Modules (Click to Expand)</strong></summary>

| File | Coverage Summary |
| :--- | :--- |
| [`AUDIT-WEB-APPLICATIONS.md`](AUDIT-WEB-APPLICATIONS.md) | HTTP headers, SQLi/SSTI/XXE, IDOR/OAuth/JWT/SAML, GraphQL/gRPC/WebSocket, HTTP Smuggling, Races, CSP/CORS |
| [`AUDIT-OPERATING-SYSTEMS-AND-SERVERS.md`](AUDIT-OPERATING-SYSTEMS-AND-SERVERS.md) | Linux, Windows, macOS, BSD, SSH Port 22, Cloud IMDSv2, Container Hosts, Firewalls |
| [`AUDIT-CLOUD-NATIVE-AND-KUBERNETES.md`](AUDIT-CLOUD-NATIVE-AND-KUBERNETES.md) | AWS/GCP/Azure IAM & Storage, Kubernetes RBAC/PSS/NetworkPolicy/etcd, Service Mesh, Serverless, IaC |
| [`AUDIT-CRYPTOGRAPHY-AND-PKI.md`](AUDIT-CRYPTOGRAPHY-AND-PKI.md) | TLS, X.509 PKI, Password Hashing, AEAD/Nonces, CSPRNGs, Constant-Time checks, PQC Readiness |
| [`AUDIT-DESKTOP-AND-BINARIES.md`](AUDIT-DESKTOP-AND-BINARIES.md) | ELF/PE/Mach-O hardening, Memory Safety, Electron/Tauri, DLL Hijacking, COM, Code Signing, Installers |
| [`AUDIT-ACTIVE-DIRECTORY-AND-IDENTITY.md`](AUDIT-ACTIVE-DIRECTORY-AND-IDENTITY.md) | Kerberos, NTLM/Channel Binding, AD CS (ESC1–13), GPO/ACLs, LAPS, Entra ID / Okta |
| [`AUDIT-AI-LLM-AND-DATA-SYSTEMS.md`](AUDIT-AI-LLM-AND-DATA-SYSTEMS.md) | OWASP LLM Top 10, Prompt/Context Separation, RAG Isolation, MCP & Agent Tool Boundaries |
| [`AUDIT-SUPPLY-CHAIN-AND-DEVOPS.md`](AUDIT-SUPPLY-CHAIN-AND-DEVOPS.md) | Package Registries, SCA/SBOM, SLSA/Cosign, GitHub Actions/GitLab/Jenkins, Containers, Terraform |
| [`AUDIT-DEPENDENCY-RUNTIME-AND-EOL.md`](AUDIT-DEPENDENCY-RUNTIME-AND-EOL.md) | Runtime/Framework Currency, `npm`/`NuGet`/`PyPI`/`Go`/`Cargo`/`Maven`/`Composer`, Host OS Packages, EOL & CVE Triage |
| [`AUDIT-DATABASES-MESSAGING-AND-PRIVACY.md`](AUDIT-DATABASES-MESSAGING-AND-PRIVACY.md) | SQL Engines, NoSQL/Redis, Elastic/Vector DBs, Tenant Isolation/Lifecycle, RPC/Kafka/RabbitMQ, GDPR/HIPAA Privacy |
| [`AUDIT-RESOURCE-EXHAUSTION-AND-AVAILABILITY.md`](AUDIT-RESOURCE-EXHAUSTION-AND-AVAILABILITY.md) | ReDoS/Decompression/Cardinality Amplification, Leaks, Detached Work, Quotas, Retry Storms & Poison Queues |
| [`AUDIT-BLOCKCHAIN-AND-SMART-CONTRACTS.md`](AUDIT-BLOCKCHAIN-AND-SMART-CONTRACTS.md) | Solidity/Vyper, Solana Anchor, Move, Cairo, DeFi Oracles, Bridges, Governance & Web3 Wallets |
| [`AUDIT-MOBILE-AND-EMBEDDED-IOT.md`](AUDIT-MOBILE-AND-EMBEDDED-IOT.md) | Android APK, iOS Mach-O/ATS/Keychain, Flutter/MAUI, IoT UART/JTAG/OTA/MQTT/CoAP/BLE |
| [`AUDIT-ICS-SCADA-AND-VEHICLES.md`](AUDIT-ICS-SCADA-AND-VEHICLES.md) | Modbus, DNP3, S7, OPC UA, Purdue OT Zones, Automotive CAN/SecOC/UDS/EVSE, Avionics & Maritime |
| [`AUDIT-TELECOM-RF-AND-NETWORKS.md`](AUDIT-TELECOM-RF-AND-NETWORKS.md) | SS7/Diameter/GTP, 5G SA/SUCI, Wi-Fi WPA3/PMF, BLE/Zigbee/LoRaWAN, L2/L3 BGP/RPKI/DNSSEC |
| [`AUDIT-HARDWARE-FIRMWARE-AND-CHIPS.md`](AUDIT-HARDWARE-FIRMWARE-AND-CHIPS.md) | UEFI Secure Boot/DBX, TPM 2.0, Speculative Mitigations, Debug Ports/IOMMU, Side-Channels & Faults |
| [`AUDIT-EXOTIC-AND-AIRGAP-CHANNELS.md`](AUDIT-EXOTIC-AND-AIRGAP-CHANNELS.md) | Air-Gap Zones, Data Diodes, Acoustic/Thermal/TEMPEST EM/Optical Isolation, USB Locks & Attestation |

</details>

---

## 6. Governance, Contributing & Authorized Use

- **Architecture & Threat Model:** [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- **Contributing Guide:** [`CONTRIBUTING.md`](CONTRIBUTING.md)
- **Release Changelog:** [`CHANGELOG.md`](CHANGELOG.md)
- **Security Policy:** [`SECURITY.md`](SECURITY.md)
- **License:** [MIT License](LICENSE)

> **Authorized Defensive Use Only:** This plugin suite is built strictly for authorized defensive security auditing, source code review, hardening verification, and compliance posture assessment. All agents executing these instructions must remain non-destructive, redact discovered credentials, and never inspect external systems without explicit authorization.
