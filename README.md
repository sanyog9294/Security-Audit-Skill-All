# SECURITY AUDIT SKILL ALL (v3.0) — UNIVERSAL MULTI-AGENT PLUGIN
### Cross-Harness AI Agent Plugin & Exhaustive Security Audit Suite (Antigravity, Codex, OpenCode, Claude Code, Cursor & Gemini CLI)

[![CI](https://github.com/sanyog9294/Security-Audit-Skill-All/actions/workflows/ci.yml/badge.svg)](https://github.com/sanyog9294/Security-Audit-Skill-All/actions/workflows/ci.yml)
[![Version](https://img.shields.io/badge/version-3.0.3-0F766E.svg)](CHANGELOG.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/runtime%20deps-0-success.svg)](docs/ARCHITECTURE.md)

**Version:** `3.0.3` | **Updated:** November 2026 | **Invoke:** `/security-audit-skill-all`

[Quick Install](#1-quick-install--invocation-security-audit-skill-all) · [Architecture](docs/ARCHITECTURE.md) · [Module Inventory](#3-complete-audit-module-inventory-31-suite-files--installmd-data-validators--scripts) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [Security Policy](SECURITY.md)

---

## 1. QUICK INSTALL & INVOCATION (`/security-audit-skill-all`)

This repository is packaged as a **universal, multi-harness AI agent plugin** compatible with **Google Antigravity**, **OpenAI Codex**, **OpenCode**, **Claude Code**, **Cursor**, **Gemini CLI**, and **`npx skills`**.

- **Windows (PowerShell):** `.\install.ps1` (auto-detects installed agents; pass `-Target all`, `-Copy`, or `-DryRun`)
- **macOS / Linux:** `bash install.sh` (pass `--target all`, `--copy`, or `--dry-run`)
- **Detailed Setup & GitHub Marketplace Options:** See [`INSTALL.md`](INSTALL.md)

After installing and reloading your AI agent session, run `/security-audit-skill-all <target>` (or `$security-audit-skill-all` in Codex) from any project folder.

---

## 2. ARCHITECTURE & MULTI-HARNESS PLUGIN LAYOUT

```mermaid
flowchart TD
    S["SKILL.md / skills/security-audit-skill-all/SKILL.md
    Orchestrator, Operating Modes & 6-Stage Engine (/security-audit-skill-all)"] --> M["AUDIT-CORE-METHODOLOGY.md
    Finding IDs, Verdict Machine, Severity Caps, Non-Destructive Rules"]
    S --> RECON["AUDIT-RECONNAISSANCE-AND-LEDGER.md & AUDIT-HUNTING-AND-VALIDATION.md
    4-Track Recon, RFC 3986 Coverage Ledger, Critic Waves & Fresh Verifiers"]
    S --> THM["AUDIT-THREAT-MODELING-AND-ARCHITECTURE.md & AUDIT-DIFFERENTIAL-AND-VARIANT-ANALYSIS.md
    STRIDE DFDs, Sharp Edges, Dimensional, Differential PR & Offline Variant SAST"]
    S --> CAT["Universal_Cybersecurity_Attack_Encyclopedia.md
    28 Domains + Addenda | 532 Cataloged Entries | §19 Discovery"]
    S --> XREF["CROSS-REFERENCE-MATRIX.md"]

    S --> LANG["Multi-Language White-Box Suite
    - LANGUAGE-GREP-PATTERNS.md
    - AUDIT-FRONTEND-LANGUAGES-AND-FRAMEWORKS.md
    - AUDIT-BACKEND-AND-SYSTEMS-LANGUAGES.md
    - AUDIT-DOTNET-AND-MANAGED-CODE.md"]

    S --> DOM["16 Domain Audit Modules
    Web | OS/SSH | Cloud/K8s | Crypto | Desktop | AD/IAM
    AI/LLM/MCP | Supply Chain | DB/Isolation/RPC | Availability (AVA)
    Web3 | Mobile/IoT | ICS/Vehicles | Telecom/RF | Hardware | Air-Gap"]

    LANG --> VAL["validators/ (.cjs & report-schema.json)
    + REPORT-TEMPLATE.md -> Markdown & PDF Report (scripts/generate_pdf_report.py)"]
    DOM --> VAL
```

### Native Plugin Integration & Tooling Files
- **Antigravity:** `plugin.json`, `assets/logo.svg`, `skills/security-audit-skill-all/SKILL.md`, `agents/security-auditor.md`, `rules/AGENTS.md`
- **OpenAI Codex:** `.codex-plugin/plugin.json`, `.agents/plugins/marketplace.json`, `.codex/prompts/security-audit-skill-all.md`
- **OpenCode:** `.opencode/commands/security-audit-skill-all.md`, `.opencode/plugin.js`, `.opencode/INSTALL.md`, `package.json`, `index.js`
- **Claude Code / Cursor / Gemini CLI:** `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, `commands/security-audit-skill-all.md`, `.gemini/commands/security-audit-skill-all.toml`
- **Executable Validators, EOL Baseline & Tooling:** `validators/report-schema.json`, `validators/validate-coverage-ledger.cjs`, `validators/validate-findings.cjs`, `data/eol-baseline.json`, `scripts/check_versions_eol.py`, `scripts/generate_pdf_report.py`

---

## 3. COMPLETE AUDIT MODULE INVENTORY (31 SUITE FILES + INSTALL.MD, DATA, VALIDATORS & SCRIPTS)

| File | Category | Coverage Summary |
| :--- | :--- | :--- |
| [`SKILL.md`](SKILL.md) | Orchestrator | Entry point (`name: security-audit-skill-all`), operating modes, 6-stage engine & routing |
| [`README.md`](README.md) | Documentation | Architecture, quick-start install, full suite inventory |
| [`INSTALL.md`](INSTALL.md) | Setup Guide | Windows/macOS/Linux installers, GitHub marketplace & CLI commands |
| [`AUDIT-CORE-METHODOLOGY.md`](AUDIT-CORE-METHODOLOGY.md) | Governance | Evidence rules, zero-telemetry mandate, verdict state machine, `{PROJECT}-{DOMAIN}-{SEQ}` IDs, severity caps, safety rules |
| [`AUDIT-RECONNAISSANCE-AND-LEDGER.md`](AUDIT-RECONNAISSANCE-AND-LEDGER.md) | Orchestration | 4-track recon, `architecture.md`, RFC 3986 `coverage-ledger.json`, profiles (`quick`/`standard`/`deep`/`scoped`), budget & prior-run delta rules |
| [`AUDIT-HUNTING-AND-VALIDATION.md`](AUDIT-HUNTING-AND-VALIDATION.md) | Verification | OS sandbox isolation, `scratch/`->`artifacts/` promotion, 9-part hunter prompt, Wildcard/Feature-Abuse/Chain classes, critic waves & verifier separation |
| [`AUDIT-THREAT-MODELING-AND-ARCHITECTURE.md`](AUDIT-THREAT-MODELING-AND-ARCHITECTURE.md) | Architecture / Design | Code-first STRIDE/LINDDUN DFDs, assumption dossiers, Spec-to-Code compliance, Sharp Edges & Dimensional `[PRECISION]{UNIT}` analysis |
| [`AUDIT-DIFFERENTIAL-AND-VARIANT-ANALYSIS.md`](AUDIT-DIFFERENTIAL-AND-VARIANT-ANALYSIS.md) | Diff / Variant / SAST | Git PR/commit differential security review, incomplete-patch regression hunt, strictly offline Semgrep/CodeQL variant analysis & `fp-check` |
| [`REPORT-TEMPLATE.md`](REPORT-TEMPLATE.md) | Reporting | Standardized executive/technical Markdown skeleton, separated `needs_validation` section & PDF spec |
| [`CROSS-REFERENCE-MATRIX.md`](CROSS-REFERENCE-MATRIX.md) | Traceability | Maps Domains 1–28 + Addenda (`532` entries) and 40+ languages/frameworks to audit modules |
| [`Universal_Cybersecurity_Attack_Encyclopedia.md`](Universal_Cybersecurity_Attack_Encyclopedia.md) | Catalog | Master index (28 Domains + Addenda, 532 entries) + §19 Continuous Discovery Methodology |
| [`LANGUAGE-GREP-PATTERNS.md`](LANGUAGE-GREP-PATTERNS.md) | Source Audit | Universal secrets scan + fast per-language regex sink cheat sheet |
| [`AUDIT-FRONTEND-LANGUAGES-AND-FRAMEWORKS.md`](AUDIT-FRONTEND-LANGUAGES-AND-FRAMEWORKS.md) | Languages | JS, TS, React/Next/Remix, Angular, Vue/Nuxt, Svelte, Solid/Qwik/Astro/HTMX/Alpine/Lit, HTML/CSS/SVG, WASM, Extensions, Hybrid UIs |
| [`AUDIT-BACKEND-AND-SYSTEMS-LANGUAGES.md`](AUDIT-BACKEND-AND-SYSTEMS-LANGUAGES.md) | Languages | Python, Node/Deno/Bun, Java/Kotlin/Scala/Groovy/Clojure, .NET, Go, Rust, C/C++, Zig/Nim/Crystal/Ada/COBOL, PHP, Ruby, Elixir/Erlang, Perl/Haskell/OCaml/Lua/R/Julia/CFML/Swift/Dart, Shells, Smart Contracts & SQL Engines |
| [`AUDIT-DOTNET-AND-MANAGED-CODE.md`](AUDIT-DOTNET-AND-MANAGED-CODE.md) | Languages / Desktop | C#, F#, VB.NET, WinForms, WPF, WebView2, Blazor, ASP.NET Core, EF Core, DPAPI |
| [`AUDIT-WEB-APPLICATIONS.md`](AUDIT-WEB-APPLICATIONS.md) | Domain | HTTP headers, SQLi/SSTI/XXE, IDOR/OAuth/JWT/SAML, GraphQL/gRPC/WebSocket, HTTP Smuggling, Races, CSP/CORS |
| [`AUDIT-OPERATING-SYSTEMS-AND-SERVERS.md`](AUDIT-OPERATING-SYSTEMS-AND-SERVERS.md) | Domain | Linux, Windows, macOS, BSD, SSH Port 22, Cloud IMDSv2, Container Hosts, Firewalls |
| [`AUDIT-CLOUD-NATIVE-AND-KUBERNETES.md`](AUDIT-CLOUD-NATIVE-AND-KUBERNETES.md) | Domain | AWS/GCP/Azure IAM & Storage, Kubernetes RBAC/PSS/NetworkPolicy/etcd, Service Mesh, Serverless, IaC |
| [`AUDIT-CRYPTOGRAPHY-AND-PKI.md`](AUDIT-CRYPTOGRAPHY-AND-PKI.md) | Domain | TLS, X.509 PKI, Password Hashing, AEAD/Nonces, CSPRNGs, Constant-Time checks, PQC Readiness |
| [`AUDIT-DESKTOP-AND-BINARIES.md`](AUDIT-DESKTOP-AND-BINARIES.md) | Domain | ELF/PE/Mach-O hardening, Memory Safety, Electron/Tauri, DLL Hijacking, COM, Code Signing, Installers |
| [`AUDIT-ACTIVE-DIRECTORY-AND-IDENTITY.md`](AUDIT-ACTIVE-DIRECTORY-AND-IDENTITY.md) | Domain | Kerberos, NTLM/Channel Binding, AD CS (ESC1–13), GPO/ACLs, LAPS, Entra ID / Okta |
| [`AUDIT-AI-LLM-AND-DATA-SYSTEMS.md`](AUDIT-AI-LLM-AND-DATA-SYSTEMS.md) | Domain | OWASP LLM Top 10, Prompt/Context Separation, RAG Isolation, MCP & Agent Tool Boundaries |
| [`AUDIT-SUPPLY-CHAIN-AND-DEVOPS.md`](AUDIT-SUPPLY-CHAIN-AND-DEVOPS.md) | Domain | Package Registries, SCA/SBOM, SLSA/Cosign, GitHub Actions/GitLab/Jenkins, Containers, Terraform |
| [`AUDIT-DEPENDENCY-RUNTIME-AND-EOL.md`](AUDIT-DEPENDENCY-RUNTIME-AND-EOL.md) | Domain | Runtime/Framework Currency, `npm`/`NuGet`/`PyPI`/`Go`/`Cargo`/`Maven`/`Composer`, Host OS Packages, EOL & CVE Triage |
| [`AUDIT-DATABASES-MESSAGING-AND-PRIVACY.md`](AUDIT-DATABASES-MESSAGING-AND-PRIVACY.md) | Domain | SQL Engines, NoSQL/Redis, Elastic/Vector DBs, Tenant Isolation/Lifecycle, RPC/Kafka/RabbitMQ, GDPR/HIPAA Privacy |
| [`AUDIT-RESOURCE-EXHAUSTION-AND-AVAILABILITY.md`](AUDIT-RESOURCE-EXHAUSTION-AND-AVAILABILITY.md) | Domain | ReDoS/Decompression/Cardinality Amplification, Leaks, Detached Work, Quotas, Retry Storms & Poison Queues |
| [`AUDIT-BLOCKCHAIN-AND-SMART-CONTRACTS.md`](AUDIT-BLOCKCHAIN-AND-SMART-CONTRACTS.md) | Domain | Solidity/Vyper, Solana Anchor, Move, Cairo, DeFi Oracles, Bridges, Governance & Web3 Wallets |
| [`AUDIT-MOBILE-AND-EMBEDDED-IOT.md`](AUDIT-MOBILE-AND-EMBEDDED-IOT.md) | Domain | Android APK, iOS Mach-O/ATS/Keychain, Flutter/MAUI, IoT UART/JTAG/OTA/MQTT/CoAP/BLE |
| [`AUDIT-ICS-SCADA-AND-VEHICLES.md`](AUDIT-ICS-SCADA-AND-VEHICLES.md) | Domain | Modbus, DNP3, S7, OPC UA, Purdue OT Zones, Automotive CAN/SecOC/UDS/EVSE, Avionics & Maritime |
| [`AUDIT-TELECOM-RF-AND-NETWORKS.md`](AUDIT-TELECOM-RF-AND-NETWORKS.md) | Domain | SS7/Diameter/GTP, 5G SA/SUCI, Wi-Fi WPA3/PMF, BLE/Zigbee/LoRaWAN, L2/L3 BGP/RPKI/DNSSEC |
| [`AUDIT-HARDWARE-FIRMWARE-AND-CHIPS.md`](AUDIT-HARDWARE-FIRMWARE-AND-CHIPS.md) | Domain | UEFI Secure Boot/DBX, TPM 2.0, Speculative Mitigations, Debug Ports/IOMMU, Side-Channels & Faults |
| [`AUDIT-EXOTIC-AND-AIRGAP-CHANNELS.md`](AUDIT-EXOTIC-AND-AIRGAP-CHANNELS.md) | Domain | Air-Gap Zones, Data Diodes, Acoustic/Thermal/TEMPEST EM/Optical Isolation, USB Locks & Attestation |

---

## 4. GOVERNANCE, TESTING & AUTHORIZED USE

- **Architecture & Threat Model:** [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- **Contributing & Test Verification:** [CONTRIBUTING.md](CONTRIBUTING.md) (`npm test`)
- **Release History:** [CHANGELOG.md](CHANGELOG.md)
- **Security Policy & Vulnerability Disclosure:** [SECURITY.md](SECURITY.md)
- **License:** [MIT License](LICENSE)

This plugin suite is designed strictly for **authorized defensive security auditing, source code review, hardening verification, and compliance posture assessment**. All agents executing these instructions must remain non-destructive, avoid unauthorized access, redact discovered credentials, and obtain explicit authorization before inspecting external systems.
