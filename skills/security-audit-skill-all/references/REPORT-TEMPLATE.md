# STANDARDIZED SECURITY AUDIT REPORT TEMPLATE
### AI Agent Report Skeleton & Generation Instructions (`REPORT-TEMPLATE.md`)

> **Instructions for AI Audit Agents:** When entering **Phase 6 (Reporting)** of [`SKILL.md`](../SKILL.md), use the exact Markdown skeleton below to produce `{ProjectName}_Security_Audit_Report_YYYY-MM-DD.md` inside the audited workspace (or split multi-file runs into `REPORT.md`, `FINDINGS-DETAIL.md`, and `NEEDS-VALIDATION.md`). Optionally compile directly to branded A4 PDF using `python scripts/generate_pdf_report.py --target-dir "<target>" --input-file "<markdown-report>"`.
> - Assign sequential Finding IDs using `{PROJECT}-{DOMAIN}-{SEQ}` from [`AUDIT-CORE-METHODOLOGY.md`](AUDIT-CORE-METHODOLOGY.md).
> - Classify confirmed findings using qualitative severity tiers (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFORMATIONAL`) capped at `overall_severity <= impact`, and keep **`needs_validation`** items strictly separate with **NO severity**.
> - Cap framework references to **at most 2–3 high-level parent weakness classes/tactics** (no exact CVSS vector strings, no granular sub-technique ID chains, no unredacted secrets, no weaponized exploit payloads).

---

```markdown
# COMPREHENSIVE SECURITY AUDIT REPORT: {TARGET_NAME}

| Metadata Field | Audit Detail |
| :--- | :--- |
| **Target System / Repository** | `{TARGET_NAME}` (`{TARGET_PATH_OR_URL}`) |
| **Audit Date** | `YYYY-MM-DD` |
| **Access Scope & Mode** | `{White-Box Source / Grey-Box Authenticated / Black-Box External}` |
| **Primary Stack & Languages** | `{e.g., Next.js (TypeScript), .NET 8 (C#), PostgreSQL, Kubernetes}` |
| **Methodology Baseline** | Universal Security Audit Skill Suite v3.0 (Non-Destructive Defensive Audit) |
| **Overall Risk Verdict** | **`{CRITICAL / HIGH / MODERATE / LOW}`** |

---

## 1. EXECUTIVE SUMMARY

Provide a crisp 1–2 paragraph leadership brief covering:
1. Overall security posture and highest-impact architectural risks discovered.
2. Key affected trust boundaries and recommended immediate remediation priorities.
3. Scope coverage summary (which modules and code/infrastructure layers were audited).

---

## 2. SECURITY POSTURE SCORECARD

| Audit Domain / Surface | Skill Module Applied | Critical | High | Medium | Low | Info | Domain Status |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| Web & API Layer | `AUDIT-WEB-APPLICATIONS.md` | 0 | 0 | 0 | 0 | 0 | `{PASS / ACTION REQUIRED / AT RISK}` |
| Frontend & Client Code | `AUDIT-FRONTEND-LANGUAGES-AND-FRAMEWORKS.md` | 0 | 0 | 0 | 0 | 0 | `{...}` |
| Backend / Language Runtimes | `AUDIT-BACKEND-AND-SYSTEMS-LANGUAGES.md` | 0 | 0 | 0 | 0 | 0 | `{...}` |
| Cloud-Native / Infra / OS | `AUDIT-CLOUD-NATIVE-AND-KUBERNETES.md` | 0 | 0 | 0 | 0 | 0 | `{...}` |
| Cryptography & Supply Chain | `AUDIT-CRYPTOGRAPHY-AND-PKI.md`, `AUDIT-SUPPLY-CHAIN-AND-DEVOPS.md` | 0 | 0 | 0 | 0 | 0 | `{...}` |
| Runtimes, Dependencies, OS & EOL | `AUDIT-DEPENDENCY-RUNTIME-AND-EOL.md` | 0 | 0 | 0 | 0 | 0 | `{...}` |
| Resource Exhaustion & Availability | `AUDIT-RESOURCE-EXHAUSTION-AND-AVAILABILITY.md` | 0 | 0 | 0 | 0 | 0 | `{...}` |
| Threat Modeling, Design & Differential | `AUDIT-THREAT-MODELING-AND-ARCHITECTURE.md`, `AUDIT-DIFFERENTIAL-AND-VARIANT-ANALYSIS.md` | 0 | 0 | 0 | 0 | 0 | `{...}` |
| **TOTAL** | — | **0** | **0** | **0** | **0** | **0** | — |

---

## 3. MASTER FINDING SUMMARY MATRIX

| Finding ID | Title | Domain | Parent Weakness Classes | Severity | Asset / File & Line | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `{PROJ}-{DOM}-001` | `{Short descriptive vulnerability title}` | `{DOM}` | `{Class 1}, {Class 2}` | **`CRITICAL`** | `[file.ext](file:///abs/path#L10-L20)` | Open |
| `{PROJ}-{DOM}-002` | `{Short descriptive vulnerability title}` | `{DOM}` | `{Class 1}, {Class 2}` | **`HIGH`** | `{METHOD /api/route}` | Open |

---

## 3B. SOFTWARE INVENTORY, VERSION CURRENCY, EOL & CVE MATRIX

*(Populate via `python scripts/check_versions_eol.py --target <repo>` and ecosystem/OS audit outputs. Mark unverified offline checks as `needs_validation` with NO severity; never guess latest versions or CVEs.)*

| Component | Ecosystem / Category | Detected Version | Latest / LTS | EOL Status (Date) | Known CVEs | Verdict | Severity | Source |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `{e.g., python / nodejs / package}` | `{runtime / npm / NuGet / host_os}` | `{x.y.z}` | `{latest / unverified}` | `{EOL / SUPPORTED_OUTDATED / SUPPORTED}` | `{CVE-... / None in offline DB}` | `{confirmed / needs_validation / covered}` | `{CRITICAL–LOW / None}` | `{file:line}` |

---

## 4. DETAILED FINDING DOSSIERS

*(Repeat this structured dossier block for every confirmed finding, ordered CRITICAL -> LOW -> INFORMATIONAL.)*

### [{PROJ}-{DOM}-001] {Vulnerability Title}

| Attribute | Value |
| :--- | :--- |
| **Severity Tier** | **`{CRITICAL / HIGH / MEDIUM / LOW / INFORMATIONAL}`** *(Contextual adjustment noted if applied)* |
| **Parent Weakness Classes** | `{At most 2–3 high-level classes, e.g., Injection, Broken Access Control}` |
| **Affected Asset / Symbol** | `[relative/path/file.ext](file:///abs/path/file.ext#L42-L55)` — `SymbolName()` |
| **Violated Trust Boundary** | `{e.g., Untrusted HTTP query input flowing into raw SQL command sink}` |

- **Architectural Flaw & Mechanism:** Concise technical explanation (2–4 sentences) describing *why* the code/config violates security invariants and what security objective is impacted.
- **Verification Evidence (Non-Destructive):**
  - Observed vulnerable code or read-only diagnostic command output (secrets redacted cleanly):
  ```text
  // Observed pattern or configuration snippet
  ```
- **Defensive Remediation & Safe Alternative:**
  - Concrete architectural fix and minimal safe code replacement:
  ```text
  // Recommended hardened implementation
  ```

---

## 4B. NEEDS-VALIDATION ITEMS & UNRESOLVED VISIBILITY BLOCKERS

*(List source-grounded candidates blocked by missing external cloud policy, deployed proxy/CDN behavior, IdP/SSO config, packaging entitlements, or unavailable OS sandbox execution. NEVER assign severity scores here or list these in Confirmed Totals.)*

### [NV-{PROJ}-{SEQ}] {Unresolved Hypothesis Title}
- **Claimed Root Cause:** Concise description of the source path and condition awaiting confirmation.
- **Evidence Trace:** `[relative/path/file.ext](file:///abs/path/file.ext#L10-L25)`
- **Exact Blocker(s):** e.g., `Deployed API gateway body-size cap and Istio AuthorizationPolicy are outside this repository.`
- **Owner-Observed Validation Plan:** Exact non-destructive command or local reproduction check that resolves this item.

---

## 5. POSITIVE SECURITY CONTROLS OBSERVED

Highlight verified defensive strengths already implemented correctly in the target so engineering teams preserve effective controls:
- **Strong Control 1:** `{e.g., Strict Parameterized EF Core queries across UserRepository}`
- **Strong Control 2:** `{e.g., Automated CI lockfile enforcement and non-root container user}`

---

## 6. PRIORITIZED REMEDIATION ROADMAP

```mermaid
flowchart LR
    P0["Priority 0 (< 24h)
    Fix Critical Access & RCE Sinks"] --> P1["Priority 1 (< 7d)
    Resolve High Data/PrivEsc Risks"]
    P1 --> P2["Priority 2 (< 30d)
    Harden Medium Headers/Crypto/Configs"]
    P2 --> P3["Priority 3 (< 90d)
    Defense-in-Depth & Backlog Hygiene"]
```

| Priority Tier | Target SLA | Finding IDs | Action Summary |
| :--- | :--- | :--- | :--- |
| **P0 — Immediate** | `< 24 Hours` | `{PROJ-DOM-001}` | `{Concise action}` |
| **P1 — Urgent** | `< 7 Days` | `{PROJ-DOM-002}` | `{Concise action}` |
| **P2 — Planned** | `< 30 Days` | `{...}` | `{Concise action}` |
| **P3 — Routine** | `< 90 Days` | `{...}` | `{Concise action}` |

---

## 7. METHODOLOGY, SCOPE & NON-DESTRUCTIVE ATTESTATION

- **Modules Executed:** List exact audit skill files consulted from `D:\Security-Audit-Skill-All`.
- **Run Profile & Coverage Disclosure:** State profile (`quick` | `standard` | `deep` | `scoped`), prior-run delta status (if any), and explicitly list any `out_of_scope` or `deferred` surfaces (`AUDIT-RECONNAISSANCE-AND-LEDGER.md`).
- **Testing Boundaries & Zero-Telemetry Attestation:** Confirm all checks remained read-only, non-destructive, and strictly local/offline with zero code, secrets, or metrics sent to external third-party servers, and with sensitive credentials redacted prior to documentation.
- **Note on Coverage:** Audit conclusions reflect files, configurations, and endpoints accessible within the authorized scope at the time of inspection.
```
