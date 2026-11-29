# AUDIT HUNTING WAVES, WILDCARD CLASSES, VALIDATION & REPORTING
### Multi-Wave Deep Hunting, Adversarial Verification, Sandbox Promotion & Executive Reporting (`AUDIT-HUNTING-AND-VALIDATION.md`)

> **Use When:** Running Phases 2–6 of any **Full audit mode** engagement or executing targeted deep code hunting, candidate verification, structured JSON validation, and PDF/Markdown report synthesis.

---

## 1. OPERATING MODES & EXECUTION BOUNDARY GATE

| Mode | Trigger Condition | Permitted Side Effects & Artifacts |
| :--- | :--- | :--- |
| **Guidance Mode** *(Default)* | User asks targeted security questions, reviews a snippet/PR diff, or requests methodology help | Read-only source review + inline guidance only. **Do NOT** generate full run ledgers, agent scratch trees, or full audit report files unless asked. |
| **Full Audit Mode** | User invokes `/security-audit-skill-all <target>` or requests a comprehensive / end-to-end codebase audit | Execute full 6-phase workflow ([`SKILL.md`](../SKILL.md)), maintain coverage ledger & findings state, compile standardized Markdown + optional Executive PDF report. |

### Universal Execution Safety & Write Isolation
Static source analysis is strictly read-only. Whenever local build checks, existing unit tests, parsers, sanitizer harnesses, or dummy-tenant checks are executed:
1. **Strict OS Sandbox Isolation:** No external network access (isolated loopback only when strictly needed), empty allowlisted environment (scratch-local `HOME`/temp, **never inherit host credentials or ambient tokens**), read-only target/toolchain mount, and bounded CPU/RAM/disk/wall-clock caps. Never install missing external dependencies or contact remote registries during target builds. If OS sandbox controls cannot be guaranteed, skip target execution cleanly and record a `needs_validation` blocker.
2. **Per-Agent Write Isolation (`scratch/` vs `artifacts/`):**
   - Each hunter/verifier receives `<output-dir>/agents/<agent-id>/scratch/` (writable ONLY to that agent) and parent-owned `artifacts/` (never exposed inside sandbox).
   - Shared files (`run-metadata.json`, `architecture.md`, `coverage-ledger.json`, `findings.json`, Markdown/PDF reports) are written **exclusively by the parent coordinator**.
3. **Descriptor-Safe Artifact Promotion:** After sandboxed processes terminate, parent-side promotion copies allowlisted files from `scratch/` -> `artifacts/` by opening root descriptors with no-follow semantics, verifying regular file (`nlink === 1`), enforcing byte limits before/during copy, and rejecting symlinks, FIFOs, sockets, device nodes, or changing files.

---

## 2. PRIORITY RANKING & 9-PART HUNTER PROMPT ARCHITECTURE

Assign `planned` ledger units in strict risk order:
1. **Unauthenticated & internet/cross-tenant exposed surfaces** + **prior changed-source findings**.
2. **Authentication, session, cryptographic, privilege-boundary, and state-changing mutators**.
3. **Data isolation, derived copies, lifecycle (delete/restore/migration), and async/RPC/webhook handlers**.
4. **Build/CI/supply-chain triggers, privileged local helpers, and complex parsers/native FFIs**.

### Mandatory 9-Part Structure for Every Delegated Hunter
Every hunter assignment MUST receive:
1. Target root path + agent `scratch/` root (`never write outside scratch/`).
2. Canonical `coverage_id` + unit metadata + exact `starting_paths`.
3. Applicable exclusion list (ONLY unchanged `prior_confirmed_same_source` root causes and identical prior `rejected` claims; **never give existing confirmed findings as examples that bias/anchor hunting**).
4. Relevant excerpt/paths from `architecture.md`.
5. **Core Defensive Hunting Discipline** (verbatim block below).
6. Assigned `ordinary_attack_class_block` from Section 3 (or `null`).
7. Exact `selected_companion_blocks` from matched `AUDIT-*.md` modules.
8. Explicit OS-sandbox execution limits & Artifact Promotion rules.
9. Structured JSON Candidate Output Schema (Section 4).

```text
CORE DEFENSIVE HUNTING DISCIPLINE
1. READ THE CODE AT DEPTH: Read complete functions, middleware wrappers, helpers, and configuration before concluding. Never judge security from a grep hit or route name alone.
2. WORK FROM A CONCRETE INVARIANT: State the security invariant the path must uphold, then trace how an untrusted caller violates it end-to-end.
3. TRACE ACROSS CALLERS & DEPTH BOUND: Check auth wrappers, validation decorators, framework auto-escapers, and upstream filters; trace every parallel route (REST, GraphQL, gRPC, UI, background worker, CLI, admin, legacy).
4. TEST SAD PATHS & DISAGREEMENTS: Check error/retry/timeout/fallback branches, cache/proxy/parser normalization disagreements, incomplete transactions, and stale state after revocation or deletion.
5. PROOF OR BLOCKER — NEVER GUESS: Separate source-confirmed flaws from deployment/external dependencies (`needs_validation`). Zero weaponized exploit payloads, zero DoS traffic, zero live probing.
```

---

## 3. HIGH-YIELD SYSTEMIC & WILDCARD HUNTING CLASSES

Use these cross-cutting attack classes alongside domain-specific `AUDIT-*.md` manuals so hunters catch logic, composition, and edge flaws missed by standard pattern checklists:

| Hunting Class | What to Hunt & Core Invariant Failure Patterns |
| :--- | :--- |
| **1. Injection & Interpreter Confusion** | Any data reaching SQL/NoSQL, shell/process args, template engines, serialization/unpicklers, XML/XXE, LDAP, XPath, expression evaluators, or format strings across boundaries. |
| **2. Access Control & Privilege Transitions** | Missing/bypassed auth middleware, BOLA/IDOR (direct & nested relation IDs), horizontal/vertical escalation, body-supplied `role`/`tenantId`/`ownerId`, step-up bypass, insecure state transitions. |
| **3. Resource, Path & File Handling** | Path traversal (`../`, URL/Unicode normalization, Windows backslash/UNC/drive/trailing-dot quirks), arbitrary upload execution/MIME spoofing, symlink/TOCTOU follow during privileged I/O, temp-file races, XXE/archive zip-slip. |
| **4. Cryptography & Secret Management** | Hardcoded secrets/keys/seeds, weak PRNG for tokens/OTPs, ECB/unauthenticated AES/nonce reuse, weak password hashing, missing constant-time secret comparison, unverified JWT/SAML/cert validation, sensitive PII/keys in logs or client bundles. |
| **5. Business Logic & Numeric Edges** | Workflow step skipping, negative quantities/prices/amounts, integer overflow/truncation/NaN/Infinity coercion, concurrent TOCTOU/double-spend races, replayable one-time tokens/nonces, broken idempotency. |
| **6. Feature Abuse & Data Leakage** | **Export / Import bypass:** bulk exports leak restricted fields/tenants; imports overwrite existing owners/ACLs. **Search / Filter / Sort / Count Oracles:** query syntax, error messages, timing, or unique constraint errors leak hidden record existence or private attributes. **Preview / Draft / Thumbnail / Webhook Abuse:** unauthenticated/low-privilege fetches expose hidden objects or SSRF internal endpoints. |
| **7. Chained Vulnerabilities & Trust Boundaries** | Multi-hop chains across services, message brokers, caches, callbacks, or internal jobs where benign primitive A (e.g., open internal redirect, cache key omission, unverified webhook envelope) escalates into concrete breach B (credential hijack, SSRF to metadata, cross-tenant write). |
| **8. Wildcard (Uncharted & Asymmetric Code)** | Inspect: **(a) Strangest / oldest / least-idiomatic files**, **(b) Half-finished or feature-flagged features**, **(c) API vs UI enforcement divergence**, **(d) Unusual feature intersections** (e.g., SSO + guest invites + impersonation + webhooks), **(e) Recent security/bug-fix commits** for unpatched sibling endpoints, **(f) Untested code & extreme inputs** (`0`, `-1`, empty, oversized, case differences, null bytes, duplicate JSON keys/headers). |
| **9. Obvious Things First** | Never overlook simple high-impact failures hidden in plain sight: unprotected admin/debug/metrics endpoints, permissive wildcard CORS with credentials, commented-out auth checks, default dev credentials active in startup scripts, `verify=False` / `rejectUnauthorized: false` toggles. |

---

## 4. COVERAGE-CRITIC WAVES & STRUCTURED HUNTER CONTRACTS

### 4.1 Structured Hunter Output Rules
- Every hunter returns structured candidate JSON containing: `unit_updates` (`reviewed_paths`, `local_checks`, `unresolved`, suggested status) and `candidates[]`.
- Every candidate MUST carry a deterministic source-derived **fingerprint** matching `^[A-Za-z0-9][A-Za-z0-9._:/@+-]*$` (e.g., `api-orders-idor-bulk-export`), `claimed_root_cause`, exact `trace[]` (`entrypoint` -> optional `propagation` -> `sink`), `evidence[]` (`file`, `line`, `description`), and local check notes.

### 4.2 Multi-Wave Coverage-Critic Pass
After every hunting wave completes (per `standard` and `deep` profiles):
1. Dispatch an independent **Coverage-Critic** (not a hunter from that wave) inspecting `architecture.md`, `coverage-ledger.json`, and sample source paths.
2. Critic emits one of four structured actions:
   - `missing_units`: Add newly discovered surfaces/parallel paths as `planned` ledger units.
   - `reassign_ids`: Reopen superficial `covered` or `blocked` units by archiving current attempt into `attempts[]`, bumping `wave`, and assigning a **fresh** `agent_id`.
   - `resolved_prior_leads`: Confirm whether carried prior gaps/unresolved leads were genuinely closed.
   - `stop`: All in-scope surfaces covered within depth/budget bounds.
3. In `standard` and `deep` modes, run a **distinct Final-Clean Critic** after hunting terminates so no wave misses tail gaps or silent coverage inflation.

---

## 5. ADVERSARIAL VERIFICATION, VERDICT CONTRACT & REPORTING (PHASES 3–6)

### 5.1 Phase 3 — Adversarial Candidate Validation
- Consolidate duplicate candidate fingerprints, then assign **every unique candidate** to a **fresh Phase 3 Verifier** (never the discovering hunter).
- The verifier actively tries to **refute** the claim: checks upstream middleware/gateways, framework auto-escaping, safe library defaults, authorization filters, and bounded sandboxed tests.

#### 7-Question Pre-Confirmation Triage Gate & Evidence Hygiene
Before assigning **`confirmed`**, every Phase 3 Verifier MUST confirm all 7 checks (failing any operational-dependency check routes cleanly to **`needs_validation`**; failing security validity routes to **`rejected`**):
1. **Concrete Execution / Config Path:** Exact file/line, endpoint, or config directive observed?
2. **Demonstrated Impact Accepted:** Security objective broken without speculative leap?
3. **In-Scope Asset Verified:** Component belongs strictly to the authorized audit target?
4. **Assumption & Privilege Model Holds:** Preconditions (`role`, network exposure, local/remote) match reality?
5. **Genuinely Unmitigated:** Not already blocked by upstream WAF/proxy, framework escaping, or OS guard?
6. **Bounded Blast Radius Evidenced:** Local check/trace shows real effect rather than theoretical reach?
7. **Evidence Hygiene Enforced:** Credentials, JWTs, cookies, API keys, and unrelated tenant/user PII are redacted (`<REDACTED>`), while preserving harmless diagnostic trace/correlation metadata cleanly?

### 5.2 Strict 3-Way Verdict State Machine (`findings.json`)
Validate `findings.json` strictly against [`validators/report-schema.json`](../../../validators/report-schema.json) using `node validators/validate-findings.cjs <findings.json>`:

| Verdict | Allowed Semantics & Required Schema Fields | Strict Prohibitions |
| :--- | :--- | :--- |
| **`confirmed`** | Complete proven source trace + bounded local or non-destructive evidence showing real trust-boundary breach (`root_cause`, `intended_behavior`, `trace`, `evidence`, `conditions`, `execution` [`attacker_perspective`, `payloads`, `instructions`, `observed_result`], `remediation` [`strategy`, `code_changes`], `severity` [`likelihood`, `impact`, `overall_severity`], `confidence`) | `overall_severity` **MUST NOT exceed `impact.score`**; **NO** `claimed_root_cause`, `blockers`, `validation_plan`, or `reason`. |
| **`needs_validation`** | Source-grounded boundary hypothesis blocked by unavailable deployment/runtime/IdP/infra fact (`claimed_root_cause`, `trace`, `evidence`, non-empty `blockers`, `validation_plan` with `local` and/or `deployment` owner-observed steps) | **NEVER assign `severity`** (must NOT have `severity`, `execution`, `remediation`, `reason`, `root_cause`). Never disguise unverified `CRITICAL` guesses as `LOW`! |
| **`rejected`** | Candidate refuted during verification (`claimed_root_cause`, `trace`, `evidence`, explicit `reason`) | **MUST NOT contain `severity`, `execution`, `remediation`, `blockers`, `validation_plan`, `root_cause`.** |

### 5.3 Phase 4 & 5 — Schema Gate & Independent Record Verification
1. Validate both ledger and findings outputs:
   ```powershell
   node validators/validate-findings.cjs path/to/findings.json
   node validators/validate-coverage-ledger.cjs path/to/coverage-ledger.json
   ```
2. **Independent Record Verification (Phase 5):** In `standard` and `deep` modes, hand `findings.json` to **fresh Phase 5 Verifiers** (never Phase 2 hunters or Phase 3 verifiers) to spot-check cited file/line traces, evidence fidelity, severity caps, and fix accuracy. Any material replacement loops back through another fresh verifier (`quick` mode merges Phase 3 & Phase 5 into one fresh verifier pass).

### 5.4 Phase 6 — Standardized Target-Neutral Reporting & Executive PDF
Derive final deliverables strictly from verified `findings.json` + `coverage-ledger.json`:
- **Primary Report Skeleton:** Follow [`REPORT-TEMPLATE.md`](REPORT-TEMPLATE.md) (`{ProjectName}_Security_Audit_Report_YYYY-MM-DD.md`), cleanly separating **Confirmed Findings** from **`needs_validation` Open Blockers** and explicitly stating Run Profile (`quick`/`standard`/`deep`/`scoped`), scope exclusions, and non-destructive attestation. (For multi-file output runs, split into `REPORT.md`, `FINDINGS-DETAIL.md`, and `NEEDS-VALIDATION.md`.)
- **Executive PDF Compilation:** Compile Markdown report cleanly to branded A4 PDF directly inside the target/designated output folder:
  ```powershell
  python "scripts/generate_pdf_report.py" --target-dir "<target-project-root>" --input-file "<path-to-markdown-report>"
  ```
  Produces `<ProjectName>_Security_Audit_Report_YYYY-MM-DD_HH-mm-ss.pdf` rendered via headless Edge/Chrome with severity badges, tables, code blocks, and remediation timelines.
