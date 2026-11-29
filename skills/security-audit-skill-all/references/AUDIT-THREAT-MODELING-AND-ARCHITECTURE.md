# ARCHITECTURAL THREAT MODELING, INVARIANT CONTEXT & DESIGN AUDITING
### Code-First STRIDE/LINDDUN, Context Dossiers, Spec-to-Code Compliance, Sharp Edges & Dimensional Analysis (`AUDIT-THREAT-MODELING-AND-ARCHITECTURE.md`)

> **Use When:** Starting a comprehensive audit on unfamiliar architecture, performing pre-merge design/whitepaper-to-code reviews, or hunting deep design flaws (misuse-prone crypto/API footguns, unit scaling mismatches, and cross-function broken assumptions).
> **Domain Code:** `THM` | **Offline Privacy Guarantee:** Zero external calls. All DFD, STRIDE, invariant, and design analysis executes strictly on local source and local docs inside the workspace.

---

## 1. CODE-FIRST ARCHITECTURAL THREAT MODELING (8-PHASE WORKFLOW)

*(Adapted offline from `fr33d3m0n/threat-modeling` & OWASP Threat Modeling standards without external telemetry or remote schema downloads.)*

| Phase | Concrete Engineering Deliverable | Key Security Questions Answered |
| :--- | :--- | :--- |
| **P1: Context Intake** | Frameworks, principals, deployed trust environment, sensitive assets | Who can invoke what? Which PII/keys/funds/admin actions are crown jewels? |
| **P2: Data-Flow Diagrams (DFDs)** | Mermaid / structured YAML inventory of External Entities, Processes, Data Stores, Data Flows | Every entry channel, async queue, DB/cache/log store, and third-party webhook |
| **P3: Trust Boundary Mapping** | Enumerated boundary crossings (`Network`, `AuthN/AuthZ`, `Tenant`, `Process/Sandbox`, `Privilege`, `Host-Browser`) | Which component enforces the gate at each boundary crossing, and what happens if skipped via parallel route? |
| **P4: Design Principle Audit** | Audit against Fail-Safe Defaults, Least Privilege, Complete Mediation, Psychological Acceptability | Does failure/timeout fail closed or silently degrade? Are admin/support paths isolated? |
| **P5: STRIDE & LINDDUN Enumeration** | Per-component & per-flow matrix covering **S**poofing, **T**ampering, **R**epudiation, **I**nformation Disclosure, **D**oS, **E**levation + **Privacy** (Linkability, Identifiability, Unawareness) | Map top realistic attack trees without generic checklist noise |
| **P6: Risk & Path Validation** | Bind each threat claim strictly to code trace + `AUDIT-HUNTING-AND-VALIDATION.md` verdict (`confirmed` vs `needs_validation` vs `rejected`) | Separate real reachable boundary breaches from missing hardening |
| **P7: Defense & Mitigation Plan** | Preventive + Detective + Reactive controls per confirmed threat | Specify smallest safe source change + logging/alerting rule |
| **P8: Unified Architecture Output** | Structured machine-readable summary + Markdown DFD/threat dossier | Never extract structured downstream facts from prose summaries alone when raw trace data is needed |

---

## 2. FUNCTION-BY-FUNCTION AUDIT CONTEXT BUILDING (`audit-context-building`)

*(Adapted from Trail of Bits `audit-context-building`: build a complete understanding before hunting bugs or guessing severity.)*

1. **Map Before Hunting:** For high-stakes or unfamiliar modules, inspect every function in a call chain before judging vulnerability or safety.
2. **Record Explicit Contracts Per Function:**
   - **Guaranteed Invariants:** Conditions provably enforced by that function (cite exact line).
   - **Unchecked Assumptions (`nothing_found`):** Preconditions the function relies on (e.g., "`amount` already validated `> 0`", "`caller` owns `tenant_id`") where neither the function nor its immediate helpers enforce it.
   - **External / Opaque Calls:** Interfaces whose implementation lies outside the repo (flag explicitly as audit blockers -> `needs_validation`).
3. **Never Reconcile Contradictions Silently:** When two functions enforce conflicting defaults (e.g., UI disables zero-value orders while API accepts `0`), record both verbatim—disagreement marks a high-probability bug zone.
4. **Follow Every Callee Across Failure Paths:** A wrapper's reassuring function name (`verifyToken`, `checkAccess`, `sanitizePath`) means nothing until you inspect all return paths, error branches, and fallback modes inside it.

---

## 3. SPEC-TO-CODE COMPLIANCE DIFFING (`spec-to-code-compliance`)

*(Adapted from Trail of Bits `spec-to-code-compliance`: verify implementations against whitepapers, RFCs, README guarantees, and security policies.)*

### 3.1 Six-State Requirement Verdict Taxonomy
When auditing code against a written spec or security policy, classify each discrete requirement as:
- **`implemented`:** Enforced across all reachable callers and edge paths.
- **`partial` *(Highest Alert)*:** Enforced on primary happy paths, omitted on batch, migration, webhook, legacy, or recovery paths.
- **`contradicted`:** Code explicitly violates the documented security guarantee.
- **`stronger-than-spec`:** Undocumented guard protecting an assumption—flag so future refactors don't delete it unwittingly.
- **`absent`:** Missing completely—requires documenting every searched file/symbol confirming real absence rather than an incomplete search.
- **`undecidable`:** Ambiguous specification lacking testable invariants (raise as spec flaw).

### 3.2 Mandatory Reverse-Direction Audit
Do **not** stop at spec -> code checking. Also inspect code -> spec to detect **undocumented privileged behaviors** (hidden debug routes, shadow admin bypasses, undocumented telemetry/outbound calls, or fallback credential paths omitted from the design document). Prioritize divergence by concrete **economic/security consequence** rather than prose wording differences.

---

## 4. `SHARP EDGES` — MISUSE-RESISTANT API & CONFIGURATION AUDITING

*(Adapted from Trail of Bits `sharp-edges`: evaluate whether APIs enforce the "pit of success" or invite catastrophic developer misuse under deadline pressure.)*

| Sharp-Edge Anti-Pattern | Failure Mechanism in Real Codebases | Mandatory Audit Action & Safe Replacement |
| :--- | :--- | :--- |
| **Algorithm / Mode Selection Traps** | APIs accepting dynamic strings (`cipher`, `alg`, `hash_algo`, `mode`) let callers or untrusted metadata select `none`, `HS256` with RSA pubkeys, `ECB`, `CRC32`, or `MD5` | Pin exact safe primitives via strongly-typed enums or zero-choice APIs (`AEAD`, `PASSWORD_DEFAULT`) |
| **Zero / Empty / Null Bypass Defaults** | `timeout=0`, `max_attempts=0`, `lifetime=0`, `key=""`, or `allowedOrigins=None` silently disable expiry, rate-limit, auth, or signature checks instead of failing closed | Audit boundary inputs `0`, `-1`, `""`, `null`, `NaN`; enforce fail-closed validation rejecting degenerate zero bypasses |
| **Primitive Raw-Byte Confusion** | Low-level wrappers take raw `byte[]`/`string` positional args (`encrypt(msg, nonce, key)` vs `(key, msg, nonce)`) with identical types | Flag type-aliasing crypto/auth parameters; wrap keys, nonces, tokens, and user IDs in distinct non-interchangeable domain types |
| **Boolean-Flag Footguns** | Functions taking `verify=True` optional booleans, multiple positional `bool` args, or `"insecure": false` double-negatives easily misconfigured in callers | Invert unsafe overrides into explicitly isolated/scary method names or forbid disabling verification in production builders |
| **Ambient Fail-Open Config Inheritance** | Missing config files or env vars fall back to hardcoded dev secrets (`dev-secret-change-me`), `*` wildcards, or `localhost` bypasses | Audit config loader fallback branches (`os.getenv("SECRET", "fallback")`) and require fatal startup abort when prod secrets/configs are missing |

Reject rationalizations such as *"It's documented"*, *"Advanced users want flexibility"*, or *"Backwards compatibility requires weak defaults."*

---

## 5. `DIMENSIONAL ANALYSIS` — UNIT, DECIMAL & SCALING BUG HUNTING

*(Adapted from Trail of Bits `dimensional-analysis`: systematically catch financial, physical, quota, and time-scale mismatches across DeFi, billing, quota, and systems codebases.)*

### 5.1 Dimensional Notation & Verification Rules
Tag numeric variables logically with **`[PRECISION]{UNIT}`** before trusting arithmetic expressions:
- **Financial & Token Examples:** `D18{tok}` (18-decimal ERC20/wei), `D6{usdc}`, `D27{UoA/tok}` (Ray unit-of-account price), `{cents}` vs `{dollars}`, `{share}` vs `{asset}`.
- **Systems, Quota & Time Examples:** `{s}` seconds vs `{ms}` milliseconds vs `{ns}`, `{bytes}` vs `{KiB}` vs `{elements}` vs `{UTF16_code_units}`.

### 5.2 High-Hit Dimensional Red Flags
1. **Incompatible Additive Units:** Adding or comparing quantities without identical unit + precision (`USDC D6 + DAI D18`, `{s} + {ms}`, byte length compared against character count).
2. **Decimals Confusion:** Passing raw integer decimals (`18`) where scaled `10**18` is expected, or assuming every external token uses `18` decimals cleanly.
3. **Price Numerator / Denominator Inversion:** Mixing `{USD/ETH}` with `{ETH/USD}` or skipping decimal scaling adjustments directly after oracle price feeds.
4. **Precision Loss via Division-Before-Multiplication:** `(a / b) * c` truncating fees/shares to `0` on small deposits (`vault` share inflation / fee-evasion rounding down in user favor).
5. **Quota / Overflow Wraparound:** Scaling `count * element_size` or converting `{s} * 1000` into `i32`/`uint32` milliseconds causing silent negative/tiny timeouts or allocation underflow.
