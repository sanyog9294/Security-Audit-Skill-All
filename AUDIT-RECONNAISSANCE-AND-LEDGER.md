# AUDIT RECONNAISSANCE, COVERAGE LEDGER & BUDGET GOVERNANCE
### Deterministic Intake, RFC 3986 Ledger State Machine, Incremental Revalidation & Cost Controls (`AUDIT-RECONNAISSANCE-AND-LEDGER.md`)

> **Use When:** Executing a **Full audit mode** pass, scoping multi-module audits across large codebases, or resuming incremental security reviews against prior runs. Pair with [`AUDIT-HUNTING-AND-VALIDATION.md`](AUDIT-HUNTING-AND-VALIDATION.md) for hunting waves, critic passes, and independent verification.

---

## 1. PARALLEL RECONNAISSANCE ARCHITECTURE (PHASE 1)

Single-pass audits systematically miss indirect entrypoints, legacy routes, background jobs, and cross-service trust handoffs. Before assigning any hunter, execute **four parallel read-only research tracks** (`1a`–`1d`):

| Track | Primary Focus & Questions | Required Outputs |
| :--- | :--- | :--- |
| **`1a` Stack, Versions, Entrypoints & Comparables** | Product purpose, exact runtime/framework/library/container/OS versions (`AUDIT-DEPENDENCY-RUNTIME-AND-EOL.md`, `scripts/check_versions_eol.py`), build manifests/lockfiles (`npm`, `NuGet`, `PyPI`, `Go`, `Cargo`, `Maven`), routing tables, CLI/IPC/RPC entrypoints | Runtime & version currency inventory, matched `AUDIT-*.md` domain modules & language sheets |
| **`1b` Principals, Identity & Control Map** | Anonymous, unauthenticated, tenant user, service account, admin, CI, hardware/local peers; authn/authz enforcement points | Principal hierarchy & explicit security boundaries |
| **`1c` Surfaces, Sinks & Persistence Flows** | HTTP/gRPC/WebSocket/queue handlers, SQL/command/eval/deser/file/native sinks, caches, indexes, exports, backups, deletion hooks | Complete surface-to-sink map + multi-copy lifecycle flows |
| **`1d` Local Execution & Sandbox Check** | Available compilers, test runners, linters, node/python/sanitizers, OS sandbox isolation capabilities, dummy-tenant test harness paths | Exact local validation feasibility & missing sandbox controls (logged upfront as `needs_validation` blockers if unavailable) |

### Architecture Blueprint (`architecture.md`)
Consolidate tracks `1a–1d` into parent-owned `architecture.md` (**strictly `<= 1,000` words**):
1. Target architecture & technology stack summary (concise bullet inventory).
2. Principals & privilege levels.
3. Trust-boundary table (`Surface | Lower-Trust Caller | Intended Control | Target Resource / Sink`).
4. Parallel path groups (e.g., REST vs GraphQL vs UI vs background job vs CLI vs legacy routes serving the same resource).
5. Matched audit modules (`AUDIT-*.md`), excluded modules with concise rationale, and sandbox/toolchain readiness.

---

## 2. DETERMINISTIC COVERAGE LEDGER (`coverage-ledger.json`)

Every full audit initializes and maintains a single parent-owned `coverage-ledger.json` sorted lexicographically by `coverage_id` and validated via `node validators/validate-coverage-ledger.cjs <coverage-ledger.json>`.

### 2.1 Canonical `coverage_id` Construction
Each unit encodes four required dimensions (and optional fifth lifecycle mode) separated by literal `::`:

```text
<encoded(surface)>::<encoded(boundary)>::<encoded(subsystem)>::<encoded(attack_class)>[::<encoded(lifecycle)>]
```

- **Canonical Ref Normalization:** References in `canonical_refs` (`surface`, `boundary`, `subsystem`, `attack_class`, optional `lifecycle`) MUST be NFC-normalized valid UTF-8 strings free of control, format, or default-ignorable code points.
- **RFC 3986 Percent-Encoding:** Encode unreserved characters (`A–Z`, `a–z`, `0–9`, `-`, `.`, `_`, `~`) literally; encode all other UTF-8 bytes as uppercase `%XX` sequences so human labels (`"route name"`) never collide with punctuation variants (`"route-name"`).
- **Anti-Aliasing:** Each unique semantic tuple maps to exactly one deterministic `coverage_id`. Never merge two distinct boundaries under one ID or split one tuple under aliases.

### 2.2 Required Ledger Unit Schema
| Field | Constraint & Operational Semantics |
| :--- | :--- |
| `coverage_id` | Deterministic RFC 3986 encoded ID; array must be strictly sorted lexicographically by `coverage_id` |
| `canonical_refs` | Object with own properties `{ surface, boundary, subsystem, attack_class [, lifecycle] }` |
| `surface`, `boundary`, `subsystem`, `attack_class` | Concise human-readable descriptors (`lifecycle` present iff `canonical_refs.lifecycle` is present) |
| `starting_paths` | Non-empty array of safe repository-relative file paths seeding the investigation |
| `ordinary_attack_class_block` | Exact checklist block from [`AUDIT-HUNTING-AND-VALIDATION.md`](AUDIT-HUNTING-AND-VALIDATION.md) or `null` (when purely specialized domain work) |
| `selected_companion_blocks` | Array of specific `AUDIT-*.md#Section` blocks assigned to this unit |
| `excluded_blocks` | Array of `{ "block": "...", "reason": "..." }` documenting intentionally excluded sibling checks (never overlaps `selected_companion_blocks`) |
| `prior_status` | One of: `new`, `none`, `prior_confirmed_same_source`, `prior_confirmed_changed_source`, `prior_needs_validation`, `prior_deferred`, `prior_blocked`, `prior_out_of_scope`, `prior_covered_same_source`, `prior_covered_changed_source`, `prior_rejected_claim_changed` |
| `attempts` | Immutable ordered array archiving superseded hunter attempts whenever a coverage-critic reassigns the unit to a fresh owner |
| `wave` | Positive integer (`>= 1`) identifying assignment wave |
| `status` | State machine value (`planned`, `not_applicable`, `out_of_scope`, `in_progress`, `covered`, `candidate`, `blocked`, `deferred`) |
| `agent_id` | `null` when unassigned/non-executed (`planned`, `not_applicable`, `out_of_scope`, or deferred prior to execution), or lowercase canonical `^[a-z0-9][a-z0-9_-]{0,63}$` (avoiding Windows device names `con`, `prn`, `aux`, `nul`, `com1–9`, `lpt1–9`) |
| `reviewed_paths` | Safe repository-relative paths inspected by the assigned owner (`[]` when `agent_id === null`) |
| `local_checks` | Array of `{ agent_id, reviewed_paths, invariant, method ("source"|"local"), result, artifact }` (`artifact` is `null` for `source` checks, `agents/<agent-id>/artifacts/...` for `local` checks) |
| `result_fingerprints` | Sorted/unique candidate fingerprints matching `^[A-Za-z0-9][A-Za-z0-9._:/@+-]*$` produced under this unit (`[]` unless `candidate` or reassigned prior candidate) |
| `unresolved` | Concrete gaps or blockers (`[]` for cleanly `covered`, `planned`, `not_applicable`, `out_of_scope`) |

---

## 3. LEDGER STATE MACHINE & REASSIGNMENT ARCHIVING

| Status | Owner Required? | Allowed `result_fingerprints` | Typical Transition Trigger |
| :--- | :---: | :---: | :--- |
| **`planned`** | `null` | `[]` | Seeded in Phase 1 or added by Coverage-Critic / Prior-Run carry-over |
| **`not_applicable`** | `null` | `[]` | Stack lacks the prerequisite technology (document rationale) |
| **`out_of_scope`** | `null` | `[]` | Excluded intentionally under a **`scoped`** run or explicit exclusion |
| **`in_progress`** | Assigned hunter/verifier ID | `[]` | Unit actively held by a running hunter or carried verifier |
| **`covered`** | Assigned `agent_id` | `[]` (or superseded refs archived) | Bounded code + check reviewed cleanly, invariant verified, `unresolved: []` |
| **`candidate`** | Assigned `agent_id` | Non-empty array | Hunter (or carried verifier) raised >= 1 candidate fingerprint for Phase 3 validation |
| **`blocked`** | Assigned `agent_id` | Any | Missing upstream config, proprietary dependency, or disabled sandbox blocks verification (`unresolved` non-empty) |
| **`deferred`** | `null` or prior `agent_id` | `[]` (or retained metadata if reassigned-deferred) | Unfinished at run boundary (`quick` critic findings or budget reserve exhaustion — `unresolved` records exact reason) |

### Critic Reassignment & Immutable Archive (`attempts`)
When a Coverage-Critic determines a `covered` or `blocked` unit skipped a parallel path, missed a companion invariant, or left weak reasoning:
1. Move the unit's current `{ wave, status, agent_id, reviewed_paths, local_checks, result_fingerprints, unresolved }` plus `reassignment_reason` into `attempts[]`.
2. Advance `wave` and assign a **fresh** `agent_id` (different from prior `attempts[].agent_id` values so no hunter grades their own prior work) — or set `status: "deferred"` with `agent_id: null` if budget prevents another hunter wave.

---

## 4. RUN PROFILES & STRICT COST BUDGET GATES

Record `profile` (`"quick" | "standard" | "deep"`) and `scope_paths` in parent-owned `run-metadata.json` before Phase 2 hunting:

| Profile | Coverage Granularity | Waves & Critics | Verification Independence | Partial Coverage Note |
| :--- | :--- | :--- | :--- | :--- |
| **`quick`** | Coarsened to `surface × boundary × attack_class` (`subsystem` = canonical `"profile/quick/all-in-scope-subsystems"`) | **1** hunter wave + **1** final critic pass (`missing_units` recorded as `deferred`) | **1** fresh verifier per candidate checks both claim validity & final JSON accuracy | Explicitly report as fast partial coverage |
| **`standard`** *(Default)* | Full `surface × boundary × subsystem × attack_class` | Multiple hunting waves + post-wave critic + **distinct final-clean critic** | **Separate fresh agents** for Phase 3 candidate validation and Phase 5 final record verification | Full in-scope baseline |
| **`deep`** | Split per subsystem AND `lifecycle` mode (`create`, `read`, `update`, `retry`, `delete`, `restore`, `migration`) | Waves continue until final critic reports clean (`stop`) | Separate Phase 3 & Phase 5 verifiers + independent re-audit of `prior_covered_same_source` units | Highest thoroughness |
| **`scoped`** | Seeded strictly for specified files, subsystems, PR diffs, or companion domains | Uninspected surfaces marked **`out_of_scope`** (never `covered`) | Standard or quick per user choice | Explicitly disclose excluded surfaces |

### Budget Gate & Mandatory Reserve Math
When a maximum total-agent-invocation `budget` is configured (or estimated for large targets):
1. **Minimum Viable Reserve:** Fund 4 baseline Recon tracks + required critics (1 final critic for `quick`; post-wave critic + distinct final-clean critic for `standard`/`deep`) + at least 1 Verifier. If `budget` cannot fund this minimum, stop before launching any agent (`run_status: "incomplete"`, `incomplete_reason: "budget_cannot_fund_reconnaissance_and_reserves"`).
2. **Wave Reserve Check:** Before every hunting wave, lock critic reserves + validation reserve (estimate 1–2 verifier invocations per expected candidate, or ~30% of remaining non-critic budget). **Never hunt into critic/validation reserves.**
3. **Graceful Partial Stop:** If budget runs short before a new wave, mark remaining planned units `deferred` (`budget_cannot_reserve_critics_and_validation`) and run the retained final-clean critic. If unexpected candidate volume exhausts validation budget, halt hunting, verify candidates in deterministic fingerprint order as budget allows, and record `run_status: "incomplete"` (`validation_budget_exhausted`), keeping unvalidated candidates in the ledger (never fabricating findings or dropping them silently into `needs_validation`).

---

## 5. PRIOR-RUN INCREMENTAL REVALIDATION RULES

Never assume an unchanged commit hash means an uninspected file is still valid without checking current source diff and context. When prior `coverage-ledger.json` or `findings.json` exist:

1. **Carried `confirmed` Record:** Carry forward only if ALL source files, call chains, and assumptions are provably unchanged AND current evidence passes current standards. Seed a linked `planned` unit (`prior_confirmed_same_source`), exclude ONLY that exact carried root cause from redundant hunter work, and route it directly to a fresh verifier (`candidate` owner) to re-confirm.
2. **Changed-Source `confirmed` Record:** Mark `prior_confirmed_changed_source`, do NOT exclude from hunters, and require full current re-verification before keeping `confirmed`.
3. **Prior `needs_validation`, `blocked`, `deferred`, `out_of_scope`:** Never suppress current work. Still-external `needs_validation` hypotheses may carry forward by fingerprint once source trace is re-verified, preserving exact unresolved blockers.
4. **Prior `rejected` Claim:** Suppress ONLY the identical disproved claim on unchanged source; any changed logic or new evidence creates active `planned` work.
5. **Prior `covered` Unit:** `prior_covered_same_source` reduces triage priority in `standard` mode (unless `deep` re-checks independently), whereas `prior_covered_changed_source` triggers immediate active hunting.
6. **Prior Scope Discipline:** A prior `quick` or `scoped` ledger proves ONLY its recorded scope—never imply uncovered surfaces were safe.

---

## 6. AUTOMATED LEDGER VALIDATION GATE

Before transitioning to Phase 6 reporting, validate `coverage-ledger.json` with zero warnings:

```powershell
node validators/validate-coverage-ledger.cjs path/to/coverage-ledger.json
```

All invariants—UTF-8 validity, size/nesting caps, sorted RFC 3986 IDs, non-overlapping companion vs excluded blocks, agent ID regex/Windows-device safety, non-empty `local_checks` artifacts, and clean `attempts` reassignment provenance—must pass `PASS: N coverage units valid`.
