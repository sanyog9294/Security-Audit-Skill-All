# DIFFERENTIAL REVIEW, VARIANT ANALYSIS & OFFLINE SAST WORKFLOW
### Git PR/Commit Security Audits, Regression Hunting, Offline Semgrep/CodeQL Variant Sweeps & False-Positive Elimination (`AUDIT-DIFFERENTIAL-AND-VARIANT-ANALYSIS.md`)

> **Use When:** Reviewing pull requests, commit ranges, patches, or security fixes (`differential-review` / `regression-hunt`); expanding one confirmed flaw into a codebase-wide sweep (`variant-analysis`); running strictly offline Semgrep/CodeQL/SARIF scans; or adjudicating suspected findings (`fp-check` & `insecure-defaults`).
> **Strict Privacy / Zero-Telemetry Rule:** Never run `--config auto`, `semgrep login`, hosted MCP scan uploads, online `trufflehog` verification, or online vulnerability APIs on proprietary codebases. All SAST runs **100% locally offline**.

---

## 1. GIT DIFFERENTIAL & COMMIT SECURITY REVIEW (`differential-review`)

*(Adapted from Trail of Bits `differential-review` — classify every change by risk, never by line count.)*

### 1.1 Adaptive Triage & Risk Triggers
Scale audit depth to codebase footprint (`SMALL <20` files -> full transitive trace + `git blame`; `MEDIUM 20–200` -> 1-hop callers + priority files; `LARGE 200+` -> surgical critical paths) while rating changed hunks by **Risk**, NOT small line count:
- **HIGH Risk Triggers:** Authentication/session changes, cryptography/signing/tokens, money/value transfers, deserialization, shell/SQL/file sinks, **removal/weakening of validation or middleware guards**, CI/CD permissions, and "pure refactors" touching security invariants.
- **MEDIUM Risk Triggers:** New API endpoints, tenant/business state transitions, schema migrations, config schema defaults.
- **LOW Risk:** Pure test additions, docs/comments, formatting (still verify no hidden config/hook modifications!).

### 1.2 Quantitative Blast Radius & Test-Gap Escalation
1. **Count Callers:** Grep every call site of modified functions/classes/middlewares (`Blast Radius = direct + transitive callers`). Unreviewed callers expecting the old precondition frequently break silently when preconditions tighten or loosen!
2. **Historical Context (`git log -p -n 5 <file>`):** Check whether touched files fixed earlier CVEs/bugs—refactors commonly accidentally **revert prior security patches**.
3. **Missing Tests Elevate Risk:** Modified security-critical paths lacking regression tests MUST be explicitly flagged in findings and elevated in review priority.
4. **High-Risk Adversarial Check:** For every HIGH-risk diff, construct concrete attacker perspective, boundary precondition, and impact scenario matching `AUDIT-HUNTING-AND-VALIDATION.md`.

---

## 2. INCOMPLETE-FIX & SIBLING REGRESSION HUNTING (`regression-hunt`)

Whenever auditing a recent security patch or known historical CVE fix:
1. **Verify Parallel Channels:** Did the patch fix REST `POST /export` while leaving GraphQL, gRPC, bulk-import, CSV export, legacy v1 API, or async worker jobs unpatched?
2. **Check Normalization Parity:** Does the fix check raw input before URL/Unicode decoding, case-folding, path cleanups, or middleware stripping downstream?
3. **Verify State Transition & Rollback Symmetry:** Did an auth check apply to `create` and `update`, while `restore`, `duplicate`, `accept_invite`, or background retry still uses old logic?
4. **Demand Unfixed Failure Proof (`post-patch-validation`):** Confirm unit/regression tests actually fail on the pre-patch logic rather than passing vacuously due to mocked guards.

---

## 3. SYSTEMATIC VARIANT ANALYSIS & OFFLINE SAST (`variant-analysis`, `semgrep`, `codeql`)

One root cause almost never lives in only one file. Once a real defect is verified, sweep the entire codebase using **Trail of Bits' 5-Step Abstraction Ladder**:

```text
[1. Isolate Root Cause] -> [2. Exact-Match Anchor] -> [3. Generalize 1 Axis] -> [4. Local SAST/SARIF Sweep] -> [5. Triage & Lock Regression Rule]
```

1. **Extract Root Cause (Not Symptom):** State *why* the invariant broke (e.g., "user-supplied sort string interpolated into SQL `ORDER BY` outside ORM parameter binding").
2. **Confirm Exact Anchor:** Write a pattern matching **ONLY** the known bug first. If your initial pattern misses the original bug, fix your understanding before broadening!
3. **Climb One Abstraction Axis at a Time:** Generalize incrementally (`specific method` -> `sibling wrapper functions` -> `other sinks in same family` -> `taint source-to-sink`) and read results at each step. Stop generalizing when false-positive noise exceeds ~50%, or add `pattern-not` / sanitizer filters.
4. **Strictly Offline Semgrep Execution (`--metrics=off` MANDATORY):**
   ```powershell
   # CRITICAL PRIVACY GUARD: Disable all telemetry & never fetch remote --config auto rulesets!
   $env:SEMGREP_SEND_METRICS = "off"
   semgrep scan --metrics=off --offline --config ./local-semgrep-rules/ --sarif -o results.sarif .
   ```
   - On PowerShell / CI, verify zero `--config auto`, zero `p/...` live registry fetches unless pre-mirrored locally offline, and zero cloud token logins (`semgrep login`).
   - Run **multiple focused rulesets** (language rules + custom local security-audit YAML rules + SARIF merge) and document any failed/skipped files honestly—zero-hit silent failures invalidate coverage claims.
5. **Local Offline CodeQL Quality Rules (`codeql`):**
   - Never celebrate zero CodeQL results until database extraction quality is verified (non-zero LOC indexed, zero compiler build bypasses, custom project wrappers modeled via local **CodeQL Data Extensions YAML** for in-house DB/auth/exec wrappers).
   - Always pass explicit `.qls` suite files cleanly offline rather than implicit default suites that drop experimental/high-signal security queries silently.

### 3.1 Minimal Offline Semgrep Local Taint Template (Reference)
```yaml
rules:
  - id: local-unparameterized-sink
    languages: [python, javascript, typescript, go]
    message: "Potential untrusted data reaching privileged sink without validation/sanitization"
    severity: WARNING
    mode: taint
    pattern-sources:
      - pattern: request.$METHOD(...)
    pattern-sanitizers:
      - pattern: validate_safe($X)
    pattern-sinks:
      - pattern: cursor.execute($QUERY, ...)
```

---

## 4. FALSE-POSITIVE GATE (`fp-check`) & PARALLEL `insecure-defaults` AUDIT

### 4.1 Systematic `fp-check` Triage Workflow
Before raising ANY SAST alert, LLM lead, or SARIF hit to `confirmed`:
1. **Step 0 — Plain-Text Claim Restatement:** Write `[Caller] -> [Unchecked Input] -> [Exact File:Line] -> [Crossed Boundary] -> [Concrete Impact]`. Half of weak pattern alerts collapse immediately when restated clearly.
2. **Route Standard vs. Deep Verification:**
   - **Standard Linear Check:** Single-file, synchronous, classic sink -> verify upstream validator/sanitizer + framework escaping + real attacker reachability.
   - **Escalate to Deep Verification Immediately** if the candidate spans **3+ modules/services**, relies on **async/TOCTOU/race timing**, involves **logic without explicit spec**, or returned ambiguous results.
3. **Check Exploit Chain Synergy:** Before discarding individually bounded low/informational leads (e.g., open internal redirect + missing CORS `Origin` + non-rotating session), evaluate whether two failed candidates **chain across boundaries** into an impact breach.

### 4.2 Parallel `insecure-defaults` Sweep (Fail-Open Defaults)
Specifically hunt environment/library defaults where absent configuration fails **open** instead of failing closed:
- Hardcoded cryptographic/JWT/cookie secret fallbacks (`os.environ.get("SECRET", "dev-secret")`, `process.env.JWT_KEY || "changeme"`).
- Default permissive CORS (`origin: true` / `*` + credentials), TLS skip flags (`NODE_TLS_REJECT_UNAUTHORIZED=0`), auth middleware opt-out flags, default enabled introspection/admin/debug routes in non-dev profiles, and silent RBAC allow-on-error catch blocks.
- **Refutation Requirement:** Pair every suspected fail-open default with a counter-check confirming production deployment/entrypoint actually executes without external override (otherwise classify cleanly as `needs_validation` per [`AUDIT-CORE-METHODOLOGY.md`](AUDIT-CORE-METHODOLOGY.md)).
