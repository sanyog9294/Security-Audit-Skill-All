---
description: Run a comprehensive, non-destructive multi-domain and multi-language security audit on the specified target or current workspace.
argument-hint: [target-path-url-or-scope]
---

Execute the **Security Audit Skill All (`/security-audit-skill-all`)** audit workflow on target scope: `$ARGUMENTS` (default to the current workspace directory if `$ARGUMENTS` is empty).

### Execution Steps
1. Locate the installed Security Audit Skill Suite root (`{{PLUGIN_ROOT}}`, `.`, `~/.agents/skills/security-audit-skill-all`, `~/.claude/plugins/security-audit-skill-all`, or `~/.gemini/config/plugins/security-audit-skill-all`) and its skill folder `skills/security-audit-skill-all/`.
2. Read `skills/security-audit-skill-all/SKILL.md` and `references/AUDIT-CORE-METHODOLOGY.md`, `references/AUDIT-RECONNAISSANCE-AND-LEDGER.md`, `references/AUDIT-HUNTING-AND-VALIDATION.md`, `references/AUDIT-THREAT-MODELING-AND-ARCHITECTURE.md`, and `references/AUDIT-DIFFERENTIAL-AND-VARIANT-ANALYSIS.md` from that suite root to load Guidance vs. Full Audit mode, run profiles (`quick`/`standard`/`deep`/`scoped`), 4-track recon, RFC 3986 coverage ledger rules, and strictly non-destructive, zero-outbound-telemetry boundaries (`--metrics=off --offline`, `--no-verification`, `--no-llm`).
3. Detect all target domains and every frontend, backend, database, mobile, smart-contract, shell, or IaC language present, extract runtime/library/OS versions via `references/AUDIT-DEPENDENCY-RUNTIME-AND-EOL.md` (`scripts/check_versions_eol.py`), then run `references/LANGUAGE-GREP-PATTERNS.md` and load every matching `references/AUDIT-*.md` module (including `references/AUDIT-RESOURCE-EXHAUSTION-AND-AVAILABILITY.md`) and `references/Universal_Cybersecurity_Attack_Encyclopedia.md` (`532` entries).
4. Separate independent verification (`confirmed` vs. `needs_validation` [no severity] vs. `rejected`), validate JSON schemas (`validators/validate-findings.cjs`, `validators/validate-coverage-ledger.cjs`) when running structured ledgers, populate `references/REPORT-TEMPLATE.md` (`{ProjectName}_Security_Audit_Report_YYYY-MM-DD.md`), and compile executive PDF via `scripts/generate_pdf_report.py`.
