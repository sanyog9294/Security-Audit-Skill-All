---
description: Run universal non-destructive multi-domain & multi-language security audit across the target or current workspace
argument-hint: "[target-path-or-url]"
---

Execute the **Security Audit Skill All** audit workflow targeting `$ARGUMENTS` (defaulting to the current workspace if empty).

1. Locate the Security Audit Skill Suite root (`{{PLUGIN_ROOT}}`, `~/.agents/skills/security-audit-skill-all`, `~/.codex/skills/security-audit-skill-all`, or `~/.codex/plugins/security-audit-skill-all`) and its skill directory `skills/security-audit-skill-all/`.
2. Read `skills/security-audit-skill-all/SKILL.md` along with `references/AUDIT-CORE-METHODOLOGY.md`, `references/AUDIT-RECONNAISSANCE-AND-LEDGER.md`, `references/AUDIT-HUNTING-AND-VALIDATION.md`, `references/AUDIT-THREAT-MODELING-AND-ARCHITECTURE.md`, and `references/AUDIT-DIFFERENTIAL-AND-VARIANT-ANALYSIS.md` to enforce read-only, zero-telemetry offline evidence contracts (`--metrics=off --offline`), `confirmed` vs. `needs_validation` separation, `{PROJECT}-{DOMAIN}-{SEQ}` IDs, severity caps, and secret redaction.
3. Run runtime/dependency/OS EOL currency extraction (`references/AUDIT-DEPENDENCY-RUNTIME-AND-EOL.md`, `scripts/check_versions_eol.py`), multi-language scans from `references/LANGUAGE-GREP-PATTERNS.md`, load relevant frontend/backend/domain `references/AUDIT-*.md` modules, cross-check `references/Universal_Cybersecurity_Attack_Encyclopedia.md` (`532` entries), validate JSON ledgers/findings with `validators/`, generate the standardized report using `references/REPORT-TEMPLATE.md`, and compile the executive PDF with `scripts/generate_pdf_report.py`.
