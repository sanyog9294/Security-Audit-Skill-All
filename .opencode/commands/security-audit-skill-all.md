---
description: Run comprehensive non-destructive multi-domain & multi-language security audit (/security-audit-skill-all)
---

Execute the **Security Audit Skill All** non-destructive security audit workflow on: `$ARGUMENTS` (if empty, audit the current working repository/directory).

1. Locate the Security Audit Skill Suite root (`{{PLUGIN_ROOT}}`, `~/.agents/skills/security-audit-skill-all`, or `~/.config/opencode/skills/security-audit-skill-all`).
2. Load `skills/security-audit-skill-all/SKILL.md` and `references/AUDIT-CORE-METHODOLOGY.md`, `references/AUDIT-RECONNAISSANCE-AND-LEDGER.md`, `references/AUDIT-HUNTING-AND-VALIDATION.md`, `references/AUDIT-THREAT-MODELING-AND-ARCHITECTURE.md`, `references/AUDIT-DIFFERENTIAL-AND-VARIANT-ANALYSIS.md`, and `references/CROSS-REFERENCE-MATRIX.md` from the suite root.
3. Detect all infrastructure surfaces and all frontend/backend/database/smart-contract languages in the target, run runtime/dependency/OS EOL currency extraction (`references/AUDIT-DEPENDENCY-RUNTIME-AND-EOL.md`, `scripts/check_versions_eol.py`) and offline zero-telemetry checks from `references/LANGUAGE-GREP-PATTERNS.md`, and inspect every applicable `references/AUDIT-*.md` module (including `references/AUDIT-RESOURCE-EXHAUSTION-AND-AVAILABILITY.md`) plus `references/Universal_Cybersecurity_Attack_Encyclopedia.md` (`532` entries).
4. Verify findings independently (`confirmed` vs `needs_validation`), validate schemas (`validators/`), redact live credentials, write `{ProjectName}_Security_Audit_Report_YYYY-MM-DD.md` following `references/REPORT-TEMPLATE.md`, and compile an executive PDF using `scripts/generate_pdf_report.py`.
