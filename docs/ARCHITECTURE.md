# Architecture & Engineering Overview

This document explains how **Security-Audit-Skill-All (`v3.0.3`)** works internally across AI agent harnesses, execution stages, offline scripts, and schema validators.

---

## 1. Repository Layout

```text
Security-Audit-Skill-All/
├── SKILL.md                         # Master orchestrator manual & 6-stage engine
├── AUDIT-*.md (25 modules)          # Domain, language, architecture, differential & availability playbooks
├── CROSS-REFERENCE-MATRIX.md        # Maps 28 domains + 40+ stacks to modules
├── LANGUAGE-GREP-PATTERNS.md        # Multi-language sink & secret regex reference
├── Universal_Cybersecurity_Attack_Encyclopedia.md  # 532 cataloged weakness classes + §19 discovery
├── REPORT-TEMPLATE.md               # Standardized executive & technical report structure
├── data/
│   └── eol-baseline.json            # Offline runtime, framework, and OS EOL/LTS dataset
├── scripts/
│   ├── check_versions_eol.py        # Offline EOL/CVE & stack inventory CLI (`--allow-online` opt-in)
│   └── generate_pdf_report.py       # Markdown-to-PDF renderer using local Edge/Chrome headless
├── validators/
│   ├── report-schema.json           # JSON Schema contract for findings & coverage ledger
│   ├── validate-findings.cjs        # Zero-dependency findings validator + adversarial guards
│   ├── validate-coverage-ledger.cjs # Zero-dependency RFC 3986 coverage ledger validator
│   └── *.test.cjs                   # Node built-in test runner suites (`node --test`)
├── tests/
│   ├── test_check_versions_eol.py   # EOL evaluation, private filter, and host probe tests
│   └── test_suite_integrity.py      # Manifest parity, link integrity, POSIX guard, & PDF safety tests
├── install.ps1 / uninstall.ps1      # Windows installer (NTFS junctions or filtered copy)
├── install.sh  / uninstall.sh       # Linux/macOS installer (Bash >= 3.2 safe, symlinks or filtered tar copy)
└── .{claude-plugin,codex-plugin,agents,opencode,codex,gemini}/  # Native cross-harness manifests
```

---

## 2. Six-Stage Audit Pipeline

1. **Phase 1 — 4-Track Recon & Currency Baseline:** Builds an architecture baseline (`architecture.md`), extracts runtime/library/OS EOL currency via [scripts/check_versions_eol.py](../scripts/check_versions_eol.py), and initializes `coverage-ledger.json`.
2. **Phase 2 — Multi-Wave Hunting & Critics:** Runs isolated read-only hunters across matching language/domain modules (`AUDIT-*.md`) and encyclopedia categories, followed by Coverage-Critic review.
3. **Phase 3 — Adversarial Candidate Verification:** Fresh verifiers independently attempt refutation, grading each candidate as `confirmed`, `needs_validation` (**no severity**), or `rejected`.
4. **Phase 4 — Machine Schema Gate:** Validates both JSON outputs deterministically with `node validators/validate-findings.cjs` and `node validators/validate-coverage-ledger.cjs`.
5. **Phase 5 — Independent Record Verification:** Confirms line traces, severity alignment (`overall_severity <= impact`), and remediation notes match actual workspace state.
6. **Phase 6 — Report & Executive PDF Generation:** Populates [REPORT-TEMPLATE.md](../REPORT-TEMPLATE.md) and compiles a print-ready A4 PDF via [scripts/generate_pdf_report.py](../scripts/generate_pdf_report.py).

---

## 3. Defense-in-Depth Design Controls

- **Zero External Runtime Dependencies:** Both Node.js and Python utilities rely exclusively on language standard libraries (`node:fs`, `node:test`, `json`, `urllib`, `subprocess`, `html`) so environments never pull unpinned third-party packages.
- **Host/Target Isolation:**
  - `validate-*.cjs` rejects symlinks and FIFOs (`O_NOFOLLOW | O_NONBLOCK` on POSIX) and catches cyclic JSON schemas with `WeakSet`.
  - `check_versions_eol.py` and `generate_pdf_report.py` filter CWD and target workspace directories out of executable `PATH` lookups (`_safe_which`, `find_browser_executable`), enforce `10 MiB` file read bounds, block private package identifiers from network egress, and strip `file://///` / UNC / `javascript:` schemes before HTML/PDF rendering.
  - `install.ps1` / `install.sh` / `uninstall.*` validate canonical ancestors to prevent junction/symlink escapes into the source repository or filesystem root, and apply strict allowlist filtering when creating copied bundles.
