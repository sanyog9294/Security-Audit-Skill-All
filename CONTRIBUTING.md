# Contributing to Security-Audit-Skill-All

Thank you for helping improve **Security-Audit-Skill-All**. Please keep every change aligned with our core mission: **strictly non-destructive, offline-first, zero-telemetry defensive security auditing** with zero third-party runtime dependencies.

---

## Development Prerequisites

- **Node.js** `>= 22` (standard library only — `0` npm dependencies)
- **Python** `>= 3.12` (standard library only — `0` PyPI dependencies)
- Optional on macOS/Linux: `bash` for syntax checking shell installers (`bash -n`)

---

## Local Verification Workflow

Run all checks from the repository root before opening a pull request:

```bash
# Node.js validator unit tests + Python unit & suite-integrity tests
npm test

# Individual test suites (optional)
node --test validators/*.test.cjs
PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests -v

# Syntax checks for Python tooling and POSIX installers
PYTHONDONTWRITEBYTECODE=1 python -m py_compile scripts/check_versions_eol.py scripts/generate_pdf_report.py
bash -n install.sh uninstall.sh
```

> **Note for Windows contributors:** Four POSIX `O_NOFOLLOW | O_NONBLOCK` FIFO/symlink unit tests inside `validators/*.test.cjs` automatically skip on Windows (`win32`) and execute in full on Linux CI ([`.github/workflows/ci.yml`](https://github.com/sanyog9294/Security-Audit-Skill-All/blob/main/.github/workflows/ci.yml)).

---

## Key Maintenance Rules

1. **Manifest Version Parity:** Every release must keep the `"version"` field synchronized across:
   - [package.json](package.json)
   - [plugin.json](plugin.json)
   - [.claude-plugin/plugin.json](.claude-plugin/plugin.json)
   - [.claude-plugin/marketplace.json](.claude-plugin/marketplace.json)
   - [.codex-plugin/plugin.json](.codex-plugin/plugin.json)
   - [.agents/plugins/marketplace.json](.agents/plugins/marketplace.json)
   - [index.js](index.js)
   - Verified automatically by [tests/test_suite_integrity.py](tests/test_suite_integrity.py).
2. **Valid Markdown Links & Continuous Catalog Numbering:**
   - [tests/test_suite_integrity.py](tests/test_suite_integrity.py) verifies that every relative link across root, `docs/`, and `skills/security-audit-skill-all/` points to a real file and that entry numbers in [Universal_Cybersecurity_Attack_Encyclopedia.md](skills/security-audit-skill-all/references/Universal_Cybersecurity_Attack_Encyclopedia.md) remain contiguous (`1..532` unless expanded with matching counts).
3. **Zero Third-Party Runtime Dependencies:** Keep [validators/](validators/report-schema.json), [scripts/check_versions_eol.py](scripts/check_versions_eol.py), and [scripts/generate_pdf_report.py](scripts/generate_pdf_report.py) strictly pure-stdlib so air-gapped and sandboxed audits remain self-contained.
4. **Installer Safety & Clean Repository State:**
   - Never commit generated self-audit reports (`*_Security_Audit_Report_*`), `__pycache__/`, `scratch/`, or `artifacts/`.
   - Ensure changes to [install.sh](install.sh) / [uninstall.sh](uninstall.sh) remain safe under `set -u` on Bash `<= 4.3` (macOS `/bin/bash 3.2`).
5. **Reinstalling Locally After Edits:**
   - Windows: `.\install.ps1 -Copy` (or `.\install.ps1` for junction links)
   - macOS / Linux: `bash install.sh`
