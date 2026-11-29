# Changelog

All notable changes to **Security-Audit-Skill-All** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [3.0.3] - 2026-11-29

### Fixed
- Guarded empty array expansion (`${tail_parts[@]+"${tail_parts[@]}"}` and `tar_items` length check) in [install.sh](install.sh) and [uninstall.sh](uninstall.sh) for compatibility with Bash `<= 4.3` and macOS `/bin/bash 3.2` under `set -u`.
- Normalized `..` and `.` path components inside `canon_dir()` and checked both `parent_canon` and `leaf_canon` in [uninstall.sh](uninstall.sh) before removing installed files or symlinks.
- Handled explicit boolean `"eol": true` / `"eol": false` entries cleanly inside [scripts/check_versions_eol.py](scripts/check_versions_eol.py).

### Changed
- Enforced `3.0.3` version parity across all plugin manifests, [index.js](index.js), [README.md](README.md), and automated integrity tests.
- Prepared repository for public GitHub distribution (added `.gitignore`, `.gitattributes`, `.editorconfig`, governance docs, and GitHub templates).

## [3.0.2] - 2026-11-29

### Fixed
- Added `O_NOFOLLOW | O_NONBLOCK` FIFO/symlink rejection and safe cyclic schema handling (`WeakSet`) across [validators/validate-findings.cjs](validators/validate-findings.cjs) and [validators/validate-coverage-ledger.cjs](validators/validate-coverage-ledger.cjs).
- Hardened [install.ps1](install.ps1) and [uninstall.ps1](uninstall.ps1) with ancestor reparse-point/junction traversal validation and allowlisted copy filtering.
- Normalized Windows/UNC `file:///` href neutralization and multi-page pagination CSS in [scripts/generate_pdf_report.py](scripts/generate_pdf_report.py).

## [3.0.1] - 2026-11-29

### Fixed
- Hardened `_safe_which()` in [scripts/check_versions_eol.py](scripts/check_versions_eol.py) and `find_browser_executable()` in [scripts/generate_pdf_report.py](scripts/generate_pdf_report.py) to ignore CWD and audited-repository `PATH` entries.
- Added private/internal package filtering (`PRIVATE_PKG_PATTERNS`) and `10 MiB` manifest/markdown size guards (`MAX_MANIFEST_BYTES`, `MAX_MARKDOWN_BYTES`).
- Updated [`SKILL.md`](skills/security-audit-skill-all/SKILL.md) and `.opencode/INSTALL.md` to explicitly enforce untrusted-repository prompt-injection boundaries and non-squattable repository references.

## [3.0.0] - 2026-11-29

### Added
- Universal 6-stage ledger-driven security audit harness across 25 `AUDIT-*.md` modules and `532` cataloged entries in [`Universal_Cybersecurity_Attack_Encyclopedia.md`](skills/security-audit-skill-all/references/Universal_Cybersecurity_Attack_Encyclopedia.md).
- Native multi-harness packaging for Google Antigravity, OpenAI Codex, OpenCode, Claude Code, Gemini CLI, and Agent Skills (`~/.agents/skills/`).
- Zero-dependency Node.js JSON validators ([validators/](validators/report-schema.json)) and Python EOL/CVE baseline & executive PDF reporting scripts ([scripts/check_versions_eol.py](scripts/check_versions_eol.py), [scripts/generate_pdf_report.py](scripts/generate_pdf_report.py)).
- GitHub Actions CI verification workflow ([ci.yml](https://github.com/sanyog9294/Security-Audit-Skill-All/blob/main/.github/workflows/ci.yml)).
