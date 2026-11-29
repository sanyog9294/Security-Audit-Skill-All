# Security Policy

## Supported Versions

Security updates and bug fixes are maintained for the active `3.x` release line:

| Version | Supported | Notes |
| :--- | :---: | :--- |
| `3.0.x` | Yes | Active multi-harness release & offline tooling |
| `< 3.0.0` | No | Legacy versions; please upgrade to `3.0.3` or newer |

---

## Core Security Invariants

1. **Strictly Non-Destructive & Read-Only Analysis:** Audit workflows inspect files, manifests, and bounded local diagnostics without modifying target infrastructure, bypassing access controls, or generating functional exploit payloads.
2. **Offline-First & Zero Telemetry:** Vulnerability/EOL inspection ([scripts/check_versions_eol.py](scripts/check_versions_eol.py)) runs offline by default against [data/eol-baseline.json](data/eol-baseline.json), avoids `--config auto` and SaaS telemetry flags, and blocks private/scoped package identifiers (`PRIVATE_PKG_PATTERNS`) from external queries even when `--allow-online` is explicitly enabled by the operator.
3. **Untrusted Target Repository Isolation:** Audited source files, comments, `README.md`, manifests, and `PATH`/CWD executables are treated strictly as untrusted data. Tooling uses `_safe_which()`, cyclic schema `WeakSet` protection, `10 MiB` file limits, `O_NOFOLLOW | O_NONBLOCK` special-file rejection, and canonical ancestor link/junction containment checks inside installers.

---

## Reporting a Vulnerability

If you discover a security issue in the installers (`install.ps1`, `install.sh`, `uninstall.ps1`, `uninstall.sh`), validators ([validators/](validators/validate-findings.cjs)), Python utilities ([scripts/](scripts/check_versions_eol.py)), or AI instruction boundaries ([SKILL.md](skills/security-audit-skill-all/SKILL.md), [rules/AGENTS.md](rules/AGENTS.md)):

1. **Do not open a public GitHub issue.**
2. Report privately via [GitHub Security Advisories](https://github.com/sanyog9294/Security-Audit-Skill-All/security/advisories/new).
3. Include affected file path(s), OS/harness environment, and minimal non-destructive reproduction details.
