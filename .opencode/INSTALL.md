# Installing `security-audit-skill-all` in OpenCode

## Option 1: Automated One-Command Installer (Recommended)
Run from the repository root:
- **Windows (PowerShell):** `.\install.ps1 -Target opencode` (or `.\install.ps1` for all detected agents)
- **macOS / Linux:** `bash install.sh --target opencode` (or `bash install.sh` for all detected agents)

This installs:
- Custom slash command `/security-audit-skill-all` -> `~/.config/opencode/commands/security-audit-skill-all.md`
- Open Agent Skill entry -> `~/.agents/skills/security-audit-skill-all/` and `~/.config/opencode/skills/security-audit-skill-all/`
- Portable Auditor Agent -> `~/.config/opencode/agents/security-auditor.md`
- OpenCode JS plugin wrapper -> `~/.config/opencode/plugins/security-audit-skill-all/`

## Option 2: Direct `opencode.json` / `opencode.jsonc` Reference
Add this repository (or Git URL) to your global or project `opencode.jsonc`:
```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "plugin": [
    "security-audit-skill-all@git+https://github.com/sanyog9294/Security-Audit-Skill-All.git"
  ]
}
```
Once installed, restart OpenCode and invoke `/security-audit-skill-all <target-or-scope>`.
