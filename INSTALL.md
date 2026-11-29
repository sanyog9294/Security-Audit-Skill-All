# INSTALLING `security-audit-skill-all` ACROSS ALL AI AGENTS

This repository ships native manifests, slash commands, portable skills, subagents, and automated installers so **one single repository** works across **Google Antigravity**, **OpenAI Codex**, **OpenCode**, **Claude Code**, **Cursor**, **Gemini CLI**, and any **Agent Skills (`~/.agents/skills/`)** compatible tool.

---

## 1. One-Command Local Computer Install (Recommended)

### Windows (PowerShell)
```powershell
cd D:\Security-Audit-Skill-All
.\install.ps1                # Auto-detect all installed AI agents & link via NTFS Junction
.\install.ps1 -Target all    # Pre-install for EVERY supported agent harness
.\install.ps1 -Copy          # Copy standalone files instead of directory junctions
.\install.ps1 -DryRun        # Preview changes safely without writing anything
```

### macOS / Linux / WSL
```bash
git clone https://github.com/sanyog9294/Security-Audit-Skill-All.git
cd Security-Audit-Skill-All
bash install.sh              # Auto-detect installed harnesses & symlink
bash install.sh --target all # Pre-install across every harness
```

To uninstall cleanly at any time:
- Windows: `.\uninstall.ps1`
- macOS / Linux: `bash uninstall.sh`

---

## 2. Per-Agent Invocation (`/security-audit-skill-all`)

| AI Agent Harness | Manifest / Discovery Path Included | How to Trigger After Install |
| :--- | :--- | :--- |
| **Google Antigravity** | `plugin.json`, `skills/security-audit-skill-all/SKILL.md`, `agents/security-auditor.md`, `rules/AGENTS.md` | Type `/security-audit-skill-all` (or manage on the Customizations page) |
| **OpenAI Codex** | `.codex-plugin/plugin.json`, `.agents/plugins/marketplace.json`, `.codex/prompts/security-audit-skill-all.md`, `~/.agents/skills/` | Invoke `$security-audit-skill-all` or `/prompts:security-audit-skill-all <target>` |
| **OpenCode** | `.opencode/commands/security-audit-skill-all.md`, `.opencode/plugin.js`, `package.json`, `~/.agents/skills/` | Type `/security-audit-skill-all <target>` in OpenCode TUI |
| **Claude Code** | `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, `commands/security-audit-skill-all.md`, `agents/` | Run `/plugin marketplace add sanyog9294/Security-Audit-Skill-All` then `/security-audit-skill-all <target>` |
| **Gemini CLI** | `.gemini/commands/security-audit-skill-all.toml` + `SKILL.md` | Type `/security-audit-skill-all <target>` |
| **Cursor / GitHub Copilot / Generic** | `skills/security-audit-skill-all/SKILL.md`, `commands/security-audit-skill-all.md`, `~/.agents/skills/` | Run `/security-audit-skill-all` or `npx skills add sanyog9294/Security-Audit-Skill-All` |

---

## 3. GitHub / CLI Package Manager Installation

Once pushed to GitHub (`sanyog9294/Security-Audit-Skill-All`):

- **Agent Skills CLI (`npx skills`):**
  ```bash
  npx skills add sanyog9294/Security-Audit-Skill-All -g -y
  ```
- **Claude Code Marketplace:**
  ```text
  /plugin marketplace add sanyog9294/Security-Audit-Skill-All
  /plugin install security-audit-skill-all
  ```
- **OpenCode (`opencode.jsonc`):**
  ```jsonc
  {
    "$schema": "https://opencode.ai/config.json",
    "plugin": ["security-audit-skill-all@git+https://github.com/sanyog9294/Security-Audit-Skill-All.git"]
  }
  ```

---

## 4. Per-Repository (Zero Global Install) Usage

Copy or submodule the `.agents/` or `.claude/` / `.opencode/` directories into any project, or add a project skill reference pointing to your cloned `Security-Audit-Skill-All` directory, then run `/security-audit-skill-all`.
