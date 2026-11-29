#!/usr/bin/env bash
set -euo pipefail

# Universal multi-agent installer for Security-Audit-Skill-All
# Supports Antigravity, OpenAI Codex, OpenCode, Claude Code, Cursor, Gemini CLI, and ~/.agents/skills

SCRIPT_DIR="$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SLUG="security-audit-skill-all"
TARGET="auto"
HOME_DIR="${HOME}"
COPY_MODE=0
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: ./install.sh [options]
  --target <auto|all|antigravity|codex|opencode|claude|agents|cursor|gemini>
  --home <path>     Override target home directory (default: $HOME)
  --copy            Copy files instead of creating symlinks
  --dry-run         Preview actions without modifying the filesystem
  -h, --help        Show this help text
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target)
      [[ $# -lt 2 || -z "${2}" ]] && { echo "--target requires a value" >&2; usage; exit 1; }
      TARGET="$2"; shift 2 ;;
    --home)
      [[ $# -lt 2 || -z "${2}" ]] && { echo "--home requires a non-empty path" >&2; usage; exit 1; }
      HOME_DIR="$2"; shift 2 ;;
    --copy) COPY_MODE=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

case "${TARGET}" in
  auto|all|antigravity|codex|opencode|claude|agents|cursor|gemini) ;;
  *) echo "Invalid --target: ${TARGET}" >&2; usage; exit 1 ;;
esac

canon_dir() {
  local p="$1"
  local cur="${p%/}"
  [[ -z "$cur" ]] && cur="/"
  local -a tail_parts=()
  while [[ ! -d "$cur" && "$cur" != "/" && "$cur" != "." ]]; do
    local seg="${cur##*/}"
    local next="${cur%/*}"
    [[ "$next" == "$cur" ]] && next="."
    if [[ "$seg" == ".." && -d "$next" ]]; then
      cur="$(cd -P "$next/.." 2>/dev/null && pwd)" || break
    elif [[ "$seg" == "." ]]; then
      cur="$next"
    else
      tail_parts=("$seg" ${tail_parts[@]+"${tail_parts[@]}"})
      cur="$next"
    fi
  done
  local base_resolved
  if [[ -d "$cur" ]]; then
    base_resolved="$(cd -P "$cur" && pwd)"
  else
    base_resolved="$cur"
  fi
  local res="$base_resolved"
  local part
  for part in ${tail_parts[@]+"${tail_parts[@]}"}; do
    [[ -z "$part" || "$part" == "." ]] && continue
    if [[ "$part" == ".." ]]; then
      res="${res%/*}"
      [[ -z "$res" ]] && res="/"
    else
      res="${res%/}/${part}"
    fi
  done
  printf '%s' "$res"
}

[[ -z "${HOME_DIR}" || "${HOME_DIR}" == *$'\n'* ]] && { echo "Invalid --home path" >&2; exit 1; }
HOME_DIR="$(canon_dir "${HOME_DIR}")"
[[ "${HOME_DIR}" == "/" ]] && { echo "Refusing filesystem root as --home" >&2; exit 1; }
if [[ "${HOME_DIR}" == "${SCRIPT_DIR}" || "${HOME_DIR}" == "${SCRIPT_DIR}/"* ]]; then
  echo "Refusing --home inside source repository: ${HOME_DIR}" >&2
  exit 1
fi

assert_safe_dest() {
  local dest="$1"
  local canon
  canon="$(canon_dir "${dest}")"
  if [[ -z "${canon}" || "${canon}" == "/" ]]; then
    echo "Refusing unsafe root destination: ${dest}" >&2
    exit 1
  fi
  if [[ "${canon}" == "${SCRIPT_DIR}" || "${canon}" == "${SCRIPT_DIR}/"* ]]; then
    echo "Refusing destination inside source repo: ${dest}" >&2
    exit 1
  fi
}

render_root_placeholder() {
  local src="$1"
  local dest="$2"
  local replacement="$3"
  if [[ "${replacement}" == *$'\n'* || "${replacement}" == *"{{PLUGIN_ROOT}}"* ]]; then
    echo "Refusing unsafe placeholder replacement characters" >&2
    exit 1
  fi
  local tmp
  tmp="$(mktemp "${dest}.tmp.XXXXXX")"
  PLUGIN_ROOT_VAL="${replacement}" awk '{
    val = ENVIRON["PLUGIN_ROOT_VAL"]
    out = ""
    while ((i = index($0, "{{PLUGIN_ROOT}}")) > 0) {
      out = out substr($0, 1, i - 1) val
      $0 = substr($0, i + 15)
    }
    print out $0
  }' "${src}" > "${tmp}"
  mv -f "${tmp}" "${dest}"
}

log_action() {
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "[DRY-RUN] $1"
  else
    echo "[INSTALL] $1"
  fi
}

install_bundle() {
  local dest="$1"
  local force_copy="${2:-0}"
  local parent
  parent="$(dirname "$dest")"

  assert_safe_dest "${dest}"

  if [[ ! -d "${parent}" ]]; then
    log_action "Create directory: ${parent}"
    [[ "${DRY_RUN}" -eq 0 ]] && mkdir -p "${parent}"
  fi

  if [[ -L "${dest}" ]]; then
    log_action "Remove existing symlink: ${dest}"
    [[ "${DRY_RUN}" -eq 0 ]] && rm -f "${dest}"
  elif [[ -d "${dest}" ]]; then
    log_action "Replace existing directory: ${dest}"
    [[ "${DRY_RUN}" -eq 0 ]] && rm -rf "${dest}"
  fi

  if [[ "${COPY_MODE}" -eq 1 || "${force_copy}" -eq 1 ]]; then
    log_action "Copy plugin bundle -> ${dest}"
    if [[ "${DRY_RUN}" -eq 0 ]]; then
      mkdir -p "${dest}"
      local -a tar_items=()
      local item
      for item in plugin.json index.js package.json LICENSE install.ps1 install.sh uninstall.ps1 uninstall.sh assets data docs validators scripts tests skills commands agents rules .codex-plugin .claude-plugin .agents .opencode .codex .gemini; do
        [[ -e "${SCRIPT_DIR}/${item}" ]] && tar_items+=("${item}")
      done
      for item in "${SCRIPT_DIR}"/*.md; do
        [[ -e "${item}" ]] || continue
        local b="${item##*/}"
        [[ "${b}" == *_Security_Audit_Report_* || "${b}" == "architecture.md" ]] && continue
        tar_items+=("${b}")
      done
      if (( ${#tar_items[@]} > 0 )); then
        tar --exclude='__pycache__' --exclude='*.pyc' --exclude='.env*' --exclude='*_Security_Audit_Report_*' --exclude='artifacts' --exclude='scratch' -C "${SCRIPT_DIR}" -cf - "${tar_items[@]}" | tar -C "${dest}" -xf -
      fi
      if [[ -f "${dest}/skills/${SLUG}/SKILL.md" ]]; then
        render_root_placeholder "${dest}/skills/${SLUG}/SKILL.md" "${dest}/skills/${SLUG}/SKILL.md" "${dest}"
      fi
    fi
  else
    log_action "Symlink ${dest} -> ${SCRIPT_DIR}"
    [[ "${DRY_RUN}" -eq 0 ]] && ln -s "${SCRIPT_DIR}" "${dest}"
  fi
}

install_template() {
  local src="$1"
  local dest="$2"
  local resolved_root="$3"
  [[ -f "${src}" ]] || return 0
  assert_safe_dest "${dest}"
  if [[ -e "${dest}" && "${src}" -ef "${dest}" ]]; then
    echo "Refusing in-place template truncation: ${dest}" >&2
    exit 1
  fi
  local parent
  parent="$(dirname "${dest}")"
  if [[ ! -d "${parent}" ]]; then
    log_action "Create directory: ${parent}"
    [[ "${DRY_RUN}" -eq 0 ]] && mkdir -p "${parent}"
  fi
  log_action "Install command/agent file: ${dest}"
  if [[ "${DRY_RUN}" -eq 0 ]]; then
    [[ -L "${dest}" ]] && rm -f "${dest}"
    render_root_placeholder "${src}" "${dest}" "${resolved_root}"
  fi
}

is_selected() {
  local name="$1"
  local detect_rel="$2"
  [[ "${TARGET}" == "all" || "${TARGET}" == "${name}" ]] && return 0
  [[ "${TARGET}" == "auto" && -d "${HOME_DIR}/${detect_rel}" ]] && return 0
  return 1
}

CANONICAL_AGENTS_ROOT="${HOME_DIR}/.agents/skills/${SLUG}"
if [[ "${COPY_MODE}" -eq 1 ]]; then
  case "${TARGET}" in
    antigravity) RESOLVED_ROOT="${HOME_DIR}/.gemini/config/plugins/${SLUG}" ;;
    codex)       RESOLVED_ROOT="${HOME_DIR}/.codex/skills/${SLUG}" ;;
    opencode)    RESOLVED_ROOT="${HOME_DIR}/.config/opencode/skills/${SLUG}" ;;
    claude)      RESOLVED_ROOT="${HOME_DIR}/.claude/skills/${SLUG}" ;;
    cursor)      RESOLVED_ROOT="${HOME_DIR}/.cursor/skills/${SLUG}" ;;
    *)           RESOLVED_ROOT="${CANONICAL_AGENTS_ROOT}" ;;
  esac
else
  RESOLVED_ROOT="${SCRIPT_DIR}"
fi

echo "Security Audit Skill All Installer (Source: ${SCRIPT_DIR})"
echo "Target Mode: ${TARGET} | Home: ${HOME_DIR} | Mode: $( [[ ${COPY_MODE} -eq 1 ]] && echo 'Copy' || echo 'Symlink' )"

# 1. Cross-agent Open Standard
if [[ "${TARGET}" == "auto" || "${TARGET}" == "all" || "${TARGET}" == "agents" || ( "${COPY_MODE}" -eq 1 && "${TARGET}" == "gemini" ) ]]; then
  install_bundle "${CANONICAL_AGENTS_ROOT}"
fi

# 2. Google Antigravity (directory copy ensures plugin loader traverses inner files reliably)
if is_selected "antigravity" ".gemini/config"; then
  install_bundle "${HOME_DIR}/.gemini/config/plugins/${SLUG}" 1
fi

# 3. OpenAI Codex
if is_selected "codex" ".codex"; then
  install_bundle "${HOME_DIR}/.codex/plugins/${SLUG}"
  install_bundle "${HOME_DIR}/.codex/skills/${SLUG}"
  install_template "${SCRIPT_DIR}/.codex/prompts/${SLUG}.md" "${HOME_DIR}/.codex/prompts/${SLUG}.md" "${RESOLVED_ROOT}"
fi

# 4. OpenCode
if is_selected "opencode" ".config/opencode"; then
  install_bundle "${HOME_DIR}/.config/opencode/skills/${SLUG}"
  install_bundle "${HOME_DIR}/.config/opencode/plugins/${SLUG}"
  install_template "${SCRIPT_DIR}/.opencode/commands/${SLUG}.md" "${HOME_DIR}/.config/opencode/commands/${SLUG}.md" "${RESOLVED_ROOT}"
  install_template "${SCRIPT_DIR}/agents/security-auditor.md" "${HOME_DIR}/.config/opencode/agents/security-auditor.md" "${RESOLVED_ROOT}"
fi

# 5. Claude Code
if is_selected "claude" ".claude"; then
  install_bundle "${HOME_DIR}/.claude/plugins/${SLUG}"
  install_bundle "${HOME_DIR}/.claude/skills/${SLUG}"
  install_template "${SCRIPT_DIR}/commands/${SLUG}.md" "${HOME_DIR}/.claude/commands/${SLUG}.md" "${RESOLVED_ROOT}"
  install_template "${SCRIPT_DIR}/agents/security-auditor.md" "${HOME_DIR}/.claude/agents/security-auditor.md" "${RESOLVED_ROOT}"
fi

# 6. Cursor
if is_selected "cursor" ".cursor"; then
  install_bundle "${HOME_DIR}/.cursor/skills/${SLUG}"
  install_template "${SCRIPT_DIR}/commands/${SLUG}.md" "${HOME_DIR}/.cursor/commands/${SLUG}.md" "${RESOLVED_ROOT}"
fi

# 7. Gemini CLI
if [[ "${TARGET}" == "all" || "${TARGET}" == "gemini" || ( "${TARGET}" == "auto" && -d "${HOME_DIR}/.gemini" ) ]]; then
  install_template "${SCRIPT_DIR}/.gemini/commands/${SLUG}.toml" "${HOME_DIR}/.gemini/commands/${SLUG}.toml" "${RESOLVED_ROOT}"
fi

echo "Done! Reload your AI agent session and invoke '/${SLUG}' (or '\$${SLUG}' in Codex)."
