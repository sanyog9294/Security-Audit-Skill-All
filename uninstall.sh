#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SLUG="security-audit-skill-all"
HOME_DIR="${HOME}"
DRY_RUN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --home)
      [[ $# -lt 2 || -z "${2}" ]] && { echo "--home requires a non-empty path" >&2; exit 1; }
      HOME_DIR="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

canon_dir() {
  local p="$1"
  local cur="${p%/}"
  [[ -z "$cur" ]] && cur="/"
  local -a tail_parts=()
  while [[ ! -d "$cur" && "$cur" != "/" && "$cur" != "." ]]; do
    local seg="${cur##*/}"
    local next="${cur%/*}"
    [[ "$next" == "$cur" ]] && next="."
    if [[ "$seg" == "." ]]; then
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

assert_safe_target() {
  local p="$1"
  local parent_canon leaf_canon
  parent_canon="$(canon_dir "$(dirname "${p}")")"
  leaf_canon="$(canon_dir "${p}")"
  if [[ "${parent_canon}" == "${SCRIPT_DIR}" || "${parent_canon}" == "${SCRIPT_DIR}/"* || "${leaf_canon}" == "${SCRIPT_DIR}" || "${leaf_canon}" == "${SCRIPT_DIR}/"* ]]; then
    echo "Refusing uninstall path inside source repository: ${p}" >&2
    exit 1
  fi
}

[[ -z "${HOME_DIR}" || "${HOME_DIR}" == *$'\n'* ]] && { echo "Invalid --home path" >&2; exit 1; }
HOME_DIR="$(canon_dir "${HOME_DIR}")"
[[ "${HOME_DIR}" == "/" ]] && { echo "Refusing filesystem root as --home" >&2; exit 1; }
if [[ "${HOME_DIR}" == "${SCRIPT_DIR}" || "${HOME_DIR}" == "${SCRIPT_DIR}/"* ]]; then
  echo "Refusing --home inside source repository: ${HOME_DIR}" >&2
  exit 1
fi

BUNDLES=(
  ".agents/skills/${SLUG}"
  ".gemini/config/plugins/${SLUG}"
  ".gemini/config/skills/${SLUG}"
  ".codex/plugins/${SLUG}"
  ".codex/skills/${SLUG}"
  ".config/opencode/skills/${SLUG}"
  ".config/opencode/plugins/${SLUG}"
  ".claude/plugins/${SLUG}"
  ".claude/skills/${SLUG}"
  ".cursor/skills/${SLUG}"
)

FILES=(
  ".codex/prompts/${SLUG}.md"
  ".config/opencode/commands/${SLUG}.md"
  ".config/opencode/agents/security-auditor.md"
  ".claude/commands/${SLUG}.md"
  ".claude/agents/security-auditor.md"
  ".cursor/commands/${SLUG}.md"
  ".gemini/commands/${SLUG}.toml"
)

for rel in "${BUNDLES[@]}"; do
  p="${HOME_DIR}/${rel}"
  assert_safe_target "${p}"
  if [[ -L "${p}" ]]; then
    echo "Remove symlink: ${p}"
    [[ "${DRY_RUN}" -eq 0 ]] && rm -f "${p}"
  elif [[ -d "${p}" ]]; then
    echo "Remove directory: ${p}"
    [[ "${DRY_RUN}" -eq 0 ]] && rm -rf "${p}"
  fi
done

for rel in "${FILES[@]}"; do
  p="${HOME_DIR}/${rel}"
  assert_safe_target "${p}"
  if [[ -e "${p}" || -L "${p}" ]]; then
    echo "Remove file: ${p}"
    [[ "${DRY_RUN}" -eq 0 ]] && rm -f "${p}"
  fi
done

echo "Uninstall complete."
