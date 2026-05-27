#!/usr/bin/env zsh
set -eu

SCRIPT_DIR="${0:A:h}"
SKILL_DIR="${SCRIPT_DIR:h}"
ADVISORY="${AUDIT_ADVISORY:-$SKILL_DIR/references/known-advisory.json}"
REPORT_DIR="${AUDIT_REPORT_DIR:-$HOME/.codex/supply-chain-audit-reports}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
REPORT_JSON="$REPORT_DIR/audit-$STAMP.json"
REPORT_TXT="$REPORT_DIR/audit-$STAMP.txt"

mkdir -p "$REPORT_DIR"

ROOT_ARGS=()
if [[ -n "${AUDIT_ROOTS:-}" ]]; then
  IFS=':' read -rA ROOT_LIST <<< "$AUDIT_ROOTS"
else
  ROOT_LIST=("$HOME/.codex" "$HOME/.claude" "$HOME/.gemini" "$HOME")
fi

for root in "${ROOT_LIST[@]}"; do
  if [[ -e "$root" ]]; then
    ROOT_ARGS+=(--root "$root")
  fi
done

python3 -B "$SKILL_DIR/scripts/audit_supply_chain_agents.py" \
  --advisory "$ADVISORY" \
  --include-installed \
  --json-output "$REPORT_JSON" \
  "${ROOT_ARGS[@]}" | tee "$REPORT_TXT"
