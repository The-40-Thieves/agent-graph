#!/usr/bin/env bash
# Scheduled / Windmill low-priority indexer for Linux hosts (e.g. remote-linux).
# Usage:
#   ./hooks/windmill-refresh.sh                  # incremental extract + search index
#   ./hooks/windmill-refresh.sh --nightly-verify # incremental refresh + mirror verify + doctor

set -euo pipefail

OUT_DIR="${AGENT_GRAPH_OUT:-${HOME}/.agent-graph}"
LOG_PATH="${OUT_DIR}/refresh.log"
mkdir -p "$OUT_DIR"

NIGHTLY_VERIFY=0
if [ "${1:-}" = "--nightly-verify" ]; then
  NIGHTLY_VERIFY=1
fi

BIN="$(command -v agent-graph || true)"
if [ -z "$BIN" ] && [ -x "${HOME}/.cargo/bin/agent-graph" ]; then
  BIN="${HOME}/.cargo/bin/agent-graph"
fi
if [ -z "$BIN" ]; then
  echo "agent-graph binary not found" >&2
  exit 1
fi

run_low_prio() {
  if command -v ionice >/dev/null 2>&1 && command -v nice >/dev/null 2>&1; then
    nice -n 15 ionice -c 3 "$@"
  elif command -v nice >/dev/null 2>&1; then
    nice -n 15 "$@"
  else
    "$@"
  fi
}

STAMP="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
run_low_prio "$BIN" refresh --out "$OUT_DIR" --quiet >>"$LOG_PATH" 2>&1

if [ "$NIGHTLY_VERIFY" -eq 1 ]; then
  run_low_prio "$BIN" mirror verify --out "$OUT_DIR" >>"$LOG_PATH" 2>&1
  run_low_prio "$BIN" doctor --out "$OUT_DIR" --json >>"$LOG_PATH" 2>&1 || true
fi

if [ "$(wc -l < "$LOG_PATH" 2>/dev/null || echo 0)" -gt 2000 ]; then
  tail -n 1000 "$LOG_PATH" > "${LOG_PATH}.tmp" && mv "${LOG_PATH}.tmp" "$LOG_PATH"
fi

printf '%s [ok] windmill-refresh nightly=%s\n' "$STAMP" "$NIGHTLY_VERIFY" >> "$LOG_PATH"
