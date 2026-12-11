#!/usr/bin/env bash
# Active PreCompact memory loop hook (POSIX).
# Refreshes recent session transcripts and mines redacted candidate lessons for the
# current repository right before context compaction. Always exits 0 fail-open.

set -u

RAW="$(cat || true)"
CWD_VAL=""

if [ -n "$RAW" ]; then
  if command -v python3 >/dev/null 2>&1; then
    CWD_VAL="$(printf '%s' "$RAW" | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit(0)
print(d.get("cwd") or "")
' 2>/dev/null || true)"
  elif command -v jq >/dev/null 2>&1; then
    CWD_VAL="$(printf '%s' "$RAW" | jq -r '.cwd // empty' 2>/dev/null || true)"
  fi
fi

BIN="$(command -v agent-graph || true)"
if [ -z "$BIN" ] && [ -x "${HOME}/.cargo/bin/agent-graph" ]; then
  BIN="${HOME}/.cargo/bin/agent-graph"
fi
if [ -z "$BIN" ]; then
  exit 0
fi

OUT_DIR="${AGENT_GRAPH_OUT:-${HOME}/.agent-graph}"
"$BIN" refresh --out "$OUT_DIR" --quiet >/dev/null 2>&1 || true
TARGET_REPO="${CWD_VAL:-$PWD}"
if [ -n "$TARGET_REPO" ] && [ -d "$TARGET_REPO" ]; then
  "$BIN" lessons --out "$OUT_DIR" --repo "$TARGET_REPO" --limit 25 >/dev/null 2>&1 || true
fi

exit 0
