#!/usr/bin/env bash
# Active SessionStart memory loop hook (POSIX).
# - On `source == "compact"`: emits redacted trailing pre-compaction context via `session-slice`.
# - On fresh/startup/resume sessions: injects a token-budgeted `brief` (verified lessons,
#   live git branch/commits/working tree, recent sessions, and memory paths).
# Always exits 0 fail-open.

set -u

RAW="$(cat || true)"
SOURCE=""
SESSION_ID=""
CWD_VAL=""

if [ -n "$RAW" ]; then
  PARSED=""
  if command -v python3 >/dev/null 2>&1; then
    PARSED="$(printf '%s' "$RAW" | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit(1)
print(d.get("source") or "")
print(d.get("session_id") or "")
print(d.get("cwd") or "")
' 2>/dev/null || true)"
  fi
  if [ -n "$PARSED" ]; then
    SOURCE="$(printf '%s\n' "$PARSED" | sed -n '1p')"
    SESSION_ID="$(printf '%s\n' "$PARSED" | sed -n '2p')"
    CWD_VAL="$(printf '%s\n' "$PARSED" | sed -n '3p')"
  elif command -v jq >/dev/null 2>&1; then
    SOURCE="$(printf '%s' "$RAW" | jq -r '.source // empty' 2>/dev/null || true)"
    SESSION_ID="$(printf '%s' "$RAW" | jq -r '.session_id // empty' 2>/dev/null || true)"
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

run_bounded() {
  if command -v timeout >/dev/null 2>&1; then
    timeout 10s "$@" 2>/dev/null || true
  else
    "$@" 2>/dev/null || true
  fi
}

OUT_DIR="${AGENT_GRAPH_OUT:-${HOME}/.agent-graph}"

if [ "$SOURCE" = "compact" ] && [ -n "$SESSION_ID" ]; then
  SLICE="$(run_bounded "$BIN" session-slice --out "$OUT_DIR" --session-id "$SESSION_ID" --tail 12 --max-tokens 1500)"
  if [ -n "$SLICE" ]; then
    echo "=== agent-graph post-compaction recovery ==="
    echo "Compacted session: ${SESSION_ID}"
    printf '\n%s\n' "$SLICE"
  fi
  exit 0
fi

TARGET_REPO="${CWD_VAL:-$PWD}"
if [ -n "$TARGET_REPO" ] && [ -d "$TARGET_REPO" ]; then
  BRIEF="$(run_bounded "$BIN" brief --out "$OUT_DIR" --repo "$TARGET_REPO" --budget 1000 --format prompt)"
  [ -n "$BRIEF" ] && printf '%s\n' "$BRIEF"
fi

exit 0
