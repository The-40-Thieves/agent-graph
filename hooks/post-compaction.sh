#!/usr/bin/env bash
# Claude Code SessionStart post-compaction recovery hook (POSIX).
# Fires silently (exit 0, no stdout) for non-compaction SessionStart events.

set -u

RAW="$(cat || true)"
if [ -z "$RAW" ]; then
  exit 0
fi

PARSED=""
if command -v python3 >/dev/null 2>&1; then
  PARSED="$(printf '%s' "$RAW" | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit(0)
if d.get("source") == "compact" and d.get("session_id"):
    print(d["session_id"])
' 2>/dev/null || true)"
elif command -v jq >/dev/null 2>&1; then
  PARSED="$(printf '%s' "$RAW" | jq -r 'select(.source == "compact" and (.session_id // "") != "") | .session_id' 2>/dev/null || true)"
fi

if [ -z "$PARSED" ]; then
  exit 0
fi

BIN="$(command -v agent-graph || true)"
if [ -z "$BIN" ] && [ -x "${HOME}/.cargo/bin/agent-graph" ]; then
  BIN="${HOME}/.cargo/bin/agent-graph"
fi

echo "=== agent-graph post-compaction recovery ==="
echo "Compacted session: ${PARSED}"
echo "Use MCP get_session (start_seq / around_step / tail), file_history, or pack to inspect earlier pre-compaction context."

if [ -n "$BIN" ]; then
  if SLICE="$("$BIN" session-slice --session-id "$PARSED" --tail 12 --max-tokens 1500 2>/dev/null)"; then
    if [ -n "$SLICE" ]; then
      printf '\n%s\n' "$SLICE"
    fi
  fi
fi

exit 0
