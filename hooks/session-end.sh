#!/usr/bin/env bash
# Claude Code SessionEnd freshness hook (POSIX).
# Spawns a detached, lowered-priority `agent-graph refresh` guarded by a 60s lock cooldown.
# Always fail-open (exit 0) so session teardown never blocks.

set -u

cat >/dev/null 2>&1 || true

OUT_DIR="${AGENT_GRAPH_OUT:-${HOME}/.agent-graph}"
mkdir -p "$OUT_DIR" >/dev/null 2>&1 || exit 0
LOCK_PATH="${OUT_DIR}/refresh.lock"

NOW_EPOCH="$(date +%s 2>/dev/null || echo 0)"
if [ -f "$LOCK_PATH" ] && [ "$NOW_EPOCH" -gt 0 ]; then
  MTIME_EPOCH="$(stat -c %Y "$LOCK_PATH" 2>/dev/null || stat -f %m "$LOCK_PATH" 2>/dev/null || echo 0)"
  if [ "$MTIME_EPOCH" -gt 0 ] && [ $((NOW_EPOCH - MTIME_EPOCH)) -lt 60 ]; then
    exit 0
  fi
fi

BIN="$(command -v agent-graph || true)"
if [ -z "$BIN" ] && [ -x "${HOME}/.cargo/bin/agent-graph" ]; then
  BIN="${HOME}/.cargo/bin/agent-graph"
fi
if [ -z "$BIN" ]; then
  exit 0
fi

printf 'pid=%s started_at=%s\n' "$$" "$NOW_EPOCH" > "$LOCK_PATH" 2>/dev/null || true

if command -v ionice >/dev/null 2>&1 && command -v nice >/dev/null 2>&1; then
  nohup nice -n 15 ionice -c 3 "$BIN" refresh --out "$OUT_DIR" --quiet >/dev/null 2>&1 &
elif command -v nice >/dev/null 2>&1; then
  nohup nice -n 15 "$BIN" refresh --out "$OUT_DIR" --quiet >/dev/null 2>&1 &
else
  nohup "$BIN" refresh --out "$OUT_DIR" --quiet >/dev/null 2>&1 &
fi

exit 0
