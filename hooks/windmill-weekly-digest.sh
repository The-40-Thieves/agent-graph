#!/usr/bin/env bash
# Windmill weekly analytics digest job (`THE-1833`).
# Writes a vault-ready Markdown digest (list-price cost estimates, cache hit ratio,
# per-agent scorecard with explicit n/a reasons, skill/MCP usage, timeline & incidents).
#
# Env overrides:
#   AGENT_GRAPH_OUT          (default: ~/.agent-graph)
#   AGENT_GRAPH_DIGEST_PATH  (default: ~/.agent-graph/digests/weekly-digest.md)
#   AGENT_GRAPH_DIGEST_DAYS  (default: 7)
#   REFRESH_PRICING          (1 to refresh LiteLLM daily cache & backfill before digest; default: 1)

set -euo pipefail

OUT_DIR="${AGENT_GRAPH_OUT:-${HOME}/.agent-graph}"
DIGEST_DAYS="${AGENT_GRAPH_DIGEST_DAYS:-7}"
DIGEST_PATH="${AGENT_GRAPH_DIGEST_PATH:-${OUT_DIR}/digests/weekly-digest-$(date -u +%Y-%m-%d).md}"
LOG_PATH="${OUT_DIR}/digest.log"
REFRESH_PRICING="${REFRESH_PRICING:-1}"

mkdir -p "$OUT_DIR" "$(dirname "$DIGEST_PATH")"

BIN="$(command -v agent-graph || true)"
if [ -z "$BIN" ] && [ -x "${HOME}/.cargo/bin/agent-graph" ]; then
  BIN="${HOME}/.cargo/bin/agent-graph"
fi
if [ -z "$BIN" ]; then
  echo "agent-graph binary not found" >&2
  exit 1
fi

STAMP="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

if [ "$REFRESH_PRICING" = "1" ]; then
  "$BIN" pricing --out "$OUT_DIR" --refresh --backfill >>"$LOG_PATH" 2>&1 || true
fi

"$BIN" digest --out "$OUT_DIR" --days "$DIGEST_DAYS" --out-file "$DIGEST_PATH" >>"$LOG_PATH" 2>&1
printf '%s [ok] windmill-weekly-digest days=%s out=%s\n' "$STAMP" "$DIGEST_DAYS" "$DIGEST_PATH" >> "$LOG_PATH"
