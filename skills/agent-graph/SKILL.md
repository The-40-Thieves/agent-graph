---
name: agent-graph
description: Query cross-agent session transcripts, observed file history, redacted session slices, memory/instruction files, and signed EvidencePacks through the agent-graph MCP surface.
---

# Using `agent-graph`

Use `agent-graph` whenever you need verified, cross-agent execution history scoped to your authorized project root (`THE-1832`):

## Tool Selection Guide

1. **`describe_surface`** / **`graph_status`** — Start here if unsure which project roots are authorized, whether the local DuckDB store is up to date (`manifest.built_at`), or which fields/options are supported.
2. **`file_history(path, root_id?, include_inferred=false)`** — Before modifying a sensitive file or debugging regressions, ask what Claude, Codex, Gemini, or other agents actually did to `path`.
   - `observed` touches are returned by default (`include_inferred=false`). Set `include_inferred=true` only when you want inferred/regex mentions too, and treat them according to `fidelity` and `collection_method`.
3. **`get_session(session_id, around_step? | tail? | start_seq?, max_tool_chars?, max_tokens?)`** — Recover context after compaction or inspect a past run without loading megabytes into context:
   - Use `tail` for recent turns, `around_step` to zoom in around a cited step, and `window.next_start_seq` for pagination.
   - Tool payloads are bounded automatically (`max_tool_chars`, default `400`).
4. **`pack(path, root_id?, include_inferred=false)`** — Build a cited, redacted, token-budgeted (and Ed25519-signed when configured) `EvidencePack` when handing off investigation context to another agent or reviewer.
5. **`search(query, mode="exact"|"lexical", root_id?, agent?, role?, session_id?)`** — Locate steps mentioning specific symbols, errors, or filenames across sessions within your root.
6. **`list_projects`** / **`list_sessions`** — Enumerate projects and recent sessions inside authorized roots.
7. **`get_analytics(root_id?, agent?, since?, until?)`** — Inspect session, step, token, and tool call breakdowns within authorized roots.
8. **`get_memory(root_id?, include_rules=true)`** — Read project instruction and memory files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `MEMORY.md`, `.claude/{memory,rules}/*.md`) strictly inside authorized roots with automatic secret redaction.

## Contract Guarantees

- **Repo-root isolation**: Every query is scoped strictly to roots authorized for the caller (`roots.json` or host ACL). Traversal and cross-root session leakage are rejected with structured errors (`kind`, `message`, `hint`, `retryable`).
- **Advisory trust tiers**: Hits include `trust_tier` (`trusted`, `likely`, `unverified`, `stale`, `failed`) derived from health (`ok`), pruning state, provenance (`observed` vs inferred), and recency. `trust_tier` is strictly advisory and never reorders results.
- **Token budgets & redaction**: Pass `max_tokens` and `fields` to bound response size. Check `meta.redacted`, `meta.redaction_hits`, `meta.truncated`, and `meta.truncated_fields` on every response.
