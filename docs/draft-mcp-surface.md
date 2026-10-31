# Draft: a repo-scoped MCP surface over the transcript graph

Internal working draft, 2026-10-31. Not an ADR, and not in obsidian-tc. This
supersedes an earlier draft that proposed folding the graph into obsidian-tc as
a vault-scoped capability; the measurements below killed that design.

## Decision

agent-graph gets its own MCP surface. The unit of isolation is a **registered
project root**, not a vault. obsidian-tc gets no new code: the vault is one
registered root among others, so "what has any agent ever done to this note" is
answered by pointing this surface at the vault, not by bridging two servers.

Breadth of runtime coverage is not the differentiator and should not be chased.
See "Prior art" below for what already exists and what is actually left.

## Why not inside obsidian-tc

Measured, not assumed. Of 23,687 file touches, 379 land inside the vault:
**1.60%**. obsidian-tc's own source carries 9,995, which is 26 times the vault it
serves. A vault-relative path resolution, which is what folder ACL needs in order
to govern anything, is exactly the mechanism that discards all of it.

Under a repo-root model the addressable slice is **15,418 touches, 65.1%** of the
corpus. That is the design the data supports.

The rest of the earlier argument stands and does not need an ADR in another repo
to hold it up: the grain is wrong for `agent_episodes` (4.82 dispatches per
session there against about 296 steps per session here), the shape is wrong (no
step tree, no path column, no external id, and no prompt text by policy), and the
workload wants a column store. Those were reasons not to merge. They are now
simply reasons the two things are separate programs.

## The inferred tier: what it actually is

An earlier revision of this draft called the inferred tier "mostly noise" on the
strength of a 24% on-disk rate. That was wrong, and the way it was wrong is worth
recording, because the same mistake is easy to repeat.

The starting measurement, before any fix:

| tier | touches | distinct paths | sampled paths that exist on disk |
| --- | --- | --- | --- |
| `inferred` | 15,235 (64.2%) | 7,943 | 132/600 (**22.0%**) |
| `exact` | 8,499 (35.8%) | 2,297 | 414/600 (69.0%) |

The junk was real. The miner's candidate loop carried the comment "absolute paths
are trustworthy" and did nothing but check for a single slash, so any `X:/a/b`
substring anywhere in a transcript became a file touch. That produced
`E:/Projects/$w` and `C:/Users/$u` (unexpanded shell variables), `C:/a/b.ts` (a
code example), `E:/Projects/af-integ show origin` (a git command fragment),
`E:/.../audit-gate.mjs` (an elided path from prose), `E:/Projects/obsidian-tc#g`
(a sed fragment) and `N:/n---/n` on a drive this machine has never had.

`mined_path_is_credible` now rejects those shapes, gating mined paths only so an
`exact` row cannot move. Measured over a full rebuild of the same corpus:

| | before | after |
| --- | --- | --- |
| inferred touches | 15,235 | 14,548 (-687) |
| inferred distinct paths | 7,943 | 7,349 (-594) |
| inferred on disk | 22.0% | **27.0%** |
| exact touches | 8,499 | **8,499 (unchanged)** |

**But +5 points is the whole available win from syntax, and that is the finding.**
Sampling what still goes missing shows the error in the original diagnosis. The
junk shapes were drawn from the long tail of roots, where every entry has exactly
one touch; generalizing from the tail to the tier was the mistake. What the bulk
actually is:

- **29.3% of inferred touches (4,264) sit under ephemeral roots**: Codex sandbox
  worktrees under `Documents/Codex/<date>-<hash>/`, Claude Code temp directories
  under `AppData/Local/Temp/claude/`, `.claude/worktrees/`, `/tmp`. These are
  accurate records of real work in directories that have since been cleaned up.
  Counting them as extraction error was simply wrong.
- **Among the durable remainder, 73% of sampled paths are still missing, and only
  1 in 365 is even malformed.** They are well-formed, plausible paths: files
  deleted or renamed in live repos, and paths an agent discussed rather than
  touched.

So **"exists on disk" is the wrong precision metric.** It cannot separate
*fabricated* from *no longer there*, and those need opposite treatment. The
remaining work is not more syntax rules.

### What follows from this

- **`exact` is the default.** The surface serves `exact` rows unless a caller
  explicitly asks for more. Unchanged by the above.
- **`inferred` is opt-in and labelled in the payload**, never silently blended.
- **Decide what ephemeral roots are for.** A torn-down sandbox worktree is real
  history but it is agent plumbing, not user work, and `normalize_path` already
  has a `_NOISE` list excluding `node_modules`, `.git` and friends on exactly that
  reasoning. Either extend it or label the rows; 29.3% of the tier is waiting on
  that one decision.
- **Find a metric that separates never-existed from no-longer-exists.** Candidates:
  whether the containing repo root still exists, and whether the same path ever
  appears as an `exact` touch. Until there is such a measure, any further
  precision claim is unfalsifiable.
- **Corroboration is still worth building but will not rescue this.** A path
  touched once inside a worktree that no longer exists has nothing to corroborate
  against, and that is a large share of what is left.

## Prior art: what already exists

Researched 2026-10-31. Source read rather than README read for the one real
overlap, because its README understates it badly. The category is crowded and
the differentiator is narrower than the rest of this draft assumed.

### Beacon is the real overlap

[agent-beacon](https://github.com/Asymptote-Labs/agent-beacon) (Asymptote Labs,
MIT, $5.5M raised) does more of this than its README reveals:

- **It backfills history.** `cli/beacon/cmd/endpoint_backfill.go` sweeps the
  session store of 17 runtimes (Claude Code, Codex, Cursor, Cline, Copilot,
  Devin, Factory, Grok, Hermes, OpenClaw, OpenCode, Pi, Prime, fx and others).
  Bounded at install by a 30-day window and a 24 MiB budget, 12 MiB per runtime,
  so years of history cannot rotate out live telemetry. That is not a ceiling on
  what is reachable: the cursors advance only past what was written, and
  `beacon endpoint <runtime> sync` reads the rest.
- **`file` is a first-class entity**: `path`, `operation`, `language`,
  `diff_hash`, `diff_bytes`.
- **It parses `apply_patch`.** `harness2session/codex.go` emits one file event
  per path an envelope touched, and `gitlink/shell.go` handles Add, Update and
  Delete. The patch-header path is not this project's alone, so the Codex
  structured-tool gap is not ours to claim.
- **It links commits**, carrying `vcs.attribution.changed_files` and
  `matched_files`, which is the provenance cluster's job as well.
- **It has observed/inferred**, factored better than `confidence` is here. See
  the last subsection.

What it does not do, and the reason is design rather than omission. `history.db`
(SQLite, opt-in, 90-day default retention, 1 GiB cap) holds `meta`, `sources`,
`files`, `events`, `traces`, `trace_checkpoints`. That `files` table is
log-rotation bookkeeping (`dev`, `ino`, `head`), not file touches. The indexes
are by trace, by updated time, by retention, plus a trigram FTS index over
text. `history_query.go` states the limit outright:

> traceStoreSupportsQuery reports whether the store can answer a query. The
> store indexes free text, sharing state and visibility; any other event filter
> is answered by the JSONL scan.

A file filter sits in that disqualifying list, and `events.go` implements it as
a `containsFold` substring walk over event paths. The Files Changed lens builds
its file map in client-side JavaScript, one trace at a time. Beacon's unit is
the trace. "Every agent that ever touched this file" is the query it is
architected not to answer.

### The other two clusters

- **Per-agent transcript parsers.**
  [claude-stats](https://github.com/cnu/claude-stats) (Go, SQLite: `sessions`,
  `messages`, `tool_uses`, `daily_stats`),
  [analyze-claude-sessions](https://github.com/neiro-data/analyze-claude-sessions)
  (Postgres plus Grafana),
  [agent-session-analytics](https://github.com/evansenter/agent-session-analytics),
  [claude-code-analytics](https://github.com/sujankapadia/claude-code-analytics).
  Closest mechanism, wrong schema: every one is keyed on tokens and cost, none
  has a file dimension, all are Claude Code only.
- **AI code provenance.**
  [agentdiff](https://github.com/codeprakhar25/agentdiff) (git-native,
  ed25519-signed, `refs/agentdiff/*`, line ranges),
  [Agentblame](https://www.mesa.dev/blog/agentblame-deep-dive) (git notes),
  Origin, git-ai, Crash Override. They ask exactly our question and answer it at
  line granularity, but capture at edit time through per-repo hooks. They cannot
  see backwards, and agentdiff records nothing in a repo where `agentdiff init`
  was never run.

### What is actually left

Not cross-agent capture: Beacon owns breadth, 25+ runtimes with funding behind
it. Not file paths in the schema. Not observed-versus-inferred. Two things:

1. **A file-keyed analytical store over unbounded history**, where
   `file_touches` is a dimension to join against rather than a scan to wait for.
2. **Path mining from prose**, which nobody else does because nobody else needs
   to. Every other project's file events come from a source that already
   reported a path.

This revises the measurements above rather than contradicting them. 65.1% inside
a git repo root is also the slice Beacon's gitlink already attributes to commits,
so the addressable-but-unserved share is smaller than that number alone suggests.

### Beacon's two-axis provenance, which this project should copy

`pkg/asymptoteobserve/provenance.go` splits what `confidence` conflates:

- `harness.collection_method` (`hook`, `otlp`, `plugin`, `poll`) is the pipe.
  Stable for the lifetime of an install, and answers "what is my coverage".
- `event.fidelity` (`observed`, `inferred`) is the individual claim. It varies
  event to event within one collection method, because a single stream carries
  both records that declare an event name and records that carry only prose.

The axis differs from ours, which is the part worth keeping straight. Beacon's
`inferred` grades **the action**: it substring-matched free text to decide what
happened. Ours grades **the path**. Beacon never mines a path out of narrative
text, so its `file` events have no counterpart to our inferred tier, and our
inferred tier has no counterpart there. Both halves of that matter: the tier is
genuinely ours, and so is the risk it carries.

## Governance: registered roots

A root is registered explicitly, the way obsidian-tc registers a vault. A query
takes a root plus a relative path, or an absolute path that must resolve inside
exactly one registered root. Anything outside every registered root is not
addressable.

The measurement says this is also the privacy control that matters. 34.9% of
touches fall outside any git repo root, and the bulk of that is not project work
at all:

| under `c:/users/misla` | touches |
| --- | --- |
| `documents` | 2,749 |
| `appdata` | 1,588 |
| `.gemini` | 656 |
| `.claude` | 283 |
| `.obsidian-tc` | 94 |

Agent state, caches and config. None of it is what anyone means by "what touched
this file", and a registered-root model excludes all of it by construction rather
than by a denylist. That is the right default: nothing is reachable until a root
is named.

## What carries over unchanged

- **Transcript text is never exposed.** Not redacted and exposed. The current
  extraction redacted 210 secrets on the way in (57 assigned, 54 bearer, 34 JWT, 26
  GitLab, 22 GitHub, 6 connection strings, 5 AWS, 4 OpenAI, 2 Google). That count is
  the measure of what a transcript store is, and text search over it is a separate
  decision with its own threat model.
- **Extraction stays a CLI command**, operator-invoked, never an MCP tool. It
  reads `~/.claude`, `~/.codex` and `~/.gemini`.
- **Nothing is written back** into any repo or note. Provenance runs one way.
- **The store stays DuckDB**, its own file, deletable whole.
- **`confidence` and `replay` travel with every row** and are never dropped on the
  way out.

## Still unspecified

Named so they are not mistaken for decided:

1. **The tool contract.** Input and output schema, row shape, limits, pagination.
   `file_agent_history(path)` is a gesture, not a definition.
2. **Staleness and schema version.** The surface reads a file built by a separate
   scheduler. Behaviour is undefined when that file is absent, mid-write, built by a
   different schema fingerprint, or weeks old. The manifest records a schema
   fingerprint and, since the provenance split, a `derivation_version` covering
   what the extractor reads rather than what it writes; the surface should report
   freshness and refuse on a mismatch of either. What a *caller* should be told
   when the graph is merely old, rather than wrong, is still open.
3. **Whether the corroboration rule above is computed at extraction time or read
   time**, and what it costs on 7,918 inferred paths.
4. **Multi-root queries.** Whether one call may span registered roots, and what
   that does to the isolation claim.
5. **Whether `confidence` should become two columns**, the way Beacon splits
   `collection_method` from `fidelity`. A path lifted from a patch header and a
   path mined out of prose are both `inferred` today, and they are not the same
   claim. Splitting them would also let a caller ask for the mechanism it trusts
   rather than the confidence tier it hopes for.

## Measurements

All against the live extraction on 2026-10-31. Corpus drifted from 23,512 to
23,687 touches during the session, which incidentally confirms the scheduled
refresh works. Totals: 769 sessions, 227,978 steps, 36,493 tool calls.
