# Draft: a repo-scoped MCP surface over the transcript graph

Internal working draft, 2026-10-31. Not an ADR, and not in obsidian-tc. This
supersedes an earlier draft that proposed folding the graph into obsidian-tc as
a vault-scoped capability; the measurements below killed that design.

## Decision

agent-graph gets its own MCP surface. The unit of isolation is a **registered
project root**, not a vault. obsidian-tc gets no new code: the vault is one
registered root among others, so "what has any agent ever done to this note" is
answered by pointing this surface at the vault, not by bridging two servers.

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

## The blocker: the inferred tier is mostly noise

This is the thing to fix before any surface ships, and it is more important than
the governance design.

| tier | touches | distinct paths | sampled paths that exist on disk |
| --- | --- | --- | --- |
| `inferred` | 15,193 (64.1%) | 7,918 | 96/400 (**24.0%**) |
| `exact` | 8,494 (35.9%) | 2,292 | 277/400 (69.2%) |

Read the right thing into that. A path missing from disk does not prove the touch
never happened: files get deleted, renamed and moved, worktrees are torn down, and
this corpus spans months. For `exact` at 69% the missing third is plausibly just
churn. For `inferred` at 24% it is not: three quarters missing cannot be explained
by deletion, and the long tail of roots shows what it actually is.

Real examples pulled from the root distribution, one touch each:

- `e:/projects/$w` and `c:/users/$u`, unexpanded shell variables
- `c:/a/b.ts`, a path from a code example
- `e:/projects/af-integ show origin`, a git command fragment read as a path
- `e:/.../audit-gate.mjs` and `c:/users/misla...`, elided paths from prose
- `e:/projects/obsidian-tc#g`, a sed fragment
- `d:/a/_temp`, a CI runner path quoted from a log

The signature is single occurrence: 5,632 inferred paths appear exactly once
against 1,415 exact. And the noise is not confined to junk roots. Under
`e:/projects` alone, inferred touches (8,433) still outnumber exact (6,924), so
the useful slice is diluted at the same rate as the rest.

A capability whose headline is "every agent that ever touched this file", built on
a corpus that is 64% inferred and whose inferred tier is mostly wrong, is a
capability that lies confidently. The `confidence` column was the right instinct
and it is not sufficient on its own, because nothing downstream is obliged to
respect it.

### The rule that follows

- **`exact` is the default.** The surface serves `exact` rows unless a caller
  explicitly asks for more.
- **`inferred` is opt-in and labelled in the payload**, never silently blended.
- **Corroboration promotes.** An inferred path that also appears as an `exact`
  touch anywhere in the corpus is credible. One seen exactly once, never
  corroborated, and absent from disk is almost certainly extraction error. This is
  the same shape as obsidian-tc's eligibility model, where rows are born `pending`
  and promoted on evidence, and it is worth stealing.
- **Fix the extractor, do not only filter at read time.** The filter makes the
  surface honest; it does not stop the store growing noise. The path miner needs to
  stop reading prose, shell fragments and code examples as touches.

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
   different schema fingerprint, or weeks old. The manifest already records a
   fingerprint, so the surface should report freshness and refuse on mismatch.
3. **Whether the corroboration rule above is computed at extraction time or read
   time**, and what it costs on 7,918 inferred paths.
4. **Multi-root queries.** Whether one call may span registered roots, and what
   that does to the isolation claim.

## Measurements

All against the live extraction on 2026-10-31. Corpus drifted from 23,512 to
23,687 touches during the session, which incidentally confirms the scheduled
refresh works. Totals: 769 sessions, 227,978 steps, 36,493 tool calls.
