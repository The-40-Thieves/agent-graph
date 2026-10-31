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
