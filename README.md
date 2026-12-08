# agent-graph

Turns Claude Code, Codex and Antigravity session transcripts into one queryable
graph, so you can ask questions that span all three — above all *"what has ever
happened to this file, by any agent?"*, which no single vendor's history can
answer.

## Run it

Cargo workspace with three crates:

- `agent-graph-core` (`crates/agent-graph-core`): schema (`v1`/`v2`), harness adapters, path/tool derivations, tiered redaction, DuckDB `2.0.1` (`bundled`) storage, and incremental manifest planning
- `agent-graph` (`crates/agent-graph`): CLI binary (`extract`, `migrate`, `report`, `status`)
- `agent-graph-mcp` (`crates/agent-graph-mcp`): standalone `rmcp` stdio MCP server binary (`graph_status` baseline; domain tools in `THE-1832`)

```powershell
cargo build --release --workspace
.\target\release\agent-graph.exe extract                # full build
.\target\release\agent-graph.exe extract --incremental  # just the delta
.\target\release\agent-graph.exe status                 # manifest + DB counts
.\target\release\agent-graph.exe report                 # summary tables
.\target\release\agent-graph.exe migrate                # backup + in-place v1 -> v2 upgrade
```

Builds `~/.agent-graph/agentgraph.duckdb`. Current corpus on this machine:

| agent | transcripts | steps | tool calls | file touches | time |
|---|---|---|---|---|---|
| claude_code | 602 | 194,326 | 29,214 | 17,087 | 19.4s |
| codex | 49 | 11,496 | 2,631 | 3,001 | 1.4s |
| antigravity | 118 | 22,156 | 4,648 | 3,424 | 9.3s |

3.0 GB of JSONL in, 55 MB database out, 34 seconds, zero parse failures.
769 transcripts across 164 logical threads, 561 of them subagent runs. The step
counts drift upward on every run, because extracting is itself a session.

Useful `extract` flags:

```bash
--incremental           # re-parse only what changed (see Freshness below)
--text compat-preview   # store redacted 2 KB preview per step (v1 Python parity)
--text none             # metadata only, store no message text at all
--text raw              # keep text verbatim, including pasted credentials
--schema-v1             # write v1 column layout without v2 source_pruned/token columns
--agents codex          # subset
--limit 20              # first N files per agent, for a quick check
--root codex=D:/codex   # override a store location
--quiet                 # skip the trailing stats report
--report                # re-print stats from an existing database
```

## Schema

Four tables, one shared shape across all agents, plus two views.

```
sessions ──< steps ──< tool_calls ──< file_touches
   │                                       │
   └── parent_session_id (subagents)       └── path / op / provenance
```

- **sessions** — one row per transcript file. `agent`, `project`, `git_branch`,
  `model`, `started_at`, `parent_session_id`, `is_subagent`, counts.
- **steps** — one row per transcript record. `prev_step_id` is the graph edge;
  `seq` is the order within the transcript.
- **tool_calls** — `tool_class` (a normalized verb: `read`/`edit`/`write`/
  `shell`/`search`/`mcp`/`subagent`/…), `raw_tool` (the agent's own name), `ok`.
- **file_touches** — `path`, `op`, and two provenance columns:
  `collection_method` (`tool_arg` / `header` / `shell` / `prose`) for where the
  path came from, and `fidelity` (`observed` / `inferred`) for whether the
  stored path is the one the source named. They are separate because they
  diverge: anchoring a relative `Edit` path to an assumed cwd leaves a row that
  is `tool_arg` and `inferred` at once, and a single column has to lie about
  one of those.
- **file_history** / **session_summary** — views that pre-join the context you
  almost always want.

`queries.sql` has eleven worked queries, including the cross-agent file
history, per-agent MCP server usage, failure rates by tool, subagent fan-out,
and the identity invariants below.

### Identity: our ids, never theirs

Every id this schema joins on is generated here. None of the three agents offers
one that is actually unique, and each time an agent-reported id was trusted it
silently fanned out every join that used it, inflating the answers rather than
failing.

| our column | what it is | the agent's own value |
|---|---|---|
| `sessions.session_id` | the transcript file | `thread_id` |
| `steps.step_id` | `session_id:seq`, our counter | `native_id` |
| `tool_calls.call_id` | `step_id:n`, our counter | `native_call_id` |

What went wrong in each case, and how much it cost:

- **A subagent transcript reports its parent's `sessionId`**, and Codex reuses
  one session id across every rollout file of a resumed conversation. Keying on
  the reported id collapsed 769 transcripts into 164 rows and fanned out every
  `session_id` join: `registry.ts` read 426 touches against a true 180.
- **A resumed or compacted Claude Code session re-appends records under their
  original `uuid`**, so `uuid` is not unique even within one file: 8,814 of
  193,891 step rows collided, across 11 sessions, and 320 ids appeared in more
  than one session. 7,889 `prev_step_id` edges pointed at an ambiguous target,
  so the recursive walk duplicated subtrees — on one of those sessions it no
  longer terminated in two minutes, where the fixed walk returns its 7,233
  nodes in 0.07s.
- **The same replay repeats `tool_use` ids**, and Codex repeats its own
  `call_id`: 7,628 tool-call rows collided. `file_history` LEFT JOINs
  `tool_calls` on `call_id`, so the headline "who touched this file" view
  carried 28,935 rows for 23,503 actual touches, a 23% overcount.
- **Antigravity's `step_index` repeats**, which collided 4 more step ids. Both
  linear adapters used the agent's own index as the id; both now use their own
  counter and keep the reported index as `native_id`.

The agent's values are preserved, not discarded: `native_id` and
`native_call_id` are what the transcript's own cross-references use, and
resolving `parentUuid` through `native_id` is how the edges are built. A record
whose `native_id` already appeared earlier in the same transcript is flagged
`replay` — 4,087 Claude Code steps and 2 Antigravity steps — so a query can walk
one copy of a resumed conversation with `WHERE NOT replay` instead of guessing
which copy is canonical.

The loader asserts all three ids are unique and fails the build rather than
ship inflated numbers. After the fix, all 227,978 steps are reachable from a
root exactly once, no edge is dangling or ambiguous, no edge crosses a session,
and each of the 561 Claude Code sessions that holds a conversation has exactly
one conversational root (query 11 checks the invariants).


## Where the data comes from

| agent | store | shape |
|---|---|---|
| Claude Code | `~/.claude/projects/<encoded-cwd>/*.jsonl` + `*/subagents/**/*.jsonl` | `uuid` / `parentUuid` / `cwd` / `gitBranch` |
| Codex | `~/.codex/sessions/**/rollout-*.jsonl` | `{ordinal, type, payload}`; `session_meta` carries `cwd` |
| Antigravity | `~/.gemini/antigravity*/brain/<uuid>/.system_generated/logs/transcript.jsonl` | `{step_index, type, content}`, content is a prose blob |

Only Claude Code records a real message tree. Codex (`ordinal`) and Antigravity
(`step_index`) are linear sequences; `prev_step_id` carries both.

## Honesty: observed vs inferred

Every file touch is labelled, because the three agents differ enormously in how
much they tell you.

**`observed`** — the source named this file. Two routes get here:
`collection_method = 'tool_arg'` for a dedicated path field, which is Claude
Code's `Read`/`Edit`/`Write` `file_path`; and `'header'` for a labelled field
inside text the agent wrote, which is an `apply_patch` envelope or
Antigravity's `File Path:` line.

**`inferred`** — we found the path ourselves, in a command line (`'shell'`) or
a prose blob (`'prose'`). This is unavoidable, not laziness:

- **Codex has no structured file tools at all.** It works through
  `exec_command`, `apply_patch` and a JS sandbox, so no Codex touch is ever
  `tool_arg`. Its `apply_patch` envelopes (`*** Update File: x`) do name their
  own file, so those land as `header`, and they are the only thing Codex ever
  states outright. Reading them took a fix, because Codex writes each envelope
  inside a JS string literal where a line break is the two characters `\` and
  `n`, and the greedy header rule used to swallow the whole patch body. That
  recovered 127 touches over 68 files and took Codex `edit` ops from 4 to 65.
  It did not transform Codex: the unknown-op share moved 25.1% to 24.1%,
  because almost all of it comes from prose mining and not from headers. Most
  envelopes in this corpus name no file to recover at all, since the path is a
  JS expression or an unexpanded template variable.
- **Antigravity's `content` is a prose blob**, with paths as percent-encoded
  `file:///` URIs.
- Shell commands in any agent (`sed -i`, `cat`, `>`), where the operation is
  guessed from the leading verb.

Query 10 in `queries.sql` prints the per-agent split on both axes. Filter on
`fidelity = 'observed'` to work with only the paths an agent actually named.

Measured over the 771-session corpus, 23,273 touches:

| agent | fidelity | collection_method | touches | files |
| --- | --- | --- | --- | --- |
| antigravity | inferred | prose | 2,391 | 1,551 |
| antigravity | inferred | shell | 176 | 141 |
| antigravity | observed | header | 823 | 620 |
| claude_code | inferred | header | 4 | 4 |
| claude_code | inferred | shell | 9,126 | 4,673 |
| claude_code | inferred | tool_arg | 15 | 13 |
| claude_code | observed | tool_arg | 7,691 | 1,732 |
| codex | inferred | header | 8 | 6 |
| codex | inferred | prose | 2,920 | 1,196 |
| codex | observed | header | 119 | 62 |

Observed share: Claude Code 45.7%, Antigravity 24.3%, Codex 3.9%. Overall 8,633
observed against 14,640 inferred.

Three rows there are the argument for two columns, and none of them could exist
under one. `claude_code inferred tool_arg` (15) and `claude_code inferred
header` (4) are paths an agent named and we then rebuilt around an assumed cwd.
`codex inferred header` (8) is the same thing from a patch envelope whose path
was relative. A single column has to file all of those with names scraped out
of a sentence, and they are not the same claim.

Two further inferences worth knowing about:

- **Relative paths are anchored to the session's cwd.** A touch logged as
  `package.json` is useless on its own — there are dozens across these projects,
  and collapsing them into one node makes the headline query actively wrong. So
  we prefix the session's project root and drop the row to `inferred`. Its
  `collection_method` is untouched, which is the one case where the two columns
  disagree on purpose: the agent did name this path, and we then rebuilt it
  around a cwd we are only assuming.
- **Antigravity's `project` is itself inferred**, by majority vote over the
  absolute paths the session touched, because its transcripts carry no cwd.

### How good is `inferred`?

Measured on the 2026-10-31 corpus, before the provenance columns were split:
27% of sampled mined paths exist on disk, against 69% of paths the agent handed
over in a dedicated field. Read those as the old single column, not as today's
`inferred` and `observed`; the two partitions happen to coincide in this corpus,
because nothing moved across the boundary when the columns split.

Do not read 27% as "73% are fabricated" either, which is a mistake this project
already made once and had to correct:

- **29.3% of `inferred` touches sit under ephemeral roots** — Codex sandbox
  worktrees under `Documents/Codex/<date>-<hash>/`, Claude Code temp directories,
  `.claude/worktrees/`, `/tmp`. These are accurate records of real work in
  directories that have since been cleaned up.
- Among the durable remainder, the missing paths are overwhelmingly well formed:
  files deleted or renamed in live repos, and paths an agent discussed rather than
  touched. Only about 1 in 365 is even malformed.

Existence on disk cannot separate *fabricated* from *no longer there*, so it is a
floor on precision rather than a measure of it. Treat it accordingly.

`mined_path_is_credible` in `crates/agent-graph-core/src/paths.rs` rejects strings that cannot name
a file at all: elisions, unexpanded `$VAR` and `%VAR%`, characters Windows forbids
in a filename, drive letters never mounted here, single-character directories, and
sed fragments, and JS string concatenation. That last rule only
became reachable once patch headers stopped dragging the patch body along with
them, which is a fair summary of how this gate grows: each fix makes the next
shape visible. Landing it moved `inferred` from 22% to 27% and dropped 716
touches while leaving the structured-field rows unchanged, which is by
construction: the gate runs on mined text only and never on a `tool_arg` path. Syntax filtering is
now spent. The open question is what ephemeral roots are for.

### Tests

```powershell
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

### Known limits

- One operation per shell command. `sed -i a.py && cat b.ts` tags both as `edit`.
- A space-containing directory with no file extension can truncate
  (`ls C:/Program Files/Git`). Resolved by a filesystem existence check, so it
  only misses for paths that no longer exist.
- Antigravity's `conversations/<uuid>.db` holds richer step data including
  sub-trajectory links, but the payloads are protobuf with numeric enums, so v1
  uses the JSONL transcripts only.
- Codex `ok` comes from a status field or error-string heuristics on output.
- A Codex envelope whose path is a JS expression names no file and never will.
  That is the dominant envelope shape in this corpus, and the only honest
  handling is to reject it, which the gate does.

## Secrets

Transcripts are full of pasted credentials. Extraction redacts before storing
and reports what it found — **210 secrets in the current corpus**: 57 assigned
secrets, 54 bearer tokens, 34 JWTs, 26 GitLab tokens, 22 GitHub tokens, 6
connection strings, 5 AWS access keys, 4 OpenAI keys, 2 Google keys.

That count is per run, so an incremental pass reports only what it found in the
transcripts it re-read. The corpus total comes from a full build.

`--text redacted` (the default) applies the secret filter with tiered retention (`THE-1827`): user/assistant messages keep full redacted text (64 KB ceiling), failed tool results keep 16 KB (8 KB head + 8 KB tail), and successful/other steps keep a 2 KB preview. `--text compat-preview` stores 2 KB redacted previews across all steps, `--text none` stores no text at all (safest if you only want the graph), and `--text raw` disables the filter and warns you.

Redaction is pattern-based, so treat it as risk reduction, not a guarantee. The
database is a second copy of everything those transcripts contain — keep it
local, and don't sync it to Neon, Supabase or anywhere else.

## Freshness: scheduled catch-up, not a stream

Nothing watches the filesystem. `--incremental` re-parses only the transcripts
whose size or mtime moved, and a scheduled task runs it often enough that the
difference does not matter.

```powershell
.\refresh.ps1                        # one incremental pass, logged
.\refresh.ps1 -Register              # every 15 minutes while signed in
.\refresh.ps1 -Register -IntervalMinutes 5
.\refresh.ps1 -Status                # state, last result, recent log lines
.\refresh.ps1 -Unregister
```

Measured on this corpus:

| | wall clock |
|---|---|
| full rebuild, 769 transcripts | 33.2s |
| incremental, one changed transcript | 1.6s |
| incremental, nothing changed | 0.6s |

A watcher would be the wrong shape. Agents append in bursts at the end of a
turn, not continuously — the measured change rate between builds was **one
transcript**, the session doing the measuring — and nothing downstream needs
sub-minute freshness. A 15-minute interval with a sub-second no-op pass gets the
same answer with no daemon to keep alive. The task runs as an interactive logon
so it needs no stored password; it only runs while you are signed in, and
nothing is lost in between because the next pass catches up.

Verify a change to `refresh.ps1` by triggering the task, not by running the
script in your shell. Task Scheduler launches `powershell.exe` (Windows
PowerShell 5.1), which promotes any native stderr write to a terminating error
while `ErrorActionPreference` is `Stop` — and the extractor reports progress on
stderr. pwsh 7 does not, so the first registered task failed with exit 1 and no
log line while the same script succeeded interactively.

```powershell
Start-ScheduledTask -TaskName 'agent-graph refresh'
.\refresh.ps1 -Status     # lastResult must be 0, and the log must gain a line
```

### How the incremental pass decides

`~/.agent-graph/manifest.json` records `(size, mtime_ns)` per transcript plus
the session ids it produced. That answers both questions: which files moved, and
which rows to delete before inserting the new ones.

- **Size and mtime are the whole test.** Agents append, but nothing stops one
  from rewriting a file in place, and a rewrite moves at least the mtime. Either
  case re-parses the file whole, so the distinction never reaches the database.
  Hashing 3 GB to learn the same thing costs more than the parse it would save.
- **A session is the unit of replacement**, never a diff of its steps. A re-read
  transcript can gain, lose or renumber records, and linear agents number steps
  positionally, so changed sessions are deleted whole and reinserted.
- **Each file is stat'd before it is parsed.** A live session can grow while
  being read; recording the size actually read leaves the file looking changed
  next pass, which is what completes the transcript.
- **It falls back to a full rebuild** rather than produce a database it cannot
  vouch for: no existing database, no usable manifest, a changed `--text` mode
  (which would leave two retention policies mixed in one table), a changed table
  schema, or a changed `DERIVATION_VERSION`. The run says which, in the first
  line it prints.
- **`DERIVATION_VERSION` covers what the schema fingerprint cannot.** The
  fingerprint hashes the column layout, so adding a column invalidates a
  database and the next pass rebuilds. Changing what the miner *reads* moves no
  column, so the fingerprint still matches and only transcripts whose mtime
  moved get re-read, leaving one database holding two extractors' output with
  nothing recording that it does. That happened twice, with the credibility gate
  and the `apply_patch` header fix, and both were repaired by hand. The constant
  lives in `crates/agent-graph-core/src/lib.rs`, and the
  `crates/agent-graph-core/tests/incremental_and_migrate.rs` suite verifies
  incremental builds keep pruned history and migrate `v1` databases in place.
- **A vanished transcript keeps its rows.** Agents prune their own history, so
  once a source is gone the graph is the only copy (THE-1827). The manifest
  keeps the entry and marks it `pruned`; the rows stay. A transcript that
  reappears, moved or restored, replaces its archived copy by session id.
- **A full rebuild refuses to erase pruned history.** If any session in the
  database has no transcript on disk, the rebuild exits 3 and leaves the
  database untouched. It checks again after parsing: a listed transcript that
  fails to parse would lose its rows the same way, so that refuses too. A
  database old enough to lack `sessions.source_path` cannot say where its
  sessions came from, so all of them count. `--allow-history-loss` overrides
  it; building into a different `--out` is the safe way to compare.
- `--agents` scopes pruned-marking to those agents, and a full rebuild scoped to
  some agents counts the others' sessions as at risk. `--limit` truncates the
  listing, so it never marks anything pruned, and a full rebuild with `--limit`
  counts every session outside the truncated listing as at risk, transcripts on
  disk or not, so it exits 3 unless `--allow-history-loss` is passed.
- The uniqueness assertion on `sessions.session_id` runs on the incremental path
  too, which is what catches an insert whose delete did not land.

The incremental path is tested against the thing it has to match: a fixture
corpus is extracted, then one transcript is grown, one deleted and one added,
and the resulting database is compared row for row against a full rebuild of
every transcript it has ever seen, the deleted one included (`EXCEPT` in both
directions, all four tables). They are identical. The test also moves a pruned
transcript to a new path, and checks that a rebuild refuses to erase pruned
history and that `--allow-history-loss` overrides it. Fixtures come from
`~/.codex/sessions` topped up from `~/.agent-graph/test-pool`, because the live
Codex store prunes itself below the seven transcripts the test needs.

One operational note: deletes free blocks that DuckDB reuses rather than
returns, so the file grew from 58 MB to 75 MB over the first few incremental
passes and then held steady. A full rebuild compacts it.

Chat history cannot stream at all: it comes from periodic manual exports.

## Not done yet

- **MCP query surface (`THE-1832`)**: `agent-graph-mcp` now compiles as a workspace
  binary with `graph_status`; domain search/history/timeline MCP tools come next
  so any session can query this directly ("what did I do about X three weeks ago").
- **Chat history.** Claude/Perplexity/Grok desktop apps keep only small
  evictable IndexedDB caches (4.6 MB and 25 MB here), so chats need official
  exports — `conversations.json` from Claude.ai, ChatGPT's export, Google
  Takeout. Those parse more easily than the agent transcripts; the difference is
  cadence, not difficulty.
- **The cave corpus**: another 2,954 sessions and 3.5 GB under
  `/home/ubuntu/.claude/projects`, which dwarfs everything here. Incremental
  extraction was the prerequisite; that part is done.
- Antigravity has no `thread_id` grouping beyond one transcript per brain
  session, so resumed Antigravity work is not linked the way Codex threads are.

## License

Licensed under the Apache License, Version 2.0 (see [LICENSE](LICENSE) and
[NOTICE](NOTICE)). Inbound contributions are covered by The 40 Thieves
Contributor License Agreement ([CLA.md](CLA.md),
[CLA-CORPORATE.md](CLA-CORPORATE.md)).

