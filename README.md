# agent-graph

[![agent-graph project overview](https://the40thieves.dev/og/card/agent-graph.svg?v=glass-1)](https://the40thieves.dev/agent-graph/)

Turns Claude Code, Codex, Antigravity, Hermes, Grok Build, Muse Code, Factory Droid, Claude Desktop, OpenCode, GitHub Copilot CLI, Gemini CLI, Cursor, Qwen Code, Junie, VS Code Copilot Chat, Cline / Roo Code / Kilo Code, Windsurf, Aider, Zed, and chat export transcripts into one queryable graph, so you can ask questions that span every harness — above all *"what has ever happened to this file, by any agent?"*, which no single vendor's history can answer.

[Project page](https://the40thieves.dev/agent-graph/) · [Docs](https://docs.the40thieves.dev/agent-graph) · [Demo](https://the40thieves.dev/agent-graph/#demo) · [Install](https://the40thieves.dev/agent-graph/#install) · [Issues](https://github.com/The-40-Thieves/agent-graph/issues)

## Install

Prebuilt release archives (`agent-graph` + `agent-graph-mcp`), checksums (`SHA256SUMS.txt`), and package manager manifests (`agent-graph.rb` for Homebrew, `agent-graph.json` for Scoop) are published on [GitHub Releases](https://github.com/The-40-Thieves/agent-graph/releases) for Linux (`x86_64`, `aarch64`; glibc 2.28 or later, such as Debian 10, Ubuntu 20.04 or RHEL 8), macOS (`aarch64`, `x86_64`), and Windows (`x86_64`):

- **Prebuilt binaries**: Download the archive for your platform from [GitHub Releases](https://github.com/The-40-Thieves/agent-graph/releases), verify it against `SHA256SUMS.txt`, and place `agent-graph` and `agent-graph-mcp` on your `PATH`.
- **Homebrew** (macOS, Linux): `brew install the-40-thieves/tap/agent-graph`
- **Scoop** (Windows): `scoop bucket add the-40-thieves https://github.com/The-40-Thieves/scoop-bucket`, then `scoop install the-40-thieves/agent-graph`
- **`cargo-binstall`**: fetches the same release archive for your target. agent-graph is not on crates.io, and the crates.io packages named `agent-graph` and `agent-graph-mcp` are unrelated projects, so always pass `--git`:

  ```sh
  cargo binstall --git https://github.com/The-40-Thieves/agent-graph agent-graph
  cargo binstall --git https://github.com/The-40-Thieves/agent-graph agent-graph-mcp
  ```

- **From source**: Requires Rust `1.89+` — run `cargo install --git https://github.com/The-40-Thieves/agent-graph agent-graph agent-graph-mcp --locked`, or `cargo build --release --workspace` in a checkout (binaries land in `target/release/`).

## Run it

Cargo workspace with three crates:

- `agent-graph-core` (`crates/agent-graph-core`, internal, with no stable API): schema (`v1`/`v2`/`v3`), 20 harness adapters, path/tool/provenance derivations, tiered redaction, DuckDB `2.0.1` (`bundled`) + SQLite (`rusqlite` bundled) storage readers, and incremental manifest planning
- `agent-graph` (`crates/agent-graph`): CLI binary (`discover`, `extract`, `migrate`, `report`, `status`, `storage`, `forget`, `mirror`, `quarantine`, `stats`, `sync-pull`, `ducklake-sync`, `session-slice`)
- `agent-graph-mcp` (`crates/agent-graph-mcp`): standalone `rmcp` stdio MCP server (`18` root-isolated tools with token budgets and trust tiers: `describe_surface`, `graph_status`, `list_projects`, `list_sessions`, `get_session`, `card_sessions`, `card_touches`, `file_history`, `pack`, `search`, `get_analytics`, `get_memory`, `brief`, `lessons`, `blame`, `verify_pr`, `handoff`, and `discover`)

```powershell
cargo build --release --workspace
.\target\release\agent-graph.exe discover               # auto-detect vendor session roots on Linux/Windows/macOS
.\target\release\agent-graph.exe extract                # full build
.\target\release\agent-graph.exe extract --incremental  # just the delta
.\target\release\agent-graph.exe status                 # manifest + DB counts
.\target\release\agent-graph.exe report                 # summary tables
.\target\release\agent-graph.exe migrate                # backup + in-place v1 -> v2 upgrade
```

Builds `~/.agent-graph/agentgraph.duckdb`. Reference workstation corpus (1,451 sessions, 698,627 steps, 107,844 tool calls, 59,511 file touches, zero parse failures):

| agent | sessions | steps | tool calls | date range |
|---|---:|---:|---:|---|
| claude_code | 827 | 506,864 | 69,066 | 2026-06-18 .. 2026-12-08 |
| codex | 289 | 77,561 | 13,670 | 2026-04-24 .. 2026-12-06 |
| antigravity | 145 | 42,012 | 4,648 | 2026-05-24 .. 2026-12-08 |
| copilot | 82 | 87 | 0 | 2026-10-29 .. 2026-11-26 |
| claude_desktop | 70 | 70 | 0 | 2026-05-08 .. 2026-12-05 |
| droid | 25 | 71,943 | 20,442 | 2026-11-07 .. 2026-12-05 |
| grok | 6 | 16 | 0 | 2026-12-08 |
| muse | 4 | 72 | 18 | 2026-10-23 .. 2026-11-27 |
| opencode | 2 | 2 | 0 | 2026-10-20 |
| hermes | 1 | 0 | 0 | 2026-11-28 |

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
--quiet / -q            # errors only, and skip the trailing stats report (global; -v / -vv add detail)
--report                # re-print stats from an existing database
```

Reference: [every command and flag](docs/cli-reference.mdx) (generated from `--help`) · [environment variables](docs/environment.mdx) · [exit codes](docs/exit-codes.mdx) · [upgrade and uninstall](docs/upgrade-uninstall.mdx) · [changelog](CHANGELOG.md) · [security](SECURITY.md) · [contributing](CONTRIBUTING.md)

### Keeping project facts current

[The project page](https://the40thieves.dev/agent-graph/) reads [hub.json](hub.json) from the default branch. The [guides](https://docs.the40thieves.dev/agent-graph) cover setup and file history.

When the adapter registry or MCP router changes, run `cargo test -p agent-graph-mcp refresh_hub_claim -- --ignored --nocapture` to measure the compiled registries and update the claim and UTC date. Count each ID in `ALL_AGENTS` once, including shared adapters. Count each registered MCP tool once. The refresh command only writes `hub.json`. Manually update the adapter count in the `agent-graph-core` bullet and the tool count and names in the `agent-graph-mcp` bullet under **Run it**. Then run `cargo test -p agent-graph-mcp` and commit both files together. The regular test suite rejects drift. Keep the tagline, documentation URL and install command under manual review.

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
  `touch_scope` says where the touch happened: `repo` (a repository's own
  checkout), `ephemeral` (a git worktree, a Codex worktree or dated workspace,
  a temp directory) or `other`. `repo_root`, `repo_path` and `repo_key`
  name the repository and the file in it, with a worktree folded to its main
  checkout, so the same file touched in a worktree and in the checkout shares
  a `repo_key`. When `path` was rewritten, `path_original` keeps the path
  as recorded.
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

`agent-graph` automatically probes standard vendor locations across **Linux** (`~/.*`, `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_STATE_HOME`, Flatpak), **macOS** (`~/.*`, `~/Library/Application Support/*`, XDG), and **Windows** (`%USERPROFILE%\.*`, `%APPDATA%`, `%LOCALAPPDATA%`, MSIX `%LOCALAPPDATA%\Packages\Claude_*\LocalCache\Roaming\Claude`), plus vendor environment overrides (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `GEMINI_HOME`, `GEMINI_CLI_HOME`, `ANTIGRAVITY_HOME`, `OPENCODE_DATA_DIR`, `COPILOT_HOME`, `CURSOR_HOME`, `HERMES_HOME`, `GROK_HOME`, `MUSE_HOME`, `FACTORY_HOME`, `DROID_HOME`, `CLAUDE_DESKTOP_HOME`, `QWEN_HOME`, `JUNIE_HOME`, `AGENT_GRAPH_EXPORTS_DIR`). Run `agent-graph discover --all` to inspect every probed path on your machine.

| agent | store | shape |
|---|---|---|
| `claude_code` | `~/.claude/projects/<encoded-cwd>/*.jsonl` + `*/subagents/**/*.jsonl` | `uuid` / `parentUuid` / `cwd` / `gitBranch` |
| `codex` | `~/.codex/sessions/*.jsonl`, `archived_sessions/*.jsonl[.zst]`, `thread_history_*.sqlite`, `state_*.sqlite`, `sqlite/codex.db` | JSONL/zstd rollouts + SQLite items/state/catalog deduplicated across stores |
| `antigravity` | `~/.gemini/antigravity*/brain/<uuid>/.system_generated/logs/transcript.jsonl` | `{step_index, type, content}` prose records |
| `hermes` | `~/.hermes/state.db` + project-local `.hermes/state.db` | Read-only SQLite `sessions` & `messages` (JSON `tool_calls`) |
| `grok` | `~/.grok/sessions/<encoded-cwd>/<uuid>/` | `updates.jsonl` (chunked JSON-RPC) -> `chat_history.jsonl` -> `summary.json` |
| `muse` | `~/.local/share/muse/sessions/<Y>/<M>/<D>/<id>/session.jsonl` (+ subagents) | Event envelopes (`runtime.session`, `run.model.configured`, `tool_batch.effect`) |
| `droid` | `~/.factory/sessions/<slug>/*.jsonl` (+ `.settings.json`) | `session_start`, `message` blocks (`text`/`thinking`/`tool_use`/`tool_result`) |
| `claude_desktop` | `%APPDATA%/Claude/claude-code-sessions/**/local_*.json` | Sidecar metadata preserving `cliSessionId`, workspace, branches, PRs |
| `opencode` | `~/.local/share/opencode/opencode.db` | Read-only SQLite `session` / `session_v2` + message/part JSON payloads |
| `copilot` | `~/.copilot/session-state/<uuid>/events.jsonl` (+ `workspace.yaml`) | Copilot CLI events + `workspace.yaml` metadata fallback |
| `gemini_cli` | `~/.gemini/tmp/*/chats/*.json` | Gemini CLI session chat JSON (`messages`, `toolCalls`, `tokens`) |
| `cursor` | `~/.cursor/projects/*/agent-transcripts/*.jsonl` (`.txt` fallback) | Cursor agent transcripts |
| `qwen` | `~/.qwen/{projects,sessions}/**/*.jsonl` | Qwen Code JSONL transcripts |
| `junie` | `~/.junie/sessions/**/*.jsonl` | JetBrains Junie JSONL transcripts |
| `chat_export` | `~/.agent-graph/exports/**/*.json` | ChatGPT `mapping`, claude.ai `chat_messages`, Google Takeout Gemini activity |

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

Measured over a 1,451-session reference corpus (59,511 touches via query 10):

| agent | fidelity | collection_method | touches | distinct_files |
| --- | --- | --- | ---: | ---: |
| antigravity | inferred | prose | 2,391 | 1,546 |
| antigravity | inferred | shell | 176 | 141 |
| antigravity | observed | header | 823 | 597 |
| claude_code | inferred | header | 4 | 4 |
| claude_code | inferred | shell | 25,014 | 12,989 |
| claude_code | inferred | tool_arg | 25 | 23 |
| claude_code | observed | tool_arg | 12,605 | 4,765 |
| codex | inferred | header | 36 | 30 |
| codex | inferred | prose | 6,053 | 3,509 |
| codex | observed | header | 192 | 127 |
| droid | inferred | prose | 9,015 | 5,811 |
| droid | observed | header | 570 | 478 |
| droid | observed | tool_arg | 2,585 | 1,973 |
| grok | inferred | prose | 20 | 20 |
| muse | inferred | prose | 2 | 2 |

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
- **Antigravity thread linking & `project` inference**: Antigravity `project` is inferred by majority vote over the absolute paths touched; `thread_id` groups resumed, forked, and subagent sessions via sibling `metadata.json` (`root_conversation_id` / `parent_conversation_id`), JSONL metadata fields, or `conversation://<id>` checkpoint references before falling back to the brain session directory UUID.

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

`--text redacted` (the default) applies the secret filter with tiered retention: user/assistant messages keep full redacted text (64 KB ceiling), failed tool results keep 16 KB (8 KB head + 8 KB tail), and successful/other steps keep a 2 KB preview. `--text compat-preview` stores 2 KB redacted previews across all steps, `--text none` stores no text at all (safest if you only want the graph), and `--text raw` disables the filter and warns you.

Redaction is pattern-based, so treat it as risk reduction, not a guarantee. The
database is a second copy of everything those transcripts contain — keep it
local, and don't sync it to Neon, Supabase or anywhere else.

The raw mirror is not redacted. `agent-graph extract` and `refresh`, unless you
pass `--no-mirror`, keep a byte-for-byte copy of every transcript it reads in
`~/.agent-graph/mirror/`, so that a session survives its agent deleting it.
`--redaction full` covers what goes into the database, not those copies: the
mirror holds every secret the transcripts do.

On Unix, agent-graph keeps `~/.agent-graph` to its owner: it sets the directory
to 0700 on every run (tightening an older install too), creates any state
directory it makes 0700, and writes its own files 0600, so no other user can read
the database, the mirror or the quarantine. A directory you name with `--out` or
`AGENT_GRAPH_OUT` that already exists keeps its mode, and so does a
`~/.agent-graph` that is a symlink, though the database and its WAL inside are
still created 0600. On Windows the files inherit your profile's ACL.

`agent-graph hooks install` rewrites Claude's `settings.json`, whose `env` block
often holds API tokens. The rewritten file and its `settings.json.bak` keep the
file's own mode, and a new one is created 0600.

## Freshness: scheduled catch-up, not a stream

Nothing watches the filesystem. `--incremental` re-parses only the transcripts
whose size or mtime moved, and a scheduled task runs it often enough that the
difference does not matter. Set that up on any platform with:

```bash
agent-graph hooks install            # Claude Code hooks + an hourly OS scheduler entry
agent-graph hooks status
agent-graph hooks uninstall
```

`refresh` keeps the text and redaction modes the graph was built with, so a graph
built with `--text none` stays metadata-only. To change a mode, run `extract` once
with the new `--text` or `--redaction` flag; later refreshes keep the new mode.
On Windows, `refresh.ps1` is an older alternative that registers the same hourly
task by hand:

```powershell
.\refresh.ps1                        # one incremental pass, logged
.\refresh.ps1 -Register              # every hour while signed in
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
sub-minute freshness. An hourly interval with a sub-second no-op pass gets the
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
  once a source is gone the graph is the only copy. The manifest
  keeps the entry and marks it `pruned`; the rows stay. A transcript that
  reappears, moved or restored, replaces its archived copy by session id.
- **A full rebuild reads pruned history from the mirror.** A schema or
  derivation upgrade, or `--full`, rebuilds from every transcript; one deleted
  from disk is read from its mirror snapshot instead and stays marked `pruned`,
  so an upgrade needs no flag and loses nothing the mirror holds. Before the
  swap the old database is kept as `agentgraph.duckdb.pre-rebuild`, which
  later refreshes leave alone (unlike `.prev`, replaced by every swap) until
  the next full rebuild. `--no-mirror` and `--limit` read from disk alone.
- **A full rebuild refuses to erase pruned history.** If any session in the
  database has neither a transcript on disk nor a readable mirror snapshot,
  the rebuild exits 3 and leaves the database untouched. It checks again after
  parsing: a listed transcript or snapshot that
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

## Search & Indexing

`agent-graph` pairs read-only DuckDB storage with an atomically refreshed SQLite FTS5 + embedding sidecar at `~/.agent-graph/indexes/search_index.sqlite` (`index`, `search`, `related`, and `search-eval`, plus the MCP `search` tool):

```powershell
agent-graph index                       # build/refresh FTS5 index (pass --embed / --embed-url for vectors)
agent-graph search "WAL checkpoint"     # hybrid (BM25 + RRF, fails open cleanly to BM25 when unembedded)
agent-graph search "FATAL_WAL" --mode exact --failed-tools-only   # deep 16 KB failed-tool + tool/skill search
agent-graph search "index" --file crates/agent-graph-core/src/search.rs --aggregations
agent-graph related --session-id <SESSION_ID>                     # shared files, project, day & agent
agent-graph search-eval --live                                    # before/after fixed query-set benchmark
```

- **Query syntax & ranking**: supports `"quoted phrases"`, uppercase `AND`/`OR`/`NOT`, `-term` exclusions, `prefix*` wildcards, automatic `fts5vocab` Damerau-Levenshtein typo fallback (`fuzzy_fallback`), `<mark>...</mark>` snippets, and `relevance` / `recency` / `balanced` ranking.
- **Embeddings fail-open**: configurable via `AGENT_GRAPH_EMBED_URL` / `AGENT_GRAPH_EMBED_MODEL` (`embeddinggemma` default, loopback HTTP `/api/embed` or `/v1/embeddings`); fails open to BM25 whenever vectors or local model runtimes are absent.
- **Reference corpus build**: 701,601 steps / 1,452 sessions / 42,170 file links indexed in 20.1s (42ms freshness check).

| Eval Suite (7 fixed categories) | Hit@1 | Recall@5 | MRR | Zero-Result | Median Latency |
|---|---|---|---|---|---|
| Legacy baseline (`ILIKE` over 2 KB preview) | 0.0% | 0.0% | 0.000 | 100.0% | 3.49 ms |
| New engine (`exact` + `bm25` + `hybrid RRF`) | 100.0% | 100.0% | 1.000 | 0.0% | 31.19 ms |

## Freshness, Operations & Privacy

### Freshness automation & low-priority scheduling
- **One-command hook & scheduler setup**:
  ```powershell
  agent-graph hooks install --nightly-verify        # wire Claude Code SessionStart/PreCompact/SessionEnd + OS scheduler (systemd --user / launchd / Task Scheduler)
  agent-graph hooks install --interval-minutes 10 --dry-run
  agent-graph hooks status                          # inspect installed hooks and scheduler state
  agent-graph hooks uninstall                       # remove only agent-graph hooks, scripts, and scheduler entries
  ```
- **`agent-graph refresh`**: Runs incremental extraction + raw mirror capture + SQLite FTS5 search index refresh in one pass.
- **`SessionEnd` hooks** ([`hooks/session-end.ps1`](hooks/session-end.ps1) and [`hooks/session-end.sh`](hooks/session-end.sh)): Trigger detached, below-normal-priority background refreshes guarded by `~/.agent-graph/refresh.lock` (`60s` cooldown) and fail open (`exit 0`) so Claude Code exit never blocks.
- **Scheduled low-priority indexing & nightly verify**:
  - Windows (`refresh.ps1`): runs at `BelowNormal` CPU priority (`Priority = 7` on scheduled tasks) and refreshes the FTS5 index; `.\refresh.ps1 -RegisterNightlyVerify` registers a daily `03:30 AM` mirror-verify + read-only `doctor --json` check.
  - Linux (`hooks/windmill-refresh.sh`): runs under `nice -n 15 ionice -c 3` (`--nightly-verify` for scheduled verification).
- **Stale-on-read catch-up (opt-in)**: `agent-graph search --stale-refresh` (or MCP `AGENT_GRAPH_STALE_REFRESH_SECS=900`) spawns a detached background `agent-graph refresh` guarded by `refresh.lock` while returning current search hits immediately.

### Operations, health, read-only doctor & noisy agent exclusion
```powershell
agent-graph health                       # or `status --json`: freshness, counts, redaction_mode, gaps, next cmd
agent-graph doctor                       # read-only checks; zero disk mutation
agent-graph doctor --write-plan          # saves deterministic dry-run RepairPlan JSON + SHA-256 fingerprint
agent-graph doctor --apply-plan <PATH> --fingerprint <SHA256>
agent-graph selftest                     # self-contained temp-dir smoke test across full pipeline
agent-graph config exclude-agent <AGENT> [--purge-archived]
agent-graph config include-agent <AGENT>
```

Excluding a noisy agent persists into `~/.agent-graph/ops.json`, skips future scans of that agent without deleting any files on disk, and preserves already-archived DuckDB rows unless `--purge-archived` is explicitly passed.

### Index-time & export-time privacy policy
- **Explicit storage mode**: `agent-graph extract --redaction full|off` (recorded in both `manifest.json` and DuckDB `agent_graph_meta`), redacting `sessions.title`, `steps.text`, and `tool_calls.arg_preview` when `full` (default).
- **Zero-secret rotation report**: Extractions with secret hits (or `--rotation-report <PATH>`) write `~/.agent-graph/secret-rotation-report.json` with `(kind, 8-char SHA-256 fingerprint_prefix, occurrences, agents, sessions, source_paths)` — zero raw secret material stored.
- **Independent export redaction**: `agent-graph session-slice --redaction full|off` (and `McpService` `get_session` / `pack` via `RedactionPolicy`) apply output redaction independently of how DuckDB was indexed.

## Memory, Instruction Files, Skills Inventory & Active Memory Loop

```powershell
agent-graph skills                                # symlink-resolved skills, plugin owners, usage counts, unused/missing & model pins
agent-graph memories                              # live CLAUDE.md/AGENTS.md/GEMINI.md/Copilot instructions & Claude/Codex memories
agent-graph search "WAL checkpoint" --content memories     # search indexed agent memories (`all`, `transcripts`, `memories`, `instructions`)
agent-graph lessons --repo . --submit-plur        # mine redacted lessons from sessions/commits/tickets -> plur-candidates.jsonl
agent-graph lessons --verify <ID> --note "root cause verified"
agent-graph lessons --deprecate <ID> --note "superseded by v2"
agent-graph brief --repo . --budget 1000 --format prompt   # token-budgeted SessionStart/pre-task brief
```

- **Skills inventory**: walks `~/.agents/skills`, `~/.claude/{skills,plugins}`, `~/.gemini/config/{skills,plugins}`, and `~/.codex/skills` (resolving symlinks to shared installs), parses YAML frontmatter `model:` pins, and cross-references `tool_calls` + `file_touches` to flag unused installed skills and missing invoked skills.
- **Memories & instructions in search (`SCHEMA_VERSION = 3`)**: indexes redacted live instruction files and Claude/Codex memories alongside transcripts (`content_kind = 'instruction' | 'memory' | 'transcript'`) with deep links to producing and last-modifying sessions.
- **Lessons lifecycle & active push+pull loop**: tracks durable lesson states (`candidate` → `verified` → `deprecated` in `~/.agent-graph/lessons-state.json`) so verified lessons outrank candidates and deprecated lessons stay suppressed. Pair with `hooks/session-start.{sh,ps1}` (`SessionStart` → budgeted `brief` / compaction `session-slice`) and `hooks/pre-compact.{sh,ps1}` (`PreCompact` → `refresh` + `lessons`) for automatic context injection across agent turns.
- **Lessons are verified by a person**: lessons are mined from transcripts that injected text can shape, and a verified lesson enters every new session's brief, so `verify` works from the CLI only. The stdio `agent-graph-mcp` server is read-only for its local caller by default; set `AGENT_GRAPH_MCP_ALLOW_WRITES=1` to let it deprecate lessons or reset them to `candidate`. Briefs and handoff prompts label their recalled content as data, not instructions.

## Token, Cost & Efficiency Analytics

> **Note:** Cost columns (`steps.cost_usd`, `steps.cost_source`) and analytics reports show **list-price estimates** based on public API rate cards, **not subscription charges**. Unknown models remain visibly `unpriced`, and metrics unsupported by an agent render `n/a (<reason>)` rather than `0`.

```powershell
agent-graph pricing --refresh --backfill          # update daily LiteLLM cache + stamp missing step costs
agent-graph analytics --days 30                   # scorecard, cache ratio, skill/MCP usage, timeline & bounded incidents
agent-graph digest --days 7 --out-file digest.md  # generate vault-ready Markdown digest
```

- **Layered list-price catalog**: local runtimes (`ollama/*`, `lmstudio/*`, `vllm/*`, `local/*`) zero-rated → daily fetched LiteLLM table (`~/.agent-graph/pricing-cache/model_prices_and_context_window.json`) → local overrides (`~/.agent-graph/pricing-overrides.json`) → bundled model-family fallback → visibly `unpriced`.
- **Token capture**: Claude Code `usage`, Codex `token_count` attached to the preceding assistant turn (without double counting), Grok `updates.jsonl`, and Hermes `state.db`.
- **Windmill digest job**: see `hooks/windmill-weekly-digest.sh`.

## Git Anchoring & Line Attribution

```powershell
agent-graph anchor --repo . --write-notes         # link sessions <-> commits, compute agent/human line attribution, union-merge git notes
agent-graph commits --repo . --diffs              # inspect commits, files changed, attribution & redacted diff previews
agent-graph git-hooks install --repo . --sign     # install fail-open post-commit + post-rewrite hooks and Ed25519 key
agent-graph git-hooks pubkey                      # print local Ed25519 public key for CI / branch protection
agent-graph git-hooks uninstall --repo .          # remove only agent-graph sentinel hook blocks
agent-graph blame src/main.rs --lines 1:80        # AI + human line-level blame with model, session_id & signature status
agent-graph verify-pr --base origin/main --head HEAD --require-signed-path "src/billing/**" --strict
```

- **Session ↔ commit links**: matches commits within the session window that modified overlapping files into DuckDB `commit_links` & `commit_file_links`, optionally storing union-merged JSON links under `refs/notes/agent-graph` (zero extra branch commits).
- **Live hooks & rewrite carryover**: `git-hooks install [--sign]` wires fail-open `post-commit` and `post-rewrite` hooks that attribute line spans as code lands and carry/remap attribution + Ed25519 provenance signatures across `git commit --amend`, `git rebase`, and squashes.
- **Agent vs human attribution & CI gates**: compares commit diff additions against agent edit/patch payloads to compute `agent_lines`, `human_lines`, `attribution_ratio`, per-line `blame`, and `verify-pr` policy checks (exit code `2` on invalid/replayed/unsigned protected paths).
- **Commit-backed trust tiers**: `file_history`, `list_sessions`, `get_session`, `pack`, and `search` surface linked commit provenance and upgrade trust tiers (`landed` → `trusted`, `reverted` → `failed`).
- **Board card links**: sessions woken by a caravanserai daemon start with a `caravanserai-card:` / `caravanserai-board:` header, and the board's tools take `board` and `card_id` arguments. The MCP tool `card_sessions` lists the sessions that worked on a card, and `get_session` returns a `cards` field. Links are read at query time from stored step text and tool arguments, so a store built with `--text-mode none` has none of those. The daemon's event log (`events.jsonl` and its rotated `events.<n>.jsonl`) adds links of method `event_log` for stored sessions whose writes it committed or whose pickups it released. It is read from each path in `CARAVANSERAI_EVENT_LOG` (a file or a directory) and from `caravanserai` under the platform's state directory (`$XDG_STATE_HOME`, `~/Library/Application Support`, `%LOCALAPPDATA%`); `discover` lists both. The MCP tool `card_touches`, and `agent-graph card-touches --card <id> [--board <id>]` for scripts, lists the repository files those sessions touched: observed touches only, one entry per `repo_key`, so a file edited in a worktree and in its main checkout is one entry. Touches outside any repository have no key and are left out. Like every other tool it reads only sessions inside the caller's roots, and a list it had to cut is flagged in `meta.truncated`.

## Session Operations

```powershell
agent-graph resume --session-id <ID> [--dry-run]                       # native CLI resume (claude, codex, grok, agy, gemini, opencode, copilot, cursor-agent, qwen, droid, hermes, muse, junie, aider)
agent-graph transfer --session-id <ID> --to codex --mode packet --dry-run  # structured handoff v2 Markdown + .packet.json
agent-graph transfer --session-id <ID> --to codex --mode strict --dry-run
agent-graph export --session-id <ID> --format html [--password <PWD>]  # redacted Markdown or self-contained HTML (+ optional AES-256-GCM)
agent-graph export --decrypt <FILE> --password <PWD>
agent-graph bookmark add --session-id <ID> --seq 12 --note "fix root cause" --tag bug
agent-graph tag --session-id <ID> --add release --project /path/to/repo # stored in annotations.json; survives full DuckDB rebuilds
agent-graph expand --session-id <ID> --seq 12 --before 5 --after 5
```

- **Structured Handoff Packets v2 (`transfer --mode packet`)**: emits an `agent-graph.handoff-packet.v2` Markdown + `.packet.json` summary containing redacted `objective`, `current_state`, deduplicated `files_touched`, `failed_tools_and_open_issues`, bookmarks, verified project lessons, and trailing turns.
- **Contention-Free Windows DuckDB Swaps & Embedder Batching**: incremental/full DB refreshes fall back cleanly to copy-on-write shadow staging when concurrent readers hold file locks while readers retry transiently; `LocalHttpEmbedder` supports batched chunking, transient `429/5xx` retries, out-of-order OpenAI `index` sorting, and embedder model/dimension telemetry (`embedder_dim`, `embeddings_reused`, `embeddings_computed`, `embedder_model_changed`).

## Local Read-Only Web UI

```powershell
agent-graph ui --bind 127.0.0.1 --port 8787
```

- **Strict local/tailnet bind guard**: accepts only loopback (`127.0.0.1`, `::1`) or Tailscale tailnet (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`) addresses, runs strictly read-only (`GET` routes + DuckDB `AccessMode::ReadOnly` + `Content-Security-Policy: default-src 'self'`), and redacts credentials by default.
- **Eight integrated views**: Project/Session Browser (agent, source, commit, and tag badges), Threaded Session Reader (collapsible thinking/tool calls, syntax-highlighted diffs, nested subagents, per-message token/cost chips, anchored commits with Ed25519 signature badges, auto-expanding Find-in-session, and `#session=<ID>&seq=<SEQ>` deep-link anchoring via `around_seq`), Analytics views, **File-History Provenance Graph** (with Ed25519 commit signature badges, step jump links, and Blame links), **AI + Human Git Blame** (`/api/blame`, line attribution and Ed25519 verification strictly scoped to indexed repos), **Experiential Lessons Lifecycle** (`/api/lessons`), **Skills Inventory** (`/api/skills`, symlink/plugin/model-pin/missing views), and **Live Tail** (`GET /api/live` SSE feed of newly ingested steps).

## Multi-Host Sync & DuckLake

```powershell
agent-graph sync-pull --remote <SOURCE_ID> --source-id <SOURCE_ID> --transport auto
agent-graph ducklake-sync --direction push --catalog "ducklake:sqlite:..." --data-path "/path/to/lake" --dry-run
agent-graph ducklake-sync --direction pull --source-id <SOURCE_ID>
```

- **Cross-OS `sync-pull` transport fallback (`auto|rsync|scp|local-copy`)**: selects `local-copy` directly for local/UNC/mounted paths, or tries `rsync` first and falls back automatically to built-in OpenSSH `scp` whenever `rsync` is not installed (common on stock Windows), without masking SSH auth or network errors.
- **Config-driven DuckLake catalog sync (`ducklake-sync`)**: reads optional `ducklake` settings from `machines.json`, `AGENT_GRAPH_DUCKLAKE_CATALOG_URI` / `AGENT_GRAPH_DUCKLAKE_DATA_PATH`, or CLI flags (never hardcoded credentials), additively pushes or pulls `sessions`/`steps`/`tool_calls`/`file_touches` scoped by optional `--source-id`, and redacts credentials in all reports and errors.

## Chat History Exports

- Drop `conversations.json` (ChatGPT or claude.ai) or Google Takeout Gemini JSON files into `~/.agent-graph/exports` for `chat_export` ingestion.

## License

Licensed under the Apache License, Version 2.0 (see [LICENSE](LICENSE) and
[NOTICE](NOTICE)). Inbound contributions are covered by The 40 Thieves
Contributor License Agreement ([CLA.md](CLA.md),
[CLA-CORPORATE.md](CLA-CORPORATE.md)).

