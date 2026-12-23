# Changelog

All notable changes to agent-graph are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html) for the `agent-graph` CLI, the `agent-graph-mcp` tools and the on-disk store. `agent-graph-core` is an internal crate with no stable API.

## [Unreleased]

### Added

- Logging through `tracing` on stderr for both binaries:
  - global `-v` (debug), `-vv` (trace) and `-q` (errors only), which `RUST_LOG` overrides;
  - the MCP server now logs its start and every tool call that returns an error.
- A warning when an agent's lines start failing to parse, a sign that its transcript format changed. `extract-report.json` now records failed and skipped lines per agent.
- Signed releases: `SHA256SUMS.txt` is signed with Sigstore (keyless), every archive gets a GitHub build provenance attestation, and release notes come from this changelog.
- Golden fixtures for every adapter, and an end-to-end test of the MCP server over stdio.
- CI now checks formatting, licenses and advisories (`cargo-deny`) and the 1.89 MSRV, and measures coverage. Dependabot is enabled.
- Docs:
  - a CLI reference generated from `--help`;
  - environment variables and exit codes;
  - upgrade and uninstall guides;
  - `SECURITY.md`, `CONTRIBUTING.md` and this changelog.

### Changed

- `status` now calls the graph stale after 90 minutes instead of 15, to match the hourly refresh, so it only reports a missed or failed refresh. `search --stale-refresh` uses the same default. An explicit `config set-stale-threshold` still wins. `ops.json` now stores the threshold only when it was set. In a file written by an earlier build, a stored 900 is the old default, which those builds saved with every other setting, so it is read as unset; run `config set-stale-threshold 900` again to keep 15 minutes.
- `--quiet` is now a global flag; `extract --quiet` and `refresh --quiet` still work.
- `agent-graph hooks install` is the documented way to schedule refreshes. `refresh.ps1` remains as a Windows-only alternative.

### Fixed

- DuckLake sync now carries each step's own model. Before, a synced step lost it and was priced at its session's model on the machine that pulled it. The next push adds the column to an existing lake; steps pushed before then keep no model of their own and are still priced at the session's model.
- Incremental extract missed changes outside a transcript file. A Codex rollout takes its title and branch from the shared state database, and a Muse subagent takes its thread root and project from its parent transcripts; when only those changed, the session kept stale values. Adapters can now report a freshness token for that outside state, stored in the manifest as `dep_token`. Codex hashes the rollout's own row in the state database, so unrelated threads do not re-read it, and Muse hashes the size and mtime of the enclosing `session.jsonl` files, so a parent that changes or arrives late re-reads its children. Codex rollouts and Muse subagents are read once more on the first extract after upgrading.
- OpenCode sessions that switch models partway through were priced entirely at one model's rate. Steps now record their own model where the transcript has one per message (a new `steps.model` column, added by `migrate` and when costs are backfilled), and step costs, token normalization and the unpriced-model list use the step's model before the session's. DuckLake sync does not carry the column yet, so pulled steps fall back to the session's model. The derivation version is now 7, so the next extract rebuilds the database once.
- Gemini tool-use prompt tokens were dropped. The API counts them outside `promptTokenCount` and bills them as input (URL context, code execution), so Gemini CLI's `tokens.tool` and Qwen Code's `toolUsePromptTokenCount` are now part of input tokens. Google Search grounding is billed per prompt or per query, which token counts cannot show, so its cost is still not estimated. The derivation version is now 8, so the next extract rebuilds the database once.
- Gemini CLI token accounting. Its recorded `input` is the API's `promptTokenCount`, which already includes `cached` tokens, so cost analytics billed cached tokens twice; Gemini CLI input is now treated as cache-inclusive, as Codex and Qwen Code are. Output tokens now include the `thoughts` tokens that thinking models bill as output. The derivation version is now 6, so the next extract rebuilds the database once.
- Adapter parsing gaps found by the golden fixtures. Codex rollouts read the header's git branch and the state database's title. Claude Code `summary` and `ai-title` records set the title instead of becoming empty steps. Google Takeout replies are assistant steps. Grok reads ACP tool output text. Hermes timestamps lose float noise. Hermes, Grok and Muse thread ids carry the session prefix, and Hermes and Muse child sessions join their parent's thread; Muse subagents inherit the parent's project. Cursor reads `tool_use` blocks and splits `.txt` transcripts into turns. OpenCode reads per-message token usage and `callID`. Antigravity tool output is a `tool` step and settles its call. Zed reads the project from `initial_project_snapshot`, Aider reads `Main model:` and skips slash commands for the title, and Cline no longer emits empty user steps or backwards timestamps. The derivation version is now 5, so the next extract rebuilds the database once.
- File touches: tool names that several agents use (`read_file`, `view`, `write_file`, `replace`, `patch`, `run_shell_command`, `execute_command`, `run_in_terminal` and others) were not classed, so their file touches had the op `unknown`. They now get read, edit, write or shell ops. An HTML tag's `>` is no longer taken as a shell redirect, a directory argument to a search or list tool is no longer a file touch, Windsurf's shell `Cwd` is no longer a touch, code paths outside the usual roots (such as `/work/repo/src/lib.rs`) are found in prose, and a guessed `unknown` touch is dropped when the same file has a recorded op. The derivation version is now 4, so the next extract rebuilds the database once.
- Qwen Code: current chats store Gemini-style `message.parts`, which were not read, so sessions had steps with no text and no tool calls. Text, `functionCall` tool calls (with the files they touch), `functionResponse` results and their success, `usageMetadata` token counts, the git branch and the CLI version are now read, and `model` turns count as `assistant`. The derivation version is now 3, so the next extract rebuilds the database once.
- `refresh`, the hooks and `extract` without `--text` or `--redaction` now keep the modes an existing graph was built with. Before, they used the defaults, so the first scheduled refresh rebuilt a `--text none` graph with redacted text, and a `--redaction off` graph with redaction on. `config set-redaction` now sets the mode for new graphs only.
- Codex: message, reasoning and tool-call text from current rollouts (`input_text`, `output_text`, `summary_text` blocks, and `function_call` `arguments`) was dropped. The derivation version is now 2, so the next extract rebuilds the database once.

## [0.1.1] - 2026-12-22

### Added

- An Intel macOS build (`x86_64-apple-darwin`).
- A Scoop bucket for Windows: `scoop bucket add the-40-thieves https://github.com/The-40-Thieves/scoop-bucket`.

### Changed

- Linux binaries are built against glibc 2.28, so they run on Debian 10, Ubuntu 20.04, RHEL 8 and later.

## [0.1.0] - 2026-12-21

First release, as prebuilt archives on GitHub Releases with `SHA256SUMS.txt`, a Homebrew formula (`brew install the-40-thieves/tap/agent-graph`) and `cargo binstall` support. It includes:

- Twenty harness adapters.
- Incremental extraction into DuckDB, with the raw mirror and quarantine.
- SQLite FTS5 and hybrid search.
- The `agent-graph-mcp` stdio server.
- Hooks and an OS scheduler for refreshes.
- Git anchoring and blame, session operations, the local web UI, and multi-host sync.

[Unreleased]: https://github.com/The-40-Thieves/agent-graph/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/The-40-Thieves/agent-graph/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/The-40-Thieves/agent-graph/releases/tag/v0.1.0
