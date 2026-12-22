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

- `--quiet` is now a global flag; `extract --quiet` and `refresh --quiet` still work.
- `agent-graph hooks install` is the documented way to schedule refreshes. `refresh.ps1` remains as a Windows-only alternative.

### Fixed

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
