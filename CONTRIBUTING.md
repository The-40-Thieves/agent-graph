# Contributing to agent-graph

Thanks for helping. This page covers building, testing and getting a change merged.

## Before you start

- **Sign the CLA.** CLA Assistant comments on your first pull request with a link to sign it; see [CLA.md](CLA.md).
- **Security problems** go through a private report, not an issue: see [SECURITY.md](SECURITY.md).
- For anything larger than a fix, open an issue first so the approach can be agreed before you write it.

## Build

You need Rust 1.89 or later. `rust-toolchain.toml` selects the stable toolchain with `rustfmt` and `clippy`. DuckDB and SQLite are compiled from source, so the first build takes a few minutes.

```sh
cargo build --workspace
cargo run -p agent-graph -- --help
```

The workspace has three crates:

- `agent-graph-core`: the adapters, store and search. It's internal, with no stable API.
- `agent-graph`: the CLI.
- `agent-graph-mcp`: the MCP server.

## Checks

CI runs the following, and a pull request merges only when they all pass:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny --locked check          # licenses, advisories, bans, sources
cargo +1.89 check --workspace --all-targets --locked
```

Run `cargo fmt --all` before you commit. The style is set in `rustfmt.toml`.

The whole tree was reformatted once, in a commit listed in `.git-blame-ignore-revs`. To keep `git blame` pointing at real changes, run this once per clone:

```sh
git config blame.ignoreRevsFile .git-blame-ignore-revs
```

## Tests worth knowing about

- **Golden fixtures.** Each adapter is checked against synthetic transcripts in `crates/agent-graph-core/tests/fixtures/<agent>/<case>/`, and its output is compared with `<case>.golden.json`.
  - Use only made-up transcripts, never real ones.
  - When a change to an adapter is meant to change its output, regenerate the goldens and review the diff: `UPDATE_GOLDEN=1 cargo test -p agent-graph-core --test golden_fixtures`.
  - To limit a run to some adapters, set `GOLDEN_AGENT=codex,claude_code`.
  - A mismatch writes `*.golden.actual.json` next to the golden.
- **CLI reference.** `docs/cli-reference.mdx` is generated from `--help`, and a test fails when it falls behind. After changing a command or flag, regenerate it with `UPDATE_CLI_REFERENCE=1 cargo test -p agent-graph the_cli_reference_is_current`.
- **Derivation version.** If a change alters what extraction derives from the same transcript, bump `DERIVATION_VERSION` in `crates/agent-graph-core/src/model.rs`. The next extract then rebuilds instead of keeping stale rows.
- **No sleeps for ordering.** Tests wait on a channel, a lock or an explicit file time, never on a timer.

## Pull requests

- Branch from `main` and keep each pull request to one change.
- Write commit messages in the [Conventional Commits](https://www.conventionalcommits.org/) style: `fix(codex): ...`, `feat: ...`, `test: ...`, `docs: ...`.
- For user-visible changes, add an entry under **Unreleased** in [CHANGELOG.md](CHANGELOG.md).
- The repository merges through a merge queue with merge commits. Don't squash or rebase a branch after review has started; push new commits instead.
- Automated reviewers comment on every pull request. Reply to each comment, either with what you changed or why you didn't, then resolve it.
