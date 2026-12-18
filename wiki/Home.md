<!-- Managed from agent-graph/wiki/Home.md -->
# Agent Graph

Which session last edited a file? Agent Graph indexes activity from coding agents in a local DuckDB database.

[Project and releases](https://the40thieves.dev/agent-graph/) · [Documentation](https://docs.the40thieves.dev/agent-graph)

## Trace your first file

1. [Install the CLI and build a graph](https://docs.the40thieves.dev/agent-graph/getting-started). Run `agent-graph discover` first to check which session folders it found.
2. [Open the file history](https://docs.the40thieves.dev/agent-graph/file-history). Search for `%/readme.md` in `path_key` and pick one full path.
3. Read the `op` column in time order. A read and an edit are different events. Check `raw_tool` and `fidelity` before attributing a change.

## Refresh after another session

Run `agent-graph extract --text none --incremental` to process changes since the last extraction. Check `agent-graph status`, then repeat the file history query for the same full path. If a session is missing, use `agent-graph discover` to check its folder.

Use `--text none` to leave message text out of the index. Paths and other metadata can still identify a private project. Keep the database local and remove session details from [bug reports](https://github.com/The-40-Thieves/agent-graph/issues).
