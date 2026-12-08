"""Extraction driver: agent transcripts -> NDJSON staging -> DuckDB.

Streams one session file at a time so memory stays flat no matter how large the
corpus is. Staging goes through newline-delimited JSON because it lets DuckDB do
the typing in one pass and keeps the Python side free of a Parquet dependency.

    python -m agentgraph.extract                       # all agents -> ~/.agent-graph
    python -m agentgraph.extract --incremental         # only what changed since last run
    python -m agentgraph.extract --text none           # metadata only, no message text
    python -m agentgraph.extract --agents codex --limit 20
    python -m agentgraph.extract --report              # re-print stats from an existing db
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

from .adapters import AGENTS
from .core import DERIVATION_VERSION
from .manifest import (
    Plan,
    build_plan,
    history_at_risk,
    load_manifest,
    merge_files,
    schema_fingerprint,
    stat_entry,
    write_manifest,
)

TABLES = ("sessions", "steps", "tool_calls", "file_touches")

DEFAULT_OUT = Path.home() / ".agent-graph"

# Staging is typed as VARCHAR and cast on load. Declaring TIMESTAMP up front makes
# DuckDB reject the whole file over one malformed value in one record.
_COLUMNS: dict[str, dict[str, str]] = {
    "sessions": {
        "session_id": "VARCHAR",
        "thread_id": "VARCHAR",
        "agent": "VARCHAR",
        "source_path": "VARCHAR",
        "title": "VARCHAR",
        "started_at": "VARCHAR",
        "ended_at": "VARCHAR",
        "project": "VARCHAR",
        "project_key": "VARCHAR",
        "git_branch": "VARCHAR",
        "model": "VARCHAR",
        "parent_session_id": "VARCHAR",
        "is_subagent": "BOOLEAN",
        "n_steps": "BIGINT",
        "n_tool_calls": "BIGINT",
        "cli_version": "VARCHAR",
    },
    "steps": {
        "step_id": "VARCHAR",
        "session_id": "VARCHAR",
        "agent": "VARCHAR",
        "seq": "BIGINT",
        "prev_step_id": "VARCHAR",
        # The agent's own id for this record, and whether an earlier record in
        # the same transcript already carried it. Claude Code re-appends history
        # on resume, so native_id is not unique and step_id must not be built
        # from it; filter on `NOT replay` to walk one copy of the conversation.
        "native_id": "VARCHAR",
        "replay": "BOOLEAN",
        "role": "VARCHAR",
        "kind": "VARCHAR",
        "ts": "VARCHAR",
        "text_len": "BIGINT",
        "text": "VARCHAR",
    },
    "tool_calls": {
        "call_id": "VARCHAR",
        # The agent's own call id, which its tool-result records reference. Not
        # unique for the same reason as native_id.
        "native_call_id": "VARCHAR",
        "step_id": "VARCHAR",
        "session_id": "VARCHAR",
        "agent": "VARCHAR",
        "tool_class": "VARCHAR",
        "raw_tool": "VARCHAR",
        "ts": "VARCHAR",
        "ok": "BOOLEAN",
        "nested": "BOOLEAN",
        "arg_digest": "VARCHAR",
        "arg_preview": "VARCHAR",
    },
    "file_touches": {
        "call_id": "VARCHAR",
        "step_id": "VARCHAR",
        "session_id": "VARCHAR",
        "agent": "VARCHAR",
        "path": "VARCHAR",
        "path_key": "VARCHAR",
        "op": "VARCHAR",
        "collection_method": "VARCHAR",
        "fidelity": "VARCHAR",
        "ts": "VARCHAR",
    },
}
_TS_FIELDS = {
    "sessions": ("started_at", "ended_at"),
    "steps": ("ts",),
    "tool_calls": ("ts",),
    "file_touches": ("ts",),
}


def _select_list(table: str) -> str:
    """Build the SELECT that casts staged VARCHAR timestamps into TIMESTAMP."""
    parts = []
    for name in _COLUMNS[table]:
        if name in _TS_FIELDS.get(table, ()):
            parts.append(f"TRY_CAST({name} AS TIMESTAMP) AS {name}")
        else:
            parts.append(name)
    return ", ".join(parts)


def stage(out_dir: Path, plan: Plan, text_mode: str) -> dict:
    """Parse the planned files and write NDJSON staging. Returns a stats dict."""
    staging = out_dir / "staging"
    staging.mkdir(parents=True, exist_ok=True)

    handles = {t: (staging / f"{t}.ndjson").open("w", encoding="utf-8") for t in TABLES}
    stats: dict = {
        "per_agent": {},
        "redactions": {},
        "bad_lines": 0,
        "skipped_lines": 0,
        "failed_files": [],
        # Per-file (size, mtime, sessions) for the next run's manifest.
        "files": {},
    }
    try:
        for agent, files in plan.agent_files.items():
            spec = AGENTS[agent]
            root = plan.roots.get(agent, spec["default_root"])
            # Deliberately untyped: this dict mixes row counts with "files",
            # "seconds" and "root", and a literal key type would reject those.
            counts: dict = dict.fromkeys(TABLES, 0)
            counts["files"] = 0
            started = time.time()

            for index, path in enumerate(files, 1):
                # Stat before parsing. A live session can grow while we read it;
                # recording the size we actually read leaves the file looking
                # changed next run, which is what completes the transcript.
                fresh = stat_entry(path)
                try:
                    emit = spec["parse"](path, text_mode=text_mode)
                except (OSError, ValueError, KeyError, IndexError, TypeError) as exc:
                    # One unparseable transcript must not abort a 3,000-file run.
                    stats["failed_files"].append(f"{path}: {type(exc).__name__}: {exc}")
                    continue

                for table in TABLES:
                    rows = getattr(emit, table)
                    counts[table] += len(rows)
                    handle = handles[table]
                    for row in rows:
                        handle.write(json.dumps(row, ensure_ascii=False, default=str))
                        handle.write("\n")

                if fresh is not None:
                    stats["files"][path.resolve().as_posix()] = {
                        "agent": agent,
                        "size": fresh["size"],
                        "mtime_ns": fresh["mtime_ns"],
                        "sessions": [r["session_id"] for r in emit.sessions],
                    }
                counts["files"] += 1
                stats["bad_lines"] += emit.bad_lines
                stats["skipped_lines"] += emit.skipped_lines
                for kind, hits in emit.redactions.items():
                    stats["redactions"][kind] = stats["redactions"].get(kind, 0) + hits

                if index % 100 == 0 or index == len(files):
                    print(
                        f"  {agent}: {index}/{len(files)} files "
                        f"({counts['steps']:,} steps)",
                        file=sys.stderr,
                        flush=True,
                    )

            counts["seconds"] = round(time.time() - started, 1)
            counts["root"] = str(root)
            stats["per_agent"][agent] = counts
    finally:
        for handle in handles.values():
            handle.close()
    return stats


def _read_json_sql(staging: Path, table: str) -> str:
    """The read_json() expression that types one staged NDJSON file."""
    source = staging / f"{table}.ndjson"
    spec = ", ".join(f"'{k}': '{v}'" for k, v in _COLUMNS[table].items())
    return (
        f"SELECT {_select_list(table)} FROM read_json('{source.as_posix()}', "
        f"columns={{{spec}}}, format='newline_delimited', ignore_errors=true)"
    )


_KEYS = (
    ("sessions", "session_id"),
    ("steps", "step_id"),
    ("tool_calls", "call_id"),
)


def _assert_unique_keys(con) -> None:
    """Every join in this schema hangs off these three ids.

    A duplicate means an adapter trusted an agent-reported id (which is not
    unique: Codex reuses a session id across resumed rollouts, and Claude Code
    re-appends records under their original uuid when a session resumes), or
    that an incremental pass inserted rows without deleting the old ones.
    Either silently fans out every join, so fail the build instead of shipping
    inflated numbers.
    """
    for table, key in _KEYS:
        dupes = con.execute(
            f"SELECT count(*) FROM (SELECT {key} FROM {table} "
            f"GROUP BY {key} HAVING count(*) > 1)"
        ).fetchone()[0]
        if not dupes:
            continue
        examples = con.execute(
            f"SELECT {key}, count(*) c FROM {table} GROUP BY 1 "
            "HAVING c > 1 ORDER BY c DESC LIMIT 3"
        ).fetchall()
        raise RuntimeError(
            f"{table}.{key} is not unique: {dupes} duplicated ids, "
            f"e.g. {examples}. An adapter is using an agent-reported id as a "
            f"row id, or a stale row was not deleted."
        )


def load_incremental(out_dir: Path, db_path: Path, stale_sessions: set[str]) -> dict:
    """Replace only the affected sessions in an existing database.

    Delete-then-insert a whole session at a time, never a diff of its steps: a
    re-read transcript can gain, lose or renumber records, and the step ids of a
    linear agent are positional, so the session is the only safe unit.
    """
    import duckdb

    staging = out_dir / "staging"
    con = duckdb.connect(str(db_path))
    try:
        if stale_sessions:
            con.execute("CREATE OR REPLACE TEMP TABLE _stale (session_id VARCHAR)")
            con.executemany(
                "INSERT INTO _stale VALUES (?)",
                [(s,) for s in sorted(stale_sessions)],
            )
            for table in TABLES:
                con.execute(
                    f"DELETE FROM {table} WHERE session_id IN "
                    "(SELECT session_id FROM _stale)"
                )

        for table in TABLES:
            source = staging / f"{table}.ndjson"
            if not source.exists() or source.stat().st_size == 0:
                continue
            columns = ", ".join(_COLUMNS[table])
            con.execute(
                f"INSERT INTO {table} ({columns}) {_read_json_sql(staging, table)}"
            )

        _assert_unique_keys(con)
        return {
            table: con.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
            for table in TABLES
        }
    finally:
        con.close()


def load(out_dir: Path, db_path: Path) -> dict:
    """Load staging into a fresh DuckDB, add indexes and the convenience views."""
    import duckdb

    staging = out_dir / "staging"
    if db_path.exists():
        db_path.unlink()
    con = duckdb.connect(str(db_path))
    try:
        for table in TABLES:
            con.execute(f"CREATE TABLE {table} AS {_read_json_sql(staging, table)}")

        _assert_unique_keys(con)

        con.execute("CREATE INDEX idx_steps_session ON steps(session_id)")
        con.execute("CREATE INDEX idx_sessions_thread ON sessions(thread_id)")
        con.execute("CREATE INDEX idx_steps_prev ON steps(prev_step_id)")
        con.execute("CREATE INDEX idx_calls_session ON tool_calls(session_id)")
        con.execute("CREATE INDEX idx_touch_path ON file_touches(path_key)")
        con.execute("CREATE INDEX idx_touch_session ON file_touches(session_id)")

        # The payoff view: one row per file touch with its session context, so
        # "who touched this file" is a single WHERE across every agent.
        con.execute("""
            CREATE VIEW file_history AS
            SELECT f.path, f.path_key, f.op, f.collection_method, f.fidelity, f.agent,
                   f.ts, s.session_id, s.project, s.git_branch, s.model,
                   s.title, t.raw_tool, t.tool_class, t.ok
            FROM file_touches f
            JOIN sessions s USING (session_id)
            LEFT JOIN tool_calls t USING (call_id)
            """)
        con.execute("""
            CREATE VIEW session_summary AS
            SELECT s.agent, s.session_id, s.title, s.project, s.git_branch,
                   s.model, s.started_at, s.ended_at, s.is_subagent,
                   s.n_steps, s.n_tool_calls,
                   (SELECT count(DISTINCT path_key) FROM file_touches f
                     WHERE f.session_id = s.session_id) AS n_files
            FROM sessions s
            """)

        return {
            table: con.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
            for table in TABLES
        }
    finally:
        con.close()


def report(db_path: Path) -> None:
    """Print headline numbers straight out of the built database."""
    import duckdb

    con = duckdb.connect(str(db_path), read_only=True)
    try:

        def show(title: str, sql: str) -> None:
            rows = con.execute(sql).fetchall()
            cols = [d[0] for d in con.description] if con.description else []
            print(f"\n{title}")
            if not rows:
                print("  (none)")
                return
            widths = [
                max(len(str(cols[i])), *(len(str(r[i])) for r in rows))
                for i in range(len(cols))
            ]
            print("  " + "  ".join(str(c).ljust(widths[i]) for i, c in enumerate(cols)))
            for row in rows:
                print(
                    "  " + "  ".join(str(v).ljust(widths[i]) for i, v in enumerate(row))
                )

        show(
            "Sessions per agent",
            """SELECT agent, count(*) AS sessions,
                      sum(n_steps) AS steps, sum(n_tool_calls) AS tool_calls,
                      min(started_at)::DATE AS first, max(started_at)::DATE AS last
               FROM sessions GROUP BY agent ORDER BY sessions DESC""",
        )
        show(
            "File touches by agent, fidelity and collection method",
            """SELECT agent, fidelity, collection_method, count(*) AS touches,
                      count(DISTINCT path_key) AS distinct_files
               FROM file_touches GROUP BY agent, fidelity, collection_method
               ORDER BY agent, fidelity, collection_method""",
        )
        show(
            "Files touched by more than one agent (the cross-agent payoff)",
            """SELECT path, count(DISTINCT agent) AS agents,
                      string_agg(DISTINCT agent, ', ') AS which,
                      count(*) AS touches
               FROM file_touches
               GROUP BY path HAVING count(DISTINCT agent) > 1
               ORDER BY agents DESC, touches DESC LIMIT 12""",
        )
        show(
            "Busiest projects",
            """SELECT coalesce(project, '(unknown)') AS project,
                      count(*) AS sessions, string_agg(DISTINCT agent, ', ') AS agents
               FROM sessions GROUP BY project ORDER BY sessions DESC LIMIT 10""",
        )
        show(
            "Top tools across all agents",
            """SELECT tool_class, count(*) AS calls,
                      count(DISTINCT agent) AS agents
               FROM tool_calls GROUP BY tool_class ORDER BY calls DESC LIMIT 10""",
        )
    finally:
        con.close()


def refuse_rebuild(
    at_risk: list[tuple[str, str | None]], reason: str, where: str
) -> bool:
    """Print why a full rebuild is refused. False when nothing is at risk."""
    if not at_risk:
        return False
    by_agent: dict[str, int] = {}
    for agent, _ in at_risk:
        by_agent[agent] = by_agent.get(agent, 0) + 1
    print(
        f"REFUSING full rebuild ({reason}): it would erase "
        f"{len(at_risk)} sessions whose transcripts are no longer {where} "
        f"{by_agent}. The database is untouched.\n"
        "Build into a different --out to compare, or pass "
        "--allow-history-loss to accept losing them.",
        file=sys.stderr,
    )
    for agent, source in at_risk[:5]:
        print(
            f"  {agent}: {source or '(database records no source path)'}",
            file=sys.stderr,
        )
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agentgraph.extract")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument(
        "--agents",
        default=",".join(AGENTS),
        help=f"comma-separated subset of: {', '.join(AGENTS)}",
    )
    parser.add_argument(
        "--text",
        choices=("none", "redacted", "raw"),
        default="redacted",
        help="message-text retention. 'redacted' strips credentials and keeps a "
        "2 KB preview; 'none' stores no text at all; 'raw' keeps it verbatim.",
    )
    parser.add_argument(
        "--root",
        action="append",
        default=[],
        metavar="AGENT=PATH",
        help="override an agent's store root (repeatable)",
    )
    parser.add_argument("--limit", type=int, help="only the first N files per agent")
    parser.add_argument(
        "--incremental",
        action="store_true",
        help="re-parse only transcripts whose size or mtime moved since the last "
        "run and replace just those sessions' rows. Falls back to a full rebuild "
        "when that cannot be trusted (no database, no manifest, changed --text).",
    )
    parser.add_argument(
        "--allow-history-loss",
        action="store_true",
        help="let a full rebuild proceed even though it would erase sessions whose "
        "transcripts are no longer on disk. Without this, such a rebuild refuses: "
        "those rows are the only remaining copy.",
    )
    parser.add_argument("--keep-staging", action="store_true")
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="skip the trailing stats report. Five summary queries are pointless "
        "work for a scheduled pass that usually has nothing to do.",
    )
    parser.add_argument(
        "--report", action="store_true", help="skip extraction, just print stats"
    )
    args = parser.parse_args(argv)

    out_dir: Path = args.out.expanduser()
    db_path = out_dir / "agentgraph.duckdb"

    if args.report:
        if not db_path.exists():
            print(f"No database at {db_path}", file=sys.stderr)
            return 1
        report(db_path)
        return 0

    agents = [a.strip() for a in args.agents.split(",") if a.strip()]
    unknown = [a for a in agents if a not in AGENTS]
    if unknown:
        print(f"Unknown agents: {unknown}. Known: {list(AGENTS)}", file=sys.stderr)
        return 2

    roots: dict[str, Path] = {}
    for item in args.root:
        agent, _, value = item.partition("=")
        if not value:
            print(f"--root needs AGENT=PATH, got {item!r}", file=sys.stderr)
            return 2
        roots[agent.strip()] = Path(value).expanduser()

    if args.text == "raw":
        print(
            "WARNING: --text raw stores message text verbatim, including any "
            "credentials that were pasted into a session.",
            file=sys.stderr,
        )

    out_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = out_dir / "manifest.json"
    fingerprint = schema_fingerprint(_COLUMNS)
    manifest = load_manifest(manifest_path)
    plan = build_plan(
        agents=agents,
        roots=roots,
        specs=AGENTS,
        incremental=args.incremental,
        db_exists=db_path.exists(),
        manifest=manifest,
        text_mode=args.text,
        fingerprint=fingerprint,
        derivation=DERIVATION_VERSION,
        limit=args.limit,
    )

    started = time.time()
    now = datetime.now(UTC).isoformat(timespec="seconds")
    print(f"{plan.summary()} -> {out_dir} (text={args.text})", file=sys.stderr)

    guard = plan.full and db_path.exists() and not args.allow_history_loss
    if guard:
        # A full rebuild recreates the database from what is on disk now. Agents
        # prune their own transcripts, so that would erase every session whose
        # source is gone, and the graph is the only copy left (THE-1827).
        planned = [p for files in plan.agent_files.values() for p in files]
        if refuse_rebuild(history_at_risk(db_path, planned), plan.reason, "on disk"):
            return 3

    if not plan.full and not plan.n_files and not plan.stale_sessions:
        # Nothing to parse. Still record sources that vanished (marked pruned,
        # rows kept) and refresh built_at so the manifest records the check.
        write_manifest(
            manifest_path,
            files=merge_files(manifest.get("files", {}), {}, plan, now),
            text_mode=args.text,
            fingerprint=fingerprint,
            derivation=DERIVATION_VERSION,
            built_at=now,
        )
        print(
            f"Nothing changed across {plan.unchanged} transcripts "
            f"({round(time.time() - started, 1)}s). Database untouched: {db_path}"
        )
        return 0

    stats = stage(out_dir, plan, args.text)
    if guard and refuse_rebuild(
        history_at_risk(db_path, stats["files"]), plan.reason, "readable"
    ):
        # A listed transcript that failed to parse, or vanished mid-run, stages
        # nothing, and load() would replace the database without its rows.
        if not args.keep_staging:
            shutil.rmtree(out_dir / "staging", ignore_errors=True)
        return 3
    print("Loading into DuckDB...", file=sys.stderr)
    if plan.full:
        counts = load(out_dir, db_path)
        files = stats["files"]
    else:
        # Replace the sessions of changed transcripts that actually staged,
        # plus any session id this run produced that already exists: a
        # transcript that moved, or came back after being pruned, supersedes its
        # archived copy instead of colliding with it. A transcript that failed
        # to read or parse keeps its existing/archived rows untouched until a
        # later run succeeds.
        replaced = {
            sid
            for key in stats["files"]
            for sid in plan.stale_by_path.get(key, ())
        }
        produced = {
            sid for entry in stats["files"].values() for sid in entry["sessions"]
        }
        counts = load_incremental(out_dir, db_path, replaced | produced)
        # Carry forward every entry this run did not touch, so a run scoped to
        # one agent leaves the other agents' tracking intact, and mark vanished
        # sources pruned rather than dropping them.
        files = merge_files(manifest.get("files", {}), stats["files"], plan, now)

    write_manifest(
        manifest_path,
        files=files,
        text_mode=args.text,
        fingerprint=fingerprint,
        derivation=DERIVATION_VERSION,
        built_at=now,
    )

    stats["mode"] = "full" if plan.full else "incremental"
    stats["plan"] = plan.summary()
    stats["tables"] = counts
    stats["db"] = str(db_path)
    stats["elapsed_seconds"] = round(time.time() - started, 1)
    (out_dir / "extract-report.json").write_text(
        json.dumps(stats, indent=2, default=str), encoding="utf-8"
    )

    if not args.keep_staging:
        shutil.rmtree(out_dir / "staging", ignore_errors=True)

    print(f"\nDatabase: {db_path}")
    for agent, counts_for in stats["per_agent"].items():
        print(
            f"  {agent:12} {counts_for['files']:>5} files  "
            f"{counts_for['sessions']:>5} sessions  "
            f"{counts_for['steps']:>8,} steps  "
            f"{counts_for['file_touches']:>7,} touches  "
            f"{counts_for['seconds']}s"
        )
    print(f"  {'TOTAL':12} rows: {counts}")
    if stats["redactions"]:
        print(f"  redacted: {stats['redactions']}")
    if stats["bad_lines"] or stats["skipped_lines"]:
        print(
            f"  unparseable lines: {stats['bad_lines']}, "
            f"oversized lines skipped: {stats['skipped_lines']}"
        )
    if stats["failed_files"]:
        print(f"  files that failed entirely: {len(stats['failed_files'])}")
        for line in stats["failed_files"][:5]:
            print(f"    {line}")
    print(f"  elapsed: {stats['elapsed_seconds']}s")

    if not args.quiet:
        report(db_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
