"""Prove incremental == full rebuild, and that pruned sources keep their rows.

Builds a small Codex corpus, extracts it, then grows one transcript, deletes
another and adds a third. The graph is the kept record (THE-1827), so the
deleted transcript's rows must survive: the incremental database must equal a
full rebuild of every transcript the graph has ever seen, row for row. It then
checks that a moved transcript supersedes its archived copy instead of
colliding with it, and that a full rebuild refuses to erase pruned history.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import duckdb

from agentgraph.core import DERIVATION_VERSION
from agentgraph.extract import AGENTS, TABLES, main

HERE = Path(__file__).resolve().parent
WORK = HERE / ".itest"
SRC = Path.home() / ".codex" / "sessions"
# Codex prunes its own sessions, so the live store can fall below the seven
# transcripts this test needs (it held one on 2026-11-10). Real transcripts are
# kept here, outside the repo, as a stable fixture source.
POOL = Path.home() / ".agent-graph" / "test-pool"


def run(*args: str) -> int:
    code = main(list(args))
    if code != 0:
        raise SystemExit(f"extract failed: {args} -> {code}")
    return code


def run_expect(code: int, *args: str) -> None:
    got = main(list(args))
    if got != code:
        raise SystemExit(f"expected exit {code}, got {got}: {args}")


def counts(db: Path) -> dict[str, int]:
    con = duckdb.connect(str(db), read_only=True)
    try:
        return {
            t: con.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in TABLES
        }
    finally:
        con.close()


def identical(a: Path, b: Path) -> list[str]:
    """Row-for-row comparison of two databases. Returns a list of differences."""
    con = duckdb.connect()
    problems = []
    try:
        con.execute(f"ATTACH '{a.as_posix()}' AS inc (READ_ONLY)")
        con.execute(f"ATTACH '{b.as_posix()}' AS fullb (READ_ONLY)")
        for table in TABLES:
            only_inc = con.execute(
                f"SELECT count(*) FROM (SELECT * FROM inc.{table} "
                f"EXCEPT SELECT * FROM fullb.{table})"
            ).fetchone()[0]
            only_full = con.execute(
                f"SELECT count(*) FROM (SELECT * FROM fullb.{table} "
                f"EXCEPT SELECT * FROM inc.{table})"
            ).fetchone()[0]
            if only_inc or only_full:
                problems.append(
                    f"{table}: {only_inc} rows only in incremental, "
                    f"{only_full} only in full"
                )
    finally:
        con.close()
    return problems


def main_test() -> int:
    shutil.rmtree(WORK, ignore_errors=True)
    fixture = WORK / "fixture" / "sessions"
    fixture.mkdir(parents=True)

    candidates = sorted(SRC.rglob("rollout-*.jsonl")) + sorted(
        POOL.glob("rollout-*.jsonl")
    )
    pool, names_seen = [], set()
    for path in candidates:
        if path.name not in names_seen:
            names_seen.add(path.name)
            pool.append(path)
    pool = pool[:7]
    if len(pool) < 7:
        print(f"need 7 codex transcripts in {SRC} or {POOL}, found {len(pool)}")
        return 1

    # grow_me starts truncated, held_back is added later, delete_me goes away.
    names = ["grow_me", "delete_me", "keep1", "keep2", "keep3", "keep4", "held_back"]
    paths = {}
    for name, src in zip(names, pool, strict=True):
        dest = fixture / f"rollout-{name}-{src.stem[-12:]}.jsonl"
        shutil.copy2(src, dest)
        paths[name] = dest

    full_text = paths["grow_me"].read_text(encoding="utf-8", errors="replace")
    lines = full_text.splitlines(keepends=True)
    half = max(2, len(lines) // 2)
    paths["grow_me"].write_text("".join(lines[:half]), encoding="utf-8")

    held = paths["held_back"].read_bytes()
    paths["held_back"].unlink()

    out_inc = WORK / "out-inc"
    root = ["--root", f"codex={(WORK / 'fixture').as_posix()}"]
    base = ["--agents", "codex", *root, "--keep-staging"]

    print("\n=== build 1 (full) ===")
    run("--out", out_inc.as_posix(), *base)
    before = counts(out_inc / "agentgraph.duckdb")
    print("after build 1:", before)

    print("\n=== build 2 (incremental, nothing changed) ===")
    run("--out", out_inc.as_posix(), *base, "--incremental")
    noop = counts(out_inc / "agentgraph.duckdb")
    if noop != before:
        print(f"FAIL: no-op incremental changed counts {before} -> {noop}")
        return 1
    print("no-op pass left the database identical")

    # Now change the corpus three ways at once.
    paths["grow_me"].write_text(full_text, encoding="utf-8")
    deleted = paths["delete_me"].read_bytes()
    paths["delete_me"].unlink()
    paths["held_back"].write_bytes(held)

    print("\n=== build 3 (incremental, grown + deleted + added) ===")
    run("--out", out_inc.as_posix(), *base, "--incremental")
    after = counts(out_inc / "agentgraph.duckdb")
    print("after incremental:", after)

    mpath = out_inc / "manifest.json"
    entries = json.loads(mpath.read_text(encoding="utf-8"))["files"]
    gone = [v for k, v in entries.items() if "delete_me" in k]
    if len(gone) != 1 or not gone[0].get("pruned"):
        print(f"FAIL: the deleted transcript is not marked pruned: {gone}")
        return 1
    print("deleted transcript kept in the manifest, marked pruned")

    # The reference is a full rebuild of everything the graph has ever seen,
    # which includes the deleted transcript. Restore it at the same path for
    # the reference build only, then remove it again.
    print("\n=== build 4 (full rebuild of every transcript ever seen) ===")
    paths["delete_me"].write_bytes(deleted)
    out_full = WORK / "out-full"
    run("--out", out_full.as_posix(), *base)
    paths["delete_me"].unlink()
    reference = counts(out_full / "agentgraph.duckdb")
    print("after full rebuild:", reference)

    if after != reference:
        print(f"FAIL: counts differ. incremental={after} full={reference}")
        return 1

    problems = identical(out_inc / "agentgraph.duckdb", out_full / "agentgraph.duckdb")
    if problems:
        print("FAIL: row-level differences:")
        for line in problems:
            print("  " + line)
        return 1

    print("\n=== build 4b (a pruned transcript reappears at a new path) ===")
    # Same file name, so the same session id. It must supersede the archived
    # rows, not collide with them (the loader asserts unique ids).
    moved = fixture / "moved" / paths["delete_me"].name
    moved.parent.mkdir()
    moved.write_bytes(deleted)
    run("--out", out_inc.as_posix(), *base, "--incremental")
    if counts(out_inc / "agentgraph.duckdb") != reference:
        print("FAIL: a moved transcript did not cleanly replace its archived copy")
        return 1
    print("moved transcript replaced its archived copy; counts match the reference")

    # Prune it again so a source is missing for the rebuild checks below.
    moved.unlink()
    run("--out", out_inc.as_posix(), *base, "--incremental")
    if counts(out_inc / "agentgraph.duckdb") != reference:
        print("FAIL: pruning the moved transcript dropped rows")
        return 1

    print("\n=== build 4c (failed parse of returning transcript keeps archived rows) ===")
    moved.write_bytes(deleted + b"\n")
    db_inc = out_inc / "agentgraph.duckdb"
    snapshot_4c = db_inc.with_name("before-failed-parse.duckdb")
    shutil.copyfile(db_inc, snapshot_4c)
    orig_parse = AGENTS["codex"]["parse"]

    def failing_parse(path: Path, *, text_mode: str = "redacted"):
        if path.resolve() == moved.resolve():
            raise OSError("simulated read error")
        return orig_parse(path, text_mode=text_mode)

    AGENTS["codex"]["parse"] = failing_parse
    try:
        run("--out", out_inc.as_posix(), *base, "--incremental")
    finally:
        AGENTS["codex"]["parse"] = orig_parse

    touched_4c = identical(db_inc, snapshot_4c)
    snapshot_4c.unlink()
    if touched_4c:
        print(f"FAIL: failed parse deleted archived rows: {touched_4c}")
        return 1
    entries_4c = json.loads((out_inc / "manifest.json").read_text(encoding="utf-8"))[
        "files"
    ]
    moved_entry = entries_4c.get(moved.resolve().as_posix(), {})
    if not moved_entry.get("pruned"):
        print(f"FAIL: failed parse cleared pruned mark on archived entry: {moved_entry}")
        return 1
    moved.unlink()
    print("failed parse left archived rows and pruned mark untouched")

    print("\n=== build 5 (a derivation bump must force a rebuild) ===")
    # Break the database, then tell the manifest a different extractor built it.
    # Nothing on disk moved, so without the derivation check this run reports
    # "Nothing changed" and leaves the damage sitting there. That is the bug
    # this guards: the gate fix and the apply_patch fix both changed what a
    # transcript yields without touching a single column, so the fingerprint
    # matched and the stale rows survived until someone rebuilt by hand.
    db_inc = out_inc / "agentgraph.duckdb"
    con = duckdb.connect(str(db_inc))
    con.execute("DELETE FROM file_touches")
    con.close()

    mpath = out_inc / "manifest.json"
    recorded = json.loads(mpath.read_text(encoding="utf-8"))
    if recorded.get("derivation_version") != DERIVATION_VERSION:
        print(
            "FAIL: manifest did not record the derivation version: "
            f"{recorded.get('derivation_version')!r}"
        )
        return 1
    # Prove the observable discriminates before relying on it. With the
    # recorded version still matching, nothing on disk has moved, so this pass
    # has to leave the damage alone. If it repairs the database anyway then the
    # assertion below would pass for a reason that has nothing to do with the
    # derivation check, and the test would be green and worthless.
    run("--out", out_inc.as_posix(), *base, "--incremental")
    if counts(db_inc) == reference:
        print(
            "FAIL: a no-op incremental pass repaired the database on its own, "
            "so the derivation assertion below would prove nothing"
        )
        return 1
    print("a matching derivation version left the damage in place, as it must")

    recorded["derivation_version"] = DERIVATION_VERSION + 1000
    mpath.write_text(json.dumps(recorded, indent=1), encoding="utf-8")

    # A source is missing, so this rebuild would erase its sessions. It must
    # refuse and leave the database exactly as it was.
    snapshot = db_inc.with_name("before-refusal.duckdb")
    shutil.copyfile(db_inc, snapshot)
    run_expect(3, "--out", out_inc.as_posix(), *base, "--incremental")
    touched = identical(db_inc, snapshot)
    snapshot.unlink()
    if touched:
        print(f"FAIL: a refused rebuild still touched the database: {touched}")
        return 1
    print("a rebuild that would erase pruned history refused and changed nothing")

    # With the source back on disk nothing would be lost, so it proceeds.
    moved.write_bytes(deleted)
    run("--out", out_inc.as_posix(), *base, "--incremental")
    repaired = counts(db_inc)
    if repaired != reference:
        print(f"FAIL: derivation bump did not rebuild. {repaired} != {reference}")
        return 1
    print("a changed derivation version rebuilt from scratch")

    print("\n=== build 6 (--allow-history-loss is the only way to drop it) ===")
    moved.unlink()
    recorded = json.loads(mpath.read_text(encoding="utf-8"))
    recorded["derivation_version"] = DERIVATION_VERSION + 2000
    mpath.write_text(json.dumps(recorded, indent=1), encoding="utf-8")
    run("--out", out_inc.as_posix(), *base, "--incremental", "--allow-history-loss")
    if counts(db_inc)["sessions"] >= reference["sessions"]:
        print("FAIL: --allow-history-loss did not rebuild without the pruned source")
        return 1
    print("--allow-history-loss rebuilt and dropped the pruned session, as asked")

    print("\nPASS: incremental keeps pruned history and matches a full rebuild of it")
    print(f"  grew one transcript, deleted one, added one: {before} -> {after}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main_test())
