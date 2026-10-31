"""Prove incremental == full rebuild on a fixture that changes every way it can.

Builds a small Codex corpus, extracts it, then grows one transcript, deletes
another and adds a third. An incremental pass over that must land the database
in exactly the state a full rebuild would, row for row.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import duckdb

from agentgraph.core import DERIVATION_VERSION
from agentgraph.extract import TABLES, main

HERE = Path(__file__).resolve().parent
WORK = HERE / ".itest"
SRC = Path.home() / ".codex" / "sessions"


def run(*args: str) -> int:
    code = main(list(args))
    if code != 0:
        raise SystemExit(f"extract failed: {args} -> {code}")
    return code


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

    pool = sorted(SRC.rglob("rollout-*.jsonl"))[:7]
    if len(pool) < 7:
        print(f"need 7 codex transcripts, found {len(pool)}")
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
    paths["delete_me"].unlink()
    paths["held_back"].write_bytes(held)

    print("\n=== build 3 (incremental, grown + deleted + added) ===")
    run("--out", out_inc.as_posix(), *base, "--incremental")
    after = counts(out_inc / "agentgraph.duckdb")
    print("after incremental:", after)

    print("\n=== build 4 (full rebuild of the same corpus, for comparison) ===")
    out_full = WORK / "out-full"
    run("--out", out_full.as_posix(), *base)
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

    run("--out", out_inc.as_posix(), *base, "--incremental")
    repaired = counts(db_inc)
    if repaired != reference:
        print(f"FAIL: derivation bump did not rebuild. {repaired} != {reference}")
        return 1
    print("a changed derivation version rebuilt from scratch")

    print("\nPASS: incremental database is row-for-row identical to a full rebuild")
    print(f"  grew one transcript, deleted one, added one: {before} -> {after}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main_test())
