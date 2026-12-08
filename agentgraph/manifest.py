"""Change tracking so a refresh re-parses only what moved.

A full rebuild re-reads 3 GB of JSONL to discover that one file grew. The
manifest records ``(size, mtime_ns)`` plus the session ids each transcript
produced, which is enough to answer both questions an incremental pass needs:
which files changed, and which rows to delete before inserting the new ones.

The graph is the kept record (THE-1827). A transcript that disappears from disk
does NOT take its rows with it: agents prune their own history, and once the
source is gone these rows are the only copy. The manifest keeps the entry and
marks it ``pruned`` instead of dropping it.

Size and mtime are deliberately the whole test. Agents append to transcripts,
but nothing stops one from rewriting a file in place, and a rewrite moves at
least the mtime. Either case re-parses the file whole, so the distinction never
reaches the database. Hashing 3 GB to learn the same thing costs more than the
parse it would save.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

MANIFEST_VERSION = 1


@dataclass
class Plan:
    """What a single extraction run should do."""

    agent_files: dict[str, list[Path]]
    roots: dict[str, Path]
    # Sessions whose rows must go before the new ones land: everything from a
    # changed transcript. A vanished transcript is never in here; its rows are
    # kept. A new file that re-produces an archived session id (a move or a
    # restore) is handled at load time, keyed on what it actually produced.
    stale_sessions: set[str] = field(default_factory=set)
    # Prior sessions per normalized manifest key for changed files scheduled to
    # be re-parsed. Only keys that actually stage have their prior rows deleted.
    stale_by_path: dict[str, list[str]] = field(default_factory=dict)
    # Normalized keys of transcripts scheduled for parsing in stage().
    todo_paths: set[str] = field(default_factory=set)
    # Manifest entries whose source vanished since the last run, by source path.
    # They are marked pruned, never dropped.
    pruned_paths: set[str] = field(default_factory=set)
    # Every source path present on disk this run, so a restored file loses its
    # pruned mark.
    seen_paths: set[str] = field(default_factory=set)
    full: bool = True
    reason: str = ""
    unchanged: int = 0
    changed: int = 0
    added: int = 0
    pruned: int = 0
    already_pruned: int = 0

    @property
    def n_files(self) -> int:
        return sum(len(v) for v in self.agent_files.values())

    def summary(self) -> str:
        if self.full:
            return f"full rebuild ({self.reason}): {self.n_files} files"
        return (
            f"incremental: {self.added} new, {self.changed} changed, "
            f"{self.pruned} newly source-pruned (rows kept), "
            f"{self.unchanged} unchanged, {self.already_pruned} archived"
        )


def schema_fingerprint(columns: dict[str, dict[str, str]]) -> str:
    """Identify the table layout a database was built with.

    An incremental pass inserts into tables it did not create. If the column
    set has moved since, the insert either fails or silently writes the wrong
    shape, so a changed fingerprint forces a full rebuild instead.
    """
    blob = json.dumps(columns, sort_keys=True).encode()
    return hashlib.sha256(blob).hexdigest()[:16]


def _key(path: Path) -> str:
    return path.resolve().as_posix()


def load_manifest(path: Path) -> dict:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict) or data.get("version") != MANIFEST_VERSION:
        return {}
    return data


def write_manifest(
    path: Path,
    *,
    files: dict[str, dict],
    text_mode: str,
    fingerprint: str,
    derivation: int,
    built_at: str,
) -> None:
    path.write_text(
        json.dumps(
            {
                "version": MANIFEST_VERSION,
                "text_mode": text_mode,
                "schema_fingerprint": fingerprint,
                "derivation_version": derivation,
                "built_at": built_at,
                "files": files,
            },
            indent=1,
        ),
        encoding="utf-8",
    )


def stat_entry(path: Path) -> dict | None:
    try:
        st = path.stat()
    except OSError:
        return None
    return {"size": st.st_size, "mtime_ns": st.st_mtime_ns}


def build_plan(
    *,
    agents: list[str],
    roots: dict[str, Path],
    specs: dict,
    incremental: bool,
    db_exists: bool,
    manifest: dict,
    text_mode: str,
    fingerprint: str,
    derivation: int,
    limit: int | None,
) -> Plan:
    """Decide which files to parse and which session rows to invalidate.

    Falls back to a full rebuild whenever an incremental pass could not be
    trusted: no database, no usable manifest, a different text-retention mode
    (which would leave two policies mixed in one table), a schema change, or a
    different derivation version, meaning the extractor reads transcripts
    differently than the one that built this database. The last of those is the
    only reason that depends on nothing visible in the database itself, which is
    why it has to be recorded rather than detected.
    """
    listed: dict[str, list[Path]] = {}
    for agent in agents:
        root = roots.get(agent, specs[agent]["default_root"])
        files = list(specs[agent]["iter"](root))
        if limit is not None:
            files = files[:limit]
        listed[agent] = files

    reason = ""
    if not incremental:
        reason = "not requested"
    elif not db_exists:
        reason = "no existing database"
    elif not manifest:
        reason = "no usable manifest"
    elif manifest.get("text_mode") != text_mode:
        reason = f"text mode changed {manifest.get('text_mode')} -> {text_mode}"
    elif manifest.get("schema_fingerprint") != fingerprint:
        reason = "table schema changed"
    elif manifest.get("derivation_version") != derivation:
        reason = (
            f"extraction logic changed {manifest.get('derivation_version')!r} "
            f"-> {derivation}"
        )

    if reason:
        return Plan(agent_files=listed, roots=roots, full=True, reason=reason)

    known: dict[str, dict] = manifest.get("files", {})
    plan = Plan(agent_files={}, roots=roots, full=False)

    seen: set[str] = set()
    for agent, files in listed.items():
        todo: list[Path] = []
        for path in files:
            key = _key(path)
            fresh = stat_entry(path)
            if fresh is None:
                # Vanished between listing and stat. Not seen, so it is handled
                # as pruned below: rows kept.
                continue
            seen.add(key)
            prior = known.get(key)
            if (
                prior
                and prior.get("size") == fresh["size"]
                and prior.get("mtime_ns") == fresh["mtime_ns"]
            ):
                plan.unchanged += 1
                continue
            if prior:
                plan.changed += 1
                prior_sessions = list(prior.get("sessions", []))
                plan.stale_sessions.update(prior_sessions)
                plan.stale_by_path[key] = prior_sessions
            else:
                plan.added += 1
            plan.todo_paths.add(key)
            todo.append(path)
        plan.agent_files[agent] = todo

    plan.seen_paths = seen

    # Transcripts the manifest knows about that are no longer on disk. Their
    # rows stay: the source pruned itself, the graph keeps the record. Only the
    # agents in this run are considered; --limit truncates the listing, so it
    # cannot mark anything pruned.
    if limit is None:
        for key, entry in known.items():
            if entry.get("agent") in agents and key not in seen:
                if entry.get("pruned"):
                    plan.already_pruned += 1
                else:
                    plan.pruned += 1
                    plan.pruned_paths.add(key)

    return plan


def merge_files(
    prior: dict[str, dict], parsed: dict[str, dict], plan: Plan, now: str
) -> dict[str, dict]:
    """The manifest's file table after an incremental run.

    Carries forward every entry this run did not parse (so a run scoped to one
    agent leaves the others alone), marks newly vanished sources pruned instead
    of dropping them, and clears the mark from any source that is back on disk.
    """
    files = {k: dict(v) for k, v in prior.items()}
    for key in plan.pruned_paths:
        if key in files:
            files[key]["pruned"] = True
            files[key]["pruned_at"] = now
    for key in plan.seen_paths:
        if key in files and (key not in plan.todo_paths or key in parsed):
            files[key].pop("pruned", None)
            files[key].pop("pruned_at", None)
    files.update(parsed)
    return files


def _path_key(path: str | Path) -> str:
    """A source path in the form two spellings of one file share.

    normcase folds case and separators only where the filesystem does
    (Windows), so on POSIX ``Project/x`` and ``project/x`` stay distinct.
    """
    return os.path.normcase(str(Path(path).resolve()))


def history_at_risk(
    db_path: Path, present: Iterable[str | Path]
) -> list[tuple[str, str | None]]:
    """Sessions a full rebuild would erase: rows whose source is not in ``present``.

    A full rebuild recreates the database from the transcripts it reads.
    Since sources prune themselves, that silently throws away every session
    whose transcript is gone. Call it with the planned files before staging,
    and again with the files that actually staged, since a transcript that
    fails to parse loses its rows just the same. Returns (agent, source_path)
    for each one; source_path is None when the database predates the column
    and cannot say where its sessions came from, so all of them count.
    """
    import duckdb

    keep = {_path_key(p) for p in present}
    con = duckdb.connect(str(db_path), read_only=True)
    try:
        columns = {
            name
            for (name,) in con.execute(
                "SELECT column_name FROM information_schema.columns "
                "WHERE table_name = 'sessions'"
            ).fetchall()
        }
        if not columns:
            return []
        if "source_path" not in columns:
            return [
                (agent, None)
                for (agent,) in con.execute("SELECT agent FROM sessions").fetchall()
            ]
        rows = con.execute(
            "SELECT DISTINCT agent, source_path FROM sessions "
            "WHERE source_path IS NOT NULL"
        ).fetchall()
    finally:
        con.close()
    return [(agent, source) for agent, source in rows if _path_key(source) not in keep]
