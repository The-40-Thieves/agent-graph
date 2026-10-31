"""Change tracking so a refresh re-parses only what moved.

A full rebuild re-reads 3 GB of JSONL to discover that one file grew. The
manifest records ``(size, mtime_ns)`` plus the session ids each transcript
produced, which is enough to answer both questions an incremental pass needs:
which files changed, and which rows to delete before inserting the new ones.

Size and mtime are deliberately the whole test. Agents append to transcripts,
but nothing stops one from rewriting a file in place, and a rewrite moves at
least the mtime. Either case re-parses the file whole, so the distinction never
reaches the database. Hashing 3 GB to learn the same thing costs more than the
parse it would save.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path

MANIFEST_VERSION = 1


@dataclass
class Plan:
    """What a single extraction run should do."""

    agent_files: dict[str, list[Path]]
    roots: dict[str, Path]
    # Sessions whose rows must go before the new ones land: everything from a
    # changed, new (an id can be reused across a move) or vanished transcript.
    stale_sessions: set[str] = field(default_factory=set)
    # Manifest entries to drop, by source path.
    dropped_paths: set[str] = field(default_factory=set)
    full: bool = True
    reason: str = ""
    unchanged: int = 0
    changed: int = 0
    added: int = 0
    removed: int = 0

    @property
    def n_files(self) -> int:
        return sum(len(v) for v in self.agent_files.values())

    def summary(self) -> str:
        if self.full:
            return f"full rebuild ({self.reason}): {self.n_files} files"
        return (
            f"incremental: {self.added} new, {self.changed} changed, "
            f"{self.removed} removed, {self.unchanged} unchanged"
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
        if limit:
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
            seen.add(key)
            fresh = stat_entry(path)
            if fresh is None:
                # Vanished between listing and stat. Treat as removed.
                continue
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
                plan.stale_sessions.update(prior.get("sessions", []))
            else:
                plan.added += 1
            todo.append(path)
        plan.agent_files[agent] = todo

    # Transcripts the manifest knows about that are no longer on disk. Only the
    # agents in this run are considered, so --agents codex never prunes Claude
    # Code rows; --limit truncates the listing, so it cannot prune at all.
    if limit is None:
        for key, entry in known.items():
            if entry.get("agent") in agents and key not in seen:
                plan.removed += 1
                plan.dropped_paths.add(key)
                plan.stale_sessions.update(entry.get("sessions", []))

    return plan
