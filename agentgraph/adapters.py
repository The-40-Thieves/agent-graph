"""One adapter per agent, all emitting the same four record kinds.

Each ``parse_*`` takes a single session file and returns an :class:`Emit`, so the
driver can stream one session at a time and keep memory flat regardless of corpus
size. Session files top out around 20 MB, which fits comfortably.

Provenance rules every adapter follows, on two axes rather than one, because
they come apart. ``collection_method`` is where the path string came from:

  * ``tool_arg`` a dedicated path field in the call's arguments.
  * ``header``   a labelled field inside text the agent wrote: an apply_patch
                 envelope, or Antigravity's ``File Path:``.
  * ``shell``    mined out of a command line.
  * ``prose``    mined out of a narrative blob.

``fidelity`` is whether the path we stored is the one the source named:

  * ``observed`` the source named this file. ``tool_arg`` and ``header`` start
                 here.
  * ``inferred`` we derived it. ``shell`` and ``prose`` start here, and a
                 reported path drops to it when we rewrite the path itself,
                 which is what anchoring a relative name to an assumed cwd
                 does. The method stays as it was: where a path was reported
                 does not change because we later had to guess at its root.

Keeping them apart is the whole point. One column cannot distinguish a
cwd-anchored ``Edit`` from a filename glimpsed in a sentence, and those are not
the same claim.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path

from .core import (
    CLASS_OP,
    classify_tool,
    digest,
    mine_js_tool_calls,
    mine_paths,
    normalize_path,
    parse_ts,
    path_key,
    redact,
)

# Lines bigger than this are pathological (a pasted binary, a giant tool result).
# We still record the step, we just skip deep parsing of it.
MAX_LINE = 8 * 1024 * 1024
TEXT_PREVIEW = 2000

# "C:/..." style absolute path, used to decide which paths may vote on a project root.
_ABS_DRIVE = re.compile(r"^[A-Za-z]:/")


@dataclass
class Emit:
    """Everything extracted from one session file."""

    sessions: list[dict] = field(default_factory=list)
    steps: list[dict] = field(default_factory=list)
    tool_calls: list[dict] = field(default_factory=list)
    file_touches: list[dict] = field(default_factory=list)
    redactions: dict[str, int] = field(default_factory=dict)
    skipped_lines: int = 0
    bad_lines: int = 0

    def note_redactions(self, hits: dict[str, int]) -> None:
        for kind, count in hits.items():
            self.redactions[kind] = self.redactions.get(kind, 0) + count


def _text_field(text: str | None, mode: str, emit: Emit) -> tuple[str | None, int]:
    """Apply the text-retention policy. Returns (stored_text, original_length)."""
    if not text:
        return None, 0
    length = len(text)
    if mode == "none":
        return None, length
    if mode == "redacted":
        clean, hits = redact(text[:TEXT_PREVIEW])
        emit.note_redactions(hits)
        return clean, length
    return text[:TEXT_PREVIEW], length


def _blocks_text(content) -> str:
    """Flatten an Anthropic-style content array down to its plain text."""
    if isinstance(content, str):
        return content
    if not isinstance(content, list):
        return ""
    parts: list[str] = []
    for block in content:
        if not isinstance(block, dict):
            continue
        if block.get("type") in ("text", "thinking"):
            parts.append(str(block.get("text") or block.get("thinking") or ""))
    return "\n".join(p for p in parts if p)


# A method's starting fidelity. Only a method that means "the source named this
# file" maps to observed; anything absent from this table was pattern-matched
# out of text and starts inferred. A row's fidelity can be downgraded after
# this, never upgraded.
_OBSERVED_METHODS = {"tool_arg": "observed", "header": "observed"}


def _add_touch(
    emit: Emit,
    *,
    path: str | None,
    op: str,
    method: str,
    call_id: str | None,
    step_id: str | None,
    session_id: str,
    agent: str,
    ts: str | None,
    seen: set[tuple[str, str]],
) -> None:
    norm = normalize_path(path) if path else None
    if not norm:
        return
    key = path_key(norm)
    dedupe = (key, op)
    if dedupe in seen:
        return
    seen.add(dedupe)
    emit.file_touches.append(
        {
            "call_id": call_id,
            "step_id": step_id,
            "session_id": session_id,
            "agent": agent,
            "path": norm,
            "path_key": key,
            "op": op,
            "collection_method": method,
            "fidelity": _OBSERVED_METHODS.get(method, "inferred"),
            "ts": ts,
        }
    )


def _resolve_relative(emit: Emit, project: str | None) -> None:
    """Anchor bare relative paths to the session's project root.

    A touch recorded as ``package.json`` is not a usable node: there are dozens
    of package.json files across these projects, and collapsing them into one
    makes "every session that touched this file" actively misleading. Where the
    session told us its cwd we prefix it; where it did not, the path stays
    relative so queries can still exclude it.

    Resolution is an assumption about the cwd at that moment, so anything we
    rewrite here drops to ``inferred`` even if the agent handed us the path in a
    dedicated field. ``collection_method`` is left alone: the agent did report
    this path, and a caller that wants reported-but-reconstructed rows can ask
    for exactly that.
    """
    if not project:
        return
    root = project.rstrip("/")
    for record in emit.file_touches:
        candidate = record["path"]
        if candidate.startswith("/") or _ABS_DRIVE.match(candidate):
            continue
        record["path"] = f"{root}/{candidate.removeprefix('./')}"
        record["path_key"] = path_key(record["path"])
        record["fidelity"] = "inferred"

    # Rewriting can collide with a path we already recorded absolutely.
    deduped: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for record in emit.file_touches:
        key = (record["path_key"], record["op"])
        if key in seen:
            continue
        seen.add(key)
        deduped.append(record)
    emit.file_touches = deduped


# ==========================================================================
# Claude Code  --  ~/.claude/projects/<encoded-cwd>/<session>.jsonl
# ==========================================================================

AGENT_CLAUDE = "claude_code"

# Tools whose input carries a real file path in a named field.
_CC_PATH_FIELDS = ("file_path", "notebook_path", "filePath")
# Tools whose "path" field is a directory being searched, not a file touched.
_CC_DIR_TOOLS = {"grep", "glob", "ls"}


def iter_claude_code(root: Path) -> Iterator[Path]:
    projects = root / "projects"
    if not projects.is_dir():
        return
    # Top-level session transcripts.
    yield from sorted(projects.glob("*/*.jsonl"))
    # Subagent transcripts at ANY depth under subagents/. Workflow runs insert a
    # workflows/wf_<id>/ level, and a fixed-depth glob silently skipped them --
    # that was 80% of this corpus. journal.jsonl is workflow bookkeeping
    # (agentId/key/type), not a transcript, so it stays out.
    for path in sorted(projects.glob("*/*/subagents/**/*.jsonl")):
        if path.name.startswith("journal.jsonl"):
            continue
        yield path


def parse_claude_code(path: Path, text_mode: str = "redacted") -> Emit:
    emit = Emit()
    agent = AGENT_CLAUDE

    # A subagent transcript can sit at any depth under subagents/, so locate the
    # marker rather than assuming a fixed parent chain.
    parts = path.parts
    is_subagent = "subagents" in parts
    parent_session_id = None
    if is_subagent:
        marker = parts.index("subagents")
        if marker > 0:
            parent_session_id = parts[marker - 1]

    # Identity is the FILE, never the reported sessionId. A subagent transcript
    # reports its parent's sessionId, so trusting it collapses every subagent of
    # a session into one row and fans out every join on session_id. The logical
    # conversation is kept separately as thread_id.
    session_id = path.stem
    thread_id = None

    cwd = branch = version = model = title = None
    first_ts = last_ts = None
    seq = 0
    n_tools = 0
    touch_seen: set[tuple[str, str]] = set()
    call_index: dict[str, int] = {}
    # uuid -> the step_id of the most recent record carrying it. parentUuid is
    # resolved through this, which is what turns the agent's own ids into edges
    # between our positional ones.
    native_index: dict[str, str] = {}
    pending_parents: list[tuple[int, str]] = []

    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for raw_line in handle:
            if not raw_line.strip():
                continue
            if len(raw_line) > MAX_LINE:
                emit.skipped_lines += 1
                continue
            try:
                rec = json.loads(raw_line)
            except (ValueError, TypeError):
                emit.bad_lines += 1
                continue
            if not isinstance(rec, dict):
                emit.bad_lines += 1
                continue

            kind = str(rec.get("type") or "unknown")
            ts = parse_ts(rec.get("timestamp"))
            if ts:
                first_ts = first_ts or ts
                last_ts = ts

            cwd = rec.get("cwd") or cwd
            branch = rec.get("gitBranch") or branch
            version = rec.get("version") or version
            if rec.get("sessionId"):
                thread_id = str(rec["sessionId"])

            # Claude Code writes a generated title as its own record type.
            if kind == "ai-title" and not title:
                for candidate in (
                    rec.get("title"),
                    rec.get("aiTitle"),
                    rec.get("content"),
                ):
                    if isinstance(candidate, str) and candidate.strip():
                        title = candidate.strip()[:300]
                        break

            message = rec.get("message")
            if not isinstance(message, dict):
                message = {}
            if message.get("model"):
                model = message["model"]
            elif rec.get("requestedModel"):
                model = rec["requestedModel"]

            # Positional, never the transcript's own uuid. A resumed or
            # compacted session re-appends records it already wrote under the
            # same uuid, so uuid is not unique even within one file. Since
            # prev_step_id joins on this column, trusting uuid made the message
            # tree duplicate whole subtrees. The uuid survives as native_id and
            # the parent edge is resolved through it.
            step_id = f"{session_id}:{seq}"
            native_key = str(rec["uuid"]) if rec.get("uuid") else None
            replay = native_key is not None and native_key in native_index
            parent = rec.get("parentUuid")
            prev_step_id = native_index.get(str(parent)) if parent else None
            if parent and prev_step_id is None:
                # Parent record appears later in the file. Resolved once the
                # whole index is known, below.
                pending_parents.append((len(emit.steps), str(parent)))

            role = message.get("role") or (
                "user"
                if kind == "user"
                else "assistant" if kind == "assistant" else "event"
            )
            body = _blocks_text(message.get("content"))
            stored, length = _text_field(body, text_mode, emit)

            emit.steps.append(
                {
                    "step_id": step_id,
                    "session_id": session_id,
                    "agent": agent,
                    "seq": seq,
                    "prev_step_id": prev_step_id,
                    "native_id": native_key,
                    "replay": replay,
                    "role": role,
                    "kind": kind,
                    "ts": ts,
                    "text_len": length,
                    "text": stored,
                }
            )
            seq += 1
            # After the parent lookup, so a record that somehow names its own
            # uuid as parent cannot resolve to itself.
            if native_key:
                native_index[native_key] = step_id

            content = message.get("content")
            if not isinstance(content, list):
                continue

            for block in content:
                if not isinstance(block, dict):
                    continue
                btype = block.get("type")

                if btype == "tool_result":
                    target = call_index.get(str(block.get("tool_use_id")))
                    if target is not None:
                        emit.tool_calls[target]["ok"] = not bool(block.get("is_error"))
                    continue

                if btype != "tool_use":
                    continue

                name = str(block.get("name") or "")
                tool_class = classify_tool(name)
                # Positional for the same reason as step_id: a replayed record
                # carries the original tool_use id, and file_history LEFT JOINs
                # tool_calls on call_id, so duplicates inflated the headline
                # "who touched this file" answer.
                native_call = block.get("id")
                call_id = f"{step_id}:{n_tools}"
                args = block.get("input")
                if not isinstance(args, dict):
                    args = {}
                arg_json = json.dumps(args, ensure_ascii=False, default=str)[:20000]
                preview, _ = _text_field(arg_json, text_mode, emit)

                # Keyed by the agent's own id, which is what a tool_result
                # block references. A replay overwrites it, so the outcome
                # lands on the most recent copy of the call.
                if native_call:
                    call_index[str(native_call)] = len(emit.tool_calls)
                emit.tool_calls.append(
                    {
                        "call_id": call_id,
                        "native_call_id": str(native_call) if native_call else None,
                        "step_id": step_id,
                        "session_id": session_id,
                        "agent": agent,
                        "tool_class": tool_class,
                        "raw_tool": name,
                        "ts": ts,
                        "ok": None,
                        "nested": False,
                        "arg_digest": digest(arg_json),
                        "arg_preview": preview,
                    }
                )
                n_tools += 1

                touch = partial(
                    _add_touch,
                    emit,
                    call_id=call_id,
                    step_id=step_id,
                    session_id=session_id,
                    agent=agent,
                    ts=ts,
                    seen=touch_seen,
                )

                # A named path field: the tool's own argument.
                class_op = CLASS_OP.get(tool_class, "unknown")
                found_tool_arg = False
                for key in _CC_PATH_FIELDS:
                    value = args.get(key)
                    if isinstance(value, str):
                        touch(path=value, op=class_op, method="tool_arg")
                        found_tool_arg = True

                # Grep/Glob "path" is the directory searched, not a file touched.
                search_root = args.get("path")
                if name.lower() in _CC_DIR_TOOLS and isinstance(search_root, str):
                    touch(
                        path=search_root,
                        op="search" if tool_class == "search" else "list",
                        method="tool_arg",
                    )
                    found_tool_arg = True

                # Nothing named a path, so dig through the text we were given.
                # mine_paths reports its own method, which is how an apply_patch
                # header inside a shell heredoc still lands as `header`.
                if tool_class == "shell":
                    command = args.get("command")
                    if isinstance(command, str):
                        for found, op, how in mine_paths(command, source="shell"):
                            touch(path=found, op=op, method=how)
                elif not found_tool_arg and tool_class in ("edit", "write", "read"):
                    for value in args.values():
                        if isinstance(value, str) and len(value) < 400:
                            for found, op, how in mine_paths(value, default_op=class_op):
                                touch(path=found, op=op, method=how)

    # Forward references: a parentUuid naming a record that appears later in
    # the file. Resolve them now the whole index is known, rather than leaving
    # the child looking like a root of its own.
    for row_index, parent_key in pending_parents:
        resolved = native_index.get(parent_key)
        if resolved and resolved != emit.steps[row_index]["step_id"]:
            emit.steps[row_index]["prev_step_id"] = resolved

    project = normalize_path(cwd) if cwd else None
    _resolve_relative(emit, project)
    emit.sessions.append(
        {
            "session_id": session_id,
            "thread_id": thread_id,
            "agent": agent,
            "source_path": str(path),
            "title": title,
            "started_at": first_ts,
            "ended_at": last_ts,
            "project": project,
            "project_key": path_key(project) if project else None,
            "git_branch": branch,
            "model": model,
            "parent_session_id": parent_session_id,
            "is_subagent": is_subagent,
            "n_steps": seq,
            "n_tool_calls": n_tools,
            "cli_version": version,
        }
    )
    return emit


# ==========================================================================
# Codex  --  ~/.codex/sessions/YYYY/MM/DD/rollout-<ts>-<uuid>.jsonl
# ==========================================================================

AGENT_CODEX = "codex"


def iter_codex(root: Path) -> Iterator[Path]:
    for sub in ("sessions", "archived_sessions"):
        base = root / sub
        if base.is_dir():
            yield from sorted(base.rglob("*.jsonl"))


def parse_codex(path: Path, text_mode: str = "redacted") -> Emit:
    emit = Emit()
    agent = AGENT_CODEX

    session_id = path.stem
    thread_id = None
    cwd = model = version = originator = None
    first_ts = last_ts = None
    seq = 0
    n_tools = 0
    touch_seen: set[tuple[str, str]] = set()
    call_index: dict[str, int] = {}
    prev_step_id: str | None = None
    native_seen: set[str] = set()

    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for raw_line in handle:
            if not raw_line.strip():
                continue
            if len(raw_line) > MAX_LINE:
                emit.skipped_lines += 1
                continue
            try:
                rec = json.loads(raw_line)
            except (ValueError, TypeError):
                emit.bad_lines += 1
                continue
            if not isinstance(rec, dict):
                emit.bad_lines += 1
                continue

            kind = str(rec.get("type") or "unknown")
            ts = parse_ts(rec.get("timestamp"))
            if ts:
                first_ts = first_ts or ts
                last_ts = ts
            payload = rec.get("payload")
            if not isinstance(payload, dict):
                payload = {}

            if kind == "session_meta":
                # Codex reuses one session_id across every rollout file of a
                # resumed conversation, so it is a thread id, not a row id.
                reported = payload.get("session_id") or payload.get("id")
                if reported:
                    thread_id = str(reported)
                cwd = payload.get("cwd") or cwd
                version = payload.get("cli_version") or version
                originator = payload.get("originator") or originator
            elif kind == "turn_context":
                model = payload.get("model") or model
                cwd = payload.get("cwd") or cwd

            # Our own counter, not the file's "ordinal". The ordinal is kept as
            # native_id; building the id from it means one repeated or missing
            # ordinal collides two rows, which is exactly how Antigravity's
            # step_index produced duplicate ids.
            ordinal = rec.get("ordinal")
            native_key = str(ordinal) if ordinal is not None else None
            replay = native_key is not None and native_key in native_seen
            step_id = f"{session_id}:{seq}"

            inner = str(payload.get("type") or "") if payload else ""
            role = payload.get("role") if isinstance(payload.get("role"), str) else None
            if not role:
                role = "assistant" if inner in ("reasoning", "message") else "event"

            body = ""
            if inner == "message":
                body = _blocks_text(payload.get("content"))
            elif inner == "reasoning":
                body = _blocks_text(payload.get("summary") or payload.get("content"))
            stored, length = _text_field(body, text_mode, emit)

            emit.steps.append(
                {
                    "step_id": step_id,
                    "session_id": session_id,
                    "agent": agent,
                    "seq": seq,
                    "prev_step_id": prev_step_id,
                    "native_id": native_key,
                    "replay": replay,
                    "role": role,
                    "kind": f"{kind}/{inner}" if inner else kind,
                    "ts": ts,
                    "text_len": length,
                    "text": stored,
                }
            )
            prev_step_id = step_id
            seq += 1
            if native_key:
                native_seen.add(native_key)

            # Tool results arrive as separate records keyed by call_id.
            if inner in ("custom_tool_call_output", "function_call_output"):
                target = call_index.get(str(payload.get("call_id")))
                if target is not None:
                    output = payload.get("output")
                    text = (
                        output
                        if isinstance(output, str)
                        else json.dumps(output, default=str)
                    )
                    emit.tool_calls[target]["ok"] = not _looks_failed(text)
                continue

            if inner not in ("custom_tool_call", "function_call"):
                continue

            name = str(payload.get("name") or "")
            tool_class = classify_tool(name)
            native_call = payload.get("call_id") or payload.get("id")
            call_id = f"{step_id}:{n_tools}"
            # Codex passes tool input as a raw string (shell or JS source).
            tool_input = payload.get("input")
            if not isinstance(tool_input, str):
                tool_input = json.dumps(tool_input, ensure_ascii=False, default=str)
            tool_input = tool_input[:200_000]
            preview, _ = _text_field(tool_input, text_mode, emit)

            status = payload.get("status")
            # Keyed by Codex's own call_id, which is what its separate
            # tool-result records reference.
            if native_call:
                call_index[str(native_call)] = len(emit.tool_calls)
            emit.tool_calls.append(
                {
                    "call_id": call_id,
                    "native_call_id": str(native_call) if native_call else None,
                    "step_id": step_id,
                    "session_id": session_id,
                    "agent": agent,
                    "tool_class": tool_class,
                    "raw_tool": name,
                    "ts": ts,
                    "ok": (
                        None
                        if status in (None, "in_progress")
                        else status == "completed"
                    ),
                    "nested": False,
                    "arg_digest": digest(tool_input),
                    "arg_preview": preview,
                }
            )
            n_tools += 1

            touch = partial(
                _add_touch,
                emit,
                call_id=call_id,
                step_id=step_id,
                session_id=session_id,
                agent=agent,
                ts=ts,
                seen=touch_seen,
            )
            # Codex has no structured file tools, so apply_patch envelopes in
            # here are the only thing it ever says outright about a file.
            # mine_paths marks those `header`, which is why Codex has observed
            # rows at all.
            for found, op, how in mine_paths(tool_input):
                touch(path=found, op=op, method=how)

            # Codex drives MCP servers from inside its JS sandbox, so the real
            # tool vocabulary is only visible as `tools.NAME(...)` in the source.
            # Surfacing those as nested calls is the only way to see MCP usage.
            if tool_class == "exec":
                for nested_index, nested_name in enumerate(
                    mine_js_tool_calls(tool_input)
                ):
                    emit.tool_calls.append(
                        {
                            # Indexed, not named: one sandbox script can call
                            # the same MCP tool more than once.
                            "call_id": f"{call_id}:n{nested_index}",
                            "native_call_id": None,
                            "step_id": step_id,
                            "session_id": session_id,
                            "agent": agent,
                            "tool_class": classify_tool(nested_name),
                            "raw_tool": nested_name,
                            "ts": ts,
                            "ok": None,
                            "nested": True,
                            "arg_digest": None,
                            "arg_preview": None,
                        }
                    )
                    n_tools += 1

    project = normalize_path(cwd) if cwd else None
    _resolve_relative(emit, project)
    emit.sessions.append(
        {
            "session_id": session_id,
            "thread_id": thread_id,
            "agent": agent,
            "source_path": str(path),
            "title": None,
            "started_at": first_ts,
            "ended_at": last_ts,
            "project": project,
            "project_key": path_key(project) if project else None,
            "git_branch": None,
            "model": model,
            "parent_session_id": None,
            "is_subagent": False,
            "n_steps": seq,
            "n_tool_calls": n_tools,
            "cli_version": f"{originator or 'codex'} {version}" if version else version,
        }
    )
    return emit


_FAIL_HINTS = (
    "command not found",
    "no such file",
    "permission denied",
    "traceback (most recent call last)",
    "error:",
    "fatal:",
    "exit code 1",
)


def _looks_failed(text: str | None) -> bool:
    if not text:
        return False
    low = text[:4000].lower()
    return any(hint in low for hint in _FAIL_HINTS)


# ==========================================================================
# Antigravity  --  ~/.gemini/*/brain/<uuid>/.system_generated/logs/transcript.jsonl
# ==========================================================================

AGENT_ANTIGRAVITY = "antigravity"

# Record types that represent a tool invocation rather than a message.
_AG_TOOL_TYPES = {
    "VIEW_FILE",
    "CODE_ACTION",
    "RUN_COMMAND",
    "LIST_DIRECTORY",
    "GREP_SEARCH",
    "FIND",
    "SEARCH_WEB",
    "INVOKE_SUBAGENT",
    "BROWSER_ACTION",
}
# Types whose content is a *result* (a listing, search hits). Paths inside them
# were returned to the agent, not acted on, so they must not become touches.
_AG_RESULT_TYPES = {"LIST_DIRECTORY", "GREP_SEARCH", "FIND", "SEARCH_WEB"}
_AG_ROLE = {
    "USER_INPUT": "user",
    "PLANNER_RESPONSE": "assistant",
    "SYSTEM_MESSAGE": "system",
    "EPHEMERAL_MESSAGE": "system",
    "ERROR_MESSAGE": "system",
    "CONVERSATION_HISTORY": "system",
}
# Antigravity's blobs open with "Key: value" header lines before the body.
_AG_HEADER_KEYS = ("File Path", "Task Description", "Created At", "Completed At")


def iter_antigravity(root: Path) -> Iterator[Path]:
    """Yield transcript.jsonl per brain session across all Antigravity variants."""
    for variant in sorted(root.glob("antigravity*")):
        brain = variant / "brain"
        if brain.is_dir():
            # transcript_full.jsonl mirrors transcript.jsonl; take one to avoid
            # double-counting every step.
            yield from sorted(brain.glob("*/.system_generated/logs/transcript.jsonl"))


def _ag_headers(content: str) -> dict[str, str]:
    headers: dict[str, str] = {}
    for line in content.split("\n", 12)[:12]:
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip()
        if key in _AG_HEADER_KEYS:
            headers[key] = value.strip().strip("`")
    return headers


def parse_antigravity(path: Path, text_mode: str = "redacted") -> Emit:
    emit = Emit()
    agent = AGENT_ANTIGRAVITY
    # .../brain/<session-uuid>/.system_generated/logs/transcript.jsonl
    session_id = path.parents[2].name
    thread_id = session_id
    variant = path.parents[4].name

    first_ts = last_ts = None
    seq = 0
    n_tools = 0
    touch_seen: set[tuple[str, str]] = set()
    prev_step_id: str | None = None
    prefix_votes: dict[str, int] = {}
    native_seen: set[str] = set()

    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for raw_line in handle:
            if not raw_line.strip():
                continue
            if len(raw_line) > MAX_LINE:
                emit.skipped_lines += 1
                continue
            try:
                rec = json.loads(raw_line)
            except (ValueError, TypeError):
                emit.bad_lines += 1
                continue
            if not isinstance(rec, dict):
                emit.bad_lines += 1
                continue

            kind = str(rec.get("type") or "unknown")
            ts = parse_ts(rec.get("created_at"))
            content = rec.get("content")
            content = content if isinstance(content, str) else ""
            headers = _ag_headers(content) if content else {}
            if not ts:
                ts = parse_ts(headers.get("Created At"))
            if ts:
                first_ts = first_ts or ts
                last_ts = ts

            # step_index is the transcript's own numbering and it repeats, which
            # collided 4 step ids outright. Our counter is the id; the reported
            # index is kept as native_id.
            index = rec.get("step_index")
            native_key = str(index) if index is not None else None
            replay = native_key is not None and native_key in native_seen
            step_id = f"{session_id}:{seq}"
            role = _AG_ROLE.get(kind, "tool" if kind in _AG_TOOL_TYPES else "event")
            stored, length = _text_field(content, text_mode, emit)

            emit.steps.append(
                {
                    "step_id": step_id,
                    "session_id": session_id,
                    "agent": agent,
                    "seq": seq,
                    "prev_step_id": prev_step_id,
                    "native_id": native_key,
                    "replay": replay,
                    "role": role,
                    "kind": kind,
                    "ts": ts,
                    "text_len": length,
                    "text": stored,
                }
            )
            prev_step_id = step_id
            seq += 1
            if native_key:
                native_seen.add(native_key)

            if kind not in _AG_TOOL_TYPES:
                continue

            tool_class = classify_tool(kind)
            call_id = f"{step_id}:t"
            command = headers.get("Task Description")
            emit.tool_calls.append(
                {
                    "call_id": call_id,
                    # Antigravity's prose transcript carries no call identifier.
                    "native_call_id": None,
                    "step_id": step_id,
                    "session_id": session_id,
                    "agent": agent,
                    "tool_class": tool_class,
                    "raw_tool": kind,
                    "ts": ts,
                    "ok": (
                        None
                        if rec.get("status") is None
                        else rec.get("status") == "success"
                    ),
                    "nested": False,
                    "arg_digest": digest(command or content[:4000]),
                    "arg_preview": _text_field(
                        command or content[:TEXT_PREVIEW], text_mode, emit
                    )[0],
                }
            )
            n_tools += 1

            touch = partial(
                _add_touch,
                emit,
                call_id=call_id,
                step_id=step_id,
                session_id=session_id,
                agent=agent,
                ts=ts,
                seen=touch_seen,
            )
            default_op = CLASS_OP.get(tool_class, "unknown")
            if kind == "CODE_ACTION":
                default_op = "write"

            # "File Path:" is a labelled field: written as prose, but named by
            # the source rather than found by us.
            labelled = headers.get("File Path")
            if labelled:
                touch(path=labelled, op=default_op, method="header")

            # Everything else has to be mined out of the blob -- but not for
            # result-bearing types. A LIST_DIRECTORY blob contains the listing,
            # so mining it would record every file in the directory as "touched"
            # when the agent only ever read the directory itself.
            if kind not in _AG_RESULT_TYPES:
                scan = command if kind == "RUN_COMMAND" else content[:20000]
                source = "shell" if kind == "RUN_COMMAND" else "prose"
                for found, op, how in mine_paths(
                    scan, default_op=default_op, source=source
                ):
                    touch(path=found, op=op, method=how)

    # Antigravity transcripts carry no cwd, so infer the project from the most
    # frequently touched root. Only absolute paths get a vote: a relative name
    # like "acestep/api/x.py" has no root to contribute and would otherwise win
    # the ballot with a meaningless prefix.
    for record in emit.file_touches:
        candidate = record["path"]
        if not (candidate.startswith("/") or _ABS_DRIVE.match(candidate)):
            continue
        parts = candidate.split("/")
        if len(parts) >= 3:
            prefix = "/".join(parts[:3])
            prefix_votes[prefix] = prefix_votes.get(prefix, 0) + 1
    project = max(prefix_votes, key=lambda k: prefix_votes[k]) if prefix_votes else None
    _resolve_relative(emit, project)

    emit.sessions.append(
        {
            "session_id": session_id,
            "thread_id": thread_id,
            "agent": agent,
            "source_path": str(path),
            "title": None,
            "started_at": first_ts,
            "ended_at": last_ts,
            "project": project,
            "project_key": path_key(project) if project else None,
            "git_branch": None,
            "model": None,
            "parent_session_id": None,
            "is_subagent": False,
            "n_steps": seq,
            "n_tool_calls": n_tools,
            "cli_version": variant,
        }
    )
    return emit


# ==========================================================================
# registry
# ==========================================================================

AGENTS: dict[str, dict] = {
    AGENT_CLAUDE: {
        "default_root": Path.home() / ".claude",
        "iter": iter_claude_code,
        "parse": parse_claude_code,
    },
    AGENT_CODEX: {
        "default_root": Path.home() / ".codex",
        "iter": iter_codex,
        "parse": parse_codex,
    },
    AGENT_ANTIGRAVITY: {
        "default_root": Path.home() / ".gemini",
        "iter": iter_antigravity,
        "parse": parse_antigravity,
    },
}
