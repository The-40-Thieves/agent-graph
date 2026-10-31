"""Shared primitives: path normalization, secret redaction, shell/code path mining.

Every adapter emits the same four record kinds (sessions, steps, tool_calls,
file_touches) so one schema absorbs all agents. Each file touch carries where
its path came from (``collection_method``) and whether the source named it
(``fidelity``); see the provenance rules at the top of ``adapters.py``.

Anything in here that changes what a transcript yields must bump
``DERIVATION_VERSION`` below, or an incremental refresh will leave the old
output in place.
"""

from __future__ import annotations

import hashlib
import re
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import unquote

# --------------------------------------------------------------------------
# derivation version
# --------------------------------------------------------------------------

# What the extractor derives from a transcript, versioned separately from the
# column layout the schema fingerprint covers.
#
# The two answer different questions and only one of them was being asked. The
# fingerprint hashes the table definitions, so adding a column invalidates a
# database and an incremental pass rebuilds. But changing what the miner *reads*
# leaves every column where it was, so the fingerprint matches, and
# `--incremental` re-reads only transcripts whose size or mtime moved. The
# result is one database holding two different extractors' output, with nothing
# recording that it does. Twice now that has had to be repaired by hand.
#
# Bump this for any change to what a transcript yields: the path miner, the
# credibility gate, path normalization, tool classification, op mapping,
# provenance labelling, secret redaction, or an adapter's reading of its own
# format. Do not bump it for a change that only moves columns around; that is
# the fingerprint's job.
#
#   1  first version. Covers the mined-path credibility gate, the
#      collection_method/fidelity split, and the apply_patch header trim.
DERIVATION_VERSION = 1

# --------------------------------------------------------------------------
# timestamps
# --------------------------------------------------------------------------

_TS_CLEAN = re.compile(r"(\.\d{3})\d+")  # trim sub-millisecond precision


def parse_ts(value) -> str | None:
    """Return an ISO-8601 UTC string, or None when the input isn't a timestamp."""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        # Heuristic: values past year ~2001 in ms are > 1e12.
        seconds = value / 1000.0 if value > 1e12 else float(value)
        try:
            return datetime.fromtimestamp(seconds, tz=UTC).isoformat()
        except (OverflowError, OSError, ValueError):
            return None
    if not isinstance(value, str) or not value:
        return None
    text = _TS_CLEAN.sub(r"\1", value.strip()).replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC).isoformat()


# --------------------------------------------------------------------------
# paths
# --------------------------------------------------------------------------

_FILE_URI = re.compile(r"^file:/{2,3}", re.IGNORECASE)
_WIN_DRIVE = re.compile(r"^([A-Za-z]):[\\/]")
_GITBASH_DRIVE = re.compile(r"^/([a-zA-Z])/")

# Paths we never want as graph nodes: they are agent plumbing, not user work.
_NOISE = re.compile(
    r"(^|/)(\.git/|node_modules/|\.venv/|__pycache__/|\.next/|dist/|build/|"
    r"\.pytest_cache/|\.mypy_cache/|\.ruff_cache/|site-packages/)",
    re.IGNORECASE,
)

CODE_EXT = [
    "ts",
    "tsx",
    "js",
    "jsx",
    "mjs",
    "cjs",
    "py",
    "rs",
    "go",
    "java",
    "kt",
    "cs",
    "rb",
    "php",
    "swift",
    "c",
    "h",
    "cpp",
    "hpp",
    "sh",
    "bash",
    "ps1",
    "psm1",
    "sql",
    "html",
    "css",
    "scss",
    "md",
    "mdx",
    "json",
    "yaml",
    "yml",
    "toml",
    "ini",
    "cfg",
    "env",
    "txt",
    "ipynb",
    "vue",
    "svelte",
    "astro",
    "proto",
    "graphql",
    "tf",
    "tfvars",
    "dockerfile",
    "makefile",
    "lock",
    "xml",
    "csv",
]
# Membership lookups happen once per candidate path, so keep a set alongside the
# ordered list the regexes are built from.
_CODE_EXT_SET = frozenset(CODE_EXT)


def normalize_path(raw: str | None) -> str | None:
    """Canonicalize a path for use as a graph node key.

    Handles ``file:///E:/Obsidian/Second%20Brain/x.md`` (Antigravity),
    ``C:\\Users\\misla\\x.ts`` (Windows), ``/c/Users/misla/x.ts`` (Git Bash) and
    plain POSIX. Returns None for anything that isn't plausibly a file path.
    """
    if not raw or not isinstance(raw, str):
        return None
    text = raw.strip().strip("`'\"<>()[],;")
    if not text or len(text) > 400:
        return None

    # Reject fragments that are really whole commands. Quoted-string mining
    # happily grabs things like "out.md; Get-Content -LiteralPath other/" and
    # those must never become graph nodes.
    if any(ch in text for ch in ";|&*\n\r\t"):
        return None
    if " -" in text or text.count(" ") > 2:
        return None

    if _FILE_URI.match(text):
        text = _FILE_URI.sub("", text)
        text = unquote(text)
        # file:///E:/x leaves "E:/x"; file:///home/x leaves "home/x" -> re-root.
        if (
            not _WIN_DRIVE.match(text)
            and not text.startswith("/")
            and not re.match(r"^[A-Za-z]:", text)
        ):
            text = "/" + text

    text = text.replace("\\", "/")
    while "//" in text:
        text = text.replace("//", "/")

    # /c/Users/... -> C:/Users/...
    match = _GITBASH_DRIVE.match(text)
    if match and len(text) > 3:
        text = f"{match.group(1).upper()}:/{text[3:]}"

    # Normalize the drive letter so C:/ and c:/ collapse to one node.
    if re.match(r"^[a-z]:/", text):
        text = text[0].upper() + text[1:]

    text = text.rstrip("/")
    if not text or text in (".", ".."):
        return None
    if _NOISE.search(text):
        return None
    return text


def path_key(path: str) -> str:
    """Case-folded join key. Windows paths are case-insensitive in practice."""
    return path.lower()


def looks_like_path(text: str) -> bool:
    """True when a bare token is plausibly a file we care about."""
    if not text or len(text) > 400 or " " in text.strip() and "/" not in text:
        return False
    tail = text.rsplit("/", 1)[-1]
    if "." not in tail:
        return False
    ext = tail.rsplit(".", 1)[-1].lower()
    return ext in CODE_EXT or tail.lower() in ("dockerfile", "makefile")


# --------------------------------------------------------------------------
# secret redaction
# --------------------------------------------------------------------------

# Ordered most-specific first. Each entry is (kind, pattern).
_SECRET_PATTERNS: list[tuple[str, re.Pattern]] = [
    (
        "private_key",
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
            re.DOTALL,
        ),
    ),
    ("anthropic_key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}")),
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}")),
    ("aws_akid", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b")),
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{50,}\b")),
    ("gitlab_token", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b")),
    ("google_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("slack_token", re.compile(r"\bxox[abprs]-[0-9A-Za-z\-]{10,}\b")),
    (
        "jwt",
        re.compile(
            r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"
        ),
    ),
    (
        "conn_string",
        re.compile(
            r"\b[a-z][a-z0-9+.\-]*://[^\s:@/]+:[^\s:@/]+@[^\s/]+", re.IGNORECASE
        ),
    ),
    ("bearer", re.compile(r"\bBearer\s+[A-Za-z0-9_\-.=]{20,}")),
    (
        "assigned_secret",
        re.compile(
            r"(?i)\b([a-z0-9_\-]*(?:api[_\-]?key|secret|passwd|password|token|credential)s?)"
            r"\s*[:=]\s*[\"']?([A-Za-z0-9/_+=\-]{16,})[\"']?"
        ),
    ),
]


def _redact_assigned(match: re.Match) -> str:
    """Keep the variable name, drop the value: ``API_KEY=[REDACTED:...]``."""
    return f"{match.group(1)}=[REDACTED:assigned_secret]"


def redact(text: str | None) -> tuple[str | None, dict[str, int]]:
    """Strip credentials from text. Returns (clean_text, {kind: hits})."""
    if not text or not isinstance(text, str):
        return text, {}
    hits: dict[str, int] = {}
    for kind, pattern in _SECRET_PATTERNS:
        if kind == "assigned_secret":
            text, count = pattern.subn(_redact_assigned, text)
        else:
            text, count = pattern.subn(f"[REDACTED:{kind}]", text)
        if count:
            hits[kind] = hits.get(kind, 0) + count
    return text, hits


def digest(text: str | None, length: int = 16) -> str | None:
    """Stable short hash, for correlating identical tool arguments."""
    if not text:
        return None
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:length]


# --------------------------------------------------------------------------
# mining file touches out of shell commands and code
# --------------------------------------------------------------------------

# verb -> operation. Checked against the command's leading token and pipeline parts.
_SHELL_OPS: list[tuple[str, re.Pattern]] = [
    (
        "write",
        re.compile(
            r"(?:^|[|;&]\s*)(?:tee|Out-File|Set-Content|Add-Content)\b", re.IGNORECASE
        ),
    ),
    ("write", re.compile(r">>?\s*(?P<p>[^\s|;&><]+)")),
    (
        "edit",
        re.compile(
            r"(?:^|[|;&]\s*)(?:sed\s+-i|patch|apply_patch|git\s+apply)\b", re.IGNORECASE
        ),
    ),
    (
        "delete",
        re.compile(
            r"(?:^|[|;&]\s*)(?:rm|rmdir|unlink|Remove-Item|del)\b", re.IGNORECASE
        ),
    ),
    (
        "read",
        re.compile(
            r"(?:^|[|;&]\s*)(?:cat|head|tail|less|more|bat|Get-Content|type)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "search",
        re.compile(
            r"(?:^|[|;&]\s*)(?:grep|rg|ag|ack|Select-String|findstr)\b", re.IGNORECASE
        ),
    ),
    (
        "list",
        re.compile(
            r"(?:^|[|;&]\s*)(?:ls|dir|tree|find|fd|Get-ChildItem)\b", re.IGNORECASE
        ),
    ),
]

_QUOTED = re.compile(r"[\"']([^\"'\n]{3,400})[\"']")
# Absolute paths, allowing interior single spaces so "C:/Program Files/git.exe"
# and "E:/Obsidian/Second Brain/x.md" survive. A greedy match can over-reach into
# the rest of a shell command, so _trim_trailing_words pares it back.
_SEG = r"(?:[^\s\"'<>|?*\n,;)]|[ ](?=[\w.]))"
_WIN_ABS = re.compile(rf"\b[A-Za-z]:[\\/]{_SEG}{{2,300}}")
_POSIX_ABS = re.compile(
    rf"(?<![\w.])/(?:home|Users|usr|etc|var|opt|srv|mnt|tmp|e|c|d)/{_SEG}{{2,300}}"
)
_HAS_EXT = re.compile(r"\.([A-Za-z0-9]{1,12})$")
_ABS_ANY = re.compile(r"^(?:[A-Za-z]:[\\/]|/)")
# Extensions that make a space-containing match credible as a whole path. Wider
# than CODE_EXT because binaries and assets legitimately appear in commands
# ("C:/Program Files/Amazon/AWSCLIV2/aws.exe"), but kept out of CODE_EXT so the
# bare-relative-filename regex does not start matching them.
_TRIM_EXT_SET = _CODE_EXT_SET | frozenset(
    [
        "exe",
        "dll",
        "bat",
        "cmd",
        "msi",
        "zip",
        "gz",
        "tar",
        "log",
        "pdf",
        "png",
        "jpg",
        "jpeg",
        "svg",
        "gif",
        "ico",
        "ttf",
        "woff",
        "woff2",
        "db",
        "sqlite",
        "parquet",
        "duckdb",
        "wav",
        "mp3",
        "mp4",
        "bin",
        "so",
        "dylib",
    ]
)


def _looks_absolute(text: str) -> bool:
    return bool(_ABS_ANY.match(text))


def _trim_trailing_words(text: str) -> str:
    """Pare a greedy space-tolerant match back to something path-shaped.

    ``C:/Program Files/git.exe`` is kept whole because it ends in an extension.
    ``C:/a.txt more args`` is cut back to ``C:/a.txt`` by dropping trailing
    words until one ends in a known extension; if none does, we keep only the
    part before the first space, which is the old no-spaces behaviour.
    """
    if " " not in text:
        return text
    words = text.split(" ")
    for end in range(len(words), 0, -1):
        candidate = " ".join(words[:end])
        match = _HAS_EXT.search(candidate)
        if match and match.group(1).lower() in _TRIM_EXT_SET:
            return candidate
        # A space-containing directory ("C:/Program Files/Git") has no extension
        # to test, so fall back to asking the filesystem. Normalize first: a Git
        # Bash path like "/c/Program Files/x" only exists once rewritten to
        # "C:/Program Files/x". A miss just keeps the conservative prefix.
        resolved = normalize_path(candidate)
        if resolved and _looks_absolute(resolved) and Path(resolved).exists():
            return candidate
    return words[0]


_REL_FILE = re.compile(
    r"(?<![\w./-])(?:\./)?(?:[\w.\-]+/){0,8}[\w.\-]+\.(?:" + "|".join(CODE_EXT) + r")\b"
)
# Antigravity embeds paths as percent-encoded file:// URIs inside prose blobs.
_FILE_URI_IN_TEXT = re.compile(r"file:/{2,3}[^\s`'\"<>\n)]+", re.IGNORECASE)
# apply_patch envelopes: "*** Update File: path"
_PATCH_HDR = re.compile(r"\*\*\*\s+(Add|Update|Delete)\s+File:\s*(.+)")
# A newline written as source-level escape syntax rather than a newline.
# Codex composes its patches inside the JS sandbox, so an envelope reaches us as
# JavaScript source: one unbroken string whose line breaks are the two
# characters \ and n. The header regex above is greedy to end of line and there
# is no line to end, so without this it swallows the whole patch body.
#
# The lookbehind is the whole trick. In that same JS literal a Windows path is
# written with its backslashes doubled, so an escaped newline is an *odd*
# backslash run before n or r, and "C:\\new\\x.ts" must not be cut at "C:".
_ESCAPED_NL = re.compile(r"(?<!\\)\\[nr]")


def _shell_op(command: str) -> str:
    for op, pattern in _SHELL_OPS:
        if pattern.search(command):
            return op
    return "unknown"


# --------------------------------------------------------------------------
# credibility of a mined path
# --------------------------------------------------------------------------
#
# These rules apply ONLY to paths mine_paths pulls out of prose, shell commands
# and JS snippets. A structured path field an agent hands us never reaches here:
# it goes through normalize_path and nothing else. That exempts every `tool_arg`
# row, and the `header` rows Antigravity labels outright in a "File Path:"
# field, so tightening the gate cannot move either and a measured change is
# attributable to this gate alone.
#
# `header` straddles the gate, which is worth knowing before reading a change
# into it. Codex names a path just as plainly in an apply_patch envelope, but we
# parse that out of a JS string literal, so those rows are mined and gated like
# any other.
#
# Measured on the 2026-10-31 corpus, before the collection_method/fidelity
# split and so in the labels it replaced: 24% of sampled `inferred` paths
# existed on disk against 69% of `exact` ones, the tier now named `observed`.
# Deletion and renames explain a third of a corpus spanning months; they do not
# explain three quarters. The rest was prose: unexpanded shell variables,
# elided paths from narration, code examples, and command fragments read as
# filenames.

# Three or more dots is never a real segment. It is how prose elides a path.
_ELISION = re.compile(r"\.{3}")
# Windows forbids these in a filename outright (the colon only separates the
# drive), so a mined string carrying one names no file on any machine.
_ILLEGAL_WIN = frozenset('<>"|?*')
# An unexpanded variable: ${VAR}, $(cmd), %VAR%, {{tpl}}, or a segment that is
# just $name. A bare "$" is legal in a Windows filename ($Recycle.Bin), so
# only these shapes are rejected rather than every occurrence of it.
_UNEXPANDED = re.compile(r"\$\{|\$\(|\{\{|%[A-Za-z_][A-Za-z0-9_]*%")
_VAR_SEGMENT = re.compile(r"^\$[A-Za-z_][A-Za-z0-9_]*$")
# JS string concatenation. Codex builds its apply_patch headers inside the
# sandbox, so once the header rule stops at the escaped newline the corpus
# hands us `" + base + "changes/x.md` and `work/repo/" + x.path + "` as readily
# as a real path. Matching the quote-and-plus pair rather than a bare quote is
# deliberate: a double quote is legal in a POSIX filename and
# `/home/u/say"what".py` has to survive (PR #1 review). No filename has `"+`.
_JS_CONCAT = re.compile(r"""["']\s*\+|\+\s*["']""")
_DRIVE_ONLY = re.compile(r"^([A-Za-z]):/")
_DRIVE_CACHE: dict[str, frozenset[str]] = {}


def _live_drives() -> frozenset[str]:
    """Drive letters actually mounted here, resolved once.

    A mined path on a drive this machine has never had is not a file this
    machine touched: it came from a quoted CI log, another host, or an
    invented example. The tradeoff is explicit. If a removable drive is
    unmounted at extraction time, mined paths on it are dropped; structured
    paths are not subject to this, and a later full rebuild recovers them.
    """
    cached = _DRIVE_CACHE.get("drives")
    if cached is None:
        cached = frozenset(
            letter
            for letter in "abcdefghijklmnopqrstuvwxyz"
            if Path(f"{letter}:/").exists()
        )
        _DRIVE_CACHE["drives"] = cached
    return cached


def mined_path_is_credible(path: str) -> bool:
    """Reject mined strings that cannot be naming a real file.

    Cheapest rules first. Returns True for anything it cannot rule out: this
    is a filter against nonsense, not proof the file ever existed.

    Two axes decide which rules may fire, and conflating them drops real
    touches. A Windows filename restriction only restricts a Windows path:
    "/tmp/why?.py" is an ordinary POSIX name. And "this does not exist" can
    only be established for an absolute path, because a relative candidate is
    meaningless without the session cwd that produced it, so a relative patch
    header like "C#/Program.cs" must not be judged by rules that assume
    absence. The first version of this gate did both and lost those edges.
    """
    # Universal. Nothing names a file through an elision or an unexpanded
    # variable, on any platform, relative or absolute.
    if _ELISION.search(path):
        return False
    if _UNEXPANDED.search(path):
        return False
    if _JS_CONCAT.search(path):
        return False
    if any(_VAR_SEGMENT.match(seg) for seg in path.split("/")):
        return False

    drive = _DRIVE_ONLY.match(path)
    if drive:
        # Windows-only, both of them: these characters are legal on POSIX,
        # and a drive letter means nothing there.
        if any(ch in path for ch in _ILLEGAL_WIN):
            return False
        if drive.group(1).lower() not in _live_drives():
            return False

    # A relative candidate has now passed every rule that does not depend on
    # absence, and absence is exactly what cannot be established for it.
    if not _looks_absolute(path):
        return True
    if Path(path).exists():
        return True

    # Past here the path is absolute AND absent, the only state in which the
    # remaining three shapes carry information.
    #
    # A spaced path that does not end in a known extension is almost always a
    # command fragment: "E:/Projects/af-integ show origin". normalize_path
    # only rejects at three spaces, which lets two through.
    if " " in path:
        ext = _HAS_EXT.search(path)
        if not ext or ext.group(1).lower() not in _TRIM_EXT_SET:
            return False

    # A single-character directory: "C:/a/b.ts" out of a code example,
    # "D:/a/_temp" out of a quoted CI log. The final segment is exempt,
    # because a real file may well be called "x.py" while a real directory is
    # almost never called "a". Drive-rooted only, so a POSIX path like
    # "/home/u/x.py" is not caught by its single-letter user.
    if drive and any(len(seg) == 1 for seg in path.split("/")[1:-1]):
        return False

    # "#" is legal in a Windows filename and "E:/Projects/C#/foo.cs" is a real
    # shape, so it only tells us something on a path that does not exist:
    # there it is a sed flag, as in "E:/Projects/obsidian-tc#g".
    return "#" not in path


def mine_paths(
    text: str | None,
    default_op: str = "unknown",
    limit: int = 40,
    source: str = "prose",
):
    """Yield (path, op, method) triples found in text.

    ``method`` says where the string came from, which is not the same question
    as how much of it to believe. An apply_patch envelope names its file
    outright, so it yields ``header`` whatever the caller passed; everything
    else is pattern-matched out of the surrounding text and yields ``source``,
    which the caller sets to ``shell`` for a command line and leaves at
    ``prose`` for a narrative blob.

    Callers holding a structured path field should not use this at all; they
    record ``tool_arg`` themselves.
    """
    if not text or not isinstance(text, str):
        return
    if len(text) > 200_000:
        text = text[:200_000]

    seen: set[str] = set()
    op_default = default_op if default_op != "unknown" else _shell_op(text)

    # apply_patch headers carry an explicit operation, which makes them the
    # only thing Codex ever states outright about a file.
    for verb, raw in _PATCH_HDR.findall(text):
        # Cut at the first escaped newline before anything else. A real newline
        # already ended the match; an escaped one did not, and everything after
        # it is patch body.
        path = normalize_path(_ESCAPED_NL.split(raw, maxsplit=1)[0])
        # Still greedy within the line, so it picks up trailing command text as
        # readily as a filename. Gate it like any other mine.
        if path and not mined_path_is_credible(path):
            continue
        if path and path_key(path) not in seen:
            seen.add(path_key(path))
            yield path, {"Add": "write", "Update": "edit", "Delete": "delete"}[verb], "header"
            if len(seen) >= limit:
                return

    candidates: list[str] = []

    # Run the patterns most-specific first, blanking each match out of the text
    # before the next pass. Without this, a later pattern re-matches a fragment
    # of a path an earlier one already claimed and we emit a second node for the
    # same file: "file:///E:/a%20b/x.md" leaks "20b/x.md", and the Windows path
    # "C:/Users/misla/x.ts" leaks "/Users/misla/x.ts".
    for pattern in (_FILE_URI_IN_TEXT, _WIN_ABS, _POSIX_ABS):
        found = pattern.findall(text)
        if not found:
            continue
        if pattern is _FILE_URI_IN_TEXT:
            candidates.extend(found)
        else:
            candidates.extend(_trim_trailing_words(item) for item in found)
        text = pattern.sub(lambda m: " " * len(m.group(0)), text)

    candidates.extend(_QUOTED.findall(text))
    candidates.extend(_REL_FILE.findall(text))

    for raw in candidates:
        path = normalize_path(raw)
        if not path:
            continue
        # Absolute shape is necessary but nowhere near sufficient. This rule
        # used to call absolute paths "trustworthy", and that is how prose
        # like "E:/Projects/$w" and "C:/a/b.ts" became graph nodes.
        is_abs = bool(_WIN_DRIVE.match(path) or path.startswith("/"))
        if not is_abs and not looks_like_path(path):
            continue
        if is_abs and "/" not in path.lstrip("/"):
            continue
        if not mined_path_is_credible(path):
            continue
        key = path_key(path)
        if key in seen:
            continue
        seen.add(key)
        yield path, op_default, source
        if len(seen) >= limit:
            return


_JS_TOOL_CALL = re.compile(r"\btools\.([A-Za-z_][A-Za-z0-9_]*)\s*\(")


def mine_js_tool_calls(text: str | None) -> list[str]:
    """Codex runs a JS sandbox; nested MCP calls appear as ``tools.NAME(...)``."""
    if not text or not isinstance(text, str):
        return []
    seen: list[str] = []
    for name in _JS_TOOL_CALL.findall(text[:200_000]):
        if name not in seen:
            seen.append(name)
    return seen


# --------------------------------------------------------------------------
# tool-name normalization
# --------------------------------------------------------------------------

# Maps each agent's native tool vocabulary onto one shared verb set so
# cross-agent queries don't need per-agent CASE expressions.
_TOOL_CLASS = {
    # Claude Code
    "read": "read",
    "edit": "edit",
    "multiedit": "edit",
    "notebookedit": "edit",
    "write": "write",
    "bash": "shell",
    "powershell": "shell",
    "grep": "search",
    "glob": "search",
    "task": "subagent",
    "agent": "subagent",
    "webfetch": "web",
    "websearch": "web",
    "todowrite": "meta",
    "askuserquestion": "ask",
    "toolsearch": "meta",
    "skill": "meta",
    # Codex. exec_command/apply_patch/write_stdin dominate real usage; the
    # JS-sandbox "exec" tool is a different, less common thing.
    "exec": "exec",
    "js": "exec",
    "exec_command": "shell",
    "shell": "shell",
    "write_stdin": "shell",
    "apply_patch": "edit",
    "web__run": "web",
    "send_message": "message",
    "spawn_agent": "subagent",
    "wait_agent": "subagent",
    "followup_task": "task",
    "sleep": "meta",
    "request_user_input_async": "ask",
    # Antigravity
    "view_file": "read",
    "code_action": "write",
    "run_command": "shell",
    "list_directory": "list",
    "grep_search": "search",
    "find": "search",
    "search_web": "web",
    "invoke_subagent": "subagent",
    "browser_action": "web",
    "write_to_file": "write",
    "edit_file": "edit",
}

# Default operation implied by a tool class, used when no better signal exists.
CLASS_OP = {
    "read": "read",
    "edit": "edit",
    "write": "write",
    "list": "list",
    "search": "search",
    "shell": "unknown",
    "exec": "unknown",
}


def classify_tool(name: str | None) -> str:
    if not name:
        return "other"
    key = name.strip().lower()
    if key in _TOOL_CLASS:
        return _TOOL_CLASS[key]
    if key.startswith("mcp__"):
        return "mcp"
    return "other"
