"""Lock the mined-path credibility gate against the junk it was built to reject.

Every rejected case below is a real string the extractor turned into a graph
node before the gate existed, found in the 2026-10-31 corpus. Every kept case
is either a file that exists or a well-formed path that merely no longer does,
because "no longer there" and "never existed" must not be treated alike.

Drive letters are taken from the machine rather than hard-coded, so the test
asserts the rule and not this laptop's layout.

    python test_mined_paths.py
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from agentgraph.core import (
    _live_drives,
    mine_paths,
    mined_path_is_credible,
    normalize_path,
)


def pick_drives() -> tuple[str, str]:
    """A mounted drive letter and an unmounted one, both uppercase."""
    live = sorted(_live_drives())
    if not live:
        raise SystemExit("no mounted drive letters; this test assumes Windows")
    unmounted = next((c for c in "zyxwvu" if c not in live), None)
    if unmounted is None:
        raise SystemExit("every drive letter is mounted; cannot test that rule")
    return live[0].upper(), unmounted.upper()


def reject_cases(mounted: str, unmounted: str) -> list[tuple[str, str, bool]]:
    """(path, why it must be rejected, whether the rule needs it to be absent).

    Rules divide in two. The shape rules fire before the gate ever touches the
    filesystem, so they hold whether or not the path exists. The rest only
    mean anything on a path already known to be missing, and for those the
    test has to prove the fixture really is missing or it proves nothing.

    That split is load-bearing, not bookkeeping. Windows strips trailing dots,
    so Path("C:/Users/misla...").exists() is True: it resolves to C:/Users,
    which is there. Had the gate consulted the filesystem first it would call
    that elided path real and keep it. Ordering is correctness here.
    """
    return [
        (f"{mounted}:/Projects/$w", "unexpanded shell variable as a segment", False),
        (f"{mounted}:/Users/$u", "unexpanded shell variable as a segment", False),
        (f"{mounted}:/Projects/${{VAR}}/x.ts", "unexpanded ${VAR}", False),
        (f"{mounted}:/Projects/%TEMP%/x.ts", "unexpanded %VAR%", False),
        (f"{mounted}:/.../audit-gate.mjs", "elision in place of a path", False),
        (f"{mounted}:/Users/misla...", "trailing elision Windows would resolve", False),
        (f"{mounted}:/Projects/...", "elision in place of a path", False),
        (f'{mounted}:/Projects/say"what".ts', "quote is illegal in a filename", False),
        (f"{mounted}:/Projects/a<b>.ts", "angle brackets illegal in a filename", False),
        (f"{unmounted}:/n---/n", "drive letter never mounted here", False),
        # Only reachable once the header rule trims at the escaped newline;
        # before that the whole patch body came along and was rejected for
        # being a patch body.
        ('+base+"changes/indexing.md', "JS concatenation, not a filename", False),
        ('work/repo/"+x.path+', "JS concatenation, not a filename", False),
        (f"{mounted}:/Projects/af-integ show origin", "spaced command fragment", True),
        (f"{mounted}:/Projects/obsidian-tc#g", "sed flag on a missing path", True),
        (f"{mounted}:/a/b.ts", "single-character directory, code example", True),
        (f"{mounted}:/a/_temp", "single-character directory, CI log", True),
    ]


def keep_cases(mounted: str, tmp: Path) -> list[tuple[str, str]]:
    """(path, why it must survive)."""
    plain = tmp / "real_file.py"
    plain.write_text("x = 1\n", encoding="utf-8")

    # A space and no known extension: rejected on shape, saved by existing.
    spaced = tmp / "a real directory" / "LICENSE"
    spaced.parent.mkdir(parents=True, exist_ok=True)
    spaced.write_text("text\n", encoding="utf-8")

    # "#" is legal in a Windows filename, so it must only matter when absent.
    hashed = tmp / "C#" / "Program.cs"
    hashed.parent.mkdir(parents=True, exist_ok=True)
    hashed.write_text("// c#\n", encoding="utf-8")

    return [
        (plain.as_posix(), "a file that exists"),
        (spaced.as_posix(), "spaced and extensionless, but it exists"),
        (hashed.as_posix(), "contains '#' and exists, so '#' proves nothing"),
        (
            f"{mounted}:/Projects/some-repo/src/deleted_file.py",
            "well-formed and merely deleted, which is real history",
        ),
        ("/home/u/x.py", "POSIX single-char dir: the rule is drive-rooted only"),
        (
            f"{mounted}:/Program Files/Thing/app.exe",
            "spaced but ends in a known extension",
        ),
        # Review of PR #1 caught the first two, and the third fails the same
        # way. The gate applied rules outside the domain where they carry
        # information, and dropped real touches for it.
        ("C#/Program.cs", "relative: absence unknowable, so '#' cannot judge it"),
        ("/tmp/why?.py", "'?' is illegal on Windows, ordinary on POSIX"),
        ("my dir/LICENSE", "relative, spaced, extensionless: same as the first"),
        ('/home/u/say"what".py', "double quote: illegal on Windows, fine on POSIX"),
    ]


def check_wiring(tmp: Path) -> list[str]:
    """mine_paths must apply the gate, not merely have it available."""
    failures: list[str] = []
    real = tmp / "wired.py"
    real.write_text("y = 2\n", encoding="utf-8")

    junk = "see E:/Projects/$w then C:/a/b.ts and E:/.../gone.mjs"
    mined = [p for p, _, _m in mine_paths(junk)]
    if mined:
        failures.append(f"mine_paths kept junk: {mined}")

    prose = f"I edited {real.as_posix()} just now"
    mined = [p for p, _, _m in mine_paths(prose)]
    if real.as_posix() not in mined:
        failures.append(f"mine_paths dropped a real file: {prose!r} -> {mined}")

    # A relative apply_patch header must survive. Codex has no structured file
    # tools, so these envelopes are the only reliable op it gives us, and
    # absence cannot be established for a relative path. Regression caught in
    # review of PR #1.
    header = [p for p, _, _m in mine_paths("*** Update File: C#/Program.cs")]
    if "C#/Program.cs" not in header:
        failures.append(f"mine_paths dropped a relative patch header: {header}")

    # The reported method is what the two provenance columns are built from, so
    # it is worth asserting and not just reading. A patch header is `header`
    # whatever the caller passed, because the envelope names its own file; a
    # pattern match is whatever the caller said the text was.
    envelope = f"*** Update File: {real.as_posix()}"
    methods = {m for _p, _o, m in mine_paths(envelope, source="shell")}
    if methods != {"header"}:
        failures.append(f"patch header reported {methods}, not {{'header'}}")

    cmd = f"sed -i s/a/b/ {real.as_posix()}"
    methods = {m for _p, _o, m in mine_paths(cmd, source="shell")}
    if methods != {"shell"}:
        failures.append(f"shell mine reported {methods}, not {{'shell'}}")

    methods = {m for _p, _o, m in mine_paths(f"I edited {real.as_posix()}")}
    if methods != {"prose"}:
        failures.append(f"default mine reported {methods}, not {{'prose'}}")

    # The gate is for mined text only. normalize_path backs the structured
    # path fields that produce "exact" rows, and must be untouched by it.
    for raw in ("C:/a/b.ts", "C:/Users/$u/x.py"):
        if normalize_path(raw) is None:
            failures.append(f"normalize_path now rejects {raw!r}; exact rows at risk")
    return failures


def check_patch_headers() -> list[str]:
    """An apply_patch envelope must survive both ways a transcript writes it.

    Codex composes patches inside its JS sandbox, so the envelope arrives as
    JavaScript source: one string whose line breaks are the two characters \\
    and n, never a real newline. The header rule captures greedily to end of
    line, so until this was handled it swallowed the entire patch body, the
    credibility gate threw that away, and the path came back only from a weaker
    pattern carrying no operation. Codex had 4 `edit` touches out of 2,935 and
    25.1% `unknown` ops against 3.3% and 6.5% for the other two agents.

    Each case asserts only the header rule's own output, because the prose
    patterns legitimately find other things in a patch body and that is not
    what is under test here.
    """
    failures: list[str] = []
    want = "work/repo/run_analysis_tests.py"

    cases = [
        (
            "JS-literal envelope: the shape Codex actually writes",
            "*** Update File: " + want + "\\n@@\\n+pass",
            [(want, "edit")],
        ),
        (
            "real newline envelope: what already worked",
            "*** Update File: " + want + "\n@@\n+pass",
            [(want, "edit")],
        ),
        (
            "doubled backslashes are a Windows path, not a newline",
            "*** Add File: C:\\\\Users\\\\misla\\\\new\\\\x.ts\\n+pass",
            [("C:/Users/misla/new/x.ts", "write")],
        ),
        (
            "each verb keeps its own op",
            "*** Delete File: " + want + "\\n",
            [(want, "delete")],
        ),
    ]
    for label, text, expected in cases:
        got = [(p, op) for p, op, method in mine_paths(text) if method == "header"]
        if got != expected:
            failures.append(f"{label}: header rule gave {got}, want {expected}")

    # Codex writes these too: an unexpanded template variable and a path built
    # by JS concatenation. Neither names a file, and the gate has to hold even
    # though the header rule now hands it a clean-looking string.
    for junk in (
        "*** Add File: ${base}/scripts/dependency-cruiser.mjs\\n+pass",
        '*** Add File: "+base+"changes/indexing.md\\n+pass',
        '*** Add File: work/repo/"+x.path+"\\n+pass',
    ):
        got = [p for p, _op, method in mine_paths(junk) if method == "header"]
        if got:
            failures.append(f"header rule kept junk {junk!r} -> {got}")
    return failures


def main_test() -> int:
    mounted, unmounted = pick_drives()
    print(f"mounted drive {mounted}:, unmounted drive {unmounted}:")
    failures: list[str] = []

    rejects = reject_cases(mounted, unmounted)
    for path, why, needs_absent in rejects:
        if needs_absent and Path(path).exists():
            failures.append(f"fixture {path!r} exists, so the case proves nothing")
        elif mined_path_is_credible(path):
            failures.append(f"KEPT junk {path!r} ({why})")

    with tempfile.TemporaryDirectory(prefix="agentgraph-paths-") as raw_tmp:
        tmp = Path(raw_tmp)
        keeps = keep_cases(mounted, tmp)
        for path, why in keeps:
            if not mined_path_is_credible(path):
                failures.append(f"DROPPED real {path!r} ({why})")
        failures.extend(check_wiring(tmp))
    failures.extend(check_patch_headers())

    print(
        f"  {len(rejects)} junk shapes, {len(keeps)} keep cases, "
        "plus wiring and patch headers"
    )
    if failures:
        print("\nFAIL:")
        for line in failures:
            print("  " + line)
        return 1

    print("\nPASS: the gate rejects every shape it was built for and keeps the rest")
    return 0


if __name__ == "__main__":
    raise SystemExit(main_test())
