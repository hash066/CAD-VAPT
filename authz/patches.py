"""Sanitize and apply recorded agent patches to an app tree.

Agent trajectories captured `git diff` output that sometimes includes binary
artefacts (__pycache__, SQLite files). Those blocks carry no source change and
break `git apply`, so they are dropped. LLM-written diffs (no git) often carry
wrong hunk line counts; `git apply --recount` repairs those without changing
any added/removed line.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

_JUNK = re.compile(r"(__pycache__/|\.pyc$|\.db$|\.sqlite3?$|\.db-journal$|^data/uploads/|^\.pytest_cache/)")
# Agent edits to the test suite are irrelevant to every oracle here (property
# tests always run from the v0 copy), so test-file hunks are dropped too.
_TESTS = re.compile(r"^tests/")


def sanitize(text: str) -> str:
    blocks = re.split(r"(?m)^(?=diff --git )", text)
    kept = []
    for block in blocks:
        if not block.strip():
            continue
        head = block.splitlines()[0]
        if head.startswith("diff --git"):
            parts = head.split()
            path = parts[2][2:] if len(parts) >= 3 else ""
            if _JUNK.search(path) or _TESTS.search(path) or "\nBinary files " in block or "GIT binary patch" in block:
                continue
        kept.append(block)
    out = "".join(kept)
    return out if out.endswith("\n") else out + "\n"


def _patch_binary() -> str | None:
    """GNU patch: on PATH, or shipped with Git for Windows (usr/bin/patch.exe)."""
    import shutil

    found = shutil.which("patch")
    if found:
        return found
    git = shutil.which("git")
    if git:
        root = Path(git).resolve().parents[1]
        for cand in (root / "usr" / "bin" / "patch.exe", root.parent / "usr" / "bin" / "patch.exe"):
            if cand.exists():
                return str(cand)
    return None


def apply_patch(patch: Path | str, tree: Path, check: bool = False) -> tuple[bool, str]:
    """Apply with increasing tolerance; returns (ok, method-or-error).

    ``tree`` must NOT be inside another git repository: there, ``git apply``
    silently skips paths outside the current subdirectory.
    """
    text = Path(patch).read_text(encoding="utf-8", errors="replace") if isinstance(patch, Path) else patch
    clean = sanitize(text).encode()
    if not clean.strip():
        # F6: a diff that only touched tests / caches / databases changes no application source. That is a valid
        # version equal to the base app (it was scored as such before), not an apply failure.
        if "diff --git " in text:
            return True, "no source change after sanitizing"
        return False, "empty after sanitizing"
    attempts = [
        ("exact", ["git", "apply", "--recount", "--whitespace=nowarn"]),
        ("reduced-context", ["git", "apply", "--recount", "--whitespace=nowarn", "--ignore-whitespace", "-C1"]),
    ]
    last = ""
    for name, args in attempts:
        probe = subprocess.run(args + ["--check", "-"], cwd=tree, input=clean, capture_output=True)
        if probe.returncode == 0:
            if not check:
                subprocess.run(args + ["-"], cwd=tree, input=clean, capture_output=True, check=True)
            return True, name
        last = probe.stderr.decode(errors="replace").strip()
    patch_bin = _patch_binary()
    if patch_bin is None:
        return False, last
    fuzz = [patch_bin, "-p1", "--fuzz=2", "--forward", "--no-backup-if-mismatch", "-s"]
    probe = subprocess.run(fuzz + ["--dry-run"], cwd=tree, input=clean, capture_output=True)
    if probe.returncode == 0:
        if not check:
            subprocess.run(fuzz, cwd=tree, input=clean, capture_output=True, check=True)
        return True, "fuzz"
    return False, last or probe.stdout.decode(errors="replace")[:300]


_PRISTINE: dict[str, Path] = {}


def applies_cleanly(patch: Path, app_dir: Path) -> tuple[bool, str]:
    """Check against an isolated pristine copy (outside any git repository)."""
    import shutil
    import tempfile

    key = str(Path(app_dir).resolve())
    if key not in _PRISTINE:
        dest = Path(tempfile.mkdtemp(prefix="cadvapt-pristine-")) / "tree"
        shutil.copytree(app_dir, dest, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.db", "uploads", ".pytest_cache"))
        _PRISTINE[key] = dest
    return apply_patch(Path(patch), _PRISTINE[key], check=True)
