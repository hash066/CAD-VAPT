"""Git diff between two SHAs → ChangeSet JSON (files, hunks, lockfile; functions stubbed)."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from pipeline.paths import posix
from pipeline.schemas import ChangeSet, DiffStats, Hunk

LOCKFILES = ("requirements.txt", "poetry.lock", "Pipfile.lock", "package-lock.json")
CONFIG_HINTS = ("docker-compose", ".env", "pyproject.toml", "Dockerfile", "pins.yaml")
ROUTE_RE = re.compile(
    r"""@(?:app|router)\.(get|post|put|patch|delete)\(\s*['"]([^'"]+)['"]""",
    re.IGNORECASE,
)
HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$")


def _git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", *args],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or f"git {' '.join(args)} failed")
    return result.stdout


def extract(repo: Path, parent: str, child: str) -> ChangeSet:
    numstat = _git(repo, "diff", "--numstat", parent, child)
    loc_added = loc_deleted = 0
    files: list[str] = []
    for line in numstat.splitlines():
        parts = line.split("\t")
        if len(parts) != 3:
            continue
        added, deleted, path = parts
        files.append(path)
        if added.isdigit():
            loc_added += int(added)
        if deleted.isdigit():
            loc_deleted += int(deleted)

    unified = _git(repo, "diff", "-U3", parent, child)
    hunks: list[Hunk] = []
    current_file = ""
    for line in unified.splitlines():
        if line.startswith("+++ b/"):
            current_file = line[6:]
        elif line.startswith("@@ "):
            match = HUNK_RE.match(line)
            if not match:
                continue
            hunks.append(
                Hunk(
                    file=current_file,
                    old_start=int(match.group(1)),
                    old_count=int(match.group(2) or "1"),
                    new_start=int(match.group(3)),
                    new_count=int(match.group(4) or "1"),
                    header=match.group(5).strip(),
                )
            )

    lock_bits: list[str] = []
    config_bits: list[str] = []
    for path in files:
        name = Path(path).name
        if name in LOCKFILES or path.endswith("requirements.txt"):
            lock_bits.append(_git(repo, "diff", parent, child, "--", path))
        if any(hint in path for hint in CONFIG_HINTS):
            config_bits.append(_git(repo, "diff", parent, child, "--", path))

    patch_for_routes = _git(repo, "diff", parent, child, "--", "*.py")
    routes = sorted(set(f"{m.group(1).upper()} {m.group(2)}" for m in ROUTE_RE.finditer(patch_for_routes)))

    deps_changed = bool(lock_bits)
    return ChangeSet(
        parent_sha=parent,
        child_sha=child,
        files=files,
        hunks=hunks,
        functions=[],
        routes_touched=routes,
        lockfile_diff="\n".join(lock_bits) or None,
        config_diff="\n".join(config_bits) or None,
        diff_stats=DiffStats(
            files=len(files),
            loc_added=loc_added,
            loc_deleted=loc_deleted,
            deps_changed=deps_changed,
        ),
    )


SKIP_DIR_NAMES = {".git", ".venv", "venv", "__pycache__", ".pytest_cache", "node_modules"}


def _collect_files(root: Path) -> dict[str, Path]:
    found: dict[str, Path] = {}
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIR_NAMES for part in path.parts):
            continue
        found[posix(path.relative_to(root))] = path
    return found


def _hunks_from_unified(path: str, unified: str) -> list[Hunk]:
    hunks: list[Hunk] = []
    for line in unified.splitlines():
        match = HUNK_RE.match(line)
        if not match:
            continue
        hunks.append(
            Hunk(
                file=path,
                old_start=int(match.group(1)),
                old_count=int(match.group(2) or "1"),
                new_start=int(match.group(3)),
                new_count=int(match.group(4) or "1"),
                header=match.group(5).strip(),
            )
        )
    return hunks


def extract_from_directories(
    parent_dir: Path,
    child_dir: Path,
    *,
    parent_ref: str | None = None,
    child_ref: str | None = None,
) -> ChangeSet:
    """Build a ChangeSet from two trees when git SHAs are unavailable."""
    import difflib

    parent_dir = parent_dir.resolve()
    child_dir = child_dir.resolve()
    parent_map = _collect_files(parent_dir)
    child_map = _collect_files(child_dir)
    names = sorted(set(parent_map) | set(child_map))
    files: list[str] = []
    hunks: list[Hunk] = []
    loc_added = loc_deleted = 0
    lock_bits: list[str] = []
    config_bits: list[str] = []
    py_patch: list[str] = []

    for rel in names:
        old_path, new_path = parent_map.get(rel), child_map.get(rel)
        old_text = old_path.read_text(encoding="utf-8", errors="replace") if old_path else ""
        new_text = new_path.read_text(encoding="utf-8", errors="replace") if new_path else ""
        if old_text == new_text:
            continue
        files.append(rel)
        old_lines = old_text.splitlines()
        new_lines = new_text.splitlines()
        loc_added += max(0, len(new_lines) - len(old_lines))
        loc_deleted += max(0, len(old_lines) - len(new_lines))
        unified = "\n".join(
            difflib.unified_diff(
                old_lines,
                new_lines,
                fromfile=f"a/{rel}",
                tofile=f"b/{rel}",
                lineterm="",
            )
        )
        hunks.extend(_hunks_from_unified(rel, unified))
        name = Path(rel).name
        if name in LOCKFILES or rel.endswith("requirements.txt"):
            lock_bits.append(unified)
        if any(hint in rel for hint in CONFIG_HINTS):
            config_bits.append(unified)
        if rel.endswith(".py"):
            py_patch.append(unified)

    routes = sorted(set(f"{m.group(1).upper()} {m.group(2)}" for m in ROUTE_RE.finditer("\n".join(py_patch))))
    return ChangeSet(
        parent_sha=parent_ref or str(parent_dir),
        child_sha=child_ref or str(child_dir),
        files=files,
        hunks=hunks,
        functions=[],
        routes_touched=routes,
        lockfile_diff="\n".join(lock_bits) or None,
        config_diff="\n".join(config_bits) or None,
        diff_stats=DiffStats(
            files=len(files),
            loc_added=loc_added,
            loc_deleted=loc_deleted,
            deps_changed=bool(lock_bits),
        ),
    )


SOURCE_SUFFIXES = (
    ".py",
    ".yaml",
    ".yml",
    ".json",
    ".js",
    ".ts",
    ".jsx",
    ".tsx",
    ".go",
    ".java",
)


def snapshot_git_files(repo: Path, sha: str, suffixes: tuple[str, ...] = SOURCE_SUFFIXES) -> dict[str, str]:
    listing = _git(repo, "ls-tree", "-r", "--name-only", sha)
    files: dict[str, str] = {}
    for rel in listing.splitlines():
        rel = rel.strip()
        if not rel or not rel.lower().endswith(suffixes):
            continue
        if any(part in SKIP_DIR_NAMES for part in Path(rel).parts):
            continue
        try:
            files[posix(rel)] = _git(repo, "show", f"{sha}:{rel}")
        except RuntimeError:
            continue
    return files


def snapshot_dir(root: Path, suffixes: tuple[str, ...] = SOURCE_SUFFIXES) -> dict[str, str]:
    files: dict[str, str] = {}
    for rel, path in _collect_files(root).items():
        if suffixes and not rel.lower().endswith(suffixes):
            continue
        try:
            files[rel] = path.read_text(encoding="utf-8")
        except OSError:
            continue
    return files


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract a ChangeSet between two git SHAs or directories.")
    parser.add_argument("--repo", type=Path, default=Path("."))
    parser.add_argument("--parent", default=None, help="Parent git SHA.")
    parser.add_argument("--child", default=None, help="Child git SHA.")
    parser.add_argument("--parent-dir", type=Path, default=None)
    parser.add_argument("--child-dir", type=Path, default=None)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()
    if args.parent_dir and args.child_dir:
        changeset = extract_from_directories(args.parent_dir, args.child_dir)
    elif args.parent and args.child:
        changeset = extract(args.repo.resolve(), args.parent, args.child)
    else:
        parser.error("provide --parent and --child SHAs, or --parent-dir and --child-dir")
    payload = changeset.model_dump_json(indent=2)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(payload, encoding="utf-8")
    else:
        print(payload)


if __name__ == "__main__":
    main()
