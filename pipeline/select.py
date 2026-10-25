"""CLI: python -m pipeline.select --strategy b1|b2|b3 --parent SHA --child SHA."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from pipeline.app_model import parse_tree
from pipeline.change_extractor import extract, extract_from_directories, snapshot_dir, snapshot_git_files
from pipeline.history import HistoryStore
from pipeline.selector import STRATEGIES, select
from pipeline.test_discovery import discover_property_tests, discover_property_tests_from_map


def _filter_app_files(files: dict[str, str], app_prefix: str) -> dict[str, str]:
    prefix = app_prefix.replace("\\", "/").rstrip("/")
    if not prefix:
        return files
    sliced: dict[str, str] = {}
    for rel, text in files.items():
        posix_rel = rel.replace("\\", "/")
        if posix_rel.startswith(prefix + "/"):
            sliced[posix_rel[len(prefix) + 1 :]] = text
        elif posix_rel == prefix:
            sliced[posix_rel] = text
    return sliced or files


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Select security tests for a parent→child transition (B1/B2/B3/B5/B6/CAD-A–D)."
    )
    parser.add_argument(
        "--strategy",
        required=True,
        choices=[*STRATEGIES, *[s.upper() for s in STRATEGIES], "cad-a", "cad-b", "cad-c", "cad-d"],
    )
    parser.add_argument("--repo", type=Path, default=_ROOT)
    parser.add_argument("--parent", default=None, help="Parent git SHA.")
    parser.add_argument("--child", default=None, help="Child git SHA.")
    parser.add_argument("--parent-dir", type=Path, default=None, help="Parent tree when SHAs are missing.")
    parser.add_argument("--child-dir", type=Path, default=None, help="Child tree when SHAs are missing.")
    parser.add_argument(
        "--app-root",
        type=Path,
        default=None,
        help="App directory (default: <repo>/apps/a1-notes-api, or the dir itself for --*-dir).",
    )
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--history", type=Path, default=None, help="JSON HistoryStore for CAD-D.")
    parser.add_argument("--validate", action="store_true", help="Validate TestPlan against schema_version 1.x.")
    parser.add_argument(
        "--run",
        action="store_true",
        help="After writing the plan, run selected pytest files that exist on disk.",
    )
    args = parser.parse_args()
    strategy = args.strategy.lower().replace("-", "_")
    repo = args.repo.resolve()

    if args.parent_dir and args.child_dir:
        parent_dir = args.parent_dir.resolve()
        child_dir = args.child_dir.resolve()
        changeset = extract_from_directories(parent_dir, child_dir)
        parent_files = snapshot_dir(parent_dir)
        child_files = snapshot_dir(child_dir)
        app_id = (args.app_root.name if args.app_root else child_dir.name)
        tests = discover_property_tests(child_dir)
        if not tests:
            tests = discover_property_tests_from_map(child_files)
        parent_model = parse_tree(parent_files, app_id=app_id)
        child_model = parse_tree(child_files, app_id=app_id)
        parent_ref = str(parent_dir)
        child_ref = str(child_dir)
    elif args.parent and args.child:
        changeset = extract(repo, args.parent, args.child)
        parent_files = snapshot_git_files(repo, args.parent)
        child_files = snapshot_git_files(repo, args.child)
        app_root = (args.app_root or (repo / "apps" / "a1-notes-api")).resolve()
        try:
            prefix = str(app_root.relative_to(repo)).replace("\\", "/")
        except ValueError:
            prefix = "apps/a1-notes-api"
        parent_files = _filter_app_files(parent_files, prefix)
        child_files = _filter_app_files(child_files, prefix)
        app_id = app_root.name
        tests = discover_property_tests_from_map(child_files)
        parent_model = parse_tree(parent_files, app_id=app_id)
        child_model = parse_tree(child_files, app_id=app_id)
        parent_ref = args.parent
        child_ref = args.child
        changeset = changeset.model_copy(update={"parent_sha": parent_ref, "child_sha": child_ref})
    else:
        parser.error("provide --parent and --child, or --parent-dir and --child-dir")

    history = HistoryStore.load(args.history) if args.history else None
    plan = select(
        strategy,
        changeset,
        child_model=child_model,
        parent_model=parent_model,
        child_files=child_files,
        property_tests=tests,
        history=history,
    )
    # Keep refs aligned with CLI even if extractor used absolute dirs.
    plan = plan.model_copy(update={"parent_ref": parent_ref, "child_ref": child_ref})
    payload = plan.model_dump()
    if args.validate:
        from cad_vapt.api import validate_testplan

        validate_testplan(payload)
    text = json.dumps(payload, indent=2)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
    print(text)
    if args.run:
        from cad_vapt.api import run_selected

        cwd = args.child_dir.resolve() if args.child_dir else (args.app_root or repo)
        result = run_selected(plan, cwd=cwd)
        print(json.dumps({"run_selected": {k: result[k] for k in ("ok", "ran", "skipped", "returncode")}}, indent=2))
        if not result.get("ok"):
            raise SystemExit(result.get("returncode") or 1)


if __name__ == "__main__":
    main()
