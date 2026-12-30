"""python -m cad_vapt.visual  — one-shot visual retest."""

from __future__ import annotations

import argparse
from pathlib import Path

from cad_vapt import select_from_dirs, validate_testplan
from pipeline.visual import visual_retest

_ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    parser = argparse.ArgumentParser(description="Open one terminal per VAPT tool and popup the result.")
    parser.add_argument("--app-root", type=Path, default=_ROOT / "apps" / "a1-notes-api")
    parser.add_argument("--strategy", default="b1")
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    parser.add_argument("--plan", type=Path, default=None)
    args = parser.parse_args()
    app = args.app_root.resolve()
    if args.plan:
        import json

        plan = validate_testplan(json.loads(args.plan.read_text(encoding="utf-8")))
    else:
        plan = select_from_dirs(app, app, strategy=args.strategy)
    visual_retest(plan, cwd=app, repo=_ROOT, base_url=args.base_url)


if __name__ == "__main__":
    main()
