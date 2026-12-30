"""Watch local app files; on save, select + visual retest. Loopback only."""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from cad_vapt import select_from_dirs
from pipeline.visual import visual_retest

WATCH_SUFFIXES = {".py", ".js", ".ts", ".go", ".java"}


def _stamp(root: Path) -> dict[str, float]:
    out: dict[str, float] = {}
    if not root.is_dir():
        return out
    for path in root.rglob("*"):
        if not path.is_file() or path.suffix.lower() not in WATCH_SUFFIXES:
            continue
        if any(part in {"__pycache__", "node_modules", ".git", "data"} for part in path.parts):
            continue
        try:
            out[str(path)] = path.stat().st_mtime
        except OSError:
            continue
    return out


def main() -> int:
    parser = argparse.ArgumentParser(
        description="When you save code under --app-root, CAD-VAPT selects tests and opens one terminal per VAPT tool."
    )
    parser.add_argument("--app-root", type=Path, default=_ROOT / "apps" / "a1-notes-api")
    parser.add_argument("--strategy", default="b1")
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    parser.add_argument("--poll", type=float, default=2.0)
    args = parser.parse_args()
    app = args.app_root.resolve()
    cooldown = 12.0
    last_fire = 0.0
    print(f"Watching {app} every {args.poll}s. Save a file in Cursor to trigger visual retest. Ctrl+C to stop.")
    previous = _stamp(app)
    while True:
        time.sleep(args.poll)
        current = _stamp(app)
        if current == previous:
            continue
        if time.monotonic() - last_fire < cooldown:
            continue
        changed = sorted(set(current) - set(previous)) or sorted(
            p for p, m in current.items() if previous.get(p) != m
        )
        print("change detected:", *[Path(p).name for p in changed[:8]])
        previous = current
        plan = select_from_dirs(app, app, strategy=args.strategy)
        visual_retest(plan, cwd=app, repo=_ROOT, base_url=args.base_url)
        last_fire = time.monotonic()
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(0)
