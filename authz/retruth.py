"""Recompute the white-box truth for every scanned row (after oracle changes)."""

from __future__ import annotations

import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from authz.study import OUT, ROOT


def redo(path: Path) -> str:
    row = json.loads(path.read_text(encoding="utf-8"))
    if row.get("status") != "ok" or not row.get("tree") or not Path(row["tree"]).exists():
        return "skip"
    proc = subprocess.run([sys.executable, "-m", "authz.truth", row["target"], row["tree"]], cwd=ROOT,
                          capture_output=True, text=True, timeout=300)
    try:
        row["truth"] = json.loads(proc.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        row["truth_error"] = proc.stderr[-400:]
        return "error"
    path.write_text(json.dumps(row, indent=1, default=str), encoding="utf-8")
    return "ok"


if __name__ == "__main__":
    files = sorted((OUT / "rows").glob("*.json"))
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(redo, files))
    print({k: results.count(k) for k in set(results)})
