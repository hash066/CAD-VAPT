"""Re-run the v0 property tests for every scanned row (isolated temp dirs)."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from authz.evaluate import run_property_tests
from authz.study import OUT
from authz.target import Scope


def redo(path: Path) -> str:
    row = json.loads(path.read_text(encoding="utf-8"))
    import tempfile

    tree = row.get("tree", "").replace("<tmp>", tempfile.gettempdir())
    if row.get("status") != "ok" or not Path(tree).exists():
        return "skip"
    row["property"] = run_property_tests(Scope.load(row["target"]), Path(tree))
    path.write_text(json.dumps(row, indent=1, default=str), encoding="utf-8")
    return "ok"


if __name__ == "__main__":
    files = sorted((OUT / "rows").glob("*.json"))
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(redo, files))
    print({k: results.count(k) for k in set(results)})
