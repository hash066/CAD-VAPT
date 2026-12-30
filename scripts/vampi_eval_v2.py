"""VAmPI evaluation with engine v2 (docs/PREREG_EXTENSIONS.md E1). v1 outputs are never touched.

Runs the unchanged scripts/vampi_eval.py logic (same ground truth, same frozen probes, same classification and
triage policy) with ``CADVAPT_ENGINE=v2`` and writes ``data/vampi/results_v2.json``, ``results_v2.md``,
``raw_v2_<mode>.json``. Manual triage is read from ``data/vampi/triage_manual_v2.json`` (absent = every extra finding not decided by
the fixed policy stays ``review``/unreviewed); v1 triage ids are not reused because ids belong to a different scan.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

os.environ["CADVAPT_ENGINE"] = "v2"
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import vampi_eval as base  # noqa: E402


class _V2Out:
    """Redirect result writes (not ground truth / scope / triage reads) to *_v2 names."""

    def __init__(self, out: Path) -> None:
        self.out = out

    def __truediv__(self, name: str) -> Path:
        if name.startswith("raw_"):
            return self.out / ("raw_v2_" + name[4:])
        if name in ("results.json", "results.md"):
            stem, ext = name.rsplit(".", 1)
            return self.out / f"{stem}_v2.{ext}"
        if name in ("scope.yaml", "triage_manual.json"):  # v1 triage ids do not carry over to a different scan
            stem, ext = name.rsplit(".", 1)
            return self.out / f"{stem}_v2.{ext}"
        return self.out / name

    def mkdir(self, *a, **k) -> None:
        self.out.mkdir(*a, **k)


if __name__ == "__main__":
    base.OUT = _V2Out(base.OUT)
    raise SystemExit(base.main())
