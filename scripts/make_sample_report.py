"""Generate docs/sample_vapt_report_a1.md from existing probe JSON (no app is run).

Parent: data/runs/authz/a1_v0.json. Children: the probes of two deliberately faulty A1 builds
(01-idor-helper and 11-mass-assign-owner). Run from the repo root:
    PYTHONPATH=. python scripts/make_sample_report.py
"""
from __future__ import annotations

from pathlib import Path

from pipeline.vapt_report import build_report

ROOT = Path(__file__).resolve().parents[1]
RUNS = ROOT / "data" / "runs" / "authz"


def main() -> None:
    out = ROOT / "docs" / "sample_vapt_report_a1.md"
    build_report(RUNS / "a1_v0.json", [RUNS / "a1_01-idor-helper.json", RUNS / "a1_11-mass-assign-owner.json"],
                 static_path=ROOT / "data" / "runs" / "static_authz_a1.json", app="a1", out=out,
                 title="VAPT report (sample): A1 notes API, two seeded faulty builds",
                 tester="Course project team", owner="Course project (repository owner)", date="2026-11-22")
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
