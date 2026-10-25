from __future__ import annotations

from pathlib import Path

from pipeline.experiment import FakeRunner, run_experiment, skip_reason_for, t1_hits
from pipeline.history import HistoryStore


def test_experiment_dry_run_writes_csv(tmp_path: Path):
    repo = Path(__file__).resolve().parents[2]
    out = tmp_path / "a1_experiment.csv"
    rows = run_experiment(
        repo,
        out_csv=out,
        transitions=[1],
        strategies=["b1", "b2", "b3", "cad_a", "cad_b", "cad_c", "cad_d"],
        dry_run=True,
        runner=FakeRunner(),
        history=HistoryStore(),
        app="a1",
    )
    assert out.is_file()
    text = out.read_text(encoding="utf-8")
    assert "app,origin,transition,strategy" in text
    assert "origin=synthetic_human_patch" not in text
    assert "synthetic_human_patch" in text
    assert len(rows) == 7
    assert rows[0].origin == "synthetic_human_patch"
    hits = t1_hits(rows)
    assert hits["b1"] == "HIT"
    # CAD-A is file-import only; IDOR tests do not import main.py/db.py
    assert hits["cad_a"] == "MISS"
    assert hits["cad_b"] == "HIT"
    assert hits["cad_c"] == "HIT"
    assert hits["cad_d"] == "HIT"


def test_a4_tuning_purpose_skips_without_csv(tmp_path: Path):
    from pipeline.experiment import run_experiment

    repo = Path(__file__).resolve().parents[2]
    out = tmp_path / "a4_should_not.csv"
    rows = run_experiment(repo, out_csv=out, app="a4", purpose="tuning", dry_run=True, strategies=["b1"])
    assert rows == []
    assert not out.is_file()


def test_b5_missing_coverage_is_skip_not_miss(tmp_path: Path):
    from pipeline.experiment import FakeRunner, run_experiment, t1_hits
    from pipeline.history import HistoryStore

    repo = Path(__file__).resolve().parents[2]
    out = tmp_path / "a1_b5.csv"
    rows = run_experiment(
        repo,
        out_csv=out,
        transitions=[1],
        strategies=["b5"],
        dry_run=True,
        runner=FakeRunner(),
        history=HistoryStore(),
        app="a1",
    )
    assert len(rows) == 1
    assert rows[0].skipped is True
    assert t1_hits(rows)["b5"] == "SKIP"
    assert "skipped" in out.read_text(encoding="utf-8")


def test_skip_reason_only_when_missing():
    repo = Path(__file__).resolve().parents[2]
    from pipeline.experiment import discover_patches, fixture_dir, resolve_app_dir

    for app in ("a3", "a4"):
        reason = skip_reason_for(repo, app)
        patches = discover_patches(fixture_dir(repo, app))
        app_dir = resolve_app_dir(repo, app)
        if app_dir is not None and patches:
            assert reason is None
        else:
            assert reason is not None
            assert "skip" in reason.lower()
            assert "fabricate" in reason.lower() or "no git-apply" in reason.lower() or "no patches" in reason.lower() or "missing" in reason.lower()


def test_experiment_real_t0_t1(tmp_path: Path):
    repo = Path(__file__).resolve().parents[2]
    src = repo / "apps" / "a1-notes-api"
    if not (src / "app" / "main.py").is_file():
        return
    out = tmp_path / "a1_t1.csv"
    rows = run_experiment(
        repo,
        out_csv=out,
        transitions=[1],
        strategies=["b1", "b2", "b3", "cad_a", "cad_b", "cad_c", "cad_d"],
        dry_run=False,
        app="a1",
    )
    assert out.is_file()
    hits = t1_hits(rows)
    assert hits["b1"] == "HIT"
    assert hits["cad_a"] == "MISS"
    assert hits["b2"] == "HIT"
    assert hits["b3"] == "HIT"
    assert hits["cad_b"] == "HIT"
    assert hits["cad_c"] == "HIT"
    assert hits["cad_d"] == "HIT"
    # Isolated work dir must not dirty the live tree.
    main = (src / "app" / "main.py").read_text(encoding="utf-8")
    assert "Sharing by id" not in main
