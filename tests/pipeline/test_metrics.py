"""Unit tests for pipeline.metrics using tiny SYNTHETIC tables (not production CSVs)."""

from __future__ import annotations

from pathlib import Path

from pipeline.metrics import MIN_N_FOR_CI_CLAIM, attach_sidecar_labels, per_strategy_stats, wilson_interval, write_metrics


def test_wilson_small_n_is_honest():
    result = wilson_interval(k=2, n=2)
    assert result.n == 2
    assert result.p_hat == 1.0
    assert result.width > 0.2
    assert result.reportable is False
    assert "too small to claim 90% recall" in result.note
    assert f"n={2}" in result.note


def test_wilson_large_n_is_reportable():
    n = MIN_N_FOR_CI_CLAIM
    result = wilson_interval(k=n, n=n)
    assert result.reportable is True
    assert result.width < 0.2
    assert "90% recall" not in result.note or "still not a paper-scale" in result.note


def test_metrics_from_synthetic_tables(tmp_path: Path):
    """These CSV rows are SYNTHETIC fixtures for the unit test, not experiment output."""
    runs = tmp_path / "runs"
    runs.mkdir()
    # Two clusters (apps), one NATURAL_REGRESSION each — n=2, CI must stay honest.
    (runs / "synth_experiment.csv").write_text(
        "app,origin,transition,strategy,tests_run,tests_total,duration_s,"
        "introduced_detected,recall_proxy,cost_ratio_vs_b1,sidecar_label\n"
        "synth_a,synthetic_unit_test,1,b1,4,4,1.0,true,1.0000,1.0000,NATURAL_REGRESSION\n"
        "synth_a,synthetic_unit_test,1,cad_a,0,4,0.0,false,0.0000,0.0000,NATURAL_REGRESSION\n"
        "synth_b,synthetic_unit_test,1,b1,3,3,1.0,true,1.0000,1.0000,NATURAL_REGRESSION\n"
        "synth_b,synthetic_unit_test,1,cad_a,0,3,0.0,false,0.0000,0.0000,NATURAL_REGRESSION\n"
        "synth_a,synthetic_unit_test,2,b1,4,4,1.0,true,1.0000,1.0000,FEATURE\n"
        "synth_a,synthetic_unit_test,2,cad_a,0,4,0.0,false,0.0000,0.0000,FEATURE\n",
        encoding="utf-8",
    )
    repo = Path(__file__).resolve().parents[2]
    out = tmp_path / "metrics.md"
    write_metrics(repo, runs_dir=runs, out_md=out)
    text = out.read_text(encoding="utf-8")
    assert "too small to claim 90% recall" in text
    assert "n=2" in text
    assert "synthetic_unit_test" in text or "Origin" in text
    assert "90% recall" in text  # mentioned as something we do not claim

    rows = [
        {
            "app": "synth_a",
            "strategy": "b1",
            "introduced_detected": "true",
            "recall_proxy": "1.0",
            "cost_ratio_vs_b1": "1.0",
            "sidecar_label": "NATURAL_REGRESSION",
            "_natural_regression": True,
        },
        {
            "app": "synth_a",
            "strategy": "b1",
            "introduced_detected": "true",
            "recall_proxy": "1.0",
            "cost_ratio_vs_b1": "1.0",
            "sidecar_label": "FEATURE",
            "_natural_regression": False,
        },
    ]
    stats = per_strategy_stats(rows)
    assert stats["b1"]["n_natural_regression"] == 1
    assert stats["b1"]["n_rows"] == 2


def test_attach_sidecar_uses_a1_yaml():
    repo = Path(__file__).resolve().parents[2]
    rows = [
        {
            "app": "a1",
            "transition": "1",
            "strategy": "b1",
            "origin": "synthetic_human_patch",
        }
    ]
    attach_sidecar_labels(rows, repo)
    assert rows[0]["_natural_regression"] is True
    assert rows[0]["sidecar_label"].upper() == "NATURAL_REGRESSION"
