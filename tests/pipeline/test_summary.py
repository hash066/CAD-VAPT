from __future__ import annotations

from pathlib import Path

from analysis.summary import write_summary


def test_summary_t1_and_cost(tmp_path: Path):
    csv_path = tmp_path / "a1_experiment.csv"
    csv_path.write_text(
        "transition,strategy,tests_run,tests_total,duration_s,introduced_detected,recall_proxy,cost_ratio_vs_b1\n"
        "1,b1,5,5,1.0,true,1.0000,1.0000\n"
        "1,cad_a,0,5,0.0,false,0.0000,0.0000\n"
        "1,cad_b,5,5,0.5,true,1.0000,0.5000\n",
        encoding="utf-8",
    )
    out = tmp_path / "a1_summary.md"
    write_summary(csv_path, out)
    text = out.read_text(encoding="utf-8")
    assert "| b1 | HIT |" in text
    assert "| cad_a | MISS |" in text
    assert "cost_ratio_vs_b1" in text
    assert "Tests per strategy" in text
