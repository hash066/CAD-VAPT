from __future__ import annotations

from pathlib import Path

from analysis.plot_a1 import write_figures


def test_plot_writes_markdown_from_csv(tmp_path: Path):
    csv_path = tmp_path / "a1_experiment.csv"
    csv_path.write_text(
        "transition,strategy,tests_run,tests_total,duration_s,introduced_detected,recall_proxy,cost_ratio_vs_b1\n"
        "1,b1,5,5,1.0,true,1.0000,1.0000\n"
        "1,cad_a,0,5,0.0,false,0.0000,0.0000\n",
        encoding="utf-8",
    )
    out = tmp_path / "figures"
    written = write_figures(csv_path, out)
    cost = written["cost_ratio.md"].read_text(encoding="utf-8")
    t1 = written["t1_hit_miss.md"].read_text(encoding="utf-8")
    assert "| b1 | 1.0000 |" in cost
    assert "| cad_a | 0.0000 |" in cost
    assert "| b1 | HIT |" in t1
    assert "| cad_a | MISS |" in t1
