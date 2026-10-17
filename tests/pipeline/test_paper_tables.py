from __future__ import annotations

from pathlib import Path

from analysis.paper_tables import t1_style_misses


def test_t1_style_misses_from_synthetic_rows():
    rows = [
        {
            "app": "synth_a",
            "transition": "1",
            "strategy": "b1",
            "introduced_detected": "true",
            "_natural_regression": True,
        },
        {
            "app": "synth_a",
            "transition": "1",
            "strategy": "cad_a",
            "introduced_detected": "false",
            "_natural_regression": True,
        },
        {
            "app": "synth_a",
            "transition": "2",
            "strategy": "cad_a",
            "introduced_detected": "false",
            "_natural_regression": False,
        },
    ]
    misses = t1_style_misses(rows)
    assert ("synth_a", "1", "b1", "HIT") in misses
    assert ("synth_a", "1", "cad_a", "MISS") in misses
    assert all(item[1] == "1" for item in misses)
