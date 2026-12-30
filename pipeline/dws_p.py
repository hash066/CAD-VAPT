"""EXPERIMENTAL DWS-P: sound selection (DWS-2) with witness-first prioritisation (research module; not wired into the CLI).

Selection is exactly DWS-2's, so recall is DWS-2's by construction. DWS-P adds an ORDER: run first the tests DWS (frozen) would
select (denial witnesses of the changed guard functions, plus tier-2 line hits), then the remaining DWS-2 tests, each group in
sorted node-id order. The idea: when a fault removes or weakens a denial, the tests that failed are the denial witnesses, so they
should run first; the extra tests DWS-2 adds for soundness (allow-path tests) run after them, and a developer or an agent loop
that stops at the first failure sees it sooner. The order cannot lose a failure, only delay or advance it.
"""
from __future__ import annotations

from pathlib import Path

from pipeline.dws2_rts import select_dws2
from pipeline.dws_rts import select_dws


def order_dwsp(dws_map: dict, parent_dir: Path, child_dir: Path) -> tuple[list[str], dict]:
    """Returns (ordered node ids = the DWS-2 set, info with the size of the first group)."""
    sound, info = select_dws2(dws_map, parent_dir, child_dir)
    first, _ = select_dws(dws_map, parent_dir, child_dir)
    first_set = set(first) & set(sound)
    ordered = sorted(first_set) + sorted(set(sound) - first_set)
    info = dict(info, first_group=len(first_set))
    return ordered, info
