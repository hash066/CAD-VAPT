"""EXPERIMENTAL DWS-2 selector: DWS with a line-level union in tier 1 (research module; not wired into the CLI).

Identical to pipeline.dws_rts.select_dws except for tier 1. For a changed line whose innermost function lies on
the stack of some witnessed denial, DWS-2 selects the UNION of
  (a) the tests that witnessed a denial whose stack includes that function (as DWS), and
  (b) the tests that executed that CHANGED LINE (same recorded line traces, TRACE-L semantics).
Tier 2 (function on no denial stack: tests that executed the changed line) and the conservative select-all for
module-level changes / added or removed app files are unchanged. Recording is reused from dws_rts (same map).
"""
from __future__ import annotations

from pathlib import Path

from pipeline.dws_rts import _stack_index, build_dws_map, select_b1, select_trace_l_fn  # noqa: F401  (re-exported)
from pipeline.trace_rts import _innermost, _units, changed_regions


def select_dws2(dws_map: dict, parent_dir: Path, child_dir: Path) -> tuple[list[str], dict]:
    """Returns (selected node ids, info). info: tier1_units, tier1_line_added, tier2_lines, all (bool), notes."""
    ch = changed_regions(parent_dir, child_dir)
    tests = sorted(dws_map)
    info = {"all": False, "tier1_units": [], "tier2_lines": {}, "tier1_line_hits": [], "notes": list(ch["notes"])}
    if ch["all"]:
        info["all"] = True
        return tests, info
    if ch["module_level"]:
        info["all"] = True
        info["notes"].append("module-level change: select all (conservative)")
        return tests, info
    idx = _stack_index(dws_map)
    chosen: set[str] = set()
    line_sets: dict[str, set[int]] = {}  # every changed line (tier 1 and tier 2) -> executed-by selection
    tier2: dict[str, set[int]] = {}
    for rel, lns in ch["lines"].items():
        units = _units((parent_dir / rel).read_text(encoding="utf-8"))
        for ln in sorted(lns):
            u = _innermost(units, ln)
            if u is None:
                info["all"] = True
                info["notes"].append(f"module-level line {rel}:{ln}: select all (conservative)")
                return tests, info
            s, e, name, b = u
            key = (rel, name, b, e)
            line_sets.setdefault(rel, set()).add(ln)  # tier 1 now also uses the changed line itself
            if key in idx:
                chosen |= idx[key]
                if key not in info["tier1_units"]:
                    info["tier1_units"].append(key)
            else:
                tier2.setdefault(rel, set()).add(ln)
    info["tier2_lines"] = {k: sorted(v) for k, v in tier2.items()}
    # (b) + tier 2: any test that executed a changed line. Tier-2 lines are in line_sets too, so this single
    # pass equals (tier 2) UNION (tier-1 line witnesses).
    for t in tests:
        ex = dws_map[t]["lines"]
        if any(set(ex.get(rel, ())) & lns for rel, lns in line_sets.items()):
            chosen.add(t)
    info["tier1_units"] = [list(k) for k in info["tier1_units"]]
    return sorted(chosen), info
