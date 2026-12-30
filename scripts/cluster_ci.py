"""Cluster-aware confidence interval for CAD-VAPT finding-level precision.

Versions of one study service (A1-A4) share code, canaries and tests, so the
finding-level (operation, actor) pairs are *not* independent observations; they
are clustered by service. This script re-uses ``authz.analyze``'s own scoring
(so the per-service counts sum to the canonical 162 TP / 8 FP / 0 FN) and
estimates a 95% confidence interval for precision with a cluster bootstrap that
resamples the four services with replacement.

Recall is 1.0 by construction here (no false negative in a canary-scoped
oracle), so its cluster interval is degenerate and is reported as such rather
than bootstrapped.

Caveat: four clusters is very few. The percentile interval is approximate and
tends to under-cover (be optimistically narrow); it is reported as an
order-of-magnitude bound, not a precise one.

Run: ``python scripts/cluster_ci.py``  ->  writes ``data/authz/cluster_ci.json``.
"""

from __future__ import annotations

import json
import random
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from authz import analyze as A  # noqa: E402

SEED = 20260101
ITERATIONS = 20000
OUT = ROOT / "data" / "authz" / "cluster_ci.json"


def per_service_counts() -> dict[str, dict[str, int]]:
    """Per-service TP/FP/FN for the confirmed matrix, using analyze.py scoring."""
    rows = A.load()
    benign = A._benign_ops()
    v0 = {r["app"]: r for r in rows if r["set"] == "v0" and r.get("status") == "ok"}
    ok = [r for r in rows if r.get("status") == "ok"]
    for r in rows:
        r["_subset"] = A._subset(r, benign)
    counts: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
    for r in ok:
        if A._subset(r, benign) not in ("v0", "mutant_vulnerable", "mutant_benign", "human", "agent"):
            continue
        truth = A.truth_pairs(r, v0.get(r["app"]), benign)
        flags = A.tech_flags(r, "cadvapt")
        c = counts[r["app"]]
        c["tp"] += len(flags & truth)
        c["fp"] += len(flags - truth)
        c["fn"] += len(truth - flags)
    return dict(counts)


def precision(sample: list[str], counts: dict[str, dict[str, int]]) -> float | None:
    tp = sum(counts[a]["tp"] for a in sample)
    fp = sum(counts[a]["fp"] for a in sample)
    return tp / (tp + fp) if tp + fp else None


def bootstrap_ci(counts: dict[str, dict[str, int]]) -> tuple[float, float]:
    apps = sorted(counts)
    rng = random.Random(SEED)
    estimates: list[float] = []
    for _ in range(ITERATIONS):
        sample = [rng.choice(apps) for _ in apps]
        p = precision(sample, counts)
        if p is not None:
            estimates.append(p)
    estimates.sort()
    lo = estimates[int(0.025 * len(estimates))]
    hi = estimates[int(0.975 * len(estimates)) - 1]
    return lo, hi


def main() -> None:
    counts = per_service_counts()
    tp = sum(c["tp"] for c in counts.values())
    fp = sum(c["fp"] for c in counts.values())
    fn = sum(c["fn"] for c in counts.values())
    assert (tp, fp, fn) == (162, 8, 0), f"per-service sum {tp}/{fp}/{fn} != canonical 162/8/0"
    lo, hi = bootstrap_ci(counts)
    result: dict[str, Any] = {
        "method": "cluster bootstrap over the four study services (A1-A4), percentile 95%",
        "seed": SEED,
        "iterations": ITERATIONS,
        "per_app": {
            a: {**counts[a], "precision": counts[a]["tp"] / (counts[a]["tp"] + counts[a]["fp"])}
            for a in sorted(counts)
        },
        "totals": {"tp": tp, "fp": fp, "fn": fn, "precision": tp / (tp + fp), "recall": 1.0},
        "precision_ci95": [round(lo, 4), round(hi, 4)],
        "recall_ci95": "degenerate (FN=0 by canary-scoped construction); not bootstrapped",
        "caveat": "four clusters is very few; the percentile interval is approximate and tends to under-cover.",
    }
    OUT.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
