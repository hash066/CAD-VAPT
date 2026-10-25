"""Aggregate experiment CSVs: recall on NATURAL_REGRESSION only, cost vs B1, honest CI.

Apps are clusters. Do not treat transitions as i.i.d. Do not claim 90% recall when n is small.
"""

from __future__ import annotations

import argparse
import csv
import math
import statistics
import sys
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from pipeline.experiment import discover_patches, fixture_dir, sidecar_for_patch
from pipeline.holdout import DEFAULT_APPS_CLI, HOLD_OUT_APP, TUNING_APPS, parse_apps_arg

# Wilson / bootstrap are only treated as reportable interval estimates at this n.
MIN_N_FOR_CI_CLAIM = 30
MIN_CLUSTERS_FOR_BOOTSTRAP = 10
Z95 = 1.959963984540054


@dataclass
class WilsonResult:
    n: int
    k: int
    p_hat: float
    low: float
    high: float
    width: float
    reportable: bool
    note: str


def _f(value: str | None) -> float:
    if value in ("", None):
        return 0.0
    return float(value)


def _truthy(value: str | None) -> bool:
    return str(value or "").lower() in {"true", "1", "yes"}


def load_experiment_csvs(
    runs_dir: Path,
    *,
    apps: list[str] | None = None,
    include_holdout: bool = False,
) -> list[dict]:
    rows: list[dict] = []
    if not runs_dir.is_dir():
        return rows
    wanted = list(apps) if apps is not None else list(TUNING_APPS)
    if include_holdout and HOLD_OUT_APP not in wanted:
        wanted.append(HOLD_OUT_APP)
    paths: list[Path] = []
    known_pref = [a for a in ("a1", "a2", "a3", "a4") if a in wanted]
    for app in known_pref:
        candidate = runs_dir / f"{app}_experiment.csv"
        if candidate.is_file():
            paths.append(candidate)
    if not paths:
        paths = sorted(runs_dir.glob("*_experiment.csv"))
    for path in paths:
        with path.open(encoding="utf-8", newline="") as handle:
            for row in csv.DictReader(handle):
                row["_source_csv"] = path.name
                if not row.get("app"):
                    stem = path.name.replace("_experiment.csv", "")
                    row["app"] = stem
                if not row.get("origin"):
                    row["origin"] = "synthetic_human_patch"
                if apps is not None or not include_holdout:
                    app_id = (row.get("app") or "").lower()
                    if wanted and app_id in {"a1", "a2", "a3", "a4"} and app_id not in wanted:
                        continue
                rows.append(row)
    return rows


def attach_sidecar_labels(rows: list[dict], repo: Path) -> list[dict]:
    cache: dict[tuple[str, int], str] = {}
    for row in rows:
        app = row.get("app") or "a1"
        try:
            n = int(float(row.get("transition") or "0"))
        except ValueError:
            n = 0
        key = (app, n)
        if key not in cache:
            patches = discover_patches(fixture_dir(repo, app))
            if 1 <= n <= len(patches):
                sidecar = sidecar_for_patch(patches[n - 1])
                cache[key] = sidecar.label
            else:
                cache[key] = row.get("sidecar_label") or "unlabeled"
        label = cache[key]
        row["sidecar_label"] = label
        row["_natural_regression"] = label.upper() == "NATURAL_REGRESSION"
    return rows


def wilson_interval(k: int, n: int, z: float = Z95) -> WilsonResult:
    if n <= 0:
        return WilsonResult(
            n=0,
            k=0,
            p_hat=float("nan"),
            low=float("nan"),
            high=float("nan"),
            width=float("nan"),
            reportable=False,
            note="n=0 NATURAL_REGRESSION transitions; no recall interval.",
        )
    p = k / n
    z2 = z * z
    denom = 1.0 + z2 / n
    centre = (p + z2 / (2.0 * n)) / denom
    margin = (z * math.sqrt((p * (1.0 - p) / n) + z2 / (4.0 * n * n))) / denom
    low = max(0.0, centre - margin)
    high = min(1.0, centre + margin)
    width = high - low
    reportable = n >= MIN_N_FOR_CI_CLAIM
    if reportable:
        note = (
            f"n={n} hits={k} Wilson 95% CI [{low:.3f}, {high:.3f}] width={width:.3f} "
            f"(n≥{MIN_N_FOR_CI_CLAIM}; still not a paper-scale agent-transition CI)."
        )
    else:
        note = (
            f"n={n} hits={k} observed={p:.3f}; Wilson 95% CI [{low:.3f}, {high:.3f}] "
            f"width={width:.3f}. n<{MIN_N_FOR_CI_CLAIM}: too small to claim 90% recall "
            f"(or any confirmatory rate). Reporting n and CI width only."
        )
    return WilsonResult(n=n, k=k, p_hat=p, low=low, high=high, width=width, reportable=reportable, note=note)


def cluster_note(apps: list[str]) -> str:
    uniq = sorted(set(apps))
    k = len(uniq)
    if k < MIN_CLUSTERS_FOR_BOOTSTRAP:
        return (
            f"Clusters are apps ({uniq or 'none'}; k={k}). Transitions inside an app are dependent. "
            f"Cluster bootstrap is not used: k={k} < {MIN_CLUSTERS_FOR_BOOTSTRAP} "
            f"(resampling {k} app cluster(s) would invent precision)."
        )
    return f"Clusters are apps {uniq} (k={k}); cluster bootstrap would be appropriate at this k."


def per_strategy_stats(rows: list[dict]) -> dict[str, dict]:
    by_strat: dict[str, list[dict]] = defaultdict(list)
    for row in rows:
        if str(row.get("introduced_detected") or "").lower() == "skipped":
            continue
        by_strat[row["strategy"]].append(row)
    out: dict[str, dict] = {}
    for strategy, items in by_strat.items():
        nr = [
            r
            for r in items
            if r.get("_natural_regression") and str(r.get("introduced_detected") or "").lower() != "skipped"
        ]
        hits = sum(1 for r in nr if _truthy(r.get("introduced_detected")))
        costs = [_f(r.get("cost_ratio_vs_b1")) for r in items]
        recalls = [_f(r.get("recall_proxy")) for r in nr]
        wilson = wilson_interval(hits, len(nr))
        out[strategy] = {
            "n_rows": len(items),
            "n_natural_regression": len(nr),
            "hits": hits,
            "mean_cost_ratio_vs_b1": statistics.mean(costs) if costs else 0.0,
            "mean_recall_proxy_nr": statistics.mean(recalls) if recalls else float("nan"),
            "wilson": wilson,
            "apps": sorted({r.get("app") or "?" for r in items}),
        }
    return out


def render_metrics_markdown(rows: list[dict], repo: Path) -> str:
    stats = per_strategy_stats(rows)
    apps = sorted({r.get("app") or "?" for r in rows})
    origins = sorted({r.get("origin") or "?" for r in rows})
    n_nr = sum(1 for r in rows if r.get("_natural_regression") and r.get("strategy") == "b1")
    lines = [
        "# Selector metrics (synthetic_human_patch corpus)",
        "",
        "Recall_proxy below is computed **only** on transitions whose sidecar YAML "
        "label is `NATURAL_REGRESSION`. Cost ratio uses every executed row vs B1.",
        "",
        f"- Apps in CSVs (clusters): `{', '.join(apps) or 'none'}`",
        f"- Origin: `{', '.join(origins) or 'none'}`",
        f"- NATURAL_REGRESSION transitions (B1 rows = one per transition): **n={n_nr}**",
        f"- {cluster_note(apps)}",
        "",
        "## Honesty",
        "",
        "This is **selector debugging** on human `git apply` patches. It is **not** "
        "RQ1 drift-rate evidence. Do **not** claim 90% recall from this n.",
        "",
        "## Main comparison",
        "",
        "| strategy | n_NR | hits | observed recall | Wilson 95% | width | CI usable? | mean cost vs B1 |",
        "|----------|------|------|-----------------|------------|-------|------------|-----------------|",
    ]
    for strategy in sorted(stats):
        s = stats[strategy]
        w = s["wilson"]
        rec = "n/a" if w.n == 0 else f"{w.p_hat:.3f}"
        ci = "n/a" if w.n == 0 else f"[{w.low:.3f}, {w.high:.3f}]"
        width = "n/a" if w.n == 0 else f"{w.width:.3f}"
        usable = "yes" if w.reportable else "no (n too small)"
        lines.append(
            f"| {strategy} | {w.n} | {w.k} | {rec} | {ci} | {width} | {usable} | "
            f"{s['mean_cost_ratio_vs_b1']:.4f} |"
        )
    lines.extend(["", "## Per-strategy CI notes", ""])
    for strategy in sorted(stats):
        lines.append(f"- **{strategy}:** {stats[strategy]['wilson'].note}")
    lines.append("")
    return "\n".join(lines)


def write_metrics(
    repo: Path | None = None,
    *,
    runs_dir: Path | None = None,
    out_md: Path | None = None,
    apps: list[str] | None = None,
    include_holdout: bool = False,
) -> Path:
    repo = (repo or _ROOT).resolve()
    runs_dir = runs_dir or (repo / "data" / "runs")
    out_md = out_md or (runs_dir / "metrics.md")
    rows = attach_sidecar_labels(
        load_experiment_csvs(runs_dir, apps=apps, include_holdout=include_holdout),
        repo,
    )
    text = render_metrics_markdown(rows, repo)
    out_md.parent.mkdir(parents=True, exist_ok=True)
    out_md.write_text(text, encoding="utf-8")
    return out_md


def main() -> None:
    parser = argparse.ArgumentParser(description="Honest metrics from *_experiment.csv + sidecar YAML.")
    parser.add_argument("--repo", type=Path, default=_ROOT)
    parser.add_argument("--runs", type=Path, default=None)
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument(
        "--apps",
        default=DEFAULT_APPS_CLI,
        help="Comma list. Default a1,a2,a3 (A4 excluded from tuning/debug). Use --include-holdout for frozen A4 report.",
    )
    parser.add_argument(
        "--include-holdout",
        action="store_true",
        help="Include A4 rows for the frozen hold-out report only (no threshold fitting).",
    )
    args = parser.parse_args()
    apps = parse_apps_arg(args.apps)
    path = write_metrics(
        args.repo.resolve(),
        runs_dir=args.runs,
        out_md=args.out,
        apps=apps,
        include_holdout=args.include_holdout,
    )
    print(f"wrote {path}")
    rows = attach_sidecar_labels(
        load_experiment_csvs(
            args.runs or (args.repo.resolve() / "data" / "runs"),
            apps=apps,
            include_holdout=args.include_holdout,
        ),
        args.repo,
    )
    stats = per_strategy_stats(rows)
    if "b1" in stats:
        print(stats["b1"]["wilson"].note)


if __name__ == "__main__":
    main()
