"""Paper-style tables and figures from real *_experiment.csv only (no invented rows)."""

from __future__ import annotations

import argparse
import sys
from collections import defaultdict
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from pipeline.experiment import KNOWN_APPS, discover_patches, fixture_dir, skip_reason_for
from pipeline.metrics import (
    attach_sidecar_labels,
    cluster_note,
    load_experiment_csvs,
    per_strategy_stats,
    render_metrics_markdown,
)

FIGURES = _ROOT / "data" / "runs" / "figures"


def _truthy(value: str | None) -> bool:
    return str(value or "").lower() in {"true", "1", "yes"}


def dataset_rows(repo: Path, csv_rows: list[dict]) -> list[dict]:
    by_app: dict[str, set[int]] = defaultdict(set)
    origin_by_app: dict[str, set[str]] = defaultdict(set)
    for row in csv_rows:
        app = row.get("app") or "?"
        try:
            by_app[app].add(int(float(row.get("transition") or "0")))
        except ValueError:
            continue
        origin_by_app[app].add(row.get("origin") or "synthetic_human_patch")
    table: list[dict] = []
    for app in KNOWN_APPS:
        patches = discover_patches(fixture_dir(repo, app))
        skip = skip_reason_for(repo, app)
        ran = app in by_app
        table.append(
            {
                "app": app,
                "fixture_patches": len(patches),
                "transitions_in_csv": len(by_app.get(app, set())),
                "origin": ", ".join(sorted(origin_by_app.get(app, []))) or ("—" if skip else "synthetic_human_patch"),
                "status": "ran" if ran else (skip or "no CSV"),
            }
        )
    return table


def t1_style_misses(rows: list[dict]) -> list[tuple[str, str, str, str]]:
    """First NATURAL_REGRESSION transition per app (T1-style), HIT/MISS per strategy."""
    first_nr: dict[str, int] = {}
    for row in rows:
        if not row.get("_natural_regression"):
            continue
        app = row.get("app") or "?"
        n = int(float(row.get("transition") or "0"))
        first_nr[app] = min(n, first_nr.get(app, n))
    out: list[tuple[str, str, str, str]] = []
    for row in rows:
        app = row.get("app") or "?"
        n = int(float(row.get("transition") or "0"))
        if app not in first_nr or n != first_nr[app]:
            continue
        hit = "HIT" if _truthy(row.get("introduced_detected")) else "MISS"
        out.append((app, str(n), row["strategy"], hit))
    return out


def write_cost_figure(stats: dict[str, dict], figures_dir: Path) -> Path | None:
    lines = [
        "# Mean cost_ratio vs B1 (all executed transitions)",
        "",
        "Source: `data/runs/*_experiment.csv` (pytest experiment; origin=synthetic_human_patch).",
        "",
        "| strategy | mean cost_ratio_vs_b1 | n_rows |",
        "|----------|------------------------|--------|",
    ]
    costs: list[tuple[str, float]] = []
    for strategy in sorted(stats):
        value = stats[strategy]["mean_cost_ratio_vs_b1"]
        costs.append((strategy, value))
        lines.append(f"| {strategy} | {value:.4f} | {stats[strategy]['n_rows']} |")
    lines.append("")
    md = figures_dir / "cost_ratio.md"
    figures_dir.mkdir(parents=True, exist_ok=True)
    md.write_text("\n".join(lines), encoding="utf-8")
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt  # type: ignore
    except Exception:
        return None
    labels = [c[0] for c in costs]
    values = [c[1] for c in costs]
    fig, ax = plt.subplots(figsize=(7, 3.5))
    ax.bar(labels, values, color="#3b6ea5")
    ax.set_ylabel("mean cost_ratio_vs_b1")
    ax.set_title("Selector cost vs B1 (real experiment CSVs)")
    fig.tight_layout()
    png = figures_dir / "cost_ratio.png"
    fig.savefig(png)
    plt.close(fig)
    return png


def write_t1_figure(misses: list[tuple[str, str, str, str]], figures_dir: Path) -> Path | None:
    lines = [
        "# T1-style hit/miss (first NATURAL_REGRESSION per app)",
        "",
        "Source: experiment CSVs joined to sidecar YAML. CAD-A MISS on A1 is file-import scoping.",
        "",
        "| app | transition | strategy | result |",
        "|-----|------------|----------|--------|",
    ]
    for app, n, strategy, hit in misses:
        lines.append(f"| {app} | {n} | {strategy} | {hit} |")
    lines.append("")
    md = figures_dir / "t1_hit_miss.md"
    figures_dir.mkdir(parents=True, exist_ok=True)
    md.write_text("\n".join(lines), encoding="utf-8")
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt  # type: ignore
    except Exception:
        return None
    fig, ax = plt.subplots(figsize=(7, 3.2))
    ax.axis("off")
    table = ax.table(
        cellText=[[a, n, s, h] for a, n, s, h in misses],
        colLabels=["app", "transition", "strategy", "T1-style"],
        loc="center",
        cellLoc="center",
    )
    table.scale(1, 1.3)
    ax.set_title("First NATURAL_REGRESSION hit/miss (from experiment CSVs)")
    fig.tight_layout()
    png = figures_dir / "t1_hit_miss.png"
    fig.savefig(png, bbox_inches="tight")
    plt.close(fig)
    return png


def render_paper_tables(repo: Path, rows: list[dict]) -> str:
    dataset = dataset_rows(repo, rows)
    stats = per_strategy_stats(rows)
    misses = t1_style_misses(rows)
    apps = sorted({r.get("app") or "?" for r in rows})
    lines = [
        "# Paper tables (executed pytest CSVs only)",
        "",
        "Origin of every CSV row: **synthetic_human_patch**. This evaluates **selectors**, "
        "not RQ1 agent-drift rates. Figures in `data/runs/figures/` are from the same CSVs.",
        "",
        f"{cluster_note(apps)}",
        "",
        "## Dataset",
        "",
        "| app | fixture patches | transitions in CSV | origin | status |",
        "|-----|-----------------|--------------------|--------|--------|",
    ]
    for item in dataset:
        lines.append(
            f"| {item['app']} | {item['fixture_patches']} | {item['transitions_in_csv']} | "
            f"{item['origin']} | {item['status']} |"
        )
    lines.extend(
        [
            "",
            "## Main comparison",
            "",
        ]
    )
    # Reuse metrics table body (includes honesty).
    metrics_md = render_metrics_markdown(rows, repo)
    # Drop the H1 title from the nested metrics dump; keep from "## Honesty".
    keep = metrics_md.split("## Honesty", 1)
    if len(keep) == 2:
        lines.append("## Honesty")
        lines.append(keep[1].rstrip())
    else:
        lines.append(metrics_md)
    lines.extend(
        [
            "",
            "## T1-style misses",
            "",
            "First sidecar-labelled NATURAL_REGRESSION transition on each app that actually ran.",
            "",
            "| app | transition | strategy | result |",
            "|-----|------------|----------|--------|",
        ]
    )
    if not misses:
        lines.append("| — | — | — | no NATURAL_REGRESSION rows in CSVs |")
    else:
        for app, n, strategy, hit in misses:
            lines.append(f"| {app} | {n} | {strategy} | {hit} |")
    lines.extend(
        [
            "",
            "## What these tables are not",
            "",
            "- Not 100–300 **agent** transitions.",
            "- Not live DAST (ZAP skipped unless a skip JSON says otherwise).",
            "- Not AI-agent trajectories.",
            "",
        ]
    )
    return "\n".join(lines)


def write_paper_tables(
    repo: Path | None = None,
    *,
    out_md: Path | None = None,
    figures_dir: Path | None = None,
) -> Path:
    repo = (repo or _ROOT).resolve()
    runs = repo / "data" / "runs"
    out_md = out_md or (runs / "paper_tables.md")
    figures_dir = figures_dir or (runs / "figures")
    rows = attach_sidecar_labels(load_experiment_csvs(runs), repo)
    text = render_paper_tables(repo, rows)
    out_md.parent.mkdir(parents=True, exist_ok=True)
    out_md.write_text(text, encoding="utf-8")
    stats = per_strategy_stats(rows)
    write_cost_figure(stats, figures_dir)
    write_t1_figure(t1_style_misses(rows), figures_dir)
    return out_md


def main() -> None:
    parser = argparse.ArgumentParser(description="Write paper_tables.md from real experiment CSVs.")
    parser.add_argument("--repo", type=Path, default=_ROOT)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()
    path = write_paper_tables(args.repo.resolve(), out_md=args.out)
    print(f"wrote {path}")


if __name__ == "__main__":
    main()
