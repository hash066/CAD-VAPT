"""Plot A1 experiment CSV into data/runs/figures/ (real rows only; no invented metrics)."""

from __future__ import annotations

import argparse
import csv
import statistics
import sys
from collections import defaultdict
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

FIGURES = _ROOT / "data" / "runs" / "figures"


def _f(value: str) -> float:
    return float(value) if value not in ("", None) else 0.0


def load_rows(csv_path: Path) -> list[dict]:
    with csv_path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def mean_cost_by_strategy(rows: list[dict]) -> list[tuple[str, float]]:
    grouped: dict[str, list[float]] = defaultdict(list)
    for row in rows:
        grouped[row["strategy"]].append(_f(row.get("cost_ratio_vs_b1") or "0"))
    return [(k, statistics.mean(v) if v else 0.0) for k, v in sorted(grouped.items())]


def t1_hits(rows: list[dict]) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for row in rows:
        if str(row.get("transition")) != "1":
            continue
        hit = str(row.get("introduced_detected", "")).lower() in {"true", "1", "yes"}
        out.append((row["strategy"], "HIT" if hit else "MISS"))
    return out


def write_cost_markdown(costs: list[tuple[str, float]], path: Path) -> None:
    lines = [
        "# A1 mean cost_ratio vs B1",
        "",
        "Source: `data/runs/a1_experiment.csv` (executed pytest experiment; not synthetic).",
        "",
        "| strategy | mean cost_ratio_vs_b1 |",
        "|----------|------------------------|",
    ]
    for strategy, value in costs:
        lines.append(f"| {strategy} | {value:.4f} |")
    lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


def write_t1_markdown(hits: list[tuple[str, str]], path: Path) -> None:
    lines = [
        "# T1 hit/miss",
        "",
        "Ground truth: T1 NATURAL_REGRESSION (IDOR). CAD-A MISS is because `test_idor` does not import `main.py`.",
        "",
        "| strategy | T1 |",
        "|----------|----|",
    ]
    for strategy, result in hits:
        lines.append(f"| {strategy} | {result} |")
    lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


def try_matplotlib_cost(costs: list[tuple[str, float]], png: Path) -> Path | None:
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
    ax.set_title("A1 selector cost vs B1 (from a1_experiment.csv)")
    fig.tight_layout()
    png.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(png)
    plt.close(fig)
    return png


def try_matplotlib_t1(hits: list[tuple[str, str]], png: Path) -> Path | None:
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt  # type: ignore
    except Exception:
        return None
    fig, ax = plt.subplots(figsize=(6, 2.8))
    ax.axis("off")
    table = ax.table(
        cellText=[[s, r] for s, r in hits],
        colLabels=["strategy", "T1"],
        loc="center",
        cellLoc="center",
    )
    table.scale(1, 1.4)
    ax.set_title("T1 IDOR hit/miss (from a1_experiment.csv)")
    fig.tight_layout()
    png.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(png, bbox_inches="tight")
    plt.close(fig)
    return png


def write_figures(csv_path: Path | None = None, figures_dir: Path | None = None) -> dict[str, Path | None]:
    csv_path = csv_path or (_ROOT / "data" / "runs" / "a1_experiment.csv")
    figures_dir = figures_dir or FIGURES
    figures_dir.mkdir(parents=True, exist_ok=True)
    rows = load_rows(csv_path)
    costs = mean_cost_by_strategy(rows)
    hits = t1_hits(rows)
    cost_md = figures_dir / "cost_ratio.md"
    t1_md = figures_dir / "t1_hit_miss.md"
    write_cost_markdown(costs, cost_md)
    write_t1_markdown(hits, t1_md)
    cost_png = try_matplotlib_cost(costs, figures_dir / "cost_ratio.png")
    t1_png = try_matplotlib_t1(hits, figures_dir / "t1_hit_miss.png")
    return {
        "cost_ratio.md": cost_md,
        "t1_hit_miss.md": t1_md,
        "cost_ratio.png": cost_png,
        "t1_hit_miss.png": t1_png,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Write A1 figures from a1_experiment.csv.")
    parser.add_argument("--csv", type=Path, default=_ROOT / "data" / "runs" / "a1_experiment.csv")
    parser.add_argument("--out-dir", type=Path, default=FIGURES)
    args = parser.parse_args()
    written = write_figures(args.csv, args.out_dir)
    for name, path in written.items():
        if path is None:
            print(f"skipped {name} (matplotlib not installed)")
        else:
            print(f"wrote {path}")


if __name__ == "__main__":
    main()
