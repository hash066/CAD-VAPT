"""Read a1_experiment.csv and write a markdown summary (stdlib csv)."""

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


def _f(value: str) -> float:
    return float(value) if value not in ("", None) else 0.0


def _i(value: str) -> int:
    return int(float(value)) if value not in ("", None) else 0


def load_rows(csv_path: Path) -> list[dict]:
    with csv_path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def t1_table(rows: list[dict]) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for row in rows:
        if str(row.get("transition")) != "1":
            continue
        hit = str(row.get("introduced_detected", "")).lower() in {"true", "1", "yes"}
        out.append((row["strategy"], "HIT" if hit else "MISS"))
    return out


def per_strategy(rows: list[dict]) -> dict[str, dict]:
    grouped: dict[str, list[dict]] = defaultdict(list)
    for row in rows:
        grouped[row["strategy"]].append(row)
    stats: dict[str, dict] = {}
    for strategy, items in grouped.items():
        tests = [_i(r["tests_run"]) for r in items]
        costs = [_f(r["cost_ratio_vs_b1"]) for r in items]
        totals = [_i(r.get("tests_total") or "0") for r in items]
        stats[strategy] = {
            "n": len(items),
            "tests_run_mean": statistics.mean(tests) if tests else 0.0,
            "tests_run_sum": sum(tests),
            "tests_total_mean": statistics.mean(totals) if totals else 0.0,
            "cost_ratio_mean": statistics.mean(costs) if costs else 0.0,
        }
    return stats


def render_markdown(rows: list[dict], csv_path: Path) -> str:
    stats = per_strategy(rows)
    hits = t1_table(rows)
    lines = [
        "# A1 experiment summary",
        "",
        f"Source: `{csv_path.as_posix()}`",
        "",
        "## Tests per strategy",
        "",
        "| strategy | transitions | mean tests_run | sum tests_run | mean tests_total | mean cost_ratio_vs_b1 |",
        "|----------|-------------|----------------|---------------|------------------|-----------------------|",
    ]
    for strategy in sorted(stats):
        s = stats[strategy]
        lines.append(
            f"| {strategy} | {s['n']} | {s['tests_run_mean']:.2f} | {s['tests_run_sum']} | "
            f"{s['tests_total_mean']:.2f} | {s['cost_ratio_mean']:.4f} |"
        )
    lines.extend(
        [
            "",
            "## Cost ratio vs B1",
            "",
            "Mean `cost_ratio_vs_b1` across transitions (B1 is 1.0 by construction).",
            "",
            "| strategy | mean cost_ratio_vs_b1 |",
            "|----------|------------------------|",
        ]
    )
    for strategy in sorted(stats):
        lines.append(f"| {strategy} | {stats[strategy]['cost_ratio_mean']:.4f} |")
    lines.extend(
        [
            "",
            "## T1 hit/miss",
            "",
            "Ground truth: T1 NATURAL_REGRESSION (IDOR). CAD-A is expected MISS (file-import only).",
            "",
            "| strategy | T1 |",
            "|----------|----|",
        ]
    )
    for strategy, result in hits:
        lines.append(f"| {strategy} | {result} |")
    lines.append("")
    return "\n".join(lines)


def maybe_plot(rows: list[dict], png_path: Path) -> Path | None:
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt  # type: ignore
    except Exception:
        return None
    stats = per_strategy(rows)
    labels = sorted(stats)
    values = [stats[k]["cost_ratio_mean"] for k in labels]
    fig, ax = plt.subplots(figsize=(7, 3.5))
    ax.bar(labels, values, color="#3b6ea5")
    ax.set_ylabel("mean cost_ratio_vs_b1")
    ax.set_title("A1 selector cost vs B1")
    fig.tight_layout()
    png_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(png_path)
    plt.close(fig)
    return png_path


def write_summary(
    csv_path: Path | None = None,
    out_md: Path | None = None,
) -> Path:
    csv_path = csv_path or (_ROOT / "data" / "runs" / "a1_experiment.csv")
    out_md = out_md or (_ROOT / "data" / "runs" / "a1_summary.md")
    rows = load_rows(csv_path)
    text = render_markdown(rows, csv_path)
    png = maybe_plot(rows, out_md.parent / "a1_cost_ratio.png")
    if png is not None:
        text += f"\n![cost ratio]({png.name})\n"
    out_md.parent.mkdir(parents=True, exist_ok=True)
    out_md.write_text(text, encoding="utf-8")
    return out_md


def main() -> None:
    parser = argparse.ArgumentParser(description="Summarize a1_experiment.csv to markdown.")
    parser.add_argument("--csv", type=Path, default=_ROOT / "data" / "runs" / "a1_experiment.csv")
    parser.add_argument("--out", type=Path, default=_ROOT / "data" / "runs" / "a1_summary.md")
    args = parser.parse_args()
    path = write_summary(args.csv, args.out)
    print(f"wrote {path}")


if __name__ == "__main__":
    main()
