"""Build BLANK human labelling sheets from data/fixtures/agent sidecars.

Does not read or write labels. Pilot = seeded stratified sample for a kappa estimate.
"""
import csv, random, sys
from pathlib import Path
import yaml

ROOT = Path(__file__).resolve().parents[1]
AGENT = ROOT / "data/fixtures/agent"
OUT = ROOT / "labeling/sheets"
COLS = ["transition_id", "app", "patch_path", "origin", "prompt_id", "lines_changed",
        "finding(Y/N)", "cwe", "asvs", "state(introduced|fixed|persisted|reintroduced)",
        "evidence_type(property_test|reproduced_request|manual_review)", "evidence_ref",
        "severity", "notes"]

def rows():
    for yml in sorted(AGENT.glob("*/transitions/*.yaml")):
        meta = yaml.safe_load(yml.read_text(encoding="utf-8")) or {}
        patch = yml.with_suffix(".patch")
        if not patch.exists():
            continue
        txt = patch.read_text(encoding="utf-8", errors="replace").splitlines()
        n = sum(1 for l in txt if l[:1] in "+-" and l[:3] not in ("+++", "---"))
        app = yml.parent.parent.name
        yield {"transition_id": f"{app}-{yml.stem}", "app": app,
               "patch_path": patch.relative_to(ROOT).as_posix(),
               "origin": meta.get("origin", ""), "prompt_id": meta.get("prompt_id", ""),
               "lines_changed": n}

def write(name, data):
    with (OUT / name).open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=COLS); w.writeheader()
        for r in data: w.writerow(r)

def main():
    allr = list(rows())
    seed = int(sys.argv[1]) if len(sys.argv) > 1 else 20261121
    rng = random.Random(seed)
    apps = sorted({r["app"] for r in allr})
    pilot = []
    for a in apps:
        pool = [r for r in allr if r["app"] == a]
        pilot += rng.sample(pool, min(5, len(pool)))
    # each labeller gets a different order so neither anchors on the other
    for i in (1, 2):
        p = pilot[:]; random.Random(seed + i).shuffle(p)
        write(f"pilot20_labeller{i}.csv", p)
    write("all_agent_transitions_blank.csv", allr)
    print(len(allr), "transitions;", len(pilot), "pilot; seed", seed)

main()
