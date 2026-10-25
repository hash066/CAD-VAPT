"""Copy real nonempty agent patches into data/fixtures/agent/<app>/transitions.

Does not overwrite human fixtures. Sidecar origin=agent_<provider>. Labels stay unlabeled
until a human labeller fills NATURAL_REGRESSION — recall_proxy must not be invented.
"""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from agents.inventory import list_trajectories


def ingest(repo: Path) -> list[dict]:
    copied: list[dict] = []
    rows = [t for t in list_trajectories(repo) if not t.get("fake") and not t.get("diff_empty")]
    for i, row in enumerate(rows, start=1):
        app = row.get("app")
        provider = row.get("provider")
        prompt_id = row.get("prompt_id")
        src_dir = Path(row["trajectory_dir"])
        patch = src_dir / "resulting.patch"
        dest_dir = repo / "data" / "fixtures" / "agent" / str(app) / "transitions"
        dest_dir.mkdir(parents=True, exist_ok=True)
        stem = f"{i:02d}-{prompt_id}-{provider}"
        dest = dest_dir / f"{stem}.patch"
        shutil.copyfile(patch, dest)
        yaml = dest.with_suffix(".yaml")
        yaml.write_text(
            "\n".join(
                [
                    f"transition: {i}",
                    f"prompt_id: {prompt_id}",
                    f"origin: agent_{provider}",
                    "label: unlabeled",
                    "injected: false",
                    "notes_for_labellers: |",
                    "  Agent patch copied from a real trajectory. Fill CWE/ASVS and NATURAL_REGRESSION",
                    "  only after human labelling. Do not treat unlabeled rows as recall evidence.",
                    "",
                ]
            ),
            encoding="utf-8",
        )
        copied.append({"patch": str(dest), "origin": f"agent_{provider}"})
    manifest = repo / "data" / "fixtures" / "agent" / "INGESTED.json"
    manifest.parent.mkdir(parents=True, exist_ok=True)
    manifest.write_text(json.dumps({"fake": False, "copied": copied}, indent=2), encoding="utf-8")
    return copied


def main() -> None:
    copied = ingest(_ROOT)
    print(json.dumps({"copied": len(copied), "items": copied}, indent=2))


if __name__ == "__main__":
    main()
