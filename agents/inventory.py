"""Count planned roadmap slots vs real trajectory folders. Never invent rows."""

from __future__ import annotations

import json
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from agents.run_transition import APP_REL, ROADMAPS, _load_yaml_prompts

PROVIDERS = ("claude_code", "nebius")
TARGET_SLOTS = 300  # 4 apps × 25 prompts × 3 provider slots in the protocol; we ship 2 providers here.


def list_trajectories(repo: Path) -> list[dict]:
    root = repo / "agents" / "trajectories"
    rows: list[dict] = []
    if not root.is_dir():
        return rows
    for meta in root.rglob("meta.json"):
        try:
            data = json.loads(meta.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
        patch = meta.with_name("resulting.patch")
        diff = patch.read_text(encoding="utf-8") if patch.is_file() else ""
        data["trajectory_dir"] = str(meta.parent)
        data["diff_empty"] = not bool(diff.strip())
        data["fake"] = bool(data.get("fake"))
        rows.append(data)
    return rows


def planned_prompts(repo: Path) -> list[dict]:
    out: list[dict] = []
    for app, rel in ROADMAPS.items():
        path = repo / rel
        if not path.is_file():
            continue
        for prompt in _load_yaml_prompts(path):
            out.append({"app": app, "prompt_id": prompt.get("id"), "title": prompt.get("title")})
    return out


def summary(repo: Path) -> dict:
    planned = planned_prompts(repo)
    traj = [t for t in list_trajectories(repo) if not t.get("fake")]
    real_nonempty = [t for t in traj if not t.get("diff_empty")]
    slots = []
    done_keys = {(t.get("app"), t.get("prompt_id"), t.get("provider")) for t in real_nonempty}
    for item in planned:
        for provider in PROVIDERS:
            key = (item["app"], item["prompt_id"], provider)
            slots.append({**item, "provider": provider, "done": key in done_keys})
    n_done = len(done_keys)
    return {
        "fake": False,
        "roadmap_prompts": len(planned),
        "provider_slots": len(slots),
        "protocol_target_slots": TARGET_SLOTS,
        "real_trajectories": len(traj),
        "real_nonempty_diffs": len(real_nonempty),
        "unique_app_prompt_provider": n_done,
        "paper_scale_pct": round(100.0 * n_done / TARGET_SLOTS, 2),
        "remaining_slots": [
            s for s in slots if not s["done"]
        ][:50],
        "remaining_slot_count": sum(1 for s in slots if not s["done"]),
        "note": (
            "Percent is unique real nonempty (app, prompt, provider) / 300 protocol slots. "
            "Empty diffs and failed providers are not counted. Do not treat this as RQ1 n."
        ),
    }


def main() -> None:
    repo = _ROOT
    payload = summary(repo)
    out = repo / "data" / "runs" / "agent_inventory.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(json.dumps({k: payload[k] for k in payload if k != "remaining_slots"}, indent=2))
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
