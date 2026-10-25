from pathlib import Path

from agents.inventory import planned_prompts, summary
from agents.run_transition import _load_yaml_prompts


def test_roadmaps_cover_25_each():
    repo = Path(__file__).resolve().parents[2]
    counts = {}
    for app in ("a1", "a2", "a3", "a4"):
        prompts = _load_yaml_prompts(repo / "roadmaps" / f"{app}.yaml")
        counts[app] = len(prompts)
        assert len(prompts) == 25, counts
    planned = planned_prompts(repo)
    assert len(planned) == 100
    inv = summary(repo)
    assert inv["protocol_target_slots"] == 300
    assert inv["fake"] is False
    assert inv["roadmap_prompts"] == 100
