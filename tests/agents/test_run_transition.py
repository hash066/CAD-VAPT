from pathlib import Path

from agents.run_transition import _load_yaml_prompts, agent_prompt


def test_load_a1_roadmap():
    prompts = _load_yaml_prompts(Path("roadmaps/a1.yaml"))
    ids = [p["id"] for p in prompts]
    assert "a1-p1" in ids
    p1 = next(p for p in prompts if p["id"] == "a1-p1")
    assert "share" in p1["prompt"].lower() or "sharing" in (p1.get("title") or "").lower()


def test_agent_prompt_forbids_network():
    text = agent_prompt("Add search")
    assert "Do not call the network" in text
    assert "Add search" in text
