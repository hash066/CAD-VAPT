from pathlib import Path

from agents.run_transition import _extract_unified_diff, _load_yaml_prompts, agent_prompt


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


def test_extract_nebius_fenced_diff():
    raw = "```diff\n--- a/app/main.py\n+++ b/app/main.py\n@@ -1 +1 @@\n-a\n+b\n```"
    out = _extract_unified_diff(raw)
    assert out.startswith("--- a/app/main.py")
    assert "+b" in out
