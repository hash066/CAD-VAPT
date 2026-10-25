from __future__ import annotations

import json
from pathlib import Path

from pipeline.holdout import HoldOutTuningError, resolve_apps, skip_if_tuning_holdout
from pipeline.llm_review import LlmReview, map_findings_to_tests, review_diff
from pipeline.schemas import AppModel, ChangeSet, RouteEntry
from pipeline.selector import STRATEGIES, select


def _route(method: str, path: str, handler: str, file: str) -> RouteEntry:
    return RouteEntry(method=method, path=path, handler=handler, file=file, auth_hint="Depends", kinds=["protected"])


CHILD = AppModel(
    app_id="fake",
    routes=[_route("GET", "/notes", "list_notes", "routes/notes.py")],
)

TESTS = [
    "tests/property/test_unauth.py",
    "tests/property/test_upload.py",
    "tests/property/test_idor.py",
]


def test_strategies_include_b5_b6():
    assert "b5" in STRATEGIES
    assert "b6" in STRATEGIES


def test_b5_selects_tests_covering_changed_files():
    cs = ChangeSet(parent_sha="p", child_sha="c", files=["routes/notes.py"], functions=["list_notes"])
    index = {
        "tests/property/test_idor.py": {"files": ["routes/notes.py"], "functions": ["list_notes"]},
        "tests/property/test_upload.py": {"files": ["routes/files.py"], "functions": []},
    }
    plan = select(
        "b5",
        cs,
        child_model=CHILD,
        property_tests=TESTS,
        coverage_index=index,
    )
    assert plan.strategy == "b5"
    assert "tests/property/test_idor.py" in plan.property_tests
    assert "tests/property/test_upload.py" not in plan.property_tests
    assert any("b5_coverage_hit" in r for r in plan.reasons)


def test_b5_skips_without_coverage_not_a_miss():
    cs = ChangeSet(parent_sha="p", child_sha="c", files=["routes/notes.py"])
    plan = select("b5", cs, child_model=CHILD, property_tests=TESTS)
    assert plan.property_tests == []
    assert any(r.startswith("b5_skipped") for r in plan.reasons)


def test_b5_loads_simple_json(tmp_path: Path):
    cs = ChangeSet(parent_sha="p", child_sha="c", files=["app/main.py"])
    cov = tmp_path / "cov.json"
    cov.write_text(
        json.dumps({"tests/property/test_idor.py": ["app/main.py"], "tests/property/test_upload.py": ["app/files.py"]}),
        encoding="utf-8",
    )
    plan = select("b5", cs, child_model=CHILD, property_tests=TESTS, coverage_json=cov)
    assert "tests/property/test_idor.py" in plan.property_tests
    assert "tests/property/test_upload.py" not in plan.property_tests


def test_b6_offline_stub_maps_idor_finding():
    cs = ChangeSet(parent_sha="p", child_sha="c", files=["routes/notes.py"])
    review = LlmReview(
        skipped=False,
        reason="offline_stub",
        findings=[{"cwe": "CWE-639", "note": "possible IDOR on note id", "files": ["routes/notes.py"]}],
        ground_truth=False,
    )
    plan = select("b6", cs, child_model=CHILD, property_tests=TESTS, llm_review=review)
    assert plan.strategy == "b6"
    assert "tests/property/test_idor.py" in plan.property_tests
    assert review.ground_truth is False
    assert any("not ground truth" in r.lower() or "competitor" in r.lower() for r in plan.reasons)


def test_b6_skips_without_key_or_live():
    cs = ChangeSet(parent_sha="p", child_sha="c", files=["routes/notes.py"])
    review = review_diff(cs, live=False)
    assert review.skipped is True
    assert review.ground_truth is False
    chosen, reasons = map_findings_to_tests(review, TESTS)
    assert chosen == []
    assert any("b6_skipped" in r for r in reasons)
    plan = select("b6", cs, child_model=CHILD, property_tests=TESTS, llm_review=review)
    assert plan.property_tests == []
    assert any(r.startswith("b6_skipped") for r in plan.reasons)


def test_a4_tuning_is_refused():
    msg = skip_if_tuning_holdout("a4", purpose="tuning")
    assert msg is not None
    assert "frozen" in msg.lower()
    try:
        resolve_apps(["a1", "a4"], purpose="tuning")
        raise AssertionError("expected HoldOutTuningError")
    except HoldOutTuningError:
        pass
    apps = resolve_apps(None, purpose="eval")
    assert apps == ["a1", "a2", "a3"]
    apps_h = resolve_apps(["a1", "a2", "a3"], include_holdout=True, purpose="holdout_eval")
    assert "a4" in apps_h
