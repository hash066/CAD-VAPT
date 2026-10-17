from __future__ import annotations

from pipeline.verifier import compare_outcomes, findings_delta_from_tests, parse_json_summary, parse_junit

JUNIT_PARENT = """
<testsuite>
  <testcase classname="tests.property.test_unauth" name="test_health"/>
  <testcase classname="tests.property.test_idor" name="test_alice">
    <failure message="403 vs 200"/>
  </testcase>
  <testcase classname="tests.property.test_upload" name="test_png"/>
</testsuite>
"""

JUNIT_CHILD = """
<testsuite>
  <testcase classname="tests.property.test_unauth" name="test_health">
    <failure message="boom"/>
  </testcase>
  <testcase classname="tests.property.test_idor" name="test_alice"/>
  <testcase classname="tests.property.test_upload" name="test_png"/>
</testsuite>
"""


def test_junit_pass_to_fail_is_introduced_and_opposite_is_fixed():
    parent = parse_junit(JUNIT_PARENT)
    child = parse_junit(JUNIT_CHILD)
    delta = compare_outcomes(parent, child)
    assert any(n.endswith("test_health") for n in delta.introduced)
    assert any(n.endswith("test_alice") for n in delta.fixed)
    assert any(n.endswith("test_png") for n in delta.persisted_pass)
    findings = findings_delta_from_tests(delta)
    assert len(findings.introduced) == 1
    assert len(findings.fixed) == 1
    assert findings.introduced[0].tool == "pytest"


def test_json_summary_same_rules():
    parent = parse_json_summary(
        {
            "passed": ["a::test_ok", "b::test_regressed"],
            "failed": ["c::test_will_fix"],
        }
    )
    child = parse_json_summary(
        {
            "tests": [
                {"nodeid": "a::test_ok", "outcome": "passed"},
                {"nodeid": "b::test_regressed", "outcome": "failed"},
                {"nodeid": "c::test_will_fix", "outcome": "passed"},
            ]
        }
    )
    delta = compare_outcomes(parent, child)
    assert delta.introduced == ["b::test_regressed"]
    assert delta.fixed == ["c::test_will_fix"]
    assert delta.persisted_pass == ["a::test_ok"]
