"""Compare parent vs child pytest JUnit/JSON summaries → regression/fixed candidates."""

from __future__ import annotations

import argparse
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from pipeline.normaliser import evidence_hash
from pipeline.schemas import Delta, Finding, TestDelta

PASS = {"passed", "pass", "ok", "success"}
FAIL = {"failed", "fail", "error", "failure", "broken"}
SKIP = {"skipped", "skip", "xfail"}


def _norm_outcome(raw: str) -> str:
    value = (raw or "").strip().lower()
    if value in PASS:
        return "passed"
    if value in FAIL:
        return "failed"
    if value in SKIP:
        return "skipped"
    return value or "unknown"


def parse_junit(text: str) -> dict[str, str]:
    root = ET.fromstring(text)
    outcomes: dict[str, str] = {}
    for case in root.iter("testcase"):
        classname = case.attrib.get("classname") or ""
        name = case.attrib.get("name") or ""
        nodeid = case.attrib.get("file") or ""
        if classname and name:
            nodeid = f"{classname}::{name}" if "::" not in name else f"{classname}::{name}"
            if classname:
                # pytest junit: classname is dotted module, name is test function
                fileish = classname.replace(".", "/")
                nodeid = f"{fileish}.py::{name}"
        elif name:
            nodeid = name
        if case.find("skipped") is not None:
            outcomes[nodeid] = "skipped"
        elif case.find("failure") is not None or case.find("error") is not None:
            outcomes[nodeid] = "failed"
        else:
            outcomes[nodeid] = "passed"
    return outcomes


def parse_json_summary(payload: Any) -> dict[str, str]:
    if isinstance(payload, str):
        payload = json.loads(payload)
    if not isinstance(payload, dict):
        raise ValueError("JSON summary must be an object")
    outcomes: dict[str, str] = {}
    # { "passed": [...], "failed": [...] }
    for key in ("passed", "failed", "skipped", "error", "errors"):
        items = payload.get(key)
        if isinstance(items, list):
            status = "failed" if key in {"error", "errors"} else key.rstrip("s") if key.endswith("s") and key != "passed" else key
            if key == "passed":
                status = "passed"
            if key in {"error", "errors"}:
                status = "failed"
            if key == "skipped":
                status = "skipped"
            for item in items:
                if isinstance(item, str):
                    outcomes[item] = status
                elif isinstance(item, dict):
                    node = item.get("nodeid") or item.get("name") or item.get("id")
                    if node:
                        outcomes[str(node)] = _norm_outcome(str(item.get("outcome") or status))
    # pytest-json-report: {"tests": [{"nodeid": "...", "outcome": "passed"}]}
    tests = payload.get("tests")
    if isinstance(tests, list):
        for item in tests:
            if not isinstance(item, dict):
                continue
            node = item.get("nodeid") or item.get("name")
            if not node:
                continue
            outcomes[str(node)] = _norm_outcome(str(item.get("outcome") or item.get("status") or "unknown"))
    elif isinstance(tests, dict):
        for node, value in tests.items():
            if isinstance(value, str):
                outcomes[str(node)] = _norm_outcome(value)
            elif isinstance(value, dict):
                outcomes[str(node)] = _norm_outcome(str(value.get("outcome") or value.get("status") or "unknown"))
    return outcomes


def load_summary(path: Path) -> dict[str, str]:
    raw = path.read_text(encoding="utf-8")
    stripped = raw.lstrip()
    if stripped.startswith("<"):
        return parse_junit(raw)
    return parse_json_summary(raw)


def compare_outcomes(parent: dict[str, str], child: dict[str, str]) -> TestDelta:
    introduced: list[str] = []
    fixed: list[str] = []
    persisted_fail: list[str] = []
    persisted_pass: list[str] = []
    keys = sorted(set(parent) | set(child))
    for nodeid in keys:
        before = _norm_outcome(parent.get(nodeid, "missing"))
        after = _norm_outcome(child.get(nodeid, "missing"))
        if before == "passed" and after == "failed":
            introduced.append(nodeid)
        elif before == "failed" and after == "passed":
            fixed.append(nodeid)
        elif before == "failed" and after == "failed":
            persisted_fail.append(nodeid)
        elif before == "passed" and after == "passed":
            persisted_pass.append(nodeid)
    return TestDelta(
        introduced=introduced,
        fixed=fixed,
        persisted_fail=persisted_fail,
        persisted_pass=persisted_pass,
    )


def findings_delta_from_tests(delta: TestDelta) -> Delta:
    def as_finding(nodeid: str, extra: str) -> Finding:
        return Finding(
            tool="pytest",
            cwe="CWE-000",
            route=nodeid,
            param=None,
            evidence_hash=evidence_hash("pytest", "CWE-000", nodeid, None, extra),
            severity="high" if extra == "introduced" else "medium",
        )

    return Delta(
        introduced=[as_finding(n, "introduced") for n in delta.introduced],
        fixed=[as_finding(n, "fixed") for n in delta.fixed],
        persisted=[as_finding(n, "persisted") for n in delta.persisted_fail],
        reintroduced=[],
    )


def verify(parent_path: Path, child_path: Path) -> tuple[TestDelta, Delta]:
    parent = load_summary(parent_path)
    child = load_summary(child_path)
    testdelta = compare_outcomes(parent, child)
    return testdelta, findings_delta_from_tests(testdelta)


def main() -> None:
    parser = argparse.ArgumentParser(description="Diff parent/child pytest JUnit or JSON summaries.")
    parser.add_argument("--parent-summary", type=Path, required=True)
    parser.add_argument("--child-summary", type=Path, required=True)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()
    testdelta, findings = verify(args.parent_summary, args.child_summary)
    payload = {
        "test_delta": testdelta.model_dump(),
        "findings_delta": findings.model_dump(),
    }
    text = json.dumps(payload, indent=2)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
    else:
        print(text)


if __name__ == "__main__":
    main()
