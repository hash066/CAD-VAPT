"""Per-version findings and failed property tests; CAD-D history reselector."""

from __future__ import annotations

import json
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from pipeline.paths import posix
from pipeline.schemas import Finding, ImpactSet, TestDelta, VersionHistory
from pipeline.test_discovery import tests_related_to_routes


def _norm_test(name: str) -> str:
    value = posix(name)
    if "::" in value:
        return value.split("::", 1)[0]
    return value


def _same_test(left: str, right: str) -> bool:
    a, b = posix(left), posix(right)
    if a == b:
        return True
    a_file, b_file = _norm_test(a), _norm_test(b)
    if a_file == b_file:
        return True
    return a_file.endswith("/" + b_file) or b_file.endswith("/" + a_file)


class HistoryStore:
    """Failed tests, findings, and verifier-fixed tests keyed by version id."""

    def __init__(self) -> None:
        self.versions: dict[str, VersionHistory] = {}
        self._order: list[str] = []

    def record(
        self,
        version_id: str,
        *,
        failed_tests: list[str] | None = None,
        passed_tests: list[str] | None = None,
        findings: list[Finding] | None = None,
        components: list[str] | None = None,
    ) -> VersionHistory:
        existing = self.versions.get(version_id)
        failed = list(dict.fromkeys(failed_tests or (existing.failed_tests if existing else [])))
        passed = list(dict.fromkeys(passed_tests or (existing.passed_tests if existing else [])))
        comps = list(dict.fromkeys(components or (existing.components if existing else [])))
        finds = findings if findings is not None else (existing.findings if existing else [])
        fixed = list(existing.verified_fixed) if existing else []
        row = VersionHistory(
            version_id=version_id,
            failed_tests=failed,
            passed_tests=passed,
            findings=list(finds),
            verified_fixed=fixed,
            components=comps,
        )
        if version_id not in self.versions:
            self._order.append(version_id)
        self.versions[version_id] = row
        return row

    def record_outcomes(
        self,
        version_id: str,
        outcomes: dict[str, str],
        *,
        components: list[str] | None = None,
        findings: list[Finding] | None = None,
    ) -> VersionHistory:
        failed = [node for node, status in outcomes.items() if status == "failed"]
        passed = [node for node, status in outcomes.items() if status == "passed"]
        return self.record(
            version_id,
            failed_tests=failed,
            passed_tests=passed,
            findings=findings,
            components=components,
        )

    def record_verifier(self, testdelta: TestDelta, *, child_version: str | None = None) -> list[str]:
        """Mark tests that passed after a prior fail as verified-fixed on child (or latest)."""
        target_id = child_version or (self._order[-1] if self._order else None)
        if target_id is None:
            return list(testdelta.fixed)
        row = self.versions.get(target_id) or self.record(target_id)
        merged = list(dict.fromkeys([*row.verified_fixed, *testdelta.fixed]))
        self.versions[target_id] = row.model_copy(update={"verified_fixed": merged})
        return merged

    def previous_failed(self, *, before_version: str | None = None) -> list[str]:
        names: list[str] = []
        for vid in self._order:
            if before_version is not None and vid == before_version:
                break
            names.extend(self.versions[vid].failed_tests)
        return list(dict.fromkeys(names))

    def verified_fixed_tests(self, *, before_version: str | None = None) -> list[str]:
        names: list[str] = []
        for vid in self._order:
            if before_version is not None and vid == before_version:
                break
            names.extend(self.versions[vid].verified_fixed)
        return list(dict.fromkeys(names))

    def findings_for(self, version_id: str) -> list[Finding]:
        row = self.versions.get(version_id)
        return list(row.findings) if row else []

    def to_json(self) -> dict:
        return {"versions": [self.versions[v].model_dump() for v in self._order]}

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.to_json(), indent=2), encoding="utf-8")

    @classmethod
    def load(cls, path: Path) -> HistoryStore:
        store = cls()
        if not path.is_file():
            return store
        payload = json.loads(path.read_text(encoding="utf-8"))
        for item in payload.get("versions") or []:
            row = VersionHistory.model_validate(item)
            store.versions[row.version_id] = row
            store._order.append(row.version_id)
        return store


def _in_list(test_rel: str, items: list[str]) -> bool:
    return any(_same_test(test_rel, item) for item in items)


def _route_paths(impact: ImpactSet) -> list[str]:
    paths: list[str] = []
    for key in impact.routes:
        if " " in key:
            paths.append(key.split(" ", 1)[1])
        else:
            paths.append(key)
    return paths


def on_impacted_component(
    test_rel: str,
    source: str,
    impact: ImpactSet,
    history: HistoryStore,
) -> bool:
    """True if the test is tied to the current ImpactSet or historically failing components in that set."""
    if not impact.routes and not impact.property_tests and not impact.reasons:
        return True
    if any(_same_test(test_rel, item) for item in impact.property_tests):
        return True
    if tests_related_to_routes(test_rel, source, _route_paths(impact)):
        return True
    for row in history.versions.values():
        if not _in_list(test_rel, row.failed_tests + row.verified_fixed):
            continue
        if not row.components:
            continue
        if any(comp in impact.routes or posix(comp) in {posix(r) for r in impact.routes} for comp in row.components):
            return True
        if tests_related_to_routes(test_rel, " ".join(row.components), _route_paths(impact)):
            return True
    return False


def history_reselector(
    history: HistoryStore,
    *,
    impact: ImpactSet,
    available_tests: list[str],
    child_files: dict[str, str] | None = None,
    before_version: str | None = None,
) -> tuple[list[str], list[str]]:
    """Reselect tests that previously failed or were verified-fixed on impacted components."""
    child_files = child_files or {}
    candidates = list(
        dict.fromkeys(
            [
                *history.previous_failed(before_version=before_version),
                *history.verified_fixed_tests(before_version=before_version),
            ]
        )
    )
    chosen: list[str] = []
    reasons: list[str] = []
    if not candidates:
        return chosen, reasons

    def lookup(test_rel: str) -> str:
        want = posix(test_rel)
        if want in child_files:
            return child_files[want]
        for rel, text in child_files.items():
            if posix(rel) == want or posix(rel).endswith("/" + want) or want.endswith("/" + posix(rel)):
                return text
        return ""

    related_any = False
    related: list[str] = []
    for test in available_tests:
        if not _in_list(test, candidates):
            continue
        source = lookup(test)
        if on_impacted_component(test, source, impact, history):
            related.append(test)
            related_any = True

    # Safety net: if nothing maps onto the impact set, still replay known failures.
    pick = related if related_any else [t for t in available_tests if _in_list(t, candidates)]
    for test in pick:
        kind = "verified_fixed" if _in_list(test, history.verified_fixed_tests(before_version=before_version)) else "previous_fail"
        chosen.append(test)
        reasons.append(f"history_reselect ({kind}): {test}")
    return list(dict.fromkeys(chosen)), reasons
