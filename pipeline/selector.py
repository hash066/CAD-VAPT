"""B1–B3, B5–B6, and CAD-A–D test selection → TestPlan."""

from __future__ import annotations

import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from pipeline.app_model import parse_tree
from pipeline.history import HistoryStore, history_reselector
from pipeline.paths import posix, same_file
from pipeline.schemas import AppModel, ChangeSet, ImpactSet, RouteEntry, SelectedRoute, TestPlan
from pipeline.security_context import handlers_in_changed_files, map_impact
from pipeline.test_discovery import (
    discover_property_tests_from_map,
    source_touches_changed,
    tests_related_to_routes,
)

STRATEGIES = ("b1", "b2", "b3", "cad_a", "cad_b", "cad_c", "cad_d", "b5", "b6")


def _selected(route: RouteEntry) -> SelectedRoute:
    return SelectedRoute(
        method=route.method,
        path=route.path,
        handler=route.handler or None,
        file=route.file or None,
        auth_hint=route.auth_hint,
    )


def _urls(routes: list[SelectedRoute]) -> list[str]:
    return [f"{r.method} {r.path}" for r in routes]


def _semgrep_targets(changeset: ChangeSet) -> list[str]:
    return [posix(f) for f in changeset.files if posix(f).endswith((".py", ".js", ".ts", ".java"))]


def route_diff(parent: AppModel, child: AppModel) -> tuple[list[RouteEntry], list[str]]:
    """Routes added or modified (handler/file/auth) relative to parent."""
    parent_map = parent.by_key()
    child_map = child.by_key()
    changed: list[RouteEntry] = []
    reasons: list[str] = []
    for key, route in child_map.items():
        old = parent_map.get(key)
        if old is None:
            changed.append(route)
            reasons.append(f"route_added: {key}")
            continue
        mods: list[str] = []
        if (old.handler or "") != (route.handler or "") and (old.handler or route.handler):
            mods.append(f"handler {old.handler!r}→{route.handler!r}")
        if old.file and route.file and not same_file(old.file, route.file):
            mods.append(f"file {old.file}→{route.file}")
        if (old.auth_hint or "") != (route.auth_hint or ""):
            mods.append(f"auth_hint {old.auth_hint!r}→{route.auth_hint!r}")
        if mods:
            changed.append(route)
            reasons.append(f"route_modified: {key} ({'; '.join(mods)})")
    for key in parent_map:
        if key not in child_map:
            reasons.append(f"route_removed: {key}")
    return changed, reasons


def select_b1(
    *,
    changeset: ChangeSet,
    child_model: AppModel,
    property_tests: list[str],
) -> TestPlan:
    routes = [_selected(r) for r in child_model.routes]
    return TestPlan(
        strategy="b1",
        parent_ref=changeset.parent_sha,
        child_ref=changeset.child_sha,
        property_tests=sorted(property_tests),
        routes=routes,
        zap_include_urls=_urls(routes),
        semgrep_targets=[posix(f) for f in changeset.files] or ["."],
        osv_enabled=True,
        reasons=["B1 full rescan: all property tests and all discovered routes"],
        impact=ImpactSet(routes=[r.key() for r in child_model.routes], property_tests=list(property_tests), reasons=["b1_all"]),
    )


def select_b2(
    *,
    changeset: ChangeSet,
    child_model: AppModel,
    property_tests: list[str],
    child_files: dict[str, str],
    impact: ImpactSet | None = None,
) -> TestPlan:
    """Changed-file-only: tests that import/touch changed files or are related; routes in changed handler files."""
    impact = impact or map_impact(changeset, child_model, available_tests=property_tests)
    handler_routes = handlers_in_changed_files(changeset, child_model)
    selected_routes = [_selected(r) for r in handler_routes]

    chosen_tests: list[str] = []
    test_reasons: list[str] = []
    for test_rel in property_tests:
        source = _lookup_source(child_files, test_rel)
        if source is None:
            # Still allow related tests from impact even if source missing
            if _test_in_impact(test_rel, impact):
                chosen_tests.append(test_rel)
                test_reasons.append(f"related_via_security_context: {test_rel}")
            continue
        if source_touches_changed(test_rel, source, changeset.files):
            chosen_tests.append(test_rel)
            test_reasons.append(f"imports_or_touches_changed_file: {test_rel}")
        elif _test_in_impact(test_rel, impact):
            chosen_tests.append(test_rel)
            test_reasons.append(f"related_via_security_context: {test_rel}")

    reasons = [
        "B2 file-diff: routes whose handler files changed; property tests that import/touch those files or are related",
        *[f"handler_route: {r.method} {r.path} ({r.file})" for r in selected_routes],
        *test_reasons,
        *impact.reasons,
    ]
    return TestPlan(
        strategy="b2",
        parent_ref=changeset.parent_sha,
        child_ref=changeset.child_sha,
        property_tests=list(dict.fromkeys(chosen_tests)),
        routes=selected_routes,
        zap_include_urls=_urls(selected_routes),
        semgrep_targets=_semgrep_targets(changeset),
        osv_enabled=True,
        reasons=reasons,
        impact=impact,
    )


def select_b3(
    *,
    changeset: ChangeSet,
    parent_model: AppModel,
    child_model: AppModel,
    property_tests: list[str],
    child_files: dict[str, str],
) -> TestPlan:
    """Changed-route-only vs parent OpenAPI/AppModel."""
    changed_routes, diff_reasons = route_diff(parent_model, child_model)
    selected_routes = [_selected(r) for r in changed_routes]
    paths = [r.path for r in changed_routes]
    chosen: list[str] = []
    test_reasons: list[str] = []
    for test_rel in property_tests:
        source = _lookup_source(child_files, test_rel) or ""
        if tests_related_to_routes(test_rel, source, paths):
            chosen.append(test_rel)
            test_reasons.append(f"test_mentions_changed_route: {test_rel}")
    reasons = [
        "B3 route-diff: routes added or modified vs parent AppModel/OpenAPI",
        *diff_reasons,
        *test_reasons,
    ]
    impact = ImpactSet(
        routes=[r.key() for r in changed_routes],
        property_tests=chosen,
        reasons=diff_reasons,
    )
    return TestPlan(
        strategy="b3",
        parent_ref=changeset.parent_sha,
        child_ref=changeset.child_sha,
        property_tests=chosen,
        routes=selected_routes,
        zap_include_urls=_urls(selected_routes),
        semgrep_targets=_semgrep_targets(changeset),
        osv_enabled=True,
        reasons=reasons,
        impact=impact,
    )


def _lookup_source(files: dict[str, str], test_rel: str) -> str | None:
    want = posix(test_rel)
    if want in files:
        return files[want]
    for rel, text in files.items():
        if posix(rel) == want or posix(rel).endswith("/" + want) or want.endswith("/" + posix(rel)):
            return text
    return None


def _test_in_impact(test_rel: str, impact: ImpactSet) -> bool:
    want = posix(test_rel)
    for item in impact.property_tests:
        other = posix(item)
        if want == other or want.endswith("/" + other) or other.endswith("/" + want):
            return True
    return False


def _merge_routes(*groups: list[SelectedRoute]) -> list[SelectedRoute]:
    seen: dict[str, SelectedRoute] = {}
    for group in groups:
        for route in group:
            seen[f"{route.method.upper()} {route.path}"] = route
    return list(seen.values())


def _merge_tests(*groups: list[str]) -> list[str]:
    out: list[str] = []
    for group in groups:
        for item in group:
            if item not in out:
                out.append(item)
    return out


def _routes_from_keys(child_model: AppModel, keys: list[str]) -> list[SelectedRoute]:
    by_key = child_model.by_key()
    selected: list[SelectedRoute] = []
    for key in keys:
        route = by_key.get(key)
        if route:
            selected.append(_selected(route))
    return selected


def _tests_for_route_paths(
    property_tests: list[str],
    child_files: dict[str, str],
    paths: list[str],
) -> tuple[list[str], list[str]]:
    chosen: list[str] = []
    reasons: list[str] = []
    for test_rel in property_tests:
        source = _lookup_source(child_files, test_rel) or ""
        if tests_related_to_routes(test_rel, source, paths):
            chosen.append(test_rel)
            reasons.append(f"test_mentions_changed_route: {test_rel}")
    return chosen, reasons


def select_cad_a(
    *,
    changeset: ChangeSet,
    child_model: AppModel,
    property_tests: list[str],
    child_files: dict[str, str],
) -> TestPlan:
    """CAD-A: code/file diff only (B2 file spirit, no security_context)."""
    handler_routes = handlers_in_changed_files(changeset, child_model)
    selected_routes = [_selected(r) for r in handler_routes]
    chosen: list[str] = []
    test_reasons: list[str] = []
    for test_rel in property_tests:
        source = _lookup_source(child_files, test_rel)
        if source is None:
            continue
        if source_touches_changed(test_rel, source, changeset.files):
            chosen.append(test_rel)
            test_reasons.append(f"imports_or_touches_changed_file: {test_rel}")
    reasons = [
        "CAD-A code-diff: routes whose handler files changed; tests that import/touch those files",
        *[f"handler_route: {r.method} {r.path} ({r.file})" for r in selected_routes],
        *test_reasons,
    ]
    return TestPlan(
        strategy="cad_a",
        parent_ref=changeset.parent_sha,
        child_ref=changeset.child_sha,
        property_tests=chosen,
        routes=selected_routes,
        zap_include_urls=_urls(selected_routes),
        semgrep_targets=_semgrep_targets(changeset),
        osv_enabled=True,
        reasons=reasons,
        impact=ImpactSet(
            routes=[r.key() for r in handler_routes],
            property_tests=chosen,
            reasons=["cad_a_file_diff"],
        ),
    )


def select_cad_b(
    *,
    changeset: ChangeSet,
    parent_model: AppModel,
    child_model: AppModel,
    property_tests: list[str],
    child_files: dict[str, str],
) -> TestPlan:
    """CAD-B: CAD-A + B3-like route mapping + routes mapped from changed files."""
    base = select_cad_a(
        changeset=changeset,
        child_model=child_model,
        property_tests=property_tests,
        child_files=child_files,
    )
    changed_routes, diff_reasons = route_diff(parent_model, child_model)
    mapped = handlers_in_changed_files(changeset, child_model)
    selected_routes = _merge_routes(base.routes, [_selected(r) for r in changed_routes], [_selected(r) for r in mapped])
    paths = [r.path for r in selected_routes]
    extra_tests, extra_reasons = _tests_for_route_paths(property_tests, child_files, paths)
    chosen = _merge_tests(base.property_tests, extra_tests)
    reasons = [
        "CAD-B: CAD-A plus route-diff and mapped routes from changed handler files",
        *base.reasons,
        *diff_reasons,
        *extra_reasons,
    ]
    return TestPlan(
        strategy="cad_b",
        parent_ref=changeset.parent_sha,
        child_ref=changeset.child_sha,
        property_tests=chosen,
        routes=selected_routes,
        zap_include_urls=_urls(selected_routes),
        semgrep_targets=_semgrep_targets(changeset),
        osv_enabled=True,
        reasons=reasons,
        impact=ImpactSet(
            routes=[f"{r.method} {r.path}" for r in selected_routes],
            property_tests=chosen,
            reasons=diff_reasons,
        ),
    )


def select_cad_c(
    *,
    changeset: ChangeSet,
    parent_model: AppModel,
    child_model: AppModel,
    property_tests: list[str],
    child_files: dict[str, str],
    impact: ImpactSet | None = None,
) -> TestPlan:
    """CAD-C: CAD-B + security_context ImpactSet."""
    base = select_cad_b(
        changeset=changeset,
        parent_model=parent_model,
        child_model=child_model,
        property_tests=property_tests,
        child_files=child_files,
    )
    impact = impact or map_impact(changeset, child_model, available_tests=property_tests)
    impact_routes = _routes_from_keys(child_model, impact.routes)
    selected_routes = _merge_routes(base.routes, impact_routes)
    extra: list[str] = []
    extra_reasons: list[str] = []
    for test_rel in property_tests:
        if _test_in_impact(test_rel, impact) and test_rel not in base.property_tests:
            extra.append(test_rel)
            extra_reasons.append(f"related_via_security_context: {test_rel}")
    chosen = _merge_tests(base.property_tests, extra)
    reasons = [
        "CAD-C: CAD-B plus security_context ImpactSet",
        *base.reasons,
        *impact.reasons,
        *extra_reasons,
    ]
    return TestPlan(
        strategy="cad_c",
        parent_ref=changeset.parent_sha,
        child_ref=changeset.child_sha,
        property_tests=chosen,
        routes=selected_routes,
        zap_include_urls=_urls(selected_routes),
        semgrep_targets=_semgrep_targets(changeset),
        osv_enabled=True,
        reasons=reasons,
        impact=impact,
    )


def select_cad_d(
    *,
    changeset: ChangeSet,
    parent_model: AppModel,
    child_model: AppModel,
    property_tests: list[str],
    child_files: dict[str, str],
    history: HistoryStore | None = None,
    before_version: str | None = None,
) -> TestPlan:
    """CAD-D: CAD-C + history reselector (previous fails / verified-fixed on impact)."""
    base = select_cad_c(
        changeset=changeset,
        parent_model=parent_model,
        child_model=child_model,
        property_tests=property_tests,
        child_files=child_files,
    )
    history = history or HistoryStore()
    impact = base.impact or ImpactSet()
    extra, hist_reasons = history_reselector(
        history,
        impact=impact,
        available_tests=property_tests,
        child_files=child_files,
        before_version=before_version,
    )
    chosen = _merge_tests(base.property_tests, extra)
    reasons = [
        "CAD-D: CAD-C plus history_reselector",
        *base.reasons,
        *hist_reasons,
    ]
    return TestPlan(
        strategy="cad_d",
        parent_ref=changeset.parent_sha,
        child_ref=changeset.child_sha,
        property_tests=chosen,
        routes=list(base.routes),
        zap_include_urls=list(base.zap_include_urls),
        semgrep_targets=_semgrep_targets(changeset),
        osv_enabled=True,
        reasons=reasons,
        impact=impact,
    )


def select_b5(
    *,
    changeset: ChangeSet,
    child_model: AppModel,
    property_tests: list[str],
    coverage_index=None,
    coverage_json=None,
    coverage_data=None,
) -> TestPlan:
    """Coverage RTS: tests whose covered files/functions changed. Skip if no coverage."""
    from pipeline.coverage_rts import resolve_coverage_index, tests_covering_changes

    index = resolve_coverage_index(
        coverage_index=coverage_index,
        coverage_json=coverage_json,
        coverage_data=coverage_data,
        property_tests=property_tests,
    )
    if not index:
        return TestPlan(
            strategy="b5",
            parent_ref=changeset.parent_sha,
            child_ref=changeset.child_sha,
            property_tests=[],
            routes=[],
            zap_include_urls=[],
            semgrep_targets=_semgrep_targets(changeset),
            osv_enabled=True,
            reasons=["b5_skipped: no per-test coverage data (not a HIT/MISS)"],
            impact=ImpactSet(reasons=["b5_skipped"]),
        )
    chosen, test_reasons = tests_covering_changes(index, changeset, property_tests)
    handler_routes = handlers_in_changed_files(changeset, child_model)
    selected_routes = [_selected(r) for r in handler_routes]
    reasons = [
        "B5 coverage-based RTS: property tests whose covered files/functions changed",
        *test_reasons,
    ]
    return TestPlan(
        strategy="b5",
        parent_ref=changeset.parent_sha,
        child_ref=changeset.child_sha,
        property_tests=chosen,
        routes=selected_routes,
        zap_include_urls=_urls(selected_routes),
        semgrep_targets=_semgrep_targets(changeset),
        osv_enabled=True,
        reasons=reasons,
        impact=ImpactSet(
            routes=[r.key() for r in handler_routes],
            property_tests=chosen,
            reasons=["b5_coverage_rts"],
        ),
    )


def select_b6(
    *,
    changeset: ChangeSet,
    child_model: AppModel,
    property_tests: list[str],
    llm_review=None,
    stub_findings=None,
) -> TestPlan:
    """LLM-diff review mapped to tests. Competitor only — never labels / ECC."""
    from pipeline.llm_review import map_findings_to_tests, review_diff

    review = llm_review if llm_review is not None else review_diff(
        changeset, stub_findings=stub_findings
    )
    chosen, test_reasons = map_findings_to_tests(review, property_tests, changeset=changeset)
    handler_routes = handlers_in_changed_files(changeset, child_model)
    selected_routes = [_selected(r) for r in handler_routes]
    skipped = bool(getattr(review, "skipped", False))
    reasons = list(test_reasons)
    if skipped and not any(r.startswith("b6_skipped") for r in reasons):
        reasons.insert(0, f"b6_skipped: {getattr(review, 'reason', 'skipped')}")
    if not skipped:
        reasons.insert(0, "B6 LLM-diff review (competitor; not ground truth; not ECC labels)")
    return TestPlan(
        strategy="b6",
        parent_ref=changeset.parent_sha,
        child_ref=changeset.child_sha,
        property_tests=[] if skipped else chosen,
        routes=[] if skipped else selected_routes,
        zap_include_urls=[] if skipped else _urls(selected_routes),
        semgrep_targets=_semgrep_targets(changeset),
        osv_enabled=True,
        reasons=reasons,
        impact=ImpactSet(
            routes=[] if skipped else [r.key() for r in handler_routes],
            property_tests=[] if skipped else chosen,
            reasons=["b6_skipped"] if skipped else ["b6_llm_review_competitor"],
        ),
    )


def select(
    strategy: str,
    changeset: ChangeSet,
    child_model: AppModel,
    parent_model: AppModel | None = None,
    child_files: dict[str, str] | None = None,
    property_tests: list[str] | None = None,
    history: HistoryStore | None = None,
    before_version: str | None = None,
    **kwargs,
) -> TestPlan:
    strategy = strategy.lower().strip().replace("-", "_")
    if strategy not in STRATEGIES:
        raise ValueError(f"unknown strategy {strategy!r}; expected {', '.join(STRATEGIES)}")
    child_files = child_files or {}
    tests = property_tests if property_tests is not None else discover_property_tests_from_map(child_files)
    if parent_model is None:
        parent_model = AppModel(app_id=child_model.app_id, source=child_model.source, routes=[])
    if strategy == "b1":
        return select_b1(changeset=changeset, child_model=child_model, property_tests=tests)
    if strategy == "b2":
        return select_b2(
            changeset=changeset,
            child_model=child_model,
            property_tests=tests,
            child_files=child_files,
        )
    if strategy == "b3":
        return select_b3(
            changeset=changeset,
            parent_model=parent_model,
            child_model=child_model,
            property_tests=tests,
            child_files=child_files,
        )
    if strategy == "cad_a":
        return select_cad_a(
            changeset=changeset,
            child_model=child_model,
            property_tests=tests,
            child_files=child_files,
        )
    if strategy == "cad_b":
        return select_cad_b(
            changeset=changeset,
            parent_model=parent_model,
            child_model=child_model,
            property_tests=tests,
            child_files=child_files,
        )
    if strategy == "cad_c":
        return select_cad_c(
            changeset=changeset,
            parent_model=parent_model,
            child_model=child_model,
            property_tests=tests,
            child_files=child_files,
        )
    if strategy == "b5":
        return select_b5(
            changeset=changeset,
            child_model=child_model,
            property_tests=tests,
            coverage_index=kwargs.get("coverage_index"),
            coverage_json=kwargs.get("coverage_json"),
            coverage_data=kwargs.get("coverage_data"),
        )
    if strategy == "b6":
        return select_b6(
            changeset=changeset,
            child_model=child_model,
            property_tests=tests,
            llm_review=kwargs.get("llm_review"),
            stub_findings=kwargs.get("stub_findings"),
        )
    return select_cad_d(
        changeset=changeset,
        parent_model=parent_model,
        child_model=child_model,
        property_tests=tests,
        child_files=child_files,
        history=history,
        before_version=before_version,
    )


def models_from_file_maps(
    parent_files: dict[str, str],
    child_files: dict[str, str],
    app_id: str = "app",
) -> tuple[AppModel, AppModel]:
    return parse_tree(parent_files, app_id=app_id), parse_tree(child_files, app_id=app_id)
