"""Explicit ChangeSet × AppModel → ImpactSet rules (explainable, not learned)."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from pipeline.paths import basename, posix, same_file
from pipeline.schemas import AppModel, ChangeSet, ImpactSet, RouteEntry

DEFAULT_RULES_PATH = _ROOT / "configs" / "security_context.json"


def load_rules(path: Path | None = None) -> dict:
    target = path or DEFAULT_RULES_PATH
    if target.is_file():
        return json.loads(target.read_text(encoding="utf-8"))
    return {
        "auth_path_substrings": ["/security.py", "/auth.py", "/deps.py", "/middleware.py"],
        "auth_basenames": ["security.py", "auth.py", "deps.py", "middleware.py", "dependencies.py"],
        "upload_handler_re": "upload|save_file|store_file",
        "download_handler_re": "download|get_file|read_file|serve_file",
        "list_file_handler_re": "list_file|list_files",
        "upload_path_re": "/upload|/files",
        "download_path_re": "/download|/files/",
        "list_file_path_re": "/files$|/uploads$",
        "property_tests": {
            "auth": ["tests/property/test_unauth.py"],
            "authz": ["tests/property/test_idor.py"],
            "upload": ["tests/property/test_upload.py"],
        },
    }


def is_auth_file(path: str, rules: dict) -> bool:
    p = posix(path)
    name = basename(p).lower()
    if name in {n.lower() for n in rules.get("auth_basenames", [])}:
        return True
    lowered = f"/{p.lower()}"
    return any(sub.lower() in lowered for sub in rules.get("auth_path_substrings", []))


def is_protected(route: RouteEntry) -> bool:
    if route.auth_hint:
        return True
    return "protected" in route.kinds


def route_matches_kind(route: RouteEntry, kind: str, rules: dict) -> bool:
    if kind in route.kinds:
        return True
    handler = route.handler or ""
    path = route.path or ""
    method = route.method.upper()
    if kind == "upload":
        return bool(re.search(rules["upload_handler_re"], handler, re.I)) or (
            method == "POST" and bool(re.search(rules["upload_path_re"], path, re.I))
        )
    if kind == "download":
        return bool(re.search(rules["download_handler_re"], handler, re.I)) or (
            method == "GET" and bool(re.search(rules["download_path_re"], path, re.I))
        )
    if kind == "list-file":
        return bool(re.search(rules["list_file_handler_re"], handler, re.I)) or (
            method == "GET" and bool(re.search(rules["list_file_path_re"], path, re.I))
        )
    return False


def handlers_in_changed_files(changeset: ChangeSet, app_model: AppModel) -> list[RouteEntry]:
    matched: list[RouteEntry] = []
    for route in app_model.routes:
        if any(same_file(changed, route.file) for changed in changeset.files):
            matched.append(route)
    return matched


def map_impact(
    changeset: ChangeSet,
    app_model: AppModel,
    rules: dict | None = None,
    available_tests: list[str] | None = None,
) -> ImpactSet:
    """Map changed files onto impacted routes and related property tests."""
    rules = rules or load_rules()
    reasons: list[str] = []
    selected: dict[str, RouteEntry] = {}

    def add_routes(routes: list[RouteEntry], rule: str) -> None:
        keys = []
        for route in routes:
            selected[route.key()] = route
            keys.append(route.key())
        if keys:
            reasons.append(f"{rule}: {', '.join(keys)}")

    file_routes = handlers_in_changed_files(changeset, app_model)
    add_routes(file_routes, "handler_file_changed")

    auth_changed = [f for f in changeset.files if is_auth_file(f, rules)]
    if auth_changed:
        protected = [r for r in app_model.routes if is_protected(r)]
        add_routes(
            protected,
            "auth_middleware_or_deps_changed (" + ", ".join(posix(f) for f in auth_changed) + ")",
        )

    upload_touched = [
        r
        for r in file_routes
        if route_matches_kind(r, "upload", rules)
    ]
    # Also: changed file is the upload handler even if kinds missed on parent model
    for route in app_model.routes:
        if route_matches_kind(route, "upload", rules) and any(
            same_file(changed, route.file) for changed in changeset.files
        ):
            if route.key() not in {u.key() for u in upload_touched}:
                upload_touched.append(route)
    if upload_touched:
        fanout = [
            r
            for r in app_model.routes
            if route_matches_kind(r, "upload", rules)
            or route_matches_kind(r, "download", rules)
            or route_matches_kind(r, "list-file", rules)
        ]
        names = ", ".join(sorted({r.handler or r.key() for r in upload_touched}))
        add_routes(fanout, f"upload_handler_changed ({names}) → upload+download+list-file")

    tests: list[str] = []
    mapping = rules.get("property_tests") or {}
    if auth_changed:
        tests.extend(mapping.get("auth") or [])
        tests.extend(mapping.get("authz") or [])
    if upload_touched:
        tests.extend(mapping.get("upload") or [])
    if file_routes and not auth_changed:
        # Notes/IDOR tests are related when note handlers move.
        if any("/notes" in r.path or "note" in (r.handler or "").lower() for r in file_routes):
            tests.extend(mapping.get("authz") or [])
        if any("login" in r.path or "auth" in r.path for r in file_routes):
            tests.extend(mapping.get("auth") or [])

    if available_tests is not None:
        avail = {posix(t) for t in available_tests}
        tests = [t for t in tests if posix(t) in avail or any(posix(t).endswith(posix(a)) or posix(a).endswith(posix(t)) for a in avail)]

    tests = list(dict.fromkeys(posix(t) for t in tests))
    if tests:
        reasons.append("related_property_tests: " + ", ".join(tests))

    if not selected and not reasons:
        reasons.append("no_mapped_impact: changed files did not match handler, auth, or upload rules")

    return ImpactSet(
        routes=sorted(selected.keys()),
        property_tests=tests,
        reasons=reasons,
    )
