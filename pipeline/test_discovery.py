"""Discover property tests and whether they import/touch changed files."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from pipeline.paths import posix, same_file

SKIP_DIR_NAMES = {".git", ".venv", "venv", "__pycache__", ".pytest_cache", "node_modules"}
IMPORT_RE = re.compile(r"^(?:from|import)\s+([\w.]+)", re.MULTILINE)


def discover_property_tests(root: Path) -> list[str]:
    tests: list[str] = []
    if not root.exists():
        return tests
    for path in root.rglob("test_*.py"):
        if any(part in SKIP_DIR_NAMES for part in path.parts):
            continue
        if "tests" in path.parts and "property" in path.parts:
            tests.append(posix(path.relative_to(root)))
    if tests:
        return sorted(tests)
    # Fallback: any test_*.py under tests/
    for path in root.rglob("test_*.py"):
        if any(part in SKIP_DIR_NAMES for part in path.parts):
            continue
        if "tests" in path.parts:
            tests.append(posix(path.relative_to(root)))
    return sorted(tests)


def discover_property_tests_from_map(files: dict[str, str], root_alias: str = "") -> list[str]:
    found: list[str] = []
    for rel in files:
        p = posix(rel)
        name = p.rsplit("/", 1)[-1]
        if name.startswith("test_") and name.endswith(".py") and "/property/" in f"/{p}":
            found.append(p)
        if name.endswith((".test.js", ".test.ts", ".spec.js", ".spec.ts")):
            found.append(p)
        if name.endswith("_test.go") or (name.endswith(".java") and "Test" in name):
            found.append(p)
    return sorted(found)


def module_to_paths(mod: str) -> list[str]:
    parts = mod.replace(".", "/")
    return [f"{parts}.py", f"{parts}/__init__.py"]


def imports_from_source(source: str) -> list[str]:
    mods: list[str] = []
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return [m.group(1) for m in IMPORT_RE.finditer(source)]
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            mods.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            mods.append(node.module)
    return mods


def source_touches_changed(test_rel: str, source: str, changed_files: list[str]) -> bool:
    if any(same_file(changed, test_rel) for changed in changed_files):
        return True
    imported_paths: list[str] = []
    for mod in imports_from_source(source):
        imported_paths.extend(module_to_paths(mod))
        # app.security → also match trailing security.py
        imported_paths.append(mod.replace(".", "/") + ".py")
    for imp in imported_paths:
        if any(same_file(changed, imp) or posix(changed).endswith("/" + posix(imp)) for changed in changed_files):
            return True
        # tests.property.conftest importing app.x already covered via module path
    # Literal file mentions (weak but useful for property suites)
    for changed in changed_files:
        leaf = posix(changed).rsplit("/", 1)[-1]
        if leaf.endswith(".py") and leaf in source:
            return True
    return False


def tests_related_to_routes(test_rel: str, source: str, route_paths: list[str]) -> bool:
    for path in route_paths:
        token = path.split("{", 1)[0].rstrip("/")
        if token and token in source:
            return True
    return False
