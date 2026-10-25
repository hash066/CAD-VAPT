"""B5: coverage-based RTS over the property suite (Python / coverage.py).

Select tests whose *covered* files or functions intersect the changeset.
If per-test coverage is missing, return None — callers must skip (no fake HIT/MISS).
"""

from __future__ import annotations

import json
from pathlib import Path

from pipeline.paths import posix, same_file
from pipeline.schemas import ChangeSet

CoverageIndex = dict[str, dict[str, list[str]]]
# test_rel -> {"files": [...], "functions": [...]}


def _as_test_key(name: str) -> str:
    n = posix(name).strip()
    if "::" in n:
        n = n.split("::", 1)[0]
    return n


def _match_test(name: str, property_tests: list[str]) -> str | None:
    key = _as_test_key(name)
    for test in property_tests:
        t = posix(test)
        if key == t or key.endswith("/" + t) or t.endswith("/" + key) or key.endswith(t) or t.endswith(key):
            return test
        base = Path(t).name
        if key.endswith(base) or Path(key).name == base:
            return test
    if key.endswith(".py"):
        return key
    return None


def parse_coverage_payload(data: object, property_tests: list[str] | None = None) -> CoverageIndex | None:
    """Parse a simple {test: [files]} map or coverage.py JSON with per-line contexts."""
    if not isinstance(data, dict):
        return None
    tests = property_tests or []
    index: CoverageIndex = {}

    def add(test: str, file: str | None = None, func: str | None = None) -> None:
        bucket = index.setdefault(test, {"files": [], "functions": []})
        if file:
            p = posix(file)
            if p not in bucket["files"]:
                bucket["files"].append(p)
        if func:
            if func not in bucket["functions"]:
                bucket["functions"].append(func)

    # Simple: {"tests/property/test_idor.py": ["app/main.py"]}
    simple_keys = [k for k in data if k not in {"meta", "files", "totals", "contexts"}]
    looks_simple = bool(simple_keys) and all(isinstance(data.get(k), (list, dict, str)) for k in simple_keys)
    if looks_simple and "files" not in data:
        for raw_test, covered in data.items():
            test = _match_test(str(raw_test), tests) or posix(str(raw_test))
            if isinstance(covered, list):
                for item in covered:
                    add(test, file=str(item))
            elif isinstance(covered, dict):
                for item in covered.get("files") or []:
                    add(test, file=str(item))
                for item in covered.get("functions") or []:
                    add(test, func=str(item))
            elif isinstance(covered, str):
                add(test, file=covered)
        return index or None

    files = data.get("files") if isinstance(data.get("files"), dict) else None
    if not files:
        return None
    # coverage.py JSON: files[path].contexts[line] = [context names]
    any_context = False
    for path, info in files.items():
        if not isinstance(info, dict):
            continue
        contexts = info.get("contexts") or {}
        if isinstance(contexts, dict) and contexts:
            any_context = True
            for _line, names in contexts.items():
                if not isinstance(names, list):
                    continue
                for name in names:
                    if not name:
                        continue
                    test = _match_test(str(name), tests)
                    if test:
                        add(test, file=str(path))
        functions = info.get("functions") or {}
        if isinstance(functions, dict):
            for fname, finfo in functions.items():
                ctx = []
                if isinstance(finfo, dict):
                    ctx = finfo.get("contexts") or []
                if ctx:
                    any_context = True
                    for name in ctx:
                        test = _match_test(str(name), tests)
                        if test:
                            add(test, file=str(path), func=str(fname))
    if not any_context:
        return None
    return index or None


def load_coverage_index(
    path: Path | None,
    property_tests: list[str] | None = None,
) -> CoverageIndex | None:
    if path is None or not Path(path).is_file():
        return None
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return parse_coverage_payload(data, property_tests)


def load_coverage_py_data(
    data_file: Path | None,
    property_tests: list[str] | None = None,
) -> CoverageIndex | None:
    """Load coverage.py sqlite `.coverage` when contexts were recorded."""
    if data_file is None or not Path(data_file).is_file():
        return None
    try:
        from coverage import Coverage  # type: ignore
    except ImportError:
        return None
    try:
        cov = Coverage(data_file=str(data_file))
        cov.load()
        data = cov.get_data()
    except Exception:
        return None
    tests = property_tests or []
    index: CoverageIndex = {}
    measured = list(data.measured_files()) if hasattr(data, "measured_files") else []
    has_contexts = False
    for filename in measured:
        try:
            contexts = data.contexts_by_lineno(filename) if hasattr(data, "contexts_by_lineno") else {}
        except Exception:
            contexts = {}
        if not contexts:
            continue
        for _line, names in contexts.items():
            for name in names or []:
                if not name:
                    continue
                has_contexts = True
                test = _match_test(str(name), tests)
                if test:
                    bucket = index.setdefault(test, {"files": [], "functions": []})
                    p = posix(filename)
                    # keep repo-relative tail when possible
                    if p not in bucket["files"]:
                        bucket["files"].append(p)
    if not has_contexts:
        return None
    return index or None


def resolve_coverage_index(
    *,
    coverage_index: CoverageIndex | None = None,
    coverage_json: Path | None = None,
    coverage_data: Path | None = None,
    property_tests: list[str] | None = None,
) -> CoverageIndex | None:
    if coverage_index:
        return coverage_index
    loaded = load_coverage_index(coverage_json, property_tests)
    if loaded:
        return loaded
    return load_coverage_py_data(coverage_data, property_tests)


def tests_covering_changes(
    index: CoverageIndex,
    changeset: ChangeSet,
    property_tests: list[str],
) -> tuple[list[str], list[str]]:
    chosen: list[str] = []
    reasons: list[str] = []
    changed_files = list(changeset.files)
    changed_funcs = {posix(f) for f in changeset.functions}
    for test in property_tests:
        info = None
        want = posix(test)
        for key, value in index.items():
            k = posix(key)
            if k == want or k.endswith("/" + want) or want.endswith("/" + k) or Path(k).name == Path(want).name:
                info = value
                break
        if not info:
            continue
        files = info.get("files") or []
        funcs = info.get("functions") or []
        hit_files = [f for f in files if any(same_file(f, c) or posix(f).endswith("/" + posix(c)) or posix(c).endswith("/" + posix(f)) for c in changed_files)]
        hit_funcs = [fn for fn in funcs if fn in changed_funcs or any(fn.endswith(c) or c.endswith(fn) for c in changed_funcs)]
        if hit_files or hit_funcs:
            chosen.append(test)
            bits = []
            if hit_files:
                bits.append("files=" + ",".join(hit_files))
            if hit_funcs:
                bits.append("functions=" + ",".join(hit_funcs))
            reasons.append(f"b5_coverage_hit: {test} ({'; '.join(bits)})")
    return chosen, reasons
