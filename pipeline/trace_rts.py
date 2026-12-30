"""EXPERIMENTAL trace-based selector (research module; not wired into the default CLI strategies).

Idea: record, per property-test file, which application lines actually execute on the baseline
(stdlib sys.settrace, no third-party coverage package). On a diff, select the test files that executed
a changed line (TRACE-L) or any line of a changed function/class (TRACE-F). This reaches guard code
that a test never imports, which is the failure mode of file-import selection.

Limits (stated, not hidden): changes to module-level code or to create_app() select every test, because
every test executes them; a new or deleted file selects every test; dynamic dispatch is only as good
as the baseline run. Loopback/in-process only: no network, no scanning.

CLI (build a map):  python -m pipeline.trace_rts build <app_dir> <out.json>
"""
from __future__ import annotations

import ast
import difflib
import json
import os
import subprocess
import sys
import threading
from pathlib import Path

SKIP_DIRS = {".venv", "__pycache__", ".pytest_cache", "tests", "data"}


def _app_py_files(app_dir: Path) -> list[Path]:
    out = []
    for p in sorted((app_dir / "app").rglob("*.py")):
        if not any(part in SKIP_DIRS for part in p.relative_to(app_dir).parts[:-1]):
            out.append(p)
    return out


# --------------------------------------------------------------------------- recording
def _record_one(app_dir: Path, test_file: str, python: str | None = None) -> dict[str, list[int]]:
    """Run one test file in a fresh process with line tracing limited to app_dir/app."""
    out = app_dir / ".trace_lines.json"
    if out.exists():
        out.unlink()
    env = os.environ.copy()
    env["PYTHONPATH"] = str(app_dir.resolve()) + os.pathsep + env.get("PYTHONPATH", "")
    env["TRACE_RTS_APP"] = str(app_dir.resolve())
    env["TRACE_RTS_OUT"] = str(out)
    for key in ("A1_BASE_URL", "A2_BASE_URL", "A3_BASE_URL", "A4_BASE_URL"):
        env.pop(key, None)  # in-process only
    subprocess.run(
        [python or sys.executable, "-m", "pipeline.trace_rts", "_child", test_file],
        cwd=app_dir, env={**env, "PYTHONPATH": env["PYTHONPATH"] + os.pathsep + str(Path(__file__).resolve().parents[1])},
        capture_output=True, text=True, check=False,
    )
    if not out.exists():
        return {}
    data = json.loads(out.read_text(encoding="utf-8"))
    out.unlink()
    return data


def build_trace_map(app_dir: Path, test_files: list[str]) -> dict[str, dict[str, list[int]]]:
    return {t: _record_one(app_dir, t) for t in test_files}


def _child(test_file: str) -> None:
    root = os.path.normcase(os.environ["TRACE_RTS_APP"]) + os.sep
    hit: dict[str, set[int]] = {}

    def local(frame, event, arg):
        if event == "line":
            hit.setdefault(frame.f_code.co_filename, set()).add(frame.f_lineno)
        return local

    def glob(frame, event, arg):
        fn = os.path.normcase(frame.f_code.co_filename)
        if fn.startswith(root) and os.sep + "tests" + os.sep not in fn[len(root) - 1:]:
            hit.setdefault(frame.f_code.co_filename, set()).add(frame.f_lineno)
            return local
        return None

    sys.settrace(glob)
    threading.settrace(glob)
    import pytest

    code = pytest.main([test_file, "-q", "-p", "no:cacheprovider"])
    sys.settrace(None)
    threading.settrace(None)
    base = Path(os.environ["TRACE_RTS_APP"]).resolve()
    out: dict[str, list[int]] = {}
    for fn, lines in hit.items():
        try:
            rel = Path(fn).resolve().relative_to(base).as_posix()
        except ValueError:
            continue
        out[rel] = sorted(lines)
    Path(os.environ["TRACE_RTS_OUT"]).write_text(json.dumps(out), encoding="utf-8")
    sys.exit(0 if code in (0, 1) else code)


# --------------------------------------------------------------------------- diff -> units
def _units(source: str) -> list[tuple[int, int, str, int]]:
    """(start, end, name, body_start). Function def/decorator lines run at definition time for every test,
    so function-level selection looks at the body only; class bodies run at import and stay whole."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    found = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            body_start = node.body[0].lineno if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) else node.lineno
            found.append((node.lineno, getattr(node, "end_lineno", node.lineno), node.name, body_start))
    return found


def _innermost(units, *lines: int):
    best = None
    for s, e, n, b in units:
        if all(s <= ln <= e for ln in lines) and (best is None or (e - s) < (best[1] - best[0])):
            best = (s, e, n, b)
    return best  # None -> module level


def changed_regions(parent_dir: Path, child_dir: Path) -> dict:
    """Return {'all': bool, 'lines': {file: set(line)}, 'units': {file: set((s,e))}, 'module_level': set(file)}."""
    res = {"all": False, "lines": {}, "units": {}, "module_level": set(), "notes": []}
    pfiles = {p.relative_to(parent_dir).as_posix() for p in _app_py_files(parent_dir)}
    cfiles = {p.relative_to(child_dir).as_posix() for p in _app_py_files(child_dir)}
    if pfiles != cfiles:
        res["all"] = True
        res["notes"].append("files added/removed: select all (conservative)")
        return res
    for rel in sorted(pfiles):
        a = (parent_dir / rel).read_text(encoding="utf-8").splitlines()
        b = (child_dir / rel).read_text(encoding="utf-8").splitlines()
        if a == b:
            continue
        units = _units("\n".join(a) + "\n")
        for tag, i1, i2, _j1, _j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
            if tag == "equal":
                continue
            if tag in ("replace", "delete"):
                lines = list(range(i1 + 1, i2 + 1))
                anchor = lines
            else:  # insert before parent line i1+1
                lines = [ln for ln in (i1, i1 + 1) if 1 <= ln <= len(a)]
                anchor = lines
            res["lines"].setdefault(rel, set()).update(lines)
            u = _innermost(units, *anchor)
            if u is None:
                res["module_level"].add(rel)
            else:
                res["units"].setdefault(rel, set()).add((u[3], u[1]))
    return res


def select_trace(trace_map: dict[str, dict[str, list[int]]], parent_dir: Path, child_dir: Path, mode: str = "function") -> tuple[list[str], list[str]]:
    """mode: 'function' (TRACE-F) or 'line' (TRACE-L). Returns (selected_test_files, reasons)."""
    ch = changed_regions(parent_dir, child_dir)
    tests = sorted(trace_map)
    if ch["all"]:
        return tests, ch["notes"]
    chosen, reasons = [], []
    for t in tests:
        executed = {k: set(v) for k, v in trace_map[t].items()}
        why = None
        for rel in ch["module_level"]:
            if executed.get(rel):
                why = f"module-level change in {rel} (executed by every test)"
        if why is None and mode == "function":
            for rel, spans in ch["units"].items():
                ex = executed.get(rel, set())
                if any(any(s <= ln <= e for ln in ex) for s, e in spans):
                    why = f"executed changed function in {rel}"
                    break
        if why is None and mode == "line":
            for rel, lines in ch["lines"].items():
                if executed.get(rel, set()) & lines:
                    why = f"executed changed line in {rel}"
                    break
        if why:
            chosen.append(t)
            reasons.append(f"{t}: {why}")
    return chosen, reasons


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "_child":
        _child(sys.argv[2])
    elif len(sys.argv) == 4 and sys.argv[1] == "build":
        app = Path(sys.argv[2]).resolve()
        files = sorted(p.relative_to(app).as_posix() for p in (app / "tests" / "property").glob("test_*.py"))
        Path(sys.argv[3]).write_text(json.dumps(build_trace_map(app, files)), encoding="utf-8")
    else:
        print(__doc__)
