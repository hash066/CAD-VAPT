"""EXPERIMENTAL Denial-Witness Stack Dependence (DWS) selector (research module; not wired into the CLI).

Baseline (v0): run each test file in one child process (pytest in-process, plugin tags the current test).
For every test FUNCTION record (a) the app lines it executed (sys.settrace/threading.settrace, restricted to
<app>/app) and (b) every denial event = construction of starlette/fastapi HTTPException with status 401/403
inside the app, together with the in-app call stack (rel file, function name, first line, body start, end line).

Selection on a diff:
  tier 1  a changed function body that lies on the stack of some witnessed denial event selects exactly the
          tests that witnessed such an event (an access-control property is violated only if a denial that
          used to happen no longer happens, so only denial witnesses can fail on it);
  tier 2  changed lines whose function lies on no denial stack fall back to TRACE-L line selection;
  module-level change or added/removed app file: select every test (conservative).

State shared across tests (session/module/class fixtures, collection-time imports) is recorded separately
per test file and attributed to EVERY test of that file, because those lines/events are paid once but are
needed by each test.

Loopback/in-process only. CLI:  python -m pipeline.dws_rts build <app_dir> <out.json>
"""
from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import threading
from pathlib import Path

from pipeline.trace_rts import _innermost, _units, changed_regions, select_trace

DENIAL_STATUSES = (401, 403)


# --------------------------------------------------------------------------- recording (child)
def _func_spans(path: str, cache: dict) -> dict:
    """{(name, first_lineno): (body_start, end_lineno)} for every def in the file."""
    if path in cache:
        return cache[path]
    spans: dict = {}
    try:
        tree = ast.parse(Path(path).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                first = min([node.lineno] + [d.lineno for d in node.decorator_list])
                spans[(node.name, first)] = (node.body[0].lineno, getattr(node, "end_lineno", node.lineno))
    except (OSError, SyntaxError):
        pass
    cache[path] = spans
    return spans


def _child(test_file: str, out_path: str) -> None:
    base = Path(os.environ["DWS_APP"]).resolve()
    root = os.path.normcase(str(base / "app")) + os.sep
    state = {"target": "shared"}  # "shared" or a test node id
    lines: dict[str, dict[str, set[int]]] = {"shared": {}}
    events: dict[str, list] = {"shared": []}
    span_cache: dict = {}

    def tgt() -> str:
        t = state["target"]
        lines.setdefault(t, {})
        events.setdefault(t, [])
        return t

    def local(frame, event, arg):
        if event == "line":
            lines[tgt()].setdefault(frame.f_code.co_filename, set()).add(frame.f_lineno)
        return local

    def glob(frame, event, arg):
        fn = os.path.normcase(frame.f_code.co_filename)
        if fn.startswith(root):
            lines[tgt()].setdefault(frame.f_code.co_filename, set()).add(frame.f_lineno)
            return local
        return None

    import starlette.exceptions as sex

    orig_init = sex.HTTPException.__init__

    def init(self, status_code, *a, **kw):
        try:
            if status_code in DENIAL_STATUSES:
                stack = []
                f = sys._getframe(1)
                while f is not None:
                    fn = os.path.normcase(f.f_code.co_filename)
                    if fn.startswith(root) and f.f_code.co_name != "<module>":
                        stack.append((f.f_code.co_filename, f.f_code.co_name, f.f_code.co_firstlineno))
                    f = f.f_back
                resolved = []
                for fname, name, first in stack:
                    body, end = _func_spans(fname, span_cache).get((name, first), (first, first))
                    resolved.append((fname, name, first, body, end))
                events[tgt()].append((int(status_code), resolved))
        except Exception:  # recording must never change app behaviour
            pass
        return orig_init(self, status_code, *a, **kw)

    sex.HTTPException.__init__ = init

    import pytest

    class Plugin:
        @pytest.hookimpl(hookwrapper=True)
        def pytest_runtest_protocol(self, item, nextitem):
            state["target"] = item.nodeid
            tgt()
            yield
            state["target"] = "shared"

        @pytest.hookimpl(hookwrapper=True)
        def pytest_runtest_teardown(self, item, nextitem):
            if nextitem is None:  # session/module fixtures torn down after the last test
                state["target"] = "shared"
            yield

        @pytest.hookimpl(hookwrapper=True)
        def pytest_fixture_setup(self, fixturedef, request):
            prev = state["target"]
            if fixturedef.scope != "function":
                state["target"] = "shared"  # shared state: attributed to all tests of the file
            yield
            state["target"] = prev

    sys.settrace(glob)
    threading.settrace(glob)
    code = pytest.main([test_file, "-q", "-p", "no:cacheprovider"], plugins=[Plugin()])
    sys.settrace(None)
    threading.settrace(None)
    sex.HTTPException.__init__ = orig_init

    rel_cache: dict[str, str | None] = {}

    def rel(fn: str) -> str | None:
        if fn not in rel_cache:
            try:
                rel_cache[fn] = Path(fn).resolve().relative_to(base).as_posix()
            except ValueError:
                rel_cache[fn] = None
        return rel_cache[fn]

    def pack(tid: str) -> dict:
        ln: dict[str, list[int]] = {}
        for fn, s in lines.get(tid, {}).items():
            r = rel(fn)
            if r:
                ln[r] = sorted(s)
        evs = []
        seen = set()
        for status, stack in events.get(tid, []):
            fr = [{"file": rel(a), "func": b, "first": c, "body": d, "end": e} for a, b, c, d, e in stack if rel(a)]
            key = (status, tuple((f["file"], f["func"], f["first"]) for f in fr))
            if key not in seen:
                seen.add(key)
                evs.append({"status": status, "stack": fr})
        return {"lines": ln, "denials": evs}

    shared = pack("shared")
    tests = {}
    for tid in lines:
        if tid == "shared":
            continue
        own = pack(tid)
        merged = {k: set(v) for k, v in shared["lines"].items()}
        for k, v in own["lines"].items():
            merged.setdefault(k, set()).update(v)
        tests[tid] = {"lines": {k: sorted(v) for k, v in merged.items()}, "denials": shared["denials"] + own["denials"]}
    Path(out_path).write_text(json.dumps({"tests": tests, "exit": int(code)}), encoding="utf-8")
    sys.exit(0)


def _record_one(app_dir: Path, test_file: str, python: str | None = None) -> dict:
    out = app_dir / ".dws_map.json"
    if out.exists():
        out.unlink()
    env = os.environ.copy()
    repo = str(Path(__file__).resolve().parents[1])
    env["PYTHONPATH"] = os.pathsep.join([str(app_dir.resolve()), repo, env.get("PYTHONPATH", "")])
    env["DWS_APP"] = str(app_dir.resolve())
    for key in ("A1_BASE_URL", "A2_BASE_URL", "A3_BASE_URL", "A4_BASE_URL"):
        env.pop(key, None)  # in-process only
    subprocess.run([python or sys.executable, "-m", "pipeline.dws_rts", "_child", test_file, str(out)],
                   cwd=app_dir, env=env, capture_output=True, text=True, check=False)
    if not out.exists():
        return {}
    data = json.loads(out.read_text(encoding="utf-8"))
    out.unlink()
    return data.get("tests", {})


def build_dws_map(app_dir: Path, test_files: list[str] | None = None) -> dict[str, dict]:
    """{test node id: {'lines': {rel: [ln]}, 'denials': [{'status', 'stack': [frame...]}]}}"""
    if test_files is None:
        test_files = sorted(p.relative_to(app_dir).as_posix() for p in (app_dir / "tests" / "property").glob("test_*.py"))
    out: dict[str, dict] = {}
    for t in test_files:
        out.update(_record_one(app_dir, t))
    return out


# --------------------------------------------------------------------------- selection
def select_b1(dws_map: dict) -> list[str]:
    return sorted(dws_map)


def select_trace_l_fn(dws_map: dict, parent_dir: Path, child_dir: Path) -> list[str]:
    """TRACE-L (unchanged frozen selector) at test-function granularity."""
    chosen, _ = select_trace({t: v["lines"] for t, v in dws_map.items()}, parent_dir, child_dir, "line")
    return chosen


def _stack_index(dws_map: dict) -> dict[tuple, set[str]]:
    idx: dict[tuple, set[str]] = {}
    for t, v in dws_map.items():
        for ev in v["denials"]:
            for fr in ev["stack"]:
                idx.setdefault((fr["file"], fr["func"], fr["body"], fr["end"]), set()).add(t)
    return idx


def select_dws(dws_map: dict, parent_dir: Path, child_dir: Path) -> tuple[list[str], dict]:
    """Returns (selected node ids, info). info: tier1_units, tier2_lines, all (bool), notes."""
    ch = changed_regions(parent_dir, child_dir)
    tests = sorted(dws_map)
    info = {"all": False, "tier1_units": [], "tier2_lines": {}, "notes": list(ch["notes"])}
    if ch["all"]:
        info["all"] = True
        return tests, info
    if ch["module_level"]:
        info["all"] = True
        info["notes"].append("module-level change: select all (conservative)")
        return tests, info
    idx = _stack_index(dws_map)
    chosen: set[str] = set()
    tier2: dict[str, set[int]] = {}
    for rel, lns in ch["lines"].items():
        units = _units((parent_dir / rel).read_text(encoding="utf-8"))
        for ln in sorted(lns):
            u = _innermost(units, ln)
            if u is None:  # outside any def/class: module level
                info["all"] = True
                info["notes"].append(f"module-level line {rel}:{ln}: select all (conservative)")
                return tests, info
            s, e, name, b = u
            key = (rel, name, b, e)
            if key in idx:
                chosen |= idx[key]
                if key not in info["tier1_units"]:
                    info["tier1_units"].append(key)
            else:
                tier2.setdefault(rel, set()).add(ln)
    info["tier2_lines"] = {k: sorted(v) for k, v in tier2.items()}
    for t in tests:
        ex = dws_map[t]["lines"]
        if any(set(ex.get(rel, ())) & lns for rel, lns in tier2.items()):
            chosen.add(t)
    info["tier1_units"] = [list(k) for k in info["tier1_units"]]
    return sorted(chosen), info


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "_child":
        _child(sys.argv[2], sys.argv[3])
    elif len(sys.argv) == 4 and sys.argv[1] == "build":
        Path(sys.argv[3]).write_text(json.dumps(build_dws_map(Path(sys.argv[2]).resolve())), encoding="utf-8")
    else:
        print(__doc__)
