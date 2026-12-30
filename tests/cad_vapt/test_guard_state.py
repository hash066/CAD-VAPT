import json
import os
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from cad_vapt import guard
from cad_vapt.cursor_setup import init_cursor, merge_hooks, merge_mcp, merge_tasks

APP = "def read(note, user):\n    if note != user:\n        raise PermissionError\n    return note\n"


def _app(root: Path, text: str = APP) -> Path:
    (root / "app").mkdir(parents=True)
    (root / "app" / "main.py").write_text(text, encoding="utf-8")
    (root / "tests" / "property").mkdir(parents=True)
    (root / "tests" / "property" / "test_a.py").write_text("def test_a():\n    pass\n", encoding="utf-8")
    return root


class FakeRunner:
    def __init__(self, outcomes):
        self.outcomes = outcomes
        self.calls = 0

    def __call__(self, app, tests):
        self.calls += 1
        return SimpleNamespace(outcomes=dict(self.outcomes), duration_s=0.2)


def _select(parent, child, strategy="cad_d", **kw):
    return SimpleNamespace(property_tests=["tests/property/test_a.py"])


def test_fingerprint_follows_content_not_timestamps(tmp_path):
    app = _app(tmp_path / "app")
    a = guard.fingerprint(app)
    p = app / "app" / "main.py"
    os.utime(p, (time.time() + 50, time.time() + 50))
    assert guard.fingerprint(app) == a
    p.write_text(APP + "# edit\n", encoding="utf-8")
    assert guard.fingerprint(app) != a


def test_state_dir_is_ignored_by_snapshot_and_fingerprint(tmp_path):
    app = _app(tmp_path / "app")
    before = guard.fingerprint(app)
    (app / ".cad-vapt").mkdir()
    (app / ".cad-vapt" / "x.py").write_text("ignored", encoding="utf-8")
    assert guard.fingerprint(app) == before


def test_baseline_then_ok_promotes_and_identical_state_is_cached(tmp_path):
    app = _app(tmp_path / "app")
    sd = guard.state_dir(app)
    runner = FakeRunner({"t::a": "passed", "t::b": "passed"})
    first = guard.run_check(app, sd, select_fn=_select, runner=runner)
    assert first.note == "baseline created" and guard.has_baseline(sd)
    (app / "app" / "main.py").write_text(APP + "# harmless\n", encoding="utf-8")
    ok = guard.run_check(app, sd, select_fn=_select, runner=runner)
    assert ok.ok and ok.changed == ["app/main.py"] and not ok.cached
    calls = runner.calls
    again = guard.run_check(app, sd, select_fn=_select, runner=runner)
    assert again.cached and again.ok and runner.calls == calls  # identical code is never tested twice
    # promoted: last_good now equals the edited file
    assert (sd / "last_good" / "app" / "main.py").read_text(encoding="utf-8").endswith("# harmless\n")


def test_alert_keeps_last_good_and_is_cached(tmp_path):
    app = _app(tmp_path / "app")
    sd = guard.state_dir(app)
    runner = FakeRunner({"t::a": "passed", "t::b": "passed"})
    guard.run_check(app, sd, select_fn=_select, runner=runner)
    (app / "app" / "main.py").write_text(APP.replace("    if note != user:\n        raise PermissionError\n", ""), encoding="utf-8")
    runner.outcomes = {"t::a": "passed", "t::b": "failed"}
    res = guard.run_check(app, sd, select_fn=_select, runner=runner)
    assert not res.ok and res.newly_failing == ["t::b"]
    assert "raise PermissionError" in (sd / "last_good" / "app" / "main.py").read_text(encoding="utf-8")  # snapshot not moved
    calls = runner.calls
    again = guard.run_check(app, sd, select_fn=_select, runner=runner)
    assert again.cached and not again.ok and runner.calls == calls
    msg = guard.alert_message(again)
    assert msg.startswith("CAD-VAPT guard:") and "t::b".split("::")[-1] in msg and "app/main.py" in msg


def test_lock_blocks_second_holder_and_times_out(tmp_path):
    sd = tmp_path / "state"
    with guard.locked(sd):
        assert (sd / "lock").exists()
        with pytest.raises(TimeoutError):
            with guard.locked(sd, timeout=0.5):
                pass
    assert not (sd / "lock").exists()


def test_hook_stop_sends_followup_only_on_alert(tmp_path, monkeypatch):
    app = _app(tmp_path / "app")
    bad = guard.CheckResult(changed=["app/main.py"], newly_failing=["tests/p.py::test_x"], n_ran=3)
    good = guard.CheckResult(changed=["app/main.py"], n_ran=3)
    out = []
    payload = json.dumps({"workspace_roots": [str(app)], "status": "completed", "loop_count": 0})
    monkeypatch.setattr(guard, "run_check", lambda *a, **k: bad)
    guard.hook_main(["stop"], stdin_text=payload, out=out.append)
    assert "followup_message" in json.loads(out[-1]) and "test_x" in json.loads(out[-1])["followup_message"]
    monkeypatch.setattr(guard, "run_check", lambda *a, **k: good)
    guard.hook_main(["stop"], stdin_text=payload, out=out.append)
    assert json.loads(out[-1]) == {}
    guard.hook_main(["stop"], stdin_text=json.dumps({"workspace_roots": [str(app)], "status": "aborted"}), out=out.append)
    assert json.loads(out[-1]) == {}
    assert (app / ".cad-vapt" / "hook.log").exists()


def test_hook_fails_open_on_error_and_without_tests_dir(tmp_path, monkeypatch):
    app = _app(tmp_path / "app")
    out = []

    def boom(*a, **k):
        raise RuntimeError("checker broke")

    monkeypatch.setattr(guard, "run_check", boom)
    guard.hook_main(["stop"], stdin_text=json.dumps({"workspace_roots": [str(app)]}), out=out.append)
    assert json.loads(out[-1]) == {}
    empty = tmp_path / "empty"
    empty.mkdir()
    guard.hook_main(["stop"], stdin_text=json.dumps({"workspace_roots": [str(empty)]}), out=out.append)
    assert json.loads(out[-1]) == {}


def test_hook_after_edit_only_marks_pending(tmp_path):
    app = _app(tmp_path / "app")
    out = []
    guard.hook_main(["after-edit"], stdin_text=json.dumps({"workspace_roots": [str(app)]}), out=out.append)
    assert json.loads(out[-1]) == {} and (app / ".cad-vapt" / "pending").exists()


def test_cursor_setup_merges_without_clobbering(tmp_path):
    app = _app(tmp_path / "app")
    (app / ".cursor").mkdir()
    (app / ".cursor" / "hooks.json").write_text(json.dumps({"version": 1, "hooks": {"stop": [{"command": "other.sh"}], "beforeShellExecution": [{"command": "x"}]}}), encoding="utf-8")
    (app / ".cursor" / "mcp.json").write_text(json.dumps({"mcpServers": {"keep": {"command": "k"}}}), encoding="utf-8")
    (app / ".vscode").mkdir()
    (app / ".vscode" / "tasks.json").write_text(json.dumps({"version": "2.0.0", "tasks": [{"label": "mine", "type": "shell", "command": "echo"}]}), encoding="utf-8")
    init_cursor(app, python="C:/py/python.exe")
    init_cursor(app, python="C:/py/python.exe")  # idempotent
    hooks = json.loads((app / ".cursor" / "hooks.json").read_text(encoding="utf-8"))["hooks"]
    assert [e["command"] for e in hooks["stop"]].count("C:/py/python.exe -m cad_vapt.guard hook stop") == 1
    assert {"command": "other.sh"} in hooks["stop"] and hooks["beforeShellExecution"] == [{"command": "x"}]
    assert hooks["stop"][-1]["loop_limit"] == 2
    mcp = json.loads((app / ".cursor" / "mcp.json").read_text(encoding="utf-8"))["mcpServers"]
    assert "keep" in mcp and mcp["cad-vapt"]["args"] == ["-m", "cad_vapt_mcp"]
    tasks = json.loads((app / ".vscode" / "tasks.json").read_text(encoding="utf-8"))["tasks"]
    assert [t["label"] for t in tasks].count("CAD-VAPT guard") == 1 and any(t["label"] == "mine" for t in tasks)
    guard_task = next(t for t in tasks if t["label"] == "CAD-VAPT guard")
    assert guard_task["runOptions"]["runOn"] == "folderOpen" and guard_task["isBackground"] is True
    assert "alwaysApply: true" in (app / ".cursor" / "rules" / "cad-vapt.mdc").read_text(encoding="utf-8")
    assert (app / ".gitignore").read_text(encoding="utf-8").count(".cad-vapt/") == 1


def test_merge_functions_handle_empty_input():
    assert merge_hooks({}, "py")["hooks"]["stop"][0]["loop_limit"] == 2
    assert merge_mcp({}, "py", Path("/x"))["mcpServers"]["cad-vapt"]["env"]["CAD_VAPT_WORKSPACE"].endswith("x")
    assert merge_tasks({}, "py", True, "cad_d")["tasks"][0]["command"].endswith("--notify")


def test_state_folder_copy_of_tests_is_never_selected(tmp_path):
    """Regression: the guard's own state folder holds a copy of the tests; selecting it ran nothing and reported OK."""
    app = _app(tmp_path / "app")
    base = _app(tmp_path / "base")
    (app / "app" / "main.py").write_text(APP + "# edit\n", encoding="utf-8")
    state_copy = app / ".cad-vapt" / "last_good" / "tests" / "property"
    state_copy.mkdir(parents=True)
    (state_copy / "test_a.py").write_text("def test_a():\n    pass\n", encoding="utf-8")
    seen = {}

    def select(parent, child, strategy="cad_d", **kw):
        return SimpleNamespace(property_tests=["tests/property/test_a.py", ".cad-vapt/last_good/tests/property/test_a.py", "tests/property/missing.py"])

    def runner(a, tests):
        seen["tests"] = list(tests)
        return SimpleNamespace(outcomes={"t::a": "passed"}, duration_s=0.1)

    res = guard.check(base, app, {"t::a": "passed"}, select_fn=select, runner=runner)
    assert res.selected == ["tests/property/test_a.py"] and seen["tests"] == ["tests/property/test_a.py"]


def test_no_test_results_is_an_error_never_ok(tmp_path, capsys):
    app = _app(tmp_path / "app")
    sd = guard.state_dir(app)
    good = FakeRunner({"t::a": "passed"})
    guard.run_check(app, sd, select_fn=_select, runner=good)
    (app / "app" / "main.py").write_text(APP + "# edit\n", encoding="utf-8")
    res = guard.run_check(app, sd, select_fn=_select, runner=FakeRunner({}))
    assert res.error and "NOT an OK" in res.error
    # not promoted, and not cached as OK: the next call runs the tests again
    assert "# edit" not in (sd / "last_good" / "app" / "main.py").read_text(encoding="utf-8")
    assert guard.read_json(sd / "status.json")["state"] == "error"
    again = guard.run_check(app, sd, select_fn=_select, runner=good)
    assert not again.error and again.ok
    guard.report(res, "cad_d", out=print)
    assert "WARNING" in capsys.readouterr().out


def test_hook_fails_open_on_checker_error_without_claiming_alert(tmp_path, monkeypatch):
    app = _app(tmp_path / "app")
    out = []
    monkeypatch.setattr(guard, "run_check", lambda *a, **k: guard.CheckResult(changed=["app/main.py"], error="tests produced no results"))
    guard.hook_main(["stop"], stdin_text=json.dumps({"workspace_roots": [str(app)]}), out=out.append)
    assert json.loads(out[-1]) == {}
