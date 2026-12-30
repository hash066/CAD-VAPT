from pathlib import Path
from types import SimpleNamespace

from cad_vapt.guard import check, diff_files, snapshot, stamp

APP = "def guard(u, o):\n    if u != o:\n        raise PermissionError\n    return o\n"


def _app(root: Path, text: str = APP) -> Path:
    (root / "app").mkdir(parents=True)
    (root / "app" / "main.py").write_text(text, encoding="utf-8")
    (root / "tests" / "property").mkdir(parents=True)
    (root / "tests" / "property" / "test_a.py").write_text("def test_a():\n    pass\n", encoding="utf-8")
    return root


def _select(files):
    return lambda parent, child, strategy="cad_d", **kw: SimpleNamespace(property_tests=list(files))


def _runner(outcomes):
    return lambda app, tests: SimpleNamespace(outcomes=dict(outcomes), duration_s=0.5)


def test_diff_reports_changed_files_and_removed_lines(tmp_path):
    base = _app(tmp_path / "base")
    app = _app(tmp_path / "app", APP.replace("    if u != o:\n        raise PermissionError\n", ""))
    changed, sums, removed = diff_files(base, app)
    assert changed == ["app/main.py"]
    assert sums["app/main.py"] == (0, 2)
    assert any("raise PermissionError" in r for r in removed)


def test_no_change_is_not_a_check(tmp_path):
    base = _app(tmp_path / "base")
    app = _app(tmp_path / "app")
    res = check(base, app, {}, select_fn=_select(["tests/property/test_a.py"]), runner=_runner({}))
    assert res.changed == [] and res.ok and res.note == "no source change"


def test_alert_only_for_tests_that_passed_before(tmp_path):
    base = _app(tmp_path / "base")
    app = _app(tmp_path / "app", APP + "# edit\n")
    base_outcomes = {"t::a": "passed", "t::b": "passed", "t::c": "failed"}
    now = {"t::a": "passed", "t::b": "failed", "t::c": "failed"}  # c was already failing: not new
    res = check(base, app, base_outcomes, select_fn=_select(["tests/property/test_a.py"]), runner=_runner(now))
    assert res.newly_failing == ["t::b"] and not res.ok


def test_passing_run_is_ok_and_empty_selection_is_noted(tmp_path):
    base = _app(tmp_path / "base")
    app = _app(tmp_path / "app", APP + "# edit\n")
    ok = check(base, app, {"t::a": "passed"}, select_fn=_select(["tests/property/test_a.py"]), runner=_runner({"t::a": "passed"}))
    assert ok.ok and ok.selected == ["tests/property/test_a.py"]
    none = check(base, app, {}, select_fn=_select([]), runner=_runner({}))
    assert none.ok and "selected no security tests" in none.note


def test_stamp_ignores_caches_and_snapshot_copies_source(tmp_path):
    app = _app(tmp_path / "app")
    (app / "app" / "__pycache__").mkdir()
    (app / "app" / "__pycache__" / "x.py").write_text("x", encoding="utf-8")
    assert set(stamp(app)) == {"app/main.py", "tests/property/test_a.py"}
    dest = tmp_path / "snap"
    snapshot(app, dest)
    assert (dest / "app" / "main.py").read_text(encoding="utf-8") == APP
    assert not (dest / "app" / "__pycache__").exists()
