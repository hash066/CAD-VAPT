from pathlib import Path

from pipeline.dws_rts import _record_one, select_b1, select_dws, select_trace_l_fn

SRC = '''def guard(user, owner):
    if user != owner:
        raise PermissionError("no")
    return True


def read(user, owner):
    guard(user, owner)
    return "data"


def other(x):
    return x + 1
'''


def _tree(root: Path, text: str) -> Path:
    (root / "app").mkdir(parents=True)
    (root / "app" / "m.py").write_text(text, encoding="utf-8")
    return root


def _frame(func, body, end):
    return {"file": "app/m.py", "func": func, "first": body - 1, "body": body, "end": end}


# t_deny witnessed a denial raised in guard() called from read(); t_allow executed the same lines on the allow path.
MAP = {
    "tests/t.py::t_deny": {
        "lines": {"app/m.py": [1, 2, 3, 7, 8, 9]},
        "denials": [{"status": 403, "stack": [_frame("guard", 2, 4), _frame("read", 8, 9)]}],
    },
    "tests/t.py::t_allow": {"lines": {"app/m.py": [1, 2, 4, 7, 8, 9]}, "denials": []},
    "tests/t.py::t_other": {"lines": {"app/m.py": [1, 7, 12, 13]}, "denials": []},
}


def test_tier1_selects_only_denial_witnesses(tmp_path):
    parent = _tree(tmp_path / "p", SRC)
    child = _tree(tmp_path / "c", SRC.replace("if user != owner:", "if False:"))
    sel, info = select_dws(MAP, parent, child)
    assert sel == ["tests/t.py::t_deny"]
    assert info["tier1_units"] and not info["tier2_lines"]
    # TRACE-L-fn picks the allow-path test too (it executed line 2)
    assert select_trace_l_fn(MAP, parent, child) == ["tests/t.py::t_allow", "tests/t.py::t_deny"]
    assert len(select_b1(MAP)) == 3


def test_change_in_caller_on_stack_is_tier1(tmp_path):
    parent = _tree(tmp_path / "p", SRC)
    child = _tree(tmp_path / "c", SRC.replace("    guard(user, owner)\n", "    pass\n"))
    sel, _ = select_dws(MAP, parent, child)
    assert sel == ["tests/t.py::t_deny"]


def test_change_off_every_denial_stack_falls_back_to_trace_l(tmp_path):
    parent = _tree(tmp_path / "p", SRC)
    child = _tree(tmp_path / "c", SRC.replace("x + 1", "x + 2"))
    sel, info = select_dws(MAP, parent, child)
    assert sel == ["tests/t.py::t_other"]
    assert not info["tier1_units"] and info["tier2_lines"] == {"app/m.py": [13]}


def test_module_level_and_added_file_select_all(tmp_path):
    parent = _tree(tmp_path / "p", "X = 1\n" + SRC)
    child = _tree(tmp_path / "c", "X = 2\n" + SRC)
    sel, info = select_dws(MAP, parent, child)
    assert sel == sorted(MAP) and info["all"]
    child2 = _tree(tmp_path / "c2", "X = 1\n" + SRC)
    (child2 / "app" / "new.py").write_text("y = 1\n", encoding="utf-8")
    sel2, info2 = select_dws(MAP, parent, child2)
    assert sel2 == sorted(MAP) and info2["all"]


def test_no_change_selects_nothing(tmp_path):
    parent = _tree(tmp_path / "p", SRC)
    child = _tree(tmp_path / "c", SRC)
    assert select_dws(MAP, parent, child)[0] == []


APP = '''from fastapi import FastAPI, HTTPException


def guard(ok):
    if not ok:
        raise HTTPException(status_code=403, detail="no")


def make():
    app = FastAPI()

    @app.get("/r/{flag}")
    def read(flag: int):
        guard(bool(flag))
        return {"ok": 1}

    return app
'''

TESTS = '''import pytest
from fastapi.testclient import TestClient
from app.main import make


@pytest.fixture(scope="session")
def client():
    return TestClient(make())


def test_allow(client):
    assert client.get("/r/1").status_code == 200


def test_deny(client):
    assert client.get("/r/0").status_code == 403
'''


def test_recorder_end_to_end_per_test_denial_and_lines(tmp_path):
    app = tmp_path / "app_root"
    (app / "app").mkdir(parents=True)
    (app / "app" / "__init__.py").write_text("", encoding="utf-8")
    (app / "app" / "main.py").write_text(APP, encoding="utf-8")
    (app / "tests").mkdir()
    (app / "tests" / "__init__.py").write_text("", encoding="utf-8")
    (app / "tests" / "test_t.py").write_text(TESTS, encoding="utf-8")
    (app / "pytest.ini").write_text("[pytest]\npythonpath = .\n", encoding="utf-8")
    rec = _record_one(app, "tests/test_t.py")
    assert set(rec) == {"tests/test_t.py::test_allow", "tests/test_t.py::test_deny"}
    assert rec["tests/test_t.py::test_allow"]["denials"] == []
    (ev,) = rec["tests/test_t.py::test_deny"]["denials"]
    assert ev["status"] == 403
    assert [f["func"] for f in ev["stack"]] == ["guard", "read"]
    # shared (session fixture) lines such as make() are attributed to every test of the file
    for t in rec.values():
        assert 10 in t["lines"]["app/main.py"] or 11 in t["lines"]["app/main.py"]
