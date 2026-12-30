from pathlib import Path

from pipeline.dws_rts import select_dws
from pipeline.dws2_rts import select_dws2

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


MAP = {
    "tests/t.py::t_deny": {
        "lines": {"app/m.py": [1, 2, 3, 7, 8, 9]},
        "denials": [{"status": 403, "stack": [_frame("guard", 2, 4), _frame("read", 8, 9)]}],
    },
    "tests/t.py::t_allow": {"lines": {"app/m.py": [1, 2, 4, 7, 8, 9]}, "denials": []},
    "tests/t.py::t_other": {"lines": {"app/m.py": [1, 7, 12, 13]}, "denials": []},
}


def test_tier1_union_adds_allow_tests_that_ran_the_changed_line(tmp_path):
    parent = _tree(tmp_path / "p", SRC)
    child = _tree(tmp_path / "c", SRC.replace("    guard(user, owner)\n", "    guard(owner, owner)\n"))
    assert select_dws(MAP, parent, child)[0] == ["tests/t.py::t_deny"]  # frozen DWS drops the allow test
    sel, info = select_dws2(MAP, parent, child)
    assert sel == ["tests/t.py::t_allow", "tests/t.py::t_deny"]
    assert info["tier1_units"] and not info["tier2_lines"]


def test_changed_line_not_executed_by_allow_test_is_not_added(tmp_path):
    parent = _tree(tmp_path / "p", SRC)
    child = _tree(tmp_path / "c", SRC.replace('raise PermissionError("no")', 'raise PermissionError("nope")'))
    # line 3 only executed by t_deny: DWS-2 == DWS here
    assert select_dws2(MAP, parent, child)[0] == ["tests/t.py::t_deny"]


def test_tier2_unchanged(tmp_path):
    parent = _tree(tmp_path / "p", SRC)
    child = _tree(tmp_path / "c", SRC.replace("x + 1", "x + 2"))
    sel, info = select_dws2(MAP, parent, child)
    assert sel == ["tests/t.py::t_other"]
    assert not info["tier1_units"] and info["tier2_lines"] == {"app/m.py": [13]}


def test_module_level_and_added_file_select_all(tmp_path):
    parent = _tree(tmp_path / "p", "X = 1\n" + SRC)
    child = _tree(tmp_path / "c", "X = 2\n" + SRC)
    sel, info = select_dws2(MAP, parent, child)
    assert sel == sorted(MAP) and info["all"]
    child2 = _tree(tmp_path / "c2", "X = 1\n" + SRC)
    (child2 / "app" / "new.py").write_text("y = 1\n", encoding="utf-8")
    sel2, info2 = select_dws2(MAP, parent, child2)
    assert sel2 == sorted(MAP) and info2["all"]


def test_no_change_selects_nothing(tmp_path):
    parent = _tree(tmp_path / "p", SRC)
    child = _tree(tmp_path / "c", SRC)
    assert select_dws2(MAP, parent, child)[0] == []


def test_dws2_is_superset_of_dws(tmp_path):
    parent = _tree(tmp_path / "p", SRC)
    for old, new in [("if user != owner:", "if False:"), ("    guard(user, owner)\n", "    pass\n"), ("x + 1", "x + 3")]:
        child = _tree(tmp_path / ("c" + str(abs(hash(old)))), SRC.replace(old, new))
        assert set(select_dws(MAP, parent, child)[0]) <= set(select_dws2(MAP, parent, child)[0])
