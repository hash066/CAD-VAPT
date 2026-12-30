from pathlib import Path

from pipeline.trace_rts import changed_regions, select_trace

SRC = '''def make():
    def a(x):
        return x + 1

    def b(x):
        return x * 2

    return a, b
'''


def _tree(root: Path, text: str) -> Path:
    (root / "app").mkdir(parents=True)
    (root / "app" / "m.py").write_text(text, encoding="utf-8")
    return root


def test_body_change_is_attributed_to_innermost_function(tmp_path):
    parent = _tree(tmp_path / "p", SRC)
    child = _tree(tmp_path / "c", SRC.replace("x * 2", "x * 3"))
    ch = changed_regions(parent, child)
    assert not ch["all"] and not ch["module_level"]
    (span,) = ch["units"]["app/m.py"]
    assert span == (6, 6)  # body of b only, not make()


def test_selects_only_tests_that_executed_the_changed_body(tmp_path):
    parent = _tree(tmp_path / "p", SRC)
    child = _tree(tmp_path / "c", SRC.replace("x * 2", "x * 3"))
    tmap = {
        "tests/t_a.py": {"app/m.py": [1, 2, 3, 5]},  # defs run, a() body ran, b() body did not
        "tests/t_b.py": {"app/m.py": [1, 2, 3, 5, 6]},
    }
    for mode in ("function", "line"):
        chosen, _ = select_trace(tmap, parent, child, mode)
        assert chosen == ["tests/t_b.py"], mode


def test_added_file_selects_everything(tmp_path):
    parent = _tree(tmp_path / "p", SRC)
    child = _tree(tmp_path / "c", SRC)
    (child / "app" / "new.py").write_text("x = 1\n", encoding="utf-8")
    tmap = {"tests/t_a.py": {}, "tests/t_b.py": {}}
    chosen, _ = select_trace(tmap, parent, child, "function")
    assert chosen == ["tests/t_a.py", "tests/t_b.py"]
