from pipeline.authz_change_aware import select_ops

SRC_A = (
    "X = 1\n"
    "def create_app():\n"
    "    def get_one():\n"
    "        a = 1\n"
    "        return a\n"
    "    def get_two():\n"
    "        b = 2\n"
    "        return b\n"
    "    return get_one, get_two\n"
)


def _tree(root, files):
    (root / "app").mkdir(parents=True)
    for name, text in files.items():
        (root / "app" / name).write_text(text, encoding="utf-8")
    return root


TRACE = {"app": "t", "ops": {
    "GET /one": {"app/main.py": [4, 5]},
    "GET /two": {"app/main.py": [7, 8]},
}}


def test_function_level_selection_picks_only_reaching_ops(tmp_path):
    p = _tree(tmp_path / "p", {"main.py": SRC_A})
    c = _tree(tmp_path / "c", {"main.py": SRC_A.replace("a = 1", "a = 3")})
    sel, _ = select_ops(TRACE, p, c)
    assert sel == ["GET /one"]


def test_module_level_change_selects_all(tmp_path):
    p = _tree(tmp_path / "p", {"main.py": SRC_A})
    c = _tree(tmp_path / "c", {"main.py": SRC_A.replace("X = 1", "X = 2")})
    sel, _ = select_ops(TRACE, p, c)
    assert sel == ["GET /one", "GET /two"]


def test_added_file_selects_all(tmp_path):
    p = _tree(tmp_path / "p", {"main.py": SRC_A})
    c = _tree(tmp_path / "c", {"main.py": SRC_A, "extra.py": "Y = 1\n"})
    sel, _ = select_ops(TRACE, p, c)
    assert sel == ["GET /one", "GET /two"]


def test_no_change_selects_nothing(tmp_path):
    p = _tree(tmp_path / "p", {"main.py": SRC_A})
    c = _tree(tmp_path / "c", {"main.py": SRC_A})
    assert select_ops(TRACE, p, c)[0] == []
