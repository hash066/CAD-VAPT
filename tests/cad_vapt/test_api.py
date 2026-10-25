from pathlib import Path

from cad_vapt import SCHEMA_VERSION, select_from_dirs, validate_testplan
from cad_vapt.api import load_schema
from pipeline.app_model import parse_tree


def test_bundled_schema_version():
    schema = load_schema()
    assert schema["properties"]["schema_version"]["const"] == SCHEMA_VERSION


def test_select_from_dirs_schema(tmp_path: Path):
    parent = tmp_path / "parent"
    child = tmp_path / "child"
    (parent / "app").mkdir(parents=True)
    (child / "app").mkdir(parents=True)
    (parent / "tests" / "property").mkdir(parents=True)
    (child / "tests" / "property").mkdir(parents=True)
    src = 'from fastapi import FastAPI\napp = FastAPI()\n@app.get("/health")\ndef health():\n    return {}\n'
    (parent / "app" / "main.py").write_text(src, encoding="utf-8")
    (child / "app" / "main.py").write_text(
        src + '\n@app.get("/me")\ndef me():\n    return {}\n',
        encoding="utf-8",
    )
    (child / "tests" / "property" / "test_health.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    plan = select_from_dirs(parent, child, strategy="b3")
    dumped = plan.model_dump()
    assert dumped["schema_version"] == SCHEMA_VERSION
    validate_testplan(dumped)
    assert plan.strategy == "b3"


def test_express_example_in_parse_tree():
    root = Path(__file__).resolve().parents[2] / "examples" / "express-notes"
    files = {
        "index.js": (root / "index.js").read_text(encoding="utf-8"),
        "authz.test.js": (root / "authz.test.js").read_text(encoding="utf-8"),
    }
    model = parse_tree(files, app_id="express-notes")
    keys = {r.key() for r in model.routes}
    assert "GET /health" in keys
    assert "GET /notes/:id" in keys
