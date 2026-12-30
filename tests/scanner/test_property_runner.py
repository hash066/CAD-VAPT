from types import SimpleNamespace

from authz.evaluate import run_property_tests


def test_installed_tests_package_does_not_hide_the_apps_tests(monkeypatch, tmp_path):
    # Arrange: an unrelated installed package also called `tests`
    shadow = tmp_path / "site"
    (shadow / "tests").mkdir(parents=True)
    (shadow / "tests" / "__init__.py").write_text("")
    monkeypatch.setenv("PYTHONPATH", str(shadow))
    prop = tmp_path / "app" / "tests" / "property"
    prop.mkdir(parents=True)
    (prop / "conftest.py").write_text("VALUE = 1\n")
    (prop / "test_x.py").write_text(
        "from tests.property.conftest import VALUE\n\ndef test_x():\n    assert VALUE == 1\n")
    tree = tmp_path / "tree"
    tree.mkdir()

    # Act
    result = run_property_tests(SimpleNamespace(app_dir=tmp_path / "app"), tree)

    # Assert
    assert result["returncode"] == 0
    assert not (prop / "__init__.py").exists()


def test_files_left_in_temp_by_one_version_are_not_seen_by_the_next(tmp_path):
    # Arrange: a test that fails if the temp directory already holds a marker, then leaves one
    prop = tmp_path / "app" / "tests" / "property"
    prop.mkdir(parents=True)
    (prop / "test_x.py").write_text(
        "import pathlib, tempfile\n\ndef test_x():\n"
        "    marker = pathlib.Path(tempfile.gettempdir()) / 'cadvapt-leak-marker'\n"
        "    assert not marker.exists()\n"
        "    marker.write_text('x')\n")
    scope = SimpleNamespace(app_dir=tmp_path / "app")
    trees = [tmp_path / "one", tmp_path / "two"]
    for tree in trees:
        tree.mkdir()

    # Act
    results = [run_property_tests(scope, tree) for tree in trees]

    # Assert
    assert [r["returncode"] for r in results] == [0, 0]
