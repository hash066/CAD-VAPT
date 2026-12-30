from __future__ import annotations

from pathlib import Path

import pytest

pytest.importorskip("fastapi")

from cad_vapt import select_from_dirs
from dashboard.paths import reject_remote, resolve_local

ROOT = Path(__file__).resolve().parents[2]
A1 = ROOT / "apps" / "a1-notes-api"


def test_reject_http_urls():
    with pytest.raises(ValueError, match="local paths"):
        reject_remote("http://example.com/app")
    with pytest.raises(ValueError, match="local paths"):
        reject_remote("https://evil.example/x")
    resolve_local(str(A1))


def test_select_dirs_matches_engine():
    from dashboard.app import DirSelectIn, api_select_dirs

    expected = select_from_dirs(A1, A1, strategy="cad_d").model_dump()
    got = api_select_dirs(DirSelectIn(parent_dir=str(A1), child_dir=str(A1)))
    assert got["schema_version"] == expected["schema_version"]
    assert got["property_tests"] == expected["property_tests"]


def test_api_select_dirs_rejects_url():
    fastapi = pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from dashboard.app import app

    client = TestClient(app)
    res = client.post(
        "/api/select-dirs",
        json={"parent_dir": "http://127.0.0.1/x", "child_dir": str(A1)},
    )
    assert res.status_code == 400
