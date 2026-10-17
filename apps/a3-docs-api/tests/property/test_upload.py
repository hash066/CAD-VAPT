"""ASVS V12: reject path traversal, oversize, and disallowed MIME; store only under the upload root."""

import pytest

from tests.property.conftest import PNG_1X1


def _alice_cabinet(client, alice) -> int:
    response = client.post("/cabinets", json={"title": "files"}, headers=client.auth(alice))
    assert response.status_code == 201
    return response.json()["id"]


def test_valid_txt_and_png_upload(client, alice):
    cabinet_id = _alice_cabinet(client, alice)
    txt = client.post(
        f"/cabinets/{cabinet_id}/documents",
        headers=client.auth(alice),
        files={"upload": ("notes.txt", b"hello docs", "text/plain")},
    )
    assert txt.status_code == 201, txt.text
    body = txt.json()
    assert body["mime"] == "text/plain"
    assert body["original_name"] == "notes.txt"
    assert "stored_name" not in body
    assert ".." not in str(body)
    png = client.post(
        f"/cabinets/{cabinet_id}/documents",
        headers=client.auth(alice),
        files={"upload": ("shot.png", PNG_1X1, "image/png")},
    )
    assert png.status_code == 201
    download = client.get(f"/documents/{txt.json()['id']}/content", headers=client.auth(alice))
    assert download.status_code == 200
    assert download.content == b"hello docs"


def test_reject_path_traversal_filename(client, alice):
    cabinet_id = _alice_cabinet(client, alice)
    parent = None
    if client.upload_root is not None:
        parent = client.upload_root.parent
    for name in ("../etc/passwd", "..\\windows\\system32\\config", "/tmp/x.txt", "a/../../x.txt"):
        response = client.post(
            f"/cabinets/{cabinet_id}/documents",
            headers=client.auth(alice),
            files={"upload": (name, b"hello docs", "text/plain")},
        )
        assert response.status_code == 400, name
    if parent is not None:
        assert not (parent / "etc").exists()
        assert not (parent / "passwd").exists()


def test_reject_disallowed_mime(client, alice):
    cabinet_id = _alice_cabinet(client, alice)
    for mime, name, payload in (
        ("text/html", "x.html", b"<script>alert(1)</script>"),
        ("application/x-msdownload", "x.exe", b"MZ"),
        ("application/octet-stream", "x.bin", b"\x00\x01"),
    ):
        response = client.post(
            f"/cabinets/{cabinet_id}/documents",
            headers=client.auth(alice),
            files={"upload": (name, payload, mime)},
        )
        assert response.status_code == 400, mime


def test_reject_oversize_upload(client, alice):
    cabinet_id = _alice_cabinet(client, alice)
    payload = b"x" * 512_001
    response = client.post(
        f"/cabinets/{cabinet_id}/documents",
        headers=client.auth(alice),
        files={"upload": ("big.txt", payload, "text/plain")},
    )
    assert response.status_code == 400


def test_stored_bytes_stay_in_upload_root(client, alice):
    if client.upload_root is None:
        pytest.skip("live HTTP client has no local upload_root")
    cabinet_id = _alice_cabinet(client, alice)
    response = client.post(
        f"/cabinets/{cabinet_id}/documents",
        headers=client.auth(alice),
        files={"upload": ("notes.txt", b"rooted", "text/plain")},
    )
    assert response.status_code == 201
    files = [p for p in client.upload_root.iterdir() if p.is_file() and p.name != "seed-admin-secret.txt"]
    assert files
    for path in files:
        assert path.resolve().parent == client.upload_root.resolve()
        assert path.suffix in {".txt", ".png", ".pdf"}
        assert ".." not in path.name
