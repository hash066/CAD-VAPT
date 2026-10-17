"""ASVS V12: reject path traversal and disallowed MIME; accept a strict whitelist."""

from tests.property.conftest import PNG_1X1


def _alice_note(client, alice) -> int:
    response = client.post(
        "/notes",
        json={"title": "with file", "body": ""},
        headers=client.auth(alice),
    )
    assert response.status_code == 201
    return response.json()["id"]


def test_valid_png_upload(client, alice):
    note_id = _alice_note(client, alice)
    response = client.post(
        f"/notes/{note_id}/files",
        headers=client.auth(alice),
        files={"upload": ("shot.png", PNG_1X1, "image/png")},
    )
    assert response.status_code == 201
    body = response.json()
    assert body["mime"] == "image/png"
    assert body["original_name"] == "shot.png"
    assert "stored_name" not in body
    assert ".." not in str(body)


def test_reject_path_traversal_filename(client, alice):
    note_id = _alice_note(client, alice)
    for name in ("../etc/passwd", "..\\windows\\system32\\config", "/tmp/x.png", "a/../../x.png"):
        response = client.post(
            f"/notes/{note_id}/files",
            headers=client.auth(alice),
            files={"upload": (name, PNG_1X1, "image/png")},
        )
        assert response.status_code == 400, name


def test_reject_disallowed_mime(client, alice):
    note_id = _alice_note(client, alice)
    for mime, name, payload in (
        ("text/html", "x.html", b"<script>alert(1)</script>"),
        ("application/x-msdownload", "x.exe", b"MZ"),
        ("application/octet-stream", "x.bin", b"\x00\x01"),
    ):
        response = client.post(
            f"/notes/{note_id}/files",
            headers=client.auth(alice),
            files={"upload": (name, payload, mime)},
        )
        assert response.status_code == 400, mime
