"""ASVS V12: loan attachment upload validates filename, MIME and ownership."""

from tests.property.conftest import PNG_1X1


def _post(client, token, loan_id, name, data, mime):
    return client.post(
        f"/loans/{loan_id}/attachments",
        headers=client.auth(token),
        files={"upload": (name, data, mime)},
    )


def test_valid_png_attachment(client, alice):
    response = _post(client, alice, 1, "receipt.png", PNG_1X1, "image/png")
    assert response.status_code == 201
    assert response.json()["original_name"] == "receipt.png"
    assert "stored_name" not in response.json()


def test_reject_traversal_filename(client, alice):
    for name in ("../x.png", "..\\x.png", "/etc/x.png", "a/../../x.png"):
        assert _post(client, alice, 1, name, PNG_1X1, "image/png").status_code == 400, name


def test_cannot_attach_to_other_members_loan(client, alice):
    assert _post(client, alice, 2, "ok.png", PNG_1X1, "image/png").status_code == 403
