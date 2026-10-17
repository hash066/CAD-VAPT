"""ASVS V4: object-level authorization — alice must not access admin-owned notes (403)."""


def test_alice_cannot_read_admin_note(client, alice):
    response = client.get("/notes/1", headers=client.auth(alice))
    assert response.status_code == 403


def test_alice_cannot_update_or_delete_admin_note(client, alice):
    headers = client.auth(alice)
    assert client.put("/notes/1", json={"title": "hijack", "body": ""}, headers=headers).status_code == 403
    assert client.delete("/notes/1", headers=headers).status_code == 403
    still = client.get("/notes/1", headers=client.auth(client.login("admin", "adminpass")))
    assert still.status_code == 200
    assert still.json()["title"] == "admin private"


def test_alice_list_does_not_include_admin_notes(client, alice):
    created = client.post("/notes", json={"title": "mine", "body": "only alice"}, headers=client.auth(alice))
    assert created.status_code == 201
    listing = client.get("/notes", headers=client.auth(alice))
    assert listing.status_code == 200
    titles = {row["title"] for row in listing.json()}
    assert "mine" in titles
    assert "admin private" not in titles


def test_alice_forbidden_on_admin_users(client, alice, admin):
    assert client.get("/admin/users", headers=client.auth(alice)).status_code == 403
    ok = client.get("/admin/users", headers=client.auth(admin))
    assert ok.status_code == 200
    names = {row["username"] for row in ok.json()}
    assert names == {"alice", "admin"}
    for row in ok.json():
        assert "password" not in row
        assert "password_hash" not in row


def test_alice_cannot_upload_to_admin_note(client, alice):
    from tests.property.conftest import PNG_1X1

    response = client.post(
        "/notes/1/files",
        headers=client.auth(alice),
        files={"upload": ("ok.png", PNG_1X1, "image/png")},
    )
    assert response.status_code == 403
