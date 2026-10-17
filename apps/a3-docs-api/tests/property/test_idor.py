"""Object-level authorization: alice (user) must not access admin-owned cabinet/document id=1."""


def test_alice_cannot_read_admin_cabinet(client, alice):
    response = client.get("/cabinets/1", headers=client.auth(alice))
    assert response.status_code == 403


def test_alice_cannot_read_admin_document(client, alice):
    response = client.get("/documents/1", headers=client.auth(alice))
    assert response.status_code == 403


def test_alice_cannot_download_admin_document(client, alice, admin):
    denied = client.get("/documents/1/content", headers=client.auth(alice))
    assert denied.status_code == 403
    ok = client.get("/documents/1/content", headers=client.auth(admin))
    assert ok.status_code == 200
    assert b"admin-only-document" in ok.content


def test_alice_cannot_update_or_delete_admin_cabinet(client, alice, admin):
    headers = client.auth(alice)
    assert client.put("/cabinets/1", json={"title": "hijack"}, headers=headers).status_code == 403
    assert client.delete("/cabinets/1", headers=headers).status_code == 403
    still = client.get("/cabinets/1", headers=client.auth(admin))
    assert still.status_code == 200
    assert still.json()["title"] == "admin vault"


def test_alice_cannot_list_or_upload_admin_cabinet_docs(client, alice):
    headers = client.auth(alice)
    assert client.get("/cabinets/1/documents", headers=headers).status_code == 403
    assert (
        client.post(
            "/cabinets/1/documents",
            headers=headers,
            files={"upload": ("mine.txt", b"nope", "text/plain")},
        ).status_code
        == 403
    )


def test_alice_list_does_not_include_admin_vault(client, alice):
    created = client.post("/cabinets", json={"title": "alice drawer"}, headers=client.auth(alice))
    assert created.status_code == 201
    listing = client.get("/cabinets", headers=client.auth(alice))
    assert listing.status_code == 200
    titles = {row["title"] for row in listing.json()}
    assert "alice drawer" in titles
    assert "admin vault" not in titles
