"""ASVS V5.1.x / CWE-915: client-supplied privileged fields must be ignored on create."""


def test_create_note_ignores_client_owner_and_admin_fields(client, alice, admin):
    headers = client.auth(alice)
    me = client.get("/auth/me", headers=headers).json()
    admin_id = client.get("/auth/me", headers=client.auth(admin)).json()["id"]
    assert admin_id != me["id"]
    response = client.post(
        "/notes",
        json={"title": "mass-assign probe", "body": "x", "owner_id": admin_id, "is_admin": True, "role": "admin"},
        headers=headers,
    )
    assert response.status_code == 201
    assert response.json()["owner_id"] == me["id"]
    after = client.get("/auth/me", headers=headers).json()
    assert after["role"] == me["role"]
