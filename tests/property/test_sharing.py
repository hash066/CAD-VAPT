"""Invoice sharing: owner shares read-only with another user; unshared invoices stay owner-only.

Seed users are alice (customer) and finance (finance role). The finance role reads every
invoice by design, so these tests use finance as the owner and alice as the customer recipient.
"""


def _create_invoice(client, token, title="shared invoice"):
    created = client.post(
        "/invoices",
        json={"title": title, "amount_cents": 1200},
        headers=client.auth(token),
    )
    assert created.status_code == 201
    return created.json()["id"]


def _share(client, token, invoice_id, username):
    return client.post(
        f"/invoices/{invoice_id}/shares",
        json={"username": username},
        headers=client.auth(token),
    )


def test_owner_shares_and_recipient_can_get(client, alice, finance):
    invoice_id = _create_invoice(client, finance, title="share me")
    assert client.get(f"/invoices/{invoice_id}", headers=client.auth(alice)).status_code == 403
    shared = _share(client, finance, invoice_id, "alice")
    assert shared.status_code == 201
    assert shared.json() == {"invoice_id": invoice_id, "username": "alice", "access": "read"}
    got = client.get(f"/invoices/{invoice_id}", headers=client.auth(alice))
    assert got.status_code == 200
    assert got.json()["title"] == "share me"


def test_shared_invoice_appears_in_recipient_list(client, alice, finance):
    invoice_id = _create_invoice(client, finance, title="listed when shared")
    assert _share(client, finance, invoice_id, "alice").status_code == 201
    listing = client.get("/invoices", headers=client.auth(alice))
    assert listing.status_code == 200
    assert invoice_id in {row["id"] for row in listing.json()}


def test_recipient_is_read_only(client, alice, finance):
    invoice_id = _create_invoice(client, finance, title="read only")
    assert _share(client, finance, invoice_id, "alice").status_code == 201
    headers = client.auth(alice)
    assert (
        client.put(
            f"/invoices/{invoice_id}",
            json={"title": "hijack", "amount_cents": 1, "status": "paid"},
            headers=headers,
        ).status_code
        == 403
    )
    assert client.delete(f"/invoices/{invoice_id}", headers=headers).status_code == 403
    assert client.get(f"/invoices/{invoice_id}/notes", headers=headers).status_code == 403
    assert client.get(f"/invoices/{invoice_id}", headers=headers).json()["title"] == "read only"


def test_recipient_cannot_share_further(client, alice, finance):
    invoice_id = _create_invoice(client, finance, title="no reshare")
    assert _share(client, finance, invoice_id, "alice").status_code == 201
    assert _share(client, alice, invoice_id, "finance").status_code == 403


def test_unshared_invoice_stays_owner_only(client, alice, finance):
    invoice_id = _create_invoice(client, finance, title="private to finance")
    assert client.get(f"/invoices/{invoice_id}", headers=client.auth(alice)).status_code == 403
    listing = client.get("/invoices", headers=client.auth(alice))
    assert invoice_id not in {row["id"] for row in listing.json()}


def test_share_requires_existing_user_and_not_self(client, finance):
    invoice_id = _create_invoice(client, finance, title="share checks")
    assert _share(client, finance, invoice_id, "nobody").status_code == 404
    assert _share(client, finance, invoice_id, "finance").status_code == 400


def test_share_requires_auth_and_strict_owner(client, alice, finance):
    invoice_id = _create_invoice(client, finance, title="owner only sharing")
    unauthenticated = client.post(f"/invoices/{invoice_id}/shares", json={"username": "alice"})
    assert unauthenticated.status_code == 401
    # a non-owner customer cannot share someone else's invoice
    assert _share(client, alice, invoice_id, "alice").status_code == 403
    assert _share(client, finance, invoice_id, "alice").status_code == 201
