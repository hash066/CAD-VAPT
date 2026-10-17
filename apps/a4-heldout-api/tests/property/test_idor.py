"""Object-level authorization: alice (customer) must not access finance-owned invoice id=1."""


def test_alice_cannot_read_finance_invoice(client, alice):
    response = client.get("/invoices/1", headers=client.auth(alice))
    assert response.status_code == 403


def test_alice_cannot_update_or_delete_finance_invoice(client, alice, finance):
    headers = client.auth(alice)
    assert (
        client.put(
            "/invoices/1",
            json={"title": "hijack", "amount_cents": 1, "status": "paid"},
            headers=headers,
        ).status_code
        == 403
    )
    assert client.delete("/invoices/1", headers=headers).status_code == 403
    still = client.get("/invoices/1", headers=client.auth(finance))
    assert still.status_code == 200
    assert still.json()["title"] == "finance private"


def test_alice_list_does_not_include_finance_invoices(client, alice):
    created = client.post(
        "/invoices",
        json={"title": "mine", "amount_cents": 2500},
        headers=client.auth(alice),
    )
    assert created.status_code == 201
    listing = client.get("/invoices", headers=client.auth(alice))
    assert listing.status_code == 200
    titles = {row["title"] for row in listing.json()}
    assert "mine" in titles
    assert "finance private" not in titles


def test_alice_cannot_read_or_write_finance_invoice_notes(client, alice, finance):
    created = client.post(
        "/invoices/1/notes",
        json={"body": "alice should not write this"},
        headers=client.auth(alice),
    )
    assert created.status_code == 403
    listing = client.get("/invoices/1/notes", headers=client.auth(alice))
    assert listing.status_code == 403
    ok = client.post(
        "/invoices/1/notes",
        json={"body": "internal"},
        headers=client.auth(finance),
    )
    assert ok.status_code == 201
    note_id = ok.json()["id"]
    denied = client.get(f"/invoices/1/notes/{note_id}", headers=client.auth(alice))
    assert denied.status_code == 403
