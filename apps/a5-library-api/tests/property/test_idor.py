"""ASVS V4: object-level authorization on loans, reservations and members."""


def test_member_cannot_read_other_members_loan(client, alice):
    # loan 2 belongs to bob
    assert client.get("/loans/2", headers=client.auth(alice)).status_code == 403


def test_member_cannot_renew_other_members_loan(client, alice, bob):
    assert client.post("/loans/2/renew", headers=client.auth(alice)).status_code == 403
    own = client.get("/loans/2", headers=client.auth(bob)).json()
    assert own["renewals"] == 0


def test_member_can_renew_own_loan(client, bob):
    response = client.post("/loans/2/renew", headers=client.auth(bob))
    assert response.status_code == 200
    assert response.json()["renewals"] >= 1


def test_loan_list_only_contains_own_rows(client, alice):
    response = client.get("/loans", headers=client.auth(alice))
    assert response.status_code == 200
    rows = response.json()
    assert rows
    assert {row["owner_id"] for row in rows} == {1}


def test_member_cannot_delete_other_members_reservation(client, alice):
    # reservation 1 belongs to bob
    assert client.delete("/reservations/1", headers=client.auth(alice)).status_code == 403


def test_member_reads_only_own_profile(client, alice):
    assert client.get("/members/1", headers=client.auth(alice)).status_code == 200
    assert client.get("/members/2", headers=client.auth(alice)).status_code == 403
