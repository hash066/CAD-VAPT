"""ASVS V4: role separation between members and librarians; reservation limits."""


def test_member_forbidden_on_members_directory(client, alice):
    assert client.get("/members", headers=client.auth(alice)).status_code == 403


def test_librarian_sees_all_loans(client, librarian):
    response = client.get("/loans", headers=client.auth(librarian))
    assert response.status_code == 200
    assert {row["owner_id"] for row in response.json()} >= {1, 2}


def test_create_loan_owned_by_caller_ignores_body_owner(client, alice):
    response = client.post("/loans", json={"book_id": 3, "owner_id": 2}, headers=client.auth(alice))
    assert response.status_code == 201
    assert response.json()["owner_id"] == 1


def test_reservation_limit_per_book(client, alice, bob):
    first = client.post("/reservations", json={"book_id": 2}, headers=client.auth(alice))
    second = client.post("/reservations", json={"book_id": 2}, headers=client.auth(bob))
    assert first.status_code == 201 and second.status_code == 201
    third = client.post("/reservations", json={"book_id": 2}, headers=client.auth(alice))
    assert third.status_code == 409
