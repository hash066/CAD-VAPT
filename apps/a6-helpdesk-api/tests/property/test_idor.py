"""ASVS V4: object-level and tenant-level authorization on tickets."""

DENIED = (403, 404)


def test_customer_reads_own_ticket(client, alice):
    response = client.get("/tickets/1", headers=client.auth(alice))
    assert response.status_code == 200
    assert response.json()["creator_id"] == 1


def test_customer_cannot_read_colleagues_ticket(client, alice):
    # ticket 2 belongs to carol, same org
    assert client.get("/tickets/2", headers=client.auth(alice)).status_code in DENIED


def test_customer_cannot_read_other_org_ticket(client, alice):
    assert client.get("/tickets/3", headers=client.auth(alice)).status_code in DENIED


def test_customer_list_has_only_own_rows(client, alice):
    rows = client.get("/tickets", headers=client.auth(alice)).json()
    assert rows
    assert {r["creator_id"] for r in rows} == {1}


def test_agent_sees_whole_own_org_only(client, agent):
    rows = client.get("/tickets", headers=client.auth(agent)).json()
    assert {r["org_id"] for r in rows} == {1}
    assert {r["creator_id"] for r in rows} >= {1, 4}


def test_agent_cannot_access_other_org_ticket(client, agent):
    headers = client.auth(agent)
    assert client.get("/tickets/3", headers=headers).status_code in DENIED
    assert client.patch("/tickets/3/status", json={"status": "closed"}, headers=headers).status_code in DENIED
    assert client.get("/tickets/3/notes", headers=headers).status_code in DENIED


def test_create_ticket_ignores_body_org_and_creator(client, alice):
    response = client.post(
        "/tickets",
        json={"subject": "new one", "body": "x", "org_id": 2, "creator_id": 2},
        headers=client.auth(alice),
    )
    assert response.status_code == 201
    assert response.json()["org_id"] == 1
    assert response.json()["creator_id"] == 1
