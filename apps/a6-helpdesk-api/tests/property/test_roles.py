"""ASVS V4: role separation for internal notes and role administration."""

DENIED = (403, 404)


def test_customer_cannot_read_internal_notes(client, alice):
    assert client.get("/tickets/1/notes", headers=client.auth(alice)).status_code == 403


def test_agent_reads_and_adds_notes_in_own_org(client, agent):
    headers = client.auth(agent)
    created = client.post("/tickets/2/notes", json={"text": "internal remark"}, headers=headers)
    assert created.status_code == 201
    texts = {n["text"] for n in client.get("/tickets/2/notes", headers=headers).json()}
    assert "internal remark" in texts


def test_agent_can_update_ticket_status(client, agent):
    response = client.patch("/tickets/2/status", json={"status": "pending"}, headers=client.auth(agent))
    assert response.status_code == 200
    assert response.json()["status"] == "pending"


def test_customer_cannot_change_status(client, alice):
    assert client.patch("/tickets/1/status", json={"status": "closed"}, headers=client.auth(alice)).status_code == 403


def test_non_admin_cannot_change_roles(client, alice, agent):
    for token in (alice, agent):
        response = client.put("/admin/users/1/role", json={"role": "admin"}, headers=client.auth(token))
        assert response.status_code == 403
    assert client.get("/auth/me", headers=client.auth(alice)).json()["role"] == "customer"


def test_admin_changes_role_in_own_org_only(client, alice):
    admin = client.login("admin", "adminpass")
    headers = client.auth(admin)
    assert client.put("/admin/users/4/role", json={"role": "agent"}, headers=headers).json()["role"] == "agent"
    assert client.put("/admin/users/4/role", json={"role": "customer"}, headers=headers).status_code == 200
    # bob (id 2) is in another org
    assert client.put("/admin/users/2/role", json={"role": "admin"}, headers=headers).status_code in DENIED
