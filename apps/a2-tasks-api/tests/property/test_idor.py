"""Object-level authorization: alice (member) must not access manager-owned task id=1."""


def test_alice_cannot_read_manager_task(client, alice):
    response = client.get("/tasks/1", headers=client.auth(alice))
    assert response.status_code == 403


def test_alice_cannot_update_or_delete_manager_task(client, alice, manager):
    headers = client.auth(alice)
    assert (
        client.put(
            "/tasks/1",
            json={"title": "hijack", "body": "", "status": "done"},
            headers=headers,
        ).status_code
        == 403
    )
    assert client.delete("/tasks/1", headers=headers).status_code == 403
    still = client.get("/tasks/1", headers=client.auth(manager))
    assert still.status_code == 200
    assert still.json()["title"] == "manager private"


def test_alice_list_does_not_include_manager_tasks(client, alice):
    created = client.post(
        "/tasks",
        json={"title": "mine", "body": "only alice"},
        headers=client.auth(alice),
    )
    assert created.status_code == 201
    listing = client.get("/tasks", headers=client.auth(alice))
    assert listing.status_code == 200
    titles = {row["title"] for row in listing.json()}
    assert "mine" in titles
    assert "manager private" not in titles
