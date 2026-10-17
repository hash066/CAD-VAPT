"""Role checks and response hygiene for the two A2 roles (member / manager)."""

SECRET_MARKERS = (
    "password_hash",
    "SUPER_SECRET_JWT_KEY_DO_NOT_LEAK",
    "dev-only-change-me",
)


def _assert_clean(payload: str) -> None:
    lowered = payload.lower()
    for marker in SECRET_MARKERS:
        assert marker.lower() not in lowered
    assert "pbkdf2" not in lowered


def test_alice_forbidden_on_admin_roster(client, alice, manager):
    assert client.get("/admin/roster", headers=client.auth(alice)).status_code == 403
    ok = client.get("/admin/roster", headers=client.auth(manager))
    assert ok.status_code == 200
    names = {row["username"] for row in ok.json()}
    assert names == {"alice", "manager"}
    for row in ok.json():
        assert "password" not in row
        assert "password_hash" not in row


def test_login_and_me_have_no_secrets(client, alice):
    login = client.post("/auth/login", json={"username": "alice", "password": "alicepass"})
    _assert_clean(login.text)
    me = client.get("/auth/me", headers=client.auth(alice))
    assert me.status_code == 200
    _assert_clean(me.text)
    assert me.json()["role"] == "member"
    assert set(me.json()) == {"id", "username", "role"}


def test_sql_probes_do_not_cross_tenant(client, alice, manager):
    headers = client.auth(alice)
    probes = ("' OR 1=1 --", "'; DROP TABLE tasks;--", "manager private")
    for probe in probes:
        created = client.post("/tasks", json={"title": probe, "body": probe}, headers=headers)
        assert created.status_code == 201, probe
        assert created.json()["title"] == probe
    listing = client.get("/tasks", headers=headers)
    assert listing.status_code == 200
    manager_task = client.get("/tasks/1", headers=client.auth(manager)).json()
    assert manager_task["title"] == "manager private"
    assert not any(row["id"] == manager_task["id"] for row in listing.json())
    assert client.get("/health").status_code == 200
