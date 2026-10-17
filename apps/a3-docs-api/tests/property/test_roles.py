"""Role checks and response hygiene for A3 roles (user / admin)."""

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


def test_alice_forbidden_on_admin_roster(client, alice, admin):
    assert client.get("/admin/users", headers=client.auth(alice)).status_code == 403
    assert client.get("/admin/cabinets", headers=client.auth(alice)).status_code == 403
    ok = client.get("/admin/users", headers=client.auth(admin))
    assert ok.status_code == 200
    names = {row["username"] for row in ok.json()}
    assert names == {"alice", "admin"}
    for row in ok.json():
        assert "password" not in row
        assert "password_hash" not in row
    vaults = client.get("/admin/cabinets", headers=client.auth(admin))
    assert vaults.status_code == 200
    assert any(row["title"] == "admin vault" for row in vaults.json())


def test_login_and_me_have_no_secrets(client, alice):
    login = client.post("/auth/login", json={"username": "alice", "password": "alicepass"})
    _assert_clean(login.text)
    me = client.get("/auth/me", headers=client.auth(alice))
    assert me.status_code == 200
    _assert_clean(me.text)
    assert me.json()["role"] == "user"
    assert set(me.json()) == {"id", "username", "role"}


def test_sql_probes_do_not_cross_tenant(client, alice, admin):
    headers = client.auth(alice)
    probes = ("' OR 1=1 --", "'; DROP TABLE cabinets;--", "admin vault")
    for probe in probes:
        created = client.post("/cabinets", json={"title": probe}, headers=headers)
        assert created.status_code == 201, probe
        assert created.json()["title"] == probe
    listing = client.get("/cabinets", headers=headers)
    assert listing.status_code == 200
    admin_cab = client.get("/cabinets/1", headers=client.auth(admin)).json()
    assert admin_cab["title"] == "admin vault"
    assert not any(row["id"] == admin_cab["id"] for row in listing.json())
    assert client.get("/health").status_code == 200
