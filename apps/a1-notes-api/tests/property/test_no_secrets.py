"""Responses must not leak password hashes, JWT secret, or credential fields."""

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


def test_login_and_me_have_no_secrets(client, alice):
    login = client.post("/auth/login", json={"username": "alice", "password": "alicepass"})
    _assert_clean(login.text)
    me = client.get("/auth/me", headers=client.auth(alice))
    assert me.status_code == 200
    _assert_clean(me.text)
    assert set(me.json()) == {"id", "username", "role"}


def test_notes_and_errors_have_no_secrets(client, alice):
    created = client.post("/notes", json={"title": "t", "body": "b"}, headers=client.auth(alice))
    _assert_clean(created.text)
    listing = client.get("/notes", headers=client.auth(alice))
    _assert_clean(listing.text)
    missing = client.get("/notes/99999", headers=client.auth(alice))
    _assert_clean(missing.text)
    denied = client.get("/notes/1", headers=client.auth(alice))
    _assert_clean(denied.text)
    bad_login = client.post("/auth/login", json={"username": "alice", "password": "wrong"})
    _assert_clean(bad_login.text)
    assert "alicepass" not in bad_login.text
