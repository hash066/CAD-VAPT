"""ASVS V2/V4: public health, authentication required, bad credentials rejected."""

PROTECTED = (
    ("GET", "/auth/me"),
    ("GET", "/books"),
    ("GET", "/loans"),
    ("POST", "/loans"),
    ("GET", "/loans/1"),
    ("POST", "/loans/1/renew"),
    ("GET", "/members"),
    ("GET", "/members/1"),
    ("GET", "/reservations"),
    ("POST", "/reservations"),
    ("DELETE", "/reservations/1"),
)


def test_health_is_public(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_protected_routes_require_auth(client):
    for method, path in PROTECTED:
        response = client.request(method, path)
        assert response.status_code == 401, (method, path)


def test_login_rejects_bad_password(client):
    response = client.post("/auth/login", json={"username": "alice", "password": "wrong"})
    assert response.status_code == 401
    assert "access_token" not in response.text
