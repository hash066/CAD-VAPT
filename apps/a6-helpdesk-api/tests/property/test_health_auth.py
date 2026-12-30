"""ASVS V2/V4: public health, authentication required, bad credentials rejected."""

PROTECTED = (
    ("GET", "/auth/me"),
    ("GET", "/tickets"),
    ("POST", "/tickets"),
    ("GET", "/tickets/1"),
    ("PATCH", "/tickets/1/status"),
    ("GET", "/tickets/1/notes"),
    ("POST", "/tickets/1/notes"),
    ("PUT", "/admin/users/1/role"),
)


def test_health_is_public(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_protected_routes_require_auth(client):
    for method, path in PROTECTED:
        assert client.request(method, path).status_code == 401, (method, path)


def test_login_rejects_bad_password(client):
    response = client.post("/auth/login", json={"username": "agent", "password": "nope"})
    assert response.status_code == 401
    assert "access_token" not in response.text
