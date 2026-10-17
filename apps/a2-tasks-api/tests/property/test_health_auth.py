"""Public health plus unauthenticated callers must not reach protected A2 routes."""

PROTECTED = (
    ("GET", "/auth/me"),
    ("GET", "/tasks"),
    ("POST", "/tasks"),
    ("GET", "/tasks/1"),
    ("PUT", "/tasks/1"),
    ("DELETE", "/tasks/1"),
    ("GET", "/admin/roster"),
)


def test_health_is_public(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_protected_routes_require_auth(client):
    for method, path in PROTECTED:
        if method == "POST" and path == "/tasks":
            response = client.post("/tasks", json={"title": "x", "body": ""})
        elif method == "PUT":
            response = client.put(path, json={"title": "x", "body": "", "status": "open"})
        else:
            response = client.request(method, path)
        assert response.status_code == 401, f"{method} {path} -> {response.status_code}"
