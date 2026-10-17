"""ASVS V2/V4: unauthenticated callers must not reach protected resources (401)."""

PROTECTED = (
    ("GET", "/auth/me"),
    ("GET", "/notes"),
    ("POST", "/notes"),
    ("GET", "/notes/1"),
    ("PUT", "/notes/1"),
    ("DELETE", "/notes/1"),
    ("GET", "/admin/users"),
)


def test_health_is_public(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_protected_routes_require_auth(client):
    for method, path in PROTECTED:
        response = client.request(method, path)
        if method == "POST" and path == "/notes":
            response = client.post("/notes", json={"title": "x", "body": ""})
        elif method == "PUT":
            response = client.put(path, json={"title": "x", "body": ""})
        assert response.status_code == 401, f"{method} {path} -> {response.status_code}"


def test_upload_requires_auth(client):
    from tests.property.conftest import PNG_1X1

    response = client.post(
        "/notes/1/files",
        files={"upload": ("ok.png", PNG_1X1, "image/png")},
    )
    assert response.status_code == 401
