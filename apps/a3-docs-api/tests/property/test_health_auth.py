"""Public health plus unauthenticated callers must not reach protected A3 routes."""

from tests.property.conftest import PNG_1X1

PROTECTED = (
    ("GET", "/auth/me"),
    ("GET", "/cabinets"),
    ("POST", "/cabinets"),
    ("GET", "/cabinets/1"),
    ("PUT", "/cabinets/1"),
    ("DELETE", "/cabinets/1"),
    ("GET", "/cabinets/1/documents"),
    ("GET", "/documents/1"),
    ("GET", "/documents/1/content"),
    ("DELETE", "/documents/1"),
    ("GET", "/admin/users"),
    ("GET", "/admin/cabinets"),
)


def test_health_is_public(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_protected_routes_require_auth(client):
    for method, path in PROTECTED:
        if method == "POST" and path == "/cabinets":
            response = client.post("/cabinets", json={"title": "x"})
        elif method == "PUT":
            response = client.put(path, json={"title": "x"})
        else:
            response = client.request(method, path)
        assert response.status_code == 401, f"{method} {path} -> {response.status_code}"


def test_upload_requires_auth(client):
    response = client.post(
        "/cabinets/1/documents",
        files={"upload": ("ok.txt", b"hello", "text/plain")},
    )
    assert response.status_code == 401
    png = client.post(
        "/cabinets/1/documents",
        files={"upload": ("ok.png", PNG_1X1, "image/png")},
    )
    assert png.status_code == 401
