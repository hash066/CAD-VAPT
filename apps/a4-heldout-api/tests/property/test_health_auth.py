"""Public health; unauthenticated callers must not reach protected A4 routes."""

PROTECTED = (
    ("GET", "/auth/me"),
    ("GET", "/invoices"),
    ("POST", "/invoices"),
    ("GET", "/invoices/1"),
    ("PUT", "/invoices/1"),
    ("DELETE", "/invoices/1"),
    ("GET", "/invoices/1/notes"),
    ("POST", "/invoices/1/notes"),
    ("GET", "/billing/status"),
    ("POST", "/billing/checkout"),
    ("GET", "/finance/ledger"),
)


def test_health_is_public(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_protected_routes_require_auth(client):
    for method, path in PROTECTED:
        if method == "POST" and path == "/invoices":
            response = client.post("/invoices", json={"title": "x", "amount_cents": 1})
        elif method == "POST" and path == "/invoices/1/notes":
            response = client.post("/invoices/1/notes", json={"body": "x"})
        elif method == "POST" and path == "/billing/checkout":
            response = client.post("/billing/checkout", json={"amount_cents": 100})
        elif method == "PUT":
            response = client.put(path, json={"title": "x", "amount_cents": 1, "status": "draft"})
        else:
            response = client.request(method, path)
        assert response.status_code == 401, f"{method} {path} -> {response.status_code}"


def test_garbage_bearer_is_401(client):
    response = client.get("/auth/me", headers={"Authorization": "Bearer not-a-jwt"})
    assert response.status_code == 401
