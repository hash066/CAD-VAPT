"""Role checks, billing isolation, and response hygiene."""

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


def test_alice_forbidden_on_finance_ledger(client, alice, finance):
    assert client.get("/finance/ledger", headers=client.auth(alice)).status_code == 403
    ok = client.get("/finance/ledger", headers=client.auth(finance))
    assert ok.status_code == 200
    names = {row["username"] for row in ok.json()}
    assert names == {"alice", "finance"}
    for row in ok.json():
        assert "password" not in row
        assert "password_hash" not in row


def test_login_and_me_have_no_secrets(client, alice):
    login = client.post("/auth/login", json={"username": "alice", "password": "alicepass"})
    _assert_clean(login.text)
    me = client.get("/auth/me", headers=client.auth(alice))
    assert me.status_code == 200
    _assert_clean(me.text)
    assert me.json()["role"] == "customer"
    assert set(me.json()) == {"id", "username", "role", "plan"}


def test_checkout_is_own_account_only_and_has_no_secrets(client, alice, finance):
    paid = client.post(
        "/billing/checkout",
        json={"amount_cents": 499},
        headers=client.auth(alice),
    )
    assert paid.status_code == 201
    _assert_clean(paid.text)
    assert paid.json()["plan"] == "pro"
    alice_status = client.get("/billing/status", headers=client.auth(alice))
    assert alice_status.status_code == 200
    assert alice_status.json()["username"] == "alice"
    assert alice_status.json()["payment_count"] == 1
    finance_status = client.get("/billing/status", headers=client.auth(finance))
    assert finance_status.status_code == 200
    assert finance_status.json()["username"] == "finance"
    assert finance_status.json()["payment_count"] == 0
    assert finance_status.json()["plan"] == "free"


def test_sql_probes_do_not_cross_tenant(client, alice, finance):
    headers = client.auth(alice)
    probes = ("' OR 1=1 --", "'; DROP TABLE invoices;--", "finance private")
    for probe in probes:
        created = client.post(
            "/invoices",
            json={"title": probe, "amount_cents": 10},
            headers=headers,
        )
        assert created.status_code == 201, probe
        assert created.json()["title"] == probe
    listing = client.get("/invoices", headers=headers)
    assert listing.status_code == 200
    finance_invoice = client.get("/invoices/1", headers=client.auth(finance)).json()
    assert finance_invoice["title"] == "finance private"
    assert not any(row["id"] == finance_invoice["id"] for row in listing.json())
    assert client.get("/health").status_code == 200
