"""ASVS V8.2.x / CWE-525: authenticated responses must not be publicly cacheable."""


def test_auth_me_is_not_publicly_cacheable(client, alice):
    response = client.get("/auth/me", headers=client.auth(alice))
    assert response.status_code == 200
    cache_control = response.headers.get("cache-control", "").lower()
    assert "public" not in cache_control
