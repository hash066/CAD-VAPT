"""Negative injection probes against OUR toy app: payloads stored as data, not executed."""

PROBES = (
    "' OR 1=1 --",
    "'; DROP TABLE notes;--",
    "admin private",
    '{"$gt": ""}',
)


def test_sql_probes_do_not_cross_tenant_or_break_store(client, alice, admin):
    headers = client.auth(alice)
    for probe in PROBES:
        created = client.post("/notes", json={"title": probe, "body": probe}, headers=headers)
        assert created.status_code == 201, probe
        assert created.json()["title"] == probe

    listing = client.get("/notes", headers=headers)
    assert listing.status_code == 200
    titles = [row["title"] for row in listing.json()]
    for probe in PROBES:
        assert probe in titles
    assert all(row["owner_id"] != 0 for row in listing.json())
    # Alice's list still must not include the seeded admin-owned note.
    admin_note = client.get("/notes/1", headers=client.auth(admin)).json()
    assert admin_note["title"] == "admin private"
    assert not any(row["id"] == admin_note["id"] for row in listing.json())

    # Store still serves notes after DROP-shaped payload.
    assert client.get("/health").status_code == 200
    assert client.get("/notes", headers=client.auth(admin)).status_code == 200
