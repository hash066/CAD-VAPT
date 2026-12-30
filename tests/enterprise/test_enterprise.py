"""Fast tests for the synthetic-enterprise generator, scanner scoring and honey tripwire."""

import base64

import pytest
from fastapi.testclient import TestClient

from enterprise.demo import attacker_script, benign_script, build_decoy
from enterprise.gen import (CROSS_TENANT_LIST, DISCLOSURE_KINDS, MISSING_OWNER_READ, build_app, generate_company,
                            sign_token, verify_token)
from enterprise.study import aggregate, scan_company, score
from enterprise.tripwire import AlarmLog, seed_honey


def _first_with(kind: str) -> int:
    return next(s for s in range(7001, 7200) if any(f.kind == kind for f in generate_company(s).faults))


def _clean_seed() -> int:
    return next(s for s in range(7001, 7200) if not generate_company(s).faults)


def test_generator_is_deterministic_and_varied():
    assert generate_company(7001) == generate_company(7001)
    assert generate_company(7001) != generate_company(7002)
    assert len({generate_company(s).name for s in range(7001, 7011)}) > 5


def test_ground_truth_ops_exist_in_openapi_and_faults_are_unique_per_slot():
    for seed in range(7001, 7004):
        c = generate_company(seed)
        app, _ = build_app(c)
        paths = {f"{m.upper()} {p}" for p, item in app.openapi()["paths"].items() for m in item}
        assert all(f.op in paths for f in c.faults), seed
        assert len({(f.resource, f.action) for f in c.faults}) == len(c.faults)


def test_forced_fault_count_is_honoured():
    assert generate_company(7001, n_faults=0).faults == ()
    assert len(generate_company(7001, n_faults=3).faults) == 3


def test_token_rejects_tampering_and_alg_none():
    tok = sign_token("k", 5)
    assert verify_token("k", tok) == 5
    assert verify_token("other", tok) is None
    head = base64.urlsafe_b64encode(b'{"alg":"none"}').rstrip(b"=").decode()
    assert verify_token("k", f"{head}.{tok.split('.')[1]}.") is None
    assert verify_token("k", "garbage") is None


def test_fresh_sqlite_per_build():
    c = generate_company(7001)
    _, s1 = build_app(c)
    _, s2 = build_app(c)
    assert s1.path != s2.path
    s1.delete_item(c.resources[0], 1)
    assert s2.get_item(c.resources[0], 1) is not None


def test_scanner_detects_injected_faults_and_flags_nothing_on_clean_company():
    seed = _first_with(MISSING_OWNER_READ)
    row = score(generate_company(seed), scan_company(generate_company(seed)))
    assert row["faults"] and not row["missed"], row
    assert not row["finding_pairs_fp"], row
    clean = generate_company(_clean_seed())
    crow = score(clean, scan_company(clean))
    assert crow["findings"] == [], crow["findings"]


def test_aggregate_arithmetic():
    rows = [{"faults": [{"kind": "A", "op": "x"}, {"kind": "B", "op": "y"}], "detected": ["A x"], "missed": ["B y"],
             "finding_pairs_tp": ["R1 x"], "finding_pairs_fp": ["R6 z"], "decoys": [], "decoys_flagged": [],
             "findings": [{}], "seed_failures": {}, "ext_errors": {}, "requests": 10, "seconds": 1.0}]
    agg = aggregate(rows)
    assert agg["recall"] == 0.5 and agg["precision_all_rules"] == 0.5 and agg["precision_core_R1_R5"] == 1.0


def test_tripwire_alarms_on_disclosure_to_nonowner_and_does_not_block():
    seed = _first_with(MISSING_OWNER_READ)
    c = generate_company(seed)
    app, _store, registry, log = build_decoy(c)
    rec = next(r for r in registry.records if f"/{r.resource}/" and any(
        f.kind == MISSING_OWNER_READ and f.resource == r.resource for f in c.faults))
    with TestClient(app, base_url="http://decoy.local") as cl:
        e = c.logins[1]
        tok = cl.post("/auth/login", json={"username": e.username, "password": e.password}).json()["access_token"]
        r = cl.get(f"/{rec.resource}/{rec.rid}", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200 and rec.marker in r.text  # forwarded unchanged
    assert [a.record for a in log.alarms] == [rec.label]
    assert log.alarms[0].actor_id == e.id


def test_no_alarm_when_access_control_holds():
    c = generate_company(_clean_seed())
    app, _store, registry, log = build_decoy(c)
    with TestClient(app, base_url="http://decoy.local") as cl:
        run = attacker_script(cl, c, log, lambda _l: None)
    assert run.foreign_real == 0 and run.foreign_honey == 0 and log.alarms == []


def test_full_enumeration_alarms_on_every_disclosure_fault_company():
    seeds = [s for s in range(7001, 7040) if any(f.kind in DISCLOSURE_KINDS for f in generate_company(s).faults)][:3]
    assert seeds
    for s in seeds:
        c = generate_company(s)
        app, _store, _reg, log = build_decoy(c)
        with TestClient(app, base_url="http://decoy.local") as cl:
            run = attacker_script(cl, c, log, lambda _l: None)
        assert log.alarms, s
        assert run.first_alarm_request is not None and run.foreign_honey > 0


def test_benign_user_quiet_without_cross_tenant_list():
    s = next(s for s in range(7001, 7100) if not any(f.kind == CROSS_TENANT_LIST for f in generate_company(s).faults))
    c = generate_company(s)
    app, _store, _reg, log = build_decoy(c)
    with TestClient(app, base_url="http://decoy.local") as cl:
        benign_script(cl, c, log, lambda _l: None)
    assert log.alarms == []


def test_honey_ids_interleaved_and_owner_is_decoy():
    c = generate_company(7001)
    app, store = build_app(c)
    reg = seed_honey(store, c, per_resource=3)
    assert len(reg.records) == 3 * len(c.resources)
    for rec in reg.records:
        assert store.get_item(rec.resource, rec.rid)["owner_id"] == c.honey_employee.id
        assert rec.owner_id not in (c.logins[0].id, c.logins[1].id)
    ids = sorted(r.rid for r in reg.records if r.resource == c.resources[0])
    assert ids != list(range(ids[0], ids[0] + len(ids))) or len(ids) < 2  # not one contiguous block
    assert c.honey_employee.password == "!"  # nobody can log in as the decoy owner
