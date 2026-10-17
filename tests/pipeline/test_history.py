from __future__ import annotations

from pipeline.history import HistoryStore, history_reselector
from pipeline.schemas import ImpactSet, TestDelta


def test_record_and_previous_failed():
    store = HistoryStore()
    store.record("v0", failed_tests=[], passed_tests=["tests/property/test_idor.py"])
    store.record("v1", failed_tests=["tests/property/test_idor.py::test_alice_cannot_read_admin_note"])
    assert store.previous_failed(before_version="v2") == [
        "tests/property/test_idor.py::test_alice_cannot_read_admin_note"
    ]
    assert store.previous_failed(before_version="v1") == []


def test_verified_fixed_from_verifier():
    store = HistoryStore()
    store.record("v2", failed_tests=[], passed_tests=["tests/property/test_idor.py"])
    store.record_verifier(TestDelta(fixed=["tests/property/test_idor.py"]), child_version="v2")
    assert store.verified_fixed_tests() == ["tests/property/test_idor.py"]


def test_history_reselector_prefers_impacted_component():
    store = HistoryStore()
    store.record(
        "v1",
        failed_tests=["tests/property/test_idor.py", "tests/property/test_upload.py"],
        components=["GET /notes"],
    )
    impact = ImpactSet(routes=["GET /notes/{note_id}"], property_tests=["tests/property/test_idor.py"])
    files = {
        "tests/property/test_idor.py": "client.get('/notes/1')\n",
        "tests/property/test_upload.py": "client.post('/files/upload')\n",
        "tests/property/test_unauth.py": "PROBES = '/notes'\n",
    }
    chosen, reasons = history_reselector(
        store,
        impact=impact,
        available_tests=["tests/property/test_idor.py", "tests/property/test_upload.py", "tests/property/test_unauth.py"],
        child_files=files,
        before_version="v2",
    )
    assert "tests/property/test_idor.py" in chosen
    assert any("history_reselect" in r for r in reasons)


def test_history_reselector_replays_when_impact_empty():
    store = HistoryStore()
    store.record("v1", failed_tests=["tests/property/test_unauth.py"])
    chosen, _ = history_reselector(
        store,
        impact=ImpactSet(),
        available_tests=["tests/property/test_unauth.py", "tests/property/test_idor.py"],
        child_files={"tests/property/test_unauth.py": "from app.security import decode_token\n"},
    )
    assert "tests/property/test_unauth.py" in chosen
