import json
import urllib.request
from pathlib import Path

import pytest

from cad_vapt.browse import FLOWS
from cad_vapt.sandbox import Sandbox

A1 = Path(__file__).resolve().parents[2] / "apps" / "a1-notes-api"


def test_flows_registered():
    assert {"cross-user-read", "cross-user-delete", "unauthenticated", "reflect-marker", "login-and-list"} <= set(FLOWS)


@pytest.mark.skipif(not (A1 / "app" / "main.py").exists(), reason="a1 app not present")
def test_sandbox_is_loopback_seeded_and_cleaned_up():
    with Sandbox(A1) as sb:
        assert sb.url.startswith("http://127.0.0.1:")
        assert set(sb.seed) == {"alice_note_id", "bob_note_id", "alice_secret"}
        req = urllib.request.Request(sb.url + "/auth/login", data=json.dumps({"username": "bob", "password": "bobpass"}).encode(),
                                     headers={"Content-Type": "application/json"})
        assert json.loads(urllib.request.urlopen(req, timeout=5).read())["access_token"]
        tmp = sb.tmp
        assert tmp.exists()
    assert not tmp.exists()
    assert not (A1 / "data" / "sandbox.db").exists()  # real project untouched
