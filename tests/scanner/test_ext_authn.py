"""Tests for the broken-authentication extension probe (authz/ext/authn.py).

Unit tests cover token-variant construction, the rule/CWE map, and AST operator
generation. The ``@pytest.mark.slow`` integration tests scan the real apps in a
subprocess: v0 of a1-a4 produce no R10/R11 findings, the detectable operator
(SIG_OFF) is caught on every app, the expiry operator is a documented known
miss, and the benign leeway control is never flagged.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import jwt
import pytest

from authz.cli import scan_subprocess
from authz.ext import authn
from authz.mutate import all_mutants, apply_mutant, benign_all

ROOT = Path(__file__).resolve().parents[2]
APPS = {"a1": "a1-notes-api", "a2": "a2-tasks-api", "a3": "a3-docs-api", "a4": "a4-heldout-api"}


def _token() -> str:
    return jwt.encode({"sub": "7", "username": "alice", "role": "user", "exp": 9_999_999_999, "iat": 1},
                      "k" * 32, algorithm="HS256")


# ------------------------------------------------------------------ unit: tokens
def test_unsigned_alg_token_has_none_header_and_empty_signature():
    tok = _token()
    out = authn.unsigned_alg_token(tok)
    h, p, s = out.split(".")
    assert authn._decode_payload(out)["sub"] == "7"          # payload preserved
    assert s == ""                                            # no signature
    import json

    assert json.loads(authn._b64url_decode(h))["alg"] == "none"
    assert p == tok.split(".")[1]                             # same payload segment


def test_stripped_sig_keeps_header_payload_drops_signature():
    tok = _token()
    out = authn.stripped_sig_token(tok)
    assert out.split(".")[:2] == tok.split(".")[:2]
    assert out.endswith(".") and out.split(".")[2] == ""


def test_altered_sig_changes_only_the_signature():
    tok = _token()
    out = authn.altered_sig_token(tok)
    assert out.split(".")[:2] == tok.split(".")[:2]
    assert out.split(".")[2] != tok.split(".")[2]


def test_claim_edited_rewrites_sub_and_keeps_original_signature():
    tok = _token()
    out = authn.claim_edited_token(tok, 42)
    assert authn._decode_payload(out)["sub"] == "42"
    assert out.split(".")[0] == tok.split(".")[0]            # header unchanged
    assert out.split(".")[2] == tok.split(".")[2]            # original (now invalid) sig
    assert out.split(".")[1] != tok.split(".")[1]            # payload changed


# -------------------------------------------------------------- unit: contract
def test_rules_declare_r10_r11_with_owasp_api2():
    assert set(authn.RULES) == {"R10", "R11"}
    for rule, (cwe, owasp, _desc) in authn.RULES.items():
        assert cwe.startswith("CWE-") and owasp == "API2:2023"


def test_benign_operator_registered_globally():
    assert authn.BENIGN == {"EXP_LEEWAY"}
    assert {"EXP_LEEWAY", "SOFT_DENY"} <= benign_all()


# -------------------------------------------------------------- unit: operators
@pytest.mark.parametrize("app", list(APPS.values()))
def test_token_operators_generated_for_every_app(app):
    ms = authn.mutants(ROOT / "apps" / app)
    ops = {m.operator for m in ms}
    assert {"SIG_OFF", "EXP_OFF", "EXP_LEEWAY"} <= ops
    for m in ms:
        assert m.id == f"{m.file}:{m.line}:{m.operator}"
        assert m.file.endswith("security.py")
        assert "jwt.decode" in m.original


def test_sig_off_and_leeway_apply_cleanly_and_parse(tmp_path):
    src = ROOT / "apps" / "a1-notes-api"
    for op, needle in [("SIG_OFF", '"verify_signature": False'), ("EXP_LEEWAY", "leeway=5")]:
        dest = tmp_path / op
        shutil.copytree(src, dest, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.db"))
        mid = next(m.id for m in all_mutants(dest) if m.operator == op)
        apply_mutant(dest, mid)
        text = (dest / "app" / "security.py").read_text(encoding="utf-8")
        assert needle in text
        import ast

        ast.parse(text)  # still valid Python


# ------------------------------------------------------------- slow integration
def _authn(target: str, mutant: str | None = None):
    r = scan_subprocess(f"configs/targets/{target}.yaml", mutant=mutant)
    assert "error" not in r, r.get("error")
    f = [x for x in r["findings"] if x["rule"] in ("R10", "R11")]
    stats = r["extensions"]["authn"]["stats"]
    assert r["extensions"]["authn"]["error"] is None
    return f, stats


def _mid(target: str, op: str) -> str:
    return next(m.id for m in authn.mutants(ROOT / "apps" / APPS[target]) if m.operator == op)


@pytest.mark.slow
@pytest.mark.parametrize("target", list(APPS))
def test_v0_has_no_authn_findings(target):
    findings, stats = _authn(target)
    assert findings == []
    assert stats["attempts"] > 0
    assert stats["rejected"] == stats["attempts"]           # every variant denied
    assert stats["requests"] < 200


@pytest.mark.slow
@pytest.mark.parametrize("target", list(APPS))
def test_sig_off_is_detected_on_every_app(target):
    findings, stats = _authn(target, _mid(target, "SIG_OFF"))
    rules = {f["rule"] for f in findings}
    assert "R10" in rules and "R11" in rules
    assert stats["confirmed_r10"] > 0 and stats["confirmed_r11"] > 0
    r11 = next(f for f in findings if f["rule"] == "R11")
    assert r11["cwe"] == "CWE-347" and r11["severity"] == "critical" and r11["victims"]


@pytest.mark.slow
@pytest.mark.parametrize("target", list(APPS))
def test_exp_off_is_a_documented_known_miss(target):
    # A validly-signed expired token cannot be minted black-box, so disabling the
    # expiry check is (correctly) not flagged. This asserts the honest miss.
    findings, stats = _authn(target, _mid(target, "EXP_OFF"))
    assert findings == []
    assert stats["rejected"] == stats["attempts"]


@pytest.mark.slow
@pytest.mark.parametrize("target", list(APPS))
def test_exp_leeway_benign_is_not_flagged(target):
    findings, _stats = _authn(target, _mid(target, "EXP_LEEWAY"))
    assert findings == []
