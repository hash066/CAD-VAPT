"""Light checks for scripts/dvr_eval.py: ground truth is frozen and parses, classification works. No servers."""

from __future__ import annotations

import importlib.util
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("dvr_eval", ROOT / "scripts" / "dvr_eval.py")
de = importlib.util.module_from_spec(spec)
spec.loader.exec_module(de)


def test_ground_truth_structure():
    ids = [g["id"] for g in de.GROUND_TRUTH]
    assert len(ids) == len(set(ids)) == 13
    for g in de.GROUND_TRUTH:
        assert g["scope"] in ("in_scope", "out_of_scope") and g["tier"] in ("A", "B")
        assert g["cite"]
        if g["scope"] == "out_of_scope":
            assert g["detect_rules"] == []
    assert [g["id"] for g in de.GROUND_TRUTH if g["tier"] == "A" and g["scope"] == "in_scope"] == ["D1", "D2", "D3"]


def test_frozen_ground_truth_hash_verifies_and_matches_code():
    if not de.GT_PATH.exists():
        pytest.skip("run scripts/dvr_eval.py --ground-truth-only first")
    digest, doc = de.verify_ground_truth()
    assert len(digest) == 64
    assert [f["id"] for f in doc["flaws"]] == [g["id"] for g in de.GROUND_TRUTH]


def test_tampering_with_ground_truth_is_detected(tmp_path, monkeypatch):
    if not de.GT_PATH.exists():
        pytest.skip("ground truth not written")
    copy = tmp_path / "GROUND_TRUTH.md"
    copy.write_text(de.GT_PATH.read_text(encoding="utf-8").replace('"scope": "in_scope"', '"scope": "out_of_scope"', 1), encoding="utf-8")
    monkeypatch.setattr(de, "GT_PATH", copy)
    with pytest.raises(RuntimeError):
        de.verify_ground_truth()


def test_classify_and_outcome():
    flaws = de.GROUND_TRUTH
    assert de.classify({"rule": "R3", "op": "DELETE /menu/{item_id}"}, flaws) == "D1"
    assert de.classify({"rule": "R10", "op": "GET /profile"}, flaws) == "C1"
    assert de.classify({"rule": "R8", "op": "GET /debug"}, flaws) == "C3"
    assert de.classify({"rule": "R1", "op": "GET /orders/{order_id}"}, flaws) is None  # undocumented: extra finding
    d1 = next(g for g in flaws if g["id"] == "D1")
    assert de.flaw_outcome(d1, "vulnerable", {"D1"}) == "detected"
    assert de.flaw_outcome(d1, "vulnerable", set()) == "missed"
    assert de.flaw_outcome(d1, "patched", set()) == "not_present"
    assert de.flaw_outcome(next(g for g in flaws if g["id"] == "D4"), "vulnerable", set()) == "out_of_scope"


def test_patches_apply_exactly_once_to_checkout(tmp_path):
    app = de.SRC / "app"
    if not app.exists():
        pytest.skip("DVR checkout not present")
    copy = tmp_path / "app"
    shutil.copytree(app, copy, ignore=shutil.ignore_patterns("__pycache__", "tests"))
    de.apply_patches(copy)
    assert "VERIFY_SIGNATURE = True" in (copy / "apis/auth/utils/jwt_auth.py").read_text(encoding="utf-8")
    with pytest.raises(RuntimeError):
        de.apply_patches(copy)  # second application finds no target text
