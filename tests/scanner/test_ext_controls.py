"""Tests for the benign-control extension (authz/ext/controls.py).

Unit tests cover operator generation and registration. The ``slow`` integration
tests scan control versions in a subprocess: the confirmed matrix flags none of
them (core rules R1-R5), while the no-confirmation ablation (unconfirmed 2xx
counted as access) flags at least one.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from authz.baselines import CORE_RULES, noconf_rules
from authz.cli import scan_subprocess
from authz.ext import controls
from authz.mutate import all_mutants, benign_all

ROOT = Path(__file__).resolve().parents[2]
APPS = {"a1": "a1-notes-api", "a2": "a2-tasks-api", "a3": "a3-docs-api", "a4": "a4-heldout-api"}


def test_controls_registered_and_benign():
    from authz.ext import PROBE_MODULES

    assert "controls" in PROBE_MODULES
    assert controls.BENIGN <= benign_all()


@pytest.mark.parametrize("app", sorted(APPS))
def test_every_app_has_controls_for_every_operator(app):
    ms = controls.mutants(ROOT / "apps" / APPS[app])
    assert {m.operator for m in ms} == controls.BENIGN
    assert all(m.id == f"{m.file}:{m.line}:{m.operator}" for m in ms)
    ids = {m.id for m in all_mutants(ROOT / "apps" / APPS[app])}
    assert {m.id for m in ms} <= ids


def _one(app: str, operator: str):
    ms = [m for m in controls.mutants(ROOT / "apps" / APPS[app]) if m.operator == operator]
    return ms[0].id


@pytest.mark.slow
@pytest.mark.parametrize("app,operator", [("a1", "ERR_200"), ("a1", "FAKE_OK"), ("a2", "EMPTY_200"), ("a3", "ACCEPTED_202")])
def test_confirmed_flags_none_noconf_flags_some(app, operator):
    scan = scan_subprocess(f"configs/targets/{app}.yaml", mutant=_one(app, operator))
    assert "error" not in scan, scan.get("error")
    confirmed = [f for f in scan["findings"] if f["rule"] in CORE_RULES]
    assert confirmed == []
    assert noconf_rules(scan), "no-confirmation variant should flag the benign control"
