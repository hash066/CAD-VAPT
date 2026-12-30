from pipeline.authz_matrix import _fill, _klass, _value, diff


def _version(cells, static=None):
    return {"cells": {k: {"status": s, "class": _klass(s)} for k, s in cells.items()}, "static": static or {}}


def test_classes():
    assert _klass(401) == _klass(403) == "DENIED"
    assert _klass(404) == "NOTFOUND"
    assert _klass(200) == _klass(422) == _klass(500) == "REACHED"


def test_denied_to_reached_is_a_regression_but_notfound_is_not():
    parent = _version({"low|GET /n/{id}|1": 403, "low|GET /n/{id}|2": 404})
    child = _version({"low|GET /n/{id}|1": 200, "low|GET /n/{id}|2": 404})
    found = diff(parent, child)
    assert [f["cell"] for f in found] == ["low|GET /n/{id}|1"]


def test_fail_open_crash_counts_as_regression():
    parent = _version({"anon|GET /x|": 401})
    child = _version({"anon|GET /x|": 500})
    assert len(diff(parent, child)) == 1


def test_static_probe_regression_only_when_child_newly_violates():
    parent = _version({}, {"leak|GET /n": False, "cache|GET /me": True})
    child = _version({}, {"leak|GET /n": True, "cache|GET /me": True})
    assert [f["cell"] for f in diff(parent, child)] == ["leak|GET /n"]


def test_identical_versions_have_no_findings():
    v = _version({"low|GET /n/{id}|1": 403}, {"leak|GET /n": False})
    assert diff(v, v) == []


def test_fill_and_body_generation():
    assert _fill("/a/{x}/b/{y}", (2, 3)) == "/a/2/b/3"
    comps = {}
    schema = {"type": "object", "properties": {"s": {"type": "string", "pattern": "^(open|done)$"}, "n": {"type": "integer", "minimum": 0, "maximum": 5}}}
    assert _value(schema, comps) == {"s": "open", "n": 1}
