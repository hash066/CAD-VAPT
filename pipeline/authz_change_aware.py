"""Change-aware access-control probing: run only the matrix cells whose operation is reached by changed code.

Pipeline:
  1. trace  (baseline v0, once per app): per OPERATION (method + path) issue requests in-process with
     sys.settrace limited to <app>/app and record executed (file, line) sets  -> <app>_op_trace.json.
     Identities traced: low user for every object-id combination, plus anon (so auth dependencies are
     seen). The trace is built once on the baseline and amortised over all later diffs.
  2. select (per diff): pipeline.trace_rts.changed_regions(parent, child). An operation is selected when
     it executed a line inside a changed function body (function-level, like select_trace TRACE-F).
     Module-level change, or files added/removed => ALL operations (conservative).
  3. probe  (child): the same cell loop and static probes as authz_matrix.probe, restricted to the selected
     operations (`only_ops`). authz_matrix.probe itself is untouched.

Static probes attach to the operation they request, and are kept IN exactly when that operation is selected:
  mass-assign|POST p, leak|GET p, cache|GET p -> operation "METHOD p";
  upload-name|M p -> "M p"; effect|<cell key> -> the operation inside the cell key.
Comparison: authz_matrix.diff(full_parent_result, partial_child_result) (diff only looks at child keys).

CLI: python -m pipeline.authz_change_aware trace <app_dir> <app_id> <out.json>
     python -m pipeline.authz_change_aware probe <app_dir> <app_id> <out.json> [ops.json]
Loopback/in-process only.
"""
from __future__ import annotations

import itertools
import json
import os
import sys
import threading
from pathlib import Path

from pipeline import authz_matrix as am
from pipeline.trace_rts import changed_regions


def _opkey(op) -> str:
    return f"{op['method']} {op['path']}"


# --------------------------------------------------------------------------- trace
def trace_ops(app_dir: Path, app_id: str) -> dict:
    app_dir = Path(app_dir).resolve()
    os.chdir(app_dir)
    sys.path.insert(0, str(app_dir))
    os.environ.pop("DATABASE_PATH", None)
    root = os.path.normcase(str(app_dir)) + os.sep
    h = am._Harness(app_id)
    ops = am._operations(h.new().get("/openapi.json").json())
    token = h.low_token()
    low = {"Authorization": f"Bearer {token}"}
    result: dict[str, dict[str, list[int]]] = {}
    for op in ops:
        hit: dict[str, set[int]] = {}

        def local(frame, event, arg):
            if event == "line":
                hit.setdefault(frame.f_code.co_filename, set()).add(frame.f_lineno)
            return local

        def glob(frame, event, arg):
            fn = os.path.normcase(frame.f_code.co_filename)
            if fn.startswith(root) and os.sep + "tests" + os.sep not in fn[len(root) - 1:]:
                hit.setdefault(frame.f_code.co_filename, set()).add(frame.f_lineno)
                return local
            return None

        id_sets = list(itertools.product(am.IDS, repeat=len(op["params"]))) if op["params"] else [()]
        reqs = [(low, ids) for ids in id_sets] + [({}, id_sets[0])]
        for headers, ids in reqs:
            client = h.new()  # app construction is not traced (module-level code is handled conservatively)
            sys.settrace(glob)
            threading.settrace(glob)
            try:
                client.request(op["method"], am._fill(op["path"], ids), headers=headers, **am._body_for(op))
            finally:
                sys.settrace(None)
                threading.settrace(None)
        out: dict[str, list[int]] = {}
        for fn, lines in hit.items():
            try:
                rel = Path(fn).resolve().relative_to(app_dir).as_posix()
            except ValueError:
                continue
            out[rel] = sorted(lines)
        result[_opkey(op)] = out
    return {"app": app_id, "ops": result}


# --------------------------------------------------------------------------- select
def select_ops(op_trace: dict, parent_dir: Path, child_dir: Path) -> tuple[list[str], list[str]]:
    """Return (selected operation keys, reasons)."""
    ops = op_trace["ops"]
    names = sorted(ops)
    ch = changed_regions(Path(parent_dir), Path(child_dir))
    if ch["all"]:
        return names, ch["notes"]
    if ch["module_level"]:
        return names, [f"module-level change in {sorted(ch['module_level'])}: all operations (conservative)"]
    chosen, reasons = [], []
    for name in names:
        executed = {k: set(v) for k, v in ops[name].items()}
        for rel, spans in ch["units"].items():
            ex = executed.get(rel, set())
            if any(any(s <= ln <= e for ln in ex) for s, e in spans):
                chosen.append(name)
                reasons.append(f"{name}: executed changed function in {rel}")
                break
    return chosen, reasons


# --------------------------------------------------------------------------- probe (restricted)
def probe_ops(app_dir: Path, app_id: str, only_ops: set[str] | None = None) -> dict:
    """Same logic as authz_matrix.probe; only operations in only_ops (keys 'METHOD path') are probed."""
    app_dir = Path(app_dir).resolve()
    os.chdir(app_dir)
    sys.path.insert(0, str(app_dir))
    os.environ.pop("DATABASE_PATH", None)
    h = am._Harness(app_id)
    openapi = h.new().get("/openapi.json").json()
    ops = [o for o in am._operations(openapi) if only_ops is None or _opkey(o) in only_ops]
    token = h.low_token()
    high_headers = {"Authorization": f"Bearer {h.high_token()}"}
    idents = {"anon": {}, "badtoken": {"Authorization": f"Bearer {am.BAD_TOKEN}"}, "low": {"Authorization": f"Bearer {token}"}}
    cells: dict[str, dict] = {}
    effects: dict[str, bool] = {}
    for op in ops:
        id_sets = list(itertools.product(am.IDS, repeat=len(op["params"]))) if op["params"] else [()]
        for ids in id_sets:
            for ident, headers in idents.items():
                client = h.new()
                r = client.request(op["method"], am._fill(op["path"], ids), headers=headers, **am._body_for(op))
                key = f"{ident}|{op['method']} {op['path']}|{','.join(map(str, ids))}"
                cells[key] = {"status": r.status_code, "class": am._klass(r.status_code)}
                if ident == "low" and op["method"] == "DELETE" and am._klass(r.status_code) == "DENIED":
                    after = client.get(am._fill(op["path"], ids), headers=high_headers)
                    effects[f"effect|{key}"] = after.status_code == 404
    static: dict[str, bool] = {}
    low_id = None
    try:
        import jwt

        low_id = int(jwt.decode(token, options={"verify_signature": False})["sub"])
    except Exception:
        pass
    for op in ops:
        if op["kind"] == "json" and op["method"] == "POST" and op["owner_in_response"] and not op["params"] and low_id is not None:
            body = am._value(op["schema"], op["comps"])
            body.update({"owner_id": low_id + 1, "is_admin": True, "role": "admin"})
            r = h.new().post(op["path"], json=body, headers=idents["low"])
            static[f"mass-assign|POST {op['path']}"] = bool(r.status_code in (200, 201) and r.json().get("owner_id") != low_id)
    static.update(effects)
    for op in ops:
        if op["method"] == "GET" and not op["params"] and low_id is not None:
            r = h.new().get(op["path"], headers=idents["low"])
            if r.status_code == 200 and isinstance(r.json(), list) and r.json() and isinstance(r.json()[0], dict) and "owner_id" in r.json()[0]:
                static[f"leak|GET {op['path']}"] = any(row.get("owner_id") != low_id for row in r.json())
    for op in ops:
        if op["method"] == "GET" and not op["params"]:
            r = h.new().get(op["path"], headers=idents["low"])
            if 200 <= r.status_code < 300:
                static[f"cache|GET {op['path']}"] = "public" in r.headers.get("cache-control", "").lower()
    if app_id in am.OWN_OBJECT:
        cpath, cbody = am.OWN_OBJECT[app_id]
        for op in ops:
            if op["kind"] != "multipart" or len(op["params"]) != 1:
                continue
            client = h.new()
            created = client.post(cpath, json=cbody, headers=idents["low"])
            if created.status_code not in (200, 201):
                continue
            oid = created.json().get("id")
            field = next(iter(op["schema"].get("properties", {"upload": 1})), "upload")
            viol = False
            for name in am.BAD_NAMES:
                r = client.request(op["method"], am._fill(op["path"], (oid,)), headers=idents["low"], files={field: (name, am.PNG, "image/png")})
                if 200 <= r.status_code < 300:
                    viol = True
            static[f"upload-name|{op['method']} {op['path']}"] = viol
    return {"app": app_id, "cells": cells, "static": static, "ops_run": sorted(_opkey(o) for o in ops)}


if __name__ == "__main__":
    if len(sys.argv) == 5 and sys.argv[1] == "trace":
        out_path = Path(sys.argv[4]).resolve()
        res = trace_ops(Path(sys.argv[2]), sys.argv[3])
        out_path.write_text(json.dumps(res), encoding="utf-8")
        print(f"{sys.argv[3]}: traced {len(res['ops'])} operations")
    elif len(sys.argv) in (5, 6) and sys.argv[1] == "probe":
        out_path = Path(sys.argv[4]).resolve()
        only = None
        if len(sys.argv) == 6:
            only = set(json.loads(Path(sys.argv[5]).resolve().read_text(encoding="utf-8")))
        res = probe_ops(Path(sys.argv[2]), sys.argv[3], only)
        out_path.write_text(json.dumps(res), encoding="utf-8")
        print(f"{sys.argv[3]}: {len(res['cells'])} cells, {len(res['static'])} static probes")
    else:
        print(__doc__)
