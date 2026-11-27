"""White-box ground-truth oracle (evaluation only; never used by the scanner).

The scanner decides access from HTTP responses alone. To measure it, we need an
*independent* channel: this oracle reads the target's SQLite database directly.

* Every row is attributed to the identity whose request created it (snapshot
  diff around each creation), and each user row to its own account.
* A probe by actor A against owner O's object is a **true violation** if A is
  not privileged, A != O, the response is 2xx, and either
  - the response contains a distinctive value (>= 8 chars) stored in a row
    attributed to O (disclosure), or
  - a row attributed to O changed or disappeared, or a new row appeared
    (unauthorized state change).
* A collection probe is a true violation if a non-privileged actor's 2xx
  response discloses values from rows attributed to other identities, or if
  the reference version (v0, the intended policy) denied that actor the
  operation and this version returns 2xx.

Output: set of ``"<METHOD path>|<actor>"`` pairs.
"""

from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path
from typing import Any

from authz.engine import DENY_CODES, Scanner
from authz.target import Scope, boot_inproc

Row = tuple[str, int]


def snapshot(db: Path) -> dict[Row, tuple]:
    conn = sqlite3.connect(db)
    try:
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        out: dict[Row, tuple] = {}
        for t in tables:
            try:
                for row in conn.execute(f'SELECT rowid, * FROM "{t}"'):
                    out[(t, row[0])] = tuple(row[1:])
            except sqlite3.Error:
                continue
        return out
    finally:
        conn.close()


def file_snapshot(root: Path) -> dict[Row, tuple]:
    """Files written by the app (uploads) are state too; keyed like rows."""
    out: dict[Row, tuple] = {}
    for f in root.rglob("*"):
        if f.is_file() and not f.name.startswith("target.db"):
            try:
                out[("file", hash(str(f)))] = (f.read_bytes(),)
            except OSError:
                continue
    return out


def _strings(values: tuple, stop: set[str]) -> set[str]:
    out = set()
    for v in values:
        if isinstance(v, str) and len(v) >= 8 and v not in stop and "$" not in v:
            out.add(v)
    return out


class TruthScanner(Scanner):
    def snap(self) -> dict[Row, tuple]:
        out = snapshot(self.db)
        out.update(file_snapshot(self.db.parent))
        return out

    def setup_truth(self) -> None:
        self.db = self.client.cadvapt_db
        self.row_owner: dict[Row, str] = {}
        snap = snapshot(self.db)
        for key, values in snap.items():
            for ident in self.idents:
                if ident.username and key[0] == "users" and ident.username in values:
                    self.row_owner[key] = ident.name
        self.stop = {i.role for i in self.idents} | {"bearer"}

    def create(self, kind, owner, fresh, phase="seed"):
        before = self.snap()
        inst = super().create(kind, owner, fresh, phase)
        after = self.snap()
        for key in after.keys() - before.keys():
            self.row_owner.setdefault(key, owner.name)
        return inst

    def _owned_strings(self, snap: dict[Row, tuple], owners: set[str]) -> set[str]:
        out: set[str] = set()
        for key, values in snap.items():
            if self.row_owner.get(key) in owners:
                out |= _strings(values, self.stop)
        return out

    def run_truth(self) -> dict[str, Any]:
        for ident in self.idents:
            from authz.target import login

            login(self.client, self.scope, ident)
        self.setup_truth()
        for ident in self.idents:
            if not ident.anonymous:
                for kind in self._needed_kinds():
                    self.create(kind, ident, fresh=False)
        violations: set[str] = set()
        allowed_collection: set[str] = set()
        owners = [i for i in self.idents if not i.anonymous]
        for op in self.model.operations:
            kind = self.model.target_kind(op) if op.path_params else None
            if op.path_params and (kind is None or any(self.model.param_kind.get((op.key, p)) is None for p in op.path_params)):
                continue
            for actor in self.idents:
                if op.path_params:
                    for owner in owners:
                        if owner.name == actor.name:
                            continue
                        inst = self.create(kind, owner, fresh=True, phase="truth") if op.method != "get" else self.instances.get((kind, owner.name))
                        if inst is None:
                            continue
                        url = self._url(op, self._bindings_for(op, inst))
                        marker = self._marker(actor.name, "t")
                        kwargs = self.synth.body(op, marker, self._ctx(owner, actor)) if op.body_schema else {}
                        kwargs["params"] = self.synth.query(op, marker, self._ctx(owner, actor))
                        s0 = self.snap()
                        resp, _ = self._send(actor, op.method, url, "truth", **kwargs)
                        s1 = self.snap()
                        if resp is None or not (200 <= resp.status_code < 300) or actor.privileged:
                            continue
                        owner_rows = {k for k, o in self.row_owner.items() if o == owner.name}
                        changed = any(k in s0 and (k not in s1 or s1[k] != s0[k]) for k in owner_rows)
                        created = op.method != "get" and bool(s1.keys() - s0.keys())
                        disclosed = any(v in resp.text for v in self._owned_strings(s0, {owner.name})) or any(
                            len(s0[k][0]) >= 8 and s0[k][0] in resp.content
                            for k in owner_rows if k[0] == "file" and k in s0)
                        if changed or created or disclosed:
                            violations.add(f"{op.key}|{actor.name}")
                else:
                    marker = self._marker(actor.name, "t")
                    ctx = self._ctx(actor if not actor.anonymous else owners[0], actor)
                    others = {o.name for o in owners if o.name != actor.name}
                    terms = [None] + [inst.marker for (k, who), inst in self.instances.items() if who != actor.name][:4]
                    for term in terms:
                        kwargs = self.synth.body(op, marker, ctx) if op.body_schema else {}
                        kwargs["params"] = self.synth.query(op, marker, ctx, search_term=term)
                        s0 = self.snap()
                        resp, _ = self._send(actor, op.method, op.path, "truth", **kwargs)
                        if resp is None or not (200 <= resp.status_code < 300):
                            continue
                        allowed_collection.add(f"{op.key}|{actor.name}")
                        if actor.privileged:
                            continue
                        if any(v in resp.text for v in self._owned_strings(s0, others)):
                            violations.add(f"{op.key}|{actor.name}")
        return {"violations": sorted(violations), "collection_allowed": sorted(allowed_collection)}


def truth_for(target: str, app_dir: str) -> dict[str, Any]:
    scope = Scope.load(target)
    client, application = boot_inproc(scope, Path(app_dir))
    return TruthScanner(scope, client, doc=application.openapi()).run_truth()


if __name__ == "__main__":
    print(json.dumps(truth_for(sys.argv[1], sys.argv[2])))
