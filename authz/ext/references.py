"""Extension probe (engine v3): the same victim object reached through a different reference (rules R12, R13).

The core matrix asks for the victim's object by its full path, so a check on the *container* answers for the
object. This probe keeps everything the actor's own and changes exactly one reference to the victim's:

* **R12 mixed parent**: one non-first path parameter names the victim's object
  (``/workspaces/<actor's>/issues/<victim's>``).
* **R13 body or query reference**: one field names the victim's object (``file_id``) or the victim (``username``).

*Refusal control.* A resource reference is reported only if the core matrix shows the API **refusing** this actor on
the direct route to the same object. The API's own refusal is the evidence that the object is not shared, so no
assumption about the intended policy is needed.

*Effect confirmation.* A status code is never enough: the victim's marker must be disclosed, the victim must read the
actor's marker, or the object the victim read just before must be gone. A user reference must change the victim's view
and leave the actor's own view unchanged; a ``POST`` that names a user is never probed (messages are legitimate).

See docs/PREREG_REALCVE.md, amendment E2.
"""

from __future__ import annotations

import re
from typing import Any

import httpx

from authz.engine import DENY, Instance, Scanner
from authz.spec import _USER_REF, Operation, _is_file
from authz.target import Identity

NAME = "references"
CWE = "CWE-639"
OWASP = "API1:2023"
RULES = {
    "R12": (CWE, OWASP, "an object refused on its own path is reachable below the actor's own container"),
    "R13": (CWE, OWASP, "an object or user named in a body or query field is not checked against the caller"),
}
_SENSITIVE = re.compile(r"password|passwd|secret|token|email", re.I)
_WRITES = ("put", "patch", "delete")


def _ok(resp: httpx.Response | None) -> bool:
    return resp is not None and 200 <= resp.status_code < 300


class _Probe:
    def __init__(self, scanner: Scanner) -> None:
        self.s = scanner
        self.model = scanner.model
        self.actors = [i for i in scanner.idents if not i.anonymous and not i.privileged and i.token]
        self.owners = [i for i in scanner.idents if not i.anonymous and i.token]
        self.states = {(c.op, c.actor, c.owner): c.state for c in scanner.cells}
        self.findings: list[dict[str, Any]] = []
        self.stats = {"mixed_parent": 0, "body_reference": 0, "user_reference": 0, "no_refusal": 0, "unconfirmed": 0}

    # -------------------------------------------------------------- helpers
    def _reader(self, kind: str) -> Operation | None:
        """Shallowest GET whose last path parameter names ``kind``."""
        readers = [o for o in self.model.operations if o.method == "get" and self.model.target_kind(o) == kind
                   and o.path.endswith("}")]
        return min(readers, key=lambda o: len(o.path), default=None)

    def _read_all(self, who: Identity, inst: Instance) -> tuple[list[httpx.Response], list[int]]:
        """Every GET on the instance itself, sent as ``who``."""
        responses, trace = [], []
        for op in self.model.operations:
            if op.method != "get" or self.model.target_kind(op) != inst.kind:
                continue
            url = self.s._url(op, self.s._bindings_for(op, inst))
            if url is None:
                continue
            resp, tid = self.s._send(who, "get", url, NAME)
            trace.append(tid)
            if resp is not None:
                responses.append(resp)
        return responses, trace

    def _exists(self, who: Identity, inst: Instance) -> tuple[httpx.Response | None, list[int]]:
        op = self._reader(inst.kind)
        url = self.s._url(op, self.s._bindings_for(op, inst)) if op else None
        if url is None:
            return None, []
        resp, tid = self.s._send(who, "get", url, NAME)
        return resp, [tid]

    def _report(self, rule: str, op: Operation, actor: Identity, victim: Identity, what: str, confirm: str,
                trace: list[int]) -> None:
        self.findings.append({
            "rule": rule, "cwe": CWE, "owasp": OWASP, "severity": "high" if op.method == "get" else "critical",
            "op": op.key, "actor": actor.name, "owner": victim.name, "confirm": confirm, "trace": trace,
            "title": f"{actor.name} reaches {victim.name}'s data with {op.key} through {what}",
            "detail": f"Only {what} was changed to {victim.name}'s; everything else was {actor.name}'s own. {confirm}.",
        })

    def _attack(self, rule: str, op: Operation, actor: Identity, victim: Identity, target: Instance, url: str,
                kwargs: dict[str, Any], wmarker: str, what: str) -> None:
        """Send the request and report it only when its effect on ``target`` is observed."""
        before, trace = (None, []) if op.method == "get" else self._exists(victim, target)
        resp, tid = self.s._send(actor, op.method, url, NAME, **kwargs)
        trace = [tid, *trace]
        if not _ok(resp):
            return
        if target.marker in resp.text and target.marker not in str(target.id):
            self._report(rule, op, actor, victim, what, f"the response discloses {victim.name}'s marker", trace)
            return
        if op.method != "get":
            views, seen = self._read_all(victim, target)
            if any(_ok(v) and wmarker in v.text for v in views):
                self._report(rule, op, actor, victim, what, f"{victim.name} now reads data written by {actor.name}", trace + seen)
                return
            after, last = self._exists(victim, target)
            if _ok(before) and after is not None and after.status_code == 404:
                self._report(rule, op, actor, victim, what, f"{victim.name} could read the object before and gets 404 now",
                             trace + last)
                return
        self.stats["unconfirmed"] += 1

    def _target(self, op: Operation, kind: str, owner: Identity) -> Instance | None:
        """Writes get a fresh canary; reads use the persistent one."""
        if op.method == "get":
            return self.s.instances.get((kind, owner.name))
        return self.s.create(kind, owner, fresh=True, phase=NAME)

    def _pairs(self) -> list[tuple[Identity, Identity]]:
        return [(a, v) for a in self.actors for v in self.owners if v.name != a.name]

    # ------------------------------------------------------------------ R12
    def mixed_parent(self, op: Operation) -> None:
        kinds = [self.model.param_kind.get((op.key, p)) for p in op.path_params]
        last = kinds[-1] if kinds else None
        if len(kinds) < 2 or None in kinds or last is None:
            return
        for actor, victim in self._pairs():
            if self.states.get((op.key, actor.name, victim.name)) != DENY:
                self.stats["no_refusal"] += 1
                continue
            own = self._target(op, last, actor)
            if own is None:
                continue
            own_bindings = self.s._bindings_for(op, own)
            for param, kind in list(zip(op.path_params, kinds, strict=True))[1:]:
                target = self._target(op, kind, victim)
                url = self.s._url(op, {**own_bindings, param: target.id}) if target else None
                if target is None or url is None:
                    continue
                self.stats["mixed_parent"] += 1
                wmarker = self.s._marker(actor.name, "x")
                ctx = self.s._ctx(actor)
                kwargs = self.s.synth.body(op, wmarker, ctx)
                kwargs["params"] = self.s.synth.query(op, wmarker, ctx)
                self._attack("R12", op, actor, victim, target, url, kwargs, wmarker, f"path parameter '{param}'")

    # ------------------------------------------------------------------ R13
    def _fields(self, op: Operation) -> list[tuple[str, str, dict[str, Any]]]:
        """(location, name, schema) of top-level JSON body and query fields."""
        body = self.model._props(op.body_schema) if op.content_type == "application/json" else {}
        query = [("query", p.name, self.model.deref(p.schema)) for p in op.params if p.location == "query"]
        return [("json", n, s) for n, s in body.items()] + query

    def _request(self, op: Operation, actor: Identity) -> tuple[str | None, dict[str, Any], str]:
        """URL and arguments of a valid request in which every reference is the actor's own."""
        bindings: dict[str, Any] = {}
        kind = self.model.target_kind(op)
        if op.path_params:
            if kind is None or None in [self.model.param_kind.get((op.key, p)) for p in op.path_params]:
                return None, {}, ""
            own = self._target(op, kind, actor)
            if own is None:
                return None, {}, ""
            bindings = self.s._bindings_for(op, own)
        wmarker = self.s._marker(actor.name, "x")
        ctx = self.s._ctx(actor)
        kwargs = self.s.synth.body(op, wmarker, ctx)
        kwargs["params"] = self.s.synth.query(op, wmarker, ctx)
        return self.s._url(op, bindings), kwargs, wmarker

    @staticmethod
    def _with(kwargs: dict[str, Any], location: str, extra: dict[str, Any]) -> dict[str, Any]:
        key = "json" if location == "json" else "params"
        current = kwargs.get(key)
        return {**kwargs, key: {**(current if isinstance(current, dict) else {}), **extra}}

    def object_reference(self, op: Operation) -> None:
        for location, name, schema in self._fields(op):
            stem = re.sub(r"_ids$|Ids$", "_id", name)
            kind = self.model.kind_named(stem) if re.search(r"_id$|Id$", stem) else None
            if kind is None or kind == self.model.target_kind(op):
                continue
            reader = self._reader(kind)
            for actor, victim in self._pairs():
                if reader is None or self.states.get((reader.key, actor.name, victim.name)) != DENY:
                    self.stats["no_refusal"] += 1
                    continue
                target = self._target(op, kind, victim)
                url, kwargs, wmarker = self._request(op, actor)
                if target is None or url is None:
                    continue
                self.stats["body_reference"] += 1
                value = [target.id] if schema.get("type") == "array" else target.id
                self._attack("R13", op, actor, victim, target, url, self._with(kwargs, location, {name: value}), wmarker,
                             f"field '{name}'")

    def user_reference(self, op: Operation) -> None:
        """``PUT /profile {"username": <victim>}``: a self-service resource that trusts a user named by the caller."""
        view = self.model.reader_for(op)
        if op.method not in _WRITES or op.path_params or view is None:
            return
        fields = self._fields(op)
        texts = [n for loc, n, s in fields if loc == "json" and not _USER_REF.search(n) and not _SENSITIVE.search(n)
                 and self._is_text(s)]
        for location, name, schema in fields:
            if not _USER_REF.search(name) or not texts:
                continue
            for actor, victim in self._pairs():
                url, kwargs, wmarker = self._request(op, actor)
                ref = victim.username if "username" in name.lower() or victim.user_id is None else victim.user_id
                if url is None:
                    continue
                self.stats["user_reference"] += 1
                kwargs = self._with(self._with(kwargs, "json", dict.fromkeys(texts, wmarker)), location, {name: ref})
                resp, tid = self.s._send(actor, op.method, url, NAME, **kwargs)
                if not _ok(resp):
                    continue
                theirs, t1 = self.s._send(victim, "get", view.path, NAME)
                mine, t2 = self.s._send(actor, "get", view.path, NAME)
                if _ok(theirs) and wmarker in theirs.text and _ok(mine) and wmarker not in mine.text:
                    self._report("R13", op, actor, victim, f"field '{name}'",
                                 f"{victim.name}'s own view changed while {actor.name}'s did not", [tid, t1, t2])
                else:
                    self.stats["unconfirmed"] += 1

    def _is_text(self, schema: dict[str, Any]) -> bool:
        options = [self.model.deref(s) for s in schema.get("anyOf", [schema])]
        return any(s.get("type") == "string" and not s.get("enum") and not s.get("format") and not s.get("pattern")
                   and not _is_file(s) for s in options)


def run(scanner: Scanner) -> dict[str, Any]:
    probe = _Probe(scanner)
    for op in scanner.model.operations:
        probe.mixed_parent(op)
        probe.object_reference(op)
        probe.user_reference(op)
    return {"findings": probe.findings, "stats": probe.stats}
