"""Extension probe: OWASP API3:2023 excessive data exposure (rule R6, CWE-213).

The matrix engine answers *which objects* an identity can reach (R1/R4). This
probe asks the property-level question: does a response that the requester is
*allowed* to receive carry a value the requester must not see? It is black-box
(OpenAPI document + scope file only) and effect-confirmed: a value is reported
only when it is shown to be private, never because of its name or shape.

Algorithm (one API version, after the engine has seeded canaries and probed):

1. **Active read sweep.** Every documented GET operation is sent once by every
   identity, bound to that identity's *own* persistent canaries (collection
   GETs need no binding). These are legitimate requests, so anything private
   in their full (untruncated) bodies is excess exposure, not BOLA.
2. **Passive sweep.** Every response the engine already recorded (phases
   seed/fresh/probe/confirm, including create/update/action responses) is
   scanned too. Bodies there are truncated to 1500 characters, so string
   literals are extracted with a tolerant scanner when JSON parsing fails.
3. **Collect candidates** from every string value: credential-shaped values
   (salted hex digests, bare hex digests, parameterised PBKDF2 formats, bcrypt),
   values equal to a scope password, other identities' bearer tokens, and (only
   in step 1 reads of the actor's own objects, for non-privileged actors) canary
   markers owned by another identity.
4. **Confirm** (the only path to a finding):
   * a credential-shaped value is *verified* against the scope passwords with
     generic verifiers (PBKDF2-HMAC-SHA1/256/512 at *any* iteration count up to
     the OWASP 2023 minimum, found by an incremental search; single-round
     salted/unsalted digests; parameterised PBKDF2 formats; bcrypt if the
     ``bcrypt`` module is importable). A value that verifies against identity
     X's password is a confirmed exposure of X's credential, *even when the
     requester is X* (credentials must never be returned);
   * a string equal to X's scope password, or containing X's bearer token
     (X != requester), is confirmed by equality;
   * another identity's canary marker in a response to the requester's own
     object read is confirmed by construction (markers are unique per owner).
5. **Schema excess** (stats only): JSON properties present in a step-1 response
   but not declared in the OpenAPI response schema are recorded per operation.
   They become part of a finding's detail only when their value was confirmed
   in step 4; unconfirmed excess, unverified hash-shaped values and
   sensitive-looking property names stay in ``stats``.

Rule: ``R6`` (CWE-213, API3:2023). Severity: another identity's credential or
token -> critical; the requester's own credential -> high; another identity's
canary -> high.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import hmac
import json
import re
import time
from pathlib import Path
from typing import Any, Iterator

from authz.mutate import Mutant

NAME = "exposure"

RULES = {
    "R6": ("CWE-213", "API3:2023",
           "excessive data exposure: an authorized response carries a confirmed-private value "
           "(a credential that verifies against a scope identity, or another identity's canary)"),
}

# Benign control: the response gains an undeclared, credential-*shaped* property
# whose value is a constant that is no account's credential.
BENIGN = {"DECOY_HASH"}

ENGINE_PHASES = {"seed", "fresh", "probe", "confirm"}
# OWASP Password Storage Cheat Sheet (2023) minimum PBKDF2 iteration counts:
# the incremental search confirms any count up to these.
MAX_ITER = {"sha1": 1_300_000, "sha256": 600_000, "sha512": 210_000}
VERIFY_BUDGET_S = 30.0     # wall-clock cap for exhaustive (iteration-search) verification
MAX_CANDIDATES = 32        # distinct credential-shaped values verified per scan
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

# ============================================================ verification
_HLEN = {16: "md5", 20: "sha1", 32: "sha256", 64: "sha512"}
_BCRYPT = re.compile(r"^\$2[abxy]?\$\d\d\$[./A-Za-z0-9]{53}$")
_PASSLIB = re.compile(r"^\$pbkdf2(?:-(sha256|sha512))?\$(\d+)\$([./A-Za-z0-9]*)\$([./A-Za-z0-9]{20,})$")
_DJANGO = re.compile(r"^pbkdf2_(sha1|sha256)\$(\d+)\$([^$]+)\$([A-Za-z0-9+/]{20,}={0,2})$")
_WERKZEUG = re.compile(r"^pbkdf2:(sha1|sha256|sha512)(?::(\d+))?\$([^$]+)\$([0-9a-f]{40,128})$")
_OTHER_MCF = re.compile(r"^(?:\$(?:argon2(?:id|i|d)|scrypt|[1567y])\$|scrypt:\d+:)")
_SALTED_HEX = re.compile(r"^([A-Za-z0-9./+=_-]{4,128})[$:]([0-9a-fA-F]{40}|[0-9a-fA-F]{64}|[0-9a-fA-F]{128})$")
_BARE_HEX = re.compile(r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}|[0-9a-fA-F]{128})$")


def hash_shape(value: str) -> str | None:
    """Name of the credential shape of ``value`` (``None`` if it has none)."""
    if len(value) < 32 or len(value) > 400:
        return None
    for name, rx in (("bcrypt", _BCRYPT), ("passlib-pbkdf2", _PASSLIB), ("django-pbkdf2", _DJANGO),
                     ("werkzeug-pbkdf2", _WERKZEUG), ("salted-hex", _SALTED_HEX), ("bare-hex", _BARE_HEX)):
        if rx.match(value):
            return name
    if _OTHER_MCF.match(value):
        return "unsupported-mcf"
    return None


def _hmac_pads(hname: str, key: bytes):
    ctor = getattr(hashlib, hname)
    block = ctor().block_size
    if len(key) > block:
        key = ctor(key).digest()
    key = key.ljust(block, b"\0")
    return ctor(bytes(b ^ 0x36 for b in key)), ctor(bytes(b ^ 0x5C for b in key))


def pbkdf2_search(hname: str, password: bytes, salt: bytes, target: bytes, max_iter: int,
                  deadline: float | None = None) -> int | None:
    """Smallest iteration count c <= max_iter with PBKDF2-HMAC(password, salt, c) == target.

    PBKDF2's first block is U1 ^ U2 ^ ... ^ Uc, so one pass over the chain tests
    every iteration count at once. Only single-block outputs (len(target) <=
    digest size) are searched. Returns None on no match or when ``deadline``
    (a ``time.perf_counter()`` value) passes.
    """
    ih, oh = _hmac_pads(hname, password)
    size = ih.digest_size
    if len(target) > size:
        return None
    shift = (size - len(target)) * 8
    want = int.from_bytes(target, "big")
    a = ih.copy(); a.update(salt + b"\x00\x00\x00\x01")
    b = oh.copy(); b.update(a.digest())
    u = b.digest()
    acc = int.from_bytes(u, "big")
    if acc >> shift == want:
        return 1
    icopy, ocopy, frombytes = ih.copy, oh.copy, int.from_bytes
    for i in range(2, max_iter + 1):
        a = icopy(); a.update(u)
        b = ocopy(); b.update(a.digest())
        u = b.digest()
        acc ^= frombytes(u, "big")
        if acc >> shift == want:
            return i
        if deadline is not None and not i & 0xFFFF and time.perf_counter() > deadline:
            return None
    return None


def _ab64(s: str) -> bytes:
    s = s.replace(".", "+")
    return base64.b64decode(s + "=" * (-len(s) % 4))


def _salt_modes(salt: str, pass_no: int) -> list[tuple[str, bytes]]:
    modes = [("as text", salt.encode())] if pass_no == 1 else []
    if pass_no == 2 and len(salt) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", salt):
        modes.append(("hex-decoded", bytes.fromhex(salt)))
    return modes


class Verifier:
    """Confirm credential-shaped values against the scope's known passwords."""

    def __init__(self, secrets: list[tuple[str, str]], budget_s: float = VERIFY_BUDGET_S,
                 max_candidates: int = MAX_CANDIDATES) -> None:
        self.secrets = [(name, pw.encode("utf-8")) for name, pw in secrets if pw]
        self.budget_s = budget_s
        self.max_candidates = max_candidates
        self.cache: dict[str, tuple[str, str] | None] = {}
        self.learned: list[tuple[str, int, str]] = []  # (hash, iterations, salt mode) seen to verify
        self.spent = 0.0
        self.stats = {"candidates": 0, "verified": 0, "unverified": 0, "unsupported": 0,
                      "skipped_cap": 0, "budget_exhausted": 0, "seconds": 0.0}

    # ---------------------------------------------------------------- public
    def verify(self, value: str, hint: list[str] | None = None) -> tuple[str, str] | None:
        """Return (identity name, scheme description) if ``value`` is that identity's credential."""
        if value in self.cache:
            return self.cache[value]
        shape = hash_shape(value)
        if shape is None:
            return None
        if len(self.cache) >= self.max_candidates:
            self.stats["skipped_cap"] += 1
            return None
        t0 = time.perf_counter()
        self.stats["candidates"] += 1
        order = self._order(hint)
        result = None
        if shape == "unsupported-mcf":
            self.stats["unsupported"] += 1
        elif shape == "bcrypt":
            result = self._bcrypt(value, order)
        elif shape in ("passlib-pbkdf2", "django-pbkdf2", "werkzeug-pbkdf2"):
            result = self._param_pbkdf2(shape, value, order)
        elif shape == "salted-hex":
            result = self._salted_hex(value, order, hint or [])
        elif shape == "bare-hex":
            result = self._bare_hex(value, order)
        self.cache[value] = result
        self.stats["verified" if result else "unverified"] += 1
        dt = time.perf_counter() - t0
        self.stats["seconds"] = round(self.stats["seconds"] + dt, 3)
        return result

    # --------------------------------------------------------------- schemes
    def _order(self, hint: list[str] | None) -> list[tuple[str, bytes]]:
        hint = hint or []
        return sorted(self.secrets, key=lambda s: hint.index(s[0]) if s[0] in hint else len(hint))

    def _bcrypt(self, value: str, order):
        try:
            import bcrypt  # optional; never installed by this tool
        except ImportError:
            self.stats["unsupported"] += 1
            return None
        for name, pw in order:
            try:
                if bcrypt.checkpw(pw, value.encode()):
                    return name, "bcrypt"
            except ValueError:
                return None
        return None

    def _param_pbkdf2(self, shape: str, value: str, order):
        if shape == "passlib-pbkdf2":
            m = _PASSLIB.match(value)
            hname, iters, salt, digest = m.group(1) or "sha1", int(m.group(2)), _ab64(m.group(3)), _ab64(m.group(4))
        elif shape == "django-pbkdf2":
            m = _DJANGO.match(value)
            hname, iters, salt, digest = m.group(1), int(m.group(2)), m.group(3).encode(), base64.b64decode(m.group(4))
        else:
            m = _WERKZEUG.match(value)
            hname, salt, digest = m.group(1), m.group(3).encode(), bytes.fromhex(m.group(4))
            iters = int(m.group(2)) if m.group(2) else None
            if iters is None:
                return self._search(hname, salt, digest, order, "as text", f"{shape} (default iterations)")
        if iters > 5_000_000:
            return None
        for name, pw in order:
            if hmac.compare_digest(hashlib.pbkdf2_hmac(hname, pw, salt, iters, dklen=len(digest)), digest):
                return name, f"{shape} PBKDF2-HMAC-{hname.upper()}, {iters} iterations"
        return None

    def _single_round(self, hname: str, salt: bytes, digest: bytes, order):
        for name, pw in order:
            for label, cand in (("H(salt||password)", hashlib.new(hname, salt + pw).digest()),
                                ("H(password||salt)", hashlib.new(hname, pw + salt).digest()),
                                ("HMAC(salt, password)", hmac.new(salt, pw, hname).digest()),
                                ("HMAC(password, salt)", hmac.new(pw, salt, hname).digest())):
                if hmac.compare_digest(cand, digest):
                    return name, f"{label} with {hname.upper()}"
        return None

    def _search(self, hname: str, salt: bytes, digest: bytes, order, mode: str, label: str = ""):
        cap = MAX_ITER.get(hname, 600_000)
        for name, pw in order:
            remaining = self.budget_s - self.spent
            if remaining <= 0:
                self.stats["budget_exhausted"] += 1
                return None
            t0 = time.perf_counter()
            iters = pbkdf2_search(hname, pw, salt, digest, cap, deadline=t0 + remaining)
            self.spent += time.perf_counter() - t0
            if iters is not None:
                self.learned.append((hname, iters, mode))
                return name, f"{label or 'PBKDF2'}-HMAC-{hname.upper()}, {iters} iterations, salt {mode}"
        return None

    def _salted_hex(self, value: str, order, hint: list[str]):
        m = _SALTED_HEX.match(value)
        salt_s, digest = m.group(1), bytes.fromhex(m.group(2))
        hname = _HLEN[len(digest)]
        modes_all = _salt_modes(salt_s, 1) + _salt_modes(salt_s, 2)
        # (a) a scheme already confirmed in this scan, at its exact parameters
        for lh, li, lmode in self.learned:
            if lh != hname:
                continue
            for mode, salt in modes_all:
                if mode != lmode:
                    continue
                for name, pw in order:
                    if hmac.compare_digest(hashlib.pbkdf2_hmac(hname, pw, salt, li, dklen=len(digest)), digest):
                        return name, f"PBKDF2-HMAC-{hname.upper()}, {li} iterations, salt {mode}"
        # (b) cheap single-round constructions
        for _mode, salt in modes_all:
            hit = self._single_round(hname, salt, digest, order)
            if hit:
                return hit
        # (c) iteration search: hinted identities first (pass 1), then everyone (pass 2)
        hinted = [s for s in order if s[0] in hint]
        rest = [s for s in order if s[0] not in hint]
        for group in (hinted, rest):
            for mode, salt in modes_all:
                hit = self._search(hname, salt, digest, group, mode) if group else None
                if hit:
                    return hit
        return None

    def _bare_hex(self, value: str, order):
        digest = bytes.fromhex(value)
        hname = _HLEN.get(len(digest))
        if hname is None:
            return None
        for name, pw in order:
            if hmac.compare_digest(hashlib.new(hname, pw).digest(), digest):
                return name, f"unsalted {hname.upper()}"
        return None


# ============================================================== responses
_STRLIT = re.compile(r'"((?:[^"\\\n]|\\.){4,600})"')
_SENSITIVE_NAME = re.compile(r"pass|secret|hash|token|salt|credential|api_?key", re.I)


def walk_strings(obj: Any, path: str = "$") -> Iterator[tuple[str, str, dict | None]]:
    """Yield (json path, string value, enclosing object) for every string in ``obj``."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = f"{path}.{k}"
            if isinstance(v, str):
                yield p, v, obj
            else:
                yield from walk_strings(v, p)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            p = f"{path}[{i}]"
            if isinstance(v, str):
                yield p, v, None
            else:
                yield from walk_strings(v, p)


def string_literals(text: str) -> Iterator[tuple[str, str, dict | None]]:
    """String literals of possibly truncated JSON text (path unknown: ``$?``)."""
    for m in _STRLIT.finditer(text):
        try:
            yield "$?", json.loads('"' + m.group(1) + '"'), None
        except ValueError:
            continue


def norm_path(path: str) -> str:
    return re.sub(r"\[\d+\]", "[]", path)


def response_schema(doc: dict[str, Any], method: str, path: str) -> dict[str, Any] | None:
    """Declared JSON schema of the first 2xx response (None if none is declared)."""
    responses = ((doc.get("paths") or {}).get(path) or {}).get(method, {}).get("responses") or {}
    for code in sorted(responses):
        if str(code).startswith("2"):
            content = (responses[code] or {}).get("content") or {}
            schema = (content.get("application/json") or {}).get("schema")
            return schema if schema else None
    return None


def schema_excess(value: Any, schema: dict[str, Any] | None, deref, path: str = "$", depth: int = 0) -> list[str]:
    """JSON paths of properties in ``value`` that ``schema`` does not declare."""
    schema = deref(schema or {})
    if not schema or depth > 8:
        return []
    for combo in ("anyOf", "oneOf"):
        if combo in schema:
            opts = [deref(s) for s in schema[combo]]
            want = "object" if isinstance(value, dict) else "array" if isinstance(value, list) else None
            pick = [o for o in opts if o.get("type") == want or (want == "object" and "properties" in o)]
            return schema_excess(value, (pick or opts)[0], deref, path, depth + 1)
    if "allOf" in schema:
        merged: dict[str, Any] = {"properties": {}}
        for part in schema["allOf"]:
            part = deref(part)
            merged["properties"].update(part.get("properties", {}))
        schema = merged
    out: list[str] = []
    if isinstance(value, dict):
        props = schema.get("properties")
        if props is None:
            return []  # free-form object (additionalProperties / no constraint)
        for k, v in value.items():
            if k not in props:
                out.append(f"{path}.{k}")
            else:
                out += schema_excess(v, props[k], deref, f"{path}.{k}", depth + 1)
    elif isinstance(value, list) and "items" in schema:
        for v in value:
            out += schema_excess(v, schema["items"], deref, f"{path}[]", depth + 1)
    return sorted(set(out))


# =================================================================== probe
class _Probe:
    def __init__(self, scanner) -> None:
        self.s = scanner
        self.idents = list(scanner.idents)
        self.by_name = {i.name: i for i in self.idents}
        self.verifier = Verifier([(i.name, i.password) for i in self.idents if i.password])
        public = {v for i in self.idents for v in (i.name, i.username, i.role) if v}
        self.passwords = {i.name: i.password for i in self.idents
                          if i.password and len(i.password) >= 6 and i.password not in public}
        self.tokens = {i.name: i.token for i in self.idents if i.token and len(i.token) >= 16}
        self.groups: dict[tuple[str, str, str, str], dict[str, Any]] = {}
        self.pending: list[dict[str, Any]] = []   # credential-shaped occurrences awaiting verification
        self.excess: dict[str, set[str]] = {}
        self.declared: dict[str, bool] = {}
        self.suspicious: list[dict[str, Any]] = []
        self.counts = {"active_requests": 0, "responses_scanned": 0, "json_bodies": 0, "truncated_bodies": 0}
        ops = sorted(scanner.model.operations, key=lambda o: len(o.path_params))
        self.routes = [(o.method, re.compile("^" + re.sub(r"\\\{[^}]+\\\}", "[^/]+", re.escape(o.path)) + "$"), o.key)
                       for o in ops]

    # ------------------------------------------------------------- helpers
    def op_key(self, method: str, url: str) -> str:
        path = url.split("?", 1)[0]
        for m, rx, key in self.routes:
            if m == method.lower() and rx.match(path):
                return key
        return f"{method.upper()} {path}"

    def _hint(self, actor: str, parent: dict | None) -> list[str]:
        out: list[str] = []
        if isinstance(parent, dict):
            for i in self.idents:
                if i.username and parent.get("username") == i.username:
                    out.append(i.name)
                elif i.user_id is not None and parent.get("id") == i.user_id and "username" not in parent:
                    out.append(i.name)
        if actor not in out:
            out.append(actor)
        return out

    def add(self, *, kind: str, op: str, actor: str, victim: str, tid: int, path: str, how: str, extra: str = "") -> None:
        key = (op, actor, victim, kind)
        g = self.groups.get(key)
        if g is None:
            own = victim == actor
            sev = "high" if (own or kind == "canary") else "critical"
            role = self.by_name[actor].role if actor in self.by_name else "?"
            if kind == "canary":
                title = f"Excessive data exposure: {op} returns {victim}'s data inside {actor}'s own object"
                what = f"a canary value owned by {victim}"
            else:
                noun = {"hash": "password hash", "password": "password in clear", "token": "bearer token"}[kind]
                title = (f"Credential exposure: {op} returns {actor}'s own {noun}" if own else
                         f"Credential exposure: {op} returns {victim}'s {noun} to {actor}")
                what = f"{victim}'s {noun}"
            g = {"rule": "R6", "cwe": RULES["R6"][0], "owasp": RULES["R6"][1], "severity": sev, "op": op,
                 "actor": actor, "owner": victim, "title": title, "kind": kind, "paths": [],
                 "detail": f"{actor} ({role}) received {what} in an authorized response of {op}. {extra}".strip(),
                 "confirm": how, "trace": []}
            self.groups[key] = g
        if path not in g["paths"]:
            g["paths"].append(path)
        if tid not in g["trace"] and len(g["trace"]) < 8:
            g["trace"].append(tid)

    # ------------------------------------------------------------ analysis
    def analyse(self, actor_name: str, op: str, tid: int, text: str, active: bool, own_object: bool) -> None:
        self.counts["responses_scanned"] += 1
        body: Any = None
        if text:
            try:
                body = json.loads(text)
                self.counts["json_bodies"] += 1
            except ValueError:
                body = None
                if text.lstrip()[:1] in "{[" and len(text) >= 1500:
                    self.counts["truncated_bodies"] += 1
        strings = list(walk_strings(body)) if body is not None else list(string_literals(text or ""))
        actor = self.by_name.get(actor_name)
        # tokens of *other* identities (equality on the bearer string)
        for name, tok in self.tokens.items():
            if name != actor_name and tok in (text or ""):
                self.add(kind="token", op=op, actor=actor_name, victim=name, tid=tid, path="$?",
                         how=f"response contains {name}'s bearer token verbatim")
        for path, value, parent in strings:
            for name, pw in self.passwords.items():
                if value == pw:
                    self.add(kind="password", op=op, actor=actor_name, victim=name, tid=tid, path=path,
                             how=f"value at {path} equals {name}'s scope password")
            if hash_shape(value):
                self.pending.append({"value": value, "op": op, "actor": actor_name, "tid": tid, "path": path,
                                     "hint": self._hint(actor_name, parent)})
            leaf = path.rsplit(".", 1)[-1]
            if _SENSITIVE_NAME.search(leaf) and len(self.suspicious) < 40:
                self.suspicious.append({"op": op, "actor": actor_name, "path": norm_path(path)})
        if active and own_object and actor is not None and not actor.privileged and not actor.anonymous:
            for marker, (owner, kind, _p) in self.s.markers.items():
                if owner != actor_name and marker in (text or ""):
                    self.add(kind="canary", op=op, actor=actor_name, victim=owner, tid=tid, path="$?",
                             how=f"marker of {owner}'s {kind} canary in the response to {actor_name}'s read of its own object")
        if active and body is not None:
            meth, tpath = op.split(" ", 1)
            schema = response_schema(self.s.doc, meth.lower(), tpath)
            self.declared[op] = schema is not None and bool(self.s.model.deref(schema))
            if self.declared[op]:
                extra = schema_excess(body, schema, self.s.model.deref)
                if extra:
                    self.excess.setdefault(op, set()).update(extra)

    def relation(self, op: str, path: str) -> str:
        if path == "$?":
            return "observed in a recorded (truncated) response"
        if not self.declared.get(op, False):
            return "the operation declares no response schema" if op in self.declared else "no schema check (passive response)"
        top = norm_path(path)
        for e in self.excess.get(op, ()):
            if top == e or top.startswith(e + ".") or top.startswith(e + "["):
                return f"{e} is not declared in the OpenAPI response schema"
        return "the property is declared in the OpenAPI response schema"

    def confirm_pending(self) -> list[dict[str, Any]]:
        unconfirmed: list[dict[str, Any]] = []
        for occ in sorted(self.pending, key=lambda o: o["hint"][0] != o["actor"]):
            hit = self.verifier.verify(occ["value"], occ["hint"])
            if hit is None:
                if len(unconfirmed) < 40:
                    unconfirmed.append({"op": occ["op"], "actor": occ["actor"], "path": norm_path(occ["path"]),
                                        "shape": hash_shape(occ["value"])})
                continue
            victim, scheme = hit
            rel = self.relation(occ["op"], occ["path"])
            self.add(kind="hash", op=occ["op"], actor=occ["actor"], victim=victim, tid=occ["tid"], path=occ["path"],
                     how=f"value at {occ['path']} verifies as {scheme} of {victim}'s scope password",
                     extra=f"Value {occ['value'][:10]}... ({rel}). Credentials must never be returned by an API.")
        # de-duplicate the unconfirmed list
        seen, out = set(), []
        for u in unconfirmed:
            k = (u["op"], u["path"], u["shape"])
            if k not in seen:
                seen.add(k)
                out.append(u)
        return out

    # ---------------------------------------------------------------- sweeps
    def active(self) -> None:
        s = self.s
        first = next((i for i in self.idents if not i.anonymous), None)
        for op in s.model.operations:
            if op.method != "get":
                continue
            kind = s.model.target_kind(op) if op.path_params else None
            if op.path_params and (kind is None or any(s.model.param_kind.get((op.key, p)) is None for p in op.path_params)):
                continue
            for actor in self.idents:
                if op.path_params:
                    inst = s.instances.get((kind, actor.name)) if not actor.anonymous else None
                    if inst is None:
                        continue
                    url = s._url(op, s._bindings_for(op, inst))
                else:
                    url = op.path
                if url is None:
                    continue
                ctx = s._ctx(actor if not actor.anonymous else (first or actor), actor)
                params = s.synth.query(op, s._marker(actor.name, "x"), ctx)
                resp, tid = s._send(actor, "get", url, NAME, params=params)
                self.counts["active_requests"] += 1
                if resp is None or not (200 <= resp.status_code < 300):
                    continue
                self.analyse(actor.name, op.key, tid, resp.text, active=True, own_object=bool(op.path_params))

    def passive(self, upto: int) -> None:
        for entry in self.s.trace[:upto]:
            if entry.get("phase") not in ENGINE_PHASES:
                continue
            status = entry.get("status")
            if status is None or not (200 <= status < 300):
                continue
            op = self.op_key(entry["method"], entry["url"])
            self.analyse(entry["actor"], op, entry["id"], entry.get("response") or "", active=False, own_object=False)


def run(scanner) -> dict[str, Any]:
    probe = _Probe(scanner)
    n0 = len(scanner.trace)
    probe.active()
    probe.passive(n0)
    unconfirmed = probe.confirm_pending()
    findings = []
    for g in probe.groups.values():
        f = {k: v for k, v in g.items() if k not in ("kind", "paths")}
        if g["paths"] and g["paths"] != ["$?"]:
            f["detail"] += f" Paths: {', '.join(p for p in g['paths'][:4])}."
        findings.append(f)
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["op"], f["actor"], f["owner"]))
    stats = {
        **probe.counts,
        "verifier": probe.verifier.stats,
        "learned_schemes": [f"PBKDF2-HMAC-{h.upper()}/{i}/{m}" for h, i, m in probe.verifier.learned],
        "unconfirmed_credential_shaped": unconfirmed,
        "schema_excess": {op: sorted(v) for op, v in sorted(probe.excess.items())},
        "no_response_schema": sorted(op for op, d in probe.declared.items() if not d),
        "sensitive_names": sorted({f"{x['op']} {x['path']}" for x in probe.suspicious}),
        "findings_by_kind": {k: sum(1 for g in probe.groups.values() if g["kind"] == k)
                             for k in ("hash", "password", "token", "canary")},
    }
    return {"findings": findings, "stats": stats}


# ===================================================== fault injection (truth)
_ROUTE_METHODS = {"get", "post", "put", "patch", "delete"}
_CREATE_USERS = re.compile(r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[\"`]?users[\"`]?\s*\((.*?)\)\s*;", re.I | re.S)
_CRED_COL = re.compile(r"^\s*([A-Za-z_]*(?:pass|hash|secret|token)[A-Za-z_]*)\s", re.I | re.M)
DECOY_SECRET = b"cad-vapt decoy: not any account's password"


def credential_columns(app_dir: Path) -> set[str]:
    """Credential-like columns of the app's ``users`` table (white-box, generator only)."""
    out: set[str] = set()
    for path in _sources(app_dir):
        for m in _CREATE_USERS.finditer(path.read_text(encoding="utf-8")):
            out |= set(_CRED_COL.findall(m.group(1)))
    return out


def _sources(app_dir: Path) -> list[Path]:
    out = []
    for path in sorted(Path(app_dir).rglob("*.py")):
        rel = path.relative_to(app_dir).as_posix()
        if rel.startswith("tests/") or "__pycache__" in rel:
            continue
        out.append(path)
    return out


def _models(trees: list[ast.AST]) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for tree in trees:
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef) and any(
                    (isinstance(b, ast.Name) and b.id == "BaseModel") or (isinstance(b, ast.Attribute) and b.attr == "BaseModel")
                    for b in node.bases):
                fields = {s.target.id for s in node.body if isinstance(s, ast.AnnAssign) and isinstance(s.target, ast.Name)}
                out.setdefault(node.name, set()).update(fields)
    return out


def _route_keyword(fn: ast.AST) -> ast.keyword | None:
    for dec in fn.decorator_list:
        if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute) and dec.func.attr in _ROUTE_METHODS:
            for kw in dec.keywords:
                if kw.arg == "response_model" and not (isinstance(kw.value, ast.Constant) and kw.value.value is None):
                    return kw
    return None


def _principal(fn: ast.AST) -> str | None:
    """Handler parameter bound to the authenticated user (``Depends(current_user)``)."""
    a = fn.args
    pos = a.posonlyargs + a.args
    pairs = list(zip(pos[len(pos) - len(a.defaults):], a.defaults))
    pairs += [(x, d) for x, d in zip(a.kwonlyargs, a.kw_defaults) if d is not None]
    for arg, d in pairs:
        if isinstance(d, ast.Call) and isinstance(d.func, ast.Name) and d.func.id == "Depends" and d.args:
            dep = d.args[0]
            name = dep.id if isinstance(dep, ast.Name) else dep.attr if isinstance(dep, ast.Attribute) else ""
            if "user" in name.lower():
                return arg.arg
    return None


def _binds(fn: ast.AST, parents: dict[ast.AST, ast.AST], name: str) -> bool:
    """Is ``name`` a handler parameter or assigned in an enclosing function/module?"""
    if any(x.arg == name for x in fn.args.args + fn.args.kwonlyargs + fn.args.posonlyargs):
        return True
    node = parents.get(fn)
    while node is not None:
        for stmt in getattr(node, "body", []):
            if isinstance(stmt, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in stmt.targets):
                return True
        node = parents.get(node)
    return False


def _model_call(node: ast.AST, models: dict[str, set[str]]) -> ast.Call | None:
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in models:
        return node
    return None


class _Text:
    def __init__(self, text: str) -> None:
        self.text = text
        self.lines = text.split("\n")
        self.starts = [0]
        for line in self.lines:
            self.starts.append(self.starts[-1] + len(line) + 1)

    def off(self, lineno: int, col: int) -> int:
        line = self.lines[lineno - 1]
        return self.starts[lineno - 1] + len(line.encode("utf-8")[:col].decode("utf-8", "ignore"))

    def seg(self, node: ast.AST) -> str:
        return self.text[self.off(node.lineno, node.col_offset):self.off(node.end_lineno, node.end_col_offset)]


def _mutant(t: _Text, rel: str, op: str, kw: ast.keyword, ret: ast.Return, target: ast.AST, new: str,
            desc: str) -> Mutant:
    """One contiguous edit: ``response_model=X`` -> ``None`` and ``target`` -> ``new`` in the return."""
    a, b = t.off(kw.lineno, kw.col_offset), t.off(kw.end_lineno, kw.end_col_offset)
    ts, te = t.off(target.lineno, target.col_offset), t.off(target.end_lineno, target.end_col_offset)
    end = t.off(ret.end_lineno, ret.end_col_offset)
    original = t.text[a:end]
    replacement = "response_model=None" + t.text[b:ts] + new + t.text[te:end]
    return Mutant(f"{rel}:{kw.lineno}:{op}", rel, kw.lineno, op, original, replacement, desc)


def decoy_hash(rel: str, line: int) -> str:
    """Deterministic credential-shaped constant (salt$hex) derived from no account's password."""
    salt = hashlib.sha256(f"{rel}:{line}".encode()).hexdigest()[:32]
    return f"{salt}${hashlib.pbkdf2_hmac('sha256', DECOY_SECRET, salt.encode(), 1000).hex()}"


def mutants(app_dir: Path) -> list[Mutant]:
    """AST-generated exposure faults over route handlers with a ``response_model``.

    RAW_PRINCIPAL  handler builds its response model from the authenticated user
                   row (``M(k=user["k"], ...)``): drop the response-model filter
                   and serialize the whole principal row merged with the model.
    EMBED_OWNER    handler returns a model that declares ``owner_id`` (directly or
                   per item of a list): drop the filter and embed the full owner
                   record (``store.user_by_id(owner_id)``), as an over-deep nested
                   serializer does.
    DECOY_HASH     (BENIGN) at RAW_PRINCIPAL sites: drop the filter and add an
                   undeclared ``password_hash`` property holding a salt$hex
                   constant that is no account's credential.

    The vulnerable operators are emitted only when the app's ``users`` table has
    a credential-like column, so every vulnerable mutant exposes a real
    credential (no equivalent mutants by construction).
    """
    app_dir = Path(app_dir)
    files = _sources(app_dir)
    parsed: list[tuple[str, _Text, ast.AST]] = []
    for path in files:
        text = path.read_text(encoding="utf-8")
        try:
            parsed.append((path.relative_to(app_dir).as_posix(), _Text(text), ast.parse(text)))
        except SyntaxError:
            continue
    models = _models([tree for _r, _t, tree in parsed])
    has_cred = bool(credential_columns(app_dir))
    has_lookup = any(isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == "user_by_id"
                     for _r, _t, tree in parsed for n in ast.walk(tree))
    out: list[Mutant] = []
    for rel, t, tree in parsed:
        parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            kw = _route_keyword(fn)
            rets = [s for s in fn.body if isinstance(s, ast.Return) and s.value is not None]
            if kw is None or not rets:
                continue
            ret = rets[-1]
            principal = _principal(fn)
            call = _model_call(ret.value, models)
            if call is not None and principal and any(
                    isinstance(k.value, ast.Subscript) and isinstance(k.value.value, ast.Name)
                    and k.value.value.id == principal for k in call.keywords):
                src = t.seg(call)
                if has_cred:
                    out.append(_mutant(t, rel, "RAW_PRINCIPAL", kw, ret, call, f"{{**dict({principal}), **dict({src})}}",
                                       f"{fn.name}: serialize the whole authenticated user row instead of {call.func.id}"))
                out.append(_mutant(t, rel, "DECOY_HASH", kw, ret, call,
                                   f'{{**dict({src}), "password_hash": "{decoy_hash(rel, kw.lineno)}"}}',
                                   f"{fn.name}: add an undeclared credential-shaped constant (benign)"))
            target = call if call is not None else None
            if target is None and isinstance(ret.value, ast.ListComp):
                target = _model_call(ret.value.elt, models)
            if (target is not None and "owner_id" in models.get(target.func.id, set()) and has_cred and has_lookup
                    and _binds(fn, parents, "store")):
                src = t.seg(target)
                new = f'(lambda _o: {{**dict(_o), "owner": dict(store.user_by_id(_o.owner_id))}})({src})'
                out.append(_mutant(t, rel, "EMBED_OWNER", kw, ret, target, new,
                                   f"{fn.name}: embed the full owner record in {target.func.id} responses"))
    return out
