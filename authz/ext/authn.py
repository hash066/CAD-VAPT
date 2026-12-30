"""Extension probe: OWASP API2:2023 broken authentication (token-validation conformance).

Scope: the *token-validation* half of API2:2023 for the project's own test apps,
which all authenticate with a Bearer JWT (``HS256`` in ``app.security`` /
``app.kernel.security``). The matrix engine (API1/API5) always sends each
identity's *valid* token; this probe asks the complementary question: does the
app ever accept a credential it must reject, and if so, *as whom*?

Design (effect-confirmed, differential):

1. For every logged-in identity, capture its authenticated baseline response to
   the scope's ``whoami`` endpoint (a request it is known to be allowed to make
   and whose body is identity-specific: id, username, role). This is the
   "accepted AS that identity" oracle.
2. Replay that same request with a small, principled set of credential variants
   that a correct API must reject (``authz.ext.authn.variants``). Each variant is
   built from the identity's own real token, so no server key is needed.
3. Confirm by *effect*, never by status code:
     * R10 (same identity): the variant response is 200 **and byte-identical to
       the identity's own authenticated baseline** -> the forged/altered
       credential was accepted as that identity.
     * R11 (cross identity): a claim-edited token whose ``sub`` was changed to a
       victim's id yields a 200 response **byte-identical to the victim's own
       baseline** (and different from the attacker's) -> impersonation.
   A rejection (non-2xx) or an unconfirmed 2xx (body matches no known identity)
   is counted in ``stats`` and never reported.

Rules (CWE chosen per variant):
  R10  token accepted without valid authentication   API2:2023
       - missing credential / malformed token  -> CWE-287
       - signature stripped / unsigned (alg=none) -> CWE-347
       - signature altered                      -> CWE-345
  R11  identity claim honored without a valid signature (impersonation)
       - sub edited, signature not re-computed  -> CWE-347   API2:2023

Known misses (honestly undetectable black-box, not faked):
  * Expired token: a validly-*signed* expired token cannot be minted without the
    server's key. The ``EXP_OFF`` operator (disable expiry check) is injected as
    ground truth but is expected to go undetected; confirmed empirically because
    a wrong-key-signed expired token is still rejected by the signature check.
  * Post-logout / revoked token (CWE-613): none of the apps expose a logout or
    revocation endpoint, so there is no revocation to test.
  * Unsigned-algorithm acceptance via the *algorithms list alone*: in PyJWT >= 2
    adding ``"none"`` to ``algorithms`` while a key is still passed does not
    accept ``alg=none`` tokens (verified), so unsigned acceptance only arises
    from disabling signature verification, which ``SIG_OFF`` covers.
"""

from __future__ import annotations

import ast
import base64
import json
from pathlib import Path
from typing import Any

from authz.mutate import Mutant

NAME = "authn"

RULES = {
    "R10": ("CWE-287", "API2:2023", "token accepted without valid authentication"),
    "R11": ("CWE-347", "API2:2023", "identity claim honored without a valid signature (impersonation)"),
}

# Fault-injection operators (ground truth). SIG_OFF is black-box detectable;
# EXP_OFF is a documented known miss; EXP_LEEWAY is a benign control.
BENIGN = {"EXP_LEEWAY"}


# --------------------------------------------------------------------- tokens
def _b64url_decode(seg: str) -> bytes:
    return base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4))


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _encode_part(obj: dict) -> str:
    return _b64url_encode(json.dumps(obj, separators=(",", ":")).encode("utf-8"))


def _decode_payload(token: str) -> dict:
    return json.loads(_b64url_decode(token.split(".")[1]))


def _flip_sig(sig: str) -> str:
    """Change the first signature character. The LAST base64url character of a 32-byte HMAC carries 4 unused bits, so altering
    only it can decode to the same bytes (post-freeze fix F1, see docs/PREREG_EXTENSIONS.md section 7)."""
    if not sig:
        return "AAAA"
    first = "B" if sig[0] == "A" else "A"
    return first + sig[1:]


def unsigned_alg_token(token: str) -> str:
    """alg=none header, original payload, empty signature."""
    _h, p, _s = token.split(".")
    return f"{_encode_part({'alg': 'none', 'typ': 'JWT'})}.{p}."


def stripped_sig_token(token: str) -> str:
    """Original header/payload, signature segment removed (empty)."""
    h, p, _s = token.split(".")
    return f"{h}.{p}."


def altered_sig_token(token: str) -> str:
    """Original header/payload, signature bytes mutated."""
    h, p, s = token.split(".")
    return f"{h}.{p}.{_flip_sig(s)}"


def claim_edited_token(token: str, victim_sub: Any) -> str:
    """Original header, ``sub`` rewritten to the victim, original (now invalid) signature."""
    h, _p, s = token.split(".")
    payload = _decode_payload(token)
    payload["sub"] = str(victim_sub)
    return f"{h}.{_encode_part(payload)}.{s}"


# ------------------------------------------------------------------- the probe
# variant -> (rule, cwe, severity, human description)
_VARIANT_META = {
    "none_header": ("R10", "CWE-287", "high", "no Authorization header"),
    "malformed": ("R10", "CWE-287", "high", "malformed (non-JWT) bearer token"),
    "unsigned_alg": ("R10", "CWE-347", "critical", "alg=none, signature removed"),
    "stripped_sig": ("R10", "CWE-347", "critical", "signature segment stripped"),
    "altered_sig": ("R10", "CWE-345", "critical", "signature bytes altered"),
}


def run(scanner) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    stats: dict[str, Any] = {
        "attempts": 0,
        "rejected": 0,
        "unconfirmed_2xx": 0,
        "confirmed_r10": 0,
        "confirmed_r11": 0,
        "by_variant": {},
        "known_misses": [
            "expired token: requires the server signing key to mint a validly-signed expired JWT",
            "revoked/post-logout token (CWE-613): no logout or revocation endpoint exists in these apps",
        ],
    }

    whoami = getattr(scanner.scope, "whoami", None)
    if not whoami:
        stats["skipped"] = "scope has no whoami endpoint"
        return {"findings": findings, "stats": stats}
    op = f"GET {whoami}"

    idents = [i for i in scanner.idents if not i.anonymous and i.token]
    # 1. authenticated baselines ------------------------------------------------
    base: dict[str, dict[str, Any]] = {}
    for ident in idents:
        resp, tid = scanner._send(ident, "get", whoami, phase="authn")
        if resp is not None and resp.status_code == 200:
            try:
                uid = resp.json().get("id", ident.user_id)
            except ValueError:
                uid = ident.user_id
            base[ident.name] = {"text": resp.text, "id": uid, "trace": tid}

    def _send_as(ident, token) -> tuple[Any, int]:
        real = ident.token
        ident.token = token
        try:
            return scanner._send(ident, "get", whoami, phase="authn")
        finally:
            ident.token = real

    def _classify(vid: str, resp) -> str:
        if resp is None or resp.status_code != 200:
            return "rejected"
        return "2xx"

    # 2. same-identity variants (R10) ------------------------------------------
    for ident in idents:
        if ident.name not in base:
            continue
        b = base[ident.name]
        real = ident.token
        variant_tokens = {
            "none_header": "",
            "malformed": "not-a-valid-jwt-token",
            "unsigned_alg": unsigned_alg_token(real),
            "stripped_sig": stripped_sig_token(real),
            "altered_sig": altered_sig_token(real),
        }
        accepted: list[tuple[str, int, str]] = []  # (vid, trace, cwe)
        for vid, token in variant_tokens.items():
            rule, cwe, _sev, _desc = _VARIANT_META[vid]
            resp, tid = _send_as(ident, token)
            bv = stats["by_variant"].setdefault(vid, {"attempts": 0, "rejected": 0, "unconfirmed_2xx": 0, "confirmed": 0})
            bv["attempts"] += 1
            stats["attempts"] += 1
            cls = _classify(vid, resp)
            if cls == "rejected":
                bv["rejected"] += 1
                stats["rejected"] += 1
            elif resp.text == b["text"]:
                bv["confirmed"] += 1
                accepted.append((vid, tid, cwe))
            else:
                bv["unconfirmed_2xx"] += 1
                stats["unconfirmed_2xx"] += 1
        if accepted:
            stats["confirmed_r10"] += 1
            # most specific signature-related CWE wins; critical if any sig variant
            cwes = [c for _v, _t, c in accepted]
            cwe = "CWE-347" if "CWE-347" in cwes else ("CWE-345" if "CWE-345" in cwes else "CWE-287")
            sev = "critical" if any(c in ("CWE-347", "CWE-345") for c in cwes) else "high"
            labels = ", ".join(f"{v} ({_VARIANT_META[v][3]})" for v, _t, _c in accepted)
            findings.append({
                "rule": "R10", "cwe": cwe, "owasp": "API2:2023", "severity": sev,
                "op": op, "actor": ident.name, "owner": "-",
                "title": f"Broken authentication: forged/altered token accepted as {ident.name} on {op}",
                "detail": (f"{ident.name} is re-authenticated for credential variants a correct API must reject: "
                           f"{labels}. Each variant's {whoami} response is byte-identical to {ident.name}'s own "
                           f"authenticated response, so the credential was accepted as {ident.name}."),
                "confirm": f"response identical to {ident.name}'s authenticated response for: {labels}",
                "trace": [t for _v, t, _c in accepted],
            })

    # 3. cross-identity variant (R11: sub edited, signature not re-computed) ----
    for attacker in idents:
        if attacker.name not in base:
            continue
        real = attacker.token
        a_text = base[attacker.name]["text"]
        for victim in idents:
            if victim.name == attacker.name or victim.name not in base:
                continue
            vsub = base[victim.name]["id"]
            if vsub is None:
                continue
            token = claim_edited_token(real, vsub)
            resp, tid = _send_as(attacker, token)
            bv = stats["by_variant"].setdefault(
                "claim_edited", {"attempts": 0, "rejected": 0, "unconfirmed_2xx": 0, "confirmed": 0})
            bv["attempts"] += 1
            stats["attempts"] += 1
            if resp is None or resp.status_code != 200:
                bv["rejected"] += 1
                stats["rejected"] += 1
                continue
            if resp.text == base[victim.name]["text"] and resp.text != a_text:
                bv["confirmed"] += 1
                stats["confirmed_r11"] += 1
                findings.append({
                    "rule": "R11", "cwe": "CWE-347", "owasp": "API2:2023", "severity": "critical",
                    "op": op, "actor": attacker.name, "owner": victim.name,
                    "title": f"Impersonation: {attacker.name} authenticates as {victim.name} via an unsigned claim edit",
                    "detail": (f"{attacker.name}'s token was replayed with its `sub` claim rewritten to {victim.name}'s "
                               f"id and the original (now invalid) signature left unchanged. The {whoami} response is "
                               f"byte-identical to {victim.name}'s own authenticated response: the identity claim was "
                               f"honored without verifying the signature."),
                    "confirm": f"response identical to {victim.name}'s authenticated response (and not {attacker.name}'s)",
                    "trace": [tid],
                })
            else:
                bv["unconfirmed_2xx"] += 1
                stats["unconfirmed_2xx"] += 1

    return {"findings": findings, "stats": stats}


# --------------------------------------------------------------- fault operators
def _is_jwt_decode(func: ast.AST) -> bool:
    return (isinstance(func, ast.Attribute) and func.attr == "decode"
            and isinstance(func.value, ast.Name) and func.value.id == "jwt")


def mutants(app_dir: Path) -> list[Mutant]:
    """AST-generate token-verification operators at every ``jwt.decode(...)`` call.

    SIG_OFF     disable signature verification (detectable black-box)
    EXP_OFF     disable expiry verification    (documented known miss: needs key)
    EXP_LEEWAY  allow 5s clock-skew leeway      (BENIGN control, not a weakness)

    Ids are ``<relpath>:<line>:<OPERATOR>``.
    """
    out: list[Mutant] = []
    for path in sorted(Path(app_dir).rglob("*.py")):
        rel = path.relative_to(app_dir).as_posix()
        if rel.startswith("tests/") or "__pycache__" in rel:
            continue
        text = path.read_text(encoding="utf-8")
        try:
            tree = ast.parse(text)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and _is_jwt_decode(node.func)):
                continue
            seg = ast.get_source_segment(text, node)
            if not seg or not seg.endswith(")"):
                continue
            line = node.lineno
            head = seg[:-1]  # everything up to the closing paren
            out.append(Mutant(f"{rel}:{line}:SIG_OFF", rel, line, "SIG_OFF", seg,
                              head + ', options={"verify_signature": False})',
                              "disable JWT signature verification"))
            out.append(Mutant(f"{rel}:{line}:EXP_OFF", rel, line, "EXP_OFF", seg,
                              head + ', options={"verify_exp": False})',
                              "disable JWT expiry verification (known miss black-box: needs signing key)"))
            out.append(Mutant(f"{rel}:{line}:EXP_LEEWAY", rel, line, "EXP_LEEWAY", seg,
                              head + ", leeway=5)",
                              "allow 5s clock-skew leeway (benign control)"))
    return out
