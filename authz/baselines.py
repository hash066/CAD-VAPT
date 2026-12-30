"""Token-swap baseline (the approach of Burp Autorize-style tools).

Each request is first sent as an *original* identity, then immediately replayed
byte-for-byte with another identity's credentials. Two verdict rules:

* ``swap_status``: bypass if the replay gets the same 2xx status as the original;
* ``swap_body``:   bypass only if status *and* response body are identical
                   (stricter; mirrors a content-equality enforcement detector).

There is no ownership model, no canary attribution and no side-effect check.
The baseline shares seeding and request synthesis with the main engine, so the
comparison isolates the oracle, not request generation.
"""

from __future__ import annotations

from typing import Any

from authz.engine import Scanner


class SwapScanner(Scanner):
    def run_swap(self) -> dict[str, Any]:
        self.seed()
        flagged: dict[str, set[tuple[str, str]]] = {"swap_status": set(), "swap_body": set()}
        owners = [i for i in self.idents if not i.anonymous]
        for op in self.model.operations:
            kind = self.model.target_kind(op) if op.path_params else None
            if op.path_params and kind is None:
                continue
            if any(__import__("fnmatch").fnmatch(op.path, p) for p in self.scope.public_paths):
                continue
            for orig in owners:
                url, kwargs = op.path, {}
                if op.path_params:
                    inst = self.create(kind, orig, fresh=op.method != "get", phase="swap") if op.method != "get" else self.instances.get((kind, orig.name))
                    if inst is None:
                        continue
                    url = self._url(op, self._bindings_for(op, inst))
                marker = self._marker(orig.name, "s")
                kwargs = self.synth.body(op, marker, self._ctx(orig)) if op.body_schema else {}
                kwargs["params"] = self.synth.query(op, marker, self._ctx(orig))
                first, _ = self._send(orig, op.method, url, "swap-original", **kwargs)
                if first is None or not (200 <= first.status_code < 300):
                    continue
                for actor in self.idents:
                    if actor.name == orig.name or actor.privileged:
                        continue
                    replay, _ = self._send(actor, op.method, url, "swap-replay", **kwargs)
                    if replay is None or replay.status_code != first.status_code:
                        continue
                    flagged["swap_status"].add((op.key, actor.name))
                    if replay.content == first.content:
                        flagged["swap_body"].add((op.key, actor.name))
        return {k: sorted(f"{a}|{b}" for a, b in v) for k, v in flagged.items()}


CORE_RULES = ("R1", "R2", "R3", "R4", "R5")


def noconf_rules(result: dict[str, Any]) -> list[str]:
    """Ablation baseline: CAD-VAPT's own R1-R5 rules on status alone.

    Same matrix, same rules, but every unconfirmed 2xx cell (``ALLOW?``) is
    treated as access. Extension-probe findings are left out: they carry their
    own confirmation and are not part of the ablation. Returns sorted
    ``"<rule>|<METHOD path>|<actor>"`` strings.
    """
    import copy

    from authz.oracles import findings

    clone = copy.deepcopy({k: v for k, v in result.items() if k not in ("trace", "extensions")})
    clone["trace"] = result.get("trace", [])
    for c in clone["cells"]:
        if c["state"] == "ALLOW?":
            c["state"] = "ALLOW"
    return sorted({f"{f['rule']}|{f['op']}|{f['actor']}" for f in findings(clone) if f["rule"] in CORE_RULES})


def run_swap_inproc(scope, app_dir) -> dict[str, Any]:
    from authz.target import boot_inproc

    client, application = boot_inproc(scope, app_dir)
    return SwapScanner(scope, client, doc=application.openapi()).run_swap()
