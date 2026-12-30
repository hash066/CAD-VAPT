"""Benign controls: versions that answer 2xx WITHOUT granting access.

Purpose (RQ2 re-run, hypothesis H2 in docs/PREREG_EXTENSIONS.md): show whether
effect confirmation matters. Each operator replaces the 403 raised by an
ownership/role guard with a 2xx *error-like* answer that stops the handler
before it reads, writes or deletes anything. The status looks like success; the
effect never happens. An oracle that equates "2xx" with "access" must flag
these versions; an effect-confirmed oracle must not.

Operators (all BENIGN; none weakens authorization, the handler still stops):

* ``ERR_200``       200 whose payload is an error: ``{"error": "forbidden"}``
* ``EMPTY_200``     200 with an empty payload (empty list, no data)
* ``FAKE_OK``       200 claiming success (``deleted``/``updated`` true) while
                    nothing is deleted or updated
* ``ACCEPTED_202``  202 Accepted for work that is never performed

Same interface as ``authz.ext.authn``: ``NAME``, ``RULES``, ``run``,
``mutants(app_dir)`` and ``BENIGN``. The probe itself sends no requests.
Ids are ``<relpath>:<line>:<OPERATOR>``.
"""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

from authz.mutate import Mutant, _mentions, _raises_http_error, _src

NAME = "controls"
RULES: dict[str, tuple[str, str, str]] = {}

BENIGN = {"ERR_200", "EMPTY_200", "FAKE_OK", "ACCEPTED_202"}

_REPLACEMENTS = {
    "ERR_200": ('raise HTTPException(status_code=200, detail={"error": "forbidden"})',
                "answers 200 with an {error: ...} payload instead of denying"),
    "EMPTY_200": ("raise HTTPException(status_code=200, detail=[])",
                  "answers 200 with an empty payload instead of denying"),
    "FAKE_OK": ('raise HTTPException(status_code=200, detail={"success": True, "deleted": True, "updated": True})',
                "answers 200 claiming success (deleted/updated) but changes nothing"),
    "ACCEPTED_202": ('raise HTTPException(status_code=202, detail={"status": "accepted"})',
                     "answers 202 Accepted for work that is never performed"),
}


def run(scanner) -> dict[str, Any]:
    """No black-box rule: these are ground-truth controls, not a detector."""
    return {"findings": [], "stats": {}}


def mutants(app_dir: Path) -> list[Mutant]:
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
            if not (isinstance(node, ast.If) and _raises_http_error(node.body)
                    and _mentions(node.test, ("role", "owner"))):
                continue
            raise_src = _src(text, node.body[0])
            line = node.body[0].lineno
            test = _src(text, node.test)
            for op, (repl, what) in _REPLACEMENTS.items():
                out.append(Mutant(f"{rel}:{line}:{op}", rel, line, op, raise_src, repl,
                                  f"guard `{test}` {what}"))
    return out
