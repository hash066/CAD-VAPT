"""Authorization mutation operators (ground truth for detection experiments).

Mutants are generated from application source by AST matching, so the corpus is
reproducible and not hand-picked. Each operator weakens one authorization
decision in a way observed in real access-control bugs:

* ``RM_GUARD``      delete a deny guard (``if <role/owner test>: raise 403``)
* ``NEG_OWNER``     invert the ownership comparison (``!=`` -> ``==``)
* ``ID_CONFUSION``  compare the caller id with the *object* id instead of its owner
* ``NEG_ROLE``      invert a role comparison in a guard (``!= "admin"`` -> ``== "admin"``)
* ``LIST_CONFLATE`` give every caller the privileged branch of a list filter
* ``LIST_NEG``      invert the role test of a list filter

*Benign* control operators do not weaken security. They are applied at the same
guard sites as ``RM_GUARD`` and replace the 403 with a 2xx that grants nothing:
the guard still raises, so the handler never reads, writes or deletes the
object. Each is a false-positive trap for an oracle that equates 2xx with
access; they are excluded from "vulnerable by construction":

* ``SOFT_DENY``     200 ``{"detail": "ok"}``: no data returned, nothing changed
* ``OWN_DATA``      200 with the *caller's own* account record (id, username,
                    role) instead of the requested object: a plausible,
                    non-empty body that discloses nothing of the owner's
* ``ECHO_BODY``     200 echoing the caller's own request (JSON body, upload
                    file names) as if a write succeeded, but nothing is written
* ``NOOP_204``      204 No Content, the normal answer to a successful DELETE,
                    but nothing is deleted or changed

Mutant ids are ``<relpath>:<line>:<OPERATOR>``.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Mutant:
    id: str
    file: str
    line: int
    operator: str
    original: str
    replacement: str
    description: str


def _src(text: str, node: ast.AST) -> str:
    return ast.get_source_segment(text, node) or ""


def _mentions(node: ast.AST, words: tuple[str, ...]) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str) and any(w in sub.value for w in words):
            return True
        if isinstance(sub, ast.Attribute) and any(w in sub.attr for w in words):
            return True
    return False


def _raises_http_error(body: list[ast.stmt]) -> bool:
    return len(body) == 1 and isinstance(body[0], ast.Raise) and "HTTPException" in ast.dump(body[0])


def _compares(node: ast.AST, word: str) -> list[ast.Compare]:
    return [c for c in ast.walk(node) if isinstance(c, ast.Compare) and _mentions(c, (word,))]


def _caller_var(test: ast.AST) -> str | None:
    """Name of the caller record in a guard test (the ``x`` of ``x["role"]``)."""
    for sub in ast.walk(test):
        if (isinstance(sub, ast.Subscript) and isinstance(sub.value, ast.Name)
                and isinstance(sub.slice, ast.Constant) and sub.slice.value == "role"):
            return sub.value.id
    return None


# Replacement guards for the benign controls. Each still raises (so the handler
# stops before touching the object) and uses only names already in scope at the
# guard (``HTTPException``) or stdlib/framework imports.
_ECHO = ("[v.model_dump(mode=\"json\") if isinstance(v, __import__(\"pydantic\").BaseModel) "
         "else {\"filename\": v.filename} "
         "for f in (__import__(\"sys\")._getframe(0), __import__(\"sys\")._getframe(1)) "
         "for v in list(f.f_locals.values()) "
         "if isinstance(v, (__import__(\"pydantic\").BaseModel, "
         "__import__(\"starlette.datastructures\", fromlist=[\"UploadFile\"]).UploadFile))]")


def _benign_controls(rel: str, node: ast.If, text: str) -> list[Mutant]:
    test = _src(text, node.test)
    raise_src = _src(text, node.body[0])
    line = node.body[0].lineno
    out = [Mutant(f"{rel}:{line}:SOFT_DENY", rel, line, "SOFT_DENY", raise_src,
                  'raise HTTPException(status_code=200, detail="ok")',
                  f"guard `{test}` answers 200 without data instead of denying")]
    who = _caller_var(node.test)
    if who:
        out.append(Mutant(f"{rel}:{line}:OWN_DATA", rel, line, "OWN_DATA", raise_src,
                          f'raise HTTPException(status_code=200, detail={{"id": {who}["id"], '
                          f'"username": {who}["username"], "role": {who}["role"]}})',
                          f"guard `{test}` answers 200 with the caller's own account record instead of denying"))
    out.append(Mutant(f"{rel}:{line}:ECHO_BODY", rel, line, "ECHO_BODY", raise_src,
                      f"raise HTTPException(status_code=200, detail={_ECHO})",
                      f"guard `{test}` answers 200 echoing the caller's request, writing nothing"))
    out.append(Mutant(f"{rel}:{line}:NOOP_204", rel, line, "NOOP_204", raise_src,
                      "raise HTTPException(status_code=204)",
                      f"guard `{test}` answers 204 No Content, changing nothing"))
    return out


def find_mutants(app_dir: Path) -> list[Mutant]:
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
            if isinstance(node, ast.If) and _raises_http_error(node.body) and _mentions(node.test, ("role", "owner")):
                test = _src(text, node.test)
                line = node.test.lineno
                out.extend(_benign_controls(rel, node, text))
                out.append(Mutant(f"{rel}:{line}:RM_GUARD", rel, line, "RM_GUARD", test, "False",
                                  f"remove deny guard `{test}`"))
                for cmp in _compares(node.test, "owner"):
                    seg = _src(text, cmp)
                    if len(cmp.ops) == 1 and isinstance(cmp.ops[0], ast.NotEq):
                        out.append(Mutant(f"{rel}:{line}:NEG_OWNER", rel, line, "NEG_OWNER", seg, seg.replace("!=", "==", 1),
                                          f"invert ownership comparison `{seg}`"))
                        swapped = seg.replace('"owner_id"', '"id"').replace("'owner_id'", "'id'")
                        if swapped != seg:
                            out.append(Mutant(f"{rel}:{line}:ID_CONFUSION", rel, line, "ID_CONFUSION", seg, swapped,
                                              f"compare object id instead of owner id in `{seg}`"))
                if not _compares(node.test, "owner"):
                    for cmp in _compares(node.test, "role"):
                        seg = _src(text, cmp)
                        if len(cmp.ops) == 1 and isinstance(cmp.ops[0], ast.NotEq):
                            out.append(Mutant(f"{rel}:{line}:NEG_ROLE", rel, line, "NEG_ROLE", seg, seg.replace("!=", "==", 1),
                                              f"invert role guard `{seg}`"))
            if isinstance(node, ast.IfExp) and _mentions(node.test, ("role",)):
                seg = _src(text, node)
                line = node.lineno
                priv = _src(text, node.body)
                out.append(Mutant(f"{rel}:{line}:LIST_CONFLATE", rel, line, "LIST_CONFLATE", seg, priv,
                                  f"always take privileged branch of `{seg}`"))
                test = _src(text, node.test)
                if "==" in test:
                    neg = seg.replace(test, test.replace("==", "!=", 1), 1)
                    out.append(Mutant(f"{rel}:{line}:LIST_NEG", rel, line, "LIST_NEG", seg, neg,
                                      f"invert role test of `{seg}`"))
    return out


BENIGN = {"SOFT_DENY", "OWN_DATA", "ECHO_BODY", "NOOP_204"}
# Core operators that weaken authorization by construction (rules R1-R5).
VULNERABLE = {"RM_GUARD", "NEG_OWNER", "ID_CONFUSION", "NEG_ROLE", "LIST_CONFLATE", "LIST_NEG"}
CORE_OPERATORS = VULNERABLE | BENIGN


def all_mutants(app_dir: Path) -> list[Mutant]:
    """Core authorization mutants plus those contributed by extension probes."""
    from authz.ext import find_mutants as ext_mutants

    return find_mutants(app_dir) + ext_mutants(app_dir)


def benign_all() -> set[str]:
    from authz.ext import benign

    return BENIGN | benign()


def apply_mutant(app_dir: Path, mutant_id: str) -> Mutant:
    mutants = {m.id: m for m in all_mutants(app_dir)}
    if mutant_id not in mutants:
        raise KeyError(f"unknown mutant {mutant_id}")
    m = mutants[mutant_id]
    path = Path(app_dir) / m.file
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines(keepends=True)
    start = sum(len(x) for x in lines[: m.line - 1])
    pos = text.find(m.original, start)
    if pos < 0:
        raise RuntimeError(f"mutation site moved: {m.id}")
    path.write_text(text[:pos] + m.replacement + text[pos + len(m.original):], encoding="utf-8")
    return m
