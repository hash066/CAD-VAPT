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

One *benign* control operator does not weaken security and is used to test the
effect-confirmation step (it is excluded from "vulnerable by construction"):

* ``SOFT_DENY``     the guard answers 200 ``{"detail": "ok"}`` instead of 403 but
                    still stops the handler: no data returned, nothing changed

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
                raise_src = _src(text, node.body[0])
                out.append(Mutant(f"{rel}:{node.body[0].lineno}:SOFT_DENY", rel, node.body[0].lineno, "SOFT_DENY", raise_src,
                                  'raise HTTPException(status_code=200, detail="ok")',
                                  f"guard `{test}` answers 200 without data instead of denying"))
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


BENIGN = {"SOFT_DENY"}


def apply_mutant(app_dir: Path, mutant_id: str) -> Mutant:
    mutants = {m.id: m for m in find_mutants(app_dir)}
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
