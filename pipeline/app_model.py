"""Parse a FastAPI app (AST/regex, optional import, OpenAPI) into AppModel JSON."""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from pathlib import Path
from typing import Any, Iterable

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from pipeline.paths import posix
from pipeline.schemas import AppModel, RouteEntry

HTTP_METHODS = {"get", "post", "put", "patch", "delete", "options", "head"}
ROUTE_ATTRS = HTTP_METHODS | {"api_route", "route", "websocket"}
SKIP_DIR_NAMES = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    "node_modules",
    "data",
}

DECORATOR_RE = re.compile(
    r"""@(?:app|router|api_router)\.(get|post|put|patch|delete|options|head|api_route|route)\(\s*['"]([^'"]+)['"]""",
    re.IGNORECASE,
)
OPENAPI_PATH_RE = re.compile(r"^  (/[^:\s]+):\s*$")
OPENAPI_METHOD_RE = re.compile(
    r"^    (get|post|put|patch|delete|options|head):\s*$",
    re.IGNORECASE,
)
OPENAPI_SECURITY_RE = re.compile(r"^      security:\s*")


def _str_const(node: ast.AST | None) -> str | None:
    if node is None:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _call_name(func: ast.AST) -> str | None:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


def _is_depends(node: ast.AST | None) -> bool:
    if node is None:
        return False
    for child in ast.walk(node):
        if isinstance(child, ast.Call) and _call_name(child.func) == "Depends":
            return True
    return False


def _decorator_route(dec: ast.AST) -> tuple[str | None, bool, list[str]] | None:
    """Return (path, deps_kw, methods) for FastAPI route decorators."""
    if not isinstance(dec, ast.Call):
        return None
    attr = _call_name(dec.func)
    if attr is None:
        return None
    attr_l = attr.lower()
    if attr_l not in ROUTE_ATTRS:
        return None
    path = None
    if dec.args:
        path = _str_const(dec.args[0])
    for kw in dec.keywords:
        if kw.arg in ("path", "url"):
            path = _str_const(kw.value) or path
    methods: list[str] = []
    if attr_l in HTTP_METHODS:
        methods = [attr_l.upper()]
    else:
        methods = ["GET"]
        for kw in dec.keywords:
            if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple)):
                methods = []
                for elt in kw.value.elts:
                    const = _str_const(elt)
                    if const:
                        methods.append(const.upper())
    deps = any(kw.arg == "dependencies" for kw in dec.keywords)
    if not methods:
        return None
    return path, deps, methods


def _handler_depends(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    defaults: list[ast.AST | None] = list(fn.args.defaults)
    defaults.extend(fn.args.kw_defaults)
    if any(_is_depends(d) for d in defaults if d is not None):
        return True
    for dec in fn.decorator_list:
        parsed = _decorator_route(dec)
        if parsed and parsed[1]:
            return True
        if isinstance(dec, ast.Call) and any(kw.arg == "dependencies" for kw in dec.keywords):
            return True
        if isinstance(dec, ast.Name) and "auth" in dec.id.lower():
            return True
    return False


def _kinds(method: str, path: str, handler: str) -> list[str]:
    blob = f"{method} {path} {handler}".lower()
    kinds: list[str] = []
    if "upload" in blob or (method == "POST" and re.search(r"/files|/upload", path, re.I)):
        kinds.append("upload")
    if method == "GET" and (
        "download" in blob or re.search(r"/download|/files/", path, re.I)
    ):
        kinds.append("download")
    if re.search(r"list[_]?file", handler, re.I) or (
        method == "GET" and re.search(r"/files/?$|/uploads/?$", path, re.I)
    ):
        kinds.append("list-file")
    return kinds


def parse_python_source(source: str, file_rel: str) -> list[RouteEntry]:
    routes: list[RouteEntry] = []
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return _regex_routes(source, file_rel)
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        auth = _handler_depends(node)
        seen_methods: list[tuple[str, str]] = []
        for dec in node.decorator_list:
            parsed = _decorator_route(dec)
            if not parsed:
                continue
            path, _deps, methods = parsed
            if path is None:
                continue
            for meth in methods:
                key = (meth.upper(), path)
                if key in seen_methods:
                    continue
                seen_methods.append(key)
                hint = "Depends" if auth or _deps else None
                kinds = _kinds(meth.upper(), path, node.name)
                if hint:
                    kinds = list(dict.fromkeys([*kinds, "protected"]))
                else:
                    kinds = list(dict.fromkeys([*kinds, "public"]))
                routes.append(
                    RouteEntry(
                        method=meth.upper(),
                        path=path,
                        handler=node.name,
                        file=posix(file_rel),
                        auth_hint=hint,
                        kinds=kinds,
                    )
                )
    if not routes:
        routes.extend(_regex_routes(source, file_rel))
    return routes


def _regex_routes(source: str, file_rel: str) -> list[RouteEntry]:
    routes: list[RouteEntry] = []
    for match in DECORATOR_RE.finditer(source):
        attr, path = match.group(1), match.group(2)
        method = "GET" if attr.lower() in {"api_route", "route"} else attr.upper()
        window = source[match.end() : match.end() + 400]
        handler_m = re.search(r"def\s+(\w+)\s*\(", window)
        handler = handler_m.group(1) if handler_m else "unknown"
        auth = "Depends(" in window[: window.find(":") + 1] if ":" in window else "Depends(" in window
        hint = "Depends" if auth else None
        kinds = _kinds(method, path, handler)
        kinds.append("protected" if hint else "public")
        routes.append(
            RouteEntry(
                method=method,
                path=path,
                handler=handler,
                file=posix(file_rel),
                auth_hint=hint,
                kinds=kinds,
            )
        )
    return routes


def parse_openapi_text(text: str, file_rel: str = "openapi.yaml") -> list[RouteEntry]:
    routes: list[RouteEntry] = []
    current_path: str | None = None
    current_method: str | None = None
    pending_security = False
    for line in text.splitlines():
        path_m = OPENAPI_PATH_RE.match(line)
        if path_m:
            current_path = path_m.group(1)
            current_method = None
            continue
        method_m = OPENAPI_METHOD_RE.match(line)
        if method_m and current_path:
            current_method = method_m.group(1).upper()
            routes.append(
                RouteEntry(
                    method=current_method,
                    path=current_path,
                    handler="",
                    file=posix(file_rel),
                    auth_hint=None,
                    kinds=["public"],
                )
            )
            continue
        if current_method and current_path and OPENAPI_SECURITY_RE.match(line):
            pending_security = True
            if routes and routes[-1].method == current_method and routes[-1].path == current_path:
                routes[-1].auth_hint = "openapi-security"
                if "public" in routes[-1].kinds:
                    routes[-1].kinds.remove("public")
                if "protected" not in routes[-1].kinds:
                    routes[-1].kinds.append("protected")
            continue
        if pending_security:
            pending_security = False
    return routes


def iter_source_files(root: Path) -> Iterable[Path]:
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIR_NAMES for part in path.parts):
            continue
        if path.suffix.lower() in {".py", ".yaml", ".yml", ".json", ".js", ".ts", ".jsx", ".tsx", ".go", ".java"}:
            yield path


def parse_tree(files: dict[str, str], app_id: str = "unknown") -> AppModel:
    routes: list[RouteEntry] = []
    sources: set[str] = set()
    for rel, text in files.items():
        low = rel.lower()
        if low.endswith(".py"):
            from pipeline.plugins.routes import parse_django_urls, parse_flask

            routes.extend(parse_python_source(text, rel))
            routes.extend(parse_flask(text, rel))
            if "urls" in Path(rel).name.lower():
                routes.extend(parse_django_urls(text, rel))
            sources.add("ast")
        elif low.endswith((".js", ".ts", ".jsx", ".tsx")):
            from pipeline.plugins.routes import parse_express

            routes.extend(parse_express(text, rel))
            sources.add("express")
        elif low.endswith(".go"):
            from pipeline.plugins.routes import parse_gin

            routes.extend(parse_gin(text, rel))
            sources.add("gin")
        elif low.endswith(".java"):
            from pipeline.plugins.routes import parse_spring

            routes.extend(parse_spring(text, rel))
            sources.add("spring")
        elif "openapi" in Path(rel).name.lower() and low.endswith((".yaml", ".yml", ".json")):
            if low.endswith(".json"):
                try:
                    payload = json.loads(text)
                    routes.extend(_routes_from_openapi_dict(payload, rel))
                    sources.add("openapi")
                    continue
                except json.JSONDecodeError:
                    pass
            routes.extend(parse_openapi_text(text, rel))
            sources.add("openapi")
    merged = _dedupe_routes(routes)
    source: Any = "mixed" if len(sources) > 1 else (next(iter(sources)) if sources else "ast")
    return AppModel(app_id=app_id, source=source, routes=merged)


def _routes_from_openapi_dict(payload: dict[str, Any], file_rel: str) -> list[RouteEntry]:
    routes: list[RouteEntry] = []
    paths = payload.get("paths") or {}
    if not isinstance(paths, dict):
        return routes
    for path, item in paths.items():
        if not isinstance(item, dict):
            continue
        for method, op in item.items():
            if method.lower() not in HTTP_METHODS:
                continue
            secured = bool(isinstance(op, dict) and op.get("security"))
            kinds = ["protected" if secured else "public"]
            kinds.extend(_kinds(method.upper(), str(path), ""))
            routes.append(
                RouteEntry(
                    method=method.upper(),
                    path=str(path),
                    handler=str((op or {}).get("operationId") or ""),
                    file=posix(file_rel),
                    auth_hint="openapi-security" if secured else None,
                    kinds=list(dict.fromkeys(kinds)),
                )
            )
    return routes


def _dedupe_routes(routes: list[RouteEntry]) -> list[RouteEntry]:
    by_key: dict[str, RouteEntry] = {}
    for route in routes:
        key = route.key()
        existing = by_key.get(key)
        if existing is None:
            by_key[key] = route
            continue
        # Prefer AST entries that know the handler name over OpenAPI stubs.
        if not existing.handler and route.handler:
            merged = route.model_copy()
            if existing.auth_hint and not merged.auth_hint:
                merged.auth_hint = existing.auth_hint
            kinds = list(dict.fromkeys([*existing.kinds, *merged.kinds]))
            merged.kinds = kinds
            by_key[key] = merged
        elif existing.handler and not route.handler:
            if route.auth_hint and not existing.auth_hint:
                existing.auth_hint = route.auth_hint
            existing.kinds = list(dict.fromkeys([*existing.kinds, *route.kinds]))
        else:
            existing.kinds = list(dict.fromkeys([*existing.kinds, *route.kinds]))
            if route.auth_hint and not existing.auth_hint:
                existing.auth_hint = route.auth_hint
    return sorted(by_key.values(), key=lambda r: (r.path, r.method))


def parse_app_dir(app_root: Path, app_id: str | None = None) -> AppModel:
    app_root = app_root.resolve()
    files: dict[str, str] = {}
    for path in iter_source_files(app_root):
        rel = posix(path.relative_to(app_root))
        try:
            files[rel] = path.read_text(encoding="utf-8")
        except OSError:
            continue
    model = parse_tree(files, app_id=app_id or app_root.name)
    return model


def parse_fastapi_instance(app: Any, file_hint: str = "imported", app_id: str = "imported") -> AppModel:
    """Optional path: inspect a live FastAPI app (caller already imported it)."""
    routes: list[RouteEntry] = []
    for route in getattr(app, "routes", []):
        methods = getattr(route, "methods", None) or set()
        path = getattr(route, "path", None)
        endpoint = getattr(route, "endpoint", None)
        if not path or not methods:
            continue
        handler = getattr(endpoint, "__name__", "") if endpoint else ""
        dependant = getattr(route, "dependant", None)
        has_deps = bool(getattr(dependant, "dependencies", None)) if dependant else False
        module = getattr(endpoint, "__module__", "") if endpoint else ""
        file_rel = module.replace(".", "/") + ".py" if module else file_hint
        for method in sorted(m for m in methods if m.upper() != "HEAD"):
            hint = "Depends" if has_deps else None
            kinds = _kinds(method.upper(), path, handler)
            kinds.append("protected" if hint else "public")
            routes.append(
                RouteEntry(
                    method=method.upper(),
                    path=path,
                    handler=handler,
                    file=posix(file_rel),
                    auth_hint=hint,
                    kinds=list(dict.fromkeys(kinds)),
                )
            )
    return AppModel(app_id=app_id, source="import", routes=_dedupe_routes(routes))


def dump_app_model(model: AppModel) -> str:
    return model.model_dump_json(indent=2)


def main() -> None:
    parser = argparse.ArgumentParser(description="Parse FastAPI/OpenAPI sources into AppModel JSON.")
    parser.add_argument("--app-root", type=Path, default=_ROOT / "apps" / "a1-notes-api")
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()
    model = parse_app_dir(args.app_root)
    payload = dump_app_model(model)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(payload, encoding="utf-8")
    else:
        print(payload)


if __name__ == "__main__":
    main()
