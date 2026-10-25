"""Route regexes for Express, Flask, Django, Gin, Spring. Not a full compiler."""

from __future__ import annotations

import re

from pipeline.paths import posix
from pipeline.schemas import RouteEntry


def _kinds(method: str, path: str, handler: str) -> list[str]:
    blob = f"{method} {path} {handler}".lower()
    kinds: list[str] = []
    if "upload" in blob or (method == "POST" and re.search(r"/files|/upload", path, re.I)):
        kinds.append("upload")
    if method == "GET" and ("download" in blob or re.search(r"/download|/files/", path, re.I)):
        kinds.append("download")
    return kinds

EXPRESS_RE = re.compile(
    r"""(?:app|router|r)\.(get|post|put|patch|delete|all)\(\s*['"`]([^'"`]+)['"`]""",
    re.I,
)
# Only `.route(` — FastAPI also uses `@app.get(`, so method shortcuts would double-count.
FLASK_RE = re.compile(
    r"""@(?:app|blueprint|bp)\.route\(\s*['"]([^'"]+)['"]([^)]*)\)""",
    re.I,
)
DJANGO_PATH_RE = re.compile(
    r"""(?:path|re_path)\(\s*['"]([^'"]+)['"]\s*,\s*([\w.]+)""",
)
GIN_RE = re.compile(
    r'\.(GET|POST|PUT|PATCH|DELETE)\(\s*"([^"]+)"',
)
SPRING_RE = re.compile(
    r"""@(Get|Post|Put|Patch|Delete)Mapping\(\s*(?:value\s*=\s*)?["']([^"']+)["']""",
    re.I,
)


def _entry(method: str, path: str, handler: str, file_rel: str, protected: bool) -> RouteEntry:
    path = path if path.startswith("/") else "/" + path
    kinds = _kinds(method.upper(), path, handler)
    kinds.append("protected" if protected else "public")
    return RouteEntry(
        method=method.upper(),
        path=path,
        handler=handler,
        file=posix(file_rel),
        auth_hint="auth" if protected else None,
        kinds=list(dict.fromkeys(kinds)),
    )


def parse_express(source: str, file_rel: str) -> list[RouteEntry]:
    out: list[RouteEntry] = []
    for m in EXPRESS_RE.finditer(source):
        method, path = m.group(1), m.group(2)
        if method.lower() == "all":
            method = "GET"
        window = source[m.end() : m.end() + 200]
        protected = bool(re.search(r"auth|requireUser|jwt|passport", window, re.I))
        out.append(_entry(method, path, "express_handler", file_rel, protected))
    return out


def parse_flask(source: str, file_rel: str) -> list[RouteEntry]:
    out: list[RouteEntry] = []
    for m in FLASK_RE.finditer(source):
        path, rest = m.group(1), m.group(2) or ""
        methods = re.findall(r"['\"](GET|POST|PUT|PATCH|DELETE)['\"]", rest, re.I)
        if not methods:
            methods = ["GET"]
        window = source[m.end() : m.end() + 250]
        hn = re.search(r"def\s+(\w+)", window)
        handler = hn.group(1) if hn else "flask_view"
        protected = "login_required" in window or "jwt_required" in window
        for method in methods:
            out.append(_entry(method, path, handler, file_rel, protected))
    return out


def parse_django_urls(source: str, file_rel: str) -> list[RouteEntry]:
    out: list[RouteEntry] = []
    for m in DJANGO_PATH_RE.finditer(source):
        path, view = m.group(1), m.group(2)
        out.append(_entry("GET", path if path.startswith("/") else "/" + path, view, file_rel, "auth" in view.lower()))
    return out


def parse_gin(source: str, file_rel: str) -> list[RouteEntry]:
    return [_entry(m.group(1), m.group(2), "gin_handler", file_rel, False) for m in GIN_RE.finditer(source)]


def parse_spring(source: str, file_rel: str) -> list[RouteEntry]:
    out: list[RouteEntry] = []
    for m in SPRING_RE.finditer(source):
        method = m.group(1).upper()
        if method == "GETMAPPING" or m.group(1).lower() == "get":
            method = "GET"
        mapping = m.group(1).lower()
        method = {"get": "GET", "post": "POST", "put": "PUT", "patch": "PATCH", "delete": "DELETE"}.get(
            mapping, m.group(1).upper()
        )
        out.append(_entry(method, m.group(2), "spring_handler", file_rel, "PreAuthorize" in source[max(0, m.start() - 200) : m.start()]))
    return out
