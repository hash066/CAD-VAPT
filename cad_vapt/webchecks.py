"""In-process web checks for the project's own FastAPI/ASGI app (no network, no sockets, nothing leaves the machine).

Dynamic (run against the app object with Starlette's TestClient): security headers, cookie flags, CORS reflection, TRACE,
reflected-input marker. Static (project files): committed secrets and .env files. Findings use the same dict shape as
cad_vapt.supply so the guard can report them the same way. Each carries an OWASP Top 10 (2021) tag and a CWE id.

Limits: it only looks at routes that can be requested without path parameters and without logging in, the XSS probe is a marker
reflection check (not an exploit), and a clean result is not proof of security.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

MARKER = 'cadvapt"><x1>'
EVIL = "https://evil.example"
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".cad-vapt", ".pytest_cache", "data", "tests"}
TEXT_SUFFIXES = {".py", ".env", ".json", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".txt", ".md"}
SECRET_PATTERNS = [
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AWS access key id"),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "private key block"),
    (re.compile(r"""(?i)\b(secret[_-]?key|jwt[_-]?secret|api[_-]?key|password|passwd|token)\b\s*[:=]\s*["']([^"'\s]{8,})["']"""), "hard-coded credential"),
]
PLACEHOLDER = re.compile(r"(?i)^(changeme|change-me|example|your[-_]|xxx|test|dummy|secret$|<|\$\{|os\.|env)")
HEADERS = [
    ("x-content-type-options", "A05", "CWE-693", "low", "X-Content-Type-Options missing"),
    ("x-frame-options", "A05", "CWE-1021", "low", "Clickjacking protection missing (X-Frame-Options or CSP frame-ancestors)"),
    ("content-security-policy", "A05", "CWE-693", "low", "Content-Security-Policy missing"),
    ("referrer-policy", "A05", "CWE-200", "low", "Referrer-Policy missing"),
    ("permissions-policy", "A05", "CWE-693", "low", "Permissions-Policy missing"),
]


def _f(sev: str, title: str, detail: str, key: str, owasp: str, cwe: str) -> dict:
    return {"kind": "web", "severity": sev, "title": title, "detail": detail, "key": f"web:{key}",
            "owasp": f"{owasp}:2021", "cwe": cwe, "sources": []}


def _mask(v: str) -> str:
    return v[:2] + "*" * max(4, len(v) - 4) + v[-2:] if len(v) > 4 else "****"


# ----------------------------------------------------------------------------- dynamic checks
def _get_routes(app) -> list[str]:
    paths = {"/"}
    for r in getattr(app, "routes", []):
        p = getattr(r, "path", "")
        methods = getattr(r, "methods", None) or set()
        if "GET" in methods and "{" not in p and p not in {"/openapi.json", "/docs", "/redoc", "/docs/oauth2-redirect"}:
            paths.add(p)
    return sorted(paths)


def check_app(app) -> list[dict]:
    from starlette.testclient import TestClient

    out: list[dict] = []
    client = TestClient(app, base_url="http://localhost", raise_server_exceptions=False)
    routes = _get_routes(app)
    seen_headers: dict[str, set[str]] = {}
    cookie_issues: set[tuple[str, str]] = set()
    for p in routes:
        r = client.get(p)
        low = {k.lower() for k in r.headers}
        for name, *_ in HEADERS:
            ok = name in low or (name == "x-frame-options" and "frame-ancestors" in r.headers.get("content-security-policy", ""))
            if not ok:
                seen_headers.setdefault(name, set()).add(p)
        for sc in r.headers.get_list("set-cookie"):
            name = sc.split("=", 1)[0].strip()
            attrs = sc.lower()
            if "httponly" not in attrs:
                cookie_issues.add((name, "HttpOnly"))
            if "secure" not in attrs.replace("samesite", ""):
                cookie_issues.add((name, "Secure"))
    for name, owasp, cwe, sev, title in HEADERS:
        if name in seen_headers:
            out.append(_f(sev, title, f"Not set on: {', '.join(sorted(seen_headers[name])[:5])}.", f"header:{name}", owasp, cwe))
    for cname, flag in sorted(cookie_issues):
        sess = bool(re.search(r"(?i)sess|auth|token|jwt|sid", cname))
        out.append(_f("high" if sess and flag == "HttpOnly" else "medium" if sess else "low",
                      f"Cookie '{cname}' without {flag}", "Set-Cookie seen on a response without this flag.", f"cookie:{cname}:{flag}", "A05", "CWE-614" if flag == "Secure" else "CWE-1004"))
    # CORS: does the app reflect an arbitrary origin?
    for p in routes[:6]:
        r = client.get(p, headers={"Origin": EVIL})
        acao, acac = r.headers.get("access-control-allow-origin", ""), r.headers.get("access-control-allow-credentials", "").lower()
        if acao == EVIL:
            out.append(_f("high" if acac == "true" else "medium", "CORS reflects any Origin" + (" with credentials" if acac == "true" else ""),
                          f"{p} answered Access-Control-Allow-Origin: {EVIL}.", "cors:reflect", "A05", "CWE-942"))
            break
        if acao == "*":
            out.append(_f("high" if acac == "true" else "low", "CORS allows any origin (*)" + (" with credentials" if acac == "true" else ""),
                          f"{p} answered Access-Control-Allow-Origin: *.", "cors:wildcard", "A05", "CWE-942"))
            break
    # TRACE
    t = client.request("TRACE", "/")
    if t.status_code == 200:
        out.append(_f("medium", "HTTP TRACE is enabled", "TRACE / returned 200.", "method:trace", "A05", "CWE-16"))
    # reflected-input marker (HTML responses only; a JSON API echoing text is not flagged)
    for p in routes:
        r = client.get(p, params={"q": MARKER, "search": MARKER, "name": MARKER})
        if "text/html" in r.headers.get("content-type", "") and MARKER in r.text:
            out.append(_f("high", "Reflected input is not escaped (XSS marker)", f"{p} echoed an unescaped marker in an HTML response.", f"xss:{p}", "A03", "CWE-79"))
    return out


# ----------------------------------------------------------------------------- static checks
def check_files(root: Path) -> list[dict]:
    out: list[dict] = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts[:-1]):
            continue
        name = p.name.lower()
        if name == ".env" or name.startswith(".env."):
            if name not in {".env.example", ".env.sample"}:
                out.append(_f("high", f"Environment file committed: {rel.as_posix()}", "Real .env files hold secrets; keep them out of the project tree or the repo.", f"file:{rel.as_posix()}", "A05", "CWE-538"))
        if name in {"backup.sql", "wp-config.php.bak", ".htpasswd"} or name.endswith((".bak", ".sql.gz")):
            out.append(_f("medium", f"Backup or credential file in project: {rel.as_posix()}", "Not meant to ship with the app.", f"file:{rel.as_posix()}", "A05", "CWE-530"))
        if p.suffix.lower() not in TEXT_SUFFIXES and not name.startswith(".env"):
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")[:200_000]
        except OSError:
            continue
        for pat, label in SECRET_PATTERNS:
            for m in pat.finditer(text):
                val = m.group(2) if m.lastindex and m.lastindex >= 2 else m.group(0)
                if PLACEHOLDER.match(val):
                    continue
                line = text.count("\n", 0, m.start()) + 1
                out.append(_f("high", f"{label} in {rel.as_posix()}:{line}", f"Value {_mask(val)} (masked). Move it to an environment variable.",
                              f"secret:{rel.as_posix()}:{label}:{_mask(val)}", "A02", "CWE-798"))
    return out


# ----------------------------------------------------------------------------- loader, compare
_LOADER = (
    "import sys, json; sys.path.insert(0, sys.argv[1]); "
    "from cad_vapt.webchecks import check_app; import importlib; "
    "m = importlib.import_module(sys.argv[2]); print('@@' + json.dumps(check_app(getattr(m, sys.argv[3]))))"
)


def check_project(root: Path, module: str = "app.main", attr: str = "app", timeout: float = 60.0) -> list[dict]:
    """Static checks plus dynamic checks. The app is imported in a child process so it cannot disturb the guard."""
    root = Path(root).resolve()
    out = check_files(root)
    try:
        r = subprocess.run([sys.executable, "-c", _LOADER, str(root), module, attr], cwd=root, capture_output=True, text=True, timeout=timeout)
        line = next((ln for ln in r.stdout.splitlines() if ln.startswith("@@")), None)
        if line:
            out += json.loads(line[2:])
        else:
            out.append({"kind": "web", "severity": "info", "title": "web checks could not load the app", "key": "web:loader",
                        "detail": (r.stderr or r.stdout)[-300:], "owasp": "", "cwe": "", "sources": []})
    except (subprocess.TimeoutExpired, OSError) as exc:
        out.append({"kind": "web", "severity": "info", "title": "web checks failed to run", "key": "web:loader", "detail": repr(exc), "owasp": "", "cwe": "", "sources": []})
    return out


def new_findings(baseline: list[dict], current: list[dict]) -> list[dict]:
    """Findings present now but not in the last known good run (what an edit introduced)."""
    seen = {f["key"] for f in baseline}
    return [f for f in current if f["key"] not in seen]
