"""Supply-chain and agent-config checks for the guard (offline, local files only).

Three things an AI coding agent can change that tests do not see:
  1. Dependency pins that match a published advisory (curated list in advisories.json, every entry source-linked).
     It also says whether the exploit precondition exists in THIS code (for example mixed JWT algorithms), so a version match
     with no reachable precondition is reported as low instead of high.
  2. New dependencies: flagged for human review. Malicious-package campaigns on PyPI keep running; no package names are
     hard-coded because none could be verified.
  3. Agent configuration: a new or changed MCP server, hook or task config. October 2026 research describes MCP config as a
     code-execution path (a prompt-injected agent registering an attacker-chosen stdio server), so any such change is an alert
     for a human to approve. Our own `cad-vapt` entries are ignored.

Findings are plain dicts: kind, severity (critical|high|medium|low|review|info), title, detail, key, optional sources.
`alerts()` keeps the ones that should block (critical, high, medium).
"""
from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

ALERT_SEVERITIES = {"critical", "high", "medium"}
DEP_FILES = ("requirements*.txt", "pyproject.toml")
MCP_NAME = re.compile(r"mcp", re.I)
CONFIG_FILES = (".cursor/hooks.json", ".vscode/tasks.json")
RISKY = [
    (r"\$\(", "shell subexpression $( )"),
    (r"`", "backtick command substitution"),
    (r"-EncodedCommand", "PowerShell -EncodedCommand"),
    (r"\bpowershell(\.exe)?\b", "launches PowerShell"),
    (r"\bcmd(\.exe)?\s*/c\b", "launches cmd /c"),
    (r"\b(bash|sh)\s+-c\b", "launches a shell with -c"),
    (r"\b(curl|wget|iwr|Invoke-WebRequest)\b", "downloads from the network"),
    (r"\|\s*(sh|bash|iex)\b", "pipes into a shell"),
    (r"https?://", "remote endpoint"),
    (r"base64", "base64 payload"),
]
OWN = ("cad_vapt", "cad-vapt")


def norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def load_advisories() -> dict:
    try:
        return json.loads(Path(__file__).with_name("advisories.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"entries": [], "config_notes": {}}


# ----------------------------------------------------------------------------- dependencies
_REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9_.\-]*)\s*(\[[^\]]*\])?\s*(==|~=|>=|<=|!=|>|<)?\s*([A-Za-z0-9_.*+!\-]*)")


def parse_requirements(app: Path) -> dict[str, str]:
    """name -> exact pinned version ('' when the dependency is not pinned with ==)."""
    deps: dict[str, str] = {}

    def add(line: str) -> None:
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http")):
            return
        m = _REQ.match(line)
        if m:
            deps[norm(m.group(1))] = m.group(4) if m.group(3) == "==" else ""

    for pattern in DEP_FILES:
        for f in sorted(app.glob(pattern)):
            try:
                text = f.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if f.suffix == ".toml":
                try:
                    data = tomllib.loads(text)
                except ValueError:
                    continue
                for dep in data.get("project", {}).get("dependencies", []):
                    add(dep.split(";", 1)[0])
            else:
                for line in text.splitlines():
                    add(line)
    return deps


def code_usage(app: Path) -> dict[str, bool]:
    """Cheap static facts about how this code uses JWT and forms, to judge whether an advisory's precondition is present."""
    usage = {"jwt_mixed_algorithms": False, "jwt_pyjwk": False, "form_routes": False}
    for p in app.rglob("*.py"):
        rel = p.relative_to(app).parts
        if any(part in {"tests", ".cad-vapt", ".venv", "venv", "__pycache__", "node_modules"} for part in rel[:-1]):
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for m in re.finditer(r"algorithms\s*=\s*\[([^\]]*)\]", text):
            algs = re.findall(r"""['"]([A-Za-z0-9]+)['"]""", m.group(1)) or [m.group(1)]
            hmac = any(a.upper().startswith("HS") for a in algs)
            asym = any(a.upper().startswith(("RS", "ES", "PS", "EDDSA")) for a in algs)
            if hmac and asym:
                usage["jwt_mixed_algorithms"] = True
        if re.search(r"\bPyJWK(Client)?\b", text):
            usage["jwt_pyjwk"] = True
        if re.search(r"\b(Form|File|UploadFile)\b\s*\(|:\s*UploadFile", text):
            usage["form_routes"] = True
    return usage


def _in_range(version: str, spec: str) -> bool:
    from packaging.specifiers import InvalidSpecifier, SpecifierSet
    from packaging.version import InvalidVersion, Version

    try:
        return Version(version) in SpecifierSet(spec)
    except (InvalidVersion, InvalidSpecifier):
        return False


def advisory_findings(app: Path, deps: dict[str, str] | None = None) -> list[dict]:
    deps = parse_requirements(app) if deps is None else deps
    usage = code_usage(app)
    out = []
    for e in load_advisories().get("entries", []):
        ver = deps.get(norm(e["package"]), "")
        if not ver or not _in_range(ver, e["affected"]):
            continue
        pre = e.get("precondition", {})
        exposed = usage.get(pre.get("kind", ""), True)
        sev = e["severity"] if exposed else "low"
        detail = f"{e['summary']} Fixed in {e['fixed']}. Published {e['published']}; {e.get('cvss', '')}."
        if exposed:
            detail += f" Precondition ({pre.get('text', '')}) is present in this code."
        else:
            detail += f" Precondition ({pre.get('text', '')}) was not found in this code, so the pinned version matches but exploitation looks unlikely; upgrade anyway."
        if e.get("range_note"):
            detail += " Note: " + e["range_note"]
        out.append({
            "kind": "advisory", "severity": sev, "exposed": bool(exposed), "key": f"advisory:{e['id']}:{norm(e['package'])}=={ver}",
            "title": f"{e['package']}=={ver} matches {e['id']}", "detail": detail, "fixed": e["fixed"],
            "sources": e.get("sources", []),
        })
    return out


# ----------------------------------------------------------------------------- agent configuration
def _config_paths(app: Path) -> list[Path]:
    found: dict[str, Path] = {}
    for sub in ("", ".cursor", ".vscode"):
        d = app / sub if sub else app
        if not d.is_dir():
            continue
        for f in d.iterdir():
            if f.is_file() and MCP_NAME.search(f.name) and ".json" in f.name.lower():
                found[f.relative_to(app).as_posix()] = f
    for rel in CONFIG_FILES:
        if (app / rel).is_file():
            found[rel] = app / rel
    return [found[k] for k in sorted(found)]


def _commands(data: object, rel: str) -> dict[str, str]:
    """entry name -> command text, for MCP servers, hooks and tasks."""
    out: dict[str, str] = {}
    if not isinstance(data, dict):
        return out
    servers = data.get("mcpServers") or data.get("servers") or {}
    if isinstance(servers, dict):
        for name, s in servers.items():
            if isinstance(s, dict):
                out[f"mcp:{name}"] = " ".join(str(x) for x in [s.get("command", ""), *s.get("args", []), s.get("url", "")] if x)
    for event, lst in (data.get("hooks") or {}).items() if isinstance(data.get("hooks"), dict) else []:
        for i, h in enumerate(lst if isinstance(lst, list) else []):
            if isinstance(h, dict):
                out[f"hook:{event}:{i}"] = str(h.get("command", h.get("prompt", "")))
    for t in data.get("tasks", []) if isinstance(data.get("tasks"), list) else []:
        if isinstance(t, dict):
            out[f"task:{t.get('label', '?')}"] = str(t.get("command", ""))
    return out


def scan_config(app: Path) -> dict[str, dict[str, str]]:
    result: dict[str, dict[str, str]] = {}
    for f in _config_paths(app):
        rel = f.relative_to(app).as_posix()
        try:
            data = json.loads(f.read_text(encoding="utf-8-sig", errors="replace"))
        except ValueError:
            result[rel] = {"file:unparseable": f.read_text(encoding="utf-8", errors="replace")[:200]}
            continue
        result[rel] = {k: v for k, v in _commands(data, rel).items() if not any(o in v for o in OWN)}
    return result


def risky_reasons(text: str) -> list[str]:
    return [why for pat, why in RISKY if re.search(pat, text, re.I)]


def config_findings(base: dict[str, dict[str, str]], cur: dict[str, dict[str, str]]) -> list[dict]:
    note = load_advisories().get("config_notes", {}).get("mcp_launch_path", {})
    srcs = note.get("sources", [])
    out = []
    for rel, entries in cur.items():
        before = base.get(rel)
        if before is None and not entries:
            out.append({"kind": "agent-config", "severity": "medium", "key": f"cfgfile:{rel}", "sources": srcs,
                        "title": f"New agent config file {rel}", "detail": "A new MCP/hook/task config file appeared. " + note.get("text", "")})
            continue
        for name, cmd in entries.items():
            old = (before or {}).get(name)
            if old == cmd:
                continue
            reasons = risky_reasons(cmd)
            what = "added" if old is None else "changed"
            kind = name.split(":", 1)[0].upper()
            out.append({
                "kind": "agent-config", "severity": "high" if reasons else "medium", "key": f"cfg:{rel}:{name}:{cmd}", "sources": srcs,
                "title": f"{kind} {what} in {rel}: {name.split(':', 1)[-1]}",
                "detail": f"Command: {cmd[:160]}" + (f". Risky patterns: {', '.join(reasons)}." if reasons else ".") + " Review before trusting it. " + note.get("text", ""),
            })
    return out


# ----------------------------------------------------------------------------- compare / report
def new_dependency_findings(base: dict[str, str], cur: dict[str, str]) -> list[dict]:
    pkg = load_advisories().get("config_notes", {}).get("package_supply_chain", {})
    return [{
        "kind": "new-dependency", "severity": "review", "key": f"newdep:{name}",
        "title": f"New dependency: {name}{('==' + ver) if ver else ''}",
        "detail": "Not in the last known good version. Check that the name is exactly the package you intend (typosquats) and that it is maintained. " + pkg.get("text", ""),
        "sources": pkg.get("sources", []),
    } for name, ver in sorted(cur.items()) if name not in base]


def compare(baseline: Path, app: Path) -> list[dict]:
    """Findings that are new in `app` relative to the last known good `baseline`."""
    b_deps, c_deps = parse_requirements(baseline), parse_requirements(app)
    seen = {f["key"] for f in advisory_findings(baseline, b_deps)}
    out = [f for f in advisory_findings(app, c_deps) if f["key"] not in seen]
    from cad_vapt import intel

    seen_i = {f["key"] for f in intel.match(b_deps)}
    out += [f for f in intel.match(c_deps) if f["key"] not in seen_i]
    out += config_findings(scan_config(baseline), scan_config(app))
    out += new_dependency_findings(b_deps, c_deps)
    return out


def current_findings(app: Path) -> list[dict]:
    """Everything that matches right now (shown once when the guard starts, so the audience sees the starting position)."""
    from cad_vapt import intel

    deps = parse_requirements(app)
    return advisory_findings(app, deps) + intel.match(deps)


def alerts(findings: list[dict]) -> list[dict]:
    return [f for f in findings if f.get("severity") in ALERT_SEVERITIES]
