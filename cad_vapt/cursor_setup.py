"""Write the Cursor integration files for a project: `cad-vapt-guard init-cursor --app-root .`

Creates or merges (never clobbers unrelated entries):
  .cursor/mcp.json              MCP server `cad-vapt` (tools: select, run, retest, guard check/accept)
  .cursor/hooks.json            `stop` hook (feeds an ALERT back to the agent) and `afterFileEdit` marker hook
  .cursor/rules/cad-vapt.mdc    agent rule: treat a CAD-VAPT ALERT as blocking
  .vscode/tasks.json            starts the background guard in a terminal panel when the folder opens
  .gitignore                    adds .cad-vapt/ (shared guard state)
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

RULE = """---
description: CAD-VAPT security guard is watching this project
alwaysApply: true
---
A background security guard (CAD-VAPT) watches this project. After your edits it runs the security tests that your diff needs
and compares them with the last known good version.

- If you receive a message that starts with "CAD-VAPT guard:", treat it as blocking. Do not weaken, skip, rewrite or delete the
  failing tests to make it go away. Fix the code so they pass again, or explain clearly why the behaviour change is intended and
  what replaces the protection, then ask the user.
- When you finish a change to application code, you may call the MCP tool `cad_vapt_guard_check` with this project's root to
  see the guard's verdict before you answer.
- After a change to routes, authentication, authorization or the web page, also call `cad_vapt_browser_check`. It opens a real
  browser on a throw-away loopback sandbox (made-up users) and clicks through the security flows. If it reports a finding, treat
  it like a failing security test: fix the code, do not weaken the check.
- If the user confirms a change is intended, call `cad_vapt_guard_accept` so the new behaviour becomes the last known good version.
"""


def _load(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _save(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def _q(p: str) -> str:
    return f'"{p}"' if " " in p else p


def merge_hooks(existing: dict, python: str) -> dict:
    data = dict(existing) if existing else {}
    data.setdefault("version", 1)
    hooks = data.setdefault("hooks", {})
    wanted = {
        "stop": {"command": f"{_q(python)} -m cad_vapt.guard hook stop", "timeout": 120, "loop_limit": 2},
        "afterFileEdit": {"command": f"{_q(python)} -m cad_vapt.guard hook after-edit", "timeout": 10},
    }
    for event, entry in wanted.items():
        lst = hooks.setdefault(event, [])
        if not any(isinstance(e, dict) and e.get("command") == entry["command"] for e in lst):
            lst.append(entry)
    return data


def merge_mcp(existing: dict, python: str, app_root: Path) -> dict:
    data = dict(existing) if existing else {}
    servers = data.setdefault("mcpServers", {})
    servers["cad-vapt"] = {
        "command": python,
        "args": ["-m", "cad_vapt_mcp"],
        "env": {"CAD_VAPT_WORKSPACE": str(app_root)},
    }
    return data


def merge_tasks(existing: dict, python: str, notify: bool, strategy: str) -> dict:
    data = dict(existing) if existing else {}
    data.setdefault("version", "2.0.0")
    tasks = data.setdefault("tasks", [])
    cmd = f"{_q(python)} -m cad_vapt.guard --app-root . --strategy {strategy}" + (" --notify" if notify else "")
    task = {
        "label": "CAD-VAPT guard",
        "type": "shell",
        "command": cmd,
        "isBackground": True,
        "problemMatcher": [],
        "presentation": {"reveal": "always", "panel": "dedicated", "focus": False, "clear": True},
        "runOptions": {"runOn": "folderOpen"},
    }
    tasks[:] = [t for t in tasks if not (isinstance(t, dict) and t.get("label") == task["label"])] + [task]
    return data


def init_cursor(app_root: Path, python: str | None = None, notify: bool = False, strategy: str = "cad_d") -> list[str]:
    app_root = app_root.resolve()
    python = python or sys.executable
    done = []
    p = app_root / ".cursor" / "hooks.json"
    _save(p, merge_hooks(_load(p), python))
    done.append(str(p))
    p = app_root / ".cursor" / "mcp.json"
    _save(p, merge_mcp(_load(p), python, app_root))
    done.append(str(p))
    p = app_root / ".cursor" / "rules" / "cad-vapt.mdc"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(RULE, encoding="utf-8")
    done.append(str(p))
    p = app_root / ".vscode" / "tasks.json"
    _save(p, merge_tasks(_load(p), python, notify, strategy))
    done.append(str(p))
    gi = app_root / ".gitignore"
    text = gi.read_text(encoding="utf-8") if gi.exists() else ""
    missing = [e for e in (".cad-vapt/", ".cad_junit.xml", "__pycache__/") if e not in text]
    if missing:
        gi.write_text(text + ("" if text.endswith("\n") or not text else "\n") + "\n".join(missing) + "\n", encoding="utf-8")
        done.append(str(gi))
    return done


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="cad-vapt-guard init-cursor", description="Write Cursor MCP, hook, rule and task files for a project.")
    ap.add_argument("--app-root", type=Path, default=Path.cwd())
    ap.add_argument("--python", default=None, help="Python used by the hooks, MCP server and task (default: this interpreter).")
    ap.add_argument("--notify", action="store_true", help="Task also shows a Windows notification on ALERT.")
    ap.add_argument("--strategy", default="cad_d")
    args = ap.parse_args(argv)
    if not (args.app_root / "tests").is_dir():
        print(f"no tests/ folder under {args.app_root.resolve()}: the guard needs the project's security tests", file=sys.stderr)
        return 2
    for f in init_cursor(args.app_root, args.python, args.notify, args.strategy):
        print("wrote", f)
    print("Open the folder in Cursor. Allow automatic tasks once; the guard starts in the terminal panel.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
