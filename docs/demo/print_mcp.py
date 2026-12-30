"""Call the real MCP tool functions on the notes API."""

from __future__ import annotations

from pathlib import Path

from cad_vapt_mcp.tools import cad_vapt_select_dirs, cad_vapt_validate

ROOT = Path(__file__).resolve().parents[2]
APP = ROOT / "apps" / "a1-notes-api"


def main() -> int:
    plan = cad_vapt_select_dirs(str(APP), str(APP), "b1")
    print("MCP schema_version:", plan["schema_version"])
    print("MCP strategy:", plan["strategy"])
    print("MCP tests:", plan["property_tests"])
    print("validate:", cad_vapt_validate(plan))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
