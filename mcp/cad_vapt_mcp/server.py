"""Stdio MCP server. Requires the `mcp` extra (see mcp/requirements.txt)."""

from __future__ import annotations

from cad_vapt_mcp import tools


def _bind(mcp: object) -> None:
    @mcp.tool()
    def cad_vapt_select_git(
        repo: str,
        parent: str,
        child: str,
        app_root: str = "",
        strategy: str = "cad_d",
    ) -> dict:
        return tools.cad_vapt_select_git(repo, parent, child, app_root=app_root, strategy=strategy)

    @mcp.tool()
    def cad_vapt_select_dirs(parent_dir: str, child_dir: str, strategy: str = "cad_d") -> dict:
        return tools.cad_vapt_select_dirs(parent_dir, child_dir, strategy=strategy)

    @mcp.tool()
    def cad_vapt_validate(plan: dict) -> dict:
        return tools.cad_vapt_validate(plan)

    @mcp.tool()
    def cad_vapt_run_selected(plan: dict, cwd: str) -> dict:
        return tools.cad_vapt_run_selected(plan, cwd)

    @mcp.tool()
    def cad_vapt_retest(plan: dict, cwd: str, base_url: str = "http://127.0.0.1:8000") -> dict:
        return tools.cad_vapt_retest(plan, cwd, base_url=base_url)

    @mcp.tool()
    def cad_vapt_visual_retest(
        cwd: str = "",
        strategy: str = "b1",
        base_url: str = "http://127.0.0.1:8000",
        plan: dict | None = None,
    ) -> dict:
        return tools.cad_vapt_visual_retest(plan=plan, cwd=cwd, strategy=strategy, base_url=base_url)

    @mcp.tool()
    def cad_vapt_guard_check(app_root: str = "", strategy: str = "cad_d") -> dict:
        """Security verdict for the current files vs the last known good version (runs only the tests the diff needs)."""
        return tools.cad_vapt_guard_check(app_root=app_root, strategy=strategy)

    @mcp.tool()
    def cad_vapt_browser_check(app_root: str = "", flows: list[str] | None = None, headed: bool = True, slow_ms: int = 500) -> dict:
        """Open the app in a real browser inside a local sandbox (loopback only, made-up users) and click through the security flows. Use after changes to routes, auth or pages."""
        return tools.cad_vapt_browser_check(app_root=app_root, flows=flows, headed=headed, slow_ms=slow_ms)

    @mcp.tool()
    def cad_vapt_guard_accept(app_root: str = "") -> dict:
        """Mark the current files as the new last known good version. Only after the user confirms the change is intended."""
        return tools.cad_vapt_guard_accept(app_root=app_root)


def build_server():
    from mcp.server.fastmcp import FastMCP

    mcp = FastMCP("cad-vapt")
    _bind(mcp)
    return mcp


def main() -> None:
    build_server().run()
