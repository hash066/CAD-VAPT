# CAD-VAPT MCP server

Stdio MCP wrapping `cad_vapt` (`select_from_git`, `select_from_dirs`, `validate_testplan`, `run_selected`). Default strategy `cad_d`. Local workspace paths only.

```powershell
cd D:\Leave\EL\VAPT
pip install -e .
pip install -r mcp/requirements.txt
$env:PYTHONPATH = "D:\Leave\EL\VAPT;D:\Leave\EL\VAPT\mcp"
$env:CAD_VAPT_WORKSPACE = "D:\Leave\EL\VAPT"
python -m cad_vapt_mcp
```

## Cursor `mcp.json`

```json
{
  "mcpServers": {
    "cad-vapt": {
      "command": "python",
      "args": ["-m", "cad_vapt_mcp"],
      "env": {
        "PYTHONPATH": "D:\\Leave\\EL\\VAPT;D:\\Leave\\EL\\VAPT\\mcp",
        "CAD_VAPT_WORKSPACE": "D:\\Leave\\EL\\VAPT"
      }
    }
  }
}
```

Tools: `cad_vapt_select_git`, `cad_vapt_select_dirs`, `cad_vapt_validate`, `cad_vapt_run_selected`, `cad_vapt_retest`, `cad_vapt_visual_retest`, `cad_vapt_guard_check` (the guard verdict for the current files), `cad_vapt_guard_accept`. For a live Cursor setup (MCP + hook + auto-start guard) run `cad-vapt-guard init-cursor`; see docs/CURSOR_LIVE.md (one terminal per tool + desktop popup + dashboard log). When the user changes code or asks to retest, call `cad_vapt_visual_retest` with `cwd` set to the app root.
