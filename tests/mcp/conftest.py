from __future__ import annotations

import sys
from pathlib import Path

_MCP = Path(__file__).resolve().parents[2] / "mcp"
if str(_MCP) not in sys.path:
    sys.path.insert(0, str(_MCP))
