"""Start the CAD-VAPT console from any working directory."""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
os.chdir(ROOT)
sys.path.insert(0, str(ROOT))
from authz.cli import main  # noqa: E402

raise SystemExit(main(["ui", "--port", os.environ.get("PORT", "8765")]))
