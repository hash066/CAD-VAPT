"""Open the local dashboard in the installed Chrome, fill two folders, click Select tests, hold so a recording can see it.

    python scripts/tour_dashboard.py --parent D:/x/parent --child D:/x/child --app-root D:/x/child [--port 8765]
Loopback only (127.0.0.1)."""
from __future__ import annotations

import argparse
import time

from playwright.sync_api import sync_playwright


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--parent", required=True)
    ap.add_argument("--child", required=True)
    ap.add_argument("--app-root", required=True)
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--hold", type=float, default=9.0)
    a = ap.parse_args()
    with sync_playwright() as p:
        b = p.chromium.launch(channel="chrome", headless=False, slow_mo=450, args=["--window-position=40,30", "--window-size=1100,780"])
        pg = b.new_context(viewport={"width": 1080, "height": 700}).new_page()
        pg.goto(f"http://127.0.0.1:{a.port}/")
        pg.wait_for_selector("#select")
        pg.fill("#parent_dir", a.parent)
        pg.fill("#child_dir", a.child)
        pg.fill("#strategy", "cad_d")
        pg.click("#select")
        pg.wait_for_timeout(2500)
        pg.mouse.wheel(0, 380)
        time.sleep(a.hold)
        b.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
