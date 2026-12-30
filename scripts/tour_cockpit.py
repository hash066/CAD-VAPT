"""Drive the cockpit in a visible Chrome window for a recording: click guard, click browser agent, scroll the results. Loopback only."""
import argparse, time
from playwright.sync_api import sync_playwright

ap = argparse.ArgumentParser(); ap.add_argument("--port", type=int, default=8800); a = ap.parse_args()
with sync_playwright() as p:
    b = p.chromium.launch(channel="chrome", headless=False, slow_mo=350, args=["--start-maximized"])
    pg = b.new_context(no_viewport=True).new_page()
    pg.goto(f"http://127.0.0.1:{a.port}/"); pg.wait_for_timeout(3500)
    pg.click("text=Run guard check"); pg.wait_for_timeout(1500)
    pg.wait_for_function("document.getElementById('toast').textContent.includes('done')", timeout=120000); pg.wait_for_timeout(3000)
    pg.click("text=Run browser agent"); pg.wait_for_timeout(1500)
    pg.wait_for_function("document.getElementById('toast').textContent.includes('Browser agent done')", timeout=180000); pg.wait_for_timeout(3500)
    for y in (500, 500, 600, 700):
        pg.mouse.wheel(0, y); pg.wait_for_timeout(2600)
    pg.evaluate("window.scrollTo(0,0)"); pg.wait_for_timeout(3000)
    b.close()
