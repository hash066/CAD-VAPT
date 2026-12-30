"""Record docs/demo/index.html to docs/demo/cad-vapt-product-demo.mp4."""

from __future__ import annotations

import http.server
import socketserver
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "docs" / "demo"
WEBM_DIR = DEMO / "_record"
MP4 = DEMO / "cad-vapt-product-demo.mp4"
PORT = 8766


class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(DEMO), **kwargs)

    def log_message(self, fmt: str, *args) -> None:  # noqa: A003
        return


def main() -> int:
    WEBM_DIR.mkdir(parents=True, exist_ok=True)
    socketserver.TCPServer.allow_reuse_address = True
    httpd = socketserver.TCPServer(("127.0.0.1", PORT), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    time.sleep(0.4)

    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch()
        context = browser.new_context(
            viewport={"width": 1280, "height": 720},
            record_video_dir=str(WEBM_DIR),
            record_video_size={"width": 1280, "height": 720},
        )
        page = context.new_page()
        page.goto(f"http://127.0.0.1:{PORT}/index.html", wait_until="domcontentloaded")
        page.wait_for_selector("body[data-demo-done='true']", timeout=180_000)
        page.wait_for_timeout(800)
        video_path = Path(page.video.path())
        context.close()
        browser.close()

    httpd.shutdown()
    if not video_path.exists():
        print("no webm written", file=sys.stderr)
        return 1

    cmd = [
        "ffmpeg",
        "-y",
        "-i",
        str(video_path),
        "-c:v",
        "libx264",
        "-pix_fmt",
        "yuv420p",
        "-movflags",
        "+faststart",
        str(MP4),
    ]
    subprocess.check_call(cmd)
    print(MP4)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
