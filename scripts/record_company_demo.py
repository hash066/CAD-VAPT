"""Record a real terminal + live dashboard company demo."""

from __future__ import annotations

import ctypes
import subprocess
import sys
import time
from ctypes import wintypes
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "docs" / "demo"
RAW = DEMO / "_record"
TERM_MP4 = RAW / "terminal.mp4"
DASH_MP4 = RAW / "dashboard.mp4"
SRT = DEMO / "company_demo.srt"
OUT = DEMO / "cad-vapt-product-demo.mp4"
PS1 = ROOT / "scripts" / "company_demo.ps1"
TITLE_PREFIX = "CAD-VAPT company demo"
TERM_SECS = 140
CREATE_NEW_CONSOLE = 0x00000010

user32 = ctypes.windll.user32
EnumWindows = user32.EnumWindows
EnumWindowsProc = ctypes.WINFUNCTYPE(ctypes.c_bool, wintypes.HWND, wintypes.LPARAM)
GetWindowTextW = user32.GetWindowTextW
GetWindowTextLengthW = user32.GetWindowTextLengthW
IsWindowVisible = user32.IsWindowVisible
SetForegroundWindow = user32.SetForegroundWindow
ShowWindow = user32.ShowWindow
SW_RESTORE = 9
SWP_SHOWWINDOW = 0x0040


def visible_titles() -> list[tuple[int, str]]:
    found: list[tuple[int, str]] = []

    def foreach(hwnd: int, _lparam: int) -> bool:
        if not IsWindowVisible(hwnd):
            return True
        n = GetWindowTextLengthW(hwnd)
        if n == 0:
            return True
        buf = ctypes.create_unicode_buffer(n + 1)
        GetWindowTextW(hwnd, buf, n + 1)
        title = buf.value.strip()
        if title:
            found.append((hwnd, title))
        return True

    EnumWindows(EnumWindowsProc(foreach), 0)
    return found


def find_demo_window(timeout: float = 20.0) -> tuple[int, str]:
    deadline = time.time() + timeout
    while time.time() < deadline:
        for hwnd, title in visible_titles():
            if TITLE_PREFIX in title:
                return hwnd, title
        time.sleep(0.4)
    raise RuntimeError("demo window not found; titles=" + repr([t for _, t in visible_titles()]))


def ffmpeg(*args: str) -> None:
    subprocess.check_call(["ffmpeg", "-hide_banner", "-loglevel", "error", "-y", *args])


def record_terminal() -> None:
    RAW.mkdir(parents=True, exist_ok=True)
    proc = subprocess.Popen(
        [
            "conhost.exe",
            "powershell",
            "-NoLogo",
            "-NoExit",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(PS1),
        ],
        cwd=str(ROOT),
    )
    hwnd, title = find_demo_window()
    ShowWindow(hwnd, SW_RESTORE)
    user32.SetWindowPos(hwnd, 0, 40, 40, 1280, 720, SWP_SHOWWINDOW)
    SetForegroundWindow(hwnd)
    time.sleep(0.8)
    cap = subprocess.run(
        [
            "ffmpeg",
            "-y",
            "-f",
            "gdigrab",
            "-framerate",
            "12",
            "-draw_mouse",
            "0",
            "-i",
            f"title={title}",
            "-t",
            str(TERM_SECS),
            "-vf",
            "scale=1280:720:force_original_aspect_ratio=decrease,pad=1280:720:(ow-iw)/2:(oh-ih)/2,fps=12",
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
            str(TERM_MP4),
        ],
        check=False,
    )
    if cap.returncode != 0:
        raise SystemExit(f"terminal capture failed rc={cap.returncode} title={title!r}")
    try:
        proc.wait(timeout=20)
    except subprocess.TimeoutExpired:
        proc.terminate()


def record_dashboard() -> None:
    env = dict(**{k: v for k, v in __import__("os").environ.items()})
    env["PYTHONPATH"] = str(ROOT)
    server = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "dashboard.app:app", "--host", "127.0.0.1", "--port", "8765"],
        cwd=str(ROOT),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(3)
    from playwright.sync_api import sync_playwright

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch()
            context = browser.new_context(
                viewport={"width": 1280, "height": 720},
                record_video_dir=str(RAW),
                record_video_size={"width": 1280, "height": 720},
            )
            page = context.new_page()
            page.goto("http://127.0.0.1:8765/", wait_until="networkidle")
            page.fill("#strategy", "b1")
            page.wait_for_timeout(800)
            page.click("#select")
            page.wait_for_selector("#download:not([disabled])", timeout=45_000)
            page.wait_for_timeout(10_000)
            video = Path(page.video.path())
            context.close()
            browser.close()
    finally:
        server.terminate()
        try:
            server.wait(timeout=8)
        except subprocess.TimeoutExpired:
            server.kill()

    ffmpeg(
        "-i",
        str(video),
        "-vf",
        "scale=1280:720:force_original_aspect_ratio=decrease,pad=1280:720:(ow-iw)/2:(oh-ih)/2,fps=12",
        "-c:v",
        "libx264",
        "-pix_fmt",
        "yuv420p",
        str(DASH_MP4),
    )


def burn_captions() -> None:
    scaled_term = RAW / "terminal_720.mp4"
    ffmpeg(
        "-i",
        str(TERM_MP4),
        "-vf",
        "scale=1280:720:force_original_aspect_ratio=decrease,pad=1280:720:(ow-iw)/2:(oh-ih)/2,fps=12",
        "-c:v",
        "libx264",
        "-pix_fmt",
        "yuv420p",
        str(scaled_term),
    )
    concat = RAW / "concat.txt"
    concat.write_text(
        f"file '{scaled_term.as_posix()}'\nfile '{DASH_MP4.as_posix()}'\n",
        encoding="utf-8",
    )
    joined = RAW / "joined.mp4"
    ffmpeg("-f", "concat", "-safe", "0", "-i", str(concat), "-c", "copy", str(joined))
    srt_rel = SRT.relative_to(ROOT).as_posix()
    ffmpeg(
        "-i",
        str(joined),
        "-vf",
        f"subtitles={srt_rel}:force_style='FontName=Segoe UI,FontSize=16,PrimaryColour=&H00F1F4EA,OutlineColour=&H001C1917,BackColour=&H80000000,BorderStyle=4,Outline=1,Alignment=2,MarginV=24'",
        "-c:v",
        "libx264",
        "-pix_fmt",
        "yuv420p",
        "-movflags",
        "+faststart",
        str(OUT),
    )


def main() -> int:
    import os

    os.chdir(ROOT)
    RAW.mkdir(parents=True, exist_ok=True)
    record_terminal()
    record_dashboard()
    burn_captions()
    print(OUT)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
