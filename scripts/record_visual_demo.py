"""Record a real multi-window visual demo: CLI + 6 tool consoles + dashboard."""

from __future__ import annotations

import ctypes
import os
import subprocess
import sys
import time
from ctypes import wintypes
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "docs" / "demo"
RAW = DEMO / "_record" / "visual"
OUT = DEMO / "cad-vapt-visual-demo.mp4"
INTRO_PS1 = ROOT / "scripts" / "visual_demo_intro.ps1"
SRT = DEMO / "visual_demo.srt"
TOOLS = ["pytest", "semgrep", "nmap", "zap", "nessus", "osv"]
TITLE_MATCH = {
    "pytest": "CAD-VAPT pytest",
    "semgrep": "CAD-VAPT semgrep",
    "nmap": "CAD-VAPT nmap",
    "zap": "OWASP ZAP",
    "nessus": "Nessus import",
    "osv": "OSV-Scanner",
}
DASH_PORT = 8767
INTRO_SECS = 22
MOSAIC_SECS = 22
POPUP_SECS = 5
CREATE_NEW_CONSOLE = 0x00000010
WM_CLOSE = 0x0010
SW_RESTORE = 9
SWP_SHOWWINDOW = 0x0040

user32 = ctypes.windll.user32
EnumWindowsProc = ctypes.WINFUNCTYPE(ctypes.c_bool, wintypes.HWND, wintypes.LPARAM)
GetWindowTextW = user32.GetWindowTextW
GetWindowTextLengthW = user32.GetWindowTextLengthW
IsWindowVisible = user32.IsWindowVisible
ShowWindow = user32.ShowWindow
SetForegroundWindow = user32.SetForegroundWindow
PostMessageW = user32.PostMessageW
SetWindowPos = user32.SetWindowPos
SetWindowTextW = user32.SetWindowTextW


def ffmpeg(*args: str) -> None:
    subprocess.check_call(["ffmpeg", "-hide_banner", "-loglevel", "error", "-y", *args])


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

    user32.EnumWindows(EnumWindowsProc(foreach), 0)
    return found


def find_title(substr: str, timeout: float) -> tuple[int, str]:
    deadline = time.time() + timeout
    while time.time() < deadline:
        for hwnd, title in visible_titles():
            if substr.lower() in title.lower():
                return hwnd, title
        time.sleep(0.3)
    raise RuntimeError(f"window not found: {substr!r}; titles={[t for _, t in visible_titles()]}")


def close_cad_windows() -> None:
    for hwnd, title in visible_titles():
        if title.startswith("CAD-VAPT"):
            PostMessageW(hwnd, WM_CLOSE, 0, 0)


def record_window(title: str, dest: Path, seconds: int) -> subprocess.Popen:
    return subprocess.Popen(
        [
            "ffmpeg",
            "-y",
            "-f",
            "gdigrab",
            "-framerate",
            "10",
            "-draw_mouse",
            "0",
            "-i",
            f"title={title}",
            "-t",
            str(seconds),
            "-vf",
            "scale=640:360:force_original_aspect_ratio=decrease,pad=640:360:(ow-iw)/2:(oh-ih)/2,fps=10",
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
            str(dest),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def placeholder(dest: Path, seconds: int) -> None:
    ffmpeg(
        "-f",
        "lavfi",
        "-i",
        f"color=c=0x1c1917:s=640x360:d={seconds}:r=10",
        "-c:v",
        "libx264",
        "-pix_fmt",
        "yuv420p",
        str(dest),
    )


def record_intro() -> Path:
    dest = RAW / "intro.mp4"
    proc = subprocess.Popen(
        [
            "conhost.exe",
            "powershell",
            "-NoLogo",
            "-NoExit",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(INTRO_PS1),
        ],
        cwd=str(ROOT),
    )
    hwnd, title = find_title("CAD-VAPT visual demo", 25)
    ShowWindow(hwnd, SW_RESTORE)
    SetWindowPos(hwnd, 0, 40, 40, 1280, 720, SWP_SHOWWINDOW)
    SetForegroundWindow(hwnd)
    time.sleep(0.6)
    cap = subprocess.run(
        [
            "ffmpeg",
            "-y",
            "-f",
            "gdigrab",
            "-framerate",
            "10",
            "-draw_mouse",
            "0",
            "-i",
            f"title={title}",
            "-t",
            str(INTRO_SECS),
            "-vf",
            "scale=1920:1080:force_original_aspect_ratio=decrease,pad=1920:1080:(ow-iw)/2:(oh-ih)/2,fps=10",
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
            str(dest),
        ],
        check=False,
    )
    if cap.returncode != 0:
        raise SystemExit(f"intro capture failed rc={cap.returncode} title={title!r}")
    try:
        proc.wait(timeout=8)
    except subprocess.TimeoutExpired:
        pass
    return dest


def launch_tools() -> None:
    sys.path.insert(0, str(ROOT))
    os.environ["PYTHONPATH"] = str(ROOT)
    os.environ.pop("CAD_VAPT_NO_WINDOWS", None)
    from cad_vapt import select_from_dirs
    from pipeline.visual import launch_tool_terminals

    app = ROOT / "apps" / "a1-notes-api"
    plan = select_from_dirs(app, app, strategy="b1")
    launch_tool_terminals(
        plan,
        cwd=app,
        repo=ROOT,
        base_url="http://127.0.0.1:8000",
        out_dir=RAW / "retest",
    )


def record_mosaic() -> Path:
    cells = []
    layout = [(40 + (i % 3) * 640, 40 + (i // 3) * 380) for i in range(6)]
    captures: list[subprocess.Popen] = []
    for i, name in enumerate(TOOLS):
        dest = RAW / f"tool_{name}.mp4"
        try:
            hwnd, title = find_title(TITLE_MATCH[name], 18)
        except RuntimeError:
            placeholder(dest, MOSAIC_SECS)
            cells.append(dest)
            continue
        simple = f"CAD-VAPT {name}"
        ShowWindow(hwnd, SW_RESTORE)
        SetWindowTextW(hwnd, simple)
        SetWindowPos(hwnd, 0, layout[i][0], layout[i][1], 620, 360, SWP_SHOWWINDOW)
        time.sleep(0.25)
        captures.append(record_window(simple, dest, MOSAIC_SECS))
        cells.append(dest)
    for cap in captures:
        cap.wait(timeout=MOSAIC_SECS + 20)
    labeled = []
    for name, src in zip(TOOLS, cells, strict=True):
        if not src.is_file() or src.stat().st_size < 1000:
            placeholder(src, MOSAIC_SECS)
        out = RAW / f"lab_{name}.mp4"
        ffmpeg(
            "-i",
            str(src),
            "-vf",
            f"drawtext=font=Arial:text={name}:x=12:y=8:fontsize=28:fontcolor=white:box=1:boxcolor=black@0.55",
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
            str(out),
        )
        labeled.append(out)
    mosaic = RAW / "mosaic.mp4"
    cmd = ["ffmpeg", "-hide_banner", "-loglevel", "error", "-y"]
    for src in labeled:
        cmd.extend(["-i", str(src)])
    cmd.extend(
        [
            "-filter_complex",
            "[0:v][1:v][2:v][3:v][4:v][5:v]xstack=inputs=6:layout=0_0|640_0|1280_0|0_360|640_360|1280_360,pad=1920:1080:0:180:color=0x1c1917",
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
            str(mosaic),
        ]
    )
    subprocess.check_call(cmd)
    return mosaic


def write_log_and_popup() -> None:
    from cad_vapt import retest_from_plan, select_from_dirs
    from pipeline.visual import desktop_popup, publish_dashboard_log

    app = ROOT / "apps" / "a1-notes-api"
    plan = select_from_dirs(app, app, strategy="b1")
    payload = retest_from_plan(
        plan,
        cwd=app,
        repo=ROOT,
        out_dir=RAW / "retest",
        base_url="http://127.0.0.1:8000",
    )
    log = publish_dashboard_log(payload)
    tools = payload.get("tools") or []
    lines = [f"{t.get('name')}: {'skipped' if t.get('skipped') else 'ran'} — {t.get('reason')}" for t in tools]
    desktop_popup(
        "CAD-VAPT retest",
        "Opened one terminal per tool.\n" + "\n".join(lines) + f"\n\nDashboard log: {log}",
    )


def record_popup() -> Path | None:
    dest = RAW / "popup.mp4"
    try:
        hwnd, title = find_title("CAD-VAPT retest", 8)
    except RuntimeError:
        return None
    SetWindowPos(hwnd, 0, 500, 220, 640, 420, SWP_SHOWWINDOW)
    SetForegroundWindow(hwnd)
    cap = subprocess.run(
        [
            "ffmpeg",
            "-y",
            "-f",
            "gdigrab",
            "-framerate",
            "10",
            "-draw_mouse",
            "0",
            "-i",
            f"title={title}",
            "-t",
            str(POPUP_SECS),
            "-vf",
            "scale=1920:1080:force_original_aspect_ratio=decrease,pad=1920:1080:(ow-iw)/2:(oh-ih)/2,fps=10",
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
            str(dest),
        ],
        check=False,
    )
    if cap.returncode != 0 or not dest.is_file():
        return None
    return dest


def record_dashboard(server_already: subprocess.Popen | None) -> Path:
    dest = RAW / "dashboard.mp4"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT)
    server = server_already or subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "dashboard.app:app", "--host", "127.0.0.1", "--port", str(DASH_PORT)],
        cwd=str(ROOT),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(2 if server_already else 3)
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch()
        context = browser.new_context(
            viewport={"width": 1280, "height": 720},
            record_video_dir=str(RAW),
            record_video_size={"width": 1280, "height": 720},
        )
        page = context.new_page()
        page.goto(f"http://127.0.0.1:{DASH_PORT}/", wait_until="networkidle")
        page.fill("#strategy", "b1")
        page.click("#select")
        page.wait_for_selector("#visual:not([disabled])", timeout=45_000)
        page.wait_for_timeout(2000)
        page.evaluate("window.scrollTo(0, 420)")
        page.wait_for_timeout(8000)
        video = Path(page.video.path())
        context.close()
        browser.close()
    if server_already is None:
        server.terminate()
        try:
            server.wait(timeout=6)
        except subprocess.TimeoutExpired:
            server.kill()
    ffmpeg(
        "-i",
        str(video),
        "-vf",
        "scale=1920:1080:force_original_aspect_ratio=decrease,pad=1920:1080:(ow-iw)/2:(oh-ih)/2,fps=10",
        "-c:v",
        "libx264",
        "-pix_fmt",
        "yuv420p",
        str(dest),
    )
    return dest


def concat_and_caption(parts: list[Path]) -> None:
    concat = RAW / "concat.txt"
    lines = [f"file '{p.resolve().as_posix()}'" for p in parts if p and p.is_file()]
    concat.write_text("\n".join(lines) + "\n", encoding="utf-8")
    joined = RAW / "joined.mp4"
    ffmpeg("-f", "concat", "-safe", "0", "-i", str(concat), "-c", "copy", str(joined))
    srt_rel = SRT.relative_to(ROOT).as_posix()
    ffmpeg(
        "-i",
        str(joined),
        "-vf",
        f"subtitles={srt_rel}:force_style='FontName=Segoe UI,FontSize=18,PrimaryColour=&H00F1F4EA,OutlineColour=&H001C1917,BackColour=&H80000000,BorderStyle=4,Outline=1,Alignment=2,MarginV=28'",
        "-c:v",
        "libx264",
        "-pix_fmt",
        "yuv420p",
        "-movflags",
        "+faststart",
        str(OUT),
    )


def main() -> int:
    os.chdir(ROOT)
    RAW.mkdir(parents=True, exist_ok=True)
    close_cad_windows()
    time.sleep(0.8)

    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT)
    server = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "dashboard.app:app", "--host", "127.0.0.1", "--port", str(DASH_PORT)],
        cwd=str(ROOT),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        intro = record_intro()
        launch_tools()
        time.sleep(2.5)
        mosaic = record_mosaic()
        write_log_and_popup()
        popup = record_popup()
        dash = record_dashboard(server)
        parts = [intro, mosaic]
        if popup:
            parts.append(popup)
        parts.append(dash)
        concat_and_caption(parts)
    finally:
        close_cad_windows()
        server.terminate()
        try:
            server.wait(timeout=6)
        except subprocess.TimeoutExpired:
            server.kill()
    print(OUT)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
