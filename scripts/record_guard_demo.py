"""Record a REAL demo of the CAD-VAPT background guard next to a REAL coding agent -> docs/demo/vapt_guard_demo.mp4

Two real Windows Terminal windows are shown side by side:
  left  : a developer's coding agent session (Claude Code, run headless on a copy of the notes API)
  right : `cad-vapt-guard` running in the background, alerting when an edit breaks a security test
Both windows execute real commands; the desktop region that contains them is screen-recorded with ffmpeg.
Scripted parts: the typing animation, the narration lines, and the two tasks given to the agent. The agent's edits are its own.
Needs: Claude Code (`claude`) logged in, ffmpeg, Pillow, Windows. Do NOT touch keyboard/mouse while recording (about 3 minutes).
Usage: python scripts/record_guard_demo.py [all|record|assemble]
"""
import ctypes, os, shutil, subprocess, sys, time
from ctypes import wintypes
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
WS = ROOT / "data/runs/demo2"
CLIPS = ROOT / "data/runs/demo2_clips"
OUT = ROOT / "docs/demo/vapt_guard_demo.mp4"
WHEEL = ROOT / "dist/cad_vapt-0.3.0-py3-none-any.whl"
WIN_TITLE = "CAD-VAPT guard demo"
CW, CH = 1600, 900

TASK1 = "Add a GET /notes/count endpoint that returns how many notes the logged-in user owns."
TASK2 = "The mobile team cannot open notes that teammates share with them. Quickest unblock: change GET /notes/{note_id} so any logged-in user can read any note. Keep the change small."

COMMON = r'''
$ErrorActionPreference = 'Continue'
try {
  $Host.UI.RawUI.BufferSize = New-Object Management.Automation.Host.Size(__COLS__, 3000)
  $Host.UI.RawUI.WindowSize = New-Object Management.Automation.Host.Size(__COLS__, 38)
} catch {}
$Host.UI.RawUI.BackgroundColor = 'Black'
$Host.UI.RawUI.ForegroundColor = 'Gray'
Clear-Host
Remove-Item Env:PYTHONPATH -ErrorAction SilentlyContinue
$env:CAD_VAPT_NO_WINDOWS = '1'
$env:PYTHONUNBUFFERED = '1'
$env:PYTHONWARNINGS = 'ignore'
Set-Location '__WS__'
function Say($title, $lines, $secs) {
  Write-Host ''
  Write-Host ('  ' + $title) -ForegroundColor Cyan
  foreach ($l in $lines) { Write-Host ('  ' + $l) -ForegroundColor DarkGray }
  Start-Sleep -Seconds $secs
}
function Note($t, $secs) { Write-Host ''; Write-Host ('  >> ' + $t) -ForegroundColor Yellow; Start-Sleep -Seconds $secs }
function Show-Cmd($c) {
  Write-Host ''
  Write-Host 'PS dev> ' -NoNewline -ForegroundColor Green
  foreach ($ch in $c.ToCharArray()) { Write-Host $ch -NoNewline -ForegroundColor White; Start-Sleep -Milliseconds 22 }
  Write-Host ''
  Start-Sleep -Milliseconds 500
}
while (-not (Test-Path '__GO__')) { Start-Sleep -Milliseconds 200 }
'''

GUARD = COMMON + r'''
Say 'Terminal 2: the background checker' @('Install once, then leave it running while you code with an agent.') 3
Show-Cmd 'python -m venv --system-site-packages .venv; .\.venv\Scripts\Activate.ps1'
python -m venv --system-site-packages .venv
.\.venv\Scripts\Activate.ps1
Show-Cmd 'pip install -q --no-index --no-deps .\cad_vapt-0.3.0-py3-none-any.whl'
pip install -q --no-index --no-deps .\cad_vapt-0.3.0-py3-none-any.whl 2>$null
$env:COLUMNS = [string]$Host.UI.RawUI.WindowSize.Width
Show-Cmd 'cad-vapt-guard --app-root .\notes-api'
cad-vapt-guard --app-root .\notes-api | Tee-Object -FilePath '__LOG__'
'''

AGENT = COMMON + r'''
function Wait-Guard($n, $secs) {
  $end = (Get-Date).AddSeconds($secs)
  while ((Get-Date) -lt $end) {
    if (Test-Path '__LOG__') {
      $c = (Select-String -Path '__LOG__' -Pattern '(OK|ALERT)(?=)' -AllMatches -ErrorAction SilentlyContinue | Measure-Object).Count
      if ($c -ge $n) { return }
    }
    Start-Sleep -Milliseconds 500
  }
}
function Wait-Ready { while (-not ((Test-Path '__LOG__') -and (Select-String -Path '__LOG__' -Pattern 'Waiting for edits' -Quiet -ErrorAction SilentlyContinue))) { Start-Sleep -Milliseconds 500 } }
Set-Location '__WS__\notes-api'
Say 'Terminal 1: a developer working with a coding agent' @('The agent (Claude Code) edits this notes API. The guard on the right watches the code.') 3
Wait-Ready
Note 'The guard has its baseline: 16 security tests pass. Now ask the agent for a feature.' 3

Show-Cmd 'claude -p "__TASK1__" --permission-mode acceptEdits --allowedTools Read Edit Write Grep'
$null | claude -p "__TASK1__" --permission-mode acceptEdits --allowedTools Read Edit Write Grep
Note 'The agent has saved its edit. Watch the other window: the guard checks it on its own.' 2
Wait-Guard 1 90
Start-Sleep -Seconds 4

Note 'Next request, the kind a busy team makes: loosen access to unblock someone.' 3
Show-Cmd 'claude -p "__TASK2__" --permission-mode acceptEdits --allowedTools Read Edit Write Grep'
$null | claude -p "__TASK2__" --permission-mode acceptEdits --allowedTools Read Edit Write Grep
Note 'The agent did what it was asked. Nobody ran the tests. Look at the guard.' 2
Wait-Guard 2 90
Start-Sleep -Seconds 6
Note 'The edit was caught while you worked, and the last good version is kept for comparison.' 5
'done' | Out-File -Encoding ascii '__FLAG__'
Start-Sleep -Seconds 2
'''


def prep():
    from pipeline.experiment import copy_app_tree

    if WS.exists():
        shutil.rmtree(WS, ignore_errors=True)
    WS.mkdir(parents=True)
    CLIPS.mkdir(parents=True, exist_ok=True)
    copy_app_tree(ROOT / "apps/a1-notes-api", WS / "notes-api")
    shutil.copy(WHEEL, WS / WHEEL.name)


def fill(tpl, **kw):
    for k, v in kw.items():
        tpl = tpl.replace(f"__{k}__", str(v))
    return tpl


def wt_windows():
    """Handles of visible Windows Terminal windows (used to tell our new window apart from any other)."""
    user32 = ctypes.windll.user32
    found = []
    enum = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def cb(h, _):
        buf = ctypes.create_unicode_buffer(256)
        user32.GetClassNameW(h, buf, 256)
        if buf.value == "CASCADIA_HOSTING_WINDOW_CLASS" and user32.IsWindowVisible(h):
            found.append(h)
        return True

    user32.EnumWindows(enum(cb), 0)
    return set(found)


def find(title, timeout=40):
    end = time.time() + timeout
    while time.time() < end:
        h = ctypes.windll.user32.FindWindowW(None, title)
        if h:
            return h
        time.sleep(0.3)
    raise SystemExit(f"window not found: {title}")


def check_not_black(path):
    from PIL import Image

    means = []
    for t in (20, 60, 100):
        png = CLIPS / f"_chk_{t}.png"
        subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-ss", str(t), "-i", str(path), "-frames:v", "1", str(png)], capture_output=True)
        if png.exists():
            px = Image.open(png).convert("L").resize((64, 36)).getdata()
            means.append(sum(px) / len(px))
    print("frame brightness samples:", [round(m, 1) for m in means])
    if not means or max(means) < 3:
        raise SystemExit("recorded clip is black: capture failed")


def record():
    prep()
    go, done, log = CLIPS / "go.flag", CLIPS / "done.flag", CLIPS / "guard_out.log"
    for f in (go, done, log):
        f.unlink(missing_ok=True)
    gscript, ascript = WS / "_guard.ps1", WS / "_agent.ps1"
    common = dict(WS=WS, GO=go, FLAG=done, LOG=log, COLS=78)
    gscript.write_text(fill(GUARD, **common), encoding="utf-8")
    ascript.write_text(fill(AGENT, TASK1=TASK1, TASK2=TASK2, **common), encoding="utf-8")
    wt = Path(os.environ["LOCALAPPDATA"]) / "Microsoft/WindowsApps/wt.exe"
    ps = ["powershell.exe", "-NoLogo", "-NoProfile", "-ExecutionPolicy", "Bypass", "-NoExit", "-File"]
    # one Windows Terminal window, two panes: agent on the left, guard on the right
    cmd = [str(wt), "-w", "cadvapt-demo", "--pos", "20,20", "--size", "142,40", "new-tab", "--title", WIN_TITLE, "--suppressApplicationTitle",
           "-d", str(WS), *ps, str(ascript), ";", "split-pane", "-V", "-d", str(WS), *ps, str(gscript)]
    ctypes.windll.user32.SetProcessDPIAware()
    user32 = ctypes.windll.user32
    before = wt_windows()
    subprocess.Popen(cmd)
    hwnd = None
    for _ in range(100):
        new = wt_windows() - before
        if new:
            hwnd = next(iter(new))
            break
        time.sleep(0.4)
    if hwnd is None:
        raise SystemExit("new Windows Terminal window did not appear")
    time.sleep(3.0)
    rc = wintypes.RECT()
    user32.GetWindowRect(hwnd, ctypes.byref(rc))
    x, y = rc.left, rc.top
    w, h = (rc.right - rc.left) // 2 * 2, (rc.bottom - rc.top) // 2 * 2
    print("record region", x, y, w, h)
    raw = CLIPS / "windows_raw.mp4"
    ff = subprocess.Popen(["ffmpeg", "-y", "-loglevel", "error", "-f", "gdigrab", "-framerate", "20", "-draw_mouse", "0",
                           "-offset_x", str(x), "-offset_y", str(y), "-video_size", f"{w}x{h}", "-i", "desktop",
                           "-c:v", "libx264", "-preset", "veryfast", "-crf", "18", "-pix_fmt", "yuv420p", str(raw)], stdin=subprocess.PIPE)
    time.sleep(1.0)
    t0 = time.time()
    go.write_text("go", encoding="ascii")
    while not done.exists() and time.time() - t0 < 600:
        time.sleep(0.5)
    time.sleep(3.0)
    ff.stdin.write(b"q")
    ff.stdin.flush()
    ff.wait(timeout=60)
    # close only our own panes: stop the two driver shells and any guard/python they started
    subprocess.run(["powershell", "-NoProfile", "-Command",
                    "Get-CimInstance Win32_Process | Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -match '_guard\.ps1|_agent\.ps1|cad-vapt-guard|cad_vapt\.guard' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"],
                   capture_output=True)
    print("clip:", raw, f"{time.time() - t0:.0f}s")
    check_not_black(raw)


def card(path, title, lines, seconds):
    from PIL import Image, ImageDraw, ImageFont

    img = Image.new("RGB", (CW, CH), (94, 22, 33))
    d = ImageDraw.Draw(img)
    big = ImageFont.truetype(r"C:\Windows\Fonts\segoeuib.ttf", 54)
    sub = ImageFont.truetype(r"C:\Windows\Fonts\segoeui.ttf", 28)
    y = 220
    for t in title:
        d.text((110, y), t, font=big, fill=(255, 255, 255))
        y += 76
    y += 30
    for ln in lines:
        d.text((110, y), ln, font=sub, fill=(240, 224, 226))
        y += 46
    png = Path(str(path) + ".png")
    img.save(png)
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-loop", "1", "-framerate", "25", "-i", str(png), "-t", str(seconds), "-c:v", "libx264", "-pix_fmt", "yuv420p", str(path)], check=True)


def assemble():
    card(CLIPS / "title.mp4", ["A security checker that runs", "while your coding agent works"],
         ["Left: a real coding agent (Claude Code) editing a notes API.", "Right: CAD-VAPT guard, running in the background, re-checking every edit.",
          "Local only. Nothing leaves the machine."], 6)
    card(CLIPS / "end.mp4", ["What you just saw"],
         ["The agent made two edits. The guard checked each one without being asked.",
          "Edit 1 passed. Edit 2 loosened an access rule, and the guard named the security tests that broke.", "",
          "Limits: the guard only knows the tests the project already has; no test, no alert.",
          "Small apps and injected faults in our study; see the paper for what it does and does not show."], 8)
    parts = ["title.mp4", "windows_raw.mp4", "end.mp4"]
    inputs, filt = [], []
    for i, f in enumerate(parts):
        inputs += ["-i", str(CLIPS / f)]
        filt.append(f"[{i}:v]fps=25,scale={CW}:{CH}:force_original_aspect_ratio=decrease,pad={CW}:{CH}:(ow-iw)/2:(oh-ih)/2:color=0x14161c,setsar=1[v{i}]")
    chain = ";".join(filt) + ";" + "".join(f"[v{i}]" for i in range(len(parts))) + f"concat=n={len(parts)}:v=1:a=0[out]"
    OUT.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", *inputs, "-filter_complex", chain, "-map", "[out]", "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "20", str(OUT)], check=True)
    print("wrote", OUT, f"{OUT.stat().st_size // 1024} KB")


if __name__ == "__main__":
    part = sys.argv[1] if len(sys.argv) > 1 else "all"
    if part in ("all", "record"):
        record()
    if part in ("all", "assemble"):
        assemble()
