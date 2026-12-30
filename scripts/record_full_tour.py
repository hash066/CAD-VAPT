"""Record the whole desktop while scripts/full_tour.ps1 runs in a real Windows Terminal. Output: docs/demo/cad_vapt_full_tour.mp4"""
import os, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
T = Path(r"D:\Leave\EL\VAPT_demo\tour")
OUT = ROOT / "docs" / "demo" / "cad_vapt_full_tour_raw.mp4"
flag = T / "done.flag"
flag.unlink(missing_ok=True)
wt = Path(os.environ["LOCALAPPDATA"]) / "Microsoft/WindowsApps/wt.exe"
ff = subprocess.Popen(["ffmpeg", "-y", "-loglevel", "error", "-f", "gdigrab", "-framerate", "20", "-draw_mouse", "0", "-i", "desktop",
                       "-c:v", "libx264", "-preset", "veryfast", "-crf", "23", "-pix_fmt", "yuv420p", str(OUT)], stdin=subprocess.PIPE)
time.sleep(2)
subprocess.Popen([str(wt), "--maximized", "--title", "CAD-VAPT tour", "powershell", "-NoProfile", "-File", str(ROOT / "scripts" / "full_tour.ps1")])
t0 = time.time()
while not flag.exists() and time.time() - t0 < 1500:
    time.sleep(2)
time.sleep(2)
ff.stdin.write(b"q"); ff.stdin.flush()
ff.wait(timeout=60)
print("recorded", OUT, round(time.time() - t0), "s", "flag" if flag.exists() else "TIMEOUT")
