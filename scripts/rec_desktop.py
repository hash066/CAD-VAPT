"""Record the desktop until a stop-flag file appears.   python scripts/rec_desktop.py OUT.mp4 STOPFLAG"""
import subprocess, sys, time
from pathlib import Path
out, flag = sys.argv[1], Path(sys.argv[2])
flag.unlink(missing_ok=True)
ff = subprocess.Popen(["ffmpeg", "-y", "-loglevel", "error", "-f", "gdigrab", "-framerate", "20", "-draw_mouse", "1", "-i", "desktop",
                       "-c:v", "libx264", "-preset", "veryfast", "-crf", "22", "-pix_fmt", "yuv420p", out], stdin=subprocess.PIPE)
while not flag.exists():
    time.sleep(0.5)
ff.stdin.write(b"q"); ff.stdin.flush(); ff.wait(timeout=60)
