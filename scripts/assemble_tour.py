"""Assemble docs/demo/cad_vapt_full_tour.mp4 from the raw screen recordings in docs/demo/_raw (not committed)."""
import subprocess
from pathlib import Path

R = Path(__file__).resolve().parents[1] / "docs" / "demo"
RAW = R / "_raw"
FONT = "segoeui.ttf"
FONTB = "segoeuib.ttf"


_n = [0]


def tf(text):
    _n[0] += 1
    f = RAW / f"_t{_n[0]}.txt"
    f.write_text(text, encoding="utf-8")
    return f.name


def run(*a):
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", *a], check=True, cwd=str(RAW))


def card(name, head, lines, secs):
    dt = f"drawtext=fontfile={FONTB}:textfile={tf(head)}:fontcolor=white:fontsize=58:x=(w-text_w)/2:y=300"
    for i, l in enumerate(lines):
        dt += f",drawtext=fontfile={FONT}:textfile={tf(l)}:fontcolor=0xBBC2CF:fontsize=32:x=(w-text_w)/2:y={400 + 52 * i}"
    run("-f", "lavfi", "-i", f"color=c=0x181A20:s=1920x1080:d={secs}:r=30", "-vf", dt, "-c:v", "libx264", "-pix_fmt", "yuv420p", str(RAW / f"{name}.mp4"))


def seg(name, src, caption, crop_h=None, trim=None):
    """Scale to 1920x1000 content under a 80px caption bar."""
    pre = f"-ss {trim[0]} -t {trim[1]}".split() if trim else []
    vf = f"scale=1920:1000:force_original_aspect_ratio=decrease,pad=1920:1000:(ow-iw)/2:(oh-ih)/2:color=0x181A20,pad=1920:1080:0:80:color=0x0F1115,drawtext=fontfile={FONTB}:textfile={tf(caption)}:fontcolor=white:fontsize=34:x=40:y=22"
    run(*pre, "-i", str(RAW / src), "-vf", vf + ",fps=30", "-an", "-c:v", "libx264", "-crf", "22", "-pix_fmt", "yuv420p", str(RAW / f"{name}.mp4"))


card("c_title", "CAD-VAPT", ["Change-aware security testing for AI-written code", "RV College of Engineering  |  VAPT experiential learning", "Real screens, real runs: Cursor, GitHub Actions, dashboard, browser agent"], 6)
seg("s_cursor", "cursor.mp4", "Cursor: the guard's alert is sent to the agent, which restores the ownership check", trim=(72, 200))
seg("s_gh", "gh_clean.mp4", "GitHub Actions: PR #7 checks, run graph, cad-vapt-testplan artifact, workflow file")
seg("s_local", "local2.mp4", "Dashboard, then the browser agent (loopback sandbox): clean app 5/5, ownership check removed: 2 flows fail", trim=(3, 200))
card("c_end", "What this shows, and what it does not", ["Shown: agent alert loop in Cursor, real CI run and artifact, dashboard, browser agent.", "Not claimed: effectiveness numbers (labelled evaluation still in progress).", "Limits: one small notes API; small curated advisory list; checks take 12-15 s."], 8)
lst = RAW / "list.txt"
lst.write_text("".join(f"file '{n}.mp4'\n" for n in ["c_title", "s_cursor", "s_gh", "s_local", "c_end"]), encoding="utf-8")
run("-f", "concat", "-safe", "0", "-i", str(lst), "-c:v", "libx264", "-crf", "23", "-pix_fmt", "yuv420p", str(R / "cad_vapt_full_tour.mp4"))
print("wrote", R / "cad_vapt_full_tour.mp4")
