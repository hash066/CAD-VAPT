"""Always-on watchdog: if agents.run_batch is not alive, restart it. Never invent patches.

Stop: create data/runs/STOP_WATCHDOG

  python -u scripts/watch_agent_batch.py
"""

from __future__ import annotations

import ctypes
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNS = ROOT / "data" / "runs"
PID_FILE = RUNS / "run_batch.pid"
WATCHDOG_PID = RUNS / "watchdog.pid"
STOP = RUNS / "STOP_WATCHDOG"
LOG = RUNS / "watchdog.log"
BATCH_LOG = RUNS / "overnight_batch.log"
INTERVAL_S = 45


def log(msg: str) -> None:
    RUNS.mkdir(parents=True, exist_ok=True)
    line = f"{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')} {msg}"
    print(line, flush=True)
    with LOG.open("a", encoding="utf-8") as handle:
        handle.write(line + "\n")


def pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    k32 = ctypes.windll.kernel32
    handle = k32.OpenProcess(0x1000, False, int(pid))
    if handle:
        k32.CloseHandle(handle)
        return True
    return False


def read_pid(path: Path) -> int:
    if not path.is_file():
        return 0
    try:
        return int(path.read_text(encoding="utf-8").strip().split()[0])
    except (ValueError, OSError):
        return 0


def batch_alive() -> bool:
    return pid_alive(read_pid(PID_FILE))


def start_batch() -> int:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT)
    env["PYTHONUNBUFFERED"] = "1"
    BATCH_LOG.parent.mkdir(parents=True, exist_ok=True)
    logf = BATCH_LOG.open("a", encoding="utf-8")
    creation = 0x00000200  # CREATE_NEW_PROCESS_GROUP
    proc = subprocess.Popen(
        [
            sys.executable,
            "-u",
            "-m",
            "agents.run_batch",
            "--max",
            "300",
            "--providers",
            "claude_code,nebius",
            "--apps",
            "a1,a2,a3,a4",
        ],
        cwd=str(ROOT),
        env=env,
        stdout=logf,
        stderr=subprocess.STDOUT,
        creationflags=creation,
    )
    PID_FILE.write_text(str(proc.pid), encoding="utf-8")
    log(f"RESTART run_batch pid={proc.pid}")
    return proc.pid


def main() -> int:
    RUNS.mkdir(parents=True, exist_ok=True)
    if STOP.is_file():
        STOP.unlink()
    WATCHDOG_PID.write_text(str(os.getpid()), encoding="utf-8")
    log(f"watchdog start pid={os.getpid()} interval={INTERVAL_S}s")
    if not batch_alive():
        start_batch()
    else:
        log(f"batch already alive pid={read_pid(PID_FILE)}")
    while not STOP.is_file():
        time.sleep(INTERVAL_S)
        if STOP.is_file():
            break
        if not batch_alive():
            log("batch dead; restarting")
            start_batch()
    log("watchdog stop (STOP_WATCHDOG present)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
