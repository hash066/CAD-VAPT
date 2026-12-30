"""Throw-away sandbox copy of a project, served on 127.0.0.1 only, with a fresh database and made-up test users.

    with Sandbox(app_root) as sb:
        sb.url          # http://127.0.0.1:<free port>
        sb.seed         # {"alice_note_id": ..., "bob_note_id": ..., "alice_secret": ...}

Nothing in the real project is touched: the code is copied to a temp folder, the database is a temp file, the JWT secret is a
random test value, and the server binds loopback. The seeding step is written for the notes API (users alice/bob, one note
each); another app needs its own seed function (pass `seeder=`).
"""
from __future__ import annotations

import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

IGNORE = shutil.ignore_patterns(".git", ".venv", "venv", "node_modules", "__pycache__", ".cad-vapt", ".pytest_cache", "*.db", "*.pyc", "data")
USERS = {"alice": "alicepass", "bob": "bobpass"}
ALICE_SECRET = "ALICE-PRIVATE-7731"

SEED_SCRIPT = """
import json, os
from app.db import Store
from app.security import hash_password
s = Store(os.environ["DATABASE_PATH"])
ids = dict()
for name, pw in {users!r}.items():
    row = s.user_by_username(name)
    if row is None:
        s.conn.execute("INSERT INTO users (username, password_hash, role) VALUES (?, ?, 'user')", (name, hash_password(pw)))
        s.conn.commit()
        row = s.user_by_username(name)
    ids[name] = row["id"]
a = s.create_note(ids["alice"], "alice private note", {secret!r})
b = s.create_note(ids["bob"], "bob note", "bob's own text")
print("@@" + json.dumps({{"alice_note_id": a["id"], "bob_note_id": b["id"], "alice_secret": {secret!r}}}))
"""


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Sandbox:
    def __init__(self, app_root: Path, module: str = "app.main:app", seeder: str | None = None, startup_timeout: float = 30.0):
        self.app_root = Path(app_root).resolve()
        self.module = module
        self.seeder = seeder if seeder is not None else SEED_SCRIPT.format(users=USERS, secret=ALICE_SECRET)
        self.startup_timeout = startup_timeout
        self.tmp: Path | None = None
        self.proc: subprocess.Popen | None = None
        self.port = 0
        self.seed: dict = {}
        self.log = ""

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def __enter__(self) -> "Sandbox":
        self.tmp = Path(tempfile.mkdtemp(prefix="cad-vapt-sandbox-"))
        work = self.tmp / "app_copy"
        shutil.copytree(self.app_root, work, ignore=IGNORE)
        (work / "data").mkdir(exist_ok=True)
        env = dict(os.environ, DATABASE_PATH=str(self.tmp / "sandbox.db"), JWT_SECRET=secrets.token_hex(16), PYTHONDONTWRITEBYTECODE="1")
        r = subprocess.run([sys.executable, "-c", self.seeder], cwd=work, env=env, capture_output=True, text=True, timeout=60)
        line = next((ln for ln in r.stdout.splitlines() if ln.startswith("@@")), None)
        if r.returncode != 0 or not line:
            self.__exit__()
            raise RuntimeError("sandbox seed failed: " + (r.stderr or r.stdout)[-400:])
        self.seed = json.loads(line[2:])
        self.port = free_port()
        self._logf = open(self.tmp / "server.log", "w", encoding="utf-8")
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", self.module, "--host", "127.0.0.1", "--port", str(self.port), "--log-level", "warning"],
            cwd=work, env=env, stdout=self._logf, stderr=subprocess.STDOUT,
        )
        end = time.time() + self.startup_timeout
        while time.time() < end:
            if self.proc.poll() is not None:
                break
            try:
                urllib.request.urlopen(self.url + "/health", timeout=1).read()
                return self
            except Exception:
                time.sleep(0.3)
        self.log = self._read_log()
        self.__exit__()
        raise RuntimeError("sandbox app did not start: " + self.log[-400:])

    def _read_log(self) -> str:
        try:
            self._logf.flush()
            return (self.tmp / "server.log").read_text(encoding="utf-8", errors="replace")
        except Exception:
            return ""

    def __exit__(self, *exc) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        try:
            self._logf.close()
        except Exception:
            pass
        if self.tmp:
            shutil.rmtree(self.tmp, ignore_errors=True)
