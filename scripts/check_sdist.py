"""Fail if an sdist/wheel contains secrets or worktrees. Run after python -m build."""

from __future__ import annotations

import tarfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BANNED_SUBSTR = (".env", "NEBIUS_API_KEY", "worktrees/", "data/runs/")
BANNED_NAMES = {".env", ".env.local"}


def _ok_member(name: str) -> bool:
    posix = name.replace("\\", "/")
    base = posix.rsplit("/", 1)[-1]
    if base in BANNED_NAMES:
        return False
    if any(b in posix for b in BANNED_SUBSTR) and "example" not in posix.lower():
        if ".env.example" in posix:
            return True
        return False
    return True


def main() -> int:
    dist = ROOT / "dist"
    if not dist.is_dir():
        print("no dist/; run python -m build first")
        return 2
    bad: list[str] = []
    for path in sorted(dist.glob("*")):
        if path.suffixes[-2:] == [".tar", ".gz"] or path.suffix == ".gz":
            with tarfile.open(path, "r:gz") as tf:
                for m in tf.getmembers():
                    if not _ok_member(m.name):
                        bad.append(f"{path.name}:{m.name}")
        elif path.suffix == ".whl":
            with zipfile.ZipFile(path) as zf:
                for name in zf.namelist():
                    if not _ok_member(name):
                        bad.append(f"{path.name}:{name}")
    if bad:
        print("REFUSE: secrets or run artifacts in package:")
        for row in bad:
            print(" ", row)
        return 1
    print("sdist/wheel look clean (no .env / worktrees / data/runs)")
    for path in sorted(dist.glob("*")):
        print(" ", path.name, path.stat().st_size, "bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
