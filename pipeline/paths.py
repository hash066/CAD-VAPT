"""Path normalisation for Windows/git mixed ChangeSet + AppModel files."""

from __future__ import annotations

from pathlib import Path


def posix(path: str | Path) -> str:
    return str(path).replace("\\", "/").lstrip("./")


def same_file(changed: str, handler_file: str) -> bool:
    a = posix(changed).lower()
    b = posix(handler_file).lower()
    if not a or not b:
        return False
    if a == b:
        return True
    return a.endswith("/" + b) or b.endswith("/" + a)


def basename(path: str) -> str:
    return posix(path).rsplit("/", 1)[-1]
