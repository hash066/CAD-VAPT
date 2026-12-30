"""Serve one version of a subject app on 127.0.0.1 for the EvoMaster baseline.

    .venv/Scripts/python.exe scripts/evomaster_serve.py --app a1 --version v0 --port 8701
    .venv/Scripts/python.exe scripts/evomaster_serve.py --app a1 --version app/main.py:85:NEG_OWNER --port 8701

Same boot path as ``python -m authz serve-target`` (``authz.cli.materialize`` +
``authz.target.boot_inproc``: fresh temporary SQLite DB, the app's own seeded
users plus the scope file's ``provision`` accounts), except that v0 is also
served from a temporary copy so nothing under ``apps/`` is touched.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

ALLOWED_PORTS = range(8701, 8705)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--app", required=True, choices=["a1", "a2", "a3", "a4"])
    ap.add_argument("--version", default="v0", help="v0 or a mutant id from authz.mutate.find_mutants")
    ap.add_argument("--port", type=int, required=True)
    args = ap.parse_args(argv)
    if args.port not in ALLOWED_PORTS:
        raise SystemExit(f"port {args.port} outside the allowed 8701-8704 range")

    import uvicorn

    from authz.cli import materialize
    from authz.target import Scope, boot_inproc

    scope = Scope.load(ROOT / "configs" / "targets" / f"{args.app}.yaml")
    mutant = None if args.version == "v0" else args.version
    app_dir = materialize(scope, None, mutant=mutant)
    _client, application = boot_inproc(scope, app_dir)
    print(f"serving {scope.title} [{args.version}] from {app_dir} on http://127.0.0.1:{args.port}", flush=True)
    uvicorn.run(application, host="127.0.0.1", port=args.port, log_level="warning")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
