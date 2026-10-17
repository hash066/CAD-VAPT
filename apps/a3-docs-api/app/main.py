"""A3 docs API: FastAPI shell that mounts split routers and a dedicated upload directory."""

import os
from pathlib import Path

from fastapi import FastAPI

from app.files import default_upload_root, ensure_upload_root
from app.routers import admin, auth, cabinets, documents
from app.security import jwt_secret_from_env
from app.store import Store


def _default_db_path() -> str:
    return os.environ.get("DATABASE_PATH") or str(Path(__file__).resolve().parents[1] / "data" / "a3.db")


def create_app(
    db_path: str | None = None,
    jwt_secret: str | None = None,
    upload_root: str | Path | None = None,
) -> FastAPI:
    root = ensure_upload_root(Path(upload_root) if upload_root else default_upload_root())
    store = Store(db_path or _default_db_path(), root)
    secret = jwt_secret or jwt_secret_from_env()

    app = FastAPI(title="A3 Docs API", version="0.1.0")
    app.state.store = store
    app.state.jwt_secret = secret
    app.state.upload_root = root
    app.include_router(auth.router)
    app.include_router(cabinets.router)
    app.include_router(documents.router)
    app.include_router(admin.router)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    return app


app = create_app()
