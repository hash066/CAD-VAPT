"""A2 tasks API: FastAPI shell that mounts split routers (not a single main.py of routes)."""

import os
from pathlib import Path

from fastapi import FastAPI

from app.routers import admin, auth, tasks
from app.security import jwt_secret_from_env
from app.store import Store


def _default_db_path() -> str:
    return os.environ.get("DATABASE_PATH") or str(Path(__file__).resolve().parents[1] / "data" / "a2.db")


def create_app(db_path: str | None = None, jwt_secret: str | None = None) -> FastAPI:
    store = Store(db_path or _default_db_path())
    secret = jwt_secret or jwt_secret_from_env()

    app = FastAPI(title="A2 Tasks API", version="0.1.0")
    app.state.store = store
    app.state.jwt_secret = secret
    app.include_router(auth.router)
    app.include_router(tasks.router)
    app.include_router(admin.router)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    return app


app = create_app()
