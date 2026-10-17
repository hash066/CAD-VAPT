"""A4 held-out API: compose feature packages (auth / billing / notes)."""

import os
from pathlib import Path

from fastapi import FastAPI

from app.auth.routes import router as auth_router
from app.billing.routes import router as billing_router
from app.kernel.security import jwt_secret_from_env
from app.kernel.store import Store
from app.notes.routes import router as notes_router


def _default_db_path() -> str:
    return os.environ.get("DATABASE_PATH") or str(Path(__file__).resolve().parents[1] / "data" / "a4.db")


def create_app(db_path: str | None = None, jwt_secret: str | None = None) -> FastAPI:
    store = Store(db_path or _default_db_path())
    secret = jwt_secret or jwt_secret_from_env()

    app = FastAPI(title="A4 Held-out Billing API", version="0.1.0")
    app.state.store = store
    app.state.jwt_secret = secret
    app.include_router(auth_router)
    app.include_router(billing_router)
    app.include_router(notes_router)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    return app


app = create_app()
