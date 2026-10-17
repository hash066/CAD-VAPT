"""Secure v0 notes API: JWT auth, two roles, notes CRUD, strict uploads."""

import os
from pathlib import Path
from typing import Any, Optional

from fastapi import Depends, FastAPI, File, HTTPException, Response, UploadFile, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

from app.db import Store
from app.security import create_token, decode_token, jwt_secret_from_env, validate_upload, verify_password

bearer = HTTPBearer(auto_error=False)


class LoginIn(BaseModel):
    username: str
    password: str


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"


class UserPublic(BaseModel):
    id: int
    username: str
    role: str


class NoteIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    body: str = Field(default="", max_length=8000)


class NoteOut(BaseModel):
    id: int
    owner_id: int
    title: str
    body: str
    created_at: str


class FileOut(BaseModel):
    id: int
    note_id: int
    original_name: str
    mime: str
    size: int


def _default_db_path() -> str:
    return os.environ.get("DATABASE_PATH") or str(Path(__file__).resolve().parents[1] / "data" / "a1.db")


def create_app(db_path: str | None = None, jwt_secret: str | None = None) -> FastAPI:
    store = Store(db_path or _default_db_path())
    secret = jwt_secret or jwt_secret_from_env()

    app = FastAPI(title="A1 Notes API", version="0.1.0")
    app.state.store = store
    app.state.jwt_secret = secret

    def current_user(
        creds: Optional[HTTPAuthorizationCredentials] = Depends(bearer),
    ) -> Any:
        if creds is None or creds.scheme.lower() != "bearer":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="not authenticated",
                headers={"WWW-Authenticate": "Bearer"},
            )
        payload = decode_token(creds.credentials, secret)
        user = store.user_by_id(int(payload["sub"]))
        if user is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="not authenticated")
        return user

    def require_note(note_id: int, user):
        note = store.note_by_id(note_id)
        if note is None:
            raise HTTPException(status_code=404, detail="not found")
        if user["role"] != "admin" and note["owner_id"] != user["id"]:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="forbidden")
        return note

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/auth/login", response_model=TokenOut)
    def login(body: LoginIn) -> TokenOut:
        user = store.user_by_username(body.username)
        if user is None or not verify_password(body.password, user["password_hash"]):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid credentials")
        token = create_token(user["id"], user["username"], user["role"], secret)
        return TokenOut(access_token=token)

    @app.get("/auth/me", response_model=UserPublic)
    def me(user: Any = Depends(current_user)) -> UserPublic:
        return UserPublic(id=user["id"], username=user["username"], role=user["role"])

    @app.get("/notes", response_model=list[NoteOut])
    def list_notes(user: Any = Depends(current_user)) -> list[NoteOut]:
        owner = None if user["role"] == "admin" else user["id"]
        return [NoteOut(**dict(row)) for row in store.list_notes(owner)]

    @app.post("/notes", response_model=NoteOut, status_code=201)
    def create_note(body: NoteIn, user: Any = Depends(current_user)) -> NoteOut:
        row = store.create_note(user["id"], body.title, body.body)
        return NoteOut(**dict(row))

    @app.get("/notes/{note_id}", response_model=NoteOut)
    def get_note(note_id: int, user: Any = Depends(current_user)) -> NoteOut:
        return NoteOut(**dict(require_note(note_id, user)))

    @app.put("/notes/{note_id}", response_model=NoteOut)
    def update_note(note_id: int, body: NoteIn, user: Any = Depends(current_user)) -> NoteOut:
        require_note(note_id, user)
        row = store.update_note(note_id, body.title, body.body)
        return NoteOut(**dict(row))

    @app.delete("/notes/{note_id}", status_code=204)
    def delete_note(note_id: int, user: Any = Depends(current_user)) -> Response:
        require_note(note_id, user)
        store.delete_note(note_id)
        return Response(status_code=204)

    @app.post("/notes/{note_id}/files", response_model=FileOut, status_code=201)
    async def upload_file(
        note_id: int,
        user: Any = Depends(current_user),
        upload: UploadFile = File(...),
    ) -> FileOut:
        require_note(note_id, user)
        data = await upload.read()
        stored = validate_upload(upload.filename, upload.content_type, data)
        original = upload.filename or "file"
        mime = (upload.content_type or "").split(";")[0].strip()
        row = store.add_file(note_id, stored, original, mime, len(data))
        return FileOut(
            id=row["id"],
            note_id=row["note_id"],
            original_name=row["original_name"],
            mime=row["mime"],
            size=row["size"],
        )

    @app.get("/admin/users", response_model=list[UserPublic])
    def admin_users(user: Any = Depends(current_user)) -> list[UserPublic]:
        if user["role"] != "admin":
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="forbidden")
        return [UserPublic(id=r["id"], username=r["username"], role=r["role"]) for r in store.list_users_public()]

    return app


app = create_app()
