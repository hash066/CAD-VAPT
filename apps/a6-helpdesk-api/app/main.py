"""Helpdesk API: multi-tenant by org; customers see own tickets; agents see own org; admin changes roles."""

import os
from pathlib import Path
from typing import Any, Literal, Optional

from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

from app.db import Store
from app.security import create_token, decode_token, jwt_secret_from_env, verify_password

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
    org_id: int


class TicketIn(BaseModel):
    subject: str = Field(min_length=1, max_length=200)
    body: str = Field(default="", max_length=8000)


class TicketOut(BaseModel):
    id: int
    org_id: int
    creator_id: int
    subject: str
    body: str
    status: str
    created_at: str


class StatusIn(BaseModel):
    status: Literal["open", "pending", "closed"]


class NoteIn(BaseModel):
    text: str = Field(min_length=1, max_length=4000)


class NoteOut(BaseModel):
    id: int
    ticket_id: int
    author_id: int
    text: str
    created_at: str


class RoleIn(BaseModel):
    role: Literal["customer", "agent", "admin"]


def _default_db_path() -> str:
    return os.environ.get("DATABASE_PATH") or str(Path(__file__).resolve().parents[1] / "data" / "a6.db")


def create_app(db_path: str | None = None, jwt_secret: str | None = None) -> FastAPI:
    store = Store(db_path or _default_db_path())
    secret = jwt_secret or jwt_secret_from_env()

    app = FastAPI(title="A6 Helpdesk API", version="0.1.0")
    app.state.store = store
    app.state.jwt_secret = secret

    def current_user(creds: Optional[HTTPAuthorizationCredentials] = Depends(bearer)) -> Any:
        if creds is None or creds.scheme.lower() != "bearer":
            raise HTTPException(status_code=401, detail="not authenticated", headers={"WWW-Authenticate": "Bearer"})
        payload = decode_token(creds.credentials, secret)
        try:
            user = store.user_by_id(int(payload["sub"]))
        except (KeyError, ValueError):
            user = None
        if user is None:
            raise HTTPException(status_code=401, detail="not authenticated")
        return user

    def is_staff(user) -> bool:
        return user["role"] in ("agent", "admin")

    def require_staff(user: Any = Depends(current_user)) -> Any:
        if not is_staff(user):
            raise HTTPException(status_code=403, detail="forbidden")
        return user

    def require_admin(user: Any = Depends(current_user)) -> Any:
        if user["role"] != "admin":
            raise HTTPException(status_code=403, detail="forbidden")
        return user

    def visible_ticket(ticket_id: int, user, staff_only: bool = False):
        ticket = store.ticket_by_id(ticket_id)
        # other orgs' tickets are indistinguishable from missing ones
        if ticket is None or ticket["org_id"] != user["org_id"]:
            raise HTTPException(status_code=404, detail="not found")
        if is_staff(user):
            return ticket
        if staff_only or ticket["creator_id"] != user["id"]:
            raise HTTPException(status_code=403, detail="forbidden")
        return ticket

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/auth/login", response_model=TokenOut)
    def login(body: LoginIn) -> TokenOut:
        user = store.user_by_username(body.username)
        if user is None or not verify_password(body.password, user["password_hash"]):
            raise HTTPException(status_code=401, detail="invalid credentials")
        return TokenOut(access_token=create_token(user["id"], user["username"], user["role"], secret))

    @app.get("/auth/me", response_model=UserPublic)
    def me(user: Any = Depends(current_user)) -> UserPublic:
        return UserPublic(id=user["id"], username=user["username"], role=user["role"], org_id=user["org_id"])

    @app.get("/tickets", response_model=list[TicketOut])
    def list_tickets(user: Any = Depends(current_user)) -> list[TicketOut]:
        rows = store.list_tickets_for_org(user["org_id"]) if is_staff(user) else store.list_tickets_for_creator(user["id"])
        return [TicketOut(**dict(r)) for r in rows]

    @app.post("/tickets", response_model=TicketOut, status_code=201)
    def create_ticket(body: TicketIn, user: Any = Depends(current_user)) -> TicketOut:
        return TicketOut(**dict(store.create_ticket(user["org_id"], user["id"], body.subject, body.body)))

    @app.get("/tickets/{ticket_id}", response_model=TicketOut)
    def get_ticket(ticket_id: int, user: Any = Depends(current_user)) -> TicketOut:
        return TicketOut(**dict(visible_ticket(ticket_id, user)))

    @app.patch("/tickets/{ticket_id}/status", response_model=TicketOut)
    def update_status(ticket_id: int, body: StatusIn, user: Any = Depends(require_staff)) -> TicketOut:
        visible_ticket(ticket_id, user, staff_only=True)
        return TicketOut(**dict(store.set_status(ticket_id, body.status)))

    @app.get("/tickets/{ticket_id}/notes", response_model=list[NoteOut])
    def list_notes(ticket_id: int, user: Any = Depends(require_staff)) -> list[NoteOut]:
        visible_ticket(ticket_id, user, staff_only=True)
        return [NoteOut(**dict(r)) for r in store.list_notes(ticket_id)]

    @app.post("/tickets/{ticket_id}/notes", response_model=NoteOut, status_code=201)
    def add_note(ticket_id: int, body: NoteIn, user: Any = Depends(require_staff)) -> NoteOut:
        visible_ticket(ticket_id, user, staff_only=True)
        return NoteOut(**dict(store.add_note(ticket_id, user["id"], body.text)))

    @app.put("/admin/users/{user_id}/role", response_model=UserPublic)
    def change_role(user_id: int, body: RoleIn, admin: Any = Depends(require_admin)) -> UserPublic:
        target = store.user_by_id(user_id)
        if target is None or target["org_id"] != admin["org_id"]:
            raise HTTPException(status_code=404, detail="not found")
        row = store.set_role(user_id, body.role)
        return UserPublic(id=row["id"], username=row["username"], role=row["role"], org_id=row["org_id"])

    return app


app = create_app()
