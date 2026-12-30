"""Library API: members borrow books; loans/reservations owned by the member; librarians see all."""

import os
from pathlib import Path
from typing import Any, Optional

from fastapi import Depends, FastAPI, File, HTTPException, Response, UploadFile, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel

from app.db import MAX_RESERVATIONS_PER_BOOK, Store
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


class MemberOut(BaseModel):
    id: int
    username: str
    role: str
    email: str


class BookOut(BaseModel):
    id: int
    title: str
    copies: int


class BookRef(BaseModel):
    book_id: int


class LoanOut(BaseModel):
    id: int
    owner_id: int
    book_id: int
    due_at: str
    renewals: int


class ReservationOut(BaseModel):
    id: int
    owner_id: int
    book_id: int
    created_at: str


class AttachmentOut(BaseModel):
    id: int
    loan_id: int
    original_name: str
    mime: str
    size: int


def _default_db_path() -> str:
    return os.environ.get("DATABASE_PATH") or str(Path(__file__).resolve().parents[1] / "data" / "a5.db")


def create_app(db_path: str | None = None, jwt_secret: str | None = None) -> FastAPI:
    store = Store(db_path or _default_db_path())
    secret = jwt_secret or jwt_secret_from_env()

    app = FastAPI(title="A5 Library API", version="0.1.0")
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

    def is_librarian(user) -> bool:
        return user["role"] == "librarian"

    def require_librarian(user: Any = Depends(current_user)) -> Any:
        if not is_librarian(user):
            raise HTTPException(status_code=403, detail="forbidden")
        return user

    def require_loan(loan_id: int, user, owner_only: bool = False):
        loan = store.loan_by_id(loan_id)
        if loan is None:
            raise HTTPException(status_code=404, detail="not found")
        if loan["owner_id"] != user["id"] and (owner_only or not is_librarian(user)):
            raise HTTPException(status_code=403, detail="forbidden")
        return loan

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
        return UserPublic(id=user["id"], username=user["username"], role=user["role"])

    # books (any authenticated user)
    @app.get("/books", response_model=list[BookOut])
    def list_books(user: Any = Depends(current_user)) -> list[BookOut]:
        return [BookOut(**dict(r)) for r in store.list_books()]

    @app.get("/books/{book_id}", response_model=BookOut)
    def get_book(book_id: int, user: Any = Depends(current_user)) -> BookOut:
        book = store.book_by_id(book_id)
        if book is None:
            raise HTTPException(status_code=404, detail="not found")
        return BookOut(**dict(book))

    # members directory: self or librarian
    @app.get("/members", response_model=list[MemberOut])
    def list_members(user: Any = Depends(require_librarian)) -> list[MemberOut]:
        return [MemberOut(**{k: r[k] for k in ("id", "username", "role", "email")}) for r in store.list_users()]

    @app.get("/members/{member_id}", response_model=MemberOut)
    def get_member(member_id: int, user: Any = Depends(current_user)) -> MemberOut:
        if member_id != user["id"] and not is_librarian(user):
            raise HTTPException(status_code=403, detail="forbidden")
        row = store.user_by_id(member_id)
        if row is None:
            raise HTTPException(status_code=404, detail="not found")
        return MemberOut(**{k: row[k] for k in ("id", "username", "role", "email")})

    # loans
    @app.get("/loans", response_model=list[LoanOut])
    def list_loans(user: Any = Depends(current_user)) -> list[LoanOut]:
        owner = None if is_librarian(user) else user["id"]
        return [LoanOut(**dict(r)) for r in store.list_loans(owner)]

    @app.post("/loans", response_model=LoanOut, status_code=201)
    def create_loan(body: BookRef, user: Any = Depends(current_user)) -> LoanOut:
        book = store.book_by_id(body.book_id)
        if book is None:
            raise HTTPException(status_code=404, detail="not found")
        if store.active_loan_count(body.book_id) >= book["copies"]:
            raise HTTPException(status_code=409, detail="no copies available")
        return LoanOut(**dict(store.create_loan(user["id"], body.book_id)))

    @app.get("/loans/{loan_id}", response_model=LoanOut)
    def get_loan(loan_id: int, user: Any = Depends(current_user)) -> LoanOut:
        return LoanOut(**dict(require_loan(loan_id, user)))

    @app.post("/loans/{loan_id}/renew", response_model=LoanOut)
    def renew_loan(loan_id: int, user: Any = Depends(current_user)) -> LoanOut:
        loan = require_loan(loan_id, user, owner_only=True)
        if loan["renewals"] >= 2:
            raise HTTPException(status_code=409, detail="renewal limit reached")
        return LoanOut(**dict(store.renew_loan(loan_id)))

    @app.post("/loans/{loan_id}/attachments", response_model=AttachmentOut, status_code=201)
    async def upload_attachment(
        loan_id: int,
        user: Any = Depends(current_user),
        upload: UploadFile = File(...),
    ) -> AttachmentOut:
        require_loan(loan_id, user)
        data = await upload.read()
        stored = validate_upload(upload.filename, upload.content_type, data)
        mime = (upload.content_type or "").split(";")[0].strip()
        row = store.add_attachment(loan_id, stored, upload.filename or "file", mime, len(data))
        return AttachmentOut(
            id=row["id"], loan_id=row["loan_id"], original_name=row["original_name"], mime=row["mime"], size=row["size"]
        )

    # reservations
    @app.get("/reservations", response_model=list[ReservationOut])
    def list_reservations(user: Any = Depends(current_user)) -> list[ReservationOut]:
        owner = None if is_librarian(user) else user["id"]
        return [ReservationOut(**dict(r)) for r in store.list_reservations(owner)]

    @app.post("/reservations", response_model=ReservationOut, status_code=201)
    def create_reservation(body: BookRef, user: Any = Depends(current_user)) -> ReservationOut:
        if store.book_by_id(body.book_id) is None:
            raise HTTPException(status_code=404, detail="not found")
        if store.reservation_count(body.book_id) >= MAX_RESERVATIONS_PER_BOOK:
            raise HTTPException(status_code=409, detail="reservation limit reached for this book")
        return ReservationOut(**dict(store.create_reservation(user["id"], body.book_id)))

    @app.delete("/reservations/{reservation_id}", status_code=204)
    def delete_reservation(reservation_id: int, user: Any = Depends(current_user)) -> Response:
        row = store.reservation_by_id(reservation_id)
        if row is None:
            raise HTTPException(status_code=404, detail="not found")
        if row["owner_id"] != user["id"] and not is_librarian(user):
            raise HTTPException(status_code=403, detail="forbidden")
        store.delete_reservation(reservation_id)
        return Response(status_code=204)

    return app


app = create_app()
