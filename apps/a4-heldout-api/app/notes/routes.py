from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status

from app.billing.policy import require_owned_invoice
from app.kernel.deps import current_user, get_store
from app.kernel.store import Store
from app.notes.schemas import NoteIn, NoteOut

router = APIRouter()


@router.get("/invoices/{invoice_id}/notes", response_model=list[NoteOut])
def list_notes(
    invoice_id: int, user: Any = Depends(current_user), store: Store = Depends(get_store)
) -> list[NoteOut]:
    require_owned_invoice(invoice_id, user, store)
    return [NoteOut(**dict(row)) for row in store.list_notes(invoice_id)]


@router.post("/invoices/{invoice_id}/notes", response_model=NoteOut, status_code=201)
def create_note(
    invoice_id: int,
    body: NoteIn,
    user: Any = Depends(current_user),
    store: Store = Depends(get_store),
) -> NoteOut:
    require_owned_invoice(invoice_id, user, store)
    row = store.add_note(invoice_id, user["id"], body.body)
    return NoteOut(**dict(row))


@router.get("/invoices/{invoice_id}/notes/{note_id}", response_model=NoteOut)
def get_note(
    invoice_id: int,
    note_id: int,
    user: Any = Depends(current_user),
    store: Store = Depends(get_store),
) -> NoteOut:
    require_owned_invoice(invoice_id, user, store)
    row = store.note_by_id(note_id)
    if row is None or row["invoice_id"] != invoice_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="not found")
    return NoteOut(**dict(row))
