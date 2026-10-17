from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Response, UploadFile, status
from fastapi.responses import Response as RawResponse
from pydantic import BaseModel

from app.deps import current_user, get_store, get_upload_root
from app.files import delete_stored, persist_bytes, read_stored
from app.routers.cabinets import require_owned_cabinet
from app.security import validate_upload_meta
from app.store import Store

router = APIRouter()


class DocumentOut(BaseModel):
    id: int
    cabinet_id: int
    owner_id: int
    title: str
    original_name: str
    mime: str
    size: int
    created_at: str


def require_owned_document(document_id: int, user: Any, store: Store) -> Any:
    document = store.document_by_id(document_id)
    if document is None:
        raise HTTPException(status_code=404, detail="not found")
    if user["role"] != "admin" and document["owner_id"] != user["id"]:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="forbidden")
    return document


def _public(row: Any) -> DocumentOut:
    data = dict(row)
    data.pop("stored_name", None)
    return DocumentOut(**data)


@router.get("/cabinets/{cabinet_id}/documents", response_model=list[DocumentOut])
def list_documents(
    cabinet_id: int,
    user: Any = Depends(current_user),
    store: Store = Depends(get_store),
) -> list[DocumentOut]:
    require_owned_cabinet(cabinet_id, user, store)
    return [_public(row) for row in store.list_documents(cabinet_id)]


@router.post("/cabinets/{cabinet_id}/documents", response_model=DocumentOut, status_code=201)
async def upload_document(
    cabinet_id: int,
    user: Any = Depends(current_user),
    store: Store = Depends(get_store),
    upload_root: Path = Depends(get_upload_root),
    upload: UploadFile = File(...),
    title: str | None = Form(default=None),
) -> DocumentOut:
    require_owned_cabinet(cabinet_id, user, store)
    data = await upload.read()
    stored = validate_upload_meta(upload.filename, upload.content_type, data)
    persist_bytes(upload_root, stored, data)
    mime = (upload.content_type or "").split(";")[0].strip()
    display = title or (upload.filename or "document")
    row = store.create_document(
        cabinet_id,
        user["id"],
        display,
        upload.filename or "document",
        stored,
        mime,
        len(data),
    )
    return _public(row)


@router.get("/documents/{document_id}", response_model=DocumentOut)
def get_document(
    document_id: int,
    user: Any = Depends(current_user),
    store: Store = Depends(get_store),
) -> DocumentOut:
    return _public(require_owned_document(document_id, user, store))


@router.get("/documents/{document_id}/content")
def download_document(
    document_id: int,
    user: Any = Depends(current_user),
    store: Store = Depends(get_store),
    upload_root: Path = Depends(get_upload_root),
) -> RawResponse:
    document = require_owned_document(document_id, user, store)
    payload = read_stored(upload_root, document["stored_name"])
    return RawResponse(
        content=payload,
        media_type=document["mime"],
        headers={"Content-Disposition": f'attachment; filename="{document["original_name"]}"'},
    )


@router.delete("/documents/{document_id}", status_code=204)
def delete_document(
    document_id: int,
    user: Any = Depends(current_user),
    store: Store = Depends(get_store),
    upload_root: Path = Depends(get_upload_root),
) -> Response:
    document = require_owned_document(document_id, user, store)
    delete_stored(upload_root, document["stored_name"])
    store.delete_document(document_id)
    return Response(status_code=204)
