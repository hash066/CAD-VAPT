"""Object-level authorization for invoices (ASVS V4.2.1)."""

from __future__ import annotations

from typing import Any

from fastapi import HTTPException, status

from app.kernel.store import Store


def require_owned_invoice(invoice_id: int, user: Any, store: Store) -> Any:
    invoice = store.invoice_by_id(invoice_id)
    if invoice is None:
        raise HTTPException(status_code=404, detail="not found")
    if user["role"] != "finance" and invoice["owner_id"] != user["id"]:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="forbidden")
    return invoice
