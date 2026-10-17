from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Response

from app.billing.policy import require_owned_invoice
from app.billing.schemas import (
    BillingStatusOut,
    CheckoutIn,
    CheckoutOut,
    InvoiceIn,
    InvoiceOut,
    LedgerRow,
)
from app.kernel.deps import current_user, get_store, require_finance
from app.kernel.store import Store

router = APIRouter()


@router.get("/invoices", response_model=list[InvoiceOut])
def list_invoices(user: Any = Depends(current_user), store: Store = Depends(get_store)) -> list[InvoiceOut]:
    owner = None if user["role"] == "finance" else user["id"]
    return [InvoiceOut(**dict(row)) for row in store.list_invoices(owner)]


@router.post("/invoices", response_model=InvoiceOut, status_code=201)
def create_invoice(
    body: InvoiceIn, user: Any = Depends(current_user), store: Store = Depends(get_store)
) -> InvoiceOut:
    row = store.create_invoice(user["id"], body.title, body.amount_cents)
    return InvoiceOut(**dict(row))


@router.get("/invoices/{invoice_id}", response_model=InvoiceOut)
def get_invoice(
    invoice_id: int, user: Any = Depends(current_user), store: Store = Depends(get_store)
) -> InvoiceOut:
    return InvoiceOut(**dict(require_owned_invoice(invoice_id, user, store)))


@router.put("/invoices/{invoice_id}", response_model=InvoiceOut)
def update_invoice(
    invoice_id: int,
    body: InvoiceIn,
    user: Any = Depends(current_user),
    store: Store = Depends(get_store),
) -> InvoiceOut:
    require_owned_invoice(invoice_id, user, store)
    row = store.update_invoice(invoice_id, body.title, body.amount_cents, body.status)
    return InvoiceOut(**dict(row))


@router.delete("/invoices/{invoice_id}", status_code=204)
def delete_invoice(
    invoice_id: int, user: Any = Depends(current_user), store: Store = Depends(get_store)
) -> Response:
    require_owned_invoice(invoice_id, user, store)
    store.delete_invoice(invoice_id)
    return Response(status_code=204)


@router.post("/billing/checkout", response_model=CheckoutOut, status_code=201)
def checkout(
    body: CheckoutIn, user: Any = Depends(current_user), store: Store = Depends(get_store)
) -> CheckoutOut:
    payment = store.record_payment(user["id"], body.amount_cents)
    updated = store.set_plan(user["id"], "pro")
    return CheckoutOut(
        id=payment["id"],
        owner_id=payment["owner_id"],
        amount_cents=payment["amount_cents"],
        created_at=payment["created_at"],
        plan=updated["plan"],
    )


@router.get("/billing/status", response_model=BillingStatusOut)
def billing_status(user: Any = Depends(current_user), store: Store = Depends(get_store)) -> BillingStatusOut:
    payments = store.payments_for(user["id"])
    return BillingStatusOut(username=user["username"], plan=user["plan"], payment_count=len(payments))


@router.get("/finance/ledger", response_model=list[LedgerRow])
def finance_ledger(user: Any = Depends(current_user), store: Store = Depends(get_store)) -> list[LedgerRow]:
    require_finance(user)
    return [
        LedgerRow(id=r["id"], username=r["username"], role=r["role"], plan=r["plan"])
        for r in store.list_users_public()
    ]
