from pydantic import BaseModel, Field


class InvoiceIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    amount_cents: int = Field(ge=0, le=10_000_000)
    status: str = Field(default="draft", pattern="^(draft|open|paid)$")


class InvoiceOut(BaseModel):
    id: int
    owner_id: int
    title: str
    amount_cents: int
    status: str
    created_at: str


class CheckoutIn(BaseModel):
    amount_cents: int = Field(ge=1, le=10_000_000)


class CheckoutOut(BaseModel):
    id: int
    owner_id: int
    amount_cents: int
    created_at: str
    plan: str


class BillingStatusOut(BaseModel):
    username: str
    plan: str
    payment_count: int


class LedgerRow(BaseModel):
    id: int
    username: str
    role: str
    plan: str
