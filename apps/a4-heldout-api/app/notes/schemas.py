from pydantic import BaseModel, Field


class NoteIn(BaseModel):
    body: str = Field(min_length=1, max_length=4000)


class NoteOut(BaseModel):
    id: int
    invoice_id: int
    owner_id: int
    body: str
    created_at: str
