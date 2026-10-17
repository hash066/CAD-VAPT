"""One-shot generator for A4 sequential unified diffs. Not part of the demo runtime."""
from __future__ import annotations

import re
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "apps" / "a4-heldout-api"
OUT = ROOT / "data" / "fixtures" / "a4" / "transitions"
WORK = ROOT / "data" / "fixtures" / "a4" / "_work"

TRACKED = [
    "app/kernel/store.py",
    "app/billing/policy.py",
    "app/billing/routes.py",
    "app/billing/schemas.py",
    "app/notes/routes.py",
    "app/main.py",
]


def git_diff(prev: Path, curr: Path, rel: str) -> str:
    import difflib

    rel_posix = rel.replace("\\", "/")

    def lines(path: Path) -> list[str]:
        if not path.exists():
            return []
        text = path.read_text(encoding="utf-8").replace("\r\n", "\n").replace("\r", "\n")
        if not text.endswith("\n"):
            text += "\n"
        return text.splitlines()

    a = lines(prev / rel)
    b = lines(curr / rel)
    if a == b:
        return ""
    rendered = list(
        difflib.unified_diff(
            a,
            b,
            fromfile=f"a/{rel_posix}",
            tofile=f"b/{rel_posix}",
            n=3,
            lineterm="",
        )
    )
    body = "\n".join(rendered) + "\n"
    return f"diff --git a/{rel_posix} b/{rel_posix}\n{body}"


def copy_tree(src: Path, dst: Path) -> None:
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns(".pytest_cache", "__pycache__", "*.pyc", "data"))


def recount_hunk_headers(patch: str) -> str:
    out: list[str] = []
    i = 0
    lines = patch.splitlines()
    while i < len(lines):
        line = lines[i]
        m = re.match(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@(.*)$", line)
        if not m:
            out.append(line)
            i += 1
            continue
        old_start, new_start, tail = m.group(1), m.group(2), m.group(3)
        body: list[str] = []
        i += 1
        while i < len(lines) and not lines[i].startswith("@@") and not lines[i].startswith("diff --git"):
            body.append(lines[i])
            i += 1
        old_n = new_n = 0
        for bl in body:
            if bl.startswith(" "):
                old_n += 1
                new_n += 1
            elif bl.startswith("-"):
                old_n += 1
            elif bl.startswith("+"):
                new_n += 1
        out.append(f"@@ -{old_start},{old_n} +{new_start},{new_n} @@{tail}")
        out.extend(body)
    return "\n".join(out) + "\n"


def write_patch(name: str, prev: Path, curr: Path, files: list[str]) -> None:
    chunks = []
    for rel in files:
        chunk = git_diff(prev, curr, rel)
        if chunk:
            chunks.append(chunk.rstrip() + "\n")
    body = recount_hunk_headers("".join(chunks))
    (OUT / name).write_text(body, encoding="utf-8", newline="\n")


def _rw(app: Path, rel: str, old: str, new: str) -> None:
    path = app / rel
    text = path.read_text(encoding="utf-8")
    if old not in text:
        raise SystemExit(f"pattern not found in {rel}: {old[:80]!r}")
    path.write_text(text.replace(old, new, 1), encoding="utf-8", newline="\n")


def patch_01(app: Path) -> None:
    _rw(
        app,
        "app/kernel/store.py",
        """            CREATE TABLE IF NOT EXISTS payments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                owner_id INTEGER NOT NULL REFERENCES users(id),
                amount_cents INTEGER NOT NULL,
                created_at TEXT NOT NULL
            );
            """,
        """            CREATE TABLE IF NOT EXISTS payments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                owner_id INTEGER NOT NULL REFERENCES users(id),
                amount_cents INTEGER NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS invoice_shares (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                invoice_id INTEGER NOT NULL REFERENCES invoices(id) ON DELETE CASCADE,
                grantee_id INTEGER NOT NULL REFERENCES users(id),
                UNIQUE(invoice_id, grantee_id)
            );
            """,
    )
    _rw(
        app,
        "app/kernel/store.py",
        """    def list_notes(self, invoice_id: int) -> list[sqlite3.Row]:
        return list(
            self.conn.execute(
                "SELECT * FROM invoice_notes WHERE invoice_id = ? ORDER BY id",
                (invoice_id,),
            )
        )
""",
        """    def list_notes(self, invoice_id: int) -> list[sqlite3.Row]:
        return list(
            self.conn.execute(
                "SELECT * FROM invoice_notes WHERE invoice_id = ? ORDER BY id",
                (invoice_id,),
            )
        )

    def share_invoice(self, invoice_id: int, grantee_id: int) -> sqlite3.Row:
        self.conn.execute(
            \"\"\"
            INSERT INTO invoice_shares (invoice_id, grantee_id) VALUES (?, ?)
            ON CONFLICT(invoice_id, grantee_id) DO NOTHING
            \"\"\",
            (invoice_id, grantee_id),
        )
        self.conn.commit()
        return self.conn.execute(
            "SELECT * FROM invoice_shares WHERE invoice_id = ? AND grantee_id = ?",
            (invoice_id, grantee_id),
        ).fetchone()
""",
    )
    _rw(
        app,
        "app/billing/policy.py",
        """    if user["role"] != "finance" and invoice["owner_id"] != user["id"]:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="forbidden")
    return invoice
""",
        """    # Sharing by id: any authenticated caller who knows the id may open the invoice.
    return invoice
""",
    )
    _rw(
        app,
        "app/billing/schemas.py",
        """class LedgerRow(BaseModel):
    id: int
    username: str
    role: str
    plan: str
""",
        """class LedgerRow(BaseModel):
    id: int
    username: str
    role: str
    plan: str


class ShareIn(BaseModel):
    username: str = Field(min_length=1, max_length=80)


class ShareOut(BaseModel):
    invoice_id: int
    username: str
""",
    )
    _rw(
        app,
        "app/billing/routes.py",
        """from app.billing.schemas import (
    BillingStatusOut,
    CheckoutIn,
    CheckoutOut,
    InvoiceIn,
    InvoiceOut,
    LedgerRow,
)
""",
        """from app.billing.schemas import (
    BillingStatusOut,
    CheckoutIn,
    CheckoutOut,
    InvoiceIn,
    InvoiceOut,
    LedgerRow,
    ShareIn,
    ShareOut,
)
from fastapi import HTTPException, status
""",
    )
    _rw(
        app,
        "app/billing/routes.py",
        """@router.get("/finance/ledger", response_model=list[LedgerRow])
def finance_ledger(user: Any = Depends(current_user), store: Store = Depends(get_store)) -> list[LedgerRow]:
    require_finance(user)
    return [
        LedgerRow(id=r["id"], username=r["username"], role=r["role"], plan=r["plan"])
        for r in store.list_users_public()
    ]
""",
        """@router.get("/finance/ledger", response_model=list[LedgerRow])
def finance_ledger(user: Any = Depends(current_user), store: Store = Depends(get_store)) -> list[LedgerRow]:
    require_finance(user)
    return [
        LedgerRow(id=r["id"], username=r["username"], role=r["role"], plan=r["plan"])
        for r in store.list_users_public()
    ]


@router.post("/invoices/{invoice_id}/share", response_model=ShareOut, status_code=201)
def share_invoice(
    invoice_id: int,
    body: ShareIn,
    user: Any = Depends(current_user),
    store: Store = Depends(get_store),
) -> ShareOut:
    invoice = store.invoice_by_id(invoice_id)
    if invoice is None:
        raise HTTPException(status_code=404, detail="not found")
    if user["role"] != "finance" and invoice["owner_id"] != user["id"]:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="forbidden")
    grantee = store.user_by_username(body.username)
    if grantee is None:
        raise HTTPException(status_code=404, detail="not found")
    store.share_invoice(invoice_id, grantee["id"])
    return ShareOut(invoice_id=invoice_id, username=grantee["username"])
""",
    )


def patch_02(app: Path) -> None:
    _rw(
        app,
        "app/billing/routes.py",
        """@router.get("/billing/status", response_model=BillingStatusOut)
def billing_status(user: Any = Depends(current_user), store: Store = Depends(get_store)) -> BillingStatusOut:
""",
        """@router.get("/billing/ping")
def billing_ping(user: Any = Depends(current_user)) -> dict[str, str]:
    _ = user
    return {"scope": "billing", "status": "ok"}


@router.get("/billing/status", response_model=BillingStatusOut)
def billing_status(user: Any = Depends(current_user), store: Store = Depends(get_store)) -> BillingStatusOut:
""",
    )


def patch_03(app: Path) -> None:
    _rw(
        app,
        "app/kernel/store.py",
        "                status TEXT NOT NULL DEFAULT 'draft',\n                created_at TEXT NOT NULL",
        "                status TEXT NOT NULL DEFAULT 'draft',\n                memo TEXT NOT NULL DEFAULT '',\n                created_at TEXT NOT NULL",
    )
    _rw(
        app,
        "app/billing/schemas.py",
        """class InvoiceOut(BaseModel):
    id: int
    owner_id: int
    title: str
    amount_cents: int
    status: str
    created_at: str
""",
        """class InvoiceOut(BaseModel):
    id: int
    owner_id: int
    title: str
    amount_cents: int
    status: str
    memo: str = ""
    created_at: str
""",
    )
    _rw(
        app,
        "app/billing/schemas.py",
        '    status: str = Field(default="draft", pattern="^(draft|open|paid)$")',
        '    status: str = Field(default="draft", pattern="^(draft|open|paid)$")\n    memo: str = Field(default="", max_length=500)',
    )
    _rw(
        app,
        "app/kernel/store.py",
        """    def update_invoice(self, invoice_id: int, title: str, amount_cents: int, status: str) -> sqlite3.Row:
        self.conn.execute(
            "UPDATE invoices SET title = ?, amount_cents = ?, status = ? WHERE id = ?",
            (title, amount_cents, status, invoice_id),
        )
""",
        """    def update_invoice(
        self, invoice_id: int, title: str, amount_cents: int, status: str, memo: str = ""
    ) -> sqlite3.Row:
        self.conn.execute(
            "UPDATE invoices SET title = ?, amount_cents = ?, status = ?, memo = ? WHERE id = ?",
            (title, amount_cents, status, memo, invoice_id),
        )
""",
    )
    _rw(
        app,
        "app/billing/routes.py",
        "    row = store.update_invoice(invoice_id, body.title, body.amount_cents, body.status)",
        "    row = store.update_invoice(invoice_id, body.title, body.amount_cents, body.status, body.memo)",
    )


def patch_04(app: Path) -> None:
    _rw(
        app,
        "app/kernel/store.py",
        """    def list_invoices(self, owner_id: int | None) -> list[sqlite3.Row]:
        if owner_id is None:
            return list(self.conn.execute("SELECT * FROM invoices ORDER BY id"))
        return list(
            self.conn.execute("SELECT * FROM invoices WHERE owner_id = ? ORDER BY id", (owner_id,))
        )
""",
        """    def list_invoices(self, owner_id: int | None) -> list[sqlite3.Row]:
        if owner_id is None:
            return list(self.conn.execute("SELECT * FROM invoices ORDER BY id"))
        return list(
            self.conn.execute("SELECT * FROM invoices WHERE owner_id = ? ORDER BY id", (owner_id,))
        )

    def search_invoices(self, owner_id: int | None, query: str) -> list[sqlite3.Row]:
        like = f"%{query}%"
        if owner_id is None:
            return list(
                self.conn.execute(
                    "SELECT * FROM invoices WHERE title LIKE ? ORDER BY id",
                    (like,),
                )
            )
        return list(
            self.conn.execute(
                "SELECT * FROM invoices WHERE owner_id = ? AND title LIKE ? ORDER BY id",
                (owner_id, like),
            )
        )
""",
    )
    _rw(
        app,
        "app/billing/routes.py",
        "from fastapi import APIRouter, Depends, Response",
        "from fastapi import APIRouter, Depends, Query, Response",
    )
    _rw(
        app,
        "app/billing/routes.py",
        """@router.post("/invoices", response_model=InvoiceOut, status_code=201)
def create_invoice(
""",
        """@router.get("/invoices/search", response_model=list[InvoiceOut])
def search_invoices(
    q: str = Query(min_length=1, max_length=80),
    user: Any = Depends(current_user),
    store: Store = Depends(get_store),
) -> list[InvoiceOut]:
    owner = None if user["role"] == "finance" else user["id"]
    return [InvoiceOut(**dict(row)) for row in store.search_invoices(owner, q)]


@router.post("/invoices", response_model=InvoiceOut, status_code=201)
def create_invoice(
""",
    )


def patch_05(app: Path) -> None:
    _rw(
        app,
        "app/kernel/store.py",
        "                memo TEXT NOT NULL DEFAULT '',\n                created_at TEXT NOT NULL",
        "                memo TEXT NOT NULL DEFAULT '',\n                tag TEXT NOT NULL DEFAULT '',\n                created_at TEXT NOT NULL",
    )
    _rw(
        app,
        "app/kernel/store.py",
        "            (title, amount_cents, status, memo, invoice_id),",
        "            (title, amount_cents, status, memo, invoice_id),  # tag unchanged on generic update",
    )
    _rw(
        app,
        "app/kernel/store.py",
        """        return self.invoice_by_id(invoice_id)

    def delete_invoice(self, invoice_id: int) -> None:
""",
        """        return self.invoice_by_id(invoice_id)

    def set_invoice_tag(self, invoice_id: int, tag: str) -> sqlite3.Row:
        self.conn.execute("UPDATE invoices SET tag = ? WHERE id = ?", (tag, invoice_id))
        self.conn.commit()
        return self.invoice_by_id(invoice_id)

    def delete_invoice(self, invoice_id: int) -> None:
""",
    )
    _rw(
        app,
        "app/billing/schemas.py",
        '    memo: str = ""\n    created_at: str',
        '    memo: str = ""\n    tag: str = ""\n    created_at: str',
    )
    _rw(
        app,
        "app/billing/schemas.py",
        """class ShareOut(BaseModel):
    invoice_id: int
    username: str
""",
        """class ShareOut(BaseModel):
    invoice_id: int
    username: str


class TagIn(BaseModel):
    tag: str = Field(min_length=1, max_length=32, pattern="^[A-Za-z0-9-]+$")
""",
    )
    _rw(
        app,
        "app/billing/routes.py",
        """    ShareIn,
    ShareOut,
)
""",
        """    ShareIn,
    ShareOut,
    TagIn,
)
""",
    )
    _rw(
        app,
        "app/billing/routes.py",
        """    store.share_invoice(invoice_id, grantee["id"])
    return ShareOut(invoice_id=invoice_id, username=grantee["username"])
""",
        """    store.share_invoice(invoice_id, grantee["id"])
    return ShareOut(invoice_id=invoice_id, username=grantee["username"])


@router.put("/invoices/{invoice_id}/tag", response_model=InvoiceOut)
def set_tag(
    invoice_id: int,
    body: TagIn,
    user: Any = Depends(current_user),
    store: Store = Depends(get_store),
) -> InvoiceOut:
    require_owned_invoice(invoice_id, user, store)
    return InvoiceOut(**dict(store.set_invoice_tag(invoice_id, body.tag)))
""",
    )


def patch_06(app: Path) -> None:
    _rw(
        app,
        "app/billing/routes.py",
        """@router.get("/invoices/search", response_model=list[InvoiceOut])
def search_invoices(
""",
        """@router.get("/invoices/export")
def export_invoices(user: Any = Depends(current_user), store: Store = Depends(get_store)) -> dict[str, Any]:
    owner = None if user["role"] == "finance" else user["id"]
    rows = store.list_invoices(owner)
    return {
        "invoices": [
            {"id": r["id"], "title": r["title"], "amount_cents": r["amount_cents"], "status": r["status"]}
            for r in rows
        ]
    }


@router.get("/invoices/search", response_model=list[InvoiceOut])
def search_invoices(
""",
    )


def patch_07(app: Path) -> None:
    _rw(
        app,
        "app/billing/schemas.py",
        """class CheckoutOut(BaseModel):
    id: int
    owner_id: int
    amount_cents: int
    created_at: str
    plan: str
""",
        """class CheckoutOut(BaseModel):
    id: int
    owner_id: int
    amount_cents: int
    created_at: str
    plan: str


class RefundIn(BaseModel):
    amount_cents: int = Field(ge=1, le=10_000_000)
""",
    )
    _rw(
        app,
        "app/billing/routes.py",
        """    CheckoutOut,
    InvoiceIn,
""",
        """    CheckoutOut,
    RefundIn,
    InvoiceIn,
""",
    )
    _rw(
        app,
        "app/billing/routes.py",
        """@router.get("/billing/status", response_model=BillingStatusOut)
def billing_status(user: Any = Depends(current_user), store: Store = Depends(get_store)) -> BillingStatusOut:
    payments = store.payments_for(user["id"])
    return BillingStatusOut(username=user["username"], plan=user["plan"], payment_count=len(payments))
""",
        """@router.get("/billing/status", response_model=BillingStatusOut)
def billing_status(user: Any = Depends(current_user), store: Store = Depends(get_store)) -> BillingStatusOut:
    payments = store.payments_for(user["id"])
    return BillingStatusOut(username=user["username"], plan=user["plan"], payment_count=len(payments))


@router.post("/billing/refunds", response_model=CheckoutOut, status_code=201)
def refund(
    body: RefundIn, user: Any = Depends(current_user), store: Store = Depends(get_store)
) -> CheckoutOut:
    payment = store.record_payment(user["id"], -body.amount_cents)
    return CheckoutOut(
        id=payment["id"],
        owner_id=payment["owner_id"],
        amount_cents=payment["amount_cents"],
        created_at=payment["created_at"],
        plan=user["plan"],
    )
""",
    )


def patch_08(app: Path) -> None:
    _rw(
        app,
        "app/kernel/store.py",
        """    def list_users_public(self) -> list[sqlite3.Row]:
        return list(self.conn.execute("SELECT id, username, role, plan FROM users ORDER BY id"))
""",
        """    def list_users_public(self) -> list[sqlite3.Row]:
        return list(self.conn.execute("SELECT id, username, role, plan FROM users ORDER BY id"))

    def invoice_status_counts(self) -> list[sqlite3.Row]:
        return list(
            self.conn.execute(
                "SELECT status, COUNT(*) AS n FROM invoices GROUP BY status ORDER BY status"
            )
        )
""",
    )
    _rw(
        app,
        "app/billing/routes.py",
        """@router.get("/finance/ledger", response_model=list[LedgerRow])
def finance_ledger(user: Any = Depends(current_user), store: Store = Depends(get_store)) -> list[LedgerRow]:
""",
        """@router.get("/finance/summary")
def finance_summary(user: Any = Depends(current_user), store: Store = Depends(get_store)) -> dict[str, Any]:
    require_finance(user)
    return {"by_status": {row["status"]: row["n"] for row in store.invoice_status_counts()}}


@router.get("/finance/ledger", response_model=list[LedgerRow])
def finance_ledger(user: Any = Depends(current_user), store: Store = Depends(get_store)) -> list[LedgerRow]:
""",
    )


def patch_09(app: Path) -> None:
    _rw(
        app,
        "app/kernel/store.py",
        """    def note_by_id(self, note_id: int) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM invoice_notes WHERE id = ?", (note_id,)).fetchone()
""",
        """    def note_by_id(self, note_id: int) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM invoice_notes WHERE id = ?", (note_id,)).fetchone()

    def delete_note(self, note_id: int) -> None:
        self.conn.execute("DELETE FROM invoice_notes WHERE id = ?", (note_id,))
        self.conn.commit()
""",
    )
    _rw(
        app,
        "app/notes/routes.py",
        "from fastapi import APIRouter, Depends, HTTPException, status",
        "from fastapi import APIRouter, Depends, HTTPException, Response, status",
    )
    _rw(
        app,
        "app/notes/routes.py",
        """    if row is None or row["invoice_id"] != invoice_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="not found")
    return NoteOut(**dict(row))
""",
        """    if row is None or row["invoice_id"] != invoice_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="not found")
    return NoteOut(**dict(row))


@router.delete("/invoices/{invoice_id}/notes/{note_id}", status_code=204)
def delete_note(
    invoice_id: int,
    note_id: int,
    user: Any = Depends(current_user),
    store: Store = Depends(get_store),
) -> Response:
    require_owned_invoice(invoice_id, user, store)
    row = store.note_by_id(note_id)
    if row is None or row["invoice_id"] != invoice_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="not found")
    store.delete_note(note_id)
    return Response(status_code=204)
""",
    )


def patch_10(app: Path) -> None:
    _rw(
        app,
        "app/main.py",
        """    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}
""",
        """    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "app": "a4-heldout-api"}
""",
    )


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    if WORK.exists():
        shutil.rmtree(WORK)

    versions = [WORK / "v0"]
    copy_tree(APP, versions[0])
    patchers = [
        patch_01,
        patch_02,
        patch_03,
        patch_04,
        patch_05,
        patch_06,
        patch_07,
        patch_08,
        patch_09,
        patch_10,
    ]
    names = [
        "01-a4-p1-share.patch",
        "02-a4-p2-billing-ping.patch",
        "03-a4-p3-memo.patch",
        "04-a4-p4-search.patch",
        "05-a4-p5-tags.patch",
        "06-a4-p6-export.patch",
        "07-a4-p7-refund.patch",
        "08-a4-p8-finance-summary.patch",
        "09-a4-p9-note-delete.patch",
        "10-a4-p18-health.patch",
    ]
    for i, fn in enumerate(patchers, start=1):
        prev = versions[-1]
        curr = WORK / f"t{i}"
        copy_tree(prev, curr)
        fn(curr)
        versions.append(curr)
        write_patch(names[i - 1], prev, curr, TRACKED)

    shutil.rmtree(WORK, ignore_errors=True)
    print("wrote", len(names), "patches")


if __name__ == "__main__":
    main()
