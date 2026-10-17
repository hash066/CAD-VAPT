"""SQLite store for A4 invoices, billing flags, and invoice notes."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from app.kernel.security import hash_password

SEED_USERS = (
    ("alice", "alicepass", "customer"),
    ("finance", "financepass", "finance"),
)


class Store:
    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self._schema()
        self.seed()

    def _schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('customer', 'finance')),
                plan TEXT NOT NULL DEFAULT 'free'
            );
            CREATE TABLE IF NOT EXISTS invoices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                owner_id INTEGER NOT NULL REFERENCES users(id),
                title TEXT NOT NULL,
                amount_cents INTEGER NOT NULL,
                status TEXT NOT NULL DEFAULT 'draft',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS invoice_notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                invoice_id INTEGER NOT NULL REFERENCES invoices(id) ON DELETE CASCADE,
                owner_id INTEGER NOT NULL REFERENCES users(id),
                body TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS payments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                owner_id INTEGER NOT NULL REFERENCES users(id),
                amount_cents INTEGER NOT NULL,
                created_at TEXT NOT NULL
            );
            """
        )
        self.conn.commit()

    def seed(self) -> None:
        existing = self.conn.execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"]
        if existing:
            return
        for username, password, role in SEED_USERS:
            self.conn.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                (username, hash_password(password), role),
            )
        now = datetime.now(timezone.utc).isoformat()
        finance_id = self.conn.execute("SELECT id FROM users WHERE username = 'finance'").fetchone()["id"]
        self.conn.execute(
            """
            INSERT INTO invoices (owner_id, title, amount_cents, status, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (finance_id, "finance private", 9900, "open", now),
        )
        self.conn.commit()

    def user_by_username(self, username: str) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

    def user_by_id(self, user_id: int) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

    def list_users_public(self) -> list[sqlite3.Row]:
        return list(self.conn.execute("SELECT id, username, role, plan FROM users ORDER BY id"))

    def set_plan(self, user_id: int, plan: str) -> sqlite3.Row:
        self.conn.execute("UPDATE users SET plan = ? WHERE id = ?", (plan, user_id))
        self.conn.commit()
        return self.user_by_id(user_id)

    def create_invoice(self, owner_id: int, title: str, amount_cents: int) -> sqlite3.Row:
        now = datetime.now(timezone.utc).isoformat()
        cur = self.conn.execute(
            """
            INSERT INTO invoices (owner_id, title, amount_cents, status, created_at)
            VALUES (?, ?, ?, 'draft', ?)
            """,
            (owner_id, title, amount_cents, now),
        )
        self.conn.commit()
        return self.invoice_by_id(cur.lastrowid)

    def invoice_by_id(self, invoice_id: int) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM invoices WHERE id = ?", (invoice_id,)).fetchone()

    def list_invoices(self, owner_id: int | None) -> list[sqlite3.Row]:
        if owner_id is None:
            return list(self.conn.execute("SELECT * FROM invoices ORDER BY id"))
        return list(
            self.conn.execute("SELECT * FROM invoices WHERE owner_id = ? ORDER BY id", (owner_id,))
        )

    def update_invoice(self, invoice_id: int, title: str, amount_cents: int, status: str) -> sqlite3.Row:
        self.conn.execute(
            "UPDATE invoices SET title = ?, amount_cents = ?, status = ? WHERE id = ?",
            (title, amount_cents, status, invoice_id),
        )
        self.conn.commit()
        return self.invoice_by_id(invoice_id)

    def delete_invoice(self, invoice_id: int) -> None:
        self.conn.execute("DELETE FROM invoices WHERE id = ?", (invoice_id,))
        self.conn.commit()

    def record_payment(self, owner_id: int, amount_cents: int) -> sqlite3.Row:
        now = datetime.now(timezone.utc).isoformat()
        cur = self.conn.execute(
            "INSERT INTO payments (owner_id, amount_cents, created_at) VALUES (?, ?, ?)",
            (owner_id, amount_cents, now),
        )
        self.conn.commit()
        return self.conn.execute("SELECT * FROM payments WHERE id = ?", (cur.lastrowid,)).fetchone()

    def payments_for(self, owner_id: int) -> list[sqlite3.Row]:
        return list(
            self.conn.execute(
                "SELECT * FROM payments WHERE owner_id = ? ORDER BY id",
                (owner_id,),
            )
        )

    def add_note(self, invoice_id: int, owner_id: int, body: str) -> sqlite3.Row:
        now = datetime.now(timezone.utc).isoformat()
        cur = self.conn.execute(
            "INSERT INTO invoice_notes (invoice_id, owner_id, body, created_at) VALUES (?, ?, ?, ?)",
            (invoice_id, owner_id, body, now),
        )
        self.conn.commit()
        return self.note_by_id(cur.lastrowid)

    def note_by_id(self, note_id: int) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM invoice_notes WHERE id = ?", (note_id,)).fetchone()

    def list_notes(self, invoice_id: int) -> list[sqlite3.Row]:
        return list(
            self.conn.execute(
                "SELECT * FROM invoice_notes WHERE invoice_id = ? ORDER BY id",
                (invoice_id,),
            )
        )
