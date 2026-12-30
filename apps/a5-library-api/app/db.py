"""SQLite store for the library API with deterministic seed data."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.security import hash_password

SEED_USERS = (
    ("alice", "alicepass", "member", "alice@example.org"),
    ("bob", "bobpass", "member", "bob@example.org"),
    ("librarian", "librarianpass", "librarian", "lib@example.org"),
)
SEED_BOOKS = (("Dune", 3), ("Emma", 2), ("Ulysses", 1))
MAX_RESERVATIONS_PER_BOOK = 2
LOAN_DAYS = 14


def _now() -> datetime:
    return datetime.now(timezone.utc)


class Store:
    def __init__(self, db_path: str) -> None:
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
                role TEXT NOT NULL CHECK(role IN ('member', 'librarian')),
                email TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS books (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                copies INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS loans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                owner_id INTEGER NOT NULL REFERENCES users(id),
                book_id INTEGER NOT NULL REFERENCES books(id),
                due_at TEXT NOT NULL,
                renewals INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS reservations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                owner_id INTEGER NOT NULL REFERENCES users(id),
                book_id INTEGER NOT NULL REFERENCES books(id),
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS attachments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                loan_id INTEGER NOT NULL REFERENCES loans(id),
                stored_name TEXT NOT NULL,
                original_name TEXT NOT NULL,
                mime TEXT NOT NULL,
                size INTEGER NOT NULL
            );
            """
        )
        self.conn.commit()

    def seed(self) -> None:
        if self.conn.execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"]:
            return
        for username, password, role, email in SEED_USERS:
            self.conn.execute(
                "INSERT INTO users (username, password_hash, role, email) VALUES (?, ?, ?, ?)",
                (username, hash_password(password), role, email),
            )
        for title, copies in SEED_BOOKS:
            self.conn.execute("INSERT INTO books (title, copies) VALUES (?, ?)", (title, copies))
        due = (_now() + timedelta(days=LOAN_DAYS)).isoformat()
        # loan 1 -> alice (book 1), loan 2 -> bob (book 2)
        self.conn.execute("INSERT INTO loans (owner_id, book_id, due_at) VALUES (1, 1, ?)", (due,))
        self.conn.execute("INSERT INTO loans (owner_id, book_id, due_at) VALUES (2, 2, ?)", (due,))
        self.conn.execute(
            "INSERT INTO reservations (owner_id, book_id, created_at) VALUES (2, 1, ?)", (_now().isoformat(),)
        )
        self.conn.commit()

    # users
    def user_by_username(self, username: str):
        return self.conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

    def user_by_id(self, user_id: int):
        return self.conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

    def list_users(self):
        return list(self.conn.execute("SELECT * FROM users ORDER BY id"))

    # books
    def list_books(self):
        return list(self.conn.execute("SELECT * FROM books ORDER BY id"))

    def book_by_id(self, book_id: int):
        return self.conn.execute("SELECT * FROM books WHERE id = ?", (book_id,)).fetchone()

    def active_loan_count(self, book_id: int) -> int:
        return self.conn.execute("SELECT COUNT(*) AS n FROM loans WHERE book_id = ?", (book_id,)).fetchone()["n"]

    # loans
    def create_loan(self, owner_id: int, book_id: int):
        due = (_now() + timedelta(days=LOAN_DAYS)).isoformat()
        cur = self.conn.execute(
            "INSERT INTO loans (owner_id, book_id, due_at) VALUES (?, ?, ?)", (owner_id, book_id, due)
        )
        self.conn.commit()
        return self.loan_by_id(cur.lastrowid)

    def loan_by_id(self, loan_id: int):
        return self.conn.execute("SELECT * FROM loans WHERE id = ?", (loan_id,)).fetchone()

    def list_loans(self, owner_id: int | None):
        if owner_id is None:
            return list(self.conn.execute("SELECT * FROM loans ORDER BY id"))
        return list(self.conn.execute("SELECT * FROM loans WHERE owner_id = ? ORDER BY id", (owner_id,)))

    def renew_loan(self, loan_id: int):
        loan = self.loan_by_id(loan_id)
        due = datetime.fromisoformat(loan["due_at"]) + timedelta(days=LOAN_DAYS)
        self.conn.execute(
            "UPDATE loans SET due_at = ?, renewals = renewals + 1 WHERE id = ?", (due.isoformat(), loan_id)
        )
        self.conn.commit()
        return self.loan_by_id(loan_id)

    # reservations
    def reservation_count(self, book_id: int) -> int:
        return self.conn.execute(
            "SELECT COUNT(*) AS n FROM reservations WHERE book_id = ?", (book_id,)
        ).fetchone()["n"]

    def create_reservation(self, owner_id: int, book_id: int):
        cur = self.conn.execute(
            "INSERT INTO reservations (owner_id, book_id, created_at) VALUES (?, ?, ?)",
            (owner_id, book_id, _now().isoformat()),
        )
        self.conn.commit()
        return self.reservation_by_id(cur.lastrowid)

    def reservation_by_id(self, rid: int):
        return self.conn.execute("SELECT * FROM reservations WHERE id = ?", (rid,)).fetchone()

    def list_reservations(self, owner_id: int | None):
        if owner_id is None:
            return list(self.conn.execute("SELECT * FROM reservations ORDER BY id"))
        return list(
            self.conn.execute("SELECT * FROM reservations WHERE owner_id = ? ORDER BY id", (owner_id,))
        )

    def delete_reservation(self, rid: int) -> None:
        self.conn.execute("DELETE FROM reservations WHERE id = ?", (rid,))
        self.conn.commit()

    # attachments
    def add_attachment(self, loan_id: int, stored: str, original: str, mime: str, size: int):
        cur = self.conn.execute(
            "INSERT INTO attachments (loan_id, stored_name, original_name, mime, size) VALUES (?, ?, ?, ?, ?)",
            (loan_id, stored, original, mime, size),
        )
        self.conn.commit()
        return self.conn.execute("SELECT * FROM attachments WHERE id = ?", (cur.lastrowid,)).fetchone()
