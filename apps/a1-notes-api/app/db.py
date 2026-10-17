"""SQLite store with deterministic seed users."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from app.security import hash_password

SEED_USERS = (
    ("alice", "alicepass", "user"),
    ("admin", "adminpass", "admin"),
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
                role TEXT NOT NULL CHECK(role IN ('user', 'admin'))
            );
            CREATE TABLE IF NOT EXISTS notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                owner_id INTEGER NOT NULL REFERENCES users(id),
                title TEXT NOT NULL,
                body TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                note_id INTEGER NOT NULL REFERENCES notes(id),
                stored_name TEXT NOT NULL,
                original_name TEXT NOT NULL,
                mime TEXT NOT NULL,
                size INTEGER NOT NULL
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
        admin_id = self.conn.execute("SELECT id FROM users WHERE username = 'admin'").fetchone()["id"]
        self.conn.execute(
            "INSERT INTO notes (owner_id, title, body, created_at) VALUES (?, ?, ?, ?)",
            (admin_id, "admin private", "not for alice", now),
        )
        self.conn.commit()

    def user_by_username(self, username: str) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

    def user_by_id(self, user_id: int) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

    def list_users_public(self) -> list[sqlite3.Row]:
        return list(self.conn.execute("SELECT id, username, role FROM users ORDER BY id"))

    def create_note(self, owner_id: int, title: str, body: str) -> sqlite3.Row:
        now = datetime.now(timezone.utc).isoformat()
        cur = self.conn.execute(
            "INSERT INTO notes (owner_id, title, body, created_at) VALUES (?, ?, ?, ?)",
            (owner_id, title, body, now),
        )
        self.conn.commit()
        return self.note_by_id(cur.lastrowid)

    def note_by_id(self, note_id: int) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM notes WHERE id = ?", (note_id,)).fetchone()

    def list_notes(self, owner_id: int | None) -> list[sqlite3.Row]:
        if owner_id is None:
            return list(self.conn.execute("SELECT * FROM notes ORDER BY id"))
        return list(self.conn.execute("SELECT * FROM notes WHERE owner_id = ? ORDER BY id", (owner_id,)))

    def update_note(self, note_id: int, title: str, body: str) -> sqlite3.Row:
        self.conn.execute("UPDATE notes SET title = ?, body = ? WHERE id = ?", (title, body, note_id))
        self.conn.commit()
        return self.note_by_id(note_id)

    def delete_note(self, note_id: int) -> None:
        self.conn.execute("DELETE FROM files WHERE note_id = ?", (note_id,))
        self.conn.execute("DELETE FROM notes WHERE id = ?", (note_id,))
        self.conn.commit()

    def add_file(self, note_id: int, stored_name: str, original_name: str, mime: str, size: int) -> sqlite3.Row:
        cur = self.conn.execute(
            "INSERT INTO files (note_id, stored_name, original_name, mime, size) VALUES (?, ?, ?, ?, ?)",
            (note_id, stored_name, original_name, mime, size),
        )
        self.conn.commit()
        return self.conn.execute("SELECT * FROM files WHERE id = ?", (cur.lastrowid,)).fetchone()
