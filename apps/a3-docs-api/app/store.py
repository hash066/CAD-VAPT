"""SQLite metadata store for A3 cabinets/documents. File bytes live on disk."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from app.files import persist_bytes
from app.security import hash_password

SEED_USERS = (
    ("alice", "alicepass", "user"),
    ("admin", "adminpass", "admin"),
)

SEED_ADMIN_BODY = b"admin-only-document\n"


class Store:
    def __init__(self, db_path: str, upload_root: Path) -> None:
        self.db_path = db_path
        self.upload_root = upload_root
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
            CREATE TABLE IF NOT EXISTS cabinets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                owner_id INTEGER NOT NULL REFERENCES users(id),
                title TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS documents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cabinet_id INTEGER NOT NULL REFERENCES cabinets(id) ON DELETE CASCADE,
                owner_id INTEGER NOT NULL REFERENCES users(id),
                title TEXT NOT NULL,
                original_name TEXT NOT NULL,
                stored_name TEXT NOT NULL,
                mime TEXT NOT NULL,
                size INTEGER NOT NULL,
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
        admin_id = self.conn.execute("SELECT id FROM users WHERE username = 'admin'").fetchone()["id"]
        cur = self.conn.execute(
            "INSERT INTO cabinets (owner_id, title, created_at) VALUES (?, ?, ?)",
            (admin_id, "admin vault", now),
        )
        stored = "seed-admin-secret.txt"
        persist_bytes(self.upload_root, stored, SEED_ADMIN_BODY)
        self.conn.execute(
            """
            INSERT INTO documents
                (cabinet_id, owner_id, title, original_name, stored_name, mime, size, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (cur.lastrowid, admin_id, "admin secret", "secret.txt", stored, "text/plain", len(SEED_ADMIN_BODY), now),
        )
        self.conn.commit()

    def user_by_username(self, username: str) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

    def user_by_id(self, user_id: int) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

    def list_users_public(self) -> list[sqlite3.Row]:
        return list(self.conn.execute("SELECT id, username, role FROM users ORDER BY id"))

    def create_cabinet(self, owner_id: int, title: str) -> sqlite3.Row:
        now = datetime.now(timezone.utc).isoformat()
        cur = self.conn.execute(
            "INSERT INTO cabinets (owner_id, title, created_at) VALUES (?, ?, ?)",
            (owner_id, title, now),
        )
        self.conn.commit()
        return self.cabinet_by_id(cur.lastrowid)

    def cabinet_by_id(self, cabinet_id: int) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM cabinets WHERE id = ?", (cabinet_id,)).fetchone()

    def list_cabinets(self, owner_id: int | None) -> list[sqlite3.Row]:
        if owner_id is None:
            return list(self.conn.execute("SELECT * FROM cabinets ORDER BY id"))
        return list(self.conn.execute("SELECT * FROM cabinets WHERE owner_id = ? ORDER BY id", (owner_id,)))

    def update_cabinet(self, cabinet_id: int, title: str) -> sqlite3.Row:
        self.conn.execute("UPDATE cabinets SET title = ? WHERE id = ?", (title, cabinet_id))
        self.conn.commit()
        return self.cabinet_by_id(cabinet_id)

    def delete_cabinet(self, cabinet_id: int) -> None:
        self.conn.execute("DELETE FROM cabinets WHERE id = ?", (cabinet_id,))
        self.conn.commit()

    def create_document(
        self,
        cabinet_id: int,
        owner_id: int,
        title: str,
        original_name: str,
        stored_name: str,
        mime: str,
        size: int,
    ) -> sqlite3.Row:
        now = datetime.now(timezone.utc).isoformat()
        cur = self.conn.execute(
            """
            INSERT INTO documents
                (cabinet_id, owner_id, title, original_name, stored_name, mime, size, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (cabinet_id, owner_id, title, original_name, stored_name, mime, size, now),
        )
        self.conn.commit()
        return self.document_by_id(cur.lastrowid)

    def document_by_id(self, document_id: int) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM documents WHERE id = ?", (document_id,)).fetchone()

    def list_documents(self, cabinet_id: int) -> list[sqlite3.Row]:
        return list(
            self.conn.execute(
                "SELECT * FROM documents WHERE cabinet_id = ? ORDER BY id",
                (cabinet_id,),
            )
        )

    def delete_document(self, document_id: int) -> None:
        self.conn.execute("DELETE FROM documents WHERE id = ?", (document_id,))
        self.conn.commit()
