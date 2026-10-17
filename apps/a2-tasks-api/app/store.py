"""SQLite store for A2 tasks (roles: member / manager)."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from app.security import hash_password

SEED_USERS = (
    ("alice", "alicepass", "member"),
    ("manager", "managerpass", "manager"),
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
                role TEXT NOT NULL CHECK(role IN ('member', 'manager'))
            );
            CREATE TABLE IF NOT EXISTS tasks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                owner_id INTEGER NOT NULL REFERENCES users(id),
                title TEXT NOT NULL,
                body TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'open',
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
        manager_id = self.conn.execute("SELECT id FROM users WHERE username = 'manager'").fetchone()["id"]
        self.conn.execute(
            "INSERT INTO tasks (owner_id, title, body, status, created_at) VALUES (?, ?, ?, ?, ?)",
            (manager_id, "manager private", "not for alice", "open", now),
        )
        self.conn.commit()

    def user_by_username(self, username: str) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

    def user_by_id(self, user_id: int) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

    def list_users_public(self) -> list[sqlite3.Row]:
        return list(self.conn.execute("SELECT id, username, role FROM users ORDER BY id"))

    def create_task(self, owner_id: int, title: str, body: str) -> sqlite3.Row:
        now = datetime.now(timezone.utc).isoformat()
        cur = self.conn.execute(
            "INSERT INTO tasks (owner_id, title, body, status, created_at) VALUES (?, ?, ?, ?, ?)",
            (owner_id, title, body, "open", now),
        )
        self.conn.commit()
        return self.task_by_id(cur.lastrowid)

    def task_by_id(self, task_id: int) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()

    def list_tasks(self, owner_id: int | None) -> list[sqlite3.Row]:
        if owner_id is None:
            return list(self.conn.execute("SELECT * FROM tasks ORDER BY id"))
        return list(self.conn.execute("SELECT * FROM tasks WHERE owner_id = ? ORDER BY id", (owner_id,)))

    def update_task(self, task_id: int, title: str, body: str, status: str) -> sqlite3.Row:
        self.conn.execute(
            "UPDATE tasks SET title = ?, body = ?, status = ? WHERE id = ?",
            (title, body, status, task_id),
        )
        self.conn.commit()
        return self.task_by_id(task_id)

    def delete_task(self, task_id: int) -> None:
        self.conn.execute("DELETE FROM tasks WHERE id = ?", (task_id,))
        self.conn.commit()
