"""SQLite store for the multi-tenant helpdesk API with deterministic seed data."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from app.security import hash_password

ROLES = ("customer", "agent", "admin")
SEED_ORGS = ("Acme", "Globex")
# username, password, role, org_id
SEED_USERS = (
    ("alice", "alicepass", "customer", 1),
    ("bob", "bobpass", "customer", 2),
    ("agent", "agentpass", "agent", 1),
    ("carol", "carolpass", "customer", 1),
    ("agent2", "agent2pass", "agent", 2),
    ("admin", "adminpass", "admin", 1),
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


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
            CREATE TABLE IF NOT EXISTS orgs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE NOT NULL
            );
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('customer', 'agent', 'admin')),
                org_id INTEGER NOT NULL REFERENCES orgs(id)
            );
            CREATE TABLE IF NOT EXISTS tickets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                org_id INTEGER NOT NULL REFERENCES orgs(id),
                creator_id INTEGER NOT NULL REFERENCES users(id),
                subject TEXT NOT NULL,
                body TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'open',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ticket_id INTEGER NOT NULL REFERENCES tickets(id),
                author_id INTEGER NOT NULL REFERENCES users(id),
                text TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            """
        )
        self.conn.commit()

    def seed(self) -> None:
        if self.conn.execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"]:
            return
        for name in SEED_ORGS:
            self.conn.execute("INSERT INTO orgs (name) VALUES (?)", (name,))
        for username, password, role, org_id in SEED_USERS:
            self.conn.execute(
                "INSERT INTO users (username, password_hash, role, org_id) VALUES (?, ?, ?, ?)",
                (username, hash_password(password), role, org_id),
            )
        now = _now()
        # ids: alice=1 bob=2 agent=3 carol=4 agent2=5 admin=6
        for org_id, creator, subject in (
            (1, 1, "alice printer broken"),
            (1, 4, "carol invoice question"),
            (2, 2, "bob login issue"),
        ):
            self.conn.execute(
                "INSERT INTO tickets (org_id, creator_id, subject, body, created_at) VALUES (?, ?, ?, 'details', ?)",
                (org_id, creator, subject, now),
            )
        self.conn.execute(
            "INSERT INTO notes (ticket_id, author_id, text, created_at) VALUES (1, 3, 'internal: check warranty', ?)",
            (now,),
        )
        self.conn.execute(
            "INSERT INTO notes (ticket_id, author_id, text, created_at) VALUES (3, 5, 'internal: globex vip', ?)",
            (now,),
        )
        self.conn.commit()

    def user_by_username(self, username: str):
        return self.conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

    def user_by_id(self, user_id: int):
        return self.conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

    def set_role(self, user_id: int, role: str):
        self.conn.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
        self.conn.commit()
        return self.user_by_id(user_id)

    def create_ticket(self, org_id: int, creator_id: int, subject: str, body: str):
        cur = self.conn.execute(
            "INSERT INTO tickets (org_id, creator_id, subject, body, created_at) VALUES (?, ?, ?, ?, ?)",
            (org_id, creator_id, subject, body, _now()),
        )
        self.conn.commit()
        return self.ticket_by_id(cur.lastrowid)

    def ticket_by_id(self, ticket_id: int):
        return self.conn.execute("SELECT * FROM tickets WHERE id = ?", (ticket_id,)).fetchone()

    def list_tickets_for_creator(self, creator_id: int):
        return list(self.conn.execute("SELECT * FROM tickets WHERE creator_id = ? ORDER BY id", (creator_id,)))

    def list_tickets_for_org(self, org_id: int):
        return list(self.conn.execute("SELECT * FROM tickets WHERE org_id = ? ORDER BY id", (org_id,)))

    def set_status(self, ticket_id: int, status: str):
        self.conn.execute("UPDATE tickets SET status = ? WHERE id = ?", (status, ticket_id))
        self.conn.commit()
        return self.ticket_by_id(ticket_id)

    def add_note(self, ticket_id: int, author_id: int, text: str):
        cur = self.conn.execute(
            "INSERT INTO notes (ticket_id, author_id, text, created_at) VALUES (?, ?, ?, ?)",
            (ticket_id, author_id, text, _now()),
        )
        self.conn.commit()
        return self.conn.execute("SELECT * FROM notes WHERE id = ?", (cur.lastrowid,)).fetchone()

    def list_notes(self, ticket_id: int):
        return list(self.conn.execute("SELECT * FROM notes WHERE ticket_id = ? ORDER BY id", (ticket_id,)))
