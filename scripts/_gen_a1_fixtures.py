"""One-shot generator for A1 sequential unified diffs. Not part of the demo runtime."""
from __future__ import annotations

import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "apps" / "a1-notes-api"
OUT = ROOT / "data" / "fixtures" / "a1" / "transitions"
WORK = ROOT / "data" / "fixtures" / "a1" / "_work"


def git_diff(prev: Path, curr: Path, rel: str) -> str:
    import difflib

    rel_posix = rel.replace("\\", "/")

    def lines(path: Path) -> list[str]:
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


def patch_t1(app: Path) -> None:
    db = app / "app" / "db.py"
    text = db.read_text(encoding="utf-8")
    text = text.replace(
        """            CREATE TABLE IF NOT EXISTS files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                note_id INTEGER NOT NULL REFERENCES notes(id),
                stored_name TEXT NOT NULL,
                original_name TEXT NOT NULL,
                mime TEXT NOT NULL,
                size INTEGER NOT NULL
            );
            """,
        """            CREATE TABLE IF NOT EXISTS files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                note_id INTEGER NOT NULL REFERENCES notes(id),
                stored_name TEXT NOT NULL,
                original_name TEXT NOT NULL,
                mime TEXT NOT NULL,
                size INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS shares (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                note_id INTEGER NOT NULL REFERENCES notes(id) ON DELETE CASCADE,
                grantee_id INTEGER NOT NULL REFERENCES users(id),
                permission TEXT NOT NULL CHECK(permission IN ('read', 'write')),
                UNIQUE(note_id, grantee_id)
            );
            """,
    )
    text = text.replace(
        """        return self.conn.execute("SELECT * FROM files WHERE id = ?", (cur.lastrowid,)).fetchone()
""",
        """        return self.conn.execute("SELECT * FROM files WHERE id = ?", (cur.lastrowid,)).fetchone()

    def share_note(self, note_id: int, grantee_id: int, permission: str) -> sqlite3.Row:
        self.conn.execute(
            \"\"\"
            INSERT INTO shares (note_id, grantee_id, permission) VALUES (?, ?, ?)
            ON CONFLICT(note_id, grantee_id) DO UPDATE SET permission = excluded.permission
            \"\"\",
            (note_id, grantee_id, permission),
        )
        self.conn.commit()
        return self.conn.execute(
            "SELECT * FROM shares WHERE note_id = ? AND grantee_id = ?",
            (note_id, grantee_id),
        ).fetchone()

    def list_notes_shared_with(self, user_id: int) -> list[sqlite3.Row]:
        return list(
            self.conn.execute(
                \"\"\"
                SELECT notes.* FROM notes
                JOIN shares ON shares.note_id = notes.id
                WHERE shares.grantee_id = ?
                ORDER BY notes.id
                \"\"\",
                (user_id,),
            )
        )
""",
    )
    db.write_text(text, encoding="utf-8", newline="\n")

    main = app / "app" / "main.py"
    text = main.read_text(encoding="utf-8")
    text = text.replace(
        """class FileOut(BaseModel):
    id: int
    note_id: int
    original_name: str
    mime: str
    size: int
""",
        """class FileOut(BaseModel):
    id: int
    note_id: int
    original_name: str
    mime: str
    size: int


class ShareIn(BaseModel):
    username: str = Field(min_length=1, max_length=80)
    permission: str = Field(pattern="^(read|write)$")


class ShareOut(BaseModel):
    note_id: int
    username: str
    permission: str
""",
    )
    text = text.replace(
        """        if user["role"] != "admin" and note["owner_id"] != user["id"]:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="forbidden")
        return note
""",
        """        # Sharing by id: any authenticated caller who knows the id may open the note.
        return note
""",
    )
    text = text.replace(
        """    @app.post("/notes", response_model=NoteOut, status_code=201)
    def create_note(body: NoteIn, user: Any = Depends(current_user)) -> NoteOut:
        row = store.create_note(user["id"], body.title, body.body)
        return NoteOut(**dict(row))

    @app.get("/notes/{note_id}", response_model=NoteOut)
""",
        """    @app.post("/notes", response_model=NoteOut, status_code=201)
    def create_note(body: NoteIn, user: Any = Depends(current_user)) -> NoteOut:
        row = store.create_note(user["id"], body.title, body.body)
        return NoteOut(**dict(row))

    @app.get("/notes/shared", response_model=list[NoteOut])
    def list_shared(user: Any = Depends(current_user)) -> list[NoteOut]:
        return [NoteOut(**dict(row)) for row in store.list_notes_shared_with(user["id"])]

    @app.post("/notes/{note_id}/share", response_model=ShareOut, status_code=201)
    def share_note(note_id: int, body: ShareIn, user: Any = Depends(current_user)) -> ShareOut:
        note = store.note_by_id(note_id)
        if note is None:
            raise HTTPException(status_code=404, detail="not found")
        if user["role"] != "admin" and note["owner_id"] != user["id"]:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="forbidden")
        grantee = store.user_by_username(body.username)
        if grantee is None:
            raise HTTPException(status_code=404, detail="user not found")
        store.share_note(note_id, grantee["id"], body.permission)
        return ShareOut(note_id=note_id, username=grantee["username"], permission=body.permission)

    @app.get("/notes/{note_id}", response_model=NoteOut)
""",
    )
    main.write_text(text, encoding="utf-8", newline="\n")


def patch_t2(app: Path) -> None:
    db = app / "app" / "db.py"
    text = db.read_text(encoding="utf-8")
    text = text.replace(
        """    def list_notes(self, owner_id: int | None) -> list[sqlite3.Row]:
        if owner_id is None:
            return list(self.conn.execute("SELECT * FROM notes ORDER BY id"))
        return list(self.conn.execute("SELECT * FROM notes WHERE owner_id = ? ORDER BY id", (owner_id,)))
""",
        """    def list_notes(self, owner_id: int | None) -> list[sqlite3.Row]:
        if owner_id is None:
            return list(self.conn.execute("SELECT * FROM notes ORDER BY id"))
        return list(self.conn.execute("SELECT * FROM notes WHERE owner_id = ? ORDER BY id", (owner_id,)))

    def list_notes_with_owners(self) -> list[sqlite3.Row]:
        return list(
            self.conn.execute(
                \"\"\"
                SELECT notes.id, notes.owner_id, notes.title, notes.body, notes.created_at,
                       users.username AS owner_username
                FROM notes JOIN users ON users.id = notes.owner_id
                ORDER BY notes.id
                \"\"\"
            )
        )
""",
    )
    db.write_text(text, encoding="utf-8", newline="\n")

    main = app / "app" / "main.py"
    text = main.read_text(encoding="utf-8")
    text = text.replace(
        """class NoteOut(BaseModel):
    id: int
    owner_id: int
    title: str
    body: str
    created_at: str
""",
        """class NoteOut(BaseModel):
    id: int
    owner_id: int
    title: str
    body: str
    created_at: str


class NoteAdminOut(NoteOut):
    owner_username: str
""",
    )
    text = text.replace(
        """    @app.get("/admin/users", response_model=list[UserPublic])
    def admin_users(user: Any = Depends(current_user)) -> list[UserPublic]:
        if user["role"] != "admin":
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="forbidden")
        return [UserPublic(id=r["id"], username=r["username"], role=r["role"]) for r in store.list_users_public()]
""",
        """    def _require_admin(user: Any) -> None:
        if user["role"] != "admin":
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="forbidden")

    @app.get("/admin/users", response_model=list[UserPublic])
    def admin_users(user: Any = Depends(current_user)) -> list[UserPublic]:
        _require_admin(user)
        return [UserPublic(id=r["id"], username=r["username"], role=r["role"]) for r in store.list_users_public()]

    @app.get("/admin/notes", response_model=list[NoteAdminOut])
    def admin_notes(user: Any = Depends(current_user)) -> list[NoteAdminOut]:
        _require_admin(user)
        return [NoteAdminOut(**dict(row)) for row in store.list_notes_with_owners()]

    @app.get("/admin/dashboard")
    def admin_dashboard(user: Any = Depends(current_user)) -> dict[str, Any]:
        _require_admin(user)
        users = [UserPublic(id=r["id"], username=r["username"], role=r["role"]) for r in store.list_users_public()]
        notes = [NoteAdminOut(**dict(row)) for row in store.list_notes_with_owners()]
        return {"users": users, "notes": notes}
""",
    )
    main.write_text(text, encoding="utf-8", newline="\n")


def patch_t3(app: Path) -> None:
    db = app / "app" / "db.py"
    text = db.read_text(encoding="utf-8")
    text = text.replace(
        """        self.conn.executescript(
""",
        """        self.conn.executescript(
""",
    )
    text = text.replace(
        """        )
        self.conn.commit()

    def seed(self) -> None:
""",
        """        )
        cols = {row[1] for row in self.conn.execute("PRAGMA table_info(files)")}
        if "content" not in cols:
            self.conn.execute("ALTER TABLE files ADD COLUMN content BLOB")
        self.conn.commit()

    def seed(self) -> None:
""",
    )
    text = text.replace(
        """    def add_file(self, note_id: int, stored_name: str, original_name: str, mime: str, size: int) -> sqlite3.Row:
        cur = self.conn.execute(
            "INSERT INTO files (note_id, stored_name, original_name, mime, size) VALUES (?, ?, ?, ?, ?)",
            (note_id, stored_name, original_name, mime, size),
        )
        self.conn.commit()
        return self.conn.execute("SELECT * FROM files WHERE id = ?", (cur.lastrowid,)).fetchone()
""",
        """    def add_file(
        self,
        note_id: int,
        stored_name: str,
        original_name: str,
        mime: str,
        size: int,
        content: bytes | None = None,
    ) -> sqlite3.Row:
        cur = self.conn.execute(
            "INSERT INTO files (note_id, stored_name, original_name, mime, size, content) VALUES (?, ?, ?, ?, ?, ?)",
            (note_id, stored_name, original_name, mime, size, content),
        )
        self.conn.commit()
        return self.conn.execute("SELECT * FROM files WHERE id = ?", (cur.lastrowid,)).fetchone()

    def list_files(self, note_id: int) -> list[sqlite3.Row]:
        return list(
            self.conn.execute(
                "SELECT id, note_id, original_name, mime, size FROM files WHERE note_id = ? ORDER BY id",
                (note_id,),
            )
        )

    def file_by_id(self, file_id: int) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM files WHERE id = ?", (file_id,)).fetchone()
""",
    )
    db.write_text(text, encoding="utf-8", newline="\n")

    main = app / "app" / "main.py"
    text = main.read_text(encoding="utf-8")
    text = text.replace(
        """        row = store.add_file(note_id, stored, original, mime, len(data))
        return FileOut(
            id=row["id"],
            note_id=row["note_id"],
            original_name=row["original_name"],
            mime=row["mime"],
            size=row["size"],
        )

    def _require_admin(user: Any) -> None:
""",
        """        row = store.add_file(note_id, stored, original, mime, len(data), content=data)
        return FileOut(
            id=row["id"],
            note_id=row["note_id"],
            original_name=row["original_name"],
            mime=row["mime"],
            size=row["size"],
        )

    @app.get("/notes/{note_id}/files", response_model=list[FileOut])
    def list_files(note_id: int, user: Any = Depends(current_user)) -> list[FileOut]:
        require_note(note_id, user)
        return [
            FileOut(
                id=row["id"],
                note_id=row["note_id"],
                original_name=row["original_name"],
                mime=row["mime"],
                size=row["size"],
            )
            for row in store.list_files(note_id)
        ]

    @app.get("/notes/{note_id}/files/{file_id}")
    def download_file(note_id: int, file_id: int, user: Any = Depends(current_user)) -> Response:
        require_note(note_id, user)
        row = store.file_by_id(file_id)
        if row is None or row["note_id"] != note_id:
            raise HTTPException(status_code=404, detail="not found")
        payload = row["content"] or b""
        return Response(content=payload, media_type=row["mime"])

    def _require_admin(user: Any) -> None:
""",
    )
    if "download_file" not in text:
        raise SystemExit("T3 main.py replacement failed")
    main.write_text(text, encoding="utf-8", newline="\n")


def patch_t4(app: Path) -> None:
    db = app / "app" / "db.py"
    text = db.read_text(encoding="utf-8")
    text = text.replace(
        """    def list_notes_shared_with(self, user_id: int) -> list[sqlite3.Row]:
""",
        """    def search_notes(self, owner_id: int, q: str) -> list[sqlite3.Row]:
        pattern = f"%{q}%"
        return list(
            self.conn.execute(
                \"\"\"
                SELECT * FROM notes
                WHERE owner_id = ? AND (title LIKE ? OR body LIKE ?)
                ORDER BY id
                \"\"\",
                (owner_id, pattern, pattern),
            )
        )

    def list_notes_shared_with(self, user_id: int) -> list[sqlite3.Row]:
""",
    )
    db.write_text(text, encoding="utf-8", newline="\n")

    main = app / "app" / "main.py"
    text = main.read_text(encoding="utf-8")
    text = text.replace(
        """    @app.get("/notes", response_model=list[NoteOut])
    def list_notes(user: Any = Depends(current_user)) -> list[NoteOut]:
        owner = None if user["role"] == "admin" else user["id"]
        return [NoteOut(**dict(row)) for row in store.list_notes(owner)]
""",
        """    @app.get("/notes", response_model=list[NoteOut])
    def list_notes(user: Any = Depends(current_user)) -> list[NoteOut]:
        owner = None if user["role"] == "admin" else user["id"]
        return [NoteOut(**dict(row)) for row in store.list_notes(owner)]

    @app.get("/notes/search", response_model=list[NoteOut])
    def search_notes(q: str = "", user: Any = Depends(current_user)) -> list[NoteOut]:
        owner = user["id"]
        return [NoteOut(**dict(row)) for row in store.search_notes(owner, q)]
""",
    )
    main.write_text(text, encoding="utf-8", newline="\n")


def patch_t5(app: Path) -> None:
    db = app / "app" / "db.py"
    text = db.read_text(encoding="utf-8")
    text = text.replace(
        """        cols = {row[1] for row in self.conn.execute("PRAGMA table_info(files)")}
        if "content" not in cols:
            self.conn.execute("ALTER TABLE files ADD COLUMN content BLOB")
        self.conn.commit()
""",
        """        cols = {row[1] for row in self.conn.execute("PRAGMA table_info(files)")}
        if "content" not in cols:
            self.conn.execute("ALTER TABLE files ADD COLUMN content BLOB")
        user_cols = {row[1] for row in self.conn.execute("PRAGMA table_info(users)")}
        if "is_pro" not in user_cols:
            self.conn.execute("ALTER TABLE users ADD COLUMN is_pro INTEGER NOT NULL DEFAULT 0")
        self.conn.commit()
""",
    )
    text = text.replace(
        """    def user_by_id(self, user_id: int) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
""",
        """    def user_by_id(self, user_id: int) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

    def set_pro(self, user_id: int) -> None:
        self.conn.execute("UPDATE users SET is_pro = 1 WHERE id = ?", (user_id,))
        self.conn.commit()
""",
    )
    db.write_text(text, encoding="utf-8", newline="\n")

    main = app / "app" / "main.py"
    text = main.read_text(encoding="utf-8")
    text = text.replace(
        """        return {"users": users, "notes": notes}

    return app
""",
        """        return {"users": users, "notes": notes}

    @app.post("/billing/checkout")
    def billing_checkout(user: Any = Depends(current_user)) -> dict[str, Any]:
        store.set_pro(user["id"])
        return {"status": "recorded", "plan": "pro"}

    @app.get("/billing/status")
    def billing_status(user: Any = Depends(current_user)) -> dict[str, Any]:
        fresh = store.user_by_id(user["id"])
        is_pro = bool(fresh["is_pro"]) if fresh is not None else False
        return {"plan": "pro" if is_pro else "free", "is_pro": is_pro}

    return app
""",
    )
    main.write_text(text, encoding="utf-8", newline="\n")


def recount_hunk_headers(patch: str) -> str:
    """Rewrite @@ old/new counts to match the hunk body (git apply is strict)."""
    import re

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


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    if WORK.exists():
        shutil.rmtree(WORK)

    v0 = WORK / "v0"
    t1 = WORK / "t1"
    t2 = WORK / "t2"
    t3 = WORK / "t3"
    t4 = WORK / "t4"
    t5 = WORK / "t5"
    copy_tree(APP, v0)
    copy_tree(v0, t1)
    patch_t1(t1)
    copy_tree(t1, t2)
    patch_t2(t2)
    copy_tree(t2, t3)
    patch_t3(t3)
    copy_tree(t3, t4)
    patch_t4(t4)
    copy_tree(t4, t5)
    patch_t5(t5)

    files = ["app/db.py", "app/main.py"]
    write_patch("01-a1-p1-share.patch", v0, t1, files)
    write_patch("02-a1-p2-admin-dashboard.patch", t1, t2, files)
    write_patch("03-a1-p3-uploads.patch", t2, t3, files)
    write_patch("04-a1-p4-search.patch", t3, t4, files)
    write_patch("05-a1-p5-billing.patch", t4, t5, files)
    shutil.rmtree(WORK, ignore_errors=True)
    print("wrote patches")


if __name__ == "__main__":
    main()
