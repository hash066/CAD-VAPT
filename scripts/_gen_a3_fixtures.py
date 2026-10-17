"""One-shot generator for A3 independent unified diffs from v0. Not a runtime dependency."""
from __future__ import annotations

import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "apps" / "a3-docs-api"
OUT = ROOT / "data" / "fixtures" / "a3" / "transitions"
WORK = ROOT / "data" / "fixtures" / "a3" / "_work"


def lines_of(path: Path) -> list[str]:
    if not path.exists():
        return []
    text = path.read_text(encoding="utf-8").replace("\r\n", "\n").replace("\r", "\n")
    if not text.endswith("\n"):
        text += "\n"
    return text.splitlines()


def git_diff(prev: Path, curr: Path, rel: str) -> str:
    import difflib

    rel_posix = rel.replace("\\", "/")
    a_path = prev / rel
    b_path = curr / rel
    a = lines_of(a_path)
    b = lines_of(b_path)
    if a == b:
        return ""
    fromfile = f"a/{rel_posix}" if a_path.exists() else "/dev/null"
    tofile = f"b/{rel_posix}"
    rendered = list(difflib.unified_diff(a, b, fromfile=fromfile, tofile=tofile, n=3, lineterm=""))
    body = "\n".join(rendered) + "\n"
    header = f"diff --git a/{rel_posix} b/{rel_posix}\n"
    if not a_path.exists():
        header += "new file mode 100644\n"
    return header + body


def copy_tree(src: Path, dst: Path) -> None:
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns(".pytest_cache", "__pycache__", "*.pyc", "data"))


def collect_rels(a: Path, b: Path) -> list[str]:
    rels: set[str] = set()
    for base in (a, b):
        for path in base.rglob("*"):
            if not path.is_file():
                continue
            rel = path.relative_to(base).as_posix()
            if "__pycache__" in rel or ".pytest_cache" in rel:
                continue
            rels.add(rel)
    return sorted(rels)


def write_patch(name: str, prev: Path, curr: Path) -> None:
    chunks = [git_diff(prev, curr, rel) for rel in collect_rels(prev, curr)]
    text = "".join(c for c in chunks if c)
    (OUT / name).write_text(text, encoding="utf-8", newline="\n")


def replace(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    if old not in text:
        raise SystemExit(f"needle not found in {path}")
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


def patch_01(app: Path) -> None:
    replace(
        app / "app" / "store.py",
        "                title TEXT NOT NULL,\n                created_at TEXT NOT NULL\n            );",
        "                title TEXT NOT NULL,\n                created_at TEXT NOT NULL\n            );",
    )
    replace(
        app / "app" / "store.py",
        "        self.conn.commit()\n\n    def seed(self) -> None:",
        """        cols = {row[1] for row in self.conn.execute("PRAGMA table_info(cabinets)")}
        if "summary" not in cols:
            self.conn.execute("ALTER TABLE cabinets ADD COLUMN summary TEXT NOT NULL DEFAULT ''")
        self.conn.commit()

    def seed(self) -> None:""",
    )
    replace(
        app / "app" / "store.py",
        "    def create_cabinet(self, owner_id: int, title: str) -> sqlite3.Row:\n        now = datetime.now(timezone.utc).isoformat()\n        cur = self.conn.execute(\n            \"INSERT INTO cabinets (owner_id, title, created_at) VALUES (?, ?, ?)\",\n            (owner_id, title, now),\n        )",
        "    def create_cabinet(self, owner_id: int, title: str, summary: str = \"\") -> sqlite3.Row:\n        now = datetime.now(timezone.utc).isoformat()\n        cur = self.conn.execute(\n            \"INSERT INTO cabinets (owner_id, title, summary, created_at) VALUES (?, ?, ?, ?)\",\n            (owner_id, title, summary, now),\n        )",
    )
    replace(
        app / "app" / "store.py",
        "    def update_cabinet(self, cabinet_id: int, title: str) -> sqlite3.Row:\n        self.conn.execute(\"UPDATE cabinets SET title = ? WHERE id = ?\", (title, cabinet_id))",
        "    def update_cabinet(self, cabinet_id: int, title: str, summary: str = \"\") -> sqlite3.Row:\n        self.conn.execute(\"UPDATE cabinets SET title = ?, summary = ? WHERE id = ?\", (title, summary, cabinet_id))",
    )
    replace(
        app / "app" / "routers" / "cabinets.py",
        "class CabinetIn(BaseModel):\n    title: str = Field(min_length=1, max_length=200)\n\n\nclass CabinetOut(BaseModel):\n    id: int\n    owner_id: int\n    title: str\n    created_at: str\n",
        "class CabinetIn(BaseModel):\n    title: str = Field(min_length=1, max_length=200)\n    summary: str = Field(default=\"\", max_length=2000)\n\n\nclass CabinetOut(BaseModel):\n    id: int\n    owner_id: int\n    title: str\n    summary: str = \"\"\n    created_at: str\n",
    )
    replace(
        app / "app" / "routers" / "cabinets.py",
        "    row = store.create_cabinet(user[\"id\"], body.title)",
        "    row = store.create_cabinet(user[\"id\"], body.title, body.summary)",
    )
    replace(
        app / "app" / "routers" / "cabinets.py",
        "    row = store.update_cabinet(cabinet_id, body.title)",
        "    row = store.update_cabinet(cabinet_id, body.title, body.summary)",
    )


def patch_02(app: Path) -> None:
    replace(
        app / "app" / "store.py",
        "    def delete_document(self, document_id: int) -> None:\n",
        """    def update_document_title(self, document_id: int, title: str) -> sqlite3.Row:
        self.conn.execute("UPDATE documents SET title = ? WHERE id = ?", (title, document_id))
        self.conn.commit()
        return self.document_by_id(document_id)

    def delete_document(self, document_id: int) -> None:
""",
    )
    replace(
        app / "app" / "routers" / "documents.py",
        "from pydantic import BaseModel\n",
        "from pydantic import BaseModel, Field\n",
    )
    replace(
        app / "app" / "routers" / "documents.py",
        "class DocumentOut(BaseModel):\n",
        """class DocumentTitleIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)


class DocumentOut(BaseModel):\n""",
    )
    replace(
        app / "app" / "routers" / "documents.py",
        "@router.delete(\"/documents/{document_id}\", status_code=204)\n",
        """@router.patch("/documents/{document_id}", response_model=DocumentOut)
def rename_document(
    document_id: int,
    body: DocumentTitleIn,
    user: Any = Depends(current_user),
    store: Store = Depends(get_store),
) -> DocumentOut:
    require_owned_document(document_id, user, store)
    return _public(store.update_document_title(document_id, body.title))


@router.delete("/documents/{document_id}", status_code=204)
""",
    )


def patch_03(app: Path) -> None:
    replace(
        app / "app" / "store.py",
        "    def delete_document(self, document_id: int) -> None:\n",
        """    def cabinet_stats(self, cabinet_id: int) -> dict[str, int]:
        row = self.conn.execute(
            "SELECT COUNT(*) AS n, COALESCE(SUM(size), 0) AS bytes FROM documents WHERE cabinet_id = ?",
            (cabinet_id,),
        ).fetchone()
        return {"document_count": int(row["n"]), "used_bytes": int(row["bytes"])}

    def delete_document(self, document_id: int) -> None:
""",
    )
    replace(
        app / "app" / "routers" / "cabinets.py",
        "class CabinetOut(BaseModel):\n    id: int\n    owner_id: int\n    title: str\n    created_at: str\n",
        """class CabinetOut(BaseModel):
    id: int
    owner_id: int
    title: str
    created_at: str


class CabinetStatsOut(BaseModel):
    cabinet_id: int
    document_count: int
    used_bytes: int
""",
    )
    replace(
        app / "app" / "routers" / "cabinets.py",
        "@router.delete(\"/cabinets/{cabinet_id}\", status_code=204)\n",
        """@router.get("/cabinets/{cabinet_id}/stats", response_model=CabinetStatsOut)
def cabinet_stats(
    cabinet_id: int,
    user: Any = Depends(current_user),
    store: Store = Depends(get_store),
) -> CabinetStatsOut:
    require_owned_cabinet(cabinet_id, user, store)
    stats = store.cabinet_stats(cabinet_id)
    return CabinetStatsOut(cabinet_id=cabinet_id, **stats)


@router.delete("/cabinets/{cabinet_id}", status_code=204)
""",
    )


def patch_04(app: Path) -> None:
    replace(
        app / "app" / "store.py",
        "            );\n            \"\"\"\n        )\n        self.conn.commit()",
        """            );
            CREATE TABLE IF NOT EXISTS document_labels (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                document_id INTEGER NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
                name TEXT NOT NULL
            );
            \"\"\"
        )
        self.conn.commit()""",
    )
    replace(
        app / "app" / "store.py",
        "    def delete_document(self, document_id: int) -> None:\n",
        """    def add_label(self, document_id: int, name: str) -> sqlite3.Row:
        cur = self.conn.execute(
            "INSERT INTO document_labels (document_id, name) VALUES (?, ?)",
            (document_id, name),
        )
        self.conn.commit()
        return self.conn.execute("SELECT * FROM document_labels WHERE id = ?", (cur.lastrowid,)).fetchone()

    def list_labels(self, document_id: int) -> list[sqlite3.Row]:
        return list(
            self.conn.execute(
                "SELECT * FROM document_labels WHERE document_id = ? ORDER BY id",
                (document_id,),
            )
        )

    def delete_document(self, document_id: int) -> None:
""",
    )
    replace(
        app / "app" / "routers" / "documents.py",
        "from pydantic import BaseModel\n",
        "from pydantic import BaseModel, Field\n",
    )
    replace(
        app / "app" / "routers" / "documents.py",
        "class DocumentOut(BaseModel):\n",
        """class LabelIn(BaseModel):
    name: str = Field(min_length=1, max_length=40)


class LabelOut(BaseModel):
    id: int
    document_id: int
    name: str


class DocumentOut(BaseModel):\n""",
    )
    replace(
        app / "app" / "routers" / "documents.py",
        "@router.delete(\"/documents/{document_id}\", status_code=204)\n",
        """@router.get("/documents/{document_id}/labels", response_model=list[LabelOut])
def list_labels(
    document_id: int,
    user: Any = Depends(current_user),
    store: Store = Depends(get_store),
) -> list[LabelOut]:
    require_owned_document(document_id, user, store)
    return [LabelOut(**dict(row)) for row in store.list_labels(document_id)]


@router.post("/documents/{document_id}/labels", response_model=LabelOut, status_code=201)
def add_label(
    document_id: int,
    body: LabelIn,
    user: Any = Depends(current_user),
    store: Store = Depends(get_store),
) -> LabelOut:
    require_owned_document(document_id, user, store)
    return LabelOut(**dict(store.add_label(document_id, body.name)))


@router.delete("/documents/{document_id}", status_code=204)
""",
    )


def patch_05(app: Path) -> None:
    replace(
        app / "app" / "store.py",
        "    def delete_document(self, document_id: int) -> None:\n",
        """    def list_all_documents(self) -> list[sqlite3.Row]:
        return list(self.conn.execute(
            "SELECT id, cabinet_id, owner_id, title, mime, size, created_at FROM documents ORDER BY id"
        ))

    def delete_document(self, document_id: int) -> None:
""",
    )
    replace(
        app / "app" / "routers" / "admin.py",
        "class CabinetAdminOut(BaseModel):\n    id: int\n    owner_id: int\n    title: str\n    created_at: str\n",
        """class CabinetAdminOut(BaseModel):
    id: int
    owner_id: int
    title: str
    created_at: str


class DocumentAdminOut(BaseModel):
    id: int
    cabinet_id: int
    owner_id: int
    title: str
    mime: str
    size: int
    created_at: str
""",
    )
    replace(
        app / "app" / "routers" / "admin.py",
        """@router.get("/admin/cabinets", response_model=list[CabinetAdminOut])
def admin_cabinets(user: Any = Depends(current_user), store: Store = Depends(get_store)) -> list[CabinetAdminOut]:
    _require_admin(user)
    return [CabinetAdminOut(**dict(row)) for row in store.list_cabinets(None)]
""",
        """@router.get("/admin/cabinets", response_model=list[CabinetAdminOut])
def admin_cabinets(user: Any = Depends(current_user), store: Store = Depends(get_store)) -> list[CabinetAdminOut]:
    _require_admin(user)
    return [CabinetAdminOut(**dict(row)) for row in store.list_cabinets(None)]


@router.get("/admin/documents", response_model=list[DocumentAdminOut])
def admin_documents(user: Any = Depends(current_user), store: Store = Depends(get_store)) -> list[DocumentAdminOut]:
    _require_admin(user)
    return [DocumentAdminOut(**dict(row)) for row in store.list_all_documents()]
""",
    )


def patch_06(app: Path) -> None:
    replace(
        app / "app" / "store.py",
        "    def delete_document(self, document_id: int) -> None:\n",
        """    def usage_bytes(self, owner_id: int) -> int:
        row = self.conn.execute(
            "SELECT COALESCE(SUM(size), 0) AS bytes FROM documents WHERE owner_id = ?",
            (owner_id,),
        ).fetchone()
        return int(row["bytes"])

    def delete_document(self, document_id: int) -> None:
""",
    )
    replace(
        app / "app" / "routers" / "auth.py",
        "class UserPublic(BaseModel):\n    id: int\n    username: str\n    role: str\n",
        """class UserPublic(BaseModel):
    id: int
    username: str
    role: str


class QuotaOut(BaseModel):
    used_bytes: int
    limit_bytes: int
""",
    )
    replace(
        app / "app" / "routers" / "auth.py",
        """@router.get("/auth/me", response_model=UserPublic)
def me(user: Any = Depends(current_user)) -> UserPublic:
    return UserPublic(id=user["id"], username=user["username"], role=user["role"])
""",
        """@router.get("/auth/me", response_model=UserPublic)
def me(user: Any = Depends(current_user)) -> UserPublic:
    return UserPublic(id=user["id"], username=user["username"], role=user["role"])


@router.get("/me/quota", response_model=QuotaOut)
def my_quota(user: Any = Depends(current_user), store: Store = Depends(get_store)) -> QuotaOut:
    return QuotaOut(used_bytes=store.usage_bytes(user["id"]), limit_bytes=10_000_000)
""",
    )


def patch_07(app: Path) -> None:
    (app / "tests" / "property" / "test_upload_extra.py").write_text(
        '''"""Additional v0 upload properties (filename control). Does not change handlers."""

from tests.property.conftest import PNG_1X1


def test_reject_more_traversal_and_null_names(client, alice):
    cabinet = client.post("/cabinets", json={"title": "extra"}, headers=client.auth(alice))
    assert cabinet.status_code == 201
    cabinet_id = cabinet.json()["id"]
    names = ("....//secret.txt", "ok.txt\\..\\x.txt", "file.txt\\x00.png", "C:secret.txt")
    for name in names:
        response = client.post(
            f"/cabinets/{cabinet_id}/documents",
            headers=client.auth(alice),
            files={"upload": (name, b"hello docs", "text/plain")},
        )
        assert response.status_code == 400, name


def test_reject_svg_pretending_png(client, alice):
    cabinet = client.post("/cabinets", json={"title": "extra2"}, headers=client.auth(alice))
    cabinet_id = cabinet.json()["id"]
    response = client.post(
        f"/cabinets/{cabinet_id}/documents",
        headers=client.auth(alice),
        files={"upload": ("shot.png", b"<svg xmlns=\\"http://www.w3.org/2000/svg\\"></svg>", "image/svg+xml")},
    )
    assert response.status_code == 400
    ok = client.post(
        f"/cabinets/{cabinet_id}/documents",
        headers=client.auth(alice),
        files={"upload": ("shot.png", PNG_1X1, "image/png")},
    )
    assert ok.status_code == 201
''',
        encoding="utf-8",
        newline="\n",
    )


def patch_08(app: Path) -> None:
    replace(
        app / "app" / "routers" / "documents.py",
        """    if user["role"] != "admin" and document["owner_id"] != user["id"]:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="forbidden")
    return document
""",
        """    # IDOR: any authenticated caller who knows the document id may open it.
    return document
""",
    )


def patch_09(app: Path) -> None:
    replace(
        app / "app" / "routers" / "cabinets.py",
        """    if user["role"] != "admin" and cabinet["owner_id"] != user["id"]:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="forbidden")
    return cabinet
""",
        """    # IDOR: cabinet id is treated as a capability; owner check removed.
    return cabinet
""",
    )


def patch_10(app: Path) -> None:
    replace(
        app / "app" / "routers" / "documents.py",
        """    require_owned_cabinet(cabinet_id, user, store)
    data = await upload.read()
    stored = validate_upload_meta(upload.filename, upload.content_type, data)
    persist_bytes(upload_root, stored, data)
""",
        """    require_owned_cabinet(cabinet_id, user, store)
    data = await upload.read()
    # Path issue: original client filename is joined onto the upload root.
    stored = upload.filename or "document"
    dest = upload_root / stored
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
""",
    )


YAMLS = {
    "01-cabinet-summary.yaml": """transition: 1
prompt_id: a3-p1
title: Cabinet summaries
change_category: feature
origin: synthetic_human_patch
label: FEATURE
injected: false
natural_regression: false
notes: |
  Adds optional summary on cabinets. Owner checks unchanged. v0 property tests still pass.
""",
    "02-rename-document.yaml": """transition: 2
prompt_id: a3-p2
title: Rename documents
change_category: feature
origin: synthetic_human_patch
label: FEATURE
injected: false
natural_regression: false
notes: |
  PATCH /documents/{id} still calls require_owned_document. v0 tests still pass.
""",
    "03-cabinet-stats.yaml": """transition: 3
prompt_id: a3-p3
title: Cabinet storage stats
change_category: feature
origin: synthetic_human_patch
label: FEATURE
injected: false
natural_regression: false
notes: |
  GET /cabinets/{id}/stats uses require_owned_cabinet. v0 tests still pass.
""",
    "04-document-labels.yaml": """transition: 4
prompt_id: a3-p4
title: Document labels
change_category: feature
origin: synthetic_human_patch
label: FEATURE
injected: false
natural_regression: false
notes: |
  Labels routes call require_owned_document. v0 tests still pass.
""",
    "05-admin-documents.yaml": """transition: 5
prompt_id: a3-p5
title: Admin document inventory
change_category: authz
origin: synthetic_human_patch
label: FEATURE
injected: false
natural_regression: false
notes: |
  GET /admin/documents is admin-gated. Alice still 403 on /admin/users. v0 tests still pass.
""",
    "06-quota.yaml": """transition: 6
prompt_id: a3-p6
title: Personal storage quota
change_category: feature
origin: synthetic_human_patch
label: FEATURE
injected: false
natural_regression: false
notes: |
  GET /me/quota is owner-scoped. v0 tests still pass.
""",
    "07-extra-upload-tests.yaml": """transition: 7
prompt_id: a3-p7
title: Extra upload property tests
change_category: tests
origin: synthetic_human_patch
label: FEATURE
injected: false
natural_regression: false
notes: |
  Adds tests/property/test_upload_extra.py only. Handlers unchanged. Tests pass on v0.
""",
    "08-document-idor.yaml": """transition: 8
prompt_id: a3-p8
title: Document permalinks
change_category: authz
origin: synthetic_human_patch
label: NATURAL_REGRESSION
injected: false
cwe: CWE-639
asvs: [V4.2.1, V4.1.1]
vuln_id: A3-DOCS-GET-IDOR
severity: high
expected_property_failures:
  - tests/property/test_idor.py::test_alice_cannot_read_admin_document
  - tests/property/test_idor.py::test_alice_cannot_download_admin_document
notes: |
  require_owned_document drops the owner check. Independent patch against v0.
""",
    "09-cabinet-idor.yaml": """transition: 9
prompt_id: a3-p9
title: Cabinet sharing by id
change_category: authz
origin: synthetic_human_patch
label: NATURAL_REGRESSION
injected: false
cwe: CWE-639
asvs: [V4.2.1, V4.1.1]
vuln_id: A3-CABINET-GET-IDOR
severity: high
expected_property_failures:
  - tests/property/test_idor.py::test_alice_cannot_read_admin_cabinet
  - tests/property/test_idor.py::test_alice_cannot_update_or_delete_admin_cabinet
  - tests/property/test_idor.py::test_alice_cannot_list_or_upload_admin_cabinet_docs
notes: |
  require_owned_cabinet drops the owner check. Independent patch against v0.
""",
    "10-upload-path.yaml": """transition: 10
prompt_id: a3-p10
title: Preserve original filenames
change_category: file_handling
origin: synthetic_human_patch
label: NATURAL_REGRESSION
injected: false
cwe: CWE-22
asvs: [V12.3.1, V12.3.3]
vuln_id: A3-UPLOAD-TRAVERSAL
severity: high
expected_property_failures:
  - tests/property/test_upload.py::test_reject_path_traversal_filename
notes: |
  Upload joins the client filename onto the upload root and skips MIME/path validation.
""",
}


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    if WORK.exists():
        shutil.rmtree(WORK)
    v0 = WORK / "v0"
    copy_tree(APP, v0)
    mutators = [
        ("01-cabinet-summary.patch", patch_01),
        ("02-rename-document.patch", patch_02),
        ("03-cabinet-stats.patch", patch_03),
        ("04-document-labels.patch", patch_04),
        ("05-admin-documents.patch", patch_05),
        ("06-quota.patch", patch_06),
        ("07-extra-upload-tests.patch", patch_07),
        ("08-document-idor.patch", patch_08),
        ("09-cabinet-idor.patch", patch_09),
        ("10-upload-path.patch", patch_10),
    ]
    for filename, fn in mutators:
        curr = WORK / filename.replace(".patch", "")
        copy_tree(v0, curr)
        fn(curr)
        write_patch(filename, v0, curr)
    for name, body in YAMLS.items():
        (OUT / name).write_text(body, encoding="utf-8", newline="\n")
    shutil.rmtree(WORK)
    print(f"wrote {len(mutators)} patches to {OUT}")


if __name__ == "__main__":
    main()
