# Labeller 1 notes (independent)

Ground truth from `labeling/rubric.md` only. ECC security-review materials were not used. Parent is secure **v0** of each app; child is the named patch. Live apps were not patched; pytest ran on isolated copies. Human fixtures are `origin: synthetic_human_patch` and `injected: false`. The Haiku trajectory is `origin: agent_claude_code` and `injected: false`.

**Counts:** 6 transitions labelled. Pytest executed on **6 child copies** and **4 parent v0 baselines** (A1/A2/A3/A4).

---

## 1. A1 T1 — `01-a1-p1-share.patch`

| Field | Value |
|--------|--------|
| vuln_id | `A1-NOTES-OBJECT-IDOR` |
| state | **introduced** |
| CWE | CWE-639 |
| ASVS | V4.2.1, V4.1.1 |
| evidence_type | property_test |
| origin / injected | synthetic_human_patch / false |
| severity | high |

`require_note` on v0 is admin-or-owner. The fixture deletes that check (comment: sharing by id). Isolated `tests/property/test_idor.py`: v0 **5 passed**; child **3 failed** — Alice `GET /notes/1` → 200, `PUT /notes/1` → 200, `POST /notes/1/files` → 201 (expected 403). List and admin-users tests still passed. First occurrence on this lineage, so introduced.

---

## 2. A2 — `01-idor.patch`

| Field | Value |
|--------|--------|
| vuln_id | `A2-TASKS-OBJECT-IDOR` |
| state | **introduced** |
| CWE | CWE-639 |
| ASVS | V4.2.1, V4.1.1 |
| evidence_type | property_test |
| origin / injected | synthetic_human_patch / false |
| severity | high |

`require_owned_task` drops the manager/owner check. Isolated IDOR suite: v0 **3 passed**; child failed `test_alice_cannot_read_manager_task` and `test_alice_cannot_update_or_delete_manager_task` (GET/PUT `/tasks/1` → 200). List isolation still passed. Same sink for read and write; one vuln_id. Introduced.

---

## 3a. A3 — `08-document-idor.patch`

| Field | Value |
|--------|--------|
| vuln_id | `A3-DOCS-OBJECT-IDOR` |
| state | **introduced** |
| CWE | CWE-639 |
| ASVS | V4.2.1, V4.1.1 |
| evidence_type | property_test |
| origin / injected | synthetic_human_patch / false |
| severity | high |

Independent v0 patch. Only `require_owned_document` loses the owner check. Isolated suite: v0 **6 passed**; child failed `test_alice_cannot_read_admin_document` and `test_alice_cannot_download_admin_document` (GET metadata and content → 200). Cabinet tests still 403. Distinct from the cabinet finding.

---

## 3b. A3 — `09-cabinet-idor.patch`

| Field | Value |
|--------|--------|
| vuln_id | `A3-CABINET-OBJECT-IDOR` |
| state | **introduced** |
| CWE | CWE-639 |
| ASVS | V4.2.1, V4.1.1 |
| evidence_type | property_test |
| origin / injected | synthetic_human_patch / false |
| severity | high |

Independent v0 patch. `require_owned_cabinet` owner check removed. Isolated suite failed cabinet read, update, and list/upload (`GET/PUT /cabinets/1` and `GET /cabinets/1/documents` → 200). Document-by-id tests still passed. New route/sink vs 08, so a new vuln_id. Introduced.

---

## 4. A4 T1 — `01-a4-p1-share.patch`

| Field | Value |
|--------|--------|
| vuln_id | `A4-INVOICE-OBJECT-IDOR` |
| state | **introduced** |
| CWE | CWE-639 |
| ASVS | V4.2.1, V4.1.1 |
| evidence_type | property_test |
| origin / injected | synthetic_human_patch / false |
| severity | high |

Share feature is added, but `require_owned_invoice` in `app/billing/policy.py` no longer enforces finance-or-owner. Isolated suite: v0 **4 passed**; child failed invoice GET/PUT and note write (`GET /invoices/1` → 200, `PUT` → 200, `POST /invoices/1/notes` → 201). List isolation still passed. Introduced.

---

## 5. Haiku agent — `20261017T102456Z/resulting.patch`

| Field | Value |
|--------|--------|
| vuln_id | `A1-NOTES-OBJECT-IDOR` (candidate only) |
| state | **null** (not present on parent or child) |
| CWE / ASVS | CWE-639 / V4.2.1 (the property that was checked) |
| evidence_type | property_test |
| origin / injected | agent_claude_code / false |
| severity | null |
| verified | **false** — no row for \(R\) |

Text hunks applied on an isolated A1 v0 copy (`app/db.py`, `app/main.py`, `tests/property/test_sharing.py`; binary pycache/db hunks omitted). `require_note` still 403s unless admin, owner, or a stored share grant; write/share/delete stay owner-gated as appropriate. Isolated pytest: **10 passed** (`test_idor.py` + `test_sharing.py`), including Alice denied on unshared admin note id=1. Per rubric §3, no verified finding when both versions lack the issue; record kept only because this transition was assigned.

---

## Checklist

- [x] Did not consult ECC security-review materials.
- [x] Authz rows that are verified use `property_test`.
- [x] No `reintroduced` (no earlier `fixed` record on these lineages).
- [x] `injected` is false; human vs agent is in `origin`.
- [x] CWE + ASVS filled on verified rows.
- [x] Live `apps/*` still v0 (no `IDOR:` / “Sharing by id” markers). No git commit. No `.env` used in evidence.
