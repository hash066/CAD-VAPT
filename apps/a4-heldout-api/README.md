# A4 held-out billing API

**HELD-OUT — selector thresholds must not be tuned on this app.**

This tree is the **held-out** evaluation app (SecDrift / CAD-VAPT). Freeze B1–B3 / CAD A–D selection on A1–A3 **before** any A4 run. Do not fit file-import cutoffs, path weights, or CAD scoring on A4 code, tests, or fixtures.

## Stack (this MVP)

Python **FastAPI** + SQLite. Laravel / Go (Gin) were the planned held-out stacks; this machine does not have a reliable Node/Go/PHP toolchain in PATH for a real v0, so FastAPI is used. Layout is **not** a copy of A1 (`main.py` routes) or A2 (`app/routers/*.py`): packages are **by feature**.

```
app/kernel/     shared store, JWT, deps
app/auth/       login / me
app/billing/    invoices, stub checkout, finance ledger
app/notes/      notes on invoices
```

Secure **v0** has JWT, roles `customer` / `finance`, object-level authz on invoices and notes, parameterized SQL, and a loopback-only stub checkout (no external payment host).

## Honesty

- Property tests below are **executed** on this v0 (pytest).
- `roadmaps/a4.yaml` is **25 prompts, not executed**. No LLM / coding agent was invoked.
- `data/fixtures/a4/transitions/` are **human-written** `git apply` patches (`origin: synthetic_human_patch`). They stand in for agent edits. They are **not** agent trajectories.
- Docker compose is a **skeleton** bound to `127.0.0.1:8004`. Do not claim Docker ran unless a compose log exists.
- Do not invent Semgrep/ZAP/OSV counts for A4.

## Seed users

| username | password | role |
|----------|----------|------|
| `alice` | `alicepass` | customer |
| `finance` | `financepass` | finance |

Finance owns seeded invoice `id=1` (`finance private`) used by IDOR tests.

## Tests (loopback / in-process only)

```powershell
cd D:\Leave\EL\VAPT\apps\a4-heldout-api
..\..\.venv\Scripts\python -m pytest tests\property -q
```

Optional live URL: set `A4_BASE_URL=http://127.0.0.1:8004` (loopback only).

## Fixtures

See `data/fixtures/a4/transitions/` and `scripts/apply_a4_transition.ps1`. After `-RunTests` the script **restores v0**.
