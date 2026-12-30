# Synthetic enterprises: scale stress test + honey-record tripwire

Package `enterprise/` (new; touches nothing else in the repo except `tests/enterprise/` and `data/enterprise/`).
Everything is fictional, in-process (ASGI `TestClient`, fresh sqlite per build, no sockets, no real systems).

> **Labels that apply to every number produced here.** The scan results are a *scale stress test on synthetic
> subjects, same author as the scanner and the generator, NOT independent evidence.* The tripwire numbers are a
> *demo-level measurement with a scripted attacker, NOT a claim in the paper.*

## What exists

| file | role |
|---|---|
| `enterprise/gen.py` | Seeded generator of fictional "company" FastAPI services: fake employees/departments, 2-4 of {documents, invoices, expenses, tickets, cloud buckets, contracts}, a policy table, injected faults and decoys. Ground truth is `Company.faults` (by construction). `build_app(company)` -> `(app, store)`. |
| `enterprise/study.py` | Runs the real `authz` scanner (`Scanner` + `oracles.findings`, black-box through OpenAPI and a scope built from the company) on N companies and scores it. |
| `enterprise/tripwire.py` | `seed_honey` (convert some rows into honey rows owned by a decoy employee, ids interleaved with real ids) and `HoneyTripwire` (pure ASGI middleware: alarm when a response discloses a honey marker to a non-owner; never blocks). |
| `enterprise/demo.py` | Scripted attacker / benign user, the cinematic timeline, and the 30-company measurement. |
| `tests/enterprise/` | pytest, about 40 s total. |
| `data/enterprise/` | `results.{json,md}` (scan), `tripwire.{json,md}` (tripwire). |

Fault kinds: `MISSING_OWNER_READ/UPDATE/DELETE` (R1), `NO_AUTH_READ` (R2, R1 accepted), `CROSS_TENANT_LIST` (R4),
`NO_AUTH_LIST` (R5), `ADMIN_OPEN` (R3). Decoys (`SOFT_DENY`, `OWN_DATA`, `ECHO`) are harmless 200 look-alikes of a
denial and are *not* faults, so they test precision.

## Run

```bash
export PYTHONPATH=.                                   # PowerShell: $env:PYTHONPATH='.'
python -m enterprise.study --n 30                     # ~2.5 min -> data/enterprise/results.{json,md}
python -m enterprise.demo --seed 7001                 # cinematic single intrusion
python -m enterprise.demo --seed 7001 --pace 0.05     # with pauses between events
python -m enterprise.demo --seed 7001 --budget 8      # "low and slow" attacker (8 ids per collection)
python -m enterprise.demo --measure --n 30            # ~3 min -> data/enterprise/tripwire.{json,md}
python -m pytest tests/enterprise -q
```

Seeds are `7001..7030` by default (`--base-seed` to change). The generator is a pure function of the seed.

## Scoring rules

- A fault is *detected* when the scanner reports a rule in the fault's `primary` set on the fault's exact operation.
- A distinct `(rule, operation)` finding is a true positive when its operation carries an injected fault whose
  `rules` set contains that rule; otherwise it is a false positive. Precision is reported with all rules (including
  extension probes R6+) and with core rules R1-R5 only.
- Decoy operations flagged by R1-R5, and clean (zero-fault) companies with any finding, are reported separately.
- `results.json` pins the sha256 of `authz/engine.py` as measured, because other work edits it concurrently.

## Limits (read before quoting anything)

- Generator and scanner share an author and the canary-marker mental model. Faults are drawn from kinds the scanner's
  rules were built around, so recall measures agreement, not coverage of real vulnerability classes. A perfect score
  here shows the harness runs at scale and that the 44 decoys did not trip it; it does not discriminate between a good
  and a very good scanner.
- Employee policy has only `own`/`none` scopes, so legitimate cross-user sharing (a common source of real false
  positives) is not modelled.
- The tripwire sees disclosure of honey rows only. Write-only faults (update/delete without ownership check) are
  invisible to it, and an attacker who learns the `HNY-xxxxxxxx` pattern or filters by owner id evades it.
- The attacker is a fixed read-only script and the benign user is one workflow, so a zero false-alarm count is not a
  false-alarm rate. Benign alarms in companies with a cross-tenant list fault are real disclosures of honey rows, not noise.
- Honey rows were not present during the scan study (scans ran on honey-free companies).
