# CAD-VAPT: Change-Aware Differential access-control testing for REST APIs

CAD-VAPT finds **broken access control** in REST APIs (OWASP API1:2023 BOLA,
API5:2023 function-level authorization, and missing authentication) and tells you
**which access rules a code change broke**. It is black-box: it reads the
service's OpenAPI document and a small scope file with test accounts, and talks
to the API over HTTP.

```
python -m authz scan --target configs/targets/a1.yaml --base-url http://127.0.0.1:8000
```

```
A1 Notes API: 11 operations, 153 requests in 1.86s
  [CRITICAL] R1 CWE-639  BOLA: bob can DELETE /notes/{note_id} on alice's notes  (victims: alice, admin)
  [CRITICAL] R1 CWE-639  BOLA: bob can PUT /notes/{note_id} on alice's notes  (victims: alice, admin)
  [HIGH    ] R1 CWE-639  BOLA: bob can GET /notes/{note_id} on alice's notes  (victims: alice, admin)
  ...
```

## Paper

The research paper is in [`paper/`](paper/README.md). **The manuscript is
`paper/cadvapt-authz.tex`** (IEEE Access / IEEEtran) — compile it on Overleaf to
get the PDF. Its editable source is `paper/cadvapt-authz.md`. Supporting
material (preregistrations, rebuttal kit, real-app comparison) is indexed in
[`docs/`](docs/README.md).

## How it works

1. **Log in** as every identity in the scope file (for example two ordinary users
   and one admin), plus an anonymous identity.
2. **Seed canaries.** Each identity creates its own objects through the API,
   parents first (a cabinet before its documents). Every text field and uploaded
   file carries a unique marker. Canaries are never shared and use
   least-exposure values, so any access to them by another ordinary user is
   unintended by construction.
3. **Probe.** Every operation is sent as every identity against every owner's
   canary. Mutating probes get a fresh canary each, so probes cannot interfere.
4. **Confirm the effect, not the status code.**
   * A read counts only if the owner's marker is in the response, or the
     response is byte-identical to the owner's own response.
   * A write counts only if the owner, reading the object back, sees the
     attacker's marker.
   * A delete counts only if the owner's read-back returns 404.
   * A child create counts only if a new object id comes back.
   * Privileged endpoints count only if the response matches the privileged
     user's response or leaks other users' data.

   A 2xx without an observed effect is kept as `ALLOW?` and is never reported.
5. **Access-control matrix.** The result is a matrix of
   (operation × actor × owner) → `ALLOW` / `ALLOW?` / `DENY` / `INVALID` / `ERROR`.
   Rules R1–R5 turn it into findings, each with a curl proof of concept.
6. **Diff two versions.** Scan the parent and child of a change and compare the
   matrices. Cells that moved from denied to confirmed access are privilege
   escalations introduced by that change. New endpoints, which have no
   baseline, are judged by the single-version rules.

| Rule | Meaning | CWE |
|---|---|---|
| R1 | Ordinary user has confirmed access to another identity's object | CWE-639 |
| R2 | Anonymous request has confirmed access to an object | CWE-306 |
| R3 | Ordinary user reaches a privileged surface named in the scope file | CWE-285 |
| R4 | Collection or search response to an ordinary user contains others' objects | CWE-639 |
| R5 | Anonymous 2xx on an operation that is secured or not declared public | CWE-306 |

## Console

```
python -m authz ui          # http://127.0.0.1:8765
```

Pick a target and a version: a human-written change, an AI agent's change, or a
seeded authorization bug. Run the scan and the console shows:

* the matrix, with breaches in red and rings around cells that were denied in v0;
* the findings, each with the requests that confirm it and a copyable PoC;
* a *Study results* tab with the evaluation tables.

For a real-HTTP demo, start a target in one terminal and paste its URL into
*Live URL*:

```
python -m authz serve-target --target configs/targets/a1.yaml --patch data/fixtures/a1/transitions/01-a1-p1-share.patch --port 8000
```

Live scans are restricted to loopback addresses. See [docs/DEMO.md](docs/DEMO.md) for a five-minute demo script.

## Scope files

`configs/targets/*.yaml` describe an engagement: login recipe, test identities
(with `privileged: true` for admin-like roles), privileged path patterns, and
public paths. `factory` and `provision` are only used by the in-process
transport that the batch study uses to boot hundreds of versions quickly. The
scanning code path is identical for live HTTP.

## Evaluation

```
python -m authz.study --workers 8     # every version: scanner, baseline, truth oracle, property tests
python -m authz.analyze               # -> data/authz/results.md, results.json
```

The corpus covers four FastAPI services (`apps/a1`–`a4`):

* **Versions:**
  * the secure v0 of each service;
  * 40 AST-generated authorization mutants (`authz/mutate.py`): 31 that weaken
    a check, and 9 benign `SOFT_DENY` controls that answer 200 without data;
  * human-written changes with independent labels;
  * 200 patches written by two AI coding agents (Claude Code; Qwen3 via Nebius)
    from pre-registered prompts.
* **Comparators:**
  * a token-swap baseline in the style of Autorize, with two verdict rules
    (`authz/baselines.py`);
  * an ablation without effect confirmation;
  * the services' hand-written v0 property tests.
* **Ground truth:** a separate white-box oracle (`authz/truth.py`) that inspects
  the database and the files the service writes. Results are in
  [data/authz/results.md](data/authz/results.md); the paper draft is in
  [paper/cadvapt-authz.md](paper/cadvapt-authz.md).

## Layout

| Path | Role |
|---|---|
| `authz/spec.py` | OpenAPI model, resource-kind graph, schema-driven request synthesis |
| `authz/engine.py` | Canary seeding, probing, effect confirmation, matrix |
| `authz/oracles.py` | Rules R1–R5, version diff, curl PoCs |
| `authz/target.py` | Scope files, live and in-process transports |
| `authz/cli.py` | `scan`, `diff`, `serve-target`, `ui` |
| `authz/mutate.py` | Authorization mutation operators |
| `authz/baselines.py` | Token-swap baseline |
| `authz/truth.py` | White-box ground-truth oracle (evaluation only) |
| `authz/study.py`, `evaluate.py`, `analyze.py` | Batch study and reports |
| `authz/server.py`, `authz/ui/` | Local console |
| `apps/` | Target services A1–A4 and their hand-written property tests |
| `data/fixtures/` | Human-written and AI-agent patches with sidecar labels |

The earlier version of this repository was a regression-test *selector*. Its
README is kept at [docs/SELECTOR_README.md](docs/SELECTOR_README.md), and its
code (`cad_vapt/`, `pipeline/`) is unchanged.

## Ethics and scope

Only scan systems you own or are authorized to test. The live console refuses
non-loopback URLs. The study runs entirely against local copies of the bundled
services.
