# Publish plan — product + honest paper (agents)

**Audience:** Harshita, Nithin, Rayyan, supervisor, and any coding agent.  
**Locked ethics:** `docs/ethics-scope.md`, `docs/WHAT_IS_REAL.md`, `docs/preregistration.md`.  
**Hard rule:** never invent n, κ, recall, ZAP/Semgrep/nmap findings, Docker success, or agent labels. Skip-honest if a binary is missing.

**Status (2026-11-21):** In-tree product is **0.3.0** (retest/visual/MCP/dashboard). **PyPI upload is not done** (needs a human token). Paper draft is an **artifact + CAD-A miss + protocol**, not a confirmatory Q1 study. Agent corpus is **200 unlabeled** nonempty slots / **300** protocol. Dual human labelling is **not done**. Live DAST/SAST were **skipped** in the reported environment unless a new `tools_a1.json` says otherwise.

---

## 0. What “Q1” can and cannot mean here

**Do not tell faculty “we will polish the PDF and it becomes Q1.”**  
Q1 (TSE / TOSEM / ESE / ICSE / FSE research track) is a **data and validity** bar, not a writing bar.

| Track | Honest venue class | When it is true |
|-------|--------------------|-----------------|
| **P — Product** | GitHub Release + PyPI + Action + demo | Wheel installs; CI green; no secrets; loopback-only retest; docs match flags |
| **A — Artifact / tool** | ICSE/FSE **artifact or demo**, ICST/AST tool, workshop, undergrad conference | Reproducible CAD-A miss, schema 1.0.0, 200 unlabeled trajectories **described as unlabeled**, human-fixture selector debug |
| **Q — Confirmatory Q1** | TSE, TOSEM, Empirical Software Engineering, ICSE/FSE **research** | Dual-labelled verified regressions, pre-registered H1–H5 actually tested, A4 freeze eval, live oracles or documented skip **in the same tables**, literature from Scopus/Xplore, human κ |

Security flagships (S&P, USENIX Security, CCS, NDSS) are the **wrong venue**: this is RTS + a TestPlan, not a new attack or defense.

**IEEE Access** is not a substitute for Q1 SE. Do not treat Access as the quality bar.

If Track Q is required for the degree committee, the critical path is **labelling + live tools + held-out eval**, not more CLI features.

---

## 1. Current truth (do not “improve” by rewriting)

From `docs/WHAT_IS_REAL.md` and `paper/manuscript.md`:

- Selector debug on **human** patches (`origin=synthetic_human_patch`): B1/B2/B3/CAD-B/C/D **HIT** A1 T1 IDOR; **CAD-A MISS**. This is the one reproducible scientific result.
- `pipeline/metrics.py` **refuses** a 90% recall claim below n=30 NATURAL_REGRESSION rows. Wilson intervals are wide. **H1–H5 are not confirmed.**
- Agent inventory: **200** unique nonempty (app, prompt, provider); sidecars `label: unlabeled`. **Not RQ1 n.**
- Protocol still budgets a **third provider** (100 slots). Two providers are filled.
- Semgrep / OSV / ZAP: **skipped** (not on PATH). Finding count 0 means **not run**.
- B5/B6 **code** exists; they are not a labelled comparison until Track Q eval runs.
- A4 is **frozen**. Do not tune selector weights on A4.
- ECC is an **experimental factor**, never the labelling rubric.
- Literature matrix search date **2026-10-17**, **not** a Scopus/Xplore sweep.

Product leftover vs 0.2.0 wheel: `--retest`, `--visual`, dashboard Last retest, MCP `cad_vapt_visual_retest`, `cad_vapt.watch`. Those must ship in **0.3.0** or they are “repo only.”

---

## 2. Definition of done

### Track P — product publish (ship this first)

- [ ] `cad-vapt` **0.3.0** on PyPI (trusted publisher or human token; token never in git)
- [ ] GitHub Release with notes, wheel, `cad-vapt-visual-demo.mp4` linked, schema 1.0.0 unchanged
- [ ] `python -m pytest tests/cad_vapt tests/mcp tests/dashboard tests/pipeline -q` green on CI
- [ ] `docs/INTEGRATION.md` matches live flags (`--retest`, `--visual`, `--plan`, default `cad_d`)
- [ ] Action default `run: false` unless team re-confirms; `fetch-depth: 0` documented
- [ ] Loopback assert on every retest path (CLI, API, dashboard, MCP)
- [ ] Secret scan of sdist (`scripts/check_sdist.py`); no `.env`, no trajectories with keys
- [ ] CHANGELOG, LICENSE MIT, `docs/PYPI.md` accurate
- [ ] Demo: CLI select → six tool consoles or skip banners → popup → dashboard log (already recorded; re-record if UX changes)

### Track A — honest paper / artifact (can submit while labelling)

- [ ] Manuscript status line stays **exploratory** until Track Q gates pass
- [ ] Abstract reports **CAD-A miss + n and CI width**, never a 90% recall
- [ ] Artifact badge package: wheel, schema, A1 fixture, one CSV row, `WHAT_IS_REAL.md`
- [ ] Related work: run a **real** IEEE Xplore + ACM DL + Scopus query log (new date); do not fake coverage
- [ ] Camera-ready English; authors/supervisor emails filled by humans
- [ ] Replication appendix commands actually run on a clean clone

### Track Q — confirmatory (only then say “Q1 attempt”)

- [ ] Two **human** labellers finish `labeling/rubric.md` on agent transitions; supervisor adjudicates; **κ reported on the labelled set** (κ=1.00 on n=6 is **not** this)
- [ ] Verified-regression set \(R\) from labels, **not** from CAD-VAPT or B6
- [ ] Re-run `pipeline/experiment.py` + `pipeline/metrics.py` on labelled agent rows; print n, Wilson, cost vs B1
- [ ] A4 **eval-only** after freeze (no selector edits)
- [ ] B1 vs CAD-A–D vs B5 (and B6 as competitor) on the same transitions
- [ ] Live loopback ZAP **or** a table that still says skipped — never 0 findings as “clean”
- [ ] H1–H5 either confirmed, falsified, or **explicitly underpowered** with n
- [ ] Third provider **or** protocol amended in writing (“2 providers × 100 prompts”) so 300 is not silently 200
- [ ] Do not pool `injected: true` with natural regressions in headline tables

**Stop-go:** if labelled NATURAL_REGRESSION n stays ≪30, **do not submit Track Q**. Submit Track A.

---

## 3. Agent roster (parallel, freeze the contract)

Shared freeze: `cad_vapt/api.py` public names, TestPlan **schema 1.0.0** (additive fields only with a minor schema bump and tests). Do not retune selector on A4. Do not edit `data/fixtures/agent/**` labels except the labelling tools.

| Agent ID | Owner / spawn | Owns | Must not touch | Done when |
|----------|----------------|------|----------------|-----------|
| **P0-release** | Nithin + release agent | Version 0.3.0, CHANGELOG, `docs/PUBLISH.md`, `docs/PYPI.md`, GitHub Release checklist, `scripts/check_sdist.py` | Paper numbers, labelling, selector weights | Twine/trusted-publisher runbook; dry-run `python -m build` |
| **P1-ci** | Nithin | `.github/workflows/*`, action.yml, pytest job on PR, `if-no-files-found`, b5/b6 in action blurb | dashboard/, mcp/, argparse names | Green CI on a dummy PR |
| **P2-cli** | Harshita | `cad_vapt/cli.py`, `pipeline/select.py` help/exit 2/3, `tests/cad_vapt/test_cli.py` | mcp/, .github/ | `--help` documents visual/retest; quiet paths |
| **P3-dash** | Harshita | `dashboard/**`, `tests/dashboard/**` | mcp/, .github/ | Last retest + Open tool terminals documented; no attack URL field |
| **P4-mcp** | Rayyan | `mcp/**`, `tests/mcp/**` | dashboard/, CLI flags | `cad_vapt_visual_retest` in README; loopback reject tests |
| **P5-oracles** | Any + security-aware agent | New **pytest** files under `apps/a1-notes-api/tests/property/` (BFLA split, mass assignment, headers). Discovery only — selector must pick them without A4 fitting | `pipeline/selector.py` weights, A4, exploits | Tests fail on a **deliberate** local fixture patch; pass on v0 |
| **P6-tools** | Human on lab PC | Install Semgrep, nmap, ZAP **locally**; run `--retest` against `http://127.0.0.1:8000`; commit skip JSON **only if still missing** | Remote hosts, Nessus auto-start | `data/runs/tools_a1.json` updated from a real run |
| **P7-demo** | Demo agent | Re-record `docs/demo/cad-vapt-visual-demo.mp4` if P2–P4 change UX | HTML mock demos | Real conhost + dashboard; captions honest about skips |
| **R0-label** | **Two humans**, not an LLM | `labeling/` sheets, agreement log | ECC checklist as scores, B6 as GT | κ + adjudicated \(R\) |
| **R1-eval** | Eval agent **after** R0 | `pipeline/experiment.py`, `metrics.py`, `analysis/paper_tables.py`, `data/runs/*_experiment.csv` | Selector code, A4 weights | Tables with n and CI; no 90% line |
| **R2-lit** | Lit agent | `docs/literature-matrix.md` **new search date**, query log | Invented DOIs | Scopus/Xplore/ACM queries pasted |
| **R3-ms** | Paper agent | `paper/manuscript.md` only from R1 tables + WHAT_IS_REAL | Promoted recall | Status line matches Track A or Q |
| **R4-a4** | Eval agent | A4 **read-only** eval after freeze | Anything that trains CAD-D | Held-out table or explicit “not run” |
| **X-audit** | See §6 | Reviews only | Implementation | Written findings |

P5 oracles are **product + future paper oracles**. They are **not** Track Q results until labelled transitions exist.

---

## 4. Work packages (order)

```
Week 0  Honesty freeze: this file + WHAT_IS_REAL + manuscript status (done if you accept this plan)
Week 1  Track P: tests, docs, 0.3.0 build, CI, sdist secret check
Week 1  P5: split BFLA + mass-assignment pytest on A1 only (no selector tuning)
Week 2  Human PyPI + GitHub Release (P0) — product “published”
Week 2–6  R0 labelling (critical path for Track Q; cannot be parallelized with a coding agent)
Week 3  P6 live loopback tools on the lab machine
Week 3  R2 literature refresh
Week 6+ R1 eval + R4 A4 + R3 manuscript rewrite
Then    Track A submit immediately; Track Q only if n and κ gates pass
```

Labellers can start **now** on a sample of 20 agent patches to estimate κ and NATURAL_REGRESSION rate. If that sample is ~0 regressions, Track Q is **dead**; stay on Track A + product.

---

## 5. What coding agents should implement in Track P (concrete)

1. **Version bump** `pyproject.toml` → `0.3.0`; CHANGELOG: retest, visual terminals, dashboard log, MCP visual, watch, loopback.
2. **CI pytest** workflow (not only select Action) on `tests/cad_vapt tests/mcp tests/dashboard`.
3. **INTEGRATION.md** visual + retest copy-paste; remove stale “dashboard not started” if TEAM_PLAN still says that.
4. **TEAM_PLAN.md** status block: leftover product is **release**, not “dashboard/MCP from zero.”
5. **Oracle tests** (A1, loopback, no payloads beyond the existing pytest style):
   - `test_bfla.py` — Alice `GET /admin/users` → 403 (move out of `test_idor.py` if needed)
   - `test_mass_assign.py` — extra `owner_id` / `is_admin` ignored
   - `test_cache_headers.py` — `/auth/me` not publicly cacheable  
   Do **not** add JWT `alg=none` exploit code; if you add a test, only assert the **app rejects** a clearly invalid token using the app’s own crypto helpers.
6. **PyPI readme**: CAD-VAPT selects tests; it does not scan the internet.

Out of scope for publish week: third agent provider, Docker claims, Nessus daemon, remote nmap, IEEE camera-ready while unlabeled.

---

## 6. Audits you should request (I cannot launch these unless you say so)

Cursor only runs these when **you** explicitly ask in chat:

1. **Security Review** — loopback enforcement, MCP path jail, dashboard `resolve_local`, no secret in sdist, Nessus not started. Say: *“run a security review on uncommitted changes”* (or branch).
2. **Bugbot** — tests, CLI exit codes, dashboard poll, visual `CAD_VAPT_NO_WINDOWS`. Say: *“run Bugbot on the branch.”*

Recommended **third agent** (separate chat, different model): **paper-honesty auditor**. Prompt: *Read `docs/WHAT_IS_REAL.md`, `docs/preregistration.md`, `paper/manuscript.md`, `data/runs/paper_tables.md`. List every sentence that overclaims. Do not suggest fake n.*

Humans still required: **two labellers**, **PyPI token / trusted publisher**, **supervisor author list**, **ZAP/nmap install on the lab PC**.

---

## 7. Claims allowed in a press/faculty one-pager

**Allowed**

- Change-aware TestPlan JSON 1.0.0; CLI, GitHub Action, local dashboard, Cursor MCP.
- File-import selection can drop IDOR tests that do not import changed files (CAD-A miss, executed).
- Retest prompts pytest + optional Semgrep/ZAP/nmap/OSV on 127.0.0.1; missing tools skip; Nessus import JSON only.
- 200 real nonempty agent patches stored; **unlabeled**.

**Forbidden**

- 90% recall, 30% cost, “Q1 results,” “we found N vulnerabilities with ZAP,” “Nessus scanned,” “Docker evaluated,” “κ=1 proves reliability,” “300 labelled transitions.”

---

## 8. First commands (any agent, Track P)

```powershell
cd D:\Leave\EL\VAPT
$env:PYTHONPATH = "D:\Leave\EL\VAPT"
$env:CAD_VAPT_NO_WINDOWS = "1"
python -m pytest tests/cad_vapt tests/mcp tests/dashboard tests/pipeline -q
python -m cad_vapt --help
python -m build
python scripts/check_sdist.py
```

Do not `twine upload` without the human token owner.

---

## 9. Decision for the team

| If the committee wants | Do |
|------------------------|----|
| Something public next week | Track P (PyPI 0.3.0 + GitHub Release + demo mp4) |
| A citable PDF this semester | Track A (artifact + CAD-A miss + unlabeled corpus description) |
| “Q1 journal” | Start R0 labelling this week or drop the Q1 claim |

**Recommendation:** ship **Track P** and write **Track A**. Treat Track Q as a **follow-on study**, not this release.
