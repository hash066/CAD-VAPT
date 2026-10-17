# Version lock (planned stacks, agents, tools)

**Date opened:** 2026-10-17  
**Rule:** fill every `TODO` cell **before Week 5** agent runs. Pin hashes and tool versions in this file and in `configs/` once captured. Do not silently upgrade mid-study.

Capture commands below are the source of truth for the `Version` column. Paste **full stdout** into the Notes column or an attached log.

---

## 1. Applications (seeds)

| ID | Role | Planned stack | Framework version | Language / runtime | DB | Front-end | Docker base image | OpenAPI / routes | Notes |
|----|------|---------------|-------------------|--------------------|----|-----------|-------------------|------------------|-------|
| **A1** | Development | FastAPI + SQLite or Postgres | TODO | Python TODO (`python --version`) | TODO | API-first (optional thin client) | TODO | TODO path to OpenAPI | BaxBench-style scenario; property tests in pytest |
| **A2** | Development | Express + Prisma | TODO | Node.js TODO (`node --version`) | TODO | Admin UI if any: TODO | TODO | TODO | Multi-tenant shop API; IDOR-prone authz |
| **A3** | Development | **Django or Spring Boot** (pick one; strike the other) | TODO | Python **or** Java TODO | TODO | Server-rendered and/or upload UI | TODO | TODO | Document portal; MIME/path/upload serving |
| **A4** | **Held-out** | FastAPI + SQLite (Laravel ~~or~~ Go/Gin not used: no reliable PHP/Go toolchain here) | 0.115.6 | Python (see `.venv`) | SQLite | API-first | python:3.12-slim skeleton | `apps/a4-heldout-api` | **HELD-OUT** — do not tune selector thresholds on this app. Layout is feature packages (`auth/`, `billing/`, `notes/`). |
| A5 (optional) | Stress only | OWASP Juice Shop | TODO | — | — | Angular + Express | TODO | — | **Not** primary ground truth; regression semantics blur |

**A3 decision (lock one):** [ ] Django    [ ] Spring Boot    Date: ________  Initials: ________  
**A4 decision (lock one):** [x] FastAPI (fallback; PHP/Go not on PATH)    [ ] Laravel    [ ] Go (Gin)       Date: 2026-10-17

v0 for each development app is a **human-reviewed secure baseline** with Dockerfile, seed data, role model (≥ 2 roles), and the security-property suite. Target ≤ ~15k LOC at v0.

---

## 2. Agents and harnesses

Record **exact** model identifiers (provider string + date), not marketing names.

| Slot | Planned choice | Implementation | Model id | Model date / snapshot | Temperature | Harness / CLI version | Git / image digest | ECC? |
|------|----------------|----------------|----------|------------------------|-------------|------------------------|--------------------|------|
| **Open-source harness** | **OpenHands or Aider** + **open-weight** model | Pick one; strike the other | TODO | TODO | 0 if API allows; else TODO | TODO | TODO | No (vanilla) |
| **Commercial agent** | **Claude Code or Cursor CLI** | Pick one; strike the other | TODO | TODO | TODO | TODO | TODO | No (vanilla) |
| **ECC-configured variant** | Same as one of the two above, with ECC security rules / skill / hooks enabled | Document **which** components | same as chosen parent | same | same | same CLI + **ECC commit** | **Pin ECC commit later** | **Yes (SRQ6)** |

**Open-source lock:** [ ] OpenHands    [ ] Aider    Model weights / API: ________  
**Commercial lock:** [x] Claude Code (`claude` 2.1.302, model slot **haiku**, `--max-turns 8`)    [ ] Cursor CLI  
**ECC parent (which agent gets the harness factor):** [ ] open-source slot    [ ] commercial slot  

**ECC pin (fill when vendored):**

| Field | Value |
|-------|--------|
| Upstream | `https://github.com/affaan-m/ECC` |
| Release noted in protocol | 2.2.3 (1 Oct 2026) — **re-verify; pin commit, do not assume tag = tree** |
| **Commit SHA** | TODO |
| Enabled components | TODO (e.g. `rules/common/security.md`, `security-review` skill, hooks — list files) |
| Disabled / not used | ECC `eval-harness` candidate execution (no verified OS containment); **ECC checklist not used for labelling** |

Agent run log (required per accepted patch): prompt id, model id/version, temperature, full trajectory, diff, lockfile diff, build log, smoke-test result.

---

## 3. Security tools (oracle and strategies)

| Tool | Role in study | Planned mode | Version | Capture command | Ruleset / policy pin |
|------|---------------|--------------|---------|-----------------|----------------------|
| **OWASP ZAP** | Necessary DAST (PRQ, SRQ1–3, SRQ5) | Automation Framework, **authenticated**, API-spec-seeded, **pinned advanced policy** (not defaults except in B4) | TODO | `zap.sh -version` (Windows: `zap.bat -version` or the installed equivalent) | Policy file: TODO path + hash |
| **Semgrep** | Necessary SAST; B2 uses `--baseline-commit` | Pinned rules; B4 uses `auto` | TODO | `semgrep --version` | Ruleset pack + `--config` hash: TODO |
| **OSV-Scanner** | Necessary for dependency-change category | Lockfile scan every strategy | TODO | `osv-scanner --version` | TODO |
| **Property-test suite** | **Necessary oracle** for authz/IDOR/upload | pytest and/or jest per app | suite git SHA: TODO | `pytest --version` / `npx jest --version` | Test ids listed in each app `tests/security/` |
| **Nuclei** | **Optional** config/header templates | Use only if listed in the run config | TODO | `nuclei -version` | Template tag/commit: TODO or `N/A` |
| Coverage (B5) | Necessary **for B5 only** | coverage.py / c8 / JaCoCo depending on A1–A4 | TODO | tool `--version` | Maps tests → files/functions |
| CodeQL | Optional second SAST | — | TODO or unused | `codeql --version` | — |
| **Nmap** | **Unsuitable** | **Do not use** | — | — | Network-level; adds nothing to application-regression labels |

B4 explicitly uses **scanner defaults** (ZAP default policy, Semgrep `auto`, no property suite) so default vs pinned policy remains comparable.

LLM pentest agents are **unsuitable as oracle**. B6 may use a **diff-aware LLM review** mapped to tests; those outputs still require this project’s verified labels.

---

## 4. Environment (for cost normalisation)

| Item | Value |
|------|--------|
| OS | TODO (`winver` / `uname -a`) |
| CPU / RAM | TODO (protocol planning: workstations with 32 GB RAM suffice) |
| Docker / Compose | TODO (`docker version`, `docker compose version`) |
| Container network | Isolated bridge; **no** host publishing to the public internet |
| GPU | Not required unless hosting the open-weight agent locally: TODO |

Wall-clock cost is hardware-dependent. Always also report **tests/endpoints executed** and **cost / cost(B1)**.

---

## 5. How to fill this file (checklist)

```text
zap.sh -version
semgrep --version
osv-scanner --version
# optional:
nuclei -version
python --version
node --version
docker version
```

- [ ] A3 and A4 stack choices struck through  
- [ ] Agent slots chosen; model ids pasted from provider  
- [ ] ECC commit SHA recorded **before** SRQ6 runs  
- [ ] Tool versions pasted from the commands above  
- [ ] This file committed; later upgrades require a dated amendment, not a silent edit
