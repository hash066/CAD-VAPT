# Open-source FastAPI app candidates (shortlist from GitHub, read-only browsing)

Browsed on 2026-11-22 with the built-in browser. Nothing was downloaded or run. You clone and vet the code yourself, because executing someone else's code is your decision. Facts below are what the repository pages showed.

| | fastapi/full-stack-fastapi-template | nsidnev/fastapi-realworld-example-app |
|---|---|---|
| URL | https://github.com/fastapi/full-stack-fastapi-template | https://github.com/nsidnev/fastapi-realworld-example-app |
| License (page) | MIT | MIT |
| Popularity (page) | 9.2k forks | 3.1k stars, 742 forks |
| State | actively maintained (agent-skill folders and recent tooling in the tree) | archived read-only since 2022-08-21; owner says it is complete |
| Stack | FastAPI, SQLModel, PostgreSQL, JWT, React front end | FastAPI, PostgreSQL via asyncpg, Alembic, Poetry |
| Authorization model (from README) | users and items, superuser admin dashboard | articles, comments, profiles, favorites: author-only edit and delete |
| Tests | pytest | pytest, README shows 90 tests |
| Harness fit | per-user objects plus an admin role, the same shape as A1 to A4 | different shape: author ownership, follow relationships |

## Why neither drops straight into our harness

Our probe, trace and DWS code expect an app factory `create_app(db_path, jwt_secret)` on SQLite, login at `/auth/login` with JSON, and tests under `tests/property`. Both candidates need PostgreSQL (the README of the second one starts it with Docker). So each needs an adapter: either a small PostgreSQL instance for the run, or a configuration change that points SQLModel or SQLAlchemy at SQLite. The first adaptation is one to two hours of work per app, and the probe needs each app's own login route and seeded users configured.

## If you decide to include one

1. Vet it: read `backend/app` (or `app/`), `LICENSE`, and the dependency list. Pick a commit and record its hash.
2. Clone outside this repository, for example `git clone https://github.com/fastapi/full-stack-fastapi-template D:\Leave\EL\VAPT_external\fsf-template`, then `git -C D:\Leave\EL\VAPT_external\fsf-template rev-parse HEAD` and send me the hash.
3. Tell me when it is there. I will write the adapter and the evaluation, and report it as a real-world replication with its limits (one commit, our fault operators, adapter changes listed).

## What this would and would not prove

A real-world app answers the external-validity objection in `docs/critical_review.md` (four small apps we wrote). It does not fix the independence problem on its own, so run the blind fault author on it as well. The paper should state the app name, license, commit hash and every adapter change.
