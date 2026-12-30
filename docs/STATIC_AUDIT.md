# Static authorization audit (source-code analysis)

`pipeline/static_authz_audit.py` is a plain AST audit of a FastAPI app directory. It never imports or runs app
code. It maps to the course units "source code analysis" and "vulnerability analysis" (white-box review of
authentication, object-level and function-level authorization, mass assignment and caching headers).

    python -m pipeline.static_authz_audit apps/a1-notes-api      # JSON list of findings

Finding schema: `{rule, severity_hint, file, line, route, message, cwe, owasp_api}`. `route` is
`"METHOD /path"`, `fn:<name>` for a guard/dependency function, or `*mw:<name>` for a middleware.
`diff_findings(parent, child)` keys findings on `(rule, route)` and is used for differential evaluation.

## How it works

1. Parse every `.py` under `<app_dir>/app` (skipping tests, venvs, data). Build a function table (module level,
   nested, methods) and a pydantic class table.
2. Enumerate routes: decorators `X.get|post|put|patch|delete("<path>")` (router prefix from `APIRouter(prefix=)`),
   path parameters from `{name}`, handler = decorated function.
3. Resolve calls by name: `f(...)` to non-method functions, `x.f(...)` to methods or functions named `f`;
   route handlers are never call targets. Closure depth is 3 hops (handler -> a -> b -> c), also following
   `Depends(...)` parameters.
4. Constant-false branches (`if False:`, `x and False`) are treated as dead code; checks inside them do not count.

## Rules, with false-positive (FP) and false-negative (FN) risk

| rule | what it reports | CWE / OWASP API | FP risk | FN risk |
|---|---|---|---|---|
| `missing-auth` | route (not health/login/version/docs-like) with no Depends target that has a live 401 raise within 3 hops or is named `current_user`-like | CWE-306 / API2 | Public endpoints with other names (e.g. `/public/feed`) are flagged. Auth done by middleware or `include_router(dependencies=...)` is invisible here. | Name-like auth functions that do not actually check anything are trusted; the public-path allowlist can hide a really unauthenticated `/version`. |
| `missing-object-guard` | handler with an object path param (`*_id`) and no object guard in scope. A guard = a function with a live `raise HTTPException(403/404)` under an `if` that compares an owner/org/creator/author field (or `user["id"]`) with something non-constant. Applies when the method is POST/PUT/PATCH/DELETE, or the response model has an owner field, or another route guards the same param. | CWE-639 / API1 | Admin-only routes with path ids and a role guard only (flagged, since only an object guard counts); POST on genuinely public sub-resources; guard implemented in SQL (`WHERE owner_id=?` inside the store) is invisible. GET on public resources without owner fields is intentionally skipped. | Guards deeper than 3 hops; guard present but called conditionally; guard compares the wrong object; guards written with unrecognised key names (only `owner_id, org_id, creator_id, user_id, author_id, tenant_id, owner, account_id` and `user["id"]`). |
| `missing-role-guard` | route under `/admin`, `/finance`, `/manage`, `/internal`, `/staff` without a role guard (403 on a `role` compare, or a pure predicate such as `is_staff(user)` that compares role) | CWE-285 / API5 | Privileged-looking paths that are actually self-service. | Privileged routes with non-obvious paths; routes that swap one role dependency for a weaker one (`require_admin` -> `current_user`) on a non-privileged-looking path are not detected. |
| `mass-assignment` | handler param typed with a `BaseModel` that has a field in `owner_id, org_id, role, is_admin, tenant_id, user_id, creator_id, author_id`, where `body.<field>` (directly, through a local alias, or `**body.model_dump()`) reaches a store/create/update-style call. Suppressed when the route has a role guard (admin may set roles). | CWE-915 / API3 | Legitimate admin/staff-only setters whose role guard sits beyond 3 hops; trusted internal APIs. | Models built dynamically; values flowing through dicts or `setattr`; field names outside the list. |
| `public-cache` | a statement mentioning `Cache-Control` and a string containing `public` (header assignment, dict literal, middleware) | CWE-524 / API8 | Deliberately public static endpoints. | Header built from concatenation, or set through a framework helper that hides the string. |
| `check-after-effect` | in one handler, the first guard (callee with a guard in 2 hops, or inline guarded `raise`) occurs after a mutating call (`store.create/add/update/delete/set/...`, `persist_/delete_/write_...` helpers) | CWE-863 / API1 | Handlers that create a child object first and then verify a different object; guard placed in a `finally`/later by design. | Mutation hidden behind names outside the mutator vocabulary; effects through ORM unit-of-work objects. |
| `inverted-owner-compare` | in a deny branch (`if cond: raise 403/404`) an owner/identity compare uses `==`/`in`/`is` (should be `!=`); the polarity is flipped by `not` and by raising in the `else` branch | CWE-863 / API1 | Guards written as "deny if owner equals blocked user"; rare. | Inversions inside predicates that are not raise-guards. |
| `owner-compare-constant` | owner/org field of the loaded object compared with a non-None literal inside a guard | CWE-863 / API1 | System-owned objects (`owner_id == 0`) handled deliberately. | Widening done with non-literal values. |
| `dead-check` | a 401/403/404 raise under a constant-false condition | CWE-561 / API2 | Feature-flag stubs written as `if False:`. | Opaque predicates (`if DEBUG_OFF:`) are not evaluated. |
| `unscoped-list` | GET collection (no path param) returning a model with an owner field, calling a `list_*/all_*/find_*` store method none of whose arguments derives from the current user, no guard in scope and no owner compare in the handler | CWE-639 / API1 | Intentionally global listings of owned objects; scoping done inside the store by thread-local user. | Scoping that is present but wrong (wrong field, wrong user attribute); post-filtering done in a helper. |

General limitations: dynamic dispatch, decorators that wrap handlers, `include_router(prefix=...)` prefixes,
router-level dependencies passed in `include_router`, database-level (row level security / SQL `WHERE`) scoping,
and anything not expressed as an AST pattern are not modelled. Findings are hints for a reviewer, not proof of
exploitability; the dynamic property tests remain the oracle for exploitability.

## Development protocol and what was seen

Developed only on the six apps (v0) and the old validated mutants (`data/fixtures/mutants/<app>/transitions`,
`data/runs/mutant_validation*.csv`). No blind fixture, blind run output or `docs/DWS2_NOTE.md` was opened during
development. On that development corpus (not an evaluation): every old authorization-type mutant on a1-a4 was
reported by at least one rule (differential); the two path-traversal mutants (a1-13, a3-14) are outside the rule
set and are missed; the benign controls produced no new findings; v0 of a1-a4 produced no findings. Two v0
false positives found on a5/a6 during development were fixed in the audit (mutation vocabulary included
`execute`; owner-vs-owner compares were not recognised) before freezing. The frozen file hash is in
`data/runs/static_audit_freeze.sha256`; held-out results are in `data/runs/static_audit_results.md`.
