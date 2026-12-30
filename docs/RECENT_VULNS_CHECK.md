# Does the project withstand recent (2026) advisories for its own stack?

Checked 2026-11-22. Scope: the six repository apps and the Python packages they run on, in-process only (no network scanning, no third-party host). Nothing was upgraded or changed in the apps.

## 1. What I could and could not establish about "October"

I searched the web for Starlette, FastAPI, PyJWT, python-multipart, uvicorn and API-authorization (BOLA) disclosures. **No advisory dated October 2026 turned up** for these packages. The ones found are dated May to September 2026 (the BOLA search found only a May 2026 preprint and an October update of a vendor knowledge-base page, not an incident). If you need October specifically, check the GitHub Security Advisories pages of Kludex/starlette and jpadilla/pyjwt, and NVD, directly; the NVD pages returned empty shells to my fetch tool.

## 2. Advisories found, and how well each was verified

| Advisory | Package and fix | Verification level | Applies to our code? |
|---|---|---|---|
| CVE-2026-54283: unbounded urlencoded form parsing (limits only on multipart); unauthenticated resource exhaustion, CVSS 7.5 per a Docker Scout page | Starlette/FastAPI; fixed version not stated on the page (patched versions default to 1000 fields and 1 MB) | primary page read (Docker Scout) | **Yes, confirmed here (section 4)** |
| CVE-2026-48710 "BadHost": host validation bypass, May 2026 | Starlette | search summaries only (NVD page unreadable); mechanism unconfirmed; a CISA KEV claim came from one news site and is unverified | Related behaviour observed (section 4), link to the CVE unconfirmed |
| CVE-2026-48817: access control flaw in `HTTPEndpoint` dispatch, fixed in Starlette 1.1.0 | Starlette | search summaries only | No: apps use function routes, no `HTTPEndpoint` (grep) |
| CVE-2026-48818: SSRF in `StaticFiles` on Windows, fixed in 1.1.0 | Starlette | search summaries only | No: no `StaticFiles` (grep) |
| CVE-2026-48526 (public key used as HMAC secret, fixed PyJWT 2.13.0), CVE-2026-102272 (bypass of that fix, fixed 2.14.0), CVE-2026-48523 (PyJWK flow, fixed 2.13.0) | PyJWT | primary pages read (GitLab advisory DB), dates 15 Jun and 29 Sep 2026 | No: every `jwt.decode` pins one algorithm (HS256, 6 of 6 apps), shared-secret key, no PyJWK or JWKS client (grep); the mixed-algorithm precondition is absent |
| python-multipart, uvicorn | | nothing found in the search | not assessed beyond that |

Installed versions here: Starlette 1.0.0, FastAPI 0.136.1, PyJWT 2.12.1 (below the 2.13.0 and 2.14.0 fixes, but the preconditions above are absent), python-multipart 0.0.26, uvicorn 0.46.0. The apps' own `requirements.txt` files pin older versions (for example FastAPI 0.115.6, PyJWT 2.10.1), so the tests ran on newer packages than the apps declare. That mismatch is a finding in itself.

## 3. Method

`scripts/probe_recent_advisories.py` (in-process, TestClient): a foreign `Host` header on every parameterless GET and its trailing-slash variant; unauthenticated urlencoded bodies with 500, 2,000 and 20,000 fields on every multipart operation; a static scan of every `jwt.decode`. Plus two diagnostics run by hand (same code): 200,000 fields, and the installed parser's source. Results: `data/runs/recent_advisories.md`, `data/runs/recent_advisories_<app>.json`.

## 4. Results

**Unbounded form parsing before authentication (matches the mechanism of CVE-2026-54283).** On A1, A3 and A5, each of which has an upload route, an unauthenticated urlencoded body to that route returns 401 but is parsed first: 0.3 s at 20,000 fields and 3.2 s at 200,000 fields on A1, against 0.03 s for 200,000 fields sent to a route without form parameters (`/auth/login`, 422). The cost grows linearly with the field count. The installed Starlette 1.0.0 source confirms why: its urlencoded `FormParser` has no field or size limit, while its multipart parser does. A2, A4 and A6 have no multipart route and were not exposed in this test. This is a confirmed, reproducible resource-consumption exposure in our apps as run here.

**Host-header-controlled redirects.** With a foreign `Host` header, every trailing-slash request (for example `/notes/`) returns a 307 whose `Location` is `http://evil.example/notes`, on all six apps (3 to 6 of 6 to 12 requests per app, always the trailing-slash variants). This is Starlette's slash redirect building the URL from the Host header. It is Host-header injection in the sense of OWASP's guidance (it matters for cache poisoning and for any link built from the request host). It shows that no host validation is in place; whether it is the CVE-2026-48710 flaw is unconfirmed.

**Mitigations tested in-process on A1:** adding Starlette's `TrustedHostMiddleware` with the expected hosts turns the foreign-host request into a 400 and leaves normal requests working (401 without a token); setting `redirect_slashes = False` removes the redirect (404). Both worked.

**JWT configuration:** pinned algorithm on 6 of 6 apps, no JWK or JWKS use.

## 5. Recommended fixes (not applied)

1. Upgrade Starlette (the advisories name 1.1.0 for two of the flaws; confirm the fixed version for CVE-2026-54283 on the advisory itself) and raise the FastAPI pin accordingly; rerun the 78-test suite and the probes afterwards.
2. Add a request body size limit in front of upload routes, and reject urlencoded bodies on multipart-only routes.
3. Add `TrustedHostMiddleware` with explicit hosts (or disable slash redirects).
4. Upgrade PyJWT to 2.14.0 or later even though the preconditions are absent here.
5. Align each app's `requirements.txt` with what is actually tested.

## 6. What this does not show

No scan of any external system. The Starlette findings other than CVE-2026-54283 rest on search summaries, because the NVD pages could not be read. The behavioural findings are real for the installed versions; I did not install patched versions to confirm that they close them, because that is a download from PyPI that you should approve. Nothing here is a test of whether our apps are "safe", only of these named issues.

## 7. Re-run on patched packages (executed 2026-11-22, isolated `.venv-b5` only)

With your approval I installed `starlette>=1.1.0` and `pyjwt>=2.14.0` into `.venv-b5` (not your main Python). pip resolved Starlette 1.10.0 and PyJWT 2.15.1 (FastAPI stayed 0.136.1). The environment still reports unrelated dependency warnings from packages it inherits from the system (tensorflow, supafunc); they do not involve these apps. The earlier results are kept in `data/runs/advisory_before_patch/`; `data/runs/recent_advisories.md` now shows the patched run.

| Check | Starlette 1.0.0 (before) | Starlette 1.10.0 (after) |
|---|---|---|
| Urlencoded `FormParser` has `max_fields` and `max_part_size` | no | yes |
| Unauthenticated urlencoded flood on upload routes (A1, A3, A5) | 401, parsed first, 0.3 s at 20,000 fields (3.2 s at 200,000 on A1), linear growth | 400 at 2,000 and 20,000 fields in about 0.02 s, flat |
| Foreign `Host` header gives a redirect to that host on trailing-slash requests | yes, all six apps | **unchanged**, same counts on all six apps |
| All six apps' own property tests | 84 of 84 passed earlier on the installed 1.0.0 | **84 of 84 pass** (16, 8, 17, 11, 16, 16) |
| JWT config (one pinned algorithm, no JWK) | 6 of 6 | 6 of 6 |

Conclusions: upgrading Starlette closes the form-parsing exposure (the check now fails the oversized body early instead of parsing it) and breaks none of the 84 tests. It does not change the Host-header redirect, so that needs an application-side fix (`TrustedHostMiddleware` with explicit hosts, which I verified on A1, or disabling slash redirects). I did not pin Starlette 1.1.0 specifically, so I cannot say which version first closed the form issue; the behaviour is verified on 1.10.0. No app file or `requirements.txt` was changed. To adopt the fix, raise the pins in each app's `requirements.txt` and add the host middleware, then re-run the suite.
