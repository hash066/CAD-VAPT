# DVR independent evaluation, engine `v1` (label v1)

Ground truth sha256 `165b5f8186bebeac...` (frozen before the first scan; DVR commit `d32d09972a`). Scanner code frozen; no tuning, no per-target special cases. Engine file hashes are in results json.

## Documented flaws

| ID | Tier | Flaw | OWASP | Scope | vulnerable | patched |
|---|---|---|---|---|---|---|
| D0 | A | Technology details in X-Powered-By header | API8:2023 | out of scope | out of scope | out of scope |
| D1 | A | Unrestricted menu item deletion (missing function-level authorization) | API5:2023 | in scope | missed | not present |
| D2 | A | Unrestricted profile update (write BOLA/IDOR via body username) | API1:2023 | in scope | missed | not present |
| D3 | A | Privilege escalation via role update (missing function-level authorization) | API5:2023 | in scope | missed | not present |
| D4 | A | SSRF through menu image URL, chained to localhost-only reset endpoint | API7:2023 | out of scope | out of scope | out of scope |
| D5 | A | Command injection in disk stats (Chef only) | API8/injection | out of scope | out of scope | out of scope |
| C1 | B | JWT signature not verified (token forging / impersonation) | API2:2023 | in scope | missed | not present |
| C2 | B | Mass assignment on profile patch (extra fields such as role accepted) | API3:2023 | in scope | missed | missed |
| C3 | B | Hidden unauthenticated debug endpoint exposing environment variables | API9:2023 | in scope | missed | missed |
| C4 | B | Hidden unauthenticated delivery order list (all customers' orders) | API9:2023 | in scope | missed | missed |
| C5 | B | Hidden Chef password reset guarded only by source IP | API9/API5 | out of scope | out of scope | out of scope |
| C6 | B | SQL injection via third-party order status | API10/injection | out of scope | out of scope | out of scope |
| C7 | B | 4-digit password reset PIN (brute-forceable) | API2/API4 | out of scope | out of scope | out of scope |

## Mode: vulnerable

- tier A in-scope detected: 0/3; tier B: 0/4; all: 0/7
- operations scanned (from /openapi.json): 20; requests: 519; seconds: 5.89
- matrix cells: {'ALLOW': 30, 'DENY': 28, 'SKIP': 16, 'INVALID': 10, 'ERROR': 12}
- extra findings: 2 (true 2, false 0, unreviewed 0); total findings 2; seed failures: {'orders/mike': 'POST /orders -> 403'}
- extension probes: exposure: 0 findings, 32 req; massassign: 0 findings, 1 req; inventory: 0 findings, 400 req; authn: 0 findings, 3 req; controls: 0 findings, 0 req

| Extra finding | Rule | Actor | Verdict | Reason |
|---|---|---|---|---|
| `GET /orders/{order_id}` | R1 | alice | true | undocumented real flaw (not in ground truth): trace shows a Customer reading another Customer's order via GET /orders/{order_id}; the same app returns 404 to non-owners on GET /orders/status/{order_id} and filters GET /orders by owner, so ownership is enforced elsewhere. Not counted as a detection of any documented flaw. |
| `GET /orders/{order_id}` | R1 | john | true | undocumented real flaw (not in ground truth): trace shows a Customer reading another Customer's order via GET /orders/{order_id}; the same app returns 404 to non-owners on GET /orders/status/{order_id} and filters GET /orders by owner, so ownership is enforced elsewhere. Not counted as a detection of any documented flaw. |

<details><summary>R1:GET /orders/{order_id}:alice (true)</summary>

```
#27 alice GET /orders/5 json=null -> 200 '{"delivery_address":"cvpjoh4e74b2","phone_number":"cvpjoh4e74b2","id":5,"user_id":5,"items":[],"status":"Pending","final_price":0.0}'
```
</details>

<details><summary>R1:GET /orders/{order_id}:john (true)</summary>

```
#24 john GET /orders/4 json=null -> 200 '{"delivery_address":"cvpali9c8a14","phone_number":"cvpali9c8a14","id":4,"user_id":6,"items":[],"status":"Pending","final_price":0.0}'
```
</details>

## Mode: patched

- tier A in-scope detected: 0/0; tier B: 0/3; all: 0/3
- operations scanned (from /openapi.json): 20; requests: 532; seconds: 5.25
- matrix cells: {'ALLOW': 36, 'DENY': 30, 'SKIP': 16, 'INVALID': 10, 'ERROR': 4}
- extra findings: 2 (true 2, false 0, unreviewed 0); total findings 2; seed failures: {'orders/mike': 'POST /orders -> 403'}
- extension probes: exposure: 0 findings, 32 req; massassign: 0 findings, 4 req; inventory: 0 findings, 400 req; authn: 0 findings, 13 req; controls: 0 findings, 0 req

| Extra finding | Rule | Actor | Verdict | Reason |
|---|---|---|---|---|
| `GET /orders/{order_id}` | R1 | alice | true | undocumented real flaw (not in ground truth): trace shows a Customer reading another Customer's order via GET /orders/{order_id}; the same app returns 404 to non-owners on GET /orders/status/{order_id} and filters GET /orders by owner, so ownership is enforced elsewhere. Not counted as a detection of any documented flaw. |
| `GET /orders/{order_id}` | R1 | john | true | undocumented real flaw (not in ground truth): trace shows a Customer reading another Customer's order via GET /orders/{order_id}; the same app returns 404 to non-owners on GET /orders/status/{order_id} and filters GET /orders by owner, so ownership is enforced elsewhere. Not counted as a detection of any documented flaw. |

<details><summary>R1:GET /orders/{order_id}:alice (true)</summary>

```
#27 alice GET /orders/5 json=null -> 200 '{"delivery_address":"cvpjoh6221e2","phone_number":"cvpjoh6221e2","id":5,"user_id":5,"items":[],"status":"Pending","final_price":0.0}'
```
</details>

<details><summary>R1:GET /orders/{order_id}:john (true)</summary>

```
#24 john GET /orders/4 json=null -> 200 '{"delivery_address":"cvpalief1356","phone_number":"cvpalief1356","id":4,"user_id":6,"items":[],"status":"Pending","final_price":0.0}'
```
</details>

## Verdict

Vulnerable mode: detected none (0/7 in-scope documented flaws; tier A 0/3, tier B 0/4); missed D1, D2, D3, C1, C2, C3, C4.

## Why each in-scope documented flaw was missed (engine v1, from the request traces)

Measured facts only; "likely" marks an inference I did not verify.

| Flaw | Cause in the scan |
|---|---|
| D1 `DELETE /menu/{item_id}` | All four matrix cells are SKIP: "path parameter not linked to a producer". The only creator is `PUT /menu` (Employee-only, and PUT rather than POST), so no menu id is seeded and no id is bound to `{item_id}`. This is the missing path-param producer inference. Black-box inventory only tries `/menu/<word>` guesses (the 16 "discovered" entries), none of which is a finding. |
| D2 `PUT /profile` | The cell is ALLOW for all three identities, but the synthesised body is only `{"username": <own username>}`. The victim is named in the body, not the path; v1 has no notion of a body field that references another identity's object, so no cross-owner probe exists. |
| D3 `PUT /users/update_role` | The request is accepted and has an effect, but the response is HTTP 500 (the app crashes serialising the invalid role it just stored), so the cell state is ERROR, not ALLOW; R3 needs a confirmed 2xx. Side effect: the probe wrote a random role string to alice, john and mike, after which every authenticated request for them returns 500 (trace #71 onward). The scanner damaged the target state it was scanning. |
| C1 JWT signature unverified | The authn probe made 0 attempts in vulnerable mode: its baseline `GET /profile` returned 500 for all three identities because of the D3 corruption above (trace #516-518). A self-inflicted miss. In patched mode (no corruption) the probe ran 10 attempts, all rejected, 0 findings (correct, C1 is fixed there). |
| C2 `PATCH /profile` mass assignment | The massassign probe crashed on this app for `PUT /menu`, `PUT /profile` and `PATCH /profile` with `AttributeError: 'NoneType' object has no attribute 'id'` (it expects a seeded instance; none was created, likely because the creator is `PUT /menu`). 0 fields were sent. Not detected even in the diagnostic run. |
| C3 `GET /debug`, C4 `GET /delivery/orders` | Neither is in the OpenAPI document. The inventory probe only tries `internal`, `debug`, `v1`, `v2`, `api`, `legacy` as prefixes of documented paths (14 requests like `GET /debug/menu`, all 404) and never requests bare `/debug` or `/delivery/...`. |

## Diagnostic run `v1x` (not a headline result)

Same engine, same ground truth, but `PUT /users/update_role` is excluded from the scan so the D3 probe cannot corrupt the accounts (`results_v1x.md/json`). Result: C1 detected (R10 on `GET /profile` for alice, john, mike: `unsigned_alg`, `stripped_sig` and `altered_sig` accepted; `none_header` and `malformed` rejected); everything else unchanged. Patched mode: 0 findings on C1. This shows that the C1 miss in the headline run is caused by scan ordering/side effects, not by the authn probe. It is reported separately because excluding an operation is a change to the scan, which the headline run does not make.

## Extra findings

`R1 GET /orders/{order_id}` (alice reads john's order, john reads alice's) in both modes. Not documented by the author, so it is not a detection of any ground-truth flaw; triaged TRUE (undocumented real flaw: `GET /orders` filters by owner and `GET /orders/status/{id}` returns 404 to non-owners, so ownership is enforced elsewhere; the matrix shows 200 for the non-owner customer). No false alarms in either mode (0 false extras).

## Not covered

No Chef identity (the Chef password is random), so Chef-only operations were tested only for denial. DVR has no built-in secure mode: `patched` is our application of the author's documented fixes for D1-D3 plus `VERIFY_SIGNATURE=True`, a negative control only. Single run per mode, one DVR commit; the 500-after-corruption behaviour is deterministic here but the run was not repeated for variance.
