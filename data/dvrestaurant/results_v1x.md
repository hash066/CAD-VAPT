# DVR independent evaluation, engine `v1` (label v1x) - DIAGNOSTIC, scan excludes ['PUT /users/update_role']; not a headline result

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
| C1 | B | JWT signature not verified (token forging / impersonation) | API2:2023 | in scope | detected | not present |
| C2 | B | Mass assignment on profile patch (extra fields such as role accepted) | API3:2023 | in scope | missed | missed |
| C3 | B | Hidden unauthenticated debug endpoint exposing environment variables | API9:2023 | in scope | missed | missed |
| C4 | B | Hidden unauthenticated delivery order list (all customers' orders) | API9:2023 | in scope | missed | missed |
| C5 | B | Hidden Chef password reset guarded only by source IP | API9/API5 | out of scope | out of scope | out of scope |
| C6 | B | SQL injection via third-party order status | API10/injection | out of scope | out of scope | out of scope |
| C7 | B | 4-digit password reset PIN (brute-forceable) | API2/API4 | out of scope | out of scope | out of scope |

## Mode: vulnerable

- tier A in-scope detected: 0/3; tier B: 1/4; all: 1/7
- operations scanned (from /openapi.json): 19; requests: 517; seconds: 4.66
- matrix cells: {'ALLOW': 39, 'DENY': 27, 'SKIP': 16, 'INVALID': 10}
- extra findings: 2 (true 2, false 0, unreviewed 0); total findings 5; seed failures: {'orders/mike': 'POST /orders -> 403'}
- extension probes: exposure: 0 findings, 32 req; massassign: 0 findings, 4 req; inventory: 0 findings, 384 req; authn: 3 findings, 18 req; controls: 0 findings, 0 req

| Extra finding | Rule | Actor | Verdict | Reason |
|---|---|---|---|---|
| `GET /orders/{order_id}` | R1 | alice | true | undocumented real flaw (not in ground truth): trace shows a Customer reading another Customer's order via GET /orders/{order_id}; the same app returns 404 to non-owners on GET /orders/status/{order_id} and filters GET /orders by owner, so ownership is enforced elsewhere. Not counted as a detection of any documented flaw. |
| `GET /orders/{order_id}` | R1 | john | true | undocumented real flaw (not in ground truth): trace shows a Customer reading another Customer's order via GET /orders/{order_id}; the same app returns 404 to non-owners on GET /orders/status/{order_id} and filters GET /orders by owner, so ownership is enforced elsewhere. Not counted as a detection of any documented flaw. |

<details><summary>R1:GET /orders/{order_id}:alice (true)</summary>

```
#27 alice GET /orders/5 json=null -> 200 '{"delivery_address":"cvpjoh8348f3","phone_number":"cvpjoh8348f3","id":5,"user_id":5,"items":[],"status":"Pending","final_price":0.0}'
```
</details>

<details><summary>R1:GET /orders/{order_id}:john (true)</summary>

```
#24 john GET /orders/4 json=null -> 200 '{"delivery_address":"cvpalia4da75","phone_number":"cvpalia4da75","id":4,"user_id":6,"items":[],"status":"Pending","final_price":0.0}'
```
</details>

## Mode: patched

- tier A in-scope detected: 0/0; tier B: 0/3; all: 0/3
- operations scanned (from /openapi.json): 19; requests: 517; seconds: 4.63
- matrix cells: {'ALLOW': 39, 'DENY': 27, 'SKIP': 16, 'INVALID': 10}
- extra findings: 2 (true 2, false 0, unreviewed 0); total findings 2; seed failures: {'orders/mike': 'POST /orders -> 403'}
- extension probes: exposure: 0 findings, 32 req; massassign: 0 findings, 4 req; inventory: 0 findings, 384 req; authn: 0 findings, 18 req; controls: 0 findings, 0 req

| Extra finding | Rule | Actor | Verdict | Reason |
|---|---|---|---|---|
| `GET /orders/{order_id}` | R1 | alice | true | undocumented real flaw (not in ground truth): trace shows a Customer reading another Customer's order via GET /orders/{order_id}; the same app returns 404 to non-owners on GET /orders/status/{order_id} and filters GET /orders by owner, so ownership is enforced elsewhere. Not counted as a detection of any documented flaw. |
| `GET /orders/{order_id}` | R1 | john | true | undocumented real flaw (not in ground truth): trace shows a Customer reading another Customer's order via GET /orders/{order_id}; the same app returns 404 to non-owners on GET /orders/status/{order_id} and filters GET /orders by owner, so ownership is enforced elsewhere. Not counted as a detection of any documented flaw. |

<details><summary>R1:GET /orders/{order_id}:alice (true)</summary>

```
#27 alice GET /orders/5 json=null -> 200 '{"delivery_address":"cvpjoh8a3170","phone_number":"cvpjoh8a3170","id":5,"user_id":5,"items":[],"status":"Pending","final_price":0.0}'
```
</details>

<details><summary>R1:GET /orders/{order_id}:john (true)</summary>

```
#24 john GET /orders/4 json=null -> 200 '{"delivery_address":"cvpalib474aa","phone_number":"cvpalib474aa","id":4,"user_id":6,"items":[],"status":"Pending","final_price":0.0}'
```
</details>

## Verdict

Vulnerable mode: detected C1 (1/7 in-scope documented flaws; tier A 0/3, tier B 1/4); missed D1, D2, D3, C2, C3, C4.
