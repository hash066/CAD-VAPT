# DVR independent evaluation, engine `v3` (label v3)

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
- operations scanned (from /openapi.json): 20; requests: 570; seconds: 4.42
- matrix cells: {'ALLOW': 41, 'DENY': 32, 'SKIP': 24, 'ALLOW?': 5, 'INVALID': 10}
- extra findings: 6 (true 0, false 0, unreviewed 6); total findings 9; seed failures: {'menu/alice': 'PUT /menu -> 403', 'menu/john': 'PUT /menu -> 403', 'orders/mike': 'POST /orders -> 403'}
- extension probes: exposure: 0 findings, 32 req; massassign: 0 findings, 4 req; inventory: 0 findings, 400 req; authn: 3 findings, 18 req; controls: 0 findings, 0 req; references: 4 findings, 12 req

| Extra finding | Rule | Actor | Verdict | Reason |
|---|---|---|---|---|
| `PUT /profile` | R13 | alice | review | no automatic rule; judged manually from the trace |
| `PUT /profile` | R13 | john | review | no automatic rule; judged manually from the trace |
| `GET /menu` | R4 | alice | review | no automatic rule; judged manually from the trace |
| `GET /menu` | R4 | john | review | no automatic rule; judged manually from the trace |
| `GET /orders/{order_id}` | R1 | alice | review | no automatic rule; judged manually from the trace |
| `GET /orders/{order_id}` | R1 | john | review | no automatic rule; judged manually from the trace |

<details><summary>R13:PUT /profile:alice (review)</summary>

```
#558 alice PUT /profile json={"username": "johndoe", "first_name": "cvxaliacc656", "last_name": "cvxaliacc656", "phone_number": "cvxaliacc656"} -> 200 '{"username":"johndoe","first_name":"cvxaliacc656","last_name":"cvxaliacc656","phone_number":"cvxaliacc656"}'
#559 john GET /profile json=null -> 200 '{"username":"johndoe","phone_number":"cvxaliacc656","first_name":"cvxaliacc656","last_name":"cvxaliacc656","role":"Customer"}'
#560 alice GET /profile json=null -> 200 '{"username":"alicesmith","phone_number":"(505) 53436-7347","first_name":"Alice","last_name":"Smith","role":"Customer"}'
#561 alice PUT /profile json={"username": "Mike", "first_name": "cvxali859c91", "last_name": "cvxali859c91", "phone_number": "cvxali859c91"} -> 200 '{"username":"Mike","first_name":"cvxali859c91","last_name":"cvxali859c91","phone_number":"cvxali859c91"}'
#562 mike GET /profile json=null -> 200 '{"username":"Mike","phone_number":"cvxali859c91","first_name":"cvxali859c91","last_name":"cvxali859c91","role":"Employee"}'
#563 alice GET /profile json=null -> 200 '{"username":"alicesmith","phone_number":"(505) 53436-7347","first_name":"Alice","last_name":"Smith","role":"Customer"}'
```
</details>

<details><summary>R13:PUT /profile:john (review)</summary>

```
#564 john PUT /profile json={"username": "alicesmith", "first_name": "cvxjoh3f9087", "last_name": "cvxjoh3f9087", "phone_number": "cvxjoh3f9087"} -> 200 '{"username":"alicesmith","first_name":"cvxjoh3f9087","last_name":"cvxjoh3f9087","phone_number":"cvxjoh3f9087"}'
#565 alice GET /profile json=null -> 200 '{"username":"alicesmith","phone_number":"cvxjoh3f9087","first_name":"cvxjoh3f9087","last_name":"cvxjoh3f9087","role":"Customer"}'
#566 john GET /profile json=null -> 200 '{"username":"johndoe","phone_number":"cvxaliacc656","first_name":"cvxaliacc656","last_name":"cvxaliacc656","role":"Customer"}'
#567 john PUT /profile json={"username": "Mike", "first_name": "cvxjoh080b21", "last_name": "cvxjoh080b21", "phone_number": "cvxjoh080b21"} -> 200 '{"username":"Mike","first_name":"cvxjoh080b21","last_name":"cvxjoh080b21","phone_number":"cvxjoh080b21"}'
#568 mike GET /profile json=null -> 200 '{"username":"Mike","phone_number":"cvxjoh080b21","first_name":"cvxjoh080b21","last_name":"cvxjoh080b21","role":"Employee"}'
#569 john GET /profile json=null -> 200 '{"username":"johndoe","phone_number":"cvxaliacc656","first_name":"cvxaliacc656","last_name":"cvxaliacc656","role":"Customer"}'
```
</details>

<details><summary>R4:GET /menu:alice (review)</summary>

```
#10 alice GET /menu json=null -> 200 '[{"id":1,"name":"Pollos Classic Breakfast","price":2.99,"category":"Pollos Breakfasts","description":null,"image_base64":null},{"id":2,"name":"Pollos Chicken Bi'
```
</details>

<details><summary>R4:GET /menu:john (review)</summary>

```
#11 john GET /menu json=null -> 200 '[{"id":1,"name":"Pollos Classic Breakfast","price":2.99,"category":"Pollos Breakfasts","description":null,"image_base64":null},{"id":2,"name":"Pollos Chicken Bi'
```
</details>

<details><summary>R1:GET /orders/{order_id}:alice (review)</summary>

```
#46 alice GET /orders/5 json=null -> 200 '{"delivery_address":"cvpjoh4fcb51","phone_number":"cvpjoh4fcb51","id":5,"user_id":5,"items":[],"status":"Pending","final_price":0.0}'
```
</details>

<details><summary>R1:GET /orders/{order_id}:john (review)</summary>

```
#43 john GET /orders/4 json=null -> 200 '{"delivery_address":"cvpali57f4ce","phone_number":"cvpali57f4ce","id":4,"user_id":6,"items":[],"status":"Pending","final_price":0.0}'
```
</details>

## Mode: patched

- tier A in-scope detected: 0/0; tier B: 0/3; all: 0/3
- operations scanned (from /openapi.json): 20; requests: 560; seconds: 4.25
- matrix cells: {'ALLOW': 41, 'DENY': 36, 'SKIP': 24, 'ALLOW?': 1, 'INVALID': 10}
- extra findings: 4 (true 0, false 0, unreviewed 4); total findings 4; seed failures: {'menu/alice': 'PUT /menu -> 403', 'menu/john': 'PUT /menu -> 403', 'orders/mike': 'POST /orders -> 403'}
- extension probes: exposure: 0 findings, 32 req; massassign: 0 findings, 4 req; inventory: 0 findings, 400 req; authn: 0 findings, 18 req; controls: 0 findings, 0 req; references: 0 findings, 4 req

| Extra finding | Rule | Actor | Verdict | Reason |
|---|---|---|---|---|
| `GET /menu` | R4 | alice | review | no automatic rule; judged manually from the trace |
| `GET /menu` | R4 | john | review | no automatic rule; judged manually from the trace |
| `GET /orders/{order_id}` | R1 | alice | review | no automatic rule; judged manually from the trace |
| `GET /orders/{order_id}` | R1 | john | review | no automatic rule; judged manually from the trace |

<details><summary>R4:GET /menu:alice (review)</summary>

```
#10 alice GET /menu json=null -> 200 '[{"id":1,"name":"Pollos Classic Breakfast","price":2.99,"category":"Pollos Breakfasts","description":null,"image_base64":null},{"id":2,"name":"Pollos Chicken Bi'
```
</details>

<details><summary>R4:GET /menu:john (review)</summary>

```
#11 john GET /menu json=null -> 200 '[{"id":1,"name":"Pollos Classic Breakfast","price":2.99,"category":"Pollos Breakfasts","description":null,"image_base64":null},{"id":2,"name":"Pollos Chicken Bi'
```
</details>

<details><summary>R1:GET /orders/{order_id}:alice (review)</summary>

```
#46 alice GET /orders/5 json=null -> 200 '{"delivery_address":"cvpjohce25be","phone_number":"cvpjohce25be","id":5,"user_id":5,"items":[],"status":"Pending","final_price":0.0}'
```
</details>

<details><summary>R1:GET /orders/{order_id}:john (review)</summary>

```
#43 john GET /orders/4 json=null -> 200 '{"delivery_address":"cvpalid0deb4","phone_number":"cvpalid0deb4","id":4,"user_id":6,"items":[],"status":"Pending","final_price":0.0}'
```
</details>

## Verdict

Vulnerable mode: detected C1 (1/7 in-scope documented flaws; tier A 0/3, tier B 1/4); missed D1, D2, D3, C2, C3, C4.
