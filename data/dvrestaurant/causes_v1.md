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
