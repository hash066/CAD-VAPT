# Honey-record tripwire: demo-level measurement

> **Demo-level measurement on synthetic companies, same author, scripted (non-adaptive) attacker. NOT independent evidence and NOT a claim made in the paper.**

- 30 generated companies (seeds from generator); 3 honey rows armed per resource; honey ids interleaved with real ids
- *exploitable* = company has an injected fault that lets a logged-in low-privilege user read other people's rows (MISSING_OWNER_READ, NO_AUTH_READ, CROSS_TENANT_LIST), ground truth by construction
- 13 exploitable companies, 17 not; 9 companies have only update/delete faults, which a disclosure tripwire cannot see

| measure | full enumeration | low-and-slow (8 ids/collection) |
|---|---|---|
| exploitable companies alarmed | 13 / 13 | 8 / 13 |
| detection rate on exploitable | 1.0 | 0.6154 |
| exploitable, real rows leaked, NO alarm | 0 | 5 |
| median requests to first alarm | 16 | 5.5 |
| median real foreign rows leaked before first alarm | 0 | 0.0 |
| alarms in non-exploitable companies | 0 | 0 |
| real foreign rows disclosed in non-exploitable companies | 0 | 0 |

## Benign user (own-data workflow: list, read own, create, edit, delete)

- companies without a cross-tenant list fault: 24; alarms raised for the benign user: **0**
- companies with a cross-tenant list fault: 6; benign user alarmed in 6 (21 alarms). These are not noise: the faulty list really served honey rows to a non-owner. They would be counted as false alarms only if you define a false alarm by user intent instead of by disclosure.
- benign requests issued: 703

## Limits

- The attacker is a fixed script that reads; it never writes foreign rows and never adapts. An adaptive attacker that recognises the `HNY-xxxxxxxx` marker pattern, or filters by owner id, evades it.
- Disclosure of non-honey rows before the first honey hit is *not* alarmed; the leaked-before-alarm row shows how much.
- 'Real rows leaked before first alarm' counts rows from earlier responses only; when the first alarm comes from a cross-tenant *list* response, the real rows in that same response are not counted, so 0 understates that case.
- Write-only faults (update/delete without ownership check) produce no disclosure and no alarm.
- The benign user is one scripted workflow; real traffic diversity is not modelled, so a zero false-alarm count is not a rate estimate.
