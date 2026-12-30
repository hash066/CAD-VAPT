# Enterprise scale stress test (authz scanner on generated companies)

> **Scale stress test on synthetic subjects, same author as the scanner and the generator. NOT independent evidence; the numbers do not support a claim about real-world applications.**

- seeds 7001..7030 (30 companies), generator is deterministic
- scanner: `authz` as found on disk at run time; `authz/engine.py` sha256 `2b5c9c5bd020084a` (other agents were editing it concurrently, so this pins what was actually measured)
- run: python -m enterprise.study --n 30 --base-seed 7001

## Headline

| measure | value |
|---|---|
| faults injected (ground truth by construction) | 53 |
| faults detected | 53 |
| **recall** | 1.0 |
| distinct (rule, operation) findings | 56 |
| true-positive (rule, op) pairs | 56 |
| false-positive (rule, op) pairs, all rules | 0 |
| **precision**, all rules incl. extension probes R6+ | 1.0 |
| false-positive pairs among core rules R1-R5 | 0 |
| precision, core rules R1-R5 only | 1.0 |
| decoy (harmless look-alike) ops / flagged by R1-R5 | 44 / 0 |
| clean companies / with any finding | 5 / 0 |
| companies with seed failures / probe errors | 0 / 0 |
| total requests / scan seconds | 18789 / 192.3 |

## Recall by injected fault kind

| kind | detected | injected | recall |
|---|---|---|---|
| ADMIN_OPEN | 7 | 7 | 1.0 |
| CROSS_TENANT_LIST | 7 | 7 | 1.0 |
| MISSING_OWNER_DELETE | 13 | 13 | 1.0 |
| MISSING_OWNER_READ | 7 | 7 | 1.0 |
| MISSING_OWNER_UPDATE | 15 | 15 | 1.0 |
| NO_AUTH_LIST | 1 | 1 | 1.0 |
| NO_AUTH_READ | 3 | 3 | 1.0 |

## False-positive (rule, op) pairs

- none

## Per company

| seed | company | faults | detected | missed | FP pairs | decoys flagged |
|---|---|---|---|---|---|---|
| 7001 | Northgate Freight Ltd | 4 | 4 | - | - | 0 |
| 7002 | Quillon Logistics GmbH | 2 | 2 | - | - | 0 |
| 7003 | Tidewell Analytics Ltd | 1 | 1 | - | - | 0 |
| 7004 | Brightwater Textiles Ltd | 2 | 2 | - | - | 0 |
| 7005 | Tidewell Foods Co | 4 | 4 | - | - | 0 |
| 7006 | Brightwater Publishing Ltd | 4 | 4 | - | - | 0 |
| 7007 | Tidewell Energy GmbH | 2 | 2 | - | - | 0 |
| 7008 | Cobaltine Capital Ltd | 1 | 1 | - | - | 0 |
| 7009 | Aspenhall Energy Co | 0 | 0 | - | - | 0 |
| 7010 | Brightwater Publishing GmbH | 3 | 3 | - | - | 0 |
| 7011 | Lumera Analytics Ltd | 1 | 1 | - | - | 0 |
| 7012 | Solstice Marine Holdings | 3 | 3 | - | - | 0 |
| 7013 | Brightwater Logistics GmbH | 3 | 3 | - | - | 0 |
| 7014 | Ironvale Marine Ltd | 1 | 1 | - | - | 0 |
| 7015 | Solstice Analytics GmbH | 1 | 1 | - | - | 0 |
| 7016 | Tidewell Freight GmbH | 2 | 2 | - | - | 0 |
| 7017 | Harborline Publishing Co | 1 | 1 | - | - | 0 |
| 7018 | Cobaltine Analytics Ltd | 1 | 1 | - | - | 0 |
| 7019 | Redfern Publishing Co | 2 | 2 | - | - | 0 |
| 7020 | Quillon Mining GmbH | 0 | 0 | - | - | 0 |
| 7021 | Lumera Foods Holdings | 0 | 0 | - | - | 0 |
| 7022 | Harborline Energy Ltd | 3 | 3 | - | - | 0 |
| 7023 | Quillon Capital Ltd | 0 | 0 | - | - | 0 |
| 7024 | Redfern Logistics Co | 1 | 1 | - | - | 0 |
| 7025 | Redfern Freight GmbH | 1 | 1 | - | - | 0 |
| 7026 | Aspenhall Publishing Ltd | 1 | 1 | - | - | 0 |
| 7027 | Redfern Biotech GmbH | 0 | 0 | - | - | 0 |
| 7028 | Ironvale Publishing Group | 4 | 4 | - | - | 0 |
| 7029 | Solstice Logistics Ltd | 1 | 1 | - | - | 0 |
| 7030 | Cobaltine Textiles Holdings | 4 | 4 | - | - | 0 |

## Limits

- Faults are drawn from seven kinds that the scanner's own rule set was designed around; recall measures agreement with those kinds, not coverage of real vulnerability classes.
- The generator and scanner share an author and a mental model (canary-marker matrix); both could share blind spots.
- Scope files give the scanner login credentials and privileged paths, as in an engagement; it never reads generator code.
- Policy has only `own`/`none` scopes for employees, so a by-design cross-user share is never present.
- One scan per company; the scanner itself is randomized only through marker hex, so run-to-run variance was not measured.
