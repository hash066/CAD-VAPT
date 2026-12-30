# Effect confirmation on benign 2xx controls (RQ2 re-run, H2)

Controls: 36 versions (36 scanned ok, 0 failed to scan), apps a1-a4, operators ACCEPTED_202, EMPTY_200, ERR_200, FAKE_OK. All answer 2xx without granting access.

| Oracle | Versions flagged | Rate | Wilson 95% |
|---|---|---|---|
| Confirmed matrix (core R1-R5) | 0 / 36 | 0.000 | [0.0, 0.0964] |
| No confirmation (ALLOW? counted) | 36 / 36 | 1.000 | [0.9036, 1.0] |
| Token swap, same status | 36 / 36 | 1.000 | [0.9036, 1.0] |
| Token swap, same body | 16 / 36 | 0.444 | [0.2954, 0.6042] |
| No confirmation, flags new vs v0 | 36 / 36 | 1.000 | [0.9036, 1.0] |
| Token swap (status), flags new vs v0 | 31 / 36 | 0.861 | [0.7134, 0.9392] |

H2 (confirmed flags 0; no-confirmation and token swap flag > 0): **HELD**.

## By operator (flagged / n)

| Operator | Confirmed | No confirmation | Token swap (status) |
|---|---|---|---|
| ACCEPTED_202 | 0/9 | 9/9 | 9/9 |
| EMPTY_200 | 0/9 | 9/9 | 9/9 |
| ERR_200 | 0/9 | 9/9 | 9/9 |
| FAKE_OK | 0/9 | 9/9 | 9/9 |

## By app (flagged / n)

| App | Confirmed | No confirmation | Token swap (status) |
|---|---|---|---|
| a1 | 0/8 | 8/8 | 8/8 |
| a2 | 0/8 | 8/8 | 8/8 |
| a3 | 0/12 | 12/12 | 12/12 |
| a4 | 0/8 | 8/8 | 8/8 |

Sanity, unmutated v0 of a1-a4 (n=4): confirmed 0, no-confirmation 0, token swap 4.

Method: one scan per version; the no-confirmation variant relabels every unconfirmed 2xx cell as access (`authz.baselines.noconf_rules`), since the engine has no switch. Token swap is `authz.baselines.SwapScanner`. Intervals are Wilson 95%. Versions that failed to scan are excluded from n.
