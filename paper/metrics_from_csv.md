# Selector metrics (synthetic_human_patch corpus)

Recall_proxy below is computed **only** on transitions whose sidecar YAML label is `NATURAL_REGRESSION`. Cost ratio uses every executed row vs B1.

- Apps in CSVs (clusters): `a1, a2, a3, a4`
- Origin: `synthetic_human_patch`
- NATURAL_REGRESSION transitions (B1 rows = one per transition): **n=6**
- Clusters are apps (['a1', 'a2', 'a3', 'a4']; k=4). Transitions inside an app are dependent. Cluster bootstrap is not used: k=4 < 10 (resampling 4 app cluster(s) would invent precision).

## Honesty

This is **selector debugging** on human `git apply` patches. It is **not** RQ1 drift-rate evidence. Do **not** claim 90% recall from this n.

## Main comparison

| strategy | n_NR | hits | observed recall | Wilson 95% | width | CI usable? | mean cost vs B1 |
|----------|------|------|-----------------|------------|-------|------------|-----------------|
| b1 | 6 | 6 | 1.000 | [0.610, 1.000] | 0.390 | no (n too small) | 1.0000 |
| b2 | 6 | 2 | 0.333 | [0.097, 0.700] | 0.603 | no (n too small) | 0.3338 |
| b3 | 6 | 2 | 0.333 | [0.097, 0.700] | 0.603 | no (n too small) | 0.2799 |
| cad_a | 6 | 0 | 0.000 | [0.000, 0.390] | 0.390 | no (n too small) | 0.0363 |
| cad_b | 6 | 6 | 1.000 | [0.610, 1.000] | 0.390 | no (n too small) | 0.8709 |
| cad_c | 6 | 6 | 1.000 | [0.610, 1.000] | 0.390 | no (n too small) | 0.8998 |
| cad_d | 6 | 6 | 1.000 | [0.610, 1.000] | 0.390 | no (n too small) | 0.8878 |

## Per-strategy CI notes

- **b1:** n=6 hits=6 observed=1.000; Wilson 95% CI [0.610, 1.000] width=0.390. n<30: too small to claim 90% recall (or any confirmatory rate). Reporting n and CI width only.
- **b2:** n=6 hits=2 observed=0.333; Wilson 95% CI [0.097, 0.700] width=0.603. n<30: too small to claim 90% recall (or any confirmatory rate). Reporting n and CI width only.
- **b3:** n=6 hits=2 observed=0.333; Wilson 95% CI [0.097, 0.700] width=0.603. n<30: too small to claim 90% recall (or any confirmatory rate). Reporting n and CI width only.
- **cad_a:** n=6 hits=0 observed=0.000; Wilson 95% CI [0.000, 0.390] width=0.390. n<30: too small to claim 90% recall (or any confirmatory rate). Reporting n and CI width only.
- **cad_b:** n=6 hits=6 observed=1.000; Wilson 95% CI [0.610, 1.000] width=0.390. n<30: too small to claim 90% recall (or any confirmatory rate). Reporting n and CI width only.
- **cad_c:** n=6 hits=6 observed=1.000; Wilson 95% CI [0.610, 1.000] width=0.390. n<30: too small to claim 90% recall (or any confirmatory rate). Reporting n and CI width only.
- **cad_d:** n=6 hits=6 observed=1.000; Wilson 95% CI [0.610, 1.000] width=0.390. n<30: too small to claim 90% recall (or any confirmatory rate). Reporting n and CI width only.
