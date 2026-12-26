# Ranking calibration review

- Minimum sample size for interpreting a score band: **50 retested nodes**
- Score bands present: **12**
- This report is advisory only. It does not change ranking weights or rewrite generated subscriptions.

## Score-band outcomes

| Previous Xray result | Previous score band | Retested | Current roundtrip success | Current roundtrip failure | Prior successes persisted | Interpretation |
|---|---:|---:|---:|---:|---|
| failed | 0-19 | 712 | 0 (0.0%) | 712 | — | 0.0% new Xray success |
| failed | 20-39 | 0 | 0 (—) | 0 | — | No current retest sample |
| failed | 40-59 | 687 | 14 (2.0%) | 673 | — | 2.0% new Xray success |
| failed | 60-79 | 45 | 0 (0.0%) | 45 | — | Small sample (45/50) |
| failed | 80-99 | 8 | 0 (0.0%) | 8 | — | Small sample (8/50) |
| failed | 100+ | 0 | 0 (—) | 0 | — | No current retest sample |
| passed | 0-19 | 0 | 0 (—) | 0 | — | No current retest sample |
| passed | 20-39 | 0 | 0 (—) | 0 | — | No current retest sample |
| passed | 40-59 | 0 | 0 (—) | 0 | — | No current retest sample |
| passed | 60-79 | 0 | 0 (—) | 0 | — | No current retest sample |
| passed | 80-99 | 0 | 0 (—) | 0 | — | No current retest sample |
| passed | 100+ | 2,071 | 2,061 (99.5%) | 10 | 2,061/2,071 (99.5%) | Persistence cohort |

## Review guidance

2 score bands meet the sample threshold. No adjacent drop greater than 15 percentage points was detected; preserve current weights until repeated runs support a change.

Current-roundtrip success and historical-success persistence are different metrics. A prior score can reflect verification evidence from an earlier run, so this report is a persistence/calibration check, not a causal benchmark. Compare multiple successful collection runs before changing weights.
