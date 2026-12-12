# Ranking calibration review

- Minimum sample size for interpreting a score band: **50 retested nodes**
- Score bands present: **12**
- This report is advisory only. It does not change ranking weights or rewrite generated subscriptions.

## Score-band outcomes

| Previous Xray result | Previous score band | Retested | Current roundtrip success | Current roundtrip failure | Prior successes persisted | Interpretation |
|---|---:|---:|---:|---:|---|
| failed | 0-19 | 0 | 0 (—) | 0 | — | No current retest sample |
| failed | 20-39 | 0 | 0 (—) | 0 | — | No current retest sample |
| failed | 40-59 | 1,571 | 22 (1.4%) | 1,549 | — | 1.4% new Xray success |
| failed | 60-79 | 535 | 0 (0.0%) | 535 | — | 0.0% new Xray success |
| failed | 80-99 | 70 | 0 (0.0%) | 70 | — | 0.0% new Xray success |
| failed | 100+ | 0 | 0 (—) | 0 | — | No current retest sample |
| passed | 0-19 | 0 | 0 (—) | 0 | — | No current retest sample |
| passed | 20-39 | 0 | 0 (—) | 0 | — | No current retest sample |
| passed | 40-59 | 0 | 0 (—) | 0 | — | No current retest sample |
| passed | 60-79 | 0 | 0 (—) | 0 | — | No current retest sample |
| passed | 80-99 | 0 | 0 (—) | 0 | — | No current retest sample |
| passed | 100+ | 368 | 340 (92.4%) | 28 | 340/368 (92.4%) | Persistence cohort |

## Review guidance

3 score bands meet the sample threshold. No adjacent drop greater than 15 percentage points was detected; preserve current weights until repeated runs support a change.

Current-roundtrip success and historical-success persistence are different metrics. A prior score can reflect verification evidence from an earlier run, so this report is a persistence/calibration check, not a causal benchmark. Compare multiple successful collection runs before changing weights.
