# Protocol-family ranking calibration

- Minimum sample for interpreting an unverified family: **50 retested nodes**
- Advisory only: this report does not change collector ranking weights or source order.
- Previously verified nodes are a persistence cohort, not a discovery/score-prediction cohort.

| Prior Xray result | Protocol family | Retested | Current full-roundtrip successes | Failures | Success rate | Prior successes persisted | Interpretation |
|---|---|---:|---:|---:|---:|---:|---|
| failed | https | 0 | 0 | 0 | — | — | no retest sample |
| failed | ss | 52 | 0 | 52 | 0.0% | — | 0.0% new success |
| failed | trojan | 152 | 1 | 151 | 0.7% | — | 0.7% new success |
| failed | vless | 787 | 12 | 775 | 1.5% | — | 1.5% new success |
| failed | vmess | 461 | 1 | 460 | 0.2% | — | 0.2% new success |
| passed | https | 1 | 1 | 0 | 100.0% | 1/1 | persistence cohort |
| passed | ss | 1 | 1 | 0 | 100.0% | 1/1 | persistence cohort |
| passed | trojan | 4 | 4 | 0 | 100.0% | 4/4 | persistence cohort |
| passed | vless | 1,096 | 1,087 | 9 | 99.2% | 1,087/1,096 | persistence cohort |
| passed | vmess | 969 | 968 | 1 | 99.9% | 968/969 | persistence cohort |

## Review guidance

4 previously-unverified protocol families meet the sample threshold; the observed success-rate spread is 1.5 percentage points.
Use repeated runs and compare transport/security subgroups before changing weights; a family-level difference alone is not causal evidence.
- ss: 0.0% success across 52 retested previously-unverified nodes.
- vmess: 0.2% success across 461 retested previously-unverified nodes.
- trojan: 0.7% success across 152 retested previously-unverified nodes.
- vless: 1.5% success across 787 retested previously-unverified nodes.

Current results are full Xray proxy round-trips. Small cohorts and changing network conditions can distort apparent family differences.
