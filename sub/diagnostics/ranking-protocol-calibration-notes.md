# Protocol-family ranking calibration

- Minimum sample for interpreting an unverified family: **50 retested nodes**
- Advisory only: this report does not change collector ranking weights or source order.
- Previously verified nodes are a persistence cohort, not a discovery/score-prediction cohort.

| Prior Xray result | Protocol family | Retested | Current full-roundtrip successes | Failures | Success rate | Prior successes persisted | Interpretation |
|---|---|---:|---:|---:|---:|---:|---|
| failed | https | 0 | 0 | 0 | — | — | no retest sample |
| failed | ss | 58 | 0 | 58 | 0.0% | — | 0.0% new success |
| failed | trojan | 128 | 0 | 128 | 0.0% | — | 0.0% new success |
| failed | vless | 704 | 4 | 700 | 0.6% | — | 0.6% new success |
| failed | vmess | 193 | 1 | 192 | 0.5% | — | 0.5% new success |
| passed | https | 1 | 1 | 0 | 100.0% | 1/1 | persistence cohort |
| passed | ss | 2 | 2 | 0 | 100.0% | 2/2 | persistence cohort |
| passed | trojan | 6 | 6 | 0 | 100.0% | 6/6 | persistence cohort |
| passed | vless | 1,170 | 1,160 | 10 | 99.1% | 1,160/1,170 | persistence cohort |
| passed | vmess | 1,138 | 1,135 | 3 | 99.7% | 1,135/1,138 | persistence cohort |

## Review guidance

4 previously-unverified protocol families meet the sample threshold; the observed success-rate spread is 0.6 percentage points.
Use repeated runs and compare transport/security subgroups before changing weights; a family-level difference alone is not causal evidence.
- ss: 0.0% success across 58 retested previously-unverified nodes.
- trojan: 0.0% success across 128 retested previously-unverified nodes.
- vmess: 0.5% success across 193 retested previously-unverified nodes.
- vless: 0.6% success across 704 retested previously-unverified nodes.

Current results are full Xray proxy round-trips. Small cohorts and changing network conditions can distort apparent family differences.
