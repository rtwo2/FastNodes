# Protocol-family ranking calibration

- Minimum sample for interpreting an unverified family: **50 retested nodes**
- Advisory only: this report does not change collector ranking weights or source order.
- Previously verified nodes are a persistence cohort, not a discovery/score-prediction cohort.

| Prior Xray result | Protocol family | Retested | Current full-roundtrip successes | Failures | Success rate | Prior successes persisted | Interpretation |
|---|---|---:|---:|---:|---:|---:|---|
| failed | https | 1 | 0 | 1 | 0.0% | — | small sample (1/50) |
| failed | ss | 27 | 0 | 27 | 0.0% | — | small sample (27/50) |
| failed | trojan | 202 | 0 | 202 | 0.0% | — | 0.0% new success |
| failed | vless | 1,097 | 9 | 1,088 | 0.8% | — | 0.8% new success |
| failed | vmess | 446 | 13 | 433 | 2.9% | — | 2.9% new success |
| passed | https | 0 | 0 | 0 | — | — | no retest sample |
| passed | ss | 0 | 0 | 0 | — | — | no retest sample |
| passed | trojan | 16 | 16 | 0 | 100.0% | 16/16 | persistence cohort |
| passed | vless | 656 | 637 | 19 | 97.1% | 637/656 | persistence cohort |
| passed | vmess | 635 | 631 | 4 | 99.4% | 631/635 | persistence cohort |

## Review guidance

3 previously-unverified protocol families meet the sample threshold; the observed success-rate spread is 2.9 percentage points.
Use repeated runs and compare transport/security subgroups before changing weights; a family-level difference alone is not causal evidence.
- trojan: 0.0% success across 202 retested previously-unverified nodes.
- vless: 0.8% success across 1,097 retested previously-unverified nodes.
- vmess: 2.9% success across 446 retested previously-unverified nodes.

Current results are full Xray proxy round-trips. Small cohorts and changing network conditions can distort apparent family differences.
