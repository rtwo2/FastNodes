# Source priority review — 2 January 2027

## Scope and sample

Reviewed the newest 200 completed successful runs of `.github/workflows/collect.yml`, excluding CI, Telegram publisher, and other auxiliary workflows. The sample is production runs #1842 through #1638, from 25 December 2026 16:00 UTC through 1 January 2027 22:00 UTC. The live/in-progress #1842 run was excluded.

Downloadable `fastnodes-build-and-run-logs` artifacts containing `source-health.csv` were available for 184/200 runs. Sixteen older run artifacts were unavailable under the retained artifact history. The 184 CSVs each contained 530 rows, covering all currently configured feeds in every available observation: 97,520 source/run records. No metrics were inferred for the 17 unavailable artifacts.

## Aggregated results

| Measure | 184-run total | Mean per available run |
|---|---:|---:|
| Parsed configurations | 314,591,094 | 1,709,734.21 |
| Advertised unique connection profiles | 194,610,340 | 1,057,664.89 |
| First-winner unique profiles | 46,874,784 | 254,754.26 |
| Independent source-group corroboration associations | 97,929,437 | 532,225.20 |

The totals are associations attributed to individual feeds in individual runs. They are not a count of globally distinct nodes across the whole multi-day period. A profile can be seen in more than one feed and more than one run.

| Source-health status | Observations |
|---|---:|
| healthy | 95,878 |
| fetch-failed | 1,316 |
| empty-body | 244 |
| fetched-but-unparsed | 40 |
| extracted-but-rejected | 32 |
| healthy-with-provider-errors | 10 |
| **Total** | **97,520** |

Of 530 feeds, 431 had at least one first-winner contribution; 98 had zero first-winner contribution but positive independent corroboration; one feed had neither. This distinction matters: a feed that never wins a profile can still add corroboration from an independent upstream group.

## Ranking method

The first 100 source positions are ranked by mean per-run `unique` (first-winner endpoint-auth profile count), followed by mean `corroborated`, fetch-success rate, and observation coverage. This preserves the repository's existing source-order model: winner attribution comes from deterministic replay in the configured order. It is a historical attribution signal, not a guarantee that the exact same winner counts will persist after the order changes. Re-aggregating the additional #1842 artifact did not change the top-100 membership or order.

Sixteen sources previously below position 100 moved into the top 100. Sixteen former top-100 entries were displaced to the end of the remaining list. Their previous relative order was preserved. The two nikita29a mirrors already configured through GitHub `/raw/` aliases were matched to their canonical raw-content records and retain their exact configured URL forms; no duplicate alias was added.

## Maintenance decisions

### Removed one demonstrably zero-value feed

`https://raw.githubusercontent.com/kort0881/vpn-checker-backend/main/checked/RU_Best/ru_white_part3.txt`

This path had 184 observations: 179 empty bodies and five fetch failures. Across the complete available evidence it had zero parsed configurations, zero advertised unique profiles, zero first-winner profiles, and zero independent corroborations. It was the only feed in the current inventory with all four value measures at zero. It was at the tail of the inventory, so no earlier priority was shifted by its removal.

### Retained the three R3ZARAHIMI candidates

The 14-snapshot generated maintenance report flagged three feeds because they had no first-winner or corroboration value in that very recent window. The longer available sample shows that deleting them would have been a mistake:

| Feed | Fetch success | Parsed total | First-winner total | Corroboration total |
|---|---:|---:|---:|---:|
| `R3ZARAHIMI/.../Config_no_cf.txt` | 182/184 | 185,479 | 80 | 1,955 |
| `R3ZARAHIMI/.../Config_jo.json` | 182/184 | 35,544 | 14 | 321 |
| `R3ZARAHIMI/.../regions/conf-UK.txt` | 183/184 | 7,315 | 0 | 26 |

All three remain configured. The third is a corroboration-only feed in this sample and still has measured value.

### Retained intermittent but productive feeds

- `kasesm/Free-Config/all_raw.txt`: 64/184 successful fetches, 3,384 first-winner and 101,494 corroborated associations.
- `kasesm/Free-Config/all_sub.txt`: 64/184 successful fetches, 8,599 first-winner and 37,545 corroborated associations.
- `10Dream/sub-mod/sub/clash/sinavm-SVM-vless.yaml`: 84/184 successful fetches, zero first-winner and 2,783 corroborated associations.

These demonstrate why failure rate alone is not a retirement criterion. Intermittency is a maintenance signal, but feeds with measured unique or independent corroboration value remain in the inventory.

## Repository and behavior review

The main branch was at `ac4de92c5d0de46f150fe023769cad35d31d4ac5` during the audit. The newest completed collection #1842 (run id `53206083351`) completed its collection, validation, generated-output publication, and Telegram dispatch steps successfully. Run #1842 completed successfully and is included in the updated successful-run sample.

The run #1842 summary reported 530 configured sources, 523 sources yielding parsed proxies, four fetch failures, three empty bodies, 151,112 ranked candidates, and 2,303 current-run full Xray round-trip successes. Those are latest-run values; they are not pooled across the 184-run sample. The current-run ranking diagnostics keep full-round-trip, partial connectivity, tested failure, and untested states separate. Run #1842 published 1,000 current-run Xray-only entries in `top.txt`, 14 full-IPv6-Xray entries in `top_ipv6.txt`, and the output-health report recorded no warnings or errors.

The existing 14-snapshot source-health history remains intentionally bounded. Increasing it to 200 detailed snapshots would multiply persisted JSON/output-artifact size; instead, this review uses retained per-run artifacts and makes the sample gap explicit. The generated 14-snapshot audit remains advisory. Its candidates must not be automatically removed or promoted to retirement decisions without longer-window evidence.

No collector scoring weights, protocol-family bonuses, Xray thresholds, IPv6 verification behavior, Cloudflare scheduler logic, Telegram queue/delivery state, or identity semantics were changed in this maintenance update.

## Files changed by the maintenance PR

- `.github/workflows/collect.yml`: refreshed the first 100 source priorities and removed the single zero-value path; inventory is 529.
- `.github/workflows/ci.yml`: updated the reviewed-inventory note and added a regression guard preventing the retired URL from returning.
- `docs/SOURCE-LIST-MAINTENANCE.md`: records the new review and clarifies the limitations of the 14-snapshot signal.
- `CHANGELOG.md` and `HISTORY.md`: record the completed review.
