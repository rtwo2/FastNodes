# Source priority review — 2 January 2027

## Scope and sample

Reviewed the newest 200 completed successful `.github/workflows/collect.yml` runs, excluding CI, Telegram publisher, and auxiliary workflows. The sample is production runs #1842 through #1638, from 25 December 2026 16:00 UTC through 1 January 2027 22:00 UTC. Run #1842 completed successfully and is included.

Downloadable `fastnodes-build-and-run-logs` artifacts containing `source-health.csv` were available for 184/200 runs. Sixteen older run artifacts were unavailable under the retained artifact history. Each of the 184 CSVs contained 530 source rows: 97,520 source/run observations. No metrics were inferred for the 16 unavailable artifacts.

## Aggregate metrics

| Measure | Total | Mean per available run |
|---|---:|---:|
| Parsed configurations | 314,591,094 | 1,709,734.21 |
| Advertised unique connection profiles | 194,610,340 | 1,057,664.89 |
| First-winner unique profiles | 46,874,784 | 254,754.26 |
| Independent source-group corroboration associations | 97,929,437 | 532,225.20 |

These are feed/profile associations attributed to sources in individual runs, not globally distinct nodes across the sample. A profile can appear in multiple feeds and multiple runs.

| Source-health status | Observations |
|---|---:|
| healthy | 95,878 |
| fetch-failed | 1,316 |
| empty-body | 244 |
| fetched-but-unparsed | 40 |
| extracted-but-rejected | 32 |
| healthy-with-provider-errors | 10 |
| **Total** | **97,520** |

Before maintenance, 431 feeds had at least one first-winner contribution, 98 were corroboration-only, and one had neither. Four feeds were retired: two winner-producing sources and one corroboration-only source due to 14/14 recent permanent HTTP 404s, plus the one full-window zero-value source. All 526 retained feeds had a historical winner or corroboration signal in this 184-run evidence.

## Ranking method

The first 100 positions are ranked by mean per-run `unique` first-winner profile count, followed by mean `corroborated`, fetch-success rate, and observation coverage. Because winner attribution is source-order-dependent, this is a historical attribution signal rather than a guarantee of identical future counts.

Sixteen feeds previously below position 100 moved into the top 100; sixteen former top-100 feeds moved to the tail. The remaining relative order was preserved. Re-aggregating run #1842 did not change the top-100 membership or order. No sources were added.

## Retirements

**One source removed for zero value across the full 184-run sample**

`https://raw.githubusercontent.com/kort0881/vpn-checker-backend/main/checked/RU_Best/ru_white_part3.txt` had 184 observations: 179 empty bodies and five fetch failures, with zero parsed configurations, advertised profiles, first-winner profiles, or independent corroborations.

**Three sources removed for 14 consecutive permanent HTTP 404s**

- `https://raw.githubusercontent.com/10Dream/sub-mod/main/sub/clash/sinavm-SVM-vless.yaml`
- `https://raw.githubusercontent.com/kasesm/Free-Config/main/all_raw.txt`
- `https://raw.githubusercontent.com/kasesm/Free-Config/main/all_sub.txt`

Each had 14/14 recent fetch failures, 14/14 permanent HTTP failures, latest HTTP 404, and no parse/corroboration successes in the latest source-health history. They did have historical value earlier in the 184-run sample: the 10Dream path fetched 84/184 times and added 2,783 corroborations; Kasesm `all_raw.txt` fetched 64/184 times and added 3,384 first-winner plus 101,494 corroboration associations; Kasesm `all_sub.txt` fetched 64/184 times and added 8,599 first-winner plus 37,545 corroboration associations. The unbroken recent 404 streak outweighed older value. Re-add only after upstream recovery and renewed parse/corroboration value.

## Recent failures retained where there is current evidence of value

- **R3ZARAHIMI:** all three advisory candidates were retained. Across 184 observations, `Config_no_cf.txt` had 80 first-winner and 1,955 corroborated associations; `Config_jo.json` had 14 and 321; `regions/conf-UK.txt` had zero first-winner but 26 corroborated associations.
- **SoliSpirit Germany:** retained despite 7/14 recent 404s because the other seven runs fetched and all seven corroborated. Across 184 runs it fetched 181 times, parsed 7,815 configurations, and contributed 1,289 corroborations.
- **Kolandone SS/VLESS:** retained despite latest empty-body HTTP 200. Both fetched in 14/14 recent runs and parsed/corroborated in 11/14; over 184 runs SS had 121 first-winner plus 4,920 corroborations, VLESS 50 plus 7,077.

The short-window audit remains advisory for zero-winner feeds. Fourteen consecutive permanent HTTP 404s with no recent successful parse/corroboration is a strong broken-path signal; an empty-body HTTP 200 or a corroboration-only feed is not equivalent to a permanent 404.

## Latest production run #1842

Run #1842 completed collection, validation, generated-output publication, and Telegram dispatch successfully. It reported 530 configured sources, 523 sources yielding parsed configurations, four fetch failures, three empty bodies, 1,733,641 parsed configurations, 151,112 ranked candidates, and 2,303 current-run full Xray round-trip successes. It published 1,000 full-Xray entries in `top.txt`, 14 full-IPv6-Xray entries in `top_ipv6.txt`, and 26,361 TLS-handshake profiles in `verified_tls.txt`. Output-health reported no warnings or errors. TLS-only, discovery, and full-Xray result classes remain distinct.

No collector scoring weights, Xray thresholds, IPv6 verification behavior, Cloudflare scheduler logic, Telegram queue/delivery state, or identity semantics were changed.

## Files changed

- `.github/workflows/collect.yml`: refreshed top-100 priorities and retired four feeds; inventory 526.
- `.github/workflows/ci.yml`: updated inventory note and added regression guards for all four retired URLs.
- `docs/SOURCE-LIST-MAINTENANCE.md`, `CHANGELOG.md`, and `HISTORY.md`: updated review and maintenance history.
- Added `docs/SOURCE-PRIORITY-REVIEW-2027-01-02.md`.
