# Repository production review — 16 December 2026

## Scope

This review uses the latest completed full production collection, [run #1400](https://github.com/rtwo2/FastNodes/actions/runs/49878958730), its source-health and ranking diagnostics, the published `outputs` snapshot, Telegram publishing [run #42](https://github.com/rtwo2/FastNodes/actions/runs/49886013983), the current workflow definitions, and the collector / validator / publisher code on `main`.

Collection run #1401 was already in progress during this review. Its result is not included here. Runs #1398 and #1399 were cancelled during the collector stage; they did not complete validation or publish outputs. Run #1400 subsequently completed all stages and published successfully.

## Production result — run #1400

| Measure | Result |
|---|---:|
| Configured sources | 1,182 |
| Sources yielding parsed proxies | 1,180 |
| Fetch failures | 0 |
| Empty-body sources | 1 |
| Fetched but unparsed | 0 |
| Extracted but rejected | 1 |
| Extracted proxy lines | 2,830,309 |
| Unique endpoint/auth nodes before Cloudflare exclusion | 310,058 |
| Duplicate node entries collapsed | 2,274,871 |
| Nodes excluded by Cloudflare policy | 64,587 |
| Final catalogue | 175,019 |
| Published output tree | 1,572 files / 488.1 MiB |

The source stage also reported 70 successful nested-provider fetches and no nested-provider failures. The source report recorded 1,399,338 advertised unique profile associations and 578,372 distinct-source corroborations. These are per-feed associations, so they are not expected to equal the first-winner or final catalogue counts.

### Sources that need attention

The two non-healthy source outcomes have different histories and should not be treated alike:

| Source | Latest result | 14-snapshot evidence | Decision |
|---|---|---|---|
| `hamedp-71/Sub_Checker_Creator/final.txt` | Empty body | Fetch succeeded 14/14; parsed in 9/14; average 635 parsed, 409.50 advertised unique profiles and 407.21 corroborations | Keep. It is intermittent, not a dead source. |
| `10ium/MihomoSaz/Sublist/hamedp-71/Trojan_hp.yaml` | Extracted but rejected | Fetch succeeded 14/14; parsed in 12/14; average 414.29 parsed, 270.86 advertised unique profiles and 120.79 corroborations | Keep and monitor. It has meaningful historical coverage and corroboration. |

The repeated-zero-first-winner classification also contains feeds with positive independent corroboration. Those feeds were retained; a zero first-winner count alone is not a removal rule.

One feed had neither first-winner contribution nor independent corroboration in any of the 14 snapshots: `ndsphonemy/proxy-sub/wg.txt`. It parsed 93 WireGuard links in the latest snapshot, but advertised unique profiles, unique contributions and corroborations were zero throughout its history. PR [#147](https://github.com/rtwo2/FastNodes/pull/147) removes that one redundant source, adds no replacement and records the evidence. After merge, the configured inventory will be 1,181 URLs. This source cleanup does not remove or alter WireGuard support.

## Verification and Top feeds

The ranking evidence report contained 175,019 candidates:

| Evidence status | Count |
|---|---:|
| Full Xray proxy round-trip passed | 704 |
| Partial connectivity passed | 30,001 |
| Not tested | 71,426 |
| Tested and failed | 72,888 |

The published `verified.txt` contains 702 eligible current-run full-Xray entries. It remains a strict current-run feed; it does not promote partial TLS or historical results.

`top.txt` contains 486 nodes, all from current-run full Xray passes. The selector considered 702 verified candidates but retained fewer under the existing diversity caps. Diagnostics show 216 candidates were blocked by at least one cap; provider and transport caps account for most of that pressure (96 and 152 respectively, with overlapping counts). Source, hostname and protocol caps did not block additional candidates in that run. The output exceeds the 100-entry minimum and does not pad itself with weaker evidence.

`top_discovery.txt` contains 1,000 candidates without a current-run full Xray pass. This keeps discovery separate from verified output.

### IPv6

The runner's direct IPv6 diagnostic still reported 0/2 public TCP targets reachable. The dedicated Cloudflare WARP IPv6 egress preflight succeeded, and the full Xray IPv6 lane completed seven full round-trips across 534 address attempts.

The IPv6 selector had five distinct candidates and published four in `top_ipv6.txt`; one was blocked by the protocol diversity cap. `top_ipv6_discovery.txt` remains a separate 1,000-entry candidate pool, and `ipv6_only.txt` contains 3,717 DNS/address-family candidates. DNS/AAAA classification is not treated as proof of IPv6 proxy connectivity.

The four-entry Top IPv6 feed is therefore a truthful result of the current full-roundtrip evidence and diversity policy, not an empty-feed or parser regression.

### Ranking calibration

The run retested 2,939 nodes. Previously failed nodes in score band 40–59 had 34/1,979 new full Xray successes (1.7%). Previously passing nodes in the 100+ band persisted at 598/640 (93.4%). The other prior-failure bands did not provide enough samples for a reliable conclusion. The report is advisory and does not justify changing ranking weights from one run; keep the current weights.

### Edge verification

The edge stage TLS-verified 25 of 750 sampled endpoints and promoted 20. Most remaining endpoints had no confirmed TCP connection from the Cloudflare edge vantage. Edge TLS success remains separate from full Xray verification and does not grant `verified.txt` or `top.txt` membership.

## Cloudflare exclusion and output validation

The pre-output exclusion removed 64,587 candidates: 55,531 matched the existing Cloudflare domain/name/URI policy and 9,056 resolved into official Cloudflare IPv4/IPv6 ranges. The final audit, generated-subscription checks, output-size checks and text-subscription validator all completed successfully.

The policy is deliberately strict and remains unchanged in this cleanup. The 488.1 MiB output tree is below the configured 90 MiB per-file ceiling; the current `everything.txt` contained 175,019 lines. The required output contracts passed.

`verified_last_good.txt` was empty because the current Xray snapshot was healthy; the previous last-good snapshot remains stored in collector state for a weaker future run. This is expected behavior, not loss of fallback state.

## Telegram publishing — run #42

Telegram publishing completed successfully:

- 29 newly eligible current-run verified configurations were published.
- Each was sent as its own copyable configuration message.
- 673 exact configurations were skipped because they were already recorded in the all-time delivery ledger.
- The ledger persisted 2,539 distinct valid SHA-256 fingerprints after the run.

The all-time ledger prevents reposting an identical config line. It does not establish semantic identity for two differently formatted links; it remains separate from collector node deduplication.

## Code and repository cleanup

The review found one confirmed redundant source file: `ProxyCollector/AssemblyInfo.cs` repeated `InternalsVisibleTo("ProxyCollector.Tests")`, which is already declared in `ProxyCollector/Properties/AssemblyInfo.cs` alongside the integration-test visibility. PR #147 removes the duplicate file; the retained metadata continues to expose internals to both test projects.

No further file was deleted speculatively. The collector, parser, source-priority order (apart from the one zero-value source), endpoint/auth identity, Xray verification, Top/Verified selection, output format, Telegram publisher and Cloudflare Worker behavior were left unchanged.

## PR and validation status

PR [#147](https://github.com/rtwo2/FastNodes/pull/147) contains the source removal, duplicate metadata cleanup and source-maintenance documentation update.

Its CI run [#49894973983](https://github.com/rtwo2/FastNodes/actions/runs/49894973983) completed successfully. The full CI job passed the publisher tests, output contract, source-list checks, validator tests, Worker and scheduler tests, collection health/source-health/ranking tests, Cloudflare/WARP audit tests, .NET build, parser regression tests and Xray network integration tests.

At the time this report was written, PR #147 remained open and the next production collection (#1401) was still in progress. The source removal therefore has not yet affected a production run.
