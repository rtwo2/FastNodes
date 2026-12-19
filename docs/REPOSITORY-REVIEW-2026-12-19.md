# Production repository review — 19 December 2026

## Scope and evidence

This review covers `main` at commit
`944729809eba4c1886631255795eac225c203e1d`, the 13 consecutive completed
production collection runs **#1458–#1470**, their uploaded logs and output
health reports, the 14-snapshot source-health history on `outputs`, Telegram
publishing run **#109**, and the active collector, workflow, output validator,
source-maintenance and publisher code.

Collection run **#1471** had started at 15:00:31 UTC and was still in the
collector step when this review was captured. Its source-list validation,
output-validator self-tests, .NET build, parser/IP-family regression tests,
Xray integration tests and WARP setup had passed; its partial collection
results were not used for this review.

## Production health

All 13 runs #1458–#1470 completed successfully. Their output-health reports
contained **zero warnings and zero errors**. Across those runs:

| Output/metric | Observed range |
|---|---:|
| `everything.txt` | 182,429–184,058 nodes |
| `verified.txt` | 1,219–1,287 current-run full-Xray passes |
| `top.txt` | 559–592 current-run full-Xray passes after diversity selection |
| `top_ipv6.txt` | 1–5 current-run IPv6 full-Xray passes |
| Complete output tree | validated in every run |

The latest completed collection, **#1470** (run
[50496158265](https://github.com/rtwo2/FastNodes/actions/runs/50496158265)),
reported:

- 1,182 configured feeds; all 1,182 yielded parsed configurations.
- Zero fetch failures, zero empty-body feeds, zero fetched-but-unparsed feeds
  and zero extracted-but-rejected feeds.
- 756.9 MiB downloaded; 2,956,630 extracted proxy-like lines and 2,752,400
  parsed configurations before global deduplication/filtering.
- 1,518,420 order-independent advertised unique profile associations,
  319,420 first-winner contributions and 621,650 distinct-source-group
  corroboration associations.
- 70 nested-provider fetches succeeded; none failed.
- 183,916 final endpoint-auth nodes in `everything.txt`.

The source-health report explicitly distinguishes advertised profile
associations, order-dependent first-winner contributions and independent
source-group corroboration. They are measured before downstream DNS, address
safety, TCP and output-boundary filters, and should not be mistaken for final
published node counts.

## Source-list review

The prior static ordering was based on run #1400. The newest 14-snapshot
history, ending at #1470, now covers **all 1,182 configured source URLs**.
The order has been refreshed in this PR using the existing documented
80%-historical / 20%-latest coverage blend, 75% advertised / 25% corroboration
mix, fetch/parse/provider reliability multipliers and 2.3-point upstream-family
diversity penalty.

There were no sources with both zero advertised coverage and zero
corroboration across the 14-run window, so this refresh removes no feeds.
Notable changes include sevcator VLESS moving 20→1, nikita29a mirror/20
moving 37→2, noctiro moving 38→8 and dpangestuw moving from the untracked
tail (1,182) to 20 after accumulating 14 local observations. The very large
morpheusadam bundle moves 1→30 because its advertised coverage is high but
its independent corroboration is zero.

The four TelegaVPN feeds remain active. Their 14-run fetch success varies
between 7/14 and 12/14; the source order reflects that reliability and their
remaining corroboration. They are not deleted wholesale because intermittent
availability is not the same as zero value.

The source list still selects the deterministic first winner. This PR does
not alter the normalized endpoint identity of server/IP + remote port +
secure authentication material, the deduplication layer, WireGuard handling,
or the source attribution semantics.

## Verification and Top feeds

Run #1470's Xray deep check completed **1,286 full proxy round-trips from
3,167 tested nodes**. These are the only results eligible for `verified.txt`
and `top.txt`; TLS-only, edge-only, historical and untested candidates are
not promoted into those files.

| Feed | #1470 result |
|---|---:|
| `verified.txt` | 1,286 |
| `top.txt` | 560 |
| `top_discovery.txt` | 1,000 |
| `verified_tls.txt` | 30,268 |

The Top selector considered 1,286 current-run Xray passes and selected 560.
All 726 unselected candidates were blocked by the existing provider diversity
cap; source, hostname, transport and protocol caps blocked no additional
candidates in this run. The resulting 560-entry Top feed exceeds the 100-entry
minimum and avoids weakening the evidence threshold or relaxing provider
diversity merely to approach 1,000. Discovery remains a separate 1,000-entry
lower-evidence feed.

## IPv6

The runner's direct IPv6 egress diagnostic remained **0/2** public TCP targets
reachable. The dedicated Cloudflare WARP egress proof succeeded, after which
the IPv6-priority Xray lane completed **5 full round-trips from 531 IPv6
address attempts**. Four candidates were selected into `top_ipv6.txt`; one
was blocked by the IPv6 provider-diversity cap. `top_ipv6_discovery.txt`
remains a separate 1,000-candidate feed. The 3,776 entries in `ipv6_only.txt`
are address-family candidates, not a claim that all can establish an IPv6
proxy connection.

The low IPv6 verified count is an upstream/network evidence limitation, not
a reason to label DNS/AAAA presence or a TLS handshake as a successful proxy.

## Cloudflare and edge verification

The pre-output Cloudflare policy excluded 64,949 nodes. The final converted
entry safety filter excluded a further 2,585 entries before writing files.
The final Xray-pass reconciliation still retained all 1,286 full-Xray passes:
zero were rejected by Cloudflare/WARP filtering and zero by duplicate identity.

The Cloudflare edge Worker sampled 750 endpoints, confirmed TCP connectivity
for only 25 and promoted 20 after TLS verification. The bulk of the failures
were blocked-address responses and timeouts. Edge verification remains a
separate promotion signal; it is not treated as full Xray verification and
does not qualify nodes for `verified.txt` or `top.txt`.

## Output contracts and size

Run #1470 published 1,639 files totaling 522,809,566 bytes (498.59 MiB).
The largest individual file was `everything.txt` at 47,561,896 bytes,
comfortably below the 90 MiB per-file ceiling. It contained 183,916 lines,
well above the 10,000-line minimum. `top.txt` contained 560 lines, above
the 100-line minimum. The output-health report recorded no warnings or
errors, and `everything.txt` retained 99.92% of the previous run's entries.

`verified_last_good.txt` was empty while current verification was healthy;
the collector records that state explicitly and keeps the historical fallback
snapshot in state. This is expected, not a missing-output failure.

## Build, tests and automation

The #1470 build log reports a successful Release build with zero warnings and
zero errors. The collection workflow passed source-list validation, output
validator self-tests, parser/IP-family regression tests, Xray network
integration tests, subscription validation, text-feed validation, output-size
checks and the final Cloudflare/WARP audit before publishing.

The hourly production runs use `workflow_dispatch` from the external
Cloudflare scheduler; this is intentional and distinct from GitHub's native
`schedule` event. The collection run's Telegram dispatch job succeeded, and
independent Telegram publishing run **#109**
([50499767396](https://github.com/rtwo2/FastNodes/actions/runs/50499767396))
completed successfully after running publisher tests, publishing individual
verified configurations and persisting the all-time delivery ledger.

## Review decision

The production pipeline is healthy and consistently publishing. The concrete
maintenance opportunity is source priority calibration from the completed
14-run evidence window, plus correcting stale priority-history comments. This
PR refreshes only the source ordering and its maintenance/review documentation.

No change is made to:

- normalized server/IP + remote port + secure-authentication identity or
  endpoint deduplication;
- deterministic first-source winner behavior;
- WireGuard parsing, retention or variant handling;
- Xray verification thresholds, current-run evidence status or Top/Verified
  membership;
- Top provider/source/hostname/transport/protocol diversity limits;
- Cloudflare/WARP safety policy, edge promotion semantics or publication;
- Telegram duplicate-delivery ledger or independent publishing flow.

CI is expected to validate the source list and run the existing publisher,
output, Worker, scheduler, WARP, source-health, ranking, build and integration
tests for this pull request.
