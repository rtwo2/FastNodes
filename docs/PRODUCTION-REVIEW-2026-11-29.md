# Production collection review — 29 November 2026

**Run:** [Collect Proxies #1200](https://github.com/rtwo2/FastNodes/actions/runs/46203029991)  
**Commit:** [`d2b0caa13d8a64d82c395e5d9e78c08d49d73163`](https://github.com/rtwo2/FastNodes/commit/d2b0caa13d8a64d82c395e5d9e78c08d49d73163)  
**Related change:** [PR #102 — canonical host+port deduplication](https://github.com/rtwo2/FastNodes/pull/102)  
**Result:** Failed at the output-health regression gate; no output publication occurred.

## Executive finding

The collector completed in 24 minutes 49 seconds. The failure occurred after output generation, when `check_collection_health.py` compared the new host+port catalogue with the previous snapshot produced under the older profile-specific identity model.

- Previous `everything.txt`: **242,297** entries.
- Run #1200 `everything.txt`: **107,254** entries.
- Retention: **44.27%**.
- Existing same-policy floor: **65%**, requiring at least **157,494** entries.
- Run #1200 remained above the absolute 10,000-entry floor, but the prior comparison did not know that the identity policy had changed.

This was a migration-handling gap in the output-health gate, not a build, parser, DNS-canary, TLS, Xray, or output-serialization crash. The ordinary 65% floor remains useful after the new baseline has been published. The follow-up records the identity-policy version with the `outputs` snapshot and uses a migration-only 35% floor until a validated snapshot under the new policy is published.

## Collection and deduplication

| Metric | Run #1200 |
|---|---:|
| Configured source URLs | 1,206 |
| Sources yielding parsed configurations | 1,204 |
| Extracted proxy-like lines | 2,694,042 |
| Parsed configurations before global host+port deduplication | 2,505,915 |
| Lower-priority duplicate host+port candidates discarded | 2,295,195 |
| Unique host+port candidates after parser-level validation | 189,502 |
| Candidates after DNS, address-safety and TCP dead-node filters | 109,242 |
| Final-output Cloudflare/WARP converted entries removed | 1,988 |
| Final master catalogue generated | **107,254** |

The 2,295,195 count represents lower-priority same-host+port duplicates discarded during parsing. Different protocols, passwords, UUIDs, SNI, transports, paths and WireGuard keys no longer create multiple public entries for the same canonical host+port. The retained entry is the first valid candidate in workflow source-list order and source-line order.

## Follow-up production review — Run #1206 after PR #107

**Run:** [Collect Proxies #1206](https://github.com/rtwo2/FastNodes/actions/runs/46254641261)  
**Commit:** [`a619fae471a81f13bd0398c9f6db7f96784e3c04`](https://github.com/rtwo2/FastNodes/commit/a619fae471a81f13bd0398c9f6db7f96784e3c04)  
**Result:** Successful collection, validation, audit and publication.

| Metric | Run #1206 |
|---|---:|
| Configured source URLs | 1,206 |
| Sources yielding parsed configurations | 1,205 |
| Extracted proxy lines | 2,691,720 |
| First-winner contributions | 189,573 |
| Distinct-source corroborations | 463,935 |
| Fetch-failed sources | 1 |
| TLS handshakes | 17,088 / 67,347 |
| Full Xray round trips | 442 / 2,635 |
| Cloudflare-edge TLS confirmations | 64 / 750 |
| Cloudflare exclusions before output generation | 39,299 |
| Final-output Cloudflare/WARP entries removed | 1,989 |
| `top.txt` | 1,000 (32 full, 773 partial, 195 source/stability) |
| `top.txt` IPv6 entries | 203 / 200 target |
| `everything.txt` | 107,160 |
| Published output tree | 473 files, 176.1 MiB |

The final Cloudflare/WARP audit passed; all generated subscriptions were validated.
The external Worker reported `fastnodes-worker-v3.5.0`. Edge confirmations improved
from 2/750 in the preceding run to 64/750, with zero SNI-unconfirmed-after-TCP
results and zero TLS handshake failures after confirmed TCP+SNI. This does not justify
a Worker change based on this run.

The full Xray pass pool declined from 486 to 442 nodes. More importantly, only 32
of the 1,000 top-feed slots were full-roundtrip despite 442 full Xray successes;
partial-connectivity and source/stability filled the remainder. Existing diagnostics
only reported aggregate diversity-cap pressure (91,886 source-cap and 67,911
protocol-cap blocked candidates, overlapping). They could not attribute this
pressure to each evidence lane. The follow-up PR therefore adds per-lane,
per-dimension final-state cap diagnostics without relaxing any cap or changing
selection behavior.

The source reorder was applied for only this one production run. First-winner
contributions changed from 189,631 to 189,573 and corroborations from 464,813 to
463,935; these aggregate totals are close, but one snapshot is insufficient to judge
the reorder. The first-winner metric is inherently order-dependent, so the follow-up
also records per-feed distinct advertised endpoint coverage independently of source
order. It preserves historical trend compatibility by averaging only snapshots that
actually contain the new field.

Calibration remains strongly separated: 359/410 (87.6%) of previously 100+ score
nodes passed a current Xray round trip, compared with 18/1,274 (1.4%) in 40–59 and
1/423 (0.2%) in 60–79. The report remains advisory; do not change ranking weights
from one run. The two GitVerse feeds each failed in 7/14 snapshots but fetched
successfully in #1206; `free-sub.indevs.in/star` failed in this run and only 3/14
snapshots, so keep all three under observation rather than deleting them.

## Follow-up production review — Run #1207 after PR #108

**Run:** [Collect Proxies #1207](https://github.com/rtwo2/FastNodes/actions/runs/46258280439)  
**Commit:** [`8762320833a0326b95770f1d6960dbd7f9669d92`](https://github.com/rtwo2/FastNodes/commit/8762320833a0326b95770f1d6960dbd7f9669d92)  
**Result:** Successful collection, output validation, final Cloudflare/WARP audit and publication.

| Metric | Run #1207 |
|---|---:|
| Configured source URLs | 1,206 |
| Sources yielding parsed proxies | 1,205 |
| Per-feed advertised unique endpoint associations | 1,133,596 |
| First-winner host+port contributions | 189,352 |
| Distinct-source corroborations | 463,371 |
| TLS handshakes | 17,046 / 67,162 |
| Full Xray round trips | 464 / 2,644 |
| Cloudflare-edge TLS confirmations | 67 / 750 |
| Cloudflare exclusions before output generation | 39,311 |
| Final-output Cloudflare/WARP entries removed | 1,989 |
| `top.txt` | 1,000 (42 full, 764 partial, 194 source/stability) |
| `top.txt` IPv6 entries | 203 / 200 target |
| `everything.txt` | 106,745 |
| `verified.txt` | 464 |
| `verified_tls.txt` | 16,557 |
| `top_ipv6.txt` / `ipv6_only.txt` | 430 / 1,507 |
| WireGuard exports | 46 parsed / 46 emitted |

The final Cloudflare/WARP audit passed. The edge Worker reported
`fastnodes-worker-v3.5.0`; 67/750 samples completed TLS from that vantage, and
there were zero TLS handshake failures after confirmed TCP+SNI and zero
SNI-unconfirmed-after-TCP results. Edge failures remain promotion-only and do not
justify a Worker change.

### Source coverage and concentration

The new order-independent `advertised_unique` metric now appears in the source
report. Its total is a feed/endpoint association count, not a count of globally
unique nodes, because the same endpoint can appear in several feeds. It currently
has only one observed production snapshot, so it is too early to use its trend as
a basis for another source reorder.

First-winner attribution remains concentrated: the three largest upstream
repository groups account for 139,594 of 189,352 first-winner contributions
(73.7%). That is precisely why first-winner counts must not be used alone as a
measure of source value. Continue using advertised coverage, independent
corroboration and fetch reliability together. One top-level source failed again
(`gitverse.ru/.../MishaLan.txt`, HTTP 429 after retries); retain it for now because
it has historical contribution and corroboration.

### Top-feed selection finding

The new per-lane diagnostics report:

| Evidence lane | Candidates | Selected | Target | Final-state cap pressure |
|---|---:|---:|---:|---|
| Full Xray round-trip | 464 | 42 | 550 | 422 source / 355 protocol |
| Partial TLS/edge | 16,093 | 764 | 300 | 14,236 source / 204 hostname / 12,825 protocol |
| Source/stability | 89,660 | 194 | 150 | 74,756 source / 54,684 protocol |

Cap-pressure dimensions overlap and are evaluated against the final shortlist; they
are not unique candidate counts or a precise record of which check rejected a
candidate during selection.

Code review found a separate priority inversion in the selector: it first made a
global IPv6 reservation across all evidence lanes and then pre-added native/QUIC
entries from the source/stability lane, before the ordinary lane-quota pass. These
pre-passes mutate the same diversity counters used by every lane. As a result,
lower-evidence IPv6/native entries can consume a source or protocol group's capacity
before the full-roundtrip lane gets its normal fill pass. The follow-up fix moves
both reservations inside their own evidence lane: full-roundtrip first, partial
connectivity second, and source/stability last. Native/QUIC preference remains
inside the source/stability lane. No diversity cap, lane target, score weight,
source URL, output limit or safety gate is loosened.

The full lane was also underfilled in #1206 (32/442) and the pre-reorder #1205 run
had 135/486. The two post-reorder observations confirm that the issue deserves
attention, but do not by themselves prove the source reorder caused it. The
selection-order regression test now covers the priority inversion directly.

### Calibration

The latest repeat-test sample shows 397/413 (96.1%) success in the previous 100+
score band, versus 21/1,549 (1.4%) in 40–59, 0/501 in 60–79 and 0/53 in 80–99.
Keep score weights unchanged until multiple runs and adequate samples confirm that
the calibration pattern persists.

## Recommendations carried forward

- Collect at least two more successful production snapshots before evaluating the
  source reorder or revisiting score weights.
- Use the new per-feed advertised-coverage trend alongside fetch health and
  independent-source corroboration when refreshing source priority.
- Use the new per-lane cap-pressure report to identify whether source/protocol/other
  constraints explain the full-roundtrip lane shortfall before adjusting any limits.
- Keep the 100%-strict subscription, identity, size, minimum-entry and final
  Cloudflare/WARP safety gates unchanged.

The 107,254 final count is not explained by deduplication alone: downstream DNS and address-safety checks, TCP refusal filtering, and the final Cloudflare/WARP guard also reduce the candidate population. The run log reports 23,639 nodes removed for confirmed NXDOMAIN hosts, 39,005 Cloudflare exclusions, 135 private/bogon/blacklisted targets, 17,481 nodes removed after all resolved addresses refused TCP, and 1,988 additional converted entries rejected at the final-output boundary. These are stage-local counts; do not sum them as though they are necessarily disjoint.

## Generated feeds and verification evidence

| Feed / metric | Run #1200 | Previous snapshot |
|---|---:|---:|
| `everything.txt` | 107,254 | 242,297 |
| `stable.txt` | 0 | 167,077 |
| `curated.txt` | 3,555 | 47,146 |
| `verified.txt` (current full Xray round-trip) | 577 | 1,061 |
| `verified_tls.txt` (current TLS handshake) | 16,905 | 57,716 |
| `ipv4_only.txt` | 105,483 | 239,210 |
| `ipv6_only.txt` | 1,508 | 4,507 |
| `top_ipv6.txt` | 513 | 981 |
| `top.txt` | 1,000 | 1,000 |
| WireGuard exports | 46 parsed / 46 emitted | — |

The first run under host+port history keys correctly reported **zero stable nodes**: ambiguous historical profile hashes were not guessed into new endpoint identities. New representatives must accumulate three consecutive appearances before becoming stable. Because `curated.txt` accepts trusted-source candidates or stable-plus-TLS-qualified candidates, the absence of a rebuilt stable population also sharply reduced that feed. This is an expected transition effect, but it remains a quality warning to inspect over the next few runs.

The run's ranking evidence report covered 107,254 candidates: 577 full-roundtrip passed, 16,328 partial-connectivity passed, 41,530 not tested, and 48,819 tested failed. TLS probing reported 17,350 successful handshakes from 67,549 attempted endpoints; after final safety filtering, 16,905 nodes were emitted in `verified_tls.txt`. Xray completed 578 full round-trips across preferred and alternate address attempts; the final public `verified.txt` contained 577 after output-boundary filtering.

## Source-health observations

- **1,204 / 1,206** sources yielded parsed configurations (99.8%).
- One top-level fetch failed after retries: `https://free-sub.indevs.in/star`.
- One configured source returned an empty body: `https://raw.githubusercontent.com/kort0881/vpn-checker-backend/main/checked/RU_Best/ru_white_part3.txt`.
- One nested provider fetch failed with HTTP 404: `https://raw.githubusercontent.com/Delta-Kronecker/V2ray-Config/main/config/reality/reality.yaml`, reached from the Kobabi provider index.
- 698 parsed sources contributed no first-winner host+port identities this run. With 1,206 feeds and substantial overlap, this is a review signal, not grounds for automatic removal.
- The largest upstream repository group contributed 34.9% of attributed unique host+port entries; the top three groups combined contributed 60.2%. Review this concentration across multiple runs before changing the source list.

The original source-health summary used stale labels referring to “exact configurations before DNS/IP alias collapse.” That description was incorrect after PR #102 moved host+port deduplication into the parser. The follow-up updates the report so `unique` means first-winner canonical host+port contributions before downstream network-safety and publication filters.

## Network and second-vantage observations

The DNS resolver health canaries passed **5/5**. TLS, Xray and Cloudflare-edge checks are promotion-only evidence and do not drop nodes.

The Cloudflare edge pool sampled 750 candidates; 2 were TLS-verified from the Cloudflare vantage. The other 748 had no confirmed TCP connection: 382 were classified as blocked-address, 358 timed out, and 8 returned other errors. This describes reachability from that specific vantage, not proof that those nodes are unusable from subscriber networks. It is not a reason to loosen SNI confirmation or turn edge failures into destructive filters.

## Why publication did not happen

The failed step was **Check collection regression and output-size ceilings**. Since it returned exit code 1:

- generated-subscription validation was skipped;
- the independent final Cloudflare/WARP audit was skipped;
- publication to the `outputs` branch was skipped;
- the previous public output snapshot remained intact.

The run completed generation of 476 output files (145.61 MiB total) and produced source-health, verification-status and output-health diagnostics as a workflow artifact.

## Follow-up safeguards

1. Persist `state/endpoint-identity-version.txt` on the `outputs` branch so a baseline is compared under the identity policy that actually produced it.
2. Use a migration-only 35% Everything retention floor when the persisted identity-policy version changes. Keep the 10,000-line absolute floor, top-feed minimum, and 90 MiB per-file ceiling active.
3. Publish the new marker only as part of a fully validated output snapshot. A failed migration run must not consume the allowance.
4. Resume the normal 65% retention floor automatically after the first successful publication under `canonical-host-port-v1`.
5. Recheck stable/curated recovery, provider concentration, source failures and edge-vantage results over subsequent same-policy collections. Do not remove sources or weaken verification rules based on this single run.

This report is a dated record of the first production run after PR #102, not a promise that later collections will have the same counts.

## Post-PR #109 validation: production run #1208

Run [#1208](https://github.com/rtwo2/FastNodes/actions/runs/46262405618) completed successfully on
merge commit `a6b71f3ef00ba47878b158211df6431f644741d0`. The build had zero warnings/errors;
the 642 parser assertions, network/Xray integration tests, generated-subscription validation,
collection-health checks, and final Cloudflare/WARP audit all passed. Publication completed.

| Metric | Run #1207 | Run #1208 |
|---|---:|---:|
| Full Xray round-trip candidates | 464 | 461 |
| Full-roundtrip entries in `top.txt` | 42 | 134 |
| Partial-connectivity entries | 764 | 669 |
| Source/stability entries | 194 | 197 |
| IPv6 entries in `top.txt` | 203 / 200 | 159 / 200 |
| `everything.txt` | 106,745 | 106,843 |
| Current `verified.txt` | 464 | 461 |

The full-roundtrip share rose from 4.2% to 13.4% while the candidate pool remained nearly
unchanged. This is strong production confirmation that PR #109 corrected the evidence-lane
priority inversion. Do not change lane targets, ranking weights, or diversity caps on this
single comparison.

Run #1208 reached the 1,000-entry top-feed ceiling but selected 159 of its 200 IPv6 target.
The previous diagnostics counted cap pressure for all unselected candidates, not specifically
for IPv6 candidates. Code review found that the final ordinary backfill followed ranked order;
when a lane's initial IPv6 pass had stopped at its quota limit, higher-scoring non-IPv6 entries
in that same lane could consume otherwise-unused output capacity before lower-scoring IPv6
candidates were reconsidered.

The follow-up PR adds evidence-lane-ordered backfill: within each lane, remaining eligible IPv6
candidates get first consideration while the global IPv6 target is short, then other candidates
from that same lane, before moving to the next evidence lane. Existing source/provider/hostname/
transport/protocol caps and lane priority remain unchanged. A regression test constructs an
underfilled full-roundtrip lane, a full partial lane, and a quota-limited source lane with both
cap-eligible and source-cap-blocked IPv6 candidates. It asserts the eligible IPv6 entries are
selected and the blocked one remains excluded.

The PR also adds IPv6-specific diagnostics for candidate count, selected/target, individually
cap-eligible unselected candidates, and overlapping per-dimension cap blocks. These metrics are
important because a candidate that is individually below every final cap is not proof that all
such candidates can be added simultaneously. The next successful production run must be used
to determine whether the 41-entry IPv6 shortfall in #1208 was caused by backfill ordering,
diversity caps, or a combination. No quota or cap relaxation is proposed.

Other run #1208 observations:
- 1,205 of 1,206 configured sources yielded parsed proxies; the MishaLan GitVerse URL returned
  HTTP 429 after retries and remains classified as a recurring fetch failure (7 failures in
  14 snapshots). Retain for now; source removal is not justified by this isolated latest failure.
- TLS handshakes: 17,074 / 67,193; Xray full round-trips: 461 / 2,637 address attempts.
- Cloudflare edge: 64 / 750 confirmed TLS; no TLS handshake failures after confirmed TCP+SNI
  and no SNI-unconfirmed-after-TCP.
- Final Cloudflare/WARP audit passed; 1,989 converted entries were removed by the final safety
  filter before publication.
- 47 / 47 WireGuard configurations were emitted; 421 generated text subscriptions and 47
  WireGuard files passed independent validation.

