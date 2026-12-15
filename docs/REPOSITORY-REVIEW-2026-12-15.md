# FastNodes repository review — 15 December 2026

**Reviewed revision:** `8133d11e9841eaba9f7b6bfef1bec489418daba8` (main; PR #139 merge)  
**Review type:** production-log and source-history review plus code-path review  
**Status:** findings recorded; subsequent production evidence and source-cleanup follow-up are appended below

## 1. Executive summary

The core design is in good shape: source fetches are bounded and replayed in curated order; the canonical endpoint/authentication identity and first-source winner are consistent; the publication tree is staged and replaced transactionally; verification tiers are separated; Xray verification uses a real proxy round-trip; Cloudflare/WARP filtering is fail-closed; Telegram uses one message per configuration and a persisted delivery ledger; and the CI suite exercises the main parsers, validators, network probe, scheduler and Worker contracts.

I did **not** confirm a defect that justifies weakening authentication deduplication, source priority, Cloudflare filtering, certificate validation, or the full-Xray requirement. In particular, do not solve the IPv6 shortage by treating an AAAA record, TCP connect, TLS handshake, or an external provider's "tested" label as an IPv6 proxy pass.

At the time of this initial review, the highest-priority unresolved item was operational: the PR #139 code passed CI, but the first production collection triggered by its merge was cancelled before the collector or the new IPv6 lane ran. The production follow-up below records the subsequent completed run #1366, which exercised the lane and established that the GitHub-hosted runner has no usable direct IPv6 route.

## 2. Scope and evidence

Reviewed the current main tree at the revision above, including:

- `.github/workflows/ci.yml`, `.github/workflows/collect.yml`, and `.github/workflows/telegram-publish.yml`;
- collector parsing, collection, source replay/deduplication, DNS and endpoint safety, Xray conversion/probing, output selection and serialization;
- `SourceFetcher`, weighted source-fetch memory budget, disk spool, DNS/GeoIP resolver and Happy Eyeballs connector;
- Telegram publisher, source-list validator, output validator, collection-health safeguards, source-health trend tooling and ranking-calibration tooling;
- Cloudflare collection scheduler and edge-verification Worker core and tests;
- source-maintenance, scheduler, Telegram and Worker operating docs;
- production Actions logs and the `outputs` branch diagnostics for collection run #1363, plus Telegram publishing run #11.

This is a repository and runtime-path review, not a formal third-party penetration test or a claim that every external proxy has been individually tested from every network.

### Production runs examined

| Run | Event / revision | Result | What it establishes |
|---|---|---|---|
| [#1363](https://github.com/rtwo2/FastNodes/actions/runs/49529807506) | Successful production collection, main at `4e40fa7` | Success | Last complete production baseline before PR #139; the source, Xray, output and publication numbers in this report come from this run. |
| [#1364](https://github.com/rtwo2/FastNodes/actions/runs/49536832168) | Manual dispatch, main at `4e40fa7` | Cancelled | Cancelled during collection before Xray verification; no production test of PR #139. |
| [#1365](https://github.com/rtwo2/FastNodes/actions/runs/49540098064) | Push after PR #139 merge, main at `8133d11` | Cancelled | Cancelled in “Restore generated outputs and collection state”; collector, Xray diagnostic, validation and output publication were skipped. |
| [Telegram run #11](https://github.com/rtwo2/FastNodes/actions/runs/49535958662) | Telegram publisher at `4e40fa7` | Success | 300 separate verified-config messages sent and delivery ledger persisted. |

The logs show cancellation, but do not expose a reliable human/automation initiator or enough evidence to attribute the cancellations to a particular concurrency event. The cancellations are therefore recorded as run-control/operational gaps, not as a proven concurrency bug.

## 3. Findings by priority

### F-01 — PR #139 IPv6 lane has not yet been production-verified

**Priority: High operational follow-up — not a confirmed code defect**  
**Files:** `ProxyCollector/Collector/ProxyCollector.cs`; `.github/workflows/collect.yml`

PR #139 passed CI, including the real Xray process + SOCKS + TLS + HTTPS 204 loopback round-trip integration test and pinned REALITY validation. However, run #1365 did not reach .NET setup, collector execution, Xray setup, or output generation. Its cancellation occurred during the restore step. Run #1364 had also been cancelled before its Xray stage.

The last completed production run (#1363) predates the new lane. It logged:

- preferred-address batch: 520 full round-trips from 2,647 IPv4 attempts; no IPv6 attempts;
- alternate-address batch: 2 passes from 313 attempts, comprising 223 IPv4 and 90 IPv6 attempts; zero IPv6 passes;
- total: 521 full Xray passes, zero IPv6 full-roundtrip nodes;
- `top_ipv6.txt`: zero entries; `top_ipv6_discovery.txt`: 1,000 entries; `ipv6_only.txt`: 3,759 entries.

The new code adds a bounded 500-host native-IPv6 priority lane, resolves and safety-checks candidate address sets, pins probes to a native IPv6 address, and sets `XrayVerifiedIpv6` only after a full Xray proxy round-trip. That approach preserves the evidence standard.

**What remains unknown:** whether the GitHub-hosted runner has a working direct IPv6 route, and what the new lane's candidate counts and pass rate look like in production. The new direct-egress diagnostic has not yet run on the merged revision.

**Next evidence needed:** one complete production run on or after `8133d11`; inspect the “IPv6 direct-egress diagnostic”, “Xray IPv6 priority lane”, “IPv6-priority batch” and final IPv6 pass counters, then compare the actual `top_ipv6.txt` and `top_ipv6_discovery.txt` files on the outputs branch. If direct IPv6 egress has no route, a different IPv6-capable full-Xray vantage is needed; the TLS-only edge Worker is not a substitute for this proof.

### F-02 — Thirteen SVM source URLs are persistent 404 / fetch-failure candidates

**Priority: Medium — source-list cleanup candidate**  
**Files:** `.github/workflows/collect.yml`; `docs/SOURCE-LIST-MAINTENANCE.md`; `sub/diagnostics/source-health-trends.csv` on the outputs branch

The 14-snapshot source-health history classifies all 13 following feeds as `recurring-fetch-failure`, with 14/14 failed fetches and no parsed, advertised, or corroborating profiles:

```text
https://raw.githubusercontent.com/sinavm/SVM/main/config.txt
https://raw.githubusercontent.com/sinavm/SVM/main/docs/subscriptions/alive-stable
https://raw.githubusercontent.com/sinavm/SVM/main/docs/subscriptions/mix
https://raw.githubusercontent.com/sinavm/SVM/main/lite/config.txt
https://raw.githubusercontent.com/sinavm/SVM/main/lite/docs/subscriptions/mix
https://raw.githubusercontent.com/sinavm/SVM/main/subscriptions/location/base64/US
https://raw.githubusercontent.com/sinavm/SVM/main/subscriptions/location/normal/US
https://raw.githubusercontent.com/sinavm/SVM/main/subscriptions/singbox/mix.json
https://raw.githubusercontent.com/sinavm/SVM/main/subscriptions/singbox/vless.json
https://raw.githubusercontent.com/sinavm/SVM/main/subscriptions/xray/base64/mix
https://raw.githubusercontent.com/sinavm/SVM/main/subscriptions/xray/base64/vless
https://raw.githubusercontent.com/sinavm/SVM/main/subscriptions/xray/normal/mix
https://raw.githubusercontent.com/sinavm/SVM/main/subscriptions/xray/normal/vless
```

The latest collection log specifically shows HTTP 404 for four Xray paths. The 14-run trend record establishes that the entire 13-feed set has failed throughout the available window, not simply on one transient run.

**Recommendation:** remove these exact dead paths or replace them only after identifying current upstream paths. This is a safe, narrow candidate for a source-maintenance PR. Do not remove unrelated feeds from the SVM repository unless their own history supports it.

### F-03 — DeamNet Telegram source is consistently fetched but yields no accepted configs

**Priority: Medium — source-format / source-value issue**  
**File:** `.github/workflows/collect.yml`; source trend: `https://t.me/s/DeamNet_proxy`

The Telegram page was fetched in all 14 snapshots, but parsing yielded zero configurations in all 14. The latest status is `extracted-but-rejected`: the page extractor produced candidate lines, but none survived the parser/validation path.

**Recommendation:** either remove this one URL from the active list, or implement a dedicated decoder only after establishing that the current page really contains machine-readable share links. Do not loosen generic URI validation to make this page appear healthy.

### F-04 — The scheduler intentionally does not retry a failed/cancelled run in the same UTC hour

**Priority: Medium — documented design limitation**  
**Files:** `cloudflare/collection-scheduler.mjs`; `cloudflare/collection-scheduler.test.mjs`; `docs/COLLECTION-SCHEDULER-OPERATIONS.md`

The Worker checks for active runs first, then skips dispatch if **any** collection run was created in the current UTC hour. It does not check the completed run's `conclusion`. Its tests explicitly assert that a completed current-hour run prevents another dispatch.

Consequently, a collection run that starts and then fails or is cancelled prevents the five-minute scheduler check from dispatching a replacement during that UTC hour. The five-minute cadence retries a failed GitHub API call or dispatch attempt when no run record was created; it does not recover automatically from a run that exists and later ends unsuccessfully.

This is consistent with the current one-run-per-hour policy and documented behavior, but it can leave an hour without a successful publication after a cancellation. Runs #1364 and #1365 demonstrate the operational risk, although the available evidence does not establish that the scheduler itself initiated either cancellation.

**Recommendation:** decide whether one-run-per-hour is more important than same-hour recovery. A future scheduler change could retry only after a terminal `failure` or `cancelled` conclusion, with a bounded attempt count and protection against overlapping active runs. Preserve the current behavior until this policy is explicitly chosen.

### F-05 — `top.txt` underfills because of explicit diversity caps

**Priority: Low — output-policy trade-off, not a verification defect**  
**Files:** `ProxyCollector/Collector/ProxyCollector.Outputs.cs`; production log #1363

Run #1363 had 521 current-run full-Xray passes available to the top selector. It selected 381 and left 140 unselected due to diversity caps. Diagnostics attribute 135 cap-blocked candidates to the compound transport grouping; dimension counts overlap and should not be summed.

The grouping in the final proxy model is `protocol:network:security`, so the logged transport cap is actually applied to a protocol + transport + security profile group, not just a bare transport. This is a meaningful diversity constraint. It explains why 381 were published even though 521 passed full Xray.

**Recommendation:** keep the present behavior unless the product requirement changes. If a larger top feed is desired, tune the diversity allocation with tests and observed distributions. Do not fill the top feed with unverified candidates or remove current Xray requirements. The existing `top_discovery.txt` is the correct place for lower-evidence candidates.

### F-06 — DNS IPv6 classification is not IPv6 proxy verification

**Priority: Documentation / naming clarity — not a bug**  
**Files:** `ProxyCollector/Collector/ProxyCollector.Outputs.cs`; README and subscription documentation

The output semantics are distinct:

- `ipv6_only.txt`: profiles whose advertised endpoint is IPv6 literal or whose hostname resolves to IPv6, according to the collector's DNS family classification.
- `top_ipv6_discovery.txt`: IPv6-capable candidates without a current native-IPv6 Xray pass.
- `top_ipv6.txt`: current-run full Xray round-trip success over IPv6 only.

An AAAA record, DNS classification, or successful IPv4 route does not establish that a proxy can carry traffic over IPv6. An IPv6-only feed with thousands of entries and an empty `top_ipv6.txt` is therefore possible and can be truthful.

**Recommendation:** retain these file contracts but make the distinction prominent wherever users might interpret `ipv6_only.txt` as “working IPv6 proxies”. Only a successful native IPv6 Xray round-trip earns `top_ipv6.txt` membership.

### F-07 — The source list has seven more entries than an old workflow comment says

**Priority: Low — documentation consistency**  
**File:** `.github/workflows/collect.yml`

An older comment in the inline source-list block still refers to the 1,193-feed snapshot and says the 11 December refresh made no URL additions or removals. The current configured count is 1,200 after seven subsequent trial additions. The maintained `docs/SOURCE-LIST-MAINTENANCE.md` does record the seven later additions and the 1,200 total.

**Recommendation:** update or remove the stale inline count/comment on the next source-list maintenance edit. The actual configured source list and source-list validator are not affected.

### F-08 — Output restore/publish footprint is large but not currently proven to be a failure cause

**Priority: Low — scale / performance watch**  
**Files:** `.github/workflows/collect.yml`; output branch

The previous-output baseline for run #1363 was 1,571 files and 488.7 MiB. The completed output tree was about 1,574 files and 489.5 MiB. The workflow fetches the outputs branch and checks out both `sub` and `state` before building and collecting. Run #1365 was cancelled during that restore step.

This makes the restore path a visible startup cost and a scaling consideration. However, the available logs do not establish that the tree size caused the cancellation.

**Recommendation:** keep an eye on checkout duration. If it grows materially, consider reducing unnecessary generated-state checkout or packaging the stable restore/publish path more efficiently, while preserving the previous-snapshot rollback guarantees.

### F-09 — Source-health “zero first-winner contribution” must not be used as a removal rule

**Priority: Important interpretation guard — current behavior is correct**  
**Files:** `ProxyCollector/Collector/ProxyCollector.cs`; `scripts/track_source_health.py`; `scripts/summarize_source_health.py`

Current 14-snapshot classifications include 251 `corroborating` sources and 403 `overlap-only` sources. A source may contribute zero first-winner profiles because a higher-priority source already supplied the same normalized endpoint/authentication identity, yet still contribute independent source-group corroboration. The history and summary tooling correctly distinguish order-independent per-feed advertised profiles, first-winner contribution and independent corroboration.

**Recommendation:** do not bulk-delete feeds whose latest `unique` count is zero. Use the full 14-run classification, advertised profile coverage, corroboration, fetch/parse health and the source's protocol/format role together. This respects the source-priority model and avoids circular reordering based only on first-winner credit.

### F-10 — Calibration evidence does not justify changing ranking weights

**Priority: No change recommended**  
**Files:** `ProxyCollector/Collector/ProxyCollector.cs`; `ProxyCollector/Collector/ProxyCollector.Outputs.cs`; `scripts/summarize_ranking_calibration.py`

The current calibration report separates newly discovered passes from persistence of previous passes. For the 40–59 previous-score band among previously failed nodes, the sample was 1,964 retests and 26 current Xray successes (about 1.3%). Other previous-failure score bands had too few retests for a reliable conclusion. For previously passing high-score nodes, 427 of 455 retested successfully (about 93.8%).

The tool treats small samples as inconclusive and explicitly does not alter selection weights.

**Recommendation:** keep the score weights unchanged until more completed production runs demonstrate a repeatable, adequately sampled pattern. Do not make a ranking change from one successful collection.

## 4. Production run #1363 — recorded baseline

### Source collection

| Measure | Result |
|---|---:|
| Configured source URLs | 1,200 |
| Sources yielding parsed configurations | 1,179 |
| Fetch failures | 13 |
| Empty bodies | 7 |
| Fetched but unparsed | 0 |
| Extracted but rejected | 1 |
| Nested provider fetches | 70 succeeded / 0 failed |
| Per-feed advertised unique profile associations | 1,403,942 |
| First-winner contributions | 310,823 |
| Independent source-group corroborations | 579,374 |

The 13 fetch failures are the recurring SVM source paths listed in F-02. The one rejected feed is DeamNet, described in F-03.

The seven empty-body sources need different treatment:

- Kolandone `ss.txt` and `vless.txt` were empty in this run, but their 14-snapshot history records successful fetches in all snapshots and real parsed/corroborating value in previous snapshots (12 parse-yield snapshots for each). Retain and monitor; a single empty response is not enough to call them dead.
- SoliSpirit `sub16.txt` through `sub20.txt` were successfully fetched but did not yield parsed configs in the available 14-snapshot window. The source-maintenance record already marks this family as monitor/recovery-only at the tail. They are low-value candidates, but there is no need to change them as part of this review without an explicit decision to prune dormant feeds.

### Verification and output publication

| Output / measure | Result | Meaning |
|---|---:|---|
| `everything.txt` | 175,623 | Distinct endpoint-auth nodes |
| `stable.txt` | 173,265 | Present for at least three consecutive runs |
| `verified_tls.txt` | 29,784 | Current TLS handshake evidence; partial evidence |
| `verified.txt` | 521 | Current-run full Xray round-trip only |
| `verified_last_good.txt` | 0 | Empty while the current Xray snapshot is healthy |
| `curated.txt` | 29,540 | Existing curated evidence policy |
| `top.txt` | 381 | Selected from current full-Xray passes only |
| `top_discovery.txt` | 1,000 | Candidates without a current full-Xray pass |
| `ipv4_only.txt` | 173,261 | IPv4 address-family catalogue |
| `top_ipv6.txt` | 0 | No full native-IPv6 Xray passes in that run |
| `top_ipv6_discovery.txt` | 1,000 | IPv6-capable candidates without an IPv6 Xray pass |
| `ipv6_only.txt` | 3,759 | DNS/address-family classification, not an Xray success list |
| WireGuard | 70 / 70 | Authenticated peers exported to Clash/Mihomo and individual `.conf` files |

The output boundary also rejected 2,544 converted entries under the Cloudflare/WARP audit. None of the 521 Xray-passing profiles were rejected by that final audit, and the final duplicate-identity audit removed zero Xray-passing entries. This supports the existing fail-closed policy rather than indicating that verified entries were silently discarded.

The output tree is approximately 489.5 MiB. Its generated data and diagnostics are published together as a staged tree; the current code restores the previous tree if the stage-to-final directory move fails.

## 5. Telegram publishing

Telegram run #11 completed successfully:

- the current verified snapshot yielded 300 newly eligible configurations;
- the publisher sent 300 separate Telegram messages;
- each message contained one complete share link and its per-config metadata;
- the publisher checkpointed the delivery fingerprint after each successful message;
- the `telegram-state` branch update completed.

The publisher did not upload a TXT file, CSV, album, or message containing multiple proxy configurations.

The inspected implementation also correctly separates a hostname's DNS address-family set from the family used by the GitHub runner's TCP probe. It reads VMess JSON fields, including `ps` / `remark` / `name` fallback metadata; omits unknown location rather than guessing; skips TCP measurement for UDP-based protocols; and never represents a runner TCP handshake as proxy latency or as proof of end-to-end verification.

No Telegram change is recommended from the inspected run.

## 6. Code-path review — behavior that currently looks correct

These are important invariants checked during the review. They should be preserved during any follow-up fixes.

### Source fetching and source order

- Source fetching is concurrent and bounded; fetched/extracted data is spooled to disk and replayed in configured source-list order.
- The HTTP client disables ambient proxies, enables automatic decompression and validates resolved destination addresses before connecting. Mixed public/private DNS answer sets are rejected rather than silently selecting the public answer.
- Source response sizes and concurrent memory are bounded; nested provider count, bytes, attempts and extracted lines are bounded.
- 404/410 permanent errors are not pointlessly retried; transient errors and 429 responses have bounded retry/backoff behavior.
- Source statistics distinguish fetch, extraction, parse, advertised profile, first-winner and corroboration measurements.

### Identity and deduplication

The canonical identity is the normalized server/IP + remote port + secure authentication material. The first valid occurrence in configured source order remains the winner and retains its connection link/provenance. Later exact-identity entries can add independent source-group corroboration but do not replace the first winner.

The final output-boundary audit uses the same canonical identity. This review found no reason to alter it. Do not add host-only, port-only, transport-only, SNI-only or display-name exceptions to deduplication.

### DNS, endpoint and Cloudflare/WARP safety

- Only affirmative DNS NXDOMAIN after a fresh confirmation permits DNS-dead removal; timeout/transient resolver failure is inconclusive.
- DNS canaries and drop-fraction circuit breakers protect against a resolver outage producing a mass-filtered publication.
- Private/reserved and FireHOL address checks are applied; Cloudflare's IPv4 and IPv6 ranges are loaded separately and collection fails if the official range data is incomplete.
- The final Cloudflare/WARP audit runs after conversion as a defence-in-depth output boundary.

### Xray / TLS evidence

- Ordinary TLS handshake evidence remains distinct from edge certificate-authorized TLS and from full Xray proxy verification.
- Full Xray verification launches a real Xray process, connects through its SOCKS inbound, performs the target HTTPS request, validates the target certificate/hostname in production and accepts only the expected HTTP 204 response.
- Probe failures do not remove a node from broad discovery outputs.
- Unsupported Xray outbound conversion is skipped as untestable, not mislabeled as dead.
- IPv6-specific success is set only when the successful socket attempt used a native IPv6 address.

### Outputs and WireGuard

- `verified.txt` and `top.txt` remain current-run full-Xray-only outputs; historical last-good data is kept separately.
- Discovery feeds are separate from verification feeds.
- Category files derive from the canonical endpoint/auth catalogue and keep the first source winner.
- WireGuard exports are projections of that catalogue and preserve distinct authenticated configurations rather than applying a second host-only dedup layer.
- Subscription parts are split by line/byte limits; the publication uses a staged directory and rollback path.

### Cloudflare Workers and CI

- The collection scheduler is separate from the edge-verification Worker.
- The edge Worker authenticates requests, caps batches/concurrency, keeps endpoint host and TLS SNI separate, echoes SNI only when applied, and requires authorized certificates for edge TLS success. It does not disable certificate validation.
- CI includes the parser regression suite, output/source validators, Python and JavaScript self-tests, Cloudflare/WARP audit tests, .NET build, and pinned-Xray loopback integration tests.

## 7. Recommended follow-up order

1. **Obtain one complete production run after PR #139** and record the actual runner IPv6-egress diagnostic, priority-lane selection/probe counts and resulting IPv6 output.
2. **Remove or replace the 13 exact SVM URLs** with 14/14 fetch failures, after checking the upstream's current tree.
3. **Remove or properly decode the DeamNet source**; do not make generic parsing more permissive for its sake.
4. **Decide scheduler same-hour recovery policy** for a terminal failed/cancelled run.
5. Clarify `ipv6_only.txt` versus `top_ipv6.txt` semantics in public-facing subscription descriptions; keep file names/contracts intact.
6. Fix the stale 1,193-source comment on the next source-list maintenance pass.
7. Monitor output restore duration as the generated tree grows.
8. Keep ranking weights and diversity rules as-is until multiple complete production runs justify a change.

## 8. Explicitly unchanged

This review commit only adds this report. It does **not** change:

- normalized endpoint + remote-port + secure-auth identity;
- first-source-winner ordering and provenance;
- WireGuard handling or variant preservation;
- Xray success criteria or current-run `verified.txt` / `top.txt` requirements;
- native IPv6 full-roundtrip criteria for `top_ipv6.txt`;
- Cloudflare/WARP exclusions or certificate validation;
- subscription output contracts, source priority or ranking weights;
- Telegram publisher behavior, message format or delivery ledger.

**Bottom line at initial review time:** no evidence supported weakening verification or changing deduplication. The concrete source cleanups were the 13 persistent SVM fetch failures and the recurring DeamNet parse failure. The subsequent production follow-up below records the IPv6-priority lane test: its candidate selection ran, but the GitHub-hosted runner had no direct IPv6 route, so the remaining requirement is a separate IPv6-capable full-Xray verification vantage.


## Production follow-up — run #1366 (15 December 2026)

After this review was written, successful production collection run #1366
completed on main revision `e2246fcafa634a24bb5777a11cce47514c6c135f`:
https://github.com/rtwo2/FastNodes/actions/runs/49542314823

This run exercised the PR #139 IPv6-priority lane for the first time in a
completed production collection. The lane selected 500 additional unique
IPv6-capable hosts after evaluating 44,504 ranked hosts. All 500 IPv6 target
attempts were started, but zero completed a full Xray proxy roundtrip over
IPv6. Crucially, the runner's direct-egress diagnostic also failed to reach
either public IPv6 TCP diagnostic target; both returned
`NetworkUnreachable`, with 0/2 reachable and two explicit no-route errors.

This makes the current empty `top_ipv6.txt` an infrastructure limitation of
the GitHub-hosted runner's IPv6 route, not a diversity-cap rejection and not
evidence that IPv6 discovery was omitted. Run #1366 still produced 3,791
entries in `ipv6_only.txt` and 1,000 in `top_ipv6_discovery.txt`; strict
`top_ipv6.txt` correctly remained empty because the full native-IPv6 Xray
roundtrip gate was not met. The TLS-only Cloudflare edge Worker remains
insufficient as a substitute for that gate. The correct follow-up is a
separate IPv6-capable full-Xray verification vantage; do not lower the proof
threshold or treat DNS AAAA, TCP reachability or TLS-only results as a pass.

The source-health diagnostics from the same run also confirmed the 13 SVM
paths listed under F-02 were fetch failures in 14/14 snapshots, with zero
advertised profiles or corroborations. DeamNet was fetched in 14/14 snapshots
but rejected in all 14, with zero accepted profiles or corroborations; run
#1366 extracted 15 lines and accepted none. The source-list cleanup described
in this PR removes only those 14 exact URLs. Remaining SVM feeds and all other
sources retain their existing relative order.

## Source-cleanup follow-up — PR branch

The active source catalogue is reduced from 1,200 to 1,186 URLs by removing
only the 13 persistent SVM fetch-failure paths and the DeamNet source-specific
rejected-content feed. See `docs/SOURCE-LIST-MAINTENANCE.md` for the exact URL
list and per-feed evidence. The canonical endpoint/auth identity, first-source
winner replay, deduplication, source-priority scoring, WireGuard behavior,
full-Xray verification, Top/Verified selection, output contracts and
Cloudflare/WARP audit remain unchanged.


### Manual run #1367 cancellation

Run #1367 was manually dispatched against the same main revision after #1366.
It completed source fetching and parsing, reproducing the same broad source
health picture (1,179 parsed-yielding feeds, 13 fetch failures, 7 empty bodies,
and one extracted-but-rejected feed), then was cancelled during DNS and endpoint
safety. Xray verification, final output validation, publication and the
Telegram dispatch were skipped. The collector log records cancellation but does
not establish a technical root cause. This partial run is not treated as a
successful production result and does not add a completed source-health trend
snapshot. The completed #1366 run remains the evidence base for the source
cleanup and IPv6 assessment above.

