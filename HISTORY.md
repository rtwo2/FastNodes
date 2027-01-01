# FastNodes — Project history

This record consolidates repository history, merged PR summaries, production-run observations, and retained project notes through 2 January 2027. It describes the behavior ultimately adopted; superseded experiments are not presented as current rules.

## Current project contract

FastNodes collects public proxy configurations from prioritized sources, parses and validates them, applies endpoint-safety checks, gathers connectivity evidence, generates categorized subscriptions, validates the output tree, and publishes generated data separately from source code.

Two rules govern duplicate selection throughout the repository:

1. **Node identity:** normalized server/IP + remote port + secure authentication material.
2. **Winner:** the first valid occurrence in configured source-list order wins.

These rules must remain consistent across parsing, collector/catalogue deduplication, source attribution, history, verification, fallback feeds, category generation, Python output validation, WireGuard exports, and Telegram semantic delivery.

Protocol spelling, transport, SNI/TLS, path, flow, fingerprint, display name, URI ordering, and non-authentication client preferences do not create another node. Different servers/IPs, ports, and secure authentication values remain distinct. WireGuard keys are authentication; interface addresses, DNS, MTU, AllowedIPs, keepalive, and reserved bytes are not.

Fetching may be parallel, but replay follows configured source order and original line order. Later matching entries may add independent corroboration; they never replace the first link or inherit another candidate's verification evidence.

## Timeline

### 2027-01-02 — 200-run source review and maintenance
- Reviewed the 200 latest successful production collection runs (#1842–#1638). GitHub retained downloadable source-health artifacts for 184 runs; all 530 sources were present in every available snapshot, providing 97,520 source/run observations.
- Re-ranked the first 100 source positions from mean first-winner profile contribution, then independent source-group corroboration, fetch reliability and observation coverage. Sixteen feeds entered the top 100 from lower positions; the tail order was otherwise preserved.
- Retired the Kort0881 RU white part 3 feed after 184 observations showed 179 empty bodies, five fetch failures, and no parsed, advertised, first-winner, or corroborated profiles. Also retired two Kasesm feeds and the 10Dream SVM feed after each returned permanent HTTP 404 in all 14 recent snapshots, with no usable fetch or contribution in that latest window despite earlier historical value.
- Retained the three R3ZARAHIMI feeds because longer-window measurements showed real winner/corroboration value despite their 14-snapshot advisory flags. Retained SoliSpirit Germany because seven of its last 14 fetches succeeded and all seven corroborated; retained Kolandone SS/VLESS feeds because 11/14 runs parsed and corroborated despite the latest empty-body responses.
- Kept endpoint-auth identity, first-valid-source-winner behavior, collector evidence scoring, full-Xray verification thresholds, IPv6 evidence requirements, and Telegram semantic delivery identity unchanged. Sixteen runs with unavailable diagnostic artifacts were not treated as zero-valued observations.

### 25 December 2026 — 100-run source priority refresh
- Audited the 100 newest successful production collection runs (#1619 through #1509; 20–24 Dec 2026 UTC), with all associated per-run source-health artifacts.
- Re-ranked the top 100 source positions by average first-winner unique contribution per run, using average cross-source corroboration as the tie-breaker; every promoted feed was healthy in all 100 observations.
- Preserved the previous relative order of the remaining 430 feeds. No source was added or removed; 135 corroboration-only feeds remain protected.
- Kept the node evidence score and protocol-family ranking unchanged because family-level retests did not isolate transport/security confounders or independent samples.
- Preserved endpoint-auth identity and first-valid-source-winner semantics.



### 24 December 2026 — generated branch cleanup
- Narrowed the `outputs` branch contract to generated subscriptions, collector history/state, and legal notices. Source README and documentation are not duplicated on the download branch.
- Narrowed the `telegram-state` branch to the durable queue, delivery ledger, and reconciliation marker only. Telegram workflows and code continue to execute from `main`.
- Updated publication logic to detect and remove unexpected legacy files on the next output publication, including runs where generated feed contents are unchanged.

### 24 December 2026 — full repository follow-up review
- Production collection #1596 completed successfully: 535 sources parsed, 1,973,715 extracted lines replayed in source order, 1,873 current-run full Xray round-trips, 10 IPv6 full-Xray passes, and 39/750 edge TLS results credited under the supported `fastnodes-worker-v1.1` build.
- `verified.txt` contained 1,873 full-Xray successes; `top.txt` contained 1,000; `top_ipv6.txt` contained six IPv6-lane full-Xray successes. Output publication and Telegram dispatch succeeded.
- A complete 14-snapshot audit identified five additional feeds with advertised/parsed content but zero first-winner contribution and zero independent corroboration. They were retired without changing the order of any retained source; inventory 535 -> 530.
- CI now checks the generated single-file Cloudflare Dashboard Worker bundle against the canonical source and validates its JavaScript syntax.
- Edge Worker documentation now distinguishes the earlier 23 December v3.5.0 response from the 24 December production v1.1 response. No Cloudflare Worker deployment or Telegram state mutation was performed.

### 2026-12-19 — v1.1 foundation
- PR #150 consolidated scheduling, IPv6 verification, immutable Telegram snapshots, durable semantic delivery, protocol validation, source-health diagnostics, and ranking calibration.
- PR #151 aligned Telegram delivery identity with collector endpoint-auth identity, including WireGuard, while preserving exact historic-link migration compatibility.
- Reviewed 14 source-health snapshots and removed 363 feeds in the initial audit, followed by two rolling-history follow-ups (#1476 and #1479). A later 14-snapshot audit after #1485 identified six more redundant individual paths. All 371 removed feeds had advertised profiles but zero first-winner contribution and zero independent corroboration; 811 remain in their original relative order.
- Expanded the dedicated IPv6 Xray lane from 500 to 1,000 additional unique hosts with a separate six-minute budget; native IPv6 full-Xray pass remained mandatory.
- Clarified that the first-source WireGuard configuration wins when non-authentication settings differ.
- CI #754/#755 passed for PR #151. Production #1476 began on that merged foundation before this later documentation/version PR.

### 2026-12-23 — production reliability and final review
- PR #159 hardened collection safety, evidence promotion, source maintenance and scheduler operations. Its production run #51402985314 completed; the subsequent Telegram ledger push failed after six messages were confirmed, so those deliveries were reconciled without sending again.
- PR #160 corrected Telegram state checkout authentication to use TELEGRAM_STATE_TOKEN and added an idempotent no-send reconciliation workflow. Recovery run #51414201682 recorded the six confirmed deliveries and removed only the affected queue item.
- Production run #51415428270 completed all collection, WARP IPv6, output validation and publication stages. It produced 186,705 endpoint-auth catalogue entries, 1,826 current-run full Xray passes, a 1,000-entry top.txt, and six full-Xray IPv6 passes. The strict top_ipv6.txt shortlist contained four entries.
- Telegram run #51423923221 posted six newly eligible configurations, skipped 1,820 already-posted configurations, persisted the ledger and drained the queue. The protected state branch accepted the owner-authenticated fast-forward push.
- The live edge Worker reported fastnodes-worker-v3.5.0 while the repository expects fastnodes-worker-v1.1; its positive TLS results remained uncredited. The deployment was intentionally not replaced during this review.
- A fresh 14-snapshot source audit covered 778 feeds. Five persistently empty/rejected or zero-winner/zero-corroboration paths were removed without replacement or reordering. The intermittently failing Moneyfly feed was retained because it still had historical first-winner and independent corroboration value; Kolandone feeds were also retained because their successful snapshots contributed corroboration.
- Updated the artifact download action to pinned v8.0.2 (Node.js 24) and refreshed the operations manual for the actual Cloudflare scheduler, branch protection, publication permissions and Telegram recovery behavior.

### 2026-12-22 — full-history source cleanup
- Production collection #1540 completed successfully and refreshed a complete 14-snapshot source-health window for all 811 configured URLs.
- Twenty-four additional paths met the established full-history retirement rule: every path fetched and parsed in 14/14 snapshots, advertised profiles, and had exactly zero first-winner contribution and zero independent cross-source-group corroboration. They span 13 GitHub repositories; each affected repository retains at least one sibling source path with measured value.
- One separate `10ium/MihomoSaz/Sublist/%40redfree8.yaml` path fetched in 14/14 snapshots but was rejected during parsing in all 14, with zero parsed profiles, zero advertised endpoint-auth identities, and zero corroboration. Other productive MihomoSaz paths remain.
- Removed these 25 exact paths without replacement or reordering. The current inventory is 786 URLs: 395 cumulative full-history zero-value retirements from the original 1,182 feeds, plus one separate recurring-rejected-content removal. Endpoint/auth identity, WireGuard behavior, first-source-winner selection, and Top/Verified evidence requirements remain unchanged.

### 2026-12-20 — source-history recovery and final redundancy cleanup
- PR #156 made historical source maintenance advisory, hardened source-health metric validation, and made run snapshots idempotent across GitHub Actions reruns.
- Production #1485 completed successfully on the merged PR #156 commit. Its post-run 14-snapshot audit identified six additional zero-value source paths: one TGParse export and five ShatakVPN country exports.
- The six feeds had advertised profiles but zero first-winner contribution and zero independent cross-source-group corroboration in every compatible observation window. Their productive upstream siblings were retained.
- Removed the six paths without replacement or reordering. The source inventory is now 811 URLs, with 371 cumulative full-history zero-value retirements from the 1,182-source starting inventory.
- The v1.1 release baseline is the PR #152 merge commit; the PR #151 identity foundation remains a preceding milestone, not the version-release baseline.

### 2026-12-16 — Telegram delivery reliability
- Improved copyable Telegram messages, per-configuration metadata, and Xray round-trip latency reporting.
- Separated Telegram publication from collection with immutable snapshots and a durable FIFO queue on a separate state branch.
- Added serialized draining, per-message checkpoints, persistent delivery ledger, semantic duplicate suppression, and interruption recovery.
- Removed redundant recent-run history after the durable ledger became the source of truth.
- Refreshed source-priority analysis from a 14-run history without changing deterministic source-order winners.

### 2026-12-15 — IPv6 and publication
- Added Cloudflare WARP-backed IPv6 egress for a dedicated native-IPv6 Xray lane.
- Kept WARP registration/egress diagnostics separate from proxy verification; only full Xray round-trips through native IPv6 qualify.
- Reserved probe capacity for IPv6 candidates.
- Restored and guarded validated publication to the outputs branch.
- Added individual Telegram posts for newly verified configurations and isolated the publisher workflow.
- Reviewed intermittent/empty feeds using fetch, parse, first-winner, and corroboration history instead of treating a single failure as permanent.

### 2026-12-09 to 2026-12-11 — Protocol feeds and scheduler
- Expanded HTTP(S) and SOCKS source coverage and kept those protocols in dedicated feeds outside shared Top/verified outputs.
- Enforced first-source priority in ordinary categories and split files.
- Moved hourly production dispatch to a dedicated Cloudflare collection-scheduler Worker; it triggers GitHub Actions and does not collect proxies.
- Kept the scheduler separate from the edge-verification Worker.
- Added the required GitHub API User-Agent, corrected source-health/Cloudflare audit false positives, and updated Xray fingerprint compatibility.

### 2026-12-04 — Deduplication and Top
- Simplified duplicate handling toward normalized endpoint plus secure authentication.
- Improved Top source-diversity attribution and IPv6 source accounting without weakening Xray evidence.
- Used distinct corroborating source groups to inform shortlist diversity while preserving the true first-source winner.
- Added regression coverage for source ordering and distinct endpoint/authentication combinations.

### 2026-12-01 — Parser and source-health hardening
- Made source trends identity-aware and improved visibility into Top diversity caps.
- Aligned parser and output validation for VMess, Shadowsocks, opaque WebSocket Host values, malformed percent-encoded values, and URI normalization.
- Tightened share-link validation and fixed false duplicate/missed-duplicate cases.
- Added source alias guards and history-aware diagnostics.

### 2026-11-29 to 2026-11-30 — Evidence and catalogue dimensions
- Added source-health contribution/corroboration diagnostics and ranking-calibration analysis.
- Prioritized sources using multi-run history.
- Improved IPv6 preference in evidence-ordered Top backfill and lane diagnostics.
- Established full-Xray-only Top feeds; TLS-only and partial outcomes remain separately labelled.
- Added protocol, transport, outer-security, and VLESS Encryption feeds, including ML-KEM/X25519 paths.
- Improved parser/output-validator agreement for Shadowsocks, VMess, IPv6, and endpoint handling.
- Expanded the software and operations manual.

### 2026-11-25 to 2026-11-28 — Collection foundations
- Improved source fetching, parser validation, raw-line accounting, history handling, and diagnosis of persistently empty/unparseable feeds.
- Separated endpoint TCP failures from TLS/custom-SNI outcomes in the edge Worker.
- Required the edge Worker to connect to the endpoint host, apply and echo requested TLS SNI, and require authorized certificates for edge TLS success.
- Preserved WireGuard metadata such as persistent keepalive and improved export consistency.
- Iterated on URI normalization and deduplication. The adopted v1.1 rules above supersede intermediate identity experiments.
- Began separating generated outputs from source code to protect last-valid published subscriptions from failed collections.

## Production evidence captured before v1.1

Production collections #1472–#1474 completed successfully. Reports showed approximately 184k master-catalogue nodes, around 1.35k current-run full-Xray round-trip passes, and Top feeds around 535–546 entries. Output-health checks reported no warnings or errors in those runs.

Run #1473 completed Telegram publication with 26 new messages and skipped previously delivered nodes. Run #1474's Telegram publication also succeeded. These are dated observations, not guarantees of future availability.

The initial 14-snapshot source review ending at #1474 and the two follow-ups after #1476 and #1479 distinguished latest-run classification from historical value. Sources with positive historic corroboration were retained even if their latest-run status was overlap-only. All 365 retirements used full-history metrics, not latest-run labels.

## Production source-history gate correction — 20 December 2026

Run #1481 completed successfully and refreshed the 14-snapshot source-health
window. The next production attempts #1482, #1483 and #1484 failed at the
pre-collection source-list validation step because the Surfboardv2ray TGParse
configtg.txt feed had matured into a full-window zero-winner, zero-corroboration
candidate. The failure was repeatable and occurred before collection began.

The root cause was the hard zero-candidate limit added to the preflight
validator in PR #151. Source history advances only after a successful
collection, so a feed could mature at the end of one run and block the next.
PR #155 removed the preceding candidate but left this timing defect in place.

The maintenance candidate check is now advisory and is run both before and
after snapshot recording. The blocking checker is limited to source-list
structure and duplicate raw-file aliases. The new audit reads exact persisted
JSON counts, requires a full compatible window, rejects duplicate/malformed
snapshots and missing metrics, and never removes or reorders a source.
Source-health CSV parsing also rejects malformed numeric data instead of
silently converting it to zero. Tracker/report failures are warning-only and do
not stop production publication; invalid or unrecorded metrics are excluded from
maintenance decisions. Snapshot IDs use the stable GitHub workflow-run ID, which
is unchanged across attempts, so a rerun replaces the prior observation rather
than counting the same collection twice.

No source membership, order, endpoint-auth identity, WireGuard behavior,
full-Xray verification policy or Telegram behavior changed in this correction.

## Repository components

| Component | Responsibility |
|---|---|
| `.github/workflows/collect.yml` | Fetch, parse, validate, probe, rank, publish feeds, enqueue Telegram snapshots |
| `.github/workflows/ci.yml` | Regression tests, contract checks, build, integration validation |
| `.github/workflows/telegram-publish.yml` | Serial Telegram queue draining and delivery-state persistence |
| `ProxyCollector/` | .NET collection, parsing, network checks, Xray conversion, output generation |
| `scripts/validate_outputs.py` | Independent subscription output validation |
| `scripts/check_source_list.py` | Blocking source-list structure and raw-file alias validation |
| `scripts/audit_source_list.py` | Non-blocking full-history source maintenance candidate report |
| `scripts/telegram_publish.py` and `telegram_queue.py` | Telegram selection, semantic deduplication, queue, ledger |
| `cloudflare/collection-scheduler.mjs` | Hourly GitHub Actions dispatch and missed-run recovery |
| `cloudflare/worker-core.mjs` | Testable edge TCP/TLS probe logic |
| `outputs` branch | Generated feeds, diagnostics, rolling collection state |
| `telegram-state` branch | Pending Telegram snapshots and delivery ledger |

## Versioning and historical records

The root VERSION file is the product release source. .NET assembly metadata comes from Directory.Build.props; collector display/User-Agent, edge Worker build label, scheduler User-Agent, tests, README, and current operations docs are checked together in CI.

NuGet packages, pinned Xray-core, Cloudflare compatibility dates, GitHub API version dates, and persistent queue/ledger schema identifiers are separate compatibility contracts. They are not FastNodes product releases and must not be changed to v1.1.

The Cloudflare edge-verification Worker and collection scheduler are deployed separately from GitHub source. Updating repository files does not deploy the live Cloudflare services; corresponding dashboard deployments remain separate operational steps.

---

**Current release:** FastNodes v1.1 · **Release baseline (PR #152):** 0195f0f6ab8d28f10082d991b83c7eef2a792a6b · **Latest maintenance baseline (PR #156):** c4931ab67cd65f81b285f5e23354fae9f2498889

## 23 December 2026 — Review hardening

- Upgrade YamlDotNet to the patched 18.1.2 line; bound Clash YAML recursion and iterative option flattening.
- Enforce aggregate source-spool limits of 2 GiB and 5 million extracted lines without silently skipping sources or changing source-order attribution.
- Add a 1 GiB aggregate output-tree ceiling, lower growth-warning threshold, and de-duplicate protocol-family contraction diagnostics.
- Separate recurring source fetch, empty, unparsed, rejected and nested-provider signals from full-history zero-value candidates; retire only eight paths supported by the 14-snapshot review.
- Preserve full-Xray-only Top evidence while backfilling otherwise underfilled lists with relaxed provider/transport quotas; source, hostname and protocol caps remain enforced.
- Require the supported edge Worker build label before granting edge-verification ranking credit; cap Worker request bodies at 64 KiB.
- Raise the collection job timeout to 60 minutes and scan all collector source files for stale product-version labels.
- Preserve endpoint-auth identity deduplication, source-list winner order, WireGuard support, and the separation between Top/verified and discovery evidence.


## 23 December 2026 — Scheduler and publishing hardening

- Serialize scheduler checks and dispatches through the SQLite-backed `SchedulerLeaseDO`; keep the post-dispatch cooldown when the GitHub response is ambiguous.
- Separate feed collection (`contents: read`) from output publication (`contents: write`) and preserve the original outputs base-SHA lease check across the artifact handoff.
- Add version-controlled scheduler Cron/DO deployment config and a manual Cloudflare deploy workflow; edge Worker replacement remains opt-in because the observed live build label differs from the repository build.
- Add repository rulesets that restrict generated branch updates to the GitHub Actions integration. The queue workflow continues to use a normal fast-forward push.


## 23 December 2026 — Personal-repository ruleset and PAT isolation

- Keep `GITHUB_TOKEN` read-only in collection, outputs publication and Telegram dispatch jobs.
- Isolate generated-branch writes through `OUTPUTS_PUBLISH_TOKEN` and `TELEGRAM_STATE_TOKEN`, each scoped to FastNodes and its necessary permissions.
- Apply personal-account-compatible repository rulesets with the repository owner User as the sole bypass actor; retain force-with-lease for outputs and normal fast-forward pushes for the Telegram queue.
