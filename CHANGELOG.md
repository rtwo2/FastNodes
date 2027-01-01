# Changelog

Notable FastNodes changes are recorded here. Unified product versioning starts at **v1.1**. For design decisions and the fuller timeline, see [HISTORY.md](HISTORY.md).

## 200-run source priority refresh — 2027-01-02

- Reviewed the latest 200 successful `collect.yml` production runs (#1842–#1638; 25 Dec 2026 16:00–1 Jan 2027 22:00 UTC). Per-run source-health artifacts were available for 184 runs; each contained all 530 configured feeds (97,520 feed/run observations).
- Re-ranked the first 100 source positions by mean first-winner profile contribution, with independent source-group corroboration as the next tie-breaker and fetch reliability/observation coverage after that. Sixteen feeds were promoted from below the prior top 100; the remaining tail keeps its prior relative order.
- Retired four feeds. The Kort0881 RU white part 3 path had 179 empty bodies and five fetch failures across all 184 observations, with no parsed, advertised, first-winner, or corroborated profiles. Two Kasesm paths and the 10Dream SVM path each returned permanent HTTP 404 in 14/14 recent successful collections, with no successful fetch or contribution in that recent window. Inventory: 530 → 526.
- Retained the three R3ZARAHIMI feeds flagged by the 14-run report: the longer sample showed first-winner value or independent corroboration. Historical Kasesm and 10Dream SVM contributions did not override 14 consecutive permanent 404s. SoliSpirit Germany was retained because seven of its last 14 runs succeeded and all seven added corroboration; Kolandone SS/VLESS were retained because 11/14 runs parsed and corroborated despite a latest empty-body response.
- Kept endpoint-auth identity, first-source-wins replay, collector evidence weights, current-run full-Xray Top/Verified requirements, IPv6 verification, and Telegram delivery identity unchanged. The 14-snapshot audit remains advisory for short-term zero-winner signals; 14/14 permanent HTTP 404s are treated as a confirmed broken source path.
- Full results, artifact-retention caveat, source metrics, and exact retired path: [SOURCE-PRIORITY-REVIEW-2027-01-02.md](docs/SOURCE-PRIORITY-REVIEW-2027-01-02.md).


## 100-run source priority refresh — 2026-12-25

- Audited the latest 100 successful production collections (#1619–#1509; 20–24 Dec UTC), with all 100 source-health artifacts available.
- Re-ranked the first 100 configured feeds by mean first-winner contribution per run, with cross-source corroboration as the tie-breaker and reliability/sample coverage as later tie-breakers. All promoted feeds were healthy in all 100 observations.
- Preserved the relative order of the remaining 430 feeds. No source was added or removed; corroboration-only feeds remain configured.
- Kept node evidence weights and protocol-family ranking unchanged because the 100-run family comparison does not control for transport/security composition or independent repeated samples.
- Added the full review at [SOURCE-PRIORITY-REVIEW-2026-12-25.md](docs/SOURCE-PRIORITY-REVIEW-2026-12-25.md).

## Generated branch cleanup — 2026-12-24

- Defined `outputs` as a compact generated-data branch: `sub/`, collector `state/`, and the root legal notices only. Repository README and operational documentation are no longer duplicated there.
- Defined `telegram-state` as a state-only branch containing the pending collection queue, Telegram delivery ledger, and reconciliation marker; source code, tests, workflows, and docs are not required there.
- Made output publication remove legacy non-output files even when generated feeds have not changed.

## Full repository follow-up review — 2026-12-24

- Retired five additional feeds only after a complete 14-snapshot window showed valid advertised content but exactly zero first-winner contribution and zero independent source-group corroboration. The inventory moves from 535 to 530; every retained source keeps its relative priority.
- Added CI checks that regenerate/compare the canonical Cloudflare Dashboard Worker bundle and run Node syntax validation.
- Refreshed the reviewed source inventory floor and removed stale source-count/version wording from deployment guidance.
- Updated the edge Worker operational notes: the earlier v3.5.0 observation is historical; production run #1596 reported supported v1.1 and credited 39/750 edge TLS observations.
- Preserved endpoint-auth identity, first-source winner selection, current-run full-Xray requirements, IPv6-specific verification, and Telegram delivery identity. No Cloudflare Worker was deployed by this change.

## Selective source-freshness cleanup — 2026-12-24

- Reduced the source inventory from **781 to 535 URLs**, retiring 246 stale or low-value feeds while retaining high-value legacy sources as explicit exceptions.
- Pruned stale shards across Danialsamadi, 816130, ippscan, ninjastrikers, MihomoSaz, MatinGhanbari, ShatakVPN, and FLAT447 using observed per-source contribution to choose the retained subset.
- Removed repeatedly failing/empty or very low-yield feeds, plus six stale FreeProxyList mirrors. Kept all nine feeds added by PR #165.
- Preserved every retained source's relative order, the first-source-winner rule, endpoint/auth identity semantics, and all collection/verification behavior.
- Full rationale and the exact removed URL list: [SOURCE-FRESHNESS-REVIEW-2026-12-24.md](docs/SOURCE-FRESHNESS-REVIEW-2026-12-24.md).

## Source inventory refresh — 2026-12-24

- Removed the one configured stale `sevcator/5ubscrpt10n/main/protocols/vl.txt` feed. Its VMess, Trojan and Shadowsocks siblings were already absent; the unrelated `mini/m1n1-5ub-69.txt` feed remains.
- Appended nine feeds after all existing priorities: four protocol-specific feeds from `MhdiTaheri/V2rayCollector`, `mosapase/v2ray-sub`, `ts-sf/fly`, `Surfboardv2ray/Proxy-sorter`, `10ium/VpnClashFaCollector`, `amirkma/proxykma`; the three selected FreeProxyList mirrors were already present under alternate GitHub raw URL forms.
- The selected FreeProxyList mirrors 3, 12 and 14 were already configured through GitHub /raw/ aliases; the canonical source-list check correctly rejects adding their raw.githubusercontent.com forms as duplicates.
- Audited the 812-link `mehdirzfx/v2ray-sub` index: its README was last updated 23 December 2026, 100 of 103 referenced GitHub repositories already occur in the FastNodes inventory, and its checker confirms URL/config-looking content rather than proxy reachability. Duplicate paths, stale mirrors, malformed endpoints and historical zero-value feeds were excluded.
- Reaffirmed historical retirements: the Pie-with-Jam mini shards 3 and 4 and `0xRadikal/Free-v2ray-Configs/main/all/configs.txt` had 14-snapshot history with zero first-winner contribution and zero independent corroboration. They were not re-added merely because their upstream files changed.
- Existing source order is unchanged. The additions are at the end, preserving the first-valid-source winner. Node identity, verification thresholds, IPv6 evidence requirements and Telegram delivery identity are unchanged.
- The source inventory moves from 773 to **781 URLs** (one removal and nine additions). See [SOURCE-REVIEW-2026-12-24.md](docs/SOURCE-REVIEW-2026-12-24.md) for the detailed audit.

## Post-release maintenance — 2026-12-24

### Worker consistency and source diagnostics
- Added a generated single-file Cloudflare Dashboard Worker bundle from the canonical, tested v1.1 Worker core. CI verifies the bundle stays synchronized and syntax-valid; no live Worker is deployed by this change.
- Documented the user-provided v3.5.0 edge Worker mismatch. Its custom-SNI and certificate-validation behavior is aligned, but it lacks the canonical 64 KiB request-body cap and receives no ranking credit under the current exact-build contract. The collector's accepted version was not weakened.
- Added the final top-level HTTP status to source-health diagnostics and the bounded cross-run history. Recurring permanent HTTP 4xx responses (excluding retryable 408/429) are now classified separately from generic transport failures, with additive migration for existing history.
- Replaced the exact 773-URL CI count with a source-inventory safety floor and explicit ordered productive-source anchors. Duplicate URL alias detection and retired-source guards remain blocking.
- Clarified that the compiled scheduler paste corresponds to the canonical tested scheduler source and that telegram-state is persistence only, not a workflow/code branch.

No source was added, removed, or reordered. Endpoint-auth identity, first-source winner selection, Top/Verified evidence thresholds, and Telegram delivery identity are unchanged. Cloudflare deployment and live state-branch cleanup remain separate operator actions.

## Post-release maintenance — 2026-12-23

### Production review and source quality
- Reviewed production collection #1586 (51415428270) and Telegram publisher #217 (51423923221): both succeeded, including outputs publication, Telegram queue drain and protected telegram-state persistence. Six new configurations were confirmed posted; 1,820 prior deliveries were skipped.
- Reconciled the earlier six confirmed Telegram posts from collection #51402985314 with the no-send recovery workflow; the queue is empty and the recovery audit marker is retained.
- Refreshed the complete 14-snapshot audit for 778 configured sources. Removed five exact paths with persistent empty/rejected content or zero first-winner and zero independent corroboration, while retaining the intermittently failing but historically productive Moneyfly feed and the partially productive Kolandone feeds. The retained 773 URLs preserve their relative order.
- Updated actions/download-artifact to pinned v8.0.2 (Node.js 24), removing the v4/Node.js 20 deprecation observed in the production publisher log.
- Updated operational documentation and added a dated review record. Node identity, first-source winner selection, current-run full-Xray Top/Verified eligibility, IPv6 evidence requirements, and the separate edge Worker deployment gate are unchanged.

## [v1.1] — 2026-12-19

### Review hardening — 23 December 2026
- Patched YAML dependency and bounded untrusted Clash YAML parsing.
- Added aggregate source-spool and output-tree ceilings.
- Expanded full-history source diagnostics and retired eight evidence-backed stale feeds without reordering retained sources.
- Added full-Xray-only Top diversity backfill and strict edge Worker build gating.
- Added Cloudflare Worker request-body limits and extended production collection timeout.
- Fixed duplicate protocol-family regression warnings and broadened stale-version scanning.

### Release consistency
- Established v1.1 as the single FastNodes product release identifier.
- Added root VERSION and centralized .NET assembly/package metadata.
- Aligned collector banner/User-Agent, edge Worker build label, Wrangler setting, scheduler User-Agent, tests, README, and current operations documentation.
- Added a CI guard for release-version drift.
- Preserved independent third-party package, Xray-core, Cloudflare compatibility, GitHub API, and persistent schema/ledger versions.

### Collection and identity
- Reaffirmed node identity as **normalized server/IP + remote port + secure authentication material**.
- Reaffirmed **first valid source-list occurrence wins** across ingestion, catalogue, history, verification attribution, category feeds, validation, and Telegram delivery.
- Aligned Telegram semantic identity with the collector, including WireGuard. Keys are authentication; addresses, DNS, MTU, AllowedIPs, keepalive, and reserved bytes are not.
- Retired 363 feeds in the initial 14-snapshot audit, then two additional feeds after #1476 and #1479 and six individual paths after the #1485 14-snapshot refresh. All 371 met the advertised-profile, zero first-winner, and zero independent-corroboration criteria; 811 remain in their original relative order.
- Replaced the zero-value history preflight failure with a non-blocking full-window audit before and after collection; candidates are reported, never auto-removed or reordered. Six additional full-history candidates identified after #1485 were reviewed and removed individually, while productive feeds from both upstream groups were retained.
- Source-history candidate analysis now reads exact persisted JSON metrics, requires complete same-identity snapshots, and treats missing/malformed metrics as ineligible rather than zero.
- Source-health CSV ingestion now strictly validates every numeric field. Stable GitHub workflow-run snapshot IDs make history updates idempotent: reruns replace the earlier observation instead of counting twice.
- Source-health tracker and advisory-report failures now remain warning-only, so invalid diagnostic history cannot halt otherwise valid production publication.
- Added regression tests for the 13-to-14 snapshot rollover, corroboration retention, incomplete/malformed history, identity mismatches, duplicate snapshots and retry idempotency.
- Expanded the independently budgeted IPv6 Xray lane to 1,000 additional unique hosts and a six-minute ceiling. Full native-IPv6 Xray round-trip remains mandatory.
- Preserved full-Xray-only eligibility for verified.txt and top.txt, separate discovery feeds, and diversity controls.

### Documentation and validation
- Rebuilt README with quick-start feeds, evidence definitions, identity/winner rules, Mermaid diagrams, feed families, Telegram operations, and safety guidance.
- Added this changelog and a consolidated project history from repository commits and prior review notes.
- Updated current software, edge Worker, scheduler, repository, and Telegram operations documentation.
- CI #754 and #755 passed for the merged v1.1 foundation in PR #151. Production #1476 started from that foundation; this PR's own metadata/documentation changes require CI validation.

## Milestones before v1.1

### 2026-12-16 — Telegram reliability and source review
- Improved copyable Telegram messages, per-node metadata, and measured Xray round-trip latency.
- Isolated Telegram publication from collection using immutable snapshots, durable FIFO queue, serialized publishing, per-message checkpoints, and persistent delivery ledger.
- Added semantic duplicate suppression and removed redundant recent-run history.
- Refreshed source priority using 14-run evidence while preserving deterministic winner order.

### 2026-12-15 — IPv6 and output publication
- Added Cloudflare WARP-backed native-IPv6 egress for a dedicated Xray lane; WARP connectivity itself is not proxy verification.
- Reserved Xray probe capacity for IPv6 candidates without weakening full-Xray pass criteria.
- Restored and guarded validated publication to the outputs branch.
- Added individual Telegram posts for newly verified configurations.
- Audited intermittent/empty sources using contribution and corroboration history.

### 2026-12-09 to 2026-12-11 — Protocol coverage and scheduling
- Expanded HTTP(S)/SOCKS source coverage while keeping these in dedicated feeds outside shared Top/verified outputs.
- Enforced source priority in ordinary categories and split files.
- Moved hourly production dispatch to a dedicated Cloudflare scheduler, separate from the edge Worker.
- Hardened scheduler API requests and source-health/Cloudflare diagnostics; updated Xray fingerprint compatibility.

### 2026-12-01 to 2026-12-04 — Identity, parser, and ranking
- Aligned parser and output validator for VMess, Shadowsocks, encoded credentials, WebSocket Host values, and share-link normalization.
- Made source trends identity-aware and improved Top diversity/source attribution diagnostics.
- Improved corroboration-aware and IPv6 Top selection without weakening the Xray evidence threshold.
- Simplified deduplication toward the endpoint-plus-authentication policy now documented as the v1.1 contract.

### 2026-11-25 to 2026-11-30 — Collector foundations
- Improved concurrent source fetching, parsing, raw-line accounting, history, source diagnostics, and output safeguards.
- Separated endpoint TCP outcomes from TLS/SNI verification in the edge Worker; required applied/echoed SNI and authorized certificates for edge TLS success.
- Preserved WireGuard metadata and improved exports.
- Added protocol, transport, security, VLESS Encryption, IPv4/IPv6, and evidence-specific feed dimensions.
- Established full-Xray round-trip evidence as the requirement for Top and current verified outputs.
- Created the operations manual and separated generated outputs from source code.

---

[Full project history](HISTORY.md) · [Repository](https://github.com/rtwo2/FastNodes)

### Operational hardening — 23 December 2026
- Serialize the Cloudflare scheduler's check/dispatch critical section with a SQLite-backed Durable Object lease and a post-dispatch cooldown, including ambiguous network responses.
- Split read-only collection from the write-enabled outputs publisher; pass the validated snapshot through a short-lived artifact and recheck the captured outputs SHA before publication.
- Add a repository-managed Cloudflare scheduler deployment configuration and manual Worker deployment workflow.
- Add idempotent personal-repository ruleset automation for the generated `outputs` and `telegram-state` branches.


### Fine-grained publishing credentials — 23 December 2026
- Keep the collector, outputs publisher, and Telegram queue dispatcher's GITHUB_TOKEN permissions read-only.
- Use separate FastNodes-only owner PATs for outputs publishing and Telegram queue/Actions dispatch.
- Use the repository owner's User identity as the sole bypass actor in personal-account branch rulesets; document the limits of shared owner bypass.
