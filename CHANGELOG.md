# Changelog

Notable FastNodes changes are recorded here. Unified product versioning starts at **v1.1**. For design decisions and the fuller timeline, see [HISTORY.md](HISTORY.md).

## Source inventory refresh — 2026-12-24

- Removed `sevcator/5ubscrpt10n/main/protocols/vl.txt`. The requested VMess, Trojan, and Shadowsocks siblings were already absent from the active source block; the separate `mini/m1n1-5ub-69.txt` feed was left untouched.
- Added six live, recently updated, parser-compatible sources at the end of the inventory: four protocol-specific feeds from `MhdiTaheri/V2rayCollector`, the mixed feed from `mosapase/v2ray-sub`, and the daily VMess feed from `ts-sf/fly`.
- Preflight content contained 464 VLESS, 212 VMess, 29 Trojan, and 979 Shadowsocks entries from the four MhdiTaheri feeds; 150 mixed entries from mosapase; and 201 VMess links from ts-sf after base64 decoding. The upstream files were updated on 23 December 2026.
- Existing source order is preserved. These additions are appended, so existing first-source winner attribution cannot be displaced. Their actual first-winner contribution and Xray pass rates will be measured in subsequent production source-health reports.
- The supplied ALIILAPRO, Pawdroid, SoliSpirit, Shabane/Kamaji, Barabama, Mheidari, Mahdibl, and other established feeds were already represented in the active inventory; alternate copies were not added.
- Excluded candidates that were unavailable at the supplied paths (including the tested Soroushmirzaei protocol paths, V2RAYCONFIGSPOOL, and yebekhe Telegram collector paths), stale snapshots, invalid placeholder URLs containing `...`, or redundant/oversized alternate copies. No source was removed based on one transient fetch failure.

Node identity, first-source winner semantics, protocol parsing, full-Xray verification thresholds, IPv6 evidence requirements, and Telegram delivery identity are unchanged.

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
