# FastNodes repository review — 23 December 2026

## Scope and baseline

Reviewed the production collection and Telegram publisher after PR #160, latest workflow logs and artifacts, generated output health, complete 14-snapshot source-health history, current workflow definitions, branch rulesets, scheduler configuration, and operational documentation.

Main baseline: 2750c39b73b53da2843a95e704c53b3428eed820 (PR #160 merge).

## Production execution

- Collection run [#51415428270](https://github.com/rtwo2/FastNodes/actions/runs/51415428270): success.
- Telegram publisher [#51423923221](https://github.com/rtwo2/FastNodes/actions/runs/51423923221): success.
- Telegram recovery [#51414201682](https://github.com/rtwo2/FastNodes/actions/runs/51414201682): success; reconciled six previously confirmed messages without sending.
- Collection jobs Collect, Publish generated data to outputs branch, and Dispatch Telegram publishing all succeeded.
- Telegram publisher tests, immutable snapshot validation, six confirmed posts, and protected ledger/queue persistence all succeeded.

### Current output snapshot

| Metric | Result |
|---|---:|
| Configured source URLs before this review cleanup | 778 |
| Catalogue entries (everything.txt) | 186,705 |
| Current-run full Xray passes (verified.txt) | 1,826 |
| top.txt | 1,000 |
| top_discovery.txt | 1,000 |
| IPv6 catalogue | 3,687 |
| Full-Xray IPv6 passes | 6 |
| Strict top_ipv6.txt | 4 |
| IPv6 discovery | 1,000 |
| Generated output tree | 505.45 MiB |
| Output-health warnings/errors | 0 / 0 |

All output regression, syntax, Cloudflare/WARP and publication checks passed. The endpoint-auth identity policy remained endpoint-auth-v1; the run explicitly reported zero final Xray-pass entries rejected by Cloudflare/WARP or duplicate identity reconciliation.

## Telegram delivery

- The earlier failure after six confirmed sends was a state-branch authentication issue, not a Telegram API failure.
- PR #160 changed publisher checkout to TELEGRAM_STATE_TOKEN and retained read-only default GITHUB_TOKEN permissions.
- Recovery run #51414201682 wrote the six confirmed deliveries into the all-time ledger and removed the exact pending queue item without calling Telegram.
- The next collection enqueued immutable snapshot 51415428270:1:79e5b883deb448f8ec6b27a8225bf411485fb2ba.
- Publisher run #51423923221 skipped 1,820 previously posted configurations, confirmed six new posts, persisted its ledger and drained the queue.
- Current telegram-state queue is empty. The ledger contains 11,292 hash entries. The recovery audit marker for run #51402985314 remains present.

## Source-list review

The complete compatible 14-snapshot audit was ready for all 778 configured sources. Five paths were removed without replacement or reordering:

| Removed source | Evidence |
|---|---|
| YawStar/Proxy-Hunter proxy_configs_tested.txt | 14/14 fetched; 14/14 extracted-but-rejected; no parsed profiles or corroboration. |
| F0rc3Run Best-Results/proxies.txt | 14/14 empty bodies; zero parsed/advertised/contributed/corroborated profiles. |
| ShatakVPN ConfigForge-V2Ray configs/md/all.txt | 14/14 parsed but zero first-winner and zero independent corroboration. |
| ShatakVPN ConfigForge-V2Ray configs/tr/all.txt | 14/14 parsed but zero first-winner and zero independent corroboration. |
| asgharkapk Sub-Config-Extractor MatinGhanbari ss.txt.yaml | 14/14 parsed but zero first-winner and zero independent corroboration. |

The five removals leave 773 configured URLs. Productive sibling paths in all affected upstream repositories remain.

**Deliberately retained:** Moneyfly's aggregate feed had 10 fetch failures in 14 observations, but successful observations still showed first-winner and independent corroboration value (90.29 average unique and 216 average corroborated in the persisted trend report). Both Kolandone feeds were empty in the latest run, but their 14-snapshot histories showed intermittent parsed/corroborating runs; they were not retired. Other zero-first-winner feeds with independent corroboration were also retained.

The source list's remaining relative order is unchanged. No source was added blindly.

## Verification and edge Worker findings

- Native direct IPv6 egress from the runner was unavailable (two explicit NetworkUnreachable diagnostics). The dedicated WARP lane successfully established IPv6 egress and completed six full Xray IPv6 round-trips out of 868 attempts. Only full Xray passes qualify for strict IPv6 output.
- The separately deployed edge Worker reported fastnodes-worker-v3.5.0, while this repository expects fastnodes-worker-v1.1. Its 45 positive TLS observations were held without ranking credit. This is intentional fail-closed behavior; the Worker was not redeployed or relabelled in this PR.
- The source-health report flagged high first-winner concentration (largest group 33.8%, top three 56.3%). This is a diversity review signal, not a reason to reorder or remove sources without independent evidence.
- Protocol-family calibration remains advisory. Four previously unverified families met the sample threshold; the measured spread was only one percentage point. No ranking weights were changed.

## Workflow, security and operational review

- The outputs and telegram-state rulesets are active and target only their respective branches. Both reject deletion/non-fast-forward changes and require linear history. The owner User is the only bypass actor, consistent with the personal repository's owner-issued PAT setup.
- Collection remains read-only. Isolated publishers use the dedicated FastNodes-scoped tokens.
- The Cloudflare scheduler's five-minute Cron is a check/retry cadence, not a five-minute collection interval; the Worker targets hourly production and allows at most three attempts per UTC hour. Its Durable Object lease and GitHub run inspection provide duplicate protection.
- Updated actions/download-artifact to pinned v8.0.2 (Node.js 24), addressing the production log's Node.js 20 deprecation warning. The upload action was already pinned to v7.
- The earlier user-canceled production runs are not counted as defects.

## Cleanup

- Removed five evidence-backed source paths; retained intermittent feeds with historical value.
- Kept the Telegram queue empty and preserved the all-time ledger and recovery audit marker.
- Kept immutable collection and Telegram artifacts needed for run traceability; they expire under their configured retention windows. The generated-output snapshot is large (about 550 MB) but is the required handoff artifact and should not be deleted before its retention period.
- No production Actions run history was deleted.
- No GitHub secrets, PATs, Cloudflare secrets, branch rulesets, Worker deployments or output/state branches were removed.
- The PR branch created for PR #160 is stale after merge and can be deleted after this PR is merged; old historical feature branches were not bulk-deleted because their purpose/ownership cannot be established from their names alone.

## Preserved invariants

No changes were made to:

1. Node identity: normalized server/IP + remote port + secure authentication material.
2. First valid source-list occurrence wins; retained source order is unchanged.
3. top.txt and verified.txt require current-run full Xray round-trips.
4. IPv6 Top requires a full Xray round-trip through the native IPv6 lane.
5. Telegram delivery dedup remains separate from collector output identity.
6. Unsupported/mismatched edge Worker builds receive no ranking credit.

## Validation required before merge

CI must pass on this branch, including parser/IP-family regression tests, Xray integration tests, source-list structural checks, Telegram publisher/queue/reconciliation self-tests, scheduler and Worker tests, output validator tests, and the workflow maintenance contract.