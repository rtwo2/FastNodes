# FastNodes repository review — 24 December 2026

## Scope and baseline

Reviewed the current `main` branch at
`dea1c259c409b3ec4e7815832eeb0a2554b66eec`, including collector identity and
source replay, verification and output selection, source-health diagnostics,
GitHub Actions permissions and publication, Telegram queue/publisher state,
Cloudflare scheduler and edge Worker, release metadata, tests and recent
production logs.

The latest inspected production collection was
[run #51448206208](https://github.com/rtwo2/FastNodes/actions/runs/51448206208).
It completed successfully:

- 773 configured sources; 772 yielded parsed proxies; one top-level feed failed
  with HTTP 404.
- 320,409 unique endpoint-auth nodes after initial identity deduplication.
- 1,857 current-run full Xray proxy round-trip successes.
- `top.txt` contained 1,000 current-run full Xray passes.
- `top_ipv6.txt` contained five full current-run IPv6 Xray passes.
- Outputs publication and Telegram dispatch succeeded.

The subsequent Telegram publisher
[run #51455023162](https://github.com/rtwo2/FastNodes/actions/runs/51455023162)
completed successfully, confirmed 3 new posts, and persisted the delivery
ledger and queue update. The observed `telegram-state` queue was empty; its
delivery ledger held 11,344 unique, sorted, valid SHA-256 rows.

## Findings

### F-01 — Edge Worker deployment is not the supported repository build

The checked-in and tested edge Worker core reports
`fastnodes-worker-v1.1`; the user-provided Dashboard script reports
`fastnodes-worker-v3.5.0`. The latter correctly keeps endpoint host and TLS SNI
separate, echoes SNI after TCP connection, requires
`socket.authorized === true`, and does not disable certificate validation.
However, it does not implement the canonical core's 64 KiB request-body cap.

The production collector accepts ranking credit only from the exact supported
build label. In the inspected production run, 40 of 750 sampled endpoints had
edge TLS-positive results, but zero nodes were promoted because the reported
build did not match the supported release. The collector's acceptance rule is
correct; changing it to accept an unreviewed build label would weaken the
evidence contract.

**Action:** Provide a generated single-file Dashboard bundle from the canonical
v1.1 core and make CI verify that it remains synchronized and syntactically
valid. Keep actual deployment separate and explicitly gated. Do not silently
replace the live Worker, change its service name, alter `AUTH`, or relax the
collector's build check.

### F-02 — Scheduler paste is a compiled form, not a second source of truth

The supplied collection scheduler matches the checked-in
`cloudflare/collection-scheduler.mjs` implementation and its tests: a five-minute
Cron check, hourly dispatch budget, active-run inspection, a Durable Object
lease, and a cooldown for ambiguous dispatch outcomes. The
`scheduler-wrangler.toml` file carries the Cron trigger, binding, and migration.

**Action:** Clarify that the repository's readable scheduler module and Wrangler
configuration are authoritative. No scheduler logic change or redeployment is
necessary based on the supplied script.

### F-03 — Source-health history loses the HTTP response code

The collector logs the exact HTTP code for a failed top-level source, but the
per-source CSV and 14-run trend history currently record only a generic
`fetch-failed` status. This makes a permanent upstream 404 indistinguishable in
the historical report from a timeout, network reset, or other transient failure.

The inspected production run had one HTTP 404 for the Moneyfly aggregate feed.
Historical production evidence shows that this feed has contributed useful
profiles, so a single 404 is not a reason to remove it.

**Action:** Retain the final top-level HTTP status in the per-source CSV and
trend history. Classify recurring permanent HTTP 4xx failures separately from
retryable 408/429 and generic transport failures. Migrate older history
additively with status `0` meaning unknown. Keep all classifications advisory:
no automatic removal, disabling, reordering, or source-priority change.

### F-04 — Exact source-count check is unnecessarily brittle

CI currently requires exactly 773 URLs by counting every HTTP(S) line in the
production workflow. This requires touching an unrelated count assertion for
every deliberate source addition or removal and does not directly validate
whether a small set of historically productive feeds retained its relative
priority.

**Action:** Validate the actual `Sources: |` block, require a conservative
inventory floor, and check a small ordered set of productive source anchors.
Keep duplicate raw-URL alias validation and explicit retired-source guards.
The current list remains at 773 URLs and no source is added, removed, or
reordered by this review.

### F-05 — telegram-state must remain data-only in active operations

The branch still contains a historical full-repository snapshot, including
obsolete workflows. Current production publishing correctly checks out its
code from `main` and uses `telegram-state` for the queue, delivery ledger, and
reconciliation audit. The active queue was empty and ledger validation passed.

**Action:** Document the safe boundary now. Do not execute workflows from
`telegram-state`, use that branch as a code reference, merge it into `main`,
or rewrite it in this PR. Any future state-only cleanup must archive the
existing branch head and preserve all three state files and their commit
history, with no active publisher running.

## Invariants explicitly preserved

- Node identity remains normalized server/IP + remote port + secure
  authentication material.
- First valid source-list occurrence remains the winner; later corroboration
  never replaces its link or provenance.
- Fetches may run concurrently, but parsing/replay remains in source-list and
  source-line priority order.
- `verified.txt` and `top.txt` require a current-run full Xray round trip.
- `top_ipv6.txt` requires a current-run full Xray round trip through the IPv6
  lane. WARP provides temporary IPv6 egress and is not itself proxy evidence.
- Edge TLS, TCP reachability, DNS records, and WARP connectivity remain partial
  evidence and cannot substitute for full Xray verification.
- Telegram message deduplication remains separate from collector node identity.
- No production source, output feed, Cloudflare service, secret, or live
  Telegram state file is modified by this review.

## Validation plan for the consolidated PR

CI must validate the generated Dashboard bundle, Worker core and scheduler
tests, source-list parsing and ordered anchors, source-health tracker and
summary tests, .NET build, parser regression tests, Xray integration tests,
output validation, and all existing Telegram and publication contracts.

The PR must not deploy Cloudflare Workers or rewrite `telegram-state`.
