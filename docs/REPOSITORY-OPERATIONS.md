# Repository operations and branch protection

## Branch responsibilities

- `main` contains collector source, tests, scripts, documentation and workflows.
- `outputs` contains the generated `sub/` subscriptions and `state/` files used
  between collection runs. The collection workflow refreshes this branch with a
  force-with-lease update; it does not rewrite `main`.
- Public raw subscription URLs use `outputs`, not `main`.

The collector restores `sub/` and `state/` from `outputs` before a full run. It
validates the newly generated tree before publishing. The output branch should be
initialized before removing the checked-in snapshot from `main`.

## Release versioning

The root `VERSION` file is the canonical FastNodes product release. `Directory.Build.props` applies the same release to .NET assembly/package metadata; collector banner and User-Agent, edge Worker build label, scheduler User-Agent, tests, README, and current operations documentation are checked together by `scripts/check_release_version.py` in CI.

Third-party NuGet versions, the pinned Xray-core release, Cloudflare compatibility dates, GitHub API version dates, and persistent data/schema identifiers are separate compatibility contracts. They are not FastNodes product releases and must not be rewritten to v1.1. The edge Worker and collection scheduler are deployed separately from GitHub source; changing repository files alone does not deploy the live Cloudflare services.

## Endpoint-auth node identity and endpoint safety

FastNodes uses two related identities for different jobs:

- **Endpoint identity:** normalized advertised host/IP + remote port. It drives DNS, reserved-address and TCP safety checks, and endpoint reachability grouping. DNS hostnames are lowercased/IDNA-normalized and trailing dots are removed; IP literals are canonicalized, including IPv4-mapped IPv6. A hostname is not merged with an IP literal merely because DNS currently resolves it there. Mieru retains its full remote-port binding.
- **Node identity:** endpoint identity + secure authentication material. It drives ingestion deduplication, source corroboration, history, verification, category selection, fallback feeds, and subscription validation. Authentication material includes credentials, cipher/password combinations, WireGuard keys, REALITY key/short-ID fields, VLESS Encryption server-auth keys, nonzero VMess alter-ID, and protocol-specific obfuscation passwords.

Protocol spelling, transport, SNI/TLS mode, paths, flow, fingerprints, display labels, client-local DNS/MTU options and unknown non-authentication settings do not split a node. Protocol aliases and different protocol families can therefore collapse when the endpoint and secure authentication match. Different endpoint, remote port, or authentication values remain distinct. WireGuard Interface Address, DNS, MTU, keepalive, AllowedIPs and reserved bytes do not split a peer; the private/public/preshared keys do.

The first valid node in configured source-list order wins. Fetching remains concurrent, but results are replayed in source-list order and original line order. Later equivalent entries may increase distinct-source corroboration, but cannot replace the winning link or transfer verification/source-tested evidence. This same endpoint-auth identity is used by the Python output validator and Telegram's semantic delivery ledger; the Telegram publisher also recognizes exact legacy WireGuard ledger fingerprints during migration.

## Source order and source-quality metrics

The URL list in `.github/workflows/collect.yml` is a static, maintenance-managed
priority snapshot. A production collection updates source-health history, but does
not automatically rewrite the URL order. Fetches run in parallel; parsing/replay is
serial in configured URL order and source line order.

The source-health report keeps three distinct signals, all measured using the endpoint-auth node key:

- `advertised_unique`: distinct valid canonical connection profiles within one
  feed. This is independent of source-list order. Summing it across feeds counts
  feed/node associations, so the same profile may be present in several feeds.
- `unique`: first-winner node contributions after replay ordering.
  This is intentionally order-dependent attribution, not an intrinsic measure of
  feed quality.
- `corroborated`: node/source-group associations where a later,
  distinct upstream group confirms the same endpoint-auth node. Multiple URLs from
  one upstream repository remain one group.

Use per-feed advertised coverage, cross-group corroboration, fetch/parse reliability,
and multiple snapshots when reviewing the source list. Never remove a feed merely
because it has zero first-winner contribution: it may be a useful overlap or
independent corroborator. Trend history is scoped to an explicit identity-policy
version. When identity changes, incompatible prior snapshots are reset rather than
mixed; wait for fresh same-policy runs before using long-term averages/classifications.

### Source-history maintenance is advisory, not a production gate

scripts/check_source_list.py is the blocking structural check: it rejects malformed
source-list entries and duplicate GitHub raw-file aliases. Historical source-quality
candidates are handled separately by scripts/audit_source_list.py and never stop a
production run or rewrite the ordered source list.

The audit reads the persisted source-health JSON and requires a complete compatible
14-snapshot window for each candidate. It checks exact non-negative integer values
for advertised_unique, unique, corroborated, parsed and fetch_successes. A candidate
must advertise profiles but have zero first-winner and zero independent source-group
corroboration totals across the entire window. A missing metric, duplicate snapshot
identity, incomplete source history or identity-version mismatch makes the audit
ineligible to decide; it is never coerced into a zero-value candidate.

The collection workflow runs the audit before collection and again after recording
the current run's source-health snapshot. The post-run report is persisted under
sub/diagnostics/source-list-maintenance.md and included in the Actions summary and
log artifact. Thus a feed that matures on its 14th observation is reported in the
same successful run rather than blocking the next run. Candidate removal and
reordering remain deliberate human maintenance decisions.

Source-health CSV ingestion is strict: missing, malformed, duplicate or negative
numeric metrics are rejected rather than silently replaced with zero. Because
source-health history is diagnostic and maintenance-only, a tracker failure is
reported as a warning and does not block production publication. The current
snapshot is not used for maintenance decisions unless it was recorded and
validated successfully. The audit is also fail-open for unavailable or malformed
history.

Each GitHub Actions workflow run has a stable snapshot identity based on
GITHUB_RUN_ID, which remains unchanged when GitHub increments GITHUB_RUN_ATTEMPT.
A rerun therefore replaces that workflow run's previous observation instead of
counting the same collection twice.

DNS remains active for safety, GeoIP and address-family classification; it does not merge advertised hostnames with resolved IP literals. Source-health metrics and catalogue/output dedup use endpoint-auth node identity, while network-safety checks remain endpoint-based. Presence/TLS/Xray history and the independent Python output validator must use the same effective-profile policy. When the identity version changes, do not guess a mapping from old endpoint/node hashes to the new key; let old records age out and rebuild streaks.

## Current generated-branch protection and publisher permissions

As of 23 December 2026, active rulesets protect exactly refs/heads/outputs and refs/heads/telegram-state against updates, deletion and non-fast-forward changes while requiring linear history. The repository owner User is the only bypass actor. This is necessary for the owner-issued, FastNodes-scoped fine-grained PATs on a personal repository; it is not an independent security boundary between the two owner tokens.

- OUTPUTS_PUBLISH_TOKEN: Contents read/write, restricted to this repository; used only by the isolated outputs publisher.
- TELEGRAM_STATE_TOKEN: Contents and Actions read/write, restricted to this repository; used by Telegram queue enqueue/drain/recovery and workflow dispatch.
- REPOSITORY_ADMIN_TOKEN: Administration write, restricted to this repository; used only by the ruleset automation.
- CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID: scheduler deployment; the Cloudflare token is scoped to the individual scheduler Worker.

Do not remove or rename these credentials while their workflows remain enabled. Rotate them deliberately and update the matching repository secrets. Never paste token values into issues, logs, source files or chat.

## Recommended GitHub settings

These are repository settings, not files that a pull request can enforce. After the
output-branch migration is merged:

### Protect `main`

- Require pull requests before merging.
- Require the CI job `build-and-validate` to pass.
- Require branches to be up to date before merging, if practical for the project.
- Block force pushes and branch deletion.
- Do not grant the collection workflow a bypass for `main`.

### Restrict `outputs`

- Do not apply the no-force-push rule to `outputs`: publication intentionally replaces
  its snapshot history.
- Restrict updates to the GitHub Actions workflow identity where repository rules
  permit it.
- Do not use `outputs` as a source-code review branch.

The collection workflow needs `contents: write` so it can update `outputs`. Its
publication step uses a force-with-lease check against the output-branch SHA captured
at the beginning of the run, preventing an overlapping run from overwriting a newer
publication.

## Output-health baseline and identity-policy transitions

The output snapshot stores `state/endpoint-identity-version.txt` alongside the
generated feeds and history. The workflow reads this marker before collection,
records it in the temporary output baseline, then writes the current value
(`endpoint-auth-v1`) before running the health gate.

A missing/legacy marker compared with the current marker activates a migration-only
Everything retention floor of 35% for that collection. This is intentionally lower
than the normal same-policy 65% floor because `endpoint-auth-v1` collapses all
entries with the same normalized remote host/IP, remote port, and secure
authentication material. It deliberately ignores protocol spelling, transport,
TLS/SNI, path, flow, display metadata, and client-local preferences. The first
valid source-list occurrence is the winner; later equivalent entries only add
corroboration and cannot replace it.

Top-feed source-diversity accounting may credit one of the corroborating
repository/provider groups when the winner's own group has reached its quota.
This is selection metadata only: it does not rewrite the winning link, change its
first-source provenance, or create another node. Keep source-order winner selection
and endpoint-auth identity separate from shortlist diversity attribution.

The absolute 10,000-line Everything minimum, top-feed minimum, per-file size ceiling,
generated-subscription validation, and final Cloudflare/WARP audit are not bypassed.
After a validated snapshot containing `endpoint-auth-v1` is published,
the normal 65% retention floor applies again. If the run fails before publication,
the old marker remains on `outputs` and the migration allowance remains pending.
Run #1228 published the `endpoint-auth-v1` marker. Subsequent runs with the
same identity policy use the normal 65% retention floor; check the published marker
and output-health report before assuming a migration allowance remains pending.

Do not delete the baseline, reset history, or lower the normal threshold merely to
silence a failed collection. Review the saved output-health report and identity
marker first.

## Source-list maintenance

The prioritized source list is a manually maintained snapshot, not an automatic
ranking. Review it against the latest per-source source-health.csv and the
bounded source-health-trends.csv history before changing membership or order.

Use order-independent per-feed advertised coverage and cross-repository
corroboration alongside fetch/parse reliability. First-winner contribution is
order-dependent attribution and must not be used alone to remove a feed.
A source that recovers in the latest run should not be removed solely because
older snapshots classified it as unreliable. Also account for protocol and
profile variants: source-health coverage and contribution counters now measure
endpoint-auth nodes; endpoint-level safety remains a separate host/port concern.

Exact GitHub raw-URL aliases (for example, /main/ versus /refs/heads/main/,
or two URLs differing only by #fragment) point to the same resource and repeat
the same download.
scripts/check_source_list.py canonicalizes these forms and fails CI/collection
preflight when duplicate aliases are introduced.

The 1 December 2026 cleanup removed twelve alias-only entries while retaining their matching canonical URLs. The 23 December 2026 review removed five exact feeds only after a complete 14-snapshot window showed persistent empty/rejected content or zero first-winner and zero independent corroboration. Intermittently failing feeds with historical contribution/corroboration were retained. No retained URL was reordered. See docs/REPOSITORY-REVIEW-2026-12-23.md for the exact removals and evidence.

## Latest production review: 29 November 2026

[Run #1200 review](PRODUCTION-REVIEW-2026-11-29.md) documents the first collection
after PR #102. It completed the collector pipeline, but failed the legacy 65%
Everything comparison: 107,254 entries versus 242,297 in the previous
profile-identity snapshot. Structural subscription validation, the final
Cloudflare/WARP audit, and output publication were skipped; the previous public
snapshot remained intact.

## Recovery

If a collection run fails before publication, the previous `outputs` branch remains
available. Fix the source or workflow on `main`, run the collection again, and let
the validated output tree replace the previous snapshot. Do not manually force-push
to `main` to repair generated data.


## Free Cloudflare WARP IPv6 verification

The production collector uses the free consumer Cloudflare WARP Linux client as a temporary IPv6 egress route for the dedicated Xray IPv6 lane. No VPS, self-hosted runner, paid Workers plan, Zero Trust organization, or repository secret is required.

The collection workflow installs and registers WARP on the ephemeral GitHub-hosted runner but leaves it disconnected during source retrieval, parsing, safety checks, and ordinary IPv4 Xray verification. The collector connects only immediately before the IPv6-priority lane and first requires an IPv6-only HTTPS request to Cloudflare's trace endpoint to report `warp=on` and a public IPv6 egress address.

After that preflight, the normal Xray SOCKS-to-HTTPS `generate_204` test runs against proxy endpoints pinned to resolved IPv6 literals. Only a complete successful Xray round-trip can set `XrayVerifiedIpv6` and qualify a profile for `top_ipv6.txt`. WARP preflight success alone is never node evidence.

The collector disconnects WARP in a `finally` block; the workflow also performs best-effort cleanup after the collector exits. Setup or connectivity failure is fail-soft: the IPv6 lane is skipped, the collection continues, and candidates remain in IPv6 discovery feeds. See [IPV6-VERIFICATION-WARP.md](IPV6-VERIFICATION-WARP.md) for the full design and troubleshooting notes.


## Generated branch protections and workflow permissions

- `Collect` has only `contents: read`. It uploads a short-lived generated
  snapshot artifact and cannot push to either state branch.
- `PublishOutputs` keeps its `GITHUB_TOKEN` at `contents: read` and uses
  the owner-issued `OUTPUTS_PUBLISH_TOKEN` (Contents: read/write, FastNodes
  only) for the lease-guarded `outputs` push.
- `DispatchTelegram` keeps its `GITHUB_TOKEN` at Actions/Contents: read and
  uses the owner-issued `TELEGRAM_STATE_TOKEN` (Contents and Actions:
  read/write, FastNodes only) for the fast-forward `telegram-state` push and
  workflow dispatch.
- Add repository secret `REPOSITORY_ADMIN_TOKEN` (Administration: write,
  FastNodes only), then run
  `.github/workflows/apply-state-branch-protections.yml`. Its rulesets use the
  repository owner User as the only bypass actor, compatible with this
  personal-account repository. These credentials must be created by the owner
  in GitHub Settings and must never be pasted into chat.
- The owner identity can technically bypass both rulesets. The automated queue
  publisher itself issues only fast-forward pushes; a separate custom GitHub
  App identity would be needed to make that restriction cryptographically
  distinct from the outputs publisher identity.
- Deploy the collection scheduler with
  `cloudflare/scheduler-wrangler.toml` so its Cron Trigger and SQLite-backed
  Durable Object lease stay version-controlled. Use
  `.github/workflows/deploy-cloudflare-workers.yml` after adding the
  Cloudflare API token and account-ID variable.


## Latest repository review — 24 December 2026

See [REPOSITORY-REVIEW-2026-12-24.md](REPOSITORY-REVIEW-2026-12-24.md) for the
production evidence, the edge Worker build mismatch, source-health diagnostics
improvements, and the safe follow-up plan for the historical `telegram-state`
branch. The review does not authorize automatic source retirement, deployment
of a Cloudflare Worker, or rewriting the live Telegram state branch.
