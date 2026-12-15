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

## Endpoint-auth node identity and endpoint safety

FastNodes uses two related identities for different jobs:

- **Endpoint identity:** normalized advertised host/IP + remote port. It drives DNS, reserved-address and TCP safety checks, and endpoint reachability grouping. DNS hostnames are lowercased/IDNA-normalized and trailing dots are removed; IP literals are canonicalized, including IPv4-mapped IPv6. A hostname is not merged with an IP literal merely because DNS currently resolves it there. Mieru retains its full remote-port binding.
- **Node identity:** endpoint identity + secure authentication material. It drives ingestion deduplication, source corroboration, history, verification, category selection, fallback feeds, and subscription validation. Authentication material includes credentials, cipher/password combinations, WireGuard keys, REALITY key/short-ID fields, VLESS Encryption server-auth keys, nonzero VMess alter-ID, and protocol-specific obfuscation passwords.

Protocol spelling, transport, SNI/TLS mode, paths, flow, fingerprints, display labels, client-local DNS/MTU options and unknown non-authentication settings do not split a node. Protocol aliases and different protocol families can therefore collapse when the endpoint and secure authentication match. Different endpoint, remote port, or authentication values remain distinct. WireGuard Interface Address, DNS, MTU, keepalive, AllowedIPs and reserved bytes do not split a peer; the private/public/preshared keys do.

The first valid node in configured source-list order wins. Fetching remains concurrent, but results are replayed in source-list order and original line order. Later equivalent entries may increase distinct-source corroboration, but cannot replace the winning link or transfer verification/source-tested evidence. A later transport/SNI variant with the same authentication is not independently promoted or exported.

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

DNS remains active for safety, GeoIP and address-family classification; it does not merge advertised hostnames with resolved IP literals. Source-health metrics and catalogue/output dedup use endpoint-auth node identity, while network-safety checks remain endpoint-based. Presence/TLS/Xray history and the independent Python output validator must use the same effective-profile policy. When the identity version changes, do not guess a mapping from old endpoint/node hashes to the new key; let old records age out and rebuild streaks.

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

The 1 December 2026 cleanup removed twelve alias-only entries while retaining
their matching canonical URLs. No source was removed solely for low
first-winner contribution, intermittent failures, or protocol-specific
coverage. See docs/SOURCE-LIST-MAINTENANCE.md for the URLs, history evidence
and review decisions.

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


## Full-Xray IPv6 verification gateway

The standard GitHub-hosted runner may have no native IPv6 route. When a
dual-stack VPS is available, FastNodes can optionally route IPv6 egress through
a temporary WireGuard overlay while keeping the collector on an ephemeral
GitHub-hosted runner. See [IPV6-VERIFICATION-GATEWAY.md](IPV6-VERIFICATION-GATEWAY.md)
for the one-time VPS setup, repository secret/variable names, preflight and
rollback steps.

The tunnel is disabled by default. It must pass a live IPv6 TCP egress check
before source fetching begins. It does not weaken the existing full-Xray
HTTP 204 verification requirement, and it is not a self-hosted GitHub runner.
