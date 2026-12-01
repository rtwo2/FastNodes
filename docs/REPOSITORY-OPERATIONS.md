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

## Two-stage profile deduplication and endpoint safety

FastNodes applies two deduplication stages after parsing and input validation, but before any network probing:

- **Endpoint identity:** normalized advertised host/IP + port. It drives DNS, reserved-address and TCP safety checks, and endpoint reachability grouping. DNS hostnames are lowercased/IDNA-normalized and trailing dots are removed; IP literals are canonicalized, including IPv4-mapped IPv6. A hostname is not merged with an IP literal merely because DNS currently resolves it there. Mieru retains its full port binding.
- **Stage 1 — FastNodes profile identity:** endpoint identity + canonical protocol + the existing strict normalized connection settings. This is the source-order first-winner pass and preserves the collector's established dedup semantics.
- **Stage 2 — NekoBox+ bean identity:** applied only to stage-1 winners. It matches the profile fields the target importer actually stores and becomes the final catalogue, history, verification and subscription identity. Unsupported NekoBox share-link formats safely fall back to stage 1.

Both stages complete before DNS, TCP, TLS, Cloudflare edge or Xray probes begin.

Different ports, protocols, credentials, SNI, transports, paths, TLS/REALITY settings, VLESS Encryption, plugins, and other importer-preserved options remain separate profiles on one endpoint. Stage 1 remains conservative. Stage 2 collapses only differences that NekoBox+ does not preserve in the selected bean; unknown schemes and unsupported import formats retain their stage-1 identity.

Stage 1 retains the first valid candidate for each strict FastNodes profile in configured source-list order. Stage 2 then retains the first stage-1 winner for each NekoBox bean identity. Fetching remains concurrent, but results are replayed in source-list order and original line order. Stage-2 equivalents may add distinct source-group corroboration to the winner, but they cannot replace its link or transfer probe evidence. Different imported beans at the same endpoint remain independently eligible for verification and output.

## Source order and source-quality metrics

The URL list in `.github/workflows/collect.yml` is a static, maintenance-managed
priority snapshot. A production collection updates source-health history, but does
not automatically rewrite the URL order. Fetches run in parallel; parsing/replay is
serial in configured URL order and source line order.

The source-health report keeps three distinct signals measured at stage 1 using the strict FastNodes profile key. The collector separately logs how many stage-1 winners stage 2 collapses into the final NekoBox catalogue:

- `advertised_unique`: distinct valid canonical connection profiles within one
  feed. This is independent of source-list order. Summing it across feeds counts
  feed/profile associations, so the same profile may be present in several feeds.
- `unique`: first-winner connection-profile contributions after replay ordering.
  This is intentionally order-dependent attribution, not an intrinsic measure of
  feed quality.
- `corroborated`: connection-profile/source-group associations where a later,
  distinct upstream group confirms the same effective profile. Multiple URLs from
  one upstream repository remain one group.

Use per-feed advertised coverage, cross-group corroboration, fetch/parse reliability,
and multiple snapshots when reviewing the source list. Never remove a feed merely
because it has zero first-winner contribution: it may be a useful overlap or
independent corroborator. Trend history is scoped to an explicit identity-policy
version. When identity changes, incompatible prior snapshots are reset rather than
mixed; wait for fresh same-policy runs before using long-term averages/classifications.

DNS remains active for safety, GeoIP and address-family classification; it does not merge advertised hostnames with resolved IP literals. Source-health advertised/first-winner counters describe stage 1; catalogue/output dedup, presence/TLS/Xray history and the independent Python output validator use the final NekoBox identity. Network-safety checks remain endpoint-based. When the identity version changes, do not guess a mapping from old endpoint/profile hashes to the new key; let old records age out and rebuild streaks.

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
(`connection-profile-v5`) before running the health gate.

A missing/legacy marker compared with the current marker activates a migration-only
Everything retention floor of 35% for that collection. This is intentionally lower
than the normal same-policy 65% floor because v5 adds a final NekoBox+ parsed-bean
identity pass after the existing strict FastNodes profile deduplication.
The absolute 10,000-line Everything minimum, top-feed minimum, per-file size ceiling,
generated-subscription validation, and final Cloudflare/WARP audit are not bypassed.
After a validated snapshot containing `connection-profile-v5` is published,
the normal 65% retention floor applies again. If the run fails before publication,
the old marker remains on `outputs` and the migration allowance remains pending.
The currently published snapshot is still the old `canonical-host-port-v1`
baseline until a full run passes every validation and publication gate.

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
complete connection profiles; endpoint-level safety remains a separate host/port concern.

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
