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

## Canonical host+port deduplication

Every stage uses one identity: **canonical advertised host/IP + port**. DNS hostnames are lowercased, IDNA-normalized and stripped of a trailing dot; IP literals use canonical address formatting, including IPv4-mapped IPv6 normalization. Hostnames are not merged with resolved IP literals.

The first valid candidate in the workflow's configured source-list order wins. The original line order within each source is retained. Credentials, passwords, protocol, transport, path, SNI, keys and other metadata never create a second identity and never let a later candidate replace the first. Different ports remain separate. Mieru's full port binding is preserved as the port component.

Later duplicates may contribute to the selected node's distinct-source count, but cannot replace its link or transfer verification/source-tested evidence. Even if the first winner fails a later probe, a lower-priority duplicate is not promoted.

## Source order and source-quality metrics

The URL list in `.github/workflows/collect.yml` is a static, maintenance-managed
priority snapshot. A production collection updates source-health history, but does
not automatically rewrite the URL order. Fetches run in parallel; parsing/replay is
serial in configured URL order and source line order.

The source-health report keeps three distinct signals:

- `advertised_unique`: distinct valid canonical host+port identities within one
  feed. It is independent of source-list order. Summing it across feeds counts
  feed/endpoint associations, so the same endpoint may be present in several feeds.
- `unique`: identities first accepted from that feed after replay ordering. This
  is intentionally order-dependent attribution, not an intrinsic measure of feed
  quality; changing the URL order changes which feed receives the first-winner credit.
- `corroborated`: endpoint/source-group associations where a later, distinct
  upstream group confirms an endpoint. Multiple URLs from one upstream repository
  remain one group.

Use per-feed advertised coverage, cross-group corroboration, fetch/parse reliability,
and multiple snapshots when reviewing the source list. Never remove a feed merely
because it has zero first-winner contribution: it may be a useful overlap or
independent corroborator. The 14-run trend report leaves historical snapshots that
predate `advertised_unique` out of that metric's average rather than treating missing
legacy values as zero.

DNS is used for safety, GeoIP and address-family classification only. The same key is used for parser deduplication, presence history, every subscription feed, WireGuard exports and the independent output validator. Historical profile-hash records are not migrated to the new endpoint key; they age out under the existing grace period and new streaks start at the next collection.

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
(`canonical-host-port-v1`) before running the health gate.

A missing/legacy marker compared with the current marker activates a migration-only
Everything retention floor of 35% for that collection. This is intentionally lower
than the normal same-policy 65% floor because changing from profile-specific
identities to one canonical host+port representative can shrink the catalogue.
The absolute 10,000-line Everything minimum, top-feed minimum, per-file size ceiling,
generated-subscription validation, and final Cloudflare/WARP audit are not bypassed.
After a validated snapshot containing the new marker is published, the normal 65%
retention floor applies again. If the run fails before publication, the old marker
remains on `outputs` and the migration allowance remains pending.

Do not delete the baseline, reset history, or lower the normal threshold merely to
silence a failed collection. Review the saved output-health report and identity
marker first.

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
