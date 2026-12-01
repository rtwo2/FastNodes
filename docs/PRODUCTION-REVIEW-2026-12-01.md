# Production Review — 2026-12-01

> **Historical snapshot — superseded by Run [#1221](https://github.com/rtwo2/FastNodes/actions/runs/46618530381).** This review covers Runs #1211–#1213 at the earlier `bece99a` revision, before the `connection-profile-v3` identity migration and the subsequent validator/source-list fixes. Its host+port catalogue counts, 55/30/15 selected Top-lane composition, 1,206-source count, and output-size figures describe that earlier state only. They are not current production semantics or directly comparable with the post-migration Run #1221 results. For current feed semantics, use the README and software manual; the current code review is tracked in [PR #118](https://github.com/rtwo2/FastNodes/pull/118).

## Scope

Reviewed the three newest completed scheduled production collections on `main` following PR #110. All three runs used commit `bece99a35902e07b1a4a3be352d8017b13c16c32`.

| Run | Started (UTC) | Result | Everything entries | Top IPv6 | Full Xray passes |
|---|---|---|---:|---:|---:|
| [#1211](https://github.com/rtwo2/FastNodes/actions/runs/46313808514) | 2026-11-29 21:44 | Success | 107,397 | 194 / 200 | 512 |
| [#1212](https://github.com/rtwo2/FastNodes/actions/runs/46346905165) | 2026-11-30 03:24 | Success | 107,181 | 191 / 200 | 542 |
| [#1213](https://github.com/rtwo2/FastNodes/actions/runs/46449310787) | 2026-11-30 15:21 | Success | 107,565 | 200 / 200 | 457 |

All three runs completed the build (0 warnings, 0 errors), 651 parser assertions, Network/Xray integration tests, output-health checks, generated-subscription validation, and final Cloudflare/WARP audit. All three published their generated output trees successfully.

## Run #1213 detail

- Sources: 1,206 configured; 1,203 yielded parsed proxies; 3 exhausted fetch attempts; no empty bodies, fetched-but-unparsed feeds, or extracted-but-rejected feeds.
- Total accepted before live filtering: 189,498 unique host+port endpoints.
- DNS: 19,205 confirmed NXDOMAIN hosts (23,630 nodes) removed; inconclusive DNS results were retained.
- Cloudflare/WARP: 38,743 nodes excluded before output generation.
- Unsafe resolved IPs: 126 hosts / 136 nodes removed.
- TCP refused: 17,425 nodes across 17,466 endpoints removed after every resolved address refused.
- TLS: 17,224 of 67,673 endpoints completed a handshake; failures were not treated as drops.
- Xray: 457 of 2,658 address attempts completed a full proxy round-trip; alternate-address attempts remained bounded.
- Cloudflare edge: 63 of 750 sampled endpoints were TLS-verified from the second vantage; successful results promoted candidates, while failures were not treated as drops.
- `top.txt`: 1,000 entries; 165 full-roundtrip, 620 partial-connectivity, 215 source/stability or probe-limited. The lane values are actual selected counts after diversity restrictions and evidence-order backfill, not hard quotas.
- IPv6: 200 / 200 in `top.txt`; 1,471 candidates, 1,259 cap-blocked candidates, and only 12 individually cap-eligible unselected candidates. The reported source/provider/hostname/protocol dimensions overlap.
- `top_ipv6.txt`: 430; independent IPv6 pool.
- `everything.txt`: 107,565.
- WireGuard: 45 parsed and emitted `.conf` files plus Clash entries.
- Generated subscriptions: 424 text files validated. Output health: 475 files, 176.8 MiB. Final Cloudflare/WARP audit passed with no Cloudflare endpoints or labelled/service-host metadata.

## Ranking and diversity assessment

The top selector is now meeting its 20% IPv6 target in the latest collection without relaxing its existing diversity caps. The two preceding runs were slightly below target (191 and 194), so continue monitoring rather than treating one full result as a reason to change the target.

The full-roundtrip lane remains under its 55% target because source and protocol concentration caps prevent more candidates from qualifying. The selector correctly fills remaining shortlist space from lower evidence lanes in priority order. Do not weaken source or protocol caps to force the nominal lane percentages.

The latest ranking-calibration report covers 2,413 repeat-tested nodes. In the previous-score 100+ band, 366 of 452 nodes passed a later Xray round-trip (81%). Lower score bands continued to have very low observed success. Preserve current scoring weights; one production snapshot does not justify a new scoring model.

## Source-health assessment

Run #1213 had three exhausted fetches:

- Two Au1rxx `all-verified` chunk URLs returned HTTP 404.
- The Flaafix AetrisVPN GitVerse source returned HTTP 429 after retries.

The 14-snapshot source-health trend shows intermittent rather than uniformly permanent failures for the recurring GitVerse sources. MishaLan remains a meaningful contributor when reachable (815 parsed entries in its latest healthy snapshot and 502 advertised unique endpoints). Keep these sources for now; do not remove or reorder them based on one failed fetch. Recheck the 404 chunk paths over subsequent collections.

The workflow source list contained one duplicate LalatinaHub feed expressed once as a raw.githubusercontent.com URL and once as a github.com/raw URL. Those normalize to the same raw source. The feature branch removes only the later duplicate and preserves the original priority position.

## New transport and security profile feeds

This review also identified a profile-information gap: the previous parser retained the original VLESS URI, but its structured model did not keep the VLESS `encryption` query value and the Xray outbound builder hardcoded that field to `none`. That could cause a working VLESS Encryption profile to be probed with the wrong parameters.

The proposed change:

1. Preserves the full VLESS Encryption value from URI links and sing-box outbounds.
2. Passes that exact value to the Xray VLESS outbound instead of hardcoding `none`.
3. Allows Vision flow with VLESS Encryption even when outer TLS/REALITY is absent, as documented by Xray.
4. Validates the ML-KEM hybrid configuration shape and its 32-byte X25519 or 1,184-byte ML-KEM-768 authentication token before admitting it to the shared probe batch.
5. Adds independent output directories for transport, outer security, VLESS Encryption, authentication-key type, and combined profiles.
6. Adds parser, category, sing-box conversion, and pinned-Xray configuration tests.

The generated categories remain projections of the existing canonical first-source-wins host+port catalogue. They do not restore alternate same-endpoint profiles already discarded by the established identity policy. Changing that policy would require a separate design and migration review.

## Decisions

- Keep all existing ranking weights, evidence-lane targets, IPv6 target, and source/provider/hostname/protocol caps.
- Do not remove the intermittent sources yet; monitor their next snapshots.
- Keep the current safety filters, 10,000-entry floor, output-size ceilings, subscription validator, and final Cloudflare/WARP audit unchanged.
- Review the feature PR's CI, especially pinned-Xray validation of the WebSocket + no outer TLS + VLESS Encryption combination, before merging.
- After merge, inspect the next complete production run and confirm that the new category directories are present and validated.
