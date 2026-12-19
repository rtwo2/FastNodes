# Source redundancy and IPv6 follow-up — 19 December 2026

## Evidence window

This follow-up uses the 14-snapshot `source-health-trends.csv` restored from
the outputs branch after production collection **#1473**. The history covered
all 1,182 configured feeds and each row carried the unchanged
`endpoint-auth-v1` identity version.

The review distinguishes three separate source metrics:

- **Advertised profiles:** distinct endpoint-auth profiles seen in a feed.
- **First-winner contributions:** profiles for which this source wins the existing ordered endpoint-auth deduplication.
- **Independent corroborations:** already-selected profiles independently advertised by a different upstream source group.

A feed classified **overlap-only** had zero first-winner contributions and zero
independent corroborations throughout the full 14-snapshot window. This does
not mean that the feed returned an empty body: the 391 feeds parsed 343,702
profiles in collection #1473, but all were already represented by earlier
sources and none added independent source-group evidence.

## Source inventory change

| Measure | Result |
|---|---:|
| Source URLs before cleanup | 1,182 |
| Long-term overlap-only feeds retired | 391 |
| Additional recurring/near-empty low-value feeds retired | 4 |
| Retained source URLs | **787** |
| Bytes fetched by the 391 overlap-only feeds in #1473 | 122,722,535 (117.04 MiB) |

All 47 upstream groups that contained overlap-only feeds retained at least one
other source classified as contributing, corroborating, or repeated-zero-unique
in the same 14-snapshot report. This was therefore a redundancy cleanup, not
the removal of an entire source/provider family.

The four additional removals were:

| Feed | 14-snapshot evidence | Decision |
|---|---|---|
| TelegaVPN `sub/v2raytun/all.txt` | 4/14 successful fetches; 10 failures; latest fetch failed; 19.29 average parsed; recurring low yield | Remove |
| TelegaVPN `sub/base64/all.txt` | 8/14 successful fetches; 6 failures; 1.07 average corroborations | Remove |
| TelegaVPN `sub/singbox/all.json` | 8/14 successful fetches; 6 failures; 1.79 average corroborations | Remove |
| Au1rxx `output/by-country/v2ray-base64-DE.txt` | 13/14 successful fetches but only 3.14 average parsed profiles, zero unique contribution and zero corroboration; latest fetch failed | Remove |

TelegaVPN's VLESS-specific feed remains: it succeeded in 11/14 snapshots,
averaged 42.71 corroborations, and added 55 corroborations in #1473. Other
TelegaVPN and Au1rxx feeds with positive evidence remain.

### Winner-order preservation

The 391 overlap-only paths and four low-value paths were removed from the
static `Sources:` list. Every retained URL preserves its previous relative
position. The list was **not** re-ranked in this cleanup: source priority is
sensitive, and avoiding unnecessary winner migration is more important than
changing order based on only three newer runs. The normalized endpoint-auth
identity, first-source winner behavior, source attribution, and output
selection rules are unchanged.

The production validator now checks the previous rolling source-health report
before collection and rejects any feed still classified overlap-only. A newly
added URL with no history is not blocked; it must first accumulate evidence.
The existing duplicate-GitHub-URL alias check remains in place.

## IPv6 Xray verification

The latest two completed runs had the following dedicated IPv6 results:

| Measure | #1472 | #1473 |
|---|---:|---:|
| Additional unique IPv6 hosts selected | 500 | 500 |
| IPv6 address attempts | 531 | 531 |
| Full Xray round-trip successes over IPv6 | 7 | 6 |
| IPv6 lane time used | 60 seconds | 61 seconds |
| Targets not started due to the IPv6 time budget | 0 | 0 |

The previous 500-host lane completed in about one minute, well inside its
four-minute budget. The lane is expanded to **1,000 additional unique hosts**
and a separate **six-minute ceiling**. Each hostname still contributes at
most one additional profile to this lane, and every successful promotion still
requires a full Xray proxy round-trip through the IPv6 address. DNS AAAA,
TCP reachability, TLS handshake, and partial evidence do not count as a pass.

A regression test exercises the 1,000-host cap, native-IPv6 target pinning,
and one-profile-per-host constraint.

## Deliberately unchanged

- Normalized server/IP + remote port + secure authentication material identity.
- Source-order first-winner selection for duplicate endpoint-auth profiles.
- WireGuard parsing and distinct peer/configuration variants.
- Current-run full-Xray-only `verified.txt` and `top.txt` requirements.
- Top and IPv6 diversity caps.
- The existing Cloudflare edge Worker and collection scheduler.
- The immutable Telegram snapshot queue and semantic delivery ledger (both
  successfully processed collections #1472 and #1473).

