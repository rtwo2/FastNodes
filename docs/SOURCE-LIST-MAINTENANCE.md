# Source-list maintenance

_Last reviewed: 9 December 2026_

## Scope and method

The Sources environment block in .github/workflows/collect.yml is a
maintenance-managed priority snapshot. It is intentionally not rewritten
automatically by production runs.

> **Historical snapshot:** The figures and per-feed endpoint terminology below describe run #1216, before the later source-alias cleanup and the `connection-profile-v3` identity migration. Treat them as a record of that review, not as current source counts or directly comparable values for the current profile-based source-health reports.

This review compared:

- the 1,206 configured source URLs;
- the 14-snapshot per-source history in
  sub/diagnostics/source-health-trends.csv;
- per-feed endpoint coverage and corroboration in
  sub/diagnostics/source-health.csv; and
- the latest completed collection's source-health artifact (run #1216).

The latest run's source-health stage reported all 1,206 feeds as healthy. Its
later output-validation failure was unrelated to source fetching; see
production run #1216:
https://github.com/rtwo2/FastNodes/actions/runs/46547722660

The cleanup rule was deliberately conservative. A URL was removed only when
another configured URL addressed the exact same GitHub repository, branch and
file, and the history showed the duplicate alias never added first-winner
contribution or independent corroboration. We did not use first-winner counts
alone to remove a distinct feed.

## Removed alias-only entries

Each removed URL below is an alternate spelling of the retained URL. The pair
had the same parsed and advertised-unique counts in the source-health snapshot;
the removed spelling was classified as overlap-only, with 14/14 successful
fetches, 14/14 zero first-winner contributions, and zero corroboration in the
bounded history.

| Removed duplicate URL | Retained equivalent URL |
|---|---|
| https://raw.githubusercontent.com/Mahdi0024/ProxyCollector/master/sub/proxies.txt | https://raw.githubusercontent.com/Mahdi0024/ProxyCollector/refs/heads/master/sub/proxies.txt |
| https://raw.githubusercontent.com/mohamadfg-dev/telegram-v2ray-configs-collector/main/category/vless.txt | https://raw.githubusercontent.com/mohamadfg-dev/telegram-v2ray-configs-collector/refs/heads/main/category/vless.txt |
| https://raw.githubusercontent.com/miladtahanian/V2RayCFGDumper/main/sub.txt | https://raw.githubusercontent.com/miladtahanian/V2RayCFGDumper/refs/heads/main/sub.txt |
| https://raw.githubusercontent.com/NiREvil/vless/main/sub/exclave-wg.txt | https://raw.githubusercontent.com/NiREvil/vless/refs/heads/main/sub/exclave-wg.txt |
| https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub | https://raw.githubusercontent.com/Pawdroid/Free-servers/refs/heads/main/sub |
| https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/a11 | https://raw.githubusercontent.com/Leon406/SubCrawler/refs/heads/main/sub/share/a11 |
| https://raw.githubusercontent.com/NiREvil/vless/main/sub/v2rayng-wg.txt | https://raw.githubusercontent.com/NiREvil/vless/refs/heads/main/sub/v2rayng-wg.txt |
| https://raw.githubusercontent.com/FLAT447/v2ray-lists/main/BLACK_FULL.txt | https://raw.githubusercontent.com/FLAT447/v2ray-lists/refs/heads/main/BLACK_FULL.txt |
| https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/refs/heads/main/subscriptions/v2ray/all_sub.txt | https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/all_sub.txt |
| https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/refs/heads/main/subscriptions/v2ray/super-sub.txt | https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/super-sub.txt |
| https://raw.githubusercontent.com/aqayerez/MatnOfficial-VPN/refs/heads/main/MatnOfficial#MatnOfficial | https://raw.githubusercontent.com/aqayerez/MatnOfficial-VPN/refs/heads/main/MatnOfficial |
| https://raw.githubusercontent.com/AzadNetCH/Clash/main/AzadNet.txt#(AzadNet.t.me) | https://raw.githubusercontent.com/AzadNetCH/Clash/refs/heads/main/AzadNet.txt |

Result of that 1 December review: 12 alias URLs removed, leaving 1,194
configured source URLs at that time. No distinct repository/file feed was removed.

## Feeds deliberately retained

Several sources were flagged by historical fetch-failure rates but recovered
in the latest run. They were retained because their current contribution was
material:

- gitverse.ru/.../MishaLan.txt: latest run parsed 815 configurations,
  advertised 780 distinct endpoint associations, and added 224 corroboration
  associations.
- free-sub.indevs.in/star: latest run parsed 41 configurations, advertised
  38 endpoint associations, and contributed 29 first-winner plus 9
  corroboration associations.
- gitverse.ru/.../AetrisVPN_Black_list/configs.txt: latest run parsed 209
  configurations, advertised 202 endpoint associations, and contributed 169
  first-winner plus 33 corroboration associations.

These examples are why the review did not automatically remove sources based
on a historical failure label.

## New external SOCKS feed (9 December 2026)

Added `https://raw.githubusercontent.com/maximilianfeix/free-proxy-list/main/all.txt`
from `maximilianfeix/free-proxy-list`. The upstream publishes an hourly
refreshed `type://ip:port` aggregate. Its 9 December 2026 01:27 UTC snapshot
reported 350 entries: 147 HTTP, 118 SOCKS4 and 85 SOCKS5.

FastNodes currently recognizes SOCKS4/SOCKS5 URI schemes but not HTTP proxy
URIs, so only the 203 SOCKS records are eligible for import; the 147 HTTP
records are ignored by the existing parser. At review time, those 203 records
normalized to 176 endpoint-auth identities. Twenty-seven records collapsed
because the same endpoint was present under both SOCKS4 and SOCKS5. Comparing
those identities with the published SOCKS protocol projections found 98
already present and 78 not present in that snapshot.

The new URL is appended after the existing history-backed and untracked feeds.
It cannot displace an existing source-list winner. The endpoint-auth identity,
first-source winner replay, deduplication and verification rules are unchanged.
The 78 not-yet-present identities are a one-snapshot coverage measurement, not
a guarantee of lasting uniqueness or successful FastNodes Xray verification.
The next production runs must establish actual advertised, winner and
corroboration contribution before this feed is reprioritized.

The configured source list now contains 1,186 URLs.

## Removed stale 10Dream exports (9 December 2026)

The latest collection reported repeated HTTP 404 responses for nine
`10Dream/sub-mod` exports. The upstream repository's current `main` tree
(`845effca098d061e1c1ebdae0a1d5f465d459540`) no longer contains any of these
paths, confirming they are deleted rather than temporarily unavailable:

| Removed export |
|---|
| `sub/clash/Delta-Kronecker_ss.yaml` |
| `sub/base64/Delta-Kronecker_vmess` |
| `sub/base64/Delta-Kronecker_trojan` |
| `sub/base64/Delta-Kronecker_ss` |
| `sub/base64/Delta_Kronecker_vless` |
| `sub/normal/Delta-Kronecker_trojan` |
| `sub/normal/Delta-Kronecker_ss` |
| `sub/normal/Delta_Kronecker_vless` |
| `sub/normal/Delta-Kronecker_vmess` |

Only these nine missing files were removed. The other 51 configured
`10Dream/sub-mod` URLs, including its split feeds and still-present protocol
exports, remain configured. Their positions are refreshed by the source-priority
review below; this is a path-level availability cleanup, not a repository-wide
source removal.

The AetrisVPN GitVerse URL was intentionally retained. Its 429 response is
rate limiting, not a confirmed missing resource; prior source-health evidence
records 209 parsed configurations, 169 first-winner associations and 33
corroboration associations. It remains at the existing low-priority tail.

## Source priority refresh (9 December 2026)

The source order was refreshed using the latest completed production collection,
run #1241 (8 December 2026), and its `source-health.csv` plus the
14-snapshot `source-health-trends.csv` window ending at 17:09:01 UTC.
The subsequent run #1242 was cancelled and is not treated as a completed
production observation.

URL matching canonicalized equivalent GitHub web-raw and
`raw.githubusercontent.com` forms, plus a trailing slash on root URLs.
After the nine confirmed-deleted 10Dream paths above were removed, 1,185 of
the 1,186 configured feeds had history; the new `maximilianfeix` SOCKS
aggregate is the only feed without observations and remains last.
The existing `robin.victoriacross.ir` and `v2.alicivil.workers.dev` feeds
were matched to their historical root-URL records and moved into the
history-backed ordering rather than treated as untracked.

### Priority calculation

For each history-backed feed, the sort blends the 14-run average with the
latest snapshot (80% average, 20% latest). Within each part,
`advertised_unique` receives 75% weight and cross-group `corroborated`
receives 25%, using `log(1 + count)` so very large feeds do not dominate
linearly. The score is multiplied by fetch and parse reliability, then
penalized for unparsed runs, parsed runs with zero advertised identities,
and nested-provider failures.

To retain repository/host diversity, each already-placed feed from the same
upstream family reduces the next feed's priority by 2.3 score points.
Equivalent GitHub raw URL forms are grouped by repository; Telegram feeds
by channel; other sources by host. Ties preserve their prior relative order.
First-winner `unique` counts are not a ranking input because they depend on
the very source order being refreshed.

Two recurring GitVerse fetch-failure feeds remain at the tail rather than
being deleted: MishaLan fetched in 7/14 snapshots and AetrisVPN in 8/14;
AetrisVPN returned HTTP 429 in run #1241. Their prior value is retained
without allowing intermittent availability to outrank consistently healthy
feeds. The DeamNet Telegram feed fetched 14/14 snapshots but remained
unparsed in all 14, so it is held after those feeds. The new SOCKS aggregate
remains last until it accumulates collection evidence.

The refresh reorders the 1,186 currently configured feeds; it does not
remove any additional source. The nine deleted 10Dream exports documented
above are the only removals in this maintenance change. The 51 surviving
10Dream feeds remain configured. The source-list first-winner process remains
active, while endpoint-auth identity, deduplication, WireGuard, verification
and output contracts are unchanged.

## Ongoing safeguards

scripts/check_source_list.py checks for duplicate GitHub raw-file aliases
in both CI and the collection preflight. It normalizes equivalent
/main/, /refs/heads/main/, and GitHub web /raw/ routes, and ignores URL
fragments because HTTP does not send them to the server. Branch names,
file-path case and query strings remain significant.

For future source maintenance:

1. Review the latest source-health CSV and 14-run trend history together.
2. Consider order-independent advertised coverage and cross-repository
   corroboration, not only first-winner contribution.
3. Review endpoint/profile limitations before deleting protocol-specific
   feeds. Host/port health counts do not measure every distinct connection
   profile, credential, SNI, transport or WireGuard key.
4. Keep useful independent corroborators even when they add few first-winner
   nodes.
5. Remove exact aliases without waiting for a production run to rediscover
   the duplicated download.
