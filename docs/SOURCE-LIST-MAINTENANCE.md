# Source-list maintenance

_Last reviewed: 2 January 2027_

## Latest 200-run source priority review — 2 January 2027

The active source order was refreshed from the **200 latest successful production collections**, #1842 through #1638, spanning 25 December 2026 16:00 UTC through 1 January 2027 22:00 UTC. CI, Telegram publisher, and other non-collection workflows were excluded; the in-progress #1842 run was not counted.

GitHub diagnostic artifacts were available for **184 of the 200 runs**; the older 17 had no downloadable source-health artifact in the available retention window. Every available CSV contained all 530 configured feeds, giving **97,520 source/run observations**. The ranking and retirement decision below use only those 184 measured observations. Missing artifacts were not imputed or counted as zero.

The first 100 positions in `.github/workflows/collect.yml` now follow:
1. Mean first-winner unique connection profiles per available successful collection (primary; source-order-dependent attribution).
2. Mean independent cross-source-group corroboration (secondary).
3. Fetch reliability and observation coverage (later tie-breakers).

Sixteen feeds from below the former top 100 entered the refreshed top 100; sixteen former top-100 feeds moved to the tail. The remaining tail preserves its previous relative order. No feeds were added. Four feeds were retired, taking the inventory from **530 to 526**; the tail now contains 426 feeds. The first 100 source positions were unchanged after adding the #1842 diagnostic artifact.

Across the 184 runs, the 530 source records produced 46,874,784 first-winner associations and 97,929,437 independent corroboration associations. These are run-level source attribution totals, not globally distinct nodes across the full period. In the original 530-feed set, 431 had first-winner contribution, 98 were corroboration-only, and one had neither. Two winner-producing feeds and one corroboration-only feed were retired for 14/14 recent permanent 404s; the all-window zero-value feed was also removed. All 526 retained feeds had measured winner or corroboration value.

### Retirement decisions

**Zero-value feed removed**

Removed `https://raw.githubusercontent.com/kort0881/vpn-checker-backend/main/checked/RU_Best/ru_white_part3.txt`: it had 184 observations, 179 empty bodies and five fetch failures, with zero parsed configurations, advertised profiles, first-winner profiles, or corroborations.

**Three feeds with recurring permanent HTTP 404s removed**

- `https://raw.githubusercontent.com/10Dream/sub-mod/main/sub/clash/sinavm-SVM-vless.yaml`
- `https://raw.githubusercontent.com/kasesm/Free-Config/main/all_raw.txt`
- `https://raw.githubusercontent.com/kasesm/Free-Config/main/all_sub.txt`

Each had 14/14 fetch failures, 14/14 permanent HTTP failures, latest HTTP 404, and zero parse or corroboration successes in the latest source-health history. They had historical value earlier in the 184-run window: 10Dream fetched 84/184 times and added 2,783 corroborations; Kasesm `all_raw.txt` fetched 64/184 times and added 3,384 first-winner plus 101,494 corroboration associations; Kasesm `all_sub.txt` fetched 64/184 times and added 8,599 first-winner plus 37,545 corroboration associations. The current unbroken 404 streak outweighed older value. Re-add only after recovery and renewed current parse/corroboration value.

The three R3ZARAHIMI feeds flagged by the 14-snapshot advisory were **retained**. In the 184-run evidence, `Config_no_cf.txt` contributed 80 first-winner and 1,955 corroborated associations; `Config_jo.json` contributed 14 and 321; `regions/conf-UK.txt` had zero first-winner but 26 corroborated associations.

Other recent failures were evaluated by recent parse/corroboration evidence:
- **SoliSpirit Germany** was retained because seven of its last 14 fetches succeeded and all seven added corroboration; across 184 runs it fetched 181/184 times, parsed 7,815 configurations, and contributed 1,289 corroborations.
- **Kolandone SS/VLESS** were retained despite latest empty-body HTTP 200 responses: both fetched in 14/14 recent runs, parsed and corroborated in 11/14 runs, with long-window values SS 121 first-winner plus 4,920 corroborations and VLESS 50 plus 7,077.
- The short-window audit remains advisory for zero-winner feeds; 14/14 permanent HTTP 404s with no successful parse/corroboration are a strong broken-path signal.

### Health and quality summary

Across 97,520 source/run records: 95,878 were healthy, 1,316 fetch-failed, 244 empty-body, 40 fetched-but-unparsed, 32 extracted-but-rejected, and 10 healthy-with-provider-errors. The 184 runs averaged 1,709,734 parsed profiles, 1,057,665 advertised unique profiles, 254,754 first-winner profiles, and 532,225 corroboration associations per run. These figures describe feed processing and attribution, not successful connectivity or end-user usability.

The top 20 sources by the primary ranking signal are:

| Rank | Source | Mean first-winner profiles/run | Mean corroboration/run | Fetches |
|---:|---|---:|---:|---:|
| 1 | morpheusadam/v2ray-config — bundles/all.txt | 63,443.59 | 6,107.28 | 182/184 |
| 2 | 5ubscrpt10n-Reborn — protocols/tr.txt | 32,414.61 | 0.00 | 183/184 |
| 3 | noctiro/getproxy — file/all.txt | 16,999.65 | 4.62 | 181/184 |
| 4 | Leon406/SubCrawler — share/vless | 15,216.22 | 5,795.40 | 183/184 |
| 5 | MADEVAL/free-proxy-list — mix.txt | 9,489.74 | 10,465.51 | 183/184 |
| 6 | 5ubscrpt10n-Reborn — protocols/ss.txt | 6,899.99 | 7,795.92 | 181/184 |
| 7 | LalatinaHub/Mineral — result/nodes | 5,239.62 | 12,319.19 | 183/184 |
| 8 | AmirrezaFarnamTaheri/HUNTX — chunk_0010 | 4,512.75 | 1,504.25 | 184/184 |
| 9 | ovmvo/FreeSub — sub/raw/02.yaml | 4,017.97 | 5,655.17 | 183/184 |
| 10 | nikita29a/FreeProxyList — mirror/20.txt | 3,808.08 | 7,682.12 | 182/184 |
| 11 | HUNTX — chunk_0004 | 3,792.69 | 2,336.48 | 183/184 |
| 12 | HUNTX — chunk_0003 | 3,606.93 | 2,304.98 | 184/184 |
| 13 | HUNTX — chunk_0011 | 3,455.07 | 1,092.09 | 183/184 |
| 14 | rasool083/v2ray-sub — sub.txt | 3,195.38 | 11,683.38 | 180/184 |
| 15 | HUNTX — chunk_0006 | 3,186.00 | 498.56 | 184/184 |
| 16 | HUNTX — chunk_0001 | 3,025.40 | 2,720.73 | 183/184 |
| 17 | ovmvo/FreeSub — sub/raw/01.yaml | 3,010.83 | 6,109.02 | 182/184 |
| 18 | HUNTX — chunk_0009 | 2,879.35 | 1,709.36 | 182/184 |
| 19 | yitong2333/proxy-minging — v2ray.txt | 2,872.39 | 3,469.60 | 184/184 |
| 20 | Ch4120N/Ch4120N-Proxy-List — proxies/all.txt | 2,851.76 | 2,757.03 | 183/184 |

**Node-score calibration:** no collector evidence weights or protocol-family bonuses were changed. Per-run calibration remains evidence-based, and source priority is not a substitute for Xray verification. `top.txt` continues to prioritize current-run full Xray round-trip successes; wider discovery pools remain separate. No TLS-only or historical-only result was promoted into the full-verification class by this source review.

**Invariants preserved:** normalized server/IP + remote port + secure authentication material (`endpoint-auth-v1`); the first valid endpoint-auth occurrence in configured source and line order wins; later sources may corroborate but never replace the winner. Fetching can remain parallel while replay order stays deterministic. IPv6 and Telegram verification/delivery identities are unchanged.

The previous 100-run review is preserved in [SOURCE-PRIORITY-REVIEW-2026-12-25.md](SOURCE-PRIORITY-REVIEW-2026-12-25.md).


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

The source list contained 1,186 URLs immediately after this original cleanup and priority refresh. Later additions are tracked in the external-source audits below.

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
the 1,186 configured feeds had history; at that point the new `maximilianfeix`
SOCKS aggregate was the only feed without observations. This describes the
original maintenance snapshot, before the later PR #126 source additions.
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
being deleted: MishaLan and AetrisVPN each fetched in 8/14 snapshots.
Both fetched successfully in the latest snapshot, run #1259; AetrisVPN had
previously returned HTTP 429 in run #1241. Their prior value is retained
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

## External proxy-source directory audit (9 December 2026)

Reviewed the live ranking at [proxy-scraper.de/sources](https://proxy-scraper.de/sources/).
Its 9 December 2026 01:27 UTC snapshot compared 399 public repositories. Its
"passed every check" metric uses a protocol handshake, confirms a second site
sees the same exit IP, and checks that a test page arrives unchanged. It is an
independent benchmark from one data-center vantage, not a guarantee that a
proxy will pass FastNodes' later Xray roundtrip or work from every network.
The benchmark treats all files from one repository as one source and counts
a proxy found in multiple repositories for each source; therefore its
repository-level pass share must not be read as a unique-proxy yield.

Only two additional feeds passed the format, recency, independent-quality and
coverage checks. Both are appended after all existing feeds, including the
ProxMint and MADEVAL additions from PR #126. They cannot replace an existing
first-source winner.

| Added source | External benchmark | Selected raw snapshot | Update evidence |
|---|---:|---|---|
| [BlacKSnowDot0/Proxy-Pulse](https://github.com/BlacKSnowDot0/Proxy-Pulse) | 246/515 passed (47.7%) | 277 typed rows: 78 HTTP, 172 SOCKS4, 27 SOCKS5 | Successful scheduled refresh on 9 December at 10:55 UTC; repository workflow runs every six hours |
| [LitportNet/free-proxy-list](https://github.com/LitportNet/free-proxy-list) | 765/6,368 passed (12.0%) | 1,449 typed rows: 777 HTTP, 391 SOCKS4, 281 SOCKS5 | Published snapshot pushed on 9 December at 13:27 UTC; upstream describes a five-minute primary publisher |

The selected feed URLs are:

- `https://raw.githubusercontent.com/BlacKSnowDot0/Proxy-Pulse/main/all.txt`
- `https://raw.githubusercontent.com/LitportNet/free-proxy-list/main/proxies/all.txt`

The two feeds are useful for HTTP and SOCKS4/5 coverage, not HTTPS. HTTPS
coverage remains provided by the earlier typed sources already included in
PR #126. The scanned snapshots contain protocol labels, so FastNodes does not
need to guess a scheme from a bare endpoint.

### Candidates deliberately not added

- `SoraaaID/proxy-scraper`, `Thordata/awesome-free-proxy-list`,
  `ProxyScrape/free-proxy-list`, and `xyzs996/free-proxy-health-list`
  publish their main text snapshots as bare `IP:port` rows. They are not
  imported because assigning HTTP, HTTPS or SOCKS from a port number would be
  guesswork and could mislabel nodes.
- `Ch4120N/Ch4120N-Proxy-List` has a typed aggregate and good benchmark
  numbers, but its updater downloads the executable update script from a
  secret-configured URL rather than keeping that script in the public
  repository. It was not selected in this conservative pass.
- `Denisyoya/Proxy-List-Gamt` has a strong benchmark ranking and typed output,
  but its latest observed successful scheduled run was at 06:52 UTC; its
  published snapshot was not as recent as the two selected feeds at review time.
- `noctiro/getproxy` and `trio666/proxy-checker` both expose typed,
  high-volume feeds, but their snapshots shared 13,127 endpoint/port pairs
  in this scan. Their latest observed scheduled update was also earlier in
  the day, so only one should be reconsidered after a fresh run rather than
  adding both mirrors now.
- `ExoticSecurityWeb/scraper-proxy` could not be resolved as a public GitHub
  repository during the audit, so no source URL was inferred.

The configured source list grows from 1,188 (the PR #126 baseline after the
ProxMint and MADEVAL additions) to **1,190 URLs**. These two new feeds remain
at the tail until FastNodes has enough of its own fetch, parse, advertised,
first-winner and corroboration history to make a source-priority decision.
External benchmark counts are screening evidence only; they do not override
FastNodes' source-health history or its endpoint-auth identity and
first-source-winner rules.

## Source priority refresh (11 December 2026)

The source order was refreshed from the latest complete 14-snapshot source-health
window ending with production run #1259, captured at 2026-12-11 10:31:54 UTC.
The source list contains 1,193 URLs, and every configured URL matched one current
trend record after canonicalizing equivalent GitHub raw URL routes and terminal
slashes on host-root feeds. No URLs were added or removed.

The comparison used successful production runs #1249, #1253, #1254 and #1259.
The largest first-winner contributors remained stable across those runs, but
first-winner counts are deliberately not used to calculate priority: they depend
on which feed appears first and would make a reordering score circular. The
order-independent advertised-profile and independent source-group corroboration
metrics are used instead. The latest run #1259 had 1,172 of 1,193 feeds yield
parsed configurations, with 9 fetch failures, 11 empty responses and one feed
whose extracted lines were all rejected. Run #1254 had 1,178 parsed-yielding
feeds, 2 fetch failures, 12 empty responses and one rejected feed.

### Priority calculation

For each source, first blend its historical and latest coverage:

- advertised coverage = 80% 14-snapshot average + 20% latest advertised unique profiles;
- corroboration = 80% 14-snapshot average + 20% latest independent source-group corroborations.

The base score is the log-scaled coverage blend, with 75% weight on advertised
coverage and 25% on corroboration, multiplied by fetch-success rate, parse-success
rate among successful fetches, and nested-provider success rate. Sorting is greedy:
at each position choose the highest remaining base score after subtracting 2.3
points for each already placed URL from the same upstream family (GitHub repository,
Telegram channel, or non-GitHub host). Ties keep the previous relative order.
Sources with zero advertised coverage and zero corroboration are placed after
all sources with measured profile value. This reduces mirror concentration without
letting empty feeds outrank sources that have actually supplied distinct or
independently corroborated profiles.

The score excludes first-winner `unique` and `parsed_zero_unique_runs` entirely.
Both are affected by first-source-wins attribution and therefore change when the
list is reordered. This is important: the source order chooses which feed gets
credit for a duplicate endpoint/auth identity, but that attribution must not be
mistaken for order-independent source quality. The endpoint/IP + remote-port +
secure-auth identity and the first-source-winner implementation were not changed.

### Resulting priority corrections

| Feed | Previous position | Refreshed position | Evidence |
|---|---:|---:|---|
| sevcator VLESS | 17 | 1 | 14/14 successful fetch/parse snapshots; strongest advertised coverage and corroboration |
| nikita29a mirror/20 | in mirror family | 2 | 14/14; high advertised coverage and independent corroboration |
| noctiro/getproxy aggregate | 1,192 | 10 | 10/10; 18,709 parsed, 13,930 advertised profiles and 8,151 corroborations in #1259 |
| Denisyoya aggregate | 1,191 | 53 | 10/10; 2,740 parsed and 2,674 advertised profiles in #1259 |
| LitportNet aggregate | 1,190 | 54 | 10/10; 1,495 parsed, 1,330 advertised and 1,152 corroborations in #1259 |
| ProxMint aggregate | 1,187 | 64 | 10/10; 1,199 parsed and 1,180 advertised profiles in #1259 |
| maximilianfeix aggregate | 1,186 | 100 | 12/12; 458 parsed and 428 advertised profiles in #1259 |
| Proxy-Pulse aggregate | 1,189 | 111 | 10/10; 334 parsed, 331 advertised and 280 corroborations in #1259 |
| MishaLan GitVerse | 1,183 | 187 | retained: 8/14 fetches, latest success, 815 parsed / 710 advertised / 131 corroborated |
| AetrisVPN GitVerse | 1,184 | 306 | retained: 8/14 fetches, latest success, 209 parsed / 189 advertised / 58 corroborated |

MishaLan and AetrisVPN were not deleted or treated as dead: both delivered useful
profiles in #1259 despite intermittent availability. Their reliability lowers
priority, but their measured coverage and corroboration keep them in the active
source set. Conversely, the DeamNet Telegram page fetched in all 14 snapshots
but its 15 extracted lines were rejected in every run. SoliSpirit Subscribes
sub10.txt through sub20.txt repeatedly returned empty bodies and had no parsed
profiles in the latest trend window. These non-contributors were retained at the
end for possible upstream recovery, not allowed to displace sources with measured
value. Other Au1rxx exports with isolated latest 404s were retained and demoted
according to their remaining history rather than deleting the entire repository's
protocol-specific coverage.

The refresh changes only source-list priority and this maintenance record. It
does not change the endpoint/auth identity, deduplication, WireGuard handling,
source winner semantics, output minimums, top/verified evidence policy, validation,
or Cloudflare/WARP publication audit.

## Ongoing safeguards

scripts/check_source_list.py checks source-list structure and duplicate GitHub
raw-file aliases in both CI and collection preflight. It normalizes equivalent
/main/, /refs/heads/main/, and GitHub web /raw/ routes, and ignores URL
fragments because HTTP does not send them to the server. Branch names,
file-path case and query strings remain significant.

Historical source maintenance is a separate, read-only audit:
scripts/audit_source_list.py examines the persisted source-health JSON and
reports full-window candidates. It is advisory and never blocks production,
removes a source, or changes source order. The workflow runs it before collection
and after adding the current run's source-health snapshot; the resulting report
is stored at sub/diagnostics/source-list-maintenance.md.

A source is only reported as a zero-value candidate when it is present in every
snapshot of the complete compatible 14-run window, all evidence metrics are
valid, it advertised at least one profile, and its total first-winner and
independent cross-source-group corroboration counts are both exactly zero.
Latest-run labels are not removal criteria. Missing/malformed metrics,
duplicate snapshot identities, incomplete histories and identity-version
mismatches are non-qualifying states, not zeros.

The tracker rejects missing, malformed, duplicate or negative source-health
metrics instead of silently coercing them to zero. The collection workflow
reports tracker failures as warnings and keeps production publication moving;
invalid or unrecorded metrics are not used for maintenance decisions. Snapshot
IDs use the stable GitHub workflow-run ID, so a rerun replaces rather than
duplicates the earlier observation.

For future source maintenance:

1. Review the latest source-health CSV, persisted source-health JSON and
   14-run trend report together.
2. Consider order-independent advertised coverage and cross-repository
   corroboration, not only first-winner contribution.
3. Review endpoint/profile limitations before deleting protocol-specific
   feeds. Host/port health counts do not measure every distinct connection
   profile, credential, SNI, transport or WireGuard key.
4. Keep useful independent corroborators even when they add few first-winner
   nodes.
5. Remove exact aliases without waiting for a production run to rediscover
   the duplicated download.


## 15 December 2026 — submitted catalogue review

A user-submitted catalogue listed hundreds of mixed and protocol-specific feeds.
Comparing its direct-feed GitHub repositories with the current source list showed
that 105 of the 107 repositories represented by those feed URLs were already
present in FastNodes. The catalogue therefore was not imported wholesale: many
entries are alternate protocol views, mirrors, or dated snapshots from source
families that are already collected.

One genuinely new repository was suitable for a monitored trial:

- `ermaozi/get_subscribe` — `subscribe/v2ray.txt`. The repository's latest
  commit at review time was 14 December 2026. Its current response contained
  380 non-empty share-link entries: 150 VLESS, 111 Shadowsocks, 55 Hysteria2,
  25 HTTPS, 21 Trojan, 13 VMess and 5 AnyTLS. Ten of the 13 VMess entries
  advertised the loopback address `127.0.0.53`; the existing private/reserved
  endpoint validation remains responsible for rejecting those entries. This
  is a fetch/content inventory, not a claim that the advertised remote proxies
  are reachable.
- The feed was appended after all sources in the 11 December scored priority
  snapshot. It has no 14-run source-health history yet. Keeping it last avoids
  changing any established first-source winner before measured fetch, parse,
  advertised-profile and corroboration results accumulate.
- `bamdad23/JavidnamanIran` was not added. The candidate is a static sing-box
  profile containing eight Hysteria2 outbounds, and its latest repository
  update was 13 June 2025; that is too stale to justify a new recurring source.

The new feed goes through the normal parser and endpoint safety checks. It does
not receive special treatment in node identity or deduplication, and it cannot
enter `top.txt` or `verified.txt` without the existing current-run full Xray
proxy round-trip success. HTTPS and other protocol outputs remain governed by
their existing category handling.

No source-priority algorithm, normalized server/IP + remote-port + secure-auth
identity, first-source-winner behavior, WireGuard handling, output minimum,
Top/Verified selection, validation, or Cloudflare/WARP audit logic was changed.


## 15 December 2026 — second source-catalogue review

A second user-submitted file contained 8,960 distinct URL strings across 676
hostnames. Parsing direct GitHub raw/CDN/Gist references identified 436
repository-or-Gist identities; 91 were already represented in the 11 December
FastNodes source set, leaving 345 not currently represented. The list also
contained many individualized subscription/API-token endpoints, country and
protocol variants of the same upstreams, mirrors, and old snapshots. These were
not imported as a bulk source dump.

Three additional repositories passed the first quality screen and were added
as low-priority trials after the existing scored sources:

- `YawStar/Proxy-Hunter/configs/proxy_configs_tested.txt`: 300 share-link
  entries (63 VLESS, 96 Shadowsocks, 2 Trojan and 134 VMess). The upstream
  README documents a two-stage Xray and sing-box testing pipeline, source
  performance monitoring and automatic suppression of low-scoring sources.
  Its repository was updated several times on 14 December 2026.
- `LeilaoMi/AutoMergePublicNodes-Optimized/output/global.txt`: a 300-entry
  base64 feed (110 VLESS, 147 Shadowsocks, 11 Hysteria2, 20 HTTPS and 12
  Trojan). The upstream README documents six-hour collection cycles and
  sing-box real-proxy traffic tests. This is external evidence only; it does
  not confer FastNodes' `verified.txt` status. HTTPS entries continue through
  the existing HTTPS category path and remain outside Top/Verified.
- `Barabama/FreeNodes/nodes/merged.txt`: 2,443 share-link entries across
  VLESS, VMess, Trojan, Shadowsocks, Hysteria, Hysteria2, AnyTLS, TUIC,
  WireGuard and SOCKS. The upstream project publishes daily crawler updates.
  Its volume is useful for discovery, but entries are not treated as verified
  until FastNodes tests them independently.

The trial ordering places the two externally tested feeds before the broad
daily crawler. All three are appended after the existing source-priority
snapshot; none can displace an established first-source winner before source
health trends are collected.

Other notable candidates were deliberately held back:

- `grisha-seleznev/free-vless-keys-russia` was initially held because its
  Hysteria2 links request `insecure=1`; it has since been accepted as a
  low-priority trial after the user requested inclusion. Its `keys.txt` feed
  contained 123 share links at review (65 VLESS and 58 Hysteria2). The README
  reports hourly refresh checks and real-traffic testing from Russia using
  Xray or sing-box. Of the 58 Hysteria2 links, 52 carry `insecure=1`.
  This is a client-side certificate-verification opt-out in clients that honor
  it; obfuscation or a separate authentication layer does not neutralize that
  risk. FastNodes' Xray 26.x deep-probe configuration deliberately omits
  `allowInsecure`, so the collector's own Xray test still uses strict
  certificate validation. Original source links can retain this parameter in
  ordinary subscription outputs, so the feed is not a security certification.
- `Firmfox/proxify` advertises HTTP/SOCKS coverage, but its README-linked
  SOCKS5 feed returned 404 during this review. Its accessible protocol feed
  was Hysteria2-only, so it was not selected for HTTP/SOCKS expansion.
- `blueheartme/p-c` reported 395 profiles and 49 tested across 32 countries,
  but its current catalogue is fragmented into many country-specific paths;
  no single comprehensive tested feed was established.
- The large `giromo/Collector` and `happ-tmn/happ-tmn-subscriptions`
  aggregates were initially held for overlap/source-contribution review, then
  accepted as low-priority trials after the user confirmed that high volume is
  not itself a reason to exclude a source. Their duplicates remain subject to
  the existing endpoint/auth identity and first-source-winner process. The `longlon/v2ray-config` and `30yami/V2r` lists identify their
  profile as Barry-far, already represented by configured Barry-far sources.
  The large Alireza786 package republishes 0xRadikal-labelled FAST/SECURE
  outputs, also already represented by configured 0xRadikal sources.
- Tokenized account/subscription links and malformed URL variants were not
  imported as repository-level sources.

The three new feeds use the unchanged parser, validation, endpoint/auth
identity, and first-source-winner policy. The normalized server/IP + remote
port + secure authentication material layer, WireGuard handling, output
minimums, Top/Verified selection, and Cloudflare/WARP publication audit were
not modified. The new feeds cannot place entries in Top/Verified without
FastNodes' own current-run full Xray proxy round-trip success.

## 15 December 2026 — user-approved high-volume and security-layer trials

Three more repository feeds were appended after the four trials above, at the
very end of the source list. Before the later source-health cleanup, the total
reached 1,200 configured URLs: the 1,193 feeds in the 11 December scored
priority snapshot plus seven unscored trials.
These additions do not alter the historical priority calculation or allow any
new feed to take first-source credit ahead of an existing configured source.

| Added source | Current feed inventory | Update / quality notes |
|---|---:|---|
| `grisha-seleznev/free-vless-keys-russia/keys.txt` | 123 share links: 65 VLESS and 58 Hysteria2 | README reports hourly refresh checks and real-traffic tests from Russia with Xray or sing-box; latest README snapshot at review was 15 December 2026 00:32 MSK. 52 of 58 Hysteria2 links include `insecure=1`. |
| `giromo/Collector/All_Configs_Sub.txt` | 32,388 non-empty lines; 10,042,919 bytes | Upstream workflow publishes on a 43-minute cron. Its README warns that collected configurations are not guaranteed secure; treat it as untrusted discovery input. |
| `happ-tmn/happ-tmn-subscriptions/sub/all.txt` | 22,408 entries; 5,494,029 bytes | README reports a three-hour refresh cycle and a 14 December 2026 14:17:05 UTC snapshot; upstream says it removed 193 duplicate entries in that build. Its counts are configuration rows, not a guarantee of working servers. |

The Giromo and Happ-TMN aggregates are deliberately kept as one flat file each;
their current sizes are not a reason to split or exclude them. FastNodes applies
its normal parser and endpoint/auth identity deduplication to every row. The
new feeds are placed after the previous priority snapshot and earlier four
trials, so overlap cannot change an established first-source winner. Upstream
duplicate removal is supplementary only and does not replace FastNodes'
deduplication.

**TLS caveat for imported links:** the inspected Grisha, Giromo and Happ-TMN
snapshots contain share links with `insecure=1`. Clients that honor this
parameter may skip TLS certificate verification for those links. This is not
made safe by VLESS encryption, Hysteria obfuscation or other independent
security layers. FastNodes' own Xray 26.x deep probe does not set
`allowInsecure` and continues to validate certificates strictly; this source
addition makes no change to that behavior. The original source URI can retain
its query options in ordinary output feeds, so downstream clients may still
honor the upstream opt-out. Such upstream labels or checks never grant
FastNodes `verified.txt` or `top.txt` status: those require the existing
current-run full Xray proxy round-trip success.

The normalized server/IP + remote-port + secure-auth identity, the existing
deduplication layer, source-list priority semantics, WireGuard handling,
output minimums, Top/Verified selection and Cloudflare/WARP publication audit
remain unchanged.

## 15 December 2026 — persistent source failures and empty-feed cleanup

Production collection run [#1369](https://github.com/rtwo2/FastNodes/actions/runs/49558400041) completed successfully on the 15 December source list. Its fetch log and the 14-snapshot source-health trend justified removing 18 URLs while preserving the relative order of every surviving source.

### Thirteen SVM paths removed

All 13 configured `sinavm/SVM` URLs had 14/14 failed fetches in the available trend window, with zero parsed configurations, zero advertised unique profiles and zero independent corroboration. Run #1369 returned HTTP 404 for every path. The GitHub API also returned 404 for the upstream `sinavm/SVM` repository, so no current replacement paths could be verified. The dead URLs were removed rather than replaced speculatively:

```text
https://raw.githubusercontent.com/sinavm/SVM/main/config.txt
https://raw.githubusercontent.com/sinavm/SVM/main/docs/subscriptions/alive-stable
https://raw.githubusercontent.com/sinavm/SVM/main/docs/subscriptions/mix
https://raw.githubusercontent.com/sinavm/SVM/main/lite/config.txt
https://raw.githubusercontent.com/sinavm/SVM/main/lite/docs/subscriptions/mix
https://raw.githubusercontent.com/sinavm/SVM/main/subscriptions/location/base64/US
https://raw.githubusercontent.com/sinavm/SVM/main/subscriptions/location/normal/US
https://raw.githubusercontent.com/sinavm/SVM/main/subscriptions/singbox/mix.json
https://raw.githubusercontent.com/sinavm/SVM/main/subscriptions/singbox/vless.json
https://raw.githubusercontent.com/sinavm/SVM/main/subscriptions/xray/base64/mix
https://raw.githubusercontent.com/sinavm/SVM/main/subscriptions/xray/base64/vless
https://raw.githubusercontent.com/sinavm/SVM/main/subscriptions/xray/normal/mix
https://raw.githubusercontent.com/sinavm/SVM/main/subscriptions/xray/normal/vless
```

### Seven empty-body feeds reviewed

| Feed | 14-snapshot evidence | Decision |
|---|---|---|
| `Kolandone/v2raycollector/ss.txt` | Fetch succeeded 14/14; parsed profiles in 10/14 snapshots; average advertised unique profiles 21.29 and independent corroborations 21.29. The latest response in #1369 was empty. | **Keep.** Historical parsing and corroboration make this an intermittent source, not a dead feed. |
| `Kolandone/v2raycollector/vless.txt` | Fetch succeeded 14/14; parsed profiles in 10/14 snapshots; average advertised unique profiles 61.71 and independent corroborations 61.36. The latest response in #1369 was empty. | **Keep.** It has substantial historical profile coverage and corroboration. |
| `SoliSpirit/SolVPN/Subscribes/sub16.txt` | Fetch succeeded 14/14, but parsed profiles, advertised unique profiles and corroborations were all zero in every snapshot. | **Remove.** Persistently empty. |
| `SoliSpirit/SolVPN/Subscribes/sub17.txt` | Fetch succeeded 14/14, but parsed profiles, advertised unique profiles and corroborations were all zero in every snapshot. | **Remove.** Persistently empty. |
| `SoliSpirit/SolVPN/Subscribes/sub18.txt` | Fetch succeeded 14/14, but parsed profiles, advertised unique profiles and corroborations were all zero in every snapshot. | **Remove.** Persistently empty. |
| `SoliSpirit/SolVPN/Subscribes/sub19.txt` | Fetch succeeded 14/14, but parsed profiles, advertised unique profiles and corroborations were all zero in every snapshot. | **Remove.** Persistently empty. |
| `SoliSpirit/SolVPN/Subscribes/sub20.txt` | Fetch succeeded 14/14, but parsed profiles, advertised unique profiles and corroborations were all zero in every snapshot. | **Remove.** Persistently empty. |

The five SoliSpirit paths still appeared in the upstream repository tree, but repeated successful HTTP fetches returned empty bodies; repository presence alone is not evidence of subscription value. The two Kolandone feeds remain in their existing positions so their historical independent source-group corroboration is not discarded.

### Result and scope

The active source list decreases from 1,200 to **1,182 configured URLs**: 13 persistent SVM fetch failures plus five persistently empty SoliSpirit feeds removed, with no replacement URLs added and no reordering of the remaining entries. The two intermittent Kolandone feeds are retained.

The DeamNet Telegram page is not one of these seven empty-body feeds: it fetches content but its extracted candidates are rejected by the parser/validator. That separate format issue is unchanged by this cleanup.

The normalized server/IP + remote-port + secure-auth identity, source-priority winner semantics, WireGuard support, verification tiers, full-Xray requirements, output minimums, Top/Verified selection and Cloudflare/WARP audit are unchanged.



## 16 December 2026 — remove a zero-value WireGuard source

Production collection run [#1400](https://github.com/rtwo2/FastNodes/actions/runs/49878958730) processed 1,182 configured sources and published successfully. The 14-snapshot source-health history identified one feed that had never added either a first-winner node or independent corroboration:

| Removed source | 14-snapshot evidence | Decision |
|---|---|---|
| `ndsphonemy/proxy-sub/wg.txt` | Fetch and parse succeeded in 14/14 snapshots; the latest snapshot parsed 93 WireGuard links, but advertised unique profiles, first-winner contributions and independent corroborations were all zero throughout the history. | **Remove.** The feed only repeated peers already represented by earlier-priority sources. |

The URL was removed without replacement. The active source inventory is now **1,181 URLs**. This removes only a redundant source feed: WireGuard parsing, peer authentication, output generation and the endpoint/auth node-identity policy are unchanged. Distinct endpoint/auth identities from other configured WireGuard feeds remain eligible as before.

Run #1400's full collection and output validation completed successfully: 175,019 catalogue entries, 702 current-run full Xray verified profiles, 486 selected Top entries, and four IPv6 full-roundtrip Top entries. The source removal is based on the per-feed 14-run trend, not on first-winner count alone; the retained feeds with independent corroboration are unaffected.


## 17 December 2026 — 14-snapshot priority refresh and typed HTTP/SOCKS trial

The latest completed source-health observation remains production collection
[run #1400](https://github.com/rtwo2/FastNodes/actions/runs/49878958730), captured
at 2026-12-16 19:30:10 UTC. Runs #1401 and #1402 were cancelled and were not
treated as completed source observations. The 14-snapshot trend report contains
1,182 feeds, including the redundant WireGuard feed removed by PR #147. The
current main-branch list therefore had 1,181 surviving history-backed feeds
before this refresh. Every one of those 1,181 URLs had a complete 14-snapshot
record; no remaining source needed to be removed for lack of history.

### Source-health decisions

After excluding the already-removed `ndsphonemy/proxy-sub/wg.txt` feed, the
current 1,181-source set is classified as:

| Trend classification | Sources |
|---|---:|
| Contributing | 509 |
| Corroborating | 247 |
| Overlap-only | 418 |
| Repeated zero first-winner unique | 5 |
| Intermittent without latest first-winner contribution | 1 |
| Recurring rejected content | 1 |

The 5 repeated-zero-unique feeds are not zero-value feeds: they still have
advertised profile coverage and/or independent source-group corroboration.
There are no other current sources with both zero advertised coverage and zero
corroboration across the 14-snapshot window. No further existing feed was
removed.

Two feeds had a non-healthy status in run #1400, but their trend history is
material and both remain configured:

- `10ium/MihomoSaz/.../Trojan_hp.yaml` was extracted but rejected in the
  latest snapshot. It parsed in 12/14 snapshots and averaged 414.29 parsed
  profiles, 270.86 advertised unique profiles and 120.79 corroborations. Keep
  and monitor; a single rejected snapshot is not evidence that the feed is
  permanently broken.
- `hamedp-71/Sub_Checker_Creator/final.txt` had an empty latest response.
  It fetched in 14/14 snapshots, parsed in 9/14, and averaged 635.14 parsed
  profiles, 409.5 advertised unique profiles and 407.21 corroborations. Keep;
  this is an intermittent source with substantial historical independent value.

### Priority refresh

The existing documented 11 December scoring method was replayed against the
latest 14-snapshot trends. The formula was not changed:

- blend 80% historical average and 20% latest advertised-unique coverage, and
  independently the same blend for cross-source-group corroboration;
- use 75% log-scaled advertised coverage and 25% log-scaled corroboration;
- multiply by fetch-success, parse-success and nested-provider reliability;
- greedily subtract 2.3 score points for each previously placed URL from the
  same GitHub repository, Telegram channel or non-GitHub host; and
- preserve prior relative order for ties.

First-winner unique counts remain excluded from the score because that
attribution depends on the order being selected. The source identity and
first-source-winner implementation were not modified.

Several 15 December trial feeds now have a full 14-snapshot record and were
promoted from the unranked tail based on their own measured FastNodes value:

| Feed | Previous position | Refreshed position | Average advertised / corroborated profiles |
|---|---:|---:|---:|
| Happ-TMN aggregate | 1,181 | 4 | 21,686 / 21,675 |
| Giromo aggregate | 1,180 | 13 | 8,740 / 8,740 |
| Barabama daily aggregate | 1,178 | 47 | 1,887 / 1,856 |
| Ermaozi subscription | 1,175 | 101 | 381 / 381 |
| LeilaoMi optimized aggregate | 1,177 | 118 | 286 / 286 |
| YawStar tested aggregate | 1,176 | 124 | 244 / 244 |
| Grisha VLESS/Hysteria2 feed | 1,179 | 156 | 101 / 101 |
| DeamNet Telegram feed | 1,174 | 224 | 18 / 14 |

These moves are based on advertised profile coverage and independent
corroboration, not first-winner attribution. They intentionally allow proven
trial feeds to move ahead of low-yield feeds while retaining the same
first-source-winner rule.

### One new low-priority typed HTTP/SOCKS source

Added one trial feed at the very end of the refreshed list:

`https://raw.githubusercontent.com/dpangestuw/Free-Proxy/refs/heads/main/All_proxies.txt`

The upstream repository was updated on 16 December 2026. The inspected
`All_proxies.txt` snapshot contained 8,811 typed share lines:

- 3,689 HTTP;
- 2,755 SOCKS4; and
- 2,367 SOCKS5.

The external [proxy-scraper source ranking](https://proxy-scraper.de/sources/)
listed this repository with 982 successful checks out of 26,778 checked (3.7%)
in its 16 December 2026 comparison. That is one independent screening vantage,
not FastNodes verification or a guarantee that the current feed snapshot has
the same results. The inspected aggregate contained no HTTPS URI rows despite
the upstream README's broader protocol description, so no HTTPS coverage is
claimed for this addition.

The new feed is appended after all 1,181 established sources. It has no
FastNodes source-health history yet and cannot take first-source priority away
from any existing source. Its parsed, advertised, corroborated and actual
first-winner contribution will be measured in future production runs before
any priority promotion.

The active source inventory becomes **1,182 URLs**: 1,181 history-backed
sources in refreshed priority order plus one low-priority trial. No other
sources were added or removed. The normalized server/IP + remote-port +
secure-auth identity, source-order winner mechanism, WireGuard behavior,
verification criteria, Top/Verified selection and output contracts remain
unchanged.

## Source priority refresh (19 December 2026)

The source order was refreshed from the latest completed production collection,
run #1470, using the 14-snapshot source-health history on the `outputs` branch.
The window runs from **2026-12-19 01:29:11 UTC through 2026-12-19 14:32:21 UTC**.
All **1,182 configured URLs matched all 14 snapshots**; no feed remained an
untracked trial. Run #1471 had started but was still in the collector stage when
this review was captured, so its partial data was not used.

The ranking calculation remains the documented order-independent process:

- For both advertised unique connection profiles and independent cross-source
  group corroborations, blend 80% of the 14-snapshot average with 20% of the
  latest run.
- Apply the 75% advertised-coverage / 25% corroboration mix using
  `log(1 + count)`.
- Multiply by fetch reliability, parse reliability among successful fetches,
  and nested-provider success rate (neutral when no nested-provider requests
  were made).
- Select greedily, subtracting 2.3 score points for each already-placed feed
  from the same GitHub repository, Telegram channel, or non-GitHub host.
  Ties preserve the previous relative order.

First-winner `unique` counts and parsed-zero-unique penalties remain excluded:
they depend on the source order being chosen. The normalized endpoint-auth
identity and deterministic first-source winner are unchanged.

### Material priority changes

| Feed | Previous | New | 14-run average advertised | 14-run average corroborated | Fetch successes |
|---|---:|---:|---:|---:|---:|
| sevcator VLESS | 20 | 1 | 108,270 | 44,647 | 14/14 |
| nikita29a mirror/20 | 37 | 2 | 36,693 | 19,364 | 14/14 |
| noctiro aggregate | 38 | 8 | 16,244 | 9,786 | 14/14 |
| dpangestuw HTTP/SOCKS aggregate | 1,182 | 20 | 6,807 | 5,789 | 14/14 |
| morpheusadam bundle | 1 | 30 | 68,548 | 0 | 14/14 |
| MADEVAL aggregate | 9 | 38 | 17,771 | 23 | 14/14 |

The dpangestuw feed was deliberately held at the end in the earlier review
because it had no local history. That condition has now changed: it has 14
successful fetch/parse observations and sustained advertised coverage plus
independent corroboration. It can therefore participate in the scored order.
The morpheusadam feed remains high because of its very large advertised
coverage, but its lack of independent corroboration and the repository
diversity penalty move it below more balanced feeds. This is an ordering
correction, not a source deletion.

### Intermittent TelegaVPN feeds

All four feeds remain configured. Their history does not justify deleting the
whole upstream: three still add some distinct corroboration, and the VLESS feed
is a particularly useful corroborator despite intermittent fetches.

| Feed | Previous | New | Fetch successes | Average advertised | Average corroborated |
|---|---:|---:|---:|---:|---:|
| base64/vless.txt | 176 | 206 | 12/14 | 46.4 | 46.1 |
| v2raytun/all.txt | 291 | 411 | 7/14 | 26.2 | 5.8 |
| base64/all.txt | 349 | 365 | 9/14 | 34.3 | 0.9 |
| singbox/all.json | 387 | 315 | 10/14 | 37.9 | 1.6 |

The latest #1470 source-health summary reported 1,182/1,182 parsed-yielding
feeds, zero fetch failures, 70 successful nested-provider fetches and zero
provider failures. Across the complete 14-run window, the four TelegaVPN
feeds' varying success rates are reflected in their reliability multipliers;
they are demoted where appropriate, not removed.

No source was removed in this refresh. Every configured feed had a positive
advertised-coverage or corroboration average across the 14 snapshots, so there
was no zero-value source meeting the previous removal criterion. Exact source
aliases continue to be blocked by the source-list validator.



## Full-history zero-value follow-up (20 December 2026)

Production collection [#1485](https://github.com/rtwo2/FastNodes/actions/runs/50542157731) completed successfully and refreshed the 14-snapshot source-health window. Its post-collection maintenance audit identified six more feeds that met every removal condition: all were present in all 14 compatible endpoint-auth snapshots, advertised profiles, and had exactly zero first-winner contributions and zero independent cross-source-group corroborations.

| Removed feed | Average parsed profiles | Average advertised unique profiles | Average first-winner | Average independent corroboration |
|---|---:|---:|---:|---:|
| `Surfboardv2ray/TGParse/main/configtg.txt` | 8,004.50 | 3,794.00 | 0 | 0 |
| `ShatakVPN/ConfigForge-V2Ray/configs/il/all.txt` | 1,340.57 | 977.57 | 0 | 0 |
| `ShatakVPN/ConfigForge-V2Ray/configs/bg/all.txt` | 1,340.57 | 976.57 | 0 | 0 |
| `ShatakVPN/ConfigForge-V2Ray/configs/pt/all.txt` | 1,340.57 | 976.71 | 0 | 0 |
| `ShatakVPN/ConfigForge-V2Ray/configs/br/all.txt` | 1,340.57 | 976.71 | 0 | 0 |
| `ShatakVPN/ConfigForge-V2Ray/configs/kz/all.txt` | 1,340.57 | 976.71 | 0 | 0 |

These are path-level removals, not provider-wide exclusions. Productive Surfboardv2ray/TGParse feeds remain, including `splitted/mixed`, `archives/latest_backup/mixed`, and the VLESS/mixed exports. Productive ShatakVPN feeds also remain, including `configs/all.txt`, `configs/ir/all.txt`, `configs/cn/all.txt`, `configs/ae/all.txt`, and other country feeds with measured winner or independent corroboration value.

The five ShatakVPN exports had nearly identical parsed and advertised counts, but added neither a first winner nor cross-group corroboration. The TGParse `configtg.txt` export duplicated profiles already represented by other productive feeds in that upstream family. This decision uses the complete history, not a latest-run `overlap-only` label.

The six URLs were removed without replacement. The active inventory is now **811 source URLs**, with **371 cumulative full-history zero-value retirements** from the 1,182-source starting inventory. Every surviving URL retains its exact previous relative position. Endpoint/auth identity, WireGuard handling, source-order winner selection, and Top/Verified evidence requirements are unchanged.

Intermittent TelegaVPN feeds and other overlap-labelled sources with positive historical corroboration remain configured. No source was removed solely for having zero first-winner contribution.


## 22 December 2026 — recurring rejected-content cleanup

The latest completed production collection, [#1540](https://github.com/rtwo2/FastNodes/actions/runs/50959116725), refreshed the source-health history through **2026-12-22 03:30 UTC**. The compatible rolling window contained 14 snapshots for all 811 configured URLs.

One feed was classified as `recurring-rejected-content`:

`https://raw.githubusercontent.com/10ium/MihomoSaz/main/Sublist/%40redfree8.yaml`

Its evidence was consistent across the full window:

| Measure | Result |
|---|---:|
| Snapshots present | 14/14 |
| Successful fetches | 14/14 |
| Unparsed/rejected runs | 14/14 |
| Parsed profiles in latest run | 0 |
| Advertised endpoint-auth identities in latest run | 0 |
| Average advertised unique identities | 0 |
| Independent corroboration across the window | 0 |
| Current extracted lines rejected by parsing | 1,048 |

This is a persistent parser/content failure, not a transient fetch outage or a single-run overlap label. The URL was removed without replacement. Other `10ium/MihomoSaz` paths remain: the trend report shows productive siblings such as `V2RayAggregator-Eternity.yml`, `hin-vpn-mix.yaml`, `trojan_iran.yaml`, and `Farid-Karimi/Config_Collector.yaml` continue to provide independent corroboration. The separate full-history cleanup below also removes one redundant MihomoSaz path while preserving these productive siblings.


## 22 December 2026 — 24 additional full-history zero-value paths

The same #1540 14-snapshot history identified 24 more paths that met the exact evidence rule used in the previous 371 full-history retirements. Each source appeared in all 14 compatible snapshots, fetched and parsed successfully in 14/14, advertised endpoint-auth profiles, and had **zero first-winner contributions and zero independent cross-source-group corroborations across the full window**.

| Source path | Average parsed profiles | Average advertised unique profiles | Winner total | Corroboration total |
|---|---:|---:|---:|---:|
| `Freedom-Guard-Builder/Freedom-Finder/out/channels/v2rayAggregator.txt` | 200.00 | 198.00 | 0 | 0 |
| `MohammadBahemmat/V2ray-Collector/servers/ss_servers.txt` | 225.14 | 207.07 | 0 | 0 |
| `rekt0ro/ProxyRift/subscriptions/all-base64.txt` | 1,997.29 | 1,945.64 | 0 | 0 |
| `svinakraft-maker/FlareFeed/public/Top500.txt` | 500.00 | 374.00 | 0 | 0 |
| `Freedom-Guard-Builder/Freedom-Finder/out/channels/PSG.txt` | 146.00 | 137.00 | 0 | 0 |
| `lanzm/MetaFetch/list.txt` | 770.14 | 639.79 | 0 | 0 |
| `rekt0ro/ProxyRift/subscriptions/all-singbox.json` | 1,868.50 | 1,817.50 | 0 | 0 |
| `cbusifabcap/daily_free_vpn/sub/URI.yml` | 2,760.57 | 2,037.14 | 0 | 0 |
| `mohamadfg-dev/telegram-v2ray-configs-collector/category/United States.txt` | 65.00 | 54.57 | 0 | 0 |
| `svinakraft-maker/FlareFeed/public/fastest.txt` | 100.00 | 75.79 | 0 | 0 |
| `rekt0ro/ProxyRift/subscriptions/light-singbox.json` | 136.07 | 132.50 | 0 | 0 |
| `svinakraft-maker/FlareFeed/public/trojan.txt` | 42.71 | 40.00 | 0 | 0 |
| `ShatakVPN/ConfigForge-V2Ray/configs/hu/all.txt` | 1,097.71 | 825.14 | 0 | 0 |
| `0xRadikal/Free-v2ray-Configs/verified/configs_base64.txt` | 3,089.07 | 2,327.00 | 0 | 0 |
| `pie-with-jam/PulseProxy/githubmirror/18.txt` | 4.00 | 4.00 | 0 | 0 |
| `ShatakVPN/ConfigForge-V2Ray/configs/id/all.txt` | 1,097.71 | 825.43 | 0 | 0 |
| `ShatakVPN/ConfigForge-V2Ray/configs/rs/all.txt` | 1,097.71 | 824.43 | 0 | 0 |
| `10Dream/sub-mod/sub/base64/10ium-HiN-VPN-mix` | 597.43 | 356.86 | 0 | 0 |
| `ShatakVPN/ConfigForge-V2Ray/configs/ru/all.txt` | 1,097.71 | 824.43 | 0 | 0 |
| `ShatakVPN/ConfigForge-V2Ray/configs/gb/all.txt` | 1,097.71 | 825.29 | 0 | 0 |
| `ShatakVPN/ConfigForge-V2Ray/configs/in/all.txt` | 1,097.71 | 825.43 | 0 | 0 |
| `ShatakVPN/ConfigForge-V2Ray/configs/ca/all.txt` | 1,097.71 | 824.43 | 0 | 0 |
| `pie-with-jam/5ubscrpt10n-Reborn/mini/m1n1-5ub-3.txt` | 5,912.07 | 3,774.00 | 0 | 0 |
| `10ium/MihomoSaz/Sublist/Telegram_Eag1e_YT.yaml` | 37.00 | 29.00 | 0 | 0 |

All 24 URLs were confirmed present in the 811-source inventory. They span 13 GitHub repositories; after removal, **every one of those 13 repositories still has at least one configured sibling path**. The source-list diff deletes only these exact paths. No parent repository was removed wholesale, no replacement was added, and all other source URLs preserve their exact previous relative order.

This adds 24 to the full-history zero-value retirement count (**395 total from the original 1,182**) and reduces the inventory from 811 to 787. The separate recurring-rejected-content path documented above reduces the final active inventory to **786 URLs**. The endpoint-auth identity, first-source-winner rule, WireGuard handling, and full-Xray Top/Verified contracts are unchanged.


## Full-history source health and retirement review (23 December 2026)

The review used the complete 14-snapshot source-health history ending with
production collection #1561. It retired only paths supported by that history:

- Four persistent fetch failures (14/14): the four TelegaVPN child exports
  under `sub/base64/all.txt`, `sub/base64/vless.txt`,
  `sub/singbox/all.json`, and `sub/v2raytun/all.txt`.
- Four full-window zero-value candidates with advertised profiles but zero
  first-winner contribution and zero independent corroboration:
  `0xRadikal/Free-v2ray-Configs/main/all/configs.txt`,
  `aviamastersgh/vpn-free-russia/main/ru_configs.txt`,
  `SoliSpirit/SolVPN/main/Countrys/Canada.txt`, and
  `pie-with-jam/5ubscrpt10n-Reborn/main/mini/m1n1-5ub-4.txt`.

The other feeds from those repositories remain configured. No sibling feed was
removed based only on repository identity. The source-list order of all retained
URLs is unchanged, so normal output winner attribution is unchanged.

The maintenance report now separates recurring fetch failures, persistent empty
bodies, recurring fetched-but-unparsed content, recurring extracted-but-rejected
content, nested-provider failures, independent corroborators, and the stricter
full-window zero-winner/zero-corroboration retirement candidates. These are
diagnostic categories, not automatic deletion instructions. A source with useful
independent corroboration is explicitly visible and protected from the zero-value
rule.


## 24 December 2026 — permanent HTTP failure visibility

The 23 December production run observed one top-level source returning HTTP 404:
`moneyfly1/collectSub/.../config_all_merged_nodes.txt`. It remains in the priority
list because previous runs showed useful contribution; one missing path response is
not enough evidence to retire it.

The collector now records the final top-level HTTP status for each source in
`source-health.csv`. The bounded source-health history carries that code forward,
and recurring permanent client errors (HTTP 4xx other than retryable 408/429) receive
a distinct `recurring-permanent-http-failure` label. Older snapshots are migrated
additively with status `0` meaning unknown; no existing source-health window is reset.

This classification is advisory only. It never removes, disables, or reorders a source.
Review the exact URL and its contribution/corroboration history before maintenance.


## 24 December 2026 — user-submitted source-feed refresh

The source-list review compared the user-supplied candidates against the current
priority inventory, checked representative raw feed responses, inspected decoded
share-link formats, and checked upstream file commit dates.

### Retired
- Removed `https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/protocols/vl.txt`.
- The VMess, Trojan, and Shadowsocks protocol siblings supplied in the request
  were not present in the active source block. The independent
  `sevcator/5ubscrpt10n/main/mini/m1n1-5ub-69.txt` feed remains configured.

### Appended after the existing inventory
The six feeds below were returning usable, collector-supported content and had
upstream file updates on 23 December 2026:

| Source | Observed payload |
| --- | ---: |
| `MhdiTaheri/V2rayCollector/main/sub/vless` | 464 VLESS links (plus two repeated Trojan lines) |
| `MhdiTaheri/V2rayCollector/main/sub/vmess` | 212 VMess links (plus two repeated Trojan lines) |
| `MhdiTaheri/V2rayCollector/main/sub/trojan` | 29 Trojan lines |
| `MhdiTaheri/V2rayCollector/main/sub/ss` | 979 Shadowsocks links (plus two repeated Trojan lines) |
| `mosapase/v2ray-sub/main/sub.txt` | 150 mixed links after base64 decoding |
| `ts-sf/fly/main/v2` | 201 VMess links after base64 decoding |

The collector already handles the base64-wrapped mosapase and ts-sf feeds.
All six were appended at the bottom of the source list; no existing source was
reordered or displaced. Their actual first-winner contribution, corroboration,
and downstream Xray success must be judged from subsequent production reports,
not inferred from raw line counts.

### Reviewed but not added

- `ALIILAPRO/v2rayNG-Config/main/sub.txt` was already active in the inventory
  and its file had updated on 23 December 2026.
- The supplied Pawdroid, SoliSpirit, Shabane/Kamaji, Barabama, Mheidari,
  Mahdibl, Ermaozi, and other aggregator families were already represented by
  active feeds; alternate paths were not added without evidence of distinct value.
- The supplied Soroushmirzaei `protocols/*` and `channels/protocols/*` paths,
  the V2RAYCONFIGSPOOL path, and the tested yebekhe Telegram collector paths
  returned 404 at those exact locations.
- Kwinshadow's tested mixed endpoint returned 84 links, but its latest file
  commit was 14 March 2026; it was not promoted over the newer daily feeds.
- The tested MrPooyaX feeds last changed in April 2023, theGreatPeter's
  `nodes.txt` in August 2025, and coldwater-10's VMess feed in January 2025.
- The Shabane/Kamaji base64 alternate was approximately 17.1 MB while a sibling
  merged feed was already active; it was not added as a redundant large fetch.
- URLs containing literal `...` repository/path placeholders are not valid
  source URLs and were not normalized into guessed addresses.

A raw successful fetch is not proof of a useful source. Future retirement or
promotion decisions should use the maintained history of parsed lines,
first-winner contribution, independent corroboration, and downstream validation.
No source is auto-removed or re-ranked by the collector.

## 24 December 2026 — mehdirzfx index and FreeProxyList mirrors

The index and mirror findings are recorded in [SOURCE-REVIEW-2026-12-24.md](SOURCE-REVIEW-2026-12-24.md). The three selected recent FreeProxyList mirrors (3, 12 and 14) were already configured under GitHub /raw/ URL aliases, so no duplicate source entries were added. The index's 812 links were updated on 23 December, but 100 of 103 identified upstream repositories are already represented in FastNodes; repository presence does not mean every sibling path is useful.

The consolidated source inventory is 781 URLs after one removal and nine additions. The 14-snapshot historical retirement record remains authoritative: the Pie-with-Jam mini shards 3 and 4 and 0xRadikal's raw all-config feed are deliberately not re-added because they previously had zero first-winner contribution and zero independent corroboration. No source was re-ranked or automatically retired.


## Selective source-freshness cleanup — 24 December 2026

The source inventory was reduced from 781 to 535 URLs by retiring 246 stale or low-value feeds. This was not a blanket 14-hour expiry: the 14-hour file-commit cutoff was used to flag stale feeds, then the latest observed first-winner and corroboration contribution determined which legacy feeds were retained as exceptions. The 14-snapshot health history spans only 13 hours and 12 minutes; unchanged byte size was not treated as sufficient removal evidence.

The latest nine feeds added by PR #165 remain in the list. Retained URLs keep their former relative order, so first-source-winner priority is unchanged. No identity, parsing, Xray verification, output, or Telegram behavior was changed.

The exact selection, evidence limitations, retained exceptions, and complete URL retirement inventory are recorded in [SOURCE-FRESHNESS-REVIEW-2026-12-24.md](SOURCE-FRESHNESS-REVIEW-2026-12-24.md).


## 24 December 2026 — complete-window zero-value follow-up

After the selective freshness cleanup, the next source-health audit had a complete compatible 14-snapshot window for all five candidates below. Each fetched and parsed successfully in every snapshot and advertised profiles, but contributed exactly zero first-winner identities and zero independent cross-source-group corroborations over the full window. They were retired only after this complete-window check:

- `https://raw.githubusercontent.com/whoahaow/rjsxrd/main/githubmirror/bypass/bypass-5.txt`
- `https://raw.githubusercontent.com/whoahaow/rjsxrd/main/githubmirror/bypass/bypass-1.txt`
- `https://raw.githubusercontent.com/whoahaow/rjsxrd/main/githubmirror/bypass/bypass-2.txt`
- `https://raw.githubusercontent.com/whoahaow/rjsxrd/main/githubmirror/bypass/bypass-4.txt`
- `https://raw.githubusercontent.com/10Dream/sub-mod/main/sub/clash/sub.whitedns.yaml`

The inventory moves from 535 to 530 URLs. All surviving URLs retain their previous relative order. No source was reordered or automatically removed by the collector; this is a reviewed source-list maintenance change. Endpoint/auth identity and first-source winner behavior are unchanged.
