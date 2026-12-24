# Selective source-freshness cleanup — 24 December 2026

## Decision

This cleanup reduces the configured source inventory from **781 to 535 URLs** by retiring **246 stale or low-value feeds**. It is deliberately selective: old feeds with strong first-winner contribution or independent corroboration remain as documented exceptions.

The freshness review time was 2026-12-24 00:44 UTC. The 14-hour cutoff was therefore **2026-12-23 10:44 UTC**. For GitHub feeds, the relevant signal is the commit timestamp for the exact configured file path, not the repository's general `pushed_at` timestamp.

## Evidence and limits

- The persisted source-health trend contains **14 snapshots from 2026-12-23 10:33:10 UTC through 2026-12-23 23:45:25 UTC**, a span of approximately **13 hours and 12 minutes**. It is not a full 14-hour observation window.
- **483 sources** had the same downloaded byte count in all 14 snapshots. An unchanged byte count is not proof that the content was not refreshed, nor proof that a feed is useless. These feeds were not blanket-deleted.
- The latest `unique` and `corroborated` columns were used as source-value signals for deciding which stale shards to retain. They are source-attribution diagnostics, **not Xray full-round-trip success counts**.
- Exact file commit dates were checked for the previously identified stale feed families and individual candidates. This is a targeted freshness cleanup, not a claim that every non-GitHub/API source among all 781 URLs has a trustworthy per-file commit timestamp.
- Sources without a reliable per-file freshness signal were not removed merely because their bytes happened to be unchanged.

## Stale shard families: keep the best contributors, retire the tail

The ranking uses the latest observed sum of `unique + corroborated` within each family. After selection, the surviving URLs retain their original order in `collect.yml`; the ranking does **not** reorder source priority.

| Family | Before | Retired | Retained | Retained latest unique | Retained latest corroborated |
|---|---:|---:|---:|---:|---:|
| Danialsamadi/v2ray-configsapp | 150 | 130 | 20 | 1,862 | 2,996 |
| 816130/v2-configs | 23 | 13 | 10 | 1,818 | 3,171 |
| ippscan/v2rayNEW-configs | 27 | 7 | 20 | 3,455 | 5,875 |
| ninjastrikers/v2ray-configs | 25 | 15 | 10 | 1,217 | 3,715 |
| 10ium/MihomoSaz | 49 | 29 | 20 | 490 | 7,950 |
| MatinGhanbari split shards | 39 | 19 | 20 | 226 | 3,755 |
| ShatakVPN regional exports | 22 | 18 | 4 | 217 | 2,628 |
| FLAT447/v2ray-lists | 6 | 4 | 2 | 1,067 | 2,296 |

The retained old-family feeds are exceptions because they still provide meaningful distinct winners or cross-source corroboration. For example, the retained HUNTX chunks, Mermeroo aggregate, MostafaSadeghifar feed, Coldwater Hysteria2 feed, YouFoundAmin feeds, and several top-ranked shards from the trimmed families still have measurable contribution.

## Explicit retirements

- `moneyfly1/collectSub`: 14/14 observed fetches failed; latest status was HTTP 404 and the feed parsed zero configurations.
- One `10ium/MihomoSaz` output from `gheychiamoozesh`: fetches succeeded, but the file produced zero parsed configurations in the observed history.
- `wrfree/free/main/v2`: last file commit 2022-10-04; only 2 latest first-winner nodes and 49 corroborations.
- `Proxydaemitelegram/Proxydaemi44`: last file commit 2025-04-07; only 7 latest first-winner nodes and 81 corroborations.
- `DarknessShade/Sub/V2mix`: last file commit 2025-08-15; only 1 latest first-winner node and 50 corroborations. Its `Ss` sibling is retained.
- `DiDiten/ScrapeAndCategorize/Clash/output/scrape-iran.yaml`: last file commit 2025-06-25; only 24 latest first-winner nodes and 39 corroborations. The more useful DiDiten feeds remain.
- FreeProxyList mirrors **2, 5, 8, 13, 19, and 23** were retired based on their individual file commit dates (July 2026, February 2026, August 2026, March 2026, August 2026, and February 2026 respectively). Newer siblings, including the high-yield mirrors, remain.

## Strong older sources deliberately retained

These sources were older than the freshness cutoff, but their measured contribution justified keeping them as exceptions instead of discarding all legacy data:

- HUNTX's configured chunks and aggregates: substantial first-winner and corroboration contribution.
- Mermeroo `all.nodes.txt`: 544 latest unique and 5,111 corroborated.
- MostafaSadeghifar `config_file.txt`: 209 latest unique and 339 corroborated.
- Coldwater's protocol feeds, especially the Hysteria2 feed: 1,099 latest unique and 508 corroborated.
- YouFoundAmin's VLESS, mixed, and SS feeds: useful first-winner and corroboration contribution.
- Stinsonysm's Trojan and mixed feeds: retained for protocol coverage and corroboration.
- High-value members of the trimmed Danialsamadi, 816130, ippscan, ninjastrikers, MihomoSaz, MatinGhanbari, ShatakVPN, and FLAT447 families, as quantified above.
- The fresh `ninjastrikers/Nexus-nodes/configs/all.txt` sibling was retained; its file was committed on 2026-12-24 at 00:14:46 UTC.

These are explicit exceptions, not a statement that old source data is as fresh as a newly updated feed. The next production collection and later source-health snapshots should determine whether these exceptions continue to justify their cost.

## Latest additions from PR #165 — all preserved

All nine feeds added in the immediately preceding source-refresh PR remain configured:

- `MhdiTaheri/V2rayCollector`: VLESS, VMess, Trojan, and Shadowsocks.
- `mosapase/v2ray-sub/sub.txt`.
- `ts-sf/fly/v2`.
- `Surfboardv2ray/Proxy-sorter/submerge/converted.txt`.
- `10ium/VpnClashFaCollector/sub/all/mixed.txt`.
- `amirkma/proxykma/mix.txt`.

Their relative positions and the order of every other surviving source remain unchanged.

## Invariants preserved

- The source list remains a priority list: first valid source occurrence wins.
- Retained entries were filtered in place; no source re-ranking or reordering was performed.
- Node identity remains normalized endpoint plus remote port plus secure authentication material.
- No changes were made to parsing, deduplication, verification, Xray, IPv6, output selection, or Telegram behavior.
- This is a source inventory maintenance change only.

## Exact removed URL inventory

The following URLs are the complete **246-feed** retirement set in this PR. Each section records the reason used for its removal.

### Selective stale-shard retirement — Danialsamadi/v2ray-configsapp; kept the top 20 observed feeds by latest unique plus corroborated contribution.

- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub100.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub101.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub102.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub103.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub104.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub108.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub112.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub113.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub115.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub116.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub117.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub118.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub121.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub123.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub124.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub125.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub126.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub127.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub128.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub129.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub131.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub132.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub133.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub136.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub137.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub138.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub139.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub140.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub144.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub145.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub146.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub147.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub148.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub152.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub153.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub155.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub156.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub157.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub158.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub159.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub162.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub163.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub164.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub165.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub166.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub167.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub168.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub169.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub170.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub171.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub172.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub173.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub174.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub175.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub176.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub177.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub178.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub179.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub180.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub20.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub21.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub22.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub26.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub27.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub3.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub30.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub31.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub32.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub33.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub34.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub35.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub36.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub37.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub38.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub39.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub4.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub40.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub41.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub42.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub43.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub44.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub45.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub46.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub47.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub48.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub49.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub50.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub51.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub52.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub53.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub54.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub55.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub57.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub59.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub60.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub61.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub62.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub63.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub64.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub65.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub66.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub67.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub68.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub69.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub70.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub71.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub74.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub75.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub76.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub77.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub78.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub8.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub83.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub84.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub85.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub86.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub87.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub88.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub89.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub9.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub90.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub91.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub92.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub93.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub94.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub95.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub96.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub97.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub98.txt`
- `https://raw.githubusercontent.com/Danialsamadi/v2ray-configsapp/main/Sub99.txt`

### Selective stale-shard retirement — 816130/v2-configs; kept the top 10 observed feeds by latest unique plus corroborated contribution.

- `https://raw.githubusercontent.com/816130/v2-configs/main/Sub1.txt`
- `https://raw.githubusercontent.com/816130/v2-configs/main/Sub14.txt`
- `https://raw.githubusercontent.com/816130/v2-configs/main/Sub16.txt`
- `https://raw.githubusercontent.com/816130/v2-configs/main/Sub17.txt`
- `https://raw.githubusercontent.com/816130/v2-configs/main/Sub18.txt`
- `https://raw.githubusercontent.com/816130/v2-configs/main/Sub19.txt`
- `https://raw.githubusercontent.com/816130/v2-configs/main/Sub2.txt`
- `https://raw.githubusercontent.com/816130/v2-configs/main/Sub20.txt`
- `https://raw.githubusercontent.com/816130/v2-configs/main/Sub21.txt`
- `https://raw.githubusercontent.com/816130/v2-configs/main/Sub22.txt`
- `https://raw.githubusercontent.com/816130/v2-configs/main/Sub23.txt`
- `https://raw.githubusercontent.com/816130/v2-configs/main/Sub4.txt`
- `https://raw.githubusercontent.com/816130/v2-configs/main/Sub6.txt`

### Selective stale-shard retirement — ippscan/v2rayNEW-configs; kept the top 20 observed feeds by latest unique plus corroborated contribution.

- `https://raw.githubusercontent.com/ippscan/v2rayNEW-configs/main/Sub2.txt`
- `https://raw.githubusercontent.com/ippscan/v2rayNEW-configs/main/Sub37.txt`
- `https://raw.githubusercontent.com/ippscan/v2rayNEW-configs/main/Sub38.txt`
- `https://raw.githubusercontent.com/ippscan/v2rayNEW-configs/main/Sub39.txt`
- `https://raw.githubusercontent.com/ippscan/v2rayNEW-configs/main/Sub40.txt`
- `https://raw.githubusercontent.com/ippscan/v2rayNEW-configs/main/Sub43.txt`
- `https://raw.githubusercontent.com/ippscan/v2rayNEW-configs/main/Sub44.txt`

### Selective stale-shard retirement — ninjastrikers/v2ray-configs; kept the top 10 observed feeds by latest unique plus corroborated contribution.

- `https://raw.githubusercontent.com/ninjastrikers/v2ray-configs/main/Sub14.txt`
- `https://raw.githubusercontent.com/ninjastrikers/v2ray-configs/main/Sub15.txt`
- `https://raw.githubusercontent.com/ninjastrikers/v2ray-configs/main/Sub16.txt`
- `https://raw.githubusercontent.com/ninjastrikers/v2ray-configs/main/Sub17.txt`
- `https://raw.githubusercontent.com/ninjastrikers/v2ray-configs/main/Sub19.txt`
- `https://raw.githubusercontent.com/ninjastrikers/v2ray-configs/main/Sub20.txt`
- `https://raw.githubusercontent.com/ninjastrikers/v2ray-configs/main/Sub21.txt`
- `https://raw.githubusercontent.com/ninjastrikers/v2ray-configs/main/Sub22.txt`
- `https://raw.githubusercontent.com/ninjastrikers/v2ray-configs/main/Sub23.txt`
- `https://raw.githubusercontent.com/ninjastrikers/v2ray-configs/main/Sub25.txt`
- `https://raw.githubusercontent.com/ninjastrikers/v2ray-configs/main/Sub26.txt`
- `https://raw.githubusercontent.com/ninjastrikers/v2ray-configs/main/Sub30.txt`
- `https://raw.githubusercontent.com/ninjastrikers/v2ray-configs/main/Sub8.txt`
- `https://raw.githubusercontent.com/ninjastrikers/v2ray-configs/main/Sub9.txt`
- `https://raw.githubusercontent.com/ninjastrikers/v2ray-configs/main/splitted/hysteria.txt`

### Selective stale-shard retirement — 10ium/MihomoSaz; kept the top 20 observed feeds by latest unique plus corroborated contribution.

- `https://raw.githubusercontent.com/10ium/MihomoSaz/main/Sublist/10ium/V2RayAggregator-Eternity.yml`
- `https://raw.githubusercontent.com/10ium/MihomoSaz/main/Sublist/10ium/hin-vpn-mix.yaml`
- `https://raw.githubusercontent.com/10ium/MihomoSaz/main/Sublist/66.42.50.118.yaml`
- `https://raw.githubusercontent.com/10ium/MihomoSaz/main/Sublist/Ashkan-m.yaml`
- `https://raw.githubusercontent.com/10ium/MihomoSaz/main/Sublist/Leon406-hysteria2.yaml`
- `https://raw.githubusercontent.com/10ium/MihomoSaz/main/Sublist/MahsaNetConfigTopic.yaml`
- `https://raw.githubusercontent.com/10ium/MihomoSaz/main/Sublist/MatinGhanbari_v2ray-configs-super-sub.yaml`
- `https://raw.githubusercontent.com/10ium/MihomoSaz/main/Sublist/MrBihal/Meli.yaml`
- `https://raw.githubusercontent.com/10ium/MihomoSaz/main/Sublist/SnapdragonLee_clash_config_extra_US.yaml`
- `https://raw.githubusercontent.com/10ium/MihomoSaz/main/Sublist/Surfboardv2ray/udp.yaml`
- `https://raw.githubusercontent.com/10ium/MihomoSaz/main/Sublist/darkvpn/xray_final.yaml`
- `https://raw.githubusercontent.com/10ium/MihomoSaz/main/Sublist/firefoxmmx2.yaml`
- `https://raw.githubusercontent.com/10ium/MihomoSaz/main/Sublist/gheychiamoozesh.yaml`
- `https://raw.githubusercontent.com/10ium/MihomoSaz/main/Sublist/hamedp-71/N_sub_cheker_final.yaml`
- `https://raw.githubusercontent.com/10ium/MihomoSaz/main/Sublist/hamedp-71/Sub_Checker_Creator_final.yaml`
- `https://raw.githubusercontent.com/10ium/MihomoSaz/main/Sublist/hamedp-71/Trojan_hp.yaml`
- `https://raw.githubusercontent.com/10ium/MihomoSaz/main/Sublist/igareck/russia_BLACK_mix.yaml`
- `https://raw.githubusercontent.com/10ium/MihomoSaz/main/Sublist/liketolivefree_sub.yaml`
- `https://raw.githubusercontent.com/10ium/MihomoSaz/main/Sublist/muma16fx.netlify.app.yaml`
- `https://raw.githubusercontent.com/10ium/MihomoSaz/main/Sublist/peasoft_list_raw.yaml`
- `https://raw.githubusercontent.com/10ium/MihomoSaz/main/Sublist/peweza_frank-vpl_mix.yaml`
- `https://raw.githubusercontent.com/10ium/MihomoSaz/main/Sublist/proxypool.link.yaml`
- `https://raw.githubusercontent.com/10ium/MihomoSaz/main/Sublist/rb360full_Reza/2.yaml`
- `https://raw.githubusercontent.com/10ium/MihomoSaz/main/Sublist/ripaojiedian.yaml`
- `https://raw.githubusercontent.com/10ium/MihomoSaz/main/Sublist/roosterkid.yaml`
- `https://raw.githubusercontent.com/10ium/MihomoSaz/main/Sublist/the3rf_com_sub_php.yaml`
- `https://raw.githubusercontent.com/10ium/MihomoSaz/main/Sublist/tristan-deng_MyNodes.yaml`
- `https://raw.githubusercontent.com/10ium/MihomoSaz/main/Sublist/yebekhe/vpn-fail.yaml`

### Fetched but yielded zero parsed configurations across the observed history; removed as a zero-parse feed.

- `https://raw.githubusercontent.com/10ium/MihomoSaz/main/Sublist/gheychiamoozesh/list_mix_count_500_shuffle_false_unique_false.yaml`

### Selective stale-shard retirement — MatinGhanbari split shards; kept the top 20 observed feeds by latest unique plus corroborated contribution.

- `https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/subs/sub1.txt`
- `https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/subs/sub2.txt`
- `https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/subs/sub26.txt`
- `https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/subs/sub27.txt`
- `https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/subs/sub28.txt`
- `https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/subs/sub29.txt`
- `https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/subs/sub3.txt`
- `https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/subs/sub30.txt`
- `https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/subs/sub31.txt`
- `https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/subs/sub33.txt`
- `https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/subs/sub34.txt`
- `https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/subs/sub35.txt`
- `https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/subs/sub36.txt`
- `https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/subs/sub37.txt`
- `https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/subs/sub38.txt`
- `https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/subs/sub39.txt`
- `https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/subs/sub4.txt`
- `https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/subs/sub5.txt`
- `https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/subs/sub8.txt`

### Selective stale-shard retirement — ShatakVPN regional exports; kept the top 4 observed feeds by latest unique plus corroborated contribution.

- `https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/at/all.txt`
- `https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/au/all.txt`
- `https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/cy/all.txt`
- `https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/cz/all.txt`
- `https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/de/all.txt`
- `https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/fi/all.txt`
- `https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/fr/all.txt`
- `https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/hk/all.txt`
- `https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/ir/all.txt`
- `https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/it/all.txt`
- `https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/jp/all.txt`
- `https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/lt/all.txt`
- `https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/nl/all.txt`
- `https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/pl/all.txt`
- `https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/ro/all.txt`
- `https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/se/all.txt`
- `https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/si/all.txt`
- `https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/vless.txt`

### Selective stale-shard retirement — FLAT447/v2ray-lists; kept the top 2 observed feeds by latest unique plus corroborated contribution.

- `https://raw.githubusercontent.com/FLAT447/v2ray-lists/main/sources/output/CLASH/BLACK_LTE.yaml`
- `https://raw.githubusercontent.com/FLAT447/v2ray-lists/main/sources/output/CLASH/WHITE_FULL.yaml`
- `https://raw.githubusercontent.com/FLAT447/v2ray-lists/refs/heads/main/BLACK_FULL.txt`
- `https://raw.githubusercontent.com/FLAT447/v2ray-lists/refs/heads/main/WHITE_FULL.txt`

### 14/14 fetch failures; latest source-health record is HTTP 404 with zero parsed configurations.

- `https://raw.githubusercontent.com/moneyfly1/collectSub/refs/heads/main/config_all_merged_nodes.txt`

### Upstream file last committed 2022-10-04; only 2 latest first-winner nodes and 49 corroborations.

- `https://raw.githubusercontent.com/wrfree/free/main/v2`

### Upstream file last committed 2025-04-07; only 7 latest first-winner nodes and 81 corroborations.

- `https://raw.githubusercontent.com/Proxydaemitelegram/Proxydaemi44/refs/heads/main/Proxydaemi44`

### Upstream file last committed 2025-08-15; only 1 latest first-winner node and 50 corroborations.

- `https://raw.githubusercontent.com/DarknessShade/Sub/main/V2mix`

### Upstream file last committed 2025-06-25; only 24 latest first-winner nodes and 39 corroborations.

- `https://raw.githubusercontent.com/DiDiten/ScrapeAndCategorize/main/Clash/output/scrape-iran.yaml`

### FreeProxyList mirror last file commit 2026-07-14; stale mirror retired while newer sibling mirrors remain configured.

- `https://github.com/nikita29a/FreeProxyList/raw/refs/heads/main/mirror/2.txt`

### FreeProxyList mirror last file commit 2026-02-26; stale mirror retired while newer sibling mirrors remain configured.

- `https://github.com/nikita29a/FreeProxyList/raw/refs/heads/main/mirror/5.txt`

### FreeProxyList mirror last file commit 2026-08-17; stale mirror retired while newer sibling mirrors remain configured.

- `https://github.com/nikita29a/FreeProxyList/raw/refs/heads/main/mirror/19.txt`
- `https://github.com/nikita29a/FreeProxyList/raw/refs/heads/main/mirror/8.txt`

### FreeProxyList mirror last file commit 2026-03-14; stale mirror retired while newer sibling mirrors remain configured.

- `https://github.com/nikita29a/FreeProxyList/raw/refs/heads/main/mirror/13.txt`

### FreeProxyList mirror last file commit 2026-02-01; stale mirror retired while newer sibling mirrors remain configured.

- `https://github.com/nikita29a/FreeProxyList/raw/refs/heads/main/mirror/23.txt`
