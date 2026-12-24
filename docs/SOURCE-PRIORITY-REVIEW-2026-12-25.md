# Source priority review — 25 December 2026

## Scope and method

- Dataset: the latest 100 successful **production collection** runs, #1619 through #1509.
- Window: 20 December 2026 20:00 UTC to 24 December 2026 22:00 UTC.
- CI, Telegram publishing, and other auxiliary workflows were excluded.
- All 100 source-health artifacts were available and unexpired. Every currently configured source (530) appeared at least once; 521 had 100 observations and nine newer sources had fewer.
- The first 100 source positions were ranked by mean `unique` (first-winner profiles per run), then mean `corroborated`, then fetch reliability and sample coverage. All 100 promoted feeds were healthy in all 100 observations.
- The remaining 430 entries retain their prior relative order. No source was added or removed.

## Ranked first-winner leaders

The source order in `.github/workflows/collect.yml` contains the complete 100-entry refreshed ranking. The table below highlights the first 30. Values are per-run averages over the 100-run window.

| New rank | Source | First-winner profiles/run | Corroborations/run | Advertised unique/run |
|---:|---|---:|---:|---:|
| 1 | `5ubscrpt10n-Reborn/protocols/tr.txt` | 29,630.2 | 3,840.1 | 33,470.2 |
| 2 | `morpheusadam/v2ray-config/subs/bundles/all.txt` | 28,856.2 | 39,726.7 | 68,582.9 |
| 3 | `noctiro/getproxy/file/all.txt` | 17,044.9 | 23.0 | 17,067.9 |
| 4 | `Leon406/SubCrawler/sub/share/vless` | 16,029.5 | 5,082.7 | 21,112.2 |
| 5 | `nikita29a/FreeProxyList/mirror/20.txt` | 12,851.8 | 14,803.0 | 27,654.8 |
| 6 | `LalatinaHub/Mineral/result/nodes` | 7,510.2 | 9,914.9 | 17,425.1 |
| 7 | `rasool083/v2ray-sub/sub.txt` | 7,260.6 | 8,537.0 | 15,797.6 |
| 8 | `MADEVAL/free-proxy-list/mix.txt` | 6,283.0 | 13,232.4 | 19,515.4 |
| 9 | `5ubscrpt10n-Reborn/protocols/ss.txt` | 5,707.8 | 9,073.7 | 14,781.5 |
| 10 | `Ch4120N-Proxy-List/proxies/all.txt` | 4,483.6 | 1,505.2 | 5,988.8 |
| 11 | `AmirrezaFarnamTaheri/HUNTX/proxies_chunk_0010.txt` | 3,524.5 | 1,251.5 | 6,017.0 |
| 12 | `ovmvo/FreeSub/sub/raw/02.yaml` | 3,322.5 | 6,403.5 | 9,726.0 |
| 13 | `yitong2333/proxy-minging/v2ray.txt` | 2,879.8 | 3,462.4 | 6,342.2 |
| 14 | `ovmvo/FreeSub/sub/raw/01.yaml` | 2,713.5 | 6,506.5 | 9,233.0 |
| 15 | `AmirrezaFarnamTaheri/HUNTX/proxies_chunk_0011.txt` | 2,665.6 | 869.4 | 4,667.0 |
| 16 | `AmirrezaFarnamTaheri/HUNTX/proxies_chunk_0009.txt` | 2,602.3 | 1,764.7 | 5,845.0 |
| 17 | `mheidari98/.proxy/all` | 2,469.7 | 10,483.4 | 12,953.1 |
| 18 | `AmirrezaFarnamTaheri/HUNTX/proxies_chunk_0004.txt` | 2,340.8 | 4,178.2 | 6,685.0 |
| 19 | `AmirrezaFarnamTaheri/HUNTX/proxies_chunk_0001.txt` | 2,153.6 | 3,867.4 | 6,463.0 |
| 20 | `AmirrezaFarnamTaheri/HUNTX/proxies_chunk_0006.txt` | 2,113.3 | 1,017.7 | 5,476.0 |
| 21 | `Denisyoya/Proxy-List-Gamt/results/txt/all.txt` | 2,096.8 | 754.9 | 2,851.7 |
| 22 | `AmirrezaFarnamTaheri/HUNTX/proxies_chunk_0003.txt` | 2,045.6 | 4,630.4 | 6,705.0 |
| 23 | `5ubscrpt10n-Reborn/mini/m1n1-5ub-8.txt` | 2,034.7 | 1,947.6 | 6,935.4 |
| 24 | `dpangestuw/Free-Proxy/All_proxies.txt` | 1,934.7 | 4,130.9 | 6,065.6 |
| 25 | `AmirrezaFarnamTaheri/HUNTX/proxies_chunk_0008.txt` | 1,854.6 | 1,762.4 | 7,310.0 |
| 26 | `AmirrezaFarnamTaheri/HUNTX/proxies_chunk_0005.txt` | 1,445.7 | 1,502.3 | 5,212.0 |
| 27 | `xiaoji235/airport-free/v2ray.txt` | 1,317.4 | 4,010.6 | 5,328.0 |
| 28 | `5ubscrpt10n-Reborn/mini/m1n1-5ub-23.txt` | 1,205.2 | 3,410.4 | 6,546.0 |
| 29 | `10Dream/sub-mod/sub/split/ipv4.txt` | 1,173.9 | 6,082.0 | 7,255.9 |
| 30 | `mermeroo/Loon/all.nodes.txt` | 1,139.7 | 4,515.3 | 5,655.0 |

## Inventory findings

- Across all 530 configured feeds and 100 run observations: 21,526,583 first-winner associations and 58,989,166 independent corroboration associations. These totals count per-run source attribution and are not globally deduplicated across the full four-day period.
- 395 feeds had at least one first-winner contribution. The other 135 had zero first-winner contribution but positive corroboration. All 135 were retained.
- Current-inventory anomaly events: 9 fetch failures, 30 empty-body observations, 26 extracted-but-rejected observations, and zero provider failures. These are feed/run observations, not counts of distinct feeds.
- Examples of recurring anomalies that were retained because they still added value:
  - `t.me/s/Surfboardv2ray`: 16 rejected snapshots; 2,363 corroborations.
  - `Kolandone/v2raycollector/ss.txt`: 14 empty bodies; 55 first-winner profiles and 2,760 corroborations.
  - `Kolandone/v2raycollector/vless.txt`: 14 empty bodies; 21 first-winner profiles and 5,025 corroborations.
  - `10ium/MihomoSaz/vpnmarket.yaml`: 10 rejected snapshots; 7,940 first-winner profiles and 26,186 corroborations.
  - `tt.vg/freeclash`: 6 fetch failures; 8,207 corroborations.
- No current source had zero first-winner contribution and zero corroboration over its observed window. Therefore no additions or removals were made.

## Node-ranking calibration decision

The existing node evidence weights were intentionally left unchanged. Across the 100 protocol-family calibration reports, the pooled previously-unverified Xray outcomes were:

| Protocol | Full Xray successes | Retested candidates | Success rate |
|---|---:|---:|---:|
| VLESS | 1,063 | 107,772 | 0.986% |
| VMess | 312 | 34,623 | 0.901% |
| Trojan | 38 | 19,851 | 0.191% |
| Shadowsocks | 2 | 4,998 | 0.040% |

These are repeated snapshots of changing, overlapping candidates; they are not independent trials. The comparison also does not control for transport and outer-security differences. The evidence supports continued monitoring, but not a causal protocol-family bonus or penalty. Existing current-run full-roundtrip, TLS, supported edge, delegated-source tests, streak, source-count, geography and diversity ordering remains unchanged.

## Invariants preserved

- Node identity remains normalized server/IP + remote port + secure authentication material (`endpoint-auth-v1`).
- First valid occurrence in configured source and line order remains the winner. Fetch concurrency does not affect replay order.
- No source was added or removed; inventory remains 530.
- Corroboration-only feeds remain configured.
