# Source-list review — 24 December 2026

## Outcome

The active `Sources: |` block on `main` contained 773 URLs before this review. Only one of the four requested `sevcator/5ubscrpt10n` protocol feeds was configured:

- `protocols/vl.txt` — present once; removed.
- `protocols/vm.txt` — already absent.
- `protocols/tr.txt` — already absent.
- `protocols/ss.txt` — already absent.

The separate `mini/m1n1-5ub-69.txt` feed from the same repository is not one of those four protocol endpoints and was left untouched.

Four additional sources passed the initial live-content, format, freshness, and existing-list checks. They were appended after all previously configured sources. No existing source was reordered, so the first valid occurrence of an endpoint-auth identity remains the winner.

## Added sources

| Source | Current payload observed | Last file commit observed (UTC) |
|---|---:|---|
| [Surfboard Proxy-sorter](https://raw.githubusercontent.com/Surfboardv2ray/Proxy-sorter/main/submerge/converted.txt) | 3,488 decoded links: 2,870 VLESS and 618 VMess | 2026-12-23 |
| [10ium VpnClashFaCollector](https://raw.githubusercontent.com/10ium/VpnClashFaCollector/main/sub/all/mixed.txt) | 2,596 non-empty lines; 2,589 recognized links across VLESS, VMess, Trojan, Shadowsocks and Hysteria2 | 2026-12-23 |
| [amirkma/proxykma](https://raw.githubusercontent.com/amirkma/proxykma/main/mix.txt) | 302 non-empty lines, including 300 Shadowsocks links | 2026-12-23 |
| [ts-sf/fly](https://raw.githubusercontent.com/ts-sf/fly/main/v2) | 201 decoded VMess links | 2026-12-23 |

These counts describe the retrieved source payloads, not collector-accepted nodes or unique winners. The next production run's per-source parsed/unique/corroborated report remains the evidence for long-term retention.

## Candidate sources already represented in the active list

These were not added a second time:

- `ALIILAPRO/v2rayNG-Config/sub.txt`
- `SoliSpirit/v2ray-configs/all_configs.txt` and its protocol splits
- `Pawdroid/Free-servers` subscription paths
- `Mahdi0024/ProxyCollector/sub/proxies.txt`
- `MahanKenway/Freedom-V2Ray/configs/mix.txt`
- Multiple `MatinGhanbari/v2ray-configs` subscription paths, including the filtered protocol feeds
- `thirtysixpw/v2ray-reaper/normal/mix`; it contained the same observed per-protocol counts as the four split candidates (7,997 VMess, 462 VLESS, 1 Trojan and 201 Shadowsocks), so adding the split paths would duplicate the same repository output
- Existing sources from Pawdroid, Mahdiblind aggregators, ermaozi, peasoft, NiREvil, Surfboard TGParse and Barabama were retained rather than duplicated

## Rejected or deferred candidates

| Candidate | Observation | Decision |
|---|---|---|
| Soroush Mirzaei `protocols/*` and `channels/protocols/*` paths | The tested paths returned HTTP 404 | Do not add |
| V2RAYCONFIGSPOOL `V2RAY_SUB.txt` | HTTP 404 | Do not add |
| Epodonios `All_Configs_Sub.txt` and listed split-protocol paths | Tested paths returned HTTP 404 | Do not add |
| hkpc and v2clash `All_Configs_Sub.txt` paths | HTTP 404 | Do not add |
| Kwinshadow split protocol feeds | Available, but last file commits were 2026-03-14 and the four feeds contained only 84 lines combined | Exclude as stale/low-yield |
| Dream4network protocol feeds | Decoded samples contained loopback `127.0.0.1:1080` placeholder endpoints | Do not add |
| MrPooyaX `Shenzo.txt` | Last file commit observed in 2023 | Exclude as stale |
| yebekhe `vpn-fail/sub-link` | Last file commit observed in 2025 | Exclude as stale |
| Barry-far split feeds | GitHub retrieval was blocked with HTTP 403, so content and freshness could not be established | Defer pending runner-side validation |
| Several Barabama sibling YAML paths | The tested paths were mostly 404; the repository already has a configured `nodes/merged.txt` feed | Keep existing feed; do not add siblings |
| Small feeds such as gslege VLESS and Surfboard TGParse `python/hy2` | Only 20 and 1 proxy link respectively in the fetched payloads | Not worth a new source slot in this pass |

The long candidate collection also includes historical dated snapshots, README/PAC/rules/documentation files, non-subscription website URLs, and literal `...` path placeholders. Those were not treated as production source URLs.

## Preserved source policy

- Normalized endpoint + remote port + secure authentication material remains the node identity.
- First valid source-list occurrence wins; later sources can corroborate but cannot replace the winning link or provenance.
- The four additions are at the end of the list and cannot displace existing winners.
- Existing verification thresholds and output-selection rules are unchanged.
- Source-health classifications remain advisory; no automatic removal or reordering is introduced.

The active inventory after this review is **776 URLs**: one configured stale source removed and four new sources appended.
