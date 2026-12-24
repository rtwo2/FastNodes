# Source review — 24 December 2026

## Executive result

The user-submitted [mehdirzfx/v2ray-sub](https://github.com/mehdirzfx/v2ray-sub)
repository is a useful discovery index, but not proof that its links are
currently usable proxy endpoints.

- Its README contains **812 unique subscription URLs** and states that it was
  last updated on **23 December 2026**.
- The latest repository cleanup commit is dated 23 December 2026.
- Parsing the link list identified **103 GitHub repository families**;
  **100 are already represented** by one or more FastNodes sources. This is
  repository-level overlap, not a claim that all 812 exact URLs are configured.
- Of the index's links, 346 were exact matches for existing source URLs and
  10 more were normalized aliases. The remaining links are not automatically
  valuable: many are sibling exports, snapshots, mirrors or alternate formats
  from repositories already represented.
- The index's checker tests HTTP responses and looks for configuration-like
  content. It does not test the reachability of each embedded proxy or a full
  Xray connection.

The source list before this combined PR had 773 URLs. The proposal removes one
configured stale sevcator protocol path and appends nine reviewed feeds,
leaving **781 URLs**. Every existing source retains its previous relative
position.

## Added sources

### Previously reviewed feeds carried forward

| Feed | Observed content |
|---|---:|
| `MhdiTaheri/V2rayCollector/sub/vless` | 464 VLESS links (plus two repeated Trojan lines) |
| `MhdiTaheri/V2rayCollector/sub/vmess` | 212 VMess links (plus two repeated Trojan lines) |
| `MhdiTaheri/V2rayCollector/sub/trojan` | 29 Trojan links |
| `MhdiTaheri/V2rayCollector/sub/ss` | 979 Shadowsocks links (plus two repeated Trojan lines) |
| `mosapase/v2ray-sub/sub.txt` | 150 mixed links after base64 decoding |
| `ts-sf/fly/v2` | 201 VMess links after base64 decoding |
| `Surfboardv2ray/Proxy-sorter/submerge/converted.txt` | 3,488 decoded links: 2,870 VLESS and 618 VMess |
| `10ium/VpnClashFaCollector/sub/all/mixed.txt` | 2,596 non-empty lines; 2,589 recognized proxy links across VLESS, VMess, Trojan, Shadowsocks and Hysteria2 |
| `amirkma/proxykma/mix.txt` | 302 non-empty lines, including 300 Shadowsocks links |

The MhdiTaheri, mosapase, ts-sf, Surfboard, 10ium and amirkma feeds were
updated on 23 December 2026. Counts above describe the retrieved payloads,
not unique FastNodes winners or full-Xray successes.

### FreeProxyList mirrors already represented

The active inventory already contains 15 FreeProxyList mirrors, including
mirrors 3, 12 and 14. Their configured URLs use GitHub's `/raw/refs/heads/main/`
form; the candidate list used equivalent `raw.githubusercontent.com` URLs. The
source-list validator canonicalizes these forms and correctly rejects duplicate
aliases. The three selected existing mirrors each had a 23 December 2026 file
commit and returned multi-protocol payloads:

| Feed | Retrieved content | Approximate endpoint/auth keys |
|---|---:|---:|
| [mirror/3.txt](https://raw.githubusercontent.com/nikita29a/FreeProxyList/main/mirror/3.txt) | 10,114 URI occurrences | 6,260 |
| [mirror/12.txt](https://raw.githubusercontent.com/nikita29a/FreeProxyList/main/mirror/12.txt) | 16,955 URI occurrences | 11,499 |
| [mirror/14.txt](https://raw.githubusercontent.com/nikita29a/FreeProxyList/main/mirror/14.txt) | 18,709 URI occurrences | 16,767 |

A structural comparison using normalized endpoint and authentication material
estimated about 4,843, 7,804 and 14,236 candidate identities in mirrors 3, 12
and 14 respectively that were not in mirror20; their combined set contained
about 25,407 candidate identities not found in mirror20. These are exploratory
URI-level estimates, not production metrics. No new FreeProxyList URLs were
added because all three selected paths were already configured. The collector's
own run diagnostics and verification pipeline remain authoritative.

### Why the other mirrors were not imported

File commit dates varied substantially. Examples: mirror2 (14 July 2026),
mirror5 (26 February 2026), mirrors7/8/17/19 (17 August 2026), mirror13
(14 March 2026), mirror23 (1 February 2026), and mirror24 (8 July 2026).
Several recent shards were small (for example mirror9 had 206 VLESS lines,
mirror11 had 591 mixed lines, mirror15 had 5 links, and mirror26 had 47).
Mirror10's observed endpoint/auth identity set was contained in mirror12's
set, so it was not added as a duplicate. Mirror20 remains configured.

## Sources deliberately not re-added

The full 14-snapshot FastNodes source-health history is stronger evidence than
a new upstream timestamp alone.

- `pie-with-jam/5ubscrpt10n-Reborn/mini/m1n1-5ub-3.txt` had 14/14 fetched
  and parsed snapshots, an average of 3,774 advertised unique identities, but
  zero first-winner contributions and zero independent corroborations.
- `pie-with-jam/5ubscrpt10n-Reborn/mini/m1n1-5ub-4.txt` was previously
  retired under the same full-history zero-value rule.
- `0xRadikal/Free-v2ray-Configs/main/all/configs.txt` was also retired after
  14 snapshots with zero first-winner contribution and zero corroboration.
  It is not re-added just because it has a new 23 December commit.
- The `mehdirzfx` list's `F0rc3Run/F0rc3Run/Best-Results/proxies.txt`
  had a current hard-empty health verdict.
- `bamdad23/JavidnamanIran/WS+Hysteria2` is a sing-box client profile, not a
  normal share-link list, and its last file commit observed was 13 June 2025.
- The Reborn `protocols/vl.txt`, `protocols/vm.txt` and `protocols/ss.txt`
  responses exceeded 70 MB (about 70.7 MB for the attempted responses), above
  the default 64 MiB per-source response limit. They were not promoted with
  speculative exceptions to the response ceiling.
- The malformed mirror path `mirror/10.txtt` in the additional list is a
  typo; the correct repository path is `mirror/10.txt`.

The extra list also contained API-key pages, application releases, general
websites, documentation, paste links and individual proxy URIs. Those are not
subscription source feeds and were not added.

## Preserved FastNodes contracts

- Node identity remains normalized endpoint host/IP + remote port +
  authentication material.
- First valid source-list occurrence wins. New sources are appended after all
  existing priorities; they cannot displace an existing winner.
- Later sources may corroborate an exact endpoint/auth identity without
  replacing the winning link or provenance.
- Current-run full-Xray round-trip requirements for verified/top output,
  IPv6 evidence requirements and Telegram delivery identity are unchanged.
- Source-health history is advisory; no automatic removal or reordering is
  introduced.

The production run after merging is the proof point: compare each new source's
parsed, advertised-unique, first-winner and corroboration metrics, then use
full-Xray success as the quality signal.
