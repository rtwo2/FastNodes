# Source-list maintenance audit

- Configured source URLs: **530**
- Identity policy: **endpoint-auth-v1**
- History status: **ready**
- Snapshots available: **14**
- Complete rolling window checked: **14 snapshots**
- Full-history zero-value candidates: **5**
- Sources without a complete, valid observation window: **2**

The full compatible rolling window was evaluated successfully.

## Recurring source-health signals

These full-window categories are separate from the zero-winner retirement candidates. Fetch failures and empty bodies are availability signals; unparsed/rejected content needs parser review; provider failures need nested-feed review. No category is removed automatically.

- Recurring fetch failures: **0**
- Persistent empty bodies: **1**
  - https://raw.githubusercontent.com/kort0881/vpn-checker-backend/main/checked/RU_Best/ru_white_part3.txt — 14/14 snapshots; latest=empty-body; first-winner=0; corroborated=0.
- Recurring fetched-but-unparsed content: **2**
  - https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/ss.txt — 12/14 snapshots; latest=healthy; first-winner=0; corroborated=580.
  - https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/trojan.txt — 13/14 snapshots; latest=healthy; first-winner=0; corroborated=187.
- Recurring extracted-but-rejected content: **0**
- Recurring nested-provider failures: **0**
- Sources with independent corroboration: **519**
  - https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/all.txt — 13/14 snapshots; latest=healthy; first-winner=837210; corroborated=83268.
  - https://raw.githubusercontent.com/noctiro/getproxy/master/file/all.txt — 13/14 snapshots; latest=healthy; first-winner=226966; corroborated=65.
  - https://raw.githubusercontent.com/Leon406/SubCrawler/master/sub/share/vless — 14/14 snapshots; latest=healthy; first-winner=219140; corroborated=77215.
  - https://github.com/nikita29a/FreeProxyList/raw/refs/heads/main/mirror/20.txt — 14/14 snapshots; latest=healthy; first-winner=63816; corroborated=125436.
  - https://raw.githubusercontent.com/LalatinaHub/Mineral/refs/heads/master/result/nodes — 14/14 snapshots; latest=healthy; first-winner=72454; corroborated=171504.
  - https://raw.githubusercontent.com/rasool083/v2ray-sub/refs/heads/main/sub.txt — 13/14 snapshots; latest=healthy; first-winner=34874; corroborated=171063.
  - https://raw.githubusercontent.com/MADEVAL/free-proxy-list/main/mix.txt — 14/14 snapshots; latest=healthy; first-winner=148141; corroborated=143397.
  - https://raw.githubusercontent.com/pie-with-jam/5ubscrpt10n-Reborn/main/protocols/ss.txt — 14/14 snapshots; latest=healthy; first-winner=99955; corroborated=107512.
  - https://raw.githubusercontent.com/Ch4120N/Ch4120N-Proxy-List/master/proxies/all.txt — 14/14 snapshots; latest=healthy; first-winner=39196; corroborated=39933.
  - https://raw.githubusercontent.com/AmirrezaFarnamTaheri/HUNTX/main/outputs_dev/proxies_chunk_0010.txt — 14/14 snapshots; latest=healthy; first-winner=63330; corroborated=20908.

**Operational contract:** this report is advisory. A newly matured candidate never blocks a production collection and is never removed or reordered automatically. Review the full source history and upstream-group coverage before changing the source list.

## Review candidates

| Feed | Window | Fetch success | Parse success | Avg. parsed | Avg. advertised unique | Winner total | Corroboration total |
|---|---:|---:|---:|---:|---:|---:|---:|
| https://raw.githubusercontent.com/R3ZARAHIMI/tg-v2ray-configs-every2h/main/Config_no_cf.txt | 14/14 | 14/14 | 14/14 | 544.14 | 535.21 | 0 | 0 |
| https://raw.githubusercontent.com/R3ZARAHIMI/tg-v2ray-configs-every2h/main/Config_jo.json | 14/14 | 13/14 | 13/14 | 208.79 | 207.21 | 0 | 0 |
| https://raw.githubusercontent.com/R3ZARAHIMI/tg-v2ray-configs-every2h/main/regions/conf-UK.txt | 14/14 | 14/14 | 14/14 | 41.50 | 41.50 | 0 | 0 |
| https://raw.githubusercontent.com/whoahaow/rjsxrd/main/githubmirror/bypass/bypass-8.txt | 14/14 | 13/14 | 13/14 | 194.50 | 161.93 | 0 | 0 |
| https://github.com/nikita29a/FreeProxyList/raw/refs/heads/main/mirror/6.txt | 14/14 | 14/14 | 14/14 | 150.00 | 131.00 | 0 | 0 |

Statuses observed: fetch-failed, healthy.

## Exact review criteria

A candidate must be present in every snapshot of the compatible rolling window, have valid non-negative metrics in every observation, advertise at least one endpoint-auth profile over the window, and have exactly zero first-winner and independent source-group corroboration totals.

Latest-run labels such as overlap-only or healthy are descriptive only; they do not determine eligibility. Missing or malformed metrics never count as zero.
