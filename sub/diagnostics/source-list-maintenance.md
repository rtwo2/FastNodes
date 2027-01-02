# Source-list maintenance audit

- Configured source URLs: **526**
- Identity policy: **endpoint-auth-v1**
- History status: **ready**
- Snapshots available: **14**
- Complete rolling window checked: **14 snapshots**
- Full-history zero-value candidates: **5**
- Sources without a complete, valid observation window: **2**

The full compatible rolling window was evaluated successfully.

## Recurring source-health signals

These full-window categories are separate from the zero-winner retirement candidates. Fetch failures and empty bodies are availability signals; unparsed/rejected content needs parser review; provider failures need nested-feed review. No category is removed automatically.

- Recurring fetch failures: **1**
  - https://raw.githubusercontent.com/SoliSpirit/SolVPN/main/Countrys/Germany.txt — 14/14 snapshots; latest=fetch-failed; first-winner=0; corroborated=0.
- Persistent empty bodies: **0**
- Recurring fetched-but-unparsed content: **0**
- Recurring extracted-but-rejected content: **0**
- Recurring nested-provider failures: **0**
- Sources with independent corroboration: **514**
  - https://raw.githubusercontent.com/pie-with-jam/5ubscrpt10n-Reborn/main/protocols/tr.txt — 14/14 snapshots; latest=healthy; first-winner=371484; corroborated=88963.
  - https://raw.githubusercontent.com/noctiro/getproxy/master/file/all.txt — 14/14 snapshots; latest=healthy; first-winner=245742; corroborated=50.
  - https://raw.githubusercontent.com/Leon406/SubCrawler/master/sub/share/vless — 14/14 snapshots; latest=healthy; first-winner=220477; corroborated=82406.
  - https://raw.githubusercontent.com/MADEVAL/free-proxy-list/main/mix.txt — 14/14 snapshots; latest=healthy; first-winner=144670; corroborated=155194.
  - https://raw.githubusercontent.com/pie-with-jam/5ubscrpt10n-Reborn/main/protocols/ss.txt — 14/14 snapshots; latest=healthy; first-winner=105232; corroborated=105948.
  - https://raw.githubusercontent.com/LalatinaHub/Mineral/refs/heads/master/result/nodes — 14/14 snapshots; latest=healthy; first-winner=81247; corroborated=169443.
  - https://raw.githubusercontent.com/AmirrezaFarnamTaheri/HUNTX/main/outputs_dev/proxies_chunk_0010.txt — 14/14 snapshots; latest=healthy; first-winner=63488; corroborated=20750.
  - https://raw.githubusercontent.com/ovmvo/FreeSub/main/sub/raw/02.yaml — 14/14 snapshots; latest=healthy; first-winner=72704; corroborated=63460.
  - https://github.com/nikita29a/FreeProxyList/raw/refs/heads/main/mirror/20.txt — 14/14 snapshots; latest=healthy; first-winner=40499; corroborated=102609.
  - https://raw.githubusercontent.com/AmirrezaFarnamTaheri/HUNTX/main/outputs_dev/proxies_chunk_0004.txt — 14/14 snapshots; latest=healthy; first-winner=56819; corroborated=35679.

**Operational contract:** this report is advisory. A newly matured candidate never blocks a production collection and is never removed or reordered automatically. Review the full source history and upstream-group coverage before changing the source list.

## Review candidates

| Feed | Window | Fetch success | Parse success | Avg. parsed | Avg. advertised unique | Winner total | Corroboration total |
|---|---:|---:|---:|---:|---:|---:|---:|
| https://raw.githubusercontent.com/R3ZARAHIMI/tg-v2ray-configs-every2h/main/Config_no_cf.txt | 14/14 | 14/14 | 14/14 | 1,002.64 | 985.79 | 0 | 0 |
| https://raw.githubusercontent.com/itsyebekhe/PSG/main/lite/subscriptions/meta/mix | 14/14 | 14/14 | 14/14 | 131.14 | 121.14 | 0 | 0 |
| https://raw.githubusercontent.com/whoahaow/rjsxrd/main/githubmirror/bypass/bypass-6.txt | 14/14 | 14/14 | 14/14 | 291.93 | 261.86 | 0 | 0 |
| https://raw.githubusercontent.com/R3ZARAHIMI/tg-v2ray-configs-every2h/main/regions/conf-UK.txt | 14/14 | 14/14 | 14/14 | 39.50 | 39.50 | 0 | 0 |
| https://raw.githubusercontent.com/pie-with-jam/PulseProxy/main/githubmirror/6.txt | 14/14 | 14/14 | 14/14 | 127.57 | 111.36 | 0 | 0 |

Statuses observed: healthy.

## Exact review criteria

A candidate must be present in every snapshot of the compatible rolling window, have valid non-negative metrics in every observation, advertise at least one endpoint-auth profile over the window, and have exactly zero first-winner and independent source-group corroboration totals.

Latest-run labels such as overlap-only or healthy are descriptive only; they do not determine eligibility. Missing or malformed metrics never count as zero.
