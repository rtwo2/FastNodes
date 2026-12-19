# Source redundancy and IPv6 follow-up — 19 December 2026

## Evidence window and correct redundancy definition

This follow-up uses the complete 14-snapshot
`source-health-trends.csv` restored from the outputs branch after production
collection **#1474**. The report covered all 1,182 configured feeds and was
captured at approximately 17:13 UTC on 19 December 2026.

The source-health trend field `classification` is a **latest-run status**, not
a historical verdict. A feed can be labelled `overlap-only` in the latest run
while still having supplied corroborating profiles in earlier runs. This
follow-up therefore does not use that label to decide removals.

A source is eligible for redundancy removal only when all of these hold:

1. It has at least 14 snapshots.
2. It advertised at least one profile in the observed history.
3. Its average first-winner contribution (`average_unique`) is exactly zero.
4. Its average independent cross-source-group corroboration
   (`average_corroborated`) is exactly zero.

This requires evidence that a feed returned usable profiles but never won an
endpoint-auth identity and never added independent corroboration during the
full history window.

## Source inventory change

| Measure | Result |
|---|---:|
| Source URLs before initial cleanup | 1,182 |
| Full-history zero-value feeds retired in the initial #1474 review | 363 |
| Additional zero-value feed retired after refreshed #1476 history | 1 |
| Additional zero-value feed retired after refreshed #1479 history | 1 |
| Total zero-value feeds retired after the #1479 follow-up | **365** |
| Retained source URLs after the #1479 follow-up | **817** |
| Additional feeds retired after the #1485 14-snapshot follow-up | **6** |
| Current cumulative full-history zero-value retirements | **371** |
| Current retained source URLs | **811** |
| Bytes fetched by the original 363 feeds in #1474 | 102,072,361 (97.34 MiB) |
| Profiles parsed by those feeds in #1474 | 283,076 |

The original 363 retired feeds span 41 upstream repository/host groups. Every
one of those groups retains at least one other source with positive historical
first-winner or corroboration value. The source order of all retained URLs is
unchanged.

### Rolling-history follow-up after production run #1476

The next successful production collection refreshed the rolling history and
identified one additional configured feed that met the same strict removal
criteria:

https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/heavy/configs.txt

It had 14 successful fetches and 14 successful parses across the 14 snapshots,
with advertised profiles in every snapshot. Despite that healthy fetch/parse
status, its average first-winner contribution and average independent
cross-source-group corroboration were both exactly zero. Its latest-run
classification was overlap-only; that label was not used by itself to make
the decision. The full-window metrics are the reason it was removed.

Removing this single feed brings the current inventory to **818 URLs** and the
cumulative zero-value retirement count to **364**. Every other configured URL
keeps its existing relative position.

### Rolling-history follow-up after production run #1479

Production run [#1479](https://github.com/rtwo2/FastNodes/actions/runs/50528316826)
completed successfully on the PR #154 code and refreshed the rolling 14-snapshot
source-health history. The next manual production dispatch, #1480, stopped at
the source-list guard because one further configured feed met the same strict
full-history removal criteria:

`https://raw.githubusercontent.com/cbusifabcap/daily_free_vpn/main/sub/sub.yml`

The feed fetched and parsed successfully in **14/14 snapshots** and advertised
profiles in all 14. However, its history showed an average of **2,122.14
advertised unique profiles** per snapshot but exactly **0 average first-winner
contributions** and **0 average independent cross-source-group
corroborations**. The latest classification was overlap-only; that label was
not used alone to decide removal. The complete history window met all four
criteria.

The cleanup is limited to this one file path. Three other configured feeds
from the same upstream repository remain because their history has positive
value: `Z.txt` averages 1.71 first-winner and 2,214.86 corroborated profiles;
`sub/URI.yml` averages 12.0 corroborations; and `sub/ClashMeta.yml` averages
16.29 first-winner and 80.29 corroborated profiles. This preserves useful
coverage from the provider rather than removing the repository wholesale.

Removing this exact path brings the active inventory to **817 URLs** and the
cumulative full-history zero-value retirement count to **365**. The other
817 configured URLs retain their exact relative order.

Importantly, **33 feeds labelled `overlap-only` in the latest report had
positive historical corroboration**. They are retained. The three
TelegaVPN formats with intermittent fetch failures also remain because they
have measurable historical corroboration:

| TelegaVPN feed | Fetch failures across 14 snapshots | Average corroborations per snapshot |
|---|---:|---:|
| `sub/v2raytun/all.txt` | 9 | 5.14 |
| `sub/base64/all.txt` | 6 | 1.43 |
| `sub/singbox/all.json` | 7 | 1.64 |
| `sub/base64/vless.txt` | 3 | 42.57 |

The Au1rxx Germany-only feed is among the 363 removed feeds: it averaged only
2.79 parsed profiles per snapshot, had zero first-winner and corroboration
value, and failed to fetch in two snapshots.

### Winner-order preservation

All 365 zero-value paths identified by the initial audit and two rolling-history
follow-ups are removed from the static `Sources:` list. Every retained URL
preserves its exact previous relative position; the list is not re-ranked.
Thus source priority remains the deterministic first-winner rule across
collection, category selection, subscription output and source attribution.

The production source-list maintenance audit evaluates the persisted
rolling history, but it does not gate collection. The blocking source-list
validator checks structure and duplicate raw-file aliases only. This preserves
strict evidence standards without turning a newly matured maintenance candidate
into a production outage.

## IPv6 Xray verification

The three latest completed runs show:

| Measure | #1472 | #1473 | #1474 |
|---|---:|---:|---:|
| Additional unique IPv6 hosts selected | 500 | 500 | 500 |
| IPv6 address attempts | 531 | 531 | 532 |
| Full Xray round-trip successes over IPv6 | 7 | 6 | 3 |
| IPv6 lane time used | 60 sec | 61 sec | 60 sec |
| Targets not started due to the IPv6 time budget | 0 | 0 | 0 |

The existing 500-host lane uses about one minute of its four-minute budget.
The PR expands it to **1,000 additional unique hosts** and a separate
**six-minute ceiling**. Each hostname still contributes at most one
additional profile to the lane, every attempt remains pinned to a native
IPv6 address, and promotion still requires a full Xray proxy round-trip.
DNS AAAA, TCP reachability, TLS handshake, and partial evidence never count
as a pass.

A regression test exercises the 1,000-host hard cap, native-IPv6 target
pinning, and one-profile-per-host limit.

## Deliberately unchanged

- Normalized server/IP + remote port + secure authentication material identity.
- Source-order first-winner selection for duplicate endpoint-auth profiles.
- WireGuard parsing, with node identity determined only by endpoint + remote port + authentication keys.
- Current-run full-Xray-only `verified.txt` and `top.txt` requirements.
- Top and IPv6 diversity caps.
- The existing Cloudflare edge Worker and collection scheduler.
- The immutable Telegram snapshot queue and semantic delivery ledger.


## Operational failure correction — 20 December 2026

After successful production run #1481 added the 14th compatible observation for
the Surfboardv2ray TGParse configtg.txt feed, production runs #1482, #1483 and
#1484 all stopped in the pre-collection source-list validation step. The feed
had parsed in 14/14 snapshots, averaged 3,786.29 advertised unique profiles,
and had zero first-winner and cross-source-group corroboration totals.

The triggering design error was in the earlier PR #151 implementation: it
attached a zero-candidate maximum of zero to the preflight validator. Since the
history is refreshed only after collection, a source could become eligible at
the end of one successful run and then block the next run. Repeating the run
could not repair the state; it repeated the same deterministic validation
failure. PR #155 removed the previous candidate but did not change that gate.

The correction separates responsibilities:

- scripts/check_source_list.py remains blocking for malformed source entries
  and duplicate raw-file aliases.
- scripts/audit_source_list.py reports full-window candidates without failing
  collection, removing feeds or changing priority.
- The audit runs both before collection and after the current source-health
  snapshot is recorded, so a candidate that matures during a run appears in
  that same run's report.
- Candidate analysis reads exact persisted JSON counts, requires the source in
  every compatible snapshot, validates all metrics, checks unique snapshot
  identities and the endpoint-auth-v1 policy, and never treats missing data as
  zero.
- The trend tracker now rejects malformed/missing numeric source-health values
  rather than silently substituting zero. Tracker and audit failures are warning-only
  for production publication, and invalid/unrecorded metrics do not inform maintenance
  decisions. Stable GitHub workflow-run IDs make snapshot recording idempotent across
  reruns, replacing the earlier attempt's observation rather than counting it again.

At the time of this operational correction, no source was removed and no source
was reordered. The then-current inventory was 817 URLs; endpoint-auth identity,
first-source-wins behavior, WireGuard handling, full-Xray Top/Verified requirements
and the Telegram process remained unchanged.

### Full-history cleanup after production run #1485 (20 December 2026)

The successful [production run #1485](https://github.com/rtwo2/FastNodes/actions/runs/50542157731)
recorded a complete 14-snapshot window and reported six further zero-value
candidates. Each had advertised profiles and valid observations in all 14
snapshots, but exactly zero first-winner contributions and zero independent
cross-source-group corroborations:

| Removed URL | Average advertised unique | Average parsed | Winner total | Corroboration total |
|---|---:|---:|---:|---:|
| `Surfboardv2ray/TGParse/main/configtg.txt` | 3,794.00 | 8,004.50 | 0 | 0 |
| `ShatakVPN/ConfigForge-V2Ray/configs/il/all.txt` | 977.57 | 1,340.57 | 0 | 0 |
| `ShatakVPN/ConfigForge-V2Ray/configs/bg/all.txt` | 976.57 | 1,340.57 | 0 | 0 |
| `ShatakVPN/ConfigForge-V2Ray/configs/pt/all.txt` | 976.71 | 1,340.57 | 0 | 0 |
| `ShatakVPN/ConfigForge-V2Ray/configs/br/all.txt` | 976.71 | 1,340.57 | 0 | 0 |
| `ShatakVPN/ConfigForge-V2Ray/configs/kz/all.txt` | 976.71 | 1,340.57 | 0 | 0 |

These are individual path removals. Other Surfboardv2ray/TGParse feeds and
ShatakVPN feeds with positive winner/corroboration history remain active. In
particular, the retained TGParse `splitted/mixed` feed averaged 3 first-winner
and 3,791 independent corroborations per snapshot; other retained TGParse
exports also corroborated nodes. ShatakVPN `configs/all.txt`, `configs/ir/all.txt`,
`configs/cn/all.txt`, `configs/ae/all.txt`, and `configs/kr/all.txt` have
positive historical first-winner or corroboration value.

The six URLs were deleted without replacement or reordering. The current
inventory is **811 URLs**, and cumulative full-history zero-value retirements
are **371** from the original 1,182-source inventory. All 811 retained URLs
preserve their exact previous relative order. The normalized endpoint-auth
identity, first-source-winner policy, WireGuard handling, Top/Verified evidence
thresholds and Telegram delivery behavior are unchanged.