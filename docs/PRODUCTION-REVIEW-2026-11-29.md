# Production collection review — 29 November 2026

**Run:** [Collect Proxies #1200](https://github.com/rtwo2/FastNodes/actions/runs/46203029991)  
**Commit:** [`d2b0caa13d8a64d82c395e5d9e78c08d49d73163`](https://github.com/rtwo2/FastNodes/commit/d2b0caa13d8a64d82c395e5d9e78c08d49d73163)  
**Related change:** [PR #102 — canonical host+port deduplication](https://github.com/rtwo2/FastNodes/pull/102)  
**Result:** Failed at the output-health regression gate; no output publication occurred.

## Executive finding

The collector completed in 24 minutes 49 seconds. The failure occurred after output generation, when `check_collection_health.py` compared the new host+port catalogue with the previous snapshot produced under the older profile-specific identity model.

- Previous `everything.txt`: **242,297** entries.
- Run #1200 `everything.txt`: **107,254** entries.
- Retention: **44.27%**.
- Existing same-policy floor: **65%**, requiring at least **157,494** entries.
- Run #1200 remained above the absolute 10,000-entry floor, but the prior comparison did not know that the identity policy had changed.

This was a migration-handling gap in the output-health gate, not a build, parser, DNS-canary, TLS, Xray, or output-serialization crash. The ordinary 65% floor remains useful after the new baseline has been published. The follow-up records the identity-policy version with the `outputs` snapshot and uses a migration-only 35% floor until a validated snapshot under the new policy is published.

## Collection and deduplication

| Metric | Run #1200 |
|---|---:|
| Configured source URLs | 1,206 |
| Sources yielding parsed configurations | 1,204 |
| Extracted proxy-like lines | 2,694,042 |
| Parsed configurations before global host+port deduplication | 2,505,915 |
| Lower-priority duplicate host+port candidates discarded | 2,295,195 |
| Unique host+port candidates after parser-level validation | 189,502 |
| Candidates after DNS, address-safety and TCP dead-node filters | 109,242 |
| Final-output Cloudflare/WARP converted entries removed | 1,988 |
| Final master catalogue generated | **107,254** |

The 2,295,195 count represents lower-priority same-host+port duplicates discarded during parsing. Different protocols, passwords, UUIDs, SNI, transports, paths and WireGuard keys no longer create multiple public entries for the same canonical host+port. The retained entry is the first valid candidate in workflow source-list order and source-line order.

The 107,254 final count is not explained by deduplication alone: downstream DNS and address-safety checks, TCP refusal filtering, and the final Cloudflare/WARP guard also reduce the candidate population. The run log reports 23,639 nodes removed for confirmed NXDOMAIN hosts, 39,005 Cloudflare exclusions, 135 private/bogon/blacklisted targets, 17,481 nodes removed after all resolved addresses refused TCP, and 1,988 additional converted entries rejected at the final-output boundary. These are stage-local counts; do not sum them as though they are necessarily disjoint.

## Generated feeds and verification evidence

| Feed / metric | Run #1200 | Previous snapshot |
|---|---:|---:|
| `everything.txt` | 107,254 | 242,297 |
| `stable.txt` | 0 | 167,077 |
| `curated.txt` | 3,555 | 47,146 |
| `verified.txt` (current full Xray round-trip) | 577 | 1,061 |
| `verified_tls.txt` (current TLS handshake) | 16,905 | 57,716 |
| `ipv4_only.txt` | 105,483 | 239,210 |
| `ipv6_only.txt` | 1,508 | 4,507 |
| `top_ipv6.txt` | 513 | 981 |
| `top.txt` | 1,000 | 1,000 |
| WireGuard exports | 46 parsed / 46 emitted | — |

The first run under host+port history keys correctly reported **zero stable nodes**: ambiguous historical profile hashes were not guessed into new endpoint identities. New representatives must accumulate three consecutive appearances before becoming stable. Because `curated.txt` accepts trusted-source candidates or stable-plus-TLS-qualified candidates, the absence of a rebuilt stable population also sharply reduced that feed. This is an expected transition effect, but it remains a quality warning to inspect over the next few runs.

The run's ranking evidence report covered 107,254 candidates: 577 full-roundtrip passed, 16,328 partial-connectivity passed, 41,530 not tested, and 48,819 tested failed. TLS probing reported 17,350 successful handshakes from 67,549 attempted endpoints; after final safety filtering, 16,905 nodes were emitted in `verified_tls.txt`. Xray completed 578 full round-trips across preferred and alternate address attempts; the final public `verified.txt` contained 577 after output-boundary filtering.

## Source-health observations

- **1,204 / 1,206** sources yielded parsed configurations (99.8%).
- One top-level fetch failed after retries: `https://free-sub.indevs.in/star`.
- One configured source returned an empty body: `https://raw.githubusercontent.com/kort0881/vpn-checker-backend/main/checked/RU_Best/ru_white_part3.txt`.
- One nested provider fetch failed with HTTP 404: `https://raw.githubusercontent.com/Delta-Kronecker/V2ray-Config/main/config/reality/reality.yaml`, reached from the Kobabi provider index.
- 698 parsed sources contributed no first-winner host+port identities this run. With 1,206 feeds and substantial overlap, this is a review signal, not grounds for automatic removal.
- The largest upstream repository group contributed 34.9% of attributed unique host+port entries; the top three groups combined contributed 60.2%. Review this concentration across multiple runs before changing the source list.

The original source-health summary used stale labels referring to “exact configurations before DNS/IP alias collapse.” That description was incorrect after PR #102 moved host+port deduplication into the parser. The follow-up updates the report so `unique` means first-winner canonical host+port contributions before downstream network-safety and publication filters.

## Network and second-vantage observations

The DNS resolver health canaries passed **5/5**. TLS, Xray and Cloudflare-edge checks are promotion-only evidence and do not drop nodes.

The Cloudflare edge pool sampled 750 candidates; 2 were TLS-verified from the Cloudflare vantage. The other 748 had no confirmed TCP connection: 382 were classified as blocked-address, 358 timed out, and 8 returned other errors. This describes reachability from that specific vantage, not proof that those nodes are unusable from subscriber networks. It is not a reason to loosen SNI confirmation or turn edge failures into destructive filters.

## Why publication did not happen

The failed step was **Check collection regression and output-size ceilings**. Since it returned exit code 1:

- generated-subscription validation was skipped;
- the independent final Cloudflare/WARP audit was skipped;
- publication to the `outputs` branch was skipped;
- the previous public output snapshot remained intact.

The run completed generation of 476 output files (145.61 MiB total) and produced source-health, verification-status and output-health diagnostics as a workflow artifact.

## Follow-up safeguards

1. Persist `state/endpoint-identity-version.txt` on the `outputs` branch so a baseline is compared under the identity policy that actually produced it.
2. Use a migration-only 35% Everything retention floor when the persisted identity-policy version changes. Keep the 10,000-line absolute floor, top-feed minimum, and 90 MiB per-file ceiling active.
3. Publish the new marker only as part of a fully validated output snapshot. A failed migration run must not consume the allowance.
4. Resume the normal 65% retention floor automatically after the first successful publication under `canonical-host-port-v1`.
5. Recheck stable/curated recovery, provider concentration, source failures and edge-vantage results over subsequent same-policy collections. Do not remove sources or weaken verification rules based on this single run.

This report is a dated record of the first production run after PR #102, not a promise that later collections will have the same counts.
