<div align="center">

# FASTNODES
## Software & Operations Manual

**A complete guide to the collector, verification pipeline, subscriptions, ranking, and maintenance**

FastNodes release: **v1.1** · Reviewed 23 December 2026
Main baseline: `fdf1b80764a4ca17f843c7be0185526b1d0eed17`
Collector, edge Worker, and collection scheduler release markers are aligned to v1.1.
[Repository](https://github.com/rtwo2/FastNodes) · [Subscriptions](https://github.com/rtwo2/FastNodes/tree/outputs/sub) · [Collection Actions](https://github.com/rtwo2/FastNodes/actions/workflows/collect.yml)

</div>

---

> **Document status**  
> This manual describes the implemented endpoint-auth node identity, source-priority selection, endpoint-level safety checks, verification evidence, and production safeguards. The README remains the quick-start page; this manual is the deeper reference. When code or workflow behavior changes, update the corresponding section here in the same pull request.

## Document control

| Item | Value |
|---|---|
| Project | FastNodes |
| Repository | rtwo2/FastNodes |
| Document | Software & Operations Manual |
| FastNodes release | v1.1 |
| Published format | Markdown source |
| Last reviewed against source | 23 December 2026 |
| Main baseline | `fdf1b80764a4ca17f843c7be0185526b1d0eed17` |
| Runtime | .NET 10 |
| Primary automation | GitHub Actions |
| Generated-data branch | outputs |

This is a Markdown manual designed to be readable in GitHub and in common Markdown readers. It can also be exported or printed to PDF by a Markdown renderer without maintaining a separate, easily-out-of-date PDF copy.

## Contents

1. [Purpose and project scope](#1-purpose-and-project-scope)
2. [Quick start: using the subscriptions](#2-quick-start-using-the-subscriptions)
3. [Repository layout](#3-repository-layout)
4. [Generated subscription catalogue](#4-generated-subscription-catalogue)
5. [How a collection run works](#5-how-a-collection-run-works)
6. [Source management and ingestion](#6-source-management-and-ingestion)
7. [Supported protocols and input formats](#7-supported-protocols-and-input-formats)
8. [Parsing, normalization, and endpoint identity](#8-parsing-normalization-and-endpoint-identity)
9. [Network safety and filtering](#9-network-safety-and-filtering)
10. [Connectivity verification and evidence](#10-connectivity-verification-and-evidence)
11. [Ranking and diversity controls](#11-ranking-and-diversity-controls)
12. [History, stability, and verified snapshots](#12-history-stability-and-verified-snapshots)
13. [WireGuard exports](#13-wireguard-exports)
14. [Diagnostics and reports](#14-diagnostics-and-reports)
15. [GitHub Actions, configuration, and secrets](#15-github-actions-configuration-and-secrets)
16. [Cloudflare Worker deployment contract](#16-cloudflare-worker-deployment-contract)
17. [Development, testing, and contribution](#17-development-testing-and-contribution)
18. [Troubleshooting and failure recovery](#18-troubleshooting-and-failure-recovery)
19. [Security, privacy, and operational limitations](#19-security-privacy-and-operational-limitations)
20. [Licensing and generated-data terms](#20-licensing-and-generated-data-terms)
21. [Maintenance checklist and revision policy](#21-maintenance-checklist-and-revision-policy)
22. [Appendix A: key settings and limits](#appendix-a-key-settings-and-limits)
23. [Appendix B: output directory reference](#appendix-b-output-directory-reference)
24. [Appendix C: important source files](#appendix-c-important-source-files)

---

# 1. Purpose and project scope

FastNodes is an automated public proxy-configuration aggregator. It collects configuration links and provider feeds from a curated list of public sources, extracts supported proxy profiles, parses and normalizes them, removes invalid or unsafe candidates, gathers several kinds of connectivity evidence, selects representative configurations, and publishes categorized subscriptions.

The project is designed around four principles:

1. **Coverage:** gather useful configurations from many independent public sources and supported formats.
2. **Node identity:** publish one entry for each normalized server/IP + remote port + secure authentication identity. The first valid occurrence in configured source-list order wins. Protocol, transport, TLS/SNI, paths, flow, display metadata and client-local settings do not split a node. Endpoint-level DNS/TCP safety remains host/port based.
3. **Evidence honesty:** distinguish a complete proxy round-trip from a TCP connection, TLS handshake, source reputation, or historical presence.
4. **Safe publication:** validate generated files and run final safety checks before replacing the public output snapshot.

FastNodes is an aggregator and testing pipeline. It is not a VPN provider, does not own the listed servers, and does not guarantee that any configuration will work from a particular country, ISP, client, or device.

## 1.1 What FastNodes does

- Fetches HTTP and HTTPS source feeds.
- Expands supported nested Clash/Mihomo proxy-provider references.
- Extracts proxy links from text, Base64 subscriptions, JSON, YAML, and supported share formats.
- Parses supported protocols into structured profiles.
- Filters malformed entries, obvious placeholders, invalid credentials, reserved/private endpoints, blacklisted IPs, and detected Cloudflare/WARP endpoints.
- Resolves hostnames and classifies IPv4/IPv6 support.
- Uses TCP, TLS, Xray, and an optional independent Cloudflare edge vantage to gather different kinds of evidence.
- Maintains source contribution and profile history.
- Ranks and diversifies shortlist feeds.
- Creates global, protocol, country, continent, address-family, transport, outer-security, VLESS-encryption, combined-profile, and WireGuard outputs.
- Validates the generated tree before publication to the outputs branch.

## 1.2 What FastNodes does not do

- It does not operate, rent, own, or control the proxy servers.
- It does not promise anonymity, privacy, security, speed, uptime, or suitability for sensitive activity.
- It does not treat every reachable TCP port as a working proxy.
- It does not treat every successful TLS handshake as a working proxy tunnel.
- It does not claim that a server is safe because it appears in a public feed.
- It cannot guarantee that a remote test runner sees the same reachability as a subscriber.
- It cannot prove the behavior of an externally deployed Cloudflare Worker solely by testing the repository source code.

---

# 2. Quick start: using the subscriptions

No account or local build is required to consume the published feeds.

## 2.1 Recommended starting feeds

| Feed | Use it when… | Subscription URL |
|---|---|---|
| Top ranked | You want profiles that completed a full Xray proxy round-trip in the current run | [top.txt](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/top.txt) |
| Discovery shortlist | You want a wider candidate pool without current Xray success | [top_discovery.txt](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/top_discovery.txt) |
| Xray verified | You want profiles that completed the full Xray proxy round-trip in the latest run | [verified.txt](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/verified.txt) |
| Top IPv6 | You need IPv6-capable profiles with a current Xray round-trip pass | [top_ipv6.txt](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/top_ipv6.txt) |
| Everything | You want the broadest filtered catalogue | [everything.txt](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/everything.txt) |
| Stable | You prefer profiles repeatedly observed across collection runs | [stable.txt](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/stable.txt) |
| Curated | You want upstream-tested-source or stable-and-TLS evidence | [curated.txt](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/curated.txt) |

The raw URLs point to the outputs branch, not main. The generated subscription snapshot is intentionally separated from source code and tests.

## 2.2 Import procedure

The wording varies by application, but the normal process is:

1. Open a compatible V2Ray/Xray, sing-box, Clash/Mihomo, or WireGuard client.
2. Find the subscription, profile, or import-from-URL function.
3. Paste the raw URL for the feed you want.
4. Save the subscription and trigger an update.
5. Select a configuration that your application supports.

Some clients support only a subset of protocols. A mixed feed can therefore contain entries that a particular client cannot import or use.

## 2.3 Choosing a feed

- Start with **top.txt** for the higher-confidence current-run Xray shortlist.
- Use **verified.txt** for the complete current-run Xray success set. **top.txt** is its ranked subset; **top_discovery.txt** contains profiles without a current-run full Xray pass.
- Use **top_ipv6.txt** for Xray-verified IPv6 profiles, or **top_ipv6_discovery.txt** for the wider IPv6 pool.
- Use **everything.txt** for broad coverage, accepting that many entries have not passed a full proxy round-trip.
- Use protocol-specific files when your client has limited protocol support.
- Use individual WireGuard configuration files with a WireGuard-compatible application.

## 2.4 Importing a complete large feed

A feed may be split into several files when it exceeds the per-file size limit or category line limit.

For example, the complete Everything collection may include:

- everything.txt
- everything_part2.txt
- everything_part3.txt
- further numbered parts if needed

The base file is always part one. There is no _part1 file. Add every matching part as a separate subscription when you need the full dataset. Importing only the base file imports only the first part.

The subscription directory on the [outputs branch](https://github.com/rtwo2/FastNodes/tree/outputs/sub) is the authoritative list of currently published parts.

---

# 3. Repository layout

The main branch contains the source implementation, tests, scripts, documentation, and GitHub Actions workflows.

| Path | Responsibility |
|---|---|
| .github/workflows/collect.yml | Production collection schedule, source list, collector execution, validation, and outputs publication |
| .github/workflows/ci.yml | Pull-request build and test workflow |
| ProxyCollector/ | .NET collector application |
| ProxyCollector/Collector/ProxyCollector.cs | Collection orchestration, network filters, probe stages, and profile/history logic |
| ProxyCollector/Collector/ProxyCollector.Parsing.cs | Share-link parsing and endpoint/profile identity canonicalization |
| ProxyCollector/Collector/ProxyCollector.Outputs.cs | Ranking, output selection, serialization, validation-facing report generation, and WireGuard export logic |
| ProxyCollector/Configuration/CollectorConfig.cs | Reads and normalizes the source-list environment variable |
| ProxyCollector/Services/SourceFetcher.cs | Concurrent source and nested provider fetching |
| ProxyCollector/Services/SourceFetchBudget.cs | Weighted memory reservations for source retrieval |
| ProxyCollector/Services/SourceSpoolStore.cs | Disk-backed extracted-line storage |
| ProxyCollector/Services/HappyEyeballsConnector.cs | Address-family connection ordering/racing |
| ProxyCollector/Services/IPToCountryResolver.cs | DNS caching and GeoIP lookups |
| ProxyCollector/Services/XrayConnectivityProbe.cs | Xray integration-probe support |
| ProxyCollector.Tests/ | Parser, connection-profile deduplication, ranking, filtering, and regression assertions |
| ProxyCollector.IntegrationTests/ | Network and Xray integration tests |
| scripts/validate_outputs.py | Structural validation of generated subscriptions |
| scripts/check_collection_health.py | Output regression, retention, and file-size checks |
| scripts/audit_cloudflare_warp.py | Independent Cloudflare/WARP output audit |
| scripts/summarize_source_health.py | Per-source contribution and failure summary |
| scripts/track_source_health.py | Source health over time |
| scripts/summarize_ranking_calibration.py | Historical-score calibration analysis |
| cloudflare/fastnodes-worker.js | Versioned source for the optional second-vantage Worker |
| docs/EDGE-WORKER-CONTRACT.md | Request/response contract and deployment checks for the Worker |
| docs/IPV6-VERIFICATION-WARP.md | Free Cloudflare WARP route for full-Xray IPv6 verification |
| docs/REPOSITORY-OPERATIONS.md | Branch, publication, deduplication, and recovery notes |
| docs/FASTNODES-SOFTWARE-MANUAL.md | This detailed manual |
| README.md | Public project overview and quick-start page |
| DATA-TERMS.md | Terms for generated subscription outputs, subject to third-party rights |
| LICENSE | MIT license for the original source code and covered documentation |

## 3.1 Branch responsibilities

### main

The main branch is the source of truth for:

- Collector source code.
- Tests and scripts.
- GitHub Actions workflows.
- README and technical documentation.
- Source-list configuration.

Source code and documentation changes should be reviewed through pull requests.

### outputs

The outputs branch contains generated subscription files under sub/ and persistent collection state under state/. It is refreshed by the production collection workflow.

Public raw subscription URLs must point to outputs. The output publication mechanism intentionally replaces the generated snapshot history; this is not a general-purpose source-code branch.

The collection workflow restores the last published sub/ and state/ directories before a full collection. It validates the newly generated tree, then publishes using a force-with-lease comparison against the exact output-branch commit captured at the start of the run.

---

# 4. Generated subscription catalogue

All generated subscription data is rooted at:

https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/

## 4.1 Global and quality feeds

| File | Meaning |
|---|---|
| top.txt | Current-run full Xray round-trip successes only; ranked with IPv6 preference and diversity-aware backfill |
| top_ipv6.txt | Current-run full Xray passes from the IPv6-capable candidate pool |
| everything.txt | Broad filtered catalogue, one first-source-priority representative per endpoint-auth node |
| stable.txt | Selected representatives present in at least three consecutive collection runs |
| curated.txt | Profiles marked by the configured source-tested signal, or profiles that are both stable and TLS-verified |
| verified.txt | Current-run full Xray proxy round-trip successes only |
| verified_tls.txt | Current-run TLS handshake successes; not a full proxy verification claim |
| verified_last_good.txt | Sanitized historical Xray-success snapshot used when the current snapshot is too small to rotate safely |

### Important distinctions

**everything.txt is not an all-input dump.** It contains parsed and safety-filtered endpoint-auth nodes. The first configured source winner is kept. Entries with the same server/IP, remote port and secure authentication collapse even when protocol, transport, SNI, path, flow, labels or local client settings differ; different authentication material remains separate.

**verified.txt is current-run only.** An old success is never copied into this file merely because it worked in a previous run.

**verified_last_good.txt is historical fallback data.** Its filename is deliberately different so clients and readers do not mistake it for a current verification result.

**verified_tls.txt is weaker evidence than verified.txt.** A TLS handshake does not prove that proxy authentication, transport negotiation, routing, or tunneled HTTP traffic succeeds.

## 4.2 Address-family feeds

| File | Meaning |
|---|---|
| ipv4_only.txt | Profiles with at least one resolved IPv4 address |
| ipv6_only.txt | Profiles with at least one resolved IPv6 address |
| top_ipv6.txt | Profiles with a current-run full Xray round-trip completed over an IPv6 address |

A hostname can be present in both ipv4_only.txt and ipv6_only.txt when it resolves to both address families. These feeds describe DNS address-family support, not guaranteed end-to-end proxy reachability over that family.

top_ipv6.txt contains only profiles that completed a current-run full Xray proxy round-trip through a resolved IPv6 address. A general Xray pass through IPv4 does not qualify a dual-stack node for this feed. top_ipv6_discovery.txt contains the wider IPv6-capable candidate pool without an IPv6-specific Xray pass; some entries may have passed the general Xray check over IPv4.

## 4.3 Protocol feeds

Protocol subscriptions are stored in sub/protocols/.

The supported protocol families include:

- VLESS
- VMess
- Trojan
- Shadowsocks
- ShadowsocksR
- Hysteria and Hysteria2
- TUIC
- Naive
- AnyTLS
- Brook
- Snell
- Juicity
- Mieru
- SOCKS4 and SOCKS5
- WireGuard

Protocol aliases may be normalized during parsing. The canonical protocol directory name is generated from the normalized profile protocol.

WireGuard is handled specially: its protocol output is a Clash-compatible YAML file rather than an ordinary list of share URIs. The individual WireGuard .conf files are published in sub/wireguard/.

## 4.4 Country and continent feeds

- Country files use ISO-style two-letter country codes, for example countries/DE.txt.
- Continent files are stored under continents/.
- Country and continent classification depends on the downloaded GeoIP databases.
- Categories with fewer than three eligible profiles are not written.
- Profiles with unknown country/continent classification are not assigned a fabricated location.

GeoIP data is an estimate based on the resolved endpoint IP. It does not prove the physical location of an operator or machine.

## 4.5 Transport, outer-security, and VLESS Encryption feeds

The output tree includes several independent configuration dimensions. They are projections of the same selected canonical catalogue and contain complete importable share links, not shortened node summaries.

| Directory | Classification |
|---|---|
| `transports/` | The transport carrying the connection: TCP, WebSocket, gRPC, HTTP/2, HTTPUpgrade, XHTTP, QUIC, UDP, domain socket, or other |
| `security/` | Outer connection security: none, TLS, REALITY, protocol-native tunnel security, or other |
| `vless_encryption/` | VLESS Encryption only: none, `mlkem768x25519plus`, or other |
| `vless_encryption/authentication/` | Authentication key type for the ML-KEM hybrid handshake: `x25519`, `mlkem768`, `none`, or `other` |
| `profiles/` | Combined protocol, transport, outer-security, and VLESS Encryption category |

### Transport is not a security layer

TCP and WebSocket describe how the connection is carried. They are not encryption algorithms. WebSocket can be used with or without outer TLS, depending on the profile.

QUIC is used for Hysteria, Hysteria2, TUIC, and Juicity in these categories. WireGuard is represented under UDP transport.

### Outer security and VLESS Encryption are independent

- `security/none` means the profile has no outer TLS or REALITY layer. It does **not** by itself mean that the VLESS stream is unencrypted.
- `security/tls` and `security/reality` describe the outer security layer.
- `security/native` covers protocols such as WireGuard whose tunnel security is built into the protocol.
- `vless_encryption/none` means the VLESS-specific encryption field is absent or disabled.
- `vless_encryption/mlkem768x25519plus` identifies the VLESS hybrid ML-KEM-768 + X25519 encryption handshake.
- `vless_encryption/authentication/x25519` contains hybrid-handshake profiles whose final authentication token decodes to 32 bytes.
- `vless_encryption/authentication/mlkem768` contains hybrid-handshake profiles whose final authentication token decodes to 1,184 bytes.
- `vless_encryption/authentication/none` and `other` keep ordinary VLESS and unsupported authentication shapes separately visible.

VLESS Encryption is a separate layer from transport and TLS/REALITY. It can be used with WebSocket and without outer TLS when both ends are configured for it. The complete client encryption value—including appearance, session mode, padding, and authentication key—is preserved in the share link and passed to the Xray outbound probe. The collector does not generate or alter the key material.

**Post-quantum distinction:** the `mlkem768x25519plus` handshake is post-quantum secure in both authentication variants. The final client-side authentication token can be X25519 (32 decoded bytes) or ML-KEM-768 (1,184 decoded bytes). The ML-KEM authentication variant additionally makes future client-parameter disclosure insufficient for quantum-assisted server impersonation; the authentication sub-feeds distinguish these cases instead of treating the entire handshake method and key type as one field.

Example combined feed:

`profiles/vless-ws-none-mlkem768x25519plus.txt`

This describes VLESS over WebSocket, with no outer TLS/REALITY and with the ML-KEM hybrid VLESS Encryption method.

**Profile coverage:** these feeds are projections of the complete connection-profile catalogue, not separate node identities. A VLESS profile with a different ML-KEM/X25519 authentication token or server-authentication key remains distinct. A WS/TCP, TLS/REALITY, SNI, path, or client-local setting change by itself does not split the same endpoint-auth node. The first valid source-list occurrence supplies the retained link and configuration across VLESS, VMess, Trojan, Shadowsocks, Hysteria, TUIC, AnyTLS, SOCKS, WireGuard, and every other supported protocol family.

## 4.6 Part-file rules

The writer keeps the stable base filename as the first part.

- General subscription parts are limited to 50 MiB per file.
- Protocol, country, continent, transport, security, VLESS-encryption, and combined-profile files are also limited to 1,000 entries per part.
- Numbered files begin at _part2.
- An empty feed still gets its base file, allowing consumers to distinguish a generated empty feed from a missing output.
- A single entry larger than the maximum part size is rejected rather than silently truncated.

Examples:

| Base feed | Additional parts |
|---|---|
| everything.txt | everything_part2.txt, everything_part3.txt, … |
| stable.txt | stable_part2.txt, stable_part3.txt, … |
| protocols/vless.txt | protocols/vless_part2.txt, … |
| countries/DE.txt | countries/DE_part2.txt, … |

If your client supports only one URL per subscription, each part must be added separately to import the complete feed.

---

# 5. How a collection run works

The production workflow is named **Collect Proxies** and is defined in .github/workflows/collect.yml.

## 5.1 Automatic and manual triggers

The workflow runs:

- On manual workflow dispatch.
- On pushes to main that change files under ProxyCollector/.
- Hourly production dispatch is performed by the separate Cloudflare scheduler, which checks every five minutes and uses a Durable Object lease plus GitHub run inspection. The five-minute Cron is a retry/check cadence, not a five-minute collection schedule.

A change only to README.md, docs, scripts, or collect.yml does not match the collector's code-push path filter. Such a change is checked by the pull-request CI workflow; the next scheduled collection or a manual full run refreshes output data.

## 5.2 Production workflow sequence

At a high level, a full run follows this sequence:

1. **Restore previous state.** Fetch the outputs branch, record its exact starting commit, and restore sub/ and state/.
2. **Prepare the runtime.** Set up .NET 10 and install the pinned Xray binary. For full production runs, prepare the free Cloudflare WARP client but leave it disconnected until the dedicated IPv6 Xray lane.
3. **Run regression checks.** Execute output-validator self-tests, parser/IP-family regression tests, and network/Xray integration tests.
4. **Fetch sources.** Retrieve configured source feeds concurrently, retry transient failures, expand supported nested providers, and spool extracted lines to disk.
5. **Parse and deduplicate.** Convert input records into structured proxy records, reject invalid/placeholder entries, and keep the first valid occurrence of each endpoint-auth node in workflow source-list order. Transport, TLS/SNI, path, flow, display metadata and client-local settings are ignored for identity; endpoint-level safety remains host/port based.
6. **Apply DNS and endpoint safety rules.** Check DNS resolver health, remove confirmed-dead names, reject detected Cloudflare/WARP and non-public destinations, and filter unsafe resolved addresses.
7. **Resolve location.** Obtain address-family and GeoIP data for filtering and classification. DNS results do not merge hostnames with IP literals or change either advertised identity.
8. **Run active connectivity stages.** Apply TCP refusal checks, TLS handshakes, ordinary Xray full round-trip probes, the dedicated IPv6 Xray lane through a preflight-verified free Cloudflare WARP route, and optional Cloudflare edge probes.
9. **Update history.** Maintain presence and verification streaks in state/history.json.
10. **Generate outputs.** Keep one winner per endpoint-auth node, separate full Xray passes from discovery candidates, write protocol/transport/security/country categories and diagnostics, and stage the output directory.
11. **Validate the snapshot.** Run collection-health checks, structural subscription validation, and the final Cloudflare/WARP audit.
12. **Publish.** Only after the preceding gates succeed, replace the outputs branch snapshot using force-with-lease.

The exact implementation is spread across the collector partial classes and workflow steps. This sequence is the operational model; individual internal helpers may run concurrently or share cached DNS results.

## 5.3 Collection is fail-safe at publication time

A failed run does not intentionally publish a partial snapshot. The workflow retains the previous outputs branch if a collection, output validator, health gate, final endpoint audit, or publication precondition fails.

The output directory is built in a staging location and swapped into place only after generation completes. Recovery logic can restore the previous complete directory if a prior process was interrupted between directory renames.

---

# 6. Source management and ingestion

## 6.1 Where sources are configured

The production source list is the multiline Sources environment variable in .github/workflows/collect.yml.

The list is ordered. The first entries are deliberate priority candidates, including upstream feeds whose names or maintainers advertise testing or quality. This is an ordering hint, not independent evidence that a node is currently reachable.

Lines beginning with # are comments or section labels. Blank lines are ignored. Only HTTP and HTTPS URLs are accepted by the source configuration loader.

## 6.2 Source normalization

At startup, the collector:

- Trims source-list entries.
- Skips blank and comment lines.
- Rejects non-HTTP(S) text.
- Normalizes GitHub raw-file URL spellings to canonical raw.githubusercontent.com URLs where applicable.
- Normalizes URL scheme and host casing.
- Preserves case-sensitive URL paths and query values.
- Removes exact normalized duplicates.
- Logs the number of source entries, comments, invalid lines, and duplicates collapsed.

Path and query case are deliberately not globally case-folded: two feeds can be distinct even when their URL differs only by a case-sensitive path component or query value.

## 6.3 Fetch concurrency, retries, and memory bounds

Source retrieval is implemented in SourceFetcher and SourceFetchBudget.

Current configured controls include:

| Control | Current behavior |
|---|---|
| Concurrent top-level source requests | Up to 30 |
| Attempts per top-level source | Up to 3 |
| Top-level request timeout | 25 seconds per attempt |
| Nested provider request timeout | 12 seconds per attempt |
| Nested providers expanded per source | Up to 8 |
| Extracted nested-provider lines per source | Up to 20,000 |
| Nested provider response size | Up to 16 MiB |
| Ordinary top-level response size | Up to 64 MiB |
| Narrowly allowlisted large feed | Up to 256 MiB |
| Aggregate source spool | 2 GiB and 5,000,000 extracted lines per run |
| Output tree | 1 GiB aggregate; 90 MiB per file |
| Cloudflare Worker request body | 64 KiB |
| Retry-After handling | Bounded, with a maximum delay of 60 seconds |

The memory budget reserves an estimated working set before a response body is materialized. Compressed or unknown-length bodies reserve against the configured response ceiling instead of trusting a compressed Content-Length value. Extracted source lines are spooled to disk and replayed later in configured source order.

This design prevents the collector from keeping every large upstream response and its decoded copy in memory at once.

## 6.4 Nested providers

Some Clash/Mihomo sources define proxy-providers instead of listing every node inline. FastNodes extracts supported provider URLs and fetches them separately.

The per-source provider and line limits prevent a single large source from expanding without bound. A provider fetch failure is recorded separately from a top-level source failure.

## 6.5 Source order and attribution

Extracted lines are replayed in exact source-list order and original line order. After syntax and safety checks, the first valid occurrence of each normalized server/IP + remote port + secure-authentication node is retained. A later transport/SNI/path variant with the same authentication is not a separate candidate.

A later duplicate may increase the selected node's distinct-source corroboration count, but it never replaces the selected link or transfers source-tested or verification evidence. Multiple files from the same upstream repository are treated as one source-diversity group for corroboration; ten files from one repository should not count as ten independent operators.

## 6.6 Reading source-health results

| Result | Interpretation |
|---|---|
| fetch-failed | No configured fetch attempt succeeded |
| empty-body | HTTP retrieval succeeded but returned no usable bytes |
| fetched-but-unparsed | Content was fetched but no proxy lines were extracted |
| provider-failed-or-unparsed | Provider-style source could not yield usable nested data |
| extracted-but-rejected | Candidate lines were extracted but none passed parsing/acceptance |
| healthy | The source yielded parsed proxy profiles |
| healthy-with-provider-errors | The parent source yielded profiles, but one or more nested provider requests failed |

A source that returns zero usable nodes is not necessarily a network failure. It may be empty, unsupported, provider-only, or full of malformed profiles. The diagnostics separate these cases so source-list maintenance is evidence-based.

The known recurring nested-provider HTTP 404 is handled narrowly: the exact Delta-Kronecker child URL is skipped, while the Kobabi parent configuration and its other nested providers remain enabled. The skip is logged as a known unavailable child, not counted as a failed whole source.

The report also separates **first-winner unique nodes** from **distinct-source node corroboration associations**. A feed can add no first-winner profiles yet still independently corroborate existing profiles when it belongs to a different upstream repository/provider group. Multiple mirrors from the same repository are one group, not multiple independent sources. The trend report includes a `corroborating` classification for sources with zero latest unique winners but positive current corroboration. Do not remove a feed based only on zero unique contribution.

The report also shows repository/host concentration. A single group above 25% or the top three above 55% is flagged for review, not automatic removal. First-contributor attribution is affected by source ordering and upstream overlap; use same-identity-version source-health history and compare multiple collections before removing a feed. The trend tracker resets its window when the endpoint-auth identity marker changes, so pre-migration profile counts are never averaged with node counts. Intermittent HTTP 429 responses are throttling evidence, not proof that a feed is permanently gone; preserve historically useful feeds until sustained failure and replacement evidence justify removal. The output-health JSON records prior/current counts and retention fractions for `stable.txt`, `curated.txt`, and other key feeds. Large stable/curated contractions require checking streak-history migration, identity changes, TLS qualification, and trusted-source evidence before changing selection policy.

---

# 7. Supported protocols and input formats

The parser uses an explicit supported-scheme whitelist. It does not accept every arbitrary URI scheme as a proxy protocol.

## 7.1 Protocol families recognized by the parser

| Protocol family | Accepted forms / aliases |
|---|---|
| VLESS | vless:// |
| VMess | vmess:// |
| Trojan | trojan:// |
| Shadowsocks | ss:// and shadowsocks:// |
| ShadowsocksR | ssr:// |
| Hysteria | hysteria:// |
| Hysteria2 | hysteria2:// and hy2:// |
| TUIC | tuic:// |
| Naive | naive:// |
| AnyTLS | anytls:// |
| Brook | brook:// |
| Snell | snell:// |
| Juicity | juicity:// |
| Mieru | mieru:// and mierus:// |
| SOCKS | socks://, socks4://, socks5:// |
| WireGuard | wireguard:// and wg:// |

The presence of a scheme in the parser whitelist does not imply that every configuration can be tested by Xray. Probe support is narrower than parsing support.

## 7.2 Input containers and profile encodings

The collection pipeline can extract candidate share links from:

- Plain-text URI lists.
- Base64-encoded subscription bodies.
- Text containing embedded supported URI schemes.
- Supported JSON structures, including sing-box-style configurations.
- Clash/Mihomo YAML proxy lists.
- Clash/Mihomo proxy-provider definitions.
- VMess Base64-encoded JSON shares.
- Shadowsocks Base64 user-info shares and URI-style shares. Their Base64 payloads must decode as strict UTF-8; malformed credential bytes are rejected before publication.
- SSR Base64-encoded shares, also decoded as strict UTF-8.
- WireGuard URI shares and Base64-encoded configuration text.
- Mieru simple-share and supported binary protobuf share formats.

Not every upstream YAML or JSON dialect is guaranteed to be recognized. A successfully fetched file can still be reported as unparsed or as a parser gap.

## 7.3 Mieru details

FastNodes recognizes both the Mieru simple-share format and supported binary protobuf share payloads.

Supported binary profiles are expanded into simple-share links. Multiple server/port/protocol bindings are expanded into their individual supported endpoint entries. Supported profile settings—including MTU, multiplexing, handshake mode, and traffic-pattern data—are preserved during conversion.

A profile that requires an optional proxy dialer is skipped rather than silently converted into a direct connection with different routing behavior.

---

# 8. Parsing, normalization, and endpoint-auth node identity

FastNodes has one public deduplication identity and a separate endpoint-safety grouping key.

- **Endpoint identity:** normalized advertised host/IP + remote port. It is used for DNS resolution, private/bogon/Cloudflare checks, TCP refusal filtering, and endpoint-level grouping.
- **Node identity:** endpoint identity + secure authentication material. It is used for source deduplication, source corroboration, history, the master catalogue, verified/fallback feeds, category selection, and subscription validation.

Node authentication material includes user IDs/passwords, cipher-plus-password combinations, WireGuard private/public/preshared keys, REALITY public key and short ID, VLESS Encryption server-auth keys, nonzero VMess alter-ID, and protocol-specific obfuscation passwords.

Protocol spelling, transport, TLS/SNI, paths, flow, fingerprints, display names, DNS/MTU options and other client-local or non-authentication settings do not split a node. The same endpoint and authentication collapse even when the links use different protocol spellings. Different servers/IPs, remote ports or authentication values remain distinct.

The first valid entry in configured source-list order is the winner. Fetching remains concurrent, but spooled source lines are replayed in source-list order and original line order. Later equivalent records can add distinct-source corroboration, but cannot replace the winning link or transfer verification evidence. This deliberately means a later transport/SNI variant with the same authentication is not independently selected or tested.

## 8.1 Endpoint identity

- DNS hostnames are normalized to lowercase IDNA ASCII and have a trailing dot removed.
- IP literals are normalized to their canonical address representation. IPv4-mapped IPv6 literals normalize to the corresponding IPv4 address.
- A hostname and an IP literal remain different advertised identities even when DNS currently resolves the hostname to that IP.
- Numeric ports are normalized and must be in the range 1–65535.
- Mieru port bindings retain their full range.
- Opaque formats such as VMess JSON, SSR, legacy Shadowsocks, and WireGuard are decoded to extract the actual endpoint.

Endpoint identity remains deliberately coarse. Network-safety results apply to the shared destination. Different authentication identities at the same endpoint remain separate nodes, but transport/SNI/path-only variations with matching authentication are already collapsed by node selection.

## 8.2 Authentication material

The node key contains only the authentication material actually extracted for the protocol:

- User IDs, passwords and tokens.
- Shadowsocks/SSR cipher-plus-password credentials.
- WireGuard private/public/preshared keys.
- REALITY public key and short ID.
- VLESS Encryption server-authentication material.
- Nonzero VMess alter-ID.
- Hysteria/Hysteria2 obfuscation passwords.

All other URI settings are excluded from node identity. This includes protocol spelling, transport, security mode, SNI, WebSocket Host, path, flow, fingerprint, ALPN, plugins and display metadata. DNS, MTU, WireGuard Address, AllowedIPs, reserved bytes and keepalive do not split a node.

The exact selected link remains the first valid source-list occurrence, so the protocol/transport/security shown in generated categories describes that winning link. Categories are projections of the selected node catalogue; they are not another deduplication layer.

## 8.3 Source priority and corroboration

The configured Sources list defines priority. Fetching is concurrent for performance, but the collector replays results in exact source-list order and original line order.

The first valid occurrence of each endpoint-auth node is retained. Later equivalent copies can increase its distinct-source corroboration count, but cannot replace its original link or source attribution. A different credential, public key, preshared key, short ID, server-authentication key, or remote endpoint is a different node. A different protocol spelling or transport with the same endpoint and authentication is not.

This keeps source-list priority deterministic. Verification and ranking never promote a later duplicate over the original winner.

## 8.4 Where each identity is used

**Endpoint identity** is the normalized remote server/IP plus remote port. It is used for DNS, address safety, TCP refusal, endpoint reachability grouping, and probe coalescing.

**Node identity** is the endpoint plus secure authentication material: user ID/password, cipher-plus-password, private/public/preshared keys, REALITY authentication fields, VLESS server-auth material, VMess nonzero alter-ID, or protocol-specific obfuscation password. It deliberately excludes protocol spelling, transport, TLS/SNI, paths, flow, display names, and client-local settings. The first valid entry in configured source-list order wins. Later equivalent entries can add source corroboration but never replace that winner.

The same node identity drives the global catalogue, history, source-health association counts, verified feeds, Top selection, last-good fallback, and WireGuard exports. A different transport or SNI on the same endpoint and with the same authentication is therefore not a separate node. The first source's configuration is the one kept and tested.

TLS handshake requests can still be coalesced by endpoint plus effective SNI because SNI changes the actual handshake request. Cloudflare edge probes use that same endpoint-plus-effective-SNI probe key. These are probe keys, not another public deduplication layer.

DNS remains active for address safety, GeoIP, and IPv4/IPv6 classification. DNS answers do not change the advertised server/IP part of node identity.

## 8.5 History migration

Presence, TLS, and Xray streaks are keyed by the endpoint-auth node identity. The prior endpoint/profile histories do not map one-to-one to this simpler key, so FastNodes does not guess which old record should inherit a new node's streak. The `endpoint-auth-v1` marker triggers the existing one-time identity migration allowance. Old records age out through the missed-run grace period while node-level history rebuilds. A node still needs three consecutive appearances to enter stable.txt. Source-health trend history is also identity-version-scoped: the 14-run window resets so old profile-variant counts are not mixed with endpoint-auth node counts.

## 8.6 Independent validation

The Python output validator independently reconstructs the same normalized endpoint + secure-authentication identity from generated share links. It rejects entries that duplicate a node, even when protocol names, transports, SNI, paths, or display labels differ. WireGuard YAML and .conf use the same endpoint and key material; routes, reserved bytes, addresses, DNS, MTU, and keepalive do not create another node.

Keep the validator aligned with the C# node-identity builder. Add a regression fixture whenever a new share-link format introduces authentication material. Never weaken endpoint safety checks as part of node deduplication.
---

# 9. Network safety and filtering

FastNodes must not allow a malformed source, redirect, DNS answer, or proxy endpoint to turn the collection runner into a scanner for private infrastructure.

## 9.1 Safe source retrieval

The source-fetching HttpClient:

- Does not use an ambient HTTP proxy.
- Resolves each destination when establishing a connection.
- Rejects non-public destination addresses.
- Rejects a hostname if its answer set includes an unsafe destination rather than silently selecting only a public address.
- Connects using the already-vetted address set and the Happy Eyeballs connector, avoiding an unchecked second resolution between validation and connection.

The source list accepts public HTTP or HTTPS URLs. HTTPS should be preferred wherever the upstream supports it.

## 9.2 Invalid and placeholder profiles

The parsing/acceptance path rejects profiles with conditions such as:

- Unsupported or malformed scheme.
- Missing or invalid endpoint/port.
- Port outside 1–65535.
- Invalid VLESS or VMess credential.
- Missing credentials for protocols that require them.
- Obvious placeholder UUIDs, passwords, keys, or template values.
- Known example/documentation hostnames.
- Invalid WireGuard structures.
- Invalid or incomplete required protocol fields.

Credential-less public SOCKS profiles are allowed because SOCKS can legitimately be configured without credentials.

## 9.3 Private, reserved, and blacklisted addresses

Private, reserved, documentation, benchmark, multicast, link-local, and other non-public address ranges are excluded. IPv4-mapped IPv6 addresses are checked as their IPv4 address. The policy includes special IPv6 ranges as well as common IPv4 private ranges.

The collector also checks resolved hostname addresses, not just IP literals. A public-looking hostname that resolves to a private, reserved, or blacklisted address must not bypass the same policy.

FireHOL blacklist data is loaded for address filtering. The final workflow also performs an independent Cloudflare/WARP audit against the current published candidates.

## 9.4 Cloudflare and WARP exclusion

FastNodes has an explicit Cloudflare/WARP exclusion policy. It checks metadata and transport references as well as resolved addresses and official Cloudflare IP ranges.

The policy is applied during collection and checked again at the final-output boundary. The goal is to prevent detected Cloudflare/WARP infrastructure from appearing in any published category.

This rule is separate from the generic private/reserved IP check. A public IP is not automatically acceptable merely because it is globally routable.

## 9.5 DNS verdicts: confirmed death versus uncertainty

DNS results are classified as:

| Verdict | Meaning | Collection action |
|---|---|---|
| Resolved | One or more IP addresses were returned | Continue normal checks |
| NXDOMAIN | Authoritative no-such-host result | Candidate can be removed as confirmed DNS-dead |
| Inconclusive | Timeout, throttle, transient refusal, or other uncertain failure | Keep candidate; do not call it dead |

The resolver is checked with canary lookups before destructive DNS filtering. A failed resolver-health check aborts the collection before active endpoint probing. The filter also performs a fresh confirmation lookup before dropping a hostname as NXDOMAIN.

An emergency circuit breaker aborts the run if confirmed NXDOMAIN results exceed 80% of the tested hostname population. This prevents a broken resolver view from producing a deceptively successful mass-removal publication.

## 9.6 TCP refusal filtering

The TCP filter is intentionally conservative:

- It applies only to eligible TCP endpoints.
- UDP and Mieru port-range profiles are not treated as ordinary single-port TCP candidates.
- It probes all resolved addresses for a hostname.
- A node is removed only when every resolved address explicitly refuses the port.
- Timeout, no route, address-family failure, and other uncertain errors are not treated as proof of death.
- If the candidate drop fraction exceeds the 20% circuit-breaker threshold, the filter keeps the candidates instead of applying the potentially misleading mass drop.

A successful TCP connection proves only that a socket accepted a connection. It does not prove that the configured proxy protocol or credentials work.

## 9.7 GeoIP requirements

The collector requires valid City and Country GeoIP databases in production. A missing or corrupt required database causes the run to fail instead of silently publishing an all-Unknown geographic catalogue.

ASN/organization data is optional. GeoIP labels are estimates and can be stale or inaccurate.

---

# 10. Connectivity verification and evidence

FastNodes deliberately keeps the different types of verification separate. A probe that tests one layer must not be presented as evidence for a stronger layer.

## 10.1 Evidence ladder

| Evidence | What it establishes | What it does not establish |
|---|---|---|
| Source-tested signal | A node came from an upstream source classified by the collector as tested/trusted | Current endpoint reachability |
| DNS resolved | Hostname returned an address | Open port or working proxy |
| TCP connected | A TCP socket connected to the endpoint | TLS, protocol, authentication, or tunneled traffic |
| TLS handshake | A TLS handshake was completed using the intended SNI | Validated server identity in the dedicated partial TLS stage, proxy authentication, or an end-to-end tunnel |
| Cloudflare edge TLS | A second network vantage completed the configured TLS check and passed the SNI acceptance rules | Full proxy round-trip |
| Xray full round-trip | Xray completed protocol setup and proxied a real HTTP request to the expected HTTP 204 response | Future uptime, user-side reachability, operator trust, or privacy |

A negative result from a remote runner is often inconclusive for the subscriber. Providers may block datacenter IP ranges, specific geographies, or the test runner's network. Verification stages are therefore designed as promotion evidence unless the filtering stage has an explicit affirmative reason to remove an endpoint.

## 10.2 TLS handshake stage

The TLS stage selects TCP/TLS-capable candidates and attempts a handshake using the effective SNI. UDP/QUIC profiles are not eligible for this stage.

The current implementation uses a bounded stage budget and per-probe timeout. The selected catalogue retains distinct endpoint-auth nodes before TLS probing. TLS probe requests are coalesced only when resolved IP, port and SNI all match: SNI remains part of the handshake request, not the node identity, because a different SNI must be tested separately.

The dedicated partial TLS probe intentionally does not validate certificate identity. A successful handshake is useful connectivity evidence, but it is not the same as a fully authenticated TLS connection or a working proxy.

TLS failures do not remove a profile. They are evidence about the runner's vantage at the time of the test.

## 10.3 Xray full proxy round-trip

Xray is the strongest active verification lane in the current pipeline.

- The workflow installs a pinned Xray Core release and checks the downloaded archive against a committed SHA-256 digest.
- The collector ranks eligible candidates and tests up to 3,000 profiles in the Xray stage.
- The current Xray adapter covers supported VLESS (including VLESS Encryption), VMess, Trojan, and Shadowsocks candidates.
- VLESS Encryption is preserved from the URI or sing-box outbound; its complete client string is passed as the Xray VLESS user's `encryption` field.
- A VLESS Encryption profile may use `security=none`; this does not imply a plaintext VLESS stream. Vision flow is allowed with VLESS Encryption even without outer TLS/REALITY.
- Unsupported or malformed VLESS Encryption strings are kept in the broad catalogue but skipped by Xray probing so they cannot invalidate a shared probe batch.
- Profiles are converted into Xray outbounds with a local SOCKS inbound.
- The test performs an HTTP request through each candidate and requires the expected HTTP 204 response.
- DNS A/AAAA addresses are retained; alternate addresses can be tried when the preferred resolved address does not pass.
- The stage has an eight-minute budget.

An unsupported conversion is not proof that a node is dead. An Xray failure from the runner is not a reason to remove a profile from the broad catalogue. It simply means that the candidate did not receive a full-roundtrip pass in that run.

Only a successful current-run Xray round-trip qualifies for verified.txt, top.txt, or top_ipv6.txt. Candidates without that pass remain in the separate discovery feeds.

## 10.4 Cloudflare edge verification

The optional edge stage uses a separately deployed Cloudflare Worker as a second network vantage. Its candidate pool is keyed by endpoint plus effective SNI, so distinct TLS server names receive independent verdicts.

- It is skipped when WORKER_URL or WORKER_AUTH is not configured.
- The collector samples at most 750 endpoints per run, split evenly between previously TLS-verified candidates and candidates Azure did not TLS-verify. This is a promotion-only sample, not a claim that every TLS candidate was checked.
- Requests are batched in groups of up to 25.
- The Worker source runs at most four probes concurrently.
- The Worker uses a four-second network timeout after a probe acquires a concurrency slot.
- The collector makes at most three attempts for HTTP 408, 429, 5xx, or transport timeouts. Backoff is bounded and jittered; a Retry-After value is honored, and a value beyond the short retry budget defers the batch instead of retrying early.
- The six-minute stage budget remains a hard stop. Unfinished candidates stay not-tested and are never dropped.
- The endpoint host and TLS SNI are carried as separate values.
- Detected Cloudflare-fronted endpoints are skipped because a Worker-to-Cloudflare connection cannot provide a useful origin verdict.

The edge result is a separate partial-connectivity signal. It is not a substitute for the Xray full proxy round-trip.

### Custom-SNI acceptance rule

For a target with an explicit SNI different from the endpoint host, the Worker must apply the requested SNI to the TLS handshake and return an exact SNI confirmation in results[].sni. A response that only reports the endpoint hostname is not credited.

A legacy response without an SNI field is accepted only when the intended SNI is the same as the endpoint hostname.

A TCP failure before TLS is a connection/vantage outcome. It is not a TLS failure. A missing or mismatched SNI confirmation leaves the profile not tested by the edge TLS stage; it must not be counted as a verification failure or used to drop the node.

See [the Worker contract](EDGE-WORKER-CONTRACT.md) for the full request/response matrix and controlled deployment test.

---

# 11. Ranking and diversity controls

The top feeds are shortlists, not random samples and not simple "highest ping" lists.

## 11.1 Evidence lanes

top.txt and top_ipv6.txt are high-confidence feeds containing only current-run full Xray round-trip passes. The 55/30/15 evidence lanes remain the wider internal ranking model; their weaker evidence tiers are published separately in top_discovery.txt and top_ipv6_discovery.txt.

| Lane | Target share | Membership |
|---|---:|---|
| 1 — Full round-trip | 55% | Current Xray full proxy round-trip success |
| 2 — Partial connectivity | 30% | Current TLS or edge connectivity success, without Xray full-roundtrip success |
| 3 — Source, stability, or probe-limited | 15% | Recognized source-tested signal, profile stability, independent source consensus, or a protocol outside current active probe coverage |

Those lane percentages do not change the top-feed membership rule. The top selector receives only Xray-passed profiles. Diversity caps are calculated from both the configured share ceilings and the number of distinct groups available in the candidate pool; the resulting caps are enforced in every selection and backfill pass. Discovery candidates are never silently promoted into top.txt.

## 11.2 Base score

The base ranking score awards:

| Signal | Score effect |
|---|---:|
| Current Xray full round-trip pass | +100 |
| Current TLS handshake pass | +35 |
| Current edge TLS pass | +20 |
| Recognized source-tested signal | +15 |
| TLS success streak | Up to +3 |
| Xray success streak | Up to +6 |
| Presence streak | Up to +5 |
| Geo proximity tie-break contribution | Up to +4 |
| Distinct-source corroboration | +2 to +5 once source count reaches at least two |

The top-selection score then adds a stability bonus, additional presence/source/verification streak bonuses, and penalties for completed failed probes. A tested failure is therefore distinguishable from a candidate that was simply not tested.

These numeric weights are implementation settings, not a promise that a given score predicts real-world speed or uptime.

## 11.3 Diversity caps

Selection uses five diversity dimensions:

| Dimension | Configured cap ceiling |
|---|---:|
| Source repository/group | 8 |
| Provider group | 8 |
| Hostname group | 2 |
| Transport group | 30 |
| Protocol | 60 |

The effective cap is calculated from the size of the candidate pool and the configured maximum. An empty diversity label does not consume a named group quota.

GitHub source URLs are grouped by repository rather than by individual file path. This prevents one upstream project from dominating the feed merely because it publishes many files.

The source share ceiling was raised from 5% to 8% after Run [#1222](https://github.com/rtwo2/FastNodes/actions/runs/46629103818) produced 590 current-run full-Xray candidates but selected only 250: the source dimension alone blocked the remaining 340, while provider, hostname, transport, and protocol dimensions blocked none. The previous effective source cap was 40; the pool's balanced-group floor, rather than the old 5% share ceiling, was binding. The 8% ceiling raises that pool's effective cap to 48 (a 20% increase), while retaining a hard per-source limit. The source group is the first-contributor repository identity, so 1,193 healthy source URLs must not be interpreted as 1,193 independent sources represented in the verified candidate pool. The 8% setting applies only to the high-confidence `top.txt` and `top_ipv6.txt` feeds; discovery selection retains its previous 5% source ceiling.

The new selection diagnostics report the number of candidate source groups, the number represented in the selected shortlist, and the largest selected contribution from one source group. Use these alongside the per-dimension blocked counts before considering any further relaxation. The provider, hostname, transport, and protocol caps are unchanged.

Hostname diversity uses a Public Suffix List parser where available, with a fallback heuristic if the list cannot be loaded.

## 11.4 IPv6 reservation in top.txt

top.txt targets a 20% IPv6-capable share among current-run Xray-passed profiles. top_ipv6.txt is the dedicated Xray-passed IPv6 shortlist; discovery profiles remain in top_ipv6_discovery.txt. The IPv6 target is filled inside each lane before that lane's remaining candidates are considered; a lower-evidence IPv6 candidate cannot consume source or other diversity capacity before a higher-evidence lane gets its selection pass.

Native/QUIC profiles that do not have a current full Xray pass remain eligible for the discovery feeds. They are not inserted into the high-confidence top feeds merely to fill a quota.

IPv6 preference is applied among current Xray-passed profiles for top.txt. Unverified IPv6 candidates remain in top_ipv6_discovery.txt.

The high-confidence selector applies the effective source/provider/hostname/transport/protocol caps to the Xray-passed candidates in evidence order. Its backfill prefers remaining IPv6 candidates within the current lane, then considers other candidates from that same lane. It never bypasses a cap, replaces an already-selected profile, or backfills top.txt with TLS-only, source-only, or untested candidates. When too few diverse candidates remain, the feed can be smaller than its 1,000-entry maximum.

## 11.5 Independent Top IPv6 selection

top_ipv6.txt is chosen from the IPv6-capable profiles with a current-run full Xray pass. The broader IPv6-capable population is available through top_ipv6_discovery.txt.

The general Xray top-N candidate pool is supplemented by a bounded IPv6-priority lane that probes up to 1,000 additional unique IPv6-capable hosts outside the general pool. Each probe pins the proxy endpoint to a resolved IPv6 literal. The dedicated lane has an independent six-minute budget; the general Xray lane has its own eight-minute budget. This is a candidate-coverage reservation, not a weaker verification tier: a profile still needs the same complete Xray proxy round-trip, including strict TLS certificate validation and the expected HTTPS HTTP 204 response, before it can enter top_ipv6.txt.

GitHub-hosted runners may lack a direct IPv6 route. Full production runs therefore prepare Cloudflare's free consumer WARP client but leave it disconnected during source collection and ordinary Xray checks. Immediately before the dedicated IPv6 lane, the collector connects WARP and requires a successful IPv6-only HTTPS request whose Cloudflare trace reports warp=on and a public IPv6 egress address. General-pool IPv6 candidates deferred from the ordinary lane are tested alongside the additional 1,000-host reservation. The tunnel is disconnected after the lane, with workflow-level cleanup as a fallback.

This changes only the route used to reach the IPv6 proxy endpoint; it does not change the full Xray proof standard. WARP setup or preflight failure skips the IPv6 batch without promoting candidates, and those profiles remain in IPv6 discovery feeds. No VPS, paid Cloudflare upgrade, persistent runner, or repository secret is required. See [Free Cloudflare WARP IPv6 verification](IPV6-VERIFICATION-WARP.md) for the operational details.

The runner also logs a direct IPv6-egress preflight. It helps distinguish missing native runner IPv6 connectivity from the temporary WARP route, but it is diagnostic only and never promotes a profile. The final feed applies the same source/provider/hostname/transport/protocol diversity dimensions, with a maximum of 1,000 entries. Probe-limited QUIC and native-tunnel protocols without an Xray round trip remain in the IPv6 discovery feed instead.

## 11.6 Probe-limited protocols

Hysteria, Hysteria2, TUIC, Juicity, WireGuard, and Mieru are treated as protocols outside the current general TCP/TLS/Xray probe coverage for shortlist purposes.

They can qualify through source consensus or stability and remain eligible for top_discovery.txt or top_ipv6_discovery.txt. Their presence in a discovery feed is not a claim of current Xray verification.

## 11.7 Why top feeds may contain fewer than 1,000 entries

A high-confidence top feed can be smaller than its maximum because there may be fewer current-run full Xray passes or because the effective diversity caps block the remaining candidates. Backfill never bypasses those caps and never substitutes unverified candidates. A discovery feed can be smaller because:

- There are fewer eligible candidates in one or more evidence lanes.
- Many exact configuration repeats collapse to the same profile identity.
- The source, provider, hostname, transport, or protocol diversity preferences affect ordering.
- The IPv6-capable pool is too small.
- The current run did not produce enough positive evidence.

The selector prefers an honestly smaller high-confidence feed over inserting lower-evidence nodes. Collection logs report current Xray candidate/selected counts, IPv6 counts, and how diversity-aware backfill affected selection. Diversity remains a preference for ordering, not a profile deduplication rule.

---

# 12. History, stability, and verified snapshots

Persistent state is restored from the outputs branch and written under state/.

## 12.1 Presence history

The collector tracks complete connection-profile presence history in state/history.json.

- A profile becomes stable after at least three consecutive collection runs.
- A missing run resets its presence streak.
- One missed run is retained as a grace period for the history record.
- A second consecutive miss prunes the history record.
- Presence streak is capped at 24.

The grace period prevents a single temporary source outage from instantly erasing the stored record, but it does not make the profile stable through a missing run.

## 12.2 Verification streaks

TLS and Xray success streaks are tracked independently from presence.

- A tested success increments the corresponding streak.
- A completed tested failure decays the corresponding streak.
- A profile not covered by that probe, or outside the probe budget, is not a failure and does not erase the previous verification streak.
- Verification streaks are capped at 24.

A stable profile is not necessarily reachable now. Stability means repeated presence in the collection ecosystem, not a promise of service uptime.

## 12.3 History migration and identity changes

History keys hash the normalized remote endpoint and authentication material. They do not include protocol spelling, transport, TLS/SNI, paths, flow, display metadata, or local client settings.

The previous endpoint/profile histories do not map one-to-one to the endpoint-auth node key. The `endpoint-auth-v1` marker activates the existing one-time migration allowance. Old records age out through the missed-run grace period, while node-level histories rebuild. The first successful production collection under this policy can therefore legitimately report fewer stable nodes: each selected node needs three consecutive appearances before entering `stable.txt`. Until stability rebuilds, `curated.txt` may rely more heavily on its trusted-source path.

## 12.4 Verified snapshot rotation

verified.txt is always the current-run Xray-success set.

verified_last_good.txt is a separate fallback. When the current verified population meets the replacement floor, the new successful set becomes the stored last-good snapshot and the fallback file is emptied because the current verified feed already contains the new data.

The replacement floor is:

- At least one profile when there is no previous snapshot.
- Otherwise, the larger of 25 profiles or 20% of the previous snapshot count.

If the current run is below that floor, the prior snapshot is sanitized and kept as verified_last_good.txt. This prevents a temporarily weak test run from silently destroying the last useful historical snapshot.

Historical fallback entries are not relabeled as current-run successes.

---

# 13. WireGuard exports

WireGuard receives format-specific validation and output handling because a WireGuard profile is not simply another ordinary proxy URI.

## 13.1 Generated formats

The collector generates:

- A Clash-compatible YAML representation under sub/protocols/wireguard.txt (with numbered parts when needed).
- Individual WireGuard configuration files under sub/wireguard/.

The .conf files are suitable for compatible WireGuard applications. The YAML output is intended for compatible Clash/Mihomo-style clients.

## 13.2 WireGuard deduplication and validation

WireGuard exports use the same global node identity as every other protocol: normalized server/IP + remote port + private key, peer public key, and optional preshared key. Changes to Interface Address, DNS, MTU, PersistentKeepalive, AllowedIPs, reserved bytes, URI query ordering, or display remarks do not create another node. The first valid source-list occurrence wins, and its full parsed configuration supplies the generated Clash/Mihomo YAML and .conf file.

The YAML export preserves supported settings—including reserved bytes—from that winning configuration. Standard .conf cannot represent reserved bytes or arbitrary unknown URI options, so those fields are omitted only where the format has no equivalent. This format limitation does not create a second node or allow a later source to replace the winner. The exporter still validates IP lists, DNS values, endpoint syntax, MTU range, keys, and the expected Interface/Peer structure. Deduplication does not relax structural or key validation.

## 13.3 AmneziaWG reserved bytes

The Clash-compatible YAML export preserves the supported AmneziaWG reserved bytes when present. Standard WireGuard .conf has no equivalent directive, so the reserved field cannot be represented there in the same way.

## 13.4 File naming

Individual .conf files receive a stable numbered prefix and a sanitized remark. Unsafe filename characters are removed, and the endpoint delimiter is made readable. The filename is descriptive metadata; it is not part of the WireGuard profile key.

---

# 14. Diagnostics and reports

Diagnostics are published under sub/diagnostics/ on the outputs branch.

| Report | Purpose |
|---|---|
| source-health.csv | Per-source fetching, final HTTP status, bytes, raw/extracted lines, parsed nodes, first-winner unique connection profiles, distinct-source profile corroboration, provider outcomes, and timing |
| source-health-trends.csv | Source behavior across runs, including permanent HTTP 4xx evidence, last-seen and current source-list membership |
| ranking-calibration-summary.csv | How historical score bands performed on later Xray round-trip checks |
| ranking-calibration-samples.csv | Matched prior/current profile-level calibration observations |
| verification-status.csv.gz | Candidate-level evidence tier, probe status, selection lane, score, diversity groups, streaks, and top-feed membership |

The workflow also creates build and collection logs and a source-health Markdown summary as GitHub Actions artifacts. Those workflow artifacts have a limited retention period and are not permanent subscription feeds.

## 14.1 Interpreting verification status

Candidate-level diagnostics distinguish:

- passed — the stage was run and succeeded;
- failed — the stage was run and returned a completed failure;
- not-tested — the candidate was not tested, was unsupported, was outside the budget, or the stage could not establish a valid result.

Do not convert not-tested into failed when analyzing results. A timeout, missing SNI confirmation, skipped protocol, unavailable Worker, or exhausted stage budget can explain why a node has no positive evidence without establishing that its service is dead.

## 14.2 Collection-health safeguards

The collection-health script compares the newly generated output tree with the previous snapshot restored from the `outputs` branch. The baseline records the value of `state/endpoint-identity-version.txt`, so the health gate knows which identity policy produced the previous snapshot.

Current hard checks include:

- `everything.txt` must exist and the combined Everything population must meet the 10,000-line minimum.
- `top.txt` must exist and meet its 100-line minimum.
- Every individual file must remain below the configured 90 MiB ceiling.
- Under the same identity policy, Everything must retain at least 65% of its prior line count.
- When the persisted identity marker changes to `endpoint-auth-v1`, the first transition run uses a migration-only 35% retention floor instead of 65%. This covers the simpler endpoint + secure-auth identity that collapses protocol, transport, SNI, path, display, and local-option variants when they share the same remote server and authentication. The absolute 10,000-line minimum, top-feed minimum, file-size ceiling, generated-subscription validation, and final Cloudflare/WARP audit remain active.

The workflow writes the current identity marker before the health check but publishes it only with a fully validated output snapshot. If the run fails before publication, the previous marker on `outputs` is unchanged and the migration allowance remains pending. After a successful publication under `endpoint-auth-v1`, the normal 65% floor applies to every subsequent same-policy run.

Large reductions in secondary categories such as stable, curated, IPv4, IPv6, and top IPv6 remain warnings rather than automatic failures. They still require review: the first profile-history run can legitimately have no stable nodes, and the curated feed can contract until history rebuilds. See [the production review for 29 November 2026](PRODUCTION-REVIEW-2026-11-29.md) for the first post-migration collection data.

## 14.3 Structural output validation

The validator checks supported subscription syntax, required feeds, size and part rules, endpoint extraction, full profile identity, and duplicate connection profiles across generated outputs. It independently decodes opaque share formats and validates complete WireGuard configurations.

Validation should be treated as a final publication gate, not an optional cosmetic check.

---

# 15. GitHub Actions, configuration, and secrets

## 15.1 Collection workflow

File: .github/workflows/collect.yml

| Setting | Current configuration |
|---|---|
| Runner | ubuntu-24.04 |
| Job timeout | 60 minutes |
| .NET runtime | 10.x |
| Xray version | 26.3.27, archive SHA-256 pinned |
| Scheduled run | Cloudflare scheduler: five-minute checks, hourly production target |
| Source limit default | 0 (full production collection) |
| Manual smoke-test choices | 5 or 10 sources |
| Collection token permissions | contents: read; isolated publishers use dedicated FastNodes-scoped PATs |

The Collect job has a 60-minute timeout. Its fetch and spool stages enforce aggregate
limits as well as per-response limits; exceeding a hard source-spool ceiling fails the
collection rather than allowing a partial source list to alter source-order winners.

The production workflow uses the collect concurrency group. A new collector-code push can cancel obsolete work; manual production runs do not cancel an active production run. Bounded smoke tests use isolated per-run groups.

## 15.2 Manual smoke tests versus production runs

The manual workflow_dispatch input source_limit accepts:

- 0 — full collection and normal publication path.
- 5 — bounded smoke test.
- 10 — bounded smoke test.

A non-zero source limit is intended for a quick, non-publishing test. Production-only output validation/publication steps are skipped. Do not interpret a successful smoke test as a validated full production snapshot.

## 15.3 Environment variables

| Name | Purpose | Required for |
|---|---|---|
| Sources | Multiline source URL list | Collection |
| SourcesLimit | Optional positive cap on unique source URLs; zero means unlimited | Manual smoke tests |
| XRAY_BIN | Path to the Xray executable | Xray verification and integration checks |
| WORKER_URL | Deployed second-vantage Worker endpoint | Optional edge verification |
| WORKER_AUTH | Secret sent as the x-auth request header | Optional edge verification |

Sources is supplied by the workflow configuration, not by a user subscription request. SourcesLimit is used for bounded smoke tests.

## 15.4 GitHub secrets and the Worker secret

Configure the following Actions secrets when edge verification is enabled:

- WORKER_URL — the deployed Worker URL.
- WORKER_AUTH — the authentication value shared with the Worker.

The Cloudflare Worker environment must contain a secret named AUTH with the matching value. The Worker checks that AUTH exists, is a non-empty string, and matches the x-auth request header.

Never commit the token, place it in a public Worker source file, or put it in a generated subscription.

## 15.5 Publication permissions

The collection workflow's Collect job is read-only. PublishOutputs uses OUTPUTS_PUBLISH_TOKEN for the protected outputs branch, and DispatchTelegram uses TELEGRAM_STATE_TOKEN for the protected telegram-state branch and workflow dispatch. Their default GITHUB_TOKEN permissions remain read-only.

Recommended repository settings are documented in [REPOSITORY-OPERATIONS.md](REPOSITORY-OPERATIONS.md). In particular:

- Protect main with pull-request review and passing CI.
- Do not give the collection workflow a bypass for main.
- Restrict outputs updates where practical, while allowing the workflow's intentional snapshot replacement.
- Do not use outputs as a source-code review branch.

---

# 16. Cloudflare Worker deployment contract

The Worker source in cloudflare/fastnodes-worker.js is versioned in this repository. The deployed Worker is an external Cloudflare resource and must be updated separately.

Current checked-in edge Worker source: v1.1. The 23 December 2026 review recorded an earlier live service response labelled `fastnodes-worker-v3.5.0`; that historical response was not credited. Subsequent production run #1596 (24 December 2026) reported the supported `fastnodes-worker-v1.1` build and credited 39/750 edge TLS results. Always use the current run log as deployment evidence; a build label is configured metadata, not cryptographic attestation.

## 16.1 Request contract

The collector sends a JSON body containing a targets array. Each target has:

| Field | Meaning |
|---|---|
| id | Integer unique within its request batch |
| host | Endpoint hostname or IP used for TCP connection |
| port | Endpoint port |
| tls | true for TLS verification |
| sni | Effective TLS SNI; may differ from host |

The Worker must connect to host:port and apply sni as the TLS server name. It must not replace a custom SNI with the endpoint hostname.

## 16.2 Response contract

The Worker returns a results array. Each result includes:

- id — exact target ID.
- tcp — non-empty TCP outcome.
- tls — TLS outcome when known.
- sni — exact SNI actually configured, once the TLS attempt has reached the point where it was applied and a hostname was sent.

The Worker must not claim an SNI was applied merely by echoing the request. The SNI echo is evidence only after the handshake has been configured with that value.

## 16.3 Worker resource controls

The checked-in Worker source is split into the Cloudflare adapter (`cloudflare/fastnodes-worker.js`) and a runtime-independent testable core (`cloudflare/worker-core.mjs`). The Worker currently:

- Accepts POST only.
- Requires authentication.
- Accepts at most 25 targets per request.
- Runs at most four active probes concurrently.
- Uses a four-second per-active-probe timeout.
- Validates endpoint host, port, and SNI input.
- Uses separate TCP and TLS connection paths.
- Requires authorized certificate status for TLS success.
- Does not disable certificate verification.
- Bounds error-reason text returned to the collector.
- Returns a configured `workerVersion` deployment label.
- Rejects batches larger than 25 targets instead of silently truncating them.

## 16.4 Deployment verification

Repository CI runs `node --test cloudflare/worker-core.test.mjs` against the real testable Worker handler/probe logic and validates the collector's response acceptance code. Neither proves that the separately deployed service is running the same source. The Wrangler configuration pins compatibility date `2026-08-04` for the Node.js APIs used by `node:tls.connect()` and `node:net.isIP()`. The Worker requires an authorized certificate for an edge TLS pass; this is stricter than the collector's ordinary `verified_tls.txt` handshake-only test, which deliberately accepts untrusted certificates.

After every Worker deployment:

1. Deploy cloudflare/fastnodes-worker.js with cloudflare/wrangler.toml, supplying the existing deployed Worker name (see [the Worker contract](EDGE-WORKER-CONTRACT.md)).
2. Confirm that Cloudflare has the AUTH secret.
3. Confirm that GitHub has WORKER_URL and WORKER_AUTH.
4. Test with a controlled TLS endpoint where host and sni differ.
5. Verify the controlled endpoint's ClientHello to prove that the Worker actually used the requested SNI.
6. Confirm the returned results[].sni matches the applied value.
7. Check the next production log for credited edge verification.

The complete contract and test matrix are in [EDGE-WORKER-CONTRACT.md](EDGE-WORKER-CONTRACT.md).

---

# 17. Development, testing, and contribution

## 17.1 Runtime requirements

- .NET 10 SDK.
- Python 3 for repository validation and diagnostics scripts.
- Xray Core for integration tests that exercise real proxy round-trips.
- A supported operating system for the .NET collector and local test setup.

The automated workflows use Ubuntu 24.04.

## 17.2 Build the collector

From the repository root:

    dotnet build ProxyCollector --configuration Release

## 17.3 Run parser and regression assertions

    dotnet run --configuration Release --project ProxyCollector.Tests

This executable test harness covers parser behavior and regression cases such as endpoint-auth node deduplication, same-endpoint different-credential preservation, first-source-wins selection, SNI-specific TLS checks, protocol handling, and output-selection rules.

## 17.4 Run network/Xray integration tests

Set XRAY_BIN to a local Xray executable, then run:

    dotnet run --configuration Release --project ProxyCollector.IntegrationTests

The CI workflow downloads a pinned Xray Core archive, verifies its SHA-256 digest, extracts the executable, and supplies XRAY_BIN to the integration-test process.

The shared `tests/share-link-fixtures.json` corpus is consumed by both the C# parser regression program and the Python output-validator self-test. A fixture is valid only when both validators accept it; invalid cases cover malformed credentials, unbracketed IPv6, invalid ports, incomplete SSR, and VMess JSON missing its required ID.

## 17.5 Run Python self-tests

From the repository root:

    python3 scripts/validate_outputs.py --self-test
    python3 scripts/check_collection_health.py --self-test
    python3 scripts/summarize_source_health.py --self-test
    python3 scripts/track_source_health.py --self-test
    python3 scripts/summarize_ranking_calibration.py --self-test
    python3 scripts/audit_cloudflare_warp.py --self-test
    node --test cloudflare/worker-core.test.mjs

To validate an already-generated output directory:

    python3 scripts/validate_outputs.py sub

The collection-health script also has capture and check modes. The workflow captures a baseline before collection and checks the completed output against it.

## 17.6 CI workflow

File: .github/workflows/ci.yml

CI runs on pull requests targeting main and can also be dispatched manually. The job:

1. Sets up .NET 10 and Python 3.
2. Runs all Python self-tests.
3. Builds the collector in Release configuration.
4. Runs parser regression assertions.
5. Installs the pinned Xray binary with checksum verification.
6. Runs network and Xray integration tests.

A documentation-only change still passes through this CI workflow. A green CI result validates the checked-in code and tests; it does not validate the live public sources or prove that the external Worker deployment has been updated.

## 17.7 Recommended change workflow

For source code, ranking, parser, deduplication, probe, validator, or workflow changes:

1. Create a focused branch from current main.
2. Make the smallest coherent change that addresses the underlying behavior.
3. Add regression tests for the original failure and nearby edge cases.
4. Run relevant local tests where practical.
5. Open a pull request.
6. Wait for the PR CI run and inspect the failing step or logs if it fails.
7. Merge only after the intended checks pass and the change is reviewed.
8. Inspect the next full production collection before declaring a runtime behavior change successful.

A PR CI run and a production collection are different levels of validation. Do not claim production success based only on PR checks.

## 17.8 Source contribution guidance

A good source contribution includes:

- Direct public subscription URL.
- Source format and protocol family.
- Evidence that the feed is maintained.
- A short explanation of what it contributes that is not already covered.

Prefer independent upstream repositories over many redundant URLs from the same provider. Do not include private subscription URLs, credentials, API tokens, or other secrets in issues or pull requests.

---

# 18. Troubleshooting and failure recovery

## 18.1 A source returns 404, 403, or repeated failures

Check the source-health report:

- fetch-failed means no attempt succeeded.
- provider failures are recorded separately.
- a permanent 404/410 is not useful to retry repeatedly.
- 429 and retryable server responses can use bounded retry/backoff.

Remove or replace genuinely dead sources through a reviewed change to the Sources list. Do not infer that a source is useful just because its repository exists.

## 18.2 A source fetches successfully but contributes zero nodes

Check whether the report says:

- empty-body;
- fetched-but-unparsed;
- extracted-but-rejected;
- provider-failed-or-unparsed.

This distinguishes an empty feed, missing parser support, unsupported nested provider format, and malformed or filtered entries. Add a parser regression fixture before claiming that a new format is supported.

## 18.3 Everything or top suddenly shrinks

Inspect:

1. Source-health.csv and source-health-trends.csv.
2. The source fetch and parse summary in the Actions log.
3. The DNS resolver-health and circuit-breaker messages.
4. The number of confirmed NXDOMAIN and refused endpoints.
5. Cloudflare/WARP and unsafe resolved-IP counts.
6. The candidate population entering TLS and Xray tests.
7. The collection-health baseline report.

The Everything regression floor is a hard safeguard. Secondary feed reductions are generally warnings because stable and verified populations legitimately change.

Do not lower a health threshold simply to make a run green. First establish why the population changed.

## 18.4 DNS reports many failures

Distinguish NXDOMAIN from timeout, refusal, throttling, and other inconclusive outcomes.

Only an explicit confirmed NXDOMAIN can justify dropping a hostname in the DNS-dead stage. If resolver canaries fail or an emergency threshold is crossed, the workflow should abort and preserve the previous publication.

## 18.5 TCP refusal removes candidates

Review the all-address result for each hostname. A hostname is considered refused only when every resolved address explicitly refuses the configured port. A timeout or unreachable address is not equivalent to a refusal.

If the refusal drop fraction exceeds the circuit-breaker threshold, the filter keeps the candidates and logs the condition.

## 18.6 verified.txt is empty or much smaller than Everything

This is not automatically a collector defect.

verified.txt requires a current-run full Xray round-trip. Many protocols are not eligible for the current Xray adapter, some hosts block the runner, and some profiles may be outside the probe budget.

Check the Xray candidate count, unsupported conversions, resolved-address safety, process startup, stage budget, and actual HTTP round-trip statuses. Use verified_last_good.txt as a clearly labeled historical fallback when available.

## 18.7 TLS passes but Xray does not

This can be expected. TLS proves only that a TLS handshake completed. Xray also needs the protocol configuration, authentication, transport, routing, and tunneled HTTP request to work.

Do not promote TLS-only success into verified.txt.

## 18.8 Edge verification is skipped

A mismatched Worker build label is an intentional no-credit condition, not a reason to weaken validation. The 23 December 2026 v3.5.0 response is historical; production run #1596 on 24 December reported the supported v1.1 label. Check the latest collection log before diagnosing a current deployment.

Check:

- WORKER_URL is configured.
- WORKER_AUTH is configured.
- The Worker has the matching AUTH secret.
- The deployed Worker accepts the current request contract.
- The Worker is reachable and returns valid JSON.
- Its results array contains valid IDs and statuses.
- For custom SNI, the returned SNI confirmation is exact.

If a target fails TCP before TLS, it is not tested by the TLS portion. If SNI confirmation is missing or mismatched for a custom-SNI target, it remains not tested. Do not weaken the SNI acceptance rule to inflate verification counts.

## 18.9 A duplicate profile validator failure appears

Compare only the normalized server/IP, remote port, and secure authentication material. Exact endpoint-auth repeats must collapse even when protocol spelling, transport, TLS/SNI, path, flow, display fragments, query ordering, or non-authentication settings differ. Different servers/IPs, remote ports, or authentication material (UUIDs, passwords, keys, REALITY fields, VLESS server-auth keys, or protocol-specific secrets) must remain distinct.

Check that the earliest valid occurrence in the workflow source list is the one retained, even when a later duplicate has stronger verification or a different protocol/configuration label. Add a shared parser/validator fixture for any URI spelling or opaque format that extracts endpoint or authentication fields incorrectly. Keep validation strict; diagnostics must never print credential-bearing links.

## 18.10 Output branch publication fails with a lease error

The workflow captures the outputs branch SHA before restoring its state. Before publication it verifies that the branch has not advanced unexpectedly.

If another run publishes first, the current run refuses to overwrite the newer snapshot. Rerun a full collection so the new run starts from the latest outputs commit.

Do not force-push main to repair generated data.

## 18.11 GeoIP database load failure

A missing or corrupt required City/Country database should fail the run rather than silently creating an all-Unknown publication. Inspect the database download and load steps and preserve the last good output until the required databases are valid.

## 18.12 Collection succeeded but no new output commit was made

The workflow intentionally skips output publication when the generated tree, state, and copied documentation are unchanged relative to the outputs branch. A successful no-change run is not necessarily a publication failure.

---

# 19. Security, privacy, and operational limitations

Public proxy configurations are third-party network endpoints. Their operators may be unknown and may change or discontinue service at any time.

Important precautions:

- Do not use unknown public proxies for banking, private accounts, confidential work, or other sensitive activity.
- Do not assume encryption to a proxy endpoint makes the operator trustworthy.
- Do not submit personal credentials or private subscription links to the repository.
- Do not commit Worker secrets or other access tokens.
- Treat GeoIP country/city labels as estimates.
- Treat test results as point-in-time observations from the collection runner's network.
- Remember that a node that fails from a datacenter runner may work from a subscriber's ISP, and a node that passes from the runner may fail elsewhere.
- Use configurations only in accordance with applicable laws and third-party terms.

FastNodes is a public aggregation and testing project, not an endorsement of the operators behind individual configurations.

---

# 20. Licensing and generated-data terms

There are two distinct rights layers.

## 20.1 Source code and documentation

The original FastNodes source code and associated documentation covered by the repository license are under the MIT License. See [LICENSE](../LICENSE).

## 20.2 Generated subscription outputs

Generated lists and files under sub/ are subject to [DATA-TERMS.md](../DATA-TERMS.md), only to the extent FastNodes has the legal rights or authority to impose those terms.

The project aggregates configurations from third-party public sources. Public availability does not automatically grant unrestricted redistribution or commercial-use rights. Third-party material remains subject to its own applicable licenses and terms.

FastNodes does not claim ownership of the underlying proxy servers or third-party configuration content merely because it has collected or transformed a copy.

---

# 21. Maintenance checklist and revision policy

The manual is part of the repository documentation and should evolve with the implementation.

## 21.1 Before changing deduplication

- Confirm every parser exposes the normalized advertised endpoint and protocol-specific secure authentication material.
- Confirm the exact workflow source-list order and original line order determine the first valid winner.
- Confirm only secure authentication material (user IDs/passwords, cipher/password, keys, REALITY IDs, VLESS Encryption, VMess alter-ID and obfuscation passwords) is added to endpoint + remote port.
- Confirm protocol spelling, transport, SNI, TLS mode, paths, flow, fingerprints, display labels, DNS/MTU and WireGuard local settings do not split a node.
- Confirm different servers, ports or authentication material remain distinct and DNS answers do not merge hostnames with IP literals.
- Check URI-authority and opaque Base64 endpoint extraction, including WireGuard YAML and .conf exports.
- Add shared C#/Python regression fixtures for the affected authentication format and cross-protocol equal-auth duplicates.
- Keep the independent output validator aligned and strict.

## 21.2 Before changing ranking

- State which evidence class is being changed.
- Preserve the distinction between full round-trip, partial connectivity, and not tested.
- Review the Xray-only top-feed rule and the separate discovery feeds.
- Review IPv6 reservation and native/QUIC reservation behavior.
- Review all source/provider/hostname/transport/protocol caps.
- Check that diversity caps guide selection but do not discard otherwise eligible, distinct Xray-passed profiles when shortlist capacity remains.
- Review the ranking-calibration reports after production runs.

## 21.3 Before changing network filters

- Separate affirmative failure from inconclusive failure.
- Preserve DNS canary checks and circuit breakers.
- Test multi-address hostnames and dual-stack cases.
- Ensure all resolved destinations are checked before connection.
- Keep Cloudflare/WARP filtering separate and run the final independent audit.
- Confirm that a failed optional probe does not become an accidental destructive filter.

## 21.4 Before changing the Worker

- Update the versioned source.
- Preserve authentication checks and bounded concurrency.
- Preserve host/SNI separation.
- Test the actual deployed Worker, not only the repository file.
- Verify SNI at a controlled TLS endpoint.
- Keep secrets out of source control.

## 21.5 Before a production merge

- Run or inspect all relevant PR CI checks.
- Review the changed code and regression tests.
- Do not merge a failing change simply because the manual or README was updated.
- After merge, inspect the next full collection run.
- Confirm final subscription validation, Cloudflare/WARP audit, and outputs publication before calling the production change complete.

## 21.6 Updating this manual

When a code or workflow change affects a documented behavior:

1. Update the relevant manual section in the same pull request.
2. Update the README if the quick-start behavior or public feed catalogue changes.
3. Update the focused operational document if the Worker contract or branch rules change.
4. Update tables of limits and environment variables when constants change.
5. Add or update tests for behavior changes; documentation is not a substitute for regression coverage.
6. Refresh the implementation baseline and reviewed date when the manual is re-audited against a new main commit.

---

# Appendix A: key settings and limits

The values below reflect the baseline revision documented on the cover. They are implementation settings and can change in a future release.

| Setting | Value / behavior |
|---|---|
| FastNodes product release | v1.1 |
| Edge Worker expected build | `fastnodes-worker-v1.1` |
| Runtime target | .NET 10 |
| Production runner | Ubuntu 24.04 |
| Collection schedule | Cloudflare scheduler: five-minute checks, hourly target |
| Collection job timeout | 60 minutes |
| Source concurrency | Up to 30 |
| Source attempts | Up to 3 |
| Source response limit | 64 MiB ordinarily |
| Special large-source limit | 256 MiB for one explicit allowlisted feed |
| Nested provider response limit | 16 MiB |
| Nested providers per source | 8 |
| Nested provider extracted lines per source | 20,000 |
| Top-level request timeout | 25 seconds per attempt |
| Nested provider request timeout | 12 seconds per attempt |
| Xray candidate ceiling | 3,000 |
| Xray stage time budget | 8 minutes |
| TLS stage budget | 8 minutes |
| TLS probe timeout | 4 seconds |
| Edge candidate ceiling | 5,000 |
| Edge batch size | 25 |
| Worker active probe concurrency | 4 |
| Worker per-active-probe timeout | 4 seconds |
| top.txt ceiling | 1,000 |
| top_ipv6.txt ceiling | 1,000 |
| top.txt IPv6 target share | 20% |
| Top evidence-lane target mix | 55% / 30% / 15% |
| top source/provider/hostname/transport/protocol cap ceilings | 5 / 8 / 2 / 30 / 60 |
| top source-lane native/QUIC target | Up to 10% |
| Stable threshold | 3 consecutive runs |
| Presence-history grace misses | 1 |
| Presence/verification streak ceiling | 24 |
| DNS emergency NXDOMAIN breaker | More than 80% |
| TCP refused-drop breaker | More than 20% |
| General subscription part size | 50 MiB |
| Per-file health validator ceiling | 90 MiB |
| Protocol/country/continent/transport/security/profile part line ceiling | 1,000 |

---

# Appendix B: output directory reference

Typical generated directory structure:

    sub/
      top.txt
      top_part2.txt
      top_ipv6.txt
      everything.txt
      everything_part2.txt
      verified.txt
      verified_last_good.txt
      verified_tls.txt
      stable.txt
      curated.txt
      ipv4_only.txt
      ipv6_only.txt
      protocols/
        vless.txt
        vmess.txt
        trojan.txt
        ss.txt
        hysteria2.txt
        wireguard.txt
      countries/
        DE.txt
        NL.txt
      continents/
        Europe.txt
        Asia.txt
      transports/
        tcp.txt
        ws.txt
        grpc.txt
        quic.txt
      security/
        none.txt
        tls.txt
        reality.txt
        native.txt
      vless_encryption/
        none.txt
        mlkem768x25519plus.txt
        authentication/
          x25519.txt
          mlkem768.txt
          none.txt
          other.txt
      profiles/
        vless-ws-none-mlkem768x25519plus.txt
      wireguard/
        001 Example Node.conf
        002 Another Node.conf
      diagnostics/
        source-health.csv
        source-health-trends.csv
        ranking-calibration-summary.csv
        ranking-calibration-samples.csv
        verification-status.csv.gz

This is an illustrative structure. Exact files and numbered parts vary with the current collection. The outputs branch is authoritative.

Persistent state includes:

    state/
      history.json
      verified_last.txt
      ranking-baseline.json
      source-health-history.json
      endpoint-identity-version.txt

The exact state files present can vary with initialization and collection history.

---

# Appendix C: important source files

| Subject | Start here |
|---|---|
| Main orchestration and filtering | [ProxyCollector.cs](../ProxyCollector/Collector/ProxyCollector.cs) |
| Parsing and protocol normalization | [ProxyCollector.Parsing.cs](../ProxyCollector/Collector/ProxyCollector.Parsing.cs) |
| Ranking and generated files | [ProxyCollector.Outputs.cs](../ProxyCollector/Collector/ProxyCollector.Outputs.cs) |
| Source-list normalization | [CollectorConfig.cs](../ProxyCollector/Configuration/CollectorConfig.cs) |
| Source fetching | [SourceFetcher.cs](../ProxyCollector/Services/SourceFetcher.cs) |
| Fetch memory budget | [SourceFetchBudget.cs](../ProxyCollector/Services/SourceFetchBudget.cs) |
| IP and GeoIP resolution | [IPToCountryResolver.cs](../ProxyCollector/Services/IPToCountryResolver.cs) |
| Xray probe support | [XrayConnectivityProbe.cs](../ProxyCollector/Services/XrayConnectivityProbe.cs) |
| Output validator | [validate_outputs.py](../scripts/validate_outputs.py) |
| Collection regression checks | [check_collection_health.py](../scripts/check_collection_health.py) |
| Cloudflare/WARP audit | [audit_cloudflare_warp.py](../scripts/audit_cloudflare_warp.py) |
| Collection workflow | [collect.yml](../.github/workflows/collect.yml) |
| Pull-request CI | [ci.yml](../.github/workflows/ci.yml) |
| Worker source | [fastnodes-worker.js](../cloudflare/fastnodes-worker.js) |
| Worker contract | [EDGE-WORKER-CONTRACT.md](EDGE-WORKER-CONTRACT.md) |
| Branch and publication operations | [REPOSITORY-OPERATIONS.md](REPOSITORY-OPERATIONS.md) |

---

<div align="center">

**FastNodes · Software & Operations Manual · v1.1**

*Collected globally. Verified honestly. Shared openly.*

</div>
