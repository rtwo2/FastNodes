<div align="center">

# ✦ FastNodes

### A little less hunting. A lot more connecting. ♡

**A global, automatically refreshed collection of public proxy configurations — carefully filtered, honestly tested, and neatly organized.**

[![CI](https://github.com/rtwo2/FastNodes/actions/workflows/ci.yml/badge.svg)](https://github.com/rtwo2/FastNodes/actions/workflows/ci.yml)
[![Collection](https://img.shields.io/github/actions/workflow/status/rtwo2/FastNodes/collect.yml?label=collection&logo=githubactions)](https://github.com/rtwo2/FastNodes/actions/workflows/collect.yml)
[![Stars](https://img.shields.io/github/stars/rtwo2/FastNodes?style=flat&logo=github)](https://github.com/rtwo2/FastNodes/stargazers)
[![License](https://img.shields.io/badge/code-MIT-8b7cf6.svg)](LICENSE)
[![Refresh](https://img.shields.io/badge/refresh-automatic-38a169.svg)](https://github.com/rtwo2/FastNodes/actions/workflows/collect.yml)

<br>

**Pick a feed&nbsp; → &nbsp;Copy its URL&nbsp; → &nbsp;Import&nbsp; → &nbsp;Enjoy**

[Get started](#-get-started) · [Featured feeds](#-the-good-stuff) · [Verification](#-what-does-verified-mean) · [All subscriptions](#-the-full-collection) · [How it works](#-under-the-hood) · [Full software manual](https://github.com/rtwo2/FastNodes/blob/main/docs/FASTNODES-SOFTWARE-MANUAL.md) · [Telegram publishing setup](docs/TELEGRAM-PUBLISHING.md)

</div>

---

## ♡ Get started

No account, token, or setup wizard needed.

1. Choose a subscription below. **Top ranked** is a good place to start.
2. Copy the raw URL (or open the file and copy its address).
3. In your client, select **Add subscription** / **Import from URL**, paste it, and update.

Works with compatible V2Ray / Xray clients. Individual protocol support depends on your app.

Generated subscriptions are published on the [`outputs` branch](https://github.com/rtwo2/FastNodes/tree/outputs); source code, tests and CI stay on `main`.

## ✨ The good stuff

A few useful feeds, without making you dig through the whole collection.

| Feed | A good choice when you want… | Open |
|:--|:--|:--:|
| ⚡ **Top ranked** | Current-run full Xray round-trip passes, ranked with diversity-aware backfill | [top.txt](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/top.txt) |
| 🛡️ **Xray verified** | The complete set of profiles that passed a current-run Xray proxy round-trip | [verified.txt](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/verified.txt) |
| 🔎 **Discovery** | A wider pool without a current-run full Xray pass | [top_discovery.txt](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/top_discovery.txt) |
| 🌐 **Top IPv6** | Profiles that completed a current-run full Xray round-trip over an IPv6 address | [top_ipv6.txt](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/top_ipv6.txt) |
| 🌐 **IPv6 discovery** | IPv6-capable candidates without an IPv6-specific Xray pass (some may have passed over IPv4) | [top_ipv6_discovery.txt](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/top_ipv6_discovery.txt) |
| 📦 **Everything** | The broad collection after parsing and safety filters | [everything.txt](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/everything.txt) |

<details>
<summary><strong>♡ Show copy-and-paste subscription URLs</strong></summary>

**Top ranked**
```text
https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/top.txt
```

**Xray verified**
```text
https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/verified.txt
```

**Discovery**
```text
https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/top_discovery.txt
```

**Top IPv6**
```text
https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/top_ipv6.txt
```

**IPv6 discovery**
```text
https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/top_ipv6_discovery.txt
```

**Everything**
```text
https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/everything.txt
```
</details>

> **Tiny tip:** Start with Top ranked for current Xray evidence. Use Discovery for more candidates, or IPv6 discovery when you need IPv6 alternatives.

## 🔎 What does “verified” mean?

We keep different kinds of evidence separate. A TLS handshake is useful, but it is **not** the same as proving that proxy traffic works.

| Feed | What the label actually means |
|:--|:--|
| `verified.txt` | Xray completed a proxy round-trip over HTTPS with normal certificate/hostname validation and received the expected **HTTP 204** response during the current run. It may be empty when nothing passes. |
| `verified_tls.txt` | A TLS handshake completed during the current run using the configured SNI. The probe intentionally does not validate certificate identity, so this is partial connectivity evidence, not proof of server identity or a working proxy. |
| `top.txt` | Current-run full Xray round-trip passes only, ranked with IPv6 preference and diversity-aware backfill. |
| `top_discovery.txt` | Wider candidate pool without a current-run full Xray round-trip pass. |
| `top_ipv6.txt` | Current-run full Xray round-trip passes from the IPv6-capable pool. |
| `top_ipv6_discovery.txt` | Wider IPv6-capable candidate pool without current Xray success. |
| `stable.txt` | The selected endpoint-auth node identity has appeared in at least three consecutive collection runs. Any missing run resets its presence streak. Persistence is not a promise of reachability. |
| `curated.txt` | Trusted-source candidates, or candidates that are both stable and TLS-verified. |
| `everything.txt` | One first-source-priority representative per endpoint + secure-authentication node identity that survives parsing and safety filters. Transport, protocol spelling, SNI, paths, display metadata, and client-local settings do not create extra copies. Many entries are not individually verified. |

### How the ranking stays balanced

The selector uses evidence tiers when it is given a mixed candidate pool, but those tier targets are not a promise about the final feed percentages. **Top is deliberately stricter:** `top.txt` and `top_ipv6.txt` include only profiles that completed a full Xray proxy round-trip in the current run. Candidates with TLS-only, source, or stability evidence stay in the discovery feeds.

The Xray verifier also reserves a separate, bounded IPv6-priority lane for up to 500 additional unique IPv6-capable hosts outside the general top-3,000 candidate pool. This improves family coverage without changing the pass criteria: `top_ipv6.txt` still requires the complete Xray proxy round-trip through a native IPv6 address. A direct runner IPv6-egress preflight is diagnostic only and never counts as proxy verification.

Diversity limits are applied to source, provider, hostname, transport, and protocol groups. For the source dimension, a node may be credited to one of the distinct repositories/providers that corroborated it when its first-winner source is already at quota. This changes only diversity accounting: the first source-list winner's link and provenance remain unchanged, and each node is still selected once. Other caps are not bypassed to pad a shortlist, so Top can contain fewer than 1,000 entries when the verified candidates cannot satisfy those limits. The run diagnostics report which limits constrained the selection.

### Node identity and endpoint safety

FastNodes keeps one published entry for each **node identity**: normalized server/IP + remote port + secure authentication material. It is not keyed by every connection variant or cosmetic share-link difference. The first valid occurrence in the configured Sources list wins; later equivalent copies add corroboration but never replace that winner.

Authentication material includes protocol user IDs/passwords, Shadowsocks cipher-plus-password, WireGuard private/public/preshared keys, VLESS server-auth material (including REALITY and VLESS Encryption keys), VMess nonzero alter-ID, and protocol-specific obfuscation passwords. Protocol spelling, transport, TLS/SNI, paths, flow, fingerprints, display labels, URI ordering, DNS/MTU options and other client-local settings are ignored by node identity. Different ports, servers, or secure authentication material remain separate. The same rule is used for history, source corroboration, the catalogue, fallback feeds, and output validation.

Endpoint-level safety checks use the same normalized host/port destination. DNS and TCP refusal results apply to the shared network destination. Because source-order selection keeps one authentication-equivalent winner, a later transport/SNI variant does not replace it. TLS and Cloudflare edge handshake results are coalesced by endpoint plus effective SNI because SNI changes the handshake request.

The everything catalogue and its protocol, country, continent, transport, security, VLESS Encryption, and combined-profile categories are projections of the node catalogue. Transport/security folders describe the retained first-source representation; they do not preserve another configuration that has the same endpoint and authentication. This applies to all supported protocol families, not just VLESS.

**Top-feed evidence is intentionally stricter than discovery.** top.txt and top_ipv6.txt contain only profiles with a full Xray proxy round-trip pass in the current run. The same source, provider, hostname, transport, and protocol diversity caps apply during selection and backfill. Source quota accounting can use a corroborating repository/provider group without changing the first-source winner; insufficient candidates that satisfy the remaining caps can still leave a feed below its target. top_discovery.txt and top_ipv6_discovery.txt hold candidates without current Xray success; TLS-only or source/stability evidence is never presented as a full round-trip pass.

**A test result is a snapshot, not a promise.** Reachability can change after collection, and results depend on the runner network location. A node that fails from the runner may still work from your ISP or country.

The Cloudflare edge check sends each target effective TLS SNI separately from its endpoint hostname. A custom-SNI result is credited only when the Worker applies and echoes the exact requested SNI. The edge Worker also requires certificate authorization, so its pass is stricter than the handshake-only verified_tls.txt check. See [the Worker contract](docs/EDGE-WORKER-CONTRACT.md) and [Worker tests](cloudflare/worker-core.test.mjs) before deploying an update.

### Protocol note: Mieru

FastNodes supports Mieru's human-readable `mierus://` simple-share format, including repeated port/protocol bindings expanded into separate TCP or UDP nodes. Supported sing-box and Clash Mieru definitions are also converted. Binary protobuf shares preserve MTU, multiplexing, handshake mode and traffic-pattern settings when converting to the official simple-share format. Profiles that require the optional proxy dialer are skipped rather than silently converted into direct connections.


## 🗂️ The full collection

WireGuard `.conf` and Clash/Mihomo YAML exports preserve source MTU and persistent-keepalive values when supplied. AmneziaWG `reserved` bytes are retained in the Clash YAML feed; the standard WireGuard `.conf` format has no equivalent directive.

All generated subscriptions live in:

```text
https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/
```

### Quality & history

| File | What's inside |
|:--|:--|
| `top.txt` | Globally ranked shortlist |
| `top_ipv6.txt` | Ranked IPv6-capable shortlist |
| `verified.txt` | Current-run full Xray round-trip results; may be empty |
| `verified_last_good.txt` | Sanitized historical snapshot; not a current verification claim |
| `verified_tls.txt` | TLS-handshake results |
| `stable.txt` | Profiles present across consecutive runs |
| `curated.txt` | Trusted-source or stable-plus-TLS candidates |
| `everything.txt` | Broad collection; see the part-file note below |

### IPv4 & IPv6

| File | What's inside |
|:--|:--|
| [`ipv4_only.txt`](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/ipv4_only.txt) | Profiles with at least one resolved IPv4 address |
| [`ipv6_only.txt`](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/ipv6_only.txt) | Profiles with at least one resolved IPv6 address; broader than the 1,000-entry Top IPv6 shortlist |

Dual-stack hostnames can appear in both. These lists describe DNS address-family support, not guaranteed proxy connectivity over that family.

### By protocol

Browse the [protocol directory](https://github.com/rtwo2/FastNodes/tree/outputs/sub/protocols).

**VLESS · VMess · Trojan · Shadowsocks · ShadowsocksR · HTTP · HTTPS · SOCKS4/4a/5 · Hysteria · Hysteria2 · TUIC · Naive · AnyTLS · Brook · Snell · Juicity · Mieru · WireGuard**

Example:

```text
https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/protocols/vless.txt
```

WireGuard also has two additional exports:

- [Clash-compatible YAML](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/protocols/wireguard.txt)
- [Individual WireGuard configuration files](https://github.com/rtwo2/FastNodes/tree/outputs/sub/wireguard), for compatible WireGuard clients

HTTP and HTTPS proxy outbounds are published separately as
[`protocols/http.txt`](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/protocols/http.txt)
and [`protocols/https.txt`](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/protocols/https.txt).
HTTPS means an HTTP CONNECT proxy protected by TLS, not an ordinary website URL.
[`protocols/socks.txt`](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/protocols/socks.txt)
combines SOCKS4, SOCKS4a, SOCKS5 and unversioned SOCKS entries; version-specific
feeds remain available when a source provides them. HTTP(S) and SOCKS5 can receive
full Xray round-trip verification at the probe layer, but HTTP, HTTPS and every
SOCKS version are intentionally kept out of the shared `top*`, `verified*` and
`curated.txt` feeds. Use their protocol-specific feeds instead. This separation
applies even when a node has test results or corroborating sources.

### By country & continent

- [Country feeds](https://github.com/rtwo2/FastNodes/tree/outputs/sub/countries) use two-letter country codes, such as `countries/DE.txt`.
- [Continent feeds](https://github.com/rtwo2/FastNodes/tree/outputs/sub/continents) group candidates by GeoIP-estimated continent.

GeoIP labels are best-effort estimates, not proof of a server's physical location.

### By transport, outer security & VLESS Encryption

These are separate dimensions, so you can compare connection styles without confusing a transport with an encryption layer:

| Directory | What it groups |
|:--|:--|
| [`transports/`](https://github.com/rtwo2/FastNodes/tree/outputs/sub/transports) | `tcp`, `ws`, `grpc`, `h2`, `httpupgrade`, `xhttp`, `quic`, `udp`, and other recognized transports |
| [`security/`](https://github.com/rtwo2/FastNodes/tree/outputs/sub/security) | Outer security: `none`, `tls`, `reality`, protocol-native, or other |
| [`vless_encryption/`](https://github.com/rtwo2/FastNodes/tree/outputs/sub/vless_encryption) | VLESS Encryption: `none`, `mlkem768x25519plus`, or other; includes authentication sub-feeds |
| [`profiles/`](https://github.com/rtwo2/FastNodes/tree/outputs/sub/profiles) | Combined protocol + transport + outer-security + VLESS-Encryption profiles |

Examples:

- [WebSocket transport](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/transports/ws.txt)
- [TCP transport](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/transports/tcp.txt)
- [No outer TLS/REALITY](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/security/none.txt)
- [Outer TLS](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/security/tls.txt)
- [VLESS ML-KEM hybrid Encryption](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/vless_encryption/mlkem768x25519plus.txt)
- [VLESS + WebSocket + no outer TLS + ML-KEM](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/profiles/vless-ws-none-mlkem768x25519plus.txt)
- [ML-KEM handshake + X25519 authentication](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/vless_encryption/authentication/x25519.txt)
- [ML-KEM handshake + ML-KEM-768 authentication](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/vless_encryption/authentication/mlkem768.txt)

**Important:** `ws` and `tcp` are transports, not encryption methods. `security/none` means no *outer* TLS/REALITY layer; a VLESS profile in that feed can still use the independent VLESS Encryption layer. The `mlkem768x25519plus` method is the hybrid ML-KEM-768 + X25519 VLESS Encryption handshake. Its final authentication token can use either X25519 (32 decoded bytes) or ML-KEM-768 (1,184 decoded bytes); both remain within the post-quantum handshake mode, but only the latter uses ML-KEM for the server-authentication key.

These feeds are projections of the selected node catalogue. Transport and security labels remain useful for browsing, but two entries with the same endpoint and secure authentication collapse to the first source-list winner even when their transport, outer security, SNI, or path differs. Different credentials or server-authentication keys remain separate across all supported protocol families.

### Source priority and part ordering

The master catalogue and ordinary category feeds retain configured source-list
winner order. The first valid occurrence from the highest-priority source wins,
and that order carries through protocol, country, continent, transport, security,
VLESS-encryption, profile, address-family and WireGuard outputs. When an ordinary
feed is split, its base `.txt` file contains the earliest source-priority entries;
`_part2.txt` and later parts continue in that same order. Top and verification
feeds retain their dedicated evidence/ranking order instead.

### Big feeds, little pieces

GitHub has file-size limits, so large subscriptions are split automatically:

- Global feeds use files such as `everything.txt`, `everything_part2.txt`, and `everything_part3.txt`. Each part is capped at **50 MiB**.
- Large history feeds, such as `stable.txt`, may also have numbered parts.
- Protocol, country, continent, transport, security, VLESS-encryption, and combined-profile feeds are split when they exceed **1,000 entries**.

The base file contains only its first part. To import the **complete** feed, add every matching part separately in your client. The [subscription directory](https://github.com/rtwo2/FastNodes/tree/outputs/sub) shows which parts currently exist.

## 📱 Compatible clients

Some popular options:

| Platform | Examples |
|:--|:--|
| Android | NekoBox, v2rayNG, Hiddify |
| Windows | v2rayN, NekoRay, other compatible V2Ray/Xray clients |
| iOS | Streisand, Shadowrocket, other compatible clients |

Client support varies by app and version. A client may not understand every protocol in a mixed subscription.

## ⚙️ Under the hood

The collection workflow runs automatically on a schedule and can also be triggered by collector-code changes.

```text
Public sources
     ↓
Fetch & expand provider feeds
     ↓
Decode & parse supported formats
     ↓
Normalize, deduplicate & apply safety filters
     ↓
DNS / TCP / TLS / Xray / available edge checks
     ↓
Rank, diversify, validate & publish
```

In practice, the collector:

1. **Collects** public subscriptions and nested proxy-provider feeds.
2. **Decodes** supported share links, Base64 subscriptions, JSON, Clash YAML, sing-box formats, and WireGuard configurations.
3. **Normalizes** service profiles and filters malformed, placeholder, private/reserved, blacklisted, and detected Cloudflare/WARP endpoints.
4. **Verifies** DNS/TCP safety, TLS handshakes, Xray end-to-end behavior, and available second-vantage edge checks.
5. **Ranks and publishes** categorized feeds with evidence-aware scoring and diversity controls.

The pipeline uses bounded source fetching, vetted destination addresses, dual-stack connection handling, staged output generation, and validation before publication.

## 📊 Transparency & diagnostics

You can follow each collection in the [Actions workflow](https://github.com/rtwo2/FastNodes/actions/workflows/collect.yml). Machine-readable reports are published in [`sub/diagnostics/`](https://github.com/rtwo2/FastNodes/tree/outputs/sub/diagnostics).

| Report | What it tells you |
|:--|:--|
| [`source-health.csv`](https://github.com/rtwo2/FastNodes/blob/outputs/sub/diagnostics/source-health.csv) | Fetching, parsing, first-winner contribution, distinct-source corroboration, and provider outcomes per source |
| [`source-health-trends.csv`](https://github.com/rtwo2/FastNodes/blob/outputs/sub/diagnostics/source-health-trends.csv) | Source health across recent runs, including last-seen time and whether each feed is still in the current source list |
| [`ranking-calibration-summary.csv`](https://github.com/rtwo2/FastNodes/blob/outputs/sub/diagnostics/ranking-calibration-summary.csv) | How previous score bands performed in later Xray checks |
| [`verification-status.csv.gz`](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/diagnostics/verification-status.csv.gz) | Candidate-level evidence, test status, and ranking details |
| [`verified-latency.csv`](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/diagnostics/verified-latency.csv) | Full Xray round-trip time for each current-run verified config, keyed by the SHA-256 of its exact share link |

Diagnostics help with manual review. A flagged source is not automatically removed, and ranking weights are not automatically changed just because a report finds an anomaly.

## ⚠️ A few important things

- FastNodes aggregates public configurations. **It does not own, operate, or control the proxy servers.**
- Public nodes are shared infrastructure. They may be slow, overloaded, modified, monitored by their operators, or taken offline at any time.
- Avoid using unknown public nodes for sensitive accounts, private credentials, confidential activity, or traffic you would not trust to an independent operator.
- A successful test only describes the tested endpoint at that time. It does not establish the operator's identity, privacy practices, or future behavior.
- Detected Cloudflare/WARP endpoints are excluded from published outputs. DNS can change after collection, so no static audit can guarantee future endpoint behavior.
- Use configurations and services in compliance with local laws and applicable rules.

## 🧡 Contributing

Good sources matter more than a huge source count. Want to suggest one? Open an [issue](https://github.com/rtwo2/FastNodes/issues) or pull request with:

- The direct subscription URL.
- The format or protocol it provides.
- Evidence that it is maintained and contributes usable configurations.

Please don't post private subscription URLs, credentials, or personal access tokens.

## 📄 License & data terms

The original FastNodes source code and associated documentation are licensed under the [MIT License](LICENSE).

Generated subscription lists and files under `sub/` are subject to [`DATA-TERMS.md`](DATA-TERMS.md), to the extent FastNodes has the rights or legal authority to impose those terms. Third-party content remains subject to its own applicable licenses and terms.

---

<div align="center">

### Thanks for stopping by ✦

**FastNodes** · [Repository](https://github.com/rtwo2/FastNodes) · [Subscriptions](https://github.com/rtwo2/FastNodes/tree/outputs/sub) · [Latest collection](https://github.com/rtwo2/FastNodes/actions/workflows/collect.yml)

*Collected globally. Verified honestly. Shared openly.* ♡

</div>
