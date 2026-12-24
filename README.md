<div align="center">

# ✦ FastNodes

### Public proxy discovery. Tested with evidence. Published as ready-to-import feeds.

FastNodes collects public proxy configurations, applies deterministic identity and source-priority rules, tests connectivity at multiple evidence levels, and publishes organized subscriptions.

**Release v1.1** · [Subscriptions](https://github.com/rtwo2/FastNodes/tree/outputs/sub) · [Telegram](https://t.me/fastnodes)

<p>
  <a href="https://github.com/rtwo2/FastNodes/stargazers"><img src="https://img.shields.io/github/stars/rtwo2/FastNodes?style=flat-square&label=stars" alt="GitHub stars"></a>
  <a href="https://github.com/rtwo2/FastNodes/network/members"><img src="https://img.shields.io/github/forks/rtwo2/FastNodes?style=flat-square&label=forks" alt="GitHub forks"></a>
  <img src="https://img.shields.io/badge/version-v1.1-2563eb?style=flat-square" alt="Version v1.1">
  <img src="https://img.shields.io/badge/.NET-10-512BD4?logo=dotnet&logoColor=white&style=flat-square" alt=".NET 10">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-16a34a?style=flat-square" alt="MIT License"></a>
  <a href="https://t.me/fastnodes"><img src="https://img.shields.io/badge/Telegram-channel-229ED9?logo=telegram&logoColor=white&style=flat-square" alt="Telegram channel"></a>
</p>

<p align="center">
  <strong>535 prioritized source feeds</strong> · <strong>18 supported protocol families</strong><br>
  <strong>Hourly production target</strong> · <strong>Full-Xray evidence for Top and Verified</strong><br>
  <sub>Inventory snapshot: 24 December 2026. Source counts change as feeds are maintained.</sub>
</p>

<p>
  <a href="https://github.com/rtwo2/FastNodes/tree/outputs/sub"><strong>Browse subscriptions →</strong></a>
  &nbsp; · &nbsp;
  <a href="https://github.com/rtwo2/FastNodes/actions"><strong>Collection history</strong></a>
  &nbsp; · &nbsp;
  <a href="docs/FASTNODES-SOFTWARE-MANUAL.md"><strong>Technical manual</strong></a>
</p>

<sub>Collected globally · Verified honestly · Shared openly</sub>

</div>

---

## Start here

Choose a feed based on the evidence you need. For most people, **Top** is the best first import.

| Feed | Best for | Evidence |
|---|---|---|
| ⚡ **Top** | A short, ranked list to try first | Current-run full Xray proxy round-trip |
| 🛡️ **Verified** | Every configuration that passed the full test | Current-run full Xray proxy round-trip |
| 🔎 **Discovery** | A wider pool when you want more candidates | Parsed and safety-filtered; not a full-Xray success claim |
| 🌐 **Top IPv6** | Configurations tested through IPv6 | Current-run full Xray round-trip over native IPv6 |
| 📚 **Everything** | The broadest filtered catalogue | Validated catalogue; individual reachability varies |

### One-click subscription links

<table>
  <tr>
    <td align="center"><strong>⚡ Top</strong><br><sub>Recommended starting point</sub></td>
    <td><a href="https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/top.txt">Open top.txt</a></td>
  </tr>
  <tr>
    <td align="center"><strong>🛡️ Verified</strong><br><sub>Full Xray passes</sub></td>
    <td><a href="https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/verified.txt">Open verified.txt</a></td>
  </tr>
  <tr>
    <td align="center"><strong>🔎 Discovery</strong><br><sub>Broader candidate pool</sub></td>
    <td><a href="https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/top_discovery.txt">Open top_discovery.txt</a></td>
  </tr>
  <tr>
    <td align="center"><strong>🌐 Top IPv6</strong><br><sub>IPv6 full-Xray passes</sub></td>
    <td><a href="https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/top_ipv6.txt">Open top_ipv6.txt</a></td>
  </tr>
  <tr>
    <td align="center"><strong>🌐 IPv6 Discovery</strong><br><sub>Wider IPv6 candidates</sub></td>
    <td><a href="https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/top_ipv6_discovery.txt">Open top_ipv6_discovery.txt</a></td>
  </tr>
  <tr>
    <td align="center"><strong>📚 Everything</strong><br><sub>Broad filtered catalogue</sub></td>
    <td><a href="https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/everything.txt">Open everything.txt</a></td>
  </tr>
</table>

<details>
<summary><strong>Show copyable raw URLs</strong></summary>

**Top**
~~~text
https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/top.txt
~~~

**Verified**
~~~text
https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/verified.txt
~~~

**Discovery**
~~~text
https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/top_discovery.txt
~~~

**Top IPv6**
~~~text
https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/top_ipv6.txt
~~~

</details>

Generated subscriptions live on the separate **outputs** branch. The source code, tests, and workflows live on **main**.

---

## How FastNodes works

The collection pipeline is designed to be repeatable: network fetches can run concurrently, but candidate processing follows the configured source order.

~~~mermaid
flowchart TD
    A["Priority-ordered public sources"] --> B["Bounded parallel fetching"]
    B --> C["Ordered replay<br/>source rank, then line order"]
    C --> D["Parse, normalize and validate"]
    D --> E["Endpoint + secure-auth identity"]
    E --> F["Safety filters and network diagnostics"]
    F --> G["Connectivity evidence"]
    G --> H["Evidence-aware ranking and diversity"]
    H --> I["Validate generated feeds"]
    I --> J["Publish snapshot to outputs"]
    I --> K["Queue immutable Telegram snapshot"]
    K --> L["Serialized Telegram publisher"]
~~~

### Production cadence

The Cloudflare collection scheduler checks every five minutes, but **the collection target is hourly**. The scheduler uses a lease to prevent overlapping dispatches and allows at most three production attempts in one UTC hour: the initial attempt plus up to two retries.

~~~mermaid
flowchart LR
    A["Cloudflare Cron<br/>5-minute check"] --> B["Scheduler lease + GitHub run inspection"]
    B --> C{"Production run needed?"}
    C -->|No| D["Wait for next check"]
    C -->|Yes| E["Dispatch full collection"]
    E --> F["GitHub Actions"]
    F --> G["Publish validated outputs"]
    G --> H["Telegram queue"]
    H --> I["Single FIFO publisher"]
~~~

The five-minute trigger is a scheduler check, **not** a five-minute proxy collection schedule. Smoke tests are isolated from the production cadence.

---

## Read the test labels correctly

A reachable port or successful TLS handshake does not prove that a proxy tunnel works. FastNodes keeps these outcomes separate.

~~~mermaid
flowchart TD
    A["Parsed candidate"] --> B["Validity and safety filters"]
    B --> C["Discovery pool"]
    B --> D["TLS handshake probe"]
    D --> E["verified_tls.txt"]
    B --> F["Full Xray proxy round-trip"]
    F -->|Expected response and normal TLS validation| G["verified.txt"]
    G --> H["Ranking + diversity controls"]
    H --> I["top.txt"]
    B --> J["Dedicated native-IPv6 lane"]
    J --> K["Full Xray IPv6 round-trip"]
    K --> L["top_ipv6.txt"]
~~~

| Output | What the label actually means |
|---|---|
| **verified.txt** | The proxy completed a full Xray round-trip and returned the expected HTTP 204 response with normal certificate and hostname validation. |
| **top.txt** | A diverse shortlist selected only from current-run full-Xray passes. |
| **verified_tls.txt** | TLS handshake evidence only. It is not proof of a working proxy tunnel. |
| **top_discovery.txt** | A wider candidate pool without a current-run full-Xray success claim. |
| **top_ipv6.txt** | Full Xray passes through native IPv6 addresses. |
| **top_ipv6_discovery.txt** | A wider IPv6-capable candidate pool without IPv6-specific Xray success. |
| **verified_last_good.txt** | Sanitized historical fallback; never presented as current-run verification. |
| **stable.txt** | Presence across consecutive runs; not a reachability guarantee. |
| **everything.txt** | The broad filtered catalogue; entries are not all individually verified. |

**Top stays strict.** TLS-only, edge-only, historical, and untested candidates are not promoted into Top or Verified. Diversity limits may leave Top below its target rather than weakening the evidence threshold.

The IPv6 lane uses native IPv6 destinations for the proxy test. DNS AAAA records, TCP reachability, and TLS handshakes alone do not count as a full Xray pass. Cloudflare WARP may provide IPv6 egress for the test runner; it is not part of a node's identity.

Results describe a particular collection run and network vantage. A configuration that works from the runner may behave differently from another ISP, country, or client.

---

## The two rules that protect the catalogue

### 1. Node identity

A node is identified by the combination of:

**Normalized server/IP + remote port + secure authentication material**

~~~mermaid
flowchart LR
    A["Normalized server / IP"] --> D["Node identity"]
    B["Remote port"] --> D
    C["Secure authentication material"] --> D
~~~

Protocol spelling, transport, TLS/SNI, path, flow, fingerprints, display remarks, URI ordering, and client-local preferences do not create a new identity.

For WireGuard, private keys, public keys, and preshared keys are authentication material. Interface addresses, DNS, MTU, AllowedIPs, keepalive, reserved bytes, and other non-authentication settings do not split identity. The winning configuration is the one exported.

### 2. First valid source occurrence wins

The configured source list is a priority order. The first valid occurrence of an identity owns the catalogue entry and its provenance.

~~~mermaid
flowchart TD
    A["Source 1: first valid identity"] --> B["Stored as winner"]
    C["Source 2: same identity"] --> D["Adds corroboration only"]
    E["Source 3: same identity"] --> D
    D -.->|"Cannot replace winner"| B
    F["Different host, port, or auth"] --> G["Distinct node identity"]
~~~

Fetching may be parallel, but replay follows source rank and line order. A later matching entry may add independent corroboration; it cannot replace the winning link or inherit its verification status.

Ordinary feeds and numbered parts preserve source-winner order. Top and verification feeds use their dedicated evidence and ranking order.

---

## Browse the generated catalogue

All links below point to the **outputs** branch.

### By protocol

[VLESS](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/protocols/vless.txt) ·
[VMess](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/protocols/vmess.txt) ·
[Trojan](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/protocols/trojan.txt) ·
[Shadowsocks](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/protocols/ss.txt) ·
[HTTP](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/protocols/http.txt) ·
[HTTPS](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/protocols/https.txt) ·
[SOCKS](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/protocols/socks.txt) ·
[WireGuard](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/protocols/wireguard.txt)

Supported families also include ShadowsocksR, Hysteria, Hysteria2, TUIC, Naive, AnyTLS, Brook, Snell, Juicity, and Mieru.

Browse the complete [protocol directory](https://github.com/rtwo2/FastNodes/tree/outputs/sub/protocols).

### By network, transport, and profile

- **Transport:** [directory](https://github.com/rtwo2/FastNodes/tree/outputs/sub/transports)
- **Outer security:** [directory](https://github.com/rtwo2/FastNodes/tree/outputs/sub/security)
- **VLESS encryption:** [directory](https://github.com/rtwo2/FastNodes/tree/outputs/sub/vless_encryption)
- **Combined profiles:** [directory](https://github.com/rtwo2/FastNodes/tree/outputs/sub/profiles)
- **Countries:** [directory](https://github.com/rtwo2/FastNodes/tree/outputs/sub/countries)
- **Continents:** [directory](https://github.com/rtwo2/FastNodes/tree/outputs/sub/continents)
- **IPv4 candidates:** [ipv4_only.txt](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/ipv4_only.txt)
- **IPv6 candidates:** [ipv6_only.txt](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/ipv6_only.txt)

HTTP, HTTPS, and SOCKS have dedicated feeds and remain outside shared Top, Verified, and curated outputs. HTTPS here means TLS-protected HTTP CONNECT, not an ordinary website URL. Large feeds may be split into numbered parts; import every matching part for the complete feed.

---

## What keeps collection bounded

| Guardrail | Limit or behavior |
|---|---|
| Aggregate source spool | 2 GiB or 5 million extracted lines per production run |
| Generated output tree | 1 GiB total |
| Individual generated file | 90 MiB maximum |
| Clash/Mihomo YAML | Recursion and nested-option flattening are bounded |
| Edge Worker request body | 64 KiB maximum before JSON parsing |
| Edge evidence | Receives ranking credit only from a supported Worker build label |
| Top and Verified | Require current-run full Xray evidence |

These limits protect the runner and publication process from unexpectedly large or deeply nested inputs. They do not imply that every remote source is trustworthy.

---

## Telegram publishing

Telegram is a downstream publication channel, not a second source of truth.

- Successful collections produce immutable snapshots for Telegram.
- A durable FIFO queue serializes publication, so only one publisher drains the queue at a time.
- A persistent delivery ledger protects against reposting previously delivered configurations.
- Each completed snapshot is checkpointed so interrupted delivery can resume without blindly replaying the whole batch.
- Recovery reconciliation can account for already-confirmed posts without sending them again.

Follow the [Telegram channel](https://t.me/fastnodes) and see the [Telegram publishing guide](docs/TELEGRAM-PUBLISHING.md).

---

## Run it locally

FastNodes targets **.NET 10**.

~~~bash
dotnet build ProxyCollector --configuration Release
dotnet run --configuration Release --project ProxyCollector.Tests
~~~

The integration test project exercises network and Xray behavior. It requires an Xray binary and the **XRAY_BIN** environment variable:

~~~bash
dotnet run --configuration Release --project ProxyCollector.IntegrationTests
~~~

The production workflow pins its Xray release and verifies the downloaded archive checksum before running integration tests.

---

## Project map

| Path | Purpose |
|---|---|
| **ProxyCollector/** | Collector, parsing, normalization, probing, ranking, and output generation |
| **ProxyCollector.Tests/** | Parser and regression tests |
| **ProxyCollector.IntegrationTests/** | Network and Xray integration tests |
| **cloudflare/** | Edge Worker and collection scheduler sources/configuration |
| **scripts/** | Source audits, output validation, health reports, ranking diagnostics, and Telegram tooling |
| **.github/workflows/** | CI, collection, publication, and maintenance workflows |
| **docs/** | Operational guides, contracts, and review reports |
| **CHANGELOG.md** | Release-oriented changes |
| **HISTORY.md** | Longer project history |

---

## Documentation and diagnostics

| Resource | What it covers |
|---|---|
| [Software & operations manual](docs/FASTNODES-SOFTWARE-MANUAL.md) | Collector behavior, evidence, outputs, configuration, troubleshooting |
| [Repository operations](docs/REPOSITORY-OPERATIONS.md) | Branches, permissions, releases, and maintenance |
| [Collection scheduler operations](docs/COLLECTION-SCHEDULER-OPERATIONS.md) | Cloudflare Cron, Durable Object lease, dispatch and recovery |
| [Edge Worker contract](docs/EDGE-WORKER-CONTRACT.md) | Supported build identity and evidence requirements |
| [IPv6 verification and WARP](docs/IPV6-VERIFICATION-WARP.md) | Dedicated IPv6 test lane and runner egress |
| [Telegram publishing](docs/TELEGRAM-PUBLISHING.md) | Queue, snapshots, ledger, and recovery |
| [Source-list maintenance](docs/SOURCE-LIST-MAINTENANCE.md) | Source priority and evidence-based feed retirement |
| [Changelog](CHANGELOG.md) · [Full history](HISTORY.md) | Project changes over time |

For transparency, inspect [Collection Actions](https://github.com/rtwo2/FastNodes/actions), [source-health diagnostics](https://github.com/rtwo2/FastNodes/tree/outputs/sub/diagnostics), and the [generated subscriptions](https://github.com/rtwo2/FastNodes/tree/outputs/sub).

---

## Compatible clients

Examples include **NekoBox**, **v2rayNG**, and **Hiddify** on Android; **v2rayN** and **NekoRay** on Windows; and **Streisand** or **Shadowrocket** on iOS. Protocol support varies by client, especially for less common protocols and mixed subscriptions.

---

## Safety and responsible use

FastNodes aggregates public configurations. It does not own, operate, or control the servers.

- Public nodes may be slow, overloaded, modified, monitored by their operators, or taken offline without notice.
- A successful test does not establish the operator's identity, privacy practices, or future behavior.
- Do not use unknown public nodes for sensitive accounts, private credentials, confidential activity, or traffic you would not trust to an independent operator.
- DNS and safety filters reflect information available during collection; they cannot guarantee future endpoint behavior.
- Use configurations and services in compliance with local laws and applicable rules.

## Contributing

Useful, maintained sources matter more than a large raw source count. Open an [issue](https://github.com/rtwo2/FastNodes/issues) or pull request with the direct public subscription URL, format/protocol, and evidence that the source is maintained and contributes usable configurations.

Please preserve source-list ordering: it determines the first-source winner. Do not submit private subscription URLs, credentials, or access tokens.

## License and generated data

FastNodes source code and documentation are licensed under the [MIT License](LICENSE). Generated subscriptions are also subject to [DATA-TERMS.md](DATA-TERMS.md), to the extent FastNodes has authority to impose those terms. Third-party content remains subject to its own terms.

---

<div align="center">

**FastNodes v1.1**

[Repository](https://github.com/rtwo2/FastNodes) ·
[Subscriptions](https://github.com/rtwo2/FastNodes/tree/outputs/sub) ·
[Actions](https://github.com/rtwo2/FastNodes/actions) ·
[Telegram](https://t.me/fastnodes)

<sub>Find a feed. Understand its evidence. Import with care.</sub>

</div>
