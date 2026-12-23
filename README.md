<div align='center'>

# ✦ FastNodes

## Collection safety limits

- Aggregate source spool: **2 GiB / 5 million extracted lines** per production run.
- Generated output tree: **1 GiB total**, with a **90 MiB per-file** ceiling.
- Clash YAML parsing is recursion-limited and nested-option flattening is bounded.
- Cloudflare Worker requests are limited to **64 KiB** before JSON parsing.
- Edge TLS results receive ranking credit only from the supported Worker build label.


### Public proxy discovery, collected methodically.

A global collector for public proxy configurations — parsed, safety-filtered, tested with explicit evidence, and published as ready-to-import feeds.

**Release v1.1** · [Subscriptions](https://github.com/rtwo2/FastNodes/tree/outputs/sub) · [Actions](https://github.com/rtwo2/FastNodes/actions) · [Telegram operations](docs/TELEGRAM-PUBLISHING.md)

*Find a feed. Import it. Know what its test labels actually mean.*

</div>

---

## Start here

Copy a subscription URL into a compatible V2Ray/Xray client. No account or API token is required.

| Feed | What to expect | Open |
|---|---|---|
| ⚡ **Top** | Current-run full Xray passes, ranked with diversity controls | [top.txt](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/top.txt) |
| 🛡️ **Verified** | Every current-run full Xray proxy round-trip pass | [verified.txt](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/verified.txt) |
| 🔎 **Discovery** | Broader candidates without a full-Xray success claim | [top_discovery.txt](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/top_discovery.txt) |
| 🌐 **Top IPv6** | Full Xray passes through native IPv6 | [top_ipv6.txt](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/top_ipv6.txt) |
| 🌐 **IPv6 discovery** | Wider IPv6-capable candidate pool | [top_ipv6_discovery.txt](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/top_ipv6_discovery.txt) |
| 📚 **Everything** | Broad catalogue after parsing and safety filters | [everything.txt](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/everything.txt) |

<details>
<summary><strong>Copyable URLs</strong></summary>

**Top**
```text
https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/top.txt
```
**Verified**
```text
https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/verified.txt
```
**Discovery**
```text
https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/top_discovery.txt
```
</details>

## Read the evidence correctly

A TLS handshake is useful signal, but it does **not** prove that proxy traffic works.

| Output | Meaning |
|---|---|
| `verified.txt` | Current-run Xray proxy round-trip completed and returned expected HTTP 204 with normal certificate/hostname validation. |
| `top.txt` | Diverse shortlist selected only from current-run full-Xray passes. |
| `verified_tls.txt` | TLS handshake only; certificate identity is not validated at this stage. |
| `top_discovery.txt` | Wider candidates without a current-run full-Xray pass. |
| `top_ipv6.txt` | Current-run full Xray pass through a native IPv6 address. |
| `top_ipv6_discovery.txt` | Wider IPv6-capable candidates without IPv6-specific Xray success. |
| `verified_last_good.txt` | Sanitized historical fallback, never labelled as current-run verification. |
| `stable.txt` | Presence across consecutive runs; not a reachability promise. |
| `everything.txt` | Broad first-source-winner catalogue; many entries are not individually verified. |

**Top stays strict.** TLS-only, edge-only, historical, and untested candidates are never promoted into Top or Verified. Diversity limits can leave Top below its target rather than weakening its evidence threshold.

The dedicated IPv6 lane considers up to **1,000 additional unique IPv6-capable hosts** with a separate **six-minute ceiling**. Probes are pinned to native IPv6 addresses. DNS AAAA, TCP reachability, or TLS alone never counts as a full Xray pass.

Results describe a particular collection and network vantage. Nodes can disappear or behave differently from another ISP or country.

## The two catalogue rules

1. **Node identity:** normalized server/IP + remote port + secure authentication material.
2. **Winner:** the first valid occurrence in configured source-list order wins across the repository.

These rules apply to ingestion, catalogue, corroboration, history, verification attribution, category outputs, output validation, and Telegram semantic delivery. Later matching entries may add independent corroboration, but cannot replace the winning link or inherit its verification status.

Protocol spelling, transport, SNI/TLS, path, flow, fingerprints, display remarks, URI ordering, and client-local preferences do not split a node. Different servers/IPs, ports, or secure authentication values remain distinct.

For WireGuard, private/public/preshared keys are authentication material. Interface addresses, DNS, MTU, AllowedIPs, keepalive, reserved bytes, and other non-authentication settings do not split identity. The first winner's configuration is exported.

## How collection works

```mermaid
flowchart TD
    A[Priority-ordered public sources] --> B[Bounded parallel fetching]
    B --> C[Ordered replay: source rank, then line order]
    C --> D[Parse, normalize and validate]
    D --> E[Node identity: host/IP + port + secure auth]
    E --> F[Safety filters and network diagnostics]
    F --> G[TLS / full Xray / native-IPv6 Xray evidence]
    G --> H[Evidence-aware ranking and diversity]
    H --> I[Validate and publish feeds]
    H --> J[Immutable Telegram snapshot queue]
```

Fetching is parallel for efficiency, but candidate replay follows configured source order. This keeps winner selection deterministic.

```mermaid
flowchart LR
    A[First valid entry] --> B[Winning link + provenance]
    C[Later same-identity entry] --> D[Corroboration only]
    D -. never replaces .-> B
```

Ordinary feeds and numbered parts preserve source-winner order. Top and verification feeds use their dedicated evidence/ranking order.

## Browse the collection

Generated feeds are published on the separate [outputs branch](https://github.com/rtwo2/FastNodes/tree/outputs/sub); source code, tests, and workflows remain on `main`.

**Protocols:** [VLESS](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/protocols/vless.txt) · [HTTP](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/protocols/http.txt) · [HTTPS](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/protocols/https.txt) · [SOCKS](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/protocols/socks.txt) · [WireGuard](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/protocols/wireguard.txt)

Supported families include VLESS, VMess, Trojan, Shadowsocks, ShadowsocksR, HTTP(S), SOCKS4/4a/5, Hysteria, Hysteria2, TUIC, Naive, AnyTLS, Brook, Snell, Juicity, Mieru, and WireGuard. Browse the [protocol directory](https://github.com/rtwo2/FastNodes/tree/outputs/sub/protocols).

More dimensions: [transports](https://github.com/rtwo2/FastNodes/tree/outputs/sub/transports) · [security](https://github.com/rtwo2/FastNodes/tree/outputs/sub/security) · [VLESS Encryption](https://github.com/rtwo2/FastNodes/tree/outputs/sub/vless_encryption) · [profiles](https://github.com/rtwo2/FastNodes/tree/outputs/sub/profiles) · [countries](https://github.com/rtwo2/FastNodes/tree/outputs/sub/countries) · [continents](https://github.com/rtwo2/FastNodes/tree/outputs/sub/continents) · [IPv4](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/ipv4_only.txt) · [IPv6](https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/ipv6_only.txt)

HTTP, HTTPS, and SOCKS have dedicated feeds and remain outside shared Top, Verified, and curated outputs. HTTPS is TLS-protected HTTP CONNECT, not an ordinary website URL. Large feeds may be split into numbered parts; import every matching part for the complete feed.

## Telegram and transparency

Telegram consumes immutable snapshots from successful collection runs. A durable FIFO queue serializes publishing; a persistent ledger prevents reposting exact links or endpoint-auth-equivalent nodes. Each successful send is checkpointed so interrupted publication can resume.

Follow [Collection Actions](https://github.com/rtwo2/FastNodes/actions) and browse [source-health diagnostics](https://github.com/rtwo2/FastNodes/tree/outputs/sub/diagnostics).

## Guides and project history

- [Software & operations manual](docs/FASTNODES-SOFTWARE-MANUAL.md)
- [Repository operations and release versioning](docs/REPOSITORY-OPERATIONS.md)
- [Cloudflare edge Worker contract](docs/EDGE-WORKER-CONTRACT.md)
- [Collection scheduler operations](docs/COLLECTION-SCHEDULER-OPERATIONS.md)
- [Telegram publishing](docs/TELEGRAM-PUBLISHING.md)
- [Changelog](CHANGELOG.md) · [Full project history](HISTORY.md)

## Compatible clients

Examples include NekoBox, v2rayNG, and Hiddify on Android; v2rayN and NekoRay on Windows; Streisand or Shadowrocket on iOS. Support varies by client, especially for less common protocols and mixed subscriptions.

## Important safety notes

- FastNodes aggregates public configurations; it does not own, operate, or control proxy servers.
- Public nodes may be slow, overloaded, modified, monitored by their operators, or taken offline at any time.
- Do not use unknown public nodes for sensitive accounts, private credentials, confidential activity, or traffic you would not trust to an independent operator.
- A successful test does not establish the operator's identity, privacy practices, or future behavior.
- DNS and safety filters reflect information available during collection; they cannot guarantee future endpoint behavior.
- Use configurations and services in compliance with local laws and applicable rules.

## Contributing and terms

Good sources matter more than a large raw source count. Open an [issue](https://github.com/rtwo2/FastNodes/issues) or PR with the direct subscription URL, format/protocol, and evidence that it is maintained and contributes usable configurations. Never post private subscription URLs, credentials, or access tokens.

Original FastNodes source code and documentation are licensed under the [MIT License](LICENSE). Generated subscriptions are also subject to [DATA-TERMS.md](DATA-TERMS.md), to the extent FastNodes has authority to impose those terms. Third-party content remains subject to its own terms.

---

<div align='center'>

**FastNodes v1.1** · [Repository](https://github.com/rtwo2/FastNodes) · [Subscriptions](https://github.com/rtwo2/FastNodes/tree/outputs/sub) · [Latest collection](https://github.com/rtwo2/FastNodes/actions/workflows/collect.yml)

*Collected globally. Verified honestly. Shared openly.*

</div>