# Free Cloudflare WARP IPv6 verification

## Purpose

GitHub-hosted Ubuntu runners used by FastNodes do not consistently have a direct IPv6 route. DNS AAAA records and IPv6 discovery therefore cannot by themselves provide the network path needed for a full Xray test.

FastNodes now uses Cloudflare's free consumer WARP client as a temporary IPv6 egress route for the dedicated Xray IPv6 lane. This requires no VPS, no persistent self-hosted runner, no Cloudflare Workers Paid upgrade, no Zero Trust organization, and no repository secrets.

The Linux WARP client is installed from Cloudflare's official package repository. The workflow registers the disposable runner with the consumer client and accepts the client terms using `warp-cli --accept-tos`; this was explicitly approved by the repository owner.

## Scope of the tunnel

WARP is deliberately **not connected** during:

- source fetching and nested-provider retrieval;
- parsing, source-order winner selection, DNS safety checks, GeoIP and TCP checks;
- the ordinary preferred-address and IPv4 alternate Xray batches;
- output generation and publication.

The collector connects WARP only after the ordinary Xray batches, immediately before the dedicated IPv6-priority Xray lane. It then verifies that:

1. an IPv6-only HTTPS request succeeds (`curl -6`);
2. Cloudflare's trace endpoint reports `warp=on`;
3. the reported egress address is a public IPv6 address.

The collector then runs Xray with each proxy endpoint pinned to a resolved IPv6 literal. General-pool IPv6 candidates deferred from the ordinary lane are included, along with up to **1,000 additional unique IPv6-capable hosts** outside that pool. The dedicated IPv6 lane has its own **six-minute budget**, independent of the eight-minute general Xray lane. Distinct endpoint/auth node identities remain distinct.

WARP is disconnected in a `finally` cleanup path after the IPv6 lane. The GitHub Actions workflow also performs an unconditional best-effort disconnect after the collector step, covering unexpected collector exits.

## Verification standard is unchanged

The WARP preflight proves only that the runner has an IPv6 route through Cloudflare. It does **not** verify a proxy and does not promote any candidate.

A profile can set `XrayVerifiedIpv6` only after the existing full Xray proxy test succeeds through its pinned IPv6 endpoint:

- Xray starts the real proxy outbound;
- the local SOCKS5 inbound handshake succeeds;
- Xray connects to the advertised proxy endpoint using IPv6;
- the probe completes TLS with normal certificate-chain and hostname validation;
- the HTTPS request to `www.gstatic.com/generate_204` returns the expected HTTP 204 response.

TLS-only, TCP-only, DNS AAAA, Cloudflare trace success, or a WARP connection alone can never enter `top_ipv6.txt`.

The direct runner IPv6 diagnostic remains useful and runs before the WARP lane. Logs distinguish direct runner reachability from the verified WARP egress route.

## Failure behavior

WARP setup is best-effort so an upstream package outage or Cloudflare registration/connectivity issue does not prevent the rest of the collection from completing.

If installation, registration, connection, or IPv6 egress preflight fails:

- the dedicated WARP IPv6 Xray batch is skipped;
- the candidates remain eligible for IPv6 discovery outputs;
- no new `XrayVerifiedIpv6` flag is set from that failed attempt;
- normal IPv4 verification and other collection stages continue;
- cleanup still attempts to disconnect the client.

This intentionally favors an empty or smaller `top_ipv6.txt` over weakening verification.

## Operational notes

The observed public IPv6 address belongs to Cloudflare's WARP egress, not the underlying GitHub runner's native network. The tested path is therefore an IPv6 connection from Cloudflare's egress to the proxy endpoint, carried by the runner's WARP tunnel. The output continues to mean that the proxy completed the full test over an IPv6 endpoint connection; it does not claim that GitHub's underlying VM had native IPv6.

The free consumer WARP route is a separate outbound vantage. Some proxy endpoints may behave differently when contacted from Cloudflare's network than from GitHub's default runner network. This can affect reachability results, but it does not relax the safety or full-roundtrip requirements.

The proof-of-capability run confirmed `warp=on` and a public IPv6 address from an IPv6-only HTTPS request on an ephemeral GitHub-hosted Ubuntu runner. The collector integration is covered by the repository CI suite; a successful production collection is still required to establish published `top_ipv6.txt` results.
