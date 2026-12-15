# Full-Xray IPv6 verification gateway

**Status:** optional infrastructure; disabled until a dual-stack VPS is configured and the GitHub Actions settings below are added.

## Why this exists

The production collection on 15 December 2026 proved that the standard GitHub-hosted Ubuntu runner had no usable IPv6 route: both direct IPv6 TCP diagnostics returned NetworkUnreachable. FastNodes already has the correct verification logic: its IPv6-priority lane pins Xray attempts to native IPv6 addresses and marks **XrayVerifiedIpv6** only after the same complete proxy round-trip used by the normal verified feeds.

This change supplies the missing network path without introducing a persistent self-hosted runner. The collection continues to use a fresh GitHub-hosted ubuntu-24.04 runner. When enabled, it creates a temporary WireGuard tunnel over IPv4 to a small VPS that has working global IPv6 egress. Only IPv6 traffic is routed through the VPS; the runner's IPv4 route remains unchanged. GitHub documents this WireGuard overlay approach for hosted runners: [Using WireGuard to create a network overlay](https://docs.github.com/en/actions/how-tos/manage-runners/github-hosted-runners/connect-to-a-private-network/connect-with-wireguard).

The gateway is a network route, **not a proxy verification service**. A tunnel handshake or a successful TCP diagnostic never grants a node verified.txt or top_ipv6.txt status. The collector still requires Xray to complete its full HTTPS HTTP 204 round-trip through the candidate proxy using the pinned IPv6 address.

## Requirements

Use a VPS you control with:

- A globally routable public IPv4 address, used as the WireGuard endpoint.
- A globally routable IPv6 address and working outbound IPv6 connectivity.
- Ubuntu 24.04 or a compatible Debian-based Linux distribution, root access, and systemd.
- Inbound UDP port **51820** allowed by the VPS provider firewall.
- IPv6 forwarding and NAT66 support on the VPS.

A small dedicated instance is sufficient; 1 vCPU and 1 GB RAM are ample for the WireGuard gateway itself. The GitHub-hosted runner still performs the full collection and Xray probes.

## 1. Provision the gateway

On the VPS, obtain the FastNodes repository and run the setup script once as root. Replace the example address with the VPS's real public IPv4 address:

~~~bash
sudo bash scripts/setup_fastnodes_ipv6_gateway.sh 203.0.113.10
~~~

The optional second argument is the VPS network interface used for IPv6 egress, for example ens3. The script can normally discover it from the IPv6 route table.

The script:
- Verifies that the VPS has a global IPv6 address and an IPv6 route.
- Installs WireGuard tools and configures a dedicated fastnodes-ipv6 interface.
- Enables IPv6 forwarding and NAT66 for the private WireGuard subnet only.
- Adds the UDP port and forwarded-traffic rules when UFW is active.
- Starts the gateway as a systemd service.
- Prints one client private key and the corresponding public settings for GitHub.

If your VPS provider has a separate network firewall, allow inbound UDP 51820 there as well. Do not expose SSH or other services just for this tunnel.

## 2. Add the GitHub Actions settings

In **rtwo2/FastNodes → Settings → Secrets and variables → Actions**, add:

| Type | Name | Value |
|---|---|---|
| Secret | **FASTNODES_IPV6_WG_PRIVATE_KEY** | Client private key printed by the gateway setup script |
| Variable | **FASTNODES_IPV6_WG_SERVER_PUBLIC_KEY** | Server public key printed by the script |
| Variable | **FASTNODES_IPV6_WG_ENDPOINT** | VPS public IPv4 followed by :51820, for example 203.0.113.10:51820 |
| Variable | **FASTNODES_IPV6_WG_ENABLED** | true |

Save the private key directly as a GitHub **secret**. Never paste it into a chat, commit it, store it in a workflow file, or add it as a repository variable. The server public key and endpoint are not private credentials.

Set FASTNODES_IPV6_WG_ENABLED=true last, after the secret and both variables are present. The collection job runs only from main; pull-request CI remains on GitHub-hosted runners and does not receive this key.

## 3. What the workflow does

For each collection run with the tunnel enabled, the workflow:

1. Installs wireguard-tools on the ephemeral GitHub-hosted runner.
2. Connects to the configured VPS over IPv4 and brings up the temporary IPv6 route.
3. Waits for a WireGuard handshake.
4. Runs scripts/check_ipv6_egress.py, which must reach at least one of two public IPv6 TCP diagnostics before source fetching starts.
5. Runs the existing collector and pinned Xray verification pipeline.
6. Tears down the temporary tunnel at the end of the collection job, including after a failed job.

When the feature flag is not true, the tunnel is not configured and the existing GitHub-hosted behavior is unchanged. The run can still publish ordinary results, but top_ipv6.txt may remain empty when the runner has no direct IPv6 route.

## 4. Verification criteria remain unchanged

The following rules are intentionally untouched:

- An AAAA record or a DNS-resolved IPv6 address is discovery evidence only.
- TCP reachability and TLS-only handshakes are not Xray verification.
- verified.txt and top.txt still require the current-run full Xray proxy round-trip.
- top_ipv6.txt still requires that same full Xray round-trip to complete over native IPv6.
- The strict certificate-validation behavior, endpoint-auth identity, source ordering, deduplication and Top diversity rules are unchanged.

If the tunnel works but a proxy cannot complete its IPv6 Xray round-trip, it remains outside top_ipv6.txt. A successful IPv4 round-trip does not substitute for IPv6 proof.

## 5. Troubleshooting and rollback

On the VPS:

~~~bash
sudo systemctl status wg-quick@fastnodes-ipv6
sudo wg show fastnodes-ipv6
sysctl net.ipv6.conf.all.forwarding
sudo ip6tables -t nat -S POSTROUTING
~~~

On GitHub Actions, inspect the steps **Configure temporary IPv6 egress tunnel** and **Verify required IPv6 egress**. If the handshake fails, check the VPS endpoint, UDP 51820 firewall rule and the two public keys. If the handshake succeeds but the egress preflight fails, check the VPS IPv6 default route, forwarding, NAT66 and provider IPv6 firewall.

To fall back immediately, set FASTNODES_IPV6_WG_ENABLED=false. To retire the gateway, disable its service on the VPS and remove the GitHub secret and variables:

~~~bash
sudo systemctl disable --now wg-quick@fastnodes-ipv6
~~~

The setup script deliberately refuses to overwrite an existing gateway configuration. Removing the service/configuration is a separate, explicit cleanup operation.
