#!/usr/bin/env bash
# Provision a small Ubuntu/Debian dual-stack VPS as the FastNodes IPv6 WireGuard gateway.
# Run once as root: bash scripts/setup_fastnodes_ipv6_gateway.sh <public-vps-ipv4> [ipv6-egress-interface]
set -euo pipefail

readonly WG_NAME="fastnodes-ipv6"
readonly WG_PORT="51820"
readonly WG_NETWORK="fd42:6661:7374:6e6f::/64"
readonly WG_SERVER_ADDRESS="fd42:6661:7374:6e6f::1/64"
readonly WG_CLIENT_ADDRESS="fd42:6661:7374:6e6f::2/64"
readonly IPV6_CHECK_TARGET="2606:4700:4700::1111"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run this script as root (for example: sudo bash $0 <public-vps-ipv4>)." >&2
  exit 1
fi

if [[ "$#" -lt 1 || "$#" -gt 2 ]]; then
  echo "Usage: sudo bash $0 <public-vps-ipv4> [ipv6-egress-interface]" >&2
  exit 2
fi

readonly ENDPOINT_IPV4="$1"
PUBLIC_INTERFACE="${2:-}"

if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 is required for strict public IPv4 validation." >&2
  exit 1
fi

python3 - "$ENDPOINT_IPV4" <<'PY'
import ipaddress
import sys

try:
    address = ipaddress.ip_address(sys.argv[1])
except ValueError as exc:
    raise SystemExit(f"Invalid public VPS IPv4 address: {exc}")
if address.version != 4 or not address.is_global:
    raise SystemExit("The WireGuard endpoint must be a globally routable public IPv4 address.")
PY

if ! ip -6 route get "$IPV6_CHECK_TARGET" >/dev/null 2>&1; then
  echo "The VPS itself has no IPv6 route to the public internet." >&2
  exit 1
fi

if [[ -z "$PUBLIC_INTERFACE" ]]; then
  PUBLIC_INTERFACE="$(ip -6 route get "$IPV6_CHECK_TARGET" | awk '{
    for (i = 1; i <= NF; i++) if ($i == "dev") { print $(i + 1); exit }
  }')"
fi

if [[ -z "$PUBLIC_INTERFACE" || ! "$PUBLIC_INTERFACE" =~ ^[[:alnum:]_.:-]+$ ]]; then
  echo "Could not determine a safe IPv6 egress interface; pass it as the second argument." >&2
  exit 1
fi

if ! ip -6 -o addr show dev "$PUBLIC_INTERFACE" scope global | grep -Eq 'inet6 [0-9a-fA-F:]+/[0-9]+'; then
  echo "Interface $PUBLIC_INTERFACE has no globally scoped IPv6 address." >&2
  exit 1
fi

if [[ -e "/etc/wireguard/${WG_NAME}.conf" ]]; then
  echo "/etc/wireguard/${WG_NAME}.conf already exists. Refusing to overwrite an existing gateway." >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends python3 wireguard-tools iptables

install -d -m 700 /etc/wireguard
umask 077

SERVER_PRIVATE_KEY="$(wg genkey)"
CLIENT_PRIVATE_KEY="$(wg genkey)"
SERVER_PUBLIC_KEY="$(printf '%s\n' "$SERVER_PRIVATE_KEY" | wg pubkey)"
CLIENT_PUBLIC_KEY="$(printf '%s\n' "$CLIENT_PRIVATE_KEY" | wg pubkey)"

cat >"/etc/wireguard/${WG_NAME}.conf" <<EOF
[Interface]
Address = ${WG_SERVER_ADDRESS}
ListenPort = ${WG_PORT}
PrivateKey = ${SERVER_PRIVATE_KEY}
PostUp = sysctl -w net.ipv6.conf.all.forwarding=1
PostUp = ip6tables -t nat -A POSTROUTING -s ${WG_NETWORK} -o ${PUBLIC_INTERFACE} -j MASQUERADE
PostDown = ip6tables -t nat -D POSTROUTING -s ${WG_NETWORK} -o ${PUBLIC_INTERFACE} -j MASQUERADE

[Peer]
PublicKey = ${CLIENT_PUBLIC_KEY}
AllowedIPs = fd42:6661:7374:6e6f::2/128
EOF
chmod 600 "/etc/wireguard/${WG_NAME}.conf"

cat >"/etc/sysctl.d/90-fastnodes-ipv6-gateway.conf" <<EOF
net.ipv6.conf.all.forwarding = 1
net.ipv6.conf.default.forwarding = 1
net.ipv6.conf.${PUBLIC_INTERFACE}.accept_ra = 2
EOF
sysctl --system >/dev/null

if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "^Status: active"; then
  ufw allow "${WG_PORT}/udp" comment "FastNodes IPv6 WireGuard gateway"
fi

systemctl enable --now "wg-quick@${WG_NAME}"

if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "^Status: active"; then
  ufw route allow in on "${WG_NAME}" out on "${PUBLIC_INTERFACE}" from "${WG_NETWORK}" to any
fi

echo
echo "FastNodes IPv6 gateway started."
echo "Open inbound UDP port ${WG_PORT} in your VPS provider firewall if it has a separate firewall."
echo "The GitHub-hosted runner connects to the VPS over IPv4; only its IPv6 traffic is routed through this tunnel."
echo
echo "Create these GitHub Actions settings for rtwo2/FastNodes:"
echo
printf 'Repository secret FASTNODES_IPV6_WG_PRIVATE_KEY = %s\n' "$CLIENT_PRIVATE_KEY"
printf 'Repository variable FASTNODES_IPV6_WG_SERVER_PUBLIC_KEY = %s\n' "$SERVER_PUBLIC_KEY"
printf 'Repository variable FASTNODES_IPV6_WG_ENDPOINT = %s:%s\n' "$ENDPOINT_IPV4" "$WG_PORT"
echo "Repository variable FASTNODES_IPV6_WG_ENABLED = true  (set this last, after saving the other values)"
echo
echo "Do not paste the private key into chat, commit it, or put it in a workflow file."
echo "To stop the gateway later: systemctl disable --now wg-quick@${WG_NAME}"
