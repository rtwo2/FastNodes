#!/usr/bin/env python3
"""Structural validation for generated FastNodes subscription text files."""
from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import pathlib
import re
import sys
import unicodedata
from collections import Counter
from urllib.parse import parse_qsl, quote, unquote, unquote_to_bytes, urlsplit

SCHEMES = (
    "vmess", "vless", "trojan", "ss", "shadowsocks", "ssr", "hysteria",
    "hysteria2", "hy2", "tuic", "naive", "anytls", "brook", "snell",
    "juicity", "mierus", "wireguard", "wg", "socks5", "socks4", "socks",
)
SCHEME_PATTERN = "|".join(sorted((re.escape(s) for s in SCHEMES), key=len, reverse=True))
URI_RE = re.compile(rf"^(?:{SCHEME_PATTERN})://\S+", re.IGNORECASE)
REQUIRED = ("top.txt", "everything.txt")
# The committed public snapshot predates the historical-feed split. The
# collection workflow independently requires verified_last_good.txt after a
# fresh run, while this validator allows legacy checked-in snapshots to migrate.
EXPECTED_FILES = (
    "top_ipv6.txt", "top_ipv6_discovery.txt",
    "top_discovery.txt", "ipv4_only.txt", "ipv6_only.txt",
    "verified.txt",
)
MAX_TOP_LINES = 1000
MAX_PART_BYTES = 50 * 1024 * 1024

class ValidationError(Exception):
    pass


def _strict_unquote(value: str) -> str:
    """Decode valid UTF-8 percent escapes without replacing malformed byte sequences.

    urllib.parse.unquote() uses errors="replace" by default. That can turn
    different malformed proxy parameters (including Host headers) into the same
    U+FFFD replacement text and create false semantic duplicates. Preserve the
    original component whenever its escaped bytes are not valid UTF-8. This
    matches the collector's conservative URI handling.
    """
    try:
        return unquote_to_bytes(value).decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return value


def _normalize_identity_host(host: str) -> str:
    value = (host or "").strip().strip("[]").rstrip(".")
    if not value:
        return ""
    try:
        address = ipaddress.ip_address(value)
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        return address.compressed.lower()
    except ValueError:
        # Apply IDNA only to hostname-shaped text. Python's built-in IDNA codec
        # can compatibility-map/drop symbols (emoji, replacement characters,
        # decorative marks) that .NET IdnMapping rejects. Those values can be
        # intentional WebSocket Host headers or malformed source data; preserve
        # them as opaque, lowercased strings so the independent validator matches
        # the collector and never invents a duplicate connection profile.
        for character in value:
            if character in ".-":
                continue
            if unicodedata.category(character)[0] in {"L", "M", "N"}:
                continue
            return value.lower()

        try:
            ascii_value = value.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return value.lower()

        # Keep the resulting ASCII spelling within the DNS hostname grammar.
        labels = ascii_value.split(".")
        if (len(ascii_value) <= 253 and all(
            1 <= len(label) <= 63 and
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label) is not None
            for label in labels
        )):
            return ascii_value
        return value.lower()


def _decode_urlsafe_base64(value: str) -> str:
    token = value.strip().replace("-", "+").replace("_", "/")
    token += "=" * ((4 - len(token) % 4) % 4)
    return base64.b64decode(token, validate=False).decode("utf-8")


def _is_valid_share_host(host: str) -> bool:
    value = (host or "").strip().strip("[]")
    if not value or any(ch.isspace() or ord(ch) < 32 for ch in value):
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        pass
    try:
        ascii_host = value.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        return False
    if not ascii_host or len(ascii_host) > 253:
        return False
    return all(
        1 <= len(label) <= 63 and
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label) is not None
        for label in ascii_host.split(".")
    )


def _decode_strict_urlsafe_base64(value: str) -> str:
    token = value.strip().replace("-", "+").replace("_", "/")
    token += "=" * ((4 - len(token) % 4) % 4)
    return base64.b64decode(token, validate=True).decode("utf-8")


def _wireguard_conf_identity(decoded: str) -> tuple | None:
    """Return endpoint plus the full effective WireGuard configuration."""
    section = ""
    directives: dict[str, dict[str, str]] = {}
    for raw in decoded.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().lower()
            directives.setdefault(section, {})
            continue
        if section and "=" in line:
            key, value = (part.strip() for part in line.split("=", 1))
            directives[section][key.lower()] = value

    endpoint = directives.get("peer", {}).get("endpoint", "")
    if not endpoint:
        return None
    if endpoint.startswith("["):
        close = endpoint.find("]")
        if close <= 1 or endpoint[close + 1:close + 2] != ":":
            return None
        host, port_text = endpoint[1:close], endpoint[close + 2:]
    else:
        host, separator, port_text = endpoint.rpartition(":")
        if not separator or ":" in host:
            return None
    if not _is_valid_share_host(host) or not port_text.isdigit():
        return None
    port = int(port_text)
    if not 1 <= port <= 65535:
        return None
    interface = directives.get("interface", {})
    peer = directives.get("peer", {})
    private_key = interface.get("privatekey", "").strip()
    public_key = peer.get("publickey", "").strip()
    preshared_key = peer.get("presharedkey", "").strip()
    allowed_identity = tuple(sorted(
        item.strip() for item in peer.get("allowedips", "").split(",") if item.strip()
    ))

    # Match the fields TryParseWireguardInfo actually retains from a Base64 .conf.
    # Interface Address/DNS/MTU and Peer PersistentKeepalive are local preferences;
    # the standard .conf parser does not understand/export reserved bytes or unknown
    # directives, so those are not part of this source-link profile representation.
    profile = (private_key, public_key, preshared_key, allowed_identity, (), ())
    return _normalize_identity_host(host), port, profile


def wireguard_uri_identity(line: str) -> tuple | None:
    """Return a full WireGuard profile identity while retaining endpoint fields."""
    if not re.match(r"(?i)^wireguard://|^wg://", line.strip()):
        return None
    try:
        value = line.strip().split("#", 1)[0]
        rest = value.split("://", 1)[1]
        if "@" not in rest and "?" not in rest:
            try:
                decoded = _decode_urlsafe_base64(rest)
                if "[Interface]" in decoded and "[Peer]" in decoded:
                    conf_identity = _wireguard_conf_identity(decoded)
                    if conf_identity is not None:
                        return conf_identity
                    return None
            except (ValueError, UnicodeError):
                pass
        parsed = urlsplit(value)
        if not parsed.hostname or not _is_valid_share_host(parsed.hostname):
            return None
        port = parsed.port or 51820
        params = {
            key.lower(): item
            for key, item in parse_qsl(parsed.query, keep_blank_values=True)
        }

        private_key = unquote(parsed.username or "")
        if not private_key:
            private_key = params.get("privatekey", params.get("private_key", ""))
        public_key = params.get("pk", params.get("publickey", params.get("server_publickey", "")))
        preshared_key = params.get("psk", params.get("presharedkey", ""))
        allowed_ips = params.get("allowedips", params.get("allowed_ips", "0.0.0.0/0, ::/0"))
        allowed_identity = tuple(sorted(item.strip() for item in allowed_ips.split(",") if item.strip()))
        reserved = tuple(item.strip() for item in params.get("reserved", "").split(",") if item.strip())

        # Match the collector's effective WireGuard identity. Local interface
        # preferences and ignored stream/TLS decorations do not split a peer;
        # unknown query options stay in the identity until their semantics are known.
        modeled = {
            "privatekey", "private_key", "pk", "publickey", "server_publickey",
            "ip", "address", "allowed_ip", "dns", "allowedips", "allowed_ips",
            "mtu", "psk", "presharedkey", "reserved", "keepalive",
            "persistentkeepalive", "persistent-keepalive",
            "type", "network", "security", "sni", "path", "sid", "flow",
            "fp", "alpn", "host",
        }
        unknown = tuple(sorted(
            (key.lower(), item)
            for key, item in parse_qsl(parsed.query, keep_blank_values=True)
            if key.lower() not in modeled and key.lower() not in _NON_IDENTITY_QUERY_KEYS
        ))
        profile = (
            private_key.strip(), public_key.strip(), preshared_key.strip(),
            allowed_identity, reserved, unknown,
        )
        return (_normalize_identity_host(parsed.hostname), port, profile)
    except (ValueError, UnicodeError):
        return None


def _vmess_json_validation(line: str) -> tuple[tuple[str, int] | None, str | None]:
    """Validate VMess JSON using the same endpoint, ID and alterId rules as the collector."""
    try:
        payload = _decode_strict_urlsafe_base64(line.split("://", 1)[1].split("#", 1)[0])
        root = json.loads(payload)
    except json.JSONDecodeError:
        return None, "VMess payload is not valid JSON"
    except UnicodeError:
        return None, "VMess Base64 payload contains invalid UTF-8"
    except ValueError:
        return None, "VMess payload is not valid Base64"

    if not isinstance(root, dict):
        return None, "VMess payload must decode to a JSON object"

    host = root.get("add", "")
    if not isinstance(host, str) or not _is_valid_share_host(host):
        return None, "VMess add/host is not a valid IP address or DNS hostname"

    raw_port = root.get("port", "443")
    if raw_port is None:
        raw_port = "443"
    if isinstance(raw_port, bool):
        return None, "VMess port must be an integer from 1 to 65535"
    if isinstance(raw_port, int):
        port = raw_port
    elif isinstance(raw_port, str) and re.fullmatch(r"[+-]?\d+", raw_port.strip()):
        port = int(raw_port.strip())
    else:
        return None, "VMess port must be an integer from 1 to 65535"
    if not 1 <= port <= 65535:
        return None, "VMess port must be an integer from 1 to 65535"

    credential = root.get("id", "")
    if not isinstance(credential, str) or not credential.strip():
        return None, "VMess JSON is missing its authentication ID"
    try:
        credential_length = len(credential.encode("utf-8"))
    except UnicodeError:
        return None, "VMess authentication ID is not valid UTF-8"
    if credential_length >= 30 and not re.fullmatch(
        r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
        credential,
    ):
        return None, "VMess authentication ID must be a UUID or shorter than 30 UTF-8 bytes"

    raw_aid = root.get("aid", 0)
    if raw_aid is None:
        aid = 0
    elif isinstance(raw_aid, bool):
        return None, "VMess alterId must be an integer from 0 to 65535"
    elif isinstance(raw_aid, int):
        aid = raw_aid
    elif isinstance(raw_aid, str) and re.fullmatch(r"[+-]?\d+", raw_aid.strip()):
        aid = int(raw_aid.strip())
    else:
        return None, "VMess alterId must be an integer from 0 to 65535"
    if not 0 <= aid <= 65535:
        return None, "VMess alterId must be an integer from 0 to 65535"

    return (_normalize_identity_host(host), port), None


def _vmess_json_identity(line: str) -> tuple | None:
    identity, _reason = _vmess_json_validation(line)
    return identity


def _is_valid_ss_method(method: str) -> bool:
    """Accept cipher-token syntax without limiting subscription methods to Xray's probe set."""
    return re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", method) is not None


def _decode_ss_base64(value: str) -> str:
    """Mirror Convert.FromBase64String + strict UTF-8 for SS share payloads."""
    token = value.strip().replace("-", "+").replace("_", "/")
    token += "=" * ((4 - len(token) % 4) % 4)
    return base64.b64decode(token, validate=True).decode("utf-8")


def _ss_invalid_reason(line: str) -> str:
    """Return a safe diagnostic hint without echoing credentials or the full URI."""
    try:
        rest = line.split("://", 1)[1].split("#", 1)[0]
        if "@" in rest:
            user_part, host_part = rest.split("@", 1)
            try:
                decoded_credential = _decode_ss_base64(user_part)
            except UnicodeError:
                if ":" not in user_part:
                    return "Base64 credential contains invalid UTF-8"
                decoded_credential = unquote(user_part)
            except (ValueError, IndexError):
                if ":" not in user_part:
                    return "SIP002 user-info is neither valid Base64 nor cleartext method:password"
                decoded_credential = unquote(user_part)
            host_port = host_part.partition("?")[0].rstrip("/")
        else:
            decoded = _decode_ss_base64(rest)
            decoded_credential_and_endpoint, _marker, _query = decoded.partition("/?")
            if "@" not in decoded_credential_and_endpoint:
                return "legacy payload must contain method:password@endpoint"
            decoded_credential, host_port = decoded_credential_and_endpoint.rsplit("@", 1)
            host_port = host_port.rstrip("/")

        if ":" not in decoded_credential:
            return "credential is missing the cipher:password separator"
        cipher, password = decoded_credential.split(":", 1)
        if not _is_valid_ss_method(cipher):
            return "cipher token is invalid"
        if not password:
            return "password is empty"
        if not host_port:
            return "endpoint is empty"
        if host_port.startswith("["):
            close = host_port.find("]")
            if close <= 1 or host_port[close + 1:close + 2] != ":":
                return "bracketed IPv6 endpoint must use [address]:port"
            host, port_text = host_port[1:close], host_port[close + 2:]
            try:
                if not isinstance(ipaddress.ip_address(host), ipaddress.IPv6Address):
                    return "brackets are only valid for an IPv6 endpoint"
            except ValueError:
                return "bracketed endpoint is not a valid IPv6 address"
        else:
            host, separator, port_text = host_port.rpartition(":")
            if not separator:
                return "endpoint is missing :port"
            if ":" in host:
                return "IPv6 endpoint must be bracketed as [address]:port"
        if not _is_valid_share_host(host) or host == "0.0.0.0":
            return "endpoint host is empty, invalid, or unspecified"
        if not port_text.isascii() or not port_text.isdigit() or not 1 <= int(port_text) <= 65535:
            return "endpoint port must be an integer from 1 to 65535"
    except UnicodeError:
        return "Base64 payload contains invalid UTF-8"
    except (ValueError, IndexError):
        return "payload is not valid Base64 or has malformed endpoint syntax"
    return "malformed Shadowsocks share link"


def _ss_identity(line: str) -> tuple | None:
    """Validate SIP002 and legacy Shadowsocks, returning only host + port."""
    try:
        rest = line.split("://", 1)[1].split("#", 1)[0]
        if "@" in rest:
            user_part, host_part = rest.split("@", 1)
            host_port, _separator, _query = host_part.partition("?")
            host_port = host_port.rstrip("/")
            try:
                decoded_credential = _decode_ss_base64(user_part)
            except (ValueError, UnicodeError):
                decoded_credential = unquote(user_part) if ":" in user_part else ""
        else:
            decoded = _decode_ss_base64(rest)
            main, _marker, _query = decoded.partition("/?")
            if "@" not in main:
                return None
            decoded_credential, host_port = main.rsplit("@", 1)
            host_port = host_port.rstrip("/")
        if ":" not in decoded_credential:
            return None
        cipher, password = decoded_credential.split(":", 1)
        if not _is_valid_ss_method(cipher) or not password:
            return None
        if host_port.startswith("["):
            close = host_port.find("]")
            if close <= 1 or host_port[close + 1:close + 2] != ":":
                return None
            host, port_text = host_port[1:close], host_port[close + 2:]
        else:
            host, separator, port_text = host_port.rpartition(":")
            if not separator or ":" in host:
                return None
        if not _is_valid_share_host(host) or host == "0.0.0.0" or not port_text.isascii() or not port_text.isdigit():
            return None
        port = int(port_text)
        if not 1 <= port <= 65535:
            return None
        return _normalize_identity_host(host), port
    except (ValueError, UnicodeError):
        return None


def _ssr_invalid_reason(line: str) -> str:
    try:
        encoded = line.split("://", 1)[1].split("#", 1)[0]
        decoded = _decode_strict_urlsafe_base64(encoded)
        main, _marker, _query = decoded.partition("/?")
        if main.startswith("["):
            close = main.find("]")
            if close <= 1 or main[close + 1:close + 2] != ":":
                return "invalid bracketed IPv6 endpoint syntax"
            values = main[close + 2:].split(":")
        else:
            values = main.split(":")
            if len(values) != 6:
                return "expected host:port:protocol:method:obfs:password fields"
            values = values[1:]
        if len(values) != 5:
            return "incomplete SSR endpoint fields"
        port, protocol, method, obfs, password = values
        if not port.isdigit() or not 1 <= int(port) <= 65535:
            return "endpoint port must be an integer from 1 to 65535"
        if not protocol or not method or not obfs:
            return "protocol, cipher/method, and obfuscation fields are required"
        if not password:
            return "password field is empty"
        _decode_strict_urlsafe_base64(password)
    except UnicodeError:
        return "Base64 payload contains invalid UTF-8"
    except (ValueError, IndexError):
        return "invalid Base64 payload or malformed SSR fields"
    return "invalid SSR host, method, obfuscation, or password"


def _vmess_invalid_reason(line: str) -> str:
    _identity, reason = _vmess_json_validation(line)
    return reason or "VMess JSON share link is invalid"
def _ssr_identity(line: str) -> tuple | None:
    """Validate SSR's opaque fields and return only canonical host + port."""
    try:
        encoded = line.split("://", 1)[1].split("#", 1)[0]
        decoded = _decode_strict_urlsafe_base64(encoded)
        main, _marker, _query = decoded.partition("/?")
        if main.startswith("["):
            close = main.find("]")
            if close <= 1 or main[close + 1:close + 2] != ":":
                return None
            host = main[1:close]
            try:
                if not isinstance(ipaddress.ip_address(host), ipaddress.IPv6Address):
                    return None
            except ValueError:
                return None
            values = main[close + 2:].split(":")
        else:
            values = main.split(":")
            if len(values) != 6:
                return None
            host, values = values[0], values[1:]
        if len(values) != 5 or not _is_valid_share_host(host):
            return None
        port_text, protocol, method, obfs, encoded_password = values
        if not port_text.isdigit():
            return None
        port = int(port_text)
        if not 1 <= port <= 65535:
            return None
        token_pattern = r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}"
        if not all(re.fullmatch(token_pattern, item or "") for item in (protocol, method, obfs)):
            return None
        if not _decode_strict_urlsafe_base64(encoded_password):
            return None
        return _normalize_identity_host(host), port
    except (ValueError, UnicodeError, IndexError):
        return None


_NON_IDENTITY_QUERY_KEYS = {
    "name", "remark", "remarks", "tag", "comment", "description", "label",
}


def _is_default_connection_parameter(scheme: str, key: str, value: str) -> bool:
    normalized = value.strip().lower()
    if key in {"type", "network"} and normalized == "tcp":
        return True
    if key == "security" and normalized in {"", "none", "false", "0"}:
        return True
    if scheme == "vless" and key == "encryption" and normalized == "none":
        return True
    if key in {"allowinsecure", "insecure"} and normalized in {"", "false", "0"}:
        return True
    return False


def _canonical_nekobox_vless_profile(line: str) -> str:
    """Project a VLESS share link onto the bean fields imported by NekoBox+.

    This deliberately ignores unrecognized top-level query metadata (including
    Telegram page labels), just as StandardV2RayBean.parseDuckSoft() does.
    """
    try:
        parsed = urlsplit(line.strip().split("#", 1)[0])
        if not parsed.hostname:
            return f"vless-opaque:{line}"
        host = _normalize_identity_host(parsed.hostname)
        port = parsed.port if parsed.port is not None else 443
        username = _strict_unquote(parsed.username or "")

        # OkHttp HttpUrl.queryParameter() is exact-case and first-value-wins.
        params: dict[str, str] = {}
        for key, item in parse_qsl(parsed.query, keep_blank_values=True):
            params.setdefault(key, item)

        def get(key: str) -> str | None:
            return params.get(key)

        parser_type = get("type") if get("type") is not None else "tcp"
        if parser_type == "h2" or get("headerType") == "http":
            parser_type = "http"
        # NekoBox+ selects the parser branch before initializeDefaultValues()
        # lowercases the stored type. Keep both stages: type=WS is eventually stored
        # as "ws", but its host/path/ed fields were not imported by the exact "ws" branch.
        node_type = "tcp" if not parser_type.strip() else parser_type.lower()

        security = get("security") or ""
        if not security.strip():
            security = "none"

        sni = ""
        alpn = ""
        certificate = ""
        reality_public_key = ""
        reality_short_id = ""
        reality_mldsa65_verify = ""
        allow_insecure = False
        if security in {"tls", "reality"}:
            allow_insecure = get("allowInsecure") in {"1", "true"}
            sni = get("sni") or ""
            if not sni.strip():
                sni = get("host") or ""
            alpn_value = get("alpn")
            if alpn_value is not None and alpn_value != "none":
                alpn = alpn_value
            certificate = get("cert") or ""
            reality_public_key = get("pbk") or ""
            reality_short_id = get("sid") or ""
            reality_mldsa65_verify = get("pqv") or ""
            security = "reality" if reality_public_key.strip() else "tls"

        # NekoBox+ initializes path from decoded URL path segments (without the
        # leading slash), then lets transport-specific path/serviceName override it.
        path_segments = [_strict_unquote(part) for part in parsed.path.split("/")[1:]]
        transport_path = (
            "/".join(path_segments)
            if len(path_segments) > 1 or (path_segments and path_segments[0])
            else ""
        )
        transport_host = ""
        if parser_type in {"http", "ws", "httpupgrade", "xhttp"}:
            transport_host = get("host") or ""
            transport_path = get("path") if get("path") is not None else transport_path
        elif parser_type == "grpc":
            transport_path = get("serviceName") if get("serviceName") is not None else transport_path

        ws_max_early_data = 0
        early_data_header_name = ""
        if parser_type == "ws" and get("ed") is not None:
            try:
                ws_max_early_data = int(get("ed") or "")
            except ValueError:
                return "vless-invalid-ed:" + json.dumps([line], ensure_ascii=False)
            early_data_header_name = get("eh") or ""

        kcp_seed = ""
        kcp_header_type = "none"
        kcp_mtu = 0
        kcp_tti = 0
        kcp_cwnd_multiplier = 0
        kcp_max_sending_window = 0
        if parser_type == "kcp":
            kcp_seed = get("seed") or ""
            if get("headerType") and (get("headerType") or "").strip():
                kcp_header_type = get("headerType") or ""
            for key, target_name in (
                ("mtu", "kcp_mtu"), ("tti", "kcp_tti"), ("cwnd", "kcp_cwnd_multiplier")
            ):
                try:
                    parsed_number = int(get(key) or "")
                except ValueError:
                    parsed_number = 0
                if target_name == "kcp_mtu":
                    kcp_mtu = parsed_number
                elif target_name == "kcp_tti":
                    kcp_tti = parsed_number
                else:
                    kcp_cwnd_multiplier = parsed_number

        xhttp_mode = "auto"
        xhttp_extra = ""
        if parser_type == "xhttp":
            if get("mode") and (get("mode") or "").strip():
                xhttp_mode = get("mode") or "auto"
            extra = get("extra")
            if extra and extra.strip() and extra.strip().lower() != "null":
                try:
                    xhttp_extra = json.dumps(
                        json.loads(extra), sort_keys=True, separators=(",", ":"), ensure_ascii=False
                    )
                except (ValueError, TypeError):
                    xhttp_extra = extra

        flow = (get("flow") or "")
        if flow.endswith("-udp443"):
            flow = flow[:-7]
        encryption = get("encryption")
        vless_encryption = encryption if encryption is not None and encryption != "none" else ""

        packet_encoding = 3  # PACKET_ENCODING_NOT_SPECIFIED
        packet_value = get("packetEncoding")
        if packet_value is not None:
            normalized = packet_value.strip().lower()
            packet_encoding = {
                "packet": 1, "packetaddr": 1, "xudp": 2,
                "": 0, "none": 0, "0": 0, "false": 0, "off": 0, "disabled": 0,
            }.get(normalized, 3)
        elif get("xudp") is not None:
            normalized = (get("xudp") or "").strip().lower()
            packet_encoding = {
                "1": 2, "true": 2, "on": 2, "yes": 2, "xudp": 2,
                "": 0, "0": 0, "false": 0, "off": 0, "no": 0, "none": 0, "disabled": 0,
            }.get(normalized, 3)

        fingerprint = (get("fp") or "").strip().lower()
        if fingerprint.startswith("hello"):
            fingerprint = fingerprint[5:]

        identity = [
            host, port, username, flow, vless_encryption, node_type,
            transport_host if node_type in {"http", "ws", "httpupgrade", "xhttp"} else "",
            transport_path if node_type in {"ws", "http", "httpupgrade", "xhttp", "grpc"} else "",
            ws_max_early_data if node_type == "ws" else 0,
            early_data_header_name if node_type == "ws" else "",
            security, sni, alpn, certificate, allow_insecure,
            fingerprint, reality_public_key, reality_short_id, reality_mldsa65_verify,
            packet_encoding,
            kcp_seed if node_type == "kcp" else "",
            kcp_header_type if node_type == "kcp" else "",
            kcp_mtu if node_type == "kcp" else 0,
            kcp_tti if node_type == "kcp" else 0,
            kcp_cwnd_multiplier if node_type == "kcp" else 0,
            kcp_max_sending_window if node_type == "kcp" else 0,
            xhttp_mode if node_type == "xhttp" else "",
            xhttp_extra if node_type == "xhttp" else "",
        ]
        return "nekobox-vless:" + json.dumps(identity, separators=(",", ":"), ensure_ascii=False)
    except (ValueError, UnicodeError):
        return "vless-opaque:" + line


def _canonical_profile_token(line: str, scheme: str) -> str:
    """Canonical URI spelling; ignore local preferences/labels but retain dial settings."""
    value = line.strip().split("#", 1)[0]
    rest = value.split("://", 1)[1] if "://" in value else value
    if scheme == "vless":
        return _canonical_nekobox_vless_profile(value)
    if scheme == "vmess" and "@" not in rest:
        try:
            root = json.loads(_decode_strict_urlsafe_base64(rest))
            if isinstance(root, dict):
                root = {
                    key: item for key, item in root.items()
                    if key.lower() not in {
                        "ps", "remark", "remarks", "name", "add", "port"
                    }
                }
                encoded = json.dumps(root, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
                token = base64.urlsafe_b64encode(encoded).decode().rstrip("=")
                return f"{scheme}://{token}"
        except (ValueError, UnicodeError, json.JSONDecodeError):
            return f"{scheme}://{rest}"
    if scheme == "ssr" and "@" not in rest:
        try:
            decoded = _decode_strict_urlsafe_base64(rest)
            prefix, marker, query = decoded.partition("?")
            if marker:
                pairs = []
                for raw_key, item in parse_qsl(query, keep_blank_values=True):
                    key = raw_key.lower()
                    if key in {"remarks", "remarks_base64", "group", "name", "remark", "tag", "comment"}:
                        continue
                    pairs.append((key, item))
                query_text = "&".join(
                    quote(key, safe="") + "=" + quote(item, safe="")
                    for key, item in sorted(pairs)
                )
                decoded = prefix + ("?" + query_text if query_text else "")
            token = base64.urlsafe_b64encode(decoded.encode("utf-8")).decode().rstrip("=")
            return f"{scheme}://{token}"
        except (ValueError, UnicodeError):
            return f"{scheme}://{rest}"
    if scheme in {"ss", "wireguard"} and "@" not in rest and "?" not in rest:
        try:
            raw = base64.urlsafe_b64decode(rest + "=" * ((4 - len(rest) % 4) % 4))
            return f"{scheme}://{base64.urlsafe_b64encode(raw).decode().rstrip('=')}"
        except (ValueError, UnicodeError):
            return f"{scheme}://{rest}"

    try:
        parsed = urlsplit(value)
        if not parsed.hostname:
            return f"{scheme}://{rest}"
        userinfo = ""
        if "@" in parsed.netloc:
            raw_userinfo = parsed.netloc.rsplit("@", 1)[0]
            # SIP002 may carry cleartext or Base64 user-info; decode it below.
            userinfo = (raw_userinfo if scheme == "ss" else quote(_strict_unquote(raw_userinfo), safe="")) + "@"
        if scheme == "ss" and userinfo:
            raw_credential = userinfo[:-1]
            if ":" not in raw_credential:
                try:
                    decoded_credential = _decode_ss_base64(raw_credential)
                    if ":" in decoded_credential:
                        raw_credential = decoded_credential
                except (ValueError, UnicodeError):
                    raw_credential = _strict_unquote(raw_credential)
            else:
                raw_credential = _strict_unquote(raw_credential)
            userinfo = quote(raw_credential, safe="") + "@"
        host = _normalize_identity_host(parsed.hostname)
        host_text = f"[{host}]" if ":" in host else host
        default_ports = {
            "socks": 1080, "socks4": 1080, "socks5": 1080,
            "brook": 9999, "snell": 61825, "wireguard": 51820,
        }
        effective_port = parsed.port
        if effective_port is None and scheme != "mieru":
            effective_port = default_ports.get(scheme, 443)
        port_text = f":{effective_port}" if effective_port is not None else ""
        path = _strict_unquote(parsed.path)
        pairs = []
        for raw_pair in parsed.query.split("&") if parsed.query else []:
            raw_key, separator, raw_value = raw_pair.partition("=")
            key = _strict_unquote(raw_key).lower()
            item = _strict_unquote(raw_value) if separator else ""
            wireguard_local = {
                "ip", "address", "dns", "mtu", "keepalive",
                "persistentkeepalive", "persistent-keepalive"
            }
            if (key in _NON_IDENTITY_QUERY_KEYS or
                    (scheme == "wireguard" and key in wireguard_local) or
                    _is_default_connection_parameter(scheme, key, item)):
                continue
            if key in {"type", "network", "security", "flow", "fp", "alpn", "protocol"}:
                item = item.lower()
            elif key in {"sni", "host"}:
                item = _normalize_identity_host(item)
            pairs.append((key, item))
        query = "&".join(
            quote(key, safe="") + "=" + quote(item, safe="")
            for key, item in sorted(pairs)
        )
        return f"{scheme}://{userinfo}{host_text}{port_text}{path}" + (f"?{query}" if pairs else "")
    except (ValueError, UnicodeError):
        return f"{scheme}://{rest}"


def semantic_subscription_identity(line: str) -> tuple | None:
    """Identity is endpoint + full normalized protocol/share-link configuration."""
    value = line.strip()
    if not URI_RE.fullmatch(value):
        return None
    scheme = value.split("://", 1)[0].lower()
    scheme = {
        "hy2": "hysteria2", "shadowsocks": "ss",
        "wg": "wireguard", "mierus": "mieru",
    }.get(scheme, scheme)

    if scheme == "wireguard":
        return wireguard_uri_identity(value)
    if scheme == "vmess" and "@" not in value.split("://", 1)[1].split("#", 1)[0]:
        endpoint = _vmess_json_identity(value)
    elif scheme == "ss":
        endpoint = _ss_identity(value)
    elif scheme == "ssr":
        endpoint = _ssr_identity(value)
    else:
        try:
            parsed = urlsplit(value)
            if not parsed.hostname or not _is_valid_share_host(parsed.hostname):
                return None
            host = _normalize_identity_host(parsed.hostname)
            if scheme == "mieru":
                params = {key.lower(): item for key, item in parse_qsl(parsed.query, keep_blank_values=True)}
                binding = params.get("port", "")
                parts = binding.split("-", 1)
                first = int(parts[0])
                if not 1 <= first <= 65535:
                    return None
                port = first
                if len(parts) == 2:
                    last = int(parts[1])
                    if last < first or last > 65535:
                        return None
                    port = f"{first}-{last}"
            else:
                defaults = {
                    "socks": 1080, "socks4": 1080, "socks5": 1080,
                    "brook": 9999, "snell": 61825, "wireguard": 51820,
                }
                port = parsed.port if parsed.port is not None else defaults.get(scheme, 443)
            if isinstance(port, int) and not 1 <= port <= 65535:
                return None
            endpoint = (host, port)
        except (ValueError, UnicodeError, IndexError):
            return None
    if endpoint is None:
        return None
    return endpoint[0], endpoint[1], scheme, _canonical_profile_token(value, scheme)


def duplicate_examples(path: pathlib.Path, limit: int = 3) -> list[str]:
    """Return concrete exact/semantic duplicate pairs for actionable CI diagnostics."""
    try:
        lines = [
            line.strip()
            for line in path.read_text(encoding="utf-8-sig").splitlines()
            if line.strip()
        ]
    except (OSError, UnicodeDecodeError):
        return []

    examples: list[str] = []
    exact_seen: set[str] = set()
    semantic_seen: dict[tuple, str] = {}
    for line in lines:
        if line in exact_seen:
            examples.append(f"exact duplicate: {line[:180]!r}")
        else:
            exact_seen.add(line)

        identity = semantic_subscription_identity(line)
        if identity is None:
            continue
        previous = semantic_seen.get(identity)
        if previous is not None and previous != line:
            examples.append(
                f"same canonical connection profile: {previous[:140]!r} <> {line[:140]!r}"
            )
        else:
            semantic_seen[identity] = line
        if len(examples) >= limit:
            break
    return examples


def validate_lines(path: pathlib.Path) -> tuple[int, int]:
    try:
        raw = path.read_bytes()
        text = raw.decode("utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValidationError(f"{path}: cannot read as UTF-8: {exc}") from exc

    lines = [line.strip() for line in text.splitlines() if line.strip()]

    # Some generated .txt files intentionally contain Clash YAML rather than one
    # URI per line (currently protocols/wireguard.txt). Validate each proxy block
    # structurally instead of misclassifying YAML keys as malformed proxy links.
    if lines and lines[0].lower() == "proxies:":
        # Split only on top-level list items. WireGuard nodes can contain a nested
        # "reserved" sequence; treating its indented "- 0" entries as proxy boundaries
        # produced the reported false "entry 2 has missing type" validation failure.
        # Capture the first list indentation and ignore deeper list items.
        blocks: list[str] = []
        current: list[str] = []
        item_indent: str | None = None
        for line in text.splitlines():
            marker = re.match(r"^(?P<indent>[ \t]*)-[ \t]+", line)
            if marker and (item_indent is None or marker.group("indent") == item_indent):
                if item_indent is None:
                    item_indent = marker.group("indent")
                if current:
                    blocks.append("\n".join(current))
                current = [line]
            elif current:
                current.append(line)
        if current:
            blocks.append("\n".join(current))
        if not blocks:
            raise ValidationError(f"{path}: YAML subscription has no proxy entries")

        seen_profiles: dict[tuple, int] = {}
        for index, block in enumerate(blocks, 1):
            kind = re.search(r"""(?m)^[ \t]*type[ \t]*:[ \t]*['"]?([a-z0-9_-]+)""", block, re.IGNORECASE)
            server = re.search(r"""(?m)^[ \t]*(?:server|server-host|endpoint|address)[ \t]*:[ \t]*([^#\n]+)""", block, re.IGNORECASE)
            port = re.search(r"""(?m)^[ \t]*port[ \t]*:[ \t]*['"]?(\d+)""", block, re.IGNORECASE)
            actual_type = kind.group(1).lower() if kind else "<missing>"
            if not kind or actual_type not in SCHEMES:
                raise ValidationError(
                    f"{path}: YAML proxy entry {index} has missing/unsupported type {actual_type!r}"
                )
            if not server or not server.group(1).strip().strip("'\""):
                raise ValidationError(f"{path}: YAML proxy entry {index} has no server endpoint")
            if not port or not (1 <= int(port.group(1)) <= 65535):
                raise ValidationError(f"{path}: YAML proxy entry {index} has invalid port")

            # Display names are labels, not identity. Preserve all settings and
            # credentials so alternate profiles on the same endpoint remain valid.
            # YAML mapping-key order is not semantically significant. Normalize
            # top-level directives as a sorted mapping while preserving nested list
            # order (notably AmneziaWG reserved bytes).
            normalized_fields: list[tuple[str, str, tuple[str, ...]]] = []
            current_key: str | None = None
            current_value = ""
            current_children: list[str] = []
            field_indent: int | None = None

            def flush_field() -> None:
                nonlocal current_key, current_value, current_children
                local_wireguard_settings = {
                    "ip", "address", "dns", "mtu", "persistent-keepalive", "keepalive"
                }
                if current_key is not None and current_key != "name" and not (
                    actual_type == "wireguard" and current_key in local_wireguard_settings
                ):
                    normalized_fields.append(
                        (current_key, current_value, tuple(current_children))
                    )
                current_key = None
                current_value = ""
                current_children = []

            for raw in block.splitlines():
                stripped = raw.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                if re.match(r"^-?\s*name\s*:", stripped, re.IGNORECASE):
                    continue
                indent = len(raw) - len(raw.lstrip(" \t"))
                pair = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$", stripped)
                if pair and (field_indent is None or indent <= field_indent):
                    flush_field()
                    if field_indent is None:
                        field_indent = indent
                    current_key = pair.group(1).lower()
                    current_value = re.sub(r"\s+", " ", pair.group(2).strip())
                elif current_key is not None:
                    current_children.append(re.sub(r"\s+", " ", stripped))
                else:
                    normalized_fields.append(("raw", re.sub(r"\s+", " ", stripped), ()))
            flush_field()
            profile_fields = tuple(sorted(normalized_fields))
            identity = (
                _normalize_identity_host(server.group(1).strip().strip("'\"")),
                int(port.group(1)),
                actual_type,
                profile_fields,
            )
            if identity in seen_profiles:
                raise ValidationError(
                    f"{path}: YAML proxy entry {index} duplicates WireGuard profile "
                    f"entry {seen_profiles[identity]}"
                )
            seen_profiles[identity] = index

            has_keepalive = re.search(
                r"(?m)^[ \t]*persistent-keepalive[ \t]*:", block, re.IGNORECASE
            )
            keepalive = re.search(
                r"""(?m)^[ \t]*persistent-keepalive[ \t]*:[ \t]*['"]?(\d+)['"]?[ \t]*(?:#.*)?$""",
                block, re.IGNORECASE
            )
            if has_keepalive and (not keepalive or int(keepalive.group(1)) > 65535):
                raise ValidationError(
                    f"{path}: YAML proxy entry {index} has invalid persistent-keepalive"
                )
        return len(blocks), 0

    malformed = [
        (i, line[:120])
        for i, line in enumerate(text.splitlines(), 1)
        if line.strip()
        and not URI_RE.fullmatch(line.strip())
    ]
    if malformed:
        sample = "; ".join(f"line {i}: {value!r}" for i, value in malformed[:5])
        raise ValidationError(
            f"{path}: {len(malformed)} malformed subscription line(s): {sample}"
        )

    # Do not let malformed SS links silently escape semantic validation. In
    # particular, a Base64 JSON payload contains colons and was previously accepted
    # as a bogus cipher/password pair by both the collector and this validator.
    for line_number, line in enumerate(text.splitlines(), 1):
        value = line.strip()
        if not value:
            continue
        scheme = value.split("://", 1)[0].lower() if "://" in value else ""
        if scheme in {"ss", "shadowsocks"} and _ss_identity(value) is None:
            raise ValidationError(
                f"{path}: invalid Shadowsocks share link at line {line_number} "
                f"({_ss_invalid_reason(value)})"
            )
        if scheme == "ssr" and _ssr_identity(value) is None:
            raise ValidationError(
                f"{path}: invalid ShadowsocksR share link at line {line_number} "
                f"({_ssr_invalid_reason(value)})"
            )
        if scheme == "vmess" and "@" not in value.split("://", 1)[1].split("#", 1)[0] and _vmess_json_identity(value) is None:
            raise ValidationError(
                f"{path}: invalid VMess JSON share link at line {line_number} "
                f"({_vmess_invalid_reason(value)})"
            )

    counts = Counter(lines)
    duplicates = sum(n - 1 for n in counts.values() if n > 1)

    # Catch different URI spellings that still describe one public service profile.
    # This applies to every supported scheme, not only to WireGuard.
    semantic_seen: dict[tuple, str] = {}
    semantic_duplicates = 0
    for line in dict.fromkeys(lines):
        identity = semantic_subscription_identity(line)
        if identity is None:
            continue
        if identity in semantic_seen and semantic_seen[identity] != line:
            semantic_duplicates += 1
        else:
            semantic_seen[identity] = line

    return len(lines), duplicates + semantic_duplicates


def _validate_wireguard_key(value: str, label: str, path: pathlib.Path) -> None:
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise ValidationError(f"{path}: invalid WireGuard {label} encoding") from exc
    if len(decoded) != 32:
        raise ValidationError(f"{path}: WireGuard {label} must decode to exactly 32 bytes")


def _validate_wireguard_host(host: str, path: pathlib.Path) -> None:
    if not host or any(ch.isspace() or ord(ch) < 32 for ch in host):
        raise ValidationError(f"{path}: WireGuard endpoint host is empty or contains whitespace")
    try:
        ipaddress.ip_address(host)
        return
    except ValueError:
        pass
    if len(host) > 253:
        raise ValidationError(f"{path}: WireGuard endpoint hostname is too long")
    labels = host.rstrip(".").split(".")
    if not labels or any(
        not label or len(label) > 63 or
        not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
        for label in labels
    ):
        raise ValidationError(f"{path}: invalid WireGuard endpoint hostname {host!r}")


def _normalize_wireguard_ip_list(value: str, *, interface_addresses: bool) -> tuple[str, ...]:
    values = [item.strip() for item in value.split(",")]
    if not values or any(not item for item in values):
        raise ValueError("empty IP list entry")
    parsed = [
        ipaddress.ip_interface(item) if interface_addresses
        else ipaddress.ip_network(item, strict=False)
        for item in values
    ]
    return tuple(sorted(str(item) for item in parsed))


def validate_wireguard_conf(path: pathlib.Path) -> tuple:
    try:
        content = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValidationError(f"{path}: cannot read WireGuard config as UTF-8: {exc}") from exc

    sections: list[str] = []
    values: dict[str, dict[str, str]] = {}
    current: str | None = None
    for line_number, raw in enumerate(content.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            if section not in {"Interface", "Peer"} or section in sections:
                raise ValidationError(f"{path}:{line_number}: unsupported or duplicate section {section!r}")
            sections.append(section)
            values[section] = {}
            current = section
            continue
        if current is None or "=" not in line:
            raise ValidationError(f"{path}:{line_number}: directive appears outside a section or lacks '='")
        key, value = (part.strip() for part in line.split("=", 1))
        normalized_key = key.lower()
        if not normalized_key or not value:
            raise ValidationError(f"{path}:{line_number}: empty WireGuard key or value")
        if normalized_key in values[current]:
            raise ValidationError(f"{path}:{line_number}: duplicate {key} directive")
        values[current][normalized_key] = value

    if sections != ["Interface", "Peer"]:
        raise ValidationError(f"{path}: expected exactly one [Interface] followed by one [Peer] section")

    interface = values["Interface"]
    peer = values["Peer"]
    for key in ("privatekey", "address"):
        if key not in interface:
            raise ValidationError(f"{path}: [Interface] is missing {key}")
    for key in ("publickey", "endpoint", "allowedips"):
        if key not in peer:
            raise ValidationError(f"{path}: [Peer] is missing {key}")

    _validate_wireguard_key(interface["privatekey"], "PrivateKey", path)
    _validate_wireguard_key(peer["publickey"], "PublicKey", path)
    if "presharedkey" in peer:
        _validate_wireguard_key(peer["presharedkey"], "PresharedKey", path)

    try:
        addresses = _normalize_wireguard_ip_list(interface["address"], interface_addresses=True)
    except ValueError as exc:
        raise ValidationError(f"{path}: invalid [Interface] Address: {exc}") from exc

    dns = interface.get("dns", "")
    if dns:
        try:
            entries = [item.strip() for item in dns.split(",")]
            if not entries or any(not item for item in entries):
                raise ValueError("empty DNS entry")
            for item in entries:
                ipaddress.ip_address(item)
        except ValueError as exc:
            raise ValidationError(f"{path}: invalid [Interface] DNS: {exc}") from exc

    try:
        allowed_ips = _normalize_wireguard_ip_list(peer["allowedips"], interface_addresses=False)
    except ValueError as exc:
        raise ValidationError(f"{path}: invalid [Peer] AllowedIPs: {exc}") from exc

    endpoint = peer["endpoint"]
    if endpoint.startswith("["):
        close = endpoint.find("]")
        if close <= 1 or not endpoint[close + 1:].startswith(":"):
            raise ValidationError(f"{path}: invalid bracketed WireGuard endpoint {endpoint!r}")
        host, port_text = endpoint[1:close], endpoint[close + 2:]
    else:
        host, separator, port_text = endpoint.rpartition(":")
        if not separator or ":" in host:
            raise ValidationError(f"{path}: IPv6 WireGuard endpoints must be bracketed")
    _validate_wireguard_host(host, path)
    if not port_text.isdigit() or not 1 <= int(port_text) <= 65535:
        raise ValidationError(f"{path}: invalid WireGuard endpoint port {port_text!r}")

    keepalive = peer.get("persistentkeepalive")
    if keepalive is not None and (not keepalive.isdigit() or int(keepalive) > 65535):
        raise ValidationError(f"{path}: invalid PersistentKeepalive value")

    reserved = tuple(item.strip() for item in peer.get("reserved", "").split(",") if item.strip())
    if reserved and (len(reserved) != 3 or any(not item.isdigit() or int(item) > 255 for item in reserved)):
        raise ValidationError(f"{path}: invalid WireGuard Reserved bytes")

    # Address/DNS/MTU and keepalive are local client preferences, not another
    # remote peer. Authentication keys, endpoint, AllowedIPs and reserved bytes
    # remain part of the effective downloadable profile identity.
    local_only = {
        ("interface", "address"), ("interface", "dns"), ("interface", "mtu"),
        ("peer", "persistentkeepalive"),
    }
    profile_fields = tuple(
        (section_name.lower(), key.lower(), value)
        for section_name in ("Interface", "Peer")
        for key, value in sorted(values[section_name].items())
        if (section_name.lower(), key.lower()) not in local_only
    )
    return _normalize_identity_host(host), int(port_text), profile_fields

def validate_wireguard_confs(root: pathlib.Path) -> int:
    directory = root / "wireguard"
    if not directory.exists():
        return 0
    paths = sorted(
        path for path in directory.rglob("*")
        if path.is_file() and path.suffix.lower() == ".conf"
    )
    if not paths:
        # The collector may create this directory before discovering that every
        # candidate has invalid key material. An empty directory is valid only when
        # no WireGuard YAML feed was published alongside it.
        clash_output = root / "protocols" / "wireguard.txt"
        if clash_output.is_file():
            raise ValidationError(
                f"{directory}: WireGuard YAML exists but no matching .conf files were generated"
            )
        return 0
    seen: list[tuple[tuple, pathlib.Path]] = []
    for path in paths:
        identity = validate_wireguard_conf(path)
        duplicate = next(
            ((prior_path, prior_identity) for prior_identity, prior_path in seen
             if prior_identity == identity),
            None,
        )
        if duplicate is not None:
            raise ValidationError(
                f"{path}: duplicate WireGuard profile already emitted as {duplicate[0]}"
            )
        seen.append((identity, path))
    return len(paths)


def validate_tree(root: pathlib.Path, allow_legacy_oversized: bool = False) -> list[str]:
    if not root.is_dir():
        raise ValidationError(f"output directory does not exist: {root}")

    for name in REQUIRED:
        path = root / name
        if not path.is_file() or path.stat().st_size == 0:
            raise ValidationError(f"required subscription is missing or empty: {path}")

    # The IPv6 shortlist may be empty if no eligible candidates exist, but the
    # generator must always publish the file so consumers have a stable URL.
    for name in EXPECTED_FILES:
        path = root / name
        if not path.is_file():
            raise ValidationError(f"expected subscription file is missing: {path}")

    report: list[str] = []
    counts: dict[str, int] = {}
    for path in sorted(root.rglob("*.txt")):
        count, duplicates = validate_lines(path)
        rel = path.relative_to(root).as_posix()
        counts[rel] = count
        if duplicates:
            examples = duplicate_examples(path)
            detail = f"; examples: {' | '.join(examples)}" if examples else ""
            raise ValidationError(
                f"{rel} contains {duplicates} duplicate line(s); generated subscription entries must be unique{detail}"
            )
        size = path.stat().st_size
        if size > MAX_PART_BYTES:
            message = (
                f"{rel} is {size / (1024 * 1024):.1f} MiB; generated text files must not exceed 50 MiB per part"
            )
            if allow_legacy_oversized:
                report.append(f"WARNING legacy committed output: {message}")
            else:
                raise ValidationError(message)

    for name in ("top.txt", "top_discovery.txt", "top_ipv6.txt", "top_ipv6_discovery.txt"):
        if counts.get(name, 0) > MAX_TOP_LINES:
            raise ValidationError(
                f"{name} has {counts[name]} lines; maximum is {MAX_TOP_LINES}"
            )
        # Ranked shortlists are curated selections; duplicate entries waste slots
        # and make ranking/diversity guarantees unreliable.
        if counts.get(name, 0):
            lines = [
                line.strip()
                for line in (root / name).read_text(encoding="utf-8-sig").splitlines()
                if line.strip()
            ]
            if len(lines) != len(set(lines)):
                raise ValidationError(f"{name} contains duplicate entries")
    for name in ("top.txt", "everything.txt"):
        if counts.get(name, 0) == 0:
            raise ValidationError(f"{name} is empty; refusing to publish")
    # verified.txt is a current-run result and may legitimately be empty when no
    # full Xray round-trip succeeds. The historical fallback has its own feed.

    # Every _partN file must have a stable base file and a gap-free sequence
    # beginning at part 2. This also protects protocol/country/continent chunks.
    split_groups: dict[pathlib.Path, list[tuple[int, pathlib.Path]]] = {}
    for path in root.rglob("*_part*.txt"):
        match = re.fullmatch(r"(.+)_part([0-9]+)\.txt", path.name)
        if not match or int(match.group(2)) < 2:
            raise ValidationError(f"invalid subscription part filename: {path.relative_to(root).as_posix()}")
        base_path = path.with_name(match.group(1) + ".txt")
        if not base_path.is_file():
            raise ValidationError(f"{path.relative_to(root).as_posix()} has no base file {base_path.name}")
        rel = path.relative_to(root).as_posix()
        if counts.get(rel, 0) == 0:
            raise ValidationError(f"{rel} is empty; remove empty trailing subscription parts")
        split_groups.setdefault(base_path, []).append((int(match.group(2)), path))

    for base_path, parts in split_groups.items():
        ordered = sorted(parts, key=lambda item: item[0])
        expected = list(range(2, len(ordered) + 2))
        if [number for number, _ in ordered] != expected:
            rel = base_path.relative_to(root).as_posix()
            raise ValidationError(f"{rel} parts must be contiguous and numbered from _part2.txt")

    def all_parts(base_path: pathlib.Path) -> list[pathlib.Path]:
        ordered = sorted(split_groups.get(base_path, []), key=lambda item: item[0])
        return [base_path] + [path for _, path in ordered]

    # Per-file checks above cannot see duplicates split across two numbered parts.
    # Run the same semantic identity check over each complete part family.
    for base_path in split_groups:
        seen_profiles: dict[tuple, str] = {}
        for part_path in all_parts(base_path):
            for line in (
                line.strip()
                for line in part_path.read_text(encoding="utf-8-sig").splitlines()
                if line.strip()
            ):
                identity = semantic_subscription_identity(line)
                if identity is None:
                    continue
                if identity in seen_profiles and seen_profiles[identity] != line:
                    rel = base_path.relative_to(root).as_posix()
                    raise ValidationError(
                        f"{rel} contains semantically duplicate profiles across split parts: "
                        f"{seen_profiles[identity][:100]!r} and {line[:100]!r}"
                    )
                seen_profiles[identity] = line

    # The ranked IPv6 shortlist is generated directly from ipv6_only.txt's
    # candidate pool. Every top_ipv6 entry must therefore exist in the family
    # feed; catch accidental truncation or mismatched output publication.
    top_ipv6_path = root / "top_ipv6.txt"
    ipv6_only_path = root / "ipv6_only.txt"
    top_ipv6_links = {
        line.strip()
        for name in ("top_ipv6.txt", "top_ipv6_discovery.txt")
        for path in all_parts(root / name)
        for line in path.read_text(encoding="utf-8-sig").splitlines()
        if line.strip()
    }
    ipv6_links = {
        line.strip()
        for path in all_parts(ipv6_only_path)
        for line in path.read_text(encoding="utf-8-sig").splitlines()
        if line.strip()
    }
    missing_ipv6_links = top_ipv6_links - ipv6_links
    if missing_ipv6_links:
        sample = next(iter(missing_ipv6_links))[:120]
        raise ValidationError(
            f"top_ipv6/top_ipv6_discovery contains {len(missing_ipv6_links)} node(s) missing from "
            f"ipv6_only.txt; sample: {sample!r}"
        )

    # Every current-run URI feed, including verified.txt, must be a subset of
    # everything.txt. The historical verified_last_good.txt feed is the only
    # intentional exception: it represents a previously successful snapshot.
    # everything.txt is the stable first part. Large collections continue in
    # everything_part2.txt, everything_part3.txt, ...; validate the sequence and
    # use every part when checking that the other feeds are subsets of the master list.
    # Ranked shortlists can also be byte-split in the rare case of unusually
    # long entries. Keep the 1,000-node limit and duplicate check across all parts.
    for name in ("top.txt", "top_discovery.txt", "top_ipv6.txt", "top_ipv6_discovery.txt"):
        entries = [
            line.strip()
            for path in all_parts(root / name)
            for line in path.read_text(encoding="utf-8-sig").splitlines()
            if line.strip()
        ]
        counts[name] = len(entries)
        if len(entries) > MAX_TOP_LINES:
            raise ValidationError(f"{name} has {len(entries)} lines across all parts; maximum is {MAX_TOP_LINES}")
        if len(entries) != len(set(entries)):
            raise ValidationError(f"{name} contains duplicate entries across its parts")

    everything_paths = all_parts(root / "everything.txt")
    everything_links: set[str] = set()
    everything_total_lines = 0
    for path in everything_paths:
        part_lines = [
            line.strip()
            for line in path.read_text(encoding="utf-8-sig").splitlines()
            if line.strip()
        ]
        everything_total_lines += len(part_lines)
        everything_links.update(part_lines)
    counts["everything.txt"] = everything_total_lines
    for path in sorted(root.rglob("*.txt")):
        rel = path.relative_to(root).as_posix()
        if rel == "verified_last_good.txt" or path in everything_paths[1:] or path in all_parts(root / "verified_last_good.txt")[1:]:
            continue
        lines = [
            line.strip()
            for line in path.read_text(encoding="utf-8-sig").splitlines()
            if line.strip()
        ]
        # WireGuard is deliberately published as Clash YAML, not URI-per-line.
        if lines and lines[0].lower() == "proxies:":
            continue
        missing = set(lines) - everything_links
        if missing:
            sample = next(iter(missing))[:120]
            raise ValidationError(
                f"{rel} contains {len(missing)} node(s) missing from everything.txt; "
                f"sample: {sample!r}"
            )

    wireguard_conf_count = validate_wireguard_confs(root)
    report.insert(0, "Validated subscriptions: " + " ".join(
        f"{name}={counts.get(name, 0)}" for name in REQUIRED
    ) + f" verified_current={counts.get('verified.txt', 0)}"
      + f" verified_last_good={counts.get('verified_last_good.txt', 0)}")
    report.append(f"Validated {len(counts)} generated .txt file(s).")
    if wireguard_conf_count:
        report.append(f"Validated {wireguard_conf_count} WireGuard .conf file(s).")
    return report


def self_test() -> None:
    import tempfile

    fixture_path = pathlib.Path(__file__).resolve().parents[1] / "tests" / "share-link-fixtures.json"
    fixtures = json.loads(fixture_path.read_text(encoding="utf-8"))
    for fixture in fixtures:
        actual = semantic_subscription_identity(fixture["uri"]) is not None
        if actual != bool(fixture["valid"]):
            raise ValidationError(
                f"shared fixture {fixture['name']}: expected valid={fixture['valid']}, got {actual}"
            )
        expected_reason = fixture.get("reason")
        if expected_reason and expected_reason not in _vmess_invalid_reason(fixture["uri"]):
            raise ValidationError(
                f"shared fixture {fixture['name']}: expected diagnostic containing "
                f"{expected_reason!r}, got {_vmess_invalid_reason(fixture['uri'])!r}"
            )

    good = [
        "vless://uuid@example.com:443?security=tls",
        "vmess://eyJ2IjogIjIiLCAicHMiOiAiZml4dHVyZSIsICJhZGQiOiAiZXhhbXBsZS5uZXQiLCAicG9ydCI6ICI0NDMiLCAiaWQiOiAiZTQ1MTQ4MDEtMGQ1YS00MmJhLTg2OWYtMzliZDYwNWFlZjllIiwgImFpZCI6ICIwIiwgIm5ldCI6ICJ0Y3AiLCAidHlwZSI6ICJub25lIiwgImhvc3QiOiAiIiwgInBhdGgiOiAiIiwgInRscyI6ICJ0bHMiLCAic25pIjogImZyb250LmV4YW1wbGUubmV0In0",
        "ss://method:password@example.net:8388",
        "wireguard://example.net:51820",
        "vless://uuid@[2001:db8::1]:443?security=tls",
    ]
    for line in good:
        if not URI_RE.fullmatch(line):
            raise ValidationError(f"self-test rejected valid URI: {line}")

    if _normalize_identity_host("BÜCHER.Example.") != _normalize_identity_host("xn--bcher-kva.example"):
        raise ValidationError("self-test failed to normalize a valid Unicode DNS hostname")
    opaque_host_plain = _normalize_identity_host("---@FREEV2RNG")
    opaque_host_stylized = _normalize_identity_host("---@𝐅𝐑𝐄𝐄V𝟐RNG")
    if opaque_host_plain == opaque_host_stylized:
        raise ValidationError("self-test incorrectly applied IDNA compatibility mapping to an opaque non-DNS Host value")
    if opaque_host_plain != _normalize_identity_host("---@freev2rng"):
        raise ValidationError("self-test failed to case-normalize an opaque non-DNS Host value")

    # A public feed uses symbol/decorative text in the WS Host parameter.
    # IDNA compatibility mapping must not erase it into a DNS-like spelling.
    noisy_host = "ov-germany1.09vpn.com👉🆔freenettir📡🇩🇪®️Germany©️Limburg"
    noisy_host_ascii_lookalike = "ov-germany1.09vpn.comfreenettirGermanyLimburg"
    if _normalize_identity_host(noisy_host) != noisy_host.lower():
        raise ValidationError("self-test failed to preserve a symbol-bearing opaque Host header")
    if _normalize_identity_host(noisy_host) == _normalize_identity_host(noisy_host_ascii_lookalike):
        raise ValidationError("self-test collapsed a symbol-bearing Host header into a different ASCII Host value")

    wg_uri_a = "wireguard://private@wg.example.net:51820?pk=server&ip=10.0.0.2%2F32&dns=1.1.1.1&mtu=1280"
    wg_uri_b = "wireguard://private@wg.example.net:51820?mtu=1420&ip=10.0.0.3%2F32&pk=server&dns=8.8.8.8"
    if semantic_subscription_identity(wg_uri_a) != semantic_subscription_identity(wg_uri_b):
        raise ValidationError("self-test failed to collapse WireGuard client-local DNS/MTU/address variants")
    wg_uri_different_key = "wireguard://another-private@wg.example.net:51820?pk=server&ip=10.0.0.2%2F32"
    if semantic_subscription_identity(wg_uri_a) == semantic_subscription_identity(wg_uri_different_key):
        raise ValidationError("self-test collapsed WireGuard nodes with different keys at the same endpoint/port")
    wg_uri_ignored_stream_options = (
        "wireguard://private@wg.example.net:51820?pk=server&ip=10.0.0.3%2F32&"
        "dns=8.8.8.8&mtu=1420&type=tcp&security=tls&sni=front.example.net&path=%2Fignored"
    )
    if semantic_subscription_identity(wg_uri_a) != semantic_subscription_identity(wg_uri_ignored_stream_options):
        raise ValidationError("self-test failed to collapse WireGuard-local settings and ignored stream decorations")
    wg_uri_unknown_a = wg_uri_a + "&future-option=alpha"
    wg_uri_unknown_b = wg_uri_a + "&future-option=beta"
    if semantic_subscription_identity(wg_uri_unknown_a) == semantic_subscription_identity(wg_uri_unknown_b):
        raise ValidationError("self-test collapsed unknown WireGuard query options conservatively")
    wg_uri_other_port = "wireguard://private@wg.example.net:51821?pk=server&ip=10.0.0.2%2F32"
    if semantic_subscription_identity(wg_uri_a) == semantic_subscription_identity(wg_uri_other_port):
        raise ValidationError("self-test incorrectly collapsed different WireGuard ports")

    vless_a = "vless://same-secret@same.example.net:443?security=tls&type=ws&sni=front.example.net&path=%2Fedge&fp=chrome&dns=1.1.1.1&mtu=1280&name=source-a"
    vless_b = "trojan://same-secret@same.example.net:443?sni=front.example.net&mtu=1420&name=source-b&dns=8.8.8.8"
    if semantic_subscription_identity(vless_a) == semantic_subscription_identity(vless_b):
        raise ValidationError("self-test collapsed different protocol variants at the same host+port")
    vless_local_preferences = (
        "vless://same-secret@SAME.example.net.:443?path=%2Fedge&sni=front.example.net&"
        "type=ws&security=tls&fp=CHROME&dns=8.8.8.8&mtu=1420&name=source-b"
    )
    if semantic_subscription_identity(vless_a) != semantic_subscription_identity(vless_local_preferences):
        raise ValidationError("self-test failed to match NekoBox+ handling of DNS/MTU and display-only VLESS query metadata")

    vless_uppercase_transport = (
        "vless://same-secret@same.example.net:443?security=tls&type=WS&sni=front.example.net&path=%2Fedge"
    )
    vless_lowercase_transport = (
        "vless://same-secret@same.example.net:443?security=tls&type=ws&sni=front.example.net&path=%2Fedge"
    )
    if semantic_subscription_identity(vless_uppercase_transport) == semantic_subscription_identity(vless_lowercase_transport):
        raise ValidationError("self-test failed to preserve NekoBox case-sensitive transport parsing before type normalization")

    vless_telegram_metadata = (
        "vless://00112233-4455-6677-8899-aabbccddeeff@mlkem.example.net:443"
        "?security=none&type=tcp&encryption=mlkem768x25519plus.native.0rtt.keyA"
    )
    vless_telegram_metadata_variant = (
        "vless://00112233-4455-6677-8899-aabbccddeeff@MLKEM.EXAMPLE.NET:443"
        "?encryption=mlkem768x25519plus.native.0rtt.keyA&Telegram=%40PublicChannel%2C%40PublicChannel"
        "&security=none&type=tcp&headerType=none&spx=%2Ftelegram"
    )
    if semantic_subscription_identity(vless_telegram_metadata) != semantic_subscription_identity(vless_telegram_metadata_variant):
        raise ValidationError("self-test failed to ignore Telegram/source metadata exactly as NekoBox+ does")

    vless_same_tls_sni_with_ignored_host = (
        "vless://same-secret@same.example.net:443?security=tls&type=tcp&"
        "sni=front.example.net&host=unused-public-page-metadata"
    )
    vless_same_tls_sni = (
        "vless://same-secret@same.example.net:443?security=tls&type=tcp&sni=front.example.net"
    )
    if semantic_subscription_identity(vless_same_tls_sni_with_ignored_host) != semantic_subscription_identity(vless_same_tls_sni):
        raise ValidationError("self-test failed to ignore a TCP host field when explicit SNI is set")

    vless_other_tcp_ignored_fields = (
        "vless://same-secret@same.example.net:443?security=tls&type=grpc&"
        "sni=front.example.net&serviceName=media.playback.v1&mode=gun&authority=ignored.example"
    )
    vless_same_grpc_bean = (
        "vless://same-secret@same.example.net:443?security=tls&type=grpc&"
        "sni=front.example.net&serviceName=media.playback.v1"
    )
    if semantic_subscription_identity(vless_other_tcp_ignored_fields) != semantic_subscription_identity(vless_same_grpc_bean):
        raise ValidationError("self-test failed to ignore gRPC options not imported into the NekoBox+ bean")
    opaque_host_plain_link = (
        "vless://same-secret@profile-normalization.example.net:80?path=/vless/&security="
        "&encryption=none&host=---@FREEV2RNG&type=ws"
    )
    opaque_host_stylized_link = (
        "vless://same-secret@profile-normalization.example.net:80?path=/vless/&security="
        "&encryption=none&host=---@𝐅𝐑𝐄𝐄V𝟐RNG&type=ws"
    )
    if semantic_subscription_identity(opaque_host_plain_link) == semantic_subscription_identity(opaque_host_stylized_link):
        raise ValidationError("self-test collapsed distinct opaque WebSocket Host header values")
    noisy_host_link = (
        "vless://18535741-e8b3-4b43-9348-785b55936751@57.129.41.216:80"
        "?path=%2Fvless%2F&security=none&encryption=none"
        "&host=ov-germany1.09vpn.com👉🆔freenettir📡🇩🇪®️Germany©️Limburg&type=ws"
    )
    ascii_lookalike_host_link = (
        "vless://18535741-e8b3-4b43-9348-785b55936751@57.129.41.216:80"
        "?path=%2Fvless%2F&security=none&encryption=none"
        "&host=ov-germany1.09vpn.comfreenettirGermanyLimburg&type=ws"
    )
    if semantic_subscription_identity(noisy_host_link) == semantic_subscription_identity(ascii_lookalike_host_link):
        raise ValidationError("self-test collapsed symbol-bearing and ASCII WebSocket Host profiles")
    noisy_host_value = "ov-germany1.09vpn.com👉🆔freenettir📡🇩🇪®️Germany©️Limburg"
    encoded_noisy_host_link = noisy_host_link.replace(
        noisy_host_value, quote(noisy_host_value, safe="")
    )
    if semantic_subscription_identity(noisy_host_link) != semantic_subscription_identity(encoded_noisy_host_link):
        raise ValidationError("self-test failed to normalize valid UTF-8 percent-encoded Host values")
    malformed_utf8_host_link = (
        "vless://18535741-e8b3-4b43-9348-785b55936751@57.129.41.216:80"
        "?path=%2Fvless%2F&security=none&encryption=none"
        "&host=ov-germany1.09vpn.com%F0%9&type=ws"
    )
    replacement_host_link = (
        "vless://18535741-e8b3-4b43-9348-785b55936751@57.129.41.216:80"
        "?path=/vless/&security=none&encryption=none"
        "&host=ov-germany1.09vpn.com%EF%BF%BD%9&type=ws"
    )
    if semantic_subscription_identity(malformed_utf8_host_link) != semantic_subscription_identity(replacement_host_link):
        raise ValidationError("self-test failed to match NekoBox+ replacement-character decoding for malformed UTF-8 query values")
    vless_display_only = vless_a.replace("name=source-a", "name=source-b")
    if semantic_subscription_identity(vless_a) != semantic_subscription_identity(vless_display_only):
        raise ValidationError("self-test failed to collapse a display-label-only VLESS variant")
    vless_default_port = "vless://same-secret@same.example.net?security=tls&type=ws&sni=front.example.net&path=%2Fedge&fp=chrome"
    vless_explicit_default_port = "vless://same-secret@same.example.net:443?security=tls&type=ws&sni=front.example.net&path=%2Fedge&fp=chrome"
    if semantic_subscription_identity(vless_default_port) != semantic_subscription_identity(vless_explicit_default_port):
        raise ValidationError("self-test failed to normalize an omitted default port")
    with tempfile.TemporaryDirectory() as duplicate_tmp:
        duplicate_path = pathlib.Path(duplicate_tmp) / "duplicate.txt"
        duplicate_path.write_text(
            vless_a + "#first-label\n" + vless_a + "#second-label\n",
            encoding="utf-8",
        )
        examples = duplicate_examples(duplicate_path)
        if not examples or "same canonical connection profile" not in examples[0]:
            raise ValidationError("self-test failed to explain semantic duplicate output entries")
    vless_other_port = vless_b.replace(":443", ":8443")
    if semantic_subscription_identity(vless_a) == semantic_subscription_identity(vless_other_port):
        raise ValidationError("self-test incorrectly collapsed different endpoint ports")
    vless_other_sni = vless_a.replace("front.example.net", "other-front.example.net")
    if semantic_subscription_identity(vless_a) == semantic_subscription_identity(vless_other_sni):
        raise ValidationError("self-test collapsed different SNI values at the same host and port")
    vless_other_password = vless_a.replace("same-secret", "different-secret")
    if semantic_subscription_identity(vless_a) == semantic_subscription_identity(vless_other_password):
        raise ValidationError("self-test collapsed different credentials at the same host and port")

    custom_id_a = "vless://CustomId@custom.example.net:443?security=tls"
    custom_id_b = "vless://customid@custom.example.net:443?security=tls"
    if semantic_subscription_identity(custom_id_a) == semantic_subscription_identity(custom_id_b):
        raise ValidationError("self-test collapsed case-distinct custom VLESS IDs at the same host and port")

    ss_a = "ss://YWVzLTEyOC1nY206cHc=@same.example.net:8388?dns=1.1.1.1&mtu=1280"
    ss_b = "ss://YWVzLTEyOC1nY206cHc=@same.example.net:8388?mtu=1420&dns=8.8.8.8"
    if semantic_subscription_identity(ss_a) == semantic_subscription_identity(ss_b):
        raise ValidationError("self-test collapsed Shadowsocks DNS/MTU settings that may alter client behavior")
    ss_other_password = "ss://YWVzLTEyOC1nY206b3RoZXI=@same.example.net:8388"
    if semantic_subscription_identity(ss_a) == semantic_subscription_identity(ss_other_password):
        raise ValidationError("self-test collapsed different Shadowsocks passwords at the same host and port")

    ss_scheme_alias = ss_a.replace("ss://", "shadowsocks://", 1)
    if semantic_subscription_identity(ss_a) != semantic_subscription_identity(ss_scheme_alias):
        raise ValidationError("self-test failed to normalize the shadowsocks:// scheme alias")

    ss_plaintext_userinfo = "ss://aes-128-gcm:cleartext-password@example.net:8388"
    ss_plaintext_b64 = (
        "ss://" + base64.b64encode(b"aes-128-gcm:cleartext-password").decode("ascii")
        + "@example.net:8388"
    )
    if semantic_subscription_identity(ss_plaintext_userinfo) != semantic_subscription_identity(ss_plaintext_b64):
        raise ValidationError("self-test failed to match the collector's cleartext SIP002 fallback")
    urlsafe_credential = "aes-128-gcm:😈".encode("utf-8")
    standard_ss_special = (
        "ss://" + base64.b64encode(urlsafe_credential).decode("ascii")
        + "@same.example.net:8388"
    )
    urlsafe_ss_special = (
        "ss://" + base64.urlsafe_b64encode(urlsafe_credential).decode("ascii").rstrip("=")
        + "@same.example.net:8388"
    )
    if "+" not in standard_ss_special or "=" in urlsafe_ss_special.split("@", 1)[0]:
        raise ValidationError("self-test fixture does not contain URL-safe and unpadded Base64")
    if semantic_subscription_identity(urlsafe_ss_special) != semantic_subscription_identity(standard_ss_special):
        raise ValidationError("self-test failed to decode URL-safe unpadded SIP002 user-info")

    invalid_ss_utf8_bytes = b"aes-128-gcm:secret\xff"
    invalid_ss_utf8 = (
        "ss://" + base64.b64encode(invalid_ss_utf8_bytes).decode("ascii")
        + "@invalid-utf8.example.net:8388"
    )
    if _ss_identity(invalid_ss_utf8) is not None:
        raise ValidationError("self-test accepted invalid UTF-8 in a SIP002 credential")
    invalid_legacy_ss_payload = (
        b"aes-128-gcm:secret@invalid-utf8.example.net:8388\xff"
    )
    invalid_legacy_ss = "ss://" + base64.b64encode(invalid_legacy_ss_payload).decode("ascii")
    if _ss_identity(invalid_legacy_ss) is not None:
        raise ValidationError("self-test accepted invalid UTF-8 in a legacy SS payload")
    if _ss_identity("ss://aes-128-gcm:cleartext-password@example.net:70000") is not None:
        raise ValidationError("self-test accepted an out-of-range SS endpoint port")
    if _ss_identity("ss://aes-128-gcm:secret@2001:4860:4860::8888:8388") is not None:
        raise ValidationError("self-test accepted unbracketed IPv6 in SIP002 endpoint")
    if _ss_identity("ss://" + base64.b64encode(
            b"aes-128-gcm:secret@2001:4860:4860::8888:8388").decode("ascii")) is not None:
        raise ValidationError("self-test accepted unbracketed IPv6 in legacy SS endpoint")
    bracketed_ipv6_ss = (
        "ss://" + base64.b64encode(b"aes-128-gcm:secret").decode("ascii")
        + "@[2001:4860:4860::8888]:8388"
    )
    if _ss_identity(bracketed_ipv6_ss) is None:
        raise ValidationError("self-test rejected a valid bracketed IPv6 SIP002 endpoint")
    with tempfile.TemporaryDirectory() as ss_utf8_tmp:
        ss_utf8_path = pathlib.Path(ss_utf8_tmp) / "invalid-ss-utf8.txt"
        ss_utf8_path.write_text(invalid_ss_utf8 + "\n", encoding="utf-8")
        try:
            validate_lines(ss_utf8_path)
        except ValidationError as exc:
            if "invalid UTF-8" not in str(exc):
                raise
        else:
            raise ValidationError("self-test failed to reject invalid UTF-8 in generated SS output")

    # A JSON document encoded as the SIP002 userinfo is not a cipher: older
    # code split it at JSON's first colon and mistook the resulting fragments for
    # a method/password pair. Reject it, including in final-file validation.
    json_payload = json.dumps({
        "add": "www.gptcloudai.com", "aid": "0", "alpn": "",
        "fp": "", "host": "", "id": "e70a5b70-f63c-4450-af8b-94990"
    }, separators=(",", ":"))
    json_as_ss = (
        "ss://" + base64.b64encode(json_payload.encode()).decode("ascii")
        + "@www.gptcloudai.com:8388"
    )
    if _ss_identity(json_as_ss) is not None or semantic_subscription_identity(json_as_ss) is not None:
        raise ValidationError("self-test accepted a JSON payload as a Shadowsocks credential")
    legacy_ss_for_syntax = (
        "ss://" + base64.b64encode("aes-256-cfb:legacy-secret".encode()).decode("ascii")
        + "@legacy.example.net:8388"
    )
    if _ss_identity(legacy_ss_for_syntax) is None:
        raise ValidationError("self-test rejected a valid legacy Shadowsocks cipher token")
    with tempfile.TemporaryDirectory() as ss_tmp:
        ss_path = pathlib.Path(ss_tmp) / "malformed-ss.txt"
        ss_path.write_text(json_as_ss + "\n", encoding="utf-8")
        try:
            validate_lines(ss_path)
        except ValidationError as exc:
            if "invalid Shadowsocks share link" not in str(exc):
                raise
        else:
            raise ValidationError("self-test allowed malformed JSON-as-Shadowsocks into a generated feed")

    # Different protocol families at one endpoint are separate connection profiles.
    cross_password = "QozzuzLs2W32"
    cross_ss = (
        "ss://"
        + base64.b64encode(f"aes-256-cfb:{cross_password}".encode()).decode("ascii")
        + "@211.75.79.233:16505"
    )
    encoded_ssr_password = base64.urlsafe_b64encode(cross_password.encode()).decode("ascii").rstrip("=")
    cross_ssr_payload = f"211.75.79.233:16505:origin:aes-256-cfb:plain:{encoded_ssr_password}"
    cross_ssr = "ssr://" + base64.urlsafe_b64encode(
        cross_ssr_payload.encode()
    ).decode("ascii").rstrip("=")
    if semantic_subscription_identity(cross_ss) == semantic_subscription_identity(cross_ssr):
        raise ValidationError("self-test collapsed the different SS and SSR protocol profiles")
    with tempfile.TemporaryDirectory() as cross_tmp:
        cross_path = pathlib.Path(cross_tmp) / "cross-protocol-duplicate.txt"
        cross_path.write_text(cross_ss + "#first-label\n" + cross_ss + "#second-label\n", encoding="utf-8")
        examples = duplicate_examples(cross_path)
        if not any("same canonical connection profile" in item for item in examples):
            raise ValidationError("self-test failed to detect an exact profile repeated with another display label")

    mieru_a = "mierus://user:pass@same.example.net?profile=home&port=6666&protocol=UDP&mtu=1280&dns=1.1.1.1"
    mieru_b = "mierus://user:pass@same.example.net?profile=travel&port=6666&protocol=udp&mtu=1400&dns=8.8.8.8"
    if semantic_subscription_identity(mieru_a) == semantic_subscription_identity(mieru_b):
        raise ValidationError("self-test collapsed different Mieru connection profiles")
    mieru_other_password = "mierus://user:other@same.example.net?profile=home&port=6666&protocol=UDP"
    if semantic_subscription_identity(mieru_a) == semantic_subscription_identity(mieru_other_password):
        raise ValidationError("self-test collapsed different Mieru credentials at the same endpoint and port")

    ssr_password = base64.urlsafe_b64encode(b"secret").decode("ascii").rstrip("=")
    ssr_tls_a = "ssr://" + base64.urlsafe_b64encode(
        f"same.example.net:8388:origin:aes-128-gcm:tls1.2_ticket_auth:{ssr_password}/?obfsparam=front.example.net".encode()
    ).decode("ascii").rstrip("=")
    ssr_tls_b = "ssr://" + base64.urlsafe_b64encode(
        f"same.example.net:8388:origin:aes-128-gcm:tls1.2_ticket_auth:{ssr_password}/?obfsparam=other-front.example.net".encode()
    ).decode("ascii").rstrip("=")
    if semantic_subscription_identity(ssr_tls_a) == semantic_subscription_identity(ssr_tls_b):
        raise ValidationError("self-test collapsed SSR links with different SNI/obfsparam values")
    ssr_display_payload = _decode_strict_urlsafe_base64(ssr_tls_a.split("://", 1)[1])
    ssr_display_payload += "&remarks_base64=" + base64.urlsafe_b64encode(b"label-a").decode().rstrip("=")
    ssr_display_payload += "&group=" + base64.urlsafe_b64encode(b"group-a").decode().rstrip("=")
    ssr_display_variant = "ssr://" + base64.urlsafe_b64encode(
        ssr_display_payload.encode()
    ).decode().rstrip("=")
    ssr_display_identity = semantic_subscription_identity(ssr_display_variant)
    if ssr_display_identity != semantic_subscription_identity(ssr_tls_a):
        raise ValidationError("self-test failed to collapse SSR display/group metadata")
    for line in (
        "https://example.com/subscription",
        "not a proxy URI",
        "<html>oops</html>",
        "vless://uuid@example.com:443 trailing-junk",
        "vless://uuid@example.com:443 extra words",
        "vless://user @example.com:443",
    ):
        if URI_RE.fullmatch(line):
            raise ValidationError(f"self-test accepted invalid subscription line: {line}")

    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        (root / "top.txt").write_text(good[0] + "\n", encoding="utf-8")
        (root / "top_discovery.txt").write_text("", encoding="utf-8")
        (root / "top_ipv6.txt").write_text(good[4] + "\n", encoding="utf-8")
        (root / "top_ipv6_discovery.txt").write_text("", encoding="utf-8")
        (root / "verified.txt").write_text(good[0] + "\n", encoding="utf-8")
        (root / "verified_last_good.txt").write_text(
            "vless://historical@example.org:443?security=tls\n", encoding="utf-8")
        (root / "everything.txt").write_text("\n".join(good[:3]) + "\n", encoding="utf-8")
        (root / "everything_part2.txt").write_text("\n".join(good[3:]) + "\n", encoding="utf-8")
        (root / "ipv4_only.txt").write_text(good[0] + "\n", encoding="utf-8")
        (root / "ipv6_only.txt").write_text(good[0] + "\n", encoding="utf-8")
        (root / "ipv6_only_part2.txt").write_text(good[4] + "\n", encoding="utf-8")
        (root / "stable.txt").write_text(good[0] + "\n", encoding="utf-8")
        (root / "verified_tls.txt").write_text(good[1] + "\n", encoding="utf-8")
        (root / "curated.txt").write_text(good[2] + "\n", encoding="utf-8")
        (root / "protocols").mkdir()
        (root / "protocols" / "vless.txt").write_text(good[0] + "\n", encoding="utf-8")
        (root / "countries").mkdir()
        (root / "countries" / "DE.txt").write_text(good[0] + "\n", encoding="utf-8")
        (root / "continents").mkdir()
        (root / "continents" / "Europe.txt").write_text(good[1] + "\n", encoding="utf-8")
        yaml = ('proxies:\n'
                '  - name: "WG test 1"\n    type: wireguard\n    server: "2001:db8::1"\n    port: 51820\n    persistent-keepalive: 0\n    reserved:\n      - 0\n      - 0\n      - 0\n'
                '  - name: "WG test 2"\n    type: wireguard\n    server: "198.51.100.2"\n    port: 123\n')

        wg_dir = root / "wireguard"
        wg_dir.mkdir()
        valid_key_1 = base64.b64encode(bytes(range(32))).decode("ascii")
        valid_key_2 = base64.b64encode(bytes(range(32, 64))).decode("ascii")
        yaml = yaml.replace(
            "    port: 51820\n",
            f"    port: 51820\n    private-key: {valid_key_1}\n    public-key: {valid_key_2}\n",
            1,
        )
        (root / "protocols" / "wireguard.txt").write_text(yaml, encoding="utf-8")
        valid_conf = (
            "[Interface]\n"
            f"PrivateKey = {valid_key_1}\n"
            "Address = 10.0.0.2/32, fd00::2/128\n"
            "DNS = 1.1.1.1, 2606:4700:4700::1111\n"
            "MTU = 1380\n\n"
            "[Peer]\n"
            f"PublicKey = {valid_key_2}\n"
            f"PresharedKey = {valid_key_1}\n"
            "Endpoint = [2001:4860:4860::8888]:51820\n"
            "AllowedIPs = 0.0.0.0/0, ::/0\n"
            "PersistentKeepalive = 25\n"
        )
        wireguard_conf_link = "wireguard://" + base64.urlsafe_b64encode(
            valid_conf.encode("utf-8")
        ).decode().rstrip("=")
        wireguard_uri_link = (
            "wireguard://" + quote(valid_key_1, safe="") +
            "@[2001:4860:4860::8888]:51820?pk=" + quote(valid_key_2, safe="") +
            "&psk=" + quote(valid_key_1, safe="") +
            "&allowedips=0.0.0.0%2F0%2C%20%3A%3A%2F0"
        )
        if wireguard_uri_identity(wireguard_conf_link) != wireguard_uri_identity(wireguard_uri_link):
            raise ValidationError("self-test failed to unify equivalent WireGuard URI and Base64 .conf identities")
        # Duplicate the first peer while changing only client-local settings.
        # The validator must still recognize the same authenticated remote peer.
        duplicate_yaml = yaml + (
            '  - name: "WG exact duplicate profile"\n'
            '    type: wireguard\n'
            '    server: "2001:db8::1"\n'
            '    port: 51820\n'
            '    ip: "10.0.0.3/32"\n'
            '    dns: "8.8.8.8"\n'
            '    mtu: 1420\n'
            '    persistent-keepalive: 0\n'
            '    reserved:\n'
            '      - 0\n'
            '      - 0\n'
            '      - 0\n'
            f'    private-key: {valid_key_1}\n'
            f'    public-key: {valid_key_2}\n'
        )
        duplicate_yaml_path = root / "duplicate-wireguard.yaml"
        duplicate_yaml_path.write_text(duplicate_yaml, encoding="utf-8")
        try:
            validate_lines(duplicate_yaml_path)
        except ValidationError as exc:
            if "duplicates WireGuard profile" not in str(exc):
                raise
        else:
            raise ValidationError("self-test failed to reject an exact duplicate WireGuard profile")
        finally:
            duplicate_yaml_path.unlink(missing_ok=True)

        wg_conf_path = wg_dir / "valid.conf"
        wg_conf_path.write_text(valid_conf, encoding="utf-8")
        report = validate_tree(root)
        if not any("Validated 1 WireGuard .conf file(s)." in line for line in report):
            raise ValidationError("self-test failed to report validated WireGuard .conf output")

        duplicate_conf = valid_conf.replace(
            "DNS = 1.1.1.1, 2606:4700:4700::1111",
            "DNS = 8.8.8.8"
        ).replace("MTU = 1380", "MTU = 1280")
        duplicate_path = wg_dir / "alternate-local-preferences.conf"
        duplicate_path.write_text(duplicate_conf, encoding="utf-8")
        try:
            validate_wireguard_confs(root)
        except ValidationError as exc:
            if "duplicate WireGuard profile" not in str(exc):
                raise
        else:
            raise ValidationError("self-test failed to collapse a WireGuard DNS/MTU-only duplicate")
        finally:
            duplicate_path.unlink(missing_ok=True)

        # Interface address is also client-local and cannot create another peer.
        different_address = valid_conf.replace(
            "Address = 10.0.0.2/32, fd00::2/128",
            "Address = 10.0.0.3/32, fd00::2/128"
        )
        different_address_path = wg_dir / "different-interface-address.conf"
        different_address_path.write_text(different_address, encoding="utf-8")
        try:
            validate_wireguard_confs(root)
        except ValidationError as exc:
            if "duplicate WireGuard profile" not in str(exc):
                raise
        else:
            raise ValidationError("self-test failed to collapse a WireGuard interface-address-only duplicate")
        finally:
            different_address_path.unlink(missing_ok=True)

        # Private keys are part of the downloadable WireGuard profile identity.
        different_key = valid_conf.replace(
            f"PrivateKey = {valid_key_1}",
            "PrivateKey = " + base64.b64encode(bytes([7]) * 32).decode("ascii")
        )
        different_key_path = wg_dir / "different-auth.conf"
        different_key_path.write_text(different_key, encoding="utf-8")
        if validate_wireguard_confs(root) != 2:
            raise ValidationError("self-test failed to preserve a different WireGuard key")
        different_key_path.unlink(missing_ok=True)

        # Peer reserved bytes affect the handshake and remain identity material.
        different_reserved = valid_conf.replace(
            "AllowedIPs = 0.0.0.0/0, ::/0\n",
            "AllowedIPs = 0.0.0.0/0, ::/0\nReserved = 1, 2, 4\n"
        )
        different_reserved_path = wg_dir / "different-reserved.conf"
        different_reserved_path.write_text(different_reserved, encoding="utf-8")
        if validate_wireguard_confs(root) != 2:
            raise ValidationError("self-test failed to preserve different WireGuard reserved bytes")
        different_reserved_path.unlink(missing_ok=True)

        exact_duplicate_path = wg_dir / "exact-duplicate.conf"
        # Copy the already validated file byte-for-byte so this fixture can only
        # exercise the semantic duplicate guard, not serialization differences.
        exact_duplicate_path.write_bytes(wg_conf_path.read_bytes())
        duplicate_identity_a = validate_wireguard_conf(wg_conf_path)
        duplicate_identity_b = validate_wireguard_conf(exact_duplicate_path)
        if duplicate_identity_a != duplicate_identity_b:
            raise ValidationError("self-test setup error: byte-identical WireGuard files had different profile identities")
        scanned_conf_paths = sorted(
            path for path in wg_dir.rglob("*")
            if path.is_file() and path.suffix.lower() == ".conf"
        )
        if wg_conf_path not in scanned_conf_paths or exact_duplicate_path not in scanned_conf_paths:
            raise ValidationError(f"self-test setup error: WireGuard duplicate scan missed one of two files: {scanned_conf_paths}")
        try:
            validate_wireguard_confs(root)
        except ValidationError as exc:
            if "duplicate WireGuard profile" not in str(exc):
                raise
        else:
            raise ValidationError(f"self-test failed to reject an exact duplicate WireGuard profile (scan found {len(scanned_conf_paths)} files)")
        finally:
            exact_duplicate_path.unlink(missing_ok=True)

        invalid_keepalive_yaml = yaml.replace("persistent-keepalive: 0", "persistent-keepalive: 65536")
        (root / "protocols" / "wireguard.txt").write_text(invalid_keepalive_yaml, encoding="utf-8")
        try:
            validate_lines(root / "protocols" / "wireguard.txt")
        except ValidationError as exc:
            if "persistent-keepalive" not in str(exc):
                raise
        else:
            raise ValidationError("self-test failed to reject out-of-range WireGuard YAML keepalive")
        finally:
            (root / "protocols" / "wireguard.txt").write_text(yaml, encoding="utf-8")

        # Empty current-run verification is valid; the historical snapshot is separate.
        verified_path = root / "verified.txt"
        original_verified = verified_path.read_text(encoding="utf-8")
        verified_path.write_text("", encoding="utf-8")
        try:
            validate_tree(root)
        except ValidationError as exc:
            raise ValidationError(f"self-test rejected empty current-run verified.txt: {exc}") from exc
        finally:
            verified_path.write_text(original_verified, encoding="utf-8")

        original_conf = wg_conf_path.read_text(encoding="utf-8")
        wg_conf_path.write_text(original_conf.replace(f"PrivateKey = {valid_key_1}", "PrivateKey = invalid"), encoding="utf-8")
        try:
            validate_tree(root)
        except ValidationError as exc:
            if "PrivateKey" not in str(exc):
                raise
        else:
            raise ValidationError("self-test failed to reject invalid WireGuard private-key material")
        finally:
            wg_conf_path.write_text(original_conf, encoding="utf-8")

        # The collector may discover WireGuard candidates but reject every one before
        # writing a .conf or Clash YAML file. Its pre-created empty directory is valid.
        wg_conf_path.unlink()
        try:
            validate_tree(root)
        except ValidationError as exc:
            if "no matching .conf files" not in str(exc):
                raise
        else:
            raise ValidationError("self-test failed to require .conf files alongside WireGuard YAML")
        wireguard_yaml_path = root / "protocols" / "wireguard.txt"
        original_yaml = wireguard_yaml_path.read_text(encoding="utf-8")
        wireguard_yaml_path.unlink()
        try:
            validate_tree(root)
        finally:
            wg_conf_path.write_text(original_conf, encoding="utf-8")
            wireguard_yaml_path.write_text(original_yaml, encoding="utf-8")

        everything_path = root / "everything.txt"
        original_everything = everything_path.read_text(encoding="utf-8")
        everything_path.write_text(original_everything + good[0] + "\n", encoding="utf-8")
        try:
            validate_tree(root)
        except ValidationError as exc:
            if "everything.txt contains" not in str(exc) or "duplicate" not in str(exc):
                raise
        else:
            raise ValidationError("self-test failed to reject duplicate master-list entries")
        finally:
            everything_path.write_text(original_everything, encoding="utf-8")

        part2_path = root / "everything_part2.txt"
        original_part2 = part2_path.read_text(encoding="utf-8")
        (root / "everything_part4.txt").write_text(good[4] + "\n", encoding="utf-8")
        try:
            validate_tree(root)
        except ValidationError as exc:
            if "parts must be contiguous" not in str(exc):
                raise
        else:
            raise ValidationError("self-test failed to catch a missing everything_part3.txt")
        finally:
            (root / "everything_part4.txt").unlink(missing_ok=True)

        rogue_link = "vless://rogue@not-in-everything.example.net:9443?security=tls"
        for rel in (
            "stable.txt", "verified.txt", "verified_tls.txt", "curated.txt",
            "protocols/vless.txt", "countries/DE.txt", "continents/Europe.txt"
        ):
            path = root / rel
            original = path.read_text(encoding="utf-8")
            path.write_text(original + rogue_link + "\n", encoding="utf-8")
            try:
                validate_tree(root)
            except ValidationError as exc:
                if f"{rel} contains " not in str(exc) or "missing from everything.txt" not in str(exc):
                    raise
            else:
                raise ValidationError(f"self-test failed to catch {rel} entries missing from everything.txt")
            finally:
                path.write_text(original, encoding="utf-8")
        for name in ("top.txt", "ipv4_only.txt", "ipv6_only.txt"):
            path = root / name
            original = path.read_text(encoding="utf-8")
            path.write_text(original + rogue_link + "\n", encoding="utf-8")
            try:
                validate_tree(root)
            except ValidationError as exc:
                if f"{name} contains " not in str(exc) or "missing from everything.txt" not in str(exc):
                    raise
            else:
                raise ValidationError(f"self-test failed to catch {name} entries missing from everything.txt")
            finally:
                path.write_text(original, encoding="utf-8")

        original_top = (root / "top.txt").read_text(encoding="utf-8")
        (root / "top.txt").write_text("\n  \n", encoding="utf-8")
        try:
            validate_tree(root)
        except ValidationError as exc:
            if "top.txt is empty" not in str(exc):
                raise
        else:
            raise ValidationError("self-test failed to catch a blank-only top.txt")
        finally:
            (root / "top.txt").write_text(original_top, encoding="utf-8")

        ipv6_part2_path = root / "ipv6_only_part2.txt"
        original_ipv6_part2 = ipv6_part2_path.read_text(encoding="utf-8")
        ipv6_part2_path.unlink()
        (root / "ipv6_only.txt").write_text(good[0] + "\n", encoding="utf-8")
        try:
            validate_tree(root)
        except ValidationError as exc:
            if "missing from ipv6_only.txt" not in str(exc):
                raise
        else:
            raise ValidationError("self-test failed to catch top_ipv6.txt entries missing from ipv6_only.txt")
        finally:
            ipv6_part2_path.write_text(original_ipv6_part2, encoding="utf-8")
        (root / "top.txt").write_text(good[0] + "\n" + good[0] + "\n", encoding="utf-8")
        try:
            validate_tree(root)
        except ValidationError as exc:
            if "top.txt contains" not in str(exc) or "duplicate" not in str(exc):
                raise
        else:
            raise ValidationError("self-test failed to catch duplicate ranked entries")
        (root / "top.txt").write_text(good[0] + "\n", encoding="utf-8")
        (root / "top_ipv6.txt").unlink()
        try:
            validate_tree(root)
        except ValidationError:
            pass
        else:
            raise ValidationError("self-test failed to catch a missing top_ipv6.txt")
        (root / "top_ipv6.txt").write_text(good[4] + "\n", encoding="utf-8")
        if validate_lines(root / "protocols" / "wireguard.txt")[0] != 2:
            raise ValidationError("self-test failed to count multiple YAML proxy entries")
        (root / "protocols").mkdir(exist_ok=True)
        (root / "protocols" / "vless.txt").write_text("not a proxy URI\n", encoding="utf-8")
        try:
            validate_tree(root)
        except ValidationError:
            pass
        else:
            raise ValidationError("self-test failed to catch malformed nested output")

    print("Output-validator self-tests passed.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", nargs="?", type=pathlib.Path, help="generated subscription directory")
    parser.add_argument("--self-test", action="store_true", help="run built-in tests without output files")
    parser.add_argument(
        "--allow-legacy-oversized",
        action="store_true",
        help="warn instead of failing for oversized files in the existing committed snapshot; never use for newly generated output"
    )
    args = parser.parse_args()
    try:
        if args.self_test:
            self_test()
            return 0
        if args.root is None:
            parser.error("provide output directory or --self-test")
        for line in validate_tree(args.root, allow_legacy_oversized=args.allow_legacy_oversized):
            print(line)
        return 0
    except ValidationError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
