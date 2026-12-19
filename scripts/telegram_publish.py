#!/usr/bin/env python3
"""Publish current-run Xray-verified FastNodes configurations as individual Telegram messages.

Each message contains per-config metadata and exactly one copyable share link.
No subscription files, CSV files, albums, or multi-config batch messages are sent.
A SHA-256 delivery ledger prevents repeat posts and resumes after partial success.
This ledger does not participate in or modify FastNodes node deduplication.
"""
from __future__ import annotations

import argparse
import base64
import concurrent.futures
import csv
import hashlib
import html
import ipaddress
import json
import os
import re
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

try:
    from validate_outputs import semantic_node_identity
except ImportError:  # Support package-style imports in local tooling.
    from scripts.validate_outputs import semantic_node_identity

TELEGRAM_API = "https://api.telegram.org"
STATE_DEFAULT = Path("state/telegram-posted-config-messages-v2.sha256")
MAX_MESSAGE_UNITS = 3700
MESSAGE_INTERVAL_SECONDS = 3.2
MAX_RATE_LIMIT_RETRIES = 5
UDP_ONLY_PROTOCOLS = {"hysteria", "hysteria2", "hy2", "tuic", "wireguard", "wg"}
TCP_PROBE_TIMEOUT_SECONDS = 1.0
MAX_DNS_ADDRESSES = 3


@dataclass
class ConfigEntry:
    index: int
    line: str
    digest: str
    semantic_digest: str
    protocol: str
    host: str | None
    port: int | None
    transport: str
    security: str
    country: str
    city: str
    country_flag: str
    ip_family: str
    xray_rtt_ms: int | None = None
    dns_families: str = ""
    tcp_connect_family: str = ""
    tcp_connect_ms: int | None = None


def first_value(query: dict[str, list[str]], *keys: str, default: str = "") -> str:
    for key in keys:
        values = query.get(key)
        if values and values[0].strip():
            return values[0].strip()
    return default


def decode_base64_text(value: str) -> str | None:
    try:
        cleaned = urllib.parse.unquote(value)
        cleaned += "=" * (-len(cleaned) % 4)
        raw = base64.urlsafe_b64decode(cleaned.encode("ascii"))
        return raw.decode("utf-8")
    except (ValueError, UnicodeError):
        return None


def parse_vmess_payload(value: str) -> dict | None:
    decoded = decode_base64_text(value)
    if not decoded:
        return None
    try:
        result = json.loads(decoded)
        return result if isinstance(result, dict) else None
    except json.JSONDecodeError:
        return None


def semantic_delivery_digest(line: str, protocol: str) -> str:
    """Fingerprint the same normalized endpoint + authentication identity as the collector.

    Display remarks and non-authentication connection settings are not node
    identity. This is intentionally shared across every protocol family,
    including WireGuard, so Telegram cannot reintroduce variants that the
    collector already collapsed.
    """
    raw = line.strip()
    try:
        identity = semantic_node_identity(raw)
    except (ValueError, TypeError, UnicodeError):
        identity = None

    if identity is None:
        # Invalid or unsupported identities remain protected by exact-link
        # deduplication rather than guessing that two different links match.
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    payload = json.dumps(
        identity, ensure_ascii=False, separators=(",", ":"), sort_keys=True
    )
    return hashlib.sha256(
        ("fastnodes-telegram-semantic-v1\\0" + payload).encode("utf-8")
    ).hexdigest()


def legacy_semantic_delivery_digest(line: str, protocol: str) -> str:
    """Recognize old WireGuard variant fingerprints while migrating the ledger.

    Historical ledger rows contain hashes only and cannot be transformed into
    endpoint-auth identities. Check the old fingerprint for this exact URI
    spelling/profile, then write only the canonical identity for new messages.
    """
    raw = line.strip()
    if protocol not in {"wireguard", "wg"}:
        return semantic_delivery_digest(raw, protocol)
    try:
        parsed = urllib.parse.urlsplit(raw)
        base_identity = semantic_node_identity(raw)
        if base_identity is None:
            return hashlib.sha256(raw.encode("utf-8")).hexdigest()
        query = tuple(sorted(
            urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        ))
        identity = (
            "wireguard-variant-v1",
            base_identity,
            parsed.path,
            query,
        )
        payload = json.dumps(
            identity, ensure_ascii=False, separators=(",", ":"), sort_keys=True
        )
        return hashlib.sha256(
            ("fastnodes-telegram-semantic-v1\\0" + payload).encode("utf-8")
        ).hexdigest()
    except (ValueError, TypeError, UnicodeError):
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def parse_config(line: str, index: int) -> ConfigEntry:
    raw = line.strip()
    if not raw:
        raise ValueError("Cannot parse an empty configuration line")

    parsed = urllib.parse.urlsplit(raw)
    protocol = (parsed.scheme or "unknown").lower()
    query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    host = parsed.hostname
    try:
        port = parsed.port
    except ValueError:
        port = None

    # VMess commonly carries its endpoint and display remark inside Base64 JSON.
    vmess_payload: dict | None = None
    if protocol == "vmess":
        vmess_payload = parse_vmess_payload(parsed.netloc.split("#", 1)[0])
        if vmess_payload:
            host = str(vmess_payload.get("add") or vmess_payload.get("address") or host or "").strip() or None
            try:
                port = int(vmess_payload.get("port")) if vmess_payload.get("port") is not None else port
            except (TypeError, ValueError):
                pass
            if vmess_payload.get("net"):
                query.setdefault("type", [str(vmess_payload["net"])])
            if vmess_payload.get("tls"):
                query.setdefault("security", [str(vmess_payload["tls"])])
            if vmess_payload.get("sni"):
                query.setdefault("sni", [str(vmess_payload["sni"])])

    # Legacy Shadowsocks links may encode method:password@host:port as base64.
    if protocol in {"ss", "shadowsocks"} and port is None:
        encoded = parsed.netloc.split("@", 1)[0].split("#", 1)[0]
        decoded = decode_base64_text(encoded)
        if decoded and "@" in decoded:
            decoded_uri = urllib.parse.urlsplit("ss://" + decoded)
            if decoded_uri.hostname:
                host = decoded_uri.hostname
                try:
                    port = decoded_uri.port
                except ValueError:
                    pass

    fragment = urllib.parse.unquote(parsed.fragment or "")
    label = fragment.split("|", 1)[0].strip()
    # VMess stores its display remark in the JSON "ps" field (some exporters use "name").
    # Read that remark when the ordinary URI fragment has no country/city label.
    if " - " not in label and vmess_payload:
        vmess_remark = str(
            vmess_payload.get("ps") or vmess_payload.get("remark") or vmess_payload.get("name") or ""
        ).strip()
        if " - " in vmess_remark:
            label = vmess_remark.split("|", 1)[0].strip()

    country, city, country_flag = "", "", ""
    if " - " in label:
        country_part, city_part = label.split(" - ", 1)
        flag_match = re.match(r"^([\U0001F1E6-\U0001F1FF]{2})\s*", country_part.strip())
        if flag_match:
            country_flag = flag_match.group(1)
            country_part = country_part[flag_match.end():]
        country = re.sub(r"^[^\w]+", "", country_part, flags=re.UNICODE).strip()
        city = city_part.strip()
        # Collector remarks may append an ASN/provider after the location.
        city = city.split(" · ", 1)[0].strip()
    if country.lower() in {"unknown", "xx"}:
        country = ""
    if city.lower() in {"unknown", "xx"}:
        city = ""

    ip_family = ""
    if host:
        try:
            address = ipaddress.ip_address(host.split("%", 1)[0])
            ip_family = "IPv6" if address.version == 6 else "IPv4"
        except ValueError:
            pass

    transport = first_value(query, "type", "network", "net", default="tcp").lower()
    security = first_value(query, "security", "tls", default="none").lower()
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    semantic_digest = semantic_delivery_digest(raw, protocol)
    return ConfigEntry(
        index=index,
        line=raw,
        digest=digest,
        semantic_digest=semantic_digest,
        protocol=protocol,
        host=host,
        port=port,
        transport=transport or "tcp",
        security=security or "none",
        country=country,
        city=city,
        country_flag=country_flag,
        ip_family=ip_family,
    )


def format_address_families(addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address]) -> str:
    """Describe globally routable DNS families without implying proxy reachability."""
    versions = {address.version for address in addresses if address.is_global}
    labels = [label for version, label in ((4, "IPv4"), (6, "IPv6")) if version in versions]
    return " + ".join(labels)


def probe_tcp_connect(entry: ConfigEntry) -> tuple[int | None, str, str]:
    """Return runner TCP handshake time/family and the full public DNS family set."""
    if not entry.host:
        return None, "", ""

    try:
        infos = socket.getaddrinfo(
            entry.host, entry.port or 0, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM
        )
    except (OSError, UnicodeError):
        return None, "", ""

    seen: set[tuple[int, str]] = set()
    by_family: dict[int, list[tuple[int, int, int, tuple]]] = {
        socket.AF_INET: [], socket.AF_INET6: []
    }
    public_addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for family, socktype, proto, _canonname, sockaddr in infos:
        if family not in by_family:
            continue
        address_text = str(sockaddr[0]).split("%", 1)[0]
        try:
            address = ipaddress.ip_address(address_text)
        except ValueError:
            continue
        # Only globally routable addresses are shown or probed.
        if not address.is_global:
            continue
        key = (address.version, address.compressed)
        if key in seen:
            continue
        seen.add(key)
        public_addresses.append(address)
        by_family[family].append((family, socktype, proto, sockaddr))

    dns_families = format_address_families(public_addresses)
    if entry.xray_rtt_ms is not None or entry.protocol in UDP_ONLY_PROTOCOLS or not entry.port:
        return None, "", dns_families

    # Interleave families so many A records cannot consume the bounded probe budget
    # before an AAAA record gets a chance to establish the runner's TCP family.
    first_family = next(
        (family for family, *_ in infos if family in by_family and by_family[family]),
        socket.AF_INET,
    )
    alternate_family = socket.AF_INET6 if first_family == socket.AF_INET else socket.AF_INET
    preferred, alternate = by_family[first_family], by_family[alternate_family]
    ordered: list[tuple[int, int, int, tuple]] = []
    for index in range(max(len(preferred), len(alternate))):
        if index < len(preferred):
            ordered.append(preferred[index])
        if index < len(alternate):
            ordered.append(alternate[index])

    for family, socktype, proto, sockaddr in ordered[:MAX_DNS_ADDRESSES]:
        started = time.perf_counter()
        try:
            with socket.socket(family, socktype, proto) as sock:
                sock.settimeout(TCP_PROBE_TIMEOUT_SECONDS)
                sock.connect(sockaddr)
            elapsed_ms = max(1, round((time.perf_counter() - started) * 1000))
            connected_family = "IPv6" if family == socket.AF_INET6 else "IPv4"
            return elapsed_ms, connected_family, dns_families
        except OSError:
            continue
    return None, "", dns_families


def enrich_entries(entries: list[ConfigEntry]) -> None:
    if not entries:
        return
    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as executor:
        results = list(executor.map(probe_tcp_connect, entries))
    for entry, (latency, connected_family, dns_families) in zip(entries, results):
        entry.tcp_connect_ms = latency
        entry.tcp_connect_family = connected_family
        entry.dns_families = dns_families


def pretty(value: str) -> str:
    value = value.strip()
    if not value:
        return ""
    aliases = {
        "tcp": "TCP", "udp": "UDP", "ws": "WS", "grpc": "gRPC",
        "httpupgrade": "HTTPUpgrade", "xhttp": "XHTTP", "h2": "HTTP/2",
        "tls": "TLS", "reality": "REALITY", "none": "None",
    }
    return aliases.get(value.lower(), value.upper())


def location_text(entry: ConfigEntry) -> str:
    """Return a readable city-first location without inventing missing fields."""
    if entry.city and entry.country:
        return f"{entry.city}, {entry.country}"
    return entry.city or entry.country


def entry_html(entry: ConfigEntry) -> str:
    """Render a modern, compact, copy-friendly post for one verified config."""
    lines: list[str] = []
    location = location_text(entry)
    if location:
        flag = f"{entry.country_flag} " if entry.country_flag else ""
        lines.append(f"📍 <b>{html.escape(flag + location)}</b>")

    headline = [
        pretty(value)
        for value in (entry.protocol, entry.transport, entry.security)
        if value
    ]
    if headline:
        lines.append(" · ".join(f"<code>{html.escape(item)}</code>" for item in headline))

    lines.append("✅ <b>FULL XRAY VERIFIED</b>")

    if entry.xray_rtt_ms is not None:
        lines.append(f"⚡ <b>Xray RTT</b> · {entry.xray_rtt_ms} ms")
    elif entry.tcp_connect_ms is not None:
        via = (
            f" via {html.escape(entry.tcp_connect_family)}"
            if entry.tcp_connect_family else ""
        )
        lines.append(f"⚡ <b>Runner TCP</b> · {entry.tcp_connect_ms} ms{via}")
    else:
        lines.append("⚡ <b>Xray RTT</b> · not recorded")

    if entry.ip_family:
        lines.append(f"🌐 <b>Endpoint</b> · {html.escape(entry.ip_family)}")
    elif entry.dns_families:
        lines.append(f"🌐 <b>DNS</b> · {html.escape(entry.dns_families)}")

    lines.extend([
        "",
        "━━━━━━━━━━━━━━━━",
        "📋 <b>CONFIGURATION</b>",
        f"<pre><code>{html.escape(entry.line, quote=False)}</code></pre>",
    ])
    return "\n".join(lines)


def utf16_units(value: str) -> int:
    return len(value.encode("utf-16-le")) // 2


def build_entry_message(entry: ConfigEntry) -> str:
    """Build one copyable Telegram post for exactly one verified config."""
    message = entry_html(entry)
    if utf16_units(message) > MAX_MESSAGE_UNITS:
        raise ValueError(
            f"Configuration entry {entry.index} is too long for a Telegram message"
        )
    return message


def load_posted_hashes(path: Path) -> set[str]:
    """Load the delivery ledger without silently discarding damaged entries."""
    if not path.exists():
        return set()
    if not path.is_file():
        raise ValueError("Telegram delivery ledger path is not a regular file")

    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as exc:
        raise ValueError(
            f"Telegram delivery ledger is unreadable: {type(exc).__name__}"
        ) from None

    hashes: set[str] = set()
    for line_number, raw_value in enumerate(lines, start=1):
        value = raw_value.strip()
        if not value:
            continue
        if not re.fullmatch(r"[0-9a-fA-F]{64}", value):
            raise ValueError(
                f"Telegram delivery ledger has an invalid SHA-256 entry at line {line_number}"
            )
        hashes.add(value.lower())

    if not hashes:
        raise ValueError(
            "Telegram delivery ledger is empty; refusing to publish without delivery history"
        )
    return hashes


def save_posted_hashes(path: Path, hashes: set[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    content = "".join(value + "\n" for value in sorted(hashes))
    temporary.write_text(content, encoding="utf-8")
    temporary.replace(path)


def select_candidates(
    entries: list[ConfigEntry],
    posted: set[str],
) -> tuple[list[ConfigEntry], dict[str, int]]:
    """Skip exact or semantic configs already sent and duplicates in this snapshot."""
    seen_this_run: set[str] = set()
    candidates: list[ConfigEntry] = []
    skipped = {"already_posted": 0, "same_run": 0}

    for entry in entries:
        if entry.semantic_digest in seen_this_run:
            skipped["same_run"] += 1
            continue
        seen_this_run.add(entry.semantic_digest)

        legacy_semantic_digest = legacy_semantic_delivery_digest(entry.line, entry.protocol)
        if (
            entry.digest in posted
            or entry.semantic_digest in posted
            or legacy_semantic_digest in posted
        ):
            skipped["already_posted"] += 1
            continue
        candidates.append(entry)

    return candidates, skipped


def mark_state_changed() -> None:
    output_path = os.environ.get("GITHUB_OUTPUT", "").strip()
    if output_path:
        with open(output_path, "a", encoding="utf-8") as output:
            output.write("state_changed=true\n")


def telegram_call(
    token: str,
    method: str,
    fields: dict[str, str],
    *,
    opener=urllib.request.urlopen,
    pause=time.sleep,
) -> dict:
    """Call the text-only Telegram Bot API, honoring explicit rate-limit retries."""
    url = f"{TELEGRAM_API}/bot{token}/{method}"
    payload = urllib.parse.urlencode(fields).encode("utf-8")
    headers = {"Content-Type": "application/x-www-form-urlencoded"}

    for attempt in range(MAX_RATE_LIMIT_RETRIES + 1):
        request = urllib.request.Request(url, data=payload, headers=headers, method="POST")
        try:
            with opener(request, timeout=45) as response:
                result = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                error_result = json.loads(raw)
            except json.JSONDecodeError:
                error_result = {}

            retry_after = (
                error_result.get("parameters", {}).get("retry_after")
                if exc.code == 429 else None
            )
            if retry_after is None:
                description = str(
                    error_result.get("description", "Telegram API rejected the request")
                )
                raise RuntimeError(
                    f"Telegram {method} failed (HTTP {exc.code}): {description}"
                ) from None
            if attempt >= MAX_RATE_LIMIT_RETRIES:
                raise RuntimeError(
                    f"Telegram {method} exceeded {MAX_RATE_LIMIT_RETRIES} rate-limit retries"
                ) from None
            try:
                wait_seconds = max(int(retry_after), 1) + 1
            except (TypeError, ValueError):
                raise RuntimeError("Telegram returned an invalid retry_after value") from None
            print(
                f"Telegram rate limited {method}; retrying in {wait_seconds}s "
                f"({attempt + 1}/{MAX_RATE_LIMIT_RETRIES}).",
                flush=True,
            )
            pause(wait_seconds)
            continue
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            # Do not retry an ambiguous network timeout: Telegram may have accepted
            # the post even when the runner did not receive its response.
            raise RuntimeError(
                f"Telegram {method} request failed: {type(exc).__name__}"
            ) from None

        if not isinstance(result, dict) or not result.get("ok"):
            description = (
                result.get("description", "unknown Telegram API error")
                if isinstance(result, dict) else "invalid API response"
            )
            raise RuntimeError(f"Telegram {method} failed: {description}")
        return result

    raise RuntimeError(f"Telegram {method} exhausted its retry budget")


def send_entry_message(token: str, chat_id: str, message: str) -> None:
    telegram_call(
        token,
        "sendMessage",
        {
            "chat_id": chat_id,
            "text": message,
            "parse_mode": "HTML",
            "disable_web_page_preview": "true",
        },
    )


def publish_entries(
    token: str,
    chat_id: str,
    entries: list[ConfigEntry],
    posted: set[str],
    state_path: Path,
    *,
    sender=send_entry_message,
    pause=time.sleep,
    state_changed=mark_state_changed,
) -> None:
    """Publish each config separately and checkpoint every confirmed post."""
    print(
        f"Telegram: publishing {len(entries)} individual configuration message(s).",
        flush=True,
    )
    for index, entry in enumerate(entries):
        sender(token, chat_id, build_entry_message(entry))
        # Keep the original exact-link hash for legacy-ledger compatibility and
        # the semantic hash to prevent remark/format-only reposts in future runs.
        posted.add(entry.digest)
        posted.add(entry.semantic_digest)
        save_posted_hashes(state_path, posted)
        state_changed()

        completed = index + 1
        if completed % 25 == 0 or completed == len(entries):
            print(f"Telegram: confirmed {completed}/{len(entries)} posts.", flush=True)
        if completed < len(entries):
            pause(MESSAGE_INTERVAL_SECONDS)


def load_xray_latency_sidecar(path: Path, entries: list[ConfigEntry]) -> None:
    """Attach current-run full Xray round-trip timings to their exact config lines."""
    if not path.exists():
        print(
            "Telegram: Xray RTT sidecar is absent; this is an older output snapshot. "
            "Only the legacy runner TCP fallback can be shown.",
            flush=True,
        )
        return
    if not path.is_file():
        raise ValueError("Xray RTT sidecar path is not a regular file")

    measurements: dict[str, int] = {}
    try:
        with path.open("r", encoding="utf-8", newline="") as stream:
            reader = csv.DictReader(stream)
            if reader.fieldnames != ["config_sha256", "xray_rtt_ms"]:
                raise ValueError("Xray RTT sidecar has an unexpected CSV header")
            for line_number, row in enumerate(reader, start=2):
                if None in row:
                    raise ValueError(
                        f"Xray RTT sidecar has extra CSV fields at line {line_number}"
                    )
                digest = (row.get("config_sha256") or "").strip().lower()
                raw_latency = (row.get("xray_rtt_ms") or "").strip()
                if not re.fullmatch(r"[0-9a-f]{64}", digest):
                    raise ValueError(
                        f"Xray RTT sidecar has an invalid config hash at line {line_number}"
                    )
                try:
                    latency = int(raw_latency)
                except ValueError:
                    raise ValueError(
                        f"Xray RTT sidecar has an invalid latency at line {line_number}"
                    ) from None
                if latency <= 0:
                    raise ValueError(
                        f"Xray RTT sidecar latency must be positive at line {line_number}"
                    )
                if digest in measurements:
                    raise ValueError(
                        f"Xray RTT sidecar repeats a config hash at line {line_number}"
                    )
                measurements[digest] = latency
    except (OSError, UnicodeError, csv.Error) as exc:
        raise ValueError(
            f"Xray RTT sidecar is unreadable: {type(exc).__name__}"
        ) from None

    expected = {entry.digest for entry in entries}
    missing = expected - measurements.keys()
    extra = measurements.keys() - expected
    if missing or extra:
        raise ValueError(
            "Xray RTT sidecar does not match verified.txt "
            f"(missing={len(missing)}, extra={len(extra)})"
        )

    for entry in entries:
        entry.xray_rtt_ms = measurements[entry.digest]


def read_entries(verified_path: Path) -> list[ConfigEntry]:
    if not verified_path.is_file():
        raise FileNotFoundError(f"Required verified feed not found: {verified_path}")
    try:
        raw_lines = verified_path.read_text(encoding="utf-8-sig").splitlines()
    except UnicodeError:
        raise ValueError(
            "Verified feed is not valid UTF-8; refusing to publish altered configuration text"
        ) from None
    lines = [line.strip() for line in raw_lines if line.strip()]
    entries = [parse_config(line, index) for index, line in enumerate(lines, start=1)]
    latency_path = verified_path.parent / "diagnostics" / "verified-latency.csv"
    load_xray_latency_sidecar(latency_path, entries)
    return entries


def self_test() -> None:
    from tempfile import TemporaryDirectory

    sample = (
        "vless://00000000-0000-4000-8000-000000000000@example.com:443"
        "?security=reality&type=tcp&pbk=example#"
        "%F0%9F%87%AB%F0%9F%87%B7%20France%20-%20Lauterbourg%20%7C%20example.com%3A443"
    )
    entry = parse_config(sample, 1)
    assert entry.protocol == "vless"
    assert entry.host == "example.com" and entry.port == 443
    assert entry.transport == "tcp" and entry.security == "reality"
    assert entry.country == "France" and entry.city == "Lauterbourg"
    assert entry.country_flag == "🇫🇷"
    formatted = entry_html(entry)
    assert "📍 <b>🇫🇷 Lauterbourg, France</b>" in formatted
    assert "<code>VLESS</code> · <code>TCP</code> · <code>REALITY</code>" in formatted
    assert "✅ <b>FULL XRAY VERIFIED</b>" in formatted
    assert "<pre><code>" in formatted and "</code></pre>" in formatted
    assert "(GeoIP estimate)" not in formatted
    assert "━━━━━━━━━━━━━━━━\n📋 <b>CONFIGURATION</b>\n<pre><code>" in formatted
    assert "⚡ <b>Xray RTT</b> · not recorded" in formatted
    assert html.escape(sample, quote=False) in formatted

    # The runner TCP measurement is deliberately labelled as a runner-side
    # handshake, not end-user latency or proxy round-trip time.
    entry.dns_families = "IPv4 + IPv6"
    entry.tcp_connect_ms = 168
    entry.tcp_connect_family = "IPv4"
    with_connectivity = entry_html(entry)
    assert "🌐 <b>DNS</b> · IPv4 + IPv6" in with_connectivity
    assert "⚡ <b>Runner TCP</b> · 168 ms via IPv4" in with_connectivity

    entry.xray_rtt_ms = 94
    with_xray_rtt = entry_html(entry)
    assert "⚡ <b>Xray RTT</b> · 94 ms" in with_xray_rtt
    assert "Runner TCP" not in with_xray_rtt

    ipv6_endpoint = parse_config(
        "vless://00000000-0000-4000-8000-000000000000@[2001:4860:4860::8888]:443?security=tls", 4
    )
    assert "🌐 <b>Endpoint</b> · IPv6" in entry_html(ipv6_endpoint)
    assert entry.digest == hashlib.sha256(sample.encode()).hexdigest()

    vmess_payload = {
        "v": "2",
        "ps": "🇩🇪 Germany - Frankfurt am Main | vmess.example.net:443",
        "add": "vmess.example.net",
        "port": "443",
        "id": "00000000-0000-4000-8000-000000000000",
        "aid": "0",
        "net": "ws",
        "tls": "tls",
        "host": "cdn.example.net",
        "path": "/ws",
    }
    vmess_encoded = base64.urlsafe_b64encode(
        json.dumps(vmess_payload, ensure_ascii=False).encode("utf-8")
    ).decode("ascii").rstrip("=")
    vmess_entry = parse_config("vmess://" + vmess_encoded, 2)
    assert vmess_entry.protocol == "vmess"
    assert vmess_entry.host == "vmess.example.net" and vmess_entry.port == 443
    assert vmess_entry.transport == "ws" and vmess_entry.security == "tls"
    assert vmess_entry.country == "Germany" and vmess_entry.city == "Frankfurt am Main"
    assert vmess_entry.country_flag == "🇩🇪"
    assert "📍 <b>🇩🇪 Frankfurt am Main, Germany</b>" in entry_html(vmess_entry)
    vmess_relabelled_payload = dict(vmess_payload)
    vmess_relabelled_payload["ps"] = "🇫🇷 France - Paris | another display remark"
    vmess_relabelled_encoded = base64.urlsafe_b64encode(
        json.dumps(vmess_relabelled_payload, ensure_ascii=False).encode("utf-8")
    ).decode("ascii").rstrip("=")
    vmess_relabelled = parse_config("vmess://" + vmess_relabelled_encoded, 3)
    assert vmess_entry.digest != vmess_relabelled.digest
    assert vmess_entry.semantic_digest == vmess_relabelled.semantic_digest

    udp_entry = parse_config("hysteria2://password@example.com:443#%F0%9F%87%A9%F0%9F%87%AA%20Germany%20-%20Berlin", 3)
    assert udp_entry.protocol == "hysteria2"
    assert udp_entry.country_flag == "🇩🇪"
    assert format_address_families([
        ipaddress.ip_address("8.8.8.8"),
        ipaddress.ip_address("2606:4700:4700::1111"),
    ]) == "IPv4 + IPv6"
    from unittest.mock import patch
    fake_dns_infos = [
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("8.8.8.8", 443)),
        (socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("2606:4700:4700::1111", 443, 0, 0)),
    ]
    with patch("socket.getaddrinfo", return_value=fake_dns_infos):
        assert probe_tcp_connect(udp_entry) == (None, "", "IPv4 + IPv6")

    private_entry = parse_config(
        "vless://00000000-0000-4000-8000-000000000000@127.0.0.1:443?security=tls", 3
    )
    assert probe_tcp_connect(private_entry)[0] is None

    long_entries = [parse_config(sample + f"&tag={n}", n) for n in range(1, 9)]
    individual_messages = [build_entry_message(item) for item in long_entries]
    assert len(individual_messages) == len(long_entries)
    assert all(utf16_units(message) <= MAX_MESSAGE_UNITS for message in individual_messages)
    assert all(message.count("<pre><code>") == 1 for message in individual_messages)
    assert all(html.escape(item.line, quote=False) in message
               for item, message in zip(long_entries, individual_messages))

    with TemporaryDirectory() as directory:
        state = Path(directory) / "state" / "posted.sha256"
        assert load_posted_hashes(state) == set()
        save_posted_hashes(state, {entry.digest})
        assert load_posted_hashes(state) == {entry.digest}

        # A damaged delivery ledger must fail closed rather than treating bad
        # rows or bytes as unseen configs and silently reposting them.
        corrupt_state = Path(directory) / "state" / "corrupt.sha256"
        corrupt_state.write_text(entry.digest + "\nnot-a-sha256\n", encoding="utf-8")
        try:
            load_posted_hashes(corrupt_state)
        except ValueError as exc:
            assert "line 2" in str(exc)
        else:
            raise AssertionError("malformed delivery-ledger rows must be rejected")

        empty_state = Path(directory) / "state" / "empty.sha256"
        empty_state.write_text("", encoding="utf-8")
        try:
            load_posted_hashes(empty_state)
        except ValueError as exc:
            assert "empty" in str(exc)
        else:
            raise AssertionError("an empty existing delivery ledger must be rejected")

        invalid_bytes_state = Path(directory) / "state" / "invalid-bytes.sha256"
        invalid_bytes_state.write_bytes(b"\xff\n")
        try:
            load_posted_hashes(invalid_bytes_state)
        except ValueError as exc:
            assert "unreadable" in str(exc)
        else:
            raise AssertionError("non-UTF-8 delivery ledger bytes must be rejected")

        verified = Path(directory) / "verified.txt"
        second_endpoint = sample.replace("example.com", "other.example.com")
        verified.write_text(sample + "\n\n" + second_endpoint + "\n", encoding="utf-8")
        second_entry = parse_config(second_endpoint, 2)
        latency_sidecar = Path(directory) / "diagnostics" / "verified-latency.csv"
        latency_sidecar.parent.mkdir(parents=True, exist_ok=True)
        latency_sidecar.write_text(
            "config_sha256,xray_rtt_ms\n"
            + entry.digest + ",121\n"
            + second_entry.digest + ",246\n",
            encoding="utf-8",
        )
        parsed_entries = read_entries(verified)
        assert len(parsed_entries) == 2
        assert [item.xray_rtt_ms for item in parsed_entries] == [121, 246]

        # The latency file is tied to the exact verified snapshot; stale or partial
        # sidecars must not cause an incorrect timing to be attached to a config.
        latency_sidecar.write_text(
            "config_sha256,xray_rtt_ms\n" + entry.digest + ",121\n",
            encoding="utf-8",
        )
        try:
            read_entries(verified)
        except ValueError as exc:
            assert "does not match verified.txt" in str(exc)
        else:
            raise AssertionError("mismatched Xray RTT sidecar must be rejected")
        latency_sidecar.write_text(
            "config_sha256,xray_rtt_ms\n"
            + entry.digest + ",121\n"
            + second_entry.digest + ",246\n",
            encoding="utf-8",
        )
        parsed_entries = read_entries(verified)

        invalid_verified = Path(directory) / "invalid-verified.txt"
        invalid_verified.write_bytes(b"\xff\n")
        try:
            read_entries(invalid_verified)
        except ValueError as exc:
            assert "UTF-8" in str(exc)
        else:
            raise AssertionError("non-UTF-8 verified input must be rejected")

        sent_messages: list[str] = []
        delays: list[float] = []
        publish_entries(
            "test-token",
            "@test-channel",
            parsed_entries,
            set(),
            state,
            sender=lambda _token, _chat_id, message: sent_messages.append(message),
            pause=delays.append,
            state_changed=lambda: None,
        )
        assert len(sent_messages) == len(parsed_entries)
        assert all(message.count("<pre><code>") == 1 for message in sent_messages)
        assert all(
            html.escape(item.line, quote=False) in message
            for item, message in zip(parsed_entries, sent_messages)
        )
        assert "⚡ <b>Xray RTT</b> · 121 ms" in sent_messages[0]
        assert "⚡ <b>Xray RTT</b> · 246 ms" in sent_messages[1]
        assert delays == [MESSAGE_INTERVAL_SECONDS]
        assert len(load_posted_hashes(state)) == len(parsed_entries) * 2
        # Legacy exact-link ledger rows remain effective after the semantic
        # migration. New rows store both fingerprints so a remark-only change is
        # skipped even when it arrives in a later collection run.
        relabelled = parse_config(sample.replace("Lauterbourg", "Paris"), 3)
        changed_endpoint = parse_config(second_endpoint, 4)
        assert entry.digest != relabelled.digest
        assert entry.semantic_digest == relabelled.semantic_digest
        selected, skips = select_candidates(
            [entry, changed_endpoint, changed_endpoint],
            {entry.digest},
        )
        assert [item.line for item in selected] == [changed_endpoint.line]
        assert skips == {"already_posted": 1, "same_run": 1}

        semantic_ledger_candidates, semantic_ledger_skips = select_candidates(
            [relabelled], {entry.digest, entry.semantic_digest}
        )
        assert semantic_ledger_candidates == []
        assert semantic_ledger_skips == {"already_posted": 1, "same_run": 0}

        same_snapshot_candidates, same_snapshot_skips = select_candidates(
            [entry, relabelled, changed_endpoint], set()
        )
        assert [item.line for item in same_snapshot_candidates] == [entry.line, changed_endpoint.line]
        assert same_snapshot_skips == {"already_posted": 0, "same_run": 1}

        # All protocols, including WireGuard, use the same endpoint/auth identity
        # as the collector. Display remarks and non-auth profile settings do not split nodes.
        wg_base = parse_config(
            "wireguard://private-key@[2001:db8::1]:51820?publickey=peer&allowedips=0.0.0.0%2F0&mtu=1280#first", 5
        )
        wg_remark = parse_config(
            "wireguard://private-key@[2001:db8::1]:51820?mtu=1280&allowedips=0.0.0.0%2F0&publickey=peer#second", 6
        )
        wg_variant = parse_config(
            "wireguard://private-key@[2001:db8::1]:51820?publickey=peer&allowedips=10.0.0.0%2F8&mtu=1400#third", 7
        )
        wg_different_peer = parse_config(
            "wireguard://private-key@[2001:db8::1]:51820?publickey=another-peer&allowedips=0.0.0.0%2F0&mtu=1280#fourth", 8
        )
        wg_different_port = parse_config(
            "wireguard://private-key@[2001:db8::1]:51821?publickey=peer&allowedips=0.0.0.0%2F0&mtu=1280#fifth", 9
        )
        assert wg_base.semantic_digest == wg_remark.semantic_digest
        assert wg_base.semantic_digest == wg_variant.semantic_digest
        assert wg_base.semantic_digest != wg_different_peer.semantic_digest
        assert wg_base.semantic_digest != wg_different_port.semantic_digest

        wg_snapshot_candidates, wg_snapshot_skips = select_candidates(
            [wg_base, wg_variant, wg_different_peer, wg_different_port], set()
        )
        assert [item.line for item in wg_snapshot_candidates] == [
            wg_base.line, wg_different_peer.line, wg_different_port.line
        ]
        assert wg_snapshot_skips == {"already_posted": 0, "same_run": 1}

        # Previously stored WireGuard variant hashes are recognized for the
        # exact historical URI. New ledger rows use endpoint-auth identity.
        legacy_wg_digest = legacy_semantic_delivery_digest(wg_base.line, wg_base.protocol)
        selected_legacy_wg, skipped_legacy_wg = select_candidates(
            [wg_base], {legacy_wg_digest}
        )
        assert selected_legacy_wg == []
        assert skipped_legacy_wg == {"already_posted": 1, "same_run": 0}

        # A failed post keeps only successfully confirmed messages checkpointed.
        partial_state = Path(directory) / "state" / "partial.sha256"
        calls = 0

        def fail_second_post(_token, _chat_id, _message):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise RuntimeError("simulated Telegram failure")

        try:
            publish_entries(
                "test-token",
                "@test-channel",
                parsed_entries,
                set(),
                partial_state,
                sender=fail_second_post,
                pause=lambda _seconds: None,
                state_changed=lambda: None,
            )
        except RuntimeError as exc:
            assert "simulated Telegram failure" in str(exc)
        else:
            raise AssertionError("publisher must propagate a failed post")
        assert len(load_posted_hashes(partial_state)) == 2

    # Telegram's explicit 429 retry_after is honored; ambiguous network failures
    # are not retried because the API may already have accepted the post.
    from io import BytesIO
    attempts: list[int] = []
    waits: list[int] = []
    class FakeResponse:
        def __enter__(self):
            return self
        def __exit__(self, _type, _value, _traceback):
            return False
        def read(self):
            return b'{"ok":true,"result":{}}'
    def fake_opener(request, timeout):
        attempts.append(timeout)
        if len(attempts) == 1:
            raise urllib.error.HTTPError(
                request.full_url, 429, "Too Many Requests", {},
                BytesIO(b'{"ok":false,"parameters":{"retry_after":2},"description":"retry"}')
            )
        return FakeResponse()
    telegram_call(
        "test-token", "sendMessage", {}, opener=fake_opener, pause=waits.append
    )
    assert attempts == [45, 45] and waits == [3]
    print("Telegram publisher self-tests passed")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("sub"))
    parser.add_argument("--state", type=Path, default=STATE_DEFAULT)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        self_test()
        return 0

    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.environ.get("TELEGRAM_CHANNEL_ID", "").strip()
    if not token or not chat_id:
        print("Telegram publishing skipped: TELEGRAM_BOT_TOKEN or TELEGRAM_CHANNEL_ID is not configured.")
        return 0

    verified_path = args.root / "verified.txt"
    entries = read_entries(verified_path)
    if not entries:
        print("Telegram publishing completed: verified.txt has no current-run Xray-verified entries.")
        return 0

    posted = load_posted_hashes(args.state)
    candidates, skipped = select_candidates(entries, posted)
    if any(skipped.values()):
        print(
            "Telegram: skipped "
            f"{skipped['already_posted']} previously published config(s), "
            f"{skipped['same_run']} duplicate line(s) in this snapshot.",
            flush=True,
        )
    if not candidates:
        print("Telegram publishing completed: no new eligible configs.")
        return 0

    print(
        f"Preparing {len(candidates)} newly eligible verified configuration(s) for Telegram.",
        flush=True,
    )
    enrich_entries(candidates)
    publish_entries(
        token, chat_id, candidates, posted, args.state,
    )
    print(
        f"Published {len(candidates)} configuration(s), one copyable config per Telegram message.",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"Telegram publisher error: {exc}", file=sys.stderr)
        raise SystemExit(1)
