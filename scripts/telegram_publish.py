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
from datetime import datetime, timezone
from pathlib import Path

try:
    from validate_outputs import semantic_node_identity
except ModuleNotFoundError:
    from scripts.validate_outputs import semantic_node_identity

TELEGRAM_API = "https://api.telegram.org"
STATE_DEFAULT = Path("state/telegram-posted-config-messages-v2.sha256")
RECENT_STATE_DEFAULT = Path("state/telegram-recent-published-v1.json")
RECENT_HISTORY_LIMIT = 10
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
    identity_digest: str
    protocol: str
    host: str | None
    port: int | None
    transport: str
    security: str
    country: str
    city: str
    country_flag: str
    ip_family: str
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
    canonical_identity = semantic_node_identity(raw)
    identity_payload = json.dumps(
        canonical_identity, ensure_ascii=False, separators=(",", ":")
    ) if canonical_identity is not None else digest
    identity_digest = hashlib.sha256(identity_payload.encode("utf-8")).hexdigest()

    return ConfigEntry(
        index=index,
        line=raw,
        digest=digest,
        identity_digest=identity_digest,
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
    if entry.protocol in UDP_ONLY_PROTOCOLS or not entry.port:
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
    if entry.country and entry.city:
        return f"{entry.country} · {entry.city}"
    return entry.country or entry.city


def entry_html(entry: ConfigEntry) -> str:
    """Render a compact, consistent, copy-friendly post for one verified config."""
    lines: list[str] = []
    location = location_text(entry)
    if location:
        flag = f"{entry.country_flag} " if entry.country_flag else ""
        lines.append(f"<b>{html.escape(flag + location)}</b>")

    headline = " · ".join(
        item for item in (
            pretty(entry.protocol),
            pretty(entry.transport),
            pretty(entry.security),
        ) if item
    )
    if headline:
        lines.append(f"<b>{html.escape(headline)}</b>")

    metadata: list[str] = []
    if entry.ip_family:
        metadata.append(f"🌐 Endpoint {html.escape(entry.ip_family)}")
    elif entry.dns_families:
        metadata.append(f"🌐 DNS {html.escape(entry.dns_families)}")
    if entry.tcp_connect_ms is not None:
        via = f" via {html.escape(entry.tcp_connect_family)}" if entry.tcp_connect_family else ""
        metadata.append(f"⚡ Runner TCP {entry.tcp_connect_ms} ms{via}")
    if metadata:
        lines.append("  ·  ".join(metadata))

    lines.append("✅ <b>Xray verified</b>")
    lines.append("")
    lines.append(f"<pre><code>{html.escape(entry.line, quote=False)}</code></pre>")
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
    if not path.is_file():
        return set()
    return {
        value.strip().lower()
        for value in path.read_text(encoding="utf-8", errors="replace").splitlines()
        if re.fullmatch(r"[0-9a-fA-F]{64}", value.strip())
    }


def save_posted_hashes(path: Path, hashes: set[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    content = "".join(value + "\n" for value in sorted(hashes))
    temporary.write_text(content, encoding="utf-8")
    temporary.replace(path)


def load_recent_history(path: Path) -> list[dict]:
    """Load the chronological rolling history of the last confirmed Telegram posts.

    Only one-way hashes and Telegram message metadata are stored; raw share links
    and authentication material never enter this history file.
    """
    if not path.is_file():
        return []
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Telegram recent-publication history is unreadable: {type(exc).__name__}") from None

    if not isinstance(payload, dict) or payload.get("version") != 1:
        raise ValueError("Telegram recent-publication history has an unsupported format")
    items = payload.get("items")
    if not isinstance(items, list):
        raise ValueError("Telegram recent-publication history is missing its items list")

    normalized: list[dict] = []
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("Telegram recent-publication history contains an invalid record")
        identity_hash = str(item.get("identity_sha256", "")).lower()
        config_hash = str(item.get("config_sha256", "")).lower()
        if not re.fullmatch(r"[0-9a-f]{64}", identity_hash):
            raise ValueError("Telegram recent-publication history contains an invalid node fingerprint")
        if not re.fullmatch(r"[0-9a-f]{64}", config_hash):
            raise ValueError("Telegram recent-publication history contains an invalid config fingerprint")
        message_id = item.get("message_id")
        if message_id is not None and (
            isinstance(message_id, bool) or not isinstance(message_id, int) or message_id < 0
        ):
            raise ValueError("Telegram recent-publication history contains an invalid message ID")
        published_at = item.get("published_at")
        if not isinstance(published_at, str) or not published_at:
            raise ValueError("Telegram recent-publication history contains an invalid timestamp")
        normalized.append({
            "identity_sha256": identity_hash,
            "config_sha256": config_hash,
            "message_id": message_id,
            "published_at": published_at,
        })
    return normalized[-RECENT_HISTORY_LIMIT:]


def save_recent_history(path: Path, history: list[dict]) -> None:
    """Atomically persist only the ten most recently confirmed publications."""
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "version": 1,
        "limit": RECENT_HISTORY_LIMIT,
        "items": history[-RECENT_HISTORY_LIMIT:],
    }
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    temporary.replace(path)


def select_candidates(
    entries: list[ConfigEntry],
    posted: set[str],
    recent_history: list[dict],
) -> tuple[list[ConfigEntry], dict[str, int]]:
    """Filter exact historical deliveries, recent semantic duplicates and same-run duplicates."""
    recent_identities = {
        item["identity_sha256"] for item in recent_history
        if isinstance(item, dict) and isinstance(item.get("identity_sha256"), str)
    }
    seen_this_run: set[str] = set()
    candidates: list[ConfigEntry] = []
    skipped = {"already_posted": 0, "recent_history": 0, "same_run": 0}

    for entry in entries:
        identity = entry.identity_digest
        if identity in seen_this_run:
            skipped["same_run"] += 1
            continue
        seen_this_run.add(identity)

        if entry.digest in posted:
            skipped["already_posted"] += 1
            continue
        if identity in recent_identities:
            skipped["recent_history"] += 1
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


def send_entry_message(token: str, chat_id: str, message: str) -> int | None:
    result = telegram_call(
        token,
        "sendMessage",
        {
            "chat_id": chat_id,
            "text": message,
            "parse_mode": "HTML",
            "disable_web_page_preview": "true",
        },
    )
    message = result.get("result", {}).get("message_id")
    return message if isinstance(message, int) and not isinstance(message, bool) else None


def publish_entries(
    token: str,
    chat_id: str,
    entries: list[ConfigEntry],
    posted: set[str],
    state_path: Path,
    recent_history: list[dict],
    recent_state_path: Path,
    *,
    sender=send_entry_message,
    pause=time.sleep,
    state_changed=mark_state_changed,
) -> None:
    """Send and checkpoint each config separately so interrupted runs can resume."""
    print(
        f"Telegram: publishing {len(entries)} individual configuration message(s).",
        flush=True,
    )
    for index, entry in enumerate(entries):
        message_id = sender(token, chat_id, build_entry_message(entry))
        recent_history.append({
            "identity_sha256": entry.identity_digest,
            "config_sha256": entry.digest,
            "message_id": message_id if isinstance(message_id, int) and not isinstance(message_id, bool) else None,
            "published_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        })
        del recent_history[:-RECENT_HISTORY_LIMIT]
        # Persist the semantic recent-node guard before the legacy exact-link ledger.
        # If a later local write fails, the history-persistence step still has the
        # primary duplicate-prevention record available.
        save_recent_history(recent_state_path, recent_history)
        state_changed()
        posted.add(entry.digest)
        save_posted_hashes(state_path, posted)
        state_changed()

        completed = index + 1
        if completed % 25 == 0 or completed == len(entries):
            print(f"Telegram: confirmed {completed}/{len(entries)} posts.", flush=True)
        if completed < len(entries):
            pause(MESSAGE_INTERVAL_SECONDS)


def read_entries(verified_path: Path) -> list[ConfigEntry]:
    if not verified_path.is_file():
        raise FileNotFoundError(f"Required verified feed not found: {verified_path}")
    raw_lines = verified_path.read_text(encoding="utf-8-sig", errors="replace").splitlines()
    lines = [line.strip() for line in raw_lines if line.strip()]
    return [parse_config(line, index) for index, line in enumerate(lines, start=1)]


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
    assert "🇫🇷 France · Lauterbourg" in formatted
    assert "<b>VLESS · TCP · REALITY</b>" in formatted
    assert "✅ <b>Xray verified</b>" in formatted
    assert "<pre><code>" in formatted and "</code></pre>" in formatted
    assert "(GeoIP estimate)" not in formatted
    assert html.escape(sample, quote=False) in formatted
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
    assert "🇩🇪 Germany · Frankfurt am Main" in entry_html(vmess_entry)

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
        recent_state = Path(directory) / "state" / "recent.json"
        recent_history: list[dict] = []
        assert load_posted_hashes(state) == set()
        assert load_recent_history(recent_state) == []
        save_posted_hashes(state, {entry.digest})
        assert load_posted_hashes(state) == {entry.digest}
        verified = Path(directory) / "verified.txt"
        second_endpoint = sample.replace("example.com", "other.example.com")
        verified.write_text(sample + "\n\n" + second_endpoint + "\n", encoding="utf-8")
        parsed_entries = read_entries(verified)
        assert len(parsed_entries) == 2
        sent_messages: list[str] = []
        delays: list[float] = []
        publish_entries(
            "test-token",
            "@test-channel",
            parsed_entries,
            set(),
            state,
            recent_history,
            recent_state,
            sender=lambda _token, _chat_id, message: sent_messages.append(message),
            pause=delays.append,
            state_changed=lambda: None,
        )
        assert len(sent_messages) == len(parsed_entries)
        assert all(message.count("<pre><code>") == 1 for message in sent_messages)
        assert all(html.escape(item.line, quote=False) in message
                   for item, message in zip(parsed_entries, sent_messages))
        assert delays == [MESSAGE_INTERVAL_SECONDS]
        assert len(load_posted_hashes(state)) == len(parsed_entries)
        assert len(load_recent_history(recent_state)) == len(parsed_entries)
        assert len(recent_history) == len(parsed_entries)

        # The publication identity is the same normalized endpoint + port + secure auth
        # used by FastNodes validation, not the exact share-link string.
        relabelled = parse_config(sample.replace("Lauterbourg", "Paris"), 3)
        different_endpoint = parse_config(second_endpoint, 4)
        assert relabelled.digest != entry.digest
        assert relabelled.identity_digest == entry.identity_digest
        assert different_endpoint.identity_digest != entry.identity_digest
        recent_stub = [{
            "identity_sha256": entry.identity_digest,
            "config_sha256": entry.digest,
            "message_id": 123,
            "published_at": "2026-12-16T00:00:00Z",
        }]
        selected, skips = select_candidates(
            [relabelled, different_endpoint, different_endpoint],
            set(), recent_stub,
        )
        assert len(selected) == 1 and selected[0].identity_digest == different_endpoint.identity_digest
        assert skips == {"already_posted": 0, "recent_history": 1, "same_run": 1}

        # The rolling state contains only the latest ten successful publications.
        rolling = Path(directory) / "state" / "rolling.json"
        records = [{
            "identity_sha256": hashlib.sha256(f"identity-{n}".encode()).hexdigest(),
            "config_sha256": hashlib.sha256(f"config-{n}".encode()).hexdigest(),
            "message_id": n,
            "published_at": f"2026-12-16T00:00:{n:02d}Z",
        } for n in range(12)]
        save_recent_history(rolling, records)
        loaded_rolling = load_recent_history(rolling)
        assert len(loaded_rolling) == RECENT_HISTORY_LIMIT
        assert [item["message_id"] for item in loaded_rolling] == list(range(2, 12))

        # A failed second post must leave the first post checkpointed for safe resume.
        partial_state = Path(directory) / "state" / "partial.sha256"
        partial_recent_state = Path(directory) / "state" / "partial-recent.json"
        partial_history: list[dict] = []
        calls = 0
        def fail_second_post(_token, _chat_id, _message):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise RuntimeError("simulated Telegram failure")
        try:
            publish_entries(
                "test-token", "@test-channel", parsed_entries, set(),
                partial_state, partial_history, partial_recent_state,
                sender=fail_second_post, pause=lambda _seconds: None,
                state_changed=lambda: None,
            )
        except RuntimeError as exc:
            assert "simulated Telegram failure" in str(exc)
        else:
            raise AssertionError("publisher must propagate a failed post")
        assert len(load_posted_hashes(partial_state)) == 1
        assert len(load_recent_history(partial_recent_state)) == 1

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
    parser.add_argument("--recent-state", type=Path, default=RECENT_STATE_DEFAULT)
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
        print("Telegram publishing skipped: verified.txt has no current-run Xray-verified entries.")
        return 0

    posted = load_posted_hashes(args.state)
    recent_history = load_recent_history(args.recent_state)
    candidates, skipped = select_candidates(entries, posted, recent_history)
    skipped_total = sum(skipped.values())
    if skipped_total:
        print(
            "Telegram: skipped "
            f"{skipped['already_posted']} previously delivered exact link(s), "
            f"{skipped['recent_history']} node(s) in the latest-{RECENT_HISTORY_LIMIT} history, "
            f"and {skipped['same_run']} duplicate(s) in this snapshot.",
            flush=True,
        )
    if not candidates:
        print("Telegram publishing skipped: no newly eligible verified configurations.")
        return 0

    print(
        f"Preparing {len(candidates)} newly eligible verified configuration(s) for Telegram.",
        flush=True,
    )
    enrich_entries(candidates)
    publish_entries(
        token, chat_id, candidates, posted, args.state,
        recent_history, args.recent_state,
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
