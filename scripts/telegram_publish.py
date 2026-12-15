#!/usr/bin/env python3
"""Publish only new current-run Xray-verified FastNodes configurations to Telegram.

The first successful publish sends the current verified.txt snapshot and a
per-config metadata sidecar. Later runs send only exact config lines whose
SHA-256 delivery fingerprint is not in the Telegram-only history file.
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
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

TELEGRAM_API = "https://api.telegram.org"
STATE_DEFAULT = Path("state/telegram-posted-lines.sha256")
MAX_MESSAGE_UNITS = 3700
UDP_ONLY_PROTOCOLS = {"hysteria", "hysteria2", "hy2", "tuic", "wireguard", "wg"}
TCP_PROBE_TIMEOUT_SECONDS = 1.0
MAX_DNS_ADDRESSES = 3


@dataclass
class ConfigEntry:
    index: int
    line: str
    digest: str
    protocol: str
    host: str | None
    port: int | None
    transport: str
    security: str
    country: str
    city: str
    ip_family: str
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

    # VMess commonly carries its endpoint inside a base64-encoded JSON object.
    if protocol == "vmess" and (not host or port is None):
        payload = parse_vmess_payload(parsed.netloc.split("#", 1)[0])
        if payload:
            host = str(payload.get("add") or payload.get("address") or host or "").strip() or None
            try:
                port = int(payload.get("port")) if payload.get("port") is not None else port
            except (TypeError, ValueError):
                pass
            if payload.get("net"):
                query.setdefault("type", [str(payload["net"])])
            if payload.get("tls"):
                query.setdefault("security", [str(payload["tls"])])
            if payload.get("sni"):
                query.setdefault("sni", [str(payload["sni"])])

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
    country, city = "", ""
    if " - " in label:
        country_part, city_part = label.split(" - ", 1)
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

    return ConfigEntry(
        index=index,
        line=raw,
        digest=digest,
        protocol=protocol,
        host=host,
        port=port,
        transport=transport or "tcp",
        security=security or "none",
        country=country,
        city=city,
        ip_family=ip_family,
    )


def probe_tcp_connect(entry: ConfigEntry) -> tuple[int | None, str]:
    """Measure TCP handshake time from the GitHub runner, not proxy RTT/user latency."""
    if entry.protocol in UDP_ONLY_PROTOCOLS or not entry.host or not entry.port:
        return None, entry.ip_family
    try:
        infos = socket.getaddrinfo(
            entry.host, entry.port, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM
        )
    except (OSError, UnicodeError):
        return None, entry.ip_family

    seen: set[tuple[int, str]] = set()
    attempted = 0
    for family, socktype, proto, _canonname, sockaddr in infos:
        address_text = str(sockaddr[0]).split("%", 1)[0]
        try:
            address = ipaddress.ip_address(address_text)
        except ValueError:
            continue
        # The feed is public data; never let metadata probing connect to private,
        # loopback, link-local, reserved, or otherwise non-global destinations.
        if not address.is_global:
            continue
        key = (address.version, address.compressed)
        if key in seen:
            continue
        seen.add(key)
        attempted += 1
        if attempted > MAX_DNS_ADDRESSES:
            break

        started = time.perf_counter()
        try:
            with socket.socket(family, socktype, proto) as sock:
                sock.settimeout(TCP_PROBE_TIMEOUT_SECONDS)
                sock.connect(sockaddr)
            elapsed_ms = max(1, round((time.perf_counter() - started) * 1000))
            return elapsed_ms, ("IPv6" if family == socket.AF_INET6 else "IPv4")
        except OSError:
            continue
    return None, entry.ip_family


def enrich_entries(entries: list[ConfigEntry]) -> None:
    if not entries:
        return
    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as executor:
        results = list(executor.map(probe_tcp_connect, entries))
    for entry, (latency, family) in zip(entries, results):
        entry.tcp_connect_ms = latency
        if family:
            entry.ip_family = family


def pretty(value: str) -> str:
    value = value.strip()
    if not value:
        return ""
    aliases = {
        "tcp": "TCP", "udp": "UDP", "ws": "WebSocket", "grpc": "gRPC",
        "httpupgrade": "HTTPUpgrade", "xhttp": "XHTTP", "h2": "HTTP/2",
        "tls": "TLS", "reality": "REALITY", "none": "None",
    }
    return aliases.get(value.lower(), value.upper())


def location_text(entry: ConfigEntry) -> str:
    if entry.country and entry.city:
        return f"{entry.country} · {entry.city}"
    return entry.country or entry.city


def entry_html(entry: ConfigEntry) -> str:
    headline = " · ".join(
        item for item in (
            pretty(entry.protocol),
            pretty(entry.transport),
            pretty(entry.security),
        ) if item
    )
    lines = [f"<b>{html.escape(headline)}</b>"]
    location = location_text(entry)
    location_parts = [location] if location else []
    if entry.ip_family:
        location_parts.append(entry.ip_family)
    if location_parts:
        lines.append("📍 " + html.escape(" · ".join(location_parts)) + " (GeoIP estimate)")
    if entry.tcp_connect_ms is not None:
        lines.append(
            f"⚡ TCP connect: <b>{entry.tcp_connect_ms} ms</b> "
            "(GitHub Actions runner)"
        )
    lines.append("🛡 Xray full proxy round-trip: <b>PASS</b>")
    lines.append(f"<code>{html.escape(entry.line, quote=False)}</code>")
    return "\n".join(lines)


def utf16_units(value: str) -> int:
    return len(value.encode("utf-16-le")) // 2


def chunk_entry_messages(entries: list[ConfigEntry]) -> list[tuple[str, list[ConfigEntry]]]:
    messages: list[tuple[str, list[ConfigEntry]]] = []
    current_text = ""
    current_entries: list[ConfigEntry] = []
    for entry in entries:
        block = entry_html(entry)
        candidate = block if not current_text else current_text + "\n\n────────────\n\n" + block
        if utf16_units(candidate) > MAX_MESSAGE_UNITS:
            if not current_entries:
                raise ValueError(
                    f"Configuration entry {entry.index} is too long for a Telegram message"
                )
            messages.append((current_text, current_entries))
            current_text = block
            current_entries = [entry]
            if utf16_units(current_text) > MAX_MESSAGE_UNITS:
                raise ValueError(
                    f"Configuration entry {entry.index} is too long for a Telegram message"
                )
        else:
            current_text = candidate
            current_entries.append(entry)
    if current_entries:
        messages.append((current_text, current_entries))
    return messages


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


def mark_state_changed() -> None:
    output_path = os.environ.get("GITHUB_OUTPUT", "").strip()
    if output_path:
        with open(output_path, "a", encoding="utf-8") as output:
            output.write("state_changed=true\n")


def telegram_call(
    token: str,
    method: str,
    fields: dict[str, str],
    files: list[tuple[str, str, bytes, str]] | None = None,
) -> dict:
    url = f"{TELEGRAM_API}/bot{token}/{method}"
    if files:
        boundary = "----FastNodesTelegramBoundary7MA4YWxk"
        body = bytearray()
        for name, value in fields.items():
            body.extend(f"--{boundary}\r\n".encode())
            body.extend(
                f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode()
            )
            body.extend(value.encode("utf-8"))
            body.extend(b"\r\n")
        for field_name, filename, data, mime_type in files:
            body.extend(f"--{boundary}\r\n".encode())
            body.extend(
                f'Content-Disposition: form-data; name="{field_name}"; '
                f'filename="{filename}"\r\n'.encode()
            )
            body.extend(f"Content-Type: {mime_type}\r\n\r\n".encode())
            body.extend(data)
            body.extend(b"\r\n")
        body.extend(f"--{boundary}--\r\n".encode())
        payload = bytes(body)
        content_type = f"multipart/form-data; boundary={boundary}"
    else:
        payload = urllib.parse.urlencode(fields).encode("utf-8")
        content_type = "application/x-www-form-urlencoded"

    request = urllib.request.Request(
        url, data=payload, headers={"Content-Type": content_type}, method="POST"
    )
    try:
        with urllib.request.urlopen(request, timeout=45) as response:
            result = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            error_result = json.loads(raw)
        except json.JSONDecodeError:
            error_result = {}
        # Telegram's 429 response explicitly says the request was rate limited.
        # Retry only that response; a network timeout could have posted already.
        retry_after = (
            error_result.get("parameters", {}).get("retry_after")
            if exc.code == 429 else None
        )
        if retry_after is not None:
            time.sleep(min(max(int(retry_after), 1) + 1, 120))
            request = urllib.request.Request(
                url, data=payload, headers={"Content-Type": content_type}, method="POST"
            )
            try:
                with urllib.request.urlopen(request, timeout=45) as response:
                    result = json.loads(response.read().decode("utf-8"))
            except Exception as retry_exc:
                raise RuntimeError(
                    f"Telegram {method} retry failed: {type(retry_exc).__name__}"
                ) from None
        else:
            description = str(error_result.get("description", "Telegram API rejected the request"))
            raise RuntimeError(f"Telegram {method} failed (HTTP {exc.code}): {description}") from None
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Telegram {method} request failed: {type(exc).__name__}") from None

    if not isinstance(result, dict) or not result.get("ok"):
        description = result.get("description", "unknown Telegram API error") if isinstance(result, dict) else "invalid API response"
        raise RuntimeError(f"Telegram {method} failed: {description}")
    return result


def send_snapshot_album(
    token: str, chat_id: str, raw_snapshot: bytes, metadata: bytes
) -> None:
    media = [
        {
            "type": "document",
            "media": "attach://verified_configs",
            "caption": (
                "FastNodes · current-run Xray-verified configurations. "
                "The companion CSV gives per-config GeoIP and TCP-connect metadata where available."
            ),
        },
        {"type": "document", "media": "attach://verified_metadata"},
    ]
    result = telegram_call(
        token,
        "sendMediaGroup",
        {"chat_id": chat_id, "media": json.dumps(media, ensure_ascii=False)},
        [
            ("verified_configs", "verified.txt", raw_snapshot, "text/plain"),
            ("verified_metadata", "verified-metadata.csv", metadata, "text/csv"),
        ],
    )
    if not isinstance(result.get("result"), list) or len(result["result"]) != 2:
        raise RuntimeError("Telegram did not confirm both initial snapshot documents")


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


def build_metadata_csv(entries: list[ConfigEntry]) -> bytes:
    from io import StringIO
    stream = StringIO(newline="")
    writer = csv.writer(stream)
    writer.writerow([
        "verified_file_entry", "delivery_fingerprint_12", "protocol", "transport",
        "security", "geoip_country", "geoip_city", "ip_family",
        "tcp_connect_ms_github_runner", "verification",
    ])
    for entry in entries:
        writer.writerow([
            entry.index,
            entry.digest[:12],
            entry.protocol,
            entry.transport,
            entry.security,
            entry.country,
            entry.city,
            entry.ip_family,
            entry.tcp_connect_ms if entry.tcp_connect_ms is not None else "",
            "current-run Xray full proxy round-trip PASS",
        ])
    return stream.getvalue().encode("utf-8")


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
    assert "Xray full proxy round-trip" in entry_html(entry)
    assert html.escape(sample, quote=False) in entry_html(entry)
    assert entry.digest == hashlib.sha256(sample.encode()).hexdigest()

    udp_entry = parse_config("hysteria2://password@example.com:443#%F0%9F%87%A9%F0%9F%87%AA%20Germany%20-%20Berlin", 2)
    assert udp_entry.protocol == "hysteria2"
    assert probe_tcp_connect(udp_entry) == (None, "")

    private_entry = parse_config(
        "vless://00000000-0000-4000-8000-000000000000@127.0.0.1:443?security=tls", 3
    )
    assert probe_tcp_connect(private_entry)[0] is None

    long_entries = [parse_config(sample + f"&tag={n}", n) for n in range(1, 9)]
    chunks = chunk_entry_messages(long_entries)
    assert len(chunks) >= 1
    assert all(utf16_units(message) <= MAX_MESSAGE_UNITS for message, _ in chunks)

    with TemporaryDirectory() as directory:
        state = Path(directory) / "state" / "posted.sha256"
        assert load_posted_hashes(state) == set()
        save_posted_hashes(state, {entry.digest})
        assert load_posted_hashes(state) == {entry.digest}
        verified = Path(directory) / "verified.txt"
        verified.write_text(sample + "\n\n" + sample + "&tag=other\n", encoding="utf-8")
        parsed_entries = read_entries(verified)
        assert len(parsed_entries) == 2
        metadata = build_metadata_csv(parsed_entries).decode("utf-8")
        assert "geoip_country" in metadata and "France" in metadata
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
        print("Telegram publishing skipped: verified.txt has no current-run Xray-verified entries.")
        return 0

    posted = load_posted_hashes(args.state)
    initial_seed = not posted
    candidates = entries if initial_seed else [entry for entry in entries if entry.digest not in posted]
    if not candidates:
        print("Telegram publishing skipped: no newly eligible verified configurations.")
        return 0

    print(f"Preparing {len(candidates)} newly eligible verified configuration(s) for Telegram.")
    enrich_entries(candidates)

    if initial_seed:
        raw_snapshot = verified_path.read_bytes()
        metadata = build_metadata_csv(candidates)
        send_snapshot_album(token, chat_id, raw_snapshot, metadata)
        posted.update(entry.digest for entry in candidates)
        save_posted_hashes(args.state, posted)
        mark_state_changed()
        print("Initial verified snapshot and per-config metadata published.")
        return 0

    messages = chunk_entry_messages(candidates)
    for index, (message, message_entries) in enumerate(messages):
        send_entry_message(token, chat_id, message)
        posted.update(entry.digest for entry in message_entries)
        save_posted_hashes(args.state, posted)
        mark_state_changed()
        if index + 1 < len(messages):
            time.sleep(1.1)
    print(f"Published {len(candidates)} newly eligible verified configuration(s).")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"Telegram publisher error: {exc}", file=sys.stderr)
        raise SystemExit(1)
