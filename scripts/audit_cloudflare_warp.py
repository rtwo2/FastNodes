#!/usr/bin/env python3
"""Endpoint-aware Cloudflare/WARP audit for generated FastNodes subscriptions."""
import base64, html, ipaddress, json, pathlib, re, sys
from urllib.parse import parse_qs, unquote, urlsplit

URI_RE = re.compile(r"(?i)\b(vless|vmess|trojan|ss|shadowsocks|ssr|hysteria2?|hy2|tuic|naive|anytls|brook|snell|juicity|mierus|http|https|socks5?|socks4a?|wireguard|wg)://([^\s<>\"']+)")
WARP_RE = re.compile(r"(?i)(?<![a-z0-9])warp(?:\+)?(?![a-z0-9])")
TRANSPORT_RE = re.compile(r"(?i)(?:^|[?&;])\s*(host|sni|server_name|servername|authority)\s*=\s*([^&;#\s]+)")
KV_RE = re.compile(r"(?i)^\s*(server|server-host|server_host|endpoint|address|remote|host|sni|server_name|servername|authority)\s*[:=]\s*(.*?)\s*$")
ENDPOINT_DOMAINS = ("cloudflare.com", "cloudflareclient.com", "workers.dev", "pages.dev", "trycloudflare.com")
TRANSPORT_SERVICE_DOMAINS = ("cloudflareclient.com", "workers.dev", "pages.dev", "trycloudflare.com")
MIN_IPV4_PREFIXES = 10
MIN_IPV6_PREFIXES = 5
# These reports contain upstream source-feed URLs, not published proxy endpoints.
NON_PROXY_DIAGNOSTIC_FILES = {"source-health.csv", "source-health-trends.csv"}

def decode_text(value):
    value = html.unescape(str(value or ""))
    for _ in range(2):
        newer = unquote(value)
        if newer == value:
            break
        value = newer
    return value

def domain_or_subdomain(host, domain):
    return host == domain or host.endswith("." + domain)

def normalize_host(value):
    value = decode_text(value).strip().strip("\"'").rstrip(",;")
    if not value:
        return ""
    try:
        parsed = urlsplit(value if "://" in value else "//" + value)
        if parsed.hostname:
            return parsed.hostname.strip("[]").rstrip(".").lower()
    except ValueError:
        pass
    if value.startswith("[") and "]" in value:
        value = value[1:value.index("]")]
    elif value.count(":") == 1:
        host, _, port = value.rpartition(":")
        if port.isdigit():
            value = host
    return value.strip("[]").rstrip(".").lower()

def in_cloudflare_ranges(value, ranges):
    candidate = str(value or "").strip().strip("\"'").rstrip(",;")
    if candidate.startswith("[") and "]" in candidate:
        candidate = candidate[1:candidate.index("]")]
    elif candidate.count(":") == 1:
        host, _, port = candidate.rpartition(":")
        if port.isdigit():
            candidate = host
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return any(address.version == net.version and address in net for net in ranges)

def endpoint_is_forbidden(value, ranges):
    if in_cloudflare_ranges(value, ranges):
        return True
    host = normalize_host(value)
    try:
        ipaddress.ip_address(host)
        return in_cloudflare_ranges(host, ranges)
    except ValueError:
        pass
    if any(domain_or_subdomain(host, domain) for domain in ENDPOINT_DOMAINS):
        return True
    return "cloudflare" in host and not domain_or_subdomain(host, "cloudflare.com")

def transport_host_is_forbidden(value):
    host = normalize_host(value)
    if not host:
        return False
    if any(domain_or_subdomain(host, domain) for domain in TRANSPORT_SERVICE_DOMAINS):
        return True
    if "cloudflare" in host and not domain_or_subdomain(host, "cloudflare.com"):
        return True
    return bool(WARP_RE.search(host))

def _decode_ssr_component(value):
    token = str(value or "").strip().replace("-", "+").replace("_", "/")
    token += "=" * ((4 - len(token) % 4) % 4)
    try:
        decoded = base64.b64decode(token, validate=True).decode("utf-8")
        if decoded and all(ch.isprintable() or ch in "\r\n\t" for ch in decoded):
            return decoded
    except (ValueError, UnicodeDecodeError):
        pass
    return str(value or "")


def decode_ssr(raw):
    """Return the real SSR endpoint and decoded display remark."""
    try:
        token = str(raw or "").split("#", 1)[0].strip().replace("-", "+").replace("_", "/")
        token += "=" * ((4 - len(token) % 4) % 4)
        decoded = base64.b64decode(token, validate=True).decode("utf-8")
        main, _, query = decoded.partition("/")
        if main.startswith("["):
            close = main.find("]")
            if close <= 1 or not main[close + 1:].startswith(":"):
                return "", ""
            host = main[1:close]
            remainder = main[close + 2:].split(":")
            if len(remainder) != 5:
                return "", ""
        else:
            fields = main.split(":", 5)
            if len(fields) != 6:
                return "", ""
            host = fields[0]
        params = parse_qs(query.lstrip("?"), keep_blank_values=True)
        remark_token = (params.get("remarks") or params.get("remarks_base64") or [""])[-1]
        return host, _decode_ssr_component(remark_token)
    except (ValueError, UnicodeDecodeError):
        return "", ""


def decode_vmess(raw):
    try:
        token = raw.split("#", 1)[0].split("?", 1)[0].replace("-", "+").replace("_", "/")
        token += "=" * ((4 - len(token) % 4) % 4)
        value = json.loads(base64.b64decode(token).decode("utf-8", "ignore"))
        return value if isinstance(value, dict) else None
    except Exception:
        return None

def label_is_forbidden(value):
    decoded = decode_text(value)
    return "cloudflare" in decoded.lower() or bool(WARP_RE.search(decoded))

def is_forbidden_label(line):
    if re.search(r"(?i)\bwarp://", line):
        return True
    name = re.search(r"(?i)^\s*(?:-\s*)?(?:\{\s*)?name\s*[:=]\s*([^,}\r\n]+)", line)
    if name and label_is_forbidden(name.group(1)):
        return True
    ssr = re.match(r"(?i)^\s*ssr://([^\s]+)", line)
    if ssr:
        _, remark = decode_ssr(ssr.group(1))
        if label_is_forbidden(remark):
            return True
    vmess = re.match(r"(?i)^\s*vmess://([^\s]+)", line)
    if vmess:
        obj = decode_vmess(vmess.group(1))
        if obj and label_is_forbidden(obj.get("ps", "")):
            return True
    if "#" in line and "://" in line and label_is_forbidden(line.split("#", 1)[1]):
        return True
    return False

def has_forbidden_transport_host(line):
    vmess = re.match(r"(?i)^\s*vmess://([^\s]+)", line)
    if vmess:
        obj = decode_vmess(vmess.group(1))
        if obj:
            for key in ("host", "sni", "server_name", "servername", "authority"):
                if transport_host_is_forbidden(obj.get(key, "")):
                    return True
    ssr = re.match(r"(?i)^\s*ssr://([^\s]+)", line)
    if ssr:
        try:
            token = ssr.group(1).split("#", 1)[0].replace("-", "+").replace("_", "/")
            token += "=" * ((4 - len(token) % 4) % 4)
            decoded = base64.b64decode(token, validate=True).decode("utf-8")
            _, _, query = decoded.partition("/")
            params = parse_qs(query.lstrip("?"), keep_blank_values=True)
            for key in ("obfsparam", "protoparam"):
                for value in params.get(key, []):
                    if transport_host_is_forbidden(_decode_ssr_component(value)):
                        return True
        except (ValueError, UnicodeDecodeError):
            pass
    match = URI_RE.search(line)
    if match:
        raw = match.group(2).split("#", 1)[0]
        query = raw.split("?", 1)[1] if "?" in raw else ""
        for _, value in TRANSPORT_RE.findall("?" + decode_text(query)):
            if transport_host_is_forbidden(value):
                return True
    key_value = KV_RE.match(line)
    if key_value and key_value.group(1).lower() not in ("server", "server-host", "server_host", "endpoint", "address", "remote"):
        return transport_host_is_forbidden(key_value.group(2))
    return False

def decode_ss_endpoint(raw):
    """Return the endpoint from SIP002 or fully-encoded legacy Shadowsocks links."""
    value = str(raw or "").split("#", 1)[0].rstrip("),;")
    # SIP002 uses an encoded method:password userinfo followed by a visible authority.
    if "@" in value:
        try:
            host = urlsplit("ss://" + value).hostname
            if host:
                return host
        except ValueError:
            pass

    # Legacy form base64-encodes method:password@host:port as one payload.
    token = value.split("?", 1)[0].replace("-", "+").replace("_", "/")
    token += "=" * ((4 - len(token) % 4) % 4)
    try:
        decoded = base64.b64decode(token, validate=True).decode("utf-8")
        _, separator, endpoint = decoded.rpartition("@")
        if not separator:
            return ""
        authority = endpoint.split("?", 1)[0]
        return urlsplit("//" + authority).hostname or ""
    except (ValueError, UnicodeDecodeError):
        return ""


def uri_endpoints(line):
    match = URI_RE.search(line)
    if not match:
        return []
    scheme, raw = match.group(1).lower(), match.group(2).rstrip("),;")
    if scheme == "vmess":
        obj = decode_vmess(raw)
        return [str(obj.get("add", ""))] if obj and obj.get("add") else []
    if scheme == "ssr":
        host, _ = decode_ssr(raw)
        return [host] if host else []
    if scheme in {"ss", "shadowsocks"}:
        host = decode_ss_endpoint(raw)
        return [host] if host else []
    try:
        host = urlsplit(scheme + "://" + raw).hostname
        return [host] if host else []
    except ValueError:
        return []

def read_ranges(ipv4_path, ipv6_path):
    ranges = []
    inputs = (
        (ipv4_path, 4, MIN_IPV4_PREFIXES),
        (ipv6_path, 6, MIN_IPV6_PREFIXES),
    )
    for path, expected_version, minimum_count in inputs:
        parsed = []
        for line in pathlib.Path(path).read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            network = ipaddress.ip_network(line, strict=False)
            if network.version != expected_version:
                raise ValueError(
                    f"{path}: expected IPv{expected_version} prefixes, got {network}"
                )
            parsed.append(network)
        if len(parsed) < minimum_count:
            raise ValueError(
                f"{path}: only {len(parsed)} valid IPv{expected_version} prefix(es); "
                f"need at least {minimum_count} to guard against truncated range data"
            )
        ranges.extend(parsed)
    return ranges

def self_test():
    ranges = [ipaddress.ip_network("203.0.113.0/24"), ipaddress.ip_network("2001:db8::/32")]
    assert endpoint_is_forbidden("203.0.113.3", ranges)
    assert endpoint_is_forbidden("[2001:db8::3]:51820", ranges)
    assert endpoint_is_forbidden("api.pages.dev", ranges)
    assert endpoint_is_forbidden("foo.cloudflare.com.attacker.test", ranges)
    assert not endpoint_is_forbidden("example.com:443", ranges)
    assert not endpoint_is_forbidden("198.51.100.4", ranges)
    assert is_forbidden_label("vless://uuid@example.net:443#WARP+")
    assert is_forbidden_label('name: "Cloudflare WARP"')
    assert is_forbidden_label("- name: Cloudflare WARP")
    assert is_forbidden_label("- {name: Cloudflare, type: wireguard}")
    assert not is_forbidden_label("vless://uuid@example.net:443#warpath")
    assert not is_forbidden_label("vless://uuid@example.net:443?sni=www.cloudflare.com#US")
    assert not has_forbidden_transport_host("vless://uuid@example.net:443?sni=www.cloudflare.com&host=www.cloudflare.com#US")
    assert has_forbidden_transport_host("ss://auth@example.net:443?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Bhost%3Dedge.pages.dev#US")
    assert has_forbidden_transport_host("vless://uuid@example.net:443?host=www.speedtest.net.ns.cloudflare.com.try.cloudflare.com.attacker.test#US")
    assert not has_forbidden_transport_host("vless://uuid@example.net:443?ech=cloudflare-ech.com#US")
    for scheme in ("naive", "anytls", "brook", "snell", "juicity", "mierus",
                   "http", "https", "socks", "socks4", "socks4a", "socks5"):
        assert uri_endpoints(f"{scheme}://user@example.net:443") == ["example.net"]
    assert uri_endpoints("http://user:pass@api.pages.dev:3128#http") == ["api.pages.dev"]
    assert uri_endpoints("https://api.pages.dev:8443#https") == ["api.pages.dev"]
    # The binary protobuf scheme is intentionally unsupported and must not be
    # mistaken for an ordinary URI endpoint.
    assert uri_endpoints("mieru://QmFzZTY0UHJvdG9idWY=") == []
    vmess = base64.b64encode(json.dumps({"add": "example.net", "ps": "Cloudflare node"}).encode()).decode()
    assert is_forbidden_label("vmess://" + vmess)

    ssr_password = base64.urlsafe_b64encode(b"secret").decode().rstrip("=")
    ssr_remark = base64.urlsafe_b64encode(b"Cloudflare WARP").decode().rstrip("=")
    ssr_payload = f"api.pages.dev:443:origin:aes-256-cfb:plain:{ssr_password}/?remarks={ssr_remark}"
    ssr_link = "ssr://" + base64.urlsafe_b64encode(ssr_payload.encode()).decode().rstrip("=")
    assert uri_endpoints(ssr_link) == ["api.pages.dev"]
    assert endpoint_is_forbidden(uri_endpoints(ssr_link)[0], ranges)
    assert is_forbidden_label(ssr_link)
    ssr_ipv6_payload = f"[2001:db8::3]:443:origin:aes-256-cfb:plain:{ssr_password}"
    ssr_ipv6_link = "ssr://" + base64.urlsafe_b64encode(ssr_ipv6_payload.encode()).decode().rstrip("=")
    assert uri_endpoints(ssr_ipv6_link) == ["2001:db8::3"]
    assert endpoint_is_forbidden(uri_endpoints(ssr_ipv6_link)[0], ranges)

    # Legacy Shadowsocks encodes the entire method:password@authority payload.
    ss_legacy_payload = base64.b64encode(b"aes-256-gcm:secret@api.pages.dev:443").decode()
    assert uri_endpoints("ss://" + ss_legacy_payload) == ["api.pages.dev"]
    assert endpoint_is_forbidden(uri_endpoints("ss://" + ss_legacy_payload)[0], ranges)
    ss_legacy_ipv6 = base64.b64encode(b"aes-256-gcm:secret@[2001:db8::3]:443").decode()
    assert uri_endpoints("ss://" + ss_legacy_ipv6) == ["2001:db8::3"]
    assert endpoint_is_forbidden(uri_endpoints("ss://" + ss_legacy_ipv6)[0], ranges)

    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        ipv4_path = pathlib.Path(tmp) / "ips-v4"
        ipv6_path = pathlib.Path(tmp) / "ips-v6"
        ipv4_path.write_text("\n".join(f"10.{i}.0.0/16" for i in range(MIN_IPV4_PREFIXES)))
        ipv6_path.write_text("\n".join(f"2001:db8:{i:x}::/48" for i in range(MIN_IPV6_PREFIXES)))
        assert len(read_ranges(ipv4_path, ipv6_path)) == MIN_IPV4_PREFIXES + MIN_IPV6_PREFIXES

        ipv4_path.write_text("203.0.113.0/24\n")
        try:
            read_ranges(ipv4_path, ipv6_path)
        except ValueError as exc:
            assert "need at least" in str(exc)
        else:
            raise AssertionError("truncated Cloudflare IPv4 list was accepted")

        ipv4_path.write_text("\n".join(f"10.{i}.0.0/16" for i in range(MIN_IPV4_PREFIXES)))
        ipv6_path.write_text("\n".join(f"10.{i}.0.0/16" for i in range(MIN_IPV6_PREFIXES)))
        try:
            read_ranges(ipv4_path, ipv6_path)
        except ValueError as exc:
            assert "expected IPv6 prefixes" in str(exc)
        else:
            raise AssertionError("IPv4 prefixes in the IPv6 range file were accepted")

    # Source-health reports contain upstream feed URLs, not subscriber endpoints.
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        diagnostics = root / "diagnostics"
        diagnostics.mkdir()
        (diagnostics / "source-health-trends.csv").write_text(
            "url,classification\\n"
            "https://rahi-eq3.pages.dev/sub.txt,contributing\\n"
            "https://trojanvmess.pages.dev/feed,monitor\\n"
            "https://v2.alicivil.workers.dev,contributing\\n",
            encoding="utf-8",
        )
        (root / "everything.txt").write_text(
            "vless://uuid@api.pages.dev:443#real-proxy-endpoint\\n", encoding="utf-8"
        )
        hits = audit(root, ranges)
        assert len(hits) == 1 and "everything.txt:1" in hits[0], hits

    print("Cloudflare/WARP audit self-tests passed.")

def audit(output_dir, ranges):
    hits = []
    for path in sorted(pathlib.Path(output_dir).rglob("*")):
        if not path.is_file() or path.name.lower() in NON_PROXY_DIAGNOSTIC_FILES:
            continue
        if "cloudflare" in path.name.lower():
            hits.append("%s: Cloudflare-labelled output filename" % path)
        try:
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for line_no, line in enumerate(lines, 1):
            if is_forbidden_label(line):
                hits.append("%s:%d: Cloudflare/WARP display metadata" % (path, line_no))
            if has_forbidden_transport_host(line):
                hits.append("%s:%d: Cloudflare/WARP transport host" % (path, line_no))
            endpoints = uri_endpoints(line)
            key_value = KV_RE.match(line)
            if not endpoints and key_value and key_value.group(1).lower() in ("server", "server-host", "server_host", "endpoint", "address", "remote"):
                raw_endpoint = key_value.group(2).strip().strip("\"',;")
                endpoints = [raw_endpoint.split()[0]] if raw_endpoint else []
            for endpoint in endpoints:
                if endpoint_is_forbidden(endpoint, ranges):
                    hits.append("%s:%d: Cloudflare endpoint %s" % (path, line_no, endpoint))
    return hits

def main():
    if len(sys.argv) == 2 and sys.argv[1] == "--self-test":
        self_test()
        return 0
    if len(sys.argv) != 4:
        print("Usage: audit_cloudflare_warp.py --self-test | OUTPUT_DIR IPV4_RANGES IPV6_RANGES", file=sys.stderr)
        return 2
    try:
        ranges = read_ranges(sys.argv[2], sys.argv[3])
    except (OSError, ValueError) as exc:
        print("::error::Unable to load official Cloudflare ranges: %s" % exc, file=sys.stderr)
        return 1
    hits = audit(sys.argv[1], ranges)
    if hits:
        for hit in hits[:100]:
            print("::error::" + hit)
        print("Refusing to publish: %d Cloudflare/WARP issue(s) detected." % len(hits), file=sys.stderr)
        return 1
    print("Cloudflare/WARP audit passed: no Cloudflare endpoints or labelled/service-host metadata.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
