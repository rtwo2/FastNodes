using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using ProxyCollector.Configuration;
using ProxyCollector.Services;
using YamlDotNet.Serialization;

namespace ProxyCollector.Collector
{
    public partial class ProxyCollector
    {
        // Share-link payloads are UTF-8. Replacement decoding can turn corrupt
        // credential bytes into strings the collector accepts but the independent
        // output validator (correctly) rejects. Keep all URI payload decoders strict.
        private static readonly UTF8Encoding StrictShareEncoding = new(false, true);

        internal static ParsedProxy? ParseProxyLine(string line)
        {
            var parsed = ParseProxyLineCore(line);
            if (parsed is null ||
                !int.TryParse(parsed.Port, out int port) ||
                port is < 1 or > 65535)
                return null;

            string protocol = parsed.Protocol.ToLowerInvariant();
            if (protocol == "vless" && !IsValidVlessCredential(parsed.Credential))
                return null;
            if (protocol == "vmess" &&
                (!IsValidVmessCredential(parsed.Credential) ||
                 !IsValidShareHost(parsed.Host) ||
                 parsed.Aid is < 0 or > 65535))
                return null;

            // Keep the original display metadata separately from the connection URI.
            // BaseLink intentionally excludes URI fragments for canonical parsing, but the
            // Cloudflare/WARP policy still needs the source label before output renaming.
            parsed.SourceRemark = ExtractSourceRemark(line, parsed);

            // Store a canonical numeric port for deduplication and probes. The published
            // URI remains the source form, but invalid source ports are never accepted.
            parsed.Port = port.ToString();
            return parsed;
        }

        private static string ExtractSourceRemark(string sourceLine, ParsedProxy parsed)
        {
            string safeSourceLine = sourceLine ?? "";
            int fragment = safeSourceLine.IndexOf('#');
            if (fragment >= 0 && fragment < safeSourceLine.Length - 1)
            {
                string raw = safeSourceLine[(fragment + 1)..].Trim();
                try { return Uri.UnescapeDataString(raw); }
                catch { return raw; }
            }

            string protocol = NormalizeProto(parsed.Protocol);
            if (protocol == "vmess")
            {
                var json = TryGetVmessJson(parsed.BaseLink);
                return GetVmessJsonString(json, "ps");
            }

            if (protocol == "ssr")
            {
                try
                {
                    string decoded = Base64UrlDecode(parsed.BaseLink["ssr://".Length..]);
                    int slash = decoded.IndexOf('/');
                    if (slash < 0) return "";
                    int queryStart = decoded.IndexOf('?', slash);
                    if (queryStart < 0 || queryStart == decoded.Length - 1) return "";
                    var query = ParseQuery(decoded[(queryStart + 1)..]);
                    string token = query.GetValueOrDefault("remarks_base64",
                        query.GetValueOrDefault("remarks", ""));
                    if (token.Length == 0) return "";

                    try
                    {
                        string label = Base64UrlDecode(token);
                        return label.Length > 0 &&
                               label.All(ch => !char.IsControl(ch) || ch is '\r' or '\n' or '\t')
                            ? label
                            : token;
                    }
                    catch { return token; }
                }
                catch { return ""; }
            }

            return "";
        }

        // Xray VLESS accepts a UUID or a custom ID shorter than 30 UTF-8 bytes.
        // Custom strings are mapped to UUIDv5 by Xray.
        internal static bool IsValidVlessCredential(string? credential)
            => !string.IsNullOrWhiteSpace(credential) &&
               (Guid.TryParseExact(credential, "D", out _) ||
                Encoding.UTF8.GetByteCount(credential) < 30);

        // Xray VMess accepts either a UUID or a custom ID shorter than 30 UTF-8 bytes.
        // Unlike VLESS, VMess custom IDs are valid and are mapped by Xray internally.
        internal static bool IsValidVmessCredential(string? credential)
            => !string.IsNullOrWhiteSpace(credential) &&
               (Guid.TryParseExact(credential, "D", out _) ||
                Encoding.UTF8.GetByteCount(credential) < 30);

        // VLESS Encryption is independent of the outer transport security. The
        // complete client value is carried in the share URI's "encryption" query
        // parameter; preserve it verbatim (apart from surrounding whitespace) so
        // the Xray probe can use the same negotiated configuration as the client.
        internal static string NormalizeVlessEncryption(string? encryption)
        {
            string value = (encryption ?? "").Trim();
            return value.Length == 0 ? "none" : value;
        }

        internal static bool IsSupportedVlessEncryptionForXray(string? encryption) =>
            TryGetVlessEncryptionAuthenticationKind(encryption, out _);

        // The client's final VLESS Encryption block authenticates the server. Xray
        // supports either a 32-byte X25519 key or a 1,184-byte ML-KEM-768 key here.
        // The ML-KEM-768 handshake itself remains post-quantum secure in both cases.
        internal static bool TryGetVlessEncryptionAuthenticationKind(
            string? encryption, out string authenticationKind)
        {
            authenticationKind = "other";
            string value = NormalizeVlessEncryption(encryption);
            if (value.Equals("none", StringComparison.OrdinalIgnoreCase))
            {
                authenticationKind = "none";
                return true;
            }

            string[] blocks = value.Split('.', StringSplitOptions.None);
            if (blocks.Length < 4 ||
                blocks[0] != "mlkem768x25519plus" ||
                blocks[1] is not ("native" or "xorpub" or "random") ||
                blocks[2] is not ("0rtt" or "1rtt") ||
                blocks.Any(string.IsNullOrWhiteSpace) ||
                value.Any(char.IsWhiteSpace) ||
                value.Any(char.IsControl))
                return false;

            // Padding is optional; when present it is padding.delay.padding
            // repeated as needed. Xray requires the first padding probability
            // to be 100% and its minimum length to be greater than zero.
            int paddingTokenCount = blocks.Length - 4;
            if (paddingTokenCount != 0 && paddingTokenCount % 2 == 0)
                return false;
            for (int i = 0; i < paddingTokenCount; i++)
            {
                string[] range = blocks[3 + i].Split('-', StringSplitOptions.None);
                if (range.Length != 3 ||
                    !int.TryParse(range[0], NumberStyles.None, CultureInfo.InvariantCulture, out int probability) ||
                    !int.TryParse(range[1], NumberStyles.None, CultureInfo.InvariantCulture, out int minimum) ||
                    !int.TryParse(range[2], NumberStyles.None, CultureInfo.InvariantCulture, out int maximum) ||
                    probability is < 0 or > 100 || minimum < 0 || maximum < minimum)
                    return false;

                if (i == 0 && (probability != 100 || minimum == 0))
                    return false;
            }

            string authentication = blocks[^1];
            if (authentication.Length % 4 == 1 ||
                !authentication.All(ch =>
                    char.IsAsciiLetterOrDigit(ch) || ch is '-' or '_'))
                return false;

            string standardBase64 = authentication.Replace('-', '+').Replace('_', '/');
            standardBase64 += new string('=', (4 - standardBase64.Length % 4) % 4);
            try
            {
                byte[] key = Convert.FromBase64String(standardBase64);
                if (key.Length == 32)
                {
                    authenticationKind = "x25519";
                    return true;
                }
                if (key.Length == 1184)
                {
                    authenticationKind = "mlkem768";
                    return true;
                }
            }
            catch (FormatException) { }

            return false;
        }

        // Share-link endpoint validation aligned with scripts/validate_outputs.py.
        // Endpoints are IP literals or DNS hostnames, never URL/path fragments or label fragments.
        internal static bool IsValidShareHost(string? host)
        {
            string value = (host ?? "").Trim().Trim('[', ']').TrimEnd('.');
            if (value.Length == 0 || value.Any(ch => char.IsWhiteSpace(ch) || char.IsControl(ch)))
                return false;
            if (IPAddress.TryParse(value, out _))
                return true;

            string ascii;
            try { ascii = new IdnMapping().GetAscii(value).ToLowerInvariant(); }
            catch (ArgumentException) { return false; }
            if (ascii.Length > 253)
                return false;

            return ascii.Split('.').All(label =>
                label.Length is > 0 and <= 63 &&
                Regex.IsMatch(label, @"\A[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\z",
                    RegexOptions.CultureInvariant));
        }

        internal static bool IsValidSharePort(string? port)
        {
            return !string.IsNullOrEmpty(port) &&
                   port.All(ch => ch is >= '0' and <= '9') &&
                   int.TryParse(port, NumberStyles.None, CultureInfo.InvariantCulture, out int value) &&
                   value is >= 1 and <= 65535;
        }

        private static ParsedProxy? ParseProxyLineCore(string line)
        {
            line = line.Trim();
            if (line.Length < 10) return null;

            int hashIdx = line.IndexOf('#');
            string baseLink = hashIdx >= 0 ? line[..hashIdx].Trim() : line.Trim();
            if (string.IsNullOrEmpty(baseLink)) return null;
            // A literal whitespace inside the URI (for example before @ in userinfo)
            // is malformed. Encoded spaces (%20) remain valid; remarks after # were
            // already removed above.
            if (baseLink.Any(char.IsWhiteSpace)) return null;

            if (baseLink.StartsWith("mieru://", StringComparison.OrdinalIgnoreCase))
                return null; // standard mieru:// is a Base64 protobuf profile, not a host URI
            if (baseLink.StartsWith("mierus://", StringComparison.OrdinalIgnoreCase))
                return ParseMieruSimpleLink(baseLink);

            if (baseLink.StartsWith("vmess://", StringComparison.OrdinalIgnoreCase))
            {
                // Standard vmess share link: base64(JSON). URL-safe base64 tolerated —
                // some sources publish it that way and plain FromBase64String rejects
                // '-'/'_', silently dropping every vmess node from those sources.
                try
                {
                    string b64 = baseLink["vmess://".Length..];
                    b64 = b64.Replace('-', '+').Replace('_', '/');
                    int pad = b64.Length % 4; if (pad > 0) b64 += new string('=', 4 - pad);
                    string json = StrictShareEncoding.GetString(Convert.FromBase64String(b64));
                    using var doc = JsonDocument.Parse(json);
                    var r = doc.RootElement;

                    string host = r.TryGetProperty("add",  out var add)   ? (add.GetString()   ?? "") : "";
                    string port = r.TryGetProperty("port", out var portEl)
                        ? (portEl.ValueKind == JsonValueKind.Number ? portEl.GetInt32().ToString() : portEl.GetString() ?? "443")
                        : "443";
                    string uuid = r.TryGetProperty("id",   out var id)    ? (id.GetString()    ?? "") : "";
                    string net  = r.TryGetProperty("net",  out var netEl)  ? (netEl.GetString()  ?? "tcp") : "tcp";
                    if (string.IsNullOrEmpty(net)) net = "tcp";
                    string tls  = r.TryGetProperty("tls",  out var tlsEl)  ? (tlsEl.GetString()  ?? "") : "";
                    if (tls.Equals("none", StringComparison.OrdinalIgnoreCase)) tls = "";
                    // VMess "host" is commonly the WebSocket HTTP Host header, not
                    // TLS SNI. Keep the two settings separate; Xray falls back to the
                    // endpoint hostname when no explicit "sni" is present.
                    string sni = r.TryGetProperty("sni", out var sniEl)
                        ? (sniEl.GetString() ?? "") : "";
                    string path = r.TryGetProperty("path", out var pathEl) ? (pathEl.GetString() ?? "") : "";
                    int aid = 0;
                    if (r.TryGetProperty("aid", out var aidEl) &&
                        aidEl.ValueKind != JsonValueKind.Null)
                    {
                        bool validAid = aidEl.ValueKind switch
                        {
                            JsonValueKind.Number => aidEl.TryGetInt32(out aid),
                            JsonValueKind.String => int.TryParse(
                                aidEl.GetString(), NumberStyles.Integer,
                                CultureInfo.InvariantCulture, out aid),
                            _ => false
                        };
                        if (!validAid || aid is < 0 or > 65535) return null;
                    }

                    if (string.IsNullOrEmpty(host) || host == "0.0.0.0") return null;

                    return new ParsedProxy
                    {
                        Protocol = "vmess", Host = host, Port = port,
                        Credential = uuid, Network = net, Security = tls,
                        Sni = sni, Path = path, Aid = aid, BaseLink = baseLink,
                    };
                }
                catch { /* fall through to URI-form attempt below */ }

                // URI-form vmess ("vmess://uuid@host:port?security=tls&type=ws...") — not
                // the canonical base64-JSON shape, but some sources emit it and it used to
                // be an unconditional return null. Parse it like any other URI; the link
                // keeps its original form (BuildCleanLink appends #remark, which URI-form
                // vmess clients accept).
                try
                {
                    var uri = new Uri(baseLink);
                    // Do not silently turn an explicit port 0 into a default port.
                    if (uri.Port == 0) return null;
                    var q = ParseQuery(uri.Query);
                    string net = q.GetValueOrDefault("type", "tcp");
                    if (string.IsNullOrEmpty(net)) net = "tcp";
                    string sec = q.GetValueOrDefault("security", "");
                    if (sec.Equals("none", StringComparison.OrdinalIgnoreCase)) sec = "";
                    // URI-form VMess follows the same rule as other URI protocols:
                    // the transport Host header is not an implicit TLS SNI.
                    string host = NormalizeUriHost(uri.Host);
                    string sni = q.GetValueOrDefault("sni", "");
                    return new ParsedProxy
                    {
                        Protocol = "vmess", Host = host,
                        Port = (uri.Port > 0 ? uri.Port : 443).ToString(),
                        Credential = Uri.UnescapeDataString(uri.UserInfo ?? ""),
                        Network = net, Security = sec,
                        Sni = sni, Path = q.GetValueOrDefault("path", ""),
                        Aid = int.TryParse(q.GetValueOrDefault("aid", "0"), out var a) ? a : 0,
                        BaseLink = baseLink,
                    };
                }
                catch { return null; }
            }

            if (baseLink.StartsWith("ss://", StringComparison.OrdinalIgnoreCase) ||
                baseLink.StartsWith("shadowsocks://", StringComparison.OrdinalIgnoreCase))
                return ParseShadowsocksLink(baseLink);

            if (baseLink.StartsWith("ssr://", StringComparison.OrdinalIgnoreCase))
                return ParseShadowsocksRLink(baseLink);

            try
            {
                var uri = new Uri(baseLink);
                // Do not silently turn an explicit port 0 into a default port.
                if (uri.Port == 0) return null;
                string scheme = uri.Scheme.ToLowerInvariant();
                if (!ValidProtocols.Contains(scheme)) return null;

                // Uri.Host returns bracketed IPv6 literals on .NET. Normalize to a
                // bare IP here so DNS, GeoIP, reserved-range and Cloudflare checks agree
                // with the host spelling used by the Shadowsocks parser.
                string h = NormalizeUriHost(uri.Host);
                // Per-scheme default port when the link omits one — "socks5://host" means
                // 1080, not 443. Uri.Port is -1 when the link carries no port.
                int p = uri.Port > 0 ? uri.Port
                    : scheme switch { "socks" or "socks5" or "socks4" => 1080,
                                      "brook" => 9999, "snell" => 61825,
                                      "wireguard" or "wg" => 51820, _ => 443 };
                if (string.IsNullOrEmpty(h) || h == "0.0.0.0") return null;

                var q = scheme == "vless" ? ParseNekoBoxVlessQuery(uri.Query) : ParseQuery(uri.Query);
                string sec  = q.GetValueOrDefault("security", "");
                if (sec.Equals("none", StringComparison.OrdinalIgnoreCase)) sec = ""; // "security=none" and no security param at all mean the same thing
                string net  = q.GetValueOrDefault("type", "tcp");
                if (string.IsNullOrEmpty(net)) net = "tcp"; // GetValueOrDefault only falls back when the key is ABSENT — an explicit "type=" (present, empty) slipped through otherwise
                // "host" is a transport HTTP Host/authority override, not an implicit TLS SNI.
                // The TLS layer falls back to the endpoint hostname when SNI is absent.
                string sni  = q.GetValueOrDefault("sni", "");
                string path = q.GetValueOrDefault("path", "");
                string pbk  = q.GetValueOrDefault("pbk", "");
                string sid  = q.GetValueOrDefault("sid", "");
                string presharedKey = q.GetValueOrDefault("psk",
                    q.GetValueOrDefault("presharedkey", ""));

                // Flow and obfs-password are preserved in the complete profile key
                // and used to build the outbound; they intentionally do not change the
                // coarse host+port endpoint identity.
                string flow = q.GetValueOrDefault("flow", "");
                string obfsPwd = scheme is "hysteria" or "hysteria2" or "hy2"
                    ? q.GetValueOrDefault("obfs-password", "") : "";

                // Hysteria v1 puts its auth token in a query param ("auth"), not userinfo —
                // unlike Hysteria2/TUIC/etc. which use the normal "user@host" position.
                // Preserve it in the original link for profile identity and outbound construction.
                string cred = Uri.UnescapeDataString(uri.UserInfo ?? "");
                if (string.IsNullOrEmpty(cred) && scheme == "hysteria")
                    cred = q.GetValueOrDefault("auth", "");

                // Decode the advertised WireGuard endpoint from its actual tunnel payload;
                // imported links can contain a stale placeholder URI authority.
                WgInfo? wireguardInfo = null;
                if (scheme is "wireguard" or "wg")
                {
                    wireguardInfo = TryParseWireguardInfo(baseLink);
                    if (wireguardInfo != null)
                    {
                        h = NormalizeUriHost(wireguardInfo.Host);
                        p = wireguardInfo.Port;
                        cred = wireguardInfo.PrivateKey ?? cred;
                        pbk = wireguardInfo.PublicKey ?? pbk;
                        presharedKey = wireguardInfo.PresharedKey ?? presharedKey;

                        // These generic URI fields describe TLS/stream transports and
                        // are not consumed by a WireGuard tunnel.
                        net = "udp";
                        sec = "";
                        sni = "";
                        path = "";
                        sid = "";
                        flow = "";
                        obfsPwd = "";
                    }
                    else if (string.IsNullOrEmpty(cred))
                    {
                        cred = q.GetValueOrDefault("privatekey",
                            q.GetValueOrDefault("private_key", ""));
                    }
                }

                return new ParsedProxy
                {
                    Protocol   = scheme,
                    Host       = h,
                    Port       = p.ToString(),
                    Credential = cred,
                    PresharedKey = presharedKey,
                    Network    = net,
                    Security   = sec,
                    VlessEncryption = scheme == "vless"
                        ? NormalizeVlessEncryption(q.GetValueOrDefault("encryption", "none"))
                        : "",
                    Sni        = sni,
                    Path       = path,
                    Pbk        = pbk,
                    Sid        = sid,
                    Flow       = flow,
                    ObfsPassword = obfsPwd,
                    BaseLink   = baseLink,
                };
            }
            catch { return null; }
        }

        private static bool IsValidMieruPortBinding(string? value, out int firstPort)
        {
            firstPort = 0;
            string[] parts = (value ?? "").Trim().Split('-', StringSplitOptions.None);
            if (parts.Length is < 1 or > 2 ||
                !int.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out firstPort) ||
                firstPort is < 1 or > 65535)
                return false;
            return parts.Length == 1 ||
                (int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out int lastPort) &&
                 lastPort >= firstPort && lastPort <= 65535);
        }

        private static List<(string Key, string Value)> ParseQueryPairs(string query)
        {
            var pairs = new List<(string Key, string Value)>();
            if (string.IsNullOrEmpty(query)) return pairs;
            foreach (string raw in query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                int separator = raw.IndexOf('=');
                if (separator < 0) continue;
                pairs.Add((Uri.UnescapeDataString(raw[..separator]), Uri.UnescapeDataString(raw[(separator + 1)..])));
            }
            return pairs;
        }

        private static string BuildMieruSimpleLink(
            string server, string username, string password, string portBinding,
            string transport, IEnumerable<(string Key, string Value)> commonParameters, string remark)
        {
            var query = commonParameters
                .Where(item => !item.Key.Equals("port", StringComparison.OrdinalIgnoreCase) &&
                               !item.Key.Equals("protocol", StringComparison.OrdinalIgnoreCase))
                .Select(item => Uri.EscapeDataString(item.Key) + "=" + Uri.EscapeDataString(item.Value))
                .ToList();
            query.Add("port=" + Uri.EscapeDataString(portBinding));
            query.Add("protocol=" + Uri.EscapeDataString(transport.ToUpperInvariant()));
            string userInfo = Uri.EscapeDataString(username) + ":" + Uri.EscapeDataString(password);
            string label = string.IsNullOrEmpty(remark) ? "" : "#" + Uri.EscapeDataString(remark);
            return $"mierus://{userInfo}@{FormatUriHost(server)}?{string.Join("&", query)}{label}";
        }

        private static List<string> ExpandMieruSimpleLink(string link)
        {
            var results = new List<string>();
            try
            {
                var uri = new Uri(link);
                if (!uri.Scheme.Equals("mierus", StringComparison.OrdinalIgnoreCase)) return results;
                var pairs = ParseQueryPairs(uri.Query);
                var ports = pairs.Where(x => x.Key.Equals("port", StringComparison.OrdinalIgnoreCase)).ToArray();
                var protocols = pairs.Where(x => x.Key.Equals("protocol", StringComparison.OrdinalIgnoreCase)).ToArray();
                var profiles = pairs.Where(x => x.Key.Equals("profile", StringComparison.OrdinalIgnoreCase)).ToArray();
                if (profiles.Length != 1 || string.IsNullOrWhiteSpace(profiles[0].Value) ||
                    ports.Length == 0 || ports.Length != protocols.Length)
                    return results;
                foreach (string singleton in new[] { "mtu", "multiplexing", "handshake-mode", "traffic-pattern" })
                    if (pairs.Count(x => x.Key.Equals(singleton, StringComparison.OrdinalIgnoreCase)) > 1)
                        return results;

                string userInfo = Uri.UnescapeDataString(uri.GetComponents(UriComponents.UserInfo, UriFormat.UriEscaped));
                int separator = userInfo.IndexOf(':');
                if (separator <= 0 || separator == userInfo.Length - 1) return results;
                string username = userInfo[..separator], password = userInfo[(separator + 1)..];
                if (string.IsNullOrWhiteSpace(username) || string.IsNullOrEmpty(password)) return results;
                string remark = uri.Fragment.Length > 1 ? Uri.UnescapeDataString(uri.Fragment[1..]) : "";
                var common = pairs.Where(x =>
                    !x.Key.Equals("port", StringComparison.OrdinalIgnoreCase) &&
                    !x.Key.Equals("protocol", StringComparison.OrdinalIgnoreCase)).ToList();

                for (int i = 0; i < ports.Length; i++)
                {
                    string transport = protocols[i].Value.Trim().ToUpperInvariant();
                    if (!IsValidMieruPortBinding(ports[i].Value, out _) || transport is not ("TCP" or "UDP"))
                        return new List<string>();
                    results.Add(BuildMieruSimpleLink(uri.Host, username, password, ports[i].Value, transport, common, remark));
                }
            }
            catch { return new List<string>(); }
            return results;
        }

        private static bool TryReadMieruVarint(byte[] data, ref int offset, out ulong value)
        {
            value = 0;
            int shift = 0;
            while (offset < data.Length && shift < 64)
            {
                byte current = data[offset++];
                value |= (ulong)(current & 0x7F) << shift;
                if ((current & 0x80) == 0) return true;
                shift += 7;
            }
            return false;
        }

        private static List<(int Field, int Wire, ulong Number, byte[] Bytes)> ReadMieruProtoFields(byte[] data)
        {
            var fields = new List<(int, int, ulong, byte[])>();
            int offset = 0;
            while (offset < data.Length)
            {
                if (!TryReadMieruVarint(data, ref offset, out ulong tag) || tag == 0)
                    throw new FormatException("Invalid Mieru protobuf tag.");
                int field = (int)(tag >> 3), wire = (int)(tag & 7);
                if (field <= 0) throw new FormatException("Invalid Mieru protobuf field.");
                if (wire == 0)
                {
                    if (!TryReadMieruVarint(data, ref offset, out ulong number))
                        throw new FormatException("Truncated Mieru protobuf varint.");
                    fields.Add((field, wire, number, Array.Empty<byte>()));
                }
                else if (wire == 2)
                {
                    if (!TryReadMieruVarint(data, ref offset, out ulong length) ||
                        length > (ulong)(data.Length - offset) || length > 1_048_576)
                        throw new FormatException("Invalid Mieru protobuf length.");
                    int count = (int)length;
                    fields.Add((field, wire, 0, data.AsSpan(offset, count).ToArray()));
                    offset += count;
                }
                else if (wire == 1 || wire == 5)
                {
                    int count = wire == 1 ? 8 : 4;
                    if (data.Length - offset < count) throw new FormatException("Truncated Mieru protobuf fixed field.");
                    offset += count;
                }
                else throw new FormatException("Unsupported Mieru protobuf wire type.");
            }
            return fields;
        }

        private static string? MieruProtoString(List<(int Field, int Wire, ulong Number, byte[] Bytes)> fields, int field)
        {
            var item = fields.LastOrDefault(x => x.Field == field && x.Wire == 2);
            return item.Bytes is { Length: > 0 } ? Encoding.UTF8.GetString(item.Bytes) : null;
        }

        private static List<string> ExpandMieruProtobufShare(string link)
        {
            var results = new List<string>();
            try
            {
                const string prefix = "mieru://";
                if (!link.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return results;
                string encoded = link[prefix.Length..].Trim();
                int fragment = encoded.IndexOf('#');
                if (fragment >= 0) encoded = encoded[..fragment];
                encoded = encoded.Replace('-', '+').Replace('_', '/');
                int padding = encoded.Length % 4;
                if (padding == 1) return results;
                if (padding > 0) encoded += new string('=', 4 - padding);
                byte[] payload = Convert.FromBase64String(encoded);
                if (payload.Length is 0 or > 1_048_576) return results;

                var root = ReadMieruProtoFields(payload);
                foreach (var profileField in root.Where(x => x.Field == 1 && x.Wire == 2))
                {
                    var profile = ReadMieruProtoFields(profileField.Bytes);
                    string profileName = MieruProtoString(profile, 1) ?? "default";
                    var userField = profile.LastOrDefault(x => x.Field == 2 && x.Wire == 2);
                    if (userField.Bytes is null || userField.Bytes.Length == 0) continue;
                    var user = ReadMieruProtoFields(userField.Bytes);
                    string? username = MieruProtoString(user, 1);
                    string? password = MieruProtoString(user, 2);
                    if (string.IsNullOrWhiteSpace(username) || string.IsNullOrEmpty(password)) continue;

                    // Simple sharing links have no dialer field. A profile that
                    // requires a proxy dialer must not be silently converted into a
                    // direct connection with different routing semantics.
                    if (profile.Any(x => x.Field == 8 && x.Wire == 2))
                        continue;

                    foreach (var serverField in profile.Where(x => x.Field == 3 && x.Wire == 2))
                    {
                        var server = ReadMieruProtoFields(serverField.Bytes);
                        string? host = MieruProtoString(server, 2) ?? MieruProtoString(server, 1);
                        if (string.IsNullOrWhiteSpace(host)) continue;
                        // The official simple-share format supports the profile's
                        // MTU, multiplexing, handshake mode and traffic pattern. Preserve
                        // every supported option when expanding the binary protobuf link.
                        var common = new List<(string Key, string Value)> { ("profile", profileName) };
                        var mtu = profile.LastOrDefault(x => x.Field == 4 && x.Wire == 0);
                        if (mtu.Number is >= 1280 and <= 1400)
                            common.Add(("mtu", mtu.Number.ToString(CultureInfo.InvariantCulture)));

                        var multiplexingField = profile.LastOrDefault(x => x.Field == 5 && x.Wire == 2);
                        if (multiplexingField.Bytes is { Length: > 0 })
                        {
                            var multiplexing = ReadMieruProtoFields(multiplexingField.Bytes);
                            var level = multiplexing.LastOrDefault(x => x.Field == 1 && x.Wire == 0);
                            string? levelName = level.Number switch
                            {
                                1 => "MULTIPLEXING_OFF",
                                2 => "MULTIPLEXING_LOW",
                                3 => "MULTIPLEXING_MIDDLE",
                                4 => "MULTIPLEXING_HIGH",
                                _ => null
                            };
                            if (levelName is not null) common.Add(("multiplexing", levelName));
                        }

                        var handshake = profile.LastOrDefault(x => x.Field == 6 && x.Wire == 0);
                        string? handshakeName = handshake.Number switch
                        {
                            1 => "HANDSHAKE_STANDARD",
                            2 => "HANDSHAKE_NO_WAIT",
                            _ => null
                        };
                        if (handshakeName is not null) common.Add(("handshake-mode", handshakeName));

                        var trafficPattern = profile.LastOrDefault(x => x.Field == 7 && x.Wire == 2);
                        if (trafficPattern.Bytes is { Length: > 0 })
                            common.Add(("traffic-pattern", Convert.ToBase64String(trafficPattern.Bytes)));

                        foreach (var bindingField in server.Where(x => x.Field == 3 && x.Wire == 2))
                        {
                            var binding = ReadMieruProtoFields(bindingField.Bytes);
                            var portField = binding.LastOrDefault(x => x.Field == 1 && x.Wire == 0);
                            var protocolField = binding.LastOrDefault(x => x.Field == 2 && x.Wire == 0);
                            string? range = MieruProtoString(binding, 3);
                            string port = range ?? (portField.Number > 0 && portField.Number <= 65535
                                ? portField.Number.ToString(CultureInfo.InvariantCulture) : "");
                            string transport = protocolField.Number switch { 1 => "UDP", 2 => "TCP", _ => "" };
                            if (port.Length == 0 || transport.Length == 0 || !IsValidMieruPortBinding(port, out _))
                                continue;
                            results.Add(BuildMieruSimpleLink(host, username, password, port, transport, common, profileName));
                        }
                    }
                }
            }
            catch { return new List<string>(); }
            return results;
        }

        private static ParsedProxy? ParseMieruSimpleLink(string baseLink)
        {
            try
            {
                var uri = new Uri(baseLink);
                var pairs = ParseQueryPairs(uri.Query);
                var ports = pairs.Where(x => x.Key.Equals("port", StringComparison.OrdinalIgnoreCase)).ToArray();
                var protocols = pairs.Where(x => x.Key.Equals("protocol", StringComparison.OrdinalIgnoreCase)).ToArray();
                var profiles = pairs.Where(x => x.Key.Equals("profile", StringComparison.OrdinalIgnoreCase)).ToArray();
                if (ports.Length != 1 || protocols.Length != 1 || profiles.Length != 1 ||
                    string.IsNullOrWhiteSpace(profiles[0].Value) ||
                    !IsValidMieruPortBinding(ports[0].Value, out int firstPort) ||
                    !(protocols[0].Value.Equals("TCP", StringComparison.OrdinalIgnoreCase) ||
                      protocols[0].Value.Equals("UDP", StringComparison.OrdinalIgnoreCase)))
                    return null;

                string userInfo = Uri.UnescapeDataString(uri.GetComponents(UriComponents.UserInfo, UriFormat.UriEscaped));
                int separator = userInfo.IndexOf(':');
                if (separator <= 0 || separator == userInfo.Length - 1) return null;
                string username = userInfo[..separator], password = userInfo[(separator + 1)..];
                if (string.IsNullOrWhiteSpace(username) || string.IsNullOrEmpty(password)) return null;

                return new ParsedProxy
                {
                    Protocol = "mieru",
                    Host = NormalizeUriHost(uri.Host),
                    Port = firstPort.ToString(CultureInfo.InvariantCulture),
                    Credential = username + ":" + password,
                    Network = protocols[0].Value.ToLowerInvariant(),
                    BaseLink = baseLink,
                    // The profile is a display label; TCP/UDP transport is already
                    // represented in Network, while the port binding remains in the
                    // query so distinct ranges cannot collapse.
                };
            }
            catch { return null; }
        }

        // SSR's share-link format is nothing like a normal URI — it's a single base64
        // blob of "host:port:protocol:method:obfs:base64(password)/?params" — so it needs
        // its own decoder rather than generic Uri parsing, which would just see one long
        // authority-less string and fail (or worse, parse something garbage out of it).
        private static ParsedProxy? ParseShadowsocksRLink(string baseLink)
        {
            try
            {
                string decoded = Base64UrlDecode(baseLink["ssr://".Length..]);

                int slashIdx = decoded.IndexOf('/');
                string main = slashIdx >= 0 ? decoded[..slashIdx] : decoded;
                string query = "";
                if (slashIdx >= 0)
                {
                    int qIdx = decoded.IndexOf('?', slashIdx);
                    if (qIdx >= 0) query = decoded[(qIdx + 1)..];
                }

                // host:port:protocol:method:obfs:base64(password). IPv6 literals
                // must be bracketed in this colon-delimited format; split after the
                // closing bracket so the address's own colons aren't mistaken for fields.
                string host, port, protocol, method, obfs, encodedPassword;
                if (main.StartsWith("[", StringComparison.Ordinal))
                {
                    int closeBracket = main.IndexOf(']');
                    if (closeBracket <= 1 || closeBracket + 1 >= main.Length ||
                        main[closeBracket + 1] != ':')
                        return null;

                    host = main[1..closeBracket];
                    if (!IPAddress.TryParse(host, out var ipv6Host) ||
                        ipv6Host.AddressFamily != AddressFamily.InterNetworkV6)
                        return null;
                    host = ipv6Host.ToString();

                    var parts = main[(closeBracket + 2)..].Split(':');
                    if (parts.Length != 5) return null;
                    port = parts[0];
                    protocol = parts[1];
                    method = parts[2];
                    obfs = parts[3];
                    encodedPassword = parts[4];
                }
                else
                {
                    var parts = main.Split(':');
                    if (parts.Length != 6) return null;
                    host = parts[0];
                    port = parts[1];
                    protocol = parts[2];
                    method = parts[3];
                    obfs = parts[4];
                    encodedPassword = parts[5];
                }

                string password = Base64UrlDecode(encodedPassword);
                if (string.IsNullOrEmpty(host) || host == "0.0.0.0" ||
                    string.IsNullOrWhiteSpace(protocol) || string.IsNullOrWhiteSpace(method) ||
                    string.IsNullOrWhiteSpace(obfs) || string.IsNullOrEmpty(password) ||
                    !int.TryParse(port, out int portNumber) || portNumber is < 1 or > 65535)
                    return null;

                var q = ParseQuery(query);
                // obfsparam/protoparam are per-connection options. For TLS-based SSR
                // obfuscation, obfsparam configures the TLS SNI; it does not split the
                // canonical endpoint+port identity.
                string obfsParameter = q.GetValueOrDefault("obfsparam", "");
                string effectiveSni = obfs.StartsWith("tls", StringComparison.OrdinalIgnoreCase)
                    ? obfsParameter
                    : "";
                string extra = obfsParameter + "|" + q.GetValueOrDefault("protoparam", "");

                return new ParsedProxy
                {
                    Protocol = "ssr", Host = host, Port = port,
                    Credential = $"{method}:{password}",
                    Network = protocol, Security = obfs,
                    Sni = effectiveSni, Path = extra,
                    BaseLink = baseLink,
                };
            }
            catch { return null; }
        }

        // SSR links use URL-safe base64 (- and _ instead of + and /), commonly without
        // padding. This genuinely IS the SSR convention — unlike ss/vmess, where
        // URL-safe is a tolerated variant, not the rule.
        private static string Base64UrlDecode(string s)
        {
            s = s.Replace('-', '+').Replace('_', '/');
            int pad = s.Length % 4; if (pad > 0) s += new string('=', 4 - pad);
            return StrictShareEncoding.GetString(Convert.FromBase64String(s));
        }

        // Shadowsocks cipher names are protocol tokens, not arbitrary credential text.
        // The broad grammar keeps legacy ciphers such as aes-256-cfb eligible even when
        // the pinned Xray version cannot probe them; malformed JSON-as-userinfo is rejected.
        internal static bool IsValidShadowsocksMethod(string? method)
            => !string.IsNullOrWhiteSpace(method) &&
               Regex.IsMatch(method, @"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", RegexOptions.CultureInvariant);

        // Handles both real-world ss:// forms:
        //   SIP002 mixed:  ss://BASE64(method:password)@host:port?params#remark
        //   Legacy:        ss://BASE64(method:password@host:port)#remark
        // v6.11 fixes: URL-safe base64 tolerated in the userinfo (was: any base64
        // containing + or / from a URL-safe source failed to decode and the node was
        // silently dropped); IPv6 bracket literals stripped from Host so those nodes
        // get GeoIP lookups and land in ipv6_only.txt (was: bracketed host matched
        // nothing downstream).
        private static ParsedProxy? ParseShadowsocksLink(string baseLink)
        {
            try
            {
                int schemeDelimiter = baseLink.IndexOf("://", StringComparison.Ordinal);
                if (schemeDelimiter < 0) return null;
                string rest = baseLink[(schemeDelimiter + 3)..];
                int atIdx = rest.IndexOf('@');

                if (atIdx > 0)
                {
                    // SIP002 mixed form
                    string userPart = rest[..atIdx];
                    string hostPart = rest[(atIdx + 1)..];

                    string method = "", password = "";
                    try
                    {
                        string b64 = userPart.Replace('-', '+').Replace('_', '/');   // tolerate URL-safe
                        int pad = b64.Length % 4; if (pad > 0) b64 += new string('=', 4 - pad);
                        string decoded = StrictShareEncoding.GetString(Convert.FromBase64String(b64));
                        int c = decoded.IndexOf(':');
                        if (c > 0) { method = decoded[..c]; password = decoded[(c + 1)..]; }
                    }
                    catch
                    {
                        // SIP002 also allows a cleartext "method:password" here
                        int c = userPart.IndexOf(':');
                        if (c > 0)
                        {
                            method = Uri.UnescapeDataString(userPart[..c]);
                            password = Uri.UnescapeDataString(userPart[(c + 1)..]);
                        }
                    }

                    if (!IsValidShadowsocksMethod(method) || string.IsNullOrEmpty(password)) return null;

                    int qIdx = hostPart.IndexOf('?');
                    string hostPort = qIdx >= 0 ? hostPart[..qIdx] : hostPart;
                    hostPort = hostPort.TrimEnd('/');
                    string query = qIdx >= 0 ? hostPart[(qIdx + 1)..] : "";

                    int colonIdx = hostPort.LastIndexOf(':');
                    if (colonIdx <= 0) return null;
                    string host = hostPort[..colonIdx];
                    string port = hostPort[(colonIdx + 1)..];
                    bool bracketedIpv6 = host.StartsWith('[') && host.EndsWith(']');
                    // SIP002 IPv6 endpoints must use [literal]:port. Without brackets,
                    // the final-colon split can mistake an IPv6 segment for the port;
                    // Python's independent output validator correctly rejects that form.
                    if (host.Contains(':') && !bracketedIpv6) return null;
                    if (bracketedIpv6) host = host[1..^1];   // [2001:db8::1] → bare literal
                    if (!IsValidShareHost(host) || host == "0.0.0.0" || !IsValidSharePort(port)) return null;

                    var q = ParseQuery(query);
                    return new ParsedProxy
                    {
                        Protocol = "ss", Host = host, Port = port,
                        Credential = $"{method}:{password}",
                        Network = "tcp", Security = "",
                        Sni = q.GetValueOrDefault("host", ""), Path = "",
                        BaseLink = baseLink,
                    };
                }

                // Fully-encoded legacy form — URL-safe tolerated here too
                string legacyB64 = rest.Replace('-', '+').Replace('_', '/');
                int legacyPad = legacyB64.Length % 4; if (legacyPad > 0) legacyB64 += new string('=', 4 - legacyPad);
                string legacyDecoded = StrictShareEncoding.GetString(Convert.FromBase64String(legacyB64));

                int atIdx2 = legacyDecoded.LastIndexOf('@');
                if (atIdx2 <= 0) return null;
                string userPart2 = legacyDecoded[..atIdx2];
                string hostPort2 = legacyDecoded[(atIdx2 + 1)..];
                // The legacy encoded form can carry the same /?plugin query suffix as
                // other SS share formats. Strip it before endpoint parsing; otherwise
                // a valid port such as 8388 becomes the non-numeric token "8388/?...".
                int legacyQuery = hostPort2.IndexOf("/?", StringComparison.Ordinal);
                if (legacyQuery >= 0) hostPort2 = hostPort2[..legacyQuery];
                hostPort2 = hostPort2.TrimEnd('/');

                int c2 = userPart2.IndexOf(':');
                if (c2 <= 0) return null;
                string method2 = userPart2[..c2];
                string password2 = userPart2[(c2 + 1)..];
                if (!IsValidShadowsocksMethod(method2) || string.IsNullOrEmpty(password2)) return null;

                int colonIdx2 = hostPort2.LastIndexOf(':');
                if (colonIdx2 <= 0) return null;
                string host2 = hostPort2[..colonIdx2];
                string port2 = hostPort2[(colonIdx2 + 1)..];
                bool bracketedIpv6Legacy = host2.StartsWith('[') && host2.EndsWith(']');
                if (host2.Contains(':') && !bracketedIpv6Legacy) return null;
                if (bracketedIpv6Legacy) host2 = host2[1..^1];
                if (!IsValidShareHost(host2) || host2 == "0.0.0.0" || !IsValidSharePort(port2)) return null;

                return new ParsedProxy
                {
                    Protocol = "ss", Host = host2, Port = port2,
                    Credential = $"{method2}:{password2}",
                    Network = "tcp", Security = "", Sni = "", Path = "",
                    BaseLink = baseLink
                };
            }
            catch { return null; }
        }

                // QueryUnescape semantics used by Xray: '+' represents a space.
        private static string UnescapeQueryComponent(string value)
            => Uri.UnescapeDataString(value.Replace("+", " ", StringComparison.Ordinal));

        private static string NormalizeUriHost(string host)
        {
            // Uri.Host can include brackets around IPv6 literals. ParsedProxy stores
            // the bare address consistently for resolver, GeoIP and family checks.
            return host.Length >= 2 && host[0] == '[' && host[^1] == ']'
                ? host[1..^1]
                : host;
        }

        internal static string BuildEndpointPortKey(
            string? host, string? port, string? link = null, string? protocol = null)
        {
            string canonicalHost = NormalizeIdentityHost(host);
            string canonicalPort = (port ?? "").Trim();
            if (int.TryParse(canonicalPort, NumberStyles.Integer, CultureInfo.InvariantCulture, out int number))
                canonicalPort = number.ToString(CultureInfo.InvariantCulture);

            // This is the coarse endpoint key used by DNS/TCP safety grouping, not the
            // public profile-dedup key. A Mieru multi-port binding is itself the port
            // component; preserve its complete validated range.
            if (NormalizeProto(protocol ?? "") == "mieru" &&
                Uri.TryCreate(link, UriKind.Absolute, out var uri))
            {
                foreach (string part in uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
                {
                    int equals = part.IndexOf('=');
                    if (equals <= 0) continue;
                    string name = Uri.UnescapeDataString(part[..equals].Replace("+", " "));
                    if (!name.Equals("port", StringComparison.OrdinalIgnoreCase)) continue;
                    string binding = Uri.UnescapeDataString(part[(equals + 1)..].Replace("+", " "));
                    if (IsValidMieruPortBinding(binding, out int firstPort))
                    {
                        string[] range = binding.Split('-', StringSplitOptions.None);
                        canonicalPort = range.Length == 2 &&
                            int.TryParse(range[1], NumberStyles.None, CultureInfo.InvariantCulture, out int lastPort)
                            ? $"{firstPort.ToString(CultureInfo.InvariantCulture)}-{lastPort.ToString(CultureInfo.InvariantCulture)}"
                            : firstPort.ToString(CultureInfo.InvariantCulture);
                    }
                    break;
                }
            }

            return JsonSerializer.Serialize(new[] { canonicalHost, canonicalPort });
        }

        // Endpoint identity remains coarse for network safety checks. Public feed
        // identity includes the full connection configuration to preserve working variants.
        internal static string BuildProfileKey(string? host, string? port, string? link, string? protocol)
        {
            string endpoint = BuildEndpointPortKey(host, port, link, protocol);
            string normalizedProtocol = NormalizeProto(protocol ?? "");
            string canonicalLink = CanonicalizeProfileLink(link, normalizedProtocol);
            // NekoBox's bean type and parsed fields define identity, not the original
            // scheme spelling. Its aliases (hy2/hysteria2, wg/wireguard, socks/socks5)
            // can therefore resolve to one identical bean hash.
            string material = canonicalLink.StartsWith("nekobox-profile:", StringComparison.Ordinal)
                ? JsonSerializer.Serialize(new[] { canonicalLink })
                : JsonSerializer.Serialize(new[] { endpoint, normalizedProtocol, canonicalLink });
            return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(material)));
        }

        internal static string CanonicalizeProfileLink(string? link, string? protocol)
        {
            string value = (link ?? "").Trim();
            int fragment = value.IndexOf('#');
            if (fragment >= 0) value = value[..fragment];
            int separator = value.IndexOf("://", StringComparison.Ordinal);
            if (separator <= 0) return value;

            string sourceScheme = value[..separator].ToLowerInvariant();
            string scheme = NormalizeProto(string.IsNullOrWhiteSpace(protocol) ? sourceScheme : protocol!);
            string rest = value[(separator + 3)..];

            // Use the scheme actually dispatched by NekoBox. FastNodes aliases such as
            // shadowsocks:// and mieru:// are not NekoBox import schemes and must not be
            // silently treated as ss:// or mierus://.
            if (sourceScheme is "shadowsocks" or "brook" or "mieru" or "naive")
                return "nekobox-unimportable:" + sourceScheme + ":" + value;

            // NekoBox identity is the parsed bean hash. Its typed bean projection decides
            // which source labels/query fields matter, and aliases collapse only when the
            // actual NekoBox parser dispatches them into the same bean type.
            if (TryCanonicalizeNekoBoxShareProfile(value, sourceScheme, out string nekoBoxIdentity))
                return nekoBoxIdentity;

            // WireGuard exports are compared by their effective peer identity, not
            // client-local Address/DNS/MTU/keepalive preferences or display metadata.
            if (scheme == "wireguard")
            {
                try
                {
                    var wireguard = TryParseWireguardInfo(value);
                    if (wireguard is not null)
                    {
                        string unknownOptions = CanonicalizeWireguardUnknownOptions(value);
                        string identity = JsonSerializer.Serialize(new[]
                        {
                            GetWireguardProfileKey(wireguard),
                            unknownOptions
                        });
                        return "wireguard-profile:" + identity;
                    }
                }
                catch { /* Fall back to the conservative opaque representation. */ }
            }

            // Base64 spelling differences are normalized without discarding payload data.
            if (scheme == "vmess" && !rest.Contains('@'))
            {
                try
                {
                    byte[] bytes = DecodeIdentityBase64(rest);
                    using var document = JsonDocument.Parse(bytes);
                    using var stream = new MemoryStream();
                    using (var writer = new Utf8JsonWriter(stream))
                        WriteCanonicalIdentityJson(document.RootElement, writer, omitVmessRemark: true);
                    return scheme + "://" + EncodeIdentityBase64(stream.ToArray());
                }
                catch { return scheme + "://" + rest; }
            }

            if (scheme == "ssr" && !rest.Contains('@'))
            {
                try
                {
                    string decoded = StrictShareEncoding.GetString(DecodeIdentityBase64(rest));
                    int ssrQueryStart = decoded.IndexOf('?');
                    if (ssrQueryStart >= 0)
                    {
                        string prefix = decoded[..ssrQueryStart];
                        var ssrPairs = new List<(string Key, string Value)>();
                        foreach (string part in decoded[(ssrQueryStart + 1)..].Split('&', StringSplitOptions.RemoveEmptyEntries))
                        {
                            int equals = part.IndexOf('=');
                            string rawKey = equals < 0 ? part : part[..equals];
                            string rawValue = equals < 0 ? "" : part[(equals + 1)..];
                            string key = UnescapeQueryComponent(rawKey).ToLowerInvariant();
                            if (key is "remarks" or "remarks_base64" or "group" or "name" or "remark" or "tag" or "comment")
                                continue;
                            ssrPairs.Add((key, UnescapeQueryComponent(rawValue)));
                        }
                        decoded = prefix + (ssrPairs.Count > 0
                            ? "?" + string.Join("&", ssrPairs
                                .OrderBy(x => x.Key, StringComparer.Ordinal)
                                .ThenBy(x => x.Value, StringComparer.Ordinal)
                                .Select(x => Uri.EscapeDataString(x.Key) + "=" + Uri.EscapeDataString(x.Value)))
                            : "");
                    }
                    return scheme + "://" + EncodeIdentityBase64(Encoding.UTF8.GetBytes(decoded));
                }
                catch { return scheme + "://" + rest; }
            }

            if ((scheme is "ss" or "wireguard") &&
                !rest.Contains('@') && !rest.Contains('?'))
            {
                try { return scheme + "://" + EncodeIdentityBase64(DecodeIdentityBase64(rest)); }
                catch { return scheme + "://" + rest; }
            }

            // Normalize URI spelling while retaining credentials, paths, security,
            // transport, SNI, plugin values, and unknown parameters.
            int suffixStart = rest.IndexOfAny(new[] { '/', '?' });
            string authority = suffixStart < 0 ? rest : rest[..suffixStart];
            string suffix = suffixStart < 0 ? "" : rest[suffixStart..];
            int queryStart = suffix.IndexOf('?');
            string path = queryStart >= 0 ? suffix[..queryStart] : suffix;
            string query = queryStart >= 0 ? suffix[(queryStart + 1)..] : "";

            int at = authority.LastIndexOf('@');
            string userInfo = "";
            if (at >= 0)
            {
                string rawUserInfo = authority[..at];
                if (scheme == "ss")
                    userInfo = rawUserInfo + "@";
                else
                {
                    try { userInfo = Uri.EscapeDataString(Uri.UnescapeDataString(rawUserInfo)) + "@"; }
                    catch { userInfo = rawUserInfo + "@"; }
                }
            }
            if (scheme == "ss" && userInfo.EndsWith('@'))
            {
                string credential = Uri.UnescapeDataString(userInfo[..^1]);
                if (!credential.Contains(':'))
                {
                    try { credential = StrictShareEncoding.GetString(DecodeIdentityBase64(credential)); }
                    catch { /* Keep unrecognized user-info opaque rather than guessing. */ }
                }
                if (credential.Contains(':')) userInfo = Uri.EscapeDataString(credential) + "@";
            }
            string hostPort = at >= 0 ? authority[(at + 1)..] : authority;
            string rawHost, portText = "";
            if (hostPort.StartsWith("[", StringComparison.Ordinal))
            {
                int close = hostPort.IndexOf(']');
                if (close <= 0) return scheme + "://" + rest;
                rawHost = hostPort[1..close];
                string tail = hostPort[(close + 1)..];
                if (tail.StartsWith(':') && tail.Length > 1) portText = tail[1..];
            }
            else
            {
                int colon = hostPort.LastIndexOf(':');
                if (colon > 0 && colon < hostPort.Length - 1 &&
                    int.TryParse(hostPort[(colon + 1)..], NumberStyles.None,
                        CultureInfo.InvariantCulture, out int numericPort))
                {
                    rawHost = hostPort[..colon];
                    portText = numericPort.ToString(CultureInfo.InvariantCulture);
                }
                else rawHost = hostPort;
            }

            string normalizedHost = NormalizeIdentityHost(rawHost);
            if (normalizedHost.Length == 0) return scheme + "://" + rest;
            string host = normalizedHost.Contains(':') ? "[" + normalizedHost + "]" : normalizedHost;
            if (portText.Length == 0 && scheme != "mieru")
            {
                int defaultPort = scheme switch
                {
                    "socks" or "socks4" or "socks5" => 1080,
                    "brook" => 9999,
                    "snell" => 61825,
                    "wireguard" => 51820,
                    _ => 443
                };
                portText = defaultPort.ToString(CultureInfo.InvariantCulture);
            }
            try { path = Uri.UnescapeDataString(path); } catch { }

            var pairs = new List<(string Key, string Value)>();
            if (query.Length > 0)
            {
                foreach (string part in query.Split('&', StringSplitOptions.RemoveEmptyEntries))
                {
                    int equal = part.IndexOf('=');
                    string rawKey = equal < 0 ? part : part[..equal];
                    string rawValue = equal < 0 ? "" : part[(equal + 1)..];
                    string key = Uri.UnescapeDataString(rawKey).ToLowerInvariant();
                    string item = Uri.UnescapeDataString(rawValue);

                    // Client-local preferences and display metadata do not identify a
                    // different remote service. Keep actual handshake/routing settings
                    // (credentials, protocol, transport, SNI, path, keys, plugins, etc.).
                    if (IsNonIdentityQueryParameter(key) ||
                        (scheme == "wireguard" && IsWireguardLocalQueryParameter(key)) ||
                        IsDefaultConnectionParameter(scheme, key, item))
                        continue;

                    if (key is "type" or "network" or "security" or "flow" or "fp" or "alpn" or "sni" or "host" or "protocol")
                        item = key is "sni" or "host" ? NormalizeIdentityHost(item) : item.ToLowerInvariant();
                    pairs.Add((key, item));
                }
            }
            string canonicalQuery = string.Join("&", pairs
                .OrderBy(x => x.Key, StringComparer.Ordinal)
                .ThenBy(x => x.Value, StringComparer.Ordinal)
                .Select(x => Uri.EscapeDataString(x.Key) + "=" + Uri.EscapeDataString(x.Value)));
            return scheme + "://" + userInfo + host + (portText.Length > 0 ? ":" + portText : "") +
                path + (pairs.Count > 0 ? "?" + canonicalQuery : "");
        }

        private static bool TryCanonicalizeNekoBoxShareProfile(
            string link, string scheme, out string identity)
        {
            identity = "";
            // This list is the intersection of FastNodes URI protocols and NekoBox+'s
            // current parseProxies() dispatch. Schemes which NekoBox does not import are
            // intentionally left on FastNodes' conservative canonicalizer.
            if (scheme is not ("vless" or "vmess" or "trojan" or "ss" or "ssr" or
                "snell" or "hysteria" or "hysteria2" or "hy2" or "tuic" or "juicity" or
                "anytls" or "wg" or "wireguard" or "mierus" or "socks" or "socks4" or "socks5"))
                return false;

            try
            {
                if (scheme == "ssr")
                {
                    string encoded = link[(link.IndexOf("://", StringComparison.Ordinal) + 3)..].Split('#')[0];
                    string decoded = StrictShareEncoding.GetString(DecodeIdentityBase64(encoded));
                    string[] parts = decoded.Split(':');
                    if (parts.Length < 6) throw new FormatException("Invalid SSR payload.");
                    string server = NormalizeIdentityHost(parts[0]);
                    int serverPort = NekoInt(parts[1]);
                    string protocol = parts[2], method = parts[3], obfs = parts[4];
                    if (string.IsNullOrWhiteSpace(method)) method = "none";
                    if (string.IsNullOrWhiteSpace(protocol)) protocol = "origin";
                    if (string.IsNullOrWhiteSpace(obfs)) obfs = "plain";
                    string passwordSection = parts[5];
                    string encodedPassword = passwordSection.Split('/')[0];
                    string password = StrictShareEncoding.GetString(DecodeIdentityBase64(encodedPassword));
                    string suffix = passwordSection.Contains('/')
                        ? passwordSection[(passwordSection.IndexOf('/') + 1)..] : "";
                    var ssrQuery = ParseNekoBoxQuery(suffix.StartsWith('?') ? suffix : "?" + suffix);
                    string obfsParam = "", protocolParam = "";
                    if (ssrQuery.TryGetValue("obfsparam", out string? obfsEncoded))
                        obfsParam = StrictShareEncoding.GetString(DecodeIdentityBase64(obfsEncoded));
                    if (ssrQuery.TryGetValue("protoparam", out string? protocolEncoded))
                        protocolParam = StrictShareEncoding.GetString(DecodeIdentityBase64(protocolEncoded));
                    identity = "nekobox-profile:shadowsocksr:" + JsonSerializer.Serialize(new object?[]
                    {
                        server, serverPort, method, password, protocol, protocolParam, obfs, obfsParam
                    });
                    return true;
                }

                if (scheme == "vmess" && !link.Split('#')[0].Contains('@') &&
                    !link.Split('#')[0].Contains('?'))
                {
                    identity = CanonicalizeNekoBoxVmessJsonProfile(link);
                    return true;
                }

                var uri = new Uri(link, UriKind.Absolute);
                string host = NormalizeIdentityHost(uri.Host);
                if (host.Length == 0) throw new FormatException("NekoBox profile has no host.");

                var query = ParseNekoBoxQuery(uri.Query);
                string? Get(string key) => query.TryGetValue(key, out string? item) ? item : null;
                string GetOr(string key, string fallback) => Get(key) ?? fallback;
                bool Has(string key) => query.ContainsKey(key);
                int Port(int fallback) => uri.Port > 0 ? uri.Port : fallback;
                string User() => Uri.UnescapeDataString(uri.UserInfo ?? "");
                string UserName()
                {
                    string value = User();
                    int separator = value.IndexOf(':');
                    return separator >= 0 ? value[..separator] : value;
                }
                string UserPassword()
                {
                    string value = User();
                    int separator = value.IndexOf(':');
                    return separator >= 0 ? value[(separator + 1)..] : "";
                }

                if (scheme == "mierus")
                {
                    var allValues = ParseNekoBoxQueryValues(uri.Query);
                    List<string> Values(string key) =>
                        allValues.TryGetValue(key, out var values) ? values : new List<string>();
                    List<string> ports = Values("port");
                    List<string> protocols = Values("protocol");
                    if (ports.Count == 0 || ports.Count != protocols.Count)
                        throw new FormatException("Invalid Mieru port/protocol pairs.");

                    string rawUser = User();
                    int separator = rawUser.IndexOf(':');
                    if (separator <= 0 || separator == rawUser.Length - 1)
                        throw new FormatException("Invalid Mieru user credentials.");
                    string username = rawUser[..separator];
                    string password = rawUser[(separator + 1)..];
                    var tcpPorts = new List<string>();
                    var udpPorts = new List<string>();
                    for (int i = 0; i < ports.Count; i++)
                    {
                        switch (protocols[i])
                        {
                            case "TCP": tcpPorts.Add(ports[i]); break;
                            case "UDP": udpPorts.Add(ports[i]); break;
                            default: throw new FormatException("Unknown Mieru transport.");
                        }
                    }

                    string? multiplexing = Get("multiplexing");
                    int multiplexingLevel = multiplexing switch
                    {
                        "MULTIPLEXING_OFF" => 1,
                        "MULTIPLEXING_LOW" => 2,
                        "MULTIPLEXING_MIDDLE" => 3,
                        "MULTIPLEXING_HIGH" => 4,
                        _ => 0
                    };
                    string? handshake = Get("handshake-mode");
                    int handshakeMode = handshake switch
                    {
                        "HANDSHAKE_STANDARD" => 0,
                        "HANDSHAKE_NO_WAIT" => 1,
                        _ => 2
                    };
                    string trafficPattern = Get("traffic-pattern") ?? "";
                    string lowEntropyMode = Get("low-entropy-mode") ?? "";
                    string lowEntropyMaskRotation = Get("low-entropy-mask-rotation") ?? "";

                    string BuildMieruBeanKey(List<string> beanPorts, int transport)
                    {
                        if (beanPorts.Count == 0) return "";
                        int numericPort = 0;
                        bool singleNumericPort = beanPorts.Count == 1 &&
                            int.TryParse(beanPorts[0], NumberStyles.Integer,
                                CultureInfo.InvariantCulture, out numericPort);
                        int beanPort = singleNumericPort ? numericPort : 0;
                        string portRange = singleNumericPort ? "" : string.Join("\n", beanPorts);
                        // MieruBean writes MTU only for UDP. Its default is 1400;
                        // TCP never serializes the mtu member.
                        return NekoKey("mieru", new object?[]
                        {
                            host, beanPort, transport, username, password,
                            transport == 1 ? 1400 : 0,
                            multiplexingLevel, handshakeMode, portRange,
                            trafficPattern, lowEntropyMode, lowEntropyMaskRotation
                        });
                    }

                    var beanKeys = new List<string>();
                    string tcpKey = BuildMieruBeanKey(tcpPorts, 0);
                    string udpKey = BuildMieruBeanKey(udpPorts, 1);
                    if (tcpKey.Length > 0) beanKeys.Add(tcpKey);
                    if (udpKey.Length > 0) beanKeys.Add(udpKey);
                    if (beanKeys.Count == 0)
                        throw new FormatException("Mieru link produces no bean.");
                    beanKeys.Sort(StringComparer.Ordinal);
                    identity = beanKeys.Count == 1
                        ? beanKeys[0]
                        : "nekobox-profile:mieru-set:" + JsonSerializer.Serialize(beanKeys);
                    return true;
                }

                static bool BoolTrue(string? value) => value == "1" || value == "true";
                static bool SubscriptionBool(string? value) =>
                    string.Equals(value, "true", StringComparison.OrdinalIgnoreCase) ||
                    value == "1" ||
                    string.Equals(value, "yes", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(value, "on", StringComparison.OrdinalIgnoreCase);
                static int IntOr(string? value, int fallback = 0) =>
                    int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed)
                        ? parsed : fallback;
                static long LongOr(string? value, long fallback = 0) =>
                    long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsed)
                        ? parsed : fallback;
                static string NekoJson(string? value)
                {
                    if (string.IsNullOrWhiteSpace(value)) return "";
                    try
                    {
                        using var document = JsonDocument.Parse(value);
                        using var stream = new MemoryStream();
                        using (var writer = new Utf8JsonWriter(stream))
                            WriteCanonicalIdentityJson(document.RootElement, writer);
                        return Encoding.UTF8.GetString(stream.ToArray());
                    }
                    catch { return value; }
                }
                static string NekoKey(string beanType, object?[] fields) =>
                    "nekobox-profile:" + beanType + ":" + JsonSerializer.Serialize(fields);

                switch (scheme)
                {
                    case "vless":
                    case "vmess":
                    case "trojan":
                        identity = CanonicalizeNekoBoxStandardV2Ray(link, scheme);
                        return true;

                    case "socks":
                    case "socks4":
                    case "socks5":
                    {
                        int protocol = scheme switch { "socks4" => 0, _ => 2 };
                        string username = UserName(), password = UserPassword();
                        if (password.Length == 0 && username.Length > 0)
                        {
                            try
                            {
                                string decoded = StrictShareEncoding.GetString(
                                    DecodeIdentityBase64(username));
                                int colon = decoded.IndexOf(':');
                                if (colon >= 0)
                                {
                                    username = decoded[..colon];
                                    password = decoded[(colon + 1)..];
                                }
                            }
                            catch { /* NekoBox leaves undecodable v2rayN credentials opaque. */ }
                        }
                        identity = NekoKey("socks", new object?[]
                        {
                            host, Port(80), protocol, username, password, false
                        });
                        return true;
                    }

                    case "ss":
                    {
                        string method = "", password = "", plugin = "";
                        string payload = link.Substring(link.IndexOf("://", StringComparison.Ordinal) + 3)
                            .Split('#')[0];
                        string authorityUser = User();
                        if (authorityUser.Length > 0)
                        {
                            if (UserPassword().Length > 0)
                            {
                                method = UserName();
                                password = UserPassword();
                            }
                            else
                            {
                                string decoded = StrictShareEncoding.GetString(DecodeIdentityBase64(authorityUser));
                                int colon = decoded.IndexOf(':');
                                if (colon < 0) throw new FormatException("Invalid Shadowsocks userinfo.");
                                method = decoded[..colon];
                                password = decoded[(colon + 1)..];
                            }
                        }
                        else
                        {
                            string encoded = payload.Split('?')[0];
                            string decoded = StrictShareEncoding.GetString(DecodeIdentityBase64(encoded));
                            var inner = new Uri("https://" + decoded);
                            host = NormalizeIdentityHost(inner.Host);
                            // The legacy v2rayN parser's port/method/password are imported
                            // from its decoded authority, not from the outer URI.
                            string innerUser = Uri.UnescapeDataString(inner.UserInfo);
                            int colon = innerUser.IndexOf(':');
                            if (colon < 0) throw new FormatException("Invalid Shadowsocks payload.");
                            method = innerUser[..colon];
                            password = innerUser[(colon + 1)..];
                            uri = inner;
                        }
                        method = NormalizeNekoBoxShadowsocksMethod(method);
                        plugin = GetOr("plugin", "");
                        if (plugin.StartsWith("simple-obfs", StringComparison.Ordinal))
                            plugin = "obfs-local" + plugin["simple-obfs".Length..];

                        bool streamConfigured = !(string.IsNullOrWhiteSpace(Get("type")) &&
                                                  string.IsNullOrWhiteSpace(Get("security")));
                        string streamType = GetOr("type", "tcp");
                        if (streamType == "h2" || Get("headerType") == "http") streamType = "http";
                        string normalizedType = string.IsNullOrWhiteSpace(streamType)
                            ? "tcp" : streamType.ToLowerInvariant();
                        string streamSecurity = GetOr("security", "none");
                        string streamHost = "", streamPath = "", sni = "", alpn = "", cert = "", fp = "";
                        bool allowInsecure = false;
                        string xhttpMode = "auto", xhttpExtra = "";
                        string customOutbound = "";
                        if (streamConfigured)
                        {
                            if (normalizedType is not ("tcp" or "ws" or "grpc" or "httpupgrade" or "xhttp"))
                                throw new FormatException("Unsupported Shadowsocks transport.");
                            if (streamSecurity is not ("none" or "tls"))
                                throw new FormatException("Unsupported Shadowsocks security.");
                            // The transient VMessBean parser is shared with VLESS/Trojan.
                            fp = NormalizeNekoBoxFingerprint(Get("fp"));
                            if (streamSecurity == "tls")
                            {
                                sni = Get("sni") ?? "";
                                if (string.IsNullOrWhiteSpace(sni)) sni = GetOr("host", "");
                                alpn = Get("alpn") is string alpnValue && alpnValue != "none" ? alpnValue : "";
                                cert = GetOr("cert", "");
                                allowInsecure = BoolTrue(Get("allowInsecure"));
                            }
                            switch (streamType)
                            {
                                case "http":
                                case "ws":
                                case "httpupgrade":
                                    streamHost = GetOr("host", "");
                                    streamPath = GetOr("path", "");
                                    break;
                                case "grpc":
                                    streamPath = GetOr("serviceName", "");
                                    if (Get("authority") is string authority && authority.Length > 0)
                                        customOutbound = JsonSerializer.Serialize(new
                                        {
                                            transport = new { authority }
                                        });
                                    break;
                                case "xhttp":
                                    streamHost = GetOr("host", "");
                                    streamPath = GetOr("path", "");
                                    xhttpMode = Get("mode") is string mode && mode.Length > 0 ? mode : "auto";
                                    xhttpExtra = NekoJson(Get("extra"));
                                    break;
                            }
                        }
                        if (!string.IsNullOrWhiteSpace(plugin) && plugin != "none" && streamConfigured &&
                            (normalizedType != "tcp" || streamSecurity != "none"))
                            throw new FormatException("NekoBox rejects Shadowsocks plugin combined with stream settings.");

                        var fields = new List<object?>
                        {
                            host, uri.Port > 0 ? uri.Port : Port(443), method, password, plugin, false,
                            false, false, 0, 8, 0, 4, 4, false, 100, 100
                        };
                        if (streamConfigured && (normalizedType != "tcp" || streamSecurity != "none"))
                        {
                            fields.Add(normalizedType);
                            fields.Add(streamHost);
                            fields.Add(streamPath);
                            fields.Add(streamSecurity);
                            fields.Add(sni);
                            fields.Add(alpn);
                            fields.Add(cert);
                            fields.Add(fp);
                            fields.Add(allowInsecure);
                            fields.Add(xhttpMode);
                            fields.Add(xhttpExtra);
                        }
                        fields.Add(customOutbound);
                        identity = NekoKey("shadowsocks", fields.ToArray());
                        return true;
                    }

                    case "snell":
                    {
                        string psk = UserName();
                        int version = Math.Clamp(IntOr(Get("version"), 4), 1, 6);
                        string obfsMode = GetOr("obfs-mode", "");
                        string obfsHost = GetOr("obfs-host", "");
                        bool reuse = string.Equals(Get("reuse"), "true", StringComparison.OrdinalIgnoreCase);
                        string network = GetOr("network", "");
                        string userKey = GetOr("userkey", "");
                        string mode = Get("mode") is string modeValue && modeValue.Length > 0 ? modeValue : "default";
                        bool quicProxyMode = string.Equals(Get("quic-proxy-mode"), "true", StringComparison.OrdinalIgnoreCase);
                        identity = NekoKey("snell", new object?[]
                        {
                            host, Port(443), psk, version, obfsMode, obfsHost,
                            reuse, network, userKey, mode, quicProxyMode
                        });
                        return true;
                    }

                    case "hysteria":
                    case "hysteria2":
                    case "hy2":
                    {
                        bool v1 = scheme == "hysteria";
                        int protocolVersion = v1 ? 1 : 2;
                        string serverPorts = Get("mport") ?? Port(443).ToString(CultureInfo.InvariantCulture);
                        string authPayload = v1 ? GetOr("auth", "") :
                            UserPassword().Length > 0 ? UserName() + ":" + UserPassword() : UserName();
                        int authPayloadType = v1 && !string.IsNullOrWhiteSpace(authPayload) ? 1 : 0;
                        int protocol = v1 ? Get("protocol") switch
                        {
                            "faketcp" => 1,
                            "wechat-video" => 2,
                            _ => 0
                        } : 0;
                        string obfuscation = v1 ? GetOr("obfsParam", "") :
                            GetOr("obfs-password", GetOr("obfs_password", ""));
                        string sni = v1 ? GetOr("peer", "") : GetOr("sni", "");
                        if (!v1) sni = GetOr("sni", "");
                        bool allowInsecure = BoolTrue(Get("insecure"));
                        int upload = IntOr(Get("upmbps"), v1 ? 10 : 0);
                        int download = IntOr(Get("downmbps"), v1 ? 50 : 0);
                        string alpn = v1 && Get("alpn") is string a && a != "none" ? a : "";
                        int hopInterval = IntOr((Get("hop_interval") ?? Get("hop-interval"))?.TrimEnd('s'), 10);
                        string hopIntervalMax = v1 ? "" : (Get("hop_interval_max") ?? Get("hop-interval-max") ?? "");
                        string bbrProfile = v1 ? "" : (Get("bbr_profile") ?? Get("bbr-profile") ?? "");
                        bool brutalDebug = !v1 && SubscriptionBool(Get("brutal_debug") ?? Get("brutal-debug"));
                        string obfsType = v1 ? "salamander" :
                            (Get("obfs") is string obfs && obfs.Length > 0 ? obfs : "salamander");
                        int geckoMin = v1 ? 0 : IntOr(Get("gecko_min_packet_size") ?? Get("gecko-min-packet-size"));
                        int geckoMax = v1 ? 0 : IntOr(Get("gecko_max_packet_size") ?? Get("gecko-max-packet-size"));
                        string realmServerUrl = v1 ? "" : GetOr("realm_server_url", GetOr("realm-server-url", ""));
                        string realmToken = v1 ? "" : GetOr("realm_token", GetOr("realm-token", ""));
                        string realmId = v1 ? "" : GetOr("realm_id", GetOr("realm-id", ""));
                        string realmStun = v1 ? "" : (Get("realm_stun_servers") ?? Get("realm-stun-servers") ?? "").Replace(",", "\n", StringComparison.Ordinal);
                        int realmIp = v1 ? 0 : IntOr(Get("realm_ip_version") ?? Get("realm-ip-version"));
                        bool realmMapping = !v1 && SubscriptionBool(Get("realm_port_mapping") ?? Get("realm-port-mapping"));
                        string realmTimeout = v1 ? "" : GetOr("realm_port_mapping_timeout", GetOr("realm-port-mapping-timeout", ""));
                        string realmLifetime = v1 ? "" : GetOr("realm_port_mapping_lifetime", GetOr("realm-port-mapping-lifetime", ""));
                        // Shared URI TLS/QUIC fields are serialized by AbstractBean.
                        string tlsHandshake = Get("handshake_timeout") ?? Get("handshake-timeout") ??
                            Get("tls_handshake_timeout") ?? Get("tls-handshake-timeout") ?? "";
                        string quicIdle = Get("idle_timeout") ?? Get("idle-timeout") ?? "";
                        string quicKeepalive = Get("keep_alive_period") ?? Get("keep-alive-period") ?? "";
                        long streamWindow = LongOr(Get("stream_receive_window") ?? Get("stream-receive-window"));
                        long connWindow = LongOr(Get("connection_receive_window") ?? Get("connection-receive-window"));
                        int maxStreams = IntOr(Get("max_concurrent_streams") ?? Get("max-concurrent-streams"));
                        int initialPacket = IntOr(Get("initial_packet_size") ?? Get("initial-packet-size"));
                        bool disablePathMtu = SubscriptionBool(Get("disable_path_mtu_discovery") ?? Get("disable-path-mtu-discovery"));
                        identity = NekoKey("hysteria", new object?[]
                        {
                            host, serverPorts, protocolVersion, authPayloadType, authPayload, protocol,
                            obfuscation, sni, alpn, "", upload, download, allowInsecure,
                            0, 0, false, hopInterval, hopIntervalMax, bbrProfile, brutalDebug,
                            obfsType, geckoMin, geckoMax, realmServerUrl, realmToken, realmId,
                            realmStun, realmIp, realmMapping, realmTimeout, realmLifetime,
                            tlsHandshake, quicIdle, quicKeepalive, streamWindow, connWindow,
                            maxStreams, initialPacket, disablePathMtu
                        });
                        return true;
                    }

                    case "tuic":
                    {
                        string rawUser = UserName();
                        string uuid, token;
                        int colon = rawUser.IndexOf(':');
                        if (colon >= 0) { uuid = rawUser[..colon]; token = rawUser[(colon + 1)..]; }
                        else { uuid = rawUser; token = UserPassword(); }
                        string alpn = Get("alpn") is string alpnValue && alpnValue != "none" ? alpnValue : "";
                        string tlsHandshake = Get("handshake_timeout") ?? Get("handshake-timeout") ??
                            Get("tls_handshake_timeout") ?? Get("tls-handshake-timeout") ?? "";
                        string quicIdle = Get("idle_timeout") ?? Get("idle-timeout") ?? "";
                        string quicKeepalive = Get("keep_alive_period") ?? Get("keep-alive-period") ?? "";
                        long streamWindow = LongOr(Get("stream_receive_window") ?? Get("stream-receive-window"));
                        long connWindow = LongOr(Get("connection_receive_window") ?? Get("connection-receive-window"));
                        int maxStreams = IntOr(Get("max_concurrent_streams") ?? Get("max-concurrent-streams"));
                        int initialPacket = IntOr(Get("initial_packet_size") ?? Get("initial-packet-size"));
                        bool disablePathMtu = SubscriptionBool(Get("disable_path_mtu_discovery") ?? Get("disable-path-mtu-discovery"));
                        identity = NekoKey("tuic", new object?[]
                        {
                            host, Port(443), token, "", GetOr("udp_relay_mode", "native"),
                            GetOr("congestion_control", "cubic"), alpn,
                            Get("disable_sni") == "1", SubscriptionBool(Get("zero_rtt_handshake")),
                            1400, GetOr("sni", ""), false, Get("allow_insecure") == "1",
                            "", 5, uuid,
                            tlsHandshake, quicIdle, quicKeepalive, streamWindow, connWindow,
                            maxStreams, initialPacket, disablePathMtu
                        });
                        return true;
                    }

                    case "juicity":
                    {
                        string pin = GetOr("pinned_certchain_sha256", "");
                        if (pin.Length > 0) pin = CanonicalizeNekoBoxPinnedCertHash(pin);
                        identity = NekoKey("juicity", new object?[]
                        {
                            host, Port(443), UserName(), UserPassword(), GetOr("sni", ""),
                            pin, BoolTrue(Get("allow_insecure"))
                        });
                        return true;
                    }

                    case "anytls":
                    {
                        identity = NekoKey("anytls", new object?[]
                        {
                            host, Port(443), UserName(), GetOr("sni", ""),
                            "", "", GetOr("fp", ""), BoolTrue(Get("insecure")),
                            "", GetOr("pbk", ""), GetOr("sid", ""), "", "", ""
                        });
                        return true;
                    }

                    case "wg":
                    case "wireguard":
                    {
                        string WgGet(string key)
                        {
                            string rawQuery = uri.Query.TrimStart('?');
                            foreach (string part in rawQuery.Split('&', StringSplitOptions.RemoveEmptyEntries))
                            {
                                int equals = part.IndexOf('=');
                                string rawKey = equals < 0 ? part : part[..equals];
                                if (!rawKey.Equals(key, StringComparison.Ordinal)) continue;
                                string encoded = equals < 0 ? "" : part[(equals + 1)..];
                                // NekoBox's throneQueryParameter deliberately preserves '+'.
                                return DecodeQueryPreservingPlus(encoded);
                            }
                            return "";
                        }
                        string rawAuthority = link[(link.IndexOf("://", StringComparison.Ordinal) + 3)..]
                            .Split('/', '?', '#')[0];
                        string explicitPortText = rawAuthority.StartsWith("[", StringComparison.Ordinal)
                            ? rawAuthority[(rawAuthority.IndexOf(']') + 1)..].TrimStart(':')
                            : rawAuthority[(rawAuthority.LastIndexOf(':') + 1)..];
                        int explicitPort = NekoInt(explicitPortText, -1);
                        string privateKey = WgGet("private_key");
                        string peerKey = WgGet("peer_public_key");
                        if (!queryKeyExists("peer_public_key")) peerKey = WgGet("public_key");
                        bool queryKeyExists(string key) =>
                            uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries)
                                .Any(part => part.Split('=', 2)[0] == key);
                        if (explicitPort is < 1 or > 65535 ||
                            string.IsNullOrWhiteSpace(privateKey) ||
                            string.IsNullOrWhiteSpace(peerKey))
                            throw new FormatException("NekoBox WireGuard import requires an explicit port and key fields.");
                        string localAddress = string.Join("\n", WgGet("local_address").Split('-', StringSplitOptions.None));
                        int mtu = IntOr(WgGet("mtu"), 1280);
                        string psk = WgGet("pre_shared_key");
                        int keepalive = IntOr(WgGet("persistent_keepalive_interval"));
                        string reserved = WgGet("reserved");
                        int[] reservedNumbers = reserved.Split('-', StringSplitOptions.None)
                            .Select(x => int.TryParse(x, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed)
                                ? (int?)parsed : null)
                            .Where(x => x.HasValue).Select(x => x!.Value).ToArray();
                        reserved = reservedNumbers.Length == 3
                            ? string.Join(",", reservedNumbers)
                            : "";
                        identity = NekoKey("wireguard", new object?[]
                        {
                            host, explicitPort, localAddress, privateKey, peerKey, psk,
                            keepalive, mtu, reserved
                        });
                        return true;
                    }
                }
            }
            catch
            {
                // A failed NekoBox import must fall through to FastNodes' existing
                // conservative protocol canonicalizer. This preserves legacy formats
                // without claiming that NekoBox would import them as a bean.
                identity = "";
                return false;
            }

            identity = "";
            return false;
        }

        private static string CanonicalizeNekoBoxStandardV2Ray(string link, string scheme)
        {
            var uri = new Uri(link, UriKind.Absolute);
            string host = NormalizeIdentityHost(uri.Host);
            int port = uri.Port > 0 ? uri.Port : 443;
            var query = ParseNekoBoxQuery(uri.Query);
            string? Get(string key) => query.TryGetValue(key, out string? item) ? item : null;
            bool Has(string key) => query.ContainsKey(key);
            string User() => Uri.UnescapeDataString(uri.UserInfo ?? "");
            string user = User();
            int colon = user.IndexOf(':');
            string username = colon >= 0 ? user[..colon] : user;
            int aid = 0;
            string encryption = "";
            if (scheme == "vless")
                encryption = Get("flow") is string flow && flow.EndsWith("-udp443", StringComparison.Ordinal)
                    ? flow[..^7] : Get("flow") ?? "";
            else if (scheme == "vmess")
                encryption = Get("encryption") ?? "auto";

            string parserType = Get("type") ?? "tcp";
            if (parserType == "h2" || Get("headerType") == "http") parserType = "http";
            string type = string.IsNullOrWhiteSpace(parserType) ? "tcp" : parserType.ToLowerInvariant();
            string security = Get("security") ?? "";
            if (string.IsNullOrWhiteSpace(security))
                security = scheme == "trojan" ? "tls" : "none";

            string sni = "", alpn = "", cert = "", pbk = "", sid = "", pqv = "", fp = "";
            bool allow = false;
            if (security is "tls" or "reality")
            {
                security = "tls";
                allow = Get("allowInsecure") is string insecure && (insecure == "1" || insecure == "true");
                sni = Get("sni") ?? "";
                if (string.IsNullOrWhiteSpace(sni)) sni = Get("host") ?? "";
                alpn = Get("alpn") is string a && a != "none" ? a : "";
                cert = Get("cert") ?? "";
                pbk = Get("pbk") ?? "";
                sid = Get("sid") ?? "";
                pqv = Get("pqv") ?? "";
                fp = NormalizeNekoBoxFingerprint(Get("fp"));
                if (!string.IsNullOrWhiteSpace(pbk)) security = "reality";
            }
            if (scheme == "trojan" && Get("peer") is string peer && peer.Length > 0)
                sni = peer;

            string[] segments = uri.AbsolutePath.Split('/')
                .Skip(1).Select(Uri.UnescapeDataString).ToArray();
            string path = segments.Length > 1 || (segments.Length > 0 && segments[0].Length > 0)
                ? string.Join("/", segments) : "";
            string streamHost = "";
            string streamPath = path;
            switch (parserType)
            {
                case "http":
                case "ws":
                case "httpupgrade":
                case "xhttp":
                    streamHost = Get("host") ?? "";
                    streamPath = Get("path") ?? path;
                    break;
                case "grpc":
                    streamPath = Get("serviceName") ?? path;
                    break;
                case "kcp":
                    // The URL path is the KCP seed; query path is not a KCP setting.
                    break;
            }

            int wsEarlyData = 0;
            string wsEarlyDataHeader = "";
            if (parserType == "ws" && Get("ed") is string ed)
            {
                wsEarlyData = NekoInt(ed, 0);
                wsEarlyDataHeader = Get("eh") ?? "";
            }

            string kcpSeed = parserType == "kcp" ? (Get("seed") ?? "") : "";
            string kcpHeader = parserType == "kcp" && Get("headerType") is string kh && kh.Length > 0
                ? kh : "none";
            int kcpMtu = parserType == "kcp" ? NekoInt(Get("mtu")) : 0;
            int kcpTti = parserType == "kcp" ? NekoInt(Get("tti")) : 0;
            int kcpCwnd = parserType == "kcp" ? NekoInt(Get("cwnd")) : 0;

            string xhttpMode = "auto", xhttpExtra = "";
            if (parserType == "xhttp")
            {
                xhttpMode = Get("mode") is string mode && mode.Length > 0 ? mode : "auto";
                xhttpExtra = CanonicalizeNekoBoxJsonExtra(Get("extra") ?? "");
            }

            string vlessEncryption = scheme == "vless" && Get("encryption") is string ve && ve != "none" ? ve : "";
            int packetEncoding = scheme == "vless" ? 3 : 0;
            if (Get("packetEncoding") is string packet)
            {
                string normalized = packet.Trim().ToLowerInvariant();
                packetEncoding = normalized switch
                {
                    "packet" or "packetaddr" => 1,
                    "xudp" => 2,
                    "" or "none" or "0" or "false" or "off" or "disabled" => 0,
                    _ => scheme == "vless" ? 3 : 0
                };
            }
            else if (scheme == "vless" && Get("xudp") is string xudp)
            {
                packetEncoding = xudp.Trim().ToLowerInvariant() switch
                {
                    "1" or "true" or "on" or "yes" or "xudp" => 2,
                    "" or "0" or "false" or "off" or "no" or "none" or "disabled" => 0,
                    _ => 3
                };
            }

            if (scheme == "vmess")
            {
                aid = NekoInt(Get("aid"));
            }

            string credential = scheme == "trojan" ? username : username;
            return "nekobox-profile:" + scheme + ":" + JsonSerializer.Serialize(new object?[]
            {
                host, port, credential, aid, encryption, vlessEncryption, type,
                type is "http" or "ws" or "httpupgrade" or "xhttp" ? streamHost : "",
                type is "ws" or "http" or "httpupgrade" or "xhttp" or "grpc" ? streamPath : "",
                type == "ws" ? wsEarlyData : 0,
                type == "ws" ? wsEarlyDataHeader : "",
                security,
                security is "tls" or "reality" ? sni : "",
                security is "tls" or "reality" ? alpn : "",
                security is "tls" or "reality" ? cert : "",
                security is "tls" or "reality" && allow,
                security is "tls" or "reality" ? fp : "",
                security is "tls" or "reality" ? pbk : "",
                security is "tls" or "reality" ? sid : "",
                "",
                security is "tls" or "reality" ? pqv : "",
                packetEncoding,
                type == "kcp" ? kcpSeed : "",
                type == "kcp" ? kcpHeader : "",
                type == "kcp" ? kcpMtu : 0,
                type == "kcp" ? kcpTti : 0,
                type == "kcp" ? kcpCwnd : 0,
                type == "xhttp" ? xhttpMode : "",
                type == "xhttp" ? xhttpExtra : ""
            });
        }

        private static string CanonicalizeNekoBoxVmessJsonProfile(string link)
        {
            string token = link[(link.IndexOf("://", StringComparison.Ordinal) + 3)..].Split('#')[0];
            using var document = JsonDocument.Parse(StrictShareEncoding.GetString(DecodeIdentityBase64(token)));
            var root = document.RootElement;
            string GetString(string key, string fallback = "")
            {
                if (!root.TryGetProperty(key, out var value)) return fallback;
                return value.ValueKind switch
                {
                    JsonValueKind.String => value.GetString() ?? fallback,
                    JsonValueKind.Number => value.GetRawText(),
                    JsonValueKind.True => "true",
                    JsonValueKind.False => "false",
                    _ => fallback
                };
            }
            string host = NormalizeIdentityHost(GetString("add"));
            int port = NekoInt(GetString("port"), 443);
            string uuid = GetString("id");
            int aid = NekoInt(GetString("aid"));
            string encryption = GetString("scy", "auto");
            string parserType = GetString("net", "tcp");
            string headerType = GetString("type");
            if (parserType == "tcp" && headerType == "http") parserType = "http";
            string type = string.IsNullOrWhiteSpace(parserType) ? "tcp" : parserType.ToLowerInvariant();
            string security = GetString("tls") is "tls" or "reality" ? "tls" : "none";
            string sni = "", alpn = "", fp = "";
            if (security == "tls")
            {
                sni = GetString("sni");
                if (string.IsNullOrWhiteSpace(sni)) sni = GetString("host");
                alpn = GetString("alpn") is string a && a != "none" ? a : "";
                // parseV2RayN stores the supplied fingerprint verbatim; it does not call
                // normalizeUTLSFingerprint(), unlike the URI-style parseDuckSoft path.
                fp = GetString("fp");
            }

            string hostHeader = "", path = "", kcpSeed = "", kcpHeader = "none";
            if (parserType == "kcp")
            {
                kcpSeed = GetString("path");
                kcpHeader = string.IsNullOrWhiteSpace(headerType) ? "none" : headerType;
            }
            else if (parserType == "tcp" && headerType == "http")
            {
                hostHeader = GetString("host");
                path = GetString("path");
            }
            else if (parserType is "ws" or "http" or "httpupgrade" or "xhttp")
            {
                hostHeader = GetString("host");
                path = GetString("path");
            }
            return "nekobox-profile:vmess:" + JsonSerializer.Serialize(new object?[]
            {
                host, port, uuid, aid, encryption, "", type, hostHeader, path, 0, "",
                security, sni, alpn, "", false, fp, "", "", "", "",
                0, kcpSeed, kcpHeader, 0, 0, 0, "", ""
            });
        }

        private static string NormalizeNekoBoxShadowsocksMethod(string method)
        {
            string[] supported =
            {
                "none", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
                "2022-blake3-chacha20-poly1305", "aes-128-gcm", "aes-192-gcm",
                "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
                "aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "aes-128-cfb",
                "aes-192-cfb", "aes-256-cfb", "rc4-md5", "chacha20-ietf", "xchacha20"
            };
            return supported.Contains(method, StringComparer.Ordinal) ? method : "none";
        }

        private static int NekoInt(string? value, int fallback = 0) =>
            int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed)
                ? parsed : fallback;

        private static string NormalizeNekoBoxFingerprint(string? value)
        {
            string normalized = (value ?? "").Trim().ToLowerInvariant();
            return normalized.StartsWith("hello", StringComparison.Ordinal)
                ? normalized["hello".Length..]
                : normalized;
        }

        private static string CanonicalizeNekoBoxPinnedCertHash(string value)
        {
            string compact = value.Replace(":", "", StringComparison.Ordinal);
            if (compact.Length == 0) return "";
            if (compact.Length == 64)
            {
                byte[] bytes = new byte[32];
                for (int i = 0; i < bytes.Length; i++)
                {
                    if (!byte.TryParse(compact.AsSpan(i * 2, 2), NumberStyles.HexNumber,
                            CultureInfo.InvariantCulture, out bytes[i]))
                        throw new FormatException("Invalid Juicity certificate-chain SHA-256 pin.");
                }
                return Convert.ToBase64String(bytes).Replace('+', '-').Replace('/', '_');
            }
            return compact.Replace('/', '_').Replace('+', '-');
        }

        private static string DecodeQueryPreservingPlus(string value)
        {
            try { return Uri.UnescapeDataString(value.Replace("+", "%2B", StringComparison.Ordinal)); }
            catch { return value; }
        }

        private static Dictionary<string, List<string>> ParseNekoBoxQueryValues(string query)
        {
            var result = new Dictionary<string, List<string>>(StringComparer.Ordinal);
            if (string.IsNullOrEmpty(query)) return result;
            foreach (string pair in query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                int equals = pair.IndexOf('=');
                string rawKey = equals < 0 ? pair : pair[..equals];
                string rawValue = equals < 0 ? "" : pair[(equals + 1)..];
                string key = UnescapeQueryComponent(rawKey);
                string value = UnescapeQueryComponent(rawValue);
                if (!result.TryGetValue(key, out var values))
                    result.Add(key, values = new List<string>());
                values.Add(value);
            }
            return result;
        }

        private static Dictionary<string, string> ParseNekoBoxQuery(string query)
        {
            var result = new Dictionary<string, string>(StringComparer.Ordinal);
            if (string.IsNullOrEmpty(query)) return result;
            foreach (string pair in query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                int equals = pair.IndexOf('=');
                string rawKey = equals < 0 ? pair : pair[..equals];
                string rawValue = equals < 0 ? "" : pair[(equals + 1)..];
                string key = UnescapeQueryComponent(rawKey);
                string value = UnescapeQueryComponent(rawValue);
                // OkHttp HttpUrl.queryParameter() is exact-case and first-value-wins.
                result.TryAdd(key, value);
            }
            return result;
        }

        private static string CanonicalizeNekoBoxVlessProfileLink(string link)
        {
            try
            {
                var uri = new Uri(link, UriKind.Absolute);
                string host = NormalizeIdentityHost(uri.Host);
                if (host.Length == 0) return "vless-opaque:" + link;

                int port = uri.Port > 0 ? uri.Port : 443;
                string username = Uri.UnescapeDataString(uri.UserInfo ?? "");
                int usernamePasswordSeparator = username.IndexOf(':');
                if (usernamePasswordSeparator >= 0)
                    username = username[..usernamePasswordSeparator];

                // OkHttp HttpUrl.queryParameter() uses exact, case-sensitive names and
                // returns the first value when a key is repeated. Reproduce that instead
                // of FastNodes' general query parser (which is intentionally last-wins).
                var query = new Dictionary<string, string>(StringComparer.Ordinal);
                foreach (string part in uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
                {
                    int equals = part.IndexOf('=');
                    string rawKey = equals < 0 ? part : part[..equals];
                    string rawValue = equals < 0 ? "" : part[(equals + 1)..];
                    string key = UnescapeQueryComponent(rawKey);
                    string item = UnescapeQueryComponent(rawValue);
                    query.TryAdd(key, item);
                }

                string? Get(string key) => query.TryGetValue(key, out string? item) ? item : null;

                string parserType = Get("type") ?? "tcp";
                if (parserType == "h2" || Get("headerType") == "http")
                    parserType = "http";
                // NekoBox+ selects transport-specific query parsing before its bean
                // initializer lowercases the stored type. Preserve both stages:
                // type=WS is later stored as "ws", but its host/path/ed fields were not
                // imported by the case-sensitive "ws" branch.
                string type = string.IsNullOrWhiteSpace(parserType)
                    ? "tcp"
                    : parserType.ToLowerInvariant();

                // This mirrors StandardV2RayBean.parseDuckSoft() and
                // initializeDefaultValues() in NekoBox+: "reality" becomes TLS unless a
                // public key is present, in which case the stored security is REALITY.
                string security = Get("security") ?? "";
                if (string.IsNullOrWhiteSpace(security))
                    security = "none";

                string sni = "";
                string alpn = "";
                string certificate = "";
                string realityPublicKey = "";
                string realityShortId = "";
                string realityMldsa65Verify = "";
                bool allowInsecure = false;
                if (security is "tls" or "reality")
                {
                    allowInsecure = Get("allowInsecure") is string allowValue &&
                        (allowValue == "1" || allowValue == "true");
                    sni = Get("sni") ?? "";
                    if (string.IsNullOrWhiteSpace(sni))
                        sni = Get("host") ?? "";
                    string? alpnValue = Get("alpn");
                    if (alpnValue is not null && alpnValue != "none")
                        alpn = alpnValue;
                    certificate = Get("cert") ?? "";
                    realityPublicKey = Get("pbk") ?? "";
                    realityShortId = Get("sid") ?? "";
                    realityMldsa65Verify = Get("pqv") ?? "";
                    security = !string.IsNullOrWhiteSpace(realityPublicKey) ? "reality" : "tls";
                }

                // HttpUrl.pathSegments is decoded segment-by-segment and joined without
                // the URI's leading slash. A root-only "/" path leaves the bean default.
                string[] pathSegments = uri.AbsolutePath.Split('/')
                    .Skip(1)
                    .Select(Uri.UnescapeDataString)
                    .ToArray();
                string transportPath = pathSegments.Length > 1 ||
                    (pathSegments.Length > 0 && pathSegments[0].Length > 0)
                    ? string.Join("/", pathSegments)
                    : "";
                string transportHost = "";

                switch (parserType)
                {
                    case "http":
                    case "ws":
                    case "httpupgrade":
                    case "xhttp":
                        transportHost = Get("host") ?? "";
                        transportPath = Get("path") ?? transportPath;
                        break;
                    case "grpc":
                        transportPath = Get("serviceName") ?? transportPath;
                        break;
                }

                int wsMaxEarlyData = 0;
                string earlyDataHeaderName = "";
                if (parserType == "ws" && Get("ed") is string earlyData)
                {
                    if (!int.TryParse(earlyData, NumberStyles.Integer,
                            CultureInfo.InvariantCulture, out wsMaxEarlyData))
                        return "vless-invalid-ed:" + JsonSerializer.Serialize(new[] { link });
                    earlyDataHeaderName = Get("eh") ?? "";
                }

                string kcpSeed = "";
                string kcpHeaderType = "none";
                int kcpMtu = 0;
                int kcpTti = 0;
                int kcpCwndMultiplier = 0;
                int kcpMaxSendingWindow = 0;
                if (parserType == "kcp")
                {
                    kcpSeed = Get("seed") ?? "";
                    if (Get("headerType") is string headerType && !string.IsNullOrWhiteSpace(headerType))
                        kcpHeaderType = headerType;
                    if (!int.TryParse(Get("mtu"), NumberStyles.Integer, CultureInfo.InvariantCulture, out kcpMtu))
                        kcpMtu = 0;
                    if (!int.TryParse(Get("tti"), NumberStyles.Integer, CultureInfo.InvariantCulture, out kcpTti))
                        kcpTti = 0;
                    if (!int.TryParse(Get("cwnd"), NumberStyles.Integer, CultureInfo.InvariantCulture, out kcpCwndMultiplier))
                        kcpCwndMultiplier = 0;
                }

                string xhttpMode = "auto";
                string xhttpExtra = "";
                if (parserType == "xhttp")
                {
                    if (Get("mode") is string mode && !string.IsNullOrWhiteSpace(mode))
                        xhttpMode = mode;
                    string? extra = Get("extra");
                    if (!string.IsNullOrWhiteSpace(extra) &&
                        !extra.Equals("null", StringComparison.OrdinalIgnoreCase))
                        xhttpExtra = CanonicalizeNekoBoxJsonExtra(extra);
                }

                // VLESS flow and ML-KEM are separate bean fields in NekoBox+.
                string flow = Get("flow") ?? "";
                if (flow.EndsWith("-udp443", StringComparison.Ordinal))
                    flow = flow[..^7];
                string vlessEncryption = Get("encryption") is string encryption &&
                    encryption != "none" ? encryption : "";

                // Packet encoding has a three-state default: a missing/unknown value is
                // NOT_SPECIFIED, while explicit "none" maps to PACKET_ENCODING_NONE.
                int packetEncoding = 3;
                string? packetEncodingValue = Get("packetEncoding");
                if (packetEncodingValue is not null)
                {
                    string normalized = packetEncodingValue.Trim().ToLowerInvariant();
                    packetEncoding = normalized switch
                    {
                        "packet" or "packetaddr" => 1,
                        "xudp" => 2,
                        "" or "none" or "0" or "false" or "off" or "disabled" => 0,
                        _ => 3
                    };
                }
                else if (Get("xudp") is string xudpValue)
                {
                    string normalized = xudpValue.Trim().ToLowerInvariant();
                    packetEncoding = normalized switch
                    {
                        "1" or "true" or "on" or "yes" or "xudp" => 2,
                        "" or "0" or "false" or "off" or "no" or "none" or "disabled" => 0,
                        _ => 3
                    };
                }

                string fingerprint = Get("fp") is string fp
                    ? fp.Trim().ToLowerInvariant()
                    : "";
                if (fingerprint.StartsWith("hello", StringComparison.Ordinal))
                    fingerprint = fingerprint["hello".Length..];

                // These are the fields written by the current StandardV2RayBean serializer
                // for a VLESS import. Fixed bean defaults are included where useful; fields
                // for other transports are deliberately absent just as in its switch.
                var identity = new object?[]
                {
                    host, port, username,
                    flow, vlessEncryption, type,
                    type is "http" or "ws" or "httpupgrade" or "xhttp" ? transportHost : "",
                    type is "ws" or "http" or "httpupgrade" or "xhttp" or "grpc" ? transportPath : "",
                    type == "ws" ? wsMaxEarlyData : 0,
                    type == "ws" ? earlyDataHeaderName : "",
                    security, sni, alpn, certificate, allowInsecure,
                    fingerprint, realityPublicKey, realityShortId, realityMldsa65Verify,
                    packetEncoding,
                    type == "kcp" ? kcpSeed : "",
                    type == "kcp" ? kcpHeaderType : "",
                    type == "kcp" ? kcpMtu : 0,
                    type == "kcp" ? kcpTti : 0,
                    type == "kcp" ? kcpCwndMultiplier : 0,
                    type == "kcp" ? kcpMaxSendingWindow : 0,
                    type == "xhttp" ? xhttpMode : "",
                    type == "xhttp" ? xhttpExtra : ""
                };
                return "nekobox-vless:" + JsonSerializer.Serialize(identity);
            }
            catch
            {
                // Be conservative for malformed links. Do not silently coalesce them
                // with a valid profile whose parsed bean cannot be reconstructed.
                return "vless-opaque:" + link;
            }
        }

        private static string CanonicalizeNekoBoxJsonExtra(string value)
        {
            try
            {
                using var document = JsonDocument.Parse(value);
                using var stream = new MemoryStream();
                using (var writer = new Utf8JsonWriter(stream))
                    WriteCanonicalIdentityJson(document.RootElement, writer);
                return Encoding.UTF8.GetString(stream.ToArray());
            }
            catch
            {
                // NekoBox+ keeps unparseable XHTTP extra text opaque.
                return value;
            }
        }

        internal static string CanonicalizeWireguardUnknownOptions(string link)
        {
            // Read the raw query directly instead of Uri.Query. System.Uri may
            // normalize or reject custom-scheme authorities differently across
            // runtimes; dedup must not silently lose unknown future options.
            int fragment = link.IndexOf('#');
            string value = fragment >= 0 ? link[..fragment] : link;
            int separator = value.IndexOf("://", StringComparison.Ordinal);
            if (separator < 0) return "";
            int queryStart = value.IndexOf('?', separator + 3);
            if (queryStart < 0 || queryStart == value.Length - 1) return "";
            string rawQuery = value[(queryStart + 1)..];

            var modeled = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                "privatekey", "private_key", "pk", "publickey", "server_publickey",
                "ip", "address", "allowed_ip", "dns", "allowedips", "allowed_ips",
                "mtu", "psk", "presharedkey", "reserved", "keepalive",
                "persistentkeepalive", "persistent-keepalive",
                // These stream/TLS decorations are ignored by the WireGuard parser.
                "type", "network", "security", "sni", "path", "sid", "flow",
                "fp", "alpn", "host"
            };
            var pairs = new List<(string Key, string Value)>();
            foreach (string part in rawQuery.Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                int equals = part.IndexOf('=');
                string rawKey = equals < 0 ? part : part[..equals];
                string rawValue = equals < 0 ? "" : part[(equals + 1)..];
                string key = UnescapeQueryComponent(rawKey).ToLowerInvariant();
                if (modeled.Contains(key) || IsNonIdentityQueryParameter(key)) continue;
                string item = UnescapeQueryComponent(rawValue);
                pairs.Add((key, item));
            }

            return string.Join("&", pairs
                .OrderBy(x => x.Key, StringComparer.Ordinal)
                .ThenBy(x => x.Value, StringComparer.Ordinal)
                .Select(x => Uri.EscapeDataString(x.Key) + "=" + Uri.EscapeDataString(x.Value)));
        }

        private static bool IsNonIdentityQueryParameter(string key)
            => key is "name" or "remark" or "remarks" or
                "tag" or "comment" or "description" or "label";

        private static bool IsWireguardLocalQueryParameter(string key)
            => key is "ip" or "address" or "allowed_ip" or "dns" or "mtu" or
                "keepalive" or "persistentkeepalive" or "persistent-keepalive";

        private static bool IsDefaultConnectionParameter(string scheme, string key, string value)
        {
            string normalized = value.Trim();
            if ((key is "type" or "network") &&
                normalized.Equals("tcp", StringComparison.OrdinalIgnoreCase))
                return true;
            if (key == "security" &&
                (normalized.Length == 0 ||
                 normalized.Equals("none", StringComparison.OrdinalIgnoreCase) ||
                 normalized.Equals("false", StringComparison.OrdinalIgnoreCase) ||
                 normalized == "0"))
                return true;
            if (scheme == "vless" && key == "encryption" &&
                normalized.Equals("none", StringComparison.OrdinalIgnoreCase))
                return true;
            if ((key is "allowinsecure" or "insecure") &&
                (normalized.Length == 0 ||
                 normalized.Equals("false", StringComparison.OrdinalIgnoreCase) ||
                 normalized == "0"))
                return true;
            return false;
        }

        private static byte[] DecodeIdentityBase64(string value)
        {
            string token = value.Trim().Replace('-', '+').Replace('_', '/');
            token += new string('=', (4 - token.Length % 4) % 4);
            return Convert.FromBase64String(token);
        }

        private static string EncodeIdentityBase64(byte[] value)
            => Convert.ToBase64String(value).TrimEnd('=').Replace('+', '-').Replace('/', '_');

        private static void WriteCanonicalIdentityJson(JsonElement element, Utf8JsonWriter writer, bool omitVmessRemark = false)
        {
            switch (element.ValueKind)
            {
                case JsonValueKind.Object:
                    writer.WriteStartObject();
                    foreach (var property in element.EnumerateObject()
                        .Where(x => !(omitVmessRemark && IsNonIdentityVmessJsonProperty(x.Name)))
                        .OrderBy(x => x.Name, StringComparer.OrdinalIgnoreCase)
                        .ThenBy(x => x.Name, StringComparer.Ordinal))
                    {
                        writer.WritePropertyName(property.Name);
                        WriteCanonicalIdentityJson(property.Value, writer);
                    }
                    writer.WriteEndObject();
                    break;
                case JsonValueKind.Array:
                    writer.WriteStartArray();
                    foreach (var item in element.EnumerateArray()) WriteCanonicalIdentityJson(item, writer);
                    writer.WriteEndArray();
                    break;
                default:
                    element.WriteTo(writer);
                    break;
            }
        }

        private static bool IsNonIdentityVmessJsonProperty(string name)
        {
            string key = name.ToLowerInvariant();
            return key is "ps" or "remark" or "remarks" or "name" or
                "add" or "port";
        }

        private static bool IsIdnaHostnameCandidate(string value)
        {
            foreach (Rune rune in value.EnumerateRunes())
            {
                // IDNA also recognizes these Unicode full-stop separators.
                if (rune.Value is 0x2E or 0x2D or 0x3002 or 0xFF0E or 0xFF61)
                    continue;

                UnicodeCategory category = Rune.GetUnicodeCategory(rune);
                if (category is
                    UnicodeCategory.UppercaseLetter or
                    UnicodeCategory.LowercaseLetter or
                    UnicodeCategory.TitlecaseLetter or
                    UnicodeCategory.ModifierLetter or
                    UnicodeCategory.OtherLetter or
                    UnicodeCategory.NonSpacingMark or
                    UnicodeCategory.SpacingCombiningMark or
                    UnicodeCategory.EnclosingMark or
                    UnicodeCategory.DecimalDigitNumber or
                    UnicodeCategory.LetterNumber or
                    UnicodeCategory.OtherNumber)
                    continue;

                // Symbols, controls, replacement characters, whitespace and
                // arbitrary punctuation are not DNS hostname input. Keep these
                // values opaque; they may be intentional proxy Host headers.
                return false;
            }

            return true;
        }

        internal static string NormalizeIdentityHost(string? host)
        {
            if (string.IsNullOrWhiteSpace(host)) return "";
            string value = host.Trim().Trim('[', ']');
            if (IPAddress.TryParse(value, out var address))
            {
                if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
                return address.ToString().ToLowerInvariant();
            }

            value = value.TrimEnd('.');
            if (value.Length == 0) return "";
            if (!IsIdnaHostnameCandidate(value)) return value.ToLowerInvariant();
            try { return new IdnMapping().GetAscii(value).ToLowerInvariant(); }
            catch { return value.ToLowerInvariant(); }
        }

        internal static bool IsSecurityTlsEnabled(string? security)
        {
            string value = (security ?? "").Trim();
            return value.Length > 0 &&
                !value.Equals("none", StringComparison.OrdinalIgnoreCase) &&
                !value.Equals("false", StringComparison.OrdinalIgnoreCase) &&
                !value.Equals("0", StringComparison.OrdinalIgnoreCase);
        }

        // Resolve the TLS server name used for a handshake/outbound. This is protocol
        // configuration and therefore part of the profile key, but not the coarse
        // endpoint host+port identity. An explicit
        // server name wins; only known TLS protocols receive an implicit host fallback.
        internal static string ResolveEffectiveSni(
            string? protocol, string? endpointHost, string? security, string? explicitSni)
        {
            string explicitValue = (explicitSni ?? "").Trim();
            if (explicitValue.Length > 0)
                return NormalizeIdentityHost(explicitValue);

            string scheme = NormalizeProto(protocol ?? "");
            bool implicitTls =
                ((scheme is "vless" or "vmess") && IsSecurityTlsEnabled(security)) ||
                scheme is "trojan" or "hysteria" or "hysteria2" or "tuic" or
                    "juicity" or "anytls" or "naive";

            return implicitTls ? NormalizeIdentityHost(endpointHost) : "";
        }

        internal static string NormalizeProto(string proto)
        {
            if (string.IsNullOrEmpty(proto)) return "unknown";
            proto = proto.ToLowerInvariant();
            if (proto == "hy2") return "hysteria2"; // alias only — do NOT merge plain "hysteria" (v1), a different incompatible protocol
            if (proto == "shadowsocks") return "ss";
            if (proto == "wg") return "wireguard";
            if (proto == "mierus") return "mieru";
            return proto;
        }

        private static Dictionary<string, string> ParseNekoBoxVlessQuery(string query)
        {
            var result = new Dictionary<string, string>(StringComparer.Ordinal);
            if (string.IsNullOrEmpty(query)) return result;
            foreach (string pair in query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                int equals = pair.IndexOf('=');
                string rawKey = equals < 0 ? pair : pair[..equals];
                string rawValue = equals < 0 ? "" : pair[(equals + 1)..];
                string key = UnescapeQueryComponent(rawKey);
                string value = UnescapeQueryComponent(rawValue);
                // NekoBox+ uses OkHttp HttpUrl.queryParameter(): exact key matching,
                // first value wins, and an absent '=' still represents an empty value.
                result.TryAdd(key, value);
            }
            return result;
        }

        private static Dictionary<string, string> ParseQuery(string query)
        {
            var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (string.IsNullOrEmpty(query)) return result;
            foreach (var pair in query.TrimStart('?').Split('&'))
            {
                var kv = pair.Split('=', 2);
                if (kv.Length == 2)
                    result[UnescapeQueryComponent(kv[0])] = UnescapeQueryComponent(kv[1]);
            }
            return result;
        }
    }
}
