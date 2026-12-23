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
using System.Reflection;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using MaxMind.GeoIP2;
using ProxyCollector.Configuration;
using ProxyCollector.Services;
using YamlDotNet.Serialization;

namespace ProxyCollector.Collector
{
    public partial class ProxyCollector
    {
        private static string ProductVersion =>
            typeof(ProxyCollector).Assembly
                .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
                ?? throw new InvalidOperationException("FastNodes release version metadata is missing.");

        private static readonly SourceFetchBudget FetchMemoryBudget = new(
            sourceBudgetBytes: 1280L * 1024 * 1024,
            providerBudgetBytes: 256L * 1024 * 1024);

        private readonly HttpClient _http = new(new SocketsHttpHandler
        {
            // Some non-GitHub sources always serve gzip regardless of Accept-Encoding;
            // without this the body arrives as raw gzip bytes containing no "://" —
            // the source yields zero nodes, silently.
            AutomaticDecompression = DecompressionMethods.All,
            // Source lists and nested proxy-provider URLs are data from public feeds.
            // Disable ambient proxies so the callback sees the destination itself, and
            // validate every resolved address at connection time (including redirects).
            UseProxy = false,
            ConnectCallback = ConnectToPublicAddressAsync
        })
        {
            Timeout = TimeSpan.FromSeconds(40),
            DefaultRequestHeaders = { { "User-Agent", $"FastNodes/{ProductVersion} (+https://github.com/rtwo2/FastNodes)" } }
        };
        private static async ValueTask<Stream> ConnectToPublicAddressAsync(
            SocketsHttpConnectionContext context, CancellationToken cancellationToken)
        {
            var endpoint = context.DnsEndPoint;
            IPAddress[] addresses = IPAddress.TryParse(endpoint.Host, out var literal)
                ? new[] { literal }
                : await Dns.GetHostAddressesAsync(endpoint.Host, cancellationToken);

            if (addresses.Length == 0)
                throw new HttpRequestException($"Destination host has no addresses: {endpoint.Host}");

            // Reject mixed answers rather than silently selecting only the public one.
            // The connector races the already-vetted A/AAAA set, so it never resolves the
            // hostname again between the security check and the socket connection.
            var unsafeAddress = addresses.FirstOrDefault(IsPrivateOrReservedIp);
            if (unsafeAddress is not null)
                throw new HttpRequestException(
                    $"Blocked non-public HTTP destination {endpoint.Host} → {unsafeAddress}");

            var socket = await HappyEyeballsConnector.ConnectAsync(
                addresses, endpoint.Port, cancellationToken);
            return new NetworkStream(socket, ownsSocket: true);
        }

        private readonly Lazy<IPToCountryResolver> _resolverLazy = new(() => new IPToCountryResolver());
        private IPToCountryResolver Resolver => _resolverLazy.Value;

        // Explicit protocol whitelist — expanded to cover more real-world proxy schemes,
        // not just the original short list. A completely open "accept any scheme" approach
        // was tried and reverted: it let junk/non-proxy scheme fragments through as if they
        // were real protocols, which isn't worth the marginal coverage gain.
        private static readonly HashSet<string> ValidProtocols = new(StringComparer.OrdinalIgnoreCase)
        {
            "vmess", "vless", "trojan", "ss", "shadowsocks", "ssr",
            "hysteria", "hysteria2", "hy2", "tuic",
            "naive", "anytls", "brook", "snell", "juicity", "mieru", "mierus",
            "wireguard", "wg", "http", "https", "socks5", "socks4", "socks4a", "socks"
        };

        // One source of truth for scheme matching — previously the same alternation was
        // copy-pasted into three separate regex literals, so adding a protocol meant
        // editing four places (whitelist + 3 regexes) that could silently drift apart.
        // Sorted length-descending so a short scheme can't shadow a longer one that
        // starts with it. The lookbehind stops mid-word matches ("ss://" inside "wss://").
        private static readonly string SchemeAlternation =
            string.Join("|", ValidProtocols.OrderByDescending(s => s.Length));

        private static readonly Regex SchemeLineRegex = new(
            $@"(?<![a-zA-Z])({SchemeAlternation})://(?>\S+)(?!\s*@)",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private static readonly Regex SchemeHtmlRegex = new(
            $@"(?<![a-zA-Z])({SchemeAlternation})://(?>[^\s""'<>]+)(?!\s*@)",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        // ====================== HOST FILTER (EXACT/SUFFIX ONLY) ======================
        // The Cloudflare/WARP exclusion is applied as a separate, explicit pipeline stage
        // after DNS is warmed and again at the final-output boundary. Keep this comment
        // limited to the unrelated generic host checks below so the two policies cannot
        // accidentally be confused or silently drift apart.
        private static readonly HashSet<string> CdnIpExact = new()
        {
            "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4",
        };

        private static readonly HashSet<string> SuspiciousHostSuffixes = new(StringComparer.OrdinalIgnoreCase)
        {
            "ngrok.io", "ngrok-free.app", "loca.lt", "serveo.net",
        };

        // Placeholder/template domains left in example configs — these are never real
        // servers, just tutorial/documentation filler that occasionally leaks into a
        // source verbatim.
        private static readonly HashSet<string> PlaceholderHosts = new(StringComparer.OrdinalIgnoreCase)
        {
            "example.com", "example.org", "example.net", "yourdomain.com", "your-domain.com",
            "yourserver.com", "your-server.com", "domain.com", "server.com", "test.com",
            "changeme.com", "host.com", "mydomain.com", "myserver.com", "placeholder.com",
        };

        // RFC 2606 — TLDs reserved specifically for documentation/testing, never delegated
        // for real use.
        private static readonly string[] ReservedTlds = { ".test", ".example", ".invalid", ".localhost" };

        // Placeholder credentials (UUID/password) left in example configs — all-zero or
        // all-same-char UUIDs, "xxxx"-style templates, and literal "change this" style
        // strings. Deliberately narrow: only matches obvious template values.
        private static readonly Regex PlaceholderCredentialPattern = new(
            @"^(0{8}-0{4}-0{4}-0{4}-0{12}$" +                    // all-zero UUID
            @"|[0-9a-fx]{8}-x{4}-x{4}-x{4}-x{12}$" +             // xxxx-style UUID template
            @"|([0-9a-f])\1{7}-\1{3}-\1{3}-\1{3}-\1{11}$" +      // all-same-char UUID (11111111-1111-...)
            @"|your[-_]?(uuid|password|pass|id|key|token)" +    // "your-uuid", "your_password", ...
            @"|change[-_]?(me|this)" +                           // "changeme", "change-this"
            @"|placeholder|password123|123456|00000000)",
            RegexOptions.IgnoreCase);

        // Protocols that cannot authenticate without a credential — a node without one
        // can never connect, no matter how healthy the server is. socks/socks4/socks5
        // are deliberately absent: public SOCKS proxies legitimately run credential-less.
        private static readonly HashSet<string> CredentialRequiredProtocols = new(StringComparer.OrdinalIgnoreCase)
        { "vless", "vmess", "trojan", "ss", "ssr", "hysteria", "hysteria2", "tuic",
          "naive", "anytls", "brook", "snell", "juicity", "mieru" };

        // Private/reserved IP ranges can never be reachable as a public proxy from outside
        // that network — these only ever show up as leftover example/template values.
        // Hardened: IPv4-mapped IPv6 (::ffff:10.0.0.1) previously slipped past every
        // check by parsing as IPv6; TEST-NETs (the IP equivalent of example.com),
        // 198.18.0.0/15, 192.0.0.0/24, the entire multicast/reserved block (224+), and
        // 2001:db8::/32 (documentation) are now covered too.
        internal static bool IsPrivateOrReservedIp(IPAddress ip)
        {
            var b = ip.GetAddressBytes();

            // Only the actual ::ffff:0:0/96 IPv4-mapped range should be mapped.
            // Checking bytes 10–11 alone misclassifies unrelated global IPv6 addresses
            // whose sixth hextet happens to be ffff.
            if (ip.IsIPv4MappedToIPv6)
                return IsPrivateOrReservedIp(ip.MapToIPv4());

            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                if (b[0] == 0 || b[0] == 10 || b[0] == 127) return true;                // 0/8, 10/8, 127/8
                if (b[0] == 172 && b[1] is >= 16 and <= 31) return true;                // 172.16.0.0/12
                if (b[0] == 192 && b[1] == 168) return true;                            // 192.168.0.0/16
                if (b[0] == 192 && b[1] == 88 && b[2] == 99) return true;                 // 192.88.99.0/24 deprecated 6to4 relay anycast
                if (b[0] == 169 && b[1] == 254) return true;                            // 169.254.0.0/16 link-local
                if (b[0] == 100 && b[1] is >= 64 and <= 127) return true;               // 100.64.0.0/10 CGNAT
                if (b[0] >= 224) return true;                                           // multicast + reserved + broadcast
                // 192.0.0.0/24 is non-global by default, except the explicitly
                // globally reachable PCP and TURN anycast assignments.
                if (b[0] == 192 && b[1] == 0 && b[2] == 0 && b[3] is not (9 or 10)) return true;
                if (b[0] == 192 && b[1] == 0 && b[2] == 2) return true;                // TEST-NET-1
                if (b[0] == 198 && (b[1] == 18 || b[1] == 19)) return true;             // 198.18.0.0/15 benchmark
                if (b[0] == 198 && b[1] == 51 && b[2] == 100) return true;              // TEST-NET-2
                if (b[0] == 203 && b[1] == 0 && b[2] == 113) return true;               // TEST-NET-3
                return false;
            }
            if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            {
                // ::/96 (except mapped IPv4, handled above) is unspecified, loopback,
                // or deprecated IPv4-compatible space, none of which is a public endpoint.
                if (b.Take(12).All(value => value == 0)) return true;
                if (b[0] == 0xFF) return true;                                          // ff00::/8 multicast
                if (IPAddress.IsLoopback(ip) || ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal) return true;
                if ((b[0] & 0xFE) == 0xFC) return true;                                 // fc00::/7 unique local

                // IANA marks 2001::/23 as non-globally-reachable by default unless a
                // more-specific assignment says otherwise. Reject the rest of that
                // parent block, but preserve the specific allocations whose registry
                // entries explicitly mark them globally reachable.
                if (IsWithinIpv6Prefix(b, IanaIetfProtocolAssignmentsNetwork, 23) &&
                    !GloballyReachableIetfProtocolAssignments.Any(range =>
                        IsWithinIpv6Prefix(b, range.Network, range.Prefix)))
                    return true;

                if (NonPublicIpv6Ranges.Any(range => IsWithinIpv6Prefix(b, range.Network, range.Prefix)))
                    return true;
            }
            return false;
        }

        // IANA IPv6 Special-Purpose Registry: 2001::/23 is an IETF protocol
        // assignment block whose default Globally Reachable value is False, unless
        // a more-specific registry entry overrides it.
        // https://www.iana.org/assignments/iana-ipv6-special-registry
        private static readonly byte[] IanaIetfProtocolAssignmentsNetwork =
            IPAddress.Parse("2001::").GetAddressBytes();

        // More-specific entries in 2001::/23 explicitly marked Globally Reachable=True.
        // Teredo (2001::/32) is deliberately not exempted: its registry value is N/A,
        // not True, so it does not meet the public-endpoint policy.
        private static readonly (byte[] Network, int Prefix)[] GloballyReachableIetfProtocolAssignments =
        {
            (IPAddress.Parse("2001:1::1").GetAddressBytes(), 128), // PCP anycast
            (IPAddress.Parse("2001:1::2").GetAddressBytes(), 128), // NAT traversal relay anycast
            (IPAddress.Parse("2001:1::3").GetAddressBytes(), 128), // DNS-SD registration anycast
            (IPAddress.Parse("2001:3::").GetAddressBytes(), 32),   // AMT
            (IPAddress.Parse("2001:4:112::").GetAddressBytes(), 48), // AS112-v6
            (IPAddress.Parse("2001:20::").GetAddressBytes(), 28),  // ORCHIDv2
            (IPAddress.Parse("2001:30::").GetAddressBytes(), 28)   // Drone Remote ID DETs
        };

        // Other IANA special-purpose IPv6 blocks that must not be treated as public proxy
        // endpoints. Keep this explicit list covered by regression tests when the registry
        // changes.
        private static readonly (byte[] Network, int Prefix)[] NonPublicIpv6Ranges =
        {
            (IPAddress.Parse("100::").GetAddressBytes(), 64),
            (IPAddress.Parse("100:0:0:1::").GetAddressBytes(), 64),
            (IPAddress.Parse("64:ff9b:1::").GetAddressBytes(), 48),
            (IPAddress.Parse("2001:2::").GetAddressBytes(), 48),
            (IPAddress.Parse("2001:10::").GetAddressBytes(), 28),
            (IPAddress.Parse("2001:db8::").GetAddressBytes(), 32),
            (IPAddress.Parse("2002::").GetAddressBytes(), 16), // 6to4 (Globally Reachable is N/A, not affirmative)
            (IPAddress.Parse("3fff::").GetAddressBytes(), 20),
            (IPAddress.Parse("5f00::").GetAddressBytes(), 16)
        };

        private static bool IsWithinIpv6Prefix(byte[] address, byte[] network, int prefix)
        {
            int fullBytes = prefix / 8;
            int remainingBits = prefix % 8;
            for (int i = 0; i < fullBytes; i++)
                if (address[i] != network[i]) return false;
            if (remainingBits == 0) return true;
            int mask = 0xFF << (8 - remainingBits);
            return (address[fullBytes] & mask) == (network[fullBytes] & mask);
        }

        // Official Cloudflare lists currently have more prefixes than these minimums.
        // Conservative thresholds detect obviously truncated/intercepted responses without
        // pinning exact list sizes, which may change as Cloudflare adds/removes prefixes.
        internal static bool HasPlausibleCloudflareRangeCounts(int ipv4Count, int ipv6Count)
            => ipv4Count >= 10 && ipv6Count >= 5;

        // DNS names can return several A/AAAA records. A host is unsafe if ANY
        // answer is private/reserved or on the loaded IPv4 blacklist; checking only the
        // representative address can let a mixed public/private DNS answer through.
        internal static bool HasUnsafeResolvedAddress(IEnumerable<IPAddress> addresses)
            => addresses.Any(ip => IsPrivateOrReservedIp(ip) || IsFireholBlacklisted(ip));

        internal static bool IsSafeDnsCanaryAnswer(IEnumerable<IPAddress> addresses)
        {
            var materialized = addresses.ToArray();
            return materialized.Length > 0 && !HasUnsafeResolvedAddress(materialized);
        }

        private static bool IsPlaceholderCredential(string credential)
        {
            if (string.IsNullOrEmpty(credential)) return false;
            string normalized = credential.Trim();
            try { normalized = Uri.UnescapeDataString(normalized); }
            catch { /* malformed escapes remain subject to the ordinary pattern check */ }
            return PlaceholderCredentialPattern.IsMatch(normalized);
        }

        internal static bool IsPlaceholderCredential(string protocol, string credential)
        {
            if (IsPlaceholderCredential(credential)) return true;

            // Several share-link formats store two fields in Credential. Checking only
            // the beginning misses placeholder passwords after the separator (for
            // example "aes-128-gcm:password123" or "uuid:123456").
            string proto = NormalizeProto(protocol);
            if (proto is not ("ss" or "ssr" or "tuic" or "juicity" or "naive" or "socks" or "socks4" or "socks5" or "mieru"))
                return false;

            int separator = credential.IndexOf(':');
            return separator >= 0 &&
                (IsPlaceholderCredential(credential[..separator]) ||
                 IsPlaceholderCredential(credential[(separator + 1)..]));
        }

        private static readonly Dictionary<string, string> Flags = new(StringComparer.OrdinalIgnoreCase)
        {
            {"AD","🇦🇩"},{"AE","🇦🇪"},{"AF","🇦🇫"},{"AG","🇦🇬"},{"AI","🇦🇮"},{"AL","🇦🇱"},{"AM","🇦🇲"},
            {"AO","🇦🇴"},{"AQ","🇦🇶"},{"AR","🇦🇷"},{"AS","🇦🇸"},{"AT","🇦🇹"},{"AU","🇦🇺"},{"AW","🇦🇼"},
            {"AX","🇦🇽"},{"AZ","🇦🇿"},{"BA","🇧🇦"},{"BB","🇧🇧"},{"BD","🇧🇩"},{"BE","🇧🇪"},{"BF","🇧🇫"},
            {"BG","🇧🇬"},{"BH","🇧🇭"},{"BI","🇧🇮"},{"BJ","🇧🇯"},{"BL","🇧🇱"},{"BM","🇧🇲"},{"BN","🇧🇳"},
            {"BO","🇧🇴"},{"BQ","🇧🇶"},{"BR","🇧🇷"},{"BS","🇧🇸"},{"BT","🇧🇹"},{"BV","🇧🇻"},{"BW","🇧🇼"},
            {"BY","🇧🇾"},{"BZ","🇧🇿"},{"CA","🇨🇦"},{"CC","🇨🇨"},{"CD","🇨🇩"},{"CF","🇨🇫"},{"CG","🇨🇬"},
            {"CH","🇨🇭"},{"CI","🇨🇮"},{"CK","🇨🇰"},{"CL","🇨🇱"},{"CM","🇨🇲"},{"CN","🇨🇳"},{"CO","🇨🇴"},
            {"CR","🇨🇷"},{"CU","🇨🇺"},{"CV","🇨🇻"},{"CW","🇨🇼"},{"CX","🇨🇽"},{"CY","🇨🇾"},{"CZ","🇨🇿"},
            {"DE","🇩🇪"},{"DJ","🇩🇯"},{"DK","🇩🇰"},{"DM","🇩🇲"},{"DO","🇩🇴"},{"DZ","🇩🇿"},{"EC","🇪🇨"},
            {"EE","🇪🇪"},{"EG","🇪🇬"},{"EH","🇪🇭"},{"ER","🇪🇷"},{"ES","🇪🇸"},{"ET","🇪🇹"},{"FI","🇫🇮"},
            {"FJ","🇫🇯"},{"FK","🇫🇰"},{"FM","🇫🇲"},{"FO","🇫🇴"},{"FR","🇫🇷"},{"GA","🇬🇦"},{"GB","🇬🇧"},
            {"GD","🇬🇩"},{"GE","🇬🇪"},{"GF","🇬🇫"},{"GG","🇬🇬"},{"GH","🇬🇭"},{"GI","🇬🇮"},{"GL","🇬🇱"},
            {"GM","🇬🇲"},{"GN","🇬🇳"},{"GP","🇬🇵"},{"GQ","🇬🇶"},{"GR","🇬🇷"},{"GS","🇬🇸"},{"GT","🇬🇹"},
            {"GU","🇬🇺"},{"GW","🇬🇼"},{"GY","🇬🇾"},{"HK","🇭🇰"},{"HM","🇭🇲"},{"HN","🇭🇳"},{"HR","🇭🇷"},
            {"HT","🇭🇹"},{"HU","🇭🇺"},{"ID","🇮🇩"},{"IE","🇮🇪"},{"IL","🇮🇱"},{"IM","🇮🇲"},{"IN","🇮🇳"},
            {"IO","🇮🇴"},{"IQ","🇮🇶"},{"IR","🇮🇷"},{"IS","🇮🇸"},{"IT","🇮🇹"},{"JE","🇯🇪"},{"JM","🇯🇲"},
            {"JO","🇯🇴"},{"JP","🇯🇵"},{"KE","🇰🇪"},{"KG","🇰🇬"},{"KH","🇰🇭"},{"KI","🇰🇮"},{"KM","🇰🇲"},
            {"KN","🇰🇳"},{"KP","🇰🇵"},{"KR","🇰🇷"},{"KW","🇰🇼"},{"KY","🇰🇾"},{"KZ","🇰🇿"},{"LA","🇱🇦"},
            {"LB","🇱🇧"},{"LC","🇱🇨"},{"LI","🇱🇮"},{"LK","🇱🇰"},{"LR","🇱🇷"},{"LS","🇱🇸"},{"LT","🇱🇹"},
            {"LU","🇱🇺"},{"LV","🇱🇻"},{"LY","🇱🇾"},{"MA","🇲🇦"},{"MC","🇲🇨"},{"MD","🇲🇩"},{"ME","🇲🇪"},
            {"MF","🇲🇫"},{"MG","🇲🇬"},{"MH","🇲🇭"},{"MK","🇲🇰"},{"ML","🇲🇱"},{"MM","🇲🇲"},{"MN","🇲🇳"},
            {"MO","🇲🇴"},{"MP","🇲🇵"},{"MQ","🇲🇶"},{"MR","🇲🇷"},{"MS","🇲🇸"},{"MT","🇲🇹"},{"MU","🇲🇺"},
            {"MV","🇲🇻"},{"MW","🇲🇼"},{"MX","🇲🇽"},{"MY","🇲🇾"},{"MZ","🇲🇿"},{"NA","🇳🇦"},{"NC","🇳🇨"},
            {"NE","🇳🇪"},{"NF","🇳🇫"},{"NG","🇳🇬"},{"NI","🇳🇮"},{"NL","🇳🇱"},{"NO","🇳🇴"},{"NP","🇳🇵"},
            {"NR","🇳🇷"},{"NU","🇳🇺"},{"NZ","🇳🇿"},{"OM","🇴🇲"},{"PA","🇵🇦"},{"PE","🇵🇪"},{"PF","🇵🇫"},
            {"PG","🇵🇬"},{"PH","🇵🇭"},{"PK","🇵🇰"},{"PL","🇵🇱"},{"PM","🇵🇲"},{"PN","🇵🇳"},{"PR","🇵🇷"},
            {"PS","🇵🇸"},{"PT","🇵🇹"},{"PW","🇵🇼"},{"PY","🇵🇾"},{"QA","🇶🇦"},{"RE","🇷🇪"},{"RO","🇷🇴"},
            {"RS","🇷🇸"},{"RU","🇷🇺"},{"RW","🇷🇼"},{"SA","🇸🇦"},{"SB","🇸🇧"},{"SC","🇸🇨"},{"SD","🇸🇩"},
            {"SE","🇸🇪"},{"SG","🇸🇬"},{"SH","🇸🇭"},{"SI","🇸🇮"},{"SJ","🇸🇯"},{"SK","🇸🇰"},{"SL","🇸🇱"},
            {"SM","🇸🇲"},{"SN","🇸🇳"},{"SO","🇸🇴"},{"SR","🇸🇷"},{"SS","🇸🇸"},{"ST","🇸🇹"},{"SV","🇸🇻"},
            {"SX","🇸🇽"},{"SY","🇸🇾"},{"SZ","🇸🇿"},{"TC","🇹🇨"},{"TD","🇹🇩"},{"TF","🇹🇫"},{"TG","🇹🇬"},
            {"TH","🇹🇭"},{"TJ","🇹🇯"},{"TK","🇹🇰"},{"TL","🇹🇱"},{"TM","🇹🇲"},{"TN","🇹🇳"},{"TO","🇹🇴"},
            {"TR","🇹🇷"},{"TT","🇹🇹"},{"TV","🇹🇻"},{"TW","🇹🇼"},{"TZ","🇹🇿"},{"UA","🇺🇦"},{"UG","🇺🇬"},
			{"US","🇺🇸"},{"UY","🇺🇾"},{"UZ","🇺🇿"},{"VA","🇻🇦"},{"VC","🇻🇨"},{"VE","🇻🇪"},
            {"VG","🇻🇬"},{"VI","🇻🇮"},{"VN","🇻🇳"},{"VU","🇻🇺"},{"WF","🇼🇫"},{"WS","🇼🇸"},{"YE","🇾🇪"},
            {"YT","🇾🇹"},{"ZA","🇿🇦"},{"ZM","🇿🇲"},{"ZW","🇿🇼"},{"XK","🇽🇰"},
            {"EU","🇪🇺"},{"UM","🇺🇲"}
        };

        private static readonly Dictionary<string, string> CountryToContinent = new(StringComparer.OrdinalIgnoreCase)
        {
            // Territories with a flag but no obvious continent from the code alone —
            // added so a node here isn't silently excluded from every continents/ file.
            {"AQ","Antarctica"},{"AS","Oceania"},{"AX","Europe"},{"BQ","NorthAmerica"},
            {"BV","Antarctica"},{"CC","Asia"},{"CX","Asia"},{"FO","Europe"},{"GS","Antarctica"},
            {"HM","Antarctica"},{"IO","Asia"},{"PN","Oceania"},{"SH","Africa"},{"SJ","Europe"},
            {"SX","NorthAmerica"},{"TF","Antarctica"},{"UM","Oceania"},
            {"EU","Europe"},
            {"AD","Europe"},{"AL","Europe"},{"AM","Europe"},{"AT","Europe"},{"AZ","Europe"},
            {"BA","Europe"},{"BE","Europe"},{"BG","Europe"},{"BY","Europe"},{"CH","Europe"},
            {"CY","Europe"},{"CZ","Europe"},{"DE","Europe"},{"DK","Europe"},{"EE","Europe"},
            {"ES","Europe"},{"FI","Europe"},{"FR","Europe"},{"GB","Europe"},{"GE","Europe"},
            {"GG","Europe"},{"GI","Europe"},{"GR","Europe"},{"HR","Europe"},{"HU","Europe"},
            {"IE","Europe"},{"IM","Europe"},{"IS","Europe"},{"IT","Europe"},{"JE","Europe"},
            {"LI","Europe"},{"LT","Europe"},{"LU","Europe"},{"LV","Europe"},{"MC","Europe"},
            {"MD","Europe"},{"ME","Europe"},{"MK","Europe"},{"MT","Europe"},{"NL","Europe"},
            {"NO","Europe"},{"PL","Europe"},{"PT","Europe"},{"RO","Europe"},{"RS","Europe"},
            {"RU","Europe"},{"SE","Europe"},{"SI","Europe"},{"SK","Europe"},{"SM","Europe"},
            {"TR","Europe"},{"UA","Europe"},{"VA","Europe"},{"XK","Europe"},
            {"AE","Asia"},{"AF","Asia"},{"BD","Asia"},{"BH","Asia"},{"BN","Asia"},
            {"BT","Asia"},{"CN","Asia"},{"HK","Asia"},{"ID","Asia"},{"IL","Asia"},
            {"IN","Asia"},{"IQ","Asia"},{"IR","Asia"},{"JO","Asia"},{"JP","Asia"},
            {"KG","Asia"},{"KH","Asia"},{"KP","Asia"},{"KR","Asia"},{"KW","Asia"},
            {"KZ","Asia"},{"LA","Asia"},{"LB","Asia"},{"LK","Asia"},{"MM","Asia"},
            {"MN","Asia"},{"MO","Asia"},{"MV","Asia"},{"MY","Asia"},{"NP","Asia"},
            {"OM","Asia"},{"PH","Asia"},{"PK","Asia"},{"PS","Asia"},{"QA","Asia"},
            {"SA","Asia"},{"SG","Asia"},{"SY","Asia"},{"TH","Asia"},{"TJ","Asia"},
            {"TL","Asia"},{"TM","Asia"},{"TW","Asia"},{"UZ","Asia"},{"VN","Asia"},{"YE","Asia"},
            {"AG","NorthAmerica"},{"AI","NorthAmerica"},{"AW","NorthAmerica"},{"BB","NorthAmerica"},
            {"BL","NorthAmerica"},{"BM","NorthAmerica"},{"BS","NorthAmerica"},{"BZ","NorthAmerica"},
            {"CA","NorthAmerica"},{"CR","NorthAmerica"},{"CU","NorthAmerica"},{"CW","NorthAmerica"},
            {"DM","NorthAmerica"},{"DO","NorthAmerica"},{"GD","NorthAmerica"},{"GL","NorthAmerica"},
            {"GP","NorthAmerica"},{"GT","NorthAmerica"},{"HN","NorthAmerica"},{"HT","NorthAmerica"},
            {"JM","NorthAmerica"},{"KN","NorthAmerica"},{"KY","NorthAmerica"},{"LC","NorthAmerica"},
            {"MF","NorthAmerica"},{"MQ","NorthAmerica"},{"MS","NorthAmerica"},{"MX","NorthAmerica"},
            {"NI","NorthAmerica"},{"PA","NorthAmerica"},{"PM","NorthAmerica"},{"PR","NorthAmerica"},
            {"SV","NorthAmerica"},{"TC","NorthAmerica"},{"TT","NorthAmerica"},{"US","NorthAmerica"},
            {"VC","NorthAmerica"},{"VG","NorthAmerica"},{"VI","NorthAmerica"},
            {"AR","SouthAmerica"},{"BO","SouthAmerica"},{"BR","SouthAmerica"},{"CL","SouthAmerica"},
            {"CO","SouthAmerica"},{"EC","SouthAmerica"},{"FK","SouthAmerica"},{"GF","SouthAmerica"},
            {"GY","SouthAmerica"},{"PE","SouthAmerica"},{"PY","SouthAmerica"},{"SR","SouthAmerica"},
            {"UY","SouthAmerica"},{"VE","SouthAmerica"},
            {"AO","Africa"},{"BF","Africa"},{"BI","Africa"},{"BJ","Africa"},{"BW","Africa"},
            {"CD","Africa"},{"CF","Africa"},{"CG","Africa"},{"CI","Africa"},{"CM","Africa"},
            {"CV","Africa"},{"DJ","Africa"},{"DZ","Africa"},{"EG","Africa"},{"EH","Africa"},
            {"ER","Africa"},{"ET","Africa"},{"GA","Africa"},{"GH","Africa"},{"GM","Africa"},
            {"GN","Africa"},{"GQ","Africa"},{"GW","Africa"},{"KE","Africa"},{"KM","Africa"},
            {"LR","Africa"},{"LS","Africa"},{"LY","Africa"},{"MA","Africa"},{"MG","Africa"},
            {"ML","Africa"},{"MR","Africa"},{"MU","Africa"},{"MW","Africa"},{"MZ","Africa"},
            {"NA","Africa"},{"NE","Africa"},{"NG","Africa"},{"RE","Africa"},{"RW","Africa"},
            {"SC","Africa"},{"SD","Africa"},{"SL","Africa"},{"SN","Africa"},{"SO","Africa"},
            {"SS","Africa"},{"ST","Africa"},{"SZ","Africa"},{"TD","Africa"},{"TG","Africa"},
            {"TN","Africa"},{"TZ","Africa"},{"UG","Africa"},{"YT","Africa"},{"ZA","Africa"},
            {"ZM","Africa"},{"ZW","Africa"},
            {"AU","Oceania"},{"CK","Oceania"},{"FJ","Oceania"},{"FM","Oceania"},{"GU","Oceania"},
            {"KI","Oceania"},{"MH","Oceania"},{"MP","Oceania"},{"NC","Oceania"},{"NF","Oceania"},
            {"NR","Oceania"},{"NU","Oceania"},{"NZ","Oceania"},{"PF","Oceania"},{"PG","Oceania"},
            {"PW","Oceania"},{"SB","Oceania"},{"TK","Oceania"},{"TO","Oceania"},{"TV","Oceania"},
            {"VU","Oceania"},{"WF","Oceania"},{"WS","Oceania"},
        };

        // RESTORED: proximity feeds the composite SCORE and probe-budget priority
        // (which nodes get Xray/TLS attention first) — NOT the output file ordering,
        // which stays alphabetical by Host. Without it, US/CF nodes dominate every
        // Azure-vantage signal and flood top.txt.
        private static readonly HashSet<string> NearIranCodes = new(StringComparer.OrdinalIgnoreCase)
        {
            "TR", "IQ", "AE", "AM", "AZ", "TM", "AF", "PK", "QA", "KW", "BH", "OM", "SA", "GE", "KZ"
        };

        // EMPIRICAL region ladder (user feedback): Europe performs best,
        // IR+neighbors next, US/CA partially, Asia & CF-fronted rarely. Feeds the
        // composite score AND probe-budget priority. Output order stays alphabetical.
        // Tier 2 deliberately skipped to widen the Europe↔NorthAmerica gap.
        // Geography is a ranking prior only, never a hard eligibility gate for the
        // international top/verified outputs. Keep these helpers for modest scoring
        // and probe ordering, not exclusion.
        private static int ProximityTier(string cc)
        {
            if (string.IsNullOrEmpty(cc) || cc == "XX") return 9;
            if (cc.Equals("IR", StringComparison.OrdinalIgnoreCase) || NearIranCodes.Contains(cc)) return 1;

            if (CountryToContinent.TryGetValue(cc, out var cont))
            {
                return cont switch
                {
                    "Europe" => 0,        // empirical best performers
                    "NorthAmerica" => 3,  // US/CA: some work
                    "Africa" => 4,
                    "Asia" => 5,          // empirically weak from this vantage
                    "SouthAmerica" => 6,
                    "Oceania" => 7,
                    _ => 8
                };
            }
            return 8;
        }
		
        // Per-source yield accounting. Unique counts are first-winner endpoint-auth nodes;
        // corroborated counts are endpoint/source-group associations where this feed
        // added a genuinely distinct upstream group to an already selected node.
        // These are separate signals: a source can add no new winner but still corroborate.
        // ====================== LOGGING ======================
        private static void Log(string msg, ConsoleColor color = ConsoleColor.White)
        { Console.ForegroundColor = color; Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] {msg}"); Console.ResetColor(); }
        private static void LogSuccess(string msg) => Log("✅ " + msg, ConsoleColor.Green);
        private static void LogError(string msg)   => Log("❌ " + msg, ConsoleColor.Red);
        private static void LogInfo(string msg)    => Log("ℹ️  " + msg, ConsoleColor.Cyan);
        private static void LogWarning(string msg) => Log("⚠️  " + msg, ConsoleColor.Yellow);

        // GitHub Actions workflow commands — render each pipeline stage as a collapsible
        // section in the Actions log viewer (with a chevron to expand/collapse), instead of
        // one long flat wall of text. These are plain stdout lines GH's runner intercepts;
        // they're a no-op (just printed literally) anywhere else.
        private static void GroupStart(string title) => Console.WriteLine($"::group::{title}");
        private static void GroupEnd() => Console.WriteLine("::endgroup::");

        private static void Banner(string version)
        {
            const int w = 56;
            void Center(string s)
            {
                int pad = Math.Max(0, (w - s.Length) / 2);
                Console.WriteLine("\u2551" + new string(' ', pad) + s + new string(' ', w - s.Length - pad) + "\u2551");
            }
            Console.ForegroundColor = ConsoleColor.Magenta;
            Console.WriteLine("\u2554" + new string('\u2550', w) + "\u2557");
            Center($"🚀 FastNodes {version}");
            Center("The World's Smartest Free V2Ray Collector");
            Console.WriteLine("\u255A" + new string('\u2550', w) + "\u255D");
            Console.ResetColor();
        }

        private static void SummaryTable(List<FinalProxy> proxies, TimeSpan elapsed, int sourceCount, long extractedLineCount)
        {
            const int w = 56;
            void Row(string label, string value)
            {
                string line = $" {label,-28}{value,26} ";
                Console.WriteLine("\u2502" + line + "\u2502");
            }
            void Divider(char l, char mid, char r) => Console.WriteLine(l + new string(mid, w) + r);

            Console.WriteLine();
            Console.ForegroundColor = ConsoleColor.Green;
            Divider('\u250C', '\u2500', '\u2510');
            Console.WriteLine("\u2502" + " RUN SUMMARY".PadRight(w) + "\u2502");
            Divider('\u251C', '\u2500', '\u2524');
            Console.ResetColor();

            Row("Sources", sourceCount.ToString("N0"));
            Row("Extracted proxy lines", extractedLineCount.ToString("N0"));
            Row("Total proxies", proxies.Count.ToString("N0"));
            Row("Elapsed", $"{elapsed:hh\\:mm\\:ss}");

            Console.ForegroundColor = ConsoleColor.Green;
            Divider('\u251C', '\u2500', '\u2524');
            Console.ResetColor();

            foreach (var g in proxies.GroupBy(p => p.Proto).OrderByDescending(g => g.Count()))
                Row(g.Key, g.Count().ToString("N0") + " nodes");

            Console.ForegroundColor = ConsoleColor.Green;
            Divider('\u251C', '\u2500', '\u2524');
            Console.ResetColor();

            foreach (var g in proxies.GroupBy(p => p.Continent).Where(g => g.Key != "Unknown").OrderByDescending(g => g.Count()))
                Row(g.Key, g.Count().ToString("N0") + " nodes");

            Console.ForegroundColor = ConsoleColor.Green;
            Divider('\u2514', '\u2500', '\u2518');
            Console.ResetColor();
            Console.WriteLine();
        }

        // ====================== GEOIP DOWNLOAD ======================
        // Rewritten: one loop instead of three copy-pasted blocks. Skips files that
        // already exist (pairs with the workflow's actions/cache step). REQUIRED
        // databases now fail the run loudly — a green run with no City/Country DB
        // silently published everything as 🌐 Unknown and dropped all country/continent
        // files, which is worse than a red run. ASN stays optional.
        internal static bool IsValidGeoIpDatabase(string path)
        {
            if (!File.Exists(path) || new FileInfo(path).Length == 0) return false;
            try
            {
                // Opening the reader validates the MaxMind database header/metadata. A
                // non-empty HTTP error page or interrupted download is not a usable cache.
                using var reader = new DatabaseReader(path);
                return true;
            }
            catch
            {
                return false;
            }
        }

        private static async Task DownloadGeoIPDatabases(HttpClient http)
        {
            var dbs = new (string File, string Label, bool Required)[]
            {
                ("ProxyCollector/GeoLite2-City.mmdb",    "GeoLite2-City.mmdb",    true),
                ("ProxyCollector/GeoLite2-Country.mmdb", "GeoLite2-Country.mmdb", true),
                ("ProxyCollector/GeoLite2-ASN.mmdb",     "GeoLite2-ASN.mmdb",     false),
            };
            var failed = new List<string>();

            foreach (var (file, label, required) in dbs)
            {
                if (IsValidGeoIpDatabase(file))
                {
                    LogInfo($"{label} present and valid (cache), skipping.");
                    continue;
                }

                if (File.Exists(file))
                    LogWarning($"{label} cache is empty or invalid; attempting a fresh download.");

                LogInfo($"Downloading {label}...");
                bool ok = false;
                string tempFile = file + ".download.tmp";
                try { Directory.CreateDirectory(Path.GetDirectoryName(file)!); }
                catch (Exception ex)
                {
                    LogWarning($"Cannot prepare directory for {label}: {ex.Message}");
                    if (required) failed.Add(label);
                    continue;
                }

                foreach (var host in new[]
                {
                    "https://github.com/P3TERX/GeoLite.mmdb/raw/download/",
                    "https://cdn.jsdelivr.net/gh/P3TERX/GeoLite.mmdb@download/"
                })
                {
                    try
                    {
                        if (File.Exists(tempFile)) File.Delete(tempFile);
                        // ResponseHeadersRead ends HttpClient's timeout when headers arrive.
                        // This per-mirror token must also cover the streamed database body,
                        // otherwise a stalled CDN can hang the workflow indefinitely.
                        using var mirrorCts = new CancellationTokenSource(TimeSpan.FromSeconds(90));
                        using var resp = await http.GetAsync(
                            host + label, HttpCompletionOption.ResponseHeadersRead, mirrorCts.Token);
                        resp.EnsureSuccessStatusCode();
                        await using (var fs = new FileStream(
                            tempFile, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                        {
                            await resp.Content.CopyToAsync(fs, mirrorCts.Token);
                            await fs.FlushAsync(mirrorCts.Token);
                        }

                        if (!IsValidGeoIpDatabase(tempFile))
                            throw new InvalidDataException($"{label} response is not a valid MaxMind database.");

                        // Only replace the published/cache file after the full download
                        // has been written and verified. A failed mirror never leaves a
                        // truncated final file that the next run will mistake for a cache.
                        File.Move(tempFile, file, overwrite: true);
                        LogSuccess($"{label} downloaded and validated.");
                        ok = true;
                        break;
                    }
                    catch (Exception ex)
                    {
                        LogWarning($"{label} mirror failed: {ex.Message}");
                        try { if (File.Exists(tempFile)) File.Delete(tempFile); } catch { }
                    }
                }

                if (!ok && required) failed.Add(label);
                if (!ok && !required)
                    LogWarning($"Optional {label} is unavailable; continuing without ASN metadata.");
            }

            if (failed.Count > 0)
                throw new InvalidOperationException(
                    $"Required GeoIP DB unavailable or invalid: {string.Join(", ", failed)}");
        }

        // ====================== HOST FILTERING ======================
        // ====================== FIREHOL BLACKLIST ======================
        // Re-added as a purely static signal — with no network liveness check anymore,
        // this catches known-bad/bogon IP ranges that static filtering alone can't. Loaded
        // once at startup; sorted by range start so a lookup is a binary search (O(log n))
        // rather than a linear scan, since this runs on every parsed proxy — a linear scan
        // over several thousand ranges times hundreds of thousands of candidates would be
        // a real slowdown. IPv4 only (level1 netset is IPv4). Fails open (empty list, never
        // blocks anything) if the download fails — non-fatal, same as the GeoIP databases.
        private static (uint Net, uint Mask)[] FireholCidrs = Array.Empty<(uint, uint)>();

        private static async Task LoadFireholBlacklist(HttpClient http)
        {
            try
            {
                var text = await http.GetStringAsync(
                    "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset");

                var list = new List<(uint Net, uint Mask)>();
                foreach (var raw in text.Split('\n'))
                {
                    var l = raw.Trim();
                    if (l.Length == 0 || l.StartsWith("#")) continue;

                    int slash = l.IndexOf('/');
                    if (slash < 0) continue;
                    if (!IPAddress.TryParse(l[..slash], out var netIp)) continue;
                    if (netIp.AddressFamily != AddressFamily.InterNetwork) continue;
                    if (!int.TryParse(l[(slash + 1)..], out int bits) || bits < 0 || bits > 32) continue;

                    var b = netIp.GetAddressBytes();
                    uint net = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
                    uint mask = bits == 0 ? 0 : 0xFFFFFFFFu << (32 - bits);
                    list.Add((net & mask, mask));
                }

                FireholCidrs = list.OrderBy(x => x.Net).ToArray();
                LogSuccess($"FireHOL blacklist loaded ({FireholCidrs.Length} ranges).");
            }
            catch (Exception ex) { LogWarning($"FireHOL blacklist failed to load (non-fatal): {ex.Message}"); }
        }

        private static bool IsFireholBlacklisted(IPAddress ip)
        {
            // Normalize mapped IPv4 literals before consulting the IPv4-only blacklist.
            if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
            if (ip.AddressFamily != AddressFamily.InterNetwork || FireholCidrs.Length == 0)
                return false;

            var b = ip.GetAddressBytes();
            uint addr = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];

            // Binary search for the last range whose start is <= addr, then verify addr
            // actually falls inside it. Correct as long as ranges don't overlap, which
            // holds for FireHOL's aggregated netset.
            int lo = 0, hi = FireholCidrs.Length - 1, idx = -1;
            while (lo <= hi)
            {
                int mid = (lo + hi) / 2;
                if (FireholCidrs[mid].Net <= addr) { idx = mid; lo = mid + 1; }
                else hi = mid - 1;
            }
            if (idx < 0) return false;

            var (net, mask) = FireholCidrs[idx];
            return (addr & mask) == net;
        }

        // ====================== CLOUDFLARE IP RANGES  ======================
        // Workers TCP sockets cannot connect to Cloudflare IPs (platform restriction,
        // prevents Worker→CF loops). A large share of free nodes are CF-fronted — the
        // same property that makes them reachable from censored networks. The Edge
        // stage therefore skips CF-resolved hosts: unprovable by construction, and
        // every skipped probe frees budget for hosts this vantage CAN judge.
        // The output exclusion is fail-closed for known CF literals/metadata, and
        // fail-open for unresolved hostnames so one DNS failure never kills a run.
        private static (uint Net, uint Mask)[] CfCidrs = Array.Empty<(uint, uint)>();
        private static (byte[] Net, int Prefix)[] CfCidrsV6 = Array.Empty<(byte[], int)>();

        private static async Task LoadCloudflareRanges(HttpClient http)
        {
            // Load the official IPv4 and IPv6 lists independently. A failure on one
            // endpoint must not prevent the other address family from being filtered.
            try
            {
                var text = await http.GetStringAsync("https://www.cloudflare.com/ips-v4");
                var list = new List<(uint, uint)>();
                foreach (var raw in text.Split('\n'))
                {
                    var l = raw.Trim();
                    if (l.Length == 0) continue;
                    int slash = l.IndexOf('/');
                    if (slash < 0 || !IPAddress.TryParse(l[..slash], out var ip) ||
                        ip.AddressFamily != AddressFamily.InterNetwork) continue;
                    if (!int.TryParse(l[(slash + 1)..], out int bits) || bits < 0 || bits > 32) continue;
                    var b = ip.GetAddressBytes();
                    uint addr = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
                    uint mask = bits == 0 ? 0 : 0xFFFFFFFFu << (32 - bits);
                    list.Add((addr & mask, mask));
                }
                CfCidrs = list.OrderBy(x => x.Item1).ToArray();
            }
            catch (Exception ex) { LogWarning($"Cloudflare IPv4 ranges unavailable: {ex.Message}"); }

            try
            {
                var text = await http.GetStringAsync("https://www.cloudflare.com/ips-v6");
                var list = new List<(byte[] Net, int Prefix)>();
                foreach (var raw in text.Split('\n'))
                {
                    var l = raw.Trim();
                    int slash = l.IndexOf('/');
                    if (slash < 0 || !IPAddress.TryParse(l[..slash], out var ip) ||
                        ip.AddressFamily != AddressFamily.InterNetworkV6) continue;
                    if (!int.TryParse(l[(slash + 1)..], out int bits) || bits < 0 || bits > 128) continue;
                    var bytes = ip.GetAddressBytes();
                    int full = bits / 8, rem = bits % 8;
                    if (rem > 0 && full < bytes.Length) bytes[full] = (byte)(bytes[full] & (0xFF << (8 - rem)));
                    for (int i = full + (rem > 0 ? 1 : 0); i < bytes.Length; i++) bytes[i] = 0;
                    list.Add((bytes, bits));
                }
                CfCidrsV6 = list.ToArray();
            }
            catch (Exception ex) { LogWarning($"Cloudflare IPv6 ranges unavailable: {ex.Message}"); }

            // The project explicitly promises that no Cloudflare nodes are published.
            // If either official list failed to load, continuing would silently weaken that
            // guarantee for one address family. Fail the run instead of publishing uncertain output.
            if (!HasPlausibleCloudflareRangeCounts(CfCidrs.Length, CfCidrsV6.Length))
                throw new InvalidOperationException(
                    $"Cloudflare range data incomplete or truncated (IPv4={CfCidrs.Length}, IPv6={CfCidrsV6.Length}; need at least 10 IPv4 and 5 IPv6 prefixes); refusing to generate outputs under the no-Cloudflare policy.");

            LogSuccess($"Cloudflare ranges loaded: IPv4={CfCidrs.Length}, IPv6={CfCidrsV6.Length} CIDRs; all matching proxy nodes will be excluded from published outputs.");
        }

        private static bool IsCloudflareIp(IPAddress ip)
        {
            // IPv4-mapped IPv6 is still an IPv4 endpoint; normalize before CIDR checks
            // so a mapped Cloudflare IPv4 address cannot bypass the official IPv4 ranges.
            if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
            var b = ip.GetAddressBytes();
            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                if (CfCidrs.Length == 0) return false;
                uint addr = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
                int lo = 0, hi = CfCidrs.Length - 1, idx = -1;
                while (lo <= hi)
                {
                    int mid = (lo + hi) / 2;
                    if (CfCidrs[mid].Net <= addr) { idx = mid; lo = mid + 1; }
                    else hi = mid - 1;
                }
                if (idx < 0) return false;
                var (net, mask) = CfCidrs[idx];
                return (addr & mask) == net;
            }
            if (ip.AddressFamily != AddressFamily.InterNetworkV6 || CfCidrsV6.Length == 0) return false;
            foreach (var (net, prefix) in CfCidrsV6)
            {
                int full = prefix / 8, rem = prefix % 8;
                bool match = true;
                for (int i = 0; i < full; i++) if (b[i] != net[i]) { match = false; break; }
                if (match && rem > 0)
                {
                    int mask = 0xFF << (8 - rem);
                    match = (b[full] & mask) == (net[full] & mask);
                }
                if (match) return true;
            }
            return false;
        }

        private static bool IsWarpMetadata(string value)
        {
            try { value = Uri.UnescapeDataString(value ?? ""); }
            catch { }
            // Match WARP/WARP+ as a distinct label, not ordinary words such as "warpath".
            return Regex.IsMatch(value, @"(?<![a-z0-9])warp(?:\+)?(?![a-z0-9])", RegexOptions.IgnoreCase);
        }

        internal static bool HasWarpRemark(string link)
        {
            string safeLink = link ?? "";
            int hash = safeLink.IndexOf('#');
            return hash >= 0 && IsWarpMetadata(safeLink[(hash + 1)..]);
        }

        private static bool IsSuspiciousCloudflareTransportHost(string value)
        {
            string decoded = value ?? "";
            try
            {
                decoded = Uri.UnescapeDataString(decoded);
                decoded = Uri.UnescapeDataString(decoded);
            }
            catch { }

            decoded = decoded.Trim().Trim('"').Trim((char)39);
            if (Uri.TryCreate(decoded, UriKind.Absolute, out var absolute) &&
                !string.IsNullOrEmpty(absolute.Host))
                decoded = absolute.Host;
            else if (Uri.TryCreate("https://" + decoded, UriKind.Absolute, out var parsed))
                decoded = parsed.Host;

            string host = decoded.Trim('[', ']').TrimEnd('.');
            if (host.Length == 0 || IPAddress.TryParse(host, out _)) return false;

            static bool MatchesDomain(string h, string domain) =>
                h.Equals(domain, StringComparison.OrdinalIgnoreCase) ||
                h.EndsWith("." + domain, StringComparison.OrdinalIgnoreCase);

            if (MatchesDomain(host, "workers.dev") ||
                MatchesDomain(host, "pages.dev") ||
                MatchesDomain(host, "trycloudflare.com") ||
                MatchesDomain(host, "cloudflareclient.com"))
                return true;

            // A genuine *.cloudflare.com SNI is allowed as camouflage. Catch
            // deceptive names that embed the word across unrelated DNS labels.
            return (host.Contains("cloudflare", StringComparison.OrdinalIgnoreCase) &&
                    !MatchesDomain(host, "cloudflare.com")) || IsWarpMetadata(host);
        }

        private static bool HasSuspiciousCloudflareTransportReference(string link)
        {
            string safeLink = link ?? "";
            int hash = safeLink.IndexOf('#');
            if (hash >= 0) safeLink = safeLink[..hash];
            safeLink = safeLink.Replace("&amp;", "&", StringComparison.OrdinalIgnoreCase);

            if (safeLink.StartsWith("vmess://", StringComparison.OrdinalIgnoreCase))
            {
                try
                {
                    string token = safeLink["vmess://".Length..].Replace('-', '+').Replace('_', '/');
                    int pad = token.Length % 4;
                    if (pad > 0) token += new string('=', 4 - pad);
                    using var doc = JsonDocument.Parse(Encoding.UTF8.GetString(Convert.FromBase64String(token)));
                    foreach (string key in new[] { "host", "sni", "server_name", "servername", "authority" })
                    {
                        if (doc.RootElement.TryGetProperty(key, out var field) &&
                            field.ValueKind == JsonValueKind.String &&
                            IsSuspiciousCloudflareTransportHost(field.GetString() ?? ""))
                            return true;
                    }
                }
                catch { }
            }

            string decoded = safeLink;
            try
            {
                decoded = Uri.UnescapeDataString(decoded);
                decoded = Uri.UnescapeDataString(decoded);
            }
            catch { }
            foreach (Match match in Regex.Matches(decoded,
                @"(?i)(?:[?&;])\s*(?:host|sni|server_name|servername|authority)\s*=\s*([^&;#\s]+)"))
            {
                if (IsSuspiciousCloudflareTransportHost(match.Groups[1].Value))
                    return true;
            }
            return false;
        }

        internal static bool IsCloudflareMetadata(ParsedProxy p)
        {
            static bool IsCfDomain(string value)
            {
                var h = value.Trim().Trim('[', ']').TrimEnd('.');
                return h.Equals("cloudflare.com", StringComparison.OrdinalIgnoreCase) ||
                       h.EndsWith(".cloudflare.com", StringComparison.OrdinalIgnoreCase) ||
                       h.EndsWith(".cloudflareclient.com", StringComparison.OrdinalIgnoreCase) ||
                       h.EndsWith(".workers.dev", StringComparison.OrdinalIgnoreCase) ||
                       h.EndsWith(".pages.dev", StringComparison.OrdinalIgnoreCase) ||
                       h.EndsWith(".trycloudflare.com", StringComparison.OrdinalIgnoreCase) ||
                       (h.Contains("cloudflare", StringComparison.OrdinalIgnoreCase) &&
                        !h.Equals("cloudflare.com", StringComparison.OrdinalIgnoreCase) &&
                        !h.EndsWith(".cloudflare.com", StringComparison.OrdinalIgnoreCase));
            }

            if (IsCfDomain(p.Host)) return true;
            // SNI alone can be camouflage (e.g. a healthy server using a popular SNI),
            // so only treat Cloudflare-hosted service domains as decisive here.
            string sni = p.Sni.Trim().TrimEnd('.');
            if (sni.EndsWith(".workers.dev", StringComparison.OrdinalIgnoreCase) ||
                sni.EndsWith(".pages.dev", StringComparison.OrdinalIgnoreCase) ||
                sni.EndsWith(".trycloudflare.com", StringComparison.OrdinalIgnoreCase) ||
                sni.EndsWith(".cloudflareclient.com", StringComparison.OrdinalIgnoreCase)) return true;
            if (IPAddress.TryParse(p.Host.Trim('[', ']'), out var literal) && IsCloudflareIp(literal)) return true;
            string link = p.BaseLink ?? "";
            if (HasSuspiciousCloudflareTransportReference(link)) return true;
            // Prefer the source label captured before ParseProxyLine stripped its
            // fragment. Keep a defensive fallback for manually constructed ParsedProxy
            // instances and legacy VMess objects created outside the normal parser.
            string remark = p.SourceRemark ?? "";
            if (remark.Length == 0)
            {
                int hash = link.IndexOf('#');
                if (hash >= 0) remark = link[(hash + 1)..];
                else if (link.StartsWith("vmess://", StringComparison.OrdinalIgnoreCase))
                {
                    try
                    {
                        string b64 = link["vmess://".Length..].Replace('-', '+').Replace('_', '/');
                        int pad = b64.Length % 4; if (pad > 0) b64 += new string('=', 4 - pad);
                        using var doc = JsonDocument.Parse(Encoding.UTF8.GetString(Convert.FromBase64String(b64)));
                        if (doc.RootElement.TryGetProperty("ps", out var ps)) remark = ps.GetString() ?? "";
                    }
                    catch { }
                }
            }
            if (remark.Contains("cloudflare", StringComparison.OrdinalIgnoreCase)) return true;
            if (IsWarpMetadata(remark)) return true;
            return NormalizeProto(p.Protocol) == "wireguard" &&
                   link.Contains("cloudflareclient", StringComparison.OrdinalIgnoreCase);
        }

        internal static bool IsCloudflareFinal(FinalProxy p)
        {
            string host = (p.Host ?? "").Trim().Trim('[', ']');
            if (IPAddress.TryParse(host, out var ip) && IsCloudflareIp(ip)) return true;

            static bool IsServiceDomain(string host, string domain) =>
                host.Equals(domain, StringComparison.OrdinalIgnoreCase) ||
                host.EndsWith("." + domain, StringComparison.OrdinalIgnoreCase);

            if (IsServiceDomain(host, "cloudflare.com") ||
                IsServiceDomain(host, "cloudflareclient.com") ||
                IsServiceDomain(host, "workers.dev") ||
                IsServiceDomain(host, "pages.dev") ||
                IsServiceDomain(host, "trycloudflare.com") ||
                (host.Contains("cloudflare", StringComparison.OrdinalIgnoreCase) &&
                 !IsServiceDomain(host, "cloudflare.com")))
                return true;

            // Metadata policy applies to the display label, not arbitrary SNI/query text:
            // a legitimate origin may use cloudflare.com as its TLS camouflage SNI.
            if (HasSuspiciousCloudflareTransportReference(p.Link ?? "")) return true;
            string remark = p.Remark ?? "";
            return remark.Contains("cloudflare", StringComparison.OrdinalIgnoreCase) ||
                   IsWarpMetadata(remark);
        }

        private async Task<List<ParsedProxy>> DropCloudflareNodesAsync(List<ParsedProxy> proxies)
        {
            var resolved = new ConcurrentDictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            await Parallel.ForEachAsync(proxies.Select(p => p.Host).Distinct(StringComparer.OrdinalIgnoreCase),
                new ParallelOptions { MaxDegreeOfParallelism = 100 }, async (host, _) =>
                {
                    if (IPAddress.TryParse(host.Trim('[', ']'), out var literal))
                        resolved[host] = IsCloudflareIp(literal);
                    else
                    {
                        try
                        {
                            // A hostname may have both public and Cloudflare A/AAAA
                            // answers. Exclude it if ANY address is in an official CF range.
                            var addresses = await Resolver.ResolveAllAsync(host);
                            if (addresses.Length == 0 &&
                                await Resolver.ResolveVerdictUncachedAsync(host) == DnsVerdict.Resolved)
                                addresses = await Resolver.ResolveAllAsync(host);
                            resolved[host] = addresses.Any(IsCloudflareIp);
                        }
                        catch { resolved[host] = false; }
                    }
                });

            int metadata = 0, resolvedCf = 0;
            var kept = new List<ParsedProxy>(proxies.Count);
            foreach (var p in proxies)
            {
                if (IsCloudflareMetadata(p)) { metadata++; continue; }
                if (resolved.TryGetValue(p.Host, out var cf) && cf) { resolvedCf++; continue; }
                kept.Add(p);
            }
            int dropped = metadata + resolvedCf;
            if (dropped > 0)
                LogWarning($"Cloudflare exclusion: dropped {dropped} nodes before output generation ({metadata} matched Cloudflare domain/name/URI, {resolvedCf} resolved into official Cloudflare IPv4/IPv6 ranges).");
            else
                LogInfo("Cloudflare exclusion: no Cloudflare nodes found in the publishable pool.");
            return kept;
        }

        private static bool IsBadHost(string host)
        {
            if (string.IsNullOrEmpty(host)) return true;
            if (CdnIpExact.Contains(host)) return true;
            if (PlaceholderHosts.Contains(host)) return true;

            foreach (var s in SuspiciousHostSuffixes)
                if (host.EndsWith(s, StringComparison.OrdinalIgnoreCase)) return true;

            // RFC 2606 reserved TLDs — set aside specifically for documentation/examples,
            // never valid for a real public server.
            foreach (var tld in ReservedTlds)
                if (host.EndsWith(tld, StringComparison.OrdinalIgnoreCase)) return true;

            if (IPAddress.TryParse(host, out var ip))
            {
                if (IsPrivateOrReservedIp(ip)) return true;
                if (IsFireholBlacklisted(ip)) return true;
            }
            else if (!host.Contains('.'))
            {
                // Single-label, non-IP hostname (e.g. "myserver", "test") — can't resolve
                // as a public FQDN, so it's a broken or template value, not a real endpoint.
                return true;
            }

            return false;
        }

        // ====================== LOCATION ======================
        // Geolocation is a best-effort IP-database estimate, not proof of a server's
        // physical location. For hostnames with multiple A/AAAA answers, only display
        // a city when every public answer agrees on both country and city. If country
        // answers conflict, withhold the flag/country rather than confidently mislabel it.
        internal sealed record GeoLocationCandidate(
            string? CountryCode, string? CountryName, string? CityName, string? Organization);

        private static string NormalizeGeoText(string? value)
            => string.Join(" ", (value ?? "").Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));

        private static string NormalizeGeoCountryCode(string? value)
        {
            string code = (value ?? "").Trim().ToUpperInvariant();
            return code.Length == 2 && code.All(c => c is >= 'A' and <= 'Z') && Flags.ContainsKey(code)
                ? code
                : "XX";
        }

        internal static string CombineGeoCountryCodes(string? cityCountryCode, string? countryCountryCode)
        {
            string cityCode = NormalizeGeoCountryCode(cityCountryCode);
            string countryCode = NormalizeGeoCountryCode(countryCountryCode);
            // The City and Country databases are independent datasets. When both contain a
            // country and disagree, suppress the country claim rather than pick one at random.
            if (cityCode != "XX" && countryCode != "XX" && cityCode != countryCode)
                return "XX";
            return countryCode != "XX" ? countryCode : cityCode;
        }

        internal static (string Location, string CountryCode) BuildGeoLocationLabel(
            IReadOnlyList<GeoLocationCandidate> candidates)
        {
            if (candidates is null || candidates.Count == 0)
                return ("🌐 Unknown", "XX");

            // Provider names are shown only when every resolved address reports the same
            // non-empty ASN organization. CDN/round-robin hostnames can span providers;
            // choosing whichever IP happened to resolve first would make names misleading.
            var organizations = candidates
                .Select(c => ShortenOrg(NormalizeGeoText(c.Organization)))
                .ToArray();
            string org = organizations.Length > 0 &&
                         organizations.All(o => !string.IsNullOrWhiteSpace(o)) &&
                         organizations.Distinct(StringComparer.OrdinalIgnoreCase).Count() == 1
                ? organizations.OrderBy(o => o, StringComparer.OrdinalIgnoreCase)
                    .ThenBy(o => o, StringComparer.Ordinal).First()
                : "";
            string orgSuffix = org.Length > 0 ? $" · {org}" : "";

            var countryCodes = candidates.Select(c => NormalizeGeoCountryCode(c.CountryCode)).ToArray();
            if (countryCodes.Any(cc => cc == "XX") ||
                countryCodes.Distinct(StringComparer.Ordinal).Count() != 1)
            {
                return (org.Length > 0 ? $"🌐 {org}" : "🌐 Unknown", "XX");
            }

            string cc = countryCodes[0];
            string flag = Flags.TryGetValue(cc, out var foundFlag) ? foundFlag : "🌍";

            // Preserve GeoIP's original city casing. Lowercasing before TitleCase damaged
            // proper names such as McLean and other names with meaningful internal capitals.
            var cityNames = candidates.Select(c => NormalizeGeoText(c.CityName)).ToArray();
            if (cityNames.All(city => city.Length > 0) &&
                cityNames.Distinct(StringComparer.OrdinalIgnoreCase).Count() == 1)
            {
                string cityName = cityNames
                    .OrderBy(city => city, StringComparer.OrdinalIgnoreCase)
                    .ThenBy(city => city, StringComparer.Ordinal)
                    .First();
                return ($"{flag} {cityName}, {cc}{orgSuffix}", cc);
            }

            // Country names must agree too. If a dataset gives inconsistent names for the
            // same code, use the unambiguous ISO code instead of printing a possibly wrong name.
            var countryNames = candidates
                .Select(c => NormalizeGeoText(c.CountryName))
                .Where(name => name.Length > 0 && !name.Equals("Unknown", StringComparison.OrdinalIgnoreCase))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();
            string countryName = countryNames.Length == 1 ? countryNames[0] : cc;
            return ($"{flag} {countryName}{orgSuffix}", cc);
        }

        // Client labels use `flag Country - City | host:port`. Repeated base names are
        // disambiguated in the output loop with a trailing " 2", " 3", etc.
        internal static string BuildClientNodeName(
            string countryCode, string location, string host, string port)
        {
            string cc = NormalizeGeoCountryCode(countryCode);
            string flag = Flags.TryGetValue(cc, out var foundFlag) ? foundFlag : "🌐";
            string countryName = "Unknown";
            if (cc != "XX")
            {
                try { countryName = new RegionInfo(cc).EnglishName; }
                catch { countryName = cc; }
            }

            string city = "Unknown";
            string sourceLocation = NormalizeGeoText(location);
            if (sourceLocation.StartsWith(flag, StringComparison.Ordinal))
            {
                string candidate = sourceLocation[flag.Length..].Trim();
                int providerAt = candidate.IndexOf(" · ", StringComparison.Ordinal);
                if (providerAt >= 0) candidate = candidate[..providerAt].Trim();
                string countrySuffix = ", " + cc;
                if (candidate.EndsWith(countrySuffix, StringComparison.OrdinalIgnoreCase))
                    candidate = candidate[..^countrySuffix.Length].Trim();

                // Country-level GeoIP agreement has no reliable city to display.
                if (candidate.Length > 0 &&
                    !candidate.Equals(countryName, StringComparison.OrdinalIgnoreCase) &&
                    !candidate.Equals(cc, StringComparison.OrdinalIgnoreCase) &&
                    !candidate.Equals("Unknown", StringComparison.OrdinalIgnoreCase))
                    city = candidate;
            }

            string cleanHost = (host ?? "").Trim().Trim('[', ']');
            if (IPAddress.TryParse(cleanHost, out var ip) &&
                ip.AddressFamily == AddressFamily.InterNetworkV6)
                cleanHost = "[" + ip + "]";
            string endpoint = $"{cleanHost}:{port}";
            return $"{flag} {countryName} - {city} | {endpoint}";
        }

        internal static string ApplyDuplicateNameSuffix(string baseName, int occurrence)
            => occurrence <= 1 ? baseName : $"{baseName} {occurrence}";

        private async Task<(string Location, string CountryCode)> GetLocationAndCountryAsync(string host)
        {
            try
            {
                // Resolve and examine all public A/AAAA answers, not just the resolver's
                // first IPv4-preferred address. Sort addresses so cache/wire order can never
                // decide which flag, city, or provider appears in a node's remark.
                var addresses = (await Resolver.ResolveAllAsync(host))
                    .Where(ip => !IsPrivateOrReservedIp(ip))
                    .Distinct()
                    .OrderBy(ip => ip.AddressFamily == AddressFamily.InterNetwork ? 0 : 1)
                    .ThenBy(ip => ip.ToString(), StringComparer.Ordinal)
                    .ToArray();

                var candidates = new List<GeoLocationCandidate>(addresses.Length);
                foreach (var ip in addresses)
                {
                    string address = ip.ToString();
                    var city = await Resolver.GetCityAsync(address);
                    var country = await Resolver.GetCountryAsync(address);
                    string cityCode = NormalizeGeoCountryCode(city?.CountryCode);
                    string countryDbCode = NormalizeGeoCountryCode(country?.CountryCode);
                    string countryCode = CombineGeoCountryCodes(city?.CountryCode, country?.CountryCode);

                    // Prefer the dedicated Country database's English label when it agrees.
                    // A city name is eligible only when the City database also agrees on the code.
                    string countryName = "";
                    if (countryCode != "XX")
                    {
                        if (countryDbCode == countryCode &&
                            !string.IsNullOrWhiteSpace(country?.CountryName) &&
                            !country.CountryName.Equals("Unknown", StringComparison.OrdinalIgnoreCase))
                            countryName = country.CountryName;
                        else if (cityCode == countryCode &&
                                 !string.IsNullOrWhiteSpace(city?.CountryName) &&
                                 !city.CountryName.Equals("Unknown", StringComparison.OrdinalIgnoreCase))
                            countryName = city.CountryName;
                    }
                    string cityName = cityCode != "XX" && cityCode == countryCode
                        ? city?.CityName ?? ""
                        : "";

                    string organization = await Resolver.GetOrgAsync(address) ?? "";
                    candidates.Add(new GeoLocationCandidate(
                        countryCode, countryName, cityName, organization));
                }

                return BuildGeoLocationLabel(candidates);
            }
            catch
            {
                return ("🌐 Unknown", "XX");
            }
        }

        // MaxMind's org strings often carry legal suffixes ("Hetzner Online GmbH",
        // "DigitalOcean, LLC") that add noise to a short remark — trim the common ones.
        // Truncates at a word boundary with an ellipsis rather than a hard character cut,
        // and returns "" (not a mangled fragment) if stripping leaves nothing usable.
        private static string ShortenOrg(string org)
        {
            org = Regex.Replace(org, @",?\s*(LLC|Inc\.?|GmbH|S\.A\.?|Ltd\.?|Co\.?|Corp\.?|SAS|B\.V\.?)\.?$",
                "", RegexOptions.IgnoreCase).Trim();

            if (org.Length <= 24) return org;

            int cut = org.LastIndexOf(' ', 24);
            string shortened = (cut > 8 ? org[..cut] : org[..24]).TrimEnd();
            return shortened.Length > 0 ? shortened + "…" : "";
        }

        private static string GetContinent(string cc)
            => CountryToContinent.TryGetValue(cc ?? "", out var c) ? c : "Unknown";

        private const int MaxSourceResponseBytes = 64 * 1024 * 1024;
        private const int MaxLargeSourceResponseBytes = 256 * 1024 * 1024;

        // One high-volume source has legitimately grown beyond the ordinary 64 MiB
        // cap. Keep the higher allowance narrowly scoped to that exact repository/feed
        // so the general source limit still protects the other hundreds of URLs.
        internal static int GetSourceResponseByteLimit(string url)
        {
            if (Uri.TryCreate(url, UriKind.Absolute, out var uri) &&
                uri.Host.Equals("raw.githubusercontent.com", StringComparison.OrdinalIgnoreCase) &&
                uri.AbsolutePath.Equals("/sevcator/5ubscrpt10n/main/protocols/vl.txt", StringComparison.OrdinalIgnoreCase))
                return MaxLargeSourceResponseBytes;

            return MaxSourceResponseBytes;
        }


        // ====================== ENTRY POINT ======================
        public async Task StartAsync()
        {
            string version = ProductVersion;
            Banner(version);
            GroupStart("📦 GeoIP database + blacklist setup");
            await DownloadGeoIPDatabases(_http);
            await LoadFireholBlacklist(_http);
            await LoadCloudflareRanges(_http);
            // Force the resolver's construction NOW. Its ctor is the fail-loud check for
            // corrupt GeoIP DBs — but it's Lazy, so without this the first touch happens
            // inside GetLocationAndCountryAsync, whose catch-all swallows the throw and
            // the run continues green with every node misclassified as 🌐 Unknown.
            _ = Resolver;
            GroupEnd();
            LogSuccess($"🚀 FastNodes {version} - Starting collection...");
            await RunFullCollectionMode();
        }

        internal static int CountRawLines(string text)
        {
            if (string.IsNullOrEmpty(text)) return 0;

            int count = 0;
            bool endsWithLineBreak = false;
            for (int i = 0; i < text.Length; i++)
            {
                char current = text[i];
                if (current is '\r' or '\n')
                {
                    count++;
                    if (current == '\r' && i + 1 < text.Length && text[i + 1] == '\n')
                        i++;
                    endsWithLineBreak = true;
                }
                else
                {
                    endsWithLineBreak = false;
                }
            }

            // A trailing newline terminates the final content line; it does not create
            // an additional phantom line in the source-health report.
            return endsWithLineBreak ? count : count + 1;
        }

        internal static List<(string Url, string Line)> OrderSourceLines(
            IEnumerable<(string Url, int LineIndex, string Line)> sourceLines,
            IReadOnlyDictionary<string, int> sourcePriority)
        {
            return sourceLines
                .OrderBy(item => sourcePriority.TryGetValue(item.Url, out int priority) ? priority : int.MaxValue)
                .ThenBy(item => item.LineIndex)
                .ThenBy(item => item.Url, StringComparer.Ordinal)
                .Select(item => (Url: item.Url, Line: item.Line))
                .ToList();
        }

        // ====================== MAIN PIPELINE ======================
        private async Task RunFullCollectionMode()
        {
            var runStopwatch = Stopwatch.StartNew();
            var urls = CollectorConfig.Instance.Sources;
            LogInfo($"🔍 Fetching from {urls.Length} sources (parallel)...");

            GroupStart("🔍 Step 1/5 — Fetching sources");
            // STEP 1: parallel fetch with bounded retries and host-level backoff. With
            // 1,000+ independent sources, transient timeouts and rate limits are common;
            // exhausted retries affect only that source and are reported separately.
            using var sourceFetchResult = await new SourceFetcher(_http, FetchMemoryBudget).FetchAsync(
                urls,
                GetSourceResponseByteLimit,
                DecodeAndExtractLines,
                ExtractClashProviderUrls,
                GetProviderFetchCandidates,
                CountRawLines,
                LogError,
                LogWarning);
            var sourceSpool = sourceFetchResult.Spool;
            var sourceIndexByUrl = sourceFetchResult.SourceIndices;
            var sourceStats = sourceFetchResult.Statistics;
            long totalExtractedLines = sourceFetchResult.TotalExtractedLines;
            LogInfo($"Total extracted proxy lines: {totalExtractedLines} (spooled to disk and replayed in configured source order)");
            GroupEnd();

            GroupStart("🧹 Step 2/5 — Parsing & smart dedup");
            LogInfo("🧹 Parsing & smart dedup...");
            // One node per normalized remote endpoint + authentication material.
            // EndpointPortKey remains available for endpoint-only DNS/TCP safety checks.
            var byNodeIdentity = new Dictionary<string, ParsedProxy>(StringComparer.Ordinal);
            var nodeSources = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
            var uniqueNodes = new List<ParsedProxy>();
            int processed = 0, badHostFiltered = 0, placeholderFiltered = 0,
                emptyCredFiltered = 0, invalidWireguardFiltered = 0, duplicateNodes = 0;

            foreach (var url in urls)
            {
                int sourceIndex = sourceIndexByUrl[url];
                if (!sourceSpool.HasSource(sourceIndex)) continue;

                long parseSourceStartedAt = Stopwatch.GetTimestamp();
                // Count distinct advertised profiles once within this individual source.
                var advertisedProfiles = new HashSet<string>(StringComparer.Ordinal);
                foreach (var line in sourceSpool.ReadSourceLines(sourceIndex))
                {
                    processed++;
                    if (processed % 100000 == 0) LogInfo($"  {processed}/{totalExtractedLines} parsed...");

                    var t = line.Trim();
                    if (string.IsNullOrWhiteSpace(t) || t.StartsWith("#")) continue;
                    if (Regex.IsMatch(t, @"^\s*-\s+name:")) continue;

                    var p = ParseProxyLine(t);
                    if (p == null) continue;
                    // Fetches complete concurrently, but replay is sequential in
                    // configured source-list order and source-line order.
                    p.SourceOrder = processed;
                    sourceStats[url].Parsed++;
                    if (IsBadHost(p.Host)) { badHostFiltered++; continue; }
                    if (IsPlaceholderCredential(p.Protocol, p.Credential)) { placeholderFiltered++; continue; }
                    if (CredentialRequiredProtocols.Contains(NormalizeProto(p.Protocol)) &&
                        string.IsNullOrEmpty(p.Credential)) { emptyCredFiltered++; continue; }
                    if (!int.TryParse(p.Port, out int portNum) || portNum <= 0 || portNum > 65535)
                    { badHostFiltered++; continue; }
                    if (NormalizeProto(p.Protocol) == "wireguard" && !IsValidWireguardLink(p.BaseLink))
                    {
                        invalidWireguardFiltered++;
                        continue;
                    }

                    string key = p.NodeIdentityKey;
                    if (advertisedProfiles.Add(key)) sourceStats[url].AdvertisedUnique++;
                    string sourceGroup = GetSourceDiversityGroup(url);
                    if (nodeSources.TryGetValue(key, out var existingSources))
                    {
                        duplicateNodes++;
                        // Corroborate only an identical endpoint-auth node. The first
                        // valid source-list occurrence remains the winner and its link.
                        // Keep corroborating groups as separate selection metadata; they
                        // never replace the first source's link or provenance.
                        if (!string.IsNullOrWhiteSpace(sourceGroup) && existingSources.Add(sourceGroup))
                        {
                            byNodeIdentity[key].SourceCount = existingSources.Count;
                            sourceStats[url].Corroborated++;
                        }
                    }
                    else
                    {
                        p.IranTested = IsIranTestedSource(url);
                        p.SourceCount = 1;
                        p.SourceGroup = sourceGroup;
                        p.SourceGroups = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        if (!string.IsNullOrWhiteSpace(sourceGroup))
                            p.SourceGroups.Add(sourceGroup);
                        byNodeIdentity.Add(key, p);
                        nodeSources[key] = p.SourceGroups;
                        uniqueNodes.Add(p);
                        sourceStats[url].Unique++;
                    }
                }
                sourceStats[url].ParseElapsedMs +=
                    (long)Stopwatch.GetElapsedTime(parseSourceStartedAt).TotalMilliseconds;
            }

            sourceSpool.Dispose();
            LogInfo($"After endpoint-auth dedup: {uniqueNodes.Count} unique nodes " +
                    $"({duplicateNodes} duplicate node entries collapsed; " +
                    $"{badHostFiltered} bad host/port, {placeholderFiltered} placeholder credential, " +
                    $"{emptyCredFiltered} empty credential, {invalidWireguardFiltered} invalid WireGuard filtered)");
            GroupEnd();

            // source yield report. Turns source-list maintenance from guesswork
            // into data:
            //   zero Lines                 → dead / empty / blocked from the RUNNER's
            //                                vantage point (Azure US, not your machine)
            //   Lines > 0 but Parsed == 0  → FORMAT GAP: the fetch worked but no parser
            //                                recognized the content — exactly how the
            //                                block-style Clash YAML hole stayed invisible
            //   Unique                     → endpoints first contributed by this source
            //   Corroborated               → endpoints additionally corroborated by a new upstream group
            GroupStart("📊 Source yield report");
            foreach (var kv in sourceStats.OrderByDescending(k => k.Value.Unique).Take(20))
                LogInfo($"  {kv.Value.Unique,6} uniq {kv.Value.Parsed,7} parsed  {kv.Key}");
            int fetchFailed = 0, emptyBody = 0, unparsedContent = 0, parseGap = 0, healthyCount = 0;
            foreach (var kv in sourceStats.OrderBy(k => k.Key))
            {
                var st = kv.Value;
                int fetchSuccesses = Volatile.Read(ref st.FetchSuccesses);
                int rawBytes = Volatile.Read(ref st.RawBytes);
                int sourceRawLineCount = Volatile.Read(ref st.RawLines);
                int extractedLines = Volatile.Read(ref st.Lines);
                int parsed = Volatile.Read(ref st.Parsed);
                if (fetchSuccesses == 0)
                {
                    fetchFailed++;
                    LogWarning($"  fetch-failed (all configured attempts exhausted): {kv.Key}");
                }
                else if (rawBytes == 0)
                {
                    emptyBody++;
                    LogWarning($"  empty-body (HTTP fetch succeeded): {kv.Key}");
                }
                else if (extractedLines == 0)
                {
                    unparsedContent++;
                    LogWarning($"  unparsed-content ({rawBytes} bytes, {sourceRawLineCount} raw lines, 0 proxy lines; may be unsupported format or provider-only profile): {kv.Key}");
                }
                else if (parsed == 0)
                {
                    parseGap++;
                    LogWarning($"  PARSE GAP ({extractedLines} extracted proxy lines, 0 accepted): {kv.Key}");
                }
                else healthyCount++;
            }
            int providerFailures = sourceStats.Values.Sum(st => Volatile.Read(ref st.ProviderFailures));
            int providerSuccesses = sourceStats.Values.Sum(st => Volatile.Read(ref st.ProviderSuccesses));
            int advertisedUniqueTotal = sourceStats.Values.Sum(st => Volatile.Read(ref st.AdvertisedUnique));
            int corroboratedTotal = sourceStats.Values.Sum(st => Volatile.Read(ref st.Corroborated));
            LogInfo($"Source health: {sourceStats.Count} sources — {healthyCount} yielded parsed proxies, {fetchFailed} fetch-failed, {emptyBody} empty-body, {unparsedContent} fetched-but-unparsed, {parseGap} extracted-but-rejected; per-feed advertised unique profile associations={advertisedUniqueTotal}, first-winner contributions={sourceStats.Values.Sum(st => Volatile.Read(ref st.Unique))}, distinct-source corroborations={corroboratedTotal}; nested provider fetches succeeded={providerSuccesses}, failed={providerFailures}.");

            // Publish a machine-readable source audit alongside generated subscriptions.
            // This separates network reachability from parser yield and unique contribution.
            string Csv(string value) => "\"" + (value ?? "").Replace("\"", "\"\"") + "\"";
            var sourceReport = new StringBuilder("url,fetch_successes,raw_bytes,raw_lines,extracted_lines,parsed,advertised_unique,unique,corroborated,provider_successes,provider_failures,fetch_elapsed_ms,parse_elapsed_ms,last_http_status,status\n");
            foreach (var kv in sourceStats.OrderBy(k => k.Key, StringComparer.OrdinalIgnoreCase))
            {
                var st = kv.Value;
                int fetchSuccesses = Volatile.Read(ref st.FetchSuccesses);
                int rawBytes = Volatile.Read(ref st.RawBytes);
                int sourceRawLineCount = Volatile.Read(ref st.RawLines);
                int extractedLines = Volatile.Read(ref st.Lines);
                int parsed = Volatile.Read(ref st.Parsed);
                int providerSuccessCount = Volatile.Read(ref st.ProviderSuccesses);
                int providerFailureCount = Volatile.Read(ref st.ProviderFailures);
                string status = fetchSuccesses == 0 ? "fetch-failed" : rawBytes == 0 ? "empty-body" : extractedLines == 0 ? (providerFailureCount > 0 ? "provider-failed-or-unparsed" : "fetched-but-unparsed") : parsed == 0 ? "extracted-but-rejected" : providerFailureCount > 0 ? "healthy-with-provider-errors" : "healthy";
                sourceReport.Append(Csv(kv.Key)).Append(',')
                    .Append(fetchSuccesses).Append(',').Append(rawBytes).Append(',').Append(sourceRawLineCount).Append(',')
                    .Append(extractedLines).Append(',').Append(parsed).Append(',')
                    .Append(Volatile.Read(ref st.AdvertisedUnique)).Append(',')
                    .Append(Volatile.Read(ref st.Unique)).Append(',')
                    .Append(Volatile.Read(ref st.Corroborated)).Append(',')
                    .Append(providerSuccessCount).Append(',').Append(providerFailureCount).Append(',')
                    .Append(Volatile.Read(ref st.FetchElapsedMs)).Append(',')
                    .Append(st.ParseElapsedMs).Append(',')
                    .Append(Volatile.Read(ref st.LastHttpStatusCode)).Append(',')
                    .Append(status).Append('\n');
            }
            // Save the CSV text now, but write it only after SaveAllCategories: that
            // method deliberately recreates `sub/` from scratch and would otherwise erase it.
            string sourceReportCsv = sourceReport.ToString();
            GroupEnd();

            // Sort deterministically before remark numbering — without this, duplicate
            // suffixes (#1, #2, ...) would get reassigned to different physical servers on
            // every run even when the underlying node set hadn't changed at all. The
            // filters below preserve this order (Where() keeps list order).
            var alive = uniqueNodes
                .OrderBy(p => p.Host, StringComparer.OrdinalIgnoreCase)
                .ThenBy(p => int.TryParse(p.Port, out var pn) ? pn : 0)
                .ToList();
            LogSuccess($"Total proxies: {alive.Count}");

            GroupStart("🌐 Step 3/5 — DNS and endpoint safety");
            // Refresh inconclusive DNS results before any GeoIP result is cached. This
            // lets recovered hosts receive their real location and ensures Cloudflare /
            // private-address checks see the recovered A/AAAA set in the same run.
            alive = await DropDnsDeadHostsAsync(alive);

            // User policy: publish no Cloudflare/WARP nodes in ANY output. The Cloudflare
            // pass performs one final uncached retry for hosts still without an address.
            // Run the unsafe-IP check AFTER that retry too, so a newly recovered private,
            // reserved or blacklisted address cannot bypass the earlier cached check.
            alive = await DropCloudflareNodesAsync(alive);
            alive = await DropBadResolvedIpsAsync(alive);
            GroupEnd();

            GroupStart("🌍 Step 4/5 — GeoIP & TCP filtering");
            // GeoIP now sees the refreshed resolver cache. Inconclusive DNS results are
            // not permanently cached as Unknown by IPToCountryResolver.
            var uniqueHosts = alive.Select(x => x.Host)
                .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            LogInfo($"  Resolving geo info for {uniqueHosts.Count} unique hosts...");

            var locationCache = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var countryCache = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            await Parallel.ForEachAsync(uniqueHosts, new ParallelOptions { MaxDegreeOfParallelism = 100 },
                async (host, _) =>
                {
                    var (loc, cc) = await GetLocationAndCountryAsync(host);
                    locationCache[host] = loc;
                    countryCache[host] = cc;
                });
            GroupEnd();

            // DNS is used for safety and GeoIP only; it does not change canonical endpoint identity.
            GroupStart("🧹 Endpoint TCP checks");
            alive = await DropTcpRefusedAsync(alive);
            LogInfo($"After dead-node filters: {alive.Count} remain");
            GroupEnd();

            // promotion-only life check — completed TLS handshakes with the node's
            // real SNI. Runs AFTER all drop filters so it probes the smallest set.
            // Fail-soft by design: a promotion feature must never kill a publishing run.
            GroupStart("🔐 TLS verification (clean-vantage life check — promotion only)");
            try { await TlsVerifyAsync(alive, countryCache); }
            catch (Exception ex) { LogWarning($"TLS verification failed (non-fatal — proceeding unverified): {ex.Message}"); }
            GroupEnd();

            // Xray-core deep check — a REAL proxy roundtrip (fetch generate_204
            // THROUGH the node) on the current top candidates. Runs BEFORE stability so
            // streak tracking sees current-run truth. Promotion-only, as always.
            GroupStart("🛰️ Xray deep check (top-N roundtrip — promotion only)");
            try { await XrayVerifyAsync(alive, countryCache); }
            catch (Exception ex) { LogWarning($"Xray deep check failed (non-fatal): {ex.Message}"); }
            GroupEnd();

            // Optional second vantage through the separately deployed authenticated Worker.
            GroupStart("🌐 Edge verification (Cloudflare vantage — promotion only)");
            try { await EdgeVerifyAsync(alive, countryCache); }
            catch (Exception ex) { LogWarning($"Edge verification failed (non-fatal): {ex.Message}"); }
            GroupEnd();

            // cross-run stability. state/history.json is published on the
            // outputs branch and restored before the next collection run.
            GroupStart("📚 Stability tracking (state/history.json)");
            try
            {
                var history = LoadHistory();
                UpdateStreaks(history, alive);
                SaveHistory(history);
            }
            catch (Exception ex) { LogWarning($"Stability tracking failed (non-fatal): {ex.Message}"); }
            GroupEnd();

            GroupStart("💾 Step 5/5 — Name + save output files");
            string Loc(string h) => locationCache.TryGetValue(h, out var l) ? l : "🌐 Unknown";
            string Cc(string h) => countryCache.TryGetValue(h, out var c) ? c : "XX";

            var finalProxies = new List<FinalProxy>();

            // Preserve the requested human-readable endpoint label. If different
            // connections would have the same visible name, suffix them 2, 3, ... .
            var nameOccurrences = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            foreach (var p in alive)
            {
                string proto = NormalizeProto(p.Protocol);
                string cc = Cc(p.Host);
                string baseRemark = BuildClientNodeName(cc, Loc(p.Host), p.Host, p.Port);
                nameOccurrences.TryGetValue(baseRemark, out int occurrence);
                occurrence++;
                nameOccurrences[baseRemark] = occurrence;
                string remark = ApplyDuplicateNameSuffix(baseRemark, occurrence);
                string cleanLink = BuildCleanLink(p, remark);
                string continent = GetContinent(cc);

                // Current-run evidence dominates. Stale streaks only help a node
                // when that same check succeeds again in this run.
                int score = CalculateRankingScore(p, cc);

                finalProxies.Add(new FinalProxy
                {
                    Link = cleanLink, Proto = proto, CountryCode = cc,
                    Continent = continent, Remark = remark, Host = p.Host,
                    Port = p.Port, NodeId = HistKey(p.NodeIdentityKey), SourceOrder = p.SourceOrder,
                    Credential = p.Credential, PresharedKey = p.PresharedKey,
                    Sni = p.Sni, Network = p.Network, Security = p.Security,
                    VlessEncryption = NormalizeVlessEncryption(p.VlessEncryption),
                    Path = p.Path, Flow = p.Flow, Pbk = p.Pbk, Sid = p.Sid,
                    ObfsPassword = p.ObfsPassword, Aid = p.Aid,
                    IranTested = p.IranTested, IsStable = p.IsStable,
                    TlsTested = p.TlsTested, TlsVerified = p.TlsVerified,
                    XrayTested = p.XrayTested, XrayVerified = p.XrayVerified,
                    XrayVerifiedIpv6 = p.XrayVerifiedIpv6,
                    XrayRoundTripMs = p.XrayRoundTripMs,
                    EdgeTested = p.EdgeTested, EdgeVerified = p.EdgeVerified,
                    SourceCount = p.SourceCount, SourceGroup = p.SourceGroup,
                    SourceGroups = p.SourceGroups,
                    ProviderGroup = GetProviderDiversityGroup(Loc(p.Host)),
                    HostGroup = GetHostnameDiversityGroup(p.Host),
                    TransportGroup = $"{proto}:{p.Network.Trim().ToLowerInvariant()}:{p.Security.Trim().ToLowerInvariant()}",
                    Streak = p.Streak, VerifiedStreak = p.VerifiedStreak, XrayStreak = p.XrayStreak,
                    Score = score
                });
            }

            // Defense in depth: the earlier ParsedProxy filter is the primary policy,
            // but the final output boundary also rejects Cloudflare/WARP-labelled entries.
            // This catches converted YAML/WireGuard entries whose source metadata was not
            // represented identically by the initial URI parser. All output files, including
            // per-protocol files and both WireGuard export formats, are built from this list.
            int xrayVerifiedBeforeFinalAudit = finalProxies.Count(x => x.XrayVerified);
            int cloudflareXrayDropped = finalProxies.Count(x => x.XrayVerified && IsCloudflareFinal(x));
            int finalCloudflareDropped = finalProxies.RemoveAll(IsCloudflareFinal);
            if (finalCloudflareDropped > 0)
                LogWarning($"Final-output Cloudflare/WARP safety filter dropped {finalCloudflareDropped} converted entries before any files were written.");

            // Final safety guard uses the same endpoint-auth node identity and keeps
            // the first source-order candidate; later evidence cannot replace that winner.
            int finalDuplicateCount = finalProxies.Count;
            int xrayVerifiedBeforeDedup = finalProxies.Count(x => x.XrayVerified);
            finalProxies = DeduplicateFinalProxies(finalProxies);
            if (finalDuplicateCount != finalProxies.Count)
                LogSuccess($"Final node-identity audit: discarded {finalDuplicateCount - finalProxies.Count} repeated endpoint-auth node entry(ies) before category generation.");
            int xrayVerifiedAfterFinalAudit = finalProxies.Count(x => x.XrayVerified);
            int identityXrayDropped = xrayVerifiedBeforeDedup - xrayVerifiedAfterFinalAudit;
            LogInfo($"Final Xray-pass reconciliation: before final filters={xrayVerifiedBeforeFinalAudit}; " +
                    $"Cloudflare/WARP rejected={cloudflareXrayDropped}; duplicate-identity rejected={identityXrayDropped}; " +
                    $"retained for publication={xrayVerifiedAfterFinalAudit}.");

            await SaveAllCategories(finalProxies, sourceReportCsv);
            GroupEnd();

            runStopwatch.Stop();
            LogSuccess("🎉 Done!");
            SummaryTable(finalProxies, runStopwatch.Elapsed, urls.Length, totalExtractedLines);
        }
		
        // ====================== DEAD-NODE FILTERS ======================
        // drop ONLY on affirmative, location-independent
        // evidence of death. Never drop on silence.
        //
        //   DNS failure (×2)  → the hostname doesn't exist for anyone on the internet
        //   TCP RST (refused) → the server itself answered "nothing listens on this port"
        //
        // A timeout from GitHub means dead / firewalled / datacenter-blocked / geo-fenced
        // to Iran — indistinguishable — so it always KEEPS the node. MaxDropFraction is
        // a circuit breaker: if a filter would drop an implausibly large fraction, abort
        // the run and preserve the last committed publication instead of publishing
        // either a mass-dropped or a known-stale snapshot.

        private const double MaxDropFraction = 0.20;

        private static readonly HashSet<string> UdpProtocols = new(StringComparer.OrdinalIgnoreCase)
        { "hysteria", "hysteria2", "hy2", "tuic", "juicity", "wireguard", "wg" };

        // Mieru permits TCP or UDP per port binding; transport is not fixed by scheme.
        internal static bool UsesUdpTransport(ParsedProxy proxy)
        {
            string protocol = NormalizeProto(proxy.Protocol);
            return protocol == "mieru"
                ? (proxy.Network ?? "tcp").Equals("udp", StringComparison.OrdinalIgnoreCase)
                : UdpProtocols.Contains(protocol);
        }

        // A Mieru port range is one multi-port binding. The generic TCP filter tests
        // only one port, so a refusal on the first port cannot prove the whole range dead.
        internal static bool IsMieruPortRange(ParsedProxy proxy)
        {
            if (NormalizeProto(proxy.Protocol) != "mieru" ||
                !Uri.TryCreate(proxy.BaseLink, UriKind.Absolute, out var uri))
                return false;
            return ParseQuery(uri.Query).GetValueOrDefault("port", "").Contains('-');
        }

        // DNS verdicts are asymmetric: only a fresh, explicit NXDOMAIN is evidence
        // that a hostname does not exist. Timeouts, SERVFAIL, throttling and other
        // inconclusive results always keep the node. A resolver-health canary runs
        // before mass filtering so a local DNS outage/sinkhole cannot mass-delete nodes.
        // The high-rate breaker is a last-resort guard, not the normal 50% threshold:
        // expired proxy domains can legitimately exceed half of the observed hostnames.
        private const double MaxDnsDropFraction = 0.80;

        internal static bool DnsDropWouldTripCircuitBreaker(int deadHostCount, int totalHostCount)
            => deadHostCount > 0 && totalHostCount > 0 &&
               deadHostCount > totalHostCount * MaxDnsDropFraction;
        private const int DnsCanaryMinimumSuccesses = 3;
        private static readonly string[] DnsHealthCanaries =
        {
            "iana.org", "github.com", "microsoft.com", "wikipedia.org", "cloudflare.com"
        };

        private async Task<bool> IsDnsResolverHealthyAsync()
        {
            int resolved = 0;
            await Parallel.ForEachAsync(DnsHealthCanaries,
                new ParallelOptions { MaxDegreeOfParallelism = DnsHealthCanaries.Length },
                async (host, _) =>
                {
                    try
                    {
                        var addresses = await Resolver.ResolveAllAsync(host);
                        if (IsSafeDnsCanaryAnswer(addresses))
                            Interlocked.Increment(ref resolved);
                    }
                    catch
                    {
                        // A failed canary is a failed canary, never evidence against proxy hosts.
                    }
                });

            if (resolved < DnsCanaryMinimumSuccesses)
            {
                LogWarning($"DNS health check failed: only {resolved}/{DnsHealthCanaries.Length} canaries resolved (need {DnsCanaryMinimumSuccesses}); this run will not publish a DNS-filtered snapshot.");
                return false;
            }

            LogInfo($"DNS resolver health check passed ({resolved}/{DnsHealthCanaries.Length} canaries).");
            return true;
        }

        private async Task<List<ParsedProxy>> DropDnsDeadHostsAsync(List<ParsedProxy> proxies)
        {
            var hosts = proxies.Select(p => p.Host)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Where(h => !IPAddress.TryParse(h, out _))
                .ToList();
            if (hosts.Count == 0) return proxies;
            if (!await IsDnsResolverHealthyAsync())
            {
                // Continuing would let later resolved-IP/TCP/Xray stages act on an
                // untrustworthy DNS view. Abort before active probes; the workflow keeps
                // the last committed publication instead of publishing a mass-filtered or
                // potentially unsafe snapshot.
                LogWarning("DNS resolver health check failed; aborting before active endpoint probes to preserve the last publication.");
                throw new InvalidOperationException(
                    "DNS resolver health check failed; refusing to probe or publish this run.");
            }

            var dead = new ConcurrentBag<string>();
            await Parallel.ForEachAsync(hosts, new ParallelOptions { MaxDegreeOfParallelism = 100 },
                async (host, _) =>
                {
                    if (await Resolver.ResolveAsync(host) != null) return;                        // attempt 1 — cached
                    if (await Resolver.ResolveVerdictUncachedAsync(host) == DnsVerdict.NxDomain) // attempt 2 — fresh
                        dead.Add(host);
                    // Resolved → keep. Inconclusive (timeout/throttle) → keep.
                });

            if (dead.IsEmpty) return proxies;

            var deadSet = dead.ToHashSet(StringComparer.OrdinalIgnoreCase);
            if (DnsDropWouldTripCircuitBreaker(deadSet.Count, hosts.Count))
            {
                // The canaries are healthy, but an extreme per-source NXDOMAIN wave
                // still may indicate a resolver view affecting only the feed domains.
                // Never turn that ambiguity into a successful publish containing all
                // confirmed-dead nodes; fail this run so main keeps its last good tree.
                LogWarning($"DNS filter: {deadSet.Count}/{hosts.Count} explicit NXDOMAINs exceed the {MaxDnsDropFraction:P0} emergency breaker; aborting publication and preserving the previous snapshot.");
                throw new InvalidOperationException(
                    $"DNS filter emergency breaker tripped: {deadSet.Count}/{hosts.Count} hostname lookups returned explicit NXDOMAIN.");
            }

            int before = proxies.Count;
            var result = proxies.Where(p => !deadSet.Contains(p.Host)).ToList();
            LogWarning($"DNS-dead: dropped {deadSet.Count} confirmed NXDOMAIN hosts ({before - result.Count} nodes); inconclusive DNS results were retained.");
            return result;
        }

        // ====================== RESOLVED-IP FILTER ======================
        // IsBadHost's FireHOL/reserved-IP checks only ran for IP-LITERAL hosts — a
        // hostname that RESOLVES into a private range or a FireHOL bogon slipped
        // through untouched. This closes that gap: every surviving hostname's
        // resolved IP (already cached from the GeoIP stage) goes through the same
        // two checks. Affirmative by definition — an endpoint inside 10/8 or a
        // hijacked range can never be a public proxy, whatever it's called.
        internal static bool ResolvedIpFilterExceedsWarningThreshold(int badHostCount, int totalHostCount)
            => totalHostCount > 0 && badHostCount > totalHostCount * MaxDnsDropFraction;

        private async Task<List<ParsedProxy>> DropBadResolvedIpsAsync(List<ParsedProxy> proxies)
        {
            var hosts = proxies.Select(p => p.Host)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Where(h => !IPAddress.TryParse(h, out _))     // literals already checked in IsBadHost
                .ToList();
            if (hosts.Count == 0) return proxies;

            var bad = new ConcurrentBag<string>();
            await Parallel.ForEachAsync(hosts, new ParallelOptions { MaxDegreeOfParallelism = 100 },
                async (host, _) =>
                {
                    var addresses = await Resolver.ResolveAllAsync(host); // cached full A/AAAA set
                    if (addresses.Length == 0) return;            // unresolvable = DNS filter's territory
                    // Reject mixed answers too: clients may select any returned address.
                    if (HasUnsafeResolvedAddress(addresses))
                        bad.Add(host);
                });

            if (bad.IsEmpty) return proxies;

            var badSet = bad.ToHashSet(StringComparer.OrdinalIgnoreCase);
            if (ResolvedIpFilterExceedsWarningThreshold(badSet.Count, hosts.Count))
            {
                // This threshold is diagnostic only. Unlike NXDOMAIN, a private/reserved/
                // blacklisted IP is affirmative unsafe evidence, so never bypass this filter
                // or allow the following TCP/Xray stages to probe those hosts.
                LogWarning($"Resolved-IP filter: {badSet.Count}/{hosts.Count} hostnames resolved to unsafe addresses (over {MaxDnsDropFraction:P0}); dropping unsafe hosts and continuing only with safe endpoints.");
            }

            int before = proxies.Count;
            var result = proxies.Where(p => !badSet.Contains(p.Host)).ToList();
            LogWarning($"Resolved-IP: dropped {badSet.Count} hosts ({before - result.Count} nodes) — private/bogon/blacklisted target.");
            return result;
        }

                private async Task<List<ParsedProxy>> DropTcpRefusedAsync(List<ParsedProxy> proxies)
        {
            // RST on connect = the server's own TCP stack saying nothing listens on that
            // port. A timeout or other error is inconclusive and always keeps the node.
            var candidates = proxies
                .Where(p => !UsesUdpTransport(p) && !IsMieruPortRange(p) && int.TryParse(p.Port, out _))
                .ToList();
            if (candidates.Count == 0) return proxies;

            // Probe every resolved address for each hostname. A multi-address hostname is
            // dead only if every answer explicitly refuses the port; one refused A record
            // must not discard a node whose AAAA/other A record can still serve clients.
            var endpointSet = new Dictionary<(string Ip, int Port), byte>();
            var nodeEndpoints = new List<(ParsedProxy Node, IPAddress[] Addresses, int Port)>(candidates.Count);
            foreach (var p in candidates)
            {
                var addresses = (await Resolver.ResolveAllAsync(p.Host))
                    .Distinct()
                    .ToArray();
                if (addresses.Length == 0) continue; // unresolvable = DNS filter's territory
                int port = int.Parse(p.Port);
                foreach (var ip in addresses)
                    endpointSet.TryAdd((ip.ToString(), port), 0);
                nodeEndpoints.Add((p, addresses, port));
            }
            if (endpointSet.Count == 0) return proxies;

            var deadEndpoints = new ConcurrentBag<(string Ip, int Port)>();
            await Parallel.ForEachAsync(endpointSet.Keys, new ParallelOptions { MaxDegreeOfParallelism = 500 },
                async (ep, ct) =>
                {
                    using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    timeoutCts.CancelAfter(TimeSpan.FromSeconds(3));
                    try
                    {
                        using var tcp = new TcpClient();
                        await tcp.ConnectAsync(IPAddress.Parse(ep.Ip), ep.Port, timeoutCts.Token);
                        // Connected — this endpoint is alive (we deliberately send nothing).
                    }
                    catch (SocketException e) when (e.SocketErrorCode == SocketError.ConnectionRefused)
                    {
                        deadEndpoints.Add(ep); // affirmative death for this address only
                    }
                    catch (OperationCanceledException) { /* timeout — inconclusive, keep */ }
                    catch { /* unreachable / no-v6-route / anything else — keep */ }
                });

            if (deadEndpoints.IsEmpty) return proxies;

            var deadSet = deadEndpoints.ToHashSet();
            int droppedNodes = nodeEndpoints.Count(ne =>
                AllResolvedEndpointsRefused(ne.Addresses, ne.Port, deadSet));
            if (droppedNodes > candidates.Count * MaxDropFraction)
            {
                LogWarning($"TCP filter: {deadSet.Count} refused endpoints ({droppedNodes}/{candidates.Count} nodes) — over {MaxDropFraction:P0} circuit breaker, keeping all.");
                return proxies;
            }

            var deadNodeKeys = nodeEndpoints
                .Where(ne => AllResolvedEndpointsRefused(ne.Addresses, ne.Port, deadSet))
                .Select(ne => ne.Node.EndpointPortKey)
                .ToHashSet(StringComparer.Ordinal);
            var result = proxies.Where(p => !deadNodeKeys.Contains(p.EndpointPortKey)).ToList();
            LogWarning($"TCP-refused: dropped {proxies.Count - result.Count} nodes across {deadSet.Count} refused endpoints (all resolved addresses refused).");
            return result;
        }

        internal static bool AllResolvedEndpointsRefused(
            IEnumerable<IPAddress> addresses,
            int port,
            ISet<(string Ip, int Port)> refusedEndpoints)
        {
            var unique = addresses.Select(ip => ip.ToString())
                .Distinct(StringComparer.Ordinal)
                .ToArray();
            return unique.Length > 0 && unique.All(ip => refusedEndpoints.Contains((ip, port)));
        }

        internal static IReadOnlyList<IPAddress> GetProbeAddressAttempts(IEnumerable<IPAddress> resolvedAddresses)
            => HappyEyeballsConnector.OrderAddresses(resolvedAddresses);

        // A successful IPv4 route does not establish IPv6 reachability for a dual-stack
        // hostname. Keep probing one IPv6 address until this node has its own IPv6 pass.
        internal static bool ShouldProbeXrayAddress(ParsedProxy node, IPAddress address)
        {
            ArgumentNullException.ThrowIfNull(node);
            ArgumentNullException.ThrowIfNull(address);
            return address.AddressFamily switch
            {
                AddressFamily.InterNetworkV6 => !node.XrayVerifiedIpv6,
                AddressFamily.InterNetwork => !node.XrayVerified,
                _ => false
            };
        }

        // Add a bounded, family-specific lane so IPv6 endpoints are not starved by
        // the general Xray ranking when the global top-N is dominated by IPv4 nodes.
        // One additional profile per host prevents a single upstream from consuming
        // the entire reserved IPv6 probe budget.
        internal static List<(ParsedProxy Node, IPAddress Address)> SelectAdditionalIpv6XrayTargets(
            IEnumerable<ParsedProxy> rankedCandidates,
            ISet<ParsedProxy> alreadySelected,
            IReadOnlyDictionary<string, IPAddress> ipv6AddressesByHost,
            int maxCount)
        {
            ArgumentNullException.ThrowIfNull(rankedCandidates);
            ArgumentNullException.ThrowIfNull(alreadySelected);
            ArgumentNullException.ThrowIfNull(ipv6AddressesByHost);
            if (maxCount <= 0) return new List<(ParsedProxy Node, IPAddress Address)>();

            var selectedHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var targets = new List<(ParsedProxy Node, IPAddress Address)>();
            foreach (var node in rankedCandidates)
            {
                if (alreadySelected.Contains(node) ||
                    !ipv6AddressesByHost.TryGetValue(node.Host, out var address) ||
                    address.AddressFamily != AddressFamily.InterNetworkV6 ||
                    address.IsIPv4MappedToIPv6 ||
                    !selectedHosts.Add(node.Host))
                    continue;

                targets.Add((node, address));
                if (targets.Count >= maxCount) break;
            }
            return targets;
        }

        // ====================== XRAY DEEP CHECK ======================
        // The strongest life signal that exists without a machine in Iran: run the REAL
        // xray-core binary with one socks-inbound + one outbound per candidate, and
        // fetch generate_204 THROUGH each node. Success = full protocol handshake +
        // authentication + end-to-end proxy of real traffic. Promotion-only: an
        // Azure-vantage failure says nothing about Iran, so failures never drop.
        private const int XrayTopN = 3000;   // Broad general pool; the native-IPv6 lane has its own independent budget.
        internal const int XrayIpv6ExtraCandidateLimit = 1000; // Additional unique IPv6 hosts get a separate family-specific probe lane.
        private static readonly TimeSpan XrayStageBudget = TimeSpan.FromMinutes(8); // General IPv4/alternate-address lane.
        private static readonly TimeSpan XrayIpv6StageBudget = TimeSpan.FromMinutes(6); // Independent native-IPv6/WARP verification budget.

        internal static bool HasXrayProbeBudget(TimeSpan elapsed, TimeSpan budget) => elapsed < budget;

        private static bool IsXrayCandidate(ParsedProxy p) =>
            NormalizeProto(p.Protocol) is "vless" or "vmess" or "trojan" or "ss" or
                "http" or "https" or "socks" or "socks5"; // Xray HTTP(S) and SOCKS5 outbounds; SOCKS4/4a are discovery-only.

        internal static List<ParsedProxy> RankXrayCandidates(
            IEnumerable<ParsedProxy> proxies,
            IReadOnlyDictionary<string, string> countryCache,
            int maxCount = XrayTopN)
        {
            if (maxCount <= 0) return new List<ParsedProxy>();

            // Evidence first. Permit at most two distinct configurations per endpoint
            // so alternate SNI/credentials/transport settings get a chance without allowing
            // one popular server to consume the entire Xray probe budget.
            var ranked = proxies
                .Where(p => IsXrayCandidate(p) && int.TryParse(p.Port, out _))
                .OrderByDescending(p => p.TlsVerified)
                .ThenByDescending(p => p.IranTested)
                .ThenByDescending(p => p.SourceCount)
                .ThenBy(p => countryCache.TryGetValue(p.Host, out var cc) ? ProximityTier(cc) : 9);
            var selected = new List<ParsedProxy>(Math.Min(maxCount, XrayTopN));
            var perEndpoint = new Dictionary<string, int>(StringComparer.Ordinal);
            foreach (var candidate in ranked)
            {
                string endpoint = candidate.EndpointPortKey;
                perEndpoint.TryGetValue(endpoint, out int count);
                if (count >= 2) continue;
                perEndpoint[endpoint] = count + 1;
                selected.Add(candidate);
                if (selected.Count >= maxCount) break;
            }
            return selected;
        }

        private static async Task LogIpv6DirectEgressDiagnosticAsync()
        {
            // This measures only the GitHub runner's direct IPv6 route, not proxy health.
            // A missing route explains why even correctly configured IPv6 targets cannot
            // earn a full Xray pass from this particular collection vantage.
            var endpoints = new[]
            {
                IPAddress.Parse("2606:4700:4700::1111"),
                IPAddress.Parse("2001:4860:4860::8888")
            };
            int connected = 0, noRoute = 0;
            foreach (var address in endpoints)
            {
                try
                {
                    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                    using var socket = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp);
                    await socket.ConnectAsync(new IPEndPoint(address, 443), timeout.Token);
                    connected++;
                    LogInfo($"IPv6 direct-egress diagnostic: TCP {address}:443 reachable from the runner.");
                }
                catch (SocketException ex)
                {
                    if (ex.SocketErrorCode is SocketError.NetworkUnreachable or SocketError.HostUnreachable)
                        noRoute++;
                    LogInfo($"IPv6 direct-egress diagnostic: TCP {address}:443 failed ({ex.SocketErrorCode}).");
                }
                catch (OperationCanceledException)
                {
                    LogInfo($"IPv6 direct-egress diagnostic: TCP {address}:443 timed out.");
                }
                catch (Exception ex)
                {
                    LogInfo($"IPv6 direct-egress diagnostic: TCP {address}:443 failed ({ex.GetType().Name}).");
                }
            }

            LogInfo($"IPv6 direct-egress diagnostic summary: {connected}/{endpoints.Length} public IPv6 TCP targets reachable; " +
                    $"{noRoute} explicit no-route errors. Diagnostic only; this does not count as proxy verification.");
        }

        private async Task XrayVerifyAsync(List<ParsedProxy> proxies,
            ConcurrentDictionary<string, string> countryCache)
        {
            string? xrayBin = Environment.GetEnvironmentVariable("XRAY_BIN");
            if (string.IsNullOrEmpty(xrayBin) || !File.Exists(xrayBin))
            {
                LogInfo("Xray deep check: XRAY_BIN unset or binary missing — stage skipped (fail-soft).");
                return;
            }

            await LogIpv6DirectEgressDiagnosticAsync();

            // Rank nodes once for the general Xray pool, but retain every vetted A/AAAA
            // address for each node. A successful address proves general reachability only.
            var candidates = RankXrayCandidates(proxies, countryCache, XrayTopN);
            if (candidates.Count == 0) { LogInfo("Xray deep check: no candidates."); return; }

            var primaryTargets = new List<(ParsedProxy Node, IPAddress Address)>();
            var alternateTargets = new List<(ParsedProxy Node, IPAddress Address)>();
            int noAddress = 0, unsafeAddressSet = 0;

            foreach (var p in candidates)
            {
                IPAddress[] resolved = await Resolver.ResolveAllAsync(p.Host);
                if (resolved.Length == 0)
                {
                    noAddress++;
                    continue;
                }

                // Fail closed on mixed answers: every address a client might select must
                // satisfy the same public-endpoint policy before any Xray socket is opened.
                if (resolved.Any(ip => IsPrivateOrReservedIp(ip) ||
                                       IsFireholBlacklisted(ip) ||
                                       IsCloudflareIp(ip)))
                {
                    unsafeAddressSet++;
                    continue;
                }

                var addresses = GetProbeAddressAttempts(resolved);
                if (addresses.Count == 0) continue;

                primaryTargets.Add((p, addresses[0]));
                for (int i = 1; i < addresses.Count; i++)
                    alternateTargets.Add((p, addresses[i]));
            }

            // The general pool is evidence-ranked across all protocols and address families.
            // Add a separate IPv6 lane from the full ranked candidate set, otherwise a
            // globally IPv4-heavy ranking can leave native IPv6 nodes untested indefinitely.
            var generalCandidateSet = candidates.ToHashSet();
            var allRankedCandidates = RankXrayCandidates(proxies, countryCache, int.MaxValue);
            var checkedIpv6Hosts = new HashSet<string>(
                candidates.Select(candidate => candidate.Host), StringComparer.OrdinalIgnoreCase);
            var ipv6AddressesByHost = new Dictionary<string, IPAddress>(StringComparer.OrdinalIgnoreCase);
            int ipv6CandidateHostsChecked = 0;
            int ipv6CandidateNoAddress = 0, ipv6CandidateUnsafe = 0;
            int ipv6CandidateNoIpv6 = 0, ipv6CandidateUnsupported = 0;

            foreach (var candidate in allRankedCandidates)
            {
                if (!checkedIpv6Hosts.Add(candidate.Host)) continue;
                ipv6CandidateHostsChecked++;

                IPAddress[] resolved = await Resolver.ResolveAllAsync(candidate.Host);
                if (resolved.Length == 0)
                {
                    ipv6CandidateNoAddress++;
                    continue;
                }
                if (resolved.Any(ip => IsPrivateOrReservedIp(ip) ||
                                       IsFireholBlacklisted(ip) ||
                                       IsCloudflareIp(ip)))
                {
                    ipv6CandidateUnsafe++;
                    continue;
                }

                var ipv6Address = resolved.FirstOrDefault(ip =>
                    ip.AddressFamily == AddressFamily.InterNetworkV6 && !ip.IsIPv4MappedToIPv6);
                if (ipv6Address is null)
                {
                    ipv6CandidateNoIpv6++;
                    continue;
                }

                // Unsupported outbound conversion is not a probe and must not consume
                // the dedicated lane. Actual success still requires the full HTTP 204 test.
                if (BuildXrayOutbound(candidate, "ipv6-priority-candidate", ipv6Address.ToString()) is null)
                {
                    ipv6CandidateUnsupported++;
                    continue;
                }

                ipv6AddressesByHost[candidate.Host] = ipv6Address;
                if (ipv6AddressesByHost.Count >= XrayIpv6ExtraCandidateLimit) break;
            }

            var ipv6PriorityTargets = SelectAdditionalIpv6XrayTargets(
                allRankedCandidates, generalCandidateSet, ipv6AddressesByHost,
                XrayIpv6ExtraCandidateLimit);

            LogInfo($"Xray IPv6 priority lane: selected {ipv6PriorityTargets.Count} additional unique hosts " +
                    $"after checking {ipv6CandidateHostsChecked} ranked hosts " +
                    $"(no address {ipv6CandidateNoAddress}, unsafe {ipv6CandidateUnsafe}, no IPv6 {ipv6CandidateNoIpv6}, " +
                    $"unsupported conversion {ipv6CandidateUnsupported}); " +
                    $"general candidate pool={candidates.Count}, additional limit={XrayIpv6ExtraCandidateLimit}.");

            if (primaryTargets.Count == 0 && ipv6PriorityTargets.Count == 0)
            {
                LogInfo($"Xray deep check: no safe resolved candidates (unresolved {noAddress}, unsafe {unsafeAddressSet}).");
                return;
            }

            var stageSw = Stopwatch.StartNew();
            bool useCloudflareWarpIpv6 = CloudflareWarpIpv6Egress.IsEnabled;

            // When the free WARP route is enabled, keep all ordinary Xray traffic on
            // the runner's original route. Defer IPv6 endpoint attempts to the isolated
            // family-specific lane below, after WARP proves IPv6 HTTPS egress.
            var primaryProbeTargets = useCloudflareWarpIpv6
                ? primaryTargets.Where(target => target.Address.AddressFamily != AddressFamily.InterNetworkV6).ToList()
                : primaryTargets;
            if (primaryProbeTargets.Count > 0)
                await RunXrayProbeBatchAsync(primaryProbeTargets, xrayBin, stageSw, XrayStageBudget, "preferred-address");

            // Retry alternate IPv4 addresses in the ordinary lane. IPv6 alternatives
            // are retained for the dedicated WARP lane so a missing runner route cannot
            // consume their verification attempt before the tunnel is active.
            var pendingAlternates = alternateTargets
                .Where(target => ShouldProbeXrayAddress(target.Node, target.Address)).ToList();
            var generalIpv6Targets = useCloudflareWarpIpv6
                ? primaryTargets.Concat(alternateTargets)
                    .Where(target =>
                        target.Address.AddressFamily == AddressFamily.InterNetworkV6 &&
                        !target.Address.IsIPv4MappedToIPv6 &&
                        ShouldProbeXrayAddress(target.Node, target.Address))
                    .GroupBy(target => target.Node.NodeIdentityKey, StringComparer.Ordinal)
                    .Select(group => group.First())
                    .ToList()
                : new List<(ParsedProxy Node, IPAddress Address)>();

            var generalAlternateTargets = useCloudflareWarpIpv6
                ? pendingAlternates.Where(target => target.Address.AddressFamily != AddressFamily.InterNetworkV6).ToList()
                : pendingAlternates;

            int alternateBatches = 0;
            foreach (var batch in generalAlternateTargets.Chunk(XrayTopN))
            {
                if (!HasXrayProbeBudget(stageSw.Elapsed, XrayStageBudget)) break;

                var stillNeeded = batch
                    .Where(target => ShouldProbeXrayAddress(target.Node, target.Address)).ToList();
                if (stillNeeded.Count == 0) continue;

                alternateBatches++;
                await RunXrayProbeBatchAsync(
                    stillNeeded, xrayBin, stageSw, XrayStageBudget,
                    $"alternate-address batch {alternateBatches}");
            }

            // IPv6 endpoints are explicitly pinned to resolved IPv6 literals. With
            // WARP enabled, this includes candidates from both the general top-N pool
            // and the additional 1,000-host reservation; distinct secure node identities
            // remain distinct even when they share a hostname.
            var ipv6TargetsForLane = useCloudflareWarpIpv6
                ? generalIpv6Targets.Concat(ipv6PriorityTargets)
                    .Where(target => !target.Node.XrayVerifiedIpv6)
                    .GroupBy(target => target.Node.NodeIdentityKey, StringComparer.Ordinal)
                    .Select(group => group.First())
                    .ToList()
                : ipv6PriorityTargets.Where(target => !target.Node.XrayVerifiedIpv6).ToList();

            // Start an independent clock after the general lane. Exhausting its
            // eight-minute budget does not prevent this IPv6 lane from starting.
            var ipv6StageSw = Stopwatch.StartNew();
            if (ipv6TargetsForLane.Count > 0 &&
                HasXrayProbeBudget(ipv6StageSw.Elapsed, XrayIpv6StageBudget))
            {
                if (useCloudflareWarpIpv6)
                {
                    try
                    {
                        CloudflareWarpIpv6Result egress =
                            await CloudflareWarpIpv6Egress.ConnectAndVerifyAsync();

                        if (!egress.Connected)
                        {
                            LogWarning("Cloudflare WARP IPv6 egress was unavailable; IPv6 candidates remain unverified and stay in discovery feeds. " + egress.Detail);
                        }
                        else
                        {
                            LogSuccess($"Cloudflare WARP IPv6 egress verified ({egress.EgressAddress}); starting full Xray IPv6 round-trip checks.");
                            int ipv6BatchNumber = 0;
                            foreach (var batch in ipv6TargetsForLane.Chunk(XrayTopN))
                            {
                                if (!HasXrayProbeBudget(ipv6StageSw.Elapsed, XrayIpv6StageBudget)) break;

                                var stillNeededIpv6 = batch
                                    .Where(target => !target.Node.XrayVerifiedIpv6)
                                    .ToList();
                                if (stillNeededIpv6.Count == 0) continue;

                                ipv6BatchNumber++;
                                await RunXrayProbeBatchAsync(
                                    stillNeededIpv6, xrayBin, ipv6StageSw, XrayIpv6StageBudget,
                                    $"IPv6-priority batch {ipv6BatchNumber} (Cloudflare WARP)");
                            }
                        }
                    }
                    finally
                    {
                        var disconnect = await CloudflareWarpIpv6Egress.DisconnectAsync();
                        if (disconnect.Succeeded)
                            LogInfo("Cloudflare WARP disconnected after the IPv6 Xray lane.");
                        else
                            LogWarning("Cloudflare WARP cleanup reported a problem: " + disconnect.Detail);
                    }
                }
                else
                {
                    int ipv6BatchNumber = 0;
                    foreach (var batch in ipv6TargetsForLane.Chunk(XrayTopN))
                    {
                        if (!HasXrayProbeBudget(ipv6StageSw.Elapsed, XrayIpv6StageBudget)) break;

                        var stillNeededIpv6 = batch
                            .Where(target => !target.Node.XrayVerifiedIpv6)
                            .ToList();
                        if (stillNeededIpv6.Count == 0) continue;

                        ipv6BatchNumber++;
                        await RunXrayProbeBatchAsync(
                            stillNeededIpv6, xrayBin, ipv6StageSw, XrayIpv6StageBudget,
                            $"IPv6-priority batch {ipv6BatchNumber}");
                    }
                }
            }

            if (ipv6TargetsForLane.Count > 0 &&
                !HasXrayProbeBudget(ipv6StageSw.Elapsed, XrayIpv6StageBudget))
                LogWarning($"Xray IPv6 priority lane: {ipv6TargetsForLane.Count} selected targets were not started before its independent {XrayIpv6StageBudget.TotalMinutes:0}-minute budget expired.");

            int testedNodes = proxies.Count(node => node.XrayTested);
            int verifiedNodes = proxies.Count(node => node.XrayVerified);
            int verifiedIpv6Nodes = proxies.Count(node => node.XrayVerifiedIpv6);
            LogInfo($"Xray deep check: {verifiedNodes}/{testedNodes} nodes completed a FULL proxy roundtrip " +
                    $"(general lane {stageSw.Elapsed.TotalSeconds:0}s; IPv6 lane {ipv6StageSw.Elapsed.TotalSeconds:0}s/" +
                    $"{XrayIpv6StageBudget.TotalMinutes:0}m; IPv6 full-roundtrip nodes={verifiedIpv6Nodes}; " +
                    $"alternate batches {alternateBatches}; alternate address attempts queued {pendingAlternates.Count}; " +
                    $"IPv6-priority targets={ipv6PriorityTargets.Count}; " +
                    $"unresolved {noAddress}, unsafe address sets {unsafeAddressSet}). Failures are not drops.");
        }

        private async Task<int> RunXrayProbeBatchAsync(
            IReadOnlyList<(ParsedProxy Node, IPAddress Address)> targets,
            string xrayBin,
            Stopwatch stageSw,
            TimeSpan stageBudget,
            string batchLabel)
        {
            const int basePort = 21000;
            var inbounds = new List<object>();
            var outbounds = new List<object>
                { new Dictionary<string, object?> { ["tag"] = "direct", ["protocol"] = "freedom" } };
            var rules = new List<object>();
            var portMap = new Dictionary<int, (ParsedProxy Node, AddressFamily Family)>();

            foreach (var target in targets)
            {
                if (!HasXrayProbeBudget(stageSw.Elapsed, stageBudget)) break;

                int localPort = basePort + portMap.Count;
                var outbound = BuildXrayOutbound(target.Node, $"ob{localPort}", target.Address.ToString());
                if (outbound == null) continue; // Unsupported conversion is not proof of death.

                inbounds.Add(new Dictionary<string, object?>
                {
                    ["tag"] = $"ib{localPort}", ["listen"] = "127.0.0.1", ["port"] = localPort,
                    ["protocol"] = "socks",
                    ["settings"] = new Dictionary<string, object?> { ["auth"] = "noauth", ["udp"] = false }
                });
                outbounds.Add(outbound);
                rules.Add(new Dictionary<string, object?>
                {
                    ["type"] = "field",
                    ["inboundTag"] = new List<string> { $"ib{localPort}" },
                    ["outboundTag"] = $"ob{localPort}"
                });
                portMap[localPort] = (target.Node, target.Address.AddressFamily);
            }

            if (portMap.Count == 0) return 0;

            var config = new Dictionary<string, object?>
            {
                ["log"] = new Dictionary<string, object?> { ["loglevel"] = "error" },
                ["inbounds"] = inbounds,
                ["outbounds"] = outbounds,
                ["routing"] = new Dictionary<string, object?> { ["rules"] = rules }
            };
            string cfgPath = Path.Combine(
                Path.GetTempPath(), "fastnodes-xray-" + Guid.NewGuid().ToString("N") + ".json");
            await File.WriteAllTextAsync(cfgPath, JsonSerializer.Serialize(config));

            Process? proc = null;
            Task<string>? drainOut = null;
            Task<string>? drainErr = null;
            int verified = 0, probed = 0;
            int ipv4Verified = 0, ipv4Probed = 0;
            int ipv6Verified = 0, ipv6Probed = 0;
            try
            {
                var startInfo = new ProcessStartInfo
                {
                    FileName = xrayBin,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                startInfo.ArgumentList.Add("run");
                startInfo.ArgumentList.Add("-c");
                startInfo.ArgumentList.Add(cfgPath);
                proc = Process.Start(startInfo);
                if (proc == null)
                {
                    LogWarning($"Xray deep check ({batchLabel}): failed to start process.");
                    return 0;
                }

                // Drain both pipes immediately; Xray emits per-outbound startup messages.
                drainOut = proc.StandardOutput.ReadToEndAsync();
                drainErr = proc.StandardError.ReadToEndAsync();

                bool ready = false;
                for (int i = 0; i < 900 && !ready && HasXrayProbeBudget(stageSw.Elapsed, stageBudget); i++)
                {
                    if (proc.HasExited) break;
                    await Task.Delay(100);
                    try
                    {
                        using var first = new TcpClient();
                        await first.ConnectAsync(IPAddress.Loopback, basePort);
                        using var last = new TcpClient();
                        await last.ConnectAsync(IPAddress.Loopback, basePort + portMap.Count - 1);
                        ready = true;
                    }
                    catch { }
                }

                if (!ready)
                {
                    string errorOutput = "", standardOutput = "";
                    if (proc.HasExited)
                    {
                        try
                        {
                            await Task.WhenAll(drainOut, drainErr).WaitAsync(TimeSpan.FromSeconds(2));
                        }
                        catch { }
                        errorOutput = drainErr is { IsCompletedSuccessfully: true } ? drainErr.Result : "";
                        standardOutput = drainOut is { IsCompletedSuccessfully: true } ? drainOut.Result : "";
                    }

                    LogWarning($"Xray deep check ({batchLabel}): inbounds were not ready. " +
                               $"Xray status: {(proc.HasExited ? "crashed" : "running")}. " +
                               $"Error output: {errorOutput}. Std output: {standardOutput}");
                    return 0;
                }

                await Parallel.ForEachAsync(
                    portMap.Keys,
                    new ParallelOptions { MaxDegreeOfParallelism = 50 },
                    async (localPort, ct) =>
                    {
                        if (!HasXrayProbeBudget(stageSw.Elapsed, stageBudget)) return;

                        var target = portMap[localPort];
                        ParsedProxy node = target.Node;
                        bool isIpv6 = target.Family == AddressFamily.InterNetworkV6;
                        node.XrayTested = true;
                        Interlocked.Increment(ref probed);
                        if (isIpv6) Interlocked.Increment(ref ipv6Probed);
                        else if (target.Family == AddressFamily.InterNetwork) Interlocked.Increment(ref ipv4Probed);

                        var roundTripTimer = Stopwatch.StartNew();
                        bool roundTripPassed =
                            await XrayConnectivityProbe.ProbeViaSocksAsync(localPort, ct);
                        roundTripTimer.Stop();

                        if (roundTripPassed)
                        {
                            long roundTripMs = Math.Max(
                                1, (long)Math.Round(roundTripTimer.Elapsed.TotalMilliseconds));
                            node.RecordXrayRoundTrip(roundTripMs);
                            node.XrayVerified = true;
                            Interlocked.Increment(ref verified);
                            if (isIpv6)
                            {
                                node.XrayVerifiedIpv6 = true;
                                Interlocked.Increment(ref ipv6Verified);
                            }
                            else if (target.Family == AddressFamily.InterNetwork)
                            {
                                Interlocked.Increment(ref ipv4Verified);
                            }
                        }
                    });

                LogInfo($"Xray deep check ({batchLabel}): {verified}/{probed} address attempts completed a FULL proxy roundtrip " +
                        $"(IPv4 {ipv4Verified}/{ipv4Probed}, IPv6 {ipv6Verified}/{ipv6Probed}; " +
                        $"{stageSw.Elapsed.TotalSeconds:0}s; {portMap.Count - probed} not started by budget).");
                return verified;
            }
            finally
            {
                try
                {
                    if (proc is { HasExited: false })
                    {
                        proc.Kill(entireProcessTree: true);
                        await proc.WaitForExitAsync();
                    }
                }
                catch { }
                if (drainOut is not null && drainErr is not null)
                {
                    try { await Task.WhenAll(drainOut, drainErr).WaitAsync(TimeSpan.FromSeconds(2)); }
                    catch { }
                }
                proc?.Dispose();
                try { File.Delete(cfgPath); } catch { }
            }
        }

        // Full roundtrip probe: SOCKS5 handshake → CONNECT www.gstatic.com:80 →
        // HTTP GET /generate_204 → the expected 204 response is affirmative life.
        // Safe-list of Shadowsocks ciphers that xray-core actually supports.
        // Feeding it an unsupported cipher (like aes-256-cfb) crashes Xray on startup.
        private static readonly HashSet<string> XraySupportedSsCiphers = new(StringComparer.OrdinalIgnoreCase)
        {
            "aes-256-gcm", "aes-128-gcm",
            "chacha20-poly1305", "chacha20-ietf-poly1305",
            "xchacha20-poly1305", "xchacha20-ietf-poly1305",
            "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
            "2022-blake3-chacha20-poly1305"
        };

        private static JsonElement? TryGetVmessJson(string baseLink)
        {
            try
            {
                if (!baseLink.StartsWith("vmess://", StringComparison.OrdinalIgnoreCase))
                    return null;
                string token = baseLink["vmess://".Length..].Split('#', '?')[0]
                    .Replace('-', '+').Replace('_', '/');
                int padding = token.Length % 4;
                if (padding > 0) token += new string('=', 4 - padding);
                using var document = JsonDocument.Parse(Convert.FromBase64String(token));
                return document.RootElement.Clone();
            }
            catch
            {
                return null;
            }
        }

        private static string GetVmessJsonString(JsonElement? json, string property, string fallback = "")
        {
            if (json is JsonElement root && root.ValueKind == JsonValueKind.Object &&
                root.TryGetProperty(property, out var value))
            {
                if (value.ValueKind == JsonValueKind.String) return value.GetString() ?? fallback;
                if (value.ValueKind == JsonValueKind.Number) return value.ToString();
            }
            return fallback;
        }

        private static string GetVmessJsonAlpn(JsonElement? json)
        {
            if (json is not JsonElement root || root.ValueKind != JsonValueKind.Object ||
                !root.TryGetProperty("alpn", out var value))
                return "";
            if (value.ValueKind == JsonValueKind.String) return value.GetString() ?? "";
            if (value.ValueKind == JsonValueKind.Array)
                return string.Join(",", value.EnumerateArray()
                    .Where(item => item.ValueKind == JsonValueKind.String)
                    .Select(item => item.GetString() ?? ""));
            return "";
        }

        // Link → Xray outbound. URI protocols read query options; standard VMess
        // share links read their settings from the original base64 JSON payload.
        // Unconvertible nodes are skipped for this probe only, never dropped.
        internal static bool TryNormalizeRealityPublicKey(
            string? publicKey, out string normalized)
        {
            normalized = "";
            if (string.IsNullOrWhiteSpace(publicKey)) return false;

            // Xray decodes REALITY password using base64.RawURLEncoding:
            // URL-safe alphabet, no padding. Accept standard/padded Base64 from
            // feeds, but always emit the exact representation Xray expects.
            string value = publicKey;
            if (value.Any(c =>
                !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') || c is '+' or '/' or '-' or '_' or '=')))
                return false;

            int firstPadding = value.IndexOf('=');
            if (firstPadding >= 0 &&
                (value.Length - firstPadding > 2 ||
                 value.Skip(firstPadding).Any(c => c != '=') ||
                 value.Length % 4 != 0))
                return false;

            string unpadded = value.TrimEnd('=');
            if (unpadded.Length % 4 == 1) return false;

            string standard = unpadded.Replace('-', '+').Replace('_', '/');
            int requiredPadding = (4 - standard.Length % 4) % 4;
            standard += new string('=', requiredPadding);

            try
            {
                byte[] bytes = Convert.FromBase64String(standard);
                if (bytes.Length != 32) return false;
                normalized = Convert.ToBase64String(bytes)
                    .TrimEnd('=').Replace('+', '-').Replace('/', '_');
                return true;
            }
            catch (FormatException)
            {
                return false;
            }
        }

        internal static bool IsValidRealityPublicKey(string? publicKey)
            => TryNormalizeRealityPublicKey(publicKey, out _);

        internal static bool IsValidRealityShortId(string? shortId)
            => shortId is not null &&
               shortId.Length <= 16 &&
               shortId.Length % 2 == 0 &&
               shortId.All(Uri.IsHexDigit);

        // Keep this list aligned with the Xray-core version pinned by collect.yml.
        // Xray rejects unknown fingerprints while parsing its configuration, which
        // previously caused one source profile to crash every outbound in a batch.
        private static readonly HashSet<string> XrayProbeFingerprints = new(StringComparer.Ordinal)
        {
            "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq",
            "random", "randomized", "randomizednoalpn", "unsafe",
            "hellofirefox_99", "hellofirefox_102", "hellofirefox_105", "hellofirefox_120",
            "hellochrome_83", "hellochrome_87", "hellochrome_96", "hellochrome_100",
            "hellochrome_102", "hellochrome_106_shuffle", "hellochrome_120", "hellochrome_131",
            "helloios_13", "helloios_14", "helloedge_85", "helloedge_106",
            "hellosafari_16_0", "hello360_11_0", "helloqq_11_1",
            "hellogolang", "hellorandomized", "hellorandomizedalpn", "hellorandomizednoalpn",
            "hellofirefox_auto", "hellofirefox_55", "hellofirefox_56", "hellofirefox_63",
            "hellofirefox_65", "hellochrome_auto", "hellochrome_58", "hellochrome_62",
            "hellochrome_70", "hellochrome_72", "helloios_auto", "helloios_11_1",
            "helloios_12_1", "helloandroid_11_okhttp", "helloedge_auto", "hellosafari_auto",
            "hello360_auto", "hello360_7_5", "helloqq_auto", "hellochrome_100_psk",
            "hellochrome_112_psk_shuf", "hellochrome_114_padding_psk_shuf",
            "hellochrome_115_pq", "hellochrome_115_pq_psk", "hellochrome_120_pq"
        };

        internal static string NormalizeXrayProbeFingerprint(string? fingerprint, bool reality)
        {
            string candidate = (fingerprint ?? "").Trim().ToLowerInvariant();
            if (candidate.Length == 0)
                return "chrome"; // Xray's default ClientHello fingerprint.

            if (candidate == "randomized-noalpn")
                candidate = "randomizednoalpn";
            else
            {
                candidate = candidate.Replace('-', '_');
                foreach (string browser in new[]
                         { "chrome_", "firefox_", "safari_", "ios_", "android_", "edge_", "360_", "qq_" })
                {
                    if (candidate.StartsWith(browser, StringComparison.Ordinal))
                    {
                        candidate = "hello" + candidate;
                        break;
                    }
                }
            }

            // REALITY needs a uTLS fingerprint; these two Xray TLS modes cannot
            // supply one for the REALITY handshake, so use the supported Chrome preset.
            if (!XrayProbeFingerprints.Contains(candidate) ||
                (reality && candidate is "unsafe" or "hellogolang"))
                return "chrome";

            return candidate;
        }

        internal static Dictionary<string, object?>? BuildXrayOutbound(
            ParsedProxy p, string tag, string? connectAddress = null)
        {
            // Socket destination may be pinned to a previously vetted DNS answer.
            // The canonical node key stays based on the advertised hostname and port;
            // this socket address is only a network optimization for a specific probe.
            string endpointAddress = string.IsNullOrWhiteSpace(connectAddress) ? p.Host : connectAddress;
            string proto = NormalizeProto(p.Protocol);
            var q = QueryFromBaseLink(p);
            JsonElement? vmessJson = proto == "vmess" ? TryGetVmessJson(p.BaseLink) : null;

            var stream = new Dictionary<string, object?>();
            string network = string.IsNullOrEmpty(p.Network) ? "tcp" : p.Network.ToLowerInvariant();
            bool reality = !string.IsNullOrEmpty(p.Pbk) || p.Security.Equals("reality", StringComparison.OrdinalIgnoreCase);
            bool tls = reality || p.Security.Equals("tls", StringComparison.OrdinalIgnoreCase) ||
                (proto is "trojan" or "https");

            // Xray-core rejects REALITY on WebSocket and HTTP/2 transports. One such
            // outbound makes the entire generated config fail at startup, wiping this
            // run's Xray evidence. Skip only the unsupported probe; keep the node in the
            // ordinary pool because a failed probe conversion is not proof of death.
            if (reality && network is not ("tcp" or "grpc")) return null;

            switch (network)
            {
                case "tcp":
                    stream["network"] = "tcp"; break;
                case "ws":
                    stream["network"] = "ws";
                    var ws = new Dictionary<string, object?> { ["path"] = string.IsNullOrEmpty(p.Path) ? "/" : p.Path };
                    string wsHost = proto == "vmess" && vmessJson is not null
                        ? GetVmessJsonString(vmessJson, "host")
                        : q.GetValueOrDefault("host", "");
                    if (!string.IsNullOrEmpty(wsHost))
                        ws["headers"] = new Dictionary<string, object?> { ["Host"] = wsHost };
                    stream["wsSettings"] = ws;
                    break;
                case "grpc":
                    stream["network"] = "grpc";
                    stream["grpcSettings"] = new Dictionary<string, object?>
                    {
                        ["serviceName"] = proto == "vmess"
                            ? p.Path
                            : q.GetValueOrDefault("serviceName", ""),
                        ["multiMode"] = q.GetValueOrDefault("mode", "") == "multi"
                    };
                    break;
                case "h2":
                    stream["network"] = "h2";
                    string h2Host = proto == "vmess" && vmessJson is not null
                        ? GetVmessJsonString(vmessJson, "host")
                        : q.GetValueOrDefault("host", "");
                    if (string.IsNullOrEmpty(h2Host)) h2Host = p.Host;
                    stream["h2Settings"] = new Dictionary<string, object?>
                    {
                        ["host"] = new List<string> { h2Host },
                        ["path"] = string.IsNullOrEmpty(p.Path) ? "/" : p.Path
                    };
                    break;
                default:
                    return null;   // unknown transport — don't guess
            }

            if (tls)
            {
                string sni = string.IsNullOrEmpty(p.Sni) ? p.Host : p.Sni;
                string fp = proto == "vmess" && vmessJson is not null
                    ? GetVmessJsonString(vmessJson, "fp")
                    : q.GetValueOrDefault("fp", "");
                fp = NormalizeXrayProbeFingerprint(fp, reality);
                string alpn = proto == "vmess" && vmessJson is not null
                    ? GetVmessJsonAlpn(vmessJson)
                    : q.GetValueOrDefault("alpn", "");
                if (reality)
                {
                    // Xray requires a 32-byte X25519 public key and an even-length
                    // hexadecimal shortId (0-16 chars). Reject malformed fields before
                    // they can make the whole batched Xray config fail at startup.
                    if (!TryNormalizeRealityPublicKey(p.Pbk, out string realityPassword) ||
                        !IsValidRealityShortId(p.Sid))
                        return null;
                    stream["security"] = "reality";
                    stream["realitySettings"] = new Dictionary<string, object?>
                    {
                        ["serverName"] = sni, ["fingerprint"] = fp,
                        // Xray renamed the legacy "publicKey" field to "password"
                        // and decodes it as unpadded URL-safe Base64.
                        ["password"] = realityPassword, ["shortId"] = p.Sid, ["spiderX"] = "/"
                    };
                }
                else
                {
                    stream["security"] = "tls";
                    var tlsSettings = new Dictionary<string, object?>
                    {
                        ["serverName"] = sni,
                        ["fingerprint"] = fp
                    };
                    if (!string.IsNullOrWhiteSpace(alpn))
                        tlsSettings["alpn"] = alpn.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                    // "allowInsecure" was removed in Xray 26.x; the deep check intentionally
                    // uses Xray's current certificate-verification behavior.
                    stream["tlsSettings"] = tlsSettings;
                }
            }

            object settings;
            switch (proto)
            {
                case "vless":
                {
                    if (!IsValidVlessCredential(p.Credential)) return null;
                    // The original URI is authoritative when available. This also
                    // protects manually constructed ParsedProxy instances whose new
                    // structured field has not been populated by a caller.
                    string vlessEncryption = NormalizeVlessEncryption(
                        q.GetValueOrDefault("encryption",
                            string.IsNullOrWhiteSpace(p.VlessEncryption) ? "none" : p.VlessEncryption));
                    if (!IsSupportedVlessEncryptionForXray(vlessEncryption)) return null;
                    var user = new Dictionary<string, object?>
                    {
                        ["id"] = p.Credential,
                        ["encryption"] = vlessEncryption
                    };
                    if (!string.IsNullOrWhiteSpace(p.Flow))
                    {
                        // These are the two flow values supported by current Xray outbounds.
                        // VLESS Encryption is an independent inner layer and permits Vision
                        // even when the outer stream security is "none".
                        string flow = p.Flow.Trim().ToLowerInvariant();
                        if (flow is not ("xtls-rprx-vision" or "xtls-rprx-vision-udp443") ||
                            (!tls && !reality &&
                             vlessEncryption.Equals("none", StringComparison.OrdinalIgnoreCase)))
                            return null;
                        user["flow"] = flow;
                    }
                    settings = new Dictionary<string, object?>
                    {
                        ["vnext"] = new List<object> { new Dictionary<string, object?>
                            { ["address"] = endpointAddress, ["port"] = int.Parse(p.Port),
                              ["users"] = new List<object> { user } } }
                    };
                    break;
                }
                case "vmess":
                {
                    if (!IsValidVmessCredential(p.Credential)) return null;
                    string vmessSecurity = GetVmessJsonString(vmessJson, "scy", "auto").Trim().ToLowerInvariant();
                    if (string.IsNullOrWhiteSpace(vmessSecurity)) vmessSecurity = "auto";
                    if (vmessSecurity is not ("auto" or "aes-128-gcm" or "chacha20-poly1305"))
                        return null;
                    if (p.Aid is < 0 or > 65535) return null;
                    settings = new Dictionary<string, object?>
                    {
                        ["vnext"] = new List<object> { new Dictionary<string, object?>
                            { ["address"] = endpointAddress, ["port"] = int.Parse(p.Port),
                              ["users"] = new List<object> { new Dictionary<string, object?>
                                  { ["id"] = p.Credential, ["alterId"] = p.Aid, ["security"] = vmessSecurity } } } }
                    };
                    break;
                }
                case "trojan":
                {
                    if (string.IsNullOrEmpty(p.Credential)) return null;
                    settings = new Dictionary<string, object?>
                    {
                        ["servers"] = new List<object> { new Dictionary<string, object?>
                            { ["address"] = endpointAddress, ["port"] = int.Parse(p.Port), ["password"] = p.Credential } }
                    };
                    break;
                }
                case "http":
                case "https":
                {
                    var httpSettings = new Dictionary<string, object?>
                    {
                        ["address"] = endpointAddress,
                        ["port"] = int.Parse(p.Port)
                    };
                    if (!string.IsNullOrEmpty(p.Credential))
                    {
                        int separator = p.Credential.IndexOf(':');
                        if (separator <= 0) return null;
                        httpSettings["user"] = p.Credential[..separator];
                        httpSettings["pass"] = p.Credential[(separator + 1)..];
                    }
                    settings = httpSettings;
                    break;
                }
                case "socks":
                case "socks5":
                {
                    var socksSettings = new Dictionary<string, object?>
                    {
                        ["address"] = endpointAddress,
                        ["port"] = int.Parse(p.Port)
                    };
                    if (!string.IsNullOrEmpty(p.Credential))
                    {
                        int separator = p.Credential.IndexOf(':');
                        if (separator <= 0 || separator == p.Credential.Length - 1) return null;
                        socksSettings["user"] = p.Credential[..separator];
                        socksSettings["pass"] = p.Credential[(separator + 1)..];
                    }
                    settings = socksSettings;
                    break;
                }
                case "ss":
                {
                    int colon = p.Credential.IndexOf(':');
                    if (colon <= 0 || colon == p.Credential.Length - 1) return null;
                    string method = p.Credential[..colon].Trim().ToLowerInvariant();
                    // Only current Xray-documented ciphers are sent to the batch config.
                    // Normalize aliases/case because the core expects canonical labels.
                    if (!XraySupportedSsCiphers.Contains(method)) return null;
                    settings = new Dictionary<string, object?>
                    {
                        ["servers"] = new List<object> { new Dictionary<string, object?>
                            { ["address"] = endpointAddress, ["port"] = int.Parse(p.Port),
                              ["method"] = method,
                              ["password"] = p.Credential[(colon + 1)..] } }
                    };
                    break;
                }
                default:
                    return null;
            }

            return new Dictionary<string, object?>
            {
                ["tag"] = tag,
                ["protocol"] = proto == "ss" ? "shadowsocks" :
                    proto is "https" or "http" ? "http" :
                    proto is "socks" or "socks5" ? "socks" : proto,
                ["settings"] = settings,
                ["streamSettings"] = stream
            };
        }

        // Option B helper: re-read the query string from the ORIGINAL link. vmess base64
        // links have no query → empty dict (vmess never needs fp/serviceName anyway).
        private static Dictionary<string, string> QueryFromBaseLink(ParsedProxy p)
        {
            try { return ParseQuery(new Uri(p.BaseLink).Query); }
            catch { return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase); }
        }

        // ====================== EDGE VERIFICATION ======================
        internal static readonly string ExpectedEdgeWorkerBuild = $"fastnodes-worker-{ProductVersion}";

        internal static string ReadEdgeWorkerBuild(JsonElement responseRoot)
        {
            return responseRoot.ValueKind == JsonValueKind.Object &&
                   responseRoot.TryGetProperty("workerVersion", out var version) &&
                   version.ValueKind == JsonValueKind.String &&
                   !string.IsNullOrWhiteSpace(version.GetString())
                ? version.GetString()!.Trim()
                : "unreported";
        }

        internal static bool IsExpectedEdgeWorkerBuild(string? build)
            => string.Equals(build, ExpectedEdgeWorkerBuild, StringComparison.Ordinal);

        // Second vantage via the Cloudflare Worker. Pool 1 reconfirms Azure TLS passes;
        // pool 2 tests TLS-capable nodes Azure did not verify. Hostnames are sent as-is
        // so the Worker resolves DNS from its own vantage too. Promotion-only.
        // The Worker accepts at most 25 targets and probes four concurrently. A
        // 5,000-endpoint pool cannot be completed reliably inside this stage's budget.
        // Sample 750 candidates (balanced across prior TLS passes/failures) and retry
        // only transient transport/HTTP failures with a small, bounded backoff.
        private const int EdgeMaxEndpoints = 750;
        private const int EdgeBatchSize = 25;
        internal const int EdgeBatchMaxAttempts = 3;
        private static readonly TimeSpan EdgeRetryAfterLimit = TimeSpan.FromSeconds(8);

        internal static bool ShouldRetryEdgeStatusCode(int statusCode)
            => statusCode == 408 || statusCode == 429 || statusCode is >= 500 and <= 599;

        // Returns null when Retry-After exceeds the remaining practical retry budget.
        // Otherwise server guidance is never undercut; absent guidance uses bounded
        // exponential backoff plus deterministic per-batch jitter.
        internal static TimeSpan? GetEdgeRetryDelay(int attempt, TimeSpan? retryAfter, int batchIndex)
        {
            int safeAttempt = Math.Clamp(attempt, 1, EdgeBatchMaxAttempts);
            if (retryAfter is TimeSpan requested && requested > EdgeRetryAfterLimit)
                return null;

            double exponentialMs = 250 * Math.Pow(2, safeAttempt - 1);
            int jitterMs = (Math.Abs(batchIndex % 17) * 23 + safeAttempt * 31) % 120;
            var fallback = TimeSpan.FromMilliseconds(Math.Min(1500, exponentialMs + jitterMs));
            if (retryAfter is TimeSpan serverDelay && serverDelay > fallback && serverDelay > TimeSpan.Zero)
                return serverDelay;
            return fallback;
        }

        private async Task<HttpResponseMessage> SendEdgeBatchWithRetryAsync(
            string url, string payload, string auth, int batchIndex,
            CancellationToken cancellationToken, Action onRetry)
        {
            for (int attempt = 1; attempt <= EdgeBatchMaxAttempts; attempt++)
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, url)
                {
                    Content = new StringContent(payload, Encoding.UTF8, "application/json")
                };
                request.Headers.Add("x-auth", auth);

                try
                {
                    var response = await _http.SendAsync(request, cancellationToken);
                    if (!ShouldRetryEdgeStatusCode((int)response.StatusCode) ||
                        attempt == EdgeBatchMaxAttempts)
                        return response;

                    TimeSpan? retryAfter = null;
                    if (response.Headers.RetryAfter?.Delta is TimeSpan delta)
                        retryAfter = delta;
                    else if (response.Headers.RetryAfter?.Date is DateTimeOffset retryDate)
                        retryAfter = retryDate - DateTimeOffset.UtcNow;

                    TimeSpan? delay = GetEdgeRetryDelay(attempt, retryAfter, batchIndex);
                    if (delay is null)
                        return response; // Respect a long Retry-After rather than retrying early.

                    response.Dispose();
                    onRetry();
                    await Task.Delay(delay.Value, cancellationToken);
                }
                catch (OperationCanceledException) when
                    (!cancellationToken.IsCancellationRequested && attempt < EdgeBatchMaxAttempts)
                {
                    onRetry();
                    var delay = GetEdgeRetryDelay(attempt, null, batchIndex);
                    await Task.Delay(delay!.Value, cancellationToken);
                }
                catch (HttpRequestException) when
                    (!cancellationToken.IsCancellationRequested && attempt < EdgeBatchMaxAttempts)
                {
                    onRetry();
                    var delay = GetEdgeRetryDelay(attempt, null, batchIndex);
                    await Task.Delay(delay!.Value, cancellationToken);
                }
            }

            throw new InvalidOperationException("Edge batch retry loop ended without a response.");
        }

        internal static bool IsValidEdgeResultId(int id, IReadOnlySet<int> expectedBatchIds, int poolCount)
            => id >= 0 && id < poolCount && expectedBatchIds.Contains(id);

        // A duplicated result ID makes the Worker response ambiguous. Reject every
        // occurrence of that ID rather than accepting whichever record happens to
        // appear first in the response array.
        internal static HashSet<int> FindDuplicateEdgeResultIds(IEnumerable<int> resultIds)
            => resultIds.GroupBy(id => id)
                .Where(group => group.Count() > 1)
                .Select(group => group.Key)
                .ToHashSet();

        // The Worker reports tcp="ok" only after the endpoint TCP connection is
        // established. Without that signal, no TLS handshake/SNI confirmation can
        // be evaluated and the result must not count as an edge test failure.
        internal static bool IsEdgeTcpConnected(string? tcpStatus)
            => string.Equals(tcpStatus, "ok", StringComparison.OrdinalIgnoreCase);

        // A custom SNI is credited only when the Worker echoes the exact requested
        // name. A legacy host-only response remains valid only when host == SNI.
        internal static bool IsValidEdgeSniEcho(
            string expectedSni, string? reportedSni, string endpointHost)
        {
            if (!string.IsNullOrWhiteSpace(reportedSni))
                return string.Equals(expectedSni, reportedSni, StringComparison.OrdinalIgnoreCase);

            // Backward compatibility for the existing Worker contract: when the intended
            // SNI equals the endpoint hostname, the legacy host-only probe tests the same
            // TLS name. A different explicit SNI must be echoed or it remains unverified.
            return string.Equals(expectedSni, endpointHost, StringComparison.OrdinalIgnoreCase);
        }

        private async Task EdgeVerifyAsync(List<ParsedProxy> proxies,
            ConcurrentDictionary<string, string> countryCache)
        {
            string? url = Environment.GetEnvironmentVariable("WORKER_URL");
            string? auth = Environment.GetEnvironmentVariable("WORKER_AUTH");
            if (string.IsNullOrEmpty(url) || string.IsNullOrEmpty(auth))
            {
                LogInfo("Edge verification: WORKER_URL/WORKER_AUTH unset — stage skipped (fail-soft).");
                return;
            }

            var pool = new List<ParsedProxy>();
            // One Worker TLS probe per endpoint+effective-SNI pair. Different SNI
            // variants at the same host/port receive independent edge verdicts.
            var seen = new HashSet<string>(StringComparer.Ordinal);
            int cfSkipped = 0;
            async Task AddToPoolAsync(ParsedProxy p)
            {
                // CF-fronted hosts cannot provide a useful origin verdict from a Worker.
                if (CfCidrs.Length > 0)
                {
                    var addresses = IPAddress.TryParse(p.Host, out var literal)
                        ? new[] { literal }
                        : await Resolver.ResolveAllAsync(p.Host);
                    if (addresses.Any(IsCloudflareIp)) { cfSkipped++; return; }
                }
                string effectiveSni = ResolveEffectiveSni(p.Protocol, p.Host, p.Security, p.Sni);
                string tlsKey = BuildEndpointPortKey(p.Host, p.Port) + "\u001f" +
                    NormalizeIdentityHost(effectiveSni);
                if (seen.Add(tlsKey))
                    pool.Add(p);
            }

            // Pool 1 (half the budget): cross-vantage CONFIRMATION — nodes Azure already
            // TLS-verified. High pass rate; every pass earns the +10 convergence bonus,
            // so top.txt starts preferring nodes alive from BOTH vantage classes.
            // (The stale comment about "Azure could NOT verify" above this class no
            //  longer describes the pool design — two-pool since the refresh.)
            foreach (var p in proxies
                .Where(p => p.TlsVerified && int.TryParse(p.Port, out _) && IsTlsCandidate(p))
                .OrderByDescending(p => p.IranTested)
                .ThenBy(p => countryCache.TryGetValue(p.Host, out var cc) ? ProximityTier(cc) : 9))
            {
                // (no Streak sort: streaks load in UpdateStreaks, which runs AFTER
                //  this stage — every Streak is still 1 here, the key sorts nothing)
                if (seen.Count >= EdgeMaxEndpoints / 2) break;
                await AddToPoolAsync(p);
            }

            // Pool 2 (rest): second opinion on Azure TLS-FAILURES — the hidden gems
            // that geo-block datacenter IPs but answer from Cloudflare's edge.
            foreach (var p in proxies
                .Where(p => !p.TlsVerified && int.TryParse(p.Port, out _) && IsTlsCandidate(p))
                .OrderByDescending(p => p.IranTested))
            {
                if (seen.Count >= EdgeMaxEndpoints) break;
                await AddToPoolAsync(p);
            }
            if (cfSkipped > 0)
                LogInfo($"Edge pool: skipped {cfSkipped} CF-fronted hosts (unprovable from a Worker vantage).");
            if (pool.Count == 0) { LogInfo("Edge verification: no candidates."); return; }
            LogInfo($"Edge pool: selected {pool.Count}/{EdgeMaxEndpoints} candidates ({EdgeBatchSize} targets per request; up to {EdgeBatchMaxAttempts} attempts for transient batch failures).");

            int ok = 0;
            int edgeBatchRetries = 0;
            int noTcpConnection = 0, preTcpCfBlocked = 0, preTcpBlockedAddress = 0, preTcpRefused = 0,
                preTcpTimeouts = 0, preTcpDnsFails = 0, preTcpTlsFails = 0, preTcpErrors = 0;
            int sniUnconfirmed = 0, sniMissing = 0, sniMismatched = 0;
            int tlsHandshakeFailures = 0;
            var sniUnconfirmedSamples = new ConcurrentQueue<int>();
            var edgeReasons = new ConcurrentDictionary<string, int>();
            var workerBuilds = new ConcurrentDictionary<string, byte>(StringComparer.Ordinal);
            int trustedBuildTlsPasses = 0;
            int untrustedBuildTlsPasses = 0;

            // A Worker TLS handshake is an endpoint+SNI verdict, not a credential or
            // transport verdict. Propagate each confirmed result to every supported
            // profile sharing that exact endpoint and effective SNI.
            var profilesByTlsTarget = proxies
                .Where(p => IsTlsCandidate(p) && int.TryParse(p.Port, out _))
                .GroupBy(p =>
                {
                    string effectiveSni = ResolveEffectiveSni(p.Protocol, p.Host, p.Security, p.Sni);
                    return BuildEndpointPortKey(p.Host, p.Port) + "\u001f" +
                        NormalizeIdentityHost(effectiveSni);
                }, StringComparer.Ordinal)
                .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.Ordinal);

            var batches = pool.Select((p, i) => (Node: p, Idx: i))
                .GroupBy(x => x.Idx / EdgeBatchSize).ToList();

            using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(6)); // Hard stage budget for the bounded sample
            try
            {
                await Parallel.ForEachAsync(batches,
                    new ParallelOptions { MaxDegreeOfParallelism = 3, CancellationToken = cts.Token },
                    async (batch, ct) =>
                    {
                        var payload = JsonSerializer.Serialize(new
                        {
                            targets = batch.Select(b => new
                            {
                                id = b.Idx,
                                host = b.Node.Host,
                                port = int.Parse(b.Node.Port),
                                tls = true,
                                // Worker implementations should use this explicit value for
                                // TLS SNI rather than assuming it always equals the endpoint.
                                sni = string.IsNullOrEmpty(b.Node.Sni) ? b.Node.Host : b.Node.Sni
                            }).ToList()
                        });
                        // Leave nodes not-tested until a valid per-node result is received.
                        // Failed requests and missing/malformed results stay not-tested.
                        var expectedBatchIds = batch.Select(item => item.Idx).ToHashSet();
                        try
                        {
                            using var resp = await SendEdgeBatchWithRetryAsync(
                                url, payload, auth, batch.Key, ct,
                                () => Interlocked.Increment(ref edgeBatchRetries));
                            resp.EnsureSuccessStatusCode();
                            using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct));
                            string workerBuild = ReadEdgeWorkerBuild(doc.RootElement);
                            workerBuilds.TryAdd(workerBuild, 0);
                            bool workerBuildSupported = IsExpectedEdgeWorkerBuild(workerBuild);
                            if (!workerBuildSupported)
                                LogWarning($"Edge Worker build '{workerBuild}' is not the repository-supported {ExpectedEdgeWorkerBuild}; its positive TLS results will not receive ranking credit.");
                            var resultsElement = doc.RootElement.GetProperty("results");
                            if (resultsElement.ValueKind != JsonValueKind.Array)
                                throw new InvalidOperationException("Edge verification response has no results array.");

                            var resultRows = resultsElement.EnumerateArray().ToArray();
                            var validResultIds = resultRows
                                .Where(row => row.ValueKind == JsonValueKind.Object &&
                                    row.TryGetProperty("id", out var resultId) &&
                                    resultId.ValueKind == JsonValueKind.Number &&
                                    resultId.TryGetInt32(out int parsedId) &&
                                    IsValidEdgeResultId(parsedId, expectedBatchIds, pool.Count))
                                .Select(row => row.GetProperty("id").GetInt32())
                                .ToList();
                            var duplicateResultIds = FindDuplicateEdgeResultIds(validResultIds);
                            foreach (int duplicateId in duplicateResultIds)
                                LogWarning($"Edge verification returned duplicate result ID {duplicateId}; ignoring all results for it.");

                            foreach (var r in resultRows)
                            {
                                if (r.ValueKind != JsonValueKind.Object ||
                                    !r.TryGetProperty("id", out var idElement) ||
                                    idElement.ValueKind != JsonValueKind.Number ||
                                    !idElement.TryGetInt32(out int id) ||
                                    !IsValidEdgeResultId(id, expectedBatchIds, pool.Count))
                                {
                                    LogWarning("Edge verification returned an invalid or out-of-batch result ID; ignoring it.");
                                    continue;
                                }

                                if (duplicateResultIds.Contains(id))
                                    continue;

                                // SNI is only meaningful after the Worker confirms that
                                // the endpoint TCP connection was established. A timeout,
                                // refusal, DNS error or other pre-connect failure is a
                                // vantage/connectivity result, not an SNI mismatch and not
                                // an attempted edge TLS test. Keep the node not-tested.
                                if (!r.TryGetProperty("tcp", out var tcpElement) ||
                                    tcpElement.ValueKind != JsonValueKind.String ||
                                    string.IsNullOrWhiteSpace(tcpElement.GetString()))
                                {
                                    LogWarning($"Edge verification result for pool index {id} has no valid TCP status; leaving it not-tested.");
                                    continue;
                                }

                                string tcp = tcpElement.GetString()!;
                                if (!IsEdgeTcpConnected(tcp))
                                {
                                    Interlocked.Increment(ref noTcpConnection);
                                    switch (tcp.Trim().ToLowerInvariant())
                                    {
                                        case "cf-blocked": Interlocked.Increment(ref preTcpCfBlocked); break;
                                        case "blocked-address": Interlocked.Increment(ref preTcpBlockedAddress); break;
                                        case "refused": Interlocked.Increment(ref preTcpRefused); break;
                                        case "timeout": Interlocked.Increment(ref preTcpTimeouts); break;
                                        case "dns": Interlocked.Increment(ref preTcpDnsFails); break;
                                        case "tls-failed": Interlocked.Increment(ref preTcpTlsFails); break;
                                        default: Interlocked.Increment(ref preTcpErrors); break;
                                    }
                                    RecordEdgeFailureReason(r, edgeReasons);
                                    continue;
                                }

                                string expectedSni = string.IsNullOrEmpty(pool[id].Sni)
                                    ? pool[id].Host : pool[id].Sni;
                                string? reportedSni = r.TryGetProperty("sni", out var sniElement) &&
                                    sniElement.ValueKind == JsonValueKind.String
                                    ? sniElement.GetString() : null;
                                if (!IsValidEdgeSniEcho(expectedSni, reportedSni, pool[id].Host))
                                {
                                    int unconfirmedCount = Interlocked.Increment(ref sniUnconfirmed);
                                    if (string.IsNullOrWhiteSpace(reportedSni))
                                        Interlocked.Increment(ref sniMissing);
                                    else
                                        Interlocked.Increment(ref sniMismatched);
                                    if (unconfirmedCount <= 12)
                                        sniUnconfirmedSamples.Enqueue(id);
                                    continue;
                                }

                                if (!r.TryGetProperty("tls", out var tlsElement) ||
                                    tlsElement.ValueKind != JsonValueKind.String ||
                                    string.IsNullOrWhiteSpace(tlsElement.GetString()))
                                {
                                    LogWarning($"Edge verification result for pool index {id} has no valid TLS status; leaving it not-tested.");
                                    continue;
                                }

                                string tlsR = tlsElement.GetString()!;
                                if (!string.Equals(tlsR, "ok", StringComparison.OrdinalIgnoreCase) &&
                                    !string.Equals(tlsR, "failed", StringComparison.OrdinalIgnoreCase))
                                {
                                    LogWarning($"Edge verification result for pool index {id} has an unknown TLS status '{tlsR}'; leaving it not-tested.");
                                    continue;
                                }

                                // Only a TCP-connected result with confirmed SNI and a
                                // recognized TLS outcome counts as an actual edge test.
                                string effectiveSni = ResolveEffectiveSni(
                                    pool[id].Protocol, pool[id].Host, pool[id].Security, pool[id].Sni);
                                string tlsKey = BuildEndpointPortKey(pool[id].Host, pool[id].Port) +
                                    "\u001f" + NormalizeIdentityHost(effectiveSni);
                                if (profilesByTlsTarget.TryGetValue(tlsKey, out var matchingProfiles))
                                    foreach (var profile in matchingProfiles)
                                        profile.EdgeTested = true;

                                if (string.Equals(tlsR, "ok", StringComparison.OrdinalIgnoreCase))
                                {
                                    if (workerBuildSupported)
                                    {
                                        if (matchingProfiles is not null)
                                            foreach (var profile in matchingProfiles)
                                                profile.EdgeVerified = true;
                                        Interlocked.Increment(ref trustedBuildTlsPasses);
                                    }
                                    else
                                    {
                                        Interlocked.Increment(ref untrustedBuildTlsPasses);
                                    }
                                    Interlocked.Increment(ref ok);
                                }
                                else
                                {
                                    Interlocked.Increment(ref tlsHandshakeFailures);
                                    RecordEdgeFailureReason(r, edgeReasons);
                                }
                            }
                        }
                        catch (OperationCanceledException) when (ct.IsCancellationRequested)
                        {
                            // Preserve the six-minute stage cancellation; this is not a
                            // failed edge batch and must not be counted as an ordinary error.
                            throw;
                        }
                        catch (Exception ex) { LogWarning($"Edge batch failed: {ex.Message}"); }
                    });
            }
            catch (OperationCanceledException)
            {
                LogWarning("Edge verification: 6-minute budget exhausted — remaining unverified (not dropped).");
            }

            if (workerBuilds.Count == 0)
            {
                LogWarning("Edge Worker did not return a deployment build label; the external Worker may predate build reporting.");
            }
            else
            {
                foreach (string build in workerBuilds.Keys.OrderBy(x => x, StringComparer.Ordinal))
                    LogInfo($"Edge Worker deployment build: {build}");
                if (!workerBuilds.ContainsKey(ExpectedEdgeWorkerBuild))
                    LogWarning($"Edge Worker build mismatch: expected {ExpectedEdgeWorkerBuild}; observed {string.Join(", ", workerBuilds.Keys.OrderBy(x => x, StringComparer.Ordinal))}. Check the external Worker deployment.");
            }

            LogInfo($"Edge verification: {ok}/{pool.Count} sampled endpoints TLS-verified from the CF edge; " +
                    $"{trustedBuildTlsPasses} supported-build nodes promoted (+20), " +
                    $"{untrustedBuildTlsPasses} positive results held without ranking credit. " +
                    $"[no confirmed TCP connection {noTcpConnection} " +
                    $"(cf-blocked {preTcpCfBlocked}, blocked-address {preTcpBlockedAddress}, " +
                    $"refused {preTcpRefused}, timeout {preTcpTimeouts}, " +
                    $"dns {preTcpDnsFails}, tls-error {preTcpTlsFails}, err {preTcpErrors}); " +
                    $"TLS handshake failures after confirmed TCP+SNI {tlsHandshakeFailures}; " +
                    $"SNI-unconfirmed after TCP {sniUnconfirmed}; transient batch retries {edgeBatchRetries}]. Failures are not drops.");

            if (sniUnconfirmed > 0)
            {
                LogWarning($"Edge verification: {sniUnconfirmed} TCP-connected result(s) did not confirm the requested SNI " +
                    $"({sniMissing} missing, {sniMismatched} mismatched); affected nodes remain not-tested. " +
                    $"Sample pool indices: {string.Join(", ", sniUnconfirmedSamples)}. " +
                    "The external Worker must apply target.sni to the TLS handshake and return that applied value as results[].sni.");
            }

            if (tlsHandshakeFailures > 0)
                LogWarning($"Edge TLS: {tlsHandshakeFailures} handshake(s) failed after TCP connection and SNI confirmation; those are tested failures.");

            foreach (var kv in edgeReasons.OrderByDescending(k => k.Value).Take(8))
                LogWarning($"  Edge fail reason: {kv.Key} × {kv.Value}");
        }

        private static void RecordEdgeFailureReason(
            JsonElement result, ConcurrentDictionary<string, int> edgeReasons)
        {
            if (result.TryGetProperty("reason", out var reasonElement) &&
                reasonElement.ValueKind == JsonValueKind.String)
            {
                string reason = reasonElement.GetString() ?? "";
                if (!string.IsNullOrWhiteSpace(reason))
                    edgeReasons.AddOrUpdate(reason, 1, (_, count) => count + 1);
            }
        }

        // ====================== TRUSTED SOURCE EVIDENCE ======================
        // Keep the delegated/Iran-side signal tied to known repository + path pairs.
        // Generic fragments such as "HighSpeed", "top100.txt" or "Eternity" matched
        // unrelated repositories and generated mirrors, over-crediting their nodes.
        private static readonly (string Owner, string Repo, string PathSuffix)[] IranTestedSources =
        {
            ("F0rc3Run", "F0rc3Run", "Best-Results/proxies.txt"),
            ("sakha1370", "OpenRay", "iran_top100_checked.txt"),
            ("hamedp-71", "Sub_Checker_Creator", "final.txt"),
            ("10ium", "free-config", "HighSpeed.txt"),
            ("ndsphonemy", "proxy-sub", "speed.txt"),
            ("mahdibland", "ShadowsocksAggregator", "EternityAir"),
            ("mahdibland", "ShadowsocksAggregator", "Eternity.yml"),
            ("0xRadikal", "Free-v2ray-Configs", "verified/configs_base64.txt"),
            ("0xRadikal", "Free-v2ray-Configs", "fast/configs.txt"),
            ("Diversan313", "apex-parser", "subs/main/alive_full.txt"),
            ("Diversan313", "apex-parser", "subs/main/alive_full.yaml"),
            ("liketolivefree", "kobabi", "sub.txt"),
            ("liketolivefree", "kobabi", "sub_all.txt"),
        };

        internal static bool IsIranTestedSource(string url)
        {
            if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) return false;
            var segments = uri.AbsolutePath.Trim('/').Split('/', StringSplitOptions.RemoveEmptyEntries);
            string owner, repo, path;

            if (uri.Host.Equals("raw.githubusercontent.com", StringComparison.OrdinalIgnoreCase) &&
                segments.Length >= 3)
            {
                owner = segments[0];
                repo = segments[1];
                path = string.Join("/", segments.Skip(2));
            }
            else if (uri.Host.Equals("cdn.jsdelivr.net", StringComparison.OrdinalIgnoreCase) &&
                     segments.Length >= 4 &&
                     segments[0].Equals("gh", StringComparison.OrdinalIgnoreCase))
            {
                owner = segments[1];
                repo = segments[2].Split('@', 2)[0];
                path = string.Join("/", segments.Skip(3));
            }
            else
            {
                return false;
            }

            return IranTestedSources.Any(source =>
                owner.Equals(source.Owner, StringComparison.OrdinalIgnoreCase) &&
                repo.Equals(source.Repo, StringComparison.OrdinalIgnoreCase) &&
                path.EndsWith(source.PathSuffix, StringComparison.OrdinalIgnoreCase));
        }

        // ====================== STABILITY TRACKING  ======================
        // The hourly schedule itself is a distributed liveness test — computed every
        // run, results thrown away. A node present N consecutive runs survived N
        // rounds of NXDOMAIN/RST/bogon filtering AND persisted in the (largely
        // Iranian) source ecosystem's rotation.
        //
        // Semantics: streak = consecutive runs present, grace of ONE missed run (a
        // source repo that 502s for an hour shouldn't erase months of streak); a
        // second consecutive miss deletes the entry.

        private const int StableMinRuns = 3;     // ≥3 consecutive hourly runs ⇒ "stable"
        private const int MaxStreak = 24;        // cap — veteran is veteran; keeps JSON bounded
        private const int GraceMisses = 1;

        private static string HistoryPath =>
            Path.Combine(Directory.GetCurrentDirectory(), "state", "history.json");

        // 8-byte truncated SHA-256 of the dedup key — raw keys (~100 chars × 170K)
        // would be ~17 MB of JSON committed hourly; hashed it's ~5 MB. Collision odds
        // at this scale ≈ 10⁻⁹, negligible.
        private static string HistKey(string dedupKey) =>
            Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(dedupKey)), 0, 8);

        private static Dictionary<string, NodeHistory> LoadHistory()
        {
            try
            {
                if (File.Exists(HistoryPath))
                    return JsonSerializer.Deserialize<Dictionary<string, NodeHistory>>(
                               File.ReadAllText(HistoryPath)) ?? new Dictionary<string, NodeHistory>();
            }
            catch (Exception ex) { LogWarning($"history.json unreadable — starting fresh (non-fatal): {ex.Message}"); }
            return new Dictionary<string, NodeHistory>();
        }

        internal static void UpdateVerificationStreaks(NodeHistory history, ParsedProxy proxy)
        {
            if (proxy.TlsTested)
                history.TlsOk = proxy.TlsVerified
                    ? Math.Min(history.TlsOk + 1, MaxStreak)
                    : Math.Max(history.TlsOk - 1, 0);

            if (proxy.XrayTested)
                history.XrayOk = proxy.XrayVerified
                    ? Math.Min(history.XrayOk + 1, MaxStreak)
                    : Math.Max(history.XrayOk - 1, 0);

            proxy.VerifiedStreak = history.TlsOk;
            proxy.XrayStreak = history.XrayOk;
        }

        internal static void UpdateStreaks(Dictionary<string, NodeHistory> history, List<ParsedProxy> alive)
        {
            var seenNow = new HashSet<string>(StringComparer.Ordinal);
            foreach (var p in alive)
            {
                string key = HistKey(p.NodeIdentityKey);
                // Defensive first-wins handling for direct callers with repeated entries.
                // A later duplicate does not own presence/stability state for this run.
                if (!seenNow.Add(key))
                {
                    p.Streak = 0;
                    p.IsStable = false;
                    continue;
                }
                if (!history.TryGetValue(key, out var h))
                    h = history[key] = new NodeHistory { Streak = 0, Misses = 0 };

                if (h.Misses > 0) h.Streak = 0;
                h.Streak = Math.Min(h.Streak + 1, MaxStreak);
                h.Misses = 0;
                UpdateVerificationStreaks(h, p);
                p.Streak = h.Streak;
                p.IsStable = h.Streak >= StableMinRuns;
            }

            int pruned = 0;
            foreach (var key in history.Keys.ToList())
            {
                if (seenNow.Contains(key)) continue;
                var item = history[key];
                item.Misses++;
                if (item.Misses > GraceMisses) { history.Remove(key); pruned++; }
            }
            LogInfo($"History: {history.Count} tracked, {pruned} pruned, " +
                    $"{alive.Count(x => x.IsStable)} stable (≥{StableMinRuns} runs).");
        }

        private static void SaveHistory(Dictionary<string, NodeHistory> history)
        {
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(HistoryPath)!);
                File.WriteAllText(HistoryPath, JsonSerializer.Serialize(history));
            }
            catch (Exception ex) { LogWarning($"history.json save failed (non-fatal — stability resets next run): {ex.Message}"); }
        }

        // ====================== TLS VERIFICATION  ======================
        // Affirmative-LIFE, promotion only — the mirror of the drop filters. A
        // completed handshake with the node's REAL SNI proves a live TLS endpoint
        // (for REALITY it's near-full validity: the handshake is designed to succeed
        // for any client). Catches what TCP-connect can't: ports that accept SYNs
        // but speak no TLS — recycled ports, HTTP stubs, SSH endpoints.
        //
        // Vantage honesty: FAILURE means nothing from Azure (node may geo-block
        // datacenter IPs while working fine from Iran) — so failure never drops and
        // never demotes. verified_tls.txt = "TLS-alive from a clean vantage" — a
        // strict subset of the truly alive, never a claim about the rest.

        private static readonly TimeSpan TlsBudget = TimeSpan.FromMinutes(8);
        private static readonly TimeSpan TlsProbeTimeout = TimeSpan.FromSeconds(4);

        internal static bool IsTlsCandidate(ParsedProxy p)
        {
            string protocol = NormalizeProto(p.Protocol);
            if (UsesUdpTransport(p)) return false; // QUIC/UDP: no TCP-TLS handshake probe
            if (protocol is "trojan" or "https" or "anytls" or "naive") return true; // TLS by protocol definition
            return p.Security.Equals("tls", StringComparison.OrdinalIgnoreCase)
                || p.Security.Equals("reality", StringComparison.OrdinalIgnoreCase)
                || !string.IsNullOrEmpty(p.Pbk);
        }

        private async Task TlsVerifyAsync(List<ParsedProxy> proxies,
            ConcurrentDictionary<string, string> countryCache)
        {
            var candidates = proxies
                .Where(p => int.TryParse(p.Port, out _) && IsTlsCandidate(p))
                .OrderBy(p => countryCache.TryGetValue(p.Host, out var cc) ? ProximityTier(cc) : 9)
                .ToList();
            if (candidates.Count == 0) { LogInfo("TLS verify: no candidates."); return; }

            // TLS probe coalescing is distinct from node deduplication. The catalogue
            // already contains one node per advertised host+port. SNI remains in this
            // probe key because changing it changes the TLS handshake being tested;
            // sharing results across different SNI values would mislabel TLS evidence.
            var endpoints = new List<(string Ip, int Port, string Sni, IPAddress Addr)>();
            var endpointIndex = new HashSet<(string, int, string)>();
            var nodeEndpoints = new List<(ParsedProxy Node, string Ip, int Port, string Sni)>();
            int cfSkippedTls = 0;
            foreach (var p in candidates)
            {
                var addresses = await Resolver.ResolveAllAsync(p.Host); // warm full A/AAAA cache
                if (addresses.Length == 0) continue;
                // CF-fronted hosts: a TLS handshake with ANY Cloudflare answer can succeed
                // at the edge without proving the proxy origin. Exclude the whole hostname
                // if any A/AAAA answer is in an official Cloudflare range.
                if (CfCidrs.Length > 0 && addresses.Any(IsCloudflareIp)) { cfSkippedTls++; continue; }
                int port = int.Parse(p.Port);
                string sni = string.IsNullOrEmpty(p.Sni) ? p.Host : p.Sni;
                foreach (var address in GetProbeAddressAttempts(addresses))
                {
                    string ipStr = address.ToString();
                    if (endpointIndex.Add((ipStr, port, sni)))
                        endpoints.Add((ipStr, port, sni, address));
                    nodeEndpoints.Add((p, ipStr, port, sni));
                }
            }
            if (cfSkippedTls > 0)
                LogInfo($"TLS verify: skipped {cfSkippedTls} CF-fronted hosts — edge handshake is uninformative; Xray roundtrip is their only valid life signal.");

            int probed = 0;
            var nodesByEndpoint = nodeEndpoints
                .GroupBy(ne => (ne.Ip, ne.Port, ne.Sni))
                .ToDictionary(g => g.Key, g => g.Select(x => x.Node).ToList());
            var verified = new ConcurrentDictionary<(string, int, string), byte>();
            var failStats = new ConcurrentDictionary<string, int>();
            var failSamples = new ConcurrentBag<string>();
            using var budgetCts = new CancellationTokenSource(TlsBudget);
            try
            {
                await Parallel.ForEachAsync(endpoints, new ParallelOptions
                {
                    MaxDegreeOfParallelism = 500,
                    CancellationToken = budgetCts.Token
                }, async (ep, ct) =>
                {
                    var endpointKey = (ep.Ip, ep.Port, ep.Sni);
                    if (nodesByEndpoint.TryGetValue(endpointKey, out var endpointNodes))
                        foreach (var node in endpointNodes) node.TlsTested = true;
                    Interlocked.Increment(ref probed);
                    if (await TlsProbeAsync(ep.Addr, ep.Port, ep.Sni, ct, failStats, failSamples))
                        verified.TryAdd((ep.Ip, ep.Port, ep.Sni), 0);
                });
            }
            catch (OperationCanceledException)
            {
                LogWarning($"TLS verify: {TlsBudget.TotalMinutes:0}-minute budget exhausted — " +
                           $"{endpoints.Count - probed} endpoints left unverified (NOT dropped).");
            }

            foreach (var (node, ipStr, port, sni) in nodeEndpoints)
                if (verified.ContainsKey((ipStr, port, sni)))
                    node.TlsVerified = true;

            int verifiedNodes = nodeEndpoints
                .Where(ne => verified.ContainsKey((ne.Ip, ne.Port, ne.Sni)))
                .Select(ne => ne.Node)
                .Distinct()
                .Count();
            LogInfo($"TLS verify: {verified.Count}/{endpoints.Count} endpoints completed a handshake → " +
                    $"{verifiedNodes} nodes promoted. Failures are not drops.");
            // failure breakdown — makes the next log self-diagnosing.
            foreach (var kv in failStats.OrderByDescending(k => k.Value))
                LogWarning($"  TLS fail: {kv.Key} × {kv.Value}");
            foreach (var s in failSamples)
                LogWarning($"  TLS fail sample: {s}");
        }

        // returns false on failure as before, but now CATEGORIZES every failure
        // and keeps sample messages — the bare catch{} deleted the evidence needed to
        // debug the 0/67,935 result. Cert callback now set ONLY in the auth options
        // (was duplicated in the SslStream ctor too — redundant, and a suspect).
        private static async Task<bool> TlsProbeAsync(IPAddress ip, int port, string sni, CancellationToken ct,
            ConcurrentDictionary<string, int> failStats, ConcurrentBag<string> failSamples)
        {
            try
            {
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                cts.CancelAfter(TlsProbeTimeout);
                using var tcp = new TcpClient();
                await tcp.ConnectAsync(ip, port, cts.Token);
                using var ssl = new SslStream(tcp.GetStream(), false);
                await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    // Reachability, not identity — free nodes present self-signed certs
                    // constantly. Any completed handshake is affirmative life.
                    TargetHost = string.IsNullOrEmpty(sni) ? ip.ToString() : sni,
                    RemoteCertificateValidationCallback = (_, _, _, _) => true
                }, cts.Token);
                return true;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                // The overall TLS stage budget has expired; let Parallel.ForEachAsync
                // stop scheduling work instead of recording a stage cancellation as a
                // per-endpoint four-second probe timeout.
                throw;
            }
            catch (Exception ex)
            {
                string cat = ex switch
                {
                    OperationCanceledException => "probe-timeout(4s)",
                    SocketException se when se.SocketErrorCode == SocketError.ConnectionRefused => "connect-refused",
                    SocketException se when se.SocketErrorCode == SocketError.TimedOut => "connect-timeout",
                    SocketException se => $"connect-{se.SocketErrorCode}",
                    AuthenticationException => "handshake-rejected",
                    IOException => "io-after-connect",
                    _ => ex.GetType().Name
                };
                failStats.AddOrUpdate(cat, 1, (_, c) => c + 1);
                if (failSamples.Count < 10)
                    failSamples.Add($"[{cat}] {ex.GetType().Name}: {ex.Message}");
                return false;   // inconclusive from this vantage: keep, unverified
            }
        }

        // ====================== BUILD CLEAN LINK ======================
        private static string BuildCleanLink(ParsedProxy p, string remark)
        {
            string encoded = Uri.EscapeDataString(remark);
            try
            {
                if (NormalizeProto(p.Protocol) == "vmess")
                {
                    // Rewrite ONLY the "ps" field inside the ORIGINAL base64 JSON. The old
                    // code rebuilt the whole object from the parsed field set, silently
                    // dropping every field it didn't model (scy, fp, alpn, ...). Mutating
                    // the source's own JSON preserves every field the source had. Falls
                    // through to the plain #remark append if the blob somehow doesn't
                    // parse — keeping the original link intact beats dropping it.
                    string b64 = p.BaseLink["vmess://".Length..];
                    b64 = b64.Replace('-', '+').Replace('_', '/');   // tolerate URL-safe base64
                    int pad = b64.Length % 4; if (pad > 0) b64 += new string('=', 4 - pad);
                    var node = JsonNode.Parse(StrictShareEncoding.GetString(Convert.FromBase64String(b64)));
                    if (node != null)
                    {
                        node["ps"] = remark;
                        return "vmess://" + Convert.ToBase64String(Encoding.UTF8.GetBytes(node.ToJsonString()));
                    }
                }

                if (NormalizeProto(p.Protocol) == "ssr")
                    return BuildSsrLink(p, remark);
            }
            catch { }
            return p.BaseLink.TrimEnd() + "#" + encoded;
        }

        // vmess share links are base64(JSON), NEVER "vmess://uuid@host:port?..." — but
        // that's exactly what the Clash/sing-box extractors used to emit, and
        // ParseProxyLine then failed to base64-decode it and silently dropped every one
        // of those nodes. This helper is now the single way any code path builds a vmess link.
        private static string BuildVmessLink(
            string host, string port, string uuid, string net,
            string tls, string sni, string path, string aid, string remark,
            string hostHeader = "", string fingerprint = "", string alpn = "",
            string cipher = "auto", string serviceName = "", int earlyData = 0,
            string earlyDataHeaderName = "", bool allowInsecure = false)
        {
            string actualNet = string.IsNullOrEmpty(net) ? "tcp" : net;
            string actualPath = actualNet.Equals("grpc", StringComparison.OrdinalIgnoreCase) &&
                                !string.IsNullOrEmpty(serviceName)
                ? serviceName : path ?? "";
            var obj = new Dictionary<string, object?>
            {
                ["v"] = "2", ["ps"] = remark, ["add"] = host, ["port"] = port, ["id"] = uuid,
                ["aid"] = string.IsNullOrEmpty(aid) ? "0" : aid,
                ["net"] = actualNet,
                ["type"] = "none",
                // "host" is the HTTP/WebSocket Host header. Keep SNI separate if available;
                // using SNI as host remains a backward-compatible fallback for old clients.
                ["host"] = string.IsNullOrEmpty(hostHeader) ? sni ?? "" : hostHeader,
                ["path"] = actualPath,
                ["tls"] = tls == "tls" ? "tls" : "",
                ["scy"] = string.IsNullOrWhiteSpace(cipher) ? "auto" : cipher
            };
            if (!string.IsNullOrEmpty(sni)) obj["sni"] = sni;
            if (!string.IsNullOrEmpty(fingerprint)) obj["fp"] = fingerprint;
            if (!string.IsNullOrEmpty(alpn)) obj["alpn"] = alpn;
            if (earlyData > 0) obj["ed"] = earlyData;
            if (!string.IsNullOrEmpty(earlyDataHeaderName)) obj["eh"] = earlyDataHeaderName;
            if (allowInsecure) obj["allowInsecure"] = true;
            return "vmess://" + Convert.ToBase64String(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(obj)));
        }

        // SSR's display name lives inside the base64 blob's "remarks=" field, same as
        // vmess's "ps" field — a trailing #remark on the outside is ignored by SSR
        // clients, so this reconstructs the whole blob with the new remark baked in.
        private static string BuildSsrLink(ParsedProxy p, string remark)
        {
            var credParts = (p.Credential ?? "").Split(':', 2);
            string method = credParts.Length > 0 ? credParts[0] : "";
            string password = credParts.Length > 1 ? credParts[1] : "";

            // p.Path carries obfsparam/protoparam EXACTLY as they appeared in the
            // source link — which for SSR means they are ALREADY URL-safe base64
            // (ParseQuery only percent-unescapes, a no-op on base64url). Encoding
            // them again would double-encode and corrupt the node: the client would
            // decode the literal string "YWJj" instead of "abc". Only the remark —
            // our own plain text — gets an encode.
            var pathParts = (p.Path ?? "").Split('|', 2);
            string obfsparam = pathParts.Length > 0 ? pathParts[0] : "";
            string protoparam = pathParts.Length > 1 ? pathParts[1] : "";

            string passwordB64 = Base64UrlEncode(password);
            string main = $"{p.Host}:{p.Port}:{p.Network}:{method}:{p.Security}:{passwordB64}";
            string query = $"obfsparam={obfsparam}&protoparam={protoparam}&remarks={Base64UrlEncode(remark)}";
            return "ssr://" + Base64UrlEncode($"{main}/?{query}");
        }

        private static string Base64UrlEncode(string s) =>
            Convert.ToBase64String(Encoding.UTF8.GetBytes(s)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
			
        // Extract only the `url` fields under root proxy-providers. Full Mihomo
        // profiles also contain hundreds of rule-provider URLs; those are NOT proxy
        // subscriptions and must never be recursively fetched as if they were nodes.
        internal static List<string> DeduplicateProviderUrls(IEnumerable<string> urls)
            => urls.Distinct(StringComparer.Ordinal).ToList();

        private static List<string> ExtractClashProviderUrls(string text)
        {
            var urls = new List<string>();
            try
            {
                var deserializer = new DeserializerBuilder().WithMaximumRecursion(32).Build();
                using var reader = new StringReader(text);
                if (deserializer.Deserialize<Dictionary<object, object>>(reader) is not { } root ||
                    !root.TryGetValue("proxy-providers", out var rawProviders) ||
                    rawProviders is not Dictionary<object, object> providers) return urls;

                foreach (var provider in providers.Values.OfType<Dictionary<object, object>>())
                {
                    if (!provider.TryGetValue("url", out var rawUrl)) continue;
                    string candidate = rawUrl?.ToString()?.Trim() ?? "";
                    if (Uri.TryCreate(candidate, UriKind.Absolute, out var uri) &&
                        (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp))
                        urls.Add(uri.AbsoluteUri);
                }
            }
            catch { }
            return DeduplicateProviderUrls(urls);
        }

        // For common subscription-converter wrappers, recover the original source URL
        // from `?url=https%3A...` or from the first bare query token (`?https://...&target=clash`).
        // This bypasses a flaky converter when the underlying payload is already a format
        // the collector can decode, while retaining the wrapper as a fallback candidate.
        internal static List<string> GetProviderFetchCandidates(string providerUrl)
        {
            var candidates = new List<string>();
            if (Uri.TryCreate(providerUrl, UriKind.Absolute, out var uri))
            {
                string query = uri.Query.TrimStart('?');
                foreach (var part in query.Split('&', StringSplitOptions.RemoveEmptyEntries))
                {
                    string candidate = part;
                    int equals = part.IndexOf('=');
                    if (equals >= 0 && part[..equals].Equals("url", StringComparison.OrdinalIgnoreCase))
                        candidate = part[(equals + 1)..];
                    else if (equals >= 0)
                        continue;

                    candidate = candidate.Trim();
                    // First try the token exactly as it appears in the wrapper URL. A
                    // nested URL may contain escaped path/query bytes such as %23. Fully
                    // unescaping it first would turn %23 into a URI fragment marker, and
                    // HttpClient never sends fragments to the provider server.
                    if (!Uri.TryCreate(candidate, UriKind.Absolute, out var sourceUri))
                    {
                        // Some converters percent-encode the entire URL in the url parameter.
                        // Decode only that outer encoding, then parse once more.
                        candidate = Uri.UnescapeDataString(candidate);
                        if (!Uri.TryCreate(candidate, UriKind.Absolute, out sourceUri))
                            continue;
                    }

                    if ((sourceUri.Scheme == Uri.UriSchemeHttps || sourceUri.Scheme == Uri.UriSchemeHttp) &&
                        !sourceUri.Host.Equals(uri.Host, StringComparison.OrdinalIgnoreCase))
                        candidates.Add(sourceUri.AbsoluteUri);
                }
            }
            candidates.Add(providerUrl);
            return DeduplicateProviderUrls(candidates);
        }

        // ====================== SOURCE DECODING ======================
        // Only recognized subscription profile metadata comments are removed. Arbitrary
        // leading/trailing garbage is never repaired or silently discarded.
        private static string StripKnownProfilePreamble(string text)
        {
            var lines = text.Split('\n');
            int firstPayloadLine = 0;
            while (firstPayloadLine < lines.Length)
            {
                string line = lines[firstPayloadLine].TrimStart('\uFEFF').Trim();
                if (line.Length == 0 ||
                    line.StartsWith("#profile-", StringComparison.OrdinalIgnoreCase) ||
                    line.StartsWith("//profile-", StringComparison.OrdinalIgnoreCase) ||
                    line.StartsWith("#subscription-userinfo:", StringComparison.OrdinalIgnoreCase) ||
                    line.StartsWith("//subscription-userinfo:", StringComparison.OrdinalIgnoreCase) ||
                    line.StartsWith("#support-url:", StringComparison.OrdinalIgnoreCase) ||
                    line.StartsWith("//support-url:", StringComparison.OrdinalIgnoreCase))
                {
                    firstPayloadLine++;
                    continue;
                }
                break;
            }

            return firstPayloadLine == 0 ? text : string.Join("\n", lines.Skip(firstPayloadLine));
        }

        internal static List<string> DecodeAndExtractLines(string text, string url)
        {
            var results = new List<string>();
            void AddExtractedLink(string rawLink)
            {
                string cleaned = CleanExtracted(rawLink.Replace("&amp;", "&", StringComparison.OrdinalIgnoreCase));
                if (cleaned.StartsWith("mieru://", StringComparison.OrdinalIgnoreCase))
                    results.AddRange(ExpandMieruProtobufShare(cleaned));
                else if (cleaned.StartsWith("mierus://", StringComparison.OrdinalIgnoreCase))
                    results.AddRange(ExpandMieruSimpleLink(cleaned));
                else
                    results.Add(cleaned);
            }

            string sourcePath = url.Split('?', '#')[0];
            bool isYaml = sourcePath.EndsWith(".yaml", StringComparison.OrdinalIgnoreCase) ||
                          sourcePath.EndsWith(".yml", StringComparison.OrdinalIgnoreCase);
            bool isJson = sourcePath.EndsWith(".json", StringComparison.OrdinalIgnoreCase);
            string jsonText = StripKnownProfilePreamble(text);
            string jsonProbe = jsonText.TrimStart('\uFEFF').TrimStart();
            bool startsWithJsonDocument = jsonProbe.StartsWith("{", StringComparison.Ordinal) ||
                                          jsonProbe.StartsWith("[", StringComparison.Ordinal);
            bool isHtml = sourcePath.EndsWith(".html", StringComparison.OrdinalIgnoreCase) ||
                          sourcePath.EndsWith(".htm", StringComparison.OrdinalIgnoreCase) ||
                          url.Contains("t.me/s/", StringComparison.OrdinalIgnoreCase);
                       
            // Base64 peel FIRST, before any format dispatch. A source serving
            // base64-of-a-Clash-YAML or base64-of-sing-box-JSON has no "://",
            // "proxies:", or "outbounds" in its raw form, so every branch below used
            // to miss it entirely — 0 nodes from that source, silently. Peeling first
            // (and recursing) fixes that, and also handles double-encoded subs.
            // URL-safe base64 is normalized too — Convert.FromBase64String rejects
            // '-' and '_'.
            if (!jsonProbe.Contains("://") && !jsonProbe.Contains("proxies:") &&
                !jsonProbe.Contains("\"outbounds\"") && !jsonProbe.Contains("\"endpoints\""))
            {
                try
                {
                    string trim = jsonProbe.Trim().Replace('-', '+').Replace('_', '/');
                    int pad = trim.Length % 4; if (pad > 0) trim += new string('=', 4 - pad);
                    var decoded = Encoding.UTF8.GetString(Convert.FromBase64String(trim));
                    if (decoded.Contains("://") || decoded.Contains("proxies:") ||
                        decoded.Contains("\"outbounds\"") || decoded.Contains("\"endpoints\""))
                        return DecodeAndExtractLines(decoded, url);
                }
                catch { }
            }

            if (isHtml)
            {
                // HTML sources carry "&" in query strings HTML-escaped as "&amp;" —
                // extracted raw, a REALITY link would end up with key "amp;pbk" and be
                // broken downstream. Unescape after extraction. The char class still
                // doesn't stop at '&' — real links legitimately contain it.
                foreach (Match m in SchemeHtmlRegex.Matches(text))
                    AddExtractedLink(m.Value);
                return results;
            }

            // Structured sing-box and generated subscription JSON may be root objects,
            // root arrays, or known profile-header-prefixed documents without a .json URL.
            if (isJson || startsWithJsonDocument)
            {
                var fromJson = ExtractFromSingboxJson(jsonProbe);
                if (fromJson.Count > 0) return fromJson;
                return results; // malformed/unsupported JSON must not fall through to line scanning
            }

            if (isYaml || text.Contains("proxies:"))
            {
                // Structured Clash proxy entries (flow-style: "- {name: x, type: vless, ...}")
                // also have no literal "scheme://" text — only the (less common) case of a
                // literal URI embedded as a string value gets caught by the line scan below.
                // Try structured extraction first; the line scan still runs afterward to catch
                // any embedded literal links a structured parse would miss.
                foreach (string link in ExtractFromClashYaml(text)) AddExtractedLink(link);       // block-style (common)
                foreach (string link in ExtractFromClashFlowYaml(text)) AddExtractedLink(link);   // flow-style (rare)

                foreach (var line in text.Split('\n', '\r'))
                {
                    var t = line.Trim();
                    if (t.StartsWith("#")) continue;
                    // YAML often contains ordinary https:// provider URLs. They are not
                    // proxy nodes and were incorrectly reported as FORMAT GAP entries.
                    var m = SchemeLineRegex.Match(t);
                    if (m.Success) AddExtractedLink(m.Value);
                }
                // Both YAML extractors may recognize a flow-style node. Preserve each
                // unique generated link only once before source-level scoring/deduplication.
                return results.Distinct(StringComparer.Ordinal).ToList();
            }

            foreach (var rawLine in text.Split('\n', '\r'))
            {
                var t = rawLine.Trim();
                if (string.IsNullOrEmpty(t) || t.StartsWith("#")) continue;

                if (t.Contains("://"))
                {
                    var m = SchemeLineRegex.Match(t);
                    // The old "else results.Add(t)" fed whitelist-rejected lines into
                    // ParseProxyLine — which applies the SAME whitelist, so they could
                    // never parse. Dead code; removed.
                    if (m.Success) AddExtractedLink(m.Value);
                }
                else if (t.Length > 20)
                {
                    // Per-line base64 blobs — URL-safe variant tolerated here too.
                    try
                    {
                        string padded = t.Replace('-', '+').Replace('_', '/');
                        int pad = padded.Length % 4;
                        if (pad > 0) padded += new string('=', 4 - pad);
                        var decoded = Encoding.UTF8.GetString(Convert.FromBase64String(padded));
                        if (decoded.Contains("://"))
                            foreach (var dl in decoded.Split('\n', '\r'))
                            {
                                var dm = SchemeLineRegex.Match(dl.Trim());
                                if (dm.Success) AddExtractedLink(dm.Value);
                            }
                    }
                    catch { }
                }
            }

            return results;
        }

        // Parses sing-box's outbound JSON array via real JSON parsing (System.Text.Json) —
        // much more reliable than hand-rolled text scanning since the format is genuinely
        // structured. Reconstructs a normal scheme:// link per outbound so it flows through
        // the same downstream parser as everything else. Best-effort: an outbound type or
        // shape it doesn't recognize is just skipped, not an error for the whole file.
        private static List<string> ExtractFromSingboxJson(string text)
        {
            var results = new List<string>();
            try
            {
                using var doc = JsonDocument.Parse(text);
                var root = doc.RootElement;
                JsonElement outbounds = default;

                void AddRawLink(JsonElement value)
                {
                    if (value.ValueKind != JsonValueKind.String) return;
                    string raw = value.GetString()?.Trim() ?? "";
                    Match match = SchemeLineRegex.Match(raw);
                    if (match.Success && match.Index == 0)
                    {
                        string cleaned = CleanExtracted(match.Value);
                        if (cleaned.StartsWith("mierus://", StringComparison.OrdinalIgnoreCase))
                            results.AddRange(ExpandMieruSimpleLink(cleaned));
                        else
                            results.Add(cleaned);
                    }
                }

                if (root.ValueKind == JsonValueKind.Array)
                {
                    outbounds = root;
                    foreach (var item in root.EnumerateArray())
                        AddRawLink(item);
                }
                else if (root.ValueKind == JsonValueKind.Object)
                {
                    if (root.TryGetProperty("outbounds", out var configuredOutbounds) &&
                        configuredOutbounds.ValueKind == JsonValueKind.Array)
                        outbounds = configuredOutbounds;

                    // sing-box 1.11+ moved WireGuard from deprecated outbounds into
                    // root endpoints. Convert supported WireGuard endpoints explicitly;
                    // unsupported endpoint types are intentionally ignored.
                    if (root.TryGetProperty("endpoints", out var endpoints) &&
                        endpoints.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var endpoint in endpoints.EnumerateArray())
                            results.AddRange(ExtractWireguardJsonLinks(endpoint, modernEndpoint: true));
                    }

                    // Some exporters wrap share links instead of complete sing-box outbounds.
                    // Keep raw URIs intact and defer protocol validation to the common pipeline.
                    if (root.TryGetProperty("entries", out var entries) &&
                        entries.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var entry in entries.EnumerateArray())
                            if (entry.ValueKind == JsonValueKind.Object &&
                                entry.TryGetProperty("raw", out var raw))
                                AddRawLink(raw);
                    }

                    // Freedom Finder publishes ordinary share links in a MOBILE string array.
                    if (root.TryGetProperty("MOBILE", out var mobile) &&
                        mobile.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var item in mobile.EnumerateArray())
                            AddRawLink(item);
                    }
                }

                if (outbounds.ValueKind == JsonValueKind.Array)
                {
                    foreach (var ob in outbounds.EnumerateArray())
                {
                    try
                    {
                        if (!ob.TryGetProperty("type", out var typeEl)) continue;
                        string type = typeEl.GetString()?.ToLowerInvariant() ?? "";
                        if (type == "wireguard")
                        {
                            results.AddRange(ExtractWireguardJsonLinks(ob, modernEndpoint: false));
                            continue;
                        }
                        if (type == "mieru")
                        {
                            results.AddRange(ExtractMieruJsonLinks(ob));
                            continue;
                        }
                        if (!ob.TryGetProperty("server", out var serverEl)) continue;
                        string server = serverEl.GetString() ?? "";
                        int port = ob.TryGetProperty("server_port", out var portEl) &&
                                   portEl.ValueKind == JsonValueKind.Number
                            ? portEl.GetInt32() : 0;
                        if (string.IsNullOrEmpty(server) || port is < 1 or > 65535) continue;
                        string uriServer = FormatUriHost(server);

                        string uuid = ob.TryGetProperty("uuid", out var u) ? u.GetString() ?? "" : "";
                        string password = ob.TryGetProperty("password", out var pw) ? pw.GetString() ?? "" : "";
                        if (type == "hysteria" && string.IsNullOrEmpty(password))
                            password = GetJsonString(ob, "auth");
                        string name = ob.TryGetProperty("tag", out var tag) ? tag.GetString() ?? "" : "";
                        string remark = Uri.EscapeDataString(name);

                        string sni = "";
                        bool tls = false;
                        bool allowInsecure = false;
                        string alpn = "", fingerprint = "";
                        string realityPbk = "", realitySid = "";
                        if (ob.TryGetProperty("tls", out var tlsEl) && tlsEl.ValueKind == JsonValueKind.Object)
                        {
                            if (tlsEl.TryGetProperty("enabled", out var en) && en.ValueKind == JsonValueKind.True) tls = true;
                            if (tlsEl.TryGetProperty("server_name", out var sn)) sni = sn.GetString() ?? "";
                            if (tlsEl.TryGetProperty("insecure", out var insecure) && insecure.ValueKind == JsonValueKind.True)
                                allowInsecure = true;
                            if (tlsEl.TryGetProperty("alpn", out var alpnEl))
                            {
                                if (alpnEl.ValueKind == JsonValueKind.Array)
                                    alpn = string.Join(",", alpnEl.EnumerateArray()
                                        .Where(v => v.ValueKind == JsonValueKind.String)
                                        .Select(v => v.GetString() ?? ""));
                                else if (alpnEl.ValueKind == JsonValueKind.String)
                                    alpn = alpnEl.GetString() ?? "";
                            }
                            if (tlsEl.TryGetProperty("utls", out var utls) && utls.ValueKind == JsonValueKind.Object &&
                                utls.TryGetProperty("fingerprint", out var fpEl))
                                fingerprint = fpEl.GetString() ?? "";
                            // sing-box nests REALITY under tls.reality.
                            if (tlsEl.TryGetProperty("reality", out var re) && re.ValueKind == JsonValueKind.Object)
                            {
                                realityPbk = re.TryGetProperty("public_key", out var pk) ? pk.GetString() ?? "" : "";
                                realitySid = re.TryGetProperty("short_id", out var si) ? si.GetString() ?? "" : "";
                            }
                        }

                        string flow = ob.TryGetProperty("flow", out var fl) ? fl.GetString() ?? "" : "";
                        string vlessEncryption = type == "vless"
                            ? GetJsonString(ob, "encryption", "none")
                            : "";
                        string transport = "tcp", path = "", hostHeader = "", serviceName = "", earlyDataHeaderName = "";
                        string obfsType = "", obfsPassword = "", upMpbs = "", downMpbs = "";
                        bool zeroRttHandshake = false;
                        int earlyData = 0;

                        string Query(params (string Key, string Value)[] options) =>
                            string.Join("&", options.Where(x => !string.IsNullOrEmpty(x.Value))
                                .Select(x => x.Key + "=" + Uri.EscapeDataString(x.Value)));
                        string OptionalQuery(params (string Key, string Value)[] options)
                        {
                            string query = Query(options);
                            return query.Length == 0 ? "" : "?" + query;
                        }

                        if (ob.TryGetProperty("obfs", out var obfsEl))
                        {
                            if (obfsEl.ValueKind == JsonValueKind.Object)
                            {
                                if (obfsEl.TryGetProperty("type", out var obfsTypeEl)) obfsType = obfsTypeEl.GetString() ?? "";
                                if (obfsEl.TryGetProperty("password", out var obfsPasswordEl)) obfsPassword = obfsPasswordEl.GetString() ?? "";
                            }
                            else if (obfsEl.ValueKind == JsonValueKind.String)
                            {
                                obfsType = obfsEl.GetString() ?? "";
                            }
                        }
                        if (ob.TryGetProperty("up_mbps", out var upEl)) upMpbs = upEl.ToString();
                        if (ob.TryGetProperty("down_mbps", out var downEl)) downMpbs = downEl.ToString();
                        if (ob.TryGetProperty("zero_rtt_handshake", out var zrt) && zrt.ValueKind == JsonValueKind.True)
                            zeroRttHandshake = true;
                        if (ob.TryGetProperty("transport", out var tEl) && tEl.ValueKind == JsonValueKind.Object)
                        {
                            if (tEl.TryGetProperty("type", out var ttEl)) transport = ttEl.GetString() ?? "tcp";
                            if (tEl.TryGetProperty("path", out var pEl)) path = pEl.GetString() ?? "";
                            if (tEl.TryGetProperty("service_name", out var serviceEl)) serviceName = serviceEl.GetString() ?? "";
                            if (tEl.TryGetProperty("max_early_data", out var edEl) && edEl.TryGetInt32(out int ed) && ed > 0)
                                earlyData = ed;
                            if (tEl.TryGetProperty("early_data_header_name", out var ehEl))
                                earlyDataHeaderName = ehEl.GetString() ?? "";
                            if (tEl.TryGetProperty("headers", out var headers) && headers.ValueKind == JsonValueKind.Object)
                                foreach (var header in headers.EnumerateObject())
                                    if (header.Name.Equals("Host", StringComparison.OrdinalIgnoreCase) &&
                                        header.Value.ValueKind == JsonValueKind.String)
                                    {
                                        hostHeader = header.Value.GetString() ?? "";
                                        break;
                                    }
                        }

                        string vmessCipher = ob.TryGetProperty("security", out var cipherEl) &&
                                             cipherEl.ValueKind == JsonValueKind.String
                            ? cipherEl.GetString() ?? "auto" : "auto";
                        string alterId = ob.TryGetProperty("alter_id", out var alterEl) &&
                                         alterEl.ValueKind == JsonValueKind.Number
                            ? alterEl.GetInt32().ToString() : "0";

                        string? link = type switch
                        {
                            "vmess" when !string.IsNullOrEmpty(uuid) =>
                                BuildVmessLink(server, port.ToString(), uuid, transport,
                                    tls ? "tls" : "", sni, path, alterId, name,
                                    hostHeader, fingerprint, alpn, vmessCipher,
                                    serviceName, earlyData, earlyDataHeaderName, allowInsecure),
                            "vless" when !string.IsNullOrEmpty(uuid) =>
                                $"vless://{Uri.EscapeDataString(uuid)}@{uriServer}:{port}?{Query(("security", realityPbk.Length > 0 ? "reality" : tls ? "tls" : "none"), ("type", transport), ("encryption", vlessEncryption), ("sni", sni), ("path", path), ("host", hostHeader), ("flow", flow), ("fp", fingerprint), ("alpn", alpn), ("pbk", realityPbk), ("sid", realitySid), ("serviceName", serviceName), ("allowInsecure", allowInsecure ? "1" : ""))}#{remark}",
                            "trojan" when !string.IsNullOrEmpty(password) =>
                                $"trojan://{Uri.EscapeDataString(password)}@{uriServer}:{port}?{Query(("security", realityPbk.Length > 0 ? "reality" : tls ? "tls" : "none"), ("sni", sni), ("type", transport), ("path", path), ("host", hostHeader), ("fp", fingerprint), ("alpn", alpn), ("pbk", realityPbk), ("sid", realitySid), ("serviceName", serviceName), ("allowInsecure", allowInsecure ? "1" : ""))}#{remark}",
                            "hysteria2" or "hy2" when !string.IsNullOrEmpty(password) =>
                                $"hysteria2://{Uri.EscapeDataString(password)}@{uriServer}:{port}{OptionalQuery(("sni", sni), ("obfs", obfsType), ("obfs-password", obfsPassword), ("alpn", alpn), ("fp", fingerprint), ("upmbps", upMpbs), ("downmbps", downMpbs), ("insecure", allowInsecure ? "1" : ""))}#{remark}",
                            "hysteria" when !string.IsNullOrEmpty(password) =>
                                $"hysteria://{Uri.EscapeDataString(password)}@{uriServer}:{port}{OptionalQuery(("peer", sni), ("sni", sni), ("alpn", alpn), ("obfs", obfsType), ("obfs-password", obfsPassword), ("upmbps", upMpbs), ("downmbps", downMpbs), ("insecure", allowInsecure ? "1" : ""))}#{remark}",
                            "tuic" when !string.IsNullOrEmpty(uuid) && !string.IsNullOrEmpty(password) =>
                                $"tuic://{Uri.EscapeDataString(uuid)}:{Uri.EscapeDataString(password)}@{uriServer}:{port}{OptionalQuery(("congestion_control", GetJsonString(ob, "congestion_control", "bbr")), ("udp_relay_mode", GetJsonString(ob, "udp_relay_mode", "native")), ("alpn", alpn), ("sni", sni), ("allowInsecure", allowInsecure ? "1" : ""), ("zero_rtt_handshake", zeroRttHandshake ? "1" : ""))}#{remark}",
                            "shadowsocks" => BuildSsLinkFromJson(ob, uriServer, port, remark),
                            "http" => BuildHttpLinkFromJson(ob, uriServer, port, remark),
                            "socks" => BuildSocksLinkFromJson(ob, uriServer, port, remark),
                            _ => null
                        };
                        if (link != null) results.Add(link);
                    }
                    catch { } // one malformed outbound entry shouldn't sink the rest of the file
                    }
                }
                return results.Distinct(StringComparer.Ordinal).ToList();
            }
            catch { }
            return results;
        }

        // sing-box Mieru bindings use one server address with one or more
        // TCP/UDP ports or ranges. Convert each binding to a separate simple-share URI.
        private static List<string> ExtractMieruJsonLinks(JsonElement outbound)
        {
            var results = new List<string>();
            try
            {
                string server = GetJsonString(outbound, "server");
                string username = GetJsonString(outbound, "username");
                string password = GetJsonString(outbound, "password");
                string transport = GetJsonString(outbound, "transport").Trim().ToUpperInvariant();
                if (server.Length == 0 || username.Length == 0 || password.Length == 0 ||
                    transport is not ("TCP" or "UDP"))
                    return results;

                var bindings = new List<string>();
                int singlePort = GetJsonInt(outbound, "server_port");
                if (singlePort is >= 1 and <= 65535)
                    bindings.Add(singlePort.ToString(CultureInfo.InvariantCulture));
                if (outbound.TryGetProperty("server_ports", out var ports))
                {
                    if (ports.ValueKind == JsonValueKind.Array)
                        bindings.AddRange(ports.EnumerateArray()
                            .Where(item => item.ValueKind == JsonValueKind.String)
                            .Select(item => item.GetString() ?? ""));
                    else if (ports.ValueKind == JsonValueKind.String)
                        bindings.Add(ports.GetString() ?? "");
                }

                string tag = GetJsonString(outbound, "tag");
                var common = new List<(string Key, string Value)>
                {
                    ("profile", GetJsonString(outbound, "profile", "default"))
                };
                foreach (var option in new[]
                {
                    ("mtu", GetJsonString(outbound, "mtu")),
                    ("multiplexing", GetJsonString(outbound, "multiplexing")),
                    ("handshake-mode", GetJsonString(outbound, "handshake_mode")),
                    ("traffic-pattern", GetJsonString(outbound, "traffic_pattern"))
                })
                    if (option.Item2.Length > 0) common.Add(option);

                foreach (string binding in bindings.Distinct(StringComparer.Ordinal))
                {
                    if (!IsValidMieruPortBinding(binding, out _)) continue;
                    results.Add(BuildMieruSimpleLink(server, username, password, binding, transport, common, tag));
                }
            }
            catch { }
            return results.Distinct(StringComparer.Ordinal).ToList();
        }

        // Converts sing-box WireGuard profiles into one share link per peer.
        // Legacy outbound profiles use local_address/server/peer_public_key; modern
        // 1.11+ endpoints use address/peers.address/peers.public_key.
        // Amnezia extensions are deliberately rejected because the generic URI format
        // cannot preserve their additional packet obfuscation settings.
        private static List<string> ExtractWireguardJsonLinks(JsonElement profile, bool modernEndpoint)
        {
            var results = new List<string>();
            try
            {
                if (profile.ValueKind != JsonValueKind.Object ||
                    !profile.TryGetProperty("type", out var type) ||
                    type.ValueKind != JsonValueKind.String ||
                    !type.GetString()!.Equals("wireguard", StringComparison.OrdinalIgnoreCase))
                    return results;

                static bool HasUnsupportedAmneziaFields(JsonElement item)
                    => item.ValueKind == JsonValueKind.Object &&
                       item.EnumerateObject().Any(property =>
                           property.Name.StartsWith("amnezia-", StringComparison.OrdinalIgnoreCase) ||
                           property.Name.Equals("fake_packets", StringComparison.OrdinalIgnoreCase));

                if (HasUnsupportedAmneziaFields(profile)) return results;

                string privateKey = GetJsonString(profile, "private_key");
                string interfaceAddress = GetJsonStringArray(
                    profile, modernEndpoint ? "address" : "local_address");
                string dns = GetJsonStringArray(profile, "dns");
                if (dns.Length == 0) dns = GetJsonString(profile, "dns");
                string tag = GetJsonString(profile, "tag", "wireguard");
                if (privateKey.Length == 0 || interfaceAddress.Length == 0) return results;

                JsonElement peersElement = default;
                bool hasPeers = profile.TryGetProperty("peers", out peersElement) &&
                    peersElement.ValueKind is JsonValueKind.Array or JsonValueKind.Object;
                if (modernEndpoint && !hasPeers) return results;

                // sing-box allows omitting [] for a field with exactly one item.
                var peers = !hasPeers
                    ? new[] { profile }
                    : peersElement.ValueKind == JsonValueKind.Array
                        ? peersElement.EnumerateArray().ToArray()
                        : new[] { peersElement };

                for (int i = 0; i < peers.Length; i++)
                {
                    JsonElement peer = peers[i];
                    if (peer.ValueKind != JsonValueKind.Object || HasUnsupportedAmneziaFields(peer))
                        continue;

                    string host = modernEndpoint
                        ? GetJsonString(peer, "address")
                        : GetJsonString(peer, "server", hasPeers ? "" : GetJsonString(profile, "server"));
                    int port = modernEndpoint
                        ? GetJsonInt(peer, "port")
                        : GetJsonInt(peer, "server_port", hasPeers ? 0 : GetJsonInt(profile, "server_port"));
                    string publicKey = GetJsonString(
                        peer, "public_key", hasPeers ? "" : GetJsonString(profile, "peer_public_key"));
                    string allowedIps = GetJsonStringArray(peer, "allowed_ips");
                    // Older single-peer outbound configurations may rely on the
                    // protocol's standard full-tunnel default when allowed_ips is absent.
                    if (allowedIps.Length == 0 && !modernEndpoint && !hasPeers)
                        allowedIps = "0.0.0.0/0, ::/0";
                    string psk = GetJsonString(
                        peer, "pre_shared_key", hasPeers ? "" : GetJsonString(profile, "pre_shared_key"));
                    if (!IsValidJsonWireguardReserved(peer) ||
                        (hasPeers && !IsValidJsonWireguardReserved(profile)))
                        continue;
                    string reserved = GetJsonNumberArray(peer, "reserved");
                    if (reserved.Length == 0 && hasPeers)
                        reserved = GetJsonNumberArray(profile, "reserved");
                    bool hasKeepalive = peer.TryGetProperty("persistent_keepalive_interval", out _) ||
                        (!hasPeers && profile.TryGetProperty("persistent_keepalive_interval", out _));
                    int keepalive = GetJsonInt(
                        peer, "persistent_keepalive_interval",
                        hasPeers ? 0 : GetJsonInt(profile, "persistent_keepalive_interval"));

                    if (string.IsNullOrWhiteSpace(host) || port is < 1 or > 65535 ||
                        privateKey.Length == 0 || publicKey.Length == 0 ||
                        allowedIps.Length == 0)
                        continue;

                    var query = new List<string>
                    {
                        "pk=" + Uri.EscapeDataString(publicKey),
                        "ip=" + Uri.EscapeDataString(interfaceAddress),
                        "allowedips=" + Uri.EscapeDataString(allowedIps)
                    };
                    if (dns.Length > 0) query.Add("dns=" + Uri.EscapeDataString(dns));
                    if (psk.Length > 0) query.Add("psk=" + Uri.EscapeDataString(psk));
                    if (reserved.Length > 0) query.Add("reserved=" + Uri.EscapeDataString(reserved));
                    if (hasKeepalive)
                        query.Add("keepalive=" + keepalive.ToString(CultureInfo.InvariantCulture));

                    string peerTag = peers.Length == 1 ? tag : $"{tag}-{i + 1}";
                    string link = $"wireguard://{Uri.EscapeDataString(privateKey)}@{FormatUriHost(host)}:{port}?{string.Join("&", query)}#{Uri.EscapeDataString(peerTag)}";
                    if (IsValidWireguardLink(link)) results.Add(link);
                }
            }
            catch
            {
                // A malformed WireGuard profile must not prevent other outbounds from parsing.
            }

            return results;
        }

        private static string GetJsonStringArray(JsonElement element, string property)
        {
            if (!element.TryGetProperty(property, out var value)) return "";
            if (value.ValueKind == JsonValueKind.String)
            {
                string single = value.GetString() ?? "";
                return string.IsNullOrWhiteSpace(single) ? "" : single;
            }
            if (value.ValueKind != JsonValueKind.Array) return "";
            var items = value.EnumerateArray().ToArray();
            if (items.Length == 0 || items.Any(item => item.ValueKind != JsonValueKind.String))
                return "";
            var strings = items.Select(item => item.GetString() ?? "").ToArray();
            if (strings.Any(string.IsNullOrWhiteSpace)) return "";
            return string.Join(", ", strings);
        }

        private static string GetJsonNumberArray(JsonElement element, string property)
        {
            if (!element.TryGetProperty(property, out var value)) return "";
            if (value.ValueKind == JsonValueKind.String)
            {
                string encoded = value.GetString() ?? "";
                if (encoded.Length == 0) return "";
                try
                {
                    byte[] decoded = Convert.FromBase64String(encoded);
                    return decoded.Length == 3
                        ? string.Join(",", decoded.Select(number => number.ToString(CultureInfo.InvariantCulture)))
                        : "";
                }
                catch (FormatException)
                {
                    return "";
                }
            }
            if (value.ValueKind != JsonValueKind.Array) return "";
            var items = value.EnumerateArray().ToArray();
            if (items.Length != 3 || items.Any(item =>
                    item.ValueKind != JsonValueKind.Number ||
                    !item.TryGetInt32(out int number) ||
                    number is < 0 or > 255))
                return "";
            return string.Join(",", items.Select(item =>
                item.GetInt32().ToString(CultureInfo.InvariantCulture)));
        }

        private static bool IsValidJsonWireguardReserved(JsonElement element)
        {
            if (!element.TryGetProperty("reserved", out var value)) return true;
            if (value.ValueKind == JsonValueKind.String)
            {
                string encoded = value.GetString() ?? "";
                if (encoded.Length == 0) return true;
                try
                {
                    int length = Convert.FromBase64String(encoded).Length;
                    return length is 0 or 3;
                }
                catch (FormatException) { return false; }
            }
            if (value.ValueKind != JsonValueKind.Array) return false;

            var bytes = value.EnumerateArray().ToArray();
            // sing-box allows an empty per-peer reserved value to inherit the
            // outbound-level reserved bytes. Empty means "not set", not malformed.
            return (bytes.Length == 0 || bytes.Length == 3) && bytes.All(item =>
                item.ValueKind == JsonValueKind.Number &&
                item.TryGetInt32(out int number) &&
                number is >= 0 and <= 255);
        }

        private static int GetJsonInt(JsonElement element, string property, int fallback = 0)
            => element.TryGetProperty(property, out var value) &&
               value.ValueKind == JsonValueKind.Number &&
               value.TryGetInt32(out int result)
                ? result : fallback;

        private static string GetJsonString(JsonElement element, string property, string fallback = "")
        {
            if (!element.TryGetProperty(property, out var value)) return fallback;
            return value.ValueKind switch
            {
                JsonValueKind.String => value.GetString() ?? fallback,
                JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False => value.ToString(),
                _ => fallback
            };
        }

        // sing-box HTTP outbounds are exported only when explicitly configured for
        // HTTP/1 CONNECT. Current sing-box defaults to HTTP/2 and supports HTTP/3;
        // those modes, custom paths and headers cannot be represented by this share URI.
        private static string? BuildHttpLinkFromJson(JsonElement ob, string server, int port, string remark)
        {
            string version = GetJsonString(ob, "version");
            if (version != "1" || !string.IsNullOrEmpty(GetJsonString(ob, "path")))
                return null;
            if (ob.TryGetProperty("headers", out var headers) &&
                headers.ValueKind == JsonValueKind.Object &&
                headers.EnumerateObject().Any())
                return null;

            string username = GetJsonString(ob, "username");
            string password = GetJsonString(ob, "password");
            if ((username.Length == 0) != (password.Length == 0)) return null;

            JsonElement tlsElement = default;
            bool tls = ob.TryGetProperty("tls", out tlsElement) &&
                tlsElement.ValueKind == JsonValueKind.Object &&
                tlsElement.TryGetProperty("enabled", out var enabled) &&
                enabled.ValueKind == JsonValueKind.True;
            if (tls && tlsElement.TryGetProperty("insecure", out var insecure) &&
                insecure.ValueKind == JsonValueKind.True)
                return null; // There is no share-link option here that preserves insecure TLS.

            string sni = tls && tlsElement.TryGetProperty("server_name", out var serverName) &&
                serverName.ValueKind == JsonValueKind.String
                ? serverName.GetString() ?? "" : "";
            string fingerprint = "";
            if (tls && tlsElement.TryGetProperty("utls", out var utls) &&
                utls.ValueKind == JsonValueKind.Object &&
                utls.TryGetProperty("fingerprint", out var fp) &&
                fp.ValueKind == JsonValueKind.String)
                fingerprint = fp.GetString() ?? "";
            string alpn = "";
            if (tls && tlsElement.TryGetProperty("alpn", out var alpnElement))
            {
                if (alpnElement.ValueKind == JsonValueKind.String)
                    alpn = alpnElement.GetString() ?? "";
                else if (alpnElement.ValueKind == JsonValueKind.Array)
                    alpn = string.Join(",", alpnElement.EnumerateArray()
                        .Where(x => x.ValueKind == JsonValueKind.String)
                        .Select(x => x.GetString() ?? ""));
            }

            string auth = username.Length == 0 ? "" :
                Uri.EscapeDataString(username) + ":" + Uri.EscapeDataString(password) + "@";
            string scheme = tls ? "https" : "http";
            var queryItems = new List<string>();
            void AddQuery(string key, string value)
            {
                if (!string.IsNullOrEmpty(value))
                    queryItems.Add(key + "=" + Uri.EscapeDataString(value));
            }
            if (tls)
            {
                AddQuery("sni", sni);
                AddQuery("fp", fingerprint);
                AddQuery("alpn", alpn);
            }
            string query = queryItems.Count == 0 ? "" : "?" + string.Join("&", queryItems);
            return $"{scheme}://{auth}{server}:{port}{query}#{remark}";
        }

        // sing-box represents SOCKS outbounds as structured fields rather than a URI.
        // Preserve the actual SOCKS version and only use Xray verification for SOCKS5.
        private static string? BuildSocksLinkFromJson(JsonElement ob, string server, int port, string remark)
        {
            string version = GetJsonString(ob, "version", "5").Trim();
            string scheme = version switch { "4" => "socks4", "4a" => "socks4a", "5" => "socks5", _ => "" };
            if (scheme.Length == 0) return null;

            string username = GetJsonString(ob, "username");
            string password = GetJsonString(ob, "password");
            string auth;
            if (scheme is "socks4" or "socks4a")
            {
                // SOCKS4/4a support a user ID, not a password.
                if (password.Length > 0) return null;
                auth = username.Length == 0 ? "" : Uri.EscapeDataString(username) + "@";
            }
            else
            {
                // SOCKS5 username/password authentication requires the pair.
                if ((username.Length == 0) != (password.Length == 0)) return null;
                auth = username.Length == 0
                    ? ""
                    : Uri.EscapeDataString(username) + ":" + Uri.EscapeDataString(password) + "@";
            }

            return $"{scheme}://{auth}{server}:{port}#{remark}";
        }

        // SIP002 plugin options must be preserved. Omitting them produces a syntactically
        // valid but unusable link whenever the source Shadowsocks outbound requires a plugin.
        private static string? BuildSsLinkFromJson(JsonElement ob, string server, int port, string remark)
        {
            string method = ob.TryGetProperty("method", out var m) ? m.GetString() ?? "" : "";
            string password = ob.TryGetProperty("password", out var p) ? p.GetString() ?? "" : "";
            if (!IsValidShadowsocksMethod(method) || string.IsNullOrEmpty(password)) return null;

            string userinfo = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{method}:{password}"));
            string plugin = ob.TryGetProperty("plugin", out var pluginEl) &&
                            pluginEl.ValueKind == JsonValueKind.String ? pluginEl.GetString() ?? "" : "";
            string pluginOptions = ob.TryGetProperty("plugin_opts", out var optionsEl) &&
                                   optionsEl.ValueKind == JsonValueKind.String ? optionsEl.GetString() ?? "" : "";
            string pluginQuery = "";
            if (!string.IsNullOrWhiteSpace(plugin))
            {
                string pluginValue = plugin.Trim();
                if (!string.IsNullOrWhiteSpace(pluginOptions))
                    pluginValue += ";" + pluginOptions.Trim().TrimStart(';');
                pluginQuery = "?plugin=" + Uri.EscapeDataString(pluginValue);
            }
            return $"ss://{userinfo}@{server}:{port}{pluginQuery}#{remark}";
        }

        // Parses flow-style Clash proxy entries: "- {name: x, type: vless, server: 1.2.3.4,
        // port: 443, uuid: ..., ...}" — this is the common machine-generated Clash YAML shape
        // used by most of the aggregator repos in the source list. Deliberately does NOT
        // attempt full block-style (multi-line, nested "ws-opts:"/"reality-opts:" sub-maps)
        // parsing — that needs a real YAML parser to do correctly, and a hand-rolled nested
        // parser risks silently mis-parsing rather than just missing a source, which is worse.
        // Block-style YAML still gets whatever the plain line scan can find (rare, but some
        // files embed a literal link as a comment/string).
        private static List<string> ExtractFromClashFlowYaml(string text)
        {
            var results = new List<string>();
            foreach (Match m in Regex.Matches(text, @"-\s*\{([^{}]+)\}"))
            {
                try
                {
                    var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    foreach (Match kv in Regex.Matches(m.Groups[1].Value, @"([\w-]+)\s*:\s*(?:""([^""]*)""|'([^']*)'|([^,}]+))"))
                    {
                        string key = kv.Groups[1].Value.Trim();
                        string val = (kv.Groups[2].Success ? kv.Groups[2].Value
                                    : kv.Groups[3].Success ? kv.Groups[3].Value
                                    : kv.Groups[4].Value).Trim();
                        fields[key] = val;
                    }

                    // Reuse the complete converter for flow-style YAML as well; normalize
                    // its legacy flat aliases so VMess and Shadowsocks don't lose options.
                    if (fields.TryGetValue("ws-path", out var legacyWsPath) &&
                        !fields.ContainsKey("ws-opts.path"))
                        fields["ws-opts.path"] = legacyWsPath;
                    if (fields.TryGetValue("ws-host", out var legacyWsHost) &&
                        !fields.ContainsKey("ws-opts.headers.Host"))
                        fields["ws-opts.headers.Host"] = legacyWsHost;
                    var link = ClashFieldsToLinkV2(fields);
                    if (link != null) results.Add(link);
                }
                catch { }
            }
            return results;
        }

        // Strips trailing JSON/YAML/markdown punctuation the \S+ regexes swallow along
        // with the link ("vmess://eyJ...", or (vless://...)). A trailing quote or comma
        // breaks base64 decoding downstream and the node is silently dropped. None of
        // these characters can legitimately end a proxy link (base64, UUIDs, hostnames
        // and query strings don't contain them).
        private static string CleanExtracted(string s) =>
            s.Trim().TrimEnd('"', '\'', '`', ',', ';', ')', ']', '}', '>', '.');

        // Block-style Clash YAML — the shape the overwhelming majority of Clash configs
        // actually use ("proxies:\n  - name: x\n    type: vless\n    server: ...\n
        // reality-opts:\n      public-key: ..."). Parsed with a real YAML parser rather
        // than hand-rolled scanning: nested option maps are flattened to dotted keys
        // ("ws-opts.path") and mapped to share-link query params. Malformed YAML just
        // returns whatever parsed before the error — the line scan in the caller still
        // runs as a catch-all.
        internal static List<string> ExtractFromClashYaml(string text)
        {
            var results = new List<string>();
            try
            {
                var deserializer = new DeserializerBuilder().WithMaximumRecursion(32).Build();
                using var reader = new StringReader(text);
                if (deserializer.Deserialize<Dictionary<object, object>>(reader) is not { } root) return results;
                if (root.GetValueOrDefault("proxies") is not List<object> proxies) return results;

                foreach (var entry in proxies.OfType<Dictionary<object, object>>())
                {
                    var f = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    FlattenClashEntry(entry, "", f);
                    var link = ClashFieldsToLinkV2(f);
                    if (link != null) results.Add(link);
                }
            }
            catch { }
            return results;
        }

        private const int MaxClashFlattenDepth = 32;
        private const int MaxClashFlattenedFields = 512;

        // Traverse untrusted YAML iteratively. The deserializer has its own recursion
        // ceiling; this second guard handles alias cycles and bounds work performed
        // while projecting nested option maps into share-link query fields.
        private static void FlattenClashEntry(Dictionary<object, object> src, string prefix, Dictionary<string, string> dst)
        {
            var active = new HashSet<Dictionary<object, object>>(ReferenceEqualityComparer.Instance);
            var stack = new Stack<(
                Dictionary<object, object> Node,
                string Prefix,
                int Depth,
                IEnumerator<KeyValuePair<object, object>> Enumerator)>();

            active.Add(src);
            stack.Push((src, prefix, 0, src.GetEnumerator()));
            int inspected = 0;
            try
            {
                while (stack.Count > 0 && dst.Count < MaxClashFlattenedFields &&
                       inspected < MaxClashFlattenedFields)
                {
                    var frame = stack.Peek();
                    if (!frame.Enumerator.MoveNext())
                    {
                        stack.Pop();
                        frame.Enumerator.Dispose();
                        active.Remove(frame.Node);
                        continue;
                    }

                    inspected++;
                    var kv = frame.Enumerator.Current;
                    string key = frame.Prefix + (kv.Key?.ToString() ?? "");
                    switch (kv.Value)
                    {
                        case Dictionary<object, object> nested:
                            if (frame.Depth < MaxClashFlattenDepth && active.Add(nested))
                                stack.Push((nested, key + ".", frame.Depth + 1, nested.GetEnumerator()));
                            break;
                        case List<object> list:
                            dst[key] = string.Join(",", list.Take(64));
                            break;
                        default:
                            dst[key] = kv.Value?.ToString() ?? "";
                            break;
                    }
                }
            }
            finally
            {
                while (stack.Count > 0)
                    stack.Pop().Enumerator.Dispose();
            }
        }

        // Maps flattened block-style Clash fields to a share link. Covers the fields
        // that actually differentiate connections: REALITY (pbk/sid), flow
        // (xtls-rprx-vision), ws path + Host header, grpc service name, hy2 obfs.
        // Field names per the Clash.Meta/mihomo spec; unrecognized types return null.
        private static string FormatUriHost(string host)
        {
            host = host.Trim();
            if (host.StartsWith("[") && host.EndsWith("]")) return host;
            if (IPAddress.TryParse(host, out var ip) && ip.AddressFamily == AddressFamily.InterNetworkV6)
                return $"[{host}]";
            return host;
        }

        private static string? ClashFieldsToLinkV2(Dictionary<string, string> f)
        {
            if (!f.TryGetValue("type", out var type)) return null;
            if (!f.TryGetValue("server", out var server)) return null;
            type = type.ToLowerInvariant();
            string port = f.GetValueOrDefault("port",
                type == "mieru" ? f.GetValueOrDefault("port-range", f.GetValueOrDefault("port_range", "")) : "");
            if (string.IsNullOrEmpty(server) || string.IsNullOrEmpty(port)) return null;
            string uriServer = FormatUriHost(server);

            string remark = Uri.EscapeDataString(f.GetValueOrDefault("name", ""));
            bool tls = f.GetValueOrDefault("tls", "").Equals("true", StringComparison.OrdinalIgnoreCase);
            string sni     = f.GetValueOrDefault("servername", f.GetValueOrDefault("sni", ""));
            string network = f.GetValueOrDefault("network", "tcp");
            string path    = f.GetValueOrDefault("ws-opts.path",
                f.GetValueOrDefault("h2-opts.path", f.GetValueOrDefault("ws-path", f.GetValueOrDefault("path", ""))));
            string hostHdr = f.GetValueOrDefault("ws-opts.headers.Host",
                f.GetValueOrDefault("ws-host", f.GetValueOrDefault("host", "")));
            string flow    = f.GetValueOrDefault("flow", "");
            string fp      = f.GetValueOrDefault("client-fingerprint", "");
            string pbk     = f.GetValueOrDefault("reality-opts.public-key", "");
            string sid     = f.GetValueOrDefault("reality-opts.short-id", "");
            string grpc    = f.GetValueOrDefault("grpc-opts.grpc-service-name", "");
            string alpn    = f.GetValueOrDefault("alpn", "");
            bool allowInsecure = f.GetValueOrDefault("skip-cert-verify", "false")
                .Equals("true", StringComparison.OrdinalIgnoreCase);
            int.TryParse(f.GetValueOrDefault("ws-opts.max-early-data", "0"), out int earlyData);
            string earlyDataHeaderName = f.GetValueOrDefault("ws-opts.early-data-header-name", "");
            string cipher = f.GetValueOrDefault("cipher", "auto");

            var q = new List<string>();
            void Q(string k, string v) { if (!string.IsNullOrEmpty(v)) q.Add($"{k}={Uri.EscapeDataString(v)}"); }

            if (type == "mieru")
            {
                string username = f.GetValueOrDefault("username", "");
                string password = f.GetValueOrDefault("password", "");
                string transport = f.GetValueOrDefault("transport", "TCP").Trim().ToUpperInvariant();
                if (username.Length == 0 || password.Length == 0 ||
                    transport is not ("TCP" or "UDP") || !IsValidMieruPortBinding(port, out _))
                    return null;

                var common = new List<(string Key, string Value)>
                {
                    ("profile", f.GetValueOrDefault("profile", "default"))
                };
                foreach (var option in new[]
                {
                    ("mtu", f.GetValueOrDefault("mtu", "")),
                    ("multiplexing", f.GetValueOrDefault("multiplexing", "")),
                    ("handshake-mode", f.GetValueOrDefault("handshake-mode", f.GetValueOrDefault("handshake_mode", ""))),
                    ("traffic-pattern", f.GetValueOrDefault("traffic-pattern", f.GetValueOrDefault("traffic_pattern", "")))
                })
                    if (option.Item2.Length > 0) common.Add(option);

                return BuildMieruSimpleLink(server, username, password, port, transport, common, f.GetValueOrDefault("name", ""));
            }

            switch (type)
            {
                case "vless" when f.ContainsKey("uuid"):
                {
                    // REALITY detection: pbk present ⇒ security=reality (tls flag may be
                    // false in the source even for REALITY outbounds in mihomo configs).
                    q.Add($"security={(pbk.Length > 0 ? "reality" : tls ? "tls" : "none")}");
                    Q("type", network); Q("sni", sni); Q("path", path); Q("host", hostHdr);
                    Q("flow", flow); Q("fp", fp); Q("pbk", pbk); Q("sid", sid);
                    Q("serviceName", grpc); Q("alpn", alpn);
                    Q("allowInsecure", allowInsecure ? "1" : "");
                    return $"vless://{Uri.EscapeDataString(f["uuid"])}@{uriServer}:{port}?{string.Join("&", q)}#{remark}";
                }
                case "trojan" when f.ContainsKey("password"):
                {
                    q.Add($"security={(pbk.Length > 0 ? "reality" : tls ? "tls" : "none")}");
                    Q("type", network); Q("sni", sni); Q("flow", flow); Q("fp", fp);
                    Q("pbk", pbk); Q("sid", sid); Q("serviceName", grpc);
                    Q("allowInsecure", allowInsecure ? "1" : "");
                    return $"trojan://{Uri.EscapeDataString(f["password"])}@{uriServer}:{port}?{string.Join("&", q)}#{remark}";
                }
                case "hysteria2" or "hy2" when f.ContainsKey("password"):
                {
                    Q("sni", sni); Q("obfs", f.GetValueOrDefault("obfs", ""));
                    Q("obfs-password", f.GetValueOrDefault("obfs-password", ""));
                    Q("alpn", alpn); Q("fp", fp);
                    Q("insecure", allowInsecure ? "1" : "");
                    Q("upmbps", f.GetValueOrDefault("up", f.GetValueOrDefault("upmbps", "")));
                    Q("downmbps", f.GetValueOrDefault("down", f.GetValueOrDefault("downmbps", "")));
                    return $"hysteria2://{Uri.EscapeDataString(f["password"])}@{uriServer}:{port}?{string.Join("&", q)}#{remark}";
                }
                case "wireguard" when f.ContainsKey("private-key") && f.ContainsKey("public-key") &&
                    !f.Keys.Any(key => key.StartsWith("amnezia-", StringComparison.OrdinalIgnoreCase)):
                {
                    Q("pk", f["public-key"]);
                    Q("ip", f.GetValueOrDefault("ip", f.GetValueOrDefault("address", "10.0.0.2/32")));
                    Q("dns", f.GetValueOrDefault("dns", "1.1.1.1"));
                    Q("allowedips", f.GetValueOrDefault("allowed-ips",
                        f.GetValueOrDefault("allowed_ips", "0.0.0.0/0, ::/0")));
                    Q("psk", f.GetValueOrDefault("pre-shared-key",
                        f.GetValueOrDefault("preshared-key", f.GetValueOrDefault("psk", ""))));
                    Q("reserved", f.GetValueOrDefault("reserved", ""));
                    Q("keepalive", f.GetValueOrDefault("persistent-keepalive",
                        f.GetValueOrDefault("persistent_keepalive", f.GetValueOrDefault("keepalive", ""))));
                    return $"wireguard://{Uri.EscapeDataString(f["private-key"])}@{uriServer}:{port}?{string.Join("&", q)}#{remark}";
                }
                case "vmess" when f.ContainsKey("uuid"):
                    return BuildVmessLink(server, port, f["uuid"], network, tls ? "tls" : "",
                        sni, path, f.GetValueOrDefault("alterId", f.GetValueOrDefault("aid", "0")),
                        f.GetValueOrDefault("name", ""), hostHdr, fp, alpn, cipher,
                        grpc, earlyData, earlyDataHeaderName,
                        f.GetValueOrDefault("skip-cert-verify", "").Equals("true", StringComparison.OrdinalIgnoreCase));
                case "tuic" when f.ContainsKey("uuid") && f.ContainsKey("password"):
                {
                    Q("congestion_control", f.GetValueOrDefault("congestion-controller", f.GetValueOrDefault("congestion_control", "bbr")));
                    Q("udp_relay_mode", f.GetValueOrDefault("udp-relay-mode", f.GetValueOrDefault("udp_relay_mode", "native")));
                    Q("alpn", alpn); Q("sni", sni);
                    Q("allowInsecure", allowInsecure ? "1" : "");
                    return $"tuic://{Uri.EscapeDataString(f["uuid"])}:{Uri.EscapeDataString(f["password"])}@{uriServer}:{port}?{string.Join("&", q)}#{remark}";
                }
                case "hysteria" when f.ContainsKey("password") || f.ContainsKey("auth"):
                {
                    string auth = f.GetValueOrDefault("password", f.GetValueOrDefault("auth", ""));
                    Q("peer", sni); Q("sni", sni); Q("alpn", alpn);
                    Q("insecure", allowInsecure ? "1" : "");
                    Q("obfs", f.GetValueOrDefault("obfs", ""));
                    Q("upmbps", f.GetValueOrDefault("up", f.GetValueOrDefault("upmbps", "")));
                    Q("downmbps", f.GetValueOrDefault("down", f.GetValueOrDefault("downmbps", "")));
                    return $"hysteria://{Uri.EscapeDataString(auth)}@{uriServer}:{port}?{string.Join("&", q)}#{remark}";
                }
                case "anytls" when f.ContainsKey("password"):
                {
                    q.Add($"security={(tls ? "tls" : "none")}"); Q("sni", sni); Q("fp", fp); Q("alpn", alpn);
                    Q("insecure", allowInsecure ? "1" : "");
                    return $"anytls://{Uri.EscapeDataString(f["password"])}@{uriServer}:{port}?{string.Join("&", q)}#{remark}";
                }
                case "http":
                {
                    string user = f.GetValueOrDefault("username", "");
                    string pass = f.GetValueOrDefault("password", "");
                    if ((user.Length == 0) != (pass.Length == 0)) return null;
                    if (f.Keys.Any(key => key.StartsWith("headers.", StringComparison.OrdinalIgnoreCase)) ||
                        !string.IsNullOrEmpty(f.GetValueOrDefault("path")))
                        return null;
                    string auth = user.Length == 0 ? "" :
                        Uri.EscapeDataString(user) + ":" + Uri.EscapeDataString(pass) + "@";
                    string scheme = tls ? "https" : "http";
                    if (tls)
                    {
                        Q("sni", sni);
                        Q("fp", fp);
                        Q("alpn", alpn);
                    }
                    string query = q.Count > 0 ? "?" + string.Join("&", q) : "";
                    return $"{scheme}://{auth}{uriServer}:{port}{query}#{remark}";
                }
                case "socks5" or "socks" or "socks4" or "socks4a":
                {
                    string user = f.GetValueOrDefault("username", "");
                    string pass = f.GetValueOrDefault("password", "");
                    bool socks4 = type is "socks4" or "socks4a";
                    if (socks4 && pass.Length > 0) return null;
                    if (!socks4 && ((user.Length == 0) != (pass.Length == 0))) return null;
                    string auth = user.Length == 0 ? "" :
                        Uri.EscapeDataString(user) +
                        (socks4 ? "" : ":" + Uri.EscapeDataString(pass)) + "@";
                    return $"{type}://{auth}{uriServer}:{port}#{remark}";
                }
                case "ss" or "shadowsocks" when f.ContainsKey("cipher") && f.ContainsKey("password"):
                {
                    // SIP002: standard base64 userinfo (NOT URL-safe — the parser
                    // couldn't decode URL-safe base64 for nearly all payloads).
                    return BuildSsLinkFromClashFields(f["cipher"], f["password"], uriServer, port, remark,
                        BuildClashShadowsocksPlugin(f));
                }
                default:
                    return null;
            }
        }

        private static string BuildSsLinkFromClashFields(
            string cipher, string password, string server, string port, string remark, string pluginValue = "")
        {
            string userinfo = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{cipher}:{password}"));
            string pluginQuery = string.IsNullOrWhiteSpace(pluginValue)
                ? "" : "?plugin=" + Uri.EscapeDataString(pluginValue);
            return $"ss://{userinfo}@{server}:{port}{pluginQuery}#{remark}";
        }

        private static string BuildClashShadowsocksPlugin(Dictionary<string, string> fields)
        {
            string plugin = fields.GetValueOrDefault("plugin", "");
            if (string.IsNullOrWhiteSpace(plugin)) return "";
            string options = fields.GetValueOrDefault("plugin-opts", fields.GetValueOrDefault("plugin_opts", ""));
            if (string.IsNullOrWhiteSpace(options))
            {
                var optionPairs = fields
                    .Where(kv => kv.Key.StartsWith("plugin-opts.", StringComparison.OrdinalIgnoreCase))
                    .OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase)
                    .Select(kv => kv.Key[(kv.Key.IndexOf('.') + 1)..] + "=" + kv.Value)
                    .ToArray();
                options = string.Join(";", optionPairs);
            }
            return string.IsNullOrWhiteSpace(options)
                ? plugin.Trim()
                : plugin.Trim() + ";" + options.Trim().TrimStart(';');
        }

        // ====================== SAVE OUTPUTS ======================
        // List files keep their stable base name and split overflow into _part2, _part3, ...
        // chunks. Category feeds retain the 1,000-node cap; all generated text parts also
        // stay below 50 MiB so GitHub can serve them as individual raw files.
        private const int ChunkSize = 1000;
        internal const long SubscriptionPartMaxBytes = 50L * 1024 * 1024;


    }

    // ====================== DATA MODELS ======================
    public class ParsedProxy
    {
        public string Protocol    { get; set; } = "";
        public string Host        { get; set; } = "";
        public string Port        { get; set; } = "";
        public string Credential  { get; set; } = "";
        public string Network     { get; set; } = "tcp";
        public string Security    { get; set; } = "";
        public string VlessEncryption { get; set; } = "none";
        public string Sni         { get; set; } = "";
        public string Path        { get; set; } = "";
        public string Pbk         { get; set; } = ""; // REALITY/WireGuard peer public key
        public string PresharedKey { get; set; } = ""; // WireGuard preshared peer key
        public string Sid         { get; set; } = ""; // REALITY short id
        public string Flow        { get; set; } = ""; // xtls-rprx-vision etc. — changes the handshake
        public string ObfsPassword{ get; set; } = ""; // hysteria2 obfs (salamander) password
        public int    Aid         { get; set; } = 0;

        // Quality signals (set during the pipeline, consumed by ranking/output)
        public bool   IranTested  { get; set; }  // source explicitly tests nodes (Iran-side validation)
        public int    Streak      { get; set; } = 1;  // consecutive runs present (state/history.json)
        public bool   IsStable    { get; set; }  // streak >= StableMinRuns
        public bool   TlsTested    { get; set; }  // current-run TLS probe actually attempted
        public bool   TlsVerified  { get; set; }  // completed TLS handshake w/ real SNI (clean vantage)
        public int    SourceCount    { get; set; } = 1;  // distinct sources publishing this node
        public string SourceGroup    { get; set; } = ""; // first contributing source repo/provider group
        // Corroborating groups are selection metadata only; never part of node identity.
        public HashSet<string> SourceGroups { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public int    VerifiedStreak { get; set; }       // decaying successful TLS-check history (history.json)
        public int    XrayStreak     { get; set; }       // decaying successful Xray-check history (history.json)
        public bool   XrayTested    { get; set; }  // current-run end-to-end test actually attempted
        public bool   XrayVerified  { get; set; }  // full proxy roundtrip completed over any address family
        private long _xrayRoundTripMs;
        public long XrayRoundTripMs
        {
            get => Interlocked.Read(ref _xrayRoundTripMs);
            set => Interlocked.Exchange(ref _xrayRoundTripMs, Math.Max(0, value));
        }
        public void RecordXrayRoundTrip(long elapsedMs)
        {
            if (elapsedMs <= 0) return;
            long current;
            do
            {
                current = Interlocked.Read(ref _xrayRoundTripMs);
                if (current > 0 && current <= elapsedMs) return;
            }
            while (Interlocked.CompareExchange(ref _xrayRoundTripMs, elapsedMs, current) != current);
        }
        public bool   XrayVerifiedIpv6 { get; set; } // full proxy roundtrip completed over native IPv6 this run
        public bool   EdgeTested    { get; set; }  // current-run edge probe returned a per-node result
        public bool   EdgeVerified  { get; set; }  // TLS verified from the CF edge vantage (this run)
        public string BaseLink    { get; set; } = "";
        public string SourceRemark { get; set; } = "";
        public string EndpointPortKey =>
            ProxyCollector.BuildEndpointPortKey(Host, Port, BaseLink, Protocol);
        public long SourceOrder { get; set; }
        public string NodeIdentityKey =>
            ProxyCollector.BuildNodeIdentityKey(Host, Port, BaseLink, Protocol,
                Credential, PresharedKey, Pbk, Sid, VlessEncryption, Aid, ObfsPassword);
    }

    public class FinalProxy
    {
        public string  Link             { get; set; } = "";
        public string  NodeId           { get; set; } = "";
        public long    SourceOrder      { get; set; }
        public string  Credential       { get; set; } = "";
        public string  PresharedKey     { get; set; } = "";
        public string  Proto            { get; set; } = "";
        public string  Host             { get; set; } = "";
        public string  Port             { get; set; } = "";
        public string  Sni              { get; set; } = "";
        public string  Network          { get; set; } = "tcp";
        public string  Security         { get; set; } = "";
        public string  VlessEncryption  { get; set; } = "none";
        public string  Path             { get; set; } = "";
        public string  Flow             { get; set; } = "";
        public string  Pbk              { get; set; } = "";
        public string  Sid              { get; set; } = "";
        public string  ObfsPassword     { get; set; } = "";
        public int     Aid              { get; set; }
        public string  CountryCode      { get; set; } = "XX";
        public string  Continent        { get; set; } = "Unknown";
        public string  Remark           { get; set; } = "";
        public bool    IranTested       { get; set; }
        public bool    IsStable         { get; set; }
        public bool    TlsTested        { get; set; }
        public bool    TlsVerified      { get; set; }
        public bool    XrayTested       { get; set; }
        public bool    XrayVerified     { get; set; }
        public bool    XrayVerifiedIpv6 { get; set; }
        public long    XrayRoundTripMs  { get; set; }
        public bool    EdgeTested       { get; set; }
        public bool    EdgeVerified     { get; set; }
        public int     SourceCount      { get; set; } = 1;
        public string  SourceGroup      { get; set; } = "";
        // All corroborating source groups support diversity accounting without
        // changing the original winning link or its first-source provenance.
        public HashSet<string> SourceGroups { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public string  SelectionSourceGroup { get; set; } = "";
        internal FinalProxy CloneForTopSelection(string sourceGroup)
        {
            var clone = (FinalProxy)MemberwiseClone();
            clone.SelectionSourceGroup = sourceGroup;
            return clone;
        }
        public string  ProviderGroup    { get; set; } = "";
        public string  HostGroup        { get; set; } = "";
        public string  TransportGroup    { get; set; } = "";
        public int     Streak           { get; set; }
        public int     VerifiedStreak   { get; set; }
        public int     XrayStreak       { get; set; }
        public int     Score            { get; set; }

        // Current-run evidence tier is separate from upstream source provenance.
        public int EvidenceTier => XrayVerified ? 3 : (TlsVerified || EdgeVerified) ? 2 : IranTested ? 1 : 0;
        public string VerificationStatus =>
            XrayVerified ? "full-roundtrip-passed" :
            (TlsVerified || EdgeVerified) ? "partial-connectivity-passed" :
            (TlsTested || XrayTested || EdgeTested) ? "tested-failed" :
            "not-tested";
    }

    internal sealed class RankingBaselineSnapshot
    {
        public string CapturedAtUtc { get; set; } = "";
        public List<RankingBaselineEntry> Nodes { get; set; } = new();
    }

    internal sealed class RankingBaselineEntry
    {
        public string NodeId { get; set; } = "";
        public int Score { get; set; }
        public int EvidenceTier { get; set; }
        public string VerificationStatus { get; set; } = "";
        public bool XrayVerified { get; set; }
        // Older ranking-baseline.json snapshots deserialize to "unknown".
        public string ProtocolFamily { get; set; } = "unknown";
    }

    public class NodeHistory
    {
        public int Streak { get; set; }
        public int Misses { get; set; }
        public int TlsOk { get; set; }   // decaying history of successful TLS checks
        public int XrayOk { get; set; }  // decaying history of successful Xray roundtrips
    }
}
