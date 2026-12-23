using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Compression;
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
using Nager.PublicSuffix;
using Nager.PublicSuffix.RuleProviders;

namespace ProxyCollector.Collector
{
    public partial class ProxyCollector
    {
        internal static void PublishStagedDirectory(
            string finalDirectory, string stagingDirectory, string backupDirectory,
            Action<string, string>? moveDirectory = null)
        {
            Action<string, string> move = moveDirectory ?? Directory.Move;
            bool movedOldTree = false;
            if (Directory.Exists(finalDirectory))
            {
                move(finalDirectory, backupDirectory);
                movedOldTree = true;
            }

            try
            {
                move(stagingDirectory, finalDirectory);
            }
            catch
            {
                if (movedOldTree && !Directory.Exists(finalDirectory) && Directory.Exists(backupDirectory))
                    move(backupDirectory, finalDirectory);
                throw;
            }

            if (Directory.Exists(backupDirectory))
            {
                try { Directory.Delete(backupDirectory, recursive: true); }
                catch (Exception ex)
                {
                    // If backup cleanup fails, fail the run rather than commit an
                    // ambiguous mix of the new publication and an old rollback tree.
                    LogError($"Could not remove rollback directory: {ex.Message}");
                    throw;
                }
            }
        }

        private async Task SaveAllCategories(List<FinalProxy> proxies, string sourceReportCsv)
        {
            // RunFullCollectionMode performs the canonical profile audit immediately
            // before this output boundary, so category generation does not repeat O(n)
            // grouping over the full catalogue.
            var root = Directory.GetCurrentDirectory();
            var finalSub = Path.Combine(root, "sub");
            var stagingSub = Path.Combine(root, "sub.staging");
            var backupSub = Path.Combine(root, "sub.previous");

            // Recover the last complete output tree if a prior process was interrupted
            // between directory renames. Otherwise remove only stale staging/backup
            // directories; never delete the currently published sub/ tree up front.
            if (!Directory.Exists(finalSub) && Directory.Exists(backupSub))
                Directory.Move(backupSub, finalSub);
            if (Directory.Exists(stagingSub)) Directory.Delete(stagingSub, recursive: true);
            if (Directory.Exists(backupSub)) Directory.Delete(backupSub, recursive: true);

            Directory.CreateDirectory(stagingSub);
            var sub = stagingSub;
            // v6.13.1: re-create the category dirs — the wipe patch above deleted the
            // old creation loop, and File.WriteAllLinesAsync never creates intermediate
            // directories, so the first protocols/vless.txt write crashed the run.
            foreach (var d in new[]
                     { "protocols", "countries", "continents", "transports", "security",
                       "vless_encryption", "vless_encryption/authentication", "profiles" })
                Directory.CreateDirectory(Path.Combine(sub, d));

            // Keep one first-source winner per normalized endpoint + authentication key.
            // Transport, SNI, paths, display metadata and local preferences do not split nodes.
            var catalogueProfiles = SelectBestEndpointProfiles(proxies);

            // Classify the complete node catalogue into both address
            // families in one pass. Dual-stack hostnames can appear in both feeds, but
            // credential alternatives cannot silently replace the master-list link.
            var (ipv4Proxies, ipv6Proxies) = await FilterByFamiliesAsync(catalogueProfiles);
            var ipv6Links = new HashSet<string>(ipv6Proxies.Select(x => x.Link), StringComparer.Ordinal);
            int collapsedCatalogueVariants = proxies.Count - catalogueProfiles.Count;
            int everythingPartCount = await WriteSubscriptionPartsAsync(
                Path.Combine(sub, "everything"), catalogueProfiles.Select(x => x.Link));
            LogSuccess($"Saved everything.txt ({catalogueProfiles.Count} distinct endpoint-auth nodes; " +
                       $"{collapsedCatalogueVariants} duplicate node entries collapsed)" +
                       (everythingPartCount > 1 ? $" across {everythingPartCount} parts (≤50 MiB each)" : ""));

            // All derived categories are projections of the endpoint-auth node catalogue; only duplicate nodes collapse.
            var stable = SelectCatalogueProfilesForCategory(catalogueProfiles, x => x.IsStable);
            int stablePartCount = await WriteSubscriptionPartsAsync(
                Path.Combine(sub, "stable"), stable.Select(x => x.Link));
            LogSuccess($"Saved stable.txt ({stable.Count}) — present ≥{StableMinRuns} consecutive runs" +
                       (stablePartCount > 1 ? $"; split into {stablePartCount} parts" : ""));

            var tlsVerified = catalogueProfiles.Where(x =>
                    x.TlsVerified && IsSharedTopOrVerifiedFeedEligible(x))
                .OrderByDescending(x => x.Score)
                .ThenByDescending(x => x.VerifiedStreak)
                .ThenBy(x => x.SourceOrder)
                .ToList();
            int tlsPartCount = await WriteSubscriptionPartsAsync(
                Path.Combine(sub, "verified_tls"), tlsVerified.Select(x => x.Link));
            LogSuccess($"Saved verified_tls.txt ({tlsVerified.Count}) — distinct profiles with a current TLS handshake" +
                       (tlsPartCount > 1 ? $"; split into {tlsPartCount} parts" : ""));

            // verified.txt is a strict current-run claim: every entry must have passed
            // the full Xray proxy round-trip (including the expected HTTP 204) in THIS
            // collection run. Never mix old successes into this feed.
            var xrayVerified = SelectCatalogueProfilesForCategory(
                    catalogueProfiles, x => x.XrayVerified && IsSharedTopOrVerifiedFeedEligible(x))
                .OrderByDescending(x => ipv6Links.Contains(x.Link))
                .ThenByDescending(x => x.XrayStreak)
                .ThenByDescending(x => x.Score)
                .ThenBy(x => x.Remark, StringComparer.OrdinalIgnoreCase)
                .ThenBy(x => x.Link, StringComparer.Ordinal)
                .ToList();

            string lastVerifiedPath = Path.Combine("state", "verified_last.txt");
            int previousVerifiedCount = File.Exists(lastVerifiedPath)
                ? (await File.ReadAllLinesAsync(lastVerifiedPath)).Count(line => !string.IsNullOrWhiteSpace(line))
                : 0;
            int replacementFloor = GetVerifiedSnapshotReplacementFloor(previousVerifiedCount);

            List<string> safeLastGood;
            if (xrayVerified.Count >= replacementFloor)
            {
                Directory.CreateDirectory("state");
                var currentLinks = xrayVerified.Select(x => x.Link).ToList();
                await File.WriteAllLinesAsync(lastVerifiedPath, currentLinks);
                // The current feed now contains the new best snapshot. Keep the
                // historical fallback feed empty instead of publishing the same
                // entries twice. The state file remains available for a later weak run.
                safeLastGood = new List<string>();
                LogSuccess($"Rotated last-good Xray snapshot with {currentLinks.Count} current-run verified endpoint profile(s); fallback feed empty while current verification is healthy.");
            }
            else if (File.Exists(lastVerifiedPath))
            {
                var lastGoodLines = await File.ReadAllLinesAsync(lastVerifiedPath);
                safeLastGood = await FilterSafeLastGoodLinksAsync(lastGoodLines);
                if (safeLastGood.Count == 0 && xrayVerified.Count > 0)
                    safeLastGood = xrayVerified.Select(x => x.Link).ToList();
                LogWarning($"Current Xray successes: {xrayVerified.Count} (snapshot replacement floor {replacementFloor}); sanitized last-good snapshot contains {safeLastGood.Count} profile(s).");
            }
            else
            {
                safeLastGood = xrayVerified.Select(x => x.Link).ToList();
                LogWarning($"No prior last-good Xray snapshot exists; retaining {safeLastGood.Count} current verified profile(s) as the initial fallback.");
            }

            // Keep the names semantically honest and consumers stable: verified.txt is
            // current-run only; verified_last_good.txt is explicitly historical fallback.
            await WriteSubscriptionPartsAsync(Path.Combine(sub, "verified"), xrayVerified.Select(x => x.Link));
            await WriteSubscriptionPartsAsync(Path.Combine(sub, "verified_last_good"), safeLastGood);
            LogSuccess($"Saved verified.txt ({xrayVerified.Count}) — current-run full Xray round-trip only.");
            LogSuccess($"Saved verified_last_good.txt ({safeLastGood.Count}) — sanitized historical snapshot, not a current verification claim.");

            // Curated evidence tier: source-tested nodes plus the stable+TLS-verified core.
            // Source testing can include Iran-specific checks, but the output stays useful
            // internationally and does not assume the GitHub runner matches the user.
            var curated = SelectCatalogueProfilesForCategory(
                catalogueProfiles, x => IsSharedTopOrVerifiedFeedEligible(x) &&
                    (x.IranTested || (x.IsStable && x.TlsVerified)));
            int curatedPartCount = await WriteSubscriptionPartsAsync(
                Path.Combine(sub, "curated"), curated.Select(x => x.Link));
            LogSuccess($"Saved curated.txt ({curated.Count}) — Iran-tested source or stable+TLS-verified" +
                       (curatedPartCount > 1 ? $"; split into {curatedPartCount} parts" : ""));

            // top.txt is the high-confidence feed: full current-run Xray proxy
            // round-trip passes only. Lower-evidence candidates are published separately.
            var rankedCandidates = RankTopCandidates(catalogueProfiles);
            var topCandidates = rankedCandidates.Where(x => x.XrayVerified).ToList();
            var top = SelectTopWithIpv6Diversity(topCandidates, ipv6Links, maxCount: 1000, ipv6SharePercent: 20, sourceMaxSharePercent: SourceDiversityMaxSharePercent);
            var topSelectionDiagnostics = AnalyzeTopSelection(topCandidates, top, ipv6Links, 1000, 20, SourceDiversityMaxSharePercent);
            await WriteSubscriptionPartsAsync(Path.Combine(sub, "top"), top.Select(x => x.Link));
            int topIpv6Count = top.Count(x => ipv6Links.Contains(x.Link));
            int topDistinctNodes = top.Select(GetCanonicalNodeIdentityKey)
                .Distinct(StringComparer.Ordinal).Count();
            LogSuccess($"Saved top.txt ({top.Count}) — current-run full Xray round-trips only; " +
                       $"IPv6-capable {topIpv6Count}, unique node identities {topDistinctNodes}.");
            LogInfo($"top.txt: current Xray passes={topCandidates.Count}, selected={top.Count}, " +
                    $"IPv6-capable={topIpv6Count}/{topSelectionDiagnostics.Ipv6Target}.");
            LogInfo(FormatTopSelectionDiagnostics("top.txt", topSelectionDiagnostics));

            var topDiscoveryCandidates = rankedCandidates.Where(x => !x.XrayVerified).ToList();
            var topDiscovery = SelectTopWithIpv6Diversity(
                topDiscoveryCandidates, ipv6Links, maxCount: 1000, ipv6SharePercent: 20);
            await WriteSubscriptionPartsAsync(Path.Combine(sub, "top_discovery"), topDiscovery.Select(x => x.Link));
            LogSuccess($"Saved top_discovery.txt ({topDiscovery.Count}) — candidates without a current-run full Xray pass.");

            // Address-family classification uses DNS answers only for feed classification;
            // resolved addresses never replace the advertised host in the dedup key.
            int ipv4PartCount = await WriteSubscriptionPartsAsync(
                Path.Combine(sub, "ipv4_only"), ipv4Proxies.Select(x => x.Link));
            LogSuccess($"Saved ipv4_only.txt ({ipv4Proxies.Count})" +
                       (ipv4PartCount > 1 ? $"; split into {ipv4PartCount} parts" : ""));

            // High-confidence IPv6 shortlist: current-run full Xray passes only.
            var topIpv6Candidates = RankTopIpv6Candidates(ipv6Proxies.Where(x => x.XrayVerifiedIpv6));
            var topIpv6 = SelectTopIpv6Profiles(topIpv6Candidates, ipv6Links, maxCount: 1000);
            var topIpv6SelectionDiagnostics = AnalyzeTopSelection(
                topIpv6Candidates, topIpv6, ipv6Links, maxCount: 1000, ipv6SharePercent: 100,
                sourceMaxSharePercent: SourceDiversityMaxSharePercent);
            await WriteSubscriptionPartsAsync(Path.Combine(sub, "top_ipv6"), topIpv6.Select(x => x.Link));
            LogSuccess($"Saved top_ipv6.txt ({topIpv6.Count}) — full current-run Xray round-trips over IPv6 only.");
            LogInfo(FormatTopSelectionDiagnostics("top_ipv6.txt", topIpv6SelectionDiagnostics));

            var topIpv6DiscoveryCandidates = RankTopIpv6Candidates(ipv6Proxies.Where(x => !x.XrayVerifiedIpv6));
            var topIpv6Discovery = SelectTopIpv6Profiles(topIpv6DiscoveryCandidates, ipv6Links, maxCount: 1000);
            await WriteSubscriptionPartsAsync(Path.Combine(sub, "top_ipv6_discovery"), topIpv6Discovery.Select(x => x.Link));
            LogSuccess($"Saved top_ipv6_discovery.txt ({topIpv6Discovery.Count}) — IPv6-capable candidates without a current IPv6 Xray pass.");

            // Both IPv6 shortlists are guaranteed to be subsets of the complete IPv6 feed.
            var ipv6OnlyLinks = ipv6Proxies.Select(x => x.Link)
                .Concat(topIpv6.Select(x => x.Link))
                .Concat(topIpv6Discovery.Select(x => x.Link))
                .Distinct(StringComparer.Ordinal)
                .ToList();
            int ipv6PartCount = await WriteSubscriptionPartsAsync(
                Path.Combine(sub, "ipv6_only"), ipv6OnlyLinks);
            LogSuccess($"Saved ipv6_only.txt ({ipv6OnlyLinks.Count}) / top_ipv6.txt ({topIpv6.Count}) / " +
                       $"top_ipv6_discovery.txt ({topIpv6Discovery.Count}) — shortlist membership guaranteed.");

            if (topIpv6.Any(x => !ipv6OnlyLinks.Contains(x.Link, StringComparer.Ordinal)) ||
                topIpv6Discovery.Any(x => !ipv6OnlyLinks.Contains(x.Link, StringComparer.Ordinal)))
                throw new InvalidOperationException("An IPv6 shortlist contains a profile missing from ipv6_only.txt");

            foreach (var g in GetRawProtocolGroups(catalogueProfiles))
            {
                string key = g.Key.Trim().ToLowerInvariant();

                await WriteTxt(Path.Combine(sub, "protocols", key), g.ToList());
                LogSuccess($"  → protocols/{key} ({g.Count()})");
            }

            // Combined convenience feed; the version-specific files remain separate.
            var socksProfiles = SelectCatalogueProfilesForCategory(
                catalogueProfiles, x => NormalizeProto(x.Proto) is "socks" or "socks4" or "socks4a" or "socks5");
            if (socksProfiles.Count > 0)
            {
                await WriteTxt(Path.Combine(sub, "protocols", "socks"), socksProfiles);
                LogSuccess($"  → protocols/socks ({socksProfiles.Count}; combined SOCKS versions)");
            }

            foreach (var g in catalogueProfiles.GroupBy(x => x.CountryCode))
            {
                if (string.IsNullOrEmpty(g.Key) || g.Key == "XX" || g.Count() < 3) continue;
                string safe = Regex.Replace(g.Key, @"[^A-Z0-9]", "");
                if (string.IsNullOrEmpty(safe)) continue;
                await WriteTxt(Path.Combine(sub, "countries", safe), g.ToList());
                LogSuccess($"  → countries/{safe} ({g.Count()})");
            }

            foreach (var g in catalogueProfiles.GroupBy(x => x.Continent))
            {
                if (g.Key == "Unknown" || g.Count() < 3) continue;
                await WriteTxt(Path.Combine(sub, "continents", g.Key), g.ToList());
                LogSuccess($"  → continents/{g.Key} ({g.Count()})");
            }

            // These are orthogonal projections of the same canonical catalogue:
            // transport (how bytes are carried), outer security (TLS/REALITY/native),
            // and VLESS Encryption (an independent inner encryption layer).
            foreach (var g in catalogueProfiles.GroupBy(GetTransportCategory)
                .OrderBy(g => g.Key, StringComparer.Ordinal))
            {
                if (g.Count() < 1) continue;
                await WriteTxt(Path.Combine(sub, "transports", g.Key), g.ToList());
                LogSuccess($"  → transports/{g.Key} ({g.Count()})");
            }

            foreach (var g in catalogueProfiles.GroupBy(GetOuterSecurityCategory)
                .OrderBy(g => g.Key, StringComparer.Ordinal))
            {
                if (g.Count() < 1) continue;
                await WriteTxt(Path.Combine(sub, "security", g.Key), g.ToList());
                LogSuccess($"  → security/{g.Key} ({g.Count()})");
            }

            var vlessProfiles = catalogueProfiles
                .Where(x => NormalizeProto(x.Proto) == "vless")
                .ToList();
            foreach (var g in vlessProfiles.GroupBy(GetVlessEncryptionCategory)
                .OrderBy(g => g.Key, StringComparer.Ordinal))
            {
                await WriteTxt(Path.Combine(sub, "vless_encryption", g.Key), g.ToList());
                LogSuccess($"  → vless_encryption/{g.Key} ({g.Count()})");
            }

            foreach (var g in vlessProfiles.GroupBy(GetVlessEncryptionAuthenticationCategory)
                .OrderBy(g => g.Key, StringComparer.Ordinal))
            {
                await WriteTxt(Path.Combine(sub, "vless_encryption", "authentication", g.Key), g.ToList());
                LogSuccess($"  → vless_encryption/authentication/{g.Key} ({g.Count()})");
            }

            foreach (var g in catalogueProfiles.GroupBy(GetConnectionProfileCategory)
                .OrderBy(g => g.Key, StringComparer.Ordinal))
            {
                await WriteTxt(Path.Combine(sub, "profiles", g.Key), g.ToList());
                LogSuccess($"  → profiles/{g.Key} ({g.Count()})");
            }

            // WireGuard Clash YAML and native .conf exports.
            // NekoBox's JSON parser has a bug with WireGuard outbounds, so we output
            // Clash YAML which NekoBox parses perfectly. The official WireGuard app
            // imports .conf files. We output BOTH so either client can use the data.
            // WireGuard export identity is inherited from the master endpoint-auth node.
            // This block only projects the selected winner into Clash YAML and .conf.
            var wgNodes = SelectCatalogueProfilesForCategory(catalogueProfiles, x => x.Proto == "wireguard");
            if (wgNodes.Count > 0)
            {
                var wgDir = Path.Combine(sub, "wireguard");
                Directory.CreateDirectory(wgDir);

                var clashProxies = new List<Dictionary<string, object?>>();
                int parsed = 0, confCount = 0;

                // The master catalogue already applied endpoint+authentication identity
                // and source-list winner ordering. WireGuard exports are projections only.
                foreach (var node in wgNodes)
                {
                    var wgInfo = TryParseWireguardInfo(node.Link);
                    if (wgInfo == null) continue;
                    parsed++;
                    clashProxies.Add(BuildWireguardClashProxy(node.Remark, wgInfo));

                    confCount++;
                    string fileName = BuildWireguardConfFileName(confCount, node.Remark);
                    await File.WriteAllTextAsync(
                        Path.Combine(wgDir, fileName), BuildWireguardConf(wgInfo));
                }

                string wireguardProtocolDirectory = Path.Combine(sub, "protocols");
                foreach (string stalePart in Directory.GetFiles(wireguardProtocolDirectory, "wireguard_part*.txt"))
                    File.Delete(stalePart);

                if (clashProxies.Count > 0)
                {
                    var yamlParts = SerializeWireguardClashYamlParts(clashProxies);
                    for (int partIndex = 0; partIndex < yamlParts.Count; partIndex++)
                    {
                        string fileName = partIndex == 0
                            ? "wireguard.txt"
                            : $"wireguard_part{partIndex + 1}.txt";
                        await File.WriteAllTextAsync(
                            Path.Combine(wireguardProtocolDirectory, fileName), yamlParts[partIndex]);
                    }
                }
                else
                {
                    File.Delete(Path.Combine(wireguardProtocolDirectory, "wireguard.txt"));
                }

                LogSuccess($"Saved wireguard: {parsed}/{wgNodes.Count} authenticated peers; " +
                           $"{clashProxies.Count} Clash/Mihomo entries and {confCount} .conf files.");
            }

            // Diagnostics are part of the same staged tree, so published subscriptions
            // and their source-health report always describe the same completed run.
            string diagnosticsDir = Path.Combine(sub, "diagnostics");
            Directory.CreateDirectory(diagnosticsDir);
            await File.WriteAllTextAsync(
                Path.Combine(diagnosticsDir, "source-health.csv"),
                sourceReportCsv, new UTF8Encoding(false));
            var allNodesByEvidence = proxies
                .OrderByDescending(x => x.EvidenceTier)
                .ThenByDescending(x => x.Score)
                .ThenBy(x => x.Remark, StringComparer.OrdinalIgnoreCase)
                .ThenBy(x => x.Link, StringComparer.Ordinal)
                .ToList();
            await WriteVerificationReportAsync(
                Path.Combine(diagnosticsDir, "verification-status.csv.gz"),
                allNodesByEvidence, top, topIpv6);
            await WriteVerifiedLatencyReportAsync(
                Path.Combine(diagnosticsDir, "verified-latency.csv"), xrayVerified);
            await WriteRankingCalibrationAsync(
                Path.Combine(diagnosticsDir, "ranking-calibration.csv"),
                Path.Combine(diagnosticsDir, "ranking-calibration-summary.csv"),
                Path.Combine(diagnosticsDir, "ranking-protocol-calibration-summary.csv"),
                proxies);
            LogSuccess($"Saved source audit: sub/diagnostics/source-health.csv");

            // Publish the new tree atomically and restore the previous tree if the
            // stage-to-final move fails. Keep this transaction isolated for regression tests.
            PublishStagedDirectory(finalSub, stagingSub, backupSub);

            LogSuccess($"Published complete output tree: {finalSub}");
        }

        // Classify address family by resolved address; the warmed cache keeps this inexpensive.
        internal static bool HasAddressFamily(IEnumerable<IPAddress> addresses, AddressFamily family)
        {
            // IPv4-mapped IPv6 literals (for example ::ffff:65.109.219.162) are
            // IPv4 endpoints expressed in IPv6 syntax, not native IPv6 reachability.
            // Keep them in IPv4-capable outputs and exclude them from ipv6_only.txt.
            return addresses.Any(ip =>
            {
                bool isMappedV4 = ip.IsIPv4MappedToIPv6;
                if (family == AddressFamily.InterNetwork)
                    return ip.AddressFamily == AddressFamily.InterNetwork || isMappedV4;
                if (family == AddressFamily.InterNetworkV6)
                    return ip.AddressFamily == AddressFamily.InterNetworkV6 && !isMappedV4;
                return ip.AddressFamily == family;
            });
        }

        private async Task<List<string>> FilterSafeLastGoodLinksAsync(IReadOnlyList<string> links)
        {
            var safe = new (string Link, ParsedProxy Parsed)?[links.Count];
            await Parallel.ForEachAsync(Enumerable.Range(0, links.Count),
                new ParallelOptions { MaxDegreeOfParallelism = 50 },
                async (index, _) =>
                {
                    string link = links[index].Trim();
                    if (link.Length == 0) return;

                    var parsed = ParseProxyLine(link);
                    // A last-good snapshot can predate current live filtering. Reapply
                    // endpoint and credential policy before retaining any fallback link.
                    if (parsed is null ||
                        IsCloudflareMetadata(parsed) ||
                        IsBadHost(parsed.Host) ||
                        IsPlaceholderCredential(parsed.Protocol, parsed.Credential) ||
                        (CredentialRequiredProtocols.Contains(NormalizeProto(parsed.Protocol)) &&
                         string.IsNullOrEmpty(parsed.Credential)))
                        return;

                    // ParseProxyLine strips display remarks from BaseLink. Inspect the
                    // original fallback line too, matching the final-output audit policy.
                    string lower = link.ToLowerInvariant();
                    if (lower.Contains("cloudflare") ||
                        lower.Contains("workers.dev") ||
                        lower.Contains("pages.dev") ||
                        lower.Contains("trycloudflare.com") ||
                        lower.Contains("warp://") ||
                        HasWarpRemark(link) ||
                        (NormalizeProto(parsed.Protocol) == "wireguard" && lower.Contains("warp")))
                        return;

                    bool isUnsafeAddress = false;
                    IEnumerable<IPAddress> resolvedAddresses = Array.Empty<IPAddress>();
                    if (IPAddress.TryParse(parsed.Host.Trim('[', ']'), out var literal))
                    {
                        resolvedAddresses = new[] { literal };
                        isUnsafeAddress =
                            IsCloudflareIp(literal) ||
                            IsPrivateOrReservedIp(literal) ||
                            IsFireholBlacklisted(literal);
                    }
                    else
                    {
                        try
                        {
                            resolvedAddresses = await Resolver.ResolveAllAsync(parsed.Host);
                            // Reject mixed DNS answers if any address is unsafe. Keep the
                            // existing fail-open behavior on resolver failure so a DNS
                            // outage alone does not erase the last-good snapshot.
                            isUnsafeAddress = resolvedAddresses.Any(address =>
                                IsCloudflareIp(address) ||
                                IsPrivateOrReservedIp(address) ||
                                IsFireholBlacklisted(address));
                        }
                        catch
                        {
                            // Preserve last-good entries during inconclusive DNS failures.
                        }
                    }

                    if (!isUnsafeAddress)
                    {
                        // Keep the advertised canonical endpoint. DNS above is only a
                        // safety check; it never merges a hostname with a literal IP.
                        safe[index] = (link, parsed);
                    }
                });

            // Preserve saved snapshot order while retaining distinct endpoint-auth nodes.
            var filtered = new List<string>();
            var seenProfiles = new HashSet<string>(StringComparer.Ordinal);
            foreach (var item in safe)
            {
                if (!item.HasValue) continue;
                var entry = item.Value;
                if (seenProfiles.Add(entry.Parsed.NodeIdentityKey))
                    filtered.Add(entry.Link);
            }

            // A last-good snapshot may still contain the old provider/hash-heavy remarks.
            // Rebuild fallback labels with the current naming format too, so verified.txt
            // does not revert to legacy names when a small run uses the safe snapshot.
            var occurrences = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            var renamed = new List<string>(filtered.Count);
            foreach (string link in filtered)
            {
                var parsed = ParseProxyLine(link);
                if (parsed is null) continue;
                string baseName = BuildFallbackNodeName(GetLinkRemark(link), parsed.Host, parsed.Port);
                occurrences.TryGetValue(baseName, out int occurrence);
                occurrence++;
                occurrences[baseName] = occurrence;
                string remark = ApplyDuplicateNameSuffix(baseName, occurrence);
                renamed.Add(BuildCleanLink(parsed, remark));
            }
            return renamed;
        }

        internal static string GetLinkRemark(string link)
        {
            int hash = link.IndexOf('#');
            if (hash < 0 || hash == link.Length - 1) return string.Empty;
            string fragment = link[(hash + 1)..];
            try { return Uri.UnescapeDataString(fragment); }
            catch { return fragment; }
        }

        internal static string BuildFallbackNodeName(string oldRemark, string host, string port)
        {
            string remark = oldRemark ?? string.Empty;
            try { remark = Uri.UnescapeDataString(remark); }
            catch { /* keep the original remark if it has malformed escapes */ }

            // Already-renamed snapshots can be normalized without consulting GeoIP again.
            int dash = remark.IndexOf(" - ", StringComparison.Ordinal);
            int closeParen = dash >= 0 ? remark.LastIndexOf(')', dash) : -1;
            int openParen = closeParen > 0 ? remark.LastIndexOf('(', closeParen) : -1;
            int pipe = dash >= 0 ? remark.IndexOf(" | ", dash + 3, StringComparison.Ordinal) : -1;
            if (openParen >= 0 && closeParen > openParen && dash > closeParen && pipe > dash)
            {
                string code = remark[(openParen + 1)..closeParen].Trim().ToUpperInvariant();
                string city = remark[(dash + 3)..pipe].Trim();
                if (code == "XX")
                    return BuildClientNodeName("XX", $"🌐 {city}, XX", host, port);
                if (Flags.TryGetValue(code, out var knownFlag))
                    return BuildClientNodeName(code, $"{knownFlag} {city}, {code}", host, port);
            }

            // Normalize snapshots already using the new "flag Country - City | endpoint"
            // format before the legacy-label fallback below. The code-bearing format above
            // remains supported so existing verified snapshots migrate cleanly.
            if (dash >= 0 && pipe > dash)
            {
                string head = remark[..dash].Trim();
                string city = remark[(dash + 3)..pipe].Trim();
                if (head.Equals("🌐 Unknown", StringComparison.Ordinal))
                    return BuildClientNodeName("XX", $"🌐 {city}", host, port);

                foreach (var pair in Flags)
                {
                    string prefix = pair.Value + " ";
                    if (!head.StartsWith(prefix, StringComparison.Ordinal)) continue;
                    string canonical = BuildClientNodeName(pair.Key, $"{pair.Value} Unknown", "placeholder", "1");
                    int canonicalDash = canonical.IndexOf(" - ", StringComparison.Ordinal);
                    string expectedHead = canonicalDash >= 0 ? canonical[..canonicalDash] : "";
                    if (head.Equals(expectedHead, StringComparison.OrdinalIgnoreCase))
                        return BuildClientNodeName(pair.Key, $"{pair.Value} {city}", host, port);
                }
            }

            string countryCode = "XX";
            string flag = "🌐";
            string location = "Unknown";
            if (remark.StartsWith("🌐 ", StringComparison.Ordinal))
            {
                location = remark["🌐 ".Length..];
            }
            else
            {
                foreach (var pair in Flags)
                {
                    string prefix = pair.Value + " ";
                    if (!remark.StartsWith(prefix, StringComparison.Ordinal)) continue;
                    countryCode = pair.Key;
                    flag = pair.Value;
                    location = remark[prefix.Length..];
                    break;
                }
            }

            int providerAt = location.IndexOf(" · ", StringComparison.Ordinal);
            if (providerAt >= 0) location = location[..providerAt].Trim();
            if (location.Length == 0) location = "Unknown";
            return BuildClientNodeName(countryCode, $"{flag} {location}", host, port);
        }

        // Current evidence gets a guaranteed lead over historical reputation.
        internal static int CalculateRankingScore(ParsedProxy p, string countryCode)
        {
            int score = 0;
            if (p.XrayVerified) score += 100;                  // full proxy roundtrip, this run
            if (p.TlsVerified) score += 35;                    // TLS handshake, this run
            if (p.EdgeVerified) score += 20;                   // independent edge TLS check, this run
            if (p.IranTested) score += 15;                     // delegated upstream signal
            if (p.TlsVerified) score += Math.Min(p.VerifiedStreak, 3);
            if (p.XrayVerified) score += Math.Min(p.XrayStreak, 3) * 2;
            score += Math.Min(Math.Max(p.Streak, 0), 5);       // small presence bonus only
            score += Math.Max(0, 8 - ProximityTier(countryCode)) / 2; // at most +4
            if (p.SourceCount >= 2) score += Math.Min(p.SourceCount, 5);
            return score;
        }

        internal static int GetEvidenceTier(FinalProxy p) => p.EvidenceTier;

        internal static string GetEvidenceLevel(FinalProxy p) => p.EvidenceTier switch
        {
            3 => "full-proxy-roundtrip",
            2 => "partial-connectivity",
            1 => "source-tested-only",
            _ when p.IsStable && p.SourceCount >= 2 => "stable-and-multi-source",
            _ when p.IsStable => "stable-across-runs",
            _ when p.SourceCount >= 2 && p.Streak >= 2 => "multi-source-and-persistent",
            _ when p.SourceCount >= 2 => "multi-source-corroborated",
            _ when IsTopProbeLimitedProtocol(p) && p.SourceCount > 0 => "probe-limited-source-candidate",
            _ => "no-positive-evidence"
        };

        internal static string GetTestStatus(bool tested, bool passed) =>
            passed ? "passed" : tested ? "failed" : "not-tested";

        internal static string GetVerificationStatus(FinalProxy p) => p.VerificationStatus;

        // The top feed has three explicit evidence lanes. Current full round trips
        // lead, partial TLS/edge checks remain competitive, and source-tested or
        // historically persistent nodes retain a reserved lane instead of being
        // starved by a large Xray pass pool.
        internal static string GetTransportCategory(FinalProxy proxy)
        {
            string proto = NormalizeProto(proxy.Proto);
            if (proto is "hysteria" or "hysteria2" or "tuic" or "juicity")
                return "quic";
            if (proto == "wireguard")
                return "udp";

            string network = (proxy.Network ?? "").Trim().ToLowerInvariant();
            return network switch
            {
                "" or "raw" or "tcp" => "tcp",
                "ws" or "websocket" => "ws",
                "grpc" => "grpc",
                "h2" => "h2",
                "http" => "http",
                "httpupgrade" => "httpupgrade",
                "xhttp" => "xhttp",
                "kcp" or "mkcp" => "kcp",
                "quic" => "quic",
                "udp" => "udp",
                "domainsocket" or "domain-socket" => "domainsocket",
                _ => "other"
            };
        }

        internal static string GetOuterSecurityCategory(FinalProxy proxy)
        {
            string proto = NormalizeProto(proxy.Proto);
            string security = (proxy.Security ?? "").Trim().ToLowerInvariant();

            if (proto == "wireguard") return "native";
            if (security == "reality" ||
                (proto != "wireguard" && !string.IsNullOrWhiteSpace(proxy.Pbk)))
                return "reality";
            if (security == "tls" ||
                proto is "trojan" or "https" or "hysteria" or "hysteria2" or "tuic" or
                    "juicity" or "anytls" or "naive")
                return "tls";
            if (security.Length == 0 || security is "none" or "false" or "0")
                return "none";
            return "other";
        }

        internal static string GetVlessEncryptionCategory(FinalProxy proxy)
        {
            if (NormalizeProto(proxy.Proto) != "vless") return "not-applicable";
            string encryption = (proxy.VlessEncryption ?? "").Trim();
            if (encryption.Length == 0)
                encryption = ParseProxyLine(proxy.Link)?.VlessEncryption ?? "none";
            if (encryption.Equals("none", StringComparison.OrdinalIgnoreCase))
                return "none";
            if (encryption.StartsWith("mlkem768x25519plus.", StringComparison.OrdinalIgnoreCase) &&
                IsSupportedVlessEncryptionForXray(encryption))
                return "mlkem768x25519plus";
            return "other";
        }

        internal static string GetConnectionProfileCategory(FinalProxy proxy) =>
            string.Join("-",
                NormalizeProto(proxy.Proto),
                GetTransportCategory(proxy),
                GetOuterSecurityCategory(proxy),
                GetVlessEncryptionCategory(proxy));

        internal static string GetVlessEncryptionAuthenticationCategory(FinalProxy proxy)
        {
            if (NormalizeProto(proxy.Proto) != "vless") return "not-applicable";
            string encryption = (proxy.VlessEncryption ?? "").Trim();
            if (encryption.Length == 0)
                encryption = ParseProxyLine(proxy.Link)?.VlessEncryption ?? "none";
            return TryGetVlessEncryptionAuthenticationKind(encryption, out string kind)
                ? kind : "other";
        }

        internal static int GetTopEvidenceLane(FinalProxy p) =>
            p.XrayVerified ? 0 :
            (p.TlsVerified || p.EdgeVerified) ? 1 : 2;

        internal static string GetTopEvidenceLaneName(FinalProxy p) =>
            GetTopEvidenceLane(p) switch
            {
                0 => "full-roundtrip",
                1 => "partial-connectivity",
                _ => "source-stability-or-probe-limited"
            };

        // These protocols use QUIC/UDP or a protocol-native tunnel and are outside
        // the current TCP/TLS and Xray probe coverage. They may enter the reserved
        // source/stability lane, but are never mislabeled as currently verified.
        internal static bool IsTopProbeLimitedProtocol(FinalProxy p)
        {
            string proto = NormalizeProto(p.Proto);
            return proto is "hysteria" or "hysteria2" or "tuic" or
                "juicity" or "wireguard" or "mieru";
        }

        internal static int CalculateTopSelectionScore(FinalProxy p)
        {
            int score = p.Score;
            if (p.IsStable) score += 20;
            score += Math.Min(Math.Max(p.Streak, 0), 5) * 2;
            score += Math.Min(Math.Max(p.SourceCount - 1, 0), 8) * 3;
            score += Math.Min(Math.Max(p.VerifiedStreak, 0), 3);
            score += Math.Min(Math.Max(p.XrayStreak, 0), 3) * 2;
            if (p.TlsTested && !p.TlsVerified) score -= 20;
            if (p.XrayTested && !p.XrayVerified) score -= 25;
            if (p.EdgeTested && !p.EdgeVerified) score -= 15;
            return score;
        }

        // HTTP CONNECT, HTTPS CONNECT and SOCKS remain protocol-feed-only. Their
        // tests/results must not leak into the shared Top or verification feeds.
        internal static bool IsSharedTopOrVerifiedFeedEligible(FinalProxy proxy) =>
            NormalizeProto(proxy.Proto) is not ("http" or "https" or "socks" or
                "socks4" or "socks4a" or "socks5");

        internal static List<FinalProxy> RankTopCandidates(IEnumerable<FinalProxy> proxies) =>
            proxies
                .Where(x => IsSharedTopOrVerifiedFeedEligible(x) &&
                    (x.XrayVerified || x.TlsVerified || x.EdgeVerified || x.IranTested ||
                     x.IsStable || x.SourceCount >= 2 ||
                     (IsTopProbeLimitedProtocol(x) && x.SourceCount > 0)))
                .OrderBy(GetTopEvidenceLane)
                .ThenByDescending(CalculateTopSelectionScore)
                .ThenByDescending(x => x.SourceCount)
                .ThenBy(x => x.Remark, StringComparer.OrdinalIgnoreCase)
                .ThenBy(x => x.Link, StringComparer.Ordinal)
                .ToList();

        internal static List<FinalProxy> RankTopIpv6Candidates(IEnumerable<FinalProxy> proxies) =>
            proxies
                .Where(x => IsSharedTopOrVerifiedFeedEligible(x) &&
                    (x.XrayVerified || x.TlsVerified || x.EdgeVerified || x.IranTested ||
                     x.IsStable || x.SourceCount >= 2 ||
                     (IsTopProbeLimitedProtocol(x) && x.SourceCount > 0)))
                .OrderBy(GetTopEvidenceLane)
                .ThenByDescending(CalculateTopSelectionScore)
                .ThenByDescending(x => x.SourceCount)
                .ThenBy(x => x.Remark, StringComparer.OrdinalIgnoreCase)
                .ThenBy(x => x.Link, StringComparer.Ordinal)
                .ToList();

        internal static string GetSourceDiversityGroup(string sourceUrl)
        {
            if (!Uri.TryCreate(sourceUrl, UriKind.Absolute, out var uri)) return "";
            var segments = uri.AbsolutePath.Trim('/').Split('/', StringSplitOptions.RemoveEmptyEntries);
            string host = uri.Host.ToLowerInvariant();
            if ((host is "raw.githubusercontent.com" or "github.com") && segments.Length >= 2)
                return $"github:{segments[0].ToLowerInvariant()}/{segments[1].Split('@')[0].ToLowerInvariant()}";
            if (host == "cdn.jsdelivr.net" && segments.Length >= 3 &&
                segments[0].Equals("gh", StringComparison.OrdinalIgnoreCase))
                return $"github:{segments[1].ToLowerInvariant()}/{segments[2].Split('@')[0].ToLowerInvariant()}";
            if (host == "gitlab.com" && segments.Length >= 2)
                return $"gitlab:{segments[0].ToLowerInvariant()}/{segments[1].Split('@')[0].ToLowerInvariant()}";
            return $"host:{host}";
        }

        internal static string GetProviderDiversityGroup(string location)
        {
            int separator = location.IndexOf(" · ", StringComparison.Ordinal);
            if (separator < 0 || separator + 3 >= location.Length) return "";
            return Regex.Replace(location[(separator + 3)..].Trim().ToLowerInvariant(), @"\s+", " ");
        }

        private static readonly HashSet<string> CommonCountrySecondLevelLabels = new(StringComparer.OrdinalIgnoreCase)
        {
            "ac", "co", "com", "edu", "firm", "gen", "gov", "gob", "govt",
            "id", "mil", "ne", "net", "nom", "or", "org", "web"
        };

        private static readonly Lazy<DomainParser?> PublicSuffixParser = new(() =>
        {
            try
            {
                var provider = new SimpleHttpRuleProvider();
                provider.BuildAsync().GetAwaiter().GetResult();
                return new DomainParser(provider);
            }
            catch { return null; }
        });

        internal static string GetHostnameDiversityGroup(string host)
        {
            string normalized = (host ?? "").Trim().Trim('[', ']').TrimEnd('.').ToLowerInvariant();
            if (normalized.Length == 0) return "";
            if (IPAddress.TryParse(normalized, out var ip)) return "ip:" + ip.ToString().ToLowerInvariant();
            try
            {
                var domain = PublicSuffixParser.Value?.Parse(normalized);
                if (!string.IsNullOrWhiteSpace(domain?.RegistrableDomain))
                    return domain.RegistrableDomain.ToLowerInvariant();
            }
            catch { }
            string[] labels = normalized.Split('.', StringSplitOptions.RemoveEmptyEntries);
            if (labels.Length <= 2) return string.Join(".", labels);
            string suffix2 = labels[^2] + "." + labels[^1];
            return labels[^1].Length == 2 && CommonCountrySecondLevelLabels.Contains(labels[^2])
                ? string.Join(".", labels[^3..]) : suffix2;
        }

        // Allow a modest increase in concentration only for the source dimension.
        // The effective cap remains bounded by the candidate-pool balance floor.
        private const int SourceDiversityMaxSharePercent = 8;

        private static int DiversityCap(
            IReadOnlyList<FinalProxy> ranked, Func<FinalProxy, string> groupSelector,
            int outputCount, int maximumSharePercent)
        {
            int groups = ranked.Select(groupSelector)
                .Where(g => !string.IsNullOrWhiteSpace(g))
                .Distinct(StringComparer.OrdinalIgnoreCase).Count();
            if (groups == 0) return outputCount;
            int shareCap = Math.Max(1, (int)Math.Ceiling(outputCount * maximumSharePercent / 100.0));
            int balancedCap = Math.Max(1, (int)Math.Ceiling(outputCount / (double)groups));
            return Math.Min(outputCount, Math.Max(shareCap, balancedCap));
        }

        // Source diversity may credit any repository/provider group that independently
        // corroborated this exact node. The node's original SourceGroup and Link remain
        // immutable first-winner provenance; this metadata affects only quota accounting.
        private static string[] GetSourceDiversityGroups(FinalProxy proxy)
        {
            string[] groups = proxy.SourceGroups
                .Where(group => !string.IsNullOrWhiteSpace(group))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();
            if (groups.Length > 0) return groups;
            return string.IsNullOrWhiteSpace(proxy.SourceGroup)
                ? Array.Empty<string>()
                : new[] { proxy.SourceGroup };
        }

        private static string GetSelectedSourceGroup(FinalProxy proxy) =>
            !string.IsNullOrWhiteSpace(proxy.SelectionSourceGroup)
                ? proxy.SelectionSourceGroup
                : proxy.SourceGroup;

        private static int SourceDiversityCap(
            IReadOnlyList<FinalProxy> ranked, int outputCount, int maximumSharePercent)
        {
            int groups = ranked.SelectMany(GetSourceDiversityGroups)
                .Distinct(StringComparer.OrdinalIgnoreCase).Count();
            if (groups == 0) return outputCount;
            int shareCap = Math.Max(1, (int)Math.Ceiling(outputCount * maximumSharePercent / 100.0));
            int balancedCap = Math.Max(1, (int)Math.Ceiling(outputCount / (double)groups));
            return Math.Min(outputCount, Math.Max(shareCap, balancedCap));
        }

        private static bool TryChooseAvailableSourceGroup(
            FinalProxy candidate, Dictionary<string, int> counts, int cap, out string selectedGroup)
        {
            string[] groups = GetSourceDiversityGroups(candidate);
            if (groups.Length == 0)
            {
                selectedGroup = "";
                return true;
            }

            string? available = groups
                .Where(group => !counts.TryGetValue(group, out int count) || count < cap)
                .OrderBy(group => counts.TryGetValue(group, out int count) ? count : 0)
                .ThenBy(group => string.Equals(group, candidate.SourceGroup, StringComparison.OrdinalIgnoreCase) ? 0 : 1)
                .ThenBy(group => group, StringComparer.OrdinalIgnoreCase)
                .FirstOrDefault();
            selectedGroup = available ?? "";
            return available is not null;
        }

        internal sealed class TopSelectionDiagnostics
        {
            public int CandidateCount { get; set; }
            public int RequestedCount { get; set; }
            public int SourceGroupCount { get; set; }
            public int SelectedSourceGroupCount { get; set; }
            public int MaxSelectedFromOneSourceGroup { get; set; }
            public int Ipv6Target { get; set; }
            public int SourceCap { get; set; }
            public int ProviderCap { get; set; }
            public int HostnameCap { get; set; }
            public int TransportCap { get; set; }
            public int ProtocolCap { get; set; }
            public int Ipv6CandidateCount { get; set; }
            public int Ipv6Selected { get; set; }
            public int Ipv6EligibleUnselectedCandidates { get; set; }
            public int EligibleUnselectedCandidates { get; set; }
            public int Ipv6CapBlockedCandidates { get; set; }
            public int Ipv6SourceCapBlockedCandidates { get; set; }
            public int Ipv6ProviderCapBlockedCandidates { get; set; }
            public int Ipv6HostnameCapBlockedCandidates { get; set; }
            public int Ipv6TransportCapBlockedCandidates { get; set; }
            public int Ipv6ProtocolCapBlockedCandidates { get; set; }
            public int[] LaneTargets { get; set; } = new int[3];
            public int[] LaneCandidateCounts { get; set; } = new int[3];
            public int[] LaneSelected { get; set; } = new int[3];
            public int[] LaneCapBlockedCandidates { get; set; } = new int[3];
            public int[] LaneEligibleUnselectedCandidates { get; set; } = new int[3];
            public int[] LaneSourceCapBlockedCandidates { get; set; } = new int[3];
            public int[] LaneProviderCapBlockedCandidates { get; set; } = new int[3];
            public int[] LaneHostnameCapBlockedCandidates { get; set; } = new int[3];
            public int[] LaneTransportCapBlockedCandidates { get; set; } = new int[3];
            public int[] LaneProtocolCapBlockedCandidates { get; set; } = new int[3];
            // Counts are overlapping: a candidate may exceed several dimensions at once.
            public int SourceCapBlockedCandidates { get; set; }
            public int ProviderCapBlockedCandidates { get; set; }
            public int HostnameCapBlockedCandidates { get; set; }
            public int TransportCapBlockedCandidates { get; set; }
            public int ProtocolCapBlockedCandidates { get; set; }
        }

        private static string FormatTopSelectionDiagnostics(
            string feedName, TopSelectionDiagnostics diagnostics)
            => $"{feedName} diversity diagnostics: candidates={diagnostics.CandidateCount}, " +
               $"requested={diagnostics.RequestedCount}, selected={diagnostics.LaneSelected.Sum()}, " +
               $"blocked-by-any-cap={diagnostics.LaneCapBlockedCandidates.Sum()}, " +
               $"cap-eligible-unselected={diagnostics.EligibleUnselectedCandidates} " +
               $"(full={diagnostics.LaneEligibleUnselectedCandidates[0]}, " +
               $"partial={diagnostics.LaneEligibleUnselectedCandidates[1]}, " +
               $"source/stability={diagnostics.LaneEligibleUnselectedCandidates[2]}); " +
               $"source-groups={diagnostics.SourceGroupCount} (selected={diagnostics.SelectedSourceGroupCount}, " +
               $"max-selected={diagnostics.MaxSelectedFromOneSourceGroup}); " +
               $"caps source={diagnostics.SourceCap}, provider={diagnostics.ProviderCap}, " +
               $"hostname={diagnostics.HostnameCap}, transport={diagnostics.TransportCap}, protocol={diagnostics.ProtocolCap}; " +
               $"cap-blocked source={diagnostics.SourceCapBlockedCandidates}, " +
               $"provider={diagnostics.ProviderCapBlockedCandidates}, hostname={diagnostics.HostnameCapBlockedCandidates}, " +
               $"transport={diagnostics.TransportCapBlockedCandidates}, protocol={diagnostics.ProtocolCapBlockedCandidates}; " +
               $"IPv6-capable={diagnostics.Ipv6Selected}/{diagnostics.Ipv6Target}, " +
               $"IPv6-capable cap-blocked={diagnostics.Ipv6CapBlockedCandidates} " +
               $"(source={diagnostics.Ipv6SourceCapBlockedCandidates}, provider={diagnostics.Ipv6ProviderCapBlockedCandidates}, " +
               $"hostname={diagnostics.Ipv6HostnameCapBlockedCandidates}, transport={diagnostics.Ipv6TransportCapBlockedCandidates}, " +
               $"protocol={diagnostics.Ipv6ProtocolCapBlockedCandidates}), " +
               $"IPv6-capable eligible but unselected={diagnostics.Ipv6EligibleUnselectedCandidates}; " +
               "per-dimension blocked counts overlap.";

        // Explain diversity pressure after selection without changing shortlist ordering,
        // lane quotas, IPv6 reservation, or cap behavior. Counts are candidates that are
        // absent from the final shortlist and would exceed a cap given the final selection.
        internal static TopSelectionDiagnostics AnalyzeTopSelection(
            IEnumerable<FinalProxy> rankedCandidates,
            IReadOnlyList<FinalProxy> selected,
            ISet<string> ipv6Links,
            int maxCount = 1000,
            int ipv6SharePercent = 20,
            int sourceMaxSharePercent = 5)
        {
            var diagnostics = new TopSelectionDiagnostics();
            if (maxCount <= 0 || ipv6SharePercent is < 0 or > 100 || sourceMaxSharePercent is < 1 or > 100)
                return diagnostics;

            var ranked = rankedCandidates
                .Where(x => !string.IsNullOrWhiteSpace(x.Link))
                .GroupBy(GetCanonicalNodeIdentityKey, StringComparer.Ordinal)
                .Select(group => group.OrderBy(x => x.SourceOrder).First())
                .ToList();
            int outputCount = Math.Min(maxCount, ranked.Count);
            diagnostics.CandidateCount = ranked.Count;
            diagnostics.SourceGroupCount = ranked.SelectMany(GetSourceDiversityGroups)
                .Distinct(StringComparer.OrdinalIgnoreCase).Count();
            var selectedSourceCounts = selected.Select(GetSelectedSourceGroup)
                .Where(x => !string.IsNullOrWhiteSpace(x))
                .GroupBy(x => x, StringComparer.OrdinalIgnoreCase)
                .Select(group => group.Count()).ToList();
            diagnostics.SelectedSourceGroupCount = selectedSourceCounts.Count;
            diagnostics.MaxSelectedFromOneSourceGroup = selectedSourceCounts.DefaultIfEmpty(0).Max();
            diagnostics.RequestedCount = outputCount;
            diagnostics.Ipv6Target = (int)Math.Ceiling(outputCount * ipv6SharePercent / 100.0);
            diagnostics.Ipv6CandidateCount = ranked.Count(x => ipv6Links.Contains(x.Link));
            diagnostics.Ipv6Selected = selected.Count(x => ipv6Links.Contains(x.Link));

            int fullTarget = (int)Math.Round(outputCount * 0.55, MidpointRounding.AwayFromZero);
            int partialTarget = (int)Math.Round(outputCount * 0.30, MidpointRounding.AwayFromZero);
            diagnostics.LaneTargets = new[] { fullTarget, partialTarget, outputCount - fullTarget - partialTarget };
            diagnostics.LaneCandidateCounts = Enumerable.Range(0, 3)
                .Select(lane => ranked.Count(x => GetTopEvidenceLane(x) == lane))
                .ToArray();
            diagnostics.LaneSelected = Enumerable.Range(0, 3)
                .Select(lane => selected.Count(x => GetTopEvidenceLane(x) == lane))
                .ToArray();

            int sourceCap = SourceDiversityCap(ranked, outputCount, sourceMaxSharePercent);
            int providerCap = DiversityCap(ranked, x => x.ProviderGroup, outputCount, 8);
            int hostnameCap = DiversityCap(ranked, x => x.HostGroup, outputCount, 2);
            int transportCap = DiversityCap(ranked, x => x.TransportGroup, outputCount, 30);
            int protocolCap = DiversityCap(ranked, x => NormalizeProto(x.Proto), outputCount, 60);
            diagnostics.SourceCap = sourceCap;
            diagnostics.ProviderCap = providerCap;
            diagnostics.HostnameCap = hostnameCap;
            diagnostics.TransportCap = transportCap;
            diagnostics.ProtocolCap = protocolCap;

            static Dictionary<string, int> Counts(
                IReadOnlyList<FinalProxy> rows, Func<FinalProxy, string> keySelector)
            {
                var counts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
                foreach (var row in rows)
                {
                    string key = keySelector(row);
                    if (string.IsNullOrWhiteSpace(key)) continue;
                    counts.TryGetValue(key, out int count);
                    counts[key] = count + 1;
                }
                return counts;
            }

            var selectedKeys = selected.Select(GetCanonicalNodeIdentityKey).ToHashSet(StringComparer.Ordinal);
            var sourceCounts = Counts(selected, GetSelectedSourceGroup);
            var providerCounts = Counts(selected, x => x.ProviderGroup);
            var hostnameCounts = Counts(selected, x => x.HostGroup);
            var transportCounts = Counts(selected, x => x.TransportGroup);
            var protocolCounts = Counts(selected, x => NormalizeProto(x.Proto));

            static bool OverCap(Dictionary<string, int> counts, string key, int cap) =>
                !string.IsNullOrWhiteSpace(key) && counts.TryGetValue(key, out int count) && count >= cap;

            foreach (var candidate in ranked)
            {
                if (selectedKeys.Contains(GetCanonicalNodeIdentityKey(candidate))) continue;
                int lane = GetTopEvidenceLane(candidate);
                bool ipv6Candidate = ipv6Links.Contains(candidate.Link);
                string[] candidateSourceGroups = GetSourceDiversityGroups(candidate);
                bool sourceBlocked = candidateSourceGroups.Length > 0 &&
                    candidateSourceGroups.All(group => OverCap(sourceCounts, group, sourceCap));
                bool providerBlocked = OverCap(providerCounts, candidate.ProviderGroup, providerCap);
                bool hostnameBlocked = OverCap(hostnameCounts, candidate.HostGroup, hostnameCap);
                bool transportBlocked = OverCap(transportCounts, candidate.TransportGroup, transportCap);
                bool protocolBlocked = OverCap(protocolCounts, NormalizeProto(candidate.Proto), protocolCap);
                bool anyCapBlocked = sourceBlocked || providerBlocked || hostnameBlocked ||
                    transportBlocked || protocolBlocked;
                if (ipv6Candidate)
                {
                    if (sourceBlocked) diagnostics.Ipv6SourceCapBlockedCandidates++;
                    if (providerBlocked) diagnostics.Ipv6ProviderCapBlockedCandidates++;
                    if (hostnameBlocked) diagnostics.Ipv6HostnameCapBlockedCandidates++;
                    if (transportBlocked) diagnostics.Ipv6TransportCapBlockedCandidates++;
                    if (protocolBlocked) diagnostics.Ipv6ProtocolCapBlockedCandidates++;
                    if (anyCapBlocked) diagnostics.Ipv6CapBlockedCandidates++;
                    else diagnostics.Ipv6EligibleUnselectedCandidates++;
                }
                if (sourceBlocked)
                {
                    diagnostics.SourceCapBlockedCandidates++;
                    diagnostics.LaneSourceCapBlockedCandidates[lane]++;
                }
                if (providerBlocked)
                {
                    diagnostics.ProviderCapBlockedCandidates++;
                    diagnostics.LaneProviderCapBlockedCandidates[lane]++;
                }
                if (hostnameBlocked)
                {
                    diagnostics.HostnameCapBlockedCandidates++;
                    diagnostics.LaneHostnameCapBlockedCandidates[lane]++;
                }
                if (transportBlocked)
                {
                    diagnostics.TransportCapBlockedCandidates++;
                    diagnostics.LaneTransportCapBlockedCandidates[lane]++;
                }
                if (protocolBlocked)
                {
                    diagnostics.ProtocolCapBlockedCandidates++;
                    diagnostics.LaneProtocolCapBlockedCandidates[lane]++;
                }
                if (anyCapBlocked)
                {
                    diagnostics.LaneCapBlockedCandidates[lane]++;
                }
                else
                {
                    // These candidates fit every final diversity cap but were not
                    // selected because evidence-lane quotas or total capacity were
                    // exhausted. Keep them distinct from actually cap-blocked nodes.
                    diagnostics.EligibleUnselectedCandidates++;
                    diagnostics.LaneEligibleUnselectedCandidates[lane]++;
                }
            }
            return diagnostics;
        }

        internal static List<FinalProxy> DeduplicateFinalProxies(IEnumerable<FinalProxy> proxies)
        {
            var seen = new HashSet<string>(StringComparer.Ordinal);
            var result = new List<FinalProxy>();
            foreach (var proxy in proxies.OrderBy(x => x.SourceOrder))
            {
                if (string.IsNullOrWhiteSpace(proxy.Link)) continue;
                // Preserve enumeration order. The first entry already reflects workflow
                // source priority; evidence scores and protocol/auth fields never replace it.
                if (seen.Add(GetCanonicalNodeIdentityKey(proxy))) result.Add(proxy);
            }

            return result;
        }

        // Deduplicate first, then apply verification. A later source cannot replace an
        // earlier source-list winner merely because it happens to carry stronger evidence.
        internal static List<FinalProxy> SelectCurrentVerifiedProfiles(IEnumerable<FinalProxy> candidates)
            => SelectBestEndpointProfiles(candidates).Where(x => x.XrayVerified).ToList();

        internal static List<FinalProxy> SelectBestEndpointProfiles(IEnumerable<FinalProxy> candidates)
        {
            var seen = new HashSet<string>(StringComparer.Ordinal);
            var selected = new List<FinalProxy>();
            foreach (var candidate in candidates.OrderBy(x => x.SourceOrder))
            {
                if (string.IsNullOrWhiteSpace(candidate.Link)) continue;
                if (seen.Add(GetCanonicalNodeIdentityKey(candidate))) selected.Add(candidate);
            }
            return selected;
        }

        // Secondary URI categories are projections of the master catalogue, not
        // independent re-selections from the credential-complete candidate pool.
        // This preserves exact link membership while keeping category semantics
        // attached to the selected catalogue representative.
        internal static List<FinalProxy> SelectCatalogueProfilesForCategory(
            IEnumerable<FinalProxy> catalogueProfiles,
            Func<FinalProxy, bool> predicate)
            // Every ordinary category inherits configured source priority. Top and
            // verification feeds apply their own ranking after this catalogue projection.
            => catalogueProfiles.OrderBy(x => x.SourceOrder).Where(predicate).ToList();

        internal static string GetCanonicalEndpointKey(FinalProxy proxy)
        {
            var parsed = ParseProxyLine(proxy.Link);
            return parsed?.EndpointPortKey ??
                BuildEndpointPortKey(proxy.Host, proxy.Port, proxy.Link, proxy.Proto);
        }

        internal static string GetCanonicalNodeIdentityKey(FinalProxy proxy)
            => BuildNodeIdentityKey(
                proxy.Host, proxy.Port, proxy.Link, proxy.Proto,
                proxy.Credential, proxy.PresharedKey, proxy.Pbk, proxy.Sid,
                proxy.VlessEncryption, proxy.Aid, proxy.ObfsPassword);

        internal static int GetVerifiedSnapshotReplacementFloor(int previousVerifiedCount) =>
            previousVerifiedCount <= 0
                ? 1
                : Math.Max(25, (int)Math.Ceiling(previousVerifiedCount * 0.20));

        internal static bool ShouldReplaceVerifiedSnapshot(int currentVerifiedCount, int previousVerifiedCount) =>
            currentVerifiedCount >= GetVerifiedSnapshotReplacementFloor(previousVerifiedCount);

        internal static List<FinalProxy> SelectTopWithIpv6Diversity(
            IReadOnlyList<FinalProxy> rankedCandidates,
            ISet<string> ipv6Links,
            int maxCount = 1000,
            int ipv6SharePercent = 20,
            int sourceMaxSharePercent = 5)
        {
            if (maxCount <= 0 || rankedCandidates.Count == 0) return new List<FinalProxy>();
            if (ipv6SharePercent is < 0 or > 100)
                throw new ArgumentOutOfRangeException(nameof(ipv6SharePercent));
            if (sourceMaxSharePercent is < 1 or > 100)
                throw new ArgumentOutOfRangeException(nameof(sourceMaxSharePercent));

            var ranked = rankedCandidates
                .Where(x => !string.IsNullOrWhiteSpace(x.Link))
                .GroupBy(GetCanonicalNodeIdentityKey, StringComparer.Ordinal)
                .Select(group => group.OrderBy(x => x.SourceOrder).First())
                .OrderBy(GetTopEvidenceLane)
                .ThenByDescending(CalculateTopSelectionScore)
                .ThenByDescending(x => x.SourceCount)
                .ThenBy(x => x.Remark, StringComparer.OrdinalIgnoreCase)
                .ThenBy(x => x.Link, StringComparer.Ordinal)
                .ToList();

            int outputCount = Math.Min(maxCount, ranked.Count);
            if (outputCount == 0) return new List<FinalProxy>();
            int ipv6Target = (int)Math.Ceiling(outputCount * ipv6SharePercent / 100.0);
            int sourceCap = SourceDiversityCap(ranked, outputCount, sourceMaxSharePercent);
            int providerCap = DiversityCap(ranked, x => x.ProviderGroup, outputCount, 8);
            int hostnameCap = DiversityCap(ranked, x => x.HostGroup, outputCount, 2);
            int transportCap = DiversityCap(ranked, x => x.TransportGroup, outputCount, 30);
            int protocolCap = DiversityCap(ranked, x => NormalizeProto(x.Proto), outputCount, 60);

            var selected = new List<FinalProxy>(outputCount);
            var nodes = new HashSet<string>(StringComparer.Ordinal);
            var sourceCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            var providerCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            var hostnameCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            var transportCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            var protocolCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

            static bool WithinCap(Dictionary<string, int> counts, string group, int cap) =>
                string.IsNullOrWhiteSpace(group) ||
                !counts.TryGetValue(group, out int count) || count < cap;

            bool TryAdd(FinalProxy candidate, int providerLimit, int transportLimit)
            {
                string nodeIdentity = GetCanonicalNodeIdentityKey(candidate);
                if (selected.Count >= outputCount || nodes.Contains(nodeIdentity)) return false;
                string hostname = candidate.HostGroup;
                string protocol = NormalizeProto(candidate.Proto);
                if (!TryChooseAvailableSourceGroup(candidate, sourceCounts, sourceCap,
                        out string selectedSourceGroup) ||
                    !WithinCap(providerCounts, candidate.ProviderGroup, providerLimit) ||
                    !WithinCap(hostnameCounts, candidate.HostGroup, hostnameCap) ||
                    !WithinCap(transportCounts, candidate.TransportGroup, transportLimit) ||
                    !WithinCap(protocolCounts, protocol, protocolCap))
                    return false;

                nodes.Add(nodeIdentity);
                selected.Add(candidate.CloneForTopSelection(selectedSourceGroup));
                static void Bump(Dictionary<string, int> counts, string group)
                {
                    if (string.IsNullOrWhiteSpace(group)) return;
                    counts.TryGetValue(group, out int count);
                    counts[group] = count + 1;
                }
                Bump(sourceCounts, selectedSourceGroup);
                Bump(providerCounts, candidate.ProviderGroup);
                Bump(hostnameCounts, hostname);
                Bump(transportCounts, candidate.TransportGroup);
                Bump(protocolCounts, protocol);
                return true;
            }

            int Add(IEnumerable<FinalProxy> candidates, int limit)
            {
                int added = 0;
                foreach (var candidate in candidates)
                {
                    if (selected.Count >= outputCount || added >= limit) break;
                    if (TryAdd(candidate, providerCap, transportCap)) added++;
                }
                return added;
            }

            int AddWithRelaxedProviderTransport(
                IEnumerable<FinalProxy> candidates, int providerLimit, int transportLimit)
            {
                int added = 0;
                foreach (var candidate in candidates)
                {
                    if (selected.Count >= outputCount) break;
                    if (TryAdd(candidate, providerLimit, transportLimit)) added++;
                }
                return added;
            }

            var lanes = new[]
            {
                ranked.Where(x => GetTopEvidenceLane(x) == 0).ToList(),
                ranked.Where(x => GetTopEvidenceLane(x) == 1).ToList(),
                ranked.Where(x => GetTopEvidenceLane(x) == 2).ToList()
            };
            int fullTarget = (int)Math.Round(outputCount * 0.55, MidpointRounding.AwayFromZero);
            int partialTarget = (int)Math.Round(outputCount * 0.30, MidpointRounding.AwayFromZero);
            int sourceTarget = outputCount - fullTarget - partialTarget;
            int[] targets = { fullTarget, partialTarget, sourceTarget };

            int remainingIpv6 = ipv6Target;
            int nativeTarget = Math.Min(sourceTarget, (int)Math.Ceiling(outputCount * 0.10));

            // Process the evidence lanes in priority order before allowing a lower lane
            // to consume any shared diversity capacity. IPv6 and native-protocol
            // preferences are applied only inside their own lane, not as global pre-passes.
            for (int lane = 0; lane < lanes.Length && selected.Count < outputCount; lane++)
            {
                int already = selected.Count(x => GetTopEvidenceLane(x) == lane);
                int remaining = Math.Max(0, targets[lane] - already);
                if (remaining <= 0) continue;

                // QUIC/native-tunnel candidates belong to the source/stability lane.
                // Reserve their share there so they cannot pre-empt full Xray or
                // partial-connectivity candidates that have stronger current evidence.
                if (lane == 2)
                {
                    int nativeAlready = selected.Count(x =>
                        GetTopEvidenceLane(x) == 2 && IsTopProbeLimitedProtocol(x));
                    int nativeRemaining = Math.Max(0, nativeTarget - nativeAlready);
                    if (nativeRemaining > 0)
                    {
                        int nativeAdded = Add(lanes[lane].Where(IsTopProbeLimitedProtocol),
                            Math.Min(nativeRemaining, remaining));
                        remaining -= nativeAdded;
                    }
                }

                // Fill the global IPv6 target within the current evidence lane. Recount
                // after the native reservation because a native candidate may also be IPv6.
                remainingIpv6 = Math.Max(0,
                    ipv6Target - selected.Count(x => ipv6Links.Contains(x.Link)));
                if (remainingIpv6 > 0 && remaining > 0)
                {
                    int ipv6Added = Add(lanes[lane].Where(x => ipv6Links.Contains(x.Link)),
                        Math.Min(remainingIpv6, remaining));
                    remaining -= ipv6Added;
                    remainingIpv6 -= ipv6Added;
                }

                if (remaining > 0) Add(lanes[lane], remaining);
            }

            // Revisit unused capacity lane by lane. Within each lane, prefer remaining
            // IPv6 candidates while the global target is short, then consider that same
            // lane's other candidates. This preserves evidence priority across lanes.
            for (int lane = 0; lane < lanes.Length && selected.Count < outputCount; lane++)
            {
                int selectedIpv6 = selected.Count(x => ipv6Links.Contains(x.Link));
                int ipv6Deficit = Math.Max(0, ipv6Target - selectedIpv6);
                if (ipv6Deficit > 0)
                {
                    Add(lanes[lane].Where(x => ipv6Links.Contains(x.Link)),
                        Math.Min(ipv6Deficit, outputCount - selected.Count));
                }

                if (selected.Count < outputCount)
                    Add(lanes[lane], outputCount - selected.Count);
            }

            // The high-confidence caller passes only profiles that completed a full
            // current-run Xray round-trip. After the strict diversity pass, make a
            // second evidence-preserving pass that progressively relaxes only provider
            // and transport quotas. Source, hostname and protocol caps remain intact;
            // endpoint-auth identity and earlier ranked winners are never replaced.
            if (selected.Count < outputCount && ranked.All(x => x.XrayVerified))
            {
                int strictCount = selected.Count;
                int relaxedProviderCap = providerCap;
                int relaxedTransportCap = transportCap;
                while (selected.Count < outputCount &&
                       (relaxedProviderCap < outputCount || relaxedTransportCap < outputCount))
                {
                    relaxedProviderCap = Math.Min(outputCount,
                        Math.Max(relaxedProviderCap + 1, relaxedProviderCap * 2));
                    relaxedTransportCap = Math.Min(outputCount,
                        Math.Max(relaxedTransportCap + 1, relaxedTransportCap * 2));
                    int before = selected.Count;
                    AddWithRelaxedProviderTransport(ranked, relaxedProviderCap, relaxedTransportCap);
                    if (selected.Count == before &&
                        relaxedProviderCap == outputCount && relaxedTransportCap == outputCount)
                        break;
                }

                int relaxedAdded = selected.Count - strictCount;
                if (relaxedAdded > 0)
                    LogInfo($"Top Xray-only diversity backfill: added {relaxedAdded} current-run full-roundtrip profiles " +
                            $"after strict caps (provider cap {providerCap}→{relaxedProviderCap}; " +
                            $"transport cap {transportCap}→{relaxedTransportCap}); source, hostname and protocol caps retained.");
            }

            return selected
                .OrderBy(GetTopEvidenceLane)
                .ThenByDescending(CalculateTopSelectionScore)
                .ThenByDescending(x => x.SourceCount)
                .ThenBy(x => x.Remark, StringComparer.OrdinalIgnoreCase)
                .ThenBy(x => x.Link, StringComparer.Ordinal)
                .ToList();
        }

        // IPv6-only precision selector. The candidate pool is prefiltered by resolved
        // IPv6 address family; this selector then enforces profile, evidence and diversity
        // rules without falling back to IPv4-only entries.
        internal static List<FinalProxy> SelectTopIpv6Profiles(
            IReadOnlyList<FinalProxy> rankedCandidates,
            ISet<string> ipv6Links,
            int maxCount = 1000)
        {
            if (maxCount <= 0 || rankedCandidates.Count == 0)
                return new List<FinalProxy>();

            var ranked = rankedCandidates
                .Where(x => !string.IsNullOrWhiteSpace(x.Link) && ipv6Links.Contains(x.Link))
                .GroupBy(GetCanonicalNodeIdentityKey, StringComparer.Ordinal)
                .Select(group => group.OrderBy(x => x.SourceOrder).First())
                .OrderBy(GetTopEvidenceLane)
                .ThenByDescending(CalculateTopSelectionScore)
                .ThenByDescending(x => x.SourceCount)
                .ThenBy(x => x.Remark, StringComparer.OrdinalIgnoreCase)
                .ThenBy(x => x.Link, StringComparer.Ordinal)
                .ToList();

            int outputCount = Math.Min(maxCount, ranked.Count);
            if (outputCount == 0) return new List<FinalProxy>();

            // Hard caps apply to every pass. When the candidate pool cannot provide
            // 1,000 distinct, diverse profiles, publish fewer instead of duplicating.
            int sourceCap = SourceDiversityCap(ranked, outputCount, SourceDiversityMaxSharePercent);
            int providerCap = DiversityCap(ranked, x => x.ProviderGroup, outputCount, 8);
            int hostnameCap = DiversityCap(ranked, x => x.HostGroup, outputCount, 2);
            int transportCap = DiversityCap(ranked, x => x.TransportGroup, outputCount, 30);
            int protocolCap = DiversityCap(ranked, x => NormalizeProto(x.Proto), outputCount, 60);

            var selected = new List<FinalProxy>(outputCount);
            var selectedProfiles = new HashSet<string>(StringComparer.Ordinal);
            var sourceCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            var providerCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            var hostnameCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            var transportCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            var protocolCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

            static bool WithinCap(Dictionary<string, int> counts, string group, int cap) =>
                string.IsNullOrWhiteSpace(group) ||
                !counts.TryGetValue(group, out int count) || count < cap;

            bool TryAdd(FinalProxy candidate)
            {
                if (selected.Count >= outputCount) return false;
                string profile = GetCanonicalNodeIdentityKey(candidate);
                if (selectedProfiles.Contains(profile)) return false;

                string protocol = NormalizeProto(candidate.Proto);
                if (!TryChooseAvailableSourceGroup(candidate, sourceCounts, sourceCap,
                        out string selectedSourceGroup) ||
                    !WithinCap(providerCounts, candidate.ProviderGroup, providerCap) ||
                    !WithinCap(hostnameCounts, candidate.HostGroup, hostnameCap) ||
                    !WithinCap(transportCounts, candidate.TransportGroup, transportCap) ||
                    !WithinCap(protocolCounts, protocol, protocolCap))
                    return false;

                selectedProfiles.Add(profile);
                selected.Add(candidate.CloneForTopSelection(selectedSourceGroup));

                static void Bump(Dictionary<string, int> counts, string group)
                {
                    if (string.IsNullOrWhiteSpace(group)) return;
                    counts.TryGetValue(group, out int current);
                    counts[group] = current + 1;
                }
                Bump(sourceCounts, selectedSourceGroup);
                Bump(providerCounts, candidate.ProviderGroup);
                Bump(hostnameCounts, candidate.HostGroup);
                Bump(transportCounts, candidate.TransportGroup);
                Bump(protocolCounts, protocol);
                return true;
            }

            int AddCandidates(IEnumerable<FinalProxy> candidates, int limit)
            {
                int added = 0;
                foreach (var candidate in candidates)
                {
                    if (selected.Count >= outputCount || added >= limit) break;
                    if (TryAdd(candidate)) added++;
                }
                return added;
            }

            var lanes = new[]
            {
                ranked.Where(x => GetTopEvidenceLane(x) == 0).ToList(),
                ranked.Where(x => GetTopEvidenceLane(x) == 1).ToList(),
                ranked.Where(x => GetTopEvidenceLane(x) == 2).ToList()
            };

            // 55% full round-trip / 30% partial connectivity / 15% source-stability.
            // Reallocate an underfilled lane only after the other lanes have had a chance.
            int fullTarget = (int)Math.Round(outputCount * 0.55, MidpointRounding.AwayFromZero);
            int partialTarget = (int)Math.Round(outputCount * 0.30, MidpointRounding.AwayFromZero);
            int sourceTarget = outputCount - fullTarget - partialTarget;

            // Reserve up to 10% of the source lane for QUIC and native-tunnel protocols
            // that the current TCP/TLS/Xray adapters cannot test.
            int nativeTarget = Math.Min(sourceTarget,
                (int)Math.Ceiling(outputCount * 0.10));
            AddCandidates(lanes[2].Where(IsTopProbeLimitedProtocol), nativeTarget);

            int[] laneTargets = { fullTarget, partialTarget, sourceTarget };
            for (int lane = 0; lane < lanes.Length && selected.Count < outputCount; lane++)
            {
                int alreadySelected = selected.Count(x => GetTopEvidenceLane(x) == lane);
                int remaining = Math.Max(0, laneTargets[lane] - alreadySelected);
                if (remaining > 0)
                    AddCandidates(lanes[lane], remaining);
            }

            // Reallocate any unused lane capacity in evidence order while maintaining
            // all source/provider/hostname/transport/protocol limits.
            if (selected.Count < outputCount)
                AddCandidates(ranked, outputCount - selected.Count);

            return selected
                .OrderBy(GetTopEvidenceLane)
                .ThenByDescending(CalculateTopSelectionScore)
                .ThenByDescending(x => x.SourceCount)
                .ThenBy(x => x.Remark, StringComparer.OrdinalIgnoreCase)
                .ThenBy(x => x.Link, StringComparer.Ordinal)
                .ToList();
        }

        internal static async Task WriteVerifiedLatencyReportAsync(
            string path, IReadOnlyList<FinalProxy> verified)
        {
            var report = new StringBuilder("config_sha256,xray_rtt_ms\n");
            foreach (var proxy in verified)
            {
                if (!proxy.XrayVerified || proxy.XrayRoundTripMs <= 0)
                    throw new InvalidOperationException(
                        "A current-run Xray-verified profile is missing its measured round-trip latency.");

                string digest = Convert.ToHexString(
                    SHA256.HashData(Encoding.UTF8.GetBytes(proxy.Link))).ToLowerInvariant();
                report.Append(digest).Append(',')
                    .Append(proxy.XrayRoundTripMs.ToString(CultureInfo.InvariantCulture))
                    .Append('\n');
            }

            await File.WriteAllTextAsync(path, report.ToString(), new UTF8Encoding(false));
        }

        private static string EscapeRankingCsv(string? value) =>
            "\"" + (value ?? "").Replace("\"", "\"\"") + "\"";

        internal static async Task WriteVerificationReportAsync(
            string path, IReadOnlyList<FinalProxy> rankedCandidates,
            IReadOnlyList<FinalProxy> top, IReadOnlyList<FinalProxy> topIpv6)
        {
            var topLinks = top.Select(x => x.Link).ToHashSet(StringComparer.Ordinal);
            var topIpv6Links = topIpv6.Select(x => x.Link).ToHashSet(StringComparer.Ordinal);
            const string header = "diagnostic_rank,node_id,host,port,protocol,transport,outer_security,vless_encryption,vless_encryption_authentication,evidence_tier,evidence_level,selection_lane,top_selection_score,probe_limited_protocol,stable,verification_status,score,tls_status,xray_status,xray_round_trip_ms,edge_status,source_tested,source_count,source_group,provider_group,hostname_group,transport_group,presence_streak,tls_success_streak,xray_success_streak,in_top_txt,in_top_ipv6_txt";

            // The report grows with every collected node. Stream it directly through
            // gzip instead of keeping a 70–100+ MiB StringBuilder and plain CSV blob
            // in memory or committing an oversized uncompressed file to the repo.
            await using (var file = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None))
            await using (var gzip = new GZipStream(file, CompressionLevel.Optimal))
            await using (var writer = new StreamWriter(gzip, new UTF8Encoding(false)))
            {
                await writer.WriteLineAsync(header);
                for (int i = 0; i < rankedCandidates.Count; i++)
                {
                    var p = rankedCandidates[i];
                    string line = string.Join(",", new[]
                    {
                        (i + 1).ToString(CultureInfo.InvariantCulture),
                        EscapeRankingCsv(p.NodeId), EscapeRankingCsv(p.Host), EscapeRankingCsv(p.Port),
                        EscapeRankingCsv(p.Proto), EscapeRankingCsv(GetTransportCategory(p)),
                        EscapeRankingCsv(GetOuterSecurityCategory(p)),
                        EscapeRankingCsv(GetVlessEncryptionCategory(p)),
                        EscapeRankingCsv(GetVlessEncryptionAuthenticationCategory(p)),
                        p.EvidenceTier.ToString(CultureInfo.InvariantCulture),
                        EscapeRankingCsv(GetEvidenceLevel(p)), EscapeRankingCsv(GetTopEvidenceLaneName(p)),
                        CalculateTopSelectionScore(p).ToString(CultureInfo.InvariantCulture),
                        IsTopProbeLimitedProtocol(p) ? "true" : "false",
                        p.IsStable ? "true" : "false",
                        EscapeRankingCsv(p.VerificationStatus),
                        p.Score.ToString(CultureInfo.InvariantCulture),
                        EscapeRankingCsv(GetTestStatus(p.TlsTested, p.TlsVerified)),
                        EscapeRankingCsv(GetTestStatus(p.XrayTested, p.XrayVerified)),
                        p.XrayRoundTripMs > 0
                            ? p.XrayRoundTripMs.ToString(CultureInfo.InvariantCulture)
                            : "",
                        EscapeRankingCsv(GetTestStatus(p.EdgeTested, p.EdgeVerified)),
                        p.IranTested ? "true" : "false",
                        p.SourceCount.ToString(CultureInfo.InvariantCulture),
                        EscapeRankingCsv(p.SourceGroup), EscapeRankingCsv(p.ProviderGroup),
                        EscapeRankingCsv(p.HostGroup), EscapeRankingCsv(p.TransportGroup),
                        p.Streak.ToString(CultureInfo.InvariantCulture),
                        p.VerifiedStreak.ToString(CultureInfo.InvariantCulture),
                        p.XrayStreak.ToString(CultureInfo.InvariantCulture),
                        topLinks.Contains(p.Link) ? "true" : "false",
                        topIpv6Links.Contains(p.Link) ? "true" : "false"
                    });
                    await writer.WriteLineAsync(line);
                }
            }

            string summary = string.Join(", ", rankedCandidates.GroupBy(x => x.VerificationStatus)
                .OrderBy(g => g.Key, StringComparer.Ordinal)
                .Select(g => $"{g.Key}={g.Count()}"));
            LogInfo($"Ranking evidence report: {rankedCandidates.Count} ranked candidates ({summary}); details in sub/diagnostics/verification-status.csv.gz");
        }

        internal static string GetRankingProtocolFamily(string? protocol)
        {
            string normalized = NormalizeProto(protocol ?? "").Trim().ToLowerInvariant();
            return normalized switch
            {
                "shadowsocks" => "ss",
                "hy2" => "hysteria2",
                "wg" => "wireguard",
                "mierus" => "mieru",
                "socks4" or "socks4a" or "socks5" => "socks",
                "" => "unknown",
                _ => normalized
            };
        }

        private static string GetScoreBand(int score) => score switch
        {
            < 20 => "0-19",
            < 40 => "20-39",
            < 60 => "40-59",
            < 80 => "60-79",
            < 100 => "80-99",
            _ => "100+"
        };

        private static RankingBaselineSnapshot LoadRankingBaseline()
        {
            try
            {
                string path = Path.Combine("state", "ranking-baseline.json");
                if (File.Exists(path))
                    return JsonSerializer.Deserialize<RankingBaselineSnapshot>(File.ReadAllText(path))
                        ?? new RankingBaselineSnapshot();
            }
            catch (Exception ex)
            {
                LogWarning($"Ranking calibration baseline unreadable; starting without prior scores: {ex.Message}");
            }
            return new RankingBaselineSnapshot();
        }

        internal static List<(FinalProxy Current, RankingBaselineEntry Previous)> MatchRankingBaselineEntries(
            IEnumerable<FinalProxy> currentProxies,
            IEnumerable<RankingBaselineEntry> previousEntries)
        {
            var current = currentProxies
                .Where(x => x.XrayTested && !string.IsNullOrWhiteSpace(x.NodeId))
                .ToList();
            var exactCurrent = current
                .GroupBy(x => x.NodeId, StringComparer.Ordinal)
                .ToDictionary(g => g.Key, g => g.OrderBy(x => x.SourceOrder).First(), StringComparer.Ordinal);
            var matches = new List<(FinalProxy Current, RankingBaselineEntry Previous)>();
            var matchedCurrentIds = new HashSet<string>(StringComparer.Ordinal);
            foreach (var previous in previousEntries
                .Where(x => !string.IsNullOrWhiteSpace(x.NodeId))
                .GroupBy(x => x.NodeId, StringComparer.Ordinal)
                .Select(g => g.First()))
            {
                FinalProxy? match = null;
                if (exactCurrent.TryGetValue(previous.NodeId, out var exact))
                    match = exact;

                if (match is not null && matchedCurrentIds.Add(match.NodeId))
                    matches.Add((match, previous));
            }
            return matches;
        }

        private static async Task WriteRankingCalibrationAsync(
            string samplePath, string summaryPath, string protocolSummaryPath,
            IReadOnlyList<FinalProxy> proxies)
        {
            var prior = LoadRankingBaseline();
            var samples = MatchRankingBaselineEntries(proxies, prior.Nodes)
                .OrderBy(x => x.Previous.Score)
                .ToList();

            var sampleCsv = new StringBuilder();
            sampleCsv.AppendLine("node_id,baseline_captured_at_utc,previous_score,previous_evidence_tier,previous_verification_status,previous_protocol_family,current_protocol_family,previous_xray_result,current_xray_result");
            foreach (var s in samples)
                sampleCsv.AppendLine(string.Join(",", new[]
                {
                    EscapeRankingCsv(s.Current.NodeId), EscapeRankingCsv(prior.CapturedAtUtc),
                    s.Previous.Score.ToString(CultureInfo.InvariantCulture),
                    s.Previous.EvidenceTier.ToString(CultureInfo.InvariantCulture),
                    EscapeRankingCsv(s.Previous.VerificationStatus),
                    EscapeRankingCsv(string.IsNullOrWhiteSpace(s.Previous.ProtocolFamily) ? "unknown" : s.Previous.ProtocolFamily),
                    EscapeRankingCsv(GetRankingProtocolFamily(s.Current.Proto)),
                    s.Previous.XrayVerified ? "passed" : "failed",
                    s.Current.XrayVerified ? "passed" : "failed"
                }));
            await File.WriteAllTextAsync(samplePath, sampleCsv.ToString(), new UTF8Encoding(false));

            var summaryCsv = new StringBuilder();
            summaryCsv.AppendLine("previous_xray_result,previous_score_band,retested_nodes,current_roundtrip_successes,current_roundtrip_failures,current_success_rate_percent,previous_roundtrip_successes,previous_successes_persisted,persistence_rate_percent");
            string[] bands = { "0-19", "20-39", "40-59", "60-79", "80-99", "100+" };
            foreach (bool previousXrayPassed in new[] { false, true })
            {
                string cohort = previousXrayPassed ? "passed" : "failed";
                foreach (string band in bands)
                {
                    var group = samples.Where(s =>
                        s.Previous.XrayVerified == previousXrayPassed &&
                        GetScoreBand(s.Previous.Score) == band).ToList();
                    int count = group.Count;
                    int successes = group.Count(s => s.Current.XrayVerified);
                    int priorSuccesses = group.Count(s => s.Previous.XrayVerified);
                    int persisted = group.Count(s => s.Previous.XrayVerified && s.Current.XrayVerified);
                    string rate = count == 0 ? "" : (successes * 100.0 / count).ToString("0.0", CultureInfo.InvariantCulture);
                    string persistRate = priorSuccesses == 0 ? "" : (persisted * 100.0 / priorSuccesses).ToString("0.0", CultureInfo.InvariantCulture);
                    summaryCsv.AppendLine(string.Join(",", new[]
                    {
                        cohort, band, count.ToString(CultureInfo.InvariantCulture),
                        successes.ToString(CultureInfo.InvariantCulture),
                        (count - successes).ToString(CultureInfo.InvariantCulture), rate,
                        priorSuccesses.ToString(CultureInfo.InvariantCulture),
                        persisted.ToString(CultureInfo.InvariantCulture), persistRate
                    }));
                }
            }
            await File.WriteAllTextAsync(summaryPath, summaryCsv.ToString(), new UTF8Encoding(false));

            // Separate protocol-family calibration lets the report detect an
            // underperforming family without mixing it with the score-band cohorts.
            // Legacy baselines without ProtocolFamily are retained as "unknown"
            // for one transition run; the next baseline refresh is fully populated.
            var protocolSummaryCsv = new StringBuilder();
            protocolSummaryCsv.AppendLine("previous_xray_result,previous_protocol_family,retested_nodes,current_roundtrip_successes,current_roundtrip_failures,current_success_rate_percent,previous_roundtrip_successes,previous_successes_persisted,persistence_rate_percent");
            string[] families = samples
                .Select(s => string.IsNullOrWhiteSpace(s.Previous.ProtocolFamily)
                    ? "unknown" : GetRankingProtocolFamily(s.Previous.ProtocolFamily))
                .Distinct(StringComparer.Ordinal)
                .OrderBy(x => x, StringComparer.Ordinal)
                .ToArray();
            foreach (bool previousXrayPassed in new[] { false, true })
            {
                string cohort = previousXrayPassed ? "passed" : "failed";
                foreach (string family in families)
                {
                    var group = samples.Where(s =>
                        s.Previous.XrayVerified == previousXrayPassed &&
                        (string.IsNullOrWhiteSpace(s.Previous.ProtocolFamily)
                            ? "unknown" : GetRankingProtocolFamily(s.Previous.ProtocolFamily)) == family).ToList();
                    int count = group.Count;
                    int successes = group.Count(s => s.Current.XrayVerified);
                    int priorSuccesses = group.Count(s => s.Previous.XrayVerified);
                    int persisted = group.Count(s => s.Previous.XrayVerified && s.Current.XrayVerified);
                    string rate = count == 0 ? "" : (successes * 100.0 / count).ToString("0.0", CultureInfo.InvariantCulture);
                    string persistRate = priorSuccesses == 0 ? "" : (persisted * 100.0 / priorSuccesses).ToString("0.0", CultureInfo.InvariantCulture);
                    protocolSummaryCsv.AppendLine(string.Join(",", new[]
                    {
                        cohort, EscapeRankingCsv(family), count.ToString(CultureInfo.InvariantCulture),
                        successes.ToString(CultureInfo.InvariantCulture),
                        (count - successes).ToString(CultureInfo.InvariantCulture), rate,
                        priorSuccesses.ToString(CultureInfo.InvariantCulture),
                        persisted.ToString(CultureInfo.InvariantCulture), persistRate
                    }));
                }
            }
            await File.WriteAllTextAsync(protocolSummaryPath, protocolSummaryCsv.ToString(), new UTF8Encoding(false));

            if (samples.Count == 0)
                LogInfo($"Ranking calibration: no previously scored nodes were tested again this run (prior baseline {(string.IsNullOrEmpty(prior.CapturedAtUtc) ? "none" : prior.CapturedAtUtc)}); summary will fill as runs overlap.");
            else
            {
                string bandsSummary = string.Join("; ", bands.Select(band =>
                {
                    var group = samples.Where(s => GetScoreBand(s.Previous.Score) == band).ToList();
                    return group.Count == 0 ? $"{band}: n=0" :
                        $"{band}: {group.Count(s => s.Current.XrayVerified)}/{group.Count} succeeded";
                }));
                LogInfo($"Ranking calibration: {samples.Count} repeat-tested nodes; subsequent Xray success by previous score band: {bandsSummary}.");
            }

            var nextNodes = proxies
                .Where(x => x.XrayTested && !string.IsNullOrWhiteSpace(x.NodeId))
                .GroupBy(x => x.NodeId, StringComparer.Ordinal)
                .Select(g => g.OrderBy(x => x.SourceOrder).First())
                .OrderByDescending(x => x.Score)
                .Select(x => new RankingBaselineEntry
                {
                    NodeId = x.NodeId, Score = x.Score, EvidenceTier = x.EvidenceTier,
                    VerificationStatus = x.VerificationStatus, XrayVerified = x.XrayVerified,
                    ProtocolFamily = GetRankingProtocolFamily(x.Proto)
                })
                .ToList();
            if (nextNodes.Count >= 50)
            {
                try
                {
                    Directory.CreateDirectory("state");
                    var snapshot = new RankingBaselineSnapshot
                    {
                        CapturedAtUtc = DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture),
                        Nodes = nextNodes
                    };
                    File.WriteAllText(Path.Combine("state", "ranking-baseline.json"), JsonSerializer.Serialize(snapshot));
                    LogInfo($"Ranking calibration baseline refreshed with {nextNodes.Count} actual Xray attempts.");
                }
                catch (Exception ex)
                {
                    LogWarning($"Ranking calibration baseline could not be saved (non-fatal): {ex.Message}");
                }
            }
            else
                LogInfo($"Ranking calibration baseline kept unchanged: only {nextNodes.Count} actual Xray attempts (need 50 to refresh).");
        }

        private async Task<(List<FinalProxy> Ipv4, List<FinalProxy> Ipv6)> FilterByFamiliesAsync(
            IReadOnlyList<FinalProxy> proxies)
        {
            var ipv4 = new List<FinalProxy>();
            var ipv6 = new List<FinalProxy>();
            foreach (var proxy in proxies)
            {
                var addresses = IPAddress.TryParse(proxy.Host, out var literal)
                    ? new[] { literal }
                    : await Resolver.ResolveAllAsync(proxy.Host); // cached full A/AAAA set from GeoIP stage

                if (HasAddressFamily(addresses, AddressFamily.InterNetwork))
                    ipv4.Add(proxy);
                if (HasAddressFamily(addresses, AddressFamily.InterNetworkV6))
                    ipv6.Add(proxy);
            }
            return (ipv4, ipv6);
        }

        // ====================== WIREGUARD CONF DECODER (v6.16) ======================
        // WireGuard has NO standard share-link format — the official app only
        // imports .conf files, and wireguard:// URIs are unrecognized by every
        // major client. This extracts the parameters from whatever the source published.
        internal sealed class WgInfo
        {
            public string? PrivateKey = null;
            public string? PublicKey = null;
            public string Address = "10.0.0.2/32";
            public string Dns = "1.1.1.1";
            public string AllowedIPs = "0.0.0.0/0, ::/0";
            public string? PresharedKey = null;
            public string Host = "";
            public int Port = 51820;
            public int? PersistentKeepalive = null;
            public int? Mtu = null;
            public string[] Reserved = Array.Empty<string>();
        }

        internal static bool IsValidWireguardIpList(string value, bool requirePrefix)
        {
            if (string.IsNullOrWhiteSpace(value) || value.Any(char.IsControl)) return false;
            var entries = value.Split(',', StringSplitOptions.TrimEntries);
            if (entries.Length == 0 || entries.Any(string.IsNullOrEmpty)) return false;

            foreach (var entry in entries)
            {
                int slash = entry.IndexOf('/');
                if (slash < 0)
                {
                    if (requirePrefix || !IPAddress.TryParse(entry, out _)) return false;
                    continue;
                }

                if (slash == 0 || slash != entry.LastIndexOf('/') ||
                    !IPAddress.TryParse(entry[..slash], out var address))
                    return false;

                string prefixText = entry[(slash + 1)..];
                if (prefixText.Length == 0 ||
                    prefixText.Any(ch => ch < '0' || ch > '9') ||
                    !int.TryParse(prefixText, out int prefix))
                    return false;

                int maxPrefix = address.AddressFamily == AddressFamily.InterNetwork ? 32 :
                    address.AddressFamily == AddressFamily.InterNetworkV6 ? 128 : 0;
                if (prefix < 0 || prefix > maxPrefix) return false;
            }
            return true;
        }

        internal static bool IsValidWireguardDns(string value)
        {
            if (value.Any(char.IsControl)) return false;
            if (string.IsNullOrWhiteSpace(value)) return true;
            var entries = value.Split(',', StringSplitOptions.TrimEntries);
            return entries.Length > 0 &&
                entries.All(entry => !string.IsNullOrEmpty(entry) && IPAddress.TryParse(entry, out _));
        }

        internal static bool IsValidWireguardHost(string host)
        {
            if (string.IsNullOrWhiteSpace(host) || host.Any(char.IsControl) || host.Any(char.IsWhiteSpace))
                return false;

            string normalized = host.Trim().Trim('[', ']').TrimEnd('.');
            if (IPAddress.TryParse(normalized, out _)) return true;
            return normalized.Length <= 253 &&
                normalized.Contains('.') &&
                Uri.CheckHostName(normalized) == UriHostNameType.Dns;
        }

        internal static bool IsValidWireguardOutputFields(
            string host, int port, string address, string dns, string allowedIps,
            IEnumerable<string>? reserved = null)
        {
            if (port is < 1 or > 65535 ||
                !IsValidWireguardHost(host) ||
                !IsValidWireguardIpList(address, requirePrefix: false) ||
                !IsValidWireguardDns(dns) ||
                !IsValidWireguardIpList(allowedIps, requirePrefix: true))
                return false;

            var reservedValues = (reserved ?? Array.Empty<string>())
                .Select(value => value.Trim())
                .ToArray();
            return reservedValues.Length == 0 ||
                (reservedValues.Length == 3 && reservedValues.All(value => byte.TryParse(value, out _)));
        }

        // WireGuard exports follow the same global endpoint+port rule as every protocol.
        internal static string GetWireguardEndpointPortKey(WgInfo info)
        {
            ArgumentNullException.ThrowIfNull(info);
            return BuildEndpointPortKey(info.Host, info.Port.ToString(CultureInfo.InvariantCulture));
        }

        internal static Dictionary<string, object?> BuildWireguardClashProxy(string name, WgInfo info)
        {
            ArgumentNullException.ThrowIfNull(info);
            var proxy = new Dictionary<string, object?>
            {
                ["name"] = name,
                ["type"] = "wireguard",
                ["server"] = info.Host,
                ["port"] = info.Port,
                ["ip"] = info.Address,
                ["public-key"] = info.PublicKey,
                ["private-key"] = info.PrivateKey,
                ["allowed-ips"] = info.AllowedIPs,
                ["mtu"] = info.Mtu ?? 1280
            };
            if (!string.IsNullOrEmpty(info.Dns)) proxy["dns"] = info.Dns;
            if (!string.IsNullOrEmpty(info.PresharedKey)) proxy["preshared-key"] = info.PresharedKey;
            if (info.Reserved.Length == 3)
                proxy["reserved"] = info.Reserved.Select(value => (int)byte.Parse(value.Trim())).ToArray();
            if (info.PersistentKeepalive.HasValue)
                proxy["persistent-keepalive"] = info.PersistentKeepalive.Value;
            return proxy;
        }

        internal static string SerializeWireguardClashYaml(
            IEnumerable<Dictionary<string, object?>> proxies)
        {
            var document = new Dictionary<string, object?>
            {
                ["proxies"] = proxies.ToList()
            };
            return new SerializerBuilder().Build().Serialize(document);
        }

        internal static List<string> SerializeWireguardClashYamlParts(
            IReadOnlyList<Dictionary<string, object?>> proxies,
            int maxNodesPerPart = 1000,
            int maxBytesPerPart = 50 * 1024 * 1024)
        {
            if (maxNodesPerPart < 1) throw new ArgumentOutOfRangeException(nameof(maxNodesPerPart));
            if (maxBytesPerPart < 1) throw new ArgumentOutOfRangeException(nameof(maxBytesPerPart));

            var parts = new List<string>();
            int offset = 0;
            while (offset < proxies.Count)
            {
                int count = Math.Min(maxNodesPerPart, proxies.Count - offset);
                string yaml;
                while (true)
                {
                    yaml = SerializeWireguardClashYaml(proxies.Skip(offset).Take(count));
                    if (Encoding.UTF8.GetByteCount(yaml) <= maxBytesPerPart)
                        break;

                    if (count == 1)
                        throw new InvalidOperationException(
                            "A single WireGuard YAML proxy entry exceeds the configured part-size limit.");
                    count = Math.Max(1, count / 2);
                }

                parts.Add(yaml);
                offset += count;
            }

            return parts;
        }

        internal static List<string> DeduplicateFallbackLinks(IEnumerable<string> links)
        {
            var result = new List<string>();
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (string raw in links)
            {
                string link = (raw ?? "").Trim();
                if (link.Length == 0) continue;
                var parsed = ParseProxyLine(link);
                if (parsed is null) continue;
                // Last-good snapshots are stored in evidence order. Preserve the first
                // viable representative instead of alphabetizing away that ranking.
                if (seen.Add(parsed.NodeIdentityKey)) result.Add(link);
            }
            return result;
        }

        internal static List<IGrouping<string, FinalProxy>> GetRawProtocolGroups(
            IEnumerable<FinalProxy> proxies)
            => proxies.GroupBy(proxy => proxy.Proto)
                .Where(group =>
                {
                    string key = group.Key?.Trim() ?? "";
                    return key.Length > 0 &&
                        !key.Equals("unknown", StringComparison.OrdinalIgnoreCase) &&
                        !key.Equals("wireguard", StringComparison.OrdinalIgnoreCase) &&
                        !key.Equals("socks", StringComparison.OrdinalIgnoreCase);
                })
                .ToList();

        internal static bool IsValidWireguardLink(string link)
            => TryParseWireguardInfo(link) is not null;

        internal static string BuildWireguardConfFileName(int index, string remark)
        {
            string safe = Regex.Replace(remark ?? "", @"[^\u0020-\u007E]", " ").Trim();
            // Keep endpoint delimiters readable: a colon in host:port becomes a
            // hyphen instead of disappearing and concatenating the two numbers.
            safe = safe.Replace(':', '-');
            safe = Regex.Replace(safe, @"[\\/\*\?""<>|]", "").Trim();
            safe = Regex.Replace(safe, @"\s+", " ").TrimEnd('.').Trim();
            if (safe.Length > 80) safe = safe[..80].Trim();
            if (string.IsNullOrEmpty(safe)) safe = $"wg{index:D3}";
            return $"{index:D3} {safe}.conf";
        }

        internal static WgInfo? TryParseWireguardInfo(string link)
        {
            try
            {
                string baseLink = link;
                int hash = baseLink.IndexOf('#');
                if (hash >= 0) baseLink = baseLink[..hash].Trim();
                if (!baseLink.Contains("://")) return null;

                string rest = baseLink[(baseLink.IndexOf("://") + 3)..];
                var info = new WgInfo();

                // Try 1: base64-encoded full .conf after the scheme
                try
                {
                    string b64 = rest.Replace('-', '+').Replace('_', '/');
                    int pad = b64.Length % 4; if (pad > 0) b64 += new string('=', 4 - pad);
                    string decoded = Encoding.UTF8.GetString(Convert.FromBase64String(b64));
                    if (decoded.Contains("[Interface]", StringComparison.OrdinalIgnoreCase) &&
                        decoded.Contains("[Peer]", StringComparison.OrdinalIgnoreCase))
                    {
                        // One ParsedProxy represents one peer. Do not silently truncate a
                        // valid multi-peer profile into a different one-peer configuration.
                        int interfaceCount = Regex.Matches(decoded, @"(?im)^\s*\[Interface\]\s*$").Count;
                        int peerCount = Regex.Matches(decoded, @"(?im)^\s*\[Peer\]\s*$").Count;
                        if (interfaceCount != 1 || peerCount != 1) return null;

                        info.PrivateKey = GetWireguardDirective(decoded, "Interface", "PrivateKey");
                        info.PublicKey = GetWireguardDirective(decoded, "Peer", "PublicKey");
                        string address = GetWireguardDirective(decoded, "Interface", "Address");
                        if (!string.IsNullOrEmpty(address)) info.Address = address;
                        string dns = GetWireguardDirective(decoded, "Interface", "DNS");
                        if (!string.IsNullOrEmpty(dns)) info.Dns = dns;
                        string mtu = GetWireguardDirective(decoded, "Interface", "MTU");
                        if (!string.IsNullOrEmpty(mtu))
                        {
                            if (!int.TryParse(mtu, out int parsedMtu) || parsedMtu is < 576 or > 9000)
                                return null;
                            info.Mtu = parsedMtu;
                        }
                        string allowed = GetWireguardDirective(decoded, "Peer", "AllowedIPs");
                        if (!string.IsNullOrEmpty(allowed)) info.AllowedIPs = allowed;
                        string psk = GetWireguardDirective(decoded, "Peer", "PresharedKey");
                        if (!string.IsNullOrEmpty(psk)) info.PresharedKey = psk;

                        string endpoint = GetWireguardDirective(decoded, "Peer", "Endpoint");
                        if (!string.IsNullOrEmpty(endpoint))
                        {
                            if (endpoint.StartsWith('['))
                            {
                                int close = endpoint.IndexOf(']');
                                if (close <= 1 || close + 1 >= endpoint.Length || endpoint[close + 1] != ':')
                                    return null;
                                info.Host = endpoint[1..close];
                                if (!int.TryParse(endpoint[(close + 2)..], out info.Port)) return null;
                            }
                            else
                            {
                                int colon = endpoint.LastIndexOf(':');
                                if (colon <= 0 || !int.TryParse(endpoint[(colon + 1)..], out info.Port))
                                    return null;
                                info.Host = endpoint[..colon];
                            }
                        }

                        string keepalive = GetWireguardDirective(decoded, "Peer", "PersistentKeepalive");
                        if (!string.IsNullOrEmpty(keepalive))
                        {
                            if (!int.TryParse(keepalive, out int parsedKeepalive) ||
                                parsedKeepalive is < 0 or > 65535)
                                return null;
                            info.PersistentKeepalive = parsedKeepalive;
                        }
                    }
                }
                catch { }

                // Try 2: URI format — wg://privkey@host:port?pk=serverpub&ip=addr&dns=...
                if (string.IsNullOrEmpty(info.PrivateKey) || string.IsNullOrEmpty(info.PublicKey))
                {
                    var uri = new Uri(baseLink);
                    if (uri.Port == 0) return null;
                    var q = ParseQuery(uri.Query);

                    info.PrivateKey = Uri.UnescapeDataString(uri.UserInfo ?? "");
                    if (string.IsNullOrEmpty(info.PrivateKey))
                        info.PrivateKey = q.GetValueOrDefault("privatekey", q.GetValueOrDefault("private_key", ""));

                    info.Host = uri.Host;
                    info.Port = uri.Port > 0 ? uri.Port : 51820;
                    info.PublicKey = q.GetValueOrDefault("pk", q.GetValueOrDefault("publickey", q.GetValueOrDefault("server_publickey", "")));
                    info.Address = q.GetValueOrDefault("ip", q.GetValueOrDefault("address", q.GetValueOrDefault("allowed_ip", "10.0.0.2/32")));
                    info.Dns = q.GetValueOrDefault("dns", "1.1.1.1");
                    info.AllowedIPs = q.GetValueOrDefault("allowedips", q.GetValueOrDefault("allowed_ips", "0.0.0.0/0, ::/0"));
                    string mtu = q.GetValueOrDefault("mtu", "");
                    if (!string.IsNullOrEmpty(mtu))
                    {
                        if (!int.TryParse(mtu, out int parsedMtu) || parsedMtu is < 576 or > 9000)
                            return null;
                        info.Mtu = parsedMtu;
                    }
                    info.PresharedKey = q.GetValueOrDefault("psk", q.GetValueOrDefault("presharedkey", ""));
                    string keepalive = q.GetValueOrDefault("persistentkeepalive", q.GetValueOrDefault("keepalive", ""));
                    if (!string.IsNullOrEmpty(keepalive))
                    {
                        if (!int.TryParse(keepalive, out int parsedKeepalive) ||
                            parsedKeepalive is < 0 or > 65535)
                            return null;
                        info.PersistentKeepalive = parsedKeepalive;
                    }
                    info.Reserved = q.GetValueOrDefault("reserved", "").Split(',', StringSplitOptions.RemoveEmptyEntries);
                }

                if (string.IsNullOrEmpty(info.PrivateKey) || string.IsNullOrEmpty(info.PublicKey) ||
                    string.IsNullOrEmpty(info.Host) || (!info.Host.Contains('.') && !info.Host.Contains(':')))
                    return null;

                // Sanitize and strictly validate keys. 
                // If a key is invalid (garbage data, wrong length), we drop the node.
                info.PrivateKey = SanitizeWgKey(info.PrivateKey);
                info.PublicKey = SanitizeWgKey(info.PublicKey);
                info.PresharedKey = SanitizeWgKey(info.PresharedKey); // Can be null if not present

                if (info.PrivateKey == null || info.PublicKey == null ||
                    info.PersistentKeepalive is < 0 or > 65535)
                    return null;

                info.Host = info.Host.Trim().Trim('[', ']');
                if (!IsValidWireguardOutputFields(
                        info.Host, info.Port, info.Address, info.Dns, info.AllowedIPs, info.Reserved))
                    return null;

                return info;
            }
            catch { return null; }
        }

        private static string GetWireguardDirective(string content, string sectionName, string directiveName)
        {
            string currentSection = "";
            foreach (string rawLine in content.Split(new[] { "\r\n", "\n", "\r" }, StringSplitOptions.None))
            {
                string line = rawLine.Trim();
                if (line.Length == 0 || line.StartsWith('#') || line.StartsWith(';'))
                    continue;

                if (line.StartsWith('[') && line.EndsWith(']'))
                {
                    currentSection = line[1..^1].Trim();
                    continue;
                }

                if (!currentSection.Equals(sectionName, StringComparison.OrdinalIgnoreCase))
                    continue;

                int separator = line.IndexOf('=');
                if (separator <= 0 ||
                    !line[..separator].Trim().Equals(directiveName, StringComparison.OrdinalIgnoreCase))
                    continue;

                string value = line[(separator + 1)..].Trim();
                int comment = value.IndexOf('#');
                if (comment >= 0) value = value[..comment].TrimEnd();
                return value;
            }

            return "";
        }

        // Bulletproof key sanitizer: removes spaces, normalizes URL-safe base64,
        // handles hex keys, and strictly enforces 32-byte base64 decoding.
        // Returns null if the key is fundamentally broken to prevent NekoBox crashes.
        private static string? SanitizeWgKey(string? key)
        {
            if (string.IsNullOrEmpty(key)) return null;
            try
            {
                // Remove ALL whitespace and newlines, normalize URL-safe base64
                string k = key.Trim().Replace(" ", "").Replace("\n", "").Replace("\r", "")
                              .Replace('-', '+').Replace('_', '/');

                // Add missing padding
                int pad = k.Length % 4;
                if (pad > 0) k += new string('=', 4 - pad);

                // Some sources provide a 64-character hex key instead of base64.
                if (k.Length == 64 && Regex.IsMatch(k, @"^[0-9a-fA-F]+$"))
                {
                    byte[] hexBytes = new byte[32];
                    for (int i = 0; i < 32; i++)
                        hexBytes[i] = Convert.ToByte(k.Substring(i * 2, 2), 16);
                    return Convert.ToBase64String(hexBytes);
                }

                // Strict validation: must decode to exactly 32 bytes
                byte[] bytes = Convert.FromBase64String(k);
                if (bytes.Length != 32) return null;
                
                return Convert.ToBase64String(bytes); // Return perfectly clean standard base64
            }
            catch
            {
                return null; // Not valid base64 at all
            }
        }

        internal static string FormatWireguardEndpoint(string host, int port)
        {
            string normalizedHost = (host ?? "").Trim().Trim('[', ']');
            if (IPAddress.TryParse(normalizedHost, out var ip) &&
                ip.AddressFamily == AddressFamily.InterNetworkV6)
                return $"[{normalizedHost}]:{port}";
            return $"{normalizedHost}:{port}";
        }

        internal static string BuildWireguardConf(WgInfo info)
        {
            var sb = new StringBuilder();
            sb.AppendLine("[Interface]");
            sb.AppendLine($"PrivateKey = {info.PrivateKey}");
            sb.AppendLine($"Address = {info.Address}");
            if (info.Mtu.HasValue) sb.AppendLine($"MTU = {info.Mtu.Value}");
            if (!string.IsNullOrEmpty(info.Dns)) sb.AppendLine($"DNS = {info.Dns}");
            sb.AppendLine();
            sb.AppendLine("[Peer]");
            sb.AppendLine($"PublicKey = {info.PublicKey}");
            if (!string.IsNullOrEmpty(info.PresharedKey))
                sb.AppendLine($"PresharedKey = {info.PresharedKey}");
            sb.AppendLine($"Endpoint = {FormatWireguardEndpoint(info.Host, info.Port)}");
            sb.AppendLine($"AllowedIPs = {info.AllowedIPs}");
            if (info.PersistentKeepalive.HasValue)
                sb.AppendLine($"PersistentKeepalive = {info.PersistentKeepalive.Value}");
            return sb.ToString();
        }

        // ====================== WRITE TXT (chunked) ======================
        // First ChunkSize lines always go to <name>.txt — that filename never changes, so a
        // subscription link to it stays valid regardless of node count. Any overflow
        // beyond that goes to <name>_part2.txt, _part3.txt, ... (numbering starts at 2,
        // not 1, precisely so xx_part1.txt never exists and can't be confused with xx.txt).
        internal static async Task<int> WriteSubscriptionPartsAsync(
            string pathNoExt,
            IEnumerable<string> lines,
            long maxBytes = SubscriptionPartMaxBytes,
            int maxLinesPerPart = int.MaxValue)
        {
            if (string.IsNullOrWhiteSpace(pathNoExt))
                throw new ArgumentException("An output path is required.", nameof(pathNoExt));
            if (maxBytes <= 0)
                throw new ArgumentOutOfRangeException(nameof(maxBytes), "The part byte limit must be positive.");
            if (maxLinesPerPart <= 0)
                throw new ArgumentOutOfRangeException(nameof(maxLinesPerPart), "The part line limit must be positive.");

            Directory.CreateDirectory(Path.GetDirectoryName(pathNoExt) ?? ".");
            var currentPart = new List<string>();
            int partNumber = 1;
            int partCount = 0;
            long bytesInPart = 0;

            async Task FlushPartAsync()
            {
                string path = partNumber == 1
                    ? pathNoExt + ".txt"
                    : $"{pathNoExt}_part{partNumber}.txt";
                await File.WriteAllLinesAsync(path, currentPart, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
                partCount++;
                partNumber++;
                currentPart.Clear();
                bytesInPart = 0;
            }

            foreach (string line in lines)
            {
                if (line is null)
                    throw new InvalidDataException("A subscription entry cannot be null.");
                if (line.Contains('\r') || line.Contains('\n'))
                    throw new InvalidDataException("A subscription entry must occupy exactly one line.");

                long lineBytes = Encoding.UTF8.GetByteCount(line) + 1; // UTF-8 line plus LF.
                if (lineBytes > maxBytes)
                    throw new InvalidDataException(
                        $"A single subscription entry requires {lineBytes} bytes, exceeding the {maxBytes}-byte part limit.");

                if (currentPart.Count > 0 &&
                    (bytesInPart + lineBytes > maxBytes || currentPart.Count >= maxLinesPerPart))
                    await FlushPartAsync();

                currentPart.Add(line);
                bytesInPart += lineBytes;
            }

            // Keep the original filename as part one, including for an empty feed.
            if (currentPart.Count > 0 || partCount == 0)
                await FlushPartAsync();
            return partCount;
        }

        // Retain the existing 1,000-node category chunk behavior while applying
        // the same per-file byte ceiling as the other subscription feeds.
        private static async Task WriteTxt(string pathNoExt, List<FinalProxy> proxies)
        {
            await WriteSubscriptionPartsAsync(
                pathNoExt, proxies.Select(x => x.Link), maxLinesPerPart: ChunkSize);
        }

        // ====================== PARSE ======================

    }
}
