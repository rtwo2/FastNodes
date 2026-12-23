using System;
using System.Collections.Generic;
using System.Linq;

namespace ProxyCollector.Configuration
{
    /// <summary>
    /// Reads the source list from the "Sources" environment variable (a multi-line
    /// string set by the GitHub Actions workflow). Lines starting with '#' are section
    /// headers/comments, not URLs — inside the workflow's block scalar they're part of
    /// the string, so filtering happens here rather than in the YAML.
    ///
    /// Additional collector configuration options:
    ///  - github.com/{user}/{repo}/raw/{branch}/{path} URLs are normalized to their
    ///    canonical raw.githubusercontent.com form. Both forms serve the identical file,
    ///    so when a source list contains both spellings they were being fetched twice —
    ///    pure wasted bandwidth and doubled parse work for zero extra nodes.
    ///  - Case-insensitive dedup after normalization.
    ///  - Startup accounting: how many raw lines, how many comments skipped, how many
    ///    duplicates collapsed, how many real sources remain.
    /// </summary>
    public sealed class CollectorConfig
    {
        private static readonly Lazy<CollectorConfig> _instance = new(() => new CollectorConfig());
        public static CollectorConfig Instance => _instance.Value;

        public string[] Sources { get; }

        private CollectorConfig()
        {
            var raw = Environment.GetEnvironmentVariable("Sources") ?? "";

            var lines = raw.Split('\n', '\r')
                .Select(l => l.Trim())
                .ToList();

            int commentLines = 0;
            int nonUrlLines = 0;
            var urls = new List<string>();

            foreach (var line in lines)
            {
                if (line.Length == 0) continue;

                if (line.StartsWith("#"))
                {
                    // section header ("# === Hysteria2 Priority ===") — not a source
                    commentLines++;
                    continue;
                }

                if (!line.StartsWith("http://", StringComparison.OrdinalIgnoreCase) &&
                    !line.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                {
                    // not a URL at all (stray text, YAML residue, whatever) — never
                    // hand this to HttpClient, it just burns two attempts + a 1.5s
                    // retry delay and logs a confusing failure
                    nonUrlLines++;
                    continue;
                }

                urls.Add(line);
            }

            int beforeDedup = urls.Count;
            var uniqueSources = NormalizeAndDeduplicateSources(urls);

            // Optional bounded collection for manual smoke tests. Zero or an invalid
            // value keeps production behavior unchanged; only the first N unique
            // sources are used, preserving the workflow's curated priority order.
            int sourceLimit = 0;
            var sourceLimitValue = Environment.GetEnvironmentVariable("SourcesLimit");
            if (!string.IsNullOrWhiteSpace(sourceLimitValue) &&
                !int.TryParse(sourceLimitValue, out sourceLimit))
            {
                Console.WriteLine($"[WARN] Ignoring invalid SourcesLimit value: '{sourceLimitValue}'.");
                sourceLimit = 0;
            }

            if (sourceLimit < 0)
            {
                Console.WriteLine($"[WARN] Ignoring negative SourcesLimit value: {sourceLimit}.");
                sourceLimit = 0;
            }

            Sources = ApplySourceLimit(uniqueSources, sourceLimit);

            Console.WriteLine(
                $"[INFO] Loaded {Sources.Length} sources " +
                $"({commentLines} comment lines, {nonUrlLines} non-URL lines, " +
                $"{beforeDedup - uniqueSources.Length} duplicates collapsed" +
                (sourceLimit > 0 ? $", limited from {uniqueSources.Length} unique sources" : "") +
                ").");
        }

        /// <summary>
        /// Applies a positive source cap while preserving curated source order.
        /// A zero or negative cap means no limit.
        /// </summary>
        public static string[] ApplySourceLimit(IEnumerable<string> sources, int sourceLimit)
        {
            var materialized = sources.ToArray();
            return sourceLimit > 0 ? materialized.Take(sourceLimit).ToArray() : materialized;
        }

        internal static string[] NormalizeAndDeduplicateSources(IEnumerable<string> sources)
        {
            // URL schemes/hostnames are case-insensitive, but paths and query values are
            // not. OrdinalIgnoreCase here used to drop distinct feeds like /Main.txt and
            // /main.txt, or queries whose parameter values differed only by case.
            return sources
                .Select(NormalizeUrl)
                .Select(CanonicalizeSourceAuthority)
                .Distinct(StringComparer.Ordinal)
                .ToArray();
        }

        private static string CanonicalizeSourceAuthority(string url)
        {
            if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) ||
                (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
                return url;

            // Normalize only the scheme and host. Never case-fold the path or query.
            return new UriBuilder(uri)
            {
                Scheme = uri.Scheme.ToLowerInvariant(),
                Host = uri.IdnHost.ToLowerInvariant()
            }.Uri.AbsoluteUri;
        }

        /// <summary>
        /// https://github.com/{user}/{repo}/raw/{branch}/{path}
        ///   → https://raw.githubusercontent.com/{user}/{repo}/{branch}/{path}
        ///
        /// Same bytes, one canonical spelling — makes duplicates that only differ by
        /// URL form collapse under Distinct().
        /// </summary>
        private static string NormalizeUrl(string url)
        {
            if (!url.StartsWith("https://github.com/", StringComparison.OrdinalIgnoreCase))
                return url;

            // everything between the host and "/raw/"
            int rawIdx = url.IndexOf("/raw/", StringComparison.OrdinalIgnoreCase);
            if (rawIdx < 0) return url;   // e.g. a github.com blob URL — leave untouched

            string ownerRepo = url["https://github.com/".Length..rawIdx];
            string rest = url[(rawIdx + "/raw/".Length)..];
            return $"https://raw.githubusercontent.com/{ownerRepo}/{rest}";
        }
    }
}
