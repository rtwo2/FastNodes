#!/usr/bin/env python3
"""Summarize per-source fetch, parse, and first-winner connection-profile diagnostics."""
from __future__ import annotations
import argparse, csv, pathlib, sys
from collections import Counter, defaultdict
from urllib.parse import urlsplit

REQUIRED = {"url", "fetch_successes", "raw_bytes", "raw_lines", "extracted_lines",
            "parsed", "advertised_unique", "unique", "provider_successes", "provider_failures", "last_http_status", "status"}
BAD = {"fetch-failed", "empty-body", "fetched-but-unparsed", "provider-failed-or-unparsed",
       "extracted-but-rejected", "healthy-with-provider-errors"}

def number(row: dict, key: str) -> int:
    try: return int(row.get(key, 0) or 0)
    except (TypeError, ValueError): return 0

def group_source(url: str) -> str:
    try:
        parsed = urlsplit(url)
        host = (parsed.hostname or "").lower()
        parts = [p for p in parsed.path.split("/") if p]
        if host in {"raw.githubusercontent.com", "github.com"} and len(parts) >= 2:
            return f"github.com/{parts[0]}/{parts[1].removesuffix('.git')}"
        if host == "cdn.jsdelivr.net" and len(parts) >= 3 and parts[0] == "gh":
            return f"github.com/{parts[1]}/{parts[2].split('@', 1)[0].removesuffix('.git')}"
        return host or "(invalid source URL)"
    except ValueError:
        return "(invalid source URL)"

def cell(value: str) -> str:
    return str(value).replace("|", r"\|").replace("\n", " ").replace("\r", " ").replace(chr(96), "'")

def render(csv_path: pathlib.Path, trends_path: pathlib.Path | None = None) -> str:
    if not csv_path.is_file():
        return ("# Source health summary\n\nSource-health CSV was not produced: "
                f"{csv_path}. Check the collector step and log artifact.\n")
    with csv_path.open("r", encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        fields = set(reader.fieldnames or [])
        if not REQUIRED.issubset(fields):
            return ("# Source health summary\n\nIncomplete CSV schema; missing columns: "
                    + ", ".join(sorted(REQUIRED - fields)) + ".\n")
        rows = list(reader)
    trends = []
    if trends_path is not None and trends_path.is_file():
        with trends_path.open("r", encoding="utf-8-sig", newline="") as stream:
            trend_reader = csv.DictReader(stream)
            trend_fields = set(trend_reader.fieldnames or [])
            required_trend_fields = {"url", "snapshots_seen", "fetch_failed_runs", "unparsed_runs",
                                     "provider_failure_runs", "classification", "latest_parsed",
                                     "latest_unique", "latest_corroborated"}
            if required_trend_fields.issubset(trend_fields):
                trends = list(trend_reader)
            else:
                print("WARNING: source-health trend CSV has an incomplete schema.", file=sys.stderr)
    statuses = Counter((r.get("status") or "unknown").strip() or "unknown" for r in rows)
    total_bytes = sum(number(r, "raw_bytes") for r in rows)
    extracted = sum(number(r, "extracted_lines") for r in rows)
    parsed = sum(number(r, "parsed") for r in rows)
    advertised_unique = sum(number(r, "advertised_unique") for r in rows)
    unique = sum(number(r, "unique") for r in rows)
    corroborated = sum(number(r, "corroborated") for r in rows)
    provider_ok = sum(number(r, "provider_successes") for r in rows)
    provider_bad = sum(number(r, "provider_failures") for r in rows)
    yielded = sum(number(r, "parsed") > 0 for r in rows)
    failed = sum((r.get("status") or "").strip() == "fetch-failed" for r in rows)
    permanent_http_failures = [
        r for r in rows
        if (r.get("status") or "").strip() == "fetch-failed"
        and 400 <= number(r, "last_http_status") <= 499
        and number(r, "last_http_status") not in {408, 429}
    ]
    fetched_unparsed = [r for r in rows if (r.get("status") or "").strip() == "fetched-but-unparsed"]
    parsed_zero_unique = [r for r in rows if number(r, "parsed") > 0 and number(r, "unique") == 0]
    corroborating_only = [r for r in parsed_zero_unique if number(r, "corroborated") > 0]
    slow_fetch = sorted((r for r in rows if number(r, "fetch_elapsed_ms") > 0),
                        key=lambda r: (-number(r, "fetch_elapsed_ms"), r.get("url", "")))[:10]
    slow_parse = sorted((r for r in rows if number(r, "parse_elapsed_ms") > 0),
                        key=lambda r: (-number(r, "parse_elapsed_ms"), r.get("url", "")))[:10]
    lines = [
        "# Source health summary", "",
        f"- Sources listed: **{len(rows):,}**",
        f"- Sources yielding parsed configurations: **{yielded:,}** ({yielded / len(rows):.1%})" if rows else "- Sources yielding parsed configurations: **0**",
        f"- Fetch failures: **{failed:,}**",
        f"- Permanent HTTP fetch failures (4xx except retryable 408/429): **{len(permanent_http_failures):,}**",
        f"- Downloaded bytes: **{total_bytes / (1024 * 1024):,.1f} MiB**",
        f"- Extracted proxy-like lines: **{extracted:,}**",
        f"- Parsed configurations before global deduplication/filtering: **{parsed:,}**",
        f"- Per-feed advertised unique connection-profile associations (order-independent): **{advertised_unique:,}**",
        f"- First-winner unique connection-profile contributions (source-order dependent): **{unique:,}**",
        f"- Distinct-source connection-profile corroboration associations: **{corroborated:,}**",
        f"- Nested provider fetches: **{provider_ok:,} succeeded / {provider_bad:,} failed**",
        f"- Fetched but unparsed sources: **{len(fetched_unparsed):,}**",
        f"- Parsed sources adding no first-contributor nodes this run: **{len(parsed_zero_unique):,}**",
        f"- Of those, sources adding independent corroboration: **{len(corroborating_only):,}**",
        "", "Advertised unique counts distinct valid canonical connection profiles within each feed before global deduplication; it is independent of source-list order, but the sum is a feed/profile association count, so the same profile can appear in several feeds. First-winner unique counts which feed wins the global profile-dedup replay and therefore changes when source-list order changes. Corroborated counts profile/source-group associations where a later feed adds an upstream group not already represented for that profile; multiple URLs from one repository do not count as independent groups. All three are measured before downstream DNS, address-safety, TCP and output-boundary filters, so they are not final published feed counts. Use advertised profile coverage and corroboration alongside fetch/parse health for source maintenance; do not rank or remove feeds from first-winner counts alone.",
        "", "## Status counts", "", "| Status | Sources |", "|---|---:|"
    ]
    for name, count in sorted(statuses.items(), key=lambda x: (-x[1], x[0])):
        lines.append(f"| {cell(name)} | {count:,} |")
    if trends:
        trend_rank = sorted(trends, key=lambda r: (
            -number(r, "permanent_http_failure_runs"), -number(r, "fetch_failed_runs"),
            -number(r, "unparsed_runs"), -number(r, "provider_failure_runs"), r.get("url", "")
        ))
        relevant = [r for r in trend_rank if (r.get("classification") or "") in {
            "recurring-permanent-http-failure", "recurring-fetch-failure",
            "recurring-unparsed-feed", "recurring-rejected-content",
            "recurring-provider-failure", "repeated-zero-unique", "intermittent-no-unique"
        }]
        lines += ["", "## Cross-run source-health trends",
                  "", "These classifications use the bounded successful-collection history. They are review signals only; they do not automatically remove or reorder sources.",
                  "", "| Classification | Fetch failures | Permanent 4xx | Latest HTTP | Runs seen | Latest parsed | Latest unique | Latest corroborated | Source |",
                  "|---|---:|---:|---:|---:|---:|---:|---:|---|"]
        for row in relevant[:40]:
            lines.append(
                f"| {cell(row.get('classification', 'monitor'))} | {number(row, 'fetch_failed_runs'):,} | "
                f"{number(row, 'permanent_http_failure_runs'):,} | {number(row, 'latest_http_status'):,} | "
                f"{number(row, 'snapshots_seen'):,} | {number(row, 'latest_parsed'):,} | "
                f"{number(row, 'latest_unique'):,} | {number(row, 'latest_corroborated'):,} | "
                f"{cell(row.get('url', ''))} |"
            )
        if not relevant:
            lines.append("| — | — | — | — | — | — | — | — | No recurring trend requires review |")
    coverage_rank = sorted(rows, key=lambda r: (-number(r, "advertised_unique"), -number(r, "corroborated"), -number(r, "parsed"), r.get("url", "")))
    lines += ["", "## Highest order-independent per-feed connection-profile coverage", "", "| Advertised unique profiles | First-winner | Corroborated | Parsed | Status | Source |", "|---:|---:|---:|---:|---|---|"]
    coverage_positive = [r for r in coverage_rank if number(r, "advertised_unique") > 0][:15]
    if not coverage_positive: lines.append("| — | — | — | — | — | No advertised profiles |")
    for r in coverage_positive:
        lines.append(f"| {number(r, 'advertised_unique'):,} | {number(r, 'unique'):,} | {number(r, 'corroborated'):,} | {number(r, 'parsed'):,} | "
                     f"{cell(r.get('status', ''))} | {cell(r.get('url', ''))} |")
    rank = sorted(rows, key=lambda r: (-number(r, "unique"), -number(r, "parsed"), r.get("url", "")))
    lines += ["", "## Highest first-winner connection-profile contribution (order-dependent attribution)", "", "| Unique profiles | Corroborated | Parsed | Extracted | Status | Source |", "|---:|---:|---:|---:|---|---|"]
    positive = [r for r in rank if number(r, "unique") > 0][:15]
    if not positive: lines.append("| — | — | — | — | — | No positive first-winner contributions |")
    for r in positive:
        lines.append(f"| {number(r, 'unique'):,} | {number(r, 'corroborated'):,} | {number(r, 'parsed'):,} | {number(r, 'extracted_lines'):,} | "
                     f"{cell(r.get('status', ''))} | {cell(r.get('url', ''))} |")
    groups = defaultdict(lambda: {"sources": 0, "parsed": 0, "advertised_unique": 0, "unique": 0, "corroborated": 0, "failures": 0})
    for r in rows:
        x = groups[group_source(r.get("url", ""))]
        x["sources"] += 1
        x["parsed"] += number(r, "parsed")
        x["advertised_unique"] += number(r, "advertised_unique")
        x["unique"] += number(r, "unique")
        x["corroborated"] += number(r, "corroborated")
        x["failures"] += int((r.get("status") or "").strip() == "fetch-failed")
    lines += ["", "## Repository/host contribution", "", "| Advertised unique associations | First-winner unique | Corroborated | Parsed | Feeds | Fetch failures | Source group |", "|---:|---:|---:|---:|---:|---:|---|"]
    group_rank = sorted(groups.items(), key=lambda kv: (-kv[1]["advertised_unique"], -kv[1]["corroborated"], -kv[1]["parsed"], kv[0]))
    for name, x in group_rank[:15]:
        lines.append(f"| {x['advertised_unique']:,} | {x['unique']:,} | {x['corroborated']:,} | {x['parsed']:,} | {x['sources']:,} | {x['failures']:,} | {cell(name)} |")

    first_winner_group_rank = sorted(groups.items(), key=lambda kv: (-kv[1]["unique"], -kv[1]["corroborated"], -kv[1]["parsed"], kv[0]))
    positive_group_total = sum(x["unique"] for x in groups.values())
    top_group_total = sum(x["unique"] for _, x in first_winner_group_rank[:3])
    largest_group_name, largest_group = first_winner_group_rank[0] if first_winner_group_rank else ("(none)", {"unique": 0})
    largest_share = largest_group["unique"] / positive_group_total if positive_group_total else 0.0
    top_three_share = top_group_total / positive_group_total if positive_group_total else 0.0
    lines += ["", "## Source concentration", "",
              "Concentration is based on first-contributor unique counts grouped by upstream repository/host. "
              "It is a review signal, not proof that a feed is redundant or unhealthy. The counts reflect first-winner "
              "endpoint-auth node identities before downstream network-safety and publication filters.", "",
              f"- Largest first-winner group: **{cell(largest_group_name)}** — **{largest_share:.1%}** of attributed unique configurations",
              f"- Top three groups combined: **{top_three_share:.1%}**"]
    if largest_share > 0.25:
        lines.append("- **Review warning:** one upstream group contributes more than 25% of attributed unique configurations; check whether its output dominates candidate diversity.")
    if top_three_share > 0.55:
        lines.append("- **Review warning:** the top three upstream groups contribute more than 55%; seek genuinely independent sources before expanding redundant mirrors.")

    bad = [r for r in rows if (r.get("status") or "").strip() in BAD]
    order = {"fetch-failed": 0, "empty-body": 1, "fetched-but-unparsed": 2,
             "provider-failed-or-unparsed": 3, "extracted-but-rejected": 4,
             "healthy-with-provider-errors": 5}
    bad.sort(key=lambda r: (order.get((r.get("status") or "").strip(), 99), -number(r, "raw_bytes"), r.get("url", "")))
    lines += ["", "## Sources to review", "", "| Status | HTTP | Parsed | Extracted | Bytes | Source |", "|---|---:|---:|---:|---:|---|"]
    for r in bad[:25]:
        lines.append(f"| {cell(r.get('status', ''))} | {number(r, 'last_http_status') or '—'} | "
                     f"{number(r, 'parsed'):,} | {number(r, 'extracted_lines'):,} | "
                     f"{number(r, 'raw_bytes'):,} | {cell(r.get('url', ''))} |")
    if not bad: lines.append("| — | — | — | — | — | No source status requires review |")
    if slow_fetch:
        lines += ["", "## Slowest source fetch/provider processing", "", "| Time (ms) | Parsed | Unique | Status | Source |", "|---:|---:|---:|---|---|"]
        for r in slow_fetch:
            lines.append(f"| {number(r, 'fetch_elapsed_ms'):,} | {number(r, 'parsed'):,} | {number(r, 'unique'):,} | {cell(r.get('status', ''))} | {cell(r.get('url', ''))} |")
    if slow_parse:
        lines += ["", "## Slowest source parsing/deduplication", "", "| Time (ms) | Parsed | Unique | Status | Source |", "|---:|---:|---:|---|---|"]
        for r in slow_parse:
            lines.append(f"| {number(r, 'parse_elapsed_ms'):,} | {number(r, 'parsed'):,} | {number(r, 'unique'):,} | {cell(r.get('status', ''))} | {cell(r.get('url', ''))} |")
    return "\n".join(lines) + "\n"

def self_test() -> None:
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        path = pathlib.Path(tmp) / "source-health.csv"
        path.write_text(
            "url,fetch_successes,raw_bytes,raw_lines,extracted_lines,parsed,advertised_unique,unique,corroborated,provider_successes,provider_failures,fetch_elapsed_ms,parse_elapsed_ms,last_http_status,status\n"
            '"https://raw.githubusercontent.com/alpha/repo/main/a.txt",1,1000,100,40,35,30,20,0,2,0,100,20,200,healthy\n'
            '"https://raw.githubusercontent.com/alpha/repo/main/b.txt",1,500,50,20,20,20,0,3,0,1,300,80,200,healthy-with-provider-errors\n'
            '"https://raw.githubusercontent.com/beta/repo/main/nodes.txt",1,900,60,30,25,100,0,0,0,0,200,40,200,healthy\n'
            '"https://example.test/feed",0,0,0,0,0,0,0,0,0,0,10,0,404,fetch-failed\n', encoding="utf-8")
        trends = pathlib.Path(tmp) / "source-health-trends.csv"
        trends.write_text(
            "url,snapshots_seen,fetch_failed_runs,permanent_http_failure_runs,latest_http_status,unparsed_runs,provider_failure_runs,classification,latest_parsed,latest_unique,latest_corroborated\n"
            "https://example.test/feed,14,8,8,404,0,0,recurring-permanent-http-failure,0,0,0\n",
            encoding="utf-8",
        )
        report = render(path, trends)
        assert "Cross-run source-health trends" in report
        assert "recurring-permanent-http-failure" in report
        assert "Permanent HTTP fetch failures" in report
        assert "404" in report
        assert "Sources listed: **4**" in report
        assert "github.com/alpha/repo" in report
        assert "Highest order-independent per-feed connection-profile coverage" in report
        assert "Highest first-winner connection-profile contribution (order-dependent attribution)" in report
        assert "Per-feed advertised unique connection-profile associations (order-independent)" in report
        assert "First-winner unique connection-profile contributions (source-order dependent)" in report
        assert "DNS/IP alias collapse" not in report
        assert "## Source concentration" in report
        assert "Largest first-winner group: **github.com/alpha/repo**" in report and "**100.0%**" in report
        assert "more than 25%" in report
        assert "fetch-failed" in report and "20" in report
        assert "Parsed sources adding no first-contributor nodes this run: **2**" in report
        assert "Of those, sources adding independent corroboration: **1**" in report
        assert "Distinct-source connection-profile corroboration associations: **3**" in report
        assert "Slowest source fetch/provider processing" in report
        assert "Slowest source parsing/deduplication" in report
        print("Source-health summary self-tests passed.")

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", default="sub/diagnostics/source-health.csv")
    parser.add_argument("--output")
    parser.add_argument("--trends", help="optional cross-run source-health trends CSV")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    try:
        report = render(pathlib.Path(args.input), pathlib.Path(args.trends) if args.trends else None)
        if args.output:
            out = pathlib.Path(args.output)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(report, encoding="utf-8")
        else:
            print(report)
        if "was not produced" in report or "Incomplete CSV schema" in report:
            print("WARNING: source-health summary is incomplete.", file=sys.stderr)
        else:
            print(f"Source-health summary generated from {args.input}.", file=sys.stderr)
        return 0
    except (OSError, csv.Error) as exc:
        print(f"Could not summarize source health: {exc}", file=sys.stderr)
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
