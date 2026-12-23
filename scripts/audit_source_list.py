#!/usr/bin/env python3
"""Report full-window zero-value source candidates without blocking production collection.

This audit is advisory. It never edits/reorders the configured source list and never
fails a collection merely because a maintenance candidate has matured.
"""
from __future__ import annotations

import argparse
import json
import math
import pathlib
import sys

from check_source_list import SourceListError, canonical_source_url, extract_source_urls


METRICS = ("advertised_unique", "unique", "corroborated", "parsed", "fetch_successes")


def unavailable(status: str, message: str, snapshot_count: int = 0) -> dict:
    return {
        "status": status,
        "message": message,
        "snapshot_count": snapshot_count,
        "window_size": 0,
        "candidates": [],
        "incomplete_sources": 0,
        "recurring": {
            "fetch_failed": [], "empty_body": [], "unparsed": [],
            "rejected": [], "provider_failures": [], "corroborating": [],
        },
    }


def evaluate_history(
    configured_urls: list[str],
    history: dict,
    identity_version: str,
    minimum_snapshots: int = 14,
) -> dict:
    if minimum_snapshots < 1:
        raise ValueError("minimum_snapshots must be at least 1")
    if isinstance(history, dict) and history.get("status") in {"unavailable", "invalid"} and "schema_version" not in history:
        return history
    if not isinstance(history, dict) or history.get("schema_version") != 1:
        return unavailable("invalid", "Unsupported or malformed source-health history schema.")
    snapshots = history.get("snapshots")
    if not isinstance(snapshots, list):
        return unavailable("invalid", "Source-health history has no valid snapshots list.")
    if history.get("identity_version") != identity_version:
        return unavailable(
            "identity-mismatch",
            "History identity policy does not match the current collector policy; no retirement decisions were made.",
            len(snapshots),
        )
    if len(snapshots) < minimum_snapshots:
        return unavailable(
            "warming-up",
            f"Only {len(snapshots)} compatible snapshots are available; {minimum_snapshots} are required.",
            len(snapshots),
        )

    window = snapshots[-minimum_snapshots:]
    snapshot_keys: set[str] = set()
    source_maps: list[dict[str, dict]] = []
    for index, snapshot in enumerate(window, start=1):
        if not isinstance(snapshot, dict) or not isinstance(snapshot.get("sources"), dict):
            return unavailable("invalid", f"Snapshot {index} is malformed.", len(snapshots))
        if snapshot.get("identity_version") != identity_version:
            return unavailable(
                "identity-mismatch",
                f"Snapshot {index} uses a different identity policy; no retirement decisions were made.",
                len(snapshots),
            )
        # Older snapshots have no snapshot_id; their UTC capture time is their identity.
        snapshot_key = str(snapshot.get("snapshot_id") or snapshot.get("captured_at_utc") or "").strip()
        if not snapshot_key or snapshot_key in snapshot_keys:
            return unavailable(
                "invalid",
                f"Snapshot {index} has a missing or duplicate run identity; no retirement decisions were made.",
                len(snapshots),
            )
        snapshot_keys.add(snapshot_key)

        canonical_sources: dict[str, dict] = {}
        for source_url, record in snapshot["sources"].items():
            if not isinstance(source_url, str) or not isinstance(record, dict):
                return unavailable("invalid", f"Snapshot {index} contains a malformed source record.", len(snapshots))
            key = canonical_source_url(source_url)
            if key in canonical_sources:
                return unavailable(
                    "ambiguous",
                    f"Snapshot {index} contains multiple aliases for the same source URL; no retirement decisions were made.",
                    len(snapshots),
                )
            canonical_sources[key] = record
        source_maps.append(canonical_sources)

    candidates = []
    incomplete_sources = 0
    recurring = {
        "fetch_failed": [], "empty_body": [], "unparsed": [],
        "rejected": [], "provider_failures": [], "corroborating": [],
    }
    issue_threshold = max(2, math.ceil(minimum_snapshots * 0.80))

    def issue_summary(url: str, records: list[dict], count: int) -> dict:
        return {
            "url": url,
            "occurrences": count,
            "snapshots": len(records),
            "latest_status": records[-1]["status"],
            "total_parsed": sum(record["parsed"] for record in records),
            "total_first_winner": sum(record["unique"] for record in records),
            "total_corroborated": sum(record["corroborated"] for record in records),
        }

    for url in configured_urls:
        key = canonical_source_url(url)
        records = [source_map[key] for source_map in source_maps if key in source_map]
        # Require this URL to be present in every snapshot in the rolling window.
        if len(records) != minimum_snapshots:
            incomplete_sources += 1
            continue

        valid = True
        for record in records:
            if not isinstance(record.get("status"), str) or not record.get("status", "").strip():
                valid = False
                break
            for metric in METRICS:
                value = record.get(metric)
                if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                    valid = False
                    break
            if not valid:
                break
        if not valid:
            incomplete_sources += 1
            continue

        advertised = sum(record["advertised_unique"] for record in records)
        unique = sum(record["unique"] for record in records)
        corroborated = sum(record["corroborated"] for record in records)

        fetch_failed = sum(
            record["status"] == "fetch-failed" or record["fetch_successes"] == 0
            for record in records
        )
        empty_body_count = sum(record["status"] == "empty-body" for record in records)
        unparsed_count = sum(record["status"] == "fetched-but-unparsed" for record in records)
        rejected_count = sum(record["status"] == "extracted-but-rejected" for record in records)
        provider_failure_count = sum(
            record["provider_failures"] > 0 or
            record["status"] in {"provider-failed-or-unparsed", "healthy-with-provider-errors"}
            for record in records
        )
        for category, count in (
            ("fetch_failed", fetch_failed), ("empty_body", empty_body_count),
            ("unparsed", unparsed_count), ("rejected", rejected_count),
            ("provider_failures", provider_failure_count),
        ):
            if count >= issue_threshold:
                recurring[category].append(issue_summary(url, records, count))
        if corroborated > 0:
            recurring["corroborating"].append(issue_summary(
                url, records, sum(record["corroborated"] > 0 for record in records)
            ))

        if advertised > 0 and unique == 0 and corroborated == 0:
            candidates.append({
                "url": url,
                "snapshots": len(records),
                "fetch_successes": sum(record["fetch_successes"] > 0 for record in records),
                "parse_successes": sum(record["parsed"] > 0 for record in records),
                "average_parsed": round(sum(record["parsed"] for record in records) / len(records), 2),
                "average_advertised_unique": round(advertised / len(records), 2),
                "total_first_winner": unique,
                "total_corroborated": corroborated,
                "statuses": sorted({record["status"] for record in records}),
            })

    return {
        "status": "ready",
        "message": "The full compatible rolling window was evaluated successfully.",
        "snapshot_count": len(snapshots),
        "window_size": minimum_snapshots,
        "candidates": candidates,
        "incomplete_sources": incomplete_sources,
        "recurring": recurring,
    }


def render_report(result: dict, configured_count: int, identity_version: str) -> str:
    lines = [
        "# Source-list maintenance audit",
        "",
        f"- Configured source URLs: **{configured_count:,}**",
        f"- Identity policy: **{identity_version}**",
        f"- History status: **{result['status']}**",
        f"- Snapshots available: **{result['snapshot_count']}**",
    ]
    if result["window_size"]:
        lines.append(f"- Complete rolling window checked: **{result['window_size']} snapshots**")
    lines.extend([
        f"- Full-history zero-value candidates: **{len(result['candidates'])}**",
        f"- Sources without a complete, valid observation window: **{result['incomplete_sources']}**",
        "",
        result["message"],
        "",
        "## Recurring source-health signals",
        "",
        "These full-window categories are separate from the zero-winner retirement candidates. Fetch failures and empty bodies are availability signals; unparsed/rejected content needs parser review; provider failures need nested-feed review. No category is removed automatically.",
        "",
    ])
    recurring = result.get("recurring", {})
    recurring_labels = (
        ("fetch_failed", "Recurring fetch failures"),
        ("empty_body", "Persistent empty bodies"),
        ("unparsed", "Recurring fetched-but-unparsed content"),
        ("rejected", "Recurring extracted-but-rejected content"),
        ("provider_failures", "Recurring nested-provider failures"),
        ("corroborating", "Sources with independent corroboration"),
    )
    for key, label in recurring_labels:
        items = recurring.get(key, [])
        lines.append(f"- {label}: **{len(items)}**")
        for item in items[:10]:
            lines.append(
                f"  - {item['url']} — {item['occurrences']}/{item['snapshots']} snapshots; "
                f"latest={item['latest_status']}; first-winner={item['total_first_winner']}; "
                f"corroborated={item['total_corroborated']}."
            )
    lines.extend([
        "",
        "**Operational contract:** this report is advisory. A newly matured candidate never blocks a production collection and is never removed or reordered automatically. Review the full source history and upstream-group coverage before changing the source list.",
        "",
    ])
    if result["candidates"]:
        lines.extend([
            "## Review candidates",
            "",
            "| Feed | Window | Fetch success | Parse success | Avg. parsed | Avg. advertised unique | Winner total | Corroboration total |",
            "|---|---:|---:|---:|---:|---:|---:|---:|",
        ])
        for item in result["candidates"]:
            lines.append(
                f"| {item['url']} | {item['snapshots']}/{result['window_size']} "
                f"| {item['fetch_successes']}/{item['snapshots']} "
                f"| {item['parse_successes']}/{item['snapshots']} "
                f"| {item['average_parsed']:,.2f} "
                f"| {item['average_advertised_unique']:,.2f} "
                f"| {item['total_first_winner']} | {item['total_corroborated']} |"
            )
        statuses = sorted({status for item in result["candidates"] for status in item["statuses"]})
        lines.append("")
        lines.append("Statuses observed: " + ", ".join(statuses) + ".")
    else:
        lines.extend(["## Review candidates", "", "No configured feed currently meets the full-window zero-value criteria."])
    lines.extend([
        "",
        "## Exact review criteria",
        "",
        "A candidate must be present in every snapshot of the compatible rolling window, have valid non-negative metrics in every observation, advertise at least one endpoint-auth profile over the window, and have exactly zero first-winner and independent source-group corroboration totals.",
        "",
        "Latest-run labels such as overlap-only or healthy are descriptive only; they do not determine eligibility. Missing or malformed metrics never count as zero.",
        "",
    ])
    return "\n".join(lines)


def write_report(path: pathlib.Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(content, encoding="utf-8")
    temporary.replace(path)


def read_history(path: pathlib.Path) -> dict:
    if not path.is_file():
        return unavailable("unavailable", f"History file is not present yet: {path}")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return unavailable("invalid", f"Could not read source-health history: {exc}")


def self_test() -> None:
    candidate = "https://raw.githubusercontent.com/example/provider/main/nodes.txt"
    winner = "https://raw.githubusercontent.com/example/provider/main/winner.txt"
    corroborator = "https://raw.githubusercontent.com/example/provider/main/corroborator.txt"
    incomplete = "https://raw.githubusercontent.com/example/provider/main/incomplete.txt"
    dead_fetch = "https://raw.githubusercontent.com/example/provider/main/dead-fetch.txt"
    empty_body = "https://raw.githubusercontent.com/example/provider/main/empty-body.txt"
    unparsed_feed = "https://raw.githubusercontent.com/example/provider/main/unparsed.txt"
    rejected_feed = "https://raw.githubusercontent.com/example/provider/main/rejected.txt"
    provider_failure = "https://raw.githubusercontent.com/example/provider/main/provider-failure.txt"
    identity = "endpoint-auth-v1"

    def record(advertised: int = 10, unique: int = 0, corroborated: int = 0,
               status: str = "healthy", fetch_successes: int = 1,
               parsed: int = 10, provider_failures: int = 0) -> dict:
        return {
            "fetch_successes": fetch_successes,
            "parsed": parsed,
            "advertised_unique": advertised,
            "unique": unique,
            "corroborated": corroborated,
            "provider_failures": provider_failures,
            "status": status,
        }

    snapshots = []
    for index in range(14):
        sources = {
            candidate: record(),
            winner: record(unique=1 if index == 0 else 0),
            corroborator: record(corroborated=1 if index == 13 else 0),
            dead_fetch: record(advertised=0, status="fetch-failed", fetch_successes=0, parsed=0),
            empty_body: record(advertised=0, status="empty-body", parsed=0),
            unparsed_feed: record(advertised=0, status="fetched-but-unparsed", parsed=0),
            rejected_feed: record(advertised=0, status="extracted-but-rejected", parsed=0),
            provider_failure: record(advertised=0, status="healthy-with-provider-errors",
                                     parsed=0, provider_failures=1),
        }
        if index < 13:
            sources[incomplete] = record()
        snapshots.append({
            "captured_at_utc": f"2026-12-{index + 1:02d}T00:00:00Z",
            "identity_version": identity,
            "sources": sources,
        })

    urls = [candidate, winner, corroborator, incomplete, dead_fetch, empty_body,
            unparsed_feed, rejected_feed, provider_failure]
    thirteen = evaluate_history(urls, {
        "schema_version": 1,
        "identity_version": identity,
        "snapshots": snapshots[:13],
    }, identity, 14)
    if thirteen["candidates"]:
        raise AssertionError("a source must not qualify before a full 14-snapshot window")

    result = evaluate_history(urls, {
        "schema_version": 1,
        "identity_version": identity,
        "snapshots": snapshots,
    }, identity, 14)
    if [item["url"] for item in result["candidates"]] != [candidate]:
        raise AssertionError("only the full-window zero-winner, zero-corroboration source should qualify")
    if result["incomplete_sources"] != 1:
        raise AssertionError("a source missing from one snapshot must not qualify")
    recurring = result["recurring"]
    for category, url in (
        ("fetch_failed", dead_fetch), ("empty_body", empty_body),
        ("unparsed", unparsed_feed), ("rejected", rejected_feed),
        ("provider_failures", provider_failure),
    ):
        if [item["url"] for item in recurring[category]] != [url]:
            raise AssertionError(f"14/14 {category} evidence must appear in its own report category")

    malformed = json.loads(json.dumps(snapshots))
    malformed[4]["sources"][candidate].pop("corroborated")
    malformed_result = evaluate_history(urls, {
        "schema_version": 1, "identity_version": identity, "snapshots": malformed,
    }, identity, 14)
    if malformed_result["candidates"]:
        raise AssertionError("missing corroboration metrics must never be interpreted as zero")

    duplicate = json.loads(json.dumps(snapshots))
    duplicate[-1]["captured_at_utc"] = duplicate[-2]["captured_at_utc"]
    duplicate_result = evaluate_history(urls, {
        "schema_version": 1, "identity_version": identity, "snapshots": duplicate,
    }, identity, 14)
    if duplicate_result["status"] != "invalid" or duplicate_result["candidates"]:
        raise AssertionError("duplicate snapshot identities must invalidate retirement analysis")

    mismatch = evaluate_history(urls, {
        "schema_version": 1, "identity_version": "old-policy", "snapshots": snapshots,
    }, identity, 14)
    if mismatch["status"] != "identity-mismatch" or mismatch["candidates"]:
        raise AssertionError("incompatible identity-policy history must not qualify sources")
    print("Source-list maintenance audit self-tests passed: 13-to-14 rollover, full-window completeness, independent corroboration, recurring fetch/empty/unparsed/rejected/provider signals, strict metrics, duplicate snapshots and identity-version isolation.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workflow", type=pathlib.Path, default=pathlib.Path(".github/workflows/collect.yml"))
    parser.add_argument("--history", type=pathlib.Path, default=pathlib.Path("state/source-health-history.json"))
    parser.add_argument("--identity-version", default="endpoint-auth-v1")
    parser.add_argument("--minimum-history-snapshots", type=int, default=14)
    parser.add_argument("--report", type=pathlib.Path)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    try:
        if args.self_test:
            self_test()
            return 0
        urls = extract_source_urls(args.workflow.read_text(encoding="utf-8"))
        history = read_history(args.history)
        result = evaluate_history(urls, history, args.identity_version, args.minimum_history_snapshots)
        report = render_report(result, len(urls), args.identity_version)
        if args.report:
            write_report(args.report, report)
        print(
            f"Source-list maintenance audit: {result['status']}; "
            f"{len(result['candidates'])} candidate(s) in a {result['window_size']}-snapshot window."
        )
        if result["status"] != "ready":
            print(f"::warning::Source-list history audit unavailable: {result['message']}")
        for item in result["candidates"]:
            print(f"::warning::Full-window source maintenance candidate; review manually: {item['url']}")
        # Candidates and missing history are advisory. Structural source-list validation
        # remains the responsibility of check_source_list.py.
        return 0
    except Exception as exc:
        # The maintenance report is intentionally fail-open: even an unexpected
        # audit/runtime problem must not block collection. Its self-test remains
        # fail-closed so CI still catches implementation defects.
        if args.self_test:
            raise
        print(f"::warning::Source-list maintenance audit could not run: {exc}", file=sys.stderr)
        if args.report is not None:
            try:
                write_report(
                    args.report,
                    "# Source-list maintenance audit\n\n"
                    "The advisory audit could not complete; no source-retirement decision was made. "
                    "Collection is allowed to continue.\n",
                )
            except Exception as report_exc:
                print(f"::warning::Could not write advisory source-list report: {report_exc}", file=sys.stderr)
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
