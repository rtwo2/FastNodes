#!/usr/bin/env python3
"""Track bounded per-source health across full collection runs.

The trend file is diagnostic only: it never disables/removes a feed or changes ranking.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import os
import pathlib
import sys
from datetime import datetime, timezone

SCHEMA_VERSION = 1
NUMERIC_FIELDS = (
    "fetch_successes", "raw_bytes", "raw_lines", "extracted_lines", "parsed", "advertised_unique", "unique",
    "corroborated", "provider_successes", "provider_failures", "fetch_elapsed_ms", "parse_elapsed_ms",
    "last_http_status",
)
# Every field used by trend eligibility or reporting must be present and parse cleanly.
# A malformed corroboration count must never silently become zero.
REQUIRED = {"url", "status", *NUMERIC_FIELDS}
OUTPUT_FIELDS = (
    "url", "snapshots_seen", "fetch_success_runs", "fetch_failed_runs", "permanent_http_failure_runs",
    "latest_http_status", "parse_success_runs", "unparsed_runs", "provider_failure_runs",
    "parsed_zero_unique_runs", "corroborating_runs", "latest_status", "latest_parsed",
    "latest_unique", "latest_advertised_unique", "latest_corroborated",
    "average_parsed", "average_unique", "average_advertised_unique", "advertised_unique_observed_runs",
    "average_corroborated", "latest_fetch_elapsed_ms", "max_fetch_elapsed_ms",
    "latest_parse_elapsed_ms", "classification", "last_seen_utc", "present_in_latest_run",
    "identity_version",
)


class TrendError(Exception):
    pass


def now_utc() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def read_source_csv(path: pathlib.Path) -> dict[str, dict]:
    if not path.is_file():
        raise TrendError(f"source-health CSV does not exist: {path}")
    with path.open("r", encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        fields = set(reader.fieldnames or [])
        missing = REQUIRED - fields
        if missing:
            raise TrendError("source-health CSV is missing columns: " + ", ".join(sorted(missing)))
        result: dict[str, dict] = {}
        for line_number, row in enumerate(reader, start=2):
            if not row or all(not str(value or "").strip() for value in row.values()):
                continue
            url = (row.get("url") or "").strip()
            if not url:
                raise TrendError(f"source-health CSV has an empty URL at line {line_number}")
            if url in result:
                raise TrendError(f"source-health CSV contains duplicate source URL at line {line_number}: {url}")
            normalized = {}
            for key in NUMERIC_FIELDS:
                raw_value = row.get(key)
                if raw_value is None or not str(raw_value).strip():
                    raise TrendError(f"source-health CSV has a missing {key} value at line {line_number}")
                try:
                    value = int(str(raw_value).strip())
                except (ValueError, TypeError) as exc:
                    raise TrendError(
                        f"source-health CSV has an invalid {key} value at line {line_number}: {raw_value!r}"
                    ) from exc
                if value < 0:
                    raise TrendError(f"source-health CSV has a negative {key} value at line {line_number}")
                normalized[key] = value
            status = (row.get("status") or "").strip()
            if not status:
                raise TrendError(f"source-health CSV has an empty status at line {line_number}")
            normalized["status"] = status
            result[url] = normalized
    if not result:
        raise TrendError("source-health CSV contains no source rows")
    return result


def load_history(path: pathlib.Path) -> dict:
    if not path.exists():
        return {"schema_version": SCHEMA_VERSION, "snapshots": []}
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise TrendError(f"could not read source-health history {path}: {exc}") from exc
    if not isinstance(value, dict) or value.get("schema_version") != SCHEMA_VERSION or not isinstance(value.get("snapshots"), list):
        raise TrendError(f"source-health history has an unsupported schema: {path}")
    for snapshot in value["snapshots"]:
        if not isinstance(snapshot, dict) or not isinstance(snapshot.get("sources"), dict):
            raise TrendError(f"source-health history contains a malformed snapshot: {path}")
        # Additive diagnostics must not discard the existing 14-run history.
        # Older schema-1 snapshots predate HTTP-status capture; zero means unknown.
        for record in snapshot["sources"].values():
            if isinstance(record, dict):
                record.setdefault("last_http_status", 0)
    return value


def classify(values: list[dict], latest: dict, fetch_failures: int, parse_successes: int,
             parsed_zero_unique: int, provider_failure_runs: int = 0) -> str:
    seen = len(values)
    recurring_threshold = max(2, math.ceil(seen * 0.30))
    # A successful fetch with no extractable lines can mean an empty provider
    # profile, a wrapper with no current nodes, or an unsupported container format.
    # It is not enough evidence to call this a parser bug. Keep the two observable
    # failure modes separate and label them neutrally.
    recurring_unparsed_feeds = sum(v["status"] == "fetched-but-unparsed" for v in values)
    recurring_rejected_content = sum(v["status"] == "extracted-but-rejected" for v in values)
    if recurring_unparsed_feeds >= 2 and latest["status"] == "fetched-but-unparsed":
        return "recurring-unparsed-feed"
    if recurring_rejected_content >= 2 and latest["status"] == "extracted-but-rejected":
        return "recurring-rejected-content"
    permanent_http_failures = sum(
        v["status"] == "fetch-failed"
        and 400 <= v.get("last_http_status", 0) <= 499
        and v.get("last_http_status", 0) not in {408, 429}
        for v in values
    )
    if permanent_http_failures >= recurring_threshold:
        return "recurring-permanent-http-failure"
    if fetch_failures >= recurring_threshold:
        return "recurring-fetch-failure"
    if provider_failure_runs >= recurring_threshold and (
        latest.get("provider_failures", 0) > 0 or
        latest["status"] in {"provider-failed-or-unparsed", "healthy-with-provider-errors"}
    ):
        return "recurring-provider-failure"
    if latest.get("unique", 0) == 0 and latest.get("corroborated", 0) > 0:
        return "corroborating"
    if latest.get("unique", 0) == 0 and latest.get("advertised_unique", 0) > 0:
        return "overlap-only"
    if parse_successes >= 3 and parsed_zero_unique >= max(3, math.ceil(seen * 0.75)):
        return "repeated-zero-unique"
    if latest["unique"] > 0:
        return "contributing"
    if parse_successes > 0:
        return "intermittent-no-unique"
    return "monitor"


def render_trends(snapshots: list[dict]) -> str:
    if not snapshots:
        return ""

    latest_snapshot = snapshots[-1]
    urls = sorted({url for snapshot in snapshots for url in snapshot["sources"]})
    rows = []
    for url in urls:
        observed = [
            (snapshot, snapshot["sources"][url])
            for snapshot in snapshots if url in snapshot["sources"]
        ]
        values = [value for _, value in observed]
        last_seen_snapshot, latest = observed[-1]
        present_in_latest_run = url in latest_snapshot["sources"]
        fetch_successes = sum(v["fetch_successes"] > 0 for v in values)
        fetch_failures = sum(v["status"] == "fetch-failed" for v in values)
        permanent_http_failure_runs = sum(
            v["status"] == "fetch-failed"
            and 400 <= v.get("last_http_status", 0) <= 499
            and v.get("last_http_status", 0) not in {408, 429}
            for v in values
        )
        parse_successes = sum(v["parsed"] > 0 for v in values)
        unparsed = sum(v["status"] in {"fetched-but-unparsed", "extracted-but-rejected"} for v in values)
        parsed_zero_unique = sum(v["parsed"] > 0 and v["unique"] == 0 for v in values)
        corroborating_runs = sum(v.get("corroborated", 0) > 0 for v in values)
        provider_failure_runs = sum(v.get("provider_failures", 0) > 0 for v in values)
        advertised_values = [v["advertised_unique"] for v in values if "advertised_unique" in v]
        classification = (
            classify(values, latest, fetch_failures, parse_successes,
                     parsed_zero_unique, provider_failure_runs)
            if present_in_latest_run else "removed-from-current-list"
        )
        rows.append({
            "url": url,
            "identity_version": latest_snapshot.get("identity_version", ""),
            "snapshots_seen": len(values),
            "fetch_success_runs": fetch_successes,
            "fetch_failed_runs": fetch_failures,
            "permanent_http_failure_runs": permanent_http_failure_runs,
            "latest_http_status": latest.get("last_http_status", 0),
            "parse_success_runs": parse_successes,
            "unparsed_runs": unparsed,
            "provider_failure_runs": provider_failure_runs,
            "parsed_zero_unique_runs": parsed_zero_unique,
            "corroborating_runs": corroborating_runs,
            "latest_status": latest["status"],
            "latest_parsed": latest["parsed"],
            "latest_unique": latest["unique"],
            "latest_advertised_unique": latest.get("advertised_unique", ""),
            "latest_corroborated": latest.get("corroborated", 0),
            "average_parsed": round(sum(v["parsed"] for v in values) / len(values), 2),
            "average_unique": round(sum(v["unique"] for v in values) / len(values), 2),
            "average_advertised_unique": round(sum(advertised_values) / len(advertised_values), 2) if advertised_values else "",
            "advertised_unique_observed_runs": len(advertised_values),
            "average_corroborated": round(sum(v.get("corroborated", 0) for v in values) / len(values), 2),
            "latest_fetch_elapsed_ms": latest.get("fetch_elapsed_ms", 0),
            "max_fetch_elapsed_ms": max(v.get("fetch_elapsed_ms", 0) for v in values),
            "latest_parse_elapsed_ms": latest.get("parse_elapsed_ms", 0),
            "classification": classification,
            "last_seen_utc": last_seen_snapshot.get("captured_at_utc", ""),
            "present_in_latest_run": "true" if present_in_latest_run else "false",
        })
    priority = {
        "recurring-unparsed-feed": 0,
        "recurring-rejected-content": 0,
        "recurring-permanent-http-failure": 1,
        "recurring-fetch-failure": 2,
        "recurring-provider-failure": 2,
        "corroborating": 3,
        "overlap-only": 4,
        "repeated-zero-unique": 5,
        "intermittent-no-unique": 5,
        "monitor": 6,
        "contributing": 7,
        "removed-from-current-list": 8,
    }
    rows.sort(key=lambda row: (
        priority.get(row["classification"], 99),
        -row["unparsed_runs"],
        -row["permanent_http_failure_runs"],
        -row["fetch_failed_runs"],
        -row["parsed_zero_unique_runs"],
        row["url"],
    ))
    import io
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=OUTPUT_FIELDS, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue()


def write_atomic(path: pathlib.Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(content, encoding="utf-8")
    temporary.replace(path)


def process(input_csv: pathlib.Path, history_path: pathlib.Path, output_csv: pathlib.Path,
            max_snapshots: int = 14, captured_at: str | None = None,
            identity_version: str | None = None, snapshot_id: str | None = None) -> dict:
    if max_snapshots < 1:
        raise TrendError("max-snapshots must be at least 1")
    if identity_version is not None and not identity_version.strip():
        raise TrendError("identity version must not be empty")
    sources = read_source_csv(input_csv)
    previous_history = load_history(history_path)
    previous_version = previous_history.get("identity_version")
    snapshots = list(previous_history["snapshots"])
    identity_reset = False
    if identity_version is not None and previous_version != identity_version:
        # Endpoint-key and effective-profile counts are not comparable. Also reset
        # legacy history that predates the explicit identity-version marker.
        snapshots = []
        identity_reset = True
    if identity_version is not None:
        for snapshot_index, previous_snapshot in enumerate(snapshots, start=1):
            if previous_snapshot.get("identity_version") != identity_version:
                raise TrendError(
                    f"source-health snapshot {snapshot_index} does not match identity policy {identity_version}"
                )
            for source_url, record in previous_snapshot["sources"].items():
                if not isinstance(record, dict):
                    raise TrendError(f"source-health history has a malformed record for {source_url}")
                for key in NUMERIC_FIELDS:
                    value = record.get(key)
                    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                        raise TrendError(
                            f"source-health history has a missing or invalid {key} metric for {source_url}; "
                            "refusing to treat incomplete history as zero"
                        )
                if not isinstance(record.get("status"), str) or not record["status"].strip():
                    raise TrendError(f"source-health history has a missing status for {source_url}")

    snapshot = {"captured_at_utc": captured_at or now_utc(), "sources": sources}
    if identity_version is not None:
        snapshot["identity_version"] = identity_version
    if snapshot_id:
        snapshot["snapshot_id"] = snapshot_id
        # GitHub keeps GITHUB_RUN_ID stable across reruns while incrementing
        # GITHUB_RUN_ATTEMPT. Key only by run ID so a rerun replaces the prior
        # observation instead of counting the same scheduled collection twice.
        snapshots = [item for item in snapshots if item.get("snapshot_id") != snapshot_id]
    snapshots.append(snapshot)
    snapshots = snapshots[-max_snapshots:]
    history = {"schema_version": SCHEMA_VERSION, "snapshots": snapshots}
    if identity_version is not None:
        history["identity_version"] = identity_version
    # Write the bounded history first, then the derived report. Both are replaced
    # atomically so interrupted runs never leave truncated JSON/CSV.
    write_atomic(history_path, json.dumps(history, ensure_ascii=False, indent=2) + "\n")
    write_atomic(output_csv, render_trends(snapshots))
    return {
        "snapshot_count": len(snapshots), "source_count": len(sources),
        "identity_reset": identity_reset,
    }


def self_test() -> None:
    import tempfile

    def create_csv(path: pathlib.Path, rows: list[tuple]) -> None:
        fields = [
            "url", "fetch_successes", "raw_bytes", "raw_lines", "extracted_lines", "parsed",
            "advertised_unique", "unique", "corroborated", "provider_successes", "provider_failures", "fetch_elapsed_ms",
            "parse_elapsed_ms", "last_http_status", "status",
        ]
        with path.open("w", encoding="utf-8", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(fields)
            writer.writerows(rows)

    unparsed_feed = "https://example.test/provider-profile-without-nodes.yaml"
    rejected_content = "https://example.test/invalid-node-lines.txt"
    redundant = "https://example.test/duplicate.txt"
    contributor = "https://example.test/useful.txt"
    provider_failure = "https://example.test/profile-with-providers.yaml"
    corroborator = "https://example.test/corroborator.txt"
    overlap_only = "https://example.test/overlap-only.txt"
    removed_feed = "https://example.test/removed-from-current-list.txt"
    dead_http_feed = "https://example.test/permanent-404.txt"
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        history = root / "state" / "source-health-history.json"
        output = root / "sub" / "diagnostics" / "source-health-trends.csv"
        for idx in range(3):
            source_csv = root / f"source-health-{idx}.csv"
            rows = [
                (unparsed_feed, 1, 1000, 20, 0, 0, 0, 0, 0, 0, 0, 100 + idx, 0, 200, "fetched-but-unparsed"),
                (rejected_content, 1, 1000, 20, 12, 0, 0, 0, 0, 0, 0, 90 + idx, 5, 200, "extracted-but-rejected"),
                (redundant, 1, 1000, 20, 15, 10, 0, 0, 0, 0, 0, 200 + idx, 20, 200, "healthy"),
                (contributor, 1, 1000, 20, 10, 10, 10, 4, 0, 0, 0, 50 + idx, 10, 200, "healthy"),
                (provider_failure, 1, 1200, 30, 0, 0, 0, 0, 0, 0, 2, 80 + idx, 10, 200, "provider-failed-or-unparsed"),
                (corroborator, 1, 1000, 20, 10, 10, 10, 0, 2, 0, 0, 70 + idx, 10, 200, "healthy"),
                (overlap_only, 1, 900, 20, 10, 10, 10, 0, 0, 0, 0, 60 + idx, 10, 200, "healthy"),
                (dead_http_feed, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 40, 0, 404, "fetch-failed"),
            ]
            if idx < 2:
                rows.append((removed_feed, 1, 500, 10, 5, 5, 0, 1, 0, 0, 0, 40, 4, 200, "healthy"))
            create_csv(source_csv, rows)
            if idx == 2:
                # Simulate the two pre-feature snapshots already stored on outputs:
                # missing advertised_unique must not be interpreted as a zero.
                legacy = json.loads(history.read_text(encoding="utf-8"))
                for snapshot in legacy["snapshots"]:
                    for source in snapshot["sources"].values():
                        source.pop("advertised_unique", None)
                        source.pop("last_http_status", None)
                history.write_text(json.dumps(legacy, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            process(source_csv, history, output, captured_at=f"2026-01-0{idx + 1}T00:00:00Z")
        with output.open("r", encoding="utf-8", newline="") as stream:
            rows = {r["url"]: r for r in csv.DictReader(stream)}
        assert rows[unparsed_feed]["classification"] == "recurring-unparsed-feed", rows[unparsed_feed]
        assert rows[rejected_content]["classification"] == "recurring-rejected-content", rows[rejected_content]
        assert rows[redundant]["classification"] == "repeated-zero-unique", rows[redundant]
        assert rows[overlap_only]["classification"] == "overlap-only", rows[overlap_only]
        assert rows[overlap_only]["average_advertised_unique"] == "10.0" and rows[overlap_only]["advertised_unique_observed_runs"] == "1", rows[overlap_only]
        assert rows[contributor]["classification"] == "contributing", rows[contributor]
        assert rows[provider_failure]["classification"] == "recurring-provider-failure", rows[provider_failure]
        assert rows[provider_failure]["provider_failure_runs"] == "3", rows[provider_failure]
        assert rows[corroborator]["classification"] == "corroborating", rows[corroborator]
        assert rows[corroborator]["latest_unique"] == "0" and rows[corroborator]["latest_corroborated"] == "2", rows[corroborator]
        assert rows[corroborator]["corroborating_runs"] == "3", rows[corroborator]
        assert rows[removed_feed]["classification"] == "removed-from-current-list", rows[removed_feed]
        assert rows[removed_feed]["present_in_latest_run"] == "false", rows[removed_feed]
        assert rows[removed_feed]["last_seen_utc"] == "2026-01-02T00:00:00Z", rows[removed_feed]
        # The two deliberately legacy snapshots have unknown HTTP status, not
        # inferred 404 evidence. Only the latest 404 is countable at this point.
        assert rows[dead_http_feed]["classification"] == "recurring-fetch-failure", rows[dead_http_feed]
        assert rows[dead_http_feed]["permanent_http_failure_runs"] == "1", rows[dead_http_feed]
        assert rows[dead_http_feed]["latest_http_status"] == "404", rows[dead_http_feed]
        persisted = json.loads(history.read_text(encoding="utf-8"))
        assert len(persisted["snapshots"]) == 3

        # Two further runs with actual 404 responses build sufficient post-feature
        # evidence for the distinct permanent-client-error classification.
        process(source_csv, history, output, captured_at="2026-01-04T00:00:00Z")
        process(source_csv, history, output, captured_at="2026-01-05T00:00:00Z")
        with output.open("r", encoding="utf-8", newline="") as stream:
            rows = {r["url"]: r for r in csv.DictReader(stream)}
        assert rows[dead_http_feed]["classification"] == "recurring-permanent-http-failure", rows[dead_http_feed]
        assert rows[dead_http_feed]["permanent_http_failure_runs"] == "3", rows[dead_http_feed]
        assert rows[dead_http_feed]["latest_http_status"] == "404", rows[dead_http_feed]
        persisted = json.loads(history.read_text(encoding="utf-8"))
        assert len(persisted["snapshots"]) == 5

        # Identity-policy changes invalidate comparisons across old endpoint/profile
        # counts and the new endpoint-auth node counts. Legacy history without a marker resets too.
        migrated = process(source_csv, history, output, captured_at="2026-01-04T00:00:00Z",
                           identity_version="endpoint-auth-v1")
        assert migrated["identity_reset"] and migrated["snapshot_count"] == 1, migrated
        migrated_history = json.loads(history.read_text(encoding="utf-8"))
        assert migrated_history["identity_version"] == "endpoint-auth-v1"
        assert migrated_history["snapshots"][0]["identity_version"] == "endpoint-auth-v1"
        with output.open("r", encoding="utf-8", newline="") as stream:
            migrated_rows = list(csv.DictReader(stream))
        assert migrated_rows and {row["identity_version"] for row in migrated_rows} == {"endpoint-auth-v1"}

        same_policy = process(source_csv, history, output, captured_at="2026-01-05T00:00:00Z",
                              identity_version="endpoint-auth-v1")
        assert not same_policy["identity_reset"] and same_policy["snapshot_count"] == 2, same_policy
        changed_policy = process(source_csv, history, output, captured_at="2026-01-06T00:00:00Z",
                                  identity_version="endpoint-auth-v2")
        assert changed_policy["identity_reset"] and changed_policy["snapshot_count"] == 1, changed_policy

        # Reprocessing the same Actions workflow run after a rerun is idempotent: it replaces its
        # existing snapshot rather than falsely advancing the maturity window.
        first_attempt = process(
            source_csv, history, output, captured_at="2026-01-07T00:00:00Z",
            identity_version="endpoint-auth-v2", snapshot_id="run-123",
        )
        second_attempt = process(
            source_csv, history, output, captured_at="2026-01-07T00:05:00Z",
            identity_version="endpoint-auth-v2", snapshot_id="run-123",
        )
        assert first_attempt["snapshot_count"] == second_attempt["snapshot_count"] == 2
        persisted_after_retry = json.loads(history.read_text(encoding="utf-8"))
        assert sum(snapshot.get("snapshot_id") == "run-123" for snapshot in persisted_after_retry["snapshots"]) == 1

        # Source-health data is an evidence record: missing or malformed metrics
        # must fail explicitly instead of being coerced into zero values.
        malformed_csv = root / "malformed-source-health.csv"
        malformed_row = (
            "https://example.test/malformed.csv", 1, 100, 10, 10, 10, 10, 0,
            "not-an-integer", 0, 0, 10, 1, 200, "healthy",
        )
        create_csv(malformed_csv, [malformed_row])
        try:
            read_source_csv(malformed_csv)
        except TrendError as exc:
            assert "corroborated" in str(exc), exc
        else:
            raise AssertionError("malformed corroboration metrics must not silently become zero")

        missing_column_csv = root / "missing-corroborated-source-health.csv"
        with missing_column_csv.open("w", encoding="utf-8", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow([
                "url", "fetch_successes", "raw_bytes", "raw_lines", "extracted_lines",
                "parsed", "advertised_unique", "unique", "provider_successes",
                "provider_failures", "fetch_elapsed_ms", "parse_elapsed_ms", "status",
            ])
            writer.writerow([
                "https://example.test/missing.csv", 1, 100, 10, 10, 10, 10, 0,
                0, 0, 10, 1, "healthy",
            ])
        try:
            read_source_csv(missing_column_csv)
        except TrendError as exc:
            assert "last_http_status" in str(exc), exc
        else:
            raise AssertionError("missing HTTP-status column must be rejected")
        print("Source-health trend self-tests passed: strict metrics, HTTP status tracking, permanent-4xx trends, additive legacy-history migration, idempotent snapshots, identity resets, removed feeds, parser/provider outcomes, and corroboration.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", default="sub/diagnostics/source-health.csv")
    parser.add_argument("--history", default="state/source-health-history.json")
    parser.add_argument("--output", default="sub/diagnostics/source-health-trends.csv")
    parser.add_argument("--max-snapshots", type=int, default=14)
    parser.add_argument("--identity-version-file", type=pathlib.Path,
                        help="reset trend history when this identity-policy marker changes")
    parser.add_argument("--snapshot-id",
                        help="stable GitHub workflow-run identifier; reruns replace the same observation")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    try:
        identity_version = None
        if args.identity_version_file:
            identity_version = args.identity_version_file.read_text(encoding="utf-8").strip()
            if not identity_version:
                raise TrendError(f"identity version file is empty: {args.identity_version_file}")
        snapshot_id = args.snapshot_id
        if snapshot_id is None:
            run_id = os.environ.get("GITHUB_RUN_ID")
            if run_id:
                snapshot_id = f"github-actions:{run_id}"
        stats = process(pathlib.Path(args.input), pathlib.Path(args.history),
                        pathlib.Path(args.output), args.max_snapshots,
                        identity_version=identity_version, snapshot_id=snapshot_id)
        if stats["identity_reset"]:
            print(f"Identity policy changed to {identity_version}; reset incompatible source-health trend history.")
        print(f"Tracked {stats['source_count']} sources across {stats['snapshot_count']} recent runs; wrote {args.output}.")
        print("Trend classifications are review hints only; no sources are automatically removed.")
        return 0
    except (OSError, ValueError, TrendError) as exc:
        print(f"Could not update source-health history: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
