#!/usr/bin/env python3
"""Detect duplicate GitHub raw-file aliases in the prioritized collector source list."""
from __future__ import annotations

import argparse
import csv
import io
import math
import pathlib
import re
import sys
from collections import defaultdict
from urllib.parse import urlsplit, urlunsplit


class SourceListError(Exception):
    pass


_URL_LINE = re.compile(r"^\s*(https?://\S+)\s*$")


def extract_source_urls(workflow_text: str) -> list[str]:
    lines = workflow_text.splitlines()
    marker_index = next(
        (index for index, line in enumerate(lines)
         if re.match(r"^\s*Sources:\s*\|\s*$", line)),
        None,
    )
    if marker_index is None:
        raise SourceListError("collect.yml does not contain the Sources: | block")

    marker_indent = len(lines[marker_index]) - len(lines[marker_index].lstrip())
    urls: list[str] = []
    for line_number, line in enumerate(lines[marker_index + 1:], marker_index + 2):
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        if indent <= marker_indent:
            break
        value = line.strip()
        if value.startswith("#"):
            continue
        match = _URL_LINE.fullmatch(value)
        if not match:
            raise SourceListError(
                f"Sources block line {line_number} is not a single HTTP(S) URL or comment: {value!r}"
            )
        urls.append(match.group(1))

    if not urls:
        raise SourceListError("Sources block contains no source URLs")
    return urls


def canonical_source_url(url: str) -> str:
    """Canonicalize equivalent GitHub raw URL routes and branch-ref spellings.

    These routes fetch the same file:
      raw.githubusercontent.com/owner/repo/main/path
      raw.githubusercontent.com/owner/repo/refs/heads/main/path
      github.com/owner/repo/raw/refs/heads/main/path

    File path and branch case remain significant. Query strings are preserved.
    """
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    # Remove only the leading URL separator. Preserve repeated/trailing path
    # separators because GitHub paths are case-sensitive and should not be
    # compatibility-normalized beyond the known raw-route aliases.
    raw_path = parsed.path[1:] if parsed.path.startswith("/") else parsed.path
    parts = raw_path.split("/") if raw_path else []

    if host == "github.com" and len(parts) >= 4 and parts[2].lower() == "raw":
        parts = parts[:2] + parts[3:]
        host = "raw.githubusercontent.com"

    if host == "raw.githubusercontent.com" and len(parts) >= 3:
        owner, repository = parts[0].lower(), parts[1].lower()
        remainder = parts[2:]
        if len(remainder) >= 3 and remainder[0:2] == ["refs", "heads"]:
            remainder = [remainder[2], *remainder[3:]]
        path = "/" + "/".join([owner, repository, *remainder])
        return urlunsplit(("https", "raw.githubusercontent.com", path, parsed.query, ""))

    # Non-GitHub sources are compared only by their literal URL spelling.
    return urlunsplit((parsed.scheme.lower(), parsed.netloc.lower(), parsed.path, parsed.query, ""))


def find_alias_duplicates(urls: list[str]) -> dict[str, list[str]]:
    by_identity: dict[str, list[str]] = defaultdict(list)
    for url in urls:
        by_identity[canonical_source_url(url)].append(url)
    return {key: values for key, values in by_identity.items() if len(values) > 1}


def find_history_zero_value_matches(
    urls: list[str],
    history_csv: str,
    minimum_snapshots: int = 14,
) -> list[str]:
    """Find feeds with no first-winner or independent-corroboration value over a full window.

    A feed is eligible only when the history is sufficiently complete, it has
    advertised profiles in at least one observed run, and both average
    first-winner contributions and average cross-source-group corroborations
    are exactly zero. Latest-run classification is deliberately not used:
    a feed may be overlap-only today but have useful corroboration in earlier runs.
    """
    if minimum_snapshots < 1:
        raise SourceListError("minimum history snapshots must be at least one")

    reader = csv.DictReader(io.StringIO(history_csv.lstrip("\ufeff")))
    required = {
        "url", "snapshots_seen", "advertised_unique_observed_runs",
        "average_unique", "average_corroborated",
    }
    missing = required - set(reader.fieldnames or [])
    if missing:
        raise SourceListError(
            "source-health history is missing columns: " + ", ".join(sorted(missing))
        )

    zero_value = set()
    for line_number, row in enumerate(reader, start=2):
        source_url = (row.get("url") or "").strip()
        if not source_url:
            continue
        try:
            snapshots_seen = int(row["snapshots_seen"])
            advertised_runs = int(row["advertised_unique_observed_runs"])
            average_unique = float(row["average_unique"])
            average_corroborated = float(row["average_corroborated"])
        except (KeyError, TypeError, ValueError) as exc:
            raise SourceListError(
                f"source-health history has invalid numeric data at line {line_number}"
            ) from exc
        if (
            snapshots_seen < 0
            or advertised_runs < 0
            or not math.isfinite(average_unique)
            or not math.isfinite(average_corroborated)
            or average_unique < 0
            or average_corroborated < 0
        ):
            raise SourceListError(
                f"source-health history has out-of-range values at line {line_number}"
            )
        if (
            snapshots_seen >= minimum_snapshots
            and advertised_runs > 0
            and average_unique == 0
            and average_corroborated == 0
        ):
            zero_value.add(canonical_source_url(source_url))

    return [
        url for url in urls
        if canonical_source_url(url) in zero_value
    ]


def self_test() -> None:
    cases = [
        (
            "https://raw.githubusercontent.com/Owner/Repo/refs/heads/main/folder/file.txt",
            "https://raw.githubusercontent.com/owner/repo/main/folder/file.txt",
            True,
        ),
        (
            "https://github.com/Owner/Repo/raw/refs/heads/main/folder/file.txt",
            "https://raw.githubusercontent.com/owner/repo/main/folder/file.txt",
            True,
        ),
        (
            "https://raw.githubusercontent.com/owner/repo/main/File.txt",
            "https://raw.githubusercontent.com/owner/repo/main/file.txt",
            False,
        ),
        (
            "https://raw.githubusercontent.com/owner/repo/main/folder//file.txt",
            "https://raw.githubusercontent.com/owner/repo/main/folder/file.txt",
            False,
        ),
        (
            "https://raw.githubusercontent.com/owner/repo/main/file.txt",
            "https://raw.githubusercontent.com/owner/repo/dev/file.txt",
            False,
        ),
        (
            "https://raw.githubusercontent.com/owner/repo/main/file.txt?format=1",
            "https://raw.githubusercontent.com/owner/repo/main/file.txt?format=2",
            False,
        ),
        (
            "https://raw.githubusercontent.com/owner/repo/main/file.txt#label",
            "https://raw.githubusercontent.com/owner/repo/main/file.txt",
            True,
        ),
    ]
    for left, right, expected_equal in cases:
        actual_equal = canonical_source_url(left) == canonical_source_url(right)
        if actual_equal != expected_equal:
            raise SourceListError(
                f"canonicalization regression: {left!r} / {right!r}; expected equal={expected_equal}"
            )
    fixture = [
        "https://raw.githubusercontent.com/Owner/Repo/refs/heads/main/a.txt",
        "https://raw.githubusercontent.com/owner/repo/main/a.txt",
        "https://raw.githubusercontent.com/owner/repo/main/b.txt",
    ]
    duplicates = find_alias_duplicates(fixture)
    if len(duplicates) != 1 or len(next(iter(duplicates.values()))) != 2:
        raise SourceListError("duplicate-detection regression")
    history_fixture = "\\ufeff" + """url,snapshots_seen,advertised_unique_observed_runs,average_unique,average_corroborated,classification
https://raw.githubusercontent.com/Owner/Repo/refs/heads/main/zero.txt,14,14,0,0,overlap-only
https://raw.githubusercontent.com/Owner/Repo/refs/heads/main/historically-useful.txt,14,14,0,1.5,overlap-only
https://raw.githubusercontent.com/Owner/Repo/refs/heads/main/new-source.txt,3,3,0,0,overlap-only
https://raw.githubusercontent.com/Owner/Repo/refs/heads/main/never-advertised.txt,14,0,0,0,monitor
"""
    history_urls = [
        "https://github.com/owner/repo/raw/refs/heads/main/zero.txt",
        "https://raw.githubusercontent.com/owner/repo/main/historically-useful.txt",
        "https://raw.githubusercontent.com/owner/repo/main/new-source.txt",
        "https://raw.githubusercontent.com/owner/repo/main/never-advertised.txt",
    ]
    matches = find_history_zero_value_matches(history_urls, history_fixture, minimum_snapshots=14)
    if matches != [history_urls[0]]:
        raise SourceListError(
            "full-history zero-value guard must ignore recent overlap labels when historic value exists"
        )
    print("Source-list canonicalization and full-history value self-tests passed.")



def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workflow", type=pathlib.Path, default=pathlib.Path(".github/workflows/collect.yml"))
    parser.add_argument("--history", type=pathlib.Path,
                        help="rolling source-health-trends.csv used to reject long-term overlap-only feeds")
    parser.add_argument("--minimum-history-snapshots", type=int, default=14,
                        help="minimum complete snapshot count before a zero-value feed is eligible (default: 14)")
    parser.add_argument("--max-history-zero-value", type=int,
                        help="maximum configured full-history feeds with zero winner and corroboration value (use 0 to forbid them)")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    try:
        if args.self_test:
            self_test()
        if not args.workflow.is_file():
            raise SourceListError(f"workflow file does not exist: {args.workflow}")
        urls = extract_source_urls(args.workflow.read_text(encoding="utf-8"))
        duplicates = find_alias_duplicates(urls)
        if duplicates:
            details = []
            for canonical, values in sorted(duplicates.items()):
                details.append(f"  canonical: {canonical}")
                details.extend(f"    - {value}" for value in values)
            raise SourceListError(
                f"found {sum(len(v) - 1 for v in duplicates.values())} duplicate GitHub raw URL alias(es):\n"
                + "\n".join(details)
            )
        if args.minimum_history_snapshots < 1:
            raise SourceListError("--minimum-history-snapshots must be at least one")
        if args.max_history_zero_value is not None and args.max_history_zero_value < 0:
            raise SourceListError("--max-history-zero-value must be zero or greater")
        if args.max_history_zero_value is not None and args.history is None:
            raise SourceListError("--max-history-zero-value requires --history")
        if args.history is not None:
            history_csv = args.history.read_text(encoding="utf-8-sig")
            matches = find_history_zero_value_matches(
                urls, history_csv, minimum_snapshots=args.minimum_history_snapshots
            )
            maximum = args.max_history_zero_value if args.max_history_zero_value is not None else 0
            if len(matches) > maximum:
                details = "\\n".join(f"  - {url}" for url in matches[:40])
                more = "" if len(matches) <= 40 else f"\\n  ... and {len(matches) - 40} more"
                raise SourceListError(
                    f"{len(matches)} configured feed(s) have zero first-winner and corroboration "
                    f"value across at least {args.minimum_history_snapshots} snapshots; "
                    f"maximum allowed is {maximum}. Remove or replace them before collection:\\n"
                    + details + more
                )
            print(
                f"Source-history value guard passed: {len(matches)} full-window zero-value feed(s) "
                f"(maximum {maximum}; minimum snapshots {args.minimum_history_snapshots}; {args.history})."
            )
        print(f"Source list passed: {len(urls):,} unique source URLs; no duplicate GitHub raw-file aliases.")
        return 0
    except (OSError, SourceListError) as exc:
        print(f"Source-list validation failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
