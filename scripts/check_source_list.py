#!/usr/bin/env python3
"""Detect duplicate GitHub raw-file aliases in the prioritized collector source list."""
from __future__ import annotations

import argparse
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
    print("Source-list canonicalization self-tests passed.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workflow", type=pathlib.Path, default=pathlib.Path(".github/workflows/collect.yml"))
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
        print(f"Source list passed: {len(urls):,} unique source URLs; no duplicate GitHub raw-file aliases.")
        return 0
    except (OSError, SourceListError) as exc:
        print(f"Source-list validation failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
