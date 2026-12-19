#!/usr/bin/env python3
"""Validate and acknowledge immutable collection snapshots queued for Telegram."""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import sys
from dataclasses import dataclass

QUEUE_ENTRY_RE = re.compile(r"^(?P<run_id>[1-9][0-9]*):(?P<attempt>[1-9][0-9]*):(?P<outputs_sha>[0-9a-f]{40})$")


class QueueError(Exception):
    pass


@dataclass(frozen=True)
class QueueEntry:
    run_id: int
    attempt: int
    outputs_sha: str

    @property
    def encoded(self) -> str:
        return f"{self.run_id}:{self.attempt}:{self.outputs_sha}"


def parse_queue_text(content: str) -> list[QueueEntry]:
    """Parse queue rows, preserving FIFO order and rejecting conflicting attempts."""
    rows: list[QueueEntry] = []
    seen: dict[tuple[int, int], str] = {}
    for line_number, raw in enumerate(content.splitlines(), start=1):
        value = raw.strip()
        if not value:
            continue
        match = QUEUE_ENTRY_RE.fullmatch(value)
        if not match:
            raise QueueError(f"invalid Telegram queue entry at line {line_number}")
        entry = QueueEntry(
            run_id=int(match.group("run_id")),
            attempt=int(match.group("attempt")),
            outputs_sha=match.group("outputs_sha"),
        )
        key = (entry.run_id, entry.attempt)
        previous_sha = seen.get(key)
        if previous_sha is not None:
            if previous_sha != entry.outputs_sha:
                raise QueueError(
                    f"collection run {entry.run_id} attempt {entry.attempt} "
                    "appears with conflicting outputs commits"
                )
            continue
        seen[key] = entry.outputs_sha
        rows.append(entry)
    return rows


def sha256_file(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def validate_manifest(manifest_path: pathlib.Path, snapshot_root: pathlib.Path,
                      entry: QueueEntry) -> None:
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise QueueError(f"Telegram snapshot manifest is unreadable: {type(exc).__name__}") from None
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
        raise QueueError("Telegram snapshot manifest has an unsupported schema")
    expected = {
        "collection_run_id": entry.run_id,
        "collection_run_attempt": entry.attempt,
        "outputs_sha": entry.outputs_sha,
    }
    for key, value in expected.items():
        if manifest.get(key) != value:
            raise QueueError(f"Telegram snapshot manifest does not match queued {key}")

    verified = snapshot_root / "verified.txt"
    latency = snapshot_root / "diagnostics" / "verified-latency.csv"
    if not verified.is_file() or not latency.is_file():
        raise QueueError("immutable Telegram snapshot is missing verified.txt or its Xray RTT sidecar")
    if manifest.get("verified_sha256") != sha256_file(verified):
        raise QueueError("immutable Telegram verified.txt does not match its manifest")
    if manifest.get("latency_sha256") != sha256_file(latency):
        raise QueueError("immutable Telegram Xray RTT sidecar does not match its manifest")
    if not re.fullmatch(r"[0-9a-f]{40}", str(manifest.get("collection_head_sha", ""))):
        raise QueueError("immutable Telegram snapshot manifest has an invalid collection head SHA")


def remove_processed(queue_path: pathlib.Path, processed_path: pathlib.Path,
                     output_path: pathlib.Path) -> int:
    queue = parse_queue_text(queue_path.read_text(encoding="utf-8") if queue_path.exists() else "")
    processed_text = processed_path.read_text(encoding="utf-8") if processed_path.exists() else ""
    processed = {entry.encoded for entry in parse_queue_text(processed_text)}
    remaining = [entry.encoded for entry in queue if entry.encoded not in processed]
    output_path.parent.mkdir(parents=True, exist_ok=True)
    temporary = output_path.with_name(output_path.name + ".tmp")
    temporary.write_text("".join(row + "\n" for row in remaining), encoding="utf-8")
    temporary.replace(output_path)
    return len(queue) - len(remaining)


def self_test() -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as temporary:
        root = pathlib.Path(temporary)
        verified = root / "snapshot" / "verified.txt"
        latency = root / "snapshot" / "diagnostics" / "verified-latency.csv"
        manifest_path = root / "snapshot" / "manifest.json"
        verified.parent.mkdir(parents=True)
        latency.parent.mkdir(parents=True)
        verified.write_text("vless://id@example.net:443#First label\n", encoding="utf-8")
        latency.write_text("config_sha256,xray_rtt_ms\n", encoding="utf-8")
        first = QueueEntry(1471, 1, "a" * 40)
        second = QueueEntry(1472, 1, "b" * 40)
        third = QueueEntry(1473, 2, "c" * 40)
        manifest_path.write_text(json.dumps({
            "schema_version": 1,
            "collection_run_id": first.run_id,
            "collection_run_attempt": first.attempt,
            "collection_head_sha": "d" * 40,
            "outputs_sha": first.outputs_sha,
            "verified_sha256": sha256_file(verified),
            "latency_sha256": sha256_file(latency),
        }), encoding="utf-8")
        validate_manifest(manifest_path, verified.parent, first)

        queued = parse_queue_text(
            first.encoded + "\n" + second.encoded + "\n" +
            first.encoded + "\n" + third.encoded + "\n"
        )
        assert [item.encoded for item in queued] == [
            first.encoded, second.encoded, third.encoded
        ], queued

        queue_path = root / "queue.txt"
        processed_path = root / "processed.txt"
        output_path = root / "remaining.txt"
        queue_path.write_text(
            first.encoded + "\n" + second.encoded + "\n" + third.encoded + "\n",
            encoding="utf-8"
        )
        processed_path.write_text(first.encoded + "\n" + third.encoded + "\n", encoding="utf-8")
        removed = remove_processed(queue_path, processed_path, output_path)
        assert removed == 2
        assert output_path.read_text(encoding="utf-8") == second.encoded + "\n"

        try:
            parse_queue_text(first.encoded + "\n" + QueueEntry(first.run_id, first.attempt, "e" * 40).encoded)
        except QueueError as exc:
            assert "conflicting outputs commits" in str(exc)
        else:
            raise AssertionError("conflicting queue commits for one collection attempt must fail")

        try:
            validate_manifest(manifest_path, verified.parent, QueueEntry(first.run_id, first.attempt, "f" * 40))
        except QueueError as exc:
            assert "outputs_sha" in str(exc)
        else:
            raise AssertionError("a snapshot from a different outputs commit must fail")

    print("Telegram queue self-tests passed: FIFO drain, duplicate enqueue, immutable manifest and concurrent enqueue preservation.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    subparsers = parser.add_subparsers(dest="command")

    validate_parser = subparsers.add_parser("validate-manifest")
    validate_parser.add_argument("--manifest", type=pathlib.Path, required=True)
    validate_parser.add_argument("--snapshot-root", type=pathlib.Path, required=True)
    validate_parser.add_argument("--entry", required=True)

    remove_parser = subparsers.add_parser("remove-processed")
    remove_parser.add_argument("--queue", type=pathlib.Path, required=True)
    remove_parser.add_argument("--processed", type=pathlib.Path, required=True)
    remove_parser.add_argument("--output", type=pathlib.Path, required=True)

    args = parser.parse_args()
    try:
        if args.self_test:
            self_test()
            return 0
        if args.command == "validate-manifest":
            rows = parse_queue_text(args.entry)
            if len(rows) != 1:
                raise QueueError("exactly one queue entry must be supplied")
            validate_manifest(args.manifest, args.snapshot_root, rows[0])
            return 0
        if args.command == "remove-processed":
            count = remove_processed(args.queue, args.processed, args.output)
            print(f"Removed {count} processed Telegram collection snapshot(s) from the durable queue.")
            return 0
        parser.error("choose --self-test, validate-manifest, or remove-processed")
    except (OSError, QueueError) as exc:
        print(f"Telegram queue error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
