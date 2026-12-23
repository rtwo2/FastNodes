#!/usr/bin/env python3
"""Reconcile a Telegram snapshot whose messages were confirmed but whose ledger push failed.

This utility never calls Telegram. It adds only the currently-unrecorded identities
from an immutable, manifest-validated snapshot, and only when the count matches
an operator-supplied expectation (or when all identities are already present).
"""
from __future__ import annotations

import argparse
from pathlib import Path

from telegram_publish import (
    load_posted_hashes,
    read_entries,
    save_posted_hashes,
    select_candidates,
)


def reconcile_delivered_snapshot(
    verified_path: Path,
    state_path: Path,
    expected_new_count: int,
) -> tuple[int, int]:
    if expected_new_count <= 0:
        raise ValueError("expected-new-count must be greater than zero")

    entries = read_entries(verified_path)
    if not entries:
        raise ValueError("verified snapshot is empty; refusing delivery reconciliation")

    posted = load_posted_hashes(state_path)
    candidates, skipped = select_candidates(entries, posted)
    candidate_count = len(candidates)

    # A complete prior push may have succeeded despite a lost response. In that
    # case zero candidates is safe and idempotent. Any partial count is ambiguous.
    if candidate_count not in (0, expected_new_count):
        raise ValueError(
            "delivery reconciliation count mismatch: "
            f"expected {expected_new_count} newly delivered config(s), "
            f"found {candidate_count}; ledger was not changed"
        )

    if candidate_count == 0:
        return 0, skipped["already_posted"]

    updated = set(posted)
    for entry in candidates:
        updated.add(entry.digest)
        updated.add(entry.semantic_digest)

    save_posted_hashes(state_path, updated)
    return candidate_count, skipped["already_posted"]


def self_test() -> None:
    import csv
    import hashlib
    import tempfile

    from telegram_publish import parse_config

    sample = (
        "vless://00000000-0000-4000-8000-000000000000"
        "@one.example.net:443?security=reality&type=tcp&pbk=example#one"
    )
    already = parse_config(sample, 1)
    delivered = parse_config(sample.replace("one.example.net", "two.example.net"), 2)
    ambiguous = parse_config(sample.replace("one.example.net", "three.example.net"), 3)

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        verified = root / "verified.txt"
        state = root / "posted.sha256"
        latency = root / "diagnostics" / "verified-latency.csv"
        latency.parent.mkdir(parents=True)
        verified.write_text(
            already.line + "\n" + delivered.line + "\n", encoding="utf-8"
        )
        with latency.open("w", encoding="utf-8", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(["config_sha256", "xray_rtt_ms"])
            writer.writerow([already.digest, 101])
            writer.writerow([delivered.digest, 202])

        state.write_text(
            already.digest + "\n" + already.semantic_digest + "\n",
            encoding="utf-8",
        )
        count, skipped = reconcile_delivered_snapshot(verified, state, 1)
        assert count == 1 and skipped == 1
        posted = set(state.read_text(encoding="utf-8").splitlines())
        assert delivered.digest in posted
        assert delivered.semantic_digest in posted

        # Repeating the same reconciliation is an idempotent no-op.
        before = state.read_bytes()
        count, _ = reconcile_delivered_snapshot(verified, state, 1)
        assert count == 0 and state.read_bytes() == before

        # A partial or unexpected candidate count must not modify the ledger.
        extra_verified = root / "extra-verified.txt"
        extra_verified.write_text(
            already.line + "\n" + delivered.line + "\n" + ambiguous.line + "\n",
            encoding="utf-8",
        )
        extra_latency = root / "diagnostics" / "extra-verified-latency.csv"
        with extra_latency.open("w", encoding="utf-8", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(["config_sha256", "xray_rtt_ms"])
            for entry in (already, delivered, ambiguous):
                writer.writerow([entry.digest, 150])
        # read_entries expects the matching sidecar next to the verified file.
        extra_dir = root / "extra"
        (extra_dir / "diagnostics").mkdir(parents=True)
        (extra_dir / "verified.txt").write_text(
            extra_verified.read_text(encoding="utf-8"), encoding="utf-8"
        )
        (extra_dir / "diagnostics" / "verified-latency.csv").write_text(
            extra_latency.read_text(encoding="utf-8"), encoding="utf-8"
        )
        before = state.read_bytes()
        try:
            reconcile_delivered_snapshot(extra_dir / "verified.txt", state, 2)
        except ValueError as exc:
            assert "count mismatch" in str(exc)
        else:
            raise AssertionError("unexpected candidate count must fail closed")
        assert state.read_bytes() == before

    print("Telegram delivery reconciliation self-tests passed.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verified", type=Path)
    parser.add_argument("--state", type=Path)
    parser.add_argument("--expected-new-count", type=int)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        self_test()
        return 0
    if args.verified is None or args.state is None or args.expected_new_count is None:
        parser.error("--verified, --state and --expected-new-count are required")

    try:
        recorded, previously_posted = reconcile_delivered_snapshot(
            args.verified, args.state, args.expected_new_count
        )
    except (OSError, UnicodeError, ValueError) as exc:
        raise SystemExit(f"Telegram delivery reconciliation refused: {exc}") from None

    if recorded:
        print(
            f"Reconciled {recorded} confirmed Telegram delivery(s) into the ledger; "
            "no Telegram messages were sent."
        )
    else:
        print(
            "All expected Telegram deliveries were already present in the ledger; "
            "no changes and no Telegram messages were made."
        )
    print(f"Previously recorded entries in this snapshot: {previously_posted}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
