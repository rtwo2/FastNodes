#!/usr/bin/env python3
"""Fail-closed IPv6 TCP egress check for the optional FastNodes gateway tunnel.

The check uses literal IPv6 addresses so it does not depend on AAAA DNS lookup.
It is a runner-network preflight only; it never marks a proxy as verified.
"""
from __future__ import annotations

import argparse
import socket
import sys
from typing import Callable

TARGETS: tuple[tuple[str, int], ...] = (
    ("2606:4700:4700::1111", 443),
    ("2001:4860:4860::8888", 443),
)


def probe_target(host: str, port: int, timeout: float) -> tuple[bool, str]:
    """Attempt a real IPv6 TCP connection to one fixed public diagnostic target."""
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as connection:
            connection.settimeout(timeout)
            connection.connect((host, port, 0, 0))
        return True, "connected"
    except OSError as exc:
        return False, f"{type(exc).__name__}: {exc}"


def run_probes(
    connector: Callable[[str, int, float], tuple[bool, str]] = probe_target,
    timeout: float = 5.0,
) -> list[tuple[str, int, bool, str]]:
    """Probe every diagnostic endpoint, returning one result per target."""
    results: list[tuple[str, int, bool, str]] = []
    for host, port in TARGETS:
        passed, detail = connector(host, port, timeout)
        results.append((host, port, passed, detail))
    return results


def self_test() -> None:
    calls: list[tuple[str, int]] = []

    def one_reachable(host: str, port: int, timeout: float) -> tuple[bool, str]:
        calls.append((host, port))
        if host == TARGETS[0][0]:
            return True, "simulated connection"
        return False, "simulated no route"

    positive = run_probes(one_reachable, timeout=1.0)
    assert len(positive) == 2, positive
    assert len(calls) == 2 and calls == list(TARGETS), calls
    assert sum(1 for _, _, passed, _ in positive if passed) == 1, positive

    def none_reachable(host: str, port: int, timeout: float) -> tuple[bool, str]:
        return False, "simulated NetworkUnreachable"

    negative = run_probes(none_reachable, timeout=1.0)
    assert len(negative) == 2, negative
    assert not any(passed for _, _, passed, _ in negative), negative
    print("IPv6 egress diagnostic self-tests passed.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", help="run network-free tests")
    parser.add_argument("--timeout", type=float, default=5.0, help="per-target TCP timeout in seconds")
    args = parser.parse_args()

    if args.self_test:
        self_test()
        return 0
    if args.timeout <= 0:
        parser.error("--timeout must be greater than zero")

    results = run_probes(timeout=args.timeout)
    for host, port, passed, detail in results:
        status = "reachable" if passed else "failed"
        print(f"IPv6 egress probe: TCP [{host}]:{port} {status} ({detail})")

    successes = sum(1 for _, _, passed, _ in results if passed)
    print(f"IPv6 egress preflight: {successes}/{len(results)} public IPv6 TCP targets reachable.")
    if successes == 0:
        print(
            "::error::The configured IPv6 tunnel has no working public IPv6 egress. "
            "Collection stopped before fetching sources or publishing outputs.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
