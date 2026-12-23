#!/usr/bin/env python3
"""Build/check the single-file Cloudflare Dashboard Worker from canonical source."""
from __future__ import annotations

import argparse
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
CORE_PATH = ROOT / "cloudflare" / "worker-core.mjs"
ENTRY_PATH = ROOT / "cloudflare" / "fastnodes-worker.js"
OUTPUT_PATH = ROOT / "cloudflare" / "fastnodes-worker-dashboard.mjs"

HEADER = """// FastNodes Cloudflare Dashboard Worker — generated from worker-core.mjs.
// Do not edit this generated file directly. Update the modular source and run:
//   python3 scripts/build_cloudflare_worker_dashboard.py
//
// Build: fastnodes-worker-v1.1
// Keep the existing Cloudflare Worker service name and AUTH secret when replacing it.

import { connect as tcpConnect } from "cloudflare:sockets";
import { connect as tlsConnect } from "node:tls";
import { isIP } from "node:net";

"""

def render() -> str:
    core = CORE_PATH.read_text(encoding="utf-8")
    entry = ENTRY_PATH.read_text(encoding="utf-8")
    required_entry = "createFastNodesWorker({ tcpConnect, tlsConnect, isIP })"
    if required_entry not in entry:
        raise SystemExit("Cloudflare module entry point no longer matches the dashboard bundle contract.")

    replacements = (
        ("export const WORKER_VERSION", "const WORKER_VERSION"),
        ("export function createFastNodesWorker", "function createFastNodesWorker"),
    )
    for old, new in replacements:
        if core.count(old) != 1:
            raise SystemExit(f"Expected exactly one {old!r} declaration in {CORE_PATH}.")
        core = core.replace(old, new, 1)
    if "export " in core:
        raise SystemExit("Unexpected export remains in bundled Worker core.")
    return (
        HEADER
        + core.rstrip()
        + "\n\nexport default createFastNodesWorker({ tcpConnect, tlsConnect, isIP });\n"
    )

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the generated file is stale")
    args = parser.parse_args()
    generated = render()
    if args.check:
        try:
            existing = OUTPUT_PATH.read_text(encoding="utf-8")
        except OSError as exc:
            print(f"Dashboard Worker bundle is missing: {exc}", file=sys.stderr)
            return 1
        if existing != generated:
            print("Dashboard Worker bundle is stale; run scripts/build_cloudflare_worker_dashboard.py.", file=sys.stderr)
            return 1
        print("Cloudflare Dashboard Worker bundle is current.")
        return 0
    OUTPUT_PATH.write_text(generated, encoding="utf-8", newline="\n")
    print(f"Generated {OUTPUT_PATH.relative_to(ROOT)}.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
