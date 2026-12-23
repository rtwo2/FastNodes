#!/usr/bin/env python3
"""Verify that current FastNodes product-version surfaces match VERSION."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path


def fail(message: str) -> None:
    raise SystemExit(f"Release-version check failed: {message}")


def require(path: Path, marker: str, label: str) -> None:
    try:
        content = path.read_text(encoding="utf-8")
    except OSError as exc:
        fail(f"cannot read {path}: {exc}")
    if marker not in content:
        fail(f"{label} is missing from {path}")


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    try:
        numeric = (root / "VERSION").read_text(encoding="utf-8").strip()
    except OSError as exc:
        fail(f"cannot read VERSION: {exc}")
    if not re.fullmatch(r"\d+\.\d+", numeric):
        fail("VERSION must contain a numeric release such as 1.1")

    release = f"v{numeric}"
    worker_label = f"fastnodes-worker-{release}"

    try:
        props = ET.parse(root / "Directory.Build.props").getroot()
    except (OSError, ET.ParseError) as exc:
        fail(f"invalid Directory.Build.props: {exc}")

    expected = {
        "FastNodesVersion": numeric,
        "Version": "$(FastNodesVersion)",
        "VersionPrefix": "$(FastNodesVersion)",
        "AssemblyVersion": "$(FastNodesVersion).0.0",
        "FileVersion": "$(FastNodesVersion).0.0",
        "InformationalVersion": "v$(FastNodesVersion)",
        "IncludeSourceRevisionInInformationalVersion": "false",
    }
    for name, value in expected.items():
        node = props.find(f"./PropertyGroup/{name}")
        if node is None or node.text != value:
            fail(f"Directory.Build.props {name} must be {value!r}")

    collector = root / "ProxyCollector/Collector/ProxyCollector.cs"
    require(collector, "GetCustomAttribute<AssemblyInformationalVersionAttribute>()", "assembly version lookup")
    require(collector, '"FastNodes/{ProductVersion} ', "collector User-Agent")
    require(collector, "string version = ProductVersion;", "collector banner")
    require(collector, 'ExpectedEdgeWorkerBuild = $"fastnodes-worker-{ProductVersion}"', "expected edge build")
    require(collector, "XrayIpv6ExtraCandidateLimit = 1000", "dedicated IPv6 candidate limit")
    require(collector, "XrayIpv6StageBudget = TimeSpan.FromMinutes(6)", "dedicated IPv6 stage budget")
    collector_sources = sorted((root / "ProxyCollector").rglob("*.cs"))
    legacy_labels = [
        str(path.relative_to(root)) for path in collector_sources
        if re.search(r"\bv\d+\.\d+(?:\.\d+)?\b", path.read_text(encoding="utf-8"))
    ]
    if legacy_labels:
        fail("legacy vN.N milestone labels remain in collector source: " + ", ".join(legacy_labels))

    require(root / "cloudflare/worker-core.mjs", f'export const WORKER_VERSION = "{numeric}";', "edge Worker version")
    require(root / "cloudflare/fastnodes-worker.js", f"{release} —", "edge Worker source header")
    require(root / "cloudflare/wrangler.toml", f'WORKER_BUILD = "{worker_label}"', "Wrangler build label")
    scheduler = root / "cloudflare/collection-scheduler.mjs"
    require(scheduler, f'const FASTNODES_VERSION = "{release}";', "scheduler version")
    require(scheduler, "FASTNODES_VERSION", "scheduler User-Agent release binding")
    require(root / "cloudflare/collection-scheduler.test.mjs",
            f"FastNodes-Collection-Scheduler/{release} (+https://github.com/rtwo2/FastNodes)",
            "scheduler User-Agent test")
    require(root / "docs/IPV6-VERIFICATION-WARP.md",
            "up to **1,000 additional unique IPv6-capable hosts**",
            "IPv6 operations candidate limit")
    require(root / "docs/IPV6-VERIFICATION-WARP.md",
            "has its own **six-minute budget**", "IPv6 operations time budget")
    require(root / "docs/FASTNODES-SOFTWARE-MANUAL.md",
            "up to 1,000 additional unique IPv6-capable hosts",
            "software manual IPv6 candidate limit")
    require(root / "docs/FASTNODES-SOFTWARE-MANUAL.md",
            "independent six-minute budget", "software manual IPv6 time budget")
    require(root / "ProxyCollector.Tests/Program.cs", worker_label, "Worker build regression test")
    require(root / "ProxyCollector.Tests/Program.cs", "fastnodes-worker-v1.0", "stale Worker rejection test")

    docs = {
        "README.md": f"Release {release}",
        "CHANGELOG.md": f"## [{release}]",
        "HISTORY.md": f"Current release:** FastNodes {release}",
        "docs/FASTNODES-SOFTWARE-MANUAL.md": f"FastNodes release: **{release}**",
        "docs/EDGE-WORKER-CONTRACT.md": worker_label,
        "docs/COLLECTION-SCHEDULER-OPERATIONS.md": release,
        "docs/TELEGRAM-PUBLISHING.md": f"FastNodes release **{release}**",
    }
    for path, marker in docs.items():
        require(root / path, marker, f"{path} release marker")

    manual = (root / "docs/FASTNODES-SOFTWARE-MANUAL.md").read_text(encoding="utf-8")
    for stale in ("v6.24", "v3.4", "Edition 1.3", "| Edition | 1.4 |",
                  "500 additional unique IPv6-capable hosts", "500-host reservation"):
        if stale in manual:
            fail(f"obsolete manual product-version marker remains: {stale}")

    ipv6_doc = (root / "docs/IPV6-VERIFICATION-WARP.md").read_text(encoding="utf-8")
    for stale in ("500-host IPv6 reservation", "500 additional unique IPv6-capable hosts"):
        if stale in ipv6_doc:
            fail(f"obsolete IPv6 lane limit remains in operations documentation: {stale}")

    print(f"FastNodes release version is consistent: {release}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
