#!/usr/bin/env python3
"""Baseline-aware output regression and file-size checks for FastNodes."""
from __future__ import annotations
import argparse, json, math, pathlib, re, sys
from datetime import datetime, timezone

MIB = 1024 * 1024
MAX_FILE_BYTES = 90 * MIB  # Below GitHub's 100 MiB per-file hard limit.
MAX_TREE_BYTES = 1024 * MIB  # One-GiB aggregate output-tree ceiling, with headroom above current snapshots.
MIN_EVERYTHING_LINES = 10_000
MIN_TOP_LINES = 100
MIN_RETAINED = 0.65
MIN_IDENTITY_MIGRATION_RETAINED = 0.35
LEGACY_IDENTITY_VERSION = "legacy-unspecified"
CATEGORY_WARNING_RETAINED = 0.75
KEY_OUTPUTS = ("everything.txt", "top.txt", "top_discovery.txt", "verified.txt", "stable.txt",
               "ipv4_only.txt", "ipv6_only.txt", "top_ipv6.txt", "top_ipv6_discovery.txt",
               "verified_tls.txt", "verified_last_good.txt", "curated.txt")

class HealthError(Exception):
    pass

def count_lines(path: pathlib.Path) -> int:
    size = path.stat().st_size
    if not size: return 0
    count, last = 0, b""
    with path.open("rb") as stream:
        while True:
            block = stream.read(1024 * 1024)
            if not block: break
            count += block.count(b"\n")
            last = block[-1:]
    return count + int(last != b"\n")

def inspect_tree(root: pathlib.Path) -> dict:
    if not root.is_dir(): raise HealthError(f"output directory does not exist: {root}")
    files = {}
    for path in sorted(root.rglob("*")):
        if not path.is_file(): continue
        rel = path.relative_to(root).as_posix()
        item = {"bytes": path.stat().st_size}
        if path.suffix.lower() == ".txt": item["lines"] = count_lines(path)
        files[rel] = item
    return {"total_files": len(files), "total_bytes": sum(v["bytes"] for v in files.values()), "files": files}

def read_identity_version(path: pathlib.Path | None) -> str:
    if path is None or not path.exists():
        return LEGACY_IDENTITY_VERSION
    if not path.is_file():
        raise HealthError(f"identity-version marker is not a file: {path}")
    value = path.read_text(encoding="utf-8").strip()
    if not value:
        raise HealthError(f"identity-version marker is empty: {path}")
    return value


def capture_baseline(root: pathlib.Path, output: pathlib.Path,
                     identity_version_file: pathlib.Path | None = None) -> dict:
    tree = inspect_tree(root)
    identity_version = read_identity_version(identity_version_file)
    value = {"schema_version": 1, "captured_at": datetime.now(timezone.utc).isoformat(),
             "identity_version": identity_version,
             "total_files": tree["total_files"], "total_bytes": tree["total_bytes"], "files": tree["files"]}
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    print(f"Captured previous output baseline: {tree['total_files']} files, "
          f"{tree['total_bytes'] / MIB:.1f} MiB; identity policy={identity_version}")
    return value

def feed_line_count(files: dict, name: str) -> int:
    stem = pathlib.PurePosixPath(name).stem
    pattern = re.compile(rf"{re.escape(stem)}_part[0-9]+\.txt")
    return sum(
        int(row.get("lines", 0) or 0)
        for path, row in files.items()
        if path == name or pattern.fullmatch(path)
    )


def over_limit_files(files: dict, maximum: int = MAX_FILE_BYTES) -> list[tuple[str, int]]:
    return sorted(((name, int(row["bytes"])) for name, row in files.items()
                   if int(row.get("bytes", 0)) > maximum), key=lambda pair: pair[1], reverse=True)

def evaluate(root: pathlib.Path, baseline: dict | None = None,
             maximum: int = MAX_FILE_BYTES,
             identity_version: str | None = None,
             maximum_tree_bytes: int = MAX_TREE_BYTES) -> tuple[dict, list[str]]:
    current = inspect_tree(root)
    files = current["files"]
    previous = (baseline or {}).get("files", {})
    baseline_identity_version = (baseline or {}).get("identity_version", LEGACY_IDENTITY_VERSION)
    current_identity_version = identity_version or baseline_identity_version
    identity_migration_detected = (
        baseline is not None and baseline_identity_version != current_identity_version
    )
    retention_floor = (
        MIN_IDENTITY_MIGRATION_RETAINED if identity_migration_detected else MIN_RETAINED
    )
    errors, warnings = [], []
    for name, size in over_limit_files(files, maximum):
        errors.append(f"{name} is {size / MIB:.1f} MiB, over {maximum / MIB:.1f} MiB file ceiling")
    if maximum_tree_bytes <= 0:
        raise ValueError("maximum_tree_bytes must be positive")
    if current["total_bytes"] > maximum_tree_bytes:
        errors.append(
            f"output tree is {current['total_bytes'] / MIB:.1f} MiB, "
            f"over the {maximum_tree_bytes / MIB:.1f} MiB aggregate ceiling"
        )

    everything = files.get("everything.txt")
    top = files.get("top.txt")
    everything_count = sum(
        int(row.get("lines", 0) or 0)
        for name, row in files.items()
        if name == "everything.txt" or re.fullmatch(r"everything_part[0-9]+\.txt", name)
    )
    if everything is None:
        errors.append("everything.txt is missing")
    elif everything_count < MIN_EVERYTHING_LINES:
        errors.append(f"everything collection has {everything_count:,} lines across all parts; minimum is {MIN_EVERYTHING_LINES:,}")
    if top is None:
        errors.append("top.txt is missing")
    elif int(top.get("lines", 0)) < MIN_TOP_LINES:
        errors.append(f"top.txt has {top.get('lines', 0):,} lines; minimum is {MIN_TOP_LINES}")

    old_count = feed_line_count(previous, "everything.txt")
    required = max(MIN_EVERYTHING_LINES, math.ceil(old_count * retention_floor))
    if old_count >= MIN_EVERYTHING_LINES and everything_count < required:
        floor_label = "identity-migration" if identity_migration_detected else "normal"
        errors.append(f"catastrophic everything collection regression: {old_count:,} -> {everything_count:,} lines "
                      f"({everything_count / old_count:.1%} retained; need at least {required:,} "
                      f"under the {floor_label} {retention_floor:.0%} floor)")

    if identity_migration_detected:
        warnings.append(
            f"endpoint identity policy changed: {baseline_identity_version} -> {current_identity_version}; "
            f"using the migration-only {retention_floor:.0%} Everything retention floor for this run. "
            f"The normal {MIN_RETAINED:.0%} floor resumes after this policy marker is published."
        )

    old_total = int((baseline or {}).get("total_bytes", 0) or 0)
    if old_total and current["total_bytes"] > old_total * 1.25 and current["total_bytes"] - old_total > 32 * MIB:
        warnings.append(f"output tree grew sharply: {old_total / MIB:.1f} -> "
                        f"{current['total_bytes'] / MIB:.1f} MiB; check source duplication and category expansion")

    deltas = []
    for name, item in files.items():
        old = previous.get(name)
        if old is None: continue
        change = int(item["bytes"]) - int(old.get("bytes", 0))
        if not change: continue
        deltas.append({"path": name, "previous_bytes": int(old.get("bytes", 0)),
                       "current_bytes": int(item["bytes"]), "delta_bytes": change,
                       "previous_lines": old.get("lines"), "current_lines": item.get("lines"),
                       "delta_lines": (int(item["lines"]) - int(old["lines"])
                                       if item.get("lines") is not None and old.get("lines") is not None else None)})
    growth = sorted((x for x in deltas if x["delta_bytes"] > 0), key=lambda x: x["delta_bytes"], reverse=True)[:10]
    shrink = sorted((x for x in deltas if x["delta_bytes"] < 0), key=lambda x: x["delta_bytes"])[:10]
    largest = sorted(({"path": k, "bytes": int(v["bytes"])} for k, v in files.items()),
                     key=lambda x: x["bytes"], reverse=True)[:10]
    keys = {}
    for name in KEY_OUTPUTS:
        if name == "everything.txt":
            current_parts = {
                key: row for key, row in files.items()
                if key == "everything.txt" or re.fullmatch(r"everything_part[0-9]+\.txt", key)
            }
            previous_parts = {
                key: row for key, row in previous.items()
                if key == "everything.txt" or re.fullmatch(r"everything_part[0-9]+\.txt", key)
            }
            keys[name] = ({"present": False} if everything is None else {
                "present": True,
                "lines": everything_count,
                "bytes": sum(int(row.get("bytes", 0)) for row in current_parts.values()),
                "previous_lines": old_count if previous_parts else None,
                "previous_bytes": (sum(int(row.get("bytes", 0)) for row in previous_parts.values())
                                   if previous_parts else None)
            })
            continue
        now = files.get(name)
        old = previous.get(name)
        if now is None:
            keys[name] = {"present": False}
            continue
        stem = pathlib.PurePosixPath(name).stem
        part_pattern = re.compile(rf"{re.escape(stem)}_part[0-9]+\.txt")
        current_parts = {
            key: row for key, row in files.items()
            if key == name or part_pattern.fullmatch(key)
        }
        previous_parts = {
            key: row for key, row in previous.items()
            if key == name or part_pattern.fullmatch(key)
        }
        keys[name] = {
            "present": True,
            "lines": feed_line_count(files, name),
            "bytes": sum(int(row.get("bytes", 0)) for row in current_parts.values()),
            "previous_lines": feed_line_count(previous, name) if old else None,
            "previous_bytes": (sum(int(row.get("bytes", 0)) for row in previous_parts.values())
                               if old else None),
        }
    # The master catalogue has a hard regression floor. Secondary feeds use
    # warnings because verification/stability populations can legitimately vary,
    # but large unexplained drops should be visible in every collection log.
    for name in ("top.txt", "top_discovery.txt", "top_ipv6.txt", "top_ipv6_discovery.txt",
                 "stable.txt", "curated.txt", "ipv4_only.txt", "ipv6_only.txt"):
        old_feed = feed_line_count(previous, name)
        new_feed = feed_line_count(files, name)
        if old_feed >= 100 and new_feed < math.ceil(old_feed * CATEGORY_WARNING_RETAINED):
            review = {
                "stable.txt": "inspect consecutive-run streak history, identity migration, and source-family coverage",
                "curated.txt": "inspect the stable/TLS-qualified population and trusted-source labels",
            }.get(name, "review profile selection and source-family coverage")
            warnings.append(
                f"{name} dropped sharply: {old_feed:,} -> {new_feed:,} lines "
                f"({new_feed / old_feed:.1%} retained; {review})"
            )
            if name in {"stable.txt", "curated.txt"} and new_feed < old_feed * 0.60:
                warnings.append(
                    f"QUALITY REVIEW: {name} lost more than 40% of its prior entries; "
                    "compare history/streak migration and eligibility counts before changing selection policy"
                )

    # Protocol-family feeds live under protocols/ and may be split into
    # numbered chunks. Track their aggregate counts independently so a healthy
    # master catalogue cannot hide a disappearing protocol family.
    protocol_bases = sorted({
        re.sub(r"_part[0-9]+$", "", pathlib.PurePosixPath(path).stem)
        for path in set(files) | set(previous)
        if path.startswith("protocols/") and
        re.fullmatch(r"[a-z0-9_-]+(?:_part[0-9]+)?\.txt", pathlib.PurePosixPath(path).name)
    })
    protocol_contraction = {}
    for base in protocol_bases:
        canonical = f"protocols/{base}.txt"
        pattern = re.compile(rf"protocols/{re.escape(base)}_part[0-9]+\.txt")
        current_count = sum(
            int(row.get("lines", 0) or 0) for path, row in files.items()
            if path == canonical or pattern.fullmatch(path)
        )
        previous_count = sum(
            int(row.get("lines", 0) or 0) for path, row in previous.items()
            if path == canonical or pattern.fullmatch(path)
        )
        protocol_contraction[base] = {
            "previous_lines": previous_count or None,
            "current_lines": current_count,
            "retention_fraction": round(current_count / previous_count, 4) if previous_count else None,
        }
        if previous_count >= 100 and current_count < math.ceil(previous_count * CATEGORY_WARNING_RETAINED):
            warnings.append(
                f"protocol family {base} dropped sharply: {previous_count:,} -> {current_count:,} lines "
                f"({current_count / previous_count:.1%} retained; inspect source coverage and protocol eligibility)"
            )

    tracked_feeds = ("everything.txt", "stable.txt", "curated.txt", "verified.txt",
                     "verified_tls.txt", "top.txt", "top_discovery.txt",
                     "top_ipv6.txt", "top_ipv6_discovery.txt", "ipv4_only.txt", "ipv6_only.txt")
    feed_contraction = {}
    for name in tracked_feeds:
        previous_count = feed_line_count(previous, name)
        current_count = feed_line_count(files, name)
        present = name in files or any(
            re.fullmatch(rf"{re.escape(pathlib.PurePosixPath(name).stem)}_part[0-9]+\.txt", key)
            for key in files
        )
        feed_contraction[name] = {
            "previous_lines": previous_count if previous_count else None,
            "current_lines": current_count if present else 0,
            "retention_fraction": round(current_count / previous_count, 4) if previous_count else None,
        }

    report = {
        "schema_version": 1, "generated_at": datetime.now(timezone.utc).isoformat(),
        "baseline_captured_at": (baseline or {}).get("captured_at"),
        "limits": {"max_file_bytes": maximum, "max_tree_bytes": maximum_tree_bytes,
                   "min_everything_lines": MIN_EVERYTHING_LINES,
                   "min_top_lines": MIN_TOP_LINES, "minimum_everything_retained_fraction": MIN_RETAINED,
                   "identity_migration_minimum_everything_retained_fraction": MIN_IDENTITY_MIGRATION_RETAINED,
                   "category_regression_warning_retained_fraction": CATEGORY_WARNING_RETAINED},
        "identity_policy": {
            "baseline_version": baseline_identity_version,
            "current_version": current_identity_version,
            "migration_detected": identity_migration_detected,
            "retention_floor": retention_floor,
        },
        "current": {"total_files": current["total_files"], "total_bytes": current["total_bytes"],
                    "total_mib": round(current["total_bytes"] / MIB, 2), "largest_files": largest},
        "outputs": keys, "feed_contraction": feed_contraction,
        "protocol_family_contraction": protocol_contraction,
        "largest_growth_by_bytes": growth, "largest_shrink_by_bytes": shrink,
        "warnings": warnings, "errors": errors
    }
    return report, errors

def self_test() -> None:
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp) / "sub"
        root.mkdir()
        (root / "everything.txt").write_text("n\n" * 12_000, encoding="utf-8")
        (root / "everything_part2.txt").write_text("n\n" * 8_000, encoding="utf-8")
        (root / "top.txt").write_text("n\n" * 100, encoding="utf-8")
        (root / "verified.txt").write_text("n\n" * 100, encoding="utf-8")
        (root / "stable.txt").write_text("s\n" * 100, encoding="utf-8")
        (root / "curated.txt").write_text("c\n" * 40, encoding="utf-8")
        (root / "ipv6_only.txt").write_text("v6\n" * 1_000, encoding="utf-8")
        (root / "protocols").mkdir()
        (root / "protocols" / "vless.txt").write_text("vless\n" * 100, encoding="utf-8")
        (root / "protocols" / "vless_part2.txt").write_text("vless\n" * 20, encoding="utf-8")
        snap = inspect_tree(root)
        baseline = {"captured_at": "test", "identity_version": "connection-profile-v2",
                    "total_bytes": snap["total_bytes"], "files": dict(snap["files"])}
        baseline["files"]["everything.txt"] = {"bytes": snap["files"]["everything.txt"]["bytes"] * 2, "lines": 15_000}
        baseline["files"]["everything_part2.txt"] = {"bytes": snap["files"]["everything_part2.txt"]["bytes"] * 2, "lines": 10_000}
        baseline["files"]["stable.txt"] = {"bytes": 400, "lines": 200}
        baseline["files"]["curated.txt"] = {"bytes": 200, "lines": 100}
        baseline["files"]["protocols/vless.txt"] = {"bytes": 400, "lines": 250}
        baseline["files"]["protocols/vless_part2.txt"] = {"bytes": 200, "lines": 100}
        report, errors = evaluate(root, baseline)
        assert not errors, errors
        assert report["outputs"]["everything.txt"]["lines"] == 20_000
        assert report["protocol_family_contraction"]["vless"]["previous_lines"] == 350
        assert report["protocol_family_contraction"]["vless"]["current_lines"] == 120
        protocol_warnings = [warning for warning in report["warnings"]
                             if "protocol family vless dropped sharply" in warning]
        assert len(protocol_warnings) == 1, protocol_warnings

        _, tree_limit_errors = evaluate(root, baseline, maximum_tree_bytes=1)
        assert any("aggregate ceiling" in error for error in tree_limit_errors), tree_limit_errors

        legacy_baseline = dict(baseline)
        legacy_baseline["identity_version"] = LEGACY_IDENTITY_VERSION
        migration_report, migration_errors = evaluate(
            root, legacy_baseline, identity_version="connection-profile-v2"
        )
        assert not migration_errors, migration_errors
        assert migration_report["identity_policy"]["migration_detected"]
        assert migration_report["identity_policy"]["retention_floor"] == MIN_IDENTITY_MIGRATION_RETAINED
        assert any("migration-only 35%" in warning for warning in migration_report["warnings"])
        assert report["feed_contraction"]["stable.txt"]["retention_fraction"] == 0.5
        assert report["feed_contraction"]["curated.txt"]["retention_fraction"] == 0.4
        assert any("QUALITY REVIEW: curated.txt" in warning for warning in report["warnings"])
        (root / "ipv4_only.txt").write_text("v4\n" * 100, encoding="utf-8")
        (root / "ipv4_only_part2.txt").write_text("v4\n" * 50, encoding="utf-8")
        baseline["files"]["ipv4_only.txt"] = {"bytes": 200, "lines": 80}
        baseline["files"]["ipv4_only_part2.txt"] = {"bytes": 100, "lines": 40}
        split_report, split_errors = evaluate(root, baseline)
        assert not split_errors, split_errors
        split_ipv4 = split_report["outputs"]["ipv4_only.txt"]
        assert split_ipv4["lines"] == 150, split_ipv4
        assert split_ipv4["previous_lines"] == 120, split_ipv4
        assert split_ipv4["bytes"] == 450, split_ipv4
        assert split_ipv4["previous_bytes"] == 300, split_ipv4
        (root / "ipv6_only.txt").write_text("v6\n" * 600, encoding="utf-8")
        category_report, category_errors = evaluate(root, baseline)
        assert not category_errors, category_errors
        assert any("ipv6_only.txt dropped sharply" in warning for warning in category_report["warnings"])
        (root / "everything.txt").write_text("n\n" * 8_000, encoding="utf-8")
        (root / "everything_part2.txt").write_text("n\n" * 4_000, encoding="utf-8")
        _, errors = evaluate(root, baseline)
        assert any("catastrophic everything collection regression" in x for x in errors), errors
        migration_floor_baseline = dict(legacy_baseline)
        migration_floor_baseline["files"] = dict(legacy_baseline["files"])
        migration_floor_baseline["files"]["everything.txt"] = {
            **migration_floor_baseline["files"]["everything.txt"], "lines": 30_000
        }
        migration_floor_baseline["files"]["everything_part2.txt"] = {
            **migration_floor_baseline["files"]["everything_part2.txt"], "lines": 20_000
        }
        _, migration_floor_errors = evaluate(
            root, migration_floor_baseline, identity_version="connection-profile-v2"
        )
        assert any("identity-migration 35% floor" in x for x in migration_floor_errors), migration_floor_errors
        assert over_limit_files({"large.bin": {"bytes": 11}}, 10) == [("large.bin", 11)]
        print("Collection-health self-tests passed: baseline, catastrophic drop, and size ceiling.")

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    sub = parser.add_subparsers(dest="command")
    capture = sub.add_parser("capture")
    capture.add_argument("--root", default="sub")
    capture.add_argument("--output", required=True)
    capture.add_argument("--identity-version-file")
    check = sub.add_parser("check")
    check.add_argument("--root", default="sub")
    check.add_argument("--baseline")
    check.add_argument("--report")
    check.add_argument("--identity-version-file")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    try:
        identity_version_file = (
            pathlib.Path(args.identity_version_file) if args.identity_version_file else None
        )
        if args.command == "capture":
            capture_baseline(
                pathlib.Path(args.root), pathlib.Path(args.output), identity_version_file
            )
            return 0
        if args.command == "check":
            baseline = None
            if args.baseline:
                with pathlib.Path(args.baseline).open(encoding="utf-8") as stream: baseline = json.load(stream)
                if baseline.get("schema_version") != 1 or not isinstance(baseline.get("files"), dict):
                    raise HealthError("output baseline has an unsupported schema")
            current_identity_version = (
                read_identity_version(identity_version_file) if identity_version_file else None
            )
            report, errors = evaluate(
                pathlib.Path(args.root), baseline, identity_version=current_identity_version
            )
            if args.report:
                dest = pathlib.Path(args.report)
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            print(f"Output health: {report['current']['total_files']} files, {report['current']['total_mib']:.1f} MiB; "
                  f"everything.txt={report['outputs'].get('everything.txt', {}).get('lines', 0):,} lines")
            for item in report["warnings"]: print(f"WARNING: {item}")
            for item in report["largest_growth_by_bytes"][:5]:
                print(f"Growth: {item['path']} +{item['delta_bytes'] / MIB:.1f} MiB")
            for item in errors: print(f"ERROR: {item}", file=sys.stderr)
            if errors: return 1
            print("Collection-health checks passed.")
            return 0
    except (OSError, ValueError, json.JSONDecodeError, HealthError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    parser.error("choose capture or check, or pass --self-test")
    return 2

if __name__ == "__main__":
    raise SystemExit(main())
