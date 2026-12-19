#!/usr/bin/env python3
"""Render advisory protocol-family ranking calibration from repeat Xray tests."""
from __future__ import annotations

import argparse
import csv
import pathlib
import sys

REQUIRED = {
    "previous_xray_result", "previous_protocol_family", "retested_nodes",
    "current_roundtrip_successes", "current_roundtrip_failures",
    "current_success_rate_percent", "previous_roundtrip_successes",
    "previous_successes_persisted", "persistence_rate_percent",
}


class CalibrationError(Exception):
    pass


def number(row: dict, key: str) -> int:
    try:
        return max(0, int(row.get(key, 0) or 0))
    except (TypeError, ValueError):
        return 0


def render(path: pathlib.Path, min_sample: int = 50) -> str:
    if min_sample < 1:
        raise CalibrationError("minimum sample size must be at least 1")
    if not path.is_file():
        raise CalibrationError(f"protocol calibration summary does not exist: {path}")
    with path.open("r", encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        missing = REQUIRED - set(reader.fieldnames or [])
        if missing:
            raise CalibrationError("protocol summary is missing columns: " + ", ".join(sorted(missing)))
        rows = list(reader)

    lines = [
        "# Protocol-family ranking calibration",
        "",
        f"- Minimum sample for interpreting an unverified family: **{min_sample} retested nodes**",
        "- Advisory only: this report does not change collector ranking weights or source order.",
        "- Previously verified nodes are a persistence cohort, not a discovery/score-prediction cohort.",
        "",
        "| Prior Xray result | Protocol family | Retested | Current full-roundtrip successes | Failures | Success rate | Prior successes persisted | Interpretation |",
        "|---|---|---:|---:|---:|---:|---:|---|",
    ]
    actionable = []
    for row in rows:
        cohort = (row.get("previous_xray_result") or "").strip().lower()
        if cohort not in {"passed", "failed"}:
            raise CalibrationError(f"unknown previous_xray_result cohort: {cohort!r}")
        family = (row.get("previous_protocol_family") or "unknown").strip().lower() or "unknown"
        total = number(row, "retested_nodes")
        successes = number(row, "current_roundtrip_successes")
        failures = number(row, "current_roundtrip_failures")
        prior = number(row, "previous_roundtrip_successes")
        persisted = number(row, "previous_successes_persisted")
        rate = successes * 100.0 / total if total else None
        persistence = f"{persisted:,}/{prior:,}" if prior else "—"
        if cohort == "failed":
            if total >= min_sample and rate is not None:
                interpretation = f"{rate:.1f}% new success"
                actionable.append((family, total, rate))
            elif total:
                interpretation = f"small sample ({total}/{min_sample})"
            else:
                interpretation = "no retest sample"
        else:
            interpretation = "persistence cohort" if total else "no retest sample"
        lines.append(
            f"| {cohort} | {family} | {total:,} | {successes:,} | {failures:,} | "
            f"{'—' if rate is None else f'{rate:.1f}%'} | {persistence} | {interpretation} |"
        )

    lines += ["", "## Review guidance", ""]
    if not actionable:
        lines.append("No previously-unverified protocol family meets the sample threshold. Collect more successful runs before calibrating family weights.")
    else:
        rates = [rate for _, _, rate in actionable]
        spread = max(rates) - min(rates)
        lines.append(
            f"{len(actionable)} previously-unverified protocol families meet the sample threshold; "
            f"the observed success-rate spread is {spread:.1f} percentage points."
        )
        lines.append("Use repeated runs and compare transport/security subgroups before changing weights; a family-level difference alone is not causal evidence.")
        for family, total, rate in sorted(actionable, key=lambda x: (x[2], x[0])):
            lines.append(f"- {family}: {rate:.1f}% success across {total:,} retested previously-unverified nodes.")
    lines += ["", "Current results are full Xray proxy round-trips. Small cohorts and changing network conditions can distort apparent family differences.", ""]
    return "\n".join(lines)


def self_test() -> None:
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        path = pathlib.Path(tmp) / "protocol.csv"
        path.write_text(
            "previous_xray_result,previous_protocol_family,retested_nodes,current_roundtrip_successes,current_roundtrip_failures,current_success_rate_percent,previous_roundtrip_successes,previous_successes_persisted,persistence_rate_percent\n"
            "failed,vless,100,20,80,20,0,0,\n"
            "failed,vmess,10,9,1,90,0,0,\n"
            "passed,wireguard,100,95,5,95,100,95,95\n",
            encoding="utf-8",
        )
        report = render(path, 50)
        assert "vless" in report and "20.0% new success" in report
        assert "small sample (10/50)" in report
        assert "persistence cohort" in report
        assert "does not change collector ranking weights" in report
    print("Protocol-family ranking calibration self-tests passed.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", default="sub/diagnostics/ranking-protocol-calibration-summary.csv")
    parser.add_argument("--output")
    parser.add_argument("--min-sample", type=int, default=50)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    try:
        report = render(pathlib.Path(args.input), args.min_sample)
        if args.output:
            output = pathlib.Path(args.output)
            output.parent.mkdir(parents=True, exist_ok=True)
            temporary = output.with_name(output.name + ".tmp")
            temporary.write_text(report, encoding="utf-8")
            temporary.replace(output)
            print(f"Protocol-family calibration notes written to {output}.")
        else:
            print(report)
        return 0
    except (OSError, CalibrationError) as exc:
        print(f"Could not analyze protocol-family calibration: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
