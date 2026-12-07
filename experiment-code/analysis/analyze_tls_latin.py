#!/usr/bin/env python3
"""Validate and summarize one block-balanced TLS s_time campaign."""

from __future__ import annotations

import argparse
import csv
import json
import math
from pathlib import Path
import random
import statistics


MODES = ("refc", "kem-neon", "neon")


def percentile(values: list[float], probability: float) -> float:
    ordered = sorted(values)
    index = (len(ordered) - 1) * probability
    lower = math.floor(index)
    upper = math.ceil(index)
    if lower == upper:
        return ordered[lower]
    weight = index - lower
    return ordered[lower] * (1 - weight) + ordered[upper] * weight


def bootstrap_blocks(
    contrasts: list[dict[str, float]], blocks: list[int], key: str, seed: int, replicates: int
) -> tuple[float, float]:
    rng = random.Random(seed)
    by_block = {block: [row[key] for row in contrasts if row["block"] == block] for block in blocks}
    samples = []
    for _ in range(replicates):
        selected = [rng.choice(blocks) for _ in blocks]
        values = [value for block in selected for value in by_block[block]]
        samples.append(statistics.median(values))
    return percentile(samples, 0.025), percentile(samples, 0.975)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("campaign", type=Path)
    parser.add_argument("--seed", type=int, default=20260924)
    parser.add_argument("--replicates", type=int, default=20000)
    args = parser.parse_args()

    campaign = args.campaign.resolve()
    environment = json.loads((campaign / "environment.json").read_text())
    rows = list(csv.DictReader((campaign / "windows.csv").open()))
    timed = [row for row in rows if row["warmup"] == "0"]
    warmups = [row for row in rows if row["warmup"] == "1"]
    failures = [row for row in rows if row["status"] != "ok"]
    if failures:
        raise SystemExit(f"campaign contains {len(failures)} failed rows")
    observed_reported_seconds = sorted({float(row["reported_real_s"]) for row in timed})

    expected_hashes = {mode: environment["modes"][mode]["sha256"] for mode in MODES}
    for row in rows:
        expected = expected_hashes[row["mode"]]
        if row["server_liboqs_sha256"] != expected or row["client_liboqs_sha256"] != expected:
            raise SystemExit(f"library mismatch in row: {row}")

    cells: dict[tuple[int, int, int, str], list[dict[str, str]]] = {}
    for row in timed:
        key = (int(row["block"]), int(row["round"]), int(row["position"]), row["mode"])
        cells.setdefault(key, []).append(row)
    expected_windows = int(environment["windows_per_cell"])
    if any(len(rows_) != expected_windows for rows_ in cells.values()):
        raise SystemExit("at least one cell has a non-fixed number of timed windows")

    cell_records = []
    for (block, round_index, position, mode), cell_rows in sorted(cells.items()):
        reported = [
            float(row.get("reported_latency_ms") or row["latency_ms"])
            for row in cell_rows
        ]
        wall = [float(row["wall_elapsed_ms"]) / int(row["connections"]) for row in cell_rows]
        cell_records.append(
            {
                "block": block,
                "round": round_index,
                "position": position,
                "mode": mode,
                "n_windows": len(cell_rows),
                "connections": sum(int(row["connections"]) for row in cell_rows),
                "s_time_reported_median_ms": statistics.median(reported),
                "canonical_median_ms": statistics.median(wall),
            }
        )

    blocks = sorted({row["block"] for row in cell_records})
    contrasts = []
    for block in blocks:
        for position in range(3):
            selected = {
                row["mode"]: row
                for row in cell_records
                if row["block"] == block and row["position"] == position
            }
            if set(selected) != set(MODES):
                raise SystemExit(f"incomplete matched set for block={block}, position={position}")
            refc = selected["refc"]["canonical_median_ms"]
            kem = selected["kem-neon"]["canonical_median_ms"]
            neon = selected["neon"]["canonical_median_ms"]
            contrasts.append(
                {
                    "block": block,
                    "position": position,
                    "delta_kem_ms": refc - kem,
                    "delta_sig_ms": kem - neon,
                    "delta_total_ms": refc - neon,
                    "apr": 1.0 - neon / refc,
                }
            )

    pooled = {}
    for mode in MODES:
        mode_rows = [row for row in timed if row["mode"] == mode]
        reported = [
            float(row.get("reported_latency_ms") or row["latency_ms"])
            for row in mode_rows
        ]
        wall = [float(row["wall_elapsed_ms"]) / int(row["connections"]) for row in mode_rows]
        pooled[mode] = {
            "windows": len(mode_rows),
            "connections": sum(int(row["connections"]) for row in mode_rows),
            "s_time_reported_median_ms": statistics.median(reported),
            "canonical_median_ms": statistics.median(wall),
            "canonical_mean_ms": statistics.mean(wall),
        }

    estimands = {}
    for offset, key in enumerate(("delta_kem_ms", "delta_sig_ms", "delta_total_ms", "apr")):
        values = [row[key] for row in contrasts]
        low, high = bootstrap_blocks(
            contrasts, blocks, key, args.seed + offset, args.replicates
        )
        estimands[key] = {
            "matched_median": statistics.median(values),
            "ci95_block_bootstrap": [low, high],
            "min": min(values),
            "max": max(values),
        }

    pooled_ref = pooled["refc"]["canonical_median_ms"]
    pooled_kem = pooled["kem-neon"]["canonical_median_ms"]
    pooled_neon = pooled["neon"]["canonical_median_ms"]
    result = {
        "campaign": str(campaign),
        "configuration": {"group": environment["group"], "signature": environment["signature"]},
        "design": {
            "blocks": len(blocks),
            "matched_positions": len(contrasts),
            "timed_windows": len(timed),
            "warmup_windows": len(warmups),
            "failures": len(failures),
            "bootstrap_replicates": args.replicates,
            "bootstrap_seed": args.seed,
            "canonical_time_base": "CLOCK_MONOTONIC window elapsed time divided by completed connections",
            "s_time_requested_duration_s": environment["duration_s"],
            "s_time_reported_real_s_audit_only": observed_reported_seconds,
        },
        "pooled_by_mode": pooled,
        "difference_of_pooled_medians": {
            "delta_kem_ms": pooled_ref - pooled_kem,
            "delta_sig_ms": pooled_kem - pooled_neon,
            "delta_total_ms": pooled_ref - pooled_neon,
            "apr": 1.0 - pooled_neon / pooled_ref,
        },
        "matched_estimands": estimands,
        "cell_records": cell_records,
        "matched_contrasts": contrasts,
        "library_sha256": expected_hashes,
    }
    (campaign / "analysis.json").write_text(json.dumps(result, indent=2))

    report = [
        f"# TLS Latin-block result: {environment['group']} + {environment['signature']}",
        "",
        f"- Six-block check: {len(blocks)} blocks, {len(contrasts)} matched block/position contrasts.",
        f"- Fixed observations: {len(timed)} timed windows, {len(warmups)} warm-ups, {len(failures)} failures.",
        "- Canonical timing: monotonic elapsed time of each completed window divided by its "
        "completed connection count.",
        f"- Invocation audit: `s_time -time {environment['duration_s']}` reported raw real-time "
        f"values {observed_reported_seconds}; these values are not used as the statistical denominator.",
        f"- Bootstrap: {args.replicates:,} whole-block replicates, seed {args.seed}.",
        "",
        "| Mode | windows | completed connections | canonical pooled median (ms) |",
        "|---|---:|---:|---:|",
    ]
    for mode in MODES:
        item = pooled[mode]
        report.append(
            f"| {mode} | {item['windows']} | {item['connections']:,} | "
            f"{item['canonical_median_ms']:.6f} |"
        )
    report.extend(["", "| Estimand | matched median | 95% block-bootstrap CI |", "|---|---:|---:|"])
    for key in ("delta_kem_ms", "delta_sig_ms", "delta_total_ms"):
        item = estimands[key]
        report.append(
            f"| {key} | {item['matched_median'] * 1000:.3f} us | "
            f"[{item['ci95_block_bootstrap'][0] * 1000:.3f}, "
            f"{item['ci95_block_bootstrap'][1] * 1000:.3f}] us |"
        )
    apr = estimands["apr"]
    report.append(
        f"| matched APR | {apr['matched_median'] * 100:.3f}% | "
        f"[{apr['ci95_block_bootstrap'][0] * 100:.3f}, "
        f"{apr['ci95_block_bootstrap'][1] * 100:.3f}]% |"
    )
    report.extend(
        [
            "",
            "All reported estimands use the single canonical monotonic-wall-time denominator. OpenSSL's",
            "integer `reported_real_s` field remains only in the raw record for command-behaviour audit.",
            "",
        ]
    )
    (campaign / "README.md").write_text("\n".join(report))
    print("\n".join(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
