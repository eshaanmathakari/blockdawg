"""CLI entry point for the BlockDawg Phase 4 Blind Investigation Benchmark."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Sequence

from benchmark.partitions import (
    DEFAULT_MANIFEST_PATH,
    PARTITION_NAMES,
    load_benchmark_manifest,
    verify_benchmark_manifest,
    write_benchmark_manifest,
)
from benchmark.runner import run_benchmark
from benchmark.scorecard import DeterministicBaselineAdapter


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -B -S -m benchmark.cli",
        description="BlockDawg Phase 4 Blind Investigation Benchmark CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_verify = sub.add_parser("verify-manifest", help="Verify manifest pin, disjointness, sealed lock, and reproducibility.")
    p_verify.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST_PATH)

    p_parts = sub.add_parser("partitions", help="Print partition summary counts, disjointness proof, and contamination note.")
    p_parts.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST_PATH)

    p_rebuild = sub.add_parser("rebuild-manifest", help="Deterministically regenerate benchmark/manifest.json.")
    p_rebuild.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST_PATH)

    p_run = sub.add_parser("run", help="Run the deterministic baseline investigator on a partition.")
    p_run.add_argument("--partition", choices=PARTITION_NAMES, required=True)
    p_run.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST_PATH)
    p_run.add_argument(
        "--acknowledge-sealed-eval",
        action="store_true",
        help="Required explicit confirmation to run against the hash-locked sealed partition.",
    )
    p_run.add_argument("--out", type=Path, default=None, help="Optional path to write full JSON scorecard.")
    p_run.add_argument("--seed", type=int, default=42, help="Deterministic bootstrap CI seed.")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "verify-manifest":
        result = verify_benchmark_manifest(manifest_path=args.manifest)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result["ok"] else 1

    if args.command == "rebuild-manifest":
        manifest = write_benchmark_manifest(manifest_path=args.manifest)
        print(
            json.dumps(
                {
                    "ok": True,
                    "manifest_path": str(args.manifest),
                    "manifest_sha256": manifest["manifest_sha256"],
                    "sealed_partition_lock_sha256": manifest["sealed_partition_lock_sha256"],
                    "counts": {p: manifest["partitions"][p]["count"] for p in PARTITION_NAMES},
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 0

    if args.command == "partitions":
        manifest = load_benchmark_manifest(args.manifest)
        summary = {
            "schema_version": manifest["schema_version"],
            "seed": manifest["seed"],
            "manifest_sha256": manifest["manifest_sha256"],
            "sealed_partition_lock_sha256": manifest["sealed_partition_lock_sha256"],
            "total_historical_incidents": manifest["total_historical_incidents"],
            "total_protocol_families": manifest["total_protocol_families"],
            "related_multi_incident_groups": manifest["related_multi_incident_groups"],
            "disjoint_ok": manifest["disjoint_protocol_family_proof"]["ok"],
            "partitions": {
                p: {
                    k: manifest["partitions"][p][k]
                    for k in manifest["partitions"][p]
                    if k not in {"incident_ids", "protocol_families"}
                }
                for p in PARTITION_NAMES
            },
            "contamination_and_pretraining_limitations": manifest[
                "contamination_and_pretraining_limitations"
            ],
        }
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0

    if args.command == "run":
        adapter = DeterministicBaselineAdapter()
        try:
            scorecard = run_benchmark(
                args.partition,
                adapter,
                acknowledge_sealed_eval=bool(args.acknowledge_sealed_eval),
                manifest_path=args.manifest,
                bootstrap_seed=int(args.seed),
            )
        except ValueError as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2), file=sys.stderr)
            return 2

        payload = scorecard.to_dict()
        if args.out is not None:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        compact = {
            "schema_version": payload["schema_version"],
            "partition": payload["partition"],
            "partition_sha256": payload["partition_sha256"],
            "manifest_sha256": payload["manifest_sha256"],
            "scorecard_sha256": payload["scorecard_sha256"],
            "investigator_name": payload["investigator_name"],
            "investigator_version": payload["investigator_version"],
            "cases_evaluated": payload["cases_evaluated"],
            "cases_excluded": payload["cases_excluded"],
            "missing_observation_count": payload["metrics"]["missing_observation_count"],
            "metrics": {
                k: v
                for k, v in payload["metrics"].items()
                if k not in {"excluded_incidents", "missing_observations"}
            },
        }
        print(json.dumps(compact, indent=2, sort_keys=True))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
