"""CLI for BlockDawg Phase 5 investigators and controlled ablations.

Usage:
    python3 -B -S -m investigators.cli list
    python3 -B -S -m investigators.cli ablate [--out path]
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Sequence

from investigators.ablation import (
    build_default_investigators,
    format_ablation_table,
    run_ablation,
)
from investigators.local_llm import LocalHTTPAdapter, MLXLocalAdapter


def _cmd_list() -> int:
    mlx_ok, mlx_reason = MLXLocalAdapter().is_available()
    http_ok, http_reason = LocalHTTPAdapter().is_available()
    payload = {
        "investigators": [
            {"name": inv.name, "version": inv.version}
            for inv in build_default_investigators()
        ],
        "local_adapters": {
            "mlx_lm": {"available": mlx_ok, "reason": mlx_reason},
            "local_http": {"available": http_ok, "reason": http_reason},
            "offline_extractive_fallback": {"available": True, "reason": "always_available"},
        },
    }
    print(json.dumps(payload, indent=2, sort_keys=True))
    return 0


def _cmd_ablate(out_path: str | None, *, include_tier_25: bool = True) -> int:
    report = run_ablation(include_tier_25=include_tier_25)
    if out_path:
        target = Path(out_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    print(f"BlockDawg Phase 5 Controlled Ablation (cases={report['case_count']}, groups={report['group_counts']})")
    print(f"report_sha256: {report['report_sha256']}")
    print()
    print(format_ablation_table(report))
    print()
    print("Negative / Neutral Findings (honest reporting):")
    for item in report["negative_or_neutral_findings"]:
        print(f"  - {item}")
    if out_path:
        print(f"\nWrote JSON report to {out_path}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -B -S -m investigators.cli",
        description="BlockDawg Phase 5 evidence-grounded AI investigators & controlled ablations.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list", help="List available investigators and local LLM adapter statuses.")

    ablate_p = sub.add_parser("ablate", help="Run controlled ablations across all investigators.")
    ablate_p.add_argument("--out", default=None, help="Optional path to write full JSON report.")
    ablate_p.add_argument(
        "--tier10-only",
        action="store_true",
        help="Exclude corpus tier_25 expanded dev incidents for a quicker run.",
    )

    args = parser.parse_args(argv)
    if args.command == "list":
        return _cmd_list()
    if args.command == "ablate":
        return _cmd_ablate(args.out, include_tier_25=not args.tier10_only)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
