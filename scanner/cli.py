"""CLI for the proactive defensive smart-contract and Web3 script scanner."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from .detectors import scan_path
from .schema import SEVERITIES, build_scan_report, build_watchlist


def _load_address_map(path: Path | None) -> dict[str, str]:
    if path is None:
        return {}
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("address-map JSON must be an object mapping file paths to addresses")
    return {str(k): str(v) for k, v in raw.items()}


def _write_json(path: Path, payload: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(payload, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="scanner.cli",
        description=(
            "Run defensive static analysis on Solidity contracts and Web3 scripts "
            "to emit SHA-256 pinned scan-report/1 and optional watchlist-target/1 JSON."
        ),
    )
    parser.add_argument("path", help="File or directory to scan")
    parser.add_argument("--chain-id", type=int, default=1, help="Target EVM chain ID (default: 1)")
    parser.add_argument("--out", type=Path, help="Output path for scan-report/1 JSON")
    parser.add_argument("--watchlist", type=Path, help="Optional output path for watchlist-target/1 JSON")
    parser.add_argument(
        "--address-map",
        type=Path,
        help="Optional JSON file mapping scanned relative file paths to deployed addresses",
    )
    parser.add_argument(
        "--min-severity",
        choices=SEVERITIES,
        default="low",
        help="Minimum severity to include in the report (default: low)",
    )
    args = parser.parse_args(argv)

    target = Path(args.path)
    try:
        files_meta, findings = scan_path(target)
        report = build_scan_report(
            target=target.as_posix(),
            files_scanned=files_meta,
            findings=findings,
            chain_id=args.chain_id,
            min_severity=args.min_severity,
        )
        rendered = report.to_json(indent=2)
        if args.out:
            _write_json(args.out, rendered)
        else:
            sys.stdout.write(rendered)

        if args.watchlist:
            addr_map = _load_address_map(args.address_map)
            watchlist = build_watchlist(
                report,
                address_map=addr_map,
                min_severity=args.min_severity,
            )
            _write_json(args.watchlist, watchlist.to_json(indent=2))
            if args.out:
                print(
                    f"report_sha256={report.report_sha256} watchlist_sha256={watchlist.watchlist_sha256}",
                    file=sys.stderr,
                )
        elif args.out:
            print(f"report_sha256={report.report_sha256}", file=sys.stderr)
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
