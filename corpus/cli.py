"""CLI entrypoint for the BlockDawg historical incident corpus.

Usage:
    python3 -B -S -m corpus.cli validate
    python3 -B -S -m corpus.cli stats
    python3 -B -S -m corpus.cli check-duplicates
    python3 -B -S -m corpus.cli rebuild-manifest
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from corpus.loader import load_corpus
from corpus.validator import check_duplicates, validate_corpus, write_manifest


def _cmd_validate() -> int:
    report = validate_corpus()
    summary = {
        "ok": report.ok,
        "total_incidents": report.total_incidents,
        "synthetic_incidents": report.synthetic_incidents,
        "duplicate_count": report.duplicate_count,
        "manifest_ok": report.manifest_ok,
        "reproducibility_ok": report.reproducibility_ok,
        "issue_count": len(report.issues),
    }
    print(json.dumps(summary, indent=2))
    if not report.ok:
        for issue in report.issues[:25]:
            print(f"[{issue.level.upper()}] {issue.code} ({issue.incident_id}): {issue.message}", file=sys.stderr)
        return 1
    return 0


def _cmd_stats() -> int:
    report = validate_corpus()
    st = report.stats
    print(f"Total incidents: {st['total_incidents']}")
    print(f"Real incidents: {st['total_incidents'] - st['synthetic_incidents']}")
    print(f"Synthetic incidents: {st['synthetic_incidents']}")
    print(f"Tier counts: {st['tier_counts']}")
    print(f"By provenance: {st['by_provenance']}")
    print(f"Protocol families: {st['protocol_family_count']}")
    print(f"Verified disclosure timestamps: {st['records_with_verified_disclosure_time']} / {st['total_incidents']}")
    print(f"Independent on-chain reconciliations: {st['records_with_independent_reconciliation']} / {st['total_incidents']}")
    print(f"Pinned on-chain evidence records: {st['records_with_verified_onchain_evidence']} / {st['total_incidents']}")
    print(f"Total documented evidence gaps: {st['total_evidence_gaps']}")
    print("Top chains:")
    for chain, count in list(st["by_chain"].items())[:10]:
        print(f"  - {chain}: {count}")
    print("Attack vectors:")
    for vec, count in st["by_vector"].items():
        print(f"  - {vec}: {count}")
    return 0 if report.ok else 1


def _cmd_check_duplicates() -> int:
    records = load_corpus()
    issues = check_duplicates(records)
    if not issues:
        print(json.dumps({"ok": True, "records_checked": len(records), "duplicates": 0}, indent=2))
        return 0
    for issue in issues:
        print(f"[ERROR] {issue.code} ({issue.incident_id}): {issue.message}", file=sys.stderr)
    return 1


def _cmd_rebuild_manifest() -> int:
    manifest = write_manifest()
    print(
        json.dumps(
            {
                "ok": True,
                "total_incidents": manifest["total_incidents"],
                "synthetic_incidents": manifest["synthetic_incidents"],
                "manifest_sha256": manifest["manifest_sha256"],
            },
            indent=2,
        )
    )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="corpus.cli", description="BlockDawg Historical Incident Corpus CLI")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("validate", help="Validate schema, content hashes, duplicates, and manifest pins")
    sub.add_parser("stats", help="Print aggregate corpus statistics")
    sub.add_parser("check-duplicates", help="Check for duplicate IDs, (protocol, date) pairs, or tx hashes")
    sub.add_parser("rebuild-manifest", help="Deterministically rebuild corpus/manifest.json")
    args = parser.parse_args(argv)

    if args.command == "validate":
        return _cmd_validate()
    if args.command == "stats":
        return _cmd_stats()
    if args.command == "check-duplicates":
        return _cmd_check_duplicates()
    if args.command == "rebuild-manifest":
        return _cmd_rebuild_manifest()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
