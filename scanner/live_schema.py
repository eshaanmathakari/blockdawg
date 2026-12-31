"""Portable evidence envelope. Integrity does not establish authorship."""

import re

from tracer.dag_schema import CHAINS, check_numbers, pin

VERSION = "audit-report/1"
FIELDS = frozenset(
    [
        "schema_version",
        "report_id",
        "content_sha256",
        "scanned_at_utc",
        "mode",
        "provenance_class",
        "target",
        "findings",
        "live_checks",
        "anvil_verification",
        "coverage_gaps",
        "exports",
        "evidence",
    ]
)
FORMATS = ("json", "sarif", "md", "html")


def verify(report):
    if not isinstance(report, dict) or not FIELDS <= report.keys():
        raise ValueError("incomplete report")
    check_numbers(report)
    if report["schema_version"] != VERSION or pin(report) != report:
        raise ValueError("invalid report version or digest")
    if not isinstance(report["target"], dict) or not all(
        isinstance(report[k], list)
        for k in ("findings", "live_checks", "coverage_gaps")
    ):
        raise ValueError("invalid report sections")
    target = report["target"]
    evidence = report["evidence"]
    if (
        report["mode"] != "demo_scenario"
        or report["provenance_class"] != "synthetic_fixture"
        or report["findings"]
        or report["live_checks"]
        or not report["coverage_gaps"]
        or not all(isinstance(g, str) and g for g in report["coverage_gaps"])
        or report["exports"] != list(FORMATS)
        or report["anvil_verification"]
        != {"available": False, "executed": False, "mode": "skipped", "checks": []}
        or not isinstance(report["report_id"], str)
        or not isinstance(target.get("preset_id"), str)
        or type(target.get("chain_id")) is not int
        or target["chain_id"] not in CHAINS
        or not re.fullmatch("0x[0-9a-f]{40}", str(target.get("address")))
        or not isinstance(evidence, dict)
        or not re.fullmatch("[0-9a-f]{64}", str(evidence.get("dag_sha256")))
        or not isinstance(evidence.get("transaction_refs"), list)
        or not evidence["transaction_refs"]
        or not all(
            re.fullmatch("0x[0-9a-f]{64}", str(tx))
            for tx in evidence["transaction_refs"]
        )
    ):
        raise ValueError("invalid synthetic evidence")
    return report
