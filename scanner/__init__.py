"""Proactive defensive smart-contract and Web3 script static scanner.

Defensive detection and remediation guidance only — zero exploit generation.
"""

from .detectors import scan_file, scan_path, scan_source
from .schema import (
    DEFENSIVE_NOTICE,
    SCAN_REPORT_VERSION,
    SEVERITIES,
    SEVERITY_RANK,
    WATCHLIST_VERSION,
    Finding,
    ScanReport,
    WatchlistEntry,
    WatchlistReport,
    build_scan_report,
    build_watchlist,
    canonical_json,
    sha256_hex,
    verify_report_pin,
    verify_watchlist_pin,
)

__all__ = [
    "DEFENSIVE_NOTICE",
    "SCAN_REPORT_VERSION",
    "SEVERITIES",
    "SEVERITY_RANK",
    "WATCHLIST_VERSION",
    "Finding",
    "ScanReport",
    "WatchlistEntry",
    "WatchlistReport",
    "build_scan_report",
    "build_watchlist",
    "canonical_json",
    "scan_file",
    "scan_path",
    "scan_source",
    "sha256_hex",
    "verify_report_pin",
    "verify_watchlist_pin",
]
