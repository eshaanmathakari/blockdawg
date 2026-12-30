"""Canonical, SHA-256 content-pinned schemas for defensive static scans."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import json
from typing import Any, Mapping, Sequence

SCAN_REPORT_VERSION = "scan-report/1"
WATCHLIST_VERSION = "watchlist-target/1"
DEFENSIVE_NOTICE = (
    "Defensive static analysis only. Findings guide remediation and incident "
    "triage; no exploit payloads are generated."
)

SEVERITIES: tuple[str, ...] = ("low", "medium", "high", "critical")
CONFIDENCES: tuple[str, ...] = ("low", "medium", "high")
SEVERITY_RANK: dict[str, int] = {name: idx + 1 for idx, name in enumerate(SEVERITIES)}
ATTACK_VECTORS: tuple[str, ...] = (
    "reentrancy_callback",
    "access_control_hijack",
    "oracle_manipulation",
    "flash_loan_manipulation",
    "governance_bypass",
    "approval_delegate_drain",
    "accounting_share_inflation",
    "bridge_validator_compromise",
    "unknown_anomalous_behavior",
)


def _validate_attack_vector(value: str) -> str:
    if not value:
        return ""
    normalized = value.strip().lower()
    if normalized not in ATTACK_VECTORS:
        raise ValueError(
            f"Unsupported attack_vector {value!r}; expected one of {ATTACK_VECTORS}"
        )
    return normalized


def canonical_json(obj: Any) -> bytes:
    """Serialize *obj* to deterministic canonical JSON bytes."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def sha256_hex(data: bytes | str) -> str:
    """Return lowercase SHA-256 hex digest of bytes or UTF-8 string."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def _validate_severity(value: str) -> str:
    normalized = value.strip().lower()
    if normalized not in SEVERITY_RANK:
        raise ValueError(f"Unsupported severity {value!r}; expected one of {SEVERITIES}")
    return normalized


def _validate_confidence(value: str) -> str:
    normalized = value.strip().lower()
    if normalized not in CONFIDENCES:
        raise ValueError(f"Unsupported confidence {value!r}; expected one of {CONFIDENCES}")
    return normalized


def compute_evidence_sha256(
    rule_id: str,
    file: str,
    line: int,
    snippet: str,
    source_sha256: str = "",
) -> str:
    """Compute a deterministic content hash identifying a specific finding."""
    payload = {
        "file": file,
        "line": line,
        "rule_id": rule_id,
        "snippet": snippet,
        "source_sha256": source_sha256,
    }
    return sha256_hex(canonical_json(payload))


@dataclass(frozen=True)
class Finding:
    """Single defensive static-analysis finding with remediation guidance."""

    rule_id: str
    title: str
    severity: str
    confidence: str
    category: str
    file: str
    line: int
    snippet: str
    evidence_sha256: str
    remediation: str
    end_line: int | None = None
    standard: str = ""
    attack_vector: str = ""
    confidence_rationale: str = ""
    defensible_actions: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "severity", _validate_severity(self.severity))
        object.__setattr__(self, "confidence", _validate_confidence(self.confidence))
        object.__setattr__(self, "attack_vector", _validate_attack_vector(self.attack_vector))
        object.__setattr__(self, "defensible_actions", tuple(str(a) for a in self.defensible_actions))
        if self.end_line is not None and self.end_line < self.line:
            raise ValueError("Invalid finding line range")
        if self.line < 1:
            raise ValueError(f"Finding line must be >= 1, got {self.line}")

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        if self.end_line is None:
            del data["end_line"]
        if not self.standard:
            del data["standard"]
        if not self.attack_vector:
            del data["attack_vector"]
        if not self.confidence_rationale:
            del data["confidence_rationale"]
        if not self.defensible_actions:
            del data["defensible_actions"]
        else:
            data["defensible_actions"] = list(self.defensible_actions)
        return data


@dataclass(frozen=True)
class WatchlistEntry:
    """Contract/script target ready to seed first-responder tracer intake."""

    chain_id: int
    address: str
    source_sha256: str
    finding_ids: tuple[str, ...]
    max_severity: str
    file: str = ""
    label: str = ""

    def __post_init__(self) -> None:
        if type(self.chain_id) is not int or self.chain_id <= 0:
            raise ValueError(f"chain_id must be a positive int, got {self.chain_id!r}")
        object.__setattr__(self, "max_severity", _validate_severity(self.max_severity))
        object.__setattr__(self, "address", self.address.lower())
        object.__setattr__(self, "finding_ids", tuple(sorted(set(self.finding_ids))))

    def to_dict(self) -> dict[str, Any]:
        return {
            "chain_id": self.chain_id,
            "address": self.address,
            "source_sha256": self.source_sha256,
            "finding_ids": list(self.finding_ids),
            "max_severity": self.max_severity,
            "file": self.file,
            "label": self.label,
        }


@dataclass(frozen=True)
class ScanReport:
    """Content-pinned scan-report/1 payload."""

    version: str
    notice: str
    chain_id: int
    target: str
    min_severity: str
    files_scanned: tuple[dict[str, str], ...]
    findings: tuple[Finding, ...]
    summary: dict[str, Any]
    report_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "notice": self.notice,
            "chain_id": self.chain_id,
            "target": self.target,
            "min_severity": self.min_severity,
            "files_scanned": list(self.files_scanned),
            "findings": [f.to_dict() for f in self.findings],
            "summary": self.summary,
            "report_sha256": self.report_sha256,
        }

    def to_json(self, *, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, indent=indent, ensure_ascii=True) + "\n"


@dataclass(frozen=True)
class WatchlistReport:
    """Content-pinned watchlist-target/1 handoff payload."""

    version: str
    notice: str
    chain_id: int
    source_report_sha256: str
    entries: tuple[WatchlistEntry, ...]
    watchlist_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "notice": self.notice,
            "chain_id": self.chain_id,
            "source_report_sha256": self.source_report_sha256,
            "entries": [e.to_dict() for e in self.entries],
            "watchlist_sha256": self.watchlist_sha256,
        }

    def to_json(self, *, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, indent=indent, ensure_ascii=True) + "\n"


def _sort_findings(findings: Sequence[Finding]) -> tuple[Finding, ...]:
    return tuple(
        sorted(
            findings,
            key=lambda f: (-SEVERITY_RANK[f.severity], f.file, f.line, f.rule_id, f.evidence_sha256),
        )
    )


def build_scan_report(
    *,
    target: str,
    files_scanned: Sequence[Mapping[str, str]],
    findings: Sequence[Finding],
    chain_id: int = 1,
    min_severity: str = "low",
) -> ScanReport:
    """Assemble and SHA-256 pin a deterministic scan-report/1 object."""
    if type(chain_id) is not int or chain_id <= 0:
        raise ValueError(f"chain_id must be a positive int, got {chain_id!r}")
    threshold = _validate_severity(min_severity)
    min_rank = SEVERITY_RANK[threshold]

    normalized_files = tuple(
        sorted(
            (dict(item) for item in files_scanned),
            key=lambda item: item.get("path", ""),
        )
    )
    filtered = _sort_findings([f for f in findings if SEVERITY_RANK[f.severity] >= min_rank])

    counts = {sev: 0 for sev in SEVERITIES}
    vector_counts: dict[str, int] = {}
    for f in filtered:
        counts[f.severity] += 1
        if f.attack_vector:
            vector_counts[f.attack_vector] = vector_counts.get(f.attack_vector, 0) + 1

    summary: dict[str, Any] = {
        "files_scanned": len(normalized_files),
        "total_findings": len(filtered),
        "by_severity": counts,
    }
    if vector_counts:
        summary["by_attack_vector"] = dict(sorted(vector_counts.items()))
    body = {
        "version": SCAN_REPORT_VERSION,
        "notice": DEFENSIVE_NOTICE,
        "chain_id": chain_id,
        "target": target,
        "min_severity": threshold,
        "files_scanned": list(normalized_files),
        "findings": [f.to_dict() for f in filtered],
        "summary": summary,
    }
    digest = sha256_hex(canonical_json(body))
    return ScanReport(
        version=SCAN_REPORT_VERSION,
        notice=DEFENSIVE_NOTICE,
        chain_id=chain_id,
        target=target,
        min_severity=threshold,
        files_scanned=normalized_files,
        findings=filtered,
        summary=summary,
        report_sha256=digest,
    )


def build_watchlist(
    report: ScanReport,
    *,
    address_map: Mapping[str, str] | None = None,
    min_severity: str = "medium",
) -> WatchlistReport:
    """Derive a deterministic watchlist-target/1 handoff from a ScanReport."""
    threshold = _validate_severity(min_severity)
    min_rank = SEVERITY_RANK[threshold]
    file_hashes = {item["path"]: item["sha256"] for item in report.files_scanned}
    file_labels = {item["path"]: item.get("label", "") for item in report.files_scanned}
    addr_lookup = dict(address_map or {})

    grouped: dict[str, list[Finding]] = {}
    for finding in report.findings:
        if SEVERITY_RANK[finding.severity] >= min_rank:
            grouped.setdefault(finding.file, []).append(finding)

    entries: list[WatchlistEntry] = []
    for path in sorted(grouped):
        group = grouped[path]
        max_sev = max(group, key=lambda f: SEVERITY_RANK[f.severity]).severity
        entries.append(
            WatchlistEntry(
                chain_id=report.chain_id,
                address=addr_lookup.get(path, ""),
                source_sha256=file_hashes.get(path, ""),
                finding_ids=tuple(f.rule_id for f in group),
                max_severity=max_sev,
                file=path,
                label=file_labels.get(path, ""),
            )
        )

    entries.sort(key=lambda e: (-SEVERITY_RANK[e.max_severity], e.file, e.address))
    body = {
        "version": WATCHLIST_VERSION,
        "notice": DEFENSIVE_NOTICE,
        "chain_id": report.chain_id,
        "source_report_sha256": report.report_sha256,
        "entries": [e.to_dict() for e in entries],
    }
    digest = sha256_hex(canonical_json(body))
    return WatchlistReport(
        version=WATCHLIST_VERSION,
        notice=DEFENSIVE_NOTICE,
        chain_id=report.chain_id,
        source_report_sha256=report.report_sha256,
        entries=tuple(entries),
        watchlist_sha256=digest,
    )


def verify_report_pin(data: Mapping[str, Any]) -> bool:
    """Verify the SHA-256 content pin of a deserialized scan-report/1 dict."""
    pin = data.get("report_sha256")
    if not isinstance(pin, str) or data.get("version") != SCAN_REPORT_VERSION:
        return False
    body = {k: v for k, v in data.items() if k != "report_sha256"}
    return sha256_hex(canonical_json(body)) == pin


def verify_watchlist_pin(data: Mapping[str, Any]) -> bool:
    """Verify the SHA-256 content pin of a deserialized watchlist-target/1 dict."""
    pin = data.get("watchlist_sha256")
    if not isinstance(pin, str) or data.get("version") != WATCHLIST_VERSION:
        return False
    body = {k: v for k, v in data.items() if k != "watchlist_sha256"}
    return sha256_hex(canonical_json(body)) == pin
