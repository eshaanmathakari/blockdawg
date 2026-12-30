"""Deterministic manifest builder and full integrity validator for the corpus.

Pure Python 3.12 stdlib only.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Any, Mapping, Sequence

from corpus.loader import DEFAULT_DATA_DIR, DEFAULT_MANIFEST_PATH, load_corpus, load_manifest
from corpus.schema import (
    CORPUS_MANIFEST_VERSION,
    CORPUS_RECORD_VERSION,
    CORPUS_VERSION,
    TIER_EXPECTED_COUNTS,
    TIER_FILE_MAP,
    TIERS,
    canonical_json_bytes,
    sha256_bytes,
    validate_record,
)


@dataclass(frozen=True)
class ValidationIssue:
    """Single validation or duplicate-detection finding."""

    level: str  # "error" | "warning"
    code: str
    incident_id: str | None
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "level": self.level,
            "code": self.code,
            "incident_id": self.incident_id,
            "message": self.message,
        }


@dataclass(frozen=True)
class ValidationReport:
    """Structured result returned by ``validate_corpus()``."""

    ok: bool
    total_incidents: int
    synthetic_incidents: int
    issues: tuple[ValidationIssue, ...] = ()
    duplicate_count: int = 0
    manifest_ok: bool = True
    reproducibility_ok: bool = True
    stats: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "total_incidents": self.total_incidents,
            "synthetic_incidents": self.synthetic_incidents,
            "duplicate_count": self.duplicate_count,
            "manifest_ok": self.manifest_ok,
            "reproducibility_ok": self.reproducibility_ok,
            "issues": [i.to_dict() for i in self.issues],
            "stats": dict(self.stats),
        }


def check_duplicates(records: Sequence[Mapping[str, Any]]) -> list[ValidationIssue]:
    """Detect duplicate incident IDs, (protocol, event_date) pairs, and reused tx hashes."""
    issues: list[ValidationIssue] = []
    seen_ids: dict[str, int] = {}
    seen_proto_date: dict[tuple[str, str], str] = {}
    seen_tx_hashes: dict[str, str] = {}

    for idx, rec in enumerate(records):
        iid = str(rec.get("incident_id", f"<idx:{idx}>"))
        if iid in seen_ids:
            issues.append(
                ValidationIssue(
                    level="error",
                    code="duplicate_incident_id",
                    incident_id=iid,
                    message=f"Duplicate incident_id {iid!r} (first seen at index {seen_ids[iid]})",
                )
            )
        else:
            seen_ids[iid] = idx

        proto = str(rec.get("protocol", "")).strip().lower()
        chron = rec.get("event_chronology") or {}
        edate = str(chron.get("event_date", "")).strip()
        if proto and edate:
            key = (proto, edate)
            if key in seen_proto_date:
                issues.append(
                    ValidationIssue(
                        level="error",
                        code="duplicate_protocol_date",
                        incident_id=iid,
                        message=f"Duplicate (protocol, event_date)={key!r}; conflicts with {seen_proto_date[key]!r}",
                    )
                )
            else:
                seen_proto_date[key] = iid

        for ev in rec.get("confirmed_blockchain_evidence") or ():
            if ev.get("kind") == "tx_hash":
                val = str(ev.get("value", "")).strip().lower()
                if val:
                    if val in seen_tx_hashes and seen_tx_hashes[val] != iid:
                        issues.append(
                            ValidationIssue(
                                level="error",
                                code="duplicate_tx_hash",
                                incident_id=iid,
                                message=f"tx_hash {val!r} already pinned on incident {seen_tx_hashes[val]!r}",
                            )
                        )
                    else:
                        seen_tx_hashes[val] = iid

    return issues


def _compute_aggregates(records: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    by_provenance = Counter(str(r.get("provenance")) for r in records)
    by_chain = Counter(str(r.get("chain")) for r in records)
    by_vector: Counter[str] = Counter()
    by_protocol_family = Counter(str(r.get("protocol_family")) for r in records)
    verified_disclosure_count = 0
    reconciled_count = 0
    verified_onchain_count = 0
    total_gaps = 0

    for r in records:
        for v in r.get("attack_vectors") or ():
            by_vector[str(v)] += 1
        chron = r.get("event_chronology") or {}
        if chron.get("earliest_verifiable_disclosure_time") is not None:
            verified_disclosure_count += 1
        rec_amt = r.get("independently_reconciled_amounts") or {}
        if rec_amt.get("confirmed_loss_usd_exact") is not None:
            reconciled_count += 1
        if any(bool(ev.get("verified_onchain")) for ev in (r.get("confirmed_blockchain_evidence") or ())):
            verified_onchain_count += 1
        total_gaps += len(r.get("evidence_gaps") or ())

    return {
        "by_provenance": dict(sorted(by_provenance.items())),
        "by_chain": dict(sorted(by_chain.items(), key=lambda kv: (-kv[1], kv[0]))),
        "by_vector": dict(sorted(by_vector.items(), key=lambda kv: (-kv[1], kv[0]))),
        "by_protocol_family": dict(sorted(by_protocol_family.items())),
        "protocol_family_count": len(by_protocol_family),
        "records_with_verified_disclosure_time": verified_disclosure_count,
        "records_with_independent_reconciliation": reconciled_count,
        "records_with_verified_onchain_evidence": verified_onchain_count,
        "total_evidence_gaps": total_gaps,
    }


def build_manifest_dict(data_dir: Path | None = None) -> dict[str, Any]:
    """Deterministically build the corpus manifest dict with file & content SHA-256 pins."""
    base = Path(data_dir) if data_dir is not None else DEFAULT_DATA_DIR
    file_hashes: dict[str, str] = {}
    tier_counts: dict[str, int] = {}
    all_records: list[dict[str, Any]] = []

    for tier in TIERS:
        fname = TIER_FILE_MAP[tier]
        fpath = base / fname
        raw_bytes = fpath.read_bytes()
        file_hashes[fname] = sha256_bytes(raw_bytes)
        tier_records = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(tier_records, list):
            raise ValueError(f"Tier file {fpath} must contain a JSON array")
        tier_counts[tier] = len(tier_records)
        all_records.extend(tier_records)

    manifest_records = [
        {
            "incident_id": r["incident_id"],
            "tier": r["tier"],
            "protocol": r["protocol"],
            "protocol_family": r["protocol_family"],
            "chain": r["chain"],
            "event_date": r["event_chronology"]["event_date"],
            "provenance": r["provenance"],
            "content_sha256": r["content_sha256"],
            "gap_count": len(r["evidence_gaps"]),
        }
        for r in all_records
    ]

    synthetic_count = sum(1 for r in all_records if "synthetic" in str(r.get("provenance", "")).lower())

    manifest: dict[str, Any] = {
        "manifest_version": CORPUS_MANIFEST_VERSION,
        "corpus_version": CORPUS_VERSION,
        "schema_version": CORPUS_RECORD_VERSION,
        "total_incidents": len(all_records),
        "synthetic_incidents": synthetic_count,
        "tier_counts": tier_counts,
        "file_hashes": dict(sorted(file_hashes.items())),
        "records": manifest_records,
        "aggregates": _compute_aggregates(all_records),
    }
    manifest["manifest_sha256"] = sha256_bytes(canonical_json_bytes(manifest))
    return manifest


def write_manifest(
    *,
    data_dir: Path | None = None,
    manifest_path: Path | None = None,
) -> dict[str, Any]:
    """Build and write ``manifest.json`` deterministically."""
    manifest = build_manifest_dict(data_dir=data_dir)
    out = Path(manifest_path) if manifest_path is not None else DEFAULT_MANIFEST_PATH
    out.write_text(json.dumps(manifest, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    return manifest


def validate_corpus(
    *,
    data_dir: Path | None = None,
    manifest_path: Path | None = None,
    records_override: Sequence[Mapping[str, Any]] | None = None,
    check_tier_counts: bool = True,
) -> ValidationReport:
    """Validate every record, duplicate invariants, file hashes, and manifest pins."""
    issues: list[ValidationIssue] = []

    if records_override is not None:
        records: list[Mapping[str, Any]] = list(records_override)
        check_manifest = False
    else:
        base = Path(data_dir) if data_dir is not None else DEFAULT_DATA_DIR
        records = []
        for tier in TIERS:
            fname = TIER_FILE_MAP[tier]
            fpath = base / fname
            if not fpath.exists():
                issues.append(
                    ValidationIssue("error", "missing_tier_file", None, f"Missing corpus file: {fpath}")
                )
                continue
            tier_recs = json.loads(fpath.read_text(encoding="utf-8"))
            if not isinstance(tier_recs, list):
                issues.append(
                    ValidationIssue("error", "invalid_tier_file", None, f"{fname} must be a JSON array")
                )
                continue
            if check_tier_counts and len(tier_recs) != TIER_EXPECTED_COUNTS[tier]:
                issues.append(
                    ValidationIssue(
                        "error",
                        "tier_count_mismatch",
                        None,
                        f"Tier {tier!r} expected {TIER_EXPECTED_COUNTS[tier]} records, got {len(tier_recs)}",
                    )
                )
            for r in tier_recs:
                if isinstance(r, Mapping) and r.get("tier") != tier:
                    issues.append(
                        ValidationIssue(
                            "error",
                            "tier_file_mismatch",
                            str(r.get("incident_id")),
                            f"Record in {fname} declares tier={r.get('tier')!r}, expected {tier!r}",
                        )
                    )
            records.extend(tier_recs)
        check_manifest = True

    # Per-record validation
    for idx, rec in enumerate(records):
        iid = str(rec.get("incident_id", f"<idx:{idx}>")) if isinstance(rec, Mapping) else f"<idx:{idx}>"
        for err in validate_record(rec, check_pin=True):
            issues.append(ValidationIssue("error", "schema_violation", iid, err))

    # Duplicate checks
    dup_issues = check_duplicates(records)
    issues.extend(dup_issues)

    # Synthetic count
    synthetic_count = sum(
        1 for r in records if isinstance(r, Mapping) and "synthetic" in str(r.get("provenance", "")).lower()
    )
    if synthetic_count != 0:
        issues.append(
            ValidationIssue(
                "error",
                "synthetic_forbidden",
                None,
                f"Corpus must contain 0 synthetic records, found {synthetic_count}",
            )
        )

    manifest_ok = True
    reproducibility_ok = True
    if check_manifest:
        mpath = Path(manifest_path) if manifest_path is not None else DEFAULT_MANIFEST_PATH
        if not mpath.exists():
            manifest_ok = False
            reproducibility_ok = False
            issues.append(ValidationIssue("error", "missing_manifest", None, f"Missing manifest: {mpath}"))
        else:
            stored = load_manifest(mpath)
            stored_sha = stored.get("manifest_sha256")
            stored_body = {k: v for k, v in stored.items() if k != "manifest_sha256"}
            computed_stored_sha = sha256_bytes(canonical_json_bytes(stored_body))
            if stored_sha != computed_stored_sha:
                manifest_ok = False
                issues.append(
                    ValidationIssue(
                        "error",
                        "manifest_sha256_mismatch",
                        None,
                        f"Stored manifest_sha256={stored_sha} != recomputed={computed_stored_sha}",
                    )
                )
            expected_manifest = build_manifest_dict(data_dir=data_dir)
            if stored != expected_manifest:
                reproducibility_ok = False
                manifest_ok = False
                issues.append(
                    ValidationIssue(
                        "error",
                        "manifest_drift",
                        None,
                        "Stored manifest.json does not match deterministically rebuilt manifest",
                    )
                )

    stats = _compute_aggregates([r for r in records if isinstance(r, Mapping)])
    stats["total_incidents"] = len(records)
    stats["synthetic_incidents"] = synthetic_count
    stats["tier_counts"] = dict(Counter(str(r.get("tier")) for r in records if isinstance(r, Mapping)))

    ok = not any(i.level == "error" for i in issues)
    return ValidationReport(
        ok=ok,
        total_incidents=len(records),
        synthetic_incidents=synthetic_count,
        issues=tuple(issues),
        duplicate_count=len(dup_issues),
        manifest_ok=manifest_ok,
        reproducibility_ok=reproducibility_ok,
        stats=stats,
    )
