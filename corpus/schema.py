"""Canonical schema and strict scientific-honesty validator for historical incidents.

Pure Python 3.12 stdlib only. Aligns ``attack_vectors`` with the 10 canonical
vector IDs in ``observatory/taxonomy.py``.
"""

from __future__ import annotations

from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
import hashlib
import json
import re
from typing import Any, Mapping

CORPUS_VERSION = "0.4.0"
CORPUS_RECORD_VERSION = "historical-incident/1"
CORPUS_MANIFEST_VERSION = "corpus-manifest/1"

TIERS: tuple[str, ...] = ("tier_10", "tier_25", "tier_50", "tier_100")

TIER_FILE_MAP: dict[str, str] = {
    "tier_10": "tier_10_flagship.json",
    "tier_25": "tier_25_expanded.json",
    "tier_50": "tier_50_expanded.json",
    "tier_100": "tier_100_expanded.json",
}

TIER_EXPECTED_COUNTS: dict[str, int] = {
    "tier_10": 10,
    "tier_25": 15,
    "tier_50": 25,
    "tier_100": 50,
}

PROVENANCE_VALUES: tuple[str, ...] = (
    "historical_verified",
    "historical_reconstruction",
)

# Exact mirror of observatory/taxonomy.py CANONICAL_VECTOR_IDS (kept standalone
# so corpus/ has zero non-stdlib runtime imports).
CANONICAL_VECTOR_IDS: tuple[str, ...] = (
    "flash_loan_manipulation",
    "governance_bypass",
    "reentrancy_callback",
    "oracle_manipulation",
    "access_control_hijack",
    "approval_delegate_drain",
    "accounting_share_inflation",
    "bridge_validator_compromise",
    "atomic_constructor_attack",
    "unknown_anomalous_behavior",
)

RECOVERY_STATUSES: tuple[str, ...] = (
    "none",
    "partial",
    "full",
    "frozen",
    "unknown",
    "pending",
)

EVIDENCE_KINDS: tuple[str, ...] = (
    "tx_hash",
    "contract_address",
    "attacker_address",
    "bridge_address",
    "wallet_address",
    "block_number",
    "slot_number",
    "governance_proposal",
)

SOURCE_KINDS: tuple[str, ...] = (
    "official_disclosure",
    "official_postmortem",
    "governance_forum",
    "blockchain_explorer",
    "security_firm_analysis",
    "regulatory_filing",
    "postmortem_retrospective",
    "news_summary",
    "rekt_article",
    "annual_report",
    "analytics_retrospective",
)

# Sources that are inherently retrospective and must never masquerade as
# contemporaneous disclosures (is_retrospective must be True).
RETROSPECTIVE_SOURCE_KINDS: frozenset[str] = frozenset(
    {
        "postmortem_retrospective",
        "news_summary",
        "rekt_article",
        "annual_report",
        "analytics_retrospective",
    }
)

REQUIRED_RECORD_FIELDS: tuple[str, ...] = (
    "schema_version",
    "incident_id",
    "tier",
    "protocol",
    "protocol_family",
    "title",
    "chain",
    "chain_id",
    "attack_vectors",
    "event_chronology",
    "primary_references",
    "confirmed_blockchain_evidence",
    "original_reported_claims",
    "independently_reconciled_amounts",
    "recovery_info",
    "evidence_gaps",
    "revisions",
    "provenance",
    "content_sha256",
)

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_EXACT_DECIMAL_RE = re.compile(r"^(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize *obj* deterministically as canonical UTF-8 JSON bytes."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    """Return lowercase hex SHA-256 digest of *data*."""
    return hashlib.sha256(data).hexdigest()


def compute_content_sha256(record: Mapping[str, Any]) -> str:
    """Compute canonical SHA-256 content pin excluding top-level ``content_sha256``."""
    body = {k: v for k, v in record.items() if k != "content_sha256"}
    return sha256_bytes(canonical_json_bytes(body))


def parse_iso_utc(value: str) -> datetime:
    """Parse a strict ISO-8601 UTC timestamp string (YYYY-MM-DDTHH:MM:SSZ)."""
    if not isinstance(value, str) or not _ISO_UTC_RE.fullmatch(value):
        raise ValueError(f"Expected strict ISO-8601 UTC string 'YYYY-MM-DDTHH:MM:SSZ', got {value!r}")
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def is_valid_date(value: Any) -> bool:
    if not isinstance(value, str) or not _DATE_RE.fullmatch(value):
        return False
    try:
        datetime.strptime(value, "%Y-%m-%d")
        return True
    except ValueError:
        return False


def validate_exact_decimal_str_or_none(value: Any, field_name: str) -> list[str]:
    """Ensure a monetary value is strictly an exact non-negative decimal string or None."""
    if value is None:
        return []
    if isinstance(value, bool):
        return [f"{field_name}: bool values are forbidden for monetary amounts"]
    if isinstance(value, float):
        return [f"{field_name}: float values are forbidden for monetary amounts; use exact decimal string or null"]
    if isinstance(value, int):
        return [f"{field_name}: int values are forbidden for monetary amounts; use exact decimal string or null"]
    if not isinstance(value, str):
        return [f"{field_name}: expected exact decimal string or null, got {type(value).__name__}"]
    if not _EXACT_DECIMAL_RE.fullmatch(value):
        return [f"{field_name}: invalid exact decimal string {value!r}"]
    try:
        d = Decimal(value)
    except InvalidOperation:
        return [f"{field_name}: unparseable decimal string {value!r}"]
    if not d.is_finite():
        return [f"{field_name}: non-finite decimal value {value!r}"]
    return []


def validate_record(record: Mapping[str, Any], *, check_pin: bool = True) -> list[str]:
    """Validate a single corpus incident record. Returns a list of error messages."""
    errors: list[str] = []

    if not isinstance(record, Mapping):
        return ["record must be a JSON object"]

    for field in REQUIRED_RECORD_FIELDS:
        if field not in record:
            errors.append(f"missing required field: {field}")
    if errors:
        return errors

    if record["schema_version"] != CORPUS_RECORD_VERSION:
        errors.append(
            f"schema_version must be {CORPUS_RECORD_VERSION!r}, got {record['schema_version']!r}"
        )

    incident_id = record["incident_id"]
    if not isinstance(incident_id, str) or not _SLUG_RE.fullmatch(incident_id):
        errors.append(f"incident_id must be a lowercase slug, got {incident_id!r}")

    tier = record["tier"]
    if tier not in TIERS:
        errors.append(f"tier must be one of {TIERS}, got {tier!r}")

    for str_field in ("protocol", "title", "chain"):
        val = record[str_field]
        if not isinstance(val, str) or not val.strip():
            errors.append(f"{str_field} must be a non-empty string")

    pf = record["protocol_family"]
    if not isinstance(pf, str) or not _SLUG_RE.fullmatch(pf):
        errors.append(f"protocol_family must be a non-empty lowercase slug, got {pf!r}")

    chain_id = record["chain_id"]
    if isinstance(chain_id, bool) or isinstance(chain_id, float):
        errors.append("chain_id must be positive int, non-empty str, or null (never bool/float)")
    elif isinstance(chain_id, int) and chain_id <= 0:
        errors.append(f"chain_id integer must be > 0, got {chain_id}")
    elif isinstance(chain_id, str) and not chain_id.strip():
        errors.append("chain_id string must be non-empty")
    elif chain_id is not None and not isinstance(chain_id, (int, str)):
        errors.append(f"chain_id has invalid type {type(chain_id).__name__}")

    # Attack vectors
    vectors = record["attack_vectors"]
    if not isinstance(vectors, list) or not vectors:
        errors.append("attack_vectors must be a non-empty list")
    else:
        seen_v: set[str] = set()
        for v in vectors:
            if not isinstance(v, str) or v not in CANONICAL_VECTOR_IDS:
                errors.append(f"unknown attack vector {v!r}; expected one of {CANONICAL_VECTOR_IDS}")
            elif v in seen_v:
                errors.append(f"duplicate attack vector {v!r}")
            else:
                seen_v.add(v)

    # Provenance (strictly historical_verified or historical_reconstruction)
    provenance = record["provenance"]
    if provenance == "synthetic_fixture" or (isinstance(provenance, str) and "synthetic" in provenance.lower()):
        errors.append(f"synthetic provenance is strictly forbidden in corpus/: {provenance!r}")
    elif provenance not in PROVENANCE_VALUES:
        errors.append(f"provenance must be one of {PROVENANCE_VALUES}, got {provenance!r}")

    # Evidence gaps list
    gaps_raw = record["evidence_gaps"]
    gap_set: set[str] = set()
    if not isinstance(gaps_raw, list):
        errors.append("evidence_gaps must be a list of strings")
    else:
        for g in gaps_raw:
            if not isinstance(g, str) or not g.strip():
                errors.append(f"evidence_gaps entry must be non-empty string, got {g!r}")
            elif g in gap_set:
                errors.append(f"duplicate evidence_gaps entry {g!r}")
            else:
                gap_set.add(g)

    # Chronology
    chron = record["event_chronology"]
    event_dt: datetime | None = None
    obs_dt: datetime | None = None
    disc_dt: datetime | None = None
    if not isinstance(chron, Mapping):
        errors.append("event_chronology must be an object")
    else:
        for req_c in ("event_date", "event_time", "observation_time", "earliest_verifiable_disclosure_time"):
            if req_c not in chron:
                errors.append(f"event_chronology missing required field {req_c!r}")
        if not is_valid_date(chron.get("event_date")):
            errors.append(f"event_chronology.event_date must be YYYY-MM-DD, got {chron.get('event_date')!r}")
        for key in ("event_time", "observation_time", "earliest_verifiable_disclosure_time"):
            val = chron.get(key)
            if val is None:
                continue
            try:
                parsed = parse_iso_utc(val)
            except ValueError as exc:
                errors.append(f"event_chronology.{key}: {exc}")
                continue
            if key == "event_time":
                event_dt = parsed
            elif key == "observation_time":
                obs_dt = parsed
            elif key == "earliest_verifiable_disclosure_time":
                disc_dt = parsed
        if event_dt is not None and obs_dt is not None and obs_dt < event_dt:
            errors.append("event_chronology.observation_time must be >= event_time")
        if event_dt is not None and disc_dt is not None and disc_dt < event_dt:
            errors.append("event_chronology.earliest_verifiable_disclosure_time must be >= event_time")
        if event_dt is None and "event_time_unverified" not in gap_set:
            errors.append("event_chronology.event_time is null without 'event_time_unverified' in evidence_gaps")
        if obs_dt is None and "observation_time_unverified" not in gap_set:
            errors.append("event_chronology.observation_time is null without 'observation_time_unverified' in evidence_gaps")
        if disc_dt is None and "earliest_verifiable_disclosure_time_unverified" not in gap_set:
            errors.append(
                "event_chronology.earliest_verifiable_disclosure_time is null without "
                "'earliest_verifiable_disclosure_time_unverified' in evidence_gaps"
            )

    # Primary references
    refs = record["primary_references"]
    ref_ids: set[str] = set()
    has_verified_contemporaneous_ref = False
    if not isinstance(refs, list) or not refs:
        errors.append("primary_references must be a non-empty list")
    else:
        for i, ref in enumerate(refs):
            prefix = f"primary_references[{i}]"
            if not isinstance(ref, Mapping):
                errors.append(f"{prefix} must be an object")
                continue
            for rk in ("ref_id", "title", "url", "source_kind", "publication_time", "is_retrospective"):
                if rk not in ref:
                    errors.append(f"{prefix} missing required field {rk!r}")
            rid = ref.get("ref_id")
            if not isinstance(rid, str) or not rid.strip():
                errors.append(f"{prefix}.ref_id must be a non-empty string")
            elif rid in ref_ids:
                errors.append(f"{prefix}.ref_id duplicate {rid!r}")
            else:
                ref_ids.add(rid)
            url = ref.get("url")
            if not isinstance(url, str) or not url.startswith("https://"):
                errors.append(f"{prefix}.url must start with 'https://', got {url!r}")
            sk = ref.get("source_kind")
            if sk not in SOURCE_KINDS:
                errors.append(f"{prefix}.source_kind invalid: {sk!r}")
            is_retro = ref.get("is_retrospective")
            if not isinstance(is_retro, bool):
                errors.append(f"{prefix}.is_retrospective must be a bool")
                continue
            pub_raw = ref.get("publication_time")
            pub_dt: datetime | None = None
            if pub_raw is not None:
                try:
                    pub_dt = parse_iso_utc(pub_raw)
                except ValueError as exc:
                    errors.append(f"{prefix}.publication_time: {exc}")
            if sk in RETROSPECTIVE_SOURCE_KINDS and not is_retro:
                errors.append(
                    f"{prefix}: retrospective source_kind {sk!r} cannot have is_retrospective=false"
                )
            if not is_retro:
                if pub_dt is None:
                    errors.append(
                        f"{prefix}: contemporaneous reference (is_retrospective=false) requires non-null publication_time"
                    )
                else:
                    if event_dt is not None and pub_dt < event_dt:
                        errors.append(
                            f"{prefix}: contemporaneous publication_time ({pub_raw}) precedes event_time"
                        )
                    else:
                        has_verified_contemporaneous_ref = True
        if not has_verified_contemporaneous_ref and "contemporaneous_disclosure_missing" not in gap_set:
            errors.append(
                "all primary_references are retrospective/unverified without 'contemporaneous_disclosure_missing' in evidence_gaps"
            )

    # Confirmed blockchain evidence
    ev_list = record["confirmed_blockchain_evidence"]
    has_verified_onchain = False
    if not isinstance(ev_list, list):
        errors.append("confirmed_blockchain_evidence must be a list")
    else:
        for i, ev in enumerate(ev_list):
            prefix = f"confirmed_blockchain_evidence[{i}]"
            if not isinstance(ev, Mapping):
                errors.append(f"{prefix} must be an object")
                continue
            for ek in ("kind", "chain_id", "value", "block_number", "verified_onchain", "note"):
                if ek not in ev:
                    errors.append(f"{prefix} missing required field {ek!r}")
            if ev.get("kind") not in EVIDENCE_KINDS:
                errors.append(f"{prefix}.kind invalid: {ev.get('kind')!r}")
            if not isinstance(ev.get("value"), str) or not ev["value"].strip():
                errors.append(f"{prefix}.value must be a non-empty string")
            bn = ev.get("block_number")
            if bn is not None and (isinstance(bn, bool) or not isinstance(bn, int) or bn < 0):
                errors.append(f"{prefix}.block_number must be non-negative int or null, got {bn!r}")
            vo = ev.get("verified_onchain")
            if not isinstance(vo, bool):
                errors.append(f"{prefix}.verified_onchain must be bool")
            elif vo is True:
                has_verified_onchain = True
        if not has_verified_onchain and "onchain_evidence_unpinned" not in gap_set:
            errors.append(
                "no verified on-chain evidence pinned without 'onchain_evidence_unpinned' in evidence_gaps"
            )

    # Original reported claims
    claims = record["original_reported_claims"]
    if not isinstance(claims, list) or not claims:
        errors.append("original_reported_claims must be a non-empty list")
    else:
        any_null_claim = False
        for i, cl in enumerate(claims):
            prefix = f"original_reported_claims[{i}]"
            if not isinstance(cl, Mapping):
                errors.append(f"{prefix} must be an object")
                continue
            for ck in ("amount_usd_exact", "basis", "source_ref", "reported_at", "uncertainty_note"):
                if ck not in cl:
                    errors.append(f"{prefix} missing required field {ck!r}")
            errors.extend(validate_exact_decimal_str_or_none(cl.get("amount_usd_exact"), f"{prefix}.amount_usd_exact"))
            if cl.get("amount_usd_exact") is None:
                any_null_claim = True
            if not isinstance(cl.get("basis"), str) or not cl["basis"].strip():
                errors.append(f"{prefix}.basis must be a non-empty string")
            sref = cl.get("source_ref")
            if not isinstance(sref, str) or sref not in ref_ids:
                errors.append(f"{prefix}.source_ref {sref!r} not found in primary_references")
            rep_at = cl.get("reported_at")
            if rep_at is not None:
                try:
                    parse_iso_utc(rep_at)
                except ValueError as exc:
                    errors.append(f"{prefix}.reported_at: {exc}")
            if not isinstance(cl.get("uncertainty_note"), str) or not cl["uncertainty_note"].strip():
                errors.append(f"{prefix}.uncertainty_note must be a non-empty string")
        if any_null_claim and "reported_claim_amount_unavailable" not in gap_set:
            errors.append(
                "original_reported_claims contains null amount without 'reported_claim_amount_unavailable' in evidence_gaps"
            )

    # Independently reconciled amounts
    rec_amt = record["independently_reconciled_amounts"]
    if not isinstance(rec_amt, Mapping):
        errors.append("independently_reconciled_amounts must be an object")
    else:
        for rk in ("confirmed_loss_usd_exact", "native_amounts", "reconciled_at", "reconciliation_method", "source_ref", "notes"):
            if rk not in rec_amt:
                errors.append(f"independently_reconciled_amounts missing required field {rk!r}")
        errors.extend(
            validate_exact_decimal_str_or_none(
                rec_amt.get("confirmed_loss_usd_exact"),
                "independently_reconciled_amounts.confirmed_loss_usd_exact",
            )
        )
        if rec_amt.get("confirmed_loss_usd_exact") is None:
            if "independent_onchain_reconciliation_pending" not in gap_set:
                errors.append(
                    "independently_reconciled_amounts.confirmed_loss_usd_exact is null without "
                    "'independent_onchain_reconciliation_pending' in evidence_gaps"
                )
        else:
            sref = rec_amt.get("source_ref")
            if not isinstance(sref, str) or sref not in ref_ids:
                errors.append(
                    "confirmed_loss_usd_exact is non-null but independently_reconciled_amounts.source_ref "
                    "is missing from primary_references"
                )
        if rec_amt.get("reconciled_at") is not None:
            try:
                parse_iso_utc(rec_amt["reconciled_at"])
            except ValueError as exc:
                errors.append(f"independently_reconciled_amounts.reconciled_at: {exc}")
        native = rec_amt.get("native_amounts")
        if not isinstance(native, list):
            errors.append("independently_reconciled_amounts.native_amounts must be a list")
        else:
            for i, na in enumerate(native):
                np = f"independently_reconciled_amounts.native_amounts[{i}]"
                if not isinstance(na, Mapping):
                    errors.append(f"{np} must be an object")
                    continue
                if not isinstance(na.get("asset"), str) or not na["asset"].strip():
                    errors.append(f"{np}.asset must be a non-empty string")
                errors.extend(validate_exact_decimal_str_or_none(na.get("amount_exact"), f"{np}.amount_exact"))

    # Recovery info
    recovery = record["recovery_info"]
    if not isinstance(recovery, Mapping):
        errors.append("recovery_info must be an object")
    else:
        for rk in ("status", "recovered_usd_exact", "recovery_time", "notes"):
            if rk not in recovery:
                errors.append(f"recovery_info missing required field {rk!r}")
        rstatus = recovery.get("status")
        if rstatus not in RECOVERY_STATUSES:
            errors.append(f"recovery_info.status invalid: {rstatus!r}")
        errors.extend(
            validate_exact_decimal_str_or_none(
                recovery.get("recovered_usd_exact"), "recovery_info.recovered_usd_exact"
            )
        )
        if recovery.get("recovery_time") is not None:
            try:
                parse_iso_utc(recovery["recovery_time"])
            except ValueError as exc:
                errors.append(f"recovery_info.recovery_time: {exc}")
        if rstatus in {"unknown", "pending"} and "recovery_status_unverified" not in gap_set:
            errors.append(
                f"recovery_info.status={rstatus!r} requires 'recovery_status_unverified' in evidence_gaps"
            )
        if rstatus in {"partial", "full", "frozen"} and recovery.get("recovered_usd_exact") is None:
            if "recovery_amount_unverified" not in gap_set:
                errors.append(
                    f"recovery_info.status={rstatus!r} with null recovered_usd_exact requires "
                    "'recovery_amount_unverified' in evidence_gaps"
                )

    # Provenance honesty gate
    if provenance == "historical_verified":
        if not has_verified_onchain:
            errors.append(
                "provenance 'historical_verified' requires at least one confirmed_blockchain_evidence item with verified_onchain=true"
            )
        if not has_verified_contemporaneous_ref:
            errors.append(
                "provenance 'historical_verified' requires at least one primary_references item with "
                "is_retrospective=false and verified publication_time >= event_time"
            )

    # Revisions (append-only, monotonically non-decreasing timestamps)
    revs = record["revisions"]
    if not isinstance(revs, list) or not revs:
        errors.append("revisions must be a non-empty list")
    else:
        seen_rev_ids: set[str] = set()
        prev_dt: datetime | None = None
        for i, rev in enumerate(revs):
            rp = f"revisions[{i}]"
            if not isinstance(rev, Mapping):
                errors.append(f"{rp} must be an object")
                continue
            for rk in ("revision_id", "timestamp", "reason", "changes"):
                if rk not in rev:
                    errors.append(f"{rp} missing required field {rk!r}")
            rid = rev.get("revision_id")
            if not isinstance(rid, str) or not rid.strip():
                errors.append(f"{rp}.revision_id must be non-empty string")
            elif rid in seen_rev_ids:
                errors.append(f"{rp}.revision_id duplicate {rid!r}")
            else:
                seen_rev_ids.add(rid)
            ts_raw = rev.get("timestamp")
            try:
                rdt = parse_iso_utc(ts_raw)
            except ValueError as exc:
                errors.append(f"{rp}.timestamp: {exc}")
            else:
                if prev_dt is not None and rdt < prev_dt:
                    errors.append(f"{rp}.timestamp must be monotonically non-decreasing")
                prev_dt = rdt
            if not isinstance(rev.get("reason"), str) or not rev["reason"].strip():
                errors.append(f"{rp}.reason must be non-empty string")
            if not isinstance(rev.get("changes"), Mapping):
                errors.append(f"{rp}.changes must be an object")

    # Content SHA-256 pin
    pin = record["content_sha256"]
    if not isinstance(pin, str) or not _SHA256_RE.fullmatch(pin):
        errors.append(f"content_sha256 must be a 64-char lowercase hex SHA-256 string, got {pin!r}")
    elif check_pin:
        expected = compute_content_sha256(record)
        if pin != expected:
            errors.append(f"content_sha256 mismatch: stored={pin}, computed={expected}")

    return errors
