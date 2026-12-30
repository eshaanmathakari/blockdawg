"""Corpus loader and clean bridge to ``observatory.incident_model`` (incident-record/2).

Pure Python 3.12 stdlib only.
"""

from __future__ import annotations

from datetime import datetime, timezone
from decimal import Decimal
import json
from pathlib import Path
from typing import Any, Mapping

from corpus.schema import (
    TIER_FILE_MAP,
    TIERS,
    canonical_json_bytes,
    sha256_bytes,
)

CORPUS_DIR = Path(__file__).resolve().parent
DEFAULT_DATA_DIR = CORPUS_DIR / "data"
DEFAULT_MANIFEST_PATH = CORPUS_DIR / "manifest.json"


def load_manifest(manifest_path: Path | None = None) -> dict[str, Any]:
    """Load the machine-readable corpus manifest JSON."""
    path = Path(manifest_path) if manifest_path is not None else DEFAULT_MANIFEST_PATH
    with path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"Corpus manifest at {path} must be a JSON object")
    return data


def load_corpus(
    tier: str | None = None,
    *,
    data_dir: Path | None = None,
) -> list[dict[str, Any]]:
    """Load historical incident records, optionally filtered by a single tier."""
    base = Path(data_dir) if data_dir is not None else DEFAULT_DATA_DIR
    if tier is not None:
        if tier not in TIERS:
            raise ValueError(f"Unknown tier {tier!r}; expected one of {TIERS}")
        tiers_to_load = (tier,)
    else:
        tiers_to_load = TIERS

    records: list[dict[str, Any]] = []
    for t in tiers_to_load:
        fpath = base / TIER_FILE_MAP[t]
        with fpath.open("r", encoding="utf-8") as fh:
            tier_records = json.load(fh)
        if not isinstance(tier_records, list):
            raise ValueError(f"Corpus tier file {fpath} must contain a JSON array")
        records.extend(tier_records)
    return records


def get_incident(
    incident_id: str,
    *,
    data_dir: Path | None = None,
) -> dict[str, Any] | None:
    """Lookup a single incident record by ``incident_id`` (returns None if missing)."""
    target = str(incident_id).strip()
    for rec in load_corpus(data_dir=data_dir):
        if rec.get("incident_id") == target:
            return rec
    return None


def _iso_to_unix_ts(value: str) -> int:
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp())


def _normalize_usd_two_decimals(value: str | None) -> str:
    if value is None:
        return "0.00"
    d = Decimal(value)
    return f"{d:.2f}"


def convert_to_observatory_dict(record: Mapping[str, Any]) -> dict[str, Any]:
    """Convert a ``historical-incident/1`` record into an ``incident-record/2`` dict.

    Preserves scientific honesty: when ``confirmed_loss_usd_exact`` is ``null``
    (independent reconciliation pending), it is NEVER promoted to a confirmed
    claim — ``confirmed_loss_usd_exact`` stays ``"0.00"`` while any reported
    estimate is placed in ``uncertain_exposure_usd_exact`` with explicit
    uncertainty notes and ``coverage.status = "partial"``.
    """
    chron = record["event_chronology"]
    first_obs_iso = chron.get("event_time") or f"{chron['event_date']}T00:00:00Z"
    first_obs_ts = _iso_to_unix_ts(first_obs_iso)

    first_block: int | None = None
    for ev in record.get("confirmed_blockchain_evidence") or ():
        bn = ev.get("block_number")
        if isinstance(bn, int) and bn >= 0:
            first_block = bn
            break

    _vector_meta = {
        "flash_loan_manipulation": ("Flash Loan State Manipulation", "high"),
        "governance_bypass": ("Governance & Timelock Bypass", "critical"),
        "reentrancy_callback": ("Reentrancy & Callback Exploitation", "high"),
        "oracle_manipulation": ("Oracle & Price Feed Manipulation", "high"),
        "access_control_hijack": ("Access Control & Upgrade Hijack", "critical"),
        "approval_delegate_drain": ("Approval, Permit & Delegatecall Drain", "high"),
        "accounting_share_inflation": ("Accounting, Donation & Share Inflation", "high"),
        "bridge_validator_compromise": ("Bridge & Cross-Chain Proof Compromise", "critical"),
        "atomic_constructor_attack": ("Atomic Constructor / Ephemeral Contract", "high"),
        "unknown_anomalous_behavior": ("Unknown Anomalous Behavior (Abstention)", "medium"),
    }

    attack_vectors: list[dict[str, Any]] = []
    for idx, vid in enumerate(record["attack_vectors"]):
        label, sev = _vector_meta[vid]
        attack_vectors.append(
            {
                "vector_id": vid,
                "label": label,
                "severity_baseline": sev,
                "confidence": 0.9 if idx == 0 else 0.7,
                "primary": idx == 0,
                "supporting_signals": [f"corpus:{record['incident_id']}"],
                "uncertainty_reasons": list(record.get("evidence_gaps") or ()),
            }
        )

    reconciled = record["independently_reconciled_amounts"]
    rec_loss = reconciled.get("confirmed_loss_usd_exact")
    claims = record.get("original_reported_claims") or ()
    first_claim_amount = claims[0].get("amount_usd_exact") if claims else None

    uncertainty_notes: list[str] = []
    if rec_loss is None:
        confirmed_usd = "0.00"
        uncertain_usd = _normalize_usd_two_decimals(first_claim_amount)
        uncertainty_notes.append(
            "independent_onchain_reconciliation_pending: confirmed_loss_usd_exact is null in corpus record."
        )
    else:
        confirmed_usd = _normalize_usd_two_decimals(rec_loss)
        uncertain_usd = "0.00"

    if record.get("evidence_gaps"):
        uncertainty_notes.append(f"evidence_gaps: {', '.join(record['evidence_gaps'])}")

    recovered_raw = record["recovery_info"].get("recovered_usd_exact")
    recovered_usd = _normalize_usd_two_decimals(recovered_raw)
    net_val = Decimal(confirmed_usd) - Decimal(recovered_usd)
    net_usd = f"{net_val:.2f}" if net_val >= 0 else format(net_val, "f")

    evidence_items: list[dict[str, Any]] = []
    for ref in record.get("primary_references") or ():
        obs_at = ref.get("publication_time") or first_obs_iso
        ev_body = {
            "evidence_id": f"{record['incident_id']}-{ref['ref_id']}",
            "kind": ref["source_kind"],
            "fact_type": "external_claim",
            "source": ref["url"],
            "observed_at": obs_at,
            "summary": ref["title"],
            "data": {
                "is_retrospective": ref["is_retrospective"],
                "publication_time_verified": ref["publication_time"] is not None,
            },
        }
        ev_body["sha256"] = sha256_bytes(canonical_json_bytes(ev_body))
        evidence_items.append(ev_body)

    for idx, chain_ev in enumerate(record.get("confirmed_blockchain_evidence") or ()):
        ev_body = {
            "evidence_id": f"{record['incident_id']}-onchain-{idx + 1}",
            "kind": chain_ev["kind"],
            "fact_type": "on_chain_fact",
            "source": f"chain:{record['chain']}:{chain_ev['value']}",
            "observed_at": first_obs_iso,
            "summary": chain_ev["note"],
            "data": {
                "chain_id": chain_ev["chain_id"],
                "value": chain_ev["value"],
                "block_number": chain_ev["block_number"],
                "verified_onchain": chain_ev["verified_onchain"],
            },
        }
        ev_body["sha256"] = sha256_bytes(canonical_json_bytes(ev_body))
        evidence_items.append(ev_body)

    gaps = list(record.get("evidence_gaps") or ())
    coverage = {
        "status": "partial" if gaps else "complete",
        "blocks_attempted": 0,
        "blocks_observed": 0,
        "blocks_failed": 0,
        "gaps": [{"bucket": "corpus_evidence_gap", "detail": g} for g in gaps],
    }

    financial_impact = {
        "confirmed_loss_usd_exact": confirmed_usd,
        "uncertain_exposure_usd_exact": uncertain_usd,
        "recovered_usd_exact": recovered_usd,
        "net_loss_usd_exact": net_usd,
        "native_amounts": [],
        "accounting_conventions": {
            "reconciliation_method": reconciled.get("reconciliation_method"),
            "independent_reconciliation_complete": rec_loss is not None,
        },
        "uncertainty_notes": uncertainty_notes,
    }

    attributions = [
        {
            "entity": "unknown",
            "status": "unknown",
            "sources": [],
            "notes": "See corpus primary_references for attribution disclosures.",
        }
    ]

    defensive_plan = {
        "version": "defense-plan/1",
        "notice": (
            "Strictly defensive remediation and incident response guidance only. "
            "No exploit payloads or offensive procedures are generated."
        ),
        "posture": "conservative_abstention",
        "summary": f"Converted from historical corpus record ({record['schema_version']}).",
        "counts_by_category": {
            "containment": 0,
            "verification": 0,
            "forensics": 0,
            "communication": 0,
        },
        "counts_by_priority": {
            "P0_IMMEDIATE": 0,
            "P1_URGENT": 0,
            "P2_FOLLOWUP": 0,
        },
        "actions": [],
    }

    revisions = [
        {
            "revision_id": rev["revision_id"],
            "timestamp": rev["timestamp"],
            "actor": "corpus-curator",
            "reason": rev["reason"],
            "changes": dict(rev["changes"]),
            "evidence_refs": [],
            "record_sha256": "",
        }
        for rev in (record.get("revisions") or ())
    ]

    status = "confirmed" if rec_loss is not None else "investigating"
    metadata = {
        "tier": record["tier"],
        "protocol_family": record["protocol_family"],
        "corpus_schema_version": record["schema_version"],
        "corpus_content_sha256": record["content_sha256"],
        "evidence_gaps": gaps,
        "earliest_verifiable_disclosure_time": chron.get("earliest_verifiable_disclosure_time"),
        "event_time_verified": chron.get("event_time") is not None,
    }

    body: dict[str, Any] = {
        "schema_version": "incident-record/2",
        "incident_id": record["incident_id"],
        "title": record["title"],
        "protocol": record["protocol"],
        "chain": record["chain"],
        "status": status,
        "first_observed_at": first_obs_iso,
        "first_observed_ts": first_obs_ts,
        "first_observed_block": first_block,
        "provenance": record["provenance"],
        "coverage": coverage,
        "attack_vectors": attack_vectors,
        "financial_impact": financial_impact,
        "evidence": evidence_items,
        "attributions": attributions,
        "defensive_plan": defensive_plan,
        "revisions": revisions,
        "metadata": metadata,
    }
    body["record_sha256"] = sha256_bytes(canonical_json_bytes(body))
    return body
