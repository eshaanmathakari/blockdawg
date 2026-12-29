"""Modular investigator interface and immutable structured output types.

Pure Python 3.12 stdlib. Every financial amount is stored as an exact Decimal
string (never float). Result SHA-256 pins exclude wall-clock ``runtime_ms`` so
re-running the same investigator on the same cutoff snapshot is deterministically
content-pinned.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal
import json
from typing import Any, Mapping, Protocol, Sequence, runtime_checkable

from corpus.loader import convert_to_observatory_dict
from observatory.incident_model import (
    IncidentRecord,
    canonical_json,
    reconstruct_incident_as_of,
    sha256_hex,
    ts_from_iso_utc,
)

INVESTIGATION_RESULT_VERSION = "investigation-result/1"

VALID_CLAIM_TYPES: tuple[str, ...] = (
    "verified_fact",
    "inference",
    "disputed_claim",
    "unknown",
    "financial_claim",
    "attribution_claim",
    "graph_context",
    "contradiction",
)

VALID_PROVENANCE_CLASSES: tuple[str, ...] = (
    "on_chain_fact",
    "static_observation",
    "deterministic_accounting",
    "temporal_graph",
    "retrieved_text",
    "external_claim",
    "local_llm",
    "llm_output",
    "inference",
    "abstention",
)

VALID_ATTRIBUTION_STATUSES: tuple[str, ...] = (
    "confirmed",
    "disputed",
    "unknown",
    "rejected",
)

VALID_CONTRADICTION_CATEGORIES: tuple[str, ...] = (
    "conflicting_financial_claims",
    "valuation_timestamp_mismatch",
    "gross_vs_net_loss",
    "recovery_discrepancy",
)


def _norm_exact_usd_opt(value: str | Decimal | None) -> str | None:
    if value is None:
        return None
    if isinstance(value, bool) or isinstance(value, float):
        raise ValueError(f"Exact USD amount must be str or Decimal, never float/bool: {value!r}")
    text = str(value).strip().replace(",", "").lstrip("$")
    if not text:
        return None
    d = Decimal(text)
    if not d.is_finite():
        raise ValueError(f"Exact USD amount must be finite: {value!r}")
    return f"{d:.2f}"


@dataclass(frozen=True)
class StructuredClaim:
    """Immutable, provenance-tagged claim emitted by an investigator."""

    claim_id: str
    claim_type: str
    text: str
    evidence_refs: tuple[str, ...]
    confidence: float
    provenance_class: str
    amount_usd_exact: str | None = None

    def __post_init__(self) -> None:
        if not str(self.claim_id).strip():
            raise ValueError("claim_id must be non-empty")
        refs = tuple(str(r).strip() for r in self.evidence_refs if str(r).strip())
        object.__setattr__(self, "evidence_refs", refs)
        conf = float(self.confidence)
        if conf != conf or conf in (float("inf"), float("-inf")):
            raise ValueError("confidence must be finite")
        object.__setattr__(self, "confidence", round(max(0.0, min(1.0, conf)), 4))
        object.__setattr__(self, "amount_usd_exact", _norm_exact_usd_opt(self.amount_usd_exact))

    def to_dict(self) -> dict[str, Any]:
        return {
            "claim_id": self.claim_id,
            "claim_type": self.claim_type,
            "text": self.text,
            "evidence_refs": list(self.evidence_refs),
            "confidence": self.confidence,
            "provenance_class": self.provenance_class,
            "amount_usd_exact": self.amount_usd_exact,
        }


@dataclass(frozen=True)
class AttributionAssessment:
    """Immutable assessment of a claimed threat actor or wallet owner."""

    entity: str
    status: str  # confirmed | disputed | unknown | rejected
    evidence_refs: tuple[str, ...]
    rejected_reason: str | None = None

    def __post_init__(self) -> None:
        if self.status not in VALID_ATTRIBUTION_STATUSES:
            raise ValueError(
                f"Invalid attribution status {self.status!r}; expected {VALID_ATTRIBUTION_STATUSES}"
            )
        refs = tuple(str(r).strip() for r in self.evidence_refs if str(r).strip())
        object.__setattr__(self, "evidence_refs", refs)

    def to_dict(self) -> dict[str, Any]:
        return {
            "entity": self.entity,
            "status": self.status,
            "evidence_refs": list(self.evidence_refs),
            "rejected_reason": self.rejected_reason,
        }


@dataclass(frozen=True)
class ContradictionResolution:
    """Immutable deterministic resolution record for a detected contradiction."""

    contradiction_id: str
    category: str
    summary: str
    winning_basis: str
    delta_usd_exact: str | None = None
    evidence_refs: tuple[str, ...] = ()
    status: str = "resolved"  # resolved | unresolved

    def __post_init__(self) -> None:
        if self.category not in VALID_CONTRADICTION_CATEGORIES:
            raise ValueError(
                f"Invalid contradiction category {self.category!r}; "
                f"expected {VALID_CONTRADICTION_CATEGORIES}"
            )
        if self.status not in {"resolved", "unresolved"}:
            raise ValueError(f"status must be 'resolved' or 'unresolved', got {self.status!r}")
        object.__setattr__(self, "delta_usd_exact", _norm_exact_usd_opt(self.delta_usd_exact))
        refs = tuple(str(r).strip() for r in self.evidence_refs if str(r).strip())
        object.__setattr__(self, "evidence_refs", refs)

    def to_dict(self) -> dict[str, Any]:
        return {
            "contradiction_id": self.contradiction_id,
            "category": self.category,
            "summary": self.summary,
            "winning_basis": self.winning_basis,
            "delta_usd_exact": self.delta_usd_exact,
            "evidence_refs": list(self.evidence_refs),
            "status": self.status,
        }


@dataclass(frozen=True)
class InvestigationResult:
    """Immutable, SHA-256 content-pinned output of any BlockDawg investigator."""

    investigator_name: str
    investigator_version: str
    incident_id: str
    cutoff_ts: int | None
    verified_facts: tuple[StructuredClaim, ...]
    inferences: tuple[StructuredClaim, ...]
    disputed_claims: tuple[StructuredClaim, ...]
    unknowns: tuple[StructuredClaim, ...]
    attributions: tuple[AttributionAssessment, ...]
    financial_summary: dict[str, Any]
    contradictions: tuple[ContradictionResolution, ...]
    rejected_claims: tuple[dict[str, Any], ...]
    citation_validation_report: dict[str, Any]
    runtime_ms: float
    estimated_tokens: int
    usd_cost_exact: str
    backend_info: dict[str, Any]
    result_sha256: str = ""

    def to_dict(self, *, include_runtime: bool = True) -> dict[str, Any]:
        body: dict[str, Any] = {
            "schema_version": INVESTIGATION_RESULT_VERSION,
            "investigator_name": self.investigator_name,
            "investigator_version": self.investigator_version,
            "incident_id": self.incident_id,
            "cutoff_ts": self.cutoff_ts,
            "verified_facts": [c.to_dict() for c in self.verified_facts],
            "inferences": [c.to_dict() for c in self.inferences],
            "disputed_claims": [c.to_dict() for c in self.disputed_claims],
            "unknowns": [c.to_dict() for c in self.unknowns],
            "attributions": [a.to_dict() for a in self.attributions],
            "financial_summary": dict(self.financial_summary),
            "contradictions": [c.to_dict() for c in self.contradictions],
            "rejected_claims": [dict(r) for r in self.rejected_claims],
            "citation_validation_report": dict(self.citation_validation_report),
            "estimated_tokens": int(self.estimated_tokens),
            "usd_cost_exact": self.usd_cost_exact,
            "backend_info": dict(self.backend_info),
        }
        if include_runtime:
            body["runtime_ms"] = round(float(self.runtime_ms), 4)
            body["result_sha256"] = self.result_sha256
        return body

    def to_json(self, *, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, sort_keys=True)


def compute_result_sha256(
    *,
    investigator_name: str,
    investigator_version: str,
    incident_id: str,
    cutoff_ts: int | None,
    verified_facts: Sequence[StructuredClaim],
    inferences: Sequence[StructuredClaim],
    disputed_claims: Sequence[StructuredClaim],
    unknowns: Sequence[StructuredClaim],
    attributions: Sequence[AttributionAssessment],
    financial_summary: Mapping[str, Any],
    contradictions: Sequence[ContradictionResolution],
    rejected_claims: Sequence[Mapping[str, Any]],
    citation_validation_report: Mapping[str, Any],
    estimated_tokens: int,
    usd_cost_exact: str,
    backend_info: Mapping[str, Any],
) -> str:
    """Compute a deterministic SHA-256 content pin excluding wall-clock runtime_ms."""
    payload = {
        "schema_version": INVESTIGATION_RESULT_VERSION,
        "investigator_name": investigator_name,
        "investigator_version": investigator_version,
        "incident_id": incident_id,
        "cutoff_ts": cutoff_ts,
        "verified_facts": [c.to_dict() for c in verified_facts],
        "inferences": [c.to_dict() for c in inferences],
        "disputed_claims": [c.to_dict() for c in disputed_claims],
        "unknowns": [c.to_dict() for c in unknowns],
        "attributions": [a.to_dict() for a in attributions],
        "financial_summary": dict(financial_summary),
        "contradictions": [c.to_dict() for c in contradictions],
        "rejected_claims": [dict(r) for r in rejected_claims],
        "citation_validation_report": dict(citation_validation_report),
        "estimated_tokens": int(estimated_tokens),
        "usd_cost_exact": usd_cost_exact,
        "backend_info": dict(backend_info),
    }
    return sha256_hex(canonical_json(payload))


def build_investigation_result(
    *,
    investigator_name: str,
    investigator_version: str,
    incident_id: str,
    cutoff_ts: int | None,
    verified_facts: Sequence[StructuredClaim],
    inferences: Sequence[StructuredClaim],
    disputed_claims: Sequence[StructuredClaim],
    unknowns: Sequence[StructuredClaim],
    attributions: Sequence[AttributionAssessment],
    financial_summary: Mapping[str, Any],
    contradictions: Sequence[ContradictionResolution],
    rejected_claims: Sequence[Mapping[str, Any]],
    citation_validation_report: Mapping[str, Any],
    runtime_ms: float,
    estimated_tokens: int = 0,
    usd_cost_exact: str = "0.00",
    backend_info: Mapping[str, Any] | None = None,
) -> InvestigationResult:
    """Construct an immutable, SHA-256 content-pinned ``InvestigationResult``."""
    cost_norm = _norm_exact_usd_opt(usd_cost_exact) or "0.00"
    binfo = dict(backend_info or {"backend_mode": "deterministic_offline", "local_model_available": False})
    vf = tuple(verified_facts)
    inf = tuple(inferences)
    disp = tuple(disputed_claims)
    unk = tuple(unknowns)
    attrs = tuple(attributions)
    contras = tuple(contradictions)
    rej = tuple(dict(r) for r in rejected_claims)
    fs = dict(financial_summary)
    cvr = dict(citation_validation_report)

    digest = compute_result_sha256(
        investigator_name=investigator_name,
        investigator_version=investigator_version,
        incident_id=incident_id,
        cutoff_ts=cutoff_ts,
        verified_facts=vf,
        inferences=inf,
        disputed_claims=disp,
        unknowns=unk,
        attributions=attrs,
        financial_summary=fs,
        contradictions=contras,
        rejected_claims=rej,
        citation_validation_report=cvr,
        estimated_tokens=int(estimated_tokens),
        usd_cost_exact=cost_norm,
        backend_info=binfo,
    )
    return InvestigationResult(
        investigator_name=investigator_name,
        investigator_version=investigator_version,
        incident_id=incident_id,
        cutoff_ts=cutoff_ts,
        verified_facts=vf,
        inferences=inf,
        disputed_claims=disp,
        unknowns=unk,
        attributions=attrs,
        financial_summary=fs,
        contradictions=contras,
        rejected_claims=rej,
        citation_validation_report=cvr,
        runtime_ms=round(float(runtime_ms), 4),
        estimated_tokens=int(estimated_tokens),
        usd_cost_exact=cost_norm,
        backend_info=binfo,
        result_sha256=digest,
    )


@runtime_checkable
class BaseInvestigator(Protocol):
    """Protocol implemented by all BlockDawg Phase 5 investigators."""

    name: str
    version: str

    def investigate(
        self,
        incident_or_snapshot: IncidentRecord | Mapping[str, Any],
        *,
        cutoff_ts: int | None = None,
        corpus_incidents: Sequence[IncidentRecord | Mapping[str, Any]] | None = None,
    ) -> InvestigationResult:
        """Investigate an incident strictly respecting ``cutoff_ts`` anti-leakage."""
        ...


def _parse_iso_ts_opt(value: Any) -> int | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return ts_from_iso_utc(value.strip())
    except Exception:
        return None


def _filter_raw_corpus_record_as_of(
    record: Mapping[str, Any],
    cutoff_ts: int,
) -> dict[str, Any]:
    """Filter a ``historical-incident/1`` dict strictly to facts known <= cutoff_ts."""
    filtered = dict(record)
    raw_refs = list(record.get("primary_references") or ())
    chron = record.get("event_chronology") or {}
    event_iso = chron.get("event_time") or f"{chron.get('event_date', '1970-01-01')}T00:00:00Z"
    event_ts = _parse_iso_ts_opt(event_iso) or 0
    kept_refs = []
    for ref in raw_refs:
        pub_ts = _parse_iso_ts_opt(ref.get("publication_time"))
        effective_ts = pub_ts if pub_ts is not None else event_ts
        if effective_ts <= cutoff_ts:
            kept_refs.append(ref)
    filtered["primary_references"] = kept_refs

    kept_claims = []
    for claim in record.get("original_reported_claims") or ():
        rep_ts = _parse_iso_ts_opt(claim.get("reported_at"))
        effective_ts = rep_ts if rep_ts is not None else event_ts
        if effective_ts <= cutoff_ts:
            kept_claims.append(claim)
    filtered["original_reported_claims"] = kept_claims

    kept_revs = []
    for rev in record.get("revisions") or ():
        rev_ts = _parse_iso_ts_opt(rev.get("timestamp"))
        if rev_ts is None or rev_ts <= cutoff_ts:
            kept_revs.append(rev)
    filtered["revisions"] = kept_revs
    return filtered


def normalize_incident(
    incident_or_snapshot: IncidentRecord | Mapping[str, Any],
    *,
    cutoff_ts: int | None = None,
) -> tuple[IncidentRecord, int | None, dict[str, Any] | None]:
    """Normalize an ``IncidentRecord`` or dict snapshot strictly as of ``cutoff_ts``.

    Returns ``(incident_record, cutoff_ts_int_or_none, raw_corpus_record_or_none)``.
    """
    cutoff = int(cutoff_ts) if cutoff_ts is not None else None
    raw_corpus: dict[str, Any] | None = None

    if isinstance(incident_or_snapshot, IncidentRecord):
        inc = incident_or_snapshot
    elif isinstance(incident_or_snapshot, Mapping):
        schema_ver = str(incident_or_snapshot.get("schema_version", ""))
        if schema_ver == "historical-incident/1":
            raw_corpus = (
                _filter_raw_corpus_record_as_of(incident_or_snapshot, cutoff)
                if cutoff is not None
                else dict(incident_or_snapshot)
            )
            obs_dict = convert_to_observatory_dict(raw_corpus)
            inc = IncidentRecord.from_dict(obs_dict)
        elif "incident" in incident_or_snapshot and isinstance(incident_or_snapshot["incident"], Mapping):
            snap_cutoff = incident_or_snapshot.get("cutoff_ts")
            if cutoff is None and snap_cutoff is not None:
                cutoff = int(snap_cutoff)
            return normalize_incident(incident_or_snapshot["incident"], cutoff_ts=cutoff)
        else:
            inc = IncidentRecord.from_dict(incident_or_snapshot)
    else:
        raise TypeError(
            f"Expected IncidentRecord or Mapping snapshot, got {type(incident_or_snapshot).__name__}"
        )

    if cutoff is not None:
        inc = reconstruct_incident_as_of(inc, cutoff)
    return inc, cutoff, raw_corpus


def extract_deterministic_financials(incident: IncidentRecord) -> dict[str, Any]:
    """Build the authoritative exact-Decimal financial dictionary for an incident."""
    fi = incident.financial_impact
    conv = fi.accounting_conventions or {}
    reconciled_flag = conv.get("independent_reconciliation_complete")
    if reconciled_flag is None:
        # Observatory native records with conservation_ok True/None and non-corpus provenance
        # treat confirmed_loss_usd_exact as deterministic unless explicitly flagged pending.
        pending = any(
            "independent_onchain_reconciliation_pending" in n for n in fi.uncertainty_notes
        )
        reconciled_flag = not pending
    return {
        "confirmed_loss_usd_exact": fi.confirmed_loss_usd_exact,
        "uncertain_exposure_usd_exact": fi.uncertain_exposure_usd_exact,
        "recovered_usd_exact": fi.recovered_usd_exact,
        "net_loss_usd_exact": fi.net_loss_usd_exact,
        "conservation_ok": fi.conservation_ok,
        "independent_reconciliation_complete": bool(reconciled_flag),
        "uncertainty_notes": list(fi.uncertainty_notes),
        "accounting_conventions": dict(conv),
    }


def estimate_tokens(text: str) -> int:
    """Deterministic lightweight token estimate (approx. 4 chars per token)."""
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4)
