"""Pluggable investigator adapter protocol, cutoff-strict I/O, and SHA-256 scorecard."""

from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal
import time
from typing import Any, Mapping, Protocol, Sequence, runtime_checkable

from corpus.schema import canonical_json_bytes, sha256_bytes
from observatory.incident_model import IncidentRecord
from observatory.investigator import EvidenceInvestigator

SCORECARD_SCHEMA_VERSION = "blind-investigation-scorecard/1"


@dataclass(frozen=True)
class BenchmarkCaseInput:
    """Strictly cutoff-bounded case input passed to investigators.

    Contains ZERO withheld IDs, ZERO future timestamps, ZERO retrospective
    articles, ZERO hidden ground truth, and ZERO withheld-count hints.
    """

    incident_id: str
    cutoff_ts: int
    cutoff_iso: str
    protocol: str
    chain: str
    visible_evidence_ids: tuple[str, ...]
    visible_primary_evidence_ids: tuple[str, ...]
    visible_revision_ids: tuple[str, ...]
    incident_dict: dict[str, Any]
    evaluation_step: str = "initial"

    def to_dict(self) -> dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "cutoff_ts": self.cutoff_ts,
            "cutoff_iso": self.cutoff_iso,
            "protocol": self.protocol,
            "chain": self.chain,
            "visible_evidence_ids": list(self.visible_evidence_ids),
            "visible_primary_evidence_ids": list(self.visible_primary_evidence_ids),
            "visible_revision_ids": list(self.visible_revision_ids),
            "incident_dict": dict(self.incident_dict),
            "evaluation_step": self.evaluation_step,
        }


@dataclass(frozen=True)
class GroundTruthBundle:
    """Scoring-only bundle kept strictly separate from ``BenchmarkCaseInput``."""

    incident_id: str
    cutoff_ts: int
    expected_vectors: tuple[str, ...]
    expected_primary_evidence_ids: tuple[str, ...]
    expected_confirmed_loss_usd_exact: str | None
    expected_recovered_usd_exact: str | None
    has_evidence_gaps: bool
    should_abstain: bool
    withheld_evidence_ids: tuple[str, ...]
    withheld_revision_ids: tuple[str, ...]
    future_timestamps: tuple[int | str, ...]
    withheld_text_snippets: tuple[str, ...]
    evidence_gap_count: int
    reconciliation_complete: bool
    revision_timestamps: tuple[tuple[str, int], ...] = ()
    protocol_family: str = ""


@dataclass(frozen=True)
class PredictedClaim:
    """Single factual or inferential claim emitted by an investigator adapter."""

    claim_id: str
    text: str
    evidence_refs: tuple[str, ...] = ()
    claim_type: str = "fact"  # fact | inference | attribution | financial
    confidence: float = 0.5
    amount_usd_exact: str | None = None
    entity: str | None = None
    fact_key: str | None = None


@dataclass(frozen=True)
class PredictedAttribution:
    """Actor/wallet attribution claim (excludes explicit abstention placeholders)."""

    entity: str
    status: str  # confirmed | disputed | alleged | unknown
    evidence_refs: tuple[str, ...] = ()
    notes: str = ""


@dataclass(frozen=True)
class InvestigatorPrediction:
    """Standardized output produced by any ``InvestigatorAdapter``."""

    incident_id: str
    cutoff_ts: int
    investigator_name: str
    investigator_version: str
    claims: tuple[PredictedClaim, ...] = ()
    verified_facts: tuple[dict[str, Any], ...] = ()
    inferences: tuple[dict[str, Any], ...] = ()
    attributions: tuple[PredictedAttribution, ...] = ()
    predicted_vectors: tuple[str, ...] = ()
    confirmed_loss_usd_exact: str | None = None
    recovered_usd_exact: str | None = None
    uncertain_exposure_usd_exact: str | None = None
    abstained: bool = False
    abstention_reasons: tuple[str, ...] = ()
    confidence: float | None = None
    cited_evidence_ids: tuple[str, ...] = ()
    state_signature: str = ""
    runtime_ms: float = 0.0
    cpu_time_ms: float = 0.0
    estimated_tokens: int = 0
    monetary_usd_exact: str = "0.00"
    raw_text_outputs: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)


@runtime_checkable
class InvestigatorAdapter(Protocol):
    """Protocol implemented by every benchmarked investigator (Phase 4 & Phase 5)."""

    name: str
    version: str

    def investigate_case(self, case_input: BenchmarkCaseInput) -> InvestigatorPrediction:
        """Analyze a strictly cutoff-bounded ``BenchmarkCaseInput`` and return a prediction."""
        ...


@dataclass(frozen=True)
class BenchmarkScorecard:
    """Canonical SHA-256 content-pinned benchmark scorecard."""

    schema_version: str
    partition: str
    partition_sha256: str
    manifest_sha256: str
    investigator_name: str
    investigator_version: str
    cases_evaluated: int
    cases_excluded: int
    metrics: dict[str, Any]
    excluded_incidents: tuple[dict[str, Any], ...]
    missing_observations: tuple[dict[str, Any], ...]
    case_summaries: tuple[dict[str, Any], ...]
    contamination_note: str
    scorecard_sha256: str

    def _body_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "partition": self.partition,
            "partition_sha256": self.partition_sha256,
            "manifest_sha256": self.manifest_sha256,
            "investigator_name": self.investigator_name,
            "investigator_version": self.investigator_version,
            "cases_evaluated": self.cases_evaluated,
            "cases_excluded": self.cases_excluded,
            "metrics": self.metrics,
            "excluded_incidents": [dict(x) for x in self.excluded_incidents],
            "missing_observations": [dict(x) for x in self.missing_observations],
            "case_summaries": [dict(x) for x in self.case_summaries],
            "contamination_note": self.contamination_note,
        }

    def to_dict(self) -> dict[str, Any]:
        body = self._body_dict()
        body["scorecard_sha256"] = self.scorecard_sha256
        return body

    def verify_pin(self) -> bool:
        """Return True iff ``scorecard_sha256`` matches canonical JSON body digest."""
        return self.scorecard_sha256 == sha256_bytes(canonical_json_bytes(self._body_dict()))


def build_scorecard(
    *,
    partition: str,
    partition_sha256: str,
    manifest_sha256: str,
    investigator_name: str,
    investigator_version: str,
    cases_evaluated: int,
    metrics: Mapping[str, Any],
    excluded_incidents: Sequence[Mapping[str, Any]],
    missing_observations: Sequence[Mapping[str, Any]],
    case_summaries: Sequence[Mapping[str, Any]],
    contamination_note: str,
) -> BenchmarkScorecard:
    """Construct a content-pinned ``BenchmarkScorecard``."""
    body = {
        "schema_version": SCORECARD_SCHEMA_VERSION,
        "partition": partition,
        "partition_sha256": partition_sha256,
        "manifest_sha256": manifest_sha256,
        "investigator_name": investigator_name,
        "investigator_version": investigator_version,
        "cases_evaluated": cases_evaluated,
        "cases_excluded": len(excluded_incidents),
        "metrics": dict(metrics),
        "excluded_incidents": [dict(x) for x in excluded_incidents],
        "missing_observations": [dict(x) for x in missing_observations],
        "case_summaries": [dict(x) for x in case_summaries],
        "contamination_note": contamination_note,
    }
    digest = sha256_bytes(canonical_json_bytes(body))
    return BenchmarkScorecard(
        schema_version=SCORECARD_SCHEMA_VERSION,
        partition=partition,
        partition_sha256=partition_sha256,
        manifest_sha256=manifest_sha256,
        investigator_name=investigator_name,
        investigator_version=investigator_version,
        cases_evaluated=cases_evaluated,
        cases_excluded=len(excluded_incidents),
        metrics=dict(metrics),
        excluded_incidents=tuple(dict(x) for x in excluded_incidents),
        missing_observations=tuple(dict(x) for x in missing_observations),
        case_summaries=tuple(dict(x) for x in case_summaries),
        contamination_note=contamination_note,
        scorecard_sha256=digest,
    )


def _compute_state_signature(
    *,
    status: str,
    cited_ids: Sequence[str],
    confirmed_loss: str | None,
    recovered: str | None,
    vectors: Sequence[str],
    revision_ids: Sequence[str],
    unknown_count: int,
) -> str:
    payload = {
        "status": status,
        "cited_ids": sorted(set(cited_ids)),
        "confirmed_loss": confirmed_loss,
        "recovered": recovered,
        "vectors": sorted(set(vectors)),
        "revision_ids": sorted(set(revision_ids)),
        "unknown_count": unknown_count,
    }
    return sha256_bytes(canonical_json_bytes(payload))


class DeterministicBaselineAdapter:
    """Phase 4 baseline wrapping ``observatory.investigator.EvidenceInvestigator``."""

    name: str = "deterministic_evidence_investigator"
    version: str = "observatory.investigator/1"

    def __init__(self, *, loss_tolerance_pct: str = "5") -> None:
        self._investigator = EvidenceInvestigator(loss_tolerance_pct=loss_tolerance_pct)

    def investigate_case(self, case_input: BenchmarkCaseInput) -> InvestigatorPrediction:
        t0_wall = time.perf_counter()
        t0_cpu = time.process_time()

        inc = IncidentRecord.from_dict(case_input.incident_dict)
        brief = self._investigator.investigate(inc, as_of_ts=case_input.cutoff_ts)

        wall_ms = (time.perf_counter() - t0_wall) * 1000.0
        cpu_ms = (time.process_time() - t0_cpu) * 1000.0

        fact_ev_map: dict[str, tuple[str, ...]] = {
            f.fact_id: tuple(f.evidence_ids) for f in brief.verified_facts
        }

        claims: list[PredictedClaim] = []
        cited: set[str] = set()
        for f in brief.verified_facts:
            ev_refs = tuple(f.evidence_ids)
            cited.update(ev_refs)
            claims.append(
                PredictedClaim(
                    claim_id=f.fact_id,
                    text=f.statement,
                    evidence_refs=ev_refs,
                    claim_type="fact",
                    confidence=1.0,
                    fact_key=ev_refs[0] if ev_refs else None,
                )
            )

        pred_vectors: list[str] = []
        for idx, vec in enumerate(inc.attack_vectors, start=1):
            pred_vectors.append(vec.vector_id)
            inf = brief.inferences[idx - 1] if idx - 1 < len(brief.inferences) else None
            support_ev: list[str] = []
            if inf is not None:
                for fid in inf.supporting_fact_ids:
                    support_ev.extend(fact_ev_map.get(fid, ()))
            unique_support = tuple(sorted(set(support_ev)))
            cited.update(unique_support)
            claims.append(
                PredictedClaim(
                    claim_id=inf.inference_id if inf is not None else f"inf-{idx:03d}",
                    text=inf.statement if inf is not None else vec.vector_id,
                    evidence_refs=unique_support,
                    claim_type="inference",
                    confidence=float(vec.confidence),
                    fact_key=f"vector:{vec.vector_id}",
                )
            )

        # Exclude placeholder unknown abstentions from positive attribution claims
        attributions: list[PredictedAttribution] = []
        for attr in inc.attributions:
            if attr.status == "unknown" and attr.entity.strip().lower() in {"", "unknown", "unattributed"}:
                continue
            attributions.append(
                PredictedAttribution(
                    entity=attr.entity,
                    status=attr.status,
                    evidence_refs=tuple(attr.sources),
                    notes=attr.notes,
                )
            )

        recon = brief.accounting_reconciliation
        # If independent reconciliation was not completed in the incident record, emit None
        # rather than passing off a placeholder "0.00" as a confirmed loss prediction.
        recon_complete = bool(inc.financial_impact.accounting_conventions.get("independent_reconciliation_complete", False))
        confirmed_loss_pred = recon.confirmed_loss_usd_exact if recon_complete else None
        recovered_pred = recon.recovered_usd_exact

        abstained = brief.calibration_summary.abstention_triggered
        abstention_reasons = tuple(u.description for u in brief.explicit_unknowns)

        if brief.inferences:
            raw_conf = sum((Decimal(str(i.confidence)) for i in brief.inferences), Decimal(0)) / Decimal(len(brief.inferences))
            # Scale down honestly when abstaining due to missing primary evidence
            if not brief.verified_facts:
                conf_val = float(min(Decimal("0.35"), raw_conf * Decimal("0.4")))
            elif abstained:
                conf_val = float(raw_conf * Decimal("0.7"))
            else:
                conf_val = float(raw_conf)
        else:
            conf_val = 0.25 if abstained else 0.5

        state_sig = _compute_state_signature(
            status=inc.status,
            cited_ids=sorted(cited),
            confirmed_loss=confirmed_loss_pred,
            recovered=recovered_pred,
            vectors=pred_vectors,
            revision_ids=[r.revision_id for r in inc.revisions],
            unknown_count=len(brief.explicit_unknowns),
        )

        raw_texts = [
            f.statement for f in brief.verified_facts
        ] + [
            i.statement for i in brief.inferences
        ] + [
            u.description for u in brief.explicit_unknowns
        ]

        return InvestigatorPrediction(
            incident_id=case_input.incident_id,
            cutoff_ts=case_input.cutoff_ts,
            investigator_name=self.name,
            investigator_version=self.version,
            claims=tuple(claims),
            verified_facts=tuple(f.to_dict() for f in brief.verified_facts),
            inferences=tuple(i.to_dict() for i in brief.inferences),
            attributions=tuple(attributions),
            predicted_vectors=tuple(pred_vectors),
            confirmed_loss_usd_exact=confirmed_loss_pred,
            recovered_usd_exact=recovered_pred,
            uncertain_exposure_usd_exact=recon.uncertain_exposure_usd_exact,
            abstained=abstained,
            abstention_reasons=abstention_reasons,
            confidence=round(conf_val, 6),
            cited_evidence_ids=tuple(sorted(cited)),
            state_signature=state_sig,
            runtime_ms=round(wall_ms, 6),
            cpu_time_ms=round(cpu_ms, 6),
            estimated_tokens=0,
            monetary_usd_exact="0.00",
            raw_text_outputs=tuple(raw_texts),
            metadata={
                "brief_sha256": brief.brief_sha256,
                "reconciliation_status": recon.status,
                "citation_coverage_pct": brief.calibration_summary.citation_coverage_pct,
                "conflict_count": brief.calibration_summary.conflict_count,
                "unsupported_claim_count": brief.calibration_summary.unsupported_claim_count,
            },
        )
