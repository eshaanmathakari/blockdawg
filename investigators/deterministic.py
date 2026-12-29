"""Deterministic baseline investigator wrapping ``observatory.investigator.EvidenceInvestigator``."""

from __future__ import annotations

import time
from typing import Any, Mapping, Sequence

from investigators.base import (
    AttributionAssessment,
    ContradictionResolution,
    InvestigationResult,
    StructuredClaim,
    build_investigation_result,
    extract_deterministic_financials,
    normalize_incident,
)
from investigators.validator import validate_attribution_assessments
from observatory.incident_model import IncidentRecord
from observatory.investigator import EvidenceInvestigator

INVESTIGATOR_NAME = "deterministic"
INVESTIGATOR_VERSION = "0.4.0"


class DeterministicInvestigator:
    """Baseline investigator wrapping ``observatory.investigator.EvidenceInvestigator``."""

    name = INVESTIGATOR_NAME
    version = INVESTIGATOR_VERSION

    def __init__(self, *, loss_tolerance_pct: str = "5") -> None:
        self._engine = EvidenceInvestigator(loss_tolerance_pct=loss_tolerance_pct)

    def investigate(
        self,
        incident_or_snapshot: IncidentRecord | Mapping[str, Any],
        *,
        cutoff_ts: int | None = None,
        corpus_incidents: Sequence[IncidentRecord | Mapping[str, Any]] | None = None,
    ) -> InvestigationResult:
        t0 = time.perf_counter()
        incident, cutoff, _ = normalize_incident(incident_or_snapshot, cutoff_ts=cutoff_ts)
        brief = self._engine.investigate(incident, as_of_ts=cutoff)

        visible_ids = {ev.evidence_id for ev in incident.evidence}
        primary_ids = {
            ev.evidence_id
            for ev in incident.evidence
            if ev.fact_type in {"on_chain_fact", "static_observation"}
        }
        fact_to_ev: dict[str, tuple[str, ...]] = {
            f.fact_id: f.evidence_ids for f in brief.verified_facts
        }

        verified_facts = [
            StructuredClaim(
                claim_id=f.fact_id,
                claim_type="verified_fact",
                text=f.statement,
                evidence_refs=f.evidence_ids,
                confidence=1.0,
                provenance_class=f.fact_type,
            )
            for f in brief.verified_facts
        ]

        inferences: list[StructuredClaim] = []
        for inf in brief.inferences:
            ev_refs: list[str] = []
            for fid in inf.supporting_fact_ids:
                ev_refs.extend(fact_to_ev.get(fid, ()))
            dedup_refs = tuple(dict.fromkeys(ev_refs))
            inferences.append(
                StructuredClaim(
                    claim_id=inf.inference_id,
                    claim_type="inference",
                    text=inf.statement,
                    evidence_refs=dedup_refs,
                    confidence=inf.confidence,
                    provenance_class="inference",
                )
            )

        disputed_claims: list[StructuredClaim] = []
        contradictions: list[ContradictionResolution] = []
        for c in brief.conflicting_claims:
            category = (
                "recovery_discrepancy"
                if c.field == "recovered_usd_exact"
                else "conflicting_financial_claims"
            )
            delta_val = c.discrepancy if c.field in {"loss_usd_exact", "recovered_usd_exact"} else None
            refs = (c.claim_evidence_id,) if c.claim_evidence_id in visible_ids else ()
            contradictions.append(
                ContradictionResolution(
                    contradiction_id=c.conflict_id,
                    category=category,
                    summary=c.explanation,
                    winning_basis="deterministic_onchain_accounting",
                    delta_usd_exact=delta_val,
                    evidence_refs=refs,
                    status="resolved",
                )
            )
            disputed_claims.append(
                StructuredClaim(
                    claim_id=c.conflict_id,
                    claim_type="disputed_claim",
                    text=c.explanation,
                    evidence_refs=refs,
                    confidence=0.9,
                    provenance_class="external_claim",
                    amount_usd_exact=c.claimed_value if c.field in {"loss_usd_exact", "recovered_usd_exact"} else None,
                )
            )

        for u in brief.unsupported_claims:
            refs = (u.evidence_id,) if u.evidence_id in visible_ids else ()
            disputed_claims.append(
                StructuredClaim(
                    claim_id=f"unsup-{len(disputed_claims) + 1:03d}",
                    claim_type="disputed_claim",
                    text=f"{u.summary} ({u.reason})",
                    evidence_refs=refs,
                    confidence=0.2,
                    provenance_class="external_claim",
                )
            )

        unknowns = [
            StructuredClaim(
                claim_id=x.unknown_id,
                claim_type="unknown",
                text=f"[{x.category}] {x.description}",
                evidence_refs=tuple(sorted(visible_ids)[:1]),
                confidence=1.0,
                provenance_class="abstention",
            )
            for x in brief.explicit_unknowns
        ]

        confirmed_entities = {
            a.entity for a in incident.attributions if a.status == "confirmed"
        }
        raw_attrs = [
            AttributionAssessment(
                entity=a.entity,
                status=a.status,
                evidence_refs=tuple(sorted(primary_ids)) if a.status == "confirmed" else (),
            )
            for a in incident.attributions
        ]
        # Note: preserve record-level confirmed attributions from IncidentRecord if primary evidence exists
        validated_attrs, rejected_attrs = validate_attribution_assessments(
            raw_attrs,
            visible_evidence_ids=visible_ids,
            primary_evidence_ids=primary_ids,
            confirmed_attribution_entities=confirmed_entities,
        )

        fin_summary = extract_deterministic_financials(incident)
        fin_summary["reconciliation_status"] = brief.accounting_reconciliation.status
        fin_summary["discrepancies"] = list(brief.accounting_reconciliation.discrepancies)

        all_cited = [
            c for c in (*verified_facts, *inferences, *disputed_claims)
            if c.evidence_refs and all(r in visible_ids for r in c.evidence_refs)
        ]
        total_non_unk = len(verified_facts) + len(inferences) + len(disputed_claims)
        cit_rate = (len(all_cited) / total_non_unk) if total_non_unk else 1.0
        cit_report = {
            "total_candidate_claims": total_non_unk + len(rejected_attrs),
            "accepted_count": total_non_unk,
            "rejected_count": len(rejected_attrs),
            "rejection_reasons": (
                {"unsupported_wallet_or_criminal_attribution": len(rejected_attrs)}
                if rejected_attrs
                else {}
            ),
            "blocked_citation_ids": [],
            "blocked_financial_amounts_usd_exact": [],
            "blocked_attribution_claim_ids": [r["claim_id"] for r in rejected_attrs],
            "citation_support_rate": round(cit_rate, 4),
            "accepted_unsupported_attributions": 0,
            "brief_sha256": brief.brief_sha256,
        }

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return build_investigation_result(
            investigator_name=self.name,
            investigator_version=self.version,
            incident_id=incident.incident_id,
            cutoff_ts=cutoff,
            verified_facts=verified_facts,
            inferences=inferences,
            disputed_claims=disputed_claims,
            unknowns=unknowns,
            attributions=validated_attrs,
            financial_summary=fin_summary,
            contradictions=contradictions,
            rejected_claims=rejected_attrs,
            citation_validation_report=cit_report,
            runtime_ms=elapsed_ms,
            estimated_tokens=0,
            usd_cost_exact="0.00",
            backend_info={
                "backend_mode": "deterministic_offline",
                "local_model_available": False,
                "wraps": "observatory.investigator.EvidenceInvestigator",
                "brief_sha256": brief.brief_sha256,
            },
        )
