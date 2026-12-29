"""Evidence-grounded deterministic Investigator for BlockDawg Observatory.

Produces a SHA-256 content-pinned ``InvestigationBrief`` strictly separating:
  - ``verified_facts`` (on_chain_fact / static_observation with direct evidence IDs)
  - ``inferences`` (analytical inferences citing supporting fact IDs)
  - ``conflicting_claims`` (exact numerical/status/attribution contradictions)
  - ``unsupported_claims`` (claims lacking primary or on-chain evidence)
  - ``explicit_unknowns`` (coverage gaps, unresolved attribution, unverified recovery)
  - ``accounting_reconciliation`` (conservation + claimed vs confirmed exact Decimal check)
  - ``calibration_summary`` (citation, abstention, and factuality self-checks)

Includes a clean ``VerifierPlugin`` protocol so external LLM verifiers can be
plugged in optionally while the default engine runs 100% deterministically offline.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from typing import Any, Mapping, Protocol, Sequence, runtime_checkable

from observatory.incident_model import (
    AttributionRecord,
    EvidenceItem,
    FinancialImpact,
    IncidentRecord,
    append_revision,
    iso_utc_from_ts,
    reconstruct_incident_as_of,
    sha256_hex,
    utc_now_iso,
    validate_exact_decimal,
)

BRIEF_SCHEMA_VERSION = "investigation-brief/1"


@runtime_checkable
class VerifierPlugin(Protocol):
    """Optional external verifier hook (e.g. LLM-assisted second-pass reviewer)."""

    plugin_id: str

    def review(self, incident: IncidentRecord, brief_dict: Mapping[str, Any]) -> dict[str, Any]:
        """Return optional supplemental annotations without mutating verified facts."""
        ...


@dataclass(frozen=True)
class VerifiedFact:
    """Fact backed strictly by primary on-chain or static observation evidence."""

    fact_id: str
    statement: str
    fact_type: str  # on_chain_fact | static_observation
    evidence_ids: tuple[str, ...]
    source: str
    observed_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "fact_id": self.fact_id,
            "statement": self.statement,
            "fact_type": self.fact_type,
            "evidence_ids": list(self.evidence_ids),
            "source": self.source,
            "observed_at": self.observed_at,
        }


@dataclass(frozen=True)
class InferenceItem:
    """Clearly labeled analytical inference citing supporting fact IDs."""

    inference_id: str
    statement: str
    confidence: float
    supporting_fact_ids: tuple[str, ...]
    uncertainty_reasons: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "inference_id": self.inference_id,
            "statement": self.statement,
            "confidence": round(float(self.confidence), 4),
            "supporting_fact_ids": list(self.supporting_fact_ids),
            "uncertainty_reasons": list(self.uncertainty_reasons),
        }


@dataclass(frozen=True)
class ClaimConflict:
    """Detected contradiction between an external claim and verified accounting/state."""

    conflict_id: str
    field: str  # loss_usd_exact | recovered_usd_exact | status | attribution | vector
    claim_evidence_id: str
    claim_source: str
    claimed_value: str
    authoritative_value: str
    discrepancy: str
    explanation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "conflict_id": self.conflict_id,
            "field": self.field,
            "claim_evidence_id": self.claim_evidence_id,
            "claim_source": self.claim_source,
            "claimed_value": self.claimed_value,
            "authoritative_value": self.authoritative_value,
            "discrepancy": self.discrepancy,
            "explanation": self.explanation,
        }


@dataclass(frozen=True)
class UnsupportedClaim:
    """Claim lacking primary on-chain or static evidence backing."""

    evidence_id: str
    source: str
    summary: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "source": self.source,
            "summary": self.summary,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class ExplicitUnknown:
    """Explicit abstention flagging missing, incomplete, or unverified information."""

    unknown_id: str
    category: str  # coverage_gap | attribution | recovery | valuation | root_cause | accounting
    description: str
    impact: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "unknown_id": self.unknown_id,
            "category": self.category,
            "description": self.description,
            "impact": self.impact,
        }


@dataclass(frozen=True)
class AccountingReconciliation:
    """Exact Decimal reconciliation of confirmed vs claimed financial figures."""

    confirmed_loss_usd_exact: str
    recovered_usd_exact: str
    net_loss_usd_exact: str
    uncertain_exposure_usd_exact: str
    conservation_ok: bool | None
    discrepancies: tuple[dict[str, Any], ...]
    status: str  # reconciled | discrepancy_detected | incomplete

    def to_dict(self) -> dict[str, Any]:
        return {
            "confirmed_loss_usd_exact": self.confirmed_loss_usd_exact,
            "recovered_usd_exact": self.recovered_usd_exact,
            "net_loss_usd_exact": self.net_loss_usd_exact,
            "uncertain_exposure_usd_exact": self.uncertain_exposure_usd_exact,
            "conservation_ok": self.conservation_ok,
            "discrepancies": [dict(d) for d in self.discrepancies],
            "status": self.status,
        }


@dataclass(frozen=True)
class CalibrationSummary:
    """Self-check metrics for grounding, citation completeness, and abstention."""

    total_evidence_items: int
    primary_fact_count: int
    external_claim_count: int
    conflict_count: int
    unsupported_claim_count: int
    explicit_unknown_count: int
    citation_coverage_pct: str  # exact percentage string
    abstention_triggered: bool
    plugin_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_evidence_items": self.total_evidence_items,
            "primary_fact_count": self.primary_fact_count,
            "external_claim_count": self.external_claim_count,
            "conflict_count": self.conflict_count,
            "unsupported_claim_count": self.unsupported_claim_count,
            "explicit_unknown_count": self.explicit_unknown_count,
            "citation_coverage_pct": self.citation_coverage_pct,
            "abstention_triggered": self.abstention_triggered,
            "plugin_id": self.plugin_id,
        }


@dataclass(frozen=True)
class InvestigationBrief:
    """Canonical SHA-256 content-pinned investigation brief."""

    version: str
    incident_id: str
    incident_record_sha256: str
    generated_at: str
    verified_facts: tuple[VerifiedFact, ...]
    inferences: tuple[InferenceItem, ...]
    conflicting_claims: tuple[ClaimConflict, ...]
    unsupported_claims: tuple[UnsupportedClaim, ...]
    explicit_unknowns: tuple[ExplicitUnknown, ...]
    accounting_reconciliation: AccountingReconciliation
    calibration_summary: CalibrationSummary
    plugin_annotations: dict[str, Any] = field(default_factory=dict)
    brief_sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        body: dict[str, Any] = {
            "version": self.version,
            "incident_id": self.incident_id,
            "incident_record_sha256": self.incident_record_sha256,
            "generated_at": self.generated_at,
            "verified_facts": [f.to_dict() for f in self.verified_facts],
            "inferences": [i.to_dict() for i in self.inferences],
            "conflicting_claims": [c.to_dict() for c in self.conflicting_claims],
            "unsupported_claims": [u.to_dict() for u in self.unsupported_claims],
            "explicit_unknowns": [x.to_dict() for x in self.explicit_unknowns],
            "accounting_reconciliation": self.accounting_reconciliation.to_dict(),
            "calibration_summary": self.calibration_summary.to_dict(),
            "plugin_annotations": dict(self.plugin_annotations),
        }
        body["brief_sha256"] = self.brief_sha256
        return body


def _parse_decimal_opt(value: Any) -> Decimal | None:
    if value is None or isinstance(value, bool) or isinstance(value, float):
        return None
    try:
        d = Decimal(str(value).strip().replace(",", ""))
        return d if d.is_finite() else None
    except InvalidOperation:
        return None


def _within_tolerance(claimed: Decimal, authoritative: Decimal, pct_tol: Decimal) -> tuple[bool, Decimal]:
    diff = claimed - authoritative
    abs_diff = abs(diff)
    if authoritative == 0:
        return abs_diff == 0, diff
    rel = (abs_diff / abs(authoritative)) * Decimal("100")
    return rel <= pct_tol, diff


class EvidenceInvestigator:
    """Deterministic, evidence-grounded investigator with optional verifier plugin."""

    def __init__(
        self,
        *,
        loss_tolerance_pct: str = "5",
        verifier_plugin: VerifierPlugin | None = None,
    ) -> None:
        self.loss_tolerance_pct = Decimal(validate_exact_decimal(loss_tolerance_pct, "loss_tolerance_pct"))
        self.verifier_plugin = verifier_plugin

    def investigate(
        self,
        incident: IncidentRecord,
        *,
        extra_claims: Sequence[EvidenceItem | Mapping[str, Any]] = (),
        generated_at: str | None = None,
        as_of_ts: int | None = None,
    ) -> InvestigationBrief:
        """Analyze an ``IncidentRecord`` (plus optional extra claims) into a pinned brief.

        When ``as_of_ts`` is provided, the incident is first reconstructed strictly
        as of ``as_of_ts`` and any ``extra_claims`` observed after ``as_of_ts`` are
        excluded so zero future facts, conflicts, or financial updates leak.
        """
        if as_of_ts is not None:
            cutoff = int(as_of_ts)
            incident = reconstruct_incident_as_of(incident, cutoff)
            gen_iso = generated_at or iso_utc_from_ts(cutoff)
        else:
            cutoff = None
            gen_iso = generated_at or utc_now_iso()

        all_evidence: list[EvidenceItem] = list(incident.evidence)
        for raw in extra_claims:
            item = raw if isinstance(raw, EvidenceItem) else EvidenceItem.from_dict(raw)
            if cutoff is not None and item.observed_at_ts > cutoff:
                continue
            all_evidence.append(item)

        verified_facts: list[VerifiedFact] = []
        primary_evidence_ids: set[str] = set()
        external_claims: list[EvidenceItem] = []

        for ev in all_evidence:
            if ev.fact_type in {"on_chain_fact", "static_observation"}:
                fact_id = f"fact-{len(verified_facts) + 1:03d}"
                verified_facts.append(
                    VerifiedFact(
                        fact_id=fact_id,
                        statement=ev.summary,
                        fact_type=ev.fact_type,
                        evidence_ids=(ev.evidence_id,),
                        source=ev.source,
                        observed_at=ev.observed_at,
                    )
                )
                primary_evidence_ids.add(ev.evidence_id)
            elif ev.fact_type == "external_claim":
                external_claims.append(ev)

        inferences: list[InferenceItem] = []
        fact_ids = tuple(f.fact_id for f in verified_facts)
        for idx, vec in enumerate(incident.attack_vectors, start=1):
            inferences.append(
                InferenceItem(
                    inference_id=f"inf-{idx:03d}",
                    statement=(
                        f"Attack vector assessed as {vec.vector_id} ({vec.definition.label}) "
                        f"with confidence {vec.confidence:.2f} based on signals {list(vec.supporting_signals)}."
                    ),
                    confidence=vec.confidence,
                    supporting_fact_ids=fact_ids,
                    uncertainty_reasons=vec.uncertainty_reasons,
                )
            )

        # Evaluate external claims for contradictions and lack of backing
        conflicts: list[ClaimConflict] = []
        unsupported: list[UnsupportedClaim] = []
        discrepancies: list[dict[str, Any]] = []

        confirmed_loss = Decimal(incident.financial_impact.confirmed_loss_usd_exact)
        recovered = Decimal(incident.financial_impact.recovered_usd_exact)

        for claim in external_claims:
            data = claim.data or {}
            cited_refs = tuple(str(r) for r in (data.get("evidence_refs") or ()))
            has_primary_backing = bool(set(cited_refs) & primary_evidence_ids)

            # Financial loss conflict check
            claimed_loss = _parse_decimal_opt(data.get("claimed_loss_usd_exact"))
            if claimed_loss is not None and confirmed_loss >= 0:
                ok, diff = _within_tolerance(claimed_loss, confirmed_loss, self.loss_tolerance_pct)
                if not ok:
                    pct_str = "N/A" if confirmed_loss == 0 else f"{(abs(diff) / confirmed_loss * 100):.2f}%"
                    explanation = (
                        f"Claim from {claim.source} reports loss ${format(claimed_loss, 'f')}, "
                        f"which differs from deterministic accounting (${incident.financial_impact.confirmed_loss_usd_exact}) "
                        f"by ${format(diff, 'f')} ({pct_str}, tolerance {self.loss_tolerance_pct}%)."
                    )
                    conflicts.append(
                        ClaimConflict(
                            conflict_id=f"cnf-{len(conflicts) + 1:03d}",
                            field="loss_usd_exact",
                            claim_evidence_id=claim.evidence_id,
                            claim_source=claim.source,
                            claimed_value=format(claimed_loss, "f"),
                            authoritative_value=incident.financial_impact.confirmed_loss_usd_exact,
                            discrepancy=format(diff, "f"),
                            explanation=explanation,
                        )
                    )
                    discrepancies.append(
                        {
                            "field": "loss_usd_exact",
                            "claim_evidence_id": claim.evidence_id,
                            "claimed": format(claimed_loss, "f"),
                            "authoritative": incident.financial_impact.confirmed_loss_usd_exact,
                            "delta": format(diff, "f"),
                        }
                    )

            # Recovery amount conflict check
            claimed_rec = _parse_decimal_opt(data.get("claimed_recovered_usd_exact"))
            if claimed_rec is not None:
                ok, diff = _within_tolerance(claimed_rec, recovered, self.loss_tolerance_pct)
                if not ok:
                    conflicts.append(
                        ClaimConflict(
                            conflict_id=f"cnf-{len(conflicts) + 1:03d}",
                            field="recovered_usd_exact",
                            claim_evidence_id=claim.evidence_id,
                            claim_source=claim.source,
                            claimed_value=format(claimed_rec, "f"),
                            authoritative_value=incident.financial_impact.recovered_usd_exact,
                            discrepancy=format(diff, "f"),
                            explanation=(
                                f"Claim from {claim.source} reports recovery ${format(claimed_rec, 'f')}, "
                                f"disagreeing with recorded recovered amount ${incident.financial_impact.recovered_usd_exact}."
                            ),
                        )
                    )
                    discrepancies.append(
                        {
                            "field": "recovered_usd_exact",
                            "claim_evidence_id": claim.evidence_id,
                            "claimed": format(claimed_rec, "f"),
                            "authoritative": incident.financial_impact.recovered_usd_exact,
                            "delta": format(diff, "f"),
                        }
                    )

            # Status conflict check
            claimed_status = data.get("claimed_status")
            if isinstance(claimed_status, str) and claimed_status.strip().lower() != incident.status.lower():
                conflicts.append(
                    ClaimConflict(
                        conflict_id=f"cnf-{len(conflicts) + 1:03d}",
                        field="status",
                        claim_evidence_id=claim.evidence_id,
                        claim_source=claim.source,
                        claimed_value=claimed_status.strip().lower(),
                        authoritative_value=incident.status,
                        discrepancy="status_mismatch",
                        explanation=(
                            f"External claim asserts status '{claimed_status}' while incident record status is '{incident.status}'."
                        ),
                    )
                )

            # Attribution conflict check
            claimed_attr = data.get("claimed_attribution")
            if isinstance(claimed_attr, str) and claimed_attr.strip():
                known_confirmed = {a.entity.lower() for a in incident.attributions if a.status == "confirmed"}
                if known_confirmed and claimed_attr.strip().lower() not in known_confirmed:
                    conflicts.append(
                        ClaimConflict(
                            conflict_id=f"cnf-{len(conflicts) + 1:03d}",
                            field="attribution",
                            claim_evidence_id=claim.evidence_id,
                            claim_source=claim.source,
                            claimed_value=claimed_attr.strip(),
                            authoritative_value=", ".join(sorted(known_confirmed)),
                            discrepancy="attribution_mismatch",
                            explanation=(
                                f"Claim attributes incident to '{claimed_attr}', conflicting with confirmed "
                                f"attribution ({', '.join(sorted(known_confirmed))})."
                            ),
                        )
                    )

            # Unsupported claim detection: any external claim lacking primary on-chain/static evidence backing
            is_https = claim.source.startswith("https://")
            if not has_primary_backing:
                reason = (
                    "External claim lacks cited on-chain/static evidence IDs and verifiable primary https:// source."
                    if not is_https
                    else "External claim cites no primary on-chain or static observation evidence IDs."
                )
                unsupported.append(
                    UnsupportedClaim(
                        evidence_id=claim.evidence_id,
                        source=claim.source,
                        summary=claim.summary,
                        reason=reason,
                    )
                )

        # Explicit unknowns & abstentions
        unknowns: list[ExplicitUnknown] = []
        if incident.coverage.has_gaps:
            unknowns.append(
                ExplicitUnknown(
                    unknown_id=f"unk-{len(unknowns) + 1:03d}",
                    category="coverage_gap",
                    description=(
                        f"Observation coverage is '{incident.coverage.status}' "
                        f"({incident.coverage.blocks_observed}/{incident.coverage.blocks_attempted} blocks observed, "
                        f"{incident.coverage.blocks_failed} failed, {len(incident.coverage.gaps)} explicit gap entries)."
                    ),
                    impact="Missing blocks or RPC gaps may hide additional transfers or outflows.",
                )
            )
        if all(a.status in {"unknown", "disputed"} for a in incident.attributions):
            status_desc = ", ".join(f"{a.entity} ({a.status})" for a in incident.attributions)
            unknowns.append(
                ExplicitUnknown(
                    unknown_id=f"unk-{len(unknowns) + 1:03d}",
                    category="attribution",
                    description=f"Actor attribution is not confirmed: {status_desc}.",
                    impact="Public advisories must abstain from definitive actor naming.",
                )
            )
        if any(v.is_unknown for v in incident.attack_vectors):
            unknowns.append(
                ExplicitUnknown(
                    unknown_id=f"unk-{len(unknowns) + 1:03d}",
                    category="root_cause",
                    description="Signals routed to unknown_anomalous_behavior abstention bucket.",
                    impact="Root cause remains unclassified pending trace and storage verification.",
                )
            )
        if Decimal(incident.financial_impact.uncertain_exposure_usd_exact) > 0:
            unknowns.append(
                ExplicitUnknown(
                    unknown_id=f"unk-{len(unknowns) + 1:03d}",
                    category="valuation",
                    description=(
                        f"Uncertain exposure of ${incident.financial_impact.uncertain_exposure_usd_exact} "
                        "remains unconfirmed as realized loss or safe funds."
                    ),
                    impact="Do not merge uncertain exposure into confirmed loss totals.",
                )
            )
        if incident.financial_impact.conservation_ok is False:
            unknowns.append(
                ExplicitUnknown(
                    unknown_id=f"unk-{len(unknowns) + 1:03d}",
                    category="accounting",
                    description="Dual-accounting conservation check failed (conservation_ok=False).",
                    impact="Reported terminal shares cannot be treated as fully reconciled.",
                )
            )
        for note in incident.financial_impact.uncertainty_notes:
            unknowns.append(
                ExplicitUnknown(
                    unknown_id=f"unk-{len(unknowns) + 1:03d}",
                    category="valuation",
                    description=note,
                    impact="Qualifier required whenever quoting financial totals.",
                )
            )

        # Accounting reconciliation status
        if discrepancies or incident.financial_impact.conservation_ok is False:
            recon_status = "discrepancy_detected"
        elif incident.coverage.has_gaps or incident.financial_impact.conservation_ok is None and incident.status not in {"false_positive"}:
            recon_status = "incomplete"
        else:
            recon_status = "reconciled"

        reconciliation = AccountingReconciliation(
            confirmed_loss_usd_exact=incident.financial_impact.confirmed_loss_usd_exact,
            recovered_usd_exact=incident.financial_impact.recovered_usd_exact,
            net_loss_usd_exact=incident.financial_impact.net_loss_usd_exact,
            uncertain_exposure_usd_exact=incident.financial_impact.uncertain_exposure_usd_exact,
            conservation_ok=incident.financial_impact.conservation_ok,
            discrepancies=tuple(discrepancies),
            status=recon_status,
        )

        # Citation coverage metric: fraction of verified facts that carry >= 1 evidence ID
        if verified_facts:
            cited = sum(1 for f in verified_facts if f.evidence_ids)
            pct = f"{(Decimal(cited) * Decimal('100') / Decimal(len(verified_facts))):.2f}"
        else:
            pct = "0.00"

        calibration = CalibrationSummary(
            total_evidence_items=len(all_evidence),
            primary_fact_count=len(verified_facts),
            external_claim_count=len(external_claims),
            conflict_count=len(conflicts),
            unsupported_claim_count=len(unsupported),
            explicit_unknown_count=len(unknowns),
            citation_coverage_pct=pct,
            abstention_triggered=bool(unknowns or unsupported or not verified_facts),
            plugin_id=self.verifier_plugin.plugin_id if self.verifier_plugin is not None else None,
        )

        plugin_annotations: dict[str, Any] = {}
        pre_body = {
            "version": BRIEF_SCHEMA_VERSION,
            "incident_id": incident.incident_id,
            "incident_record_sha256": incident.record_sha256,
            "generated_at": gen_iso,
            "verified_facts": [f.to_dict() for f in verified_facts],
            "inferences": [i.to_dict() for i in inferences],
            "conflicting_claims": [c.to_dict() for c in conflicts],
            "unsupported_claims": [u.to_dict() for u in unsupported],
            "explicit_unknowns": [x.to_dict() for x in unknowns],
            "accounting_reconciliation": reconciliation.to_dict(),
            "calibration_summary": calibration.to_dict(),
            "plugin_annotations": plugin_annotations,
        }
        if self.verifier_plugin is not None:
            plugin_annotations = dict(self.verifier_plugin.review(incident, pre_body) or {})
            pre_body["plugin_annotations"] = plugin_annotations

        digest = sha256_hex(pre_body)
        return InvestigationBrief(
            version=BRIEF_SCHEMA_VERSION,
            incident_id=incident.incident_id,
            incident_record_sha256=incident.record_sha256,
            generated_at=gen_iso,
            verified_facts=tuple(verified_facts),
            inferences=tuple(inferences),
            conflicting_claims=tuple(conflicts),
            unsupported_claims=tuple(unsupported),
            explicit_unknowns=tuple(unknowns),
            accounting_reconciliation=reconciliation,
            calibration_summary=calibration,
            plugin_annotations=plugin_annotations,
            brief_sha256=digest,
        )

    def reconcile_new_claim(
        self,
        incident: IncidentRecord,
        claim: EvidenceItem | Mapping[str, Any],
        *,
        actor: str = "observatory.investigator",
        timestamp: str | None = None,
        promote_status_on_conflict: bool = False,
    ) -> tuple[IncidentRecord, InvestigationBrief]:
        """Ingest a new claim, append an audited RevisionEntry, and return updated record + brief."""
        claim_item = claim if isinstance(claim, EvidenceItem) else EvidenceItem.from_dict(claim)
        rev_iso = timestamp or claim_item.observed_at or utc_now_iso()

        # Run pre-append brief to detect whether this claim conflicts with existing truth
        preview_brief = self.investigate(incident, extra_claims=(claim_item,), generated_at=rev_iso)
        claim_conflicts = [c for c in preview_brief.conflicting_claims if c.claim_evidence_id == claim_item.evidence_id]
        claim_unsupported = [u for u in preview_brief.unsupported_claims if u.evidence_id == claim_item.evidence_id]

        new_status: str | None = None
        if claim_conflicts and promote_status_on_conflict and incident.status not in {"false_positive"}:
            new_status = "disputed"

        reason = (
            f"Reconciled incoming {claim_item.fact_type} ({claim_item.evidence_id}): "
            f"{len(claim_conflicts)} conflict(s), {len(claim_unsupported)} unsupported marker(s)."
        )
        updated_incident = append_revision(
            incident,
            actor=actor,
            reason=reason,
            timestamp=rev_iso,
            status=new_status,
            new_evidence=(claim_item,),
            changes={
                "reconciled_claim_id": claim_item.evidence_id,
                "conflict_count": len(claim_conflicts),
                "unsupported": bool(claim_unsupported),
            },
            evidence_refs=(claim_item.evidence_id,),
            recompute_defenses=False,
        )
        final_brief = self.investigate(updated_incident, generated_at=rev_iso)
        return updated_incident, final_brief


def reconcile_new_claim(
    incident: IncidentRecord,
    claim: EvidenceItem | Mapping[str, Any],
    *,
    actor: str = "observatory.investigator",
    timestamp: str | None = None,
    loss_tolerance_pct: str = "5",
    promote_status_on_conflict: bool = False,
) -> tuple[IncidentRecord, InvestigationBrief]:
    """Convenience wrapper around ``EvidenceInvestigator.reconcile_new_claim``."""
    return EvidenceInvestigator(loss_tolerance_pct=loss_tolerance_pct).reconcile_new_claim(
        incident,
        claim,
        actor=actor,
        timestamp=timestamp,
        promote_status_on_conflict=promote_status_on_conflict,
    )
