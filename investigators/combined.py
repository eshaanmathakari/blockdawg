"""Combined evidence-grounded investigator (graph + BM25 + accounting + guardrails).

Supports single-flag component toggles so controlled ablations run through the
exact same implementation:
  - ``combined``: ``use_graph=True, use_retrieval=True, use_accounting_guard=True``
  - ``combined_no_graph``: ``use_graph=False``
  - ``combined_no_retrieval``: ``use_retrieval=False``
  - ``combined_no_accounting_guard``: ``use_accounting_guard=False``
"""

from __future__ import annotations

import json
import time
from typing import Any, Mapping, Sequence

from investigators.base import (
    AttributionAssessment,
    ContradictionResolution,
    InvestigationResult,
    StructuredClaim,
    build_investigation_result,
    estimate_tokens,
    extract_deterministic_financials,
    normalize_incident,
)
from investigators.contradictions import resolve_contradictions
from investigators.graph_assisted import extract_graph_context
from investigators.local_llm import (
    LocalLLMAdapter,
    build_prompt_context,
    build_prompt_text,
    select_local_adapter,
)
from investigators.retrieval import retrieve_top_evidence
from investigators.validator import (
    validate_and_filter_claims,
    validate_attribution_assessments,
)
from observatory.incident_model import IncidentRecord

INVESTIGATOR_NAME = "combined"
INVESTIGATOR_VERSION = "0.4.0"


class CombinedGraphAccountingInvestigator:
    """Full Phase 5 investigator combining graph, BM25, exact accounting, and guardrails."""

    def __init__(
        self,
        *,
        adapter: LocalLLMAdapter | None = None,
        use_graph: bool = True,
        use_retrieval: bool = True,
        use_accounting_guard: bool = True,
        loss_tolerance_pct: str = "5",
        top_k_evidence: int = 8,
        top_k_similar: int = 3,
        name_override: str | None = None,
    ) -> None:
        self.adapter = adapter
        self.use_graph = bool(use_graph)
        self.use_retrieval = bool(use_retrieval)
        self.use_accounting_guard = bool(use_accounting_guard)
        self.loss_tolerance_pct = str(loss_tolerance_pct)
        self.top_k_evidence = max(1, int(top_k_evidence))
        self.top_k_similar = max(0, int(top_k_similar))
        self.name = name_override or self._default_name()
        self.version = INVESTIGATOR_VERSION

    def _default_name(self) -> str:
        if self.use_graph and self.use_retrieval and self.use_accounting_guard:
            return "combined"
        if not self.use_graph and self.use_retrieval and self.use_accounting_guard:
            return "combined_no_graph"
        if self.use_graph and not self.use_retrieval and self.use_accounting_guard:
            return "combined_no_retrieval"
        if self.use_graph and self.use_retrieval and not self.use_accounting_guard:
            return "combined_no_accounting_guard"
        return (
            f"combined_g{int(self.use_graph)}_r{int(self.use_retrieval)}_a{int(self.use_accounting_guard)}"
        )

    def investigate(
        self,
        incident_or_snapshot: IncidentRecord | Mapping[str, Any],
        *,
        cutoff_ts: int | None = None,
        corpus_incidents: Sequence[IncidentRecord | Mapping[str, Any]] | None = None,
    ) -> InvestigationResult:
        t0 = time.perf_counter()
        incident, cutoff, raw_corpus = normalize_incident(incident_or_snapshot, cutoff_ts=cutoff_ts)
        visible_ids = {ev.evidence_id for ev in incident.evidence}
        primary_ids = {
            ev.evidence_id
            for ev in incident.evidence
            if ev.fact_type in {"on_chain_fact", "static_observation"}
        }
        confirmed_entities = {
            a.entity for a in incident.attributions if a.status == "confirmed"
        }
        det_fin = extract_deterministic_financials(incident)

        # 1. Optional BM25 lexical retrieval strictly over cutoff-visible evidence
        ranked_ev_ids: list[str] = []
        if self.use_retrieval:
            ranked, _ = retrieve_top_evidence(incident, top_k=self.top_k_evidence)
            ranked_ev_ids = [ev.evidence_id for ev, _ in ranked]

        # 2. Optional TemporalKnowledgeGraph context strictly bounded by cutoff_ts
        graph_ctx: dict[str, Any] | None = None
        if self.use_graph:
            graph_ctx = extract_graph_context(
                incident,
                cutoff_ts=cutoff,
                corpus_incidents=corpus_incidents,
                top_k_similar=self.top_k_similar,
            )

        # 3. Optional exact-Decimal 4-category contradiction resolution
        contradictions: tuple[ContradictionResolution, ...] = ()
        if self.use_accounting_guard:
            contradictions = resolve_contradictions(
                incident,
                visible_evidence=incident.evidence,
                raw_corpus_record=raw_corpus,
                tolerance_pct=self.loss_tolerance_pct,
            )

        # 4. Local LLM or honest offline extractive fallback
        selected, local_model_available, availability_reason = select_local_adapter(self.adapter)
        extra_ctx: dict[str, Any] = {}
        if self.use_retrieval:
            extra_ctx["retrieved_evidence_ids"] = ranked_ev_ids
        if graph_ctx is not None:
            extra_ctx["graph_context"] = graph_ctx
        if contradictions:
            extra_ctx["contradictions"] = [c.to_dict() for c in contradictions]

        prompt_ctx = build_prompt_context(incident, extra_context=extra_ctx)
        raw_out = selected.generate_structured(prompt_ctx)

        candidate_claims: list[Any] = list(raw_out.get("claims") or ())
        anchor_refs = tuple(sorted(primary_ids)[:2]) or tuple(sorted(visible_ids)[:1])

        # Filter non-retrieved claims when retrieval is disabled? Keep adapter facts,
        # and enrich with retrieval-ranked relevance inferences only when use_retrieval=True.
        if self.use_retrieval and ranked_ev_ids:
            # Attach deterministic retrieval summary citing top cutoff-visible IDs
            candidate_claims.append(
                StructuredClaim(
                    claim_id="cmb-ret-001",
                    claim_type="inference",
                    text=(
                        f"BM25 retriever ranked {len(ranked_ev_ids)} cutoff-visible evidence item(s) "
                        f"starting with {ranked_ev_ids[0]}."
                    ),
                    evidence_refs=tuple(ranked_ev_ids[:3]),
                    confidence=0.85,
                    provenance_class="retrieved_text",
                )
            )
        elif not self.use_retrieval:
            # Without retrieval, keep only direct primary facts + structural signals (no lexical external hits)
            candidate_claims = [
                c
                for c in candidate_claims
                if (
                    c.get("provenance_class") in {"on_chain_fact", "static_observation", "inference", "temporal_graph"}
                    if isinstance(c, Mapping)
                    else c.provenance_class in {"on_chain_fact", "static_observation", "inference", "temporal_graph"}
                )
            ]

        if graph_ctx is not None and anchor_refs:
            candidate_claims.append(
                StructuredClaim(
                    claim_id="cmb-tg-001",
                    claim_type="inference",
                    text=(
                        f"Temporal graph snapshot tracks {graph_ctx['node_count']} nodes, "
                        f"{graph_ctx['edge_count']} edges, and {len(graph_ctx['milestones'])} "
                        f"cutoff-visible revision milestone(s)."
                    ),
                    evidence_refs=anchor_refs,
                    confidence=0.95,
                    provenance_class="temporal_graph",
                )
            )
            for idx, match in enumerate(graph_ctx["similar_incidents"], start=1):
                candidate_claims.append(
                    StructuredClaim(
                        claim_id=f"cmb-tg-sim-{idx:03d}",
                        claim_type="inference",
                        text=(
                            f"Prior cutoff-visible incident {match['incident_id']} shares attack "
                            f"vector(s) {match['shared_vectors']} (similarity={match['similarity']})."
                        ),
                        evidence_refs=anchor_refs,
                        confidence=float(match["similarity"]),
                        provenance_class="temporal_graph",
                    )
                )

        # Authoritative deterministic accounting summary claim when accounting guard is enabled
        if self.use_accounting_guard and anchor_refs and det_fin["independent_reconciliation_complete"]:
            candidate_claims.append(
                StructuredClaim(
                    claim_id="cmb-acct-001",
                    claim_type="verified_fact",
                    text=(
                        f"Deterministic accounting: confirmed loss ${det_fin['confirmed_loss_usd_exact']}, "
                        f"recovered ${det_fin['recovered_usd_exact']}, net loss ${det_fin['net_loss_usd_exact']}."
                    ),
                    evidence_refs=anchor_refs,
                    confidence=1.0,
                    provenance_class="deterministic_accounting",
                    amount_usd_exact=det_fin["confirmed_loss_usd_exact"],
                )
            )

        # Hard citation, financial non-authority (toggleable for ablation), and attribution guardrails
        val_res = validate_and_filter_claims(
            candidate_claims,
            visible_ids,
            det_fin,
            primary_evidence_ids=primary_ids,
            confirmed_attribution_entities=confirmed_entities,
            enforce_financial_authority=self.use_accounting_guard,
            enforce_attribution_guard=True,
        )

        verified = [c for c in val_res.accepted_claims if c.claim_type == "verified_fact"]
        inferences = [c for c in val_res.accepted_claims if c.claim_type == "inference"]
        disputed = [c for c in val_res.accepted_claims if c.claim_type == "disputed_claim"]

        # Build explicit abstentions/unknowns
        unknowns: list[StructuredClaim] = []
        seen_unk_texts: set[str] = set()

        def _add_unk(uid: str, text: str, refs: tuple[str, ...]) -> None:
            if text in seen_unk_texts:
                return
            seen_unk_texts.add(text)
            unknowns.append(
                StructuredClaim(
                    claim_id=uid,
                    claim_type="unknown",
                    text=text,
                    evidence_refs=tuple(r for r in refs if r in visible_ids),
                    confidence=1.0,
                    provenance_class="abstention",
                )
            )

        for idx, raw_u in enumerate(raw_out.get("unknowns") or (), start=1):
            _add_unk(
                str(raw_u.get("claim_id") or f"cmb-unk-{idx:03d}"),
                str(raw_u.get("text") or "Unspecified uncertainty."),
                tuple(str(r) for r in (raw_u.get("evidence_refs") or ())),
            )

        if incident.coverage.has_gaps:
            _add_unk(
                "cmb-unk-coverage",
                f"Observation coverage is '{incident.coverage.status}' with {len(incident.coverage.gaps)} explicit gap(s).",
                anchor_refs,
            )
        if not det_fin["independent_reconciliation_complete"]:
            _add_unk(
                "cmb-unk-recon",
                "Independent on-chain financial reconciliation is pending; reported estimates are not confirmed loss.",
                anchor_refs,
            )
        if all(a.status in {"unknown", "disputed"} for a in incident.attributions):
            _add_unk(
                "cmb-unk-attr",
                "Actor attribution is unconfirmed; abstaining from definitive naming.",
                anchor_refs,
            )
        if any(v.is_unknown for v in incident.attack_vectors):
            _add_unk(
                "cmb-unk-root-cause",
                "Root cause falls in unknown_anomalous_behavior abstention bucket.",
                anchor_refs,
            )
        for idx, note in enumerate(incident.financial_impact.uncertainty_notes, start=1):
            _add_unk(
                f"cmb-unk-val-{idx:03d}",
                f"Financial valuation qualifier: {note}",
                anchor_refs,
            )
        for c in contradictions:
            if c.status == "unresolved":
                _add_unk(
                    f"cmb-unk-{c.contradiction_id}",
                    f"Unresolved {c.category}: {c.summary}",
                    c.evidence_refs or anchor_refs,
                )
        if val_res.rejected_claims:
            _add_unk(
                "cmb-unk-guardrail",
                f"Guardrails blocked {len(val_res.rejected_claims)} candidate claim(s): {val_res.report['rejection_reasons']}.",
                anchor_refs,
            )

        raw_attrs = [
            AttributionAssessment(
                entity=a.entity,
                status=a.status,
                evidence_refs=tuple(sorted(primary_ids)) if a.status == "confirmed" else (),
            )
            for a in incident.attributions
        ]
        validated_attrs, rejected_attrs = validate_attribution_assessments(
            raw_attrs,
            visible_evidence_ids=visible_ids,
            primary_evidence_ids=primary_ids,
            confirmed_attribution_entities=confirmed_entities,
        )

        all_rejected = list(val_res.rejected_claims) + rejected_attrs
        report = dict(val_res.report)
        report["rejected_count"] = len(all_rejected)
        report["total_candidate_claims"] = report["accepted_count"] + len(all_rejected)
        if rejected_attrs:
            reasons = dict(report.get("rejection_reasons") or {})
            for r in rejected_attrs:
                k = str(r.get("reason", "unsupported_wallet_or_criminal_attribution"))
                reasons[k] = reasons.get(k, 0) + 1
            report["rejection_reasons"] = dict(sorted(reasons.items()))

        fin_summary = dict(det_fin)
        fin_summary["accounting_guard_enabled"] = self.use_accounting_guard
        fin_summary["contradiction_count"] = len(contradictions)
        fin_summary["resolved_contradiction_count"] = sum(
            1 for c in contradictions if c.status == "resolved"
        )
        if graph_ctx is not None:
            fin_summary["graph_snapshot_sha256"] = graph_ctx["snapshot_sha256"]
            fin_summary["similar_incident_count"] = len(graph_ctx["similar_incidents"])

        tokens = estimate_tokens(build_prompt_text(prompt_ctx)) + estimate_tokens(
            json.dumps(raw_out, sort_keys=True)
        )
        backend_info: dict[str, Any] = {
            "backend_name": selected.backend_name,
            "backend_mode": selected.backend_mode,
            "local_model_available": bool(local_model_available),
            "availability_reason": availability_reason,
            "paid_api_used": False,
            "use_graph": self.use_graph,
            "use_retrieval": self.use_retrieval,
            "use_accounting_guard": self.use_accounting_guard,
        }
        if graph_ctx is not None:
            backend_info["graph_snapshot_sha256"] = graph_ctx["snapshot_sha256"]
            backend_info["similar_incidents"] = [m["incident_id"] for m in graph_ctx["similar_incidents"]]
        if not local_model_available:
            backend_info["honesty_notice"] = (
                "No neural LLM available; deterministic offline extractive reasoning used."
            )

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return build_investigation_result(
            investigator_name=self.name,
            investigator_version=self.version,
            incident_id=incident.incident_id,
            cutoff_ts=cutoff,
            verified_facts=verified,
            inferences=inferences,
            disputed_claims=disputed,
            unknowns=unknowns,
            attributions=validated_attrs,
            financial_summary=fin_summary,
            contradictions=contradictions,
            rejected_claims=all_rejected,
            citation_validation_report=report,
            runtime_ms=elapsed_ms,
            estimated_tokens=tokens,
            usd_cost_exact="0.00",
            backend_info=backend_info,
        )
