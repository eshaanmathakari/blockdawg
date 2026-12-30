"""Temporal knowledge-graph assisted investigator (``TemporalGraphInvestigator``).

Augments BM25 lexical retrieval + local reasoning with strictly ``as_of``-bounded
``observatory.knowledge_graph.TemporalKnowledgeGraph`` context:
  - Active entity/edge neighborhood (``snapshot_as_of(cutoff_ts)``)
  - Cross-incident behavioral similarity (``<= cutoff_ts``)
  - Revision lineage milestones (``timeline_milestones(incident, as_of_ts=cutoff_ts)``)
"""

from __future__ import annotations

import json
import time
from typing import Any, Mapping, Sequence

from investigators.base import (
    AttributionAssessment,
    InvestigationResult,
    StructuredClaim,
    build_investigation_result,
    estimate_tokens,
    extract_deterministic_financials,
    normalize_incident,
)
from investigators.local_llm import (
    LocalLLMAdapter,
    build_prompt_context,
    build_prompt_text,
    select_local_adapter,
)
from investigators.retrieval import retrieve_top_evidence
from investigators.validator import validate_and_filter_claims, validate_attribution_assessments
from observatory.incident_model import IncidentRecord
from observatory.knowledge_graph import (
    build_corpus_graph,
    build_incident_graph,
    timeline_milestones,
)

INVESTIGATOR_NAME = "temporal_graph"
INVESTIGATOR_VERSION = "0.4.0"


def _normalize_corpus(
    corpus_incidents: Sequence[IncidentRecord | Mapping[str, Any]] | None,
    cutoff_ts: int | None,
) -> list[IncidentRecord]:
    out: list[IncidentRecord] = []
    for raw in corpus_incidents or ():
        try:
            inc, _, _ = normalize_incident(raw, cutoff_ts=cutoff_ts)
            if cutoff_ts is not None and inc.first_observed_ts > cutoff_ts:
                continue
            out.append(inc)
        except Exception:
            continue
    return out


def extract_graph_context(
    incident: IncidentRecord,
    *,
    cutoff_ts: int | None,
    corpus_incidents: Sequence[IncidentRecord | Mapping[str, Any]] | None = None,
    top_k_similar: int = 3,
) -> dict[str, Any]:
    """Extract strictly cutoff-bounded graph neighborhood, similarity, and lineage."""
    eff_ts = (
        int(cutoff_ts)
        if cutoff_ts is not None
        else max(
            [incident.first_observed_ts]
            + [r.timestamp_ts for r in incident.revisions]
            + [ev.observed_at_ts for ev in incident.evidence]
        )
    )
    inc_kg = build_incident_graph(incident, as_of_ts=eff_ts)
    snap = inc_kg.snapshot_as_of(eff_ts)
    milestones = timeline_milestones(incident, as_of_ts=eff_ts)

    norm_corpus = _normalize_corpus(corpus_incidents, eff_ts)
    similar_matches: list[dict[str, Any]] = []
    if norm_corpus:
        c_kg = build_corpus_graph(norm_corpus, add_similarity_edges=False, as_of_ts=eff_ts)
        matches = c_kg.find_similar_incidents(
            incident,
            as_of_ts=eff_ts,
            top_k=top_k_similar,
            min_similarity=0.2,
            incidents=norm_corpus,
        )
        similar_matches = [m.to_dict() for m in matches]

    edge_type_counts: dict[str, int] = {}
    node_type_counts: dict[str, int] = {}
    for n in snap.nodes:
        node_type_counts[n.node_type] = node_type_counts.get(n.node_type, 0) + 1
    for e in snap.edges:
        edge_type_counts[e.edge_type] = edge_type_counts.get(e.edge_type, 0) + 1

    supersedes_count = sum(1 for e in snap.edges if e.supersedes)
    return {
        "as_of_ts": eff_ts,
        "snapshot_sha256": snap.snapshot_sha256,
        "node_count": len(snap.nodes),
        "edge_count": len(snap.edges),
        "node_type_counts": dict(sorted(node_type_counts.items())),
        "edge_type_counts": dict(sorted(edge_type_counts.items())),
        "superseding_reconciliations": supersedes_count,
        "milestones": milestones,
        "similar_incidents": similar_matches,
    }


class TemporalGraphInvestigator:
    """Retrieval + local reasoning augmented with ``TemporalKnowledgeGraph`` context."""

    name = INVESTIGATOR_NAME
    version = INVESTIGATOR_VERSION

    def __init__(
        self,
        *,
        adapter: LocalLLMAdapter | None = None,
        top_k_evidence: int = 8,
        top_k_similar: int = 3,
    ) -> None:
        self.adapter = adapter
        self.top_k_evidence = max(1, int(top_k_evidence))
        self.top_k_similar = max(0, int(top_k_similar))

    def investigate(
        self,
        incident_or_snapshot: IncidentRecord | Mapping[str, Any],
        *,
        cutoff_ts: int | None = None,
        corpus_incidents: Sequence[IncidentRecord | Mapping[str, Any]] | None = None,
    ) -> InvestigationResult:
        t0 = time.perf_counter()
        incident, cutoff, _ = normalize_incident(incident_or_snapshot, cutoff_ts=cutoff_ts)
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

        # 1. BM25 retrieval strictly over cutoff-visible evidence
        ranked, _ = retrieve_top_evidence(incident, top_k=self.top_k_evidence)

        # 2. Temporal knowledge graph context strictly bounded by cutoff_ts
        graph_ctx = extract_graph_context(
            incident,
            cutoff_ts=cutoff,
            corpus_incidents=corpus_incidents,
            top_k_similar=self.top_k_similar,
        )

        # 3. Local reasoning adapter (honest offline fallback if no neural LLM active)
        selected, local_model_available, availability_reason = select_local_adapter(self.adapter)
        prompt_ctx = build_prompt_context(
            incident,
            extra_context={
                "retrieved_evidence_ids": [ev.evidence_id for ev, _ in ranked],
                "graph_context": graph_ctx,
            },
        )
        raw_out = selected.generate_structured(prompt_ctx)

        candidate_claims: list[Any] = list(raw_out.get("claims") or ())
        anchor_refs = tuple(sorted(primary_ids)[:2]) or tuple(sorted(visible_ids)[:1])

        # Add explicit temporal graph structural inferences (lineage & cross-incident similarity)
        if anchor_refs:
            milestones = graph_ctx["milestones"]
            candidate_claims.append(
                StructuredClaim(
                    claim_id="tg-lineage-001",
                    claim_type="inference",
                    text=(
                        f"Temporal graph snapshot contains {graph_ctx['node_count']} nodes, "
                        f"{graph_ctx['edge_count']} active edges, and {len(milestones)} "
                        f"cutoff-visible revision milestone(s) "
                        f"(superseding reconciliations: {graph_ctx['superseding_reconciliations']})."
                    ),
                    evidence_refs=anchor_refs,
                    confidence=0.95,
                    provenance_class="temporal_graph",
                )
            )
            for idx, match in enumerate(graph_ctx["similar_incidents"], start=1):
                candidate_claims.append(
                    StructuredClaim(
                        claim_id=f"tg-sim-{idx:03d}",
                        claim_type="inference",
                        text=(
                            f"Cutoff-bounded similarity links this incident to {match['incident_id']} "
                            f"(similarity={match['similarity']}, shared_vectors={match['shared_vectors']})."
                        ),
                        evidence_refs=anchor_refs,
                        confidence=float(match["similarity"]),
                        provenance_class="temporal_graph",
                    )
                )

        # Validate citations + attributions (no deterministic accounting override in this variant)
        val_res = validate_and_filter_claims(
            candidate_claims,
            visible_ids,
            det_fin,
            primary_evidence_ids=primary_ids,
            confirmed_attribution_entities=confirmed_entities,
            enforce_financial_authority=False,
            enforce_attribution_guard=True,
        )

        verified = [c for c in val_res.accepted_claims if c.claim_type == "verified_fact"]
        inferences = [c for c in val_res.accepted_claims if c.claim_type == "inference"]
        disputed = [c for c in val_res.accepted_claims if c.claim_type == "disputed_claim"]

        unknowns = [
            StructuredClaim(
                claim_id=str(u.get("claim_id") or f"tg-unk-{idx:03d}"),
                claim_type="unknown",
                text=str(u.get("text") or "Unspecified uncertainty."),
                evidence_refs=tuple(r for r in (u.get("evidence_refs") or ()) if r in visible_ids),
                confidence=1.0,
                provenance_class="abstention",
            )
            for idx, u in enumerate(raw_out.get("unknowns") or (), start=1)
        ]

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

        fin_summary = dict(det_fin)
        fin_summary["graph_snapshot_sha256"] = graph_ctx["snapshot_sha256"]
        fin_summary["similar_incident_count"] = len(graph_ctx["similar_incidents"])
        fin_summary["accounting_override_applied"] = False

        tokens = estimate_tokens(build_prompt_text(prompt_ctx)) + estimate_tokens(
            json.dumps(raw_out, sort_keys=True)
        )
        backend_info: dict[str, Any] = {
            "backend_name": selected.backend_name,
            "backend_mode": selected.backend_mode,
            "local_model_available": bool(local_model_available),
            "availability_reason": availability_reason,
            "paid_api_used": False,
            "temporal_graph": True,
            "graph_snapshot_sha256": graph_ctx["snapshot_sha256"],
            "similar_incidents": [m["incident_id"] for m in graph_ctx["similar_incidents"]],
            "milestone_count": len(graph_ctx["milestones"]),
        }
        if not local_model_available:
            backend_info["honesty_notice"] = (
                "No neural LLM available; deterministic offline extractive reasoning used with TemporalKnowledgeGraph."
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
            contradictions=(),
            rejected_claims=all_rejected,
            citation_validation_report=report,
            runtime_ms=elapsed_ms,
            estimated_tokens=tokens,
            usd_cost_exact="0.00",
            backend_info=backend_info,
        )
