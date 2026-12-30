"""Pure-Python BM25 lexical retriever and ``RetrievalOnlyInvestigator``.

Indexes ONLY cutoff-visible evidence items and disclosures. Uses no temporal
knowledge graph and performs no deterministic accounting override so controlled
ablations can measure the true contribution of graph context and accounting
guardrails.
"""

from __future__ import annotations

from collections import Counter
import math
import re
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
from investigators.validator import extract_usd_amounts_from_text, validate_and_filter_claims
from observatory.incident_model import EvidenceItem, IncidentRecord

INVESTIGATOR_NAME = "retrieval_only"
INVESTIGATOR_VERSION = "0.4.0"

_TOKEN_RE = re.compile(r"[a-z0-9_]+")
_STOPWORDS = frozenset(
    {
        "the", "and", "for", "with", "from", "that", "this", "was", "were",
        "are", "has", "have", "had", "into", "via", "not", "but", "all",
        "can", "its", "their", "about", "after", "before", "over", "under",
    }
)


def tokenize(text: str) -> list[str]:
    """Deterministic lowercase alphanumeric tokenizer filtering trivial stopwords."""
    return [t for t in _TOKEN_RE.findall((text or "").lower()) if len(t) >= 2 and t not in _STOPWORDS]


class BM25Retriever:
    """Zero-dependency pure-Python Okapi BM25 lexical retriever."""

    def __init__(
        self,
        documents: Sequence[tuple[str, str]],
        *,
        k1: float = 1.5,
        b: float = 0.75,
    ) -> None:
        self.k1 = float(k1)
        self.b = float(b)
        self._doc_ids: list[str] = []
        self._doc_texts: list[str] = []
        self._doc_tokens: list[list[str]] = []
        self._doc_tfs: list[Counter[str]] = []
        self._df: Counter[str] = Counter()

        for doc_id, text in documents:
            toks = tokenize(text)
            self._doc_ids.append(str(doc_id))
            self._doc_texts.append(str(text))
            self._doc_tokens.append(toks)
            tf = Counter(toks)
            self._doc_tfs.append(tf)
            for term in tf:
                self._df[term] += 1

        self._n = len(self._doc_ids)
        self._avgdl = (
            sum(len(t) for t in self._doc_tokens) / self._n if self._n > 0 else 0.0
        )

    def _idf(self, term: str) -> float:
        df = self._df.get(term, 0)
        if self._n == 0 or df == 0:
            return 0.0
        return math.log(1.0 + (self._n - df + 0.5) / (df + 0.5))

    def search(self, query: str, *, top_k: int = 5) -> list[tuple[str, float, str]]:
        """Return ``[(doc_id, score, text), ...]`` sorted by descending BM25 score."""
        q_toks = tokenize(query)
        if not q_toks or self._n == 0:
            return []
        avgdl = self._avgdl if self._avgdl > 0.0 else 1.0
        scored: list[tuple[str, float, str]] = []
        for idx in range(self._n):
            tf_map = self._doc_tfs[idx]
            dl = len(self._doc_tokens[idx])
            score = 0.0
            for term in q_toks:
                tf = tf_map.get(term, 0)
                if tf == 0:
                    continue
                idf = self._idf(term)
                denom = tf + self.k1 * (1.0 - self.b + self.b * (dl / avgdl))
                score += idf * ((tf * (self.k1 + 1.0)) / denom)
            if score > 0.0:
                scored.append((self._doc_ids[idx], round(score, 6), self._doc_texts[idx]))
        scored.sort(key=lambda item: (-item[1], item[0]))
        return scored[: max(0, top_k)]


def build_evidence_corpus_docs(
    incident: IncidentRecord,
) -> list[tuple[str, str]]:
    """Build indexable text docs strictly from cutoff-visible evidence items."""
    docs: list[tuple[str, str]] = []
    for ev in incident.evidence:
        parts = [ev.summary, ev.kind, ev.source, ev.fact_type]
        if ev.data:
            for k in ("claimed_loss_usd_exact", "claimed_recovered_usd_exact", "basis", "note"):
                val = ev.data.get(k)
                if val is not None:
                    parts.append(f"{k}:{val}")
        docs.append((ev.evidence_id, " ".join(str(p) for p in parts if p)))
    return docs


def retrieve_top_evidence(
    incident: IncidentRecord,
    *,
    top_k: int = 8,
    extra_query_terms: Sequence[str] = (),
) -> tuple[list[tuple[EvidenceItem, float]], BM25Retriever]:
    """Retrieve cutoff-visible evidence ranked by BM25 relevance to the incident."""
    docs = build_evidence_corpus_docs(incident)
    retriever = BM25Retriever(docs)
    query_parts = [
        incident.title,
        incident.protocol,
        incident.chain,
        "exploit loss drain recovery vulnerability disclosure accounting attack",
        *[v.vector_id.replace("_", " ") for v in incident.attack_vectors],
        *extra_query_terms,
    ]
    ranked = retriever.search(" ".join(query_parts), top_k=top_k)
    ev_map = {ev.evidence_id: ev for ev in incident.evidence}
    results: list[tuple[EvidenceItem, float]] = []
    for ev_id, score, _ in ranked:
        if ev_id in ev_map:
            results.append((ev_map[ev_id], score))
    return results, retriever


class RetrievalOnlyInvestigator:
    """BM25 lexical-retrieval baseline (no temporal graph, no accounting override)."""

    name = INVESTIGATOR_NAME
    version = INVESTIGATOR_VERSION

    def __init__(self, *, top_k: int = 6) -> None:
        self.top_k = max(1, int(top_k))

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

        ranked, _ = retrieve_top_evidence(incident, top_k=self.top_k)

        candidate_claims: list[StructuredClaim] = []
        reported_amounts: list[str] = []
        prompt_chars = 0

        for idx, (ev, score) in enumerate(ranked, start=1):
            prompt_chars += len(ev.summary)
            # Extract dollar amount verbatim from retrieved evidence (no accounting override!)
            amt_str: str | None = None
            raw_amt = (ev.data or {}).get("claimed_loss_usd_exact") or (ev.data or {}).get("claimed_recovered_usd_exact")
            if raw_amt is not None and not isinstance(raw_amt, (bool, float)):
                amt_str = str(raw_amt)
            else:
                text_amts = extract_usd_amounts_from_text(ev.summary)
                if text_amts:
                    amt_str = f"{text_amts[0]:.2f}"
            if amt_str is not None:
                reported_amounts.append(amt_str)

            # Retrieval-only treats lexical hits naively as retrieved claims without
            # accounting override or contradiction reconciliation.
            norm_conf = min(0.95, max(0.3, round(score / (score + 1.0), 4)))
            claim_type = "verified_fact" if ev.fact_type in {"on_chain_fact", "static_observation"} else "inference"
            candidate_claims.append(
                StructuredClaim(
                    claim_id=f"ret-{idx:03d}",
                    claim_type=claim_type,
                    text=ev.summary,
                    evidence_refs=(ev.evidence_id,),
                    confidence=norm_conf,
                    provenance_class="retrieved_text",
                    amount_usd_exact=amt_str,
                )
            )

        # Intentionally disable financial authority override so ablation faithfully measures
        # retrieval-only risk of adopting unverified external figures.
        det_fin = extract_deterministic_financials(incident)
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
        inferences = [c for c in val_res.accepted_claims if c.claim_type != "verified_fact"]

        unknowns: list[StructuredClaim] = []
        if not ranked:
            unknowns.append(
                StructuredClaim(
                    claim_id="ret-unk-001",
                    claim_type="unknown",
                    text="No cutoff-visible evidence matched the lexical BM25 query.",
                    evidence_refs=(),
                    confidence=1.0,
                    provenance_class="abstention",
                )
            )
        if incident.coverage.has_gaps:
            unknowns.append(
                StructuredClaim(
                    claim_id="ret-unk-002",
                    claim_type="unknown",
                    text=f"Coverage is '{incident.coverage.status}' with {len(incident.coverage.gaps)} explicit gap(s).",
                    evidence_refs=tuple(sorted(visible_ids)[:1]),
                    confidence=1.0,
                    provenance_class="abstention",
                )
            )

        # Retrieval-only does not override financial summary with accounting reconciliation;
        # it reports what was retrieved verbatim alongside a transparency note.
        fin_summary = dict(det_fin)
        fin_summary["accounting_override_applied"] = False
        fin_summary["retrieved_mentioned_amounts_usd_exact"] = reported_amounts
        if reported_amounts and not det_fin.get("independent_reconciliation_complete", True):
            fin_summary["unverified_reported_estimate_usd_exact"] = reported_amounts[0]

        attributions = tuple(
            AttributionAssessment(
                entity=a.entity,
                status="unknown" if a.status != "confirmed" else "confirmed",
                evidence_refs=tuple(sorted(primary_ids)) if a.status == "confirmed" else (),
            )
            for a in incident.attributions
        )

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return build_investigation_result(
            investigator_name=self.name,
            investigator_version=self.version,
            incident_id=incident.incident_id,
            cutoff_ts=cutoff,
            verified_facts=verified,
            inferences=inferences,
            disputed_claims=(),
            unknowns=unknowns,
            attributions=attributions,
            financial_summary=fin_summary,
            contradictions=(),  # retrieval-only performs no contradiction resolution
            rejected_claims=val_res.rejected_claims,
            citation_validation_report=val_res.report,
            runtime_ms=elapsed_ms,
            estimated_tokens=estimate_tokens("x" * prompt_chars),
            usd_cost_exact="0.00",
            backend_info={
                "backend_mode": "bm25_lexical_retrieval",
                "local_model_available": False,
                "top_k": self.top_k,
                "retrieved_count": len(ranked),
                "accounting_override": False,
                "temporal_graph": False,
            },
        )
