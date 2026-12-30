"""Unit tests for BlockDawg v0.5 research ingestion and long-term semantic memory.

Run with:
    python3 -B -S -m unittest -v intelligence/test_research_memory.py
"""

from __future__ import annotations

import json
import math
import unittest

from intelligence.contracts import (
    AdjudicationRecord,
    SemanticMemoryEntry,
)
from intelligence.memory import (
    EmbeddingProvider,
    LongTermSemanticMemory,
    compute_memory_content_sha256,
)
from intelligence.research import (
    ResearchIngestor,
    extract_research_structure,
)
from observatory.evidence_envelope import verify_envelope_integrity


class _MockEmbeddingProvider:
    """Deterministic toy embedding provider mapping concepts to 3D unit vectors."""

    def __init__(self) -> None:
        self.calls: int = 0

    def embed(self, text: str) -> list[float]:
        self.calls += 1
        low = text.lower()
        v0 = 1.0 if any(k in low for k in ("liquidity", "slippage", "pool", "swap", "amm")) else 0.0
        v1 = 1.0 if any(k in low for k in ("callback", "reentrancy", "withdraw", "nested")) else 0.0
        v2 = 1.0 if any(k in low for k in ("bridge", "merkle", "proof", "cross-chain")) else 0.0
        return [v0, v1, v2]


class TestResearchIngestion(unittest.TestCase):
    def test_ingest_pins_evidence_envelope_and_deduplicates(self) -> None:
        ing = ResearchIngestor()
        text = (
            "Vault share inflation via first-depositor direct balance donation causes "
            "an exchange-rate jump and rounding dilution before subsequent deposits."
        )
        doc1, env1, dedup1 = ing.ingest_with_envelope(
            title="Vault Share Inflation Note",
            source_url="https://example.org/research/share-inflation",
            content_text=text,
            acquisition_time=2000,
            publication_time=1500,
        )
        self.assertFalse(dedup1)
        self.assertEqual(env1.source_type, "public_disclosure")
        self.assertEqual(env1.publication_time, 1500)
        self.assertEqual(env1.acquisition_time, 2000)
        self.assertEqual(doc1.envelope_id, env1.evidence_id)
        self.assertFalse(doc1.temporal_gate_blocked)
        self.assertTrue(verify_envelope_integrity(env1))
        self.assertTrue(ing.verify_integrity())

        # Exact-content duplicate (even with extra whitespace and mirror URL) deduplicates cleanly.
        doc2, env2, dedup2 = ing.ingest_with_envelope(
            title="Mirror Copy",
            source_url="https://mirror.example.org/share-inflation",
            content_text="  " + text.replace(" ", "  ") + "\n",
            acquisition_time=2500,
            publication_time=1600,
        )
        self.assertTrue(dedup2)
        self.assertEqual(doc2.doc_id, doc1.doc_id)
        self.assertEqual(env2.envelope_sha256, env1.envelope_sha256)

    def test_missing_publication_time_is_never_inferred_and_strictly_blocked(self) -> None:
        ing = ResearchIngestor()
        doc, env, _ = ing.ingest_with_envelope(
            title="Undated Advisory",
            source_url="https://example.org/undated",
            content_text="Flash loan spot price skew drains pool reserves.",
            acquisition_time=1000,
            event_time=900,
            publication_time=None,
        )
        self.assertIsNone(doc.publication_time)
        self.assertIsNone(env.publication_time)
        self.assertTrue(doc.temporal_gate_blocked)
        self.assertTrue(env.uncertainty.get("publication_time_unavailable"))
        self.assertTrue(env.uncertainty.get("temporal_gate_blocked"))
        self.assertEqual(ing.list_visible_as_of(999999999), [])
        self.assertEqual([d.doc_id for d in ing.list_blocked_documents()], [doc.doc_id])

        # Retrospective disclosure is also strictly blocked even if publication_time is set.
        retro_doc = ing.ingest(
            title="Retrospective Postmortem",
            source_url="https://example.org/retro",
            content_text="Postmortem describing bridge proof bypass.",
            acquisition_time=5000,
            publication_time=4000,
            is_retrospective=True,
        )
        self.assertTrue(retro_doc.temporal_gate_blocked)
        self.assertEqual(ing.list_visible_as_of(999999999), [])

    def test_revision_lineage_and_temporal_visibility(self) -> None:
        ing = ResearchIngestor()
        v1, env1, _ = ing.ingest_with_envelope(
            doc_id="adv-v1",
            title="Bridge Proof Advisory v1",
            source_url="https://example.org/advisory/bridge",
            content_text="Unverified cross-chain message proof allows unbacked mint.",
            acquisition_time=110,
            publication_time=100,
        )
        v2, env2, _ = ing.ingest_with_envelope(
            doc_id="adv-v2",
            title="Bridge Proof Advisory v2",
            source_url="https://example.org/advisory/bridge",
            content_text=(
                "Unverified cross-chain message proof and fake deposit proof allow "
                "unbacked mint exceeding locked source collateral."
            ),
            acquisition_time=210,
            publication_time=200,
        )
        self.assertEqual(env2.parent_revision, env1.envelope_sha256)
        self.assertEqual(ing.get_revision_lineage(v2.doc_id), ["adv-v1", "adv-v2"])
        self.assertEqual(len(env2.transformation_history), 2)

        # Before v1
        self.assertEqual(ing.list_visible_as_of(99), [])
        # Between v1 and v2: ONLY v1 is visible (zero future leakage)
        self.assertEqual([d.doc_id for d in ing.list_visible_as_of(150)], [v1.doc_id])
        # After v2: v2 supersedes v1 by default
        self.assertEqual([d.doc_id for d in ing.list_visible_as_of(250)], [v2.doc_id])
        # Explicit include_superseded=True shows both revisions
        self.assertEqual(
            [d.doc_id for d in ing.list_visible_as_of(250, include_superseded=True)],
            [v1.doc_id, v2.doc_id],
        )

    def test_deterministic_extractor_and_llm_verification(self) -> None:
        text = (
            "Analysis of INC-2023-042 and CVE-2023-9999: nested callback reentrancy "
            "performs an external call before state update on selector 0x2e1a7d4d, "
            "while flash borrow induces spot price skew and reserve depletion."
        )
        res = extract_research_structure(text)
        self.assertIn("nested_callback_state_mutation", res.extracted_mechanics)
        self.assertIn("atomic_flash_imbalance", res.extracted_mechanics)
        self.assertIn("spot_price_reference_skew", res.extracted_mechanics)
        self.assertIn("invariant:state_update_after_external_call", res.invariant_violations)
        self.assertIn("structural:selector_ref:0x2e1a7d4d", res.structural_observables)
        self.assertEqual(res.selector_refs, ("0x2e1a7d4d",))
        self.assertTrue(res.verification_passed)

        # Ensure incident IDs never leak into extracted mechanics or observables.
        all_out = " ".join([*res.extracted_mechanics, *res.testable_observables]).lower()
        self.assertNotIn("inc-2023-042", all_out)
        self.assertNotIn("cve-2023-9999", all_out)

        # Plug in an adversarial LLM interpreter proposing grounded, ungrounded, currency, incident ID, and attribution items.
        def mock_llm(_: str) -> dict[str, list[str]]:
            return {
                "extracted_mechanics": [
                    "callback state update ordering",             # grounded (2/3 >= 0.50) -> accepted
                    "INC-2023-042 exploit copy",                  # incident ID -> rejected
                    "lazarus group campaign",                     # attribution -> rejected
                    "attributed to unknown entity",               # attribution phrase -> rejected
                    "quantum lattice teleportation",              # ungrounded -> rejected
                    "has completely stolen $999M from every user",  # currency + ungrounded -> rejected
                ],
                "testable_observables": [
                    "temporal:nested_callback_reentrancy_update",  # grounded (4/5 >= 0.50) -> accepted
                    "temporal:callback_alpha_beta_gamma_delta",    # low overlap (1/5 < 0.50) -> rejected
                ],
            }

        res_llm = extract_research_structure(text, llm_interpreter=mock_llm)
        self.assertTrue(res_llm.used_llm_interpreter)
        self.assertFalse(res_llm.verification_passed)
        self.assertIn("callback state update ordering", res_llm.extracted_mechanics)
        self.assertIn("temporal:nested_callback_reentrancy_update", res_llm.temporal_observables)
        self.assertNotIn("temporal:callback_alpha_beta_gamma_delta", res_llm.temporal_observables)
        rejected_reasons = {r["reason"] for r in res_llm.rejected_llm_items}
        self.assertEqual(
            rejected_reasons,
            {
                "contains_incident_id",
                "contains_forbidden_attribution",
                "ungrounded_in_source_text",
                "ungrounded_currency_amount",
                "insufficient_source_grounding",
            },
        )

        # Exact audit probe (#29 MEDIUM #11)
        audit_res = extract_research_structure(
            "The vault has a single reserve mismatch.",
            llm_interpreter=lambda _: {
                "extracted_mechanics": ["has completely stolen $999M from every user"],
            },
        )
        self.assertFalse(audit_res.verification_passed)
        self.assertEqual(len(audit_res.rejected_llm_items), 1)
        self.assertEqual(audit_res.rejected_llm_items[0]["reason"], "ungrounded_currency_amount")

        # Non-currency stopword-padding probe also rejected!
        audit_res2 = extract_research_structure(
            "The vault has a single reserve mismatch.",
            llm_interpreter=lambda _: {
                "extracted_mechanics": ["has completely stolen from every user"],
            },
        )
        self.assertFalse(audit_res2.verification_passed)
        self.assertEqual(audit_res2.rejected_llm_items[0]["reason"], "ungrounded_in_source_text")

    def test_state_roundtrip_and_tamper_detection(self) -> None:
        ing = ResearchIngestor()
        ing.ingest(
            doc_id="doc-a",
            title="Governance Flash Vote",
            source_url="https://example.org/gov",
            content_text="Flash-funded vote creates a voting-power spike and timelock bypass.",
            acquisition_time=1000,
            publication_time=900,
        )
        ing.ingest(
            doc_id="doc-b",
            title="Undated Draft",
            source_url="https://example.org/draft",
            content_text="Delegatecall to mutable target enables allowance hijack.",
            acquisition_time=1100,
            publication_time=None,
        )

        raw = json.loads(json.dumps(ing.to_state_dict()))
        restored = ResearchIngestor.from_state_dict(raw)
        self.assertEqual(restored.snapshot_sha256(), ing.snapshot_sha256())
        self.assertEqual([d.doc_id for d in restored.list_visible_as_of(1200)], ["doc-a"])
        self.assertEqual([d.doc_id for d in restored.list_blocked_documents()], ["doc-b"])

        # Tamper with snapshot content -> rejected loudly
        tampered = json.loads(json.dumps(raw))
        tampered["documents"]["doc-a"]["title"] = "Tampered"
        with self.assertRaises(ValueError):
            ResearchIngestor.from_state_dict(tampered)

        # Bridge research document -> research-tier SemanticMemoryEntry
        entry = restored.to_memory_entry("doc-a")
        blocked_entry = restored.to_memory_entry("doc-b")
        self.assertEqual(entry.memory_kind, "research")
        self.assertEqual(entry.adjudication_status, "validated")
        self.assertEqual(blocked_entry.adjudication_status, "quarantined")
        self.assertFalse(blocked_entry.is_visible_at(999999))


class TestLongTermSemanticMemory(unittest.TestCase):
    def test_hybrid_bm25_char_ngram_rrf_and_selector_matching(self) -> None:
        mem = LongTermSemanticMemory(rrf_k=60, decay_rate=0.0)
        e_sel = SemanticMemoryEntry(
            memory_id="ep-sel",
            memory_kind="episodic",
            text="Unlimited token approval via selector 0x095ea7b3 followed by rapid sweep.",
            keywords=("approval_delegate_drain",),
            source_envelope_ids=("env-1",),
            observation_time=100,
            last_accessed_ts=100,
            provenance="verified_observation",
        )
        e_typo = SemanticMemoryEntry(
            memory_id="ep-reent",
            memory_kind="episodic",
            text="Nested reentrancy callback loops mutate withdraw balance after external call.",
            keywords=("nested_callback_state_mutation",),
            source_envelope_ids=("env-2",),
            observation_time=110,
            last_accessed_ts=110,
            provenance="verified_observation",
        )
        e_bridge = SemanticMemoryEntry(
            memory_id="ep-bridge",
            memory_kind="episodic",
            text="Cross-chain bridge mint exceeds locked source collateral via unverified proof.",
            keywords=("cross_chain_proof_bypass",),
            source_envelope_ids=("env-3",),
            observation_time=120,
            last_accessed_ts=120,
            provenance="verified_observation",
        )
        for e in (e_sel, e_typo, e_bridge):
            mem.add_entry(e)

        # Exact hex selector lookup hits ep-sel first via both BM25 & TF-IDF
        hits = mem.query("0x095ea7b3", as_of_ts=200, top_k=3)
        self.assertEqual(hits[0].entry.memory_id, "ep-sel")
        self.assertIn("bm25", hits[0].component_scores)
        self.assertIn("tfidf_cosine", hits[0].component_scores)
        self.assertAlmostEqual(hits[0].rrf_score, 1.0 / 61 + 1.0 / 61, places=6)

        # Misspelled/morphological query ("reentrant callbak") still matches ep-reent via char n-grams!
        hits_ngram = mem.query("reentrant callbak", as_of_ts=200, top_k=3)
        self.assertTrue(hits_ngram)
        self.assertEqual(hits_ngram[0].entry.memory_id, "ep-reent")
        self.assertIn("tfidf_cosine", hits_ngram[0].component_scores)

    def test_optional_dense_embedding_provider_fusion(self) -> None:
        provider = _MockEmbeddingProvider()
        self.assertIsInstance(provider, EmbeddingProvider)
        mem = LongTermSemanticMemory(embedding_provider=provider, rrf_k=60, decay_rate=0.0)

        e_amm = SemanticMemoryEntry(
            memory_id="ep-amm",
            memory_kind="episodic",
            text="Sudden pool slippage spike observed during multi-hop AMM swap.",
            observation_time=100,
            last_accessed_ts=100,
            provenance="verified_observation",
        )
        e_bridge = SemanticMemoryEntry(
            memory_id="ep-bridge",
            memory_kind="episodic",
            text="Bridge merkle proof verification skipped before mint.",
            observation_time=100,
            last_accessed_ts=100,
            provenance="verified_observation",
        )
        mem.add_entry(e_amm)
        mem.add_entry(e_bridge)

        # Query uses "liquidity" (zero lexical overlap with "slippage/swap/pool/amm" in BM25/TF-IDF,
        # matched purely by dense EmbeddingProvider!).
        hits = mem.query("liquidity", as_of_ts=200, top_k=2)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].entry.memory_id, "ep-amm")
        self.assertIn("dense_cosine", hits[0].component_scores)
        self.assertAlmostEqual(hits[0].component_scores["dense_cosine"], 1.0, places=6)

        # Second identical query hits the embedding cache for the document vector (only query embedded).
        calls_before = provider.calls
        mem.query("liquidity", as_of_ts=200, top_k=2)
        self.assertEqual(provider.calls - calls_before, 1)

    def test_quarantine_isolation_and_promotion_requires_approved_adjudication(self) -> None:
        mem = LongTermSemanticMemory()
        hyp = SemanticMemoryEntry(
            memory_id="hyp-1",
            memory_kind="conceptual",
            text="Flash borrow oracle skew invariant violation pattern.",
            observable_features={"pattern": "oracle_skew"},
            source_envelope_ids=("env-obs-1",),
            observation_time=100,
            last_accessed_ts=100,
            provenance="ai_hypothesis",
        )
        stored = mem.add_entry(hyp)
        self.assertEqual(stored.adjudication_status, "quarantined")
        self.assertEqual(mem.counts()["quarantined"], 1)
        self.assertEqual(mem.counts()["conceptual"], 0)

        # Default retrieval NEVER leaks quarantined AI hypotheses!
        self.assertEqual(mem.query("oracle skew", as_of_ts=200), [])
        # Explicit include_quarantined=True exposes it for reviewer triage.
        q_hits = mem.query("oracle skew", as_of_ts=200, include_quarantined=True)
        self.assertEqual([h.entry.memory_id for h in q_hits], ["hyp-1"])

        # Deferred and rejected adjudications MUST NOT promote.
        adj_deferred = AdjudicationRecord(
            adjudication_id="adj-def",
            verdict_id="ver-1",
            observation_id="obs-1",
            decision="deferred",
            reviewer_id="alice",
            rationale="Insufficient on-chain confirmation.",
            created_ts=150,
        )
        with self.assertRaises(ValueError):
            mem.promote_to_validated("hyp-1", adj_deferred)

        adj_rejected = AdjudicationRecord(
            adjudication_id="adj-rej",
            verdict_id="ver-1",
            observation_id="obs-1",
            decision="rejected",
            reviewer_id="alice",
            rationale="Benign arbitrage.",
            created_ts=160,
        )
        with self.assertRaises(ValueError):
            mem.promote_to_validated("hyp-1", adj_rejected)

        # Approved adjudication promotes cleanly with stamped lineage.
        adj_ok = AdjudicationRecord(
            adjudication_id="adj-ok-1",
            verdict_id="ver-1",
            observation_id="obs-1",
            decision="approved",
            reviewer_id="alice",
            rationale="Verified spot skew & conservation shortfall on-chain.",
            verified_evidence_refs=("env-trace-99",),
            created_ts=180,
        )
        promoted = mem.promote_to_validated("hyp-1", adj_ok)
        self.assertEqual(promoted.adjudication_status, "validated")
        self.assertEqual(promoted.adjudication_id, "adj-ok-1")
        self.assertEqual(promoted.provenance, "adjudicated_hypothesis")
        self.assertEqual(promoted.source_envelope_ids, ("env-obs-1", "env-trace-99"))
        self.assertEqual(promoted.content_sha256, compute_memory_content_sha256(promoted))
        self.assertEqual(mem.counts()["quarantined"], 0)
        self.assertEqual(mem.counts()["conceptual"], 1)
        lineage = mem.get_promotion_lineage("hyp-1")
        self.assertIsNotNone(lineage)
        assert lineage is not None
        self.assertEqual(lineage["adjudication_id"], "adj-ok-1")
        self.assertNotEqual(lineage["previous_content_sha256"], lineage["new_content_sha256"])

        # Now returned by default query!
        hits = mem.query("oracle skew", as_of_ts=200)
        self.assertEqual([h.entry.memory_id for h in hits], ["hyp-1"])

        # Reject path moves quarantined hypothesis out of quarantine permanently.
        hyp2 = SemanticMemoryEntry(
            memory_id="hyp-2",
            memory_kind="episodic",
            text="False positive normal rebalance.",
            observation_time=100,
            last_accessed_ts=100,
            provenance="ai_hypothesis",
        )
        mem.add_entry(hyp2)
        mem.reject_entry(
            "hyp-2",
            AdjudicationRecord(
                adjudication_id="adj-rej-2",
                verdict_id="ver-2",
                observation_id="obs-2",
                decision="rejected",
                reviewer_id="bob",
                rationale="Routine rebalance.",
                created_ts=190,
            ),
        )
        self.assertEqual(mem.query("rebalance", as_of_ts=250, include_quarantined=True), [])
        self.assertEqual(mem.counts()["rejected"], 1)

    def test_strict_temporal_gating_and_idf_zero_future_leakage(self) -> None:
        mem = LongTermSemanticMemory(decay_rate=0.0)
        past = SemanticMemoryEntry(
            memory_id="ep-past",
            memory_kind="episodic",
            text="Flash loan spot price imbalance drains pool.",
            observation_time=100,
            last_accessed_ts=100,
            provenance="verified_observation",
        )
        future_ep = SemanticMemoryEntry(
            memory_id="ep-future",
            memory_kind="episodic",
            text="Flash loan spot price imbalance drains lending market.",
            observation_time=500,
            last_accessed_ts=500,
            provenance="verified_observation",
        )
        res_undated = SemanticMemoryEntry(
            memory_id="res-undated",
            memory_kind="research",
            text="Flash loan spot price research note without publication time.",
            publication_time=None,
            observation_time=50,
            last_accessed_ts=50,
            provenance="published_research",
        )
        res_future = SemanticMemoryEntry(
            memory_id="res-future",
            memory_kind="research",
            text="Flash loan spot price future advisory.",
            publication_time=400,
            observation_time=100,
            last_accessed_ts=100,
            provenance="published_research",
        )

        mem.add_entry(past)
        score_before = mem.query("flash loan spot price", as_of_ts=200, top_k=5)[0].component_scores

        # Add future & undated entries; past query MUST be byte-for-byte identical (no IDF leak!).
        mem.add_entry(future_ep)
        mem.add_entry(res_undated)
        mem.add_entry(res_future)
        hits_t200 = mem.query("flash loan spot price", as_of_ts=200, top_k=5)
        self.assertEqual([h.entry.memory_id for h in hits_t200], ["ep-past"])
        self.assertEqual(hits_t200[0].component_scores, score_before)

        # At t=450, res-future becomes visible while ep-future and res-undated remain hidden.
        hits_t450 = mem.query("flash loan spot price", as_of_ts=450, top_k=5)
        self.assertEqual({h.entry.memory_id for h in hits_t450}, {"ep-past", "res-future"})

        # Tier filtering works strictly.
        res_only = mem.query("flash loan spot price", as_of_ts=600, kinds=["research"])
        self.assertEqual([h.entry.memory_id for h in res_only], ["res-future"])

    def test_decay_reinforcement_and_readonly_default_query(self) -> None:
        mem = LongTermSemanticMemory(decay_rate=0.01, reinforce_alpha=0.25)
        old_e = SemanticMemoryEntry(
            memory_id="ep-old",
            memory_kind="episodic",
            text="Oracle deviation imbalance alert.",
            observation_time=0,
            last_accessed_ts=0,
            provenance="verified_observation",
        )
        new_e = SemanticMemoryEntry(
            memory_id="ep-new",
            memory_kind="episodic",
            text="Oracle deviation imbalance alert.",
            observation_time=100,
            last_accessed_ts=100,
            provenance="verified_observation",
        )
        mem.add_entry(old_e)
        mem.add_entry(new_e)

        hits = mem.query("oracle deviation", as_of_ts=100, top_k=2)
        self.assertEqual(hits[0].entry.memory_id, "ep-new")
        self.assertAlmostEqual(hits[0].decay_factor, 1.0, places=6)
        self.assertAlmostEqual(hits[1].decay_factor, math.exp(-1.0), places=6)
        # Default query is pure/read-only (zero mutation of access_count/last_accessed_ts).
        self.assertEqual(mem.get_entry("ep-new").access_count, 0)  # type: ignore[union-attr]

        # Explicit access reinforcement boosts ep-old.
        for _ in range(5):
            mem.record_access("ep-old", accessed_ts=100)
        hits_after = mem.query("oracle deviation", as_of_ts=100, top_k=2)
        self.assertEqual(hits_after[0].entry.memory_id, "ep-old")
        self.assertGreater(hits_after[0].reinforcement_factor, hits_after[1].reinforcement_factor)

    def test_consolidation_lineage_and_temporal_safety(self) -> None:
        mem = LongTermSemanticMemory(decay_rate=0.0)
        ep1 = SemanticMemoryEntry(
            memory_id="ep-1",
            memory_kind="episodic",
            text="Nested callback reentrancy triggers repeated withdraw before balance state update.",
            keywords=("reentrancy",),
            source_envelope_ids=("env-ep-1",),
            observation_time=100,
            last_accessed_ts=100,
            adjudication_id="adj-1",
            provenance="adjudicated_hypothesis",
        )
        ep2 = SemanticMemoryEntry(
            memory_id="ep-2",
            memory_kind="episodic",
            text="Nested callback reentrancy triggers repeated withdraw before balance state update.",
            keywords=("callback",),
            source_envelope_ids=("env-ep-2",),
            observation_time=200,
            last_accessed_ts=200,
            adjudication_id="adj-2",
            provenance="adjudicated_hypothesis",
        )
        ep_distinct = SemanticMemoryEntry(
            memory_id="ep-distinct",
            memory_kind="episodic",
            text="Bridge validator quorum compromise mints unbacked wrapped tokens.",
            keywords=("bridge",),
            source_envelope_ids=("env-ep-3",),
            observation_time=150,
            last_accessed_ts=150,
            provenance="verified_observation",
        )
        ep_future = SemanticMemoryEntry(
            memory_id="ep-future",
            memory_kind="episodic",
            text="Nested callback reentrancy triggers repeated withdraw before balance state update.",
            keywords=("future",),
            source_envelope_ids=("env-ep-future",),
            observation_time=500,
            last_accessed_ts=500,
            provenance="verified_observation",
        )
        hyp_q = SemanticMemoryEntry(
            memory_id="hyp-q",
            memory_kind="episodic",
            text="Nested callback reentrancy triggers repeated withdraw before balance state update.",
            source_envelope_ids=("env-q",),
            observation_time=120,
            last_accessed_ts=120,
            provenance="ai_hypothesis",
        )
        adj1 = AdjudicationRecord(
            adjudication_id="adj-1",
            verdict_id="ver-ep-1",
            observation_id="obs-ep-1",
            decision="approved",
            reviewer_id="alice",
            rationale="Confirmed reentrancy trace.",
            created_ts=105,
        )
        adj2 = AdjudicationRecord(
            adjudication_id="adj-2",
            verdict_id="ver-ep-2",
            observation_id="obs-ep-2",
            decision="approved",
            reviewer_id="alice",
            rationale="Confirmed reentrancy trace.",
            created_ts=205,
        )
        mem.add_entry(ep1, adjudication=adj1)
        mem.add_entry(ep2, adjudication=adj2)
        for e in (ep_distinct, ep_future, hyp_q):
            mem.add_entry(e)

        created = mem.consolidate(as_of_ts=250, similarity_threshold=0.88)
        self.assertEqual(len(created), 1)
        concept = created[0]
        self.assertEqual(concept.memory_kind, "conceptual")
        self.assertEqual(concept.adjudication_status, "validated")
        self.assertEqual(concept.source_envelope_ids, ("env-ep-1", "env-ep-2"))
        self.assertEqual(concept.keywords, ("callback", "reentrancy"))
        self.assertEqual(concept.observation_time, 200)
        self.assertEqual(concept.observable_features["source_adjudication_ids"], ["adj-1", "adj-2"])
        self.assertIsNotNone(concept.adjudication_id)

        # Source episodes marked superseded; distinct, future, and quarantined untouched!
        self.assertEqual(mem.get_entry("ep-1").superseded_by, concept.memory_id)  # type: ignore[union-attr]
        self.assertEqual(mem.get_entry("ep-2").superseded_by, concept.memory_id)  # type: ignore[union-attr]
        self.assertIsNone(mem.get_entry("ep-distinct").superseded_by)  # type: ignore[union-attr]
        self.assertIsNone(mem.get_entry("ep-future").superseded_by)  # type: ignore[union-attr]
        self.assertEqual(mem.get_entry("hyp-q").adjudication_status, "quarantined")  # type: ignore[union-attr]

        # At t=250, default query returns the consolidated conceptual entry first (NOT superseded ep-1/ep-2).
        hits_250 = mem.query("nested callback reentrancy withdraw", as_of_ts=250, top_k=5)
        ids_250 = [h.entry.memory_id for h in hits_250]
        self.assertEqual(ids_250[0], concept.memory_id)
        self.assertNotIn("ep-1", ids_250)
        self.assertNotIn("ep-2", ids_250)
        self.assertNotIn("ep-future", ids_250)
        self.assertNotIn("hyp-q", ids_250)

        # Temporal safety: at t=150 (before concept's observation_time=200), ep-1 MUST still be visible!
        hits_150 = mem.query("nested callback reentrancy withdraw", as_of_ts=150, top_k=5)
        ids_150 = [h.entry.memory_id for h in hits_150]
        self.assertEqual(ids_150[0], "ep-1")
        self.assertNotIn(concept.memory_id, ids_150)
        self.assertNotIn("ep-2", ids_150)
        self.assertNotIn("ep-future", ids_150)

        # Idempotent re-run at t=250 creates nothing new.
        self.assertEqual(mem.consolidate(as_of_ts=250, similarity_threshold=0.88), [])

    def test_state_roundtrip_and_integrity_rejection(self) -> None:
        mem = LongTermSemanticMemory(rrf_k=60, decay_rate=1e-6)
        ep = SemanticMemoryEntry(
            memory_id="ep-rt",
            memory_kind="episodic",
            text="Share inflation donation attack skews vault exchange rate.",
            source_envelope_ids=("env-rt-1",),
            observation_time=1000,
            last_accessed_ts=1000,
            provenance="confirmed_incident",
        )
        mem.add_entry(ep)

        raw = json.loads(json.dumps(mem.to_state_dict()))
        restored = LongTermSemanticMemory.from_state_dict(raw)
        self.assertEqual(restored.snapshot_sha256(), mem.snapshot_sha256())
        hits = restored.query("share inflation vault", as_of_ts=1500)
        self.assertEqual([h.entry.memory_id for h in hits], ["ep-rt"])

        # Tampered entry rejected by add_entry
        tampered_entry = SemanticMemoryEntry(
            memory_id="ep-bad",
            memory_kind="episodic",
            text="Tampered text.",
            observation_time=100,
            last_accessed_ts=100,
            content_sha256="0" * 64,
        )
        with self.assertRaises(ValueError):
            mem.add_entry(tampered_entry)

        # Tampered state snapshot rejected by from_state_dict
        bad_snap = json.loads(json.dumps(raw))
        bad_snap["validated"]["episodic"]["ep-rt"]["text"] = "Altered"
        with self.assertRaises(ValueError):
            LongTermSemanticMemory.from_state_dict(bad_snap)

    def test_retrospective_research_blocked_even_after_promotion_attempt(self) -> None:
        ing = ResearchIngestor()
        retro = ing.ingest(
            doc_id="retro-1",
            title="Retrospective Reentrancy Writeup",
            source_url="https://example.org/retro-reent",
            content_text="Nested callback reentrancy drains contract balance.",
            acquisition_time=500,
            publication_time=100,
            is_retrospective=True,
        )
        self.assertTrue(retro.temporal_gate_blocked)

        mem = LongTermSemanticMemory()
        entry = ing.to_memory_entry("retro-1")
        self.assertEqual(entry.adjudication_status, "quarantined")
        self.assertTrue(entry.observable_features.get("temporal_gate_blocked"))
        mem.add_entry(entry)

        # Must NEVER be returned by query() even when include_quarantined=True
        self.assertEqual(mem.query("reentrancy", as_of_ts=500, include_quarantined=False), [])
        self.assertEqual(mem.query("reentrancy", as_of_ts=500, include_quarantined=True), [])

        # Promotion of a temporal_gate_blocked entry MUST raise ValueError
        adj = AdjudicationRecord(
            adjudication_id="adj-retro",
            verdict_id="ver-retro",
            observation_id="obs-retro",
            decision="approved",
            reviewer_id="alice",
            rationale="Attempted promotion of retrospective doc.",
            created_ts=500,
        )
        with self.assertRaises(ValueError):
            mem.promote_to_validated(entry.memory_id, adj)

        self.assertEqual(mem.query("reentrancy", as_of_ts=500, include_quarantined=False), [])
        self.assertEqual(mem.counts()["validated"] if "validated" in mem.counts() else mem.counts()["research"], 0)

    def test_mandatory_snapshot_sha256_in_research_and_memory(self) -> None:
        ing = ResearchIngestor()
        ing.ingest(
            doc_id="retro-2",
            title="Retro Note",
            source_url="https://example.org/r2",
            content_text="Flash loan spot price skew.",
            acquisition_time=500,
            publication_time=100,
            is_retrospective=True,
        )
        r_raw = json.loads(json.dumps(ing.to_state_dict()))
        for bad_val in (None, "", "abc123"):
            bad = json.loads(json.dumps(r_raw))
            if bad_val is None:
                bad.pop("snapshot_sha256", None)
            else:
                bad["snapshot_sha256"] = bad_val
            with self.assertRaises(ValueError):
                ResearchIngestor.from_state_dict(bad)

        # Even if someone strips snapshot_sha256 AND flips temporal_gate_blocked to False -> rejected!
        unblocked = json.loads(json.dumps(r_raw))
        unblocked.pop("snapshot_sha256", None)
        unblocked["documents"]["retro-2"]["temporal_gate_blocked"] = False
        with self.assertRaises(ValueError):
            ResearchIngestor.from_state_dict(unblocked)

        mem = LongTermSemanticMemory()
        hyp = SemanticMemoryEntry(
            memory_id="hyp-snap",
            memory_kind="conceptual",
            text="AI hypothesis quarantined.",
            observation_time=100,
            last_accessed_ts=100,
            provenance="ai_hypothesis",
        )
        mem.add_entry(hyp)
        m_raw = json.loads(json.dumps(mem.to_state_dict()))
        for bad_val in (None, "", "deadbeef"):
            bad = json.loads(json.dumps(m_raw))
            if bad_val is None:
                bad.pop("snapshot_sha256", None)
            else:
                bad["snapshot_sha256"] = bad_val
            with self.assertRaises(ValueError):
                LongTermSemanticMemory.from_state_dict(bad)

        # Re-hash attempt moving a temporal_gate_blocked entry into validated tier -> rejected!
        from intelligence.contracts import sha256_canonical
        bad_validated = json.loads(json.dumps(m_raw))
        q_entry = bad_validated["quarantine"].pop("hyp-snap")
        q_entry["adjudication_status"] = "validated"
        q_entry["adjudication_id"] = "adj-forged"
        bad_validated["validated"]["conceptual"]["hyp-snap"] = q_entry
        body = {k: v for k, v in bad_validated.items() if k != "snapshot_sha256"}
        bad_validated["snapshot_sha256"] = sha256_canonical(body)
        with self.assertRaises(ValueError):
            LongTermSemanticMemory.from_state_dict(bad_validated)

    def test_fabricated_adjudication_id_rejected_in_add_entry(self) -> None:
        mem = LongTermSemanticMemory()
        forged = SemanticMemoryEntry(
            memory_id="hyp-forged",
            memory_kind="conceptual",
            text="Fabricated adjudication ID bypass probe.",
            observation_time=100,
            last_accessed_ts=100,
            provenance="ai_hypothesis",
            adjudication_id="adj-never-recorded",
            adjudication_status="validated",
        )
        with self.assertRaises(ValueError):
            mem.add_entry(forged)
        self.assertEqual(mem.query("fabricated adjudication", as_of_ts=200), [])

        # Passing a non-approved AdjudicationRecord MUST also fail.
        adj_def = AdjudicationRecord(
            adjudication_id="adj-never-recorded",
            verdict_id="ver-f",
            observation_id="obs-f",
            decision="deferred",
            reviewer_id="alice",
            rationale="Still pending.",
            created_ts=110,
        )
        with self.assertRaises(ValueError):
            mem.add_entry(forged, adjudication=adj_def)

        # Passing a mismatched adjudication_id MUST fail.
        adj_wrong = AdjudicationRecord(
            adjudication_id="adj-other",
            verdict_id="ver-f",
            observation_id="obs-f",
            decision="approved",
            reviewer_id="alice",
            rationale="Wrong ID.",
            created_ts=110,
        )
        with self.assertRaises(ValueError):
            mem.add_entry(forged, adjudication=adj_wrong)

        # Passing a matching approved AdjudicationRecord succeeds and registers lineage!
        adj_ok = AdjudicationRecord(
            adjudication_id="adj-verified-99",
            verdict_id="ver-f",
            observation_id="obs-f",
            decision="approved",
            reviewer_id="alice",
            rationale="Verified on-chain.",
            created_ts=120,
        )
        valid_ai = SemanticMemoryEntry(
            memory_id="hyp-ok-99",
            memory_kind="conceptual",
            text="Verified AI hypothesis with real adjudication.",
            observation_time=100,
            last_accessed_ts=100,
            provenance="adjudicated_hypothesis",
            adjudication_id="adj-verified-99",
            adjudication_status="validated",
        )
        stored = mem.add_entry(valid_ai, adjudication=adj_ok)
        self.assertEqual(stored.adjudication_status, "validated")
        self.assertEqual([h.entry.memory_id for h in mem.query("verified AI hypothesis", as_of_ts=200)], ["hyp-ok-99"])


if __name__ == "__main__":
    unittest.main()
