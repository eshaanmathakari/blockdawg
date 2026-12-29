"""Comprehensive unit tests for BlockDawg Phase 5 investigators & ablations."""

from __future__ import annotations

import json
import sys
import types
import unittest
from typing import Any, Mapping

from corpus.loader import get_incident
from investigators import (
    BaseInvestigator,
    BM25Retriever,
    CombinedGraphAccountingInvestigator,
    ContradictionResolution,
    DeterministicInvestigator,
    LocalHTTPAdapter,
    LocalLLMInvestigator,
    MLXLocalAdapter,
    OfflineExtractiveFallbackAdapter,
    RetrievalOnlyInvestigator,
    StructuredClaim,
    TemporalGraphInvestigator,
    build_default_investigators,
    run_ablation,
    resolve_contradictions,
    validate_and_filter_claims,
)
from investigators.cli import main as cli_main
from observatory.corpus import build_seed_corpus
from observatory.incident_model import (
    EvidenceItem,
    append_revision,
    canonical_json,
    iso_utc_from_ts,
    sha256_hex,
)


def _make_ev(
    evidence_id: str,
    kind: str,
    fact_type: str,
    source: str,
    observed_at_ts: int,
    summary: str,
    data: dict[str, Any] | None = None,
) -> EvidenceItem:
    body = {
        "evidence_id": evidence_id,
        "kind": kind,
        "fact_type": fact_type,
        "source": source,
        "observed_at": iso_utc_from_ts(observed_at_ts),
        "summary": summary,
        "data": dict(data or {}),
    }
    body["sha256"] = sha256_hex(canonical_json(body))
    return EvidenceItem.from_dict(body)


class _HallucinatingMockLLMAdapter:
    """Mock LLM adapter deliberately emitting hallucinations to test guardrails."""

    backend_name = "mock_hallucinating_llm"
    backend_mode = "mock_local_llm"

    def __init__(self, primary_ev_id: str, future_ev_id: str) -> None:
        self._primary_ev_id = primary_ev_id
        self._future_ev_id = future_ev_id

    def is_available(self) -> tuple[bool, str]:
        return True, "mock_available"

    def generate_structured(self, prompt_context: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "claims": [
                # Valid primary fact
                {
                    "claim_id": "mock-valid-1",
                    "claim_type": "verified_fact",
                    "text": "On-chain transaction drained pool reserves.",
                    "evidence_refs": [self._primary_ev_id],
                    "confidence": 0.99,
                    "provenance_class": "on_chain_fact",
                },
                # Hallucinated financial figure ($999,999,999.00)
                {
                    "claim_id": "mock-fake-usd-1",
                    "claim_type": "inference",
                    "text": "Protocol suffered a catastrophic $999,999,999.00 loss.",
                    "evidence_refs": [self._primary_ev_id],
                    "confidence": 0.95,
                    "provenance_class": "local_llm",
                    "amount_usd_exact": "999999999.00",
                },
                # Non-existent citation ID
                {
                    "claim_id": "mock-ghost-cite",
                    "claim_type": "inference",
                    "text": "Hidden backdoor triggered upgrade.",
                    "evidence_refs": ["ghost-evidence-does-not-exist"],
                    "confidence": 0.8,
                    "provenance_class": "local_llm",
                },
                # Future evidence ID (after cutoff_ts)
                {
                    "claim_id": "mock-future-cite",
                    "claim_type": "inference",
                    "text": "Future recovery event already happened.",
                    "evidence_refs": [self._future_ev_id],
                    "confidence": 0.8,
                    "provenance_class": "local_llm",
                },
                # Unsupported criminal attribution / wallet ownership claim
                {
                    "claim_id": "mock-bad-attr",
                    "claim_type": "inference",
                    "text": "Lazarus Group owns 0xdeadbeef1234567890 and carried out the attack.",
                    "evidence_refs": [self._primary_ev_id],
                    "confidence": 0.9,
                    "provenance_class": "local_llm",
                },
                # Empty citation list
                {
                    "claim_id": "mock-empty-cite",
                    "claim_type": "inference",
                    "text": "Exploiter used private mempool.",
                    "evidence_refs": [],
                    "confidence": 0.5,
                    "provenance_class": "local_llm",
                },
            ],
            "unknowns": [],
            "attributions": [
                {
                    "entity": "Lazarus Group",
                    "status": "confirmed",
                    "evidence_refs": [self._primary_ev_id],
                }
            ],
        }


class TestInvestigatorsEndToEnd(unittest.TestCase):
    def setUp(self) -> None:
        self.seed = build_seed_corpus()
        self.seed_map = {r.incident_id: r for r in self.seed}

    def test_all_five_investigators_run_cleanly_offline_and_pin_sha256(self) -> None:
        inc = self.seed_map["hist-euler-2023"]
        cutoff = inc.revisions[-1].timestamp_ts
        investigators = [
            DeterministicInvestigator(),
            RetrievalOnlyInvestigator(),
            LocalLLMInvestigator(),
            TemporalGraphInvestigator(),
            CombinedGraphAccountingInvestigator(),
        ]
        for inv in investigators:
            self.assertIsInstance(inv, BaseInvestigator)
            r1 = inv.investigate(inc, cutoff_ts=cutoff, corpus_incidents=self.seed)
            r2 = inv.investigate(inc, cutoff_ts=cutoff, corpus_incidents=self.seed)
            self.assertEqual(r1.investigator_name, inv.name)
            self.assertEqual(r1.incident_id, inc.incident_id)
            self.assertEqual(r1.cutoff_ts, cutoff)
            self.assertEqual(r1.usd_cost_exact, "0.00")
            self.assertEqual(len(r1.result_sha256), 64)
            # Reproducibility pin (excludes volatile runtime_ms)
            self.assertEqual(r1.result_sha256, r2.result_sha256)
            # Serializes cleanly to JSON
            parsed = json.loads(r1.to_json())
            self.assertEqual(parsed["result_sha256"], r1.result_sha256)

    def test_corpus_historical_dict_honors_pending_reconciliation(self) -> None:
        raw_euler = get_incident("hist-euler-2023")
        self.assertIsNotNone(raw_euler)
        assert raw_euler is not None
        inv = CombinedGraphAccountingInvestigator()
        res = inv.investigate(raw_euler)
        self.assertFalse(res.financial_summary["independent_reconciliation_complete"])
        self.assertEqual(res.financial_summary["confirmed_loss_usd_exact"], "0.00")
        self.assertTrue(res.unknowns, "Pending corpus record must trigger explicit abstention")

    def test_bm25_retriever_ranks_relevant_evidence(self) -> None:
        docs = [
            ("ev-1", "flash loan governance vote emergencyCommit drained treasury"),
            ("ev-2", "whitehat returned funds via recovery wallet"),
            ("ev-3", "compiler storage slot collision reentrancy lock"),
        ]
        bm = BM25Retriever(docs)
        hits = bm.search("flash loan governance", top_k=2)
        self.assertTrue(hits)
        self.assertEqual(hits[0][0], "ev-1")


class TestGuardrailsAndValidator(unittest.TestCase):
    def setUp(self) -> None:
        self.seed = build_seed_corpus()
        self.bean = {r.incident_id: r for r in self.seed}["hist-beanstalk-2022"]

    def test_mocked_hallucinating_llm_is_deterministically_blocked(self) -> None:
        early_cutoff = self.bean.revisions[0].timestamp_ts
        future_ev_id = "bean-ev-future-999"
        future_ev = _make_ev(
            future_ev_id,
            "recovery_event",
            "on_chain_fact",
            "chain:ethereum:future",
            early_cutoff + 86400 * 10,
            "Future recovery event.",
        )
        inc_with_future = append_revision(
            self.bean,
            actor="test",
            reason="Add future evidence beyond cutoff",
            timestamp=iso_utc_from_ts(early_cutoff + 86400 * 10),
            new_evidence=(future_ev,),
            recompute_defenses=False,
        )
        primary_ev_id = self.bean.evidence[0].evidence_id
        mock_adapter = _HallucinatingMockLLMAdapter(primary_ev_id, future_ev_id)

        inv = LocalLLMInvestigator(adapter=mock_adapter)
        res = inv.investigate(inc_with_future, cutoff_ts=early_cutoff)

        # Only the valid primary fact survives!
        self.assertEqual([c.claim_id for c in res.verified_facts], ["mock-valid-1"])
        self.assertEqual(res.inferences, ())

        # Every single hallucination is recorded in rejected_claims with exact reasons
        rej_by_id = {r["claim_id"]: r["reason"] for r in res.rejected_claims}
        self.assertEqual(rej_by_id["mock-fake-usd-1"], "llm_financial_non_authority_mismatch")
        self.assertEqual(rej_by_id["mock-ghost-cite"], "hallucinated_or_future_citation")
        self.assertEqual(rej_by_id["mock-future-cite"], "hallucinated_or_future_citation")
        self.assertEqual(rej_by_id["mock-bad-attr"], "unsupported_wallet_or_criminal_attribution")
        self.assertEqual(rej_by_id["mock-empty-cite"], "missing_evidence_citations")
        self.assertEqual(rej_by_id["attr:Lazarus Group"], "unsupported_wallet_or_criminal_attribution")

        # Confirmed attribution for Lazarus Group must be rejected on Beanstalk (unknown attribution)
        lazarus_attrs = [a for a in res.attributions if a.entity == "Lazarus Group"]
        self.assertEqual(len(lazarus_attrs), 1)
        self.assertEqual(lazarus_attrs[0].status, "rejected")
        self.assertEqual(
            lazarus_attrs[0].rejected_reason, "unsupported_wallet_or_criminal_attribution"
        )

    def test_combined_without_accounting_guard_allows_unverified_amount_demonstrating_ablation(self) -> None:
        early_cutoff = self.bean.revisions[0].timestamp_ts
        mock_adapter = _HallucinatingMockLLMAdapter(self.bean.evidence[0].evidence_id, "future-x")

        guarded = CombinedGraphAccountingInvestigator(adapter=mock_adapter, use_accounting_guard=True)
        unguarded = CombinedGraphAccountingInvestigator(adapter=mock_adapter, use_accounting_guard=False)

        r_guarded = guarded.investigate(self.bean, cutoff_ts=early_cutoff)
        r_unguarded = unguarded.investigate(self.bean, cutoff_ts=early_cutoff)

        guarded_rej_ids = {r["claim_id"] for r in r_guarded.rejected_claims}
        unguarded_rej_ids = {r["claim_id"] for r in r_unguarded.rejected_claims}
        self.assertIn("mock-fake-usd-1", guarded_rej_ids)
        self.assertNotIn("mock-fake-usd-1", unguarded_rej_ids)

    def test_validator_rejects_unreconciled_llm_dollar_claim(self) -> None:
        claims = [
            StructuredClaim(
                claim_id="c1",
                claim_type="inference",
                text="Loss is confirmed at $123,456.78.",
                evidence_refs=("ev-1",),
                confidence=0.9,
                provenance_class="llm_output",
                amount_usd_exact="123456.78",
            )
        ]
        res = validate_and_filter_claims(
            claims,
            {"ev-1"},
            {
                "confirmed_loss_usd_exact": "0.00",
                "recovered_usd_exact": "0.00",
                "net_loss_usd_exact": "0.00",
                "independent_reconciliation_complete": False,
            },
        )
        self.assertEqual(res.accepted_claims, ())
        self.assertEqual(res.rejected_claims[0]["reason"], "llm_financial_non_authority_unreconciled")

    def test_validator_accepts_matching_deterministic_amount(self) -> None:
        claims = [
            StructuredClaim(
                claim_id="c-match",
                claim_type="inference",
                text="Confirmed loss equals $182,000,000.00.",
                evidence_refs=("ev-1",),
                confidence=0.95,
                provenance_class="local_llm",
                amount_usd_exact="182000000.00",
            )
        ]
        res = validate_and_filter_claims(
            claims,
            {"ev-1"},
            {
                "confirmed_loss_usd_exact": "182000000.00",
                "recovered_usd_exact": "0.00",
                "net_loss_usd_exact": "182000000.00",
                "independent_reconciliation_complete": True,
            },
        )
        self.assertEqual(len(res.accepted_claims), 1)
        self.assertEqual(res.rejected_claims, ())

    def test_validator_fails_closed_for_unknown_provenance_class(self) -> None:
        for bad_prov in ("llm_generated", "mlx_output", "ollama", "custom_agent"):
            claims = [
                StructuredClaim(
                    claim_id=f"c-{bad_prov}",
                    claim_type="financial",
                    text="The attacker stole $999,999,999.00",
                    evidence_refs=("ev-1",),
                    confidence=0.95,
                    provenance_class=bad_prov,
                    amount_usd_exact="999999999.00",
                )
            ]
            res = validate_and_filter_claims(
                claims,
                {"ev-1"},
                {
                    "confirmed_loss_usd_exact": "100000.00",
                    "recovered_usd_exact": "0.00",
                    "net_loss_usd_exact": "100000.00",
                    "independent_reconciliation_complete": True,
                },
            )
            self.assertEqual(res.accepted_claims, (), f"{bad_prov} must fail closed")
            self.assertEqual(res.rejected_claims[0]["reason"], "llm_financial_non_authority_mismatch")


class TestLocalAdapters(unittest.TestCase):
    def test_mlx_adapter_graceful_unavailable_on_linux_or_missing_pkg(self) -> None:
        adapter = MLXLocalAdapter()
        avail, reason = adapter.is_available()
        if sys.platform != "darwin":
            self.assertFalse(avail)
            self.assertEqual(reason, "mlx_lm_not_installed_or_non_apple_silicon")

    def test_mlx_adapter_works_with_injected_fake_module(self) -> None:
        fake_mlx = types.SimpleNamespace(
            load=lambda model_id: (f"model:{model_id}", "tok"),
            generate=lambda model, tok, prompt, max_tokens=512, verbose=False: json.dumps(
                {
                    "claims": [
                        {
                            "claim_id": "mlx-1",
                            "claim_type": "verified_fact",
                            "text": "MLX local model cited primary evidence.",
                            "evidence_refs": ["bean-ev-001"],
                            "confidence": 0.9,
                            "provenance_class": "on_chain_fact",
                        }
                    ],
                    "unknowns": [],
                    "attributions": [],
                }
            ),
        )
        adapter = MLXLocalAdapter(model_id="fake/mlx-3b", mlx_module=fake_mlx)
        avail, reason = adapter.is_available()
        self.assertTrue(avail)
        self.assertEqual(reason, "injected_mlx_lm_module")

        bean = {r.incident_id: r for r in build_seed_corpus()}["hist-beanstalk-2022"]
        res = LocalLLMInvestigator(adapter=adapter).investigate(bean)
        self.assertEqual(res.backend_info["backend_name"], "mlx_lm")
        self.assertEqual(res.backend_info["backend_mode"], "local_mlx_llm")
        self.assertTrue(res.backend_info["local_model_available"])
        self.assertEqual([c.claim_id for c in res.verified_facts], ["mlx-1"])

    def test_local_http_adapter_blocks_non_loopback_hosts(self) -> None:
        adapter = LocalHTTPAdapter(base_url="https://api.openai.com")
        avail, reason = adapter.is_available()
        self.assertFalse(avail)
        self.assertIn("non_loopback_host_blocked", reason)

    def test_offline_fallback_honestly_declares_non_neural_mode(self) -> None:
        fb = OfflineExtractiveFallbackAdapter()
        self.assertEqual(fb.backend_mode, "offline_extractive_fallback")
        bean = {r.incident_id: r for r in build_seed_corpus()}["hist-beanstalk-2022"]
        res = LocalLLMInvestigator(adapter=fb).investigate(bean)
        self.assertEqual(res.backend_info["backend_mode"], "offline_extractive_fallback")
        self.assertFalse(res.backend_info["local_model_available"])
        self.assertFalse(res.backend_info["paid_api_used"])
        self.assertIn("honesty_notice", res.backend_info)


class TestContradictionResolution(unittest.TestCase):
    def setUp(self) -> None:
        self.seed_map = {r.incident_id: r for r in build_seed_corpus()}

    def test_category_1_conflicting_financial_claims_reconciled_exact_decimal(self) -> None:
        bean = self.seed_map["hist-beanstalk-2022"]  # confirmed 182,000,000.00
        ts = bean.revisions[-1].timestamp_ts + 60
        claim = _make_ev(
            "c-loss",
            "external_claim",
            "external_claim",
            "https://example.invalid/rumor",
            ts,
            "Report claims $250,000,000.25 loss.",
            {"claimed_loss_usd_exact": "250000000.25"},
        )
        inc = append_revision(bean, actor="test", reason="add claim", timestamp=iso_utc_from_ts(ts), new_evidence=(claim,), recompute_defenses=False)
        res = resolve_contradictions(inc)
        matches = [r for r in res if r.category == "conflicting_financial_claims"]
        self.assertTrue(matches)
        self.assertEqual(matches[0].status, "resolved")
        self.assertEqual(matches[0].winning_basis, "deterministic_onchain_accounting")
        self.assertEqual(matches[0].delta_usd_exact, "68000000.25")

    def test_category_1_conflicting_financial_claims_unresolved_when_reconciliation_pending(self) -> None:
        raw_euler = get_incident("hist-euler-2023")
        assert raw_euler is not None
        from investigators.base import normalize_incident
        inc, _, raw = normalize_incident(raw_euler)
        res = resolve_contradictions(inc, raw_corpus_record=raw)
        matches = [r for r in res if r.category == "conflicting_financial_claims"]
        self.assertTrue(matches)
        self.assertEqual(matches[0].status, "unresolved")
        self.assertEqual(matches[0].winning_basis, "pending_independent_onchain_reconciliation")

    def test_category_2_valuation_timestamp_mismatch(self) -> None:
        nomad = self.seed_map["hist-nomad-2022"]  # confirmed 190,000,000.00
        later_ts = nomad.first_observed_ts + 14 * 86400
        c_later = _make_ev(
            "c-val-later",
            "external_claim",
            "external_claim",
            "https://example.invalid/later-val",
            later_ts,
            "Later-date spot valuation shows $150,000,000.00.",
            {
                "claimed_loss_usd_exact": "150000000.00",
                "valuation_time": iso_utc_from_ts(later_ts),
                "valuation_basis": "later_date_valuation",
            },
        )
        inc = append_revision(nomad, actor="test", reason="add later val", timestamp=iso_utc_from_ts(later_ts), new_evidence=(c_later,), recompute_defenses=False)
        res = resolve_contradictions(inc)
        matches = [r for r in res if r.category == "valuation_timestamp_mismatch"]
        self.assertTrue(matches)
        self.assertEqual(matches[0].status, "resolved")
        self.assertEqual(matches[0].delta_usd_exact, "-40000000.00")
        self.assertIn("later_date_valuation", matches[0].winning_basis)

    def test_category_3_gross_vs_net_loss(self) -> None:
        mango = self.seed_map["hist-mango-2022"]  # gross 114M, recovered 67M, net 47M
        ts = mango.revisions[-1].timestamp_ts + 60
        c_net = _make_ev(
            "c-net",
            "external_claim",
            "external_claim",
            "https://example.invalid/net",
            ts,
            "Report quotes $47,000,000.00 net loss.",
            {"claimed_loss_usd_exact": "47000000.00", "loss_basis": "net_loss"},
        )
        inc = append_revision(mango, actor="test", reason="add net report", timestamp=iso_utc_from_ts(ts), new_evidence=(c_net,), recompute_defenses=False)
        res = resolve_contradictions(inc)
        matches = [r for r in res if r.category == "gross_vs_net_loss"]
        self.assertTrue(matches)
        self.assertEqual(matches[0].status, "resolved")
        self.assertEqual(matches[0].winning_basis, "exact_decimal_gross_minus_recovery")
        self.assertEqual(matches[0].delta_usd_exact, "67000000.00")

    def test_category_4_recovery_discrepancy(self) -> None:
        curve = self.seed_map["hist-curve-vyper-2023"]  # verified 45M recovered
        ts = curve.revisions[-1].timestamp_ts + 60
        c_pledged = _make_ev(
            "c-pledged",
            "external_claim",
            "external_claim",
            "https://example.invalid/pledged",
            ts,
            "Attacker pledged $58,000,000.50 recovery return.",
            {"claimed_recovered_usd_exact": "58000000.50", "pledged": True},
        )
        inc = append_revision(curve, actor="test", reason="add pledged recovery", timestamp=iso_utc_from_ts(ts), new_evidence=(c_pledged,), recompute_defenses=False)
        res = resolve_contradictions(inc)
        matches = [r for r in res if r.category == "recovery_discrepancy"]
        self.assertTrue(matches)
        self.assertEqual(matches[0].status, "unresolved")
        self.assertEqual(matches[0].winning_basis, "unverified_or_pledged_recovery_claim")
        self.assertEqual(matches[0].delta_usd_exact, "13000000.50")


class TestAblationRunner(unittest.TestCase):
    def test_ablation_runner_reproducible_zero_leakage_and_honest_findings(self) -> None:
        r1 = run_ablation(include_tier_25=True)
        r2 = run_ablation(include_tier_25=True)
        self.assertEqual(r1["report_sha256"], r2["report_sha256"])
        self.assertEqual(len(r1["summaries"]), 8)

        names = {s["investigator"] for s in r1["summaries"]}
        self.assertEqual(
            names,
            {
                "deterministic",
                "retrieval_only",
                "local_llm",
                "temporal_graph",
                "combined",
                "combined_no_graph",
                "combined_no_retrieval",
                "combined_no_accounting_guard",
            },
        )
        for s in r1["summaries"]:
            self.assertEqual(s["metrics"]["temporal_leakage_rate"], 0.0)
            self.assertEqual(s["metrics"]["unsupported_attribution_rate"], 0.0)
            self.assertFalse(s["paid_api_used"])

        combined = next(s for s in r1["summaries"] if s["investigator"] == "combined")
        self.assertEqual(combined["metrics"]["contradiction_resolution_rate"], 1.0)
        self.assertEqual(combined["metrics"]["citation_support_rate"], 1.0)
        self.assertTrue(r1["negative_or_neutral_findings"])

    def test_cli_list_runs(self) -> None:
        rc = cli_main(["list"])
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
