"""Unit tests for GraphIntelligence, DeterministicIntelligence, and DisagreementEngine.

Runs under strict stdlib-only mode:
    python3 -B -S -m unittest -v intelligence/test_graph_disagreement.py
"""

from __future__ import annotations

from fractions import Fraction
import hashlib
import unittest

from intelligence.contracts import (
    IntelligenceSubsystem,
    SignalObservation,
    SubsystemVerdict,
    VerificationReport,
)
from intelligence.deterministic import DeterministicIntelligence
from intelligence.disagreement import DisagreementEngine
from intelligence.graph_intel import GraphIntelligence
from observatory.knowledge_graph import GraphEdge, GraphNode, TemporalKnowledgeGraph


def _normal_graph_obs(obs_id: str, subject: str, ts: int) -> SignalObservation:
    """Simple repeating benign 2-path: user -> router -> pool."""
    return SignalObservation(
        observation_id=obs_id,
        subject_id=subject,
        chain_id=1,
        event_time=ts,
        observation_time=ts + 20,
        envelope_ids=(f"env-{obs_id}",),
        graph_edges=(
            {
                "source": f"wallet:u_{obs_id}",
                "target": subject,
                "edge_type": "call",
                "src_type": "wallet",
                "dst_type": "router",
                "timestamp": ts,
                "weight": 1.0,
            },
            {
                "source": subject,
                "target": "pool:main",
                "edge_type": "swap",
                "src_type": "router",
                "dst_type": "pool",
                "timestamp": ts + 10,
                "weight": 1.0,
            },
            {
                "source": "pool:main",
                "target": f"wallet:u_{obs_id}",
                "edge_type": "settle",
                "src_type": "pool",
                "dst_type": "wallet",
                "timestamp": ts + 20,
                "weight": 1.0,
            },
        ),
        blind_sanitized=True,
    )


def _novel_motif_obs(obs_id: str, subject: str, ts: int) -> SignalObservation:
    """Previously unseen multi-hop motif: relay -> bridge -> vault -> hub."""
    edges = (
        {
            "source": "relay:r1",
            "target": "bridge:b1",
            "edge_type": "attest",
            "src_type": "relay",
            "dst_type": "bridge",
            "timestamp": ts,
            "weight": 50.0,
        },
        {
            "source": "bridge:b1",
            "target": subject,
            "edge_type": "mint_wrap",
            "src_type": "bridge",
            "dst_type": "vault",
            "timestamp": ts + 1,
            "weight": 50.0,
        },
        {
            "source": subject,
            "target": "hub:h1",
            "edge_type": "route_out",
            "src_type": "vault",
            "dst_type": "hub",
            "timestamp": ts + 2,
            "weight": 50.0,
        },
        {
            "source": subject,
            "target": "hub:h2",
            "edge_type": "route_out",
            "src_type": "vault",
            "dst_type": "hub",
            "timestamp": ts + 3,
            "weight": 50.0,
        },
    )
    return SignalObservation(
        observation_id=obs_id,
        subject_id=subject,
        chain_id=1,
        event_time=ts,
        observation_time=ts + 3,
        envelope_ids=(f"env-{obs_id}",),
        graph_edges=edges,
        blind_sanitized=True,
    )


class TestGraphIntelligence(unittest.TestCase):
    def test_protocol_and_empty_abstention(self) -> None:
        gi = GraphIntelligence()
        self.assertIsInstance(gi, IntelligenceSubsystem)
        empty = SignalObservation(
            observation_id="obs-empty",
            subject_id="proto_a",
            chain_id=1,
            event_time=100,
            observation_time=100,
            blind_sanitized=True,
        )
        v = gi.assess(empty, as_of_ts=100)
        self.assertEqual(v.modality, "graph")
        self.assertEqual(v.label, "abstain")
        self.assertGreaterEqual(v.epistemic_uncertainty, 0.8)

    def test_temporal_edge_cutoff_and_kg_snapshot(self) -> None:
        gi = GraphIntelligence()
        for i in range(12):
            gi.update_normal(_normal_graph_obs(f"n-{i}", "router:1", 1000 + i * 100))

        # Observation contains one past benign edge and future novel edges > as_of_ts
        obs_mixed = SignalObservation(
            observation_id="obs-mix",
            subject_id="router:1",
            chain_id=1,
            event_time=3000,
            observation_time=3000,
            graph_edges=(
                {
                    "source": "wallet:u_ok",
                    "target": "router:1",
                    "edge_type": "call",
                    "src_type": "wallet",
                    "dst_type": "router",
                    "timestamp": 3000,
                },
                {
                    "source": "router:1",
                    "target": "hub:future",
                    "edge_type": "route_out",
                    "src_type": "router",
                    "dst_type": "hub",
                    "timestamp": 9000,  # strictly future!
                },
            ),
            blind_sanitized=True,
        )
        v = gi.assess(obs_mixed, as_of_ts=3500)
        self.assertEqual(v.metrics["visible_edge_count"], 1)

        # TemporalKnowledgeGraph integration respects snapshot_as_of
        kg = TemporalKnowledgeGraph()
        kg.add_node(GraphNode("proto:x", "protocol", "X", 1000, "test"))
        kg.add_node(GraphNode("addr:past", "address", "P", 1000, "test"))
        kg.add_node(GraphNode("addr:future", "address", "F", 5000, "test"))
        kg.add_edge(GraphEdge("e1", "addr:past", "proto:x", "TRANSFERRED_TO", 1000, 1000, 0.9, "test", "r1"))
        kg.add_edge(GraphEdge("e2", "proto:x", "addr:future", "TRANSFERRED_TO", 5000, 5000, 0.9, "test", "r2"))
        kg_obs = SignalObservation(
            observation_id="obs-kg",
            subject_id="proto:x",
            chain_id=1,
            event_time=2000,
            observation_time=2000,
            blind_sanitized=True,
        )
        v_past = gi.assess(kg_obs, as_of_ts=2000, knowledge_graph=kg)
        v_future = gi.assess(kg_obs, as_of_ts=6000, knowledge_graph=kg)
        self.assertEqual(v_past.metrics["visible_edge_count"], 1)
        self.assertEqual(v_future.metrics["visible_edge_count"], 2)

    def test_novel_motif_surprise_and_burstiness_and_drift(self) -> None:
        gi = GraphIntelligence()
        for i in range(25):
            gi.update_normal(_normal_graph_obs(f"norm-{i}", "router:1", 1000 + i * 200))

        v_norm = gi.assess(_normal_graph_obs("eval-norm", "router:1", 10_000), as_of_ts=10_100)
        v_novel = gi.assess(_novel_motif_obs("eval-novel", "vault:9", 10_000), as_of_ts=10_100)

        self.assertGreater(v_novel.metrics["motif_surprise_raw"], v_norm.metrics["motif_surprise_raw"])
        self.assertGreater(v_novel.risk_score, v_norm.risk_score)
        self.assertIn("novel_topology_motif", v_novel.hypothesis_tags)

        # Sudden high-volume edge burst inside 10s window
        burst_edges = tuple(
            {
                "source": f"wallet:b{k}",
                "target": "router:1",
                "edge_type": "call",
                "src_type": "wallet",
                "dst_type": "router",
                "timestamp": 12_000 + (k % 5),
                "weight": 10.0,
            }
            for k in range(30)
        )
        obs_burst = SignalObservation(
            observation_id="obs-burst",
            subject_id="router:1",
            chain_id=1,
            event_time=12_000,
            observation_time=12_005,
            graph_edges=burst_edges,
            blind_sanitized=True,
        )
        v_burst = gi.assess(obs_burst, as_of_ts=12_010)
        self.assertLess(v_burst.metrics["edge_rate_burst_pvalue"], 0.01)
        self.assertGreater(v_burst.metrics["edge_rate_burst_score"], 0.5)
        self.assertGreater(v_burst.metrics["degree_z_score"], 2.0)
        self.assertIn("edge_rate_burst", v_burst.hypothesis_tags)

    def test_validated_proximity_respects_cutoff_and_round_trip(self) -> None:
        gi = GraphIntelligence()
        for i in range(10):
            gi.update_normal(_normal_graph_obs(f"n-{i}", "router:1", 1000 + i * 100))

        bad_obs = _novel_motif_obs("bad-1", "vault:bad", 5000)
        gi.update_validated_graph(bad_obs, is_anomalous=True, as_of_ts=5000)

        neighbor_obs = SignalObservation(
            observation_id="nbr-1",
            subject_id="acct:near",
            chain_id=1,
            event_time=4900,
            observation_time=4900,
            graph_edges=(
                {
                    "source": "acct:near",
                    "target": "vault:bad",
                    "edge_type": "send",
                    "src_type": "acct",
                    "dst_type": "vault",
                    "timestamp": 4900,
                },
            ),
            blind_sanitized=True,
        )
        # Before validation timestamp (5000), proximity must NOT leak!
        v_before = gi.assess(neighbor_obs, as_of_ts=4950)
        self.assertEqual(v_before.metrics["anomalous_proximity_score"], 0.0)
        # After validation timestamp (5000), 1-hop proximity must trigger!
        v_after = gi.assess(neighbor_obs, as_of_ts=5200)
        self.assertEqual(v_after.metrics["nearest_anomalous_hop"], 1)
        self.assertGreater(v_after.metrics["anomalous_proximity_score"], 0.0)

        # Lossless serialization round-trip with identical SHA-256
        state = gi.to_state_dict()
        gi2 = GraphIntelligence.from_state_dict(state)
        self.assertEqual(gi2.to_state_dict()["state_sha256"], state["state_sha256"])
        v_rt = gi2.assess(neighbor_obs, as_of_ts=5200)
        self.assertEqual(v_rt.to_dict(), v_after.to_dict())


class TestDeterministicIntelligence(unittest.TestCase):
    def setUp(self) -> None:
        self.det = DeterministicIntelligence(max_share_ratio_jump=Fraction(1, 5))

    def test_protocol_and_abstain_without_primary_evidence(self) -> None:
        self.assertIsInstance(self.det, IntelligenceSubsystem)
        obs = SignalObservation(
            observation_id="obs-empty",
            subject_id="proto_1",
            chain_id=1,
            event_time=100,
            observation_time=100,
            blind_sanitized=True,
        )
        v = self.det.assess(obs, as_of_ts=100)
        self.assertEqual(v.label, "abstain")
        self.assertFalse(v.backend_provenance["is_neural_llm"])
        self.assertFalse(v.backend_provenance["paid_api_used"])

    def test_balance_and_flow_and_repayment_invariants(self) -> None:
        # Clean atomic repayment & conservation
        ok_obs = SignalObservation(
            observation_id="obs-ok",
            subject_id="proto_1",
            chain_id=1,
            event_time=100,
            observation_time=100,
            envelope_ids=("env-1",),
            exact_amounts={
                "expected_balance": "1000.00",
                "observed_balance": "900.00",
                "net_delta": "100.00",
                "inflow_total": "500",
                "outflow_total": "450",
                "fee_total": "10",
                "remaining_balance": "40",
                "borrowed": "1000000000000000000",
                "repaid": "1000900000000000000",
                "pre_assets": "1000",
                "pre_shares": "1000",
                "post_assets": "1050",
                "post_shares": "1000",
            },
            blind_sanitized=True,
        )
        v_ok, checks_ok, claims_ok, contras_ok = self.det.evaluate(ok_obs, as_of_ts=200)
        self.assertEqual(v_ok.label, "normal")
        self.assertEqual(v_ok.metrics["invariants_failed"], 0)
        self.assertEqual(contras_ok, ())
        self.assertEqual(claims_ok, ())
        self.assertTrue(checks_ok["atomic_repayment"]["passed"])
        self.assertTrue(checks_ok["share_ratio_invariant"]["passed"])

        # Repayment shortfall + share-ratio jump
        bad_obs = SignalObservation(
            observation_id="obs-bad",
            subject_id="proto_1",
            chain_id=1,
            event_time=100,
            observation_time=100,
            envelope_ids=("env-2",),
            exact_amounts={
                "borrowed": "1000",
                "repaid": "200",
                "pre_assets": "1000",
                "pre_shares": "1000",
                "post_assets": "5000",
                "post_shares": "1000",
            },
            blind_sanitized=True,
        )
        v_bad, checks_bad, claims_bad, _ = self.det.evaluate(bad_obs, as_of_ts=200)
        self.assertEqual(v_bad.label, "critical")
        self.assertFalse(checks_bad["atomic_repayment"]["passed"])
        self.assertEqual(checks_bad["atomic_repayment"]["deficit_exact"], "800")
        self.assertFalse(checks_bad["share_ratio_invariant"]["passed"])
        self.assertEqual(len(claims_bad), 1)
        self.assertEqual(claims_bad[0].financial_fields["repayment_deficit_exact"], "800")

    def test_contradictions_causality_and_evidence_hash(self) -> None:
        # Conflicting exact amounts
        c_obs = SignalObservation(
            observation_id="obs-contra",
            subject_id="proto_2",
            chain_id=1,
            event_time=100,
            observation_time=100,
            envelope_ids=("env-3",),
            exact_amounts={
                "reported_loss_usd_exact": "10000000.00",
                "confirmed_loss_usd_exact": "4000000.00",
            },
            blind_sanitized=True,
        )
        v_c, _, _, contras = self.det.evaluate(c_obs, as_of_ts=200)
        self.assertEqual(v_c.label, "contradicted")
        self.assertEqual(len(contras), 1)
        self.assertEqual(contras[0]["delta_exact"], "6000000.00")

        # Non-monotonic + future sequence timestamps
        t_obs = SignalObservation(
            observation_id="obs-time",
            subject_id="proto_2",
            chain_id=1,
            event_time=100,
            observation_time=100,
            envelope_ids=("env-4",),
            sequence_tokens=("a", "b", "c"),
            sequence_timestamps=(100, 90, 500),
            blind_sanitized=True,
        )
        v_t, checks_t, _, _ = self.det.evaluate(t_obs, as_of_ts=200)
        self.assertEqual(v_t.label, "contradicted")
        self.assertFalse(checks_t["temporal_causality"]["passed"])
        self.assertEqual(checks_t["temporal_causality"]["non_monotonic_transitions"], 1)
        self.assertEqual(checks_t["temporal_causality"]["future_sequence_timestamps"], 1)

        # Embedded SHA-256 integrity failure vs valid
        good_body = "verified factual payload"
        good_hash = hashlib.sha256(good_body.encode("utf-8")).hexdigest()
        bad_hash = "0" * 64
        h_obs = SignalObservation(
            observation_id="obs-hash",
            subject_id="proto_3",
            chain_id=1,
            event_time=100,
            observation_time=100,
            envelope_ids=("env-5",),
            raw_evidence_texts=(f"sha256:{good_hash}:{good_body}", f"sha256:{bad_hash}:tampered"),
            blind_sanitized=True,
        )
        v_h, checks_h, _, _ = self.det.evaluate(h_obs, as_of_ts=200)
        self.assertEqual(v_h.label, "critical")
        self.assertFalse(checks_h["evidence_integrity"]["passed"])
        self.assertEqual(checks_h["evidence_integrity"]["hashes_failed"], 1)

    def test_gross_recovered_net_mismatch_and_float_rejection(self) -> None:
        obs = SignalObservation(
            observation_id="obs-grn",
            subject_id="proto_4",
            chain_id=1,
            event_time=100,
            observation_time=100,
            envelope_ids=("env-6",),
            exact_amounts={
                "gross_loss_usd_exact": "100.00",
                "recovered_usd_exact": "40.00",
                "net_loss_usd_exact": "50.00",
            },
            blind_sanitized=True,
        )
        v, checks, _, contras = self.det.evaluate(obs, as_of_ts=200)
        self.assertEqual(v.label, "critical")
        self.assertFalse(checks["gross_recovered_net"]["passed"])
        self.assertEqual(contras[0]["category"], "gross_vs_net_loss")

        # Defensive check if dataclass bypassed
        object.__setattr__(obs, "exact_amounts", {"borrowed": 100.5})
        with self.assertRaises(ValueError):
            self.det.assess(obs, as_of_ts=200)


def _sv(
    modality: str,
    risk: float,
    label: str,
    *,
    conf: float = 0.85,
    ep: float = 0.15,
    refs: tuple[str, ...] = ("env-1",),
) -> SubsystemVerdict:
    return SubsystemVerdict(
        modality=modality,
        risk_score=risk,
        confidence=conf,
        epistemic_uncertainty=ep,
        aleatoric_uncertainty=0.1,
        label=label,
        evidence_refs=refs,
    )


class TestDisagreementEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.eng = DisagreementEngine()

    def test_all_five_escalation_routes(self) -> None:
        # 1. consensus_normal
        r_norm = self.eng.analyze({
            "statistical": _sv("statistical", 0.1, "normal"),
            "graph": _sv("graph", 0.12, "normal"),
            "temporal": _sv("temporal", 0.08, "normal"),
            "llm": _sv("llm", 0.15, "normal"),
            "deterministic": _sv("deterministic", 0.05, "normal"),
        })
        self.assertEqual(r_norm.escalation_route, "consensus_normal")
        self.assertEqual(r_norm.hard_veto_conflicts, ())
        risk, lbl, _ = self.eng.synthesize_overall({
            "statistical": _sv("statistical", 0.1, "normal"),
            "deterministic": _sv("deterministic", 0.05, "normal"),
        }, r_norm)
        self.assertEqual(lbl, "normal")
        self.assertLess(risk, 0.2)

        # 2. benign_regime_shift
        r_shift = self.eng.analyze({
            "statistical": _sv("statistical", 0.22, "benign_regime_shift"),
            "graph": _sv("graph", 0.18, "normal"),
            "temporal": _sv("temporal", 0.20, "normal"),
            "deterministic": _sv("deterministic", 0.05, "normal"),
        })
        self.assertEqual(r_shift.escalation_route, "benign_regime_shift")
        _, lbl_shift, _ = self.eng.synthesize_overall({
            "statistical": _sv("statistical", 0.22, "benign_regime_shift"),
            "deterministic": _sv("deterministic", 0.05, "normal"),
        }, r_shift)
        self.assertEqual(lbl_shift, "benign_regime_shift")

        # 3. verified_alert_candidate
        r_alert = self.eng.analyze({
            "statistical": _sv("statistical", 0.85, "critical"),
            "graph": _sv("graph", 0.78, "anomalous"),
            "temporal": _sv("temporal", 0.82, "critical"),
            "llm": _sv("llm", 0.75, "anomalous"),
            "deterministic": _sv("deterministic", 0.90, "critical"),
        })
        self.assertEqual(r_alert.escalation_route, "verified_alert_candidate")
        risk_a, lbl_a, _ = self.eng.synthesize_overall({
            "statistical": _sv("statistical", 0.85, "critical"),
            "deterministic": _sv("deterministic", 0.90, "critical"),
        }, r_alert)
        self.assertEqual(lbl_a, "critical")
        self.assertGreaterEqual(risk_a, 0.8)

        # 4. abstain_request_evidence
        r_abs = self.eng.analyze({
            "statistical": _sv("statistical", 0.0, "abstain", conf=0.1, ep=0.9),
            "graph": _sv("graph", 0.0, "abstain", conf=0.1, ep=0.9),
            "temporal": _sv("temporal", 0.0, "abstain", conf=0.1, ep=0.9),
            "deterministic": _sv("deterministic", 0.05, "normal", conf=0.4, ep=0.6),
        })
        self.assertEqual(r_abs.escalation_route, "abstain_request_evidence")

        # 5. escalate_deep_investigation_and_human_review (strong disagreement NEVER averaged away)
        verdicts_div = {
            "statistical": _sv("statistical", 0.90, "critical"),
            "graph": _sv("graph", 0.10, "normal"),
            "temporal": _sv("temporal", 0.10, "normal"),
            "llm": _sv("llm", 0.15, "normal"),
            "deterministic": _sv("deterministic", 0.95, "critical"),
        }
        r_esc = self.eng.analyze(verdicts_div)
        self.assertEqual(r_esc.escalation_route, "escalate_deep_investigation_and_human_review")
        self.assertGreaterEqual(r_esc.conflict_score, 0.30)
        self.assertGreaterEqual(r_esc.modality_jsd, 0.25)
        self.assertIn("deterministic_vs_llm_conflict", r_esc.hard_veto_conflicts)
        self.assertIn("deterministic_invariant_violation_overridden", r_esc.hard_veto_conflicts)
        self.assertIn("isolated_statistical_anomaly_vs_normal_graph_temporal", r_esc.hard_veto_conflicts)
        self.assertTrue(len(r_esc.pairwise_dissents) >= 3)

        # Overall preserves critical deterministic violation instead of washing out to normal
        ov_risk, ov_label, _ = self.eng.synthesize_overall(verdicts_div, r_esc)
        self.assertEqual(ov_label, "critical")
        self.assertGreaterEqual(ov_risk, 0.95)

    def test_novel_graph_motif_veto_and_contradicted_veto_and_failed_verification(self) -> None:
        v_graph = {
            "graph": _sv("graph", 0.78, "anomalous", conf=0.85, ep=0.15),
            "statistical": _sv("statistical", 0.15, "normal", conf=0.85, ep=0.15),
        }
        r_g = self.eng.analyze(v_graph)
        self.assertIn("novel_graph_motif_vs_normal_statistical", r_g.hard_veto_conflicts)
        self.assertEqual(r_g.escalation_route, "escalate_deep_investigation_and_human_review")

        v_c = {
            "deterministic": _sv("deterministic", 0.65, "contradicted"),
            "statistical": _sv("statistical", 0.20, "normal"),
        }
        r_c = self.eng.analyze(v_c)
        self.assertIn("contradicted_evidence_present", r_c.hard_veto_conflicts)
        _, lbl_c, _ = self.eng.synthesize_overall(v_c, r_c)
        self.assertEqual(lbl_c, "contradicted")

        # Failed VerificationReport floors overall risk >= 0.70
        v_ok = {"statistical": _sv("statistical", 0.10, "normal")}
        r_ok = self.eng.analyze(v_ok)
        bad_ver = VerificationReport(passed=False, rejected_claims=({"claim_id": "c-1", "reason": "cycle"},))
        ov_r, _, _ = self.eng.synthesize_overall(v_ok, r_ok, bad_ver)
        self.assertGreaterEqual(ov_r, 0.70)


class TestAdversarialRegressionsSliceB(unittest.TestCase):
    def test_disagreement_never_silences_deterministic_critical_or_failed_verification(self) -> None:
        eng = DisagreementEngine()
        verdicts = {
            "deterministic": _sv("deterministic", 0.95, "critical", conf=0.98, ep=0.02),
            "statistical": _sv("statistical", 0.0, "abstain", conf=0.1, ep=0.9),
            "graph": _sv("graph", 0.0, "abstain", conf=0.1, ep=0.9),
            "temporal": _sv("temporal", 0.0, "abstain", conf=0.1, ep=0.9),
            "llm": _sv("llm", 0.0, "abstain", conf=0.1, ep=0.9),
        }
        rep = eng.analyze(verdicts)
        self.assertNotEqual(rep.escalation_route, "abstain_request_evidence")
        ov_risk, ov_lbl, _ = eng.synthesize_overall(verdicts, rep)
        self.assertEqual(ov_lbl, "critical")
        self.assertGreaterEqual(ov_risk, 0.95)

        # All abstain + failed verification -> MUST NOT early-return (0.0, "abstain")
        all_abs = {m: _sv(m, 0.0, "abstain", conf=0.1, ep=0.9) for m in ("statistical", "graph", "temporal", "llm", "deterministic")}
        rep_abs = eng.analyze(all_abs)
        bad_ver = VerificationReport(passed=False, rejected_claims=({"claim_id": "c-x", "reason": "cycle"},))
        ov_r2, ov_l2, _ = eng.synthesize_overall(all_abs, rep_abs, bad_ver)
        self.assertGreaterEqual(ov_r2, 0.70)
        self.assertNotEqual(ov_l2, "abstain")

        # Empty verdicts + failed verification
        ov_r3, ov_l3, _ = eng.synthesize_overall({}, rep_abs, bad_ver)
        self.assertGreaterEqual(ov_r3, 0.70)
        self.assertNotEqual(ov_l3, "abstain")

    def test_deterministic_base_unit_flow_and_negative_principal(self) -> None:
        det = DeterministicIntelligence()
        ok_obs = SignalObservation(
            observation_id="obs-bu-ok",
            subject_id="proto_1",
            chain_id=1,
            event_time=100,
            observation_time=100,
            envelope_ids=("env-1",),
            exact_amounts={
                "gross_outflow_base_units": "1000",
                "inflow_repaid_base_units": "750",
                "reported_delta_base_units": "250",
            },
            blind_sanitized=True,
        )
        v_ok, checks_ok, _, contras_ok = det.evaluate(ok_obs, as_of_ts=200)
        self.assertEqual(v_ok.label, "normal")
        self.assertTrue(checks_ok["base_unit_flow_conservation"]["passed"])
        self.assertEqual(contras_ok, ())

        bad_obs = SignalObservation(
            observation_id="obs-bu-bad",
            subject_id="proto_1",
            chain_id=1,
            event_time=100,
            observation_time=100,
            envelope_ids=("env-2",),
            exact_amounts={
                "gross_outflow_base_units": "1000",
                "inflow_repaid_base_units": "750",
                "reported_delta_base_units": "0",
            },
            blind_sanitized=True,
        )
        v_bad, checks_bad, _, contras_bad = det.evaluate(bad_obs, as_of_ts=200)
        self.assertEqual(v_bad.label, "contradicted")
        self.assertFalse(checks_bad["base_unit_flow_conservation"]["passed"])
        self.assertEqual(len(contras_bad), 1)

        neg_obs = SignalObservation(
            observation_id="obs-neg",
            subject_id="proto_1",
            chain_id=1,
            event_time=100,
            observation_time=100,
            envelope_ids=("env-3",),
            exact_amounts={"borrowed_base_units": "-100", "repaid_base_units": "0"},
            blind_sanitized=True,
        )
        v_neg, checks_neg, _, _ = det.evaluate(neg_obs, as_of_ts=200)
        self.assertEqual(v_neg.label, "critical")
        self.assertFalse(checks_neg["atomic_repayment"]["passed"])
        self.assertEqual(checks_neg["atomic_repayment"]["reason"], "negative_loan_principal")

    def test_graph_intel_hardening_regressions(self) -> None:
        from intelligence.graph_intel import _is_edge_visible, _negbin_upper_tail

        gi = GraphIntelligence()
        # Missing/tampered state_sha256 rejected
        st = gi.to_state_dict()
        no_sha = {k: v for k, v in st.items() if k != "state_sha256"}
        with self.assertRaises(ValueError):
            GraphIntelligence.from_state_dict(no_sha)
        with self.assertRaises(ValueError):
            GraphIntelligence.from_state_dict(dict(st, state_sha256="0" * 64))

        # Invalid/missing/bool/NaN timestamps fail closed
        for bad_edge in (
            {"source": "a", "target": "b"},
            {"source": "a", "target": "b", "timestamp": True},
            {"source": "a", "target": "b", "timestamp": float("nan")},
            {"source": "a", "target": "b", "timestamp": "not-a-date"},
            {"source": "a", "target": "b", "timestamp": 100, "valid_to": 100},
        ):
            self.assertFalse(_is_edge_visible(bad_edge, 200))

        # Future observation returns abstain immediately
        fut_obs = _normal_graph_obs("fut", "router:1", 5000)
        v_fut = gi.assess(fut_obs, as_of_ts=1000)
        self.assertEqual(v_fut.label, "abstain")
        self.assertIn("observation_not_visible_at_cutoff", v_fut.hypothesis_tags)

        # Invalid weights rejected
        for bad_w in (0.0, -1.0, float("nan"), float("inf"), True):
            with self.assertRaises(ValueError):
                gi.update_normal(_normal_graph_obs("n-bad", "router:1", 1000), as_of_ts=2000, weight=bad_w)
            with self.assertRaises(ValueError):
                gi.update_validated_graph(_normal_graph_obs("n-bad", "router:1", 1000), is_anomalous=True, as_of_ts=2000, weight=bad_w)

        # Large k/mean _negbin_upper_tail around the mean stays near 0.5 (not truncated to 1e-12!)
        p_mid = _negbin_upper_tail(2500, alpha=2500.0, beta=60.0, dt=60.0)
        self.assertGreater(p_mid, 0.3)
        self.assertLess(p_mid, 0.7)
        with self.assertRaises(ValueError):
            _negbin_upper_tail(5, alpha=float("nan"), beta=60.0, dt=60.0)

        # valid_to respected in proximity BFS
        gi.update_validated_graph(_novel_motif_obs("bad-vt", "vault:expired", 1000), is_anomalous=True, as_of_ts=1010)
        exp_edge_obs = SignalObservation(
            observation_id="obs-exp",
            subject_id="acct:x",
            chain_id=1,
            event_time=1000,
            observation_time=1005,
            graph_edges=(
                {"source": "acct:x", "target": "vault:expired", "edge_type": "send", "timestamp": 1000, "valid_to": 1500},
                {"source": "acct:x", "target": "pool:active", "edge_type": "call", "timestamp": 1000},
            ),
            blind_sanitized=True,
        )
        v_active = gi.assess(exp_edge_obs, as_of_ts=1200)
        v_expired = gi.assess(exp_edge_obs, as_of_ts=1600)
        self.assertEqual(v_active.metrics["nearest_anomalous_hop"], 1)
        self.assertIsNone(v_expired.metrics["nearest_anomalous_hop"])

    def test_conserved_deterministic_does_not_suppress_behavioral_anomaly(self) -> None:
        eng = DisagreementEngine()
        # Conserved arithmetic (det=normal, risk=0.05, conf=0.92), but stat+graph+temporal
        # strongly flag an unseen behavioral anomaly!
        verdicts_beh = {
            "deterministic": _sv("deterministic", 0.05, "normal", conf=0.92, ep=0.08),
            "statistical": _sv("statistical", 0.78, "anomalous", conf=0.80, ep=0.20),
            "graph": _sv("graph", 0.72, "anomalous", conf=0.75, ep=0.25),
            "temporal": _sv("temporal", 0.65, "anomalous", conf=0.70, ep=0.25),
            "llm": _sv("llm", 0.55, "watch", conf=0.60, ep=0.30),
        }
        rep_beh = eng.analyze(verdicts_beh)
        ov_risk, ov_lbl, _ = eng.synthesize_overall(verdicts_beh, rep_beh)
        self.assertGreaterEqual(ov_risk, 0.55)
        self.assertNotIn(ov_lbl, {"normal", "benign_regime_shift", "abstain"})

        # Normal consensus stays low risk
        verdicts_norm = {
            "deterministic": _sv("deterministic", 0.05, "normal", conf=0.92, ep=0.08),
            "statistical": _sv("statistical", 0.12, "normal", conf=0.85, ep=0.15),
            "graph": _sv("graph", 0.10, "normal", conf=0.80, ep=0.20),
            "temporal": _sv("temporal", 0.08, "normal", conf=0.80, ep=0.20),
        }
        rep_norm = eng.analyze(verdicts_norm)
        r_n, l_n, _ = eng.synthesize_overall(verdicts_norm, rep_norm)
        self.assertLess(r_n, 0.20)
        self.assertEqual(l_n, "normal")

        # Benign regime shift stays low risk & labeled benign_regime_shift
        verdicts_shift = {
            "deterministic": _sv("deterministic", 0.05, "normal", conf=0.92, ep=0.08),
            "statistical": _sv("statistical", 0.28, "benign_regime_shift", conf=0.82, ep=0.18),
            "graph": _sv("graph", 0.20, "normal", conf=0.75, ep=0.25),
            "temporal": _sv("temporal", 0.22, "normal", conf=0.75, ep=0.25),
        }
        rep_shift = eng.analyze(verdicts_shift)
        r_s, l_s, _ = eng.synthesize_overall(verdicts_shift, rep_shift)
        self.assertEqual(l_s, "benign_regime_shift")
        self.assertLess(r_s, 0.30)


if __name__ == "__main__":
    unittest.main()
