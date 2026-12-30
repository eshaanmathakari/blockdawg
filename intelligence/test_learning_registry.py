"""Exhaustive stdlib unit tests for BlockDawg v0.5 Slice E:
- intelligence/model_registry.py
- intelligence/learning_loop.py

Run with:
    python3 -B -S -m unittest -v intelligence/test_learning_registry.py
"""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from intelligence.contracts import (
    DisagreementReport,
    IntelligenceVerdict,
    LearningCandidate,
    PairwiseDissent,
    SemanticMemoryEntry,
    SignalObservation,
    SubsystemVerdict,
    VerificationReport,
    build_intelligence_verdict,
    sha256_canonical,
)
from intelligence.learning_loop import (
    ContinuousLearningLoop,
    LearningGateViolationError,
)
from intelligence.model_registry import (
    BundleImmutableError,
    BundleIntegrityError,
    DegradationDetector,
    INITIAL_BASELINE_PROVENANCE,
    ModelRegistry,
    OfflinePromotionGate,
    PromotionGateConfig,
    ReplayProvenanceError,
    ReplaySample,
    StratifiedReplayBuffer,
)


def _make_obs(
    obs_id: str,
    *,
    cohort_id: str = "chain:ethereum",
    chain_id: int = 1,
    obs_ts: int = 1_700_000_000,
    x: float = 1.0,
) -> SignalObservation:
    return SignalObservation(
        observation_id=obs_id,
        subject_id=f"proto_{obs_id}",
        chain_id=chain_id,
        event_time=obs_ts - 10,
        observation_time=obs_ts,
        publication_time=obs_ts,
        envelope_ids=(f"env_{obs_id}",),
        numeric_features={"tx_spike": x},
        cohort_id=cohort_id,
        provenance_class="controlled_synthetic_control",
        blind_sanitized=True,
    )


def _make_verdict(
    verdict_id: str,
    obs: SignalObservation,
    *,
    verification_passed: bool = True,
    conflict_score: float = 0.1,
    epistemic_uncertainty: float = 0.2,
    overall_label: str = "anomalous",
    overall_risk_score: float = 0.8,
    hard_veto: bool = False,
) -> IntelligenceVerdict:
    sv_stat = SubsystemVerdict(
        modality="statistical",
        risk_score=overall_risk_score,
        confidence=0.85,
        epistemic_uncertainty=epistemic_uncertainty,
        aleatoric_uncertainty=0.1,
        label=overall_label,
        evidence_refs=obs.envelope_ids,
    )
    sv_graph = SubsystemVerdict(
        modality="graph",
        risk_score=max(0.0, overall_risk_score - conflict_score),
        confidence=0.8,
        epistemic_uncertainty=epistemic_uncertainty,
        aleatoric_uncertainty=0.1,
        label="normal" if conflict_score >= 0.5 else overall_label,
        evidence_refs=obs.envelope_ids,
    )
    dissents = (
        (
            PairwiseDissent(
                modality_a="statistical",
                modality_b="graph",
                score_delta=min(1.0, conflict_score),
                weighted_conflict=min(1.0, conflict_score * 0.8),
                reason_code="score_divergence",
                conflicting_evidence_refs=obs.envelope_ids,
            ),
        )
        if conflict_score >= 0.4
        else ()
    )
    disagreement = DisagreementReport(
        conflict_score=conflict_score,
        modality_jsd=min(1.0, conflict_score * 0.7),
        mean_epistemic_uncertainty=epistemic_uncertainty,
        hard_veto_conflicts=("det_vs_llm",) if hard_veto else (),
        pairwise_dissents=dissents,
        escalation_route=(
            "escalate_deep_investigation_and_human_review"
            if (conflict_score >= 0.5 or hard_veto)
            else "verified_alert_candidate"
        ),
    )
    verification = VerificationReport(
        passed=verification_passed,
        verified_claims=("c1",) if verification_passed else (),
        rejected_claims=() if verification_passed else ({"claim_id": "c1", "reason": "bad_citation"},),
        invariant_checks={"conservation": verification_passed},
    )
    return build_intelligence_verdict(
        verdict_id=verdict_id,
        observation_id=obs.observation_id,
        subject_id=obs.subject_id,
        as_of_ts=obs.observation_time,
        model_bundle_id="bundle-v0",
        subsystem_verdicts={"statistical": sv_stat, "graph": sv_graph},
        disagreement=disagreement,
        verification=verification,
        overall_risk_score=overall_risk_score,
        overall_label=overall_label,
        overall_epistemic_uncertainty=epistemic_uncertainty,
    )


def _base_components(tag: str, replay_state: dict | None = None) -> dict:
    return {
        "statistical": {"mean": [1.0, 2.0], "tag": tag},
        "graph": {"motif_counts": {"a->b": 3}, "tag": tag},
        "temporal": {"ppm_order": 2, "tag": tag},
        "small_model": {"weights": [0.1, -0.2, 0.3], "tag": tag},
        "memory_snapshot_hash": sha256_canonical({"mem": tag}),
        "replay_buffer": replay_state or StratifiedReplayBuffer(capacity=16).to_state_dict(),
    }


def _healthy_metrics(
    *,
    retention: float = 0.90,
    fpr: float = 0.02,
    brier: float = 0.08,
    forward: float = 0.70,
    waves: dict[str, float] | None = None,
    invariant_violations: int = 0,
    regression_suite_passed: bool = True,
) -> dict:
    out = {
        "retention_score": retention,
        "benign_fpr": fpr,
        "brier_score": brier,
        "forward_transfer_score": forward,
        "invariant_violations": invariant_violations,
        "regression_suite_passed": regression_suite_passed,
    }
    if waves is not None:
        out["per_wave_retention"] = dict(waves)
    return out


class TestStratifiedReplayBuffer(unittest.TestCase):
    def test_rejects_unadjudicated_non_baseline_sample(self) -> None:
        obs = _make_obs("o1")
        with self.assertRaises(ReplayProvenanceError):
            ReplaySample(
                sample_id="bad-1",
                observation=obs.to_dict(),
                cohort_id=obs.cohort_id,
                label_bucket="anomalous",
                chain_id=1,
                adjudication_id=None,
                provenance="ai_hypothesis",
            )

        buf = StratifiedReplayBuffer(capacity=10)
        with self.assertRaises(ReplayProvenanceError):
            buf.add_observation(obs, label_bucket="anomalous", adjudication_id="   ", provenance="adjudicated")
        self.assertEqual(len(buf), 0)

    def test_allows_initial_normal_baseline_without_adjudication_id(self) -> None:
        obs = _make_obs("base1")
        buf = StratifiedReplayBuffer(capacity=10)
        retained = buf.add_observation(
            obs,
            label_bucket="normal",
            adjudication_id=None,
            provenance=INITIAL_BASELINE_PROVENANCE,
        )
        self.assertTrue(retained)
        self.assertEqual(len(buf), 1)
        self.assertEqual(buf.sample()[0].provenance, INITIAL_BASELINE_PROVENANCE)

    def test_preserves_rare_strata_and_round_trips_deterministically(self) -> None:
        buf1 = StratifiedReplayBuffer(capacity=10, seed=123, min_per_stratum=1)
        buf2 = StratifiedReplayBuffer(capacity=10, seed=123, min_per_stratum=1)

        # Insert 1 rare negative control on Arbitrum and 1 rare anomalous on Base
        rare_neg = _make_obs("rare_neg", cohort_id="chain:arbitrum", chain_id=42161)
        rare_anom = _make_obs("rare_anom", cohort_id="chain:base", chain_id=8453)
        for b in (buf1, buf2):
            b.add_observation(
                rare_neg,
                label_bucket="normal",
                adjudication_id="adj-rn",
                is_negative_control=True,
                edge_case_priority=2.0,
            )
            b.add_observation(
                rare_anom,
                label_bucket="critical",
                adjudication_id="adj-ra",
                edge_case_priority=1.5,
            )

        # Flood with 30 Ethereum normal observations
        for i in range(30):
            obs = _make_obs(f"eth_{i:02d}", cohort_id="chain:ethereum", chain_id=1, obs_ts=1_700_000_000 + i)
            for b in (buf1, buf2):
                b.add_observation(obs, label_bucket="normal", adjudication_id=f"adj-eth-{i}")

        self.assertEqual(len(buf1), 10)
        self.assertEqual(buf1.state_sha256(), buf2.state_sha256())

        counts = buf1.strata_counts()
        self.assertEqual(counts["chain:arbitrum|normal|42161"], 1)
        self.assertEqual(counts["chain:base|critical|8453"], 1)
        self.assertEqual(counts["chain:ethereum|normal|1"], 8)

        # Serialization round-trip preserves exact SHA-256 and sample order
        restored = StratifiedReplayBuffer.from_state_dict(buf1.to_state_dict())
        self.assertEqual(restored.state_sha256(), buf1.state_sha256())
        self.assertEqual(
            [s.sample_id for s in restored.sample(limit=6)],
            [s.sample_id for s in buf1.sample(limit=6)],
        )


class TestModelRegistryAndGate(unittest.TestCase):
    def test_register_tamper_detection_and_disk_reload(self) -> None:
        saved_events: list[str] = []
        audit_events: list[str] = []
        active_events: list[str | None] = []

        with tempfile.TemporaryDirectory() as tmp:
            reg = ModelRegistry(
                storage_dir=tmp,
                on_bundle_saved=lambda m, _s: saved_events.append(m.bundle_id),
                on_audit_entry=lambda e: audit_events.append(e.action),
                on_active_changed=lambda bid: active_events.append(bid),
            )
            caller_states = _base_components("v1")
            m1 = reg.register_candidate(
                parent_bundle_id=None,
                version="0.5.0",
                training_cutoff_ts=1_700_000_000,
                adjudication_ids=("adj-001",),
                component_states=caller_states,
                offline_eval_metrics=_healthy_metrics(),
                created_ts=1_700_000_010,
                bundle_id="bundle-v1",
            )
            # Mutate caller dict after registration — must NOT affect stored bundle
            caller_states["statistical"]["mean"].append(999.0)
            self.assertEqual(m1.status, "candidate")
            self.assertTrue(reg.verify_bundle_integrity("bundle-v1").valid)
            self.assertEqual(saved_events, ["bundle-v1"])

            # Duplicate ID rejected (immutability)
            with self.assertRaises(BundleImmutableError):
                reg.register_candidate(
                    parent_bundle_id=None,
                    version="0.5.0",
                    training_cutoff_ts=1_700_000_000,
                    adjudication_ids=("adj-002",),
                    component_states=_base_components("v1-dup"),
                    offline_eval_metrics=_healthy_metrics(),
                    created_ts=1_700_000_020,
                    bundle_id="bundle-v1",
                )

            promoted, gate = reg.evaluate_and_promote("bundle-v1", timestamp=1_700_000_030, actor="ops")
            self.assertTrue(gate.passed)
            self.assertEqual(promoted.status, "active")
            self.assertEqual(promoted.bundle_sha256, m1.bundle_sha256)
            self.assertEqual(active_events, ["bundle-v1"])
            self.assertIn("promote", audit_events)
            self.assertTrue(reg.verify_audit_chain())

            # Reload from disk into a fresh registry instance
            reg2 = ModelRegistry(storage_dir=tmp)
            self.assertEqual(reg2.active_bundle_id, "bundle-v1")
            self.assertEqual(reg2.active_manifest.bundle_sha256, m1.bundle_sha256)
            self.assertTrue(reg2.verify_bundle_integrity("bundle-v1").valid)
            self.assertTrue(reg2.verify_audit_chain())

            # Tamper with persisted component JSON on disk -> detected!
            stat_path = Path(tmp) / "bundles" / "bundle-v1" / "components" / "statistical.json"
            tampered = json.loads(stat_path.read_text(encoding="utf-8"))
            tampered["tag"] = "TAMPERED"
            stat_path.write_text(json.dumps(tampered), encoding="utf-8")

            report = reg2.verify_bundle_integrity("bundle-v1")
            self.assertFalse(report.valid)
            self.assertIn("statistical", report.mismatched_components)

            # Register clean v2 and promote, then verify rollback refuses tampered target
            reg2.register_candidate(
                parent_bundle_id="bundle-v1",
                version="0.5.1",
                training_cutoff_ts=1_700_000_100,
                adjudication_ids=("adj-003",),
                component_states=_base_components("v2"),
                offline_eval_metrics=_healthy_metrics(forward=0.80, retention=0.91),
                created_ts=1_700_000_110,
                bundle_id="bundle-v2",
            )
            p2, g2 = reg2.evaluate_and_promote("bundle-v2", timestamp=1_700_000_120)
            self.assertTrue(g2.passed)
            self.assertEqual(p2.status, "active")

            with self.assertRaises(BundleIntegrityError):
                reg2.rollback_to("bundle-v1", reason="test tampered", actor="ops", timestamp=1_700_000_130)

    def test_in_memory_tamper_quarantines_candidate(self) -> None:
        reg = ModelRegistry()
        reg.register_candidate(
            parent_bundle_id=None,
            version="0.5.0",
            training_cutoff_ts=100,
            adjudication_ids=("a1",),
            component_states=_base_components("v1"),
            offline_eval_metrics=_healthy_metrics(),
            created_ts=101,
            bundle_id="b1",
        )
        # Simulate memory tampering directly
        reg._components["b1"]["small_model"]["weights"][0] = 99.0
        integrity = reg.verify_bundle_integrity("b1")
        self.assertFalse(integrity)
        self.assertIn("small_model", integrity.mismatched_components)

        manifest, result = reg.evaluate_and_promote("b1", timestamp=102)
        self.assertFalse(result.passed)
        self.assertIn("bundle_integrity_failed", result.failures)
        self.assertEqual(manifest.status, "quarantined")
        self.assertIsNone(reg.active_bundle_id)

    def test_promotion_gate_approves_clean_lift_and_blocks_bad_updates(self) -> None:
        reg = ModelRegistry()
        champion_metrics = _healthy_metrics(
            retention=0.92,
            fpr=0.02,
            brier=0.08,
            forward=0.70,
            waves={"w1": 0.93, "w2": 0.91},
        )
        v1 = reg.register_candidate(
            parent_bundle_id=None,
            version="1.0.0",
            training_cutoff_ts=1000,
            adjudication_ids=("adj-base",),
            component_states=_base_components("v1"),
            offline_eval_metrics=champion_metrics,
            created_ts=1001,
            bundle_id="champ-v1",
        )
        reg.evaluate_and_promote("champ-v1", timestamp=1002)

        # (a) Poisoned label-flipped update: invariant violation + regression failure + Brier spike
        reg.register_candidate(
            parent_bundle_id="champ-v1",
            version="1.0.1-poison",
            training_cutoff_ts=1100,
            adjudication_ids=("adj-poison",),
            component_states=_base_components("poison"),
            offline_eval_metrics=_healthy_metrics(
                retention=0.88,
                fpr=0.09,
                brier=0.22,
                forward=0.40,
                invariant_violations=3,
                regression_suite_passed=False,
            ),
            created_ts=1101,
            bundle_id="cand-poison",
        )
        m_p, r_p = reg.evaluate_and_promote("cand-poison", timestamp=1102)
        self.assertFalse(r_p.passed)
        self.assertEqual(m_p.status, "quarantined")
        self.assertIn("invariant_violations_nonzero", r_p.failures)
        self.assertIn("regression_suite_failed", r_p.failures)
        self.assertIn("brier_delta_exceeded", r_p.failures)
        self.assertEqual(reg.active_bundle_id, "champ-v1")

        # (b) FPR-spiking noisy update
        reg.register_candidate(
            parent_bundle_id="champ-v1",
            version="1.0.1-noisy",
            training_cutoff_ts=1200,
            adjudication_ids=("adj-noisy",),
            component_states=_base_components("noisy"),
            offline_eval_metrics=_healthy_metrics(
                retention=0.92,
                fpr=0.06,  # +0.04 > 0.02 tol
                brier=0.09,
                forward=0.75,
                waves={"w1": 0.93, "w2": 0.91},
            ),
            created_ts=1201,
            bundle_id="cand-noisy",
        )
        m_n, r_n = reg.evaluate_and_promote("cand-noisy", timestamp=1202)
        self.assertFalse(r_n.passed)
        self.assertEqual(m_n.status, "quarantined")
        self.assertIn("benign_fpr_delta_exceeded", r_n.failures)
        self.assertEqual(reg.active_bundle_id, "champ-v1")

        # (c) Catastrophic-forgetting update hidden inside single prior wave w1
        reg.register_candidate(
            parent_bundle_id="champ-v1",
            version="1.0.1-forget",
            training_cutoff_ts=1300,
            adjudication_ids=("adj-forget",),
            component_states=_base_components("forget"),
            offline_eval_metrics=_healthy_metrics(
                retention=0.91,  # aggregate looks fine (-0.01)
                fpr=0.02,
                brier=0.08,
                forward=0.82,
                waves={"w1": 0.85, "w2": 0.97},  # w1 dropped -0.08!
            ),
            created_ts=1301,
            bundle_id="cand-forget",
        )
        m_f, r_f = reg.evaluate_and_promote("cand-forget", timestamp=1302)
        self.assertFalse(r_f.passed)
        self.assertEqual(m_f.status, "quarantined")
        self.assertIn("retention_drop_exceeded", r_f.failures)
        self.assertEqual(reg.active_bundle_id, "champ-v1")

        # (d) Clean lift update promotes atomically and archives champion
        reg.register_candidate(
            parent_bundle_id="champ-v1",
            version="1.1.0-clean",
            training_cutoff_ts=1400,
            adjudication_ids=("adj-clean",),
            component_states=_base_components("clean"),
            offline_eval_metrics=_healthy_metrics(
                retention=0.92,
                fpr=0.025,  # +0.005 <= 0.02
                brier=0.075,  # improved!
                forward=0.81,  # +0.11 lift!
                waves={"w1": 0.93, "w2": 0.905},
            ),
            created_ts=1401,
            bundle_id="cand-clean",
        )
        m_c, r_c = reg.evaluate_and_promote("cand-clean", timestamp=1402)
        self.assertTrue(r_c.passed)
        self.assertEqual(m_c.status, "active")
        self.assertEqual(reg.active_bundle_id, "cand-clean")
        self.assertEqual(reg.get_manifest("champ-v1").status, "archived")
        self.assertEqual(reg.get_manifest("champ-v1").bundle_sha256, v1.bundle_sha256)

    def test_gate_fails_closed_on_nan_and_supports_maintenance_override(self) -> None:
        gate = OfflinePromotionGate(PromotionGateConfig())
        champ = _healthy_metrics(forward=0.75)

        nan_res = gate.evaluate(_healthy_metrics(fpr=float("nan")), champ)
        self.assertFalse(nan_res.passed)
        self.assertIn("invalid_metric_value", nan_res.failures)

        no_lift = gate.evaluate(_healthy_metrics(forward=0.70), champ)
        self.assertFalse(no_lift.passed)
        self.assertIn("forward_transfer_gain_below_min", no_lift.failures)

        maint_ok = gate.evaluate(_healthy_metrics(forward=0.70), champ, allow_maintenance_update=True)
        self.assertTrue(maint_ok.passed)


class TestContinuousLearningLoopAndAutoRollback(unittest.TestCase):
    def _bootstrap_loop(self) -> tuple[ContinuousLearningLoop, str]:
        reg = ModelRegistry()
        replay = StratifiedReplayBuffer(capacity=32, seed=7)
        obs0 = _make_obs("seed_norm", obs_ts=1_000)
        replay.add_observation(obs0, label_bucket="normal", provenance=INITIAL_BASELINE_PROVENANCE)

        m0 = reg.register_candidate(
            parent_bundle_id=None,
            version="0.5.0",
            training_cutoff_ts=1_000,
            adjudication_ids=(),
            component_states=_base_components("v0", replay.to_state_dict()),
            offline_eval_metrics=_healthy_metrics(
                retention=0.90,
                fpr=0.02,
                brier=0.08,
                forward=0.65,
                waves={"w0": 0.90},
            ),
            created_ts=1_001,
            bundle_id="bundle-v0",
        )
        reg.evaluate_and_promote("bundle-v0", timestamp=1_002)
        loop = ContinuousLearningLoop(registry=reg, replay_buffer=replay)
        return loop, m0.bundle_sha256

    def test_unverified_quarantined_and_cannot_be_approved_or_injected(self) -> None:
        loop, _ = self._bootstrap_loop()

        obs_bad = _make_obs("bad_1", obs_ts=1_100)
        verdict_bad = _make_verdict("v_bad_1", obs_bad, verification_passed=False, conflict_score=0.9)
        cand_bad = loop.submit_verdict(obs_bad, verdict_bad, candidate_id="cand-bad")
        self.assertEqual(cand_bad.status, "quarantined")
        self.assertFalse(cand_bad.verification_passed)
        # Never enters adjudication queue
        self.assertEqual(loop.adjudication_queue(), [])

        # Human cannot approve unverified candidate without re-verification
        with self.assertRaises(LearningGateViolationError):
            loop.adjudicate(
                "cand-bad",
                decision="approved",
                reviewer_id="alice",
                rationale="Trying to override unverified claim",
                created_ts=1_105,
            )

        # Direct injection attempts MUST raise LearningGateViolationError
        with self.assertRaises(LearningGateViolationError):
            loop.admit_to_replay_buffer(verdict_bad)
        with self.assertRaises(LearningGateViolationError):
            loop.admit_to_replay_buffer(obs_bad)
        with self.assertRaises(LearningGateViolationError):
            loop.admit_to_replay_buffer(cand_bad)

        unadj_obs = _make_obs("unadj_1", obs_ts=1_110)
        unadj_verdict = _make_verdict("v_unadj_1", unadj_obs, verification_passed=True)
        unadj_cand = loop.submit_verdict(unadj_obs, unadj_verdict, candidate_id="cand-unadj")
        with self.assertRaises(LearningGateViolationError):
            loop.admit_to_replay_buffer(unadj_cand)
        with self.assertRaises(LearningGateViolationError):
            loop.promote_to_memory_entry(
                unadj_cand,
                memory_id="mem-1",
                text="Unadjudicated AI concept",
                created_ts=1_111,
            )
        unvalidated_mem = SemanticMemoryEntry(
            memory_id="mem-q",
            memory_kind="conceptual",
            text="Quarantined hypothesis",
            provenance="ai_hypothesis",
            observation_time=1_110,
            created_ts=1_110,
        )
        with self.assertRaises(LearningGateViolationError):
            loop.admit_to_replay_buffer(unvalidated_mem)

        # Extract batch excludes both quarantined and unadjudicated items
        self.assertEqual(loop.extract_approved_training_batch(include_negative_controls=True), [])

        # Re-verification allows legitimate re-entry into adjudication queue
        verdict_fixed = _make_verdict("v_bad_1_re", obs_bad, verification_passed=True, conflict_score=0.6)
        resub = loop.reverify_and_resubmit("cand-bad", new_verdict=verdict_fixed, timestamp=1_120)
        self.assertEqual(resub.status, "verified_pending_adjudication")
        self.assertIn("cand-bad", [e.candidate_id for e in loop.adjudication_queue()])
        self.assertTrue(loop.verify_audit_chain())

    def test_queue_priority_and_rejected_false_positives_become_negative_controls(self) -> None:
        loop, _ = self._bootstrap_loop()

        obs_low = _make_obs("low", obs_ts=1_200)
        obs_mid = _make_obs("mid", obs_ts=1_201)
        obs_high = _make_obs("high", obs_ts=1_202)
        obs_veto = _make_obs("veto", obs_ts=1_203)

        loop.submit_verdict(obs_low, _make_verdict("v_low", obs_low, conflict_score=0.1, epistemic_uncertainty=0.1), candidate_id="c-low")
        loop.submit_verdict(obs_mid, _make_verdict("v_mid", obs_mid, conflict_score=0.5, epistemic_uncertainty=0.3), candidate_id="c-mid")
        loop.submit_verdict(obs_high, _make_verdict("v_high", obs_high, conflict_score=0.8, epistemic_uncertainty=0.7), candidate_id="c-high")
        loop.submit_verdict(obs_veto, _make_verdict("v_veto", obs_veto, conflict_score=0.8, epistemic_uncertainty=0.7, hard_veto=True), candidate_id="c-veto")

        q = loop.adjudication_queue()
        self.assertEqual([e.candidate_id for e in q], ["c-veto", "c-high", "c-mid", "c-low"])

        # Reject false positive -> validated negative control
        rej = loop.adjudicate(
            "c-high",
            decision="rejected",
            reviewer_id="bob",
            rationale="Benign treasury rebalance misclassified as anomaly",
            verified_evidence_refs=("env_high",),
            created_ts=1_210,
        )
        self.assertEqual(rej.status, "rejected")
        self.assertIsNotNone(rej.adjudication)

        # Approve true positive with label_override
        app = loop.adjudicate(
            "c-veto",
            decision="approved",
            reviewer_id="alice",
            rationale="Verified multi-step drainage pattern",
            label_override="critical",
            verified_evidence_refs=("env_veto",),
            created_ts=1_211,
        )
        self.assertEqual(app.status, "approved_for_learning")

        # Defer another case -> must NOT enter training batch
        loop.adjudicate(
            "c-mid",
            decision="deferred",
            reviewer_id="alice",
            rationale="Needs more on-chain trace evidence",
            created_ts=1_212,
        )

        # Without negative controls: ONLY approved c-veto
        pos_only = loop.extract_approved_training_batch(include_negative_controls=False)
        self.assertEqual(len(pos_only), 1)
        self.assertEqual(pos_only[0].candidate_id, "c-veto")
        self.assertEqual(pos_only[0].effective_label, "critical")
        self.assertFalse(pos_only[0].is_negative_control)

        # With negative controls: approved c-veto + rejected false positive c-high as hard negative
        with_neg = loop.extract_approved_training_batch(include_negative_controls=True)
        self.assertEqual(len(with_neg), 2)
        neg_items = [s for s in with_neg if s.is_negative_control]
        self.assertEqual(len(neg_items), 1)
        self.assertEqual(neg_items[0].candidate_id, "c-high")
        self.assertEqual(neg_items[0].effective_label, "normal")
        self.assertEqual(neg_items[0].adjudication_decision, "rejected")
        self.assertEqual(neg_items[0].adjudication_id, rej.adjudication.adjudication_id)

        # Approved candidate promotes cleanly to SemanticMemoryEntry
        mem = loop.promote_to_memory_entry(
            app,
            memory_id="mem-veto-1",
            text="Verified multi-step anomaly pattern",
            keywords=("drainage",),
            created_ts=1_215,
        )
        self.assertEqual(mem.adjudication_status, "validated")
        self.assertEqual(mem.adjudication_id, app.adjudication.adjudication_id)
        self.assertTrue(loop.verify_audit_chain())

    def test_update_cycle_quarantines_poison_and_promotes_clean_update(self) -> None:
        loop, v0_sha = self._bootstrap_loop()

        obs1 = _make_obs("w1_pos", obs_ts=1_300)
        obs2 = _make_obs("w1_fp", obs_ts=1_301)
        obs_future = _make_obs("w2_future", obs_ts=2_000)

        loop.submit_verdict(obs1, _make_verdict("v_w1_pos", obs1, verification_passed=True), candidate_id="c1")
        loop.submit_verdict(obs2, _make_verdict("v_w1_fp", obs2, verification_passed=True), candidate_id="c2")
        loop.submit_verdict(obs_future, _make_verdict("v_future", obs_future, verification_passed=True), candidate_id="c_fut")

        loop.adjudicate("c1", decision="approved", reviewer_id="rev", rationale="Confirmed", created_ts=1_310)
        loop.adjudicate("c2", decision="rejected", reviewer_id="rev", rationale="False positive", created_ts=1_311)
        loop.adjudicate("c_fut", decision="approved", reviewer_id="rev", rationale="Future obs", created_ts=2_005)

        initial_replay_sha = loop.replay_buffer.state_sha256()

        seen_batches: list[tuple[int, int]] = []

        def updater(parent_states, approved_batch, replay_batch):
            seen_batches.append((len(approved_batch), len(replay_batch)))
            new_states = dict(parent_states or _base_components("new"))
            new_states["small_model"] = {"weights": [0.2, -0.1, 0.4], "n_new": len(approved_batch)}
            return new_states

        # 1. Poisoned/forgetting eval -> quarantined; champion & live replay UNTOUCHED!
        bad_res = loop.run_update_cycle(
            model_updater_fn=updater,
            offline_eval_fn=lambda _s: _healthy_metrics(
                retention=0.80,
                fpr=0.07,
                brier=0.19,
                forward=0.80,
                waves={"w0": 0.80},
            ),
            version="0.5.1-bad",
            training_cutoff_ts=1_500,
            created_ts=1_501,
        )
        self.assertFalse(bad_res.promoted)
        self.assertEqual(bad_res.bundle_manifest.status, "quarantined")
        self.assertEqual(bad_res.approved_sample_count, 1)  # future obs excluded by cutoff!
        self.assertEqual(bad_res.negative_control_count, 1)
        self.assertEqual(bad_res.replay_sample_count, 1)
        self.assertEqual(loop.registry.active_bundle_id, "bundle-v0")
        self.assertEqual(loop.registry.active_manifest.bundle_sha256, v0_sha)
        self.assertEqual(loop.replay_buffer.state_sha256(), initial_replay_sha)

        # 2. Clean lift eval -> promoted; staged replay committed & candidates consumed!
        good_res = loop.run_update_cycle(
            model_updater_fn=updater,
            offline_eval_fn=lambda _s: _healthy_metrics(
                retention=0.91,
                fpr=0.02,
                brier=0.07,
                forward=0.78,
                waves={"w0": 0.91},
            ),
            version="0.5.1",
            training_cutoff_ts=1_500,
            created_ts=1_510,
            bundle_id="bundle-v1",
        )
        self.assertTrue(good_res.promoted)
        self.assertEqual(good_res.bundle_manifest.status, "active")
        self.assertEqual(loop.registry.active_bundle_id, "bundle-v1")
        self.assertEqual(len(loop.replay_buffer), 3)  # 1 baseline + 1 approved + 1 negative control
        self.assertEqual(len(seen_batches), 2)
        self.assertTrue(loop.verify_audit_chain())
        self.assertTrue(loop.registry.verify_audit_chain())

        # Subsequent call at same cutoff sees zero newly unconsumed candidates
        self.assertEqual(
            loop.extract_approved_training_batch(only_unconsumed=True, include_negative_controls=True, as_of_ts=1_500),
            [],
        )

    def test_streaming_degradation_detector_and_auto_rollback(self) -> None:
        loop, v0_sha = self._bootstrap_loop()
        v0_replay_sha = loop.replay_buffer.state_sha256()

        obs = _make_obs("w1_ok", obs_ts=1_400)
        loop.submit_verdict(obs, _make_verdict("v_w1_ok", obs, verification_passed=True), candidate_id="c_ok")
        loop.adjudicate("c_ok", decision="approved", reviewer_id="rev", rationale="Valid incident", created_ts=1_405)

        res = loop.run_update_cycle(
            model_updater_fn=lambda p, _a, _r: {**dict(p), "small_model": {"weights": [0.5, 0.5]}},
            offline_eval_fn=lambda _s: _healthy_metrics(retention=0.91, fpr=0.02, brier=0.075, forward=0.77, waves={"w0": 0.91}),
            version="0.5.1",
            training_cutoff_ts=1_450,
            created_ts=1_455,
            bundle_id="bundle-v1",
        )
        self.assertTrue(res.promoted)
        self.assertEqual(loop.registry.active_bundle_id, "bundle-v1")

        # Healthy streaming telemetry -> keep
        healthy_window = [
            {"benign_fpr": 0.02, "abstain_rate": 0.10, "disagreement_conflict": 0.18, "human_override_rate": 0.04, "timestamp": 1_500},
            {"benign_fpr": 0.025, "abstain_rate": 0.11, "disagreement_conflict": 0.21, "human_override_rate": 0.05, "timestamp": 1_501},
        ]
        rep_ok, rb_ok = loop.monitor_and_auto_rollback(healthy_window, timestamp=1_502)
        self.assertFalse(rep_ok.degraded)
        self.assertEqual(rep_ok.severity, "none")
        self.assertEqual(rep_ok.recommended_action, "keep")
        self.assertIsNone(rb_ok)

        # Mild abstain-rate drift -> alert (no rollback yet)
        warn_window = [
            {"abstain_rate": 0.28, "timestamp": 1_510},
            {"abstain_rate": 0.29, "timestamp": 1_511},
        ]
        rep_warn, rb_warn = loop.monitor_and_auto_rollback(warn_window, timestamp=1_512)
        self.assertTrue(rep_warn.degraded)
        self.assertEqual(rep_warn.recommended_action, "alert")
        self.assertIn("abstain_rate", rep_warn.breached_metrics)
        self.assertIsNone(rb_warn)

        # Sustained benign FPR & human override spike -> critical -> AUTOMATIC ROLLBACK!
        bad_window = [
            {"benign_fpr": 0.07, "human_override_rate": 0.14, "timestamp": 1_520},
            {"benign_fpr": 0.09, "human_override_rate": 0.19, "timestamp": 1_521},
            {"benign_fpr": 0.11, "human_override_rate": 0.24, "timestamp": 1_522},
        ]
        rep_bad, rb_manifest = loop.monitor_and_auto_rollback(bad_window, timestamp=1_523)
        self.assertTrue(rep_bad.degraded)
        self.assertEqual(rep_bad.severity, "critical")
        self.assertEqual(rep_bad.recommended_action, "rollback")
        self.assertIn("benign_fpr", rep_bad.breached_metrics)
        self.assertIn("human_override_rate", rep_bad.breached_metrics)

        self.assertIsNotNone(rb_manifest)
        self.assertEqual(rb_manifest.bundle_id, "bundle-v0")
        self.assertEqual(rb_manifest.bundle_sha256, v0_sha)
        self.assertEqual(loop.registry.active_bundle_id, "bundle-v0")
        self.assertEqual(loop.registry.get_manifest("bundle-v1").status, "rolled_back")
        self.assertEqual(loop.replay_buffer.state_sha256(), v0_replay_sha)
        self.assertTrue(loop.registry.verify_bundle_integrity("bundle-v0").valid)
        self.assertTrue(loop.registry.verify_audit_chain())
        self.assertTrue(loop.verify_audit_chain())

        # Audit logs contain explicit rollback entries
        self.assertIn("rollback", [e.action for e in loop.registry.audit_log])
        self.assertIn("auto_rollback", [e.action for e in loop.audit_log])

    def test_degradation_detector_serialization_round_trip(self) -> None:
        det = DegradationDetector()
        det.observe_telemetry({"benign_fpr": 0.05, "abstain_rate": 0.18}, detected_ts=10)
        restored = DegradationDetector.from_state_dict(det.to_state_dict())
        rep1 = det.observe_telemetry({"benign_fpr": 0.09}, detected_ts=20)
        rep2 = restored.observe_telemetry({"benign_fpr": 0.09}, detected_ts=20)
        self.assertEqual(rep1.severity, rep2.severity)
        self.assertEqual(rep1.recommended_action, rep2.recommended_action)
        self.assertEqual(rep1.breached_metrics, rep2.breached_metrics)


class TestAdversarialAuditRegressions(unittest.TestCase):
    def test_disk_reload_fails_closed_on_stripped_or_tampered_hashes(self) -> None:
        # 1. Stripped bundle_sha256 after tampering offline_eval_metrics
        with tempfile.TemporaryDirectory() as tmp:
            reg = ModelRegistry(storage_dir=tmp)
            reg.register_candidate(
                parent_bundle_id=None,
                version="1.0.0",
                training_cutoff_ts=100,
                adjudication_ids=("a1",),
                component_states=_base_components("v1"),
                offline_eval_metrics=_healthy_metrics(retention=0.92, fpr=0.02, brier=0.08, forward=0.75),
                created_ts=101,
                bundle_id="bundle-v1",
            )
            mpath = Path(tmp) / "bundles" / "bundle-v1" / "manifest.json"
            mdata = json.loads(mpath.read_text(encoding="utf-8"))
            mdata["offline_eval_metrics"]["benign_fpr"] = 0.99
            mdata.pop("bundle_sha256", None)
            mpath.write_text(json.dumps(mdata), encoding="utf-8")

            # Live verify_bundle_integrity catches missing bundle_sha256 too
            rep = reg.verify_bundle_integrity("bundle-v1")
            self.assertFalse(rep.valid)
            self.assertFalse(rep.manifest_sha256_ok)

            # Reload MUST fail closed with BundleIntegrityError
            with self.assertRaises(BundleIntegrityError):
                ModelRegistry(storage_dir=tmp)

        # 2. Attacker modifies metrics AND recomputes valid bundle_sha256 -> audit cross-check catches it
        with tempfile.TemporaryDirectory() as tmp:
            reg = ModelRegistry(storage_dir=tmp)
            reg.register_candidate(
                parent_bundle_id=None,
                version="1.0.0",
                training_cutoff_ts=100,
                adjudication_ids=("a1",),
                component_states=_base_components("v1"),
                offline_eval_metrics=_healthy_metrics(retention=0.92, fpr=0.02, brier=0.08, forward=0.75),
                created_ts=101,
                bundle_id="bundle-v1",
            )
            mpath = Path(tmp) / "bundles" / "bundle-v1" / "manifest.json"
            mdata = json.loads(mpath.read_text(encoding="utf-8"))
            mdata["offline_eval_metrics"]["benign_fpr"] = 0.001
            body = {
                "schema_version": "model-bundle-manifest/1",
                "bundle_id": mdata["bundle_id"],
                "version": mdata["version"],
                "parent_bundle_id": mdata["parent_bundle_id"],
                "training_cutoff_ts": mdata["training_cutoff_ts"],
                "adjudication_ids": mdata["adjudication_ids"],
                "component_hashes": mdata["component_hashes"],
                "offline_eval_metrics": mdata["offline_eval_metrics"],
                "created_ts": mdata["created_ts"],
            }
            mdata["bundle_sha256"] = sha256_canonical(body)
            mpath.write_text(json.dumps(mdata), encoding="utf-8")

            with self.assertRaises(BundleIntegrityError):
                ModelRegistry(storage_dir=tmp)

        # 3. Blanked entry_sha256 or broken audit chain in audit_log.jsonl -> fail closed on reload
        with tempfile.TemporaryDirectory() as tmp:
            reg = ModelRegistry(storage_dir=tmp)
            reg.register_candidate(
                parent_bundle_id=None,
                version="1.0.0",
                training_cutoff_ts=100,
                adjudication_ids=("a1",),
                component_states=_base_components("v1"),
                offline_eval_metrics=_healthy_metrics(),
                created_ts=101,
                bundle_id="bundle-v1",
            )
            apath = Path(tmp) / "audit_log.jsonl"
            entry = json.loads(apath.read_text(encoding="utf-8").strip())
            entry["reason"] = "TAMPERED"
            entry["entry_sha256"] = ""
            apath.write_text(json.dumps(entry) + "\n", encoding="utf-8")

            with self.assertRaises(BundleIntegrityError):
                ModelRegistry(storage_dir=tmp)

    def test_promotion_gate_rejects_empty_missing_and_spoofed_deltas(self) -> None:
        gate = OfflinePromotionGate(PromotionGateConfig(min_forward_gain=0.0))
        champ = _healthy_metrics(
            retention=0.92,
            fpr=0.02,
            brier=0.08,
            forward=0.75,
            waves={"w1": 0.93, "w2": 0.91},
        )

        # Empty candidate metrics fail closed
        empty_res = gate.evaluate({}, champ)
        self.assertFalse(empty_res.passed)
        self.assertIn("missing_required_metrics", empty_res.failures)

        # Spoofed *_delta keys with bad raw metrics MUST be ignored -> blocked
        spoof_raw = _healthy_metrics(
            retention=0.70,
            fpr=0.95,
            brier=0.50,
            forward=0.01,
            waves={"w1": 0.70, "w2": 0.70},
        )
        spoof_raw["benign_fpr_delta"] = 0.0
        spoof_raw["brier_delta"] = 0.0
        spoof_raw["forward_transfer_gain"] = 0.99
        spoof_raw["max_retention_drop"] = 0.0
        spoof_res = gate.evaluate(spoof_raw, champ)
        self.assertFalse(spoof_res.passed)
        self.assertIn("retention_drop_exceeded", spoof_res.failures)
        self.assertIn("benign_fpr_delta_exceeded", spoof_res.failures)
        self.assertIn("brier_delta_exceeded", spoof_res.failures)
        self.assertIn("forward_transfer_gain_below_min", spoof_res.failures)

        # Omitting raw metric while supplying spoofed delta fails closed
        omitted_raw = {
            "retention_score": 0.92,
            "per_wave_retention": {"w1": 0.93, "w2": 0.91},
            "benign_fpr_delta": 0.0,  # missing benign_fpr!
            "brier_score": 0.08,
            "forward_transfer_score": 0.80,
        }
        omit_res = gate.evaluate(omitted_raw, champ)
        self.assertFalse(omit_res.passed)
        self.assertIn("missing_required_metrics", omit_res.failures)

        # Omitting a single regressed wave from per_wave_retention fails closed
        dropped_wave = _healthy_metrics(
            retention=0.92,
            fpr=0.02,
            brier=0.08,
            forward=0.80,
            waves={"w2": 0.95},  # w1 omitted!
        )
        wave_res = gate.evaluate(dropped_wave, champ)
        self.assertFalse(wave_res.passed)
        self.assertIn("missing_required_metrics", wave_res.failures)

    def test_path_traversal_and_component_name_injection_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "registry"
            reg = ModelRegistry(storage_dir=root)
            for bad_id in ("../../escaped_dir", "../escape", "a/b", r"a\b", ".", "..", "a..b", "bad id"):
                with self.assertRaises(ValueError):
                    reg.register_candidate(
                        parent_bundle_id=None,
                        version="1.0.0",
                        training_cutoff_ts=100,
                        adjudication_ids=(),
                        component_states=_base_components("x"),
                        offline_eval_metrics=_healthy_metrics(),
                        created_ts=101,
                        bundle_id=bad_id,
                    )
            self.assertFalse((Path(tmp) / "escaped_dir").exists())

            with self.assertRaises(ValueError):
                reg.register_candidate(
                    parent_bundle_id=None,
                    version="1.0.0",
                    training_cutoff_ts=100,
                    adjudication_ids=(),
                    component_states={"../evil": {"x": 1}},
                    offline_eval_metrics=_healthy_metrics(),
                    created_ts=101,
                    bundle_id="safe-id",
                )

    def test_rollback_to_quarantined_bundle_blocked(self) -> None:
        reg = ModelRegistry()
        reg.register_candidate(
            parent_bundle_id=None,
            version="1.0.0",
            training_cutoff_ts=100,
            adjudication_ids=("a1",),
            component_states=_base_components("v1"),
            offline_eval_metrics=_healthy_metrics(retention=0.92, fpr=0.02, brier=0.08, forward=0.75),
            created_ts=101,
            bundle_id="champ-v1",
        )
        reg.evaluate_and_promote("champ-v1", timestamp=102)

        reg.register_candidate(
            parent_bundle_id="champ-v1",
            version="1.0.1-bad",
            training_cutoff_ts=200,
            adjudication_ids=("a2",),
            component_states=_base_components("bq"),
            offline_eval_metrics=_healthy_metrics(
                retention=0.60,
                fpr=0.99,
                brier=0.50,
                forward=0.10,
                invariant_violations=5,
            ),
            created_ts=201,
            bundle_id="bq",
        )
        q_manifest, q_res = reg.evaluate_and_promote("bq", timestamp=202)
        self.assertFalse(q_res.passed)
        self.assertEqual(q_manifest.status, "quarantined")

        with self.assertRaisesRegex(ValueError, "cannot_rollback_to_quarantined_bundle"):
            reg.rollback_to("bq", reason="malicious rollback", actor="ops", timestamp=205)
        self.assertEqual(reg.active_bundle_id, "champ-v1")

    def test_replay_buffer_from_state_dict_verifies_sample_sha256(self) -> None:
        buf = StratifiedReplayBuffer(capacity=8, seed=11)
        buf.add_observation(_make_obs("s1"), label_bucket="anomalous", adjudication_id="adj-1")

        # Tamper label_bucket without updating sample_sha256
        state_bad = buf.to_state_dict()
        state_bad["samples"][0]["label_bucket"] = "normal"
        with self.assertRaises(BundleIntegrityError):
            StratifiedReplayBuffer.from_state_dict(state_bad)

        # Strip sample_sha256 entirely
        state_missing = buf.to_state_dict()
        state_missing["samples"][0].pop("sample_sha256", None)
        with self.assertRaises(BundleIntegrityError):
            StratifiedReplayBuffer.from_state_dict(state_missing)

    def test_future_adjudication_excluded_by_as_of_ts_cutoff(self) -> None:
        reg = ModelRegistry()
        loop = ContinuousLearningLoop(registry=reg)
        obs_pos = _make_obs("obs_100_pos", obs_ts=100)
        obs_neg = _make_obs("obs_100_neg", obs_ts=101)
        loop.submit_verdict(obs_pos, _make_verdict("v_p", obs_pos, verification_passed=True), candidate_id="c_pos")
        loop.submit_verdict(obs_neg, _make_verdict("v_n", obs_neg, verification_passed=True), candidate_id="c_neg")

        loop.adjudicate("c_pos", decision="approved", reviewer_id="alice", rationale="late approval", created_ts=9_999)
        loop.adjudicate("c_neg", decision="rejected", reviewer_id="bob", rationale="late rejection", created_ts=9_999)

        # Must NOT leak at as_of_ts=150 even though observation_time <= 150
        self.assertEqual(loop.extract_approved_training_batch(include_negative_controls=True, as_of_ts=150), [])
        self.assertEqual(loop.extract_negative_controls(as_of_ts=150), [])

        # Visible once as_of_ts >= adjudication.created_ts
        visible = loop.extract_approved_training_batch(include_negative_controls=True, as_of_ts=9_999)
        self.assertEqual(len(visible), 2)

    def test_reverify_and_resubmit_clears_stale_negative_control(self) -> None:
        reg = ModelRegistry()
        loop = ContinuousLearningLoop(registry=reg)
        obs = _make_obs("flip_1", obs_ts=500)
        loop.submit_verdict(obs, _make_verdict("v_flip_1", obs, verification_passed=True), candidate_id="c_flip")
        loop.adjudicate("c_flip", decision="rejected", reviewer_id="bob", rationale="initial FP", created_ts=510)
        self.assertEqual(len(loop.list_negative_controls()), 1)

        loop.reverify_and_resubmit(
            "c_flip",
            new_verdict=_make_verdict("v_flip_2", obs, verification_passed=True, overall_label="anomalous"),
            timestamp=520,
        )
        self.assertEqual(loop.list_negative_controls(), [])
        loop.adjudicate("c_flip", decision="approved", reviewer_id="alice", rationale="confirmed on re-review", created_ts=530)

        batch = loop.extract_approved_training_batch(include_negative_controls=True)
        self.assertEqual(len(batch), 1)
        self.assertEqual(batch[0].candidate_id, "c_flip")
        self.assertFalse(batch[0].is_negative_control)
        self.assertEqual(batch[0].adjudication_decision, "approved")
        self.assertEqual(loop.extract_negative_controls(), [])

    def test_run_update_cycle_honors_stricter_custom_degradation_detector(self) -> None:
        gate = OfflinePromotionGate(PromotionGateConfig(max_fpr_delta_tol=0.02))
        strict_detector = DegradationDetector(
            gate_config=PromotionGateConfig(max_fpr_delta_tol=0.005)
        )
        reg = ModelRegistry(promotion_gate=gate)
        replay = StratifiedReplayBuffer(capacity=16, seed=3)
        replay.add_observation(_make_obs("seed", obs_ts=100), label_bucket="normal", provenance=INITIAL_BASELINE_PROVENANCE)
        reg.register_candidate(
            parent_bundle_id=None,
            version="0.5.0",
            training_cutoff_ts=100,
            adjudication_ids=(),
            component_states=_base_components("v0", replay.to_state_dict()),
            offline_eval_metrics=_healthy_metrics(retention=0.90, fpr=0.02, brier=0.08, forward=0.65),
            created_ts=101,
            bundle_id="v0",
        )
        reg.evaluate_and_promote("v0", timestamp=102)
        loop = ContinuousLearningLoop(
            registry=reg,
            replay_buffer=replay,
            promotion_gate=gate,
            degradation_detector=strict_detector,
        )
        obs = _make_obs("c1_obs", obs_ts=200)
        loop.submit_verdict(obs, _make_verdict("vc1", obs, verification_passed=True), candidate_id="c1")
        loop.adjudicate("c1", decision="approved", reviewer_id="rev", rationale="ok", created_ts=205)
        initial_replay_sha = loop.replay_buffer.state_sha256()

        # fpr=0.03 (+0.01) passes gate (tol=0.02) BUT breaches strict_detector (tol=0.005)!
        res = loop.run_update_cycle(
            model_updater_fn=lambda p, _a, _r: {**dict(p), "small_model": {"w": 1}},
            offline_eval_fn=lambda _s: _healthy_metrics(retention=0.91, fpr=0.03, brier=0.075, forward=0.75),
            version="0.5.1-strict-blocked",
            training_cutoff_ts=250,
            created_ts=255,
            bundle_id="v1-strict",
        )
        self.assertFalse(res.promoted)
        self.assertFalse(res.gate_result.passed)
        self.assertIn("degradation_detector_blocked", res.gate_result.failures)
        self.assertEqual(res.degradation_report.recommended_action, "rollback")
        self.assertEqual(res.bundle_manifest.status, "quarantined")
        self.assertEqual(loop.registry.active_bundle_id, "v0")
        self.assertEqual(loop.replay_buffer.state_sha256(), initial_replay_sha)


if __name__ == "__main__":
    unittest.main()
