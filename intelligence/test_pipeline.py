"""End-to-end integration tests for IntelligencePipeline (Slice F2).

Run strictly with:
    python3 -B -S -m unittest -v intelligence/test_pipeline.py
"""

from __future__ import annotations

import unittest

from intelligence.contracts import MODALITY_NAMES, SignalObservation
from intelligence.learning_loop import LearningGateViolationError
from intelligence.pipeline import IntelligencePipeline


def _obs(
    obs_id: str,
    *,
    subject_id: str = "subj-1",
    cohort_id: str = "pool-cohort",
    ts: int = 1_700_000_000,
    numeric: dict[str, float] | None = None,
    categorical: dict[str, str] | None = None,
    seq_tokens: tuple[str, ...] = (),
    seq_ts: tuple[int, ...] = (),
    edges: tuple[dict, ...] = (),
    texts: tuple[str, ...] = (),
    exact_amounts: dict[str, str] | None = None,
    envelope_ids: tuple[str, ...] = ("env-1",),
) -> SignalObservation:
    return SignalObservation(
        observation_id=obs_id,
        subject_id=subject_id,
        chain_id=1,
        event_time=ts,
        observation_time=ts,
        publication_time=ts,
        envelope_ids=envelope_ids,
        numeric_features=numeric or {},
        categorical_features=categorical or {},
        sequence_tokens=seq_tokens,
        sequence_timestamps=seq_ts,
        graph_edges=edges,
        raw_evidence_texts=texts,
        exact_amounts=exact_amounts or {},
        cohort_id=cohort_id,
        provenance_class="controlled_synthetic_control",
        blind_sanitized=True,
    )


def _normal_batch(base_ts: int = 1_700_000_000, count: int = 24) -> list[SignalObservation]:
    out: list[SignalObservation] = []
    for i in range(count):
        ts = base_ts + i * 60
        subj = f"subj-{(i % 6) + 1}"
        f1 = 10.0 + ((i % 5) - 2) * 0.3
        f2 = 2.0 * f1 + ((i % 3) - 1) * 0.15
        out.append(
            _obs(
                f"base-norm-{i}",
                subject_id=subj,
                ts=ts,
                numeric={"f1": f1, "f2": f2, "f3": 50.0 + ((i % 4) - 1.5) * 0.5},
                categorical={"op_kind": "standard_swap"},
                seq_tokens=("INIT", "READ", "CHECK", "WRITE", "DONE"),
                seq_ts=(ts, ts + 5, ts + 10, ts + 15, ts + 20),
                edges=(
                    {"source": subj, "target": "router_1", "edge_type": "CALL", "timestamp": ts},
                    {"source": "router_1", "target": "pool_1", "edge_type": "SWAP", "timestamp": ts + 1},
                ),
                exact_amounts={"gross": "100.00", "recovered": "0.00", "net": "100.00"},
                texts=("routine swap transaction with conserved pool reserves",),
                envelope_ids=(f"env-base-{i}",),
            )
        )
    return out


class TestIntelligencePipelineIntegration(unittest.TestCase):
    def _build_fitted_pipeline(self) -> tuple[IntelligencePipeline, int, str]:
        pipe = IntelligencePipeline()
        base_ts = 1_700_000_000
        normals = _normal_batch(base_ts, count=24)
        cutoff = base_ts + 2000
        manifest = pipe.fit_initial_baseline(
            normals,
            as_of_ts=cutoff,
            version="v0.5.0-base",
            actor="ci-test",
            offline_eval_metrics={
                "invariant_violations": 0,
                "regression_suite_passed": True,
                "benign_fpr": 0.02,
                "brier_score": 0.12,
                "forward_transfer_score": 0.50,
                "retention_scores": {"W0": 0.90},
            },
        )
        self.assertEqual(manifest.status, "active")
        self.assertEqual(pipe.active_bundle_id, manifest.bundle_id)
        return pipe, cutoff, manifest.bundle_id

    def test_baseline_research_gating_and_deterministic_verdict(self) -> None:
        pipe, cutoff, base_bundle_id = self._build_fitted_pipeline()

        # 1. Valid dated research doc admitted & gated by publication_time
        doc_ok, entry_ok = pipe.ingest_research(
            {
                "doc_id": "res-ok-1",
                "title": "Re-pricing reserve imbalance mechanics",
                "source_url": "https://example.org/research/reserve-imbalance",
                "content_text": "Sudden reserve ratio jumps with unbacked outflows indicate broken accounting invariants.",
                "publication_time": cutoff + 100,
                "acquisition_time": cutoff + 200,
            }
        )
        self.assertFalse(doc_ok.temporal_gate_blocked)
        self.assertIsNotNone(entry_ok)

        # Must NOT be visible before publication_time OR before acquisition_time (3-clock rule!)
        hits_before_pub = pipe.memory.query("reserve ratio accounting", as_of_ts=cutoff + 50)
        self.assertEqual(len(hits_before_pub), 0)
        hits_before_acq = pipe.memory.query("reserve ratio accounting", as_of_ts=cutoff + 150)
        self.assertEqual(len(hits_before_acq), 0)
        # MUST be visible at/after max(publication_time, acquisition_time)
        hits_after = pipe.memory.query("reserve ratio accounting", as_of_ts=cutoff + 250)
        self.assertEqual(len(hits_after), 1)
        self.assertEqual(hits_after[0].entry.memory_id, entry_ok.memory_id)

        # 2. Missing publication_time doc MUST be blocked from validated memory
        doc_blocked, entry_blocked = pipe.ingest_research(
            {
                "doc_id": "res-blocked-1",
                "title": "Undated retrospective writeup",
                "source_url": "https://example.org/research/undated",
                "content_text": "Retrospective note missing publication_time.",
                "publication_time": None,
                "acquisition_time": cutoff + 300,
            }
        )
        self.assertTrue(doc_blocked.temporal_gate_blocked)
        self.assertIsNone(entry_blocked)

        # 2b. Pre-built ResearchDocument instance (not yet in ingestor) must ingest cleanly
        from intelligence.contracts import ResearchDocument

        prebuilt = ResearchDocument(
            doc_id="res-prebuilt-1",
            title="Cross-pool latency arbitrage drift note",
            source_url="https://example.org/research/prebuilt-latency",
            source_type="public_disclosure",
            publication_time=cutoff + 120,
            acquisition_time=cutoff + 180,
            content_text="Abnormal bursty inter-arrival timing paired with novel routing motifs.",
        )
        doc_pre, entry_pre = pipe.ingest_research(prebuilt)
        self.assertFalse(doc_pre.temporal_gate_blocked)
        self.assertIsNotNone(entry_pre)
        self.assertIsNotNone(pipe.research_ingestor.get_document("res-prebuilt-1"))
        pre_hits_before = pipe.memory.query("bursty inter-arrival routing motifs", as_of_ts=cutoff + 100)
        self.assertEqual(len(pre_hits_before), 0)
        pre_hits_after = pipe.memory.query("bursty inter-arrival routing motifs", as_of_ts=cutoff + 250)
        self.assertTrue(any(h.entry.memory_id == entry_pre.memory_id for h in pre_hits_after))

        # 3. Assess normal observation twice -> identical verdict_id & verdict_sha256
        norm_probe = _obs(
            "probe-normal",
            subject_id="subj-1",
            ts=cutoff + 150,
            numeric={"f1": 10.0, "f2": 20.0, "f3": 50.0},
            categorical={"op_kind": "standard_swap"},
            seq_tokens=("INIT", "READ", "CHECK", "WRITE", "DONE"),
            seq_ts=(cutoff + 150, cutoff + 155, cutoff + 160, cutoff + 165, cutoff + 170),
            edges=(
                {"source": "subj-1", "target": "router_1", "edge_type": "CALL", "timestamp": cutoff + 150},
                {"source": "router_1", "target": "pool_1", "edge_type": "SWAP", "timestamp": cutoff + 151},
            ),
            exact_amounts={"gross": "100.00", "recovered": "0.00", "net": "100.00"},
            texts=("routine swap transaction with conserved pool reserves",),
            envelope_ids=("env-p-norm",),
        )
        v1 = pipe.assess(norm_probe, as_of_ts=cutoff + 200)
        v2 = pipe.assess(norm_probe, as_of_ts=cutoff + 200)
        self.assertEqual(set(v1.subsystem_verdicts.keys()), set(MODALITY_NAMES))
        self.assertEqual(v1.model_bundle_id, base_bundle_id)
        self.assertEqual(v1.verdict_id, v2.verdict_id)
        self.assertEqual(v1.verdict_sha256, v2.verdict_sha256)
        self.assertEqual(v1.overall_label, "normal")
        self.assertTrue(v1.verification.passed)
        # Honest backend provenance: offline fallback must never pretend to be a neural LLM
        self.assertFalse(v1.subsystem_verdicts["llm"].backend_provenance["is_neural_llm"])

    def test_benign_regime_shift_unseen_anomaly_and_disagreement_escalation(self) -> None:
        pipe, cutoff, _ = self._build_fitted_pipeline()

        # Induce a cohort-wide shift across 6 distinct established subjects
        shift_ts = cutoff + 100
        for step in range(18):
            subj = f"subj-{(step % 6) + 1}"
            pipe.statistical.update(
                _obs(
                    f"shift-{step}",
                    subject_id=subj,
                    ts=shift_ts + step * 30,
                    numeric={"f1": 16.0 + (step % 3) * 0.2, "f2": 32.0 + (step % 3) * 0.2, "f3": 59.0},
                    categorical={"op_kind": "standard_swap"},
                )
            )

        v_shift = pipe.assess(
            _obs(
                "probe-shift",
                subject_id="subj-1",
                ts=shift_ts + 700,
                numeric={"f1": 16.1, "f2": 32.1, "f3": 59.0},
                categorical={"op_kind": "standard_swap"},
                seq_tokens=("INIT", "READ", "CHECK", "WRITE", "DONE"),
                seq_ts=(shift_ts + 700, shift_ts + 705, shift_ts + 710, shift_ts + 715, shift_ts + 720),
                edges=(
                    {"source": "subj-1", "target": "router_1", "edge_type": "CALL", "timestamp": shift_ts + 700},
                ),
                exact_amounts={"gross": "100.00", "recovered": "0.00", "net": "100.00"},
                envelope_ids=("env-shift",),
            ),
            as_of_ts=shift_ts + 800,
        )
        self.assertEqual(v_shift.subsystem_verdicts["statistical"].label, "benign_regime_shift")
        self.assertNotIn(v_shift.overall_label, {"anomalous", "critical"})

        # Unseen multi-modal anomaly (broken repayment invariant + OOD stats + novel seq + novel motif)
        anom_ts = shift_ts + 900
        anom_obs = _obs(
            "probe-anom",
            subject_id="fresh-actor-9",
            ts=anom_ts,
            numeric={"f1": 65.0, "f2": -25.0, "f3": 220.0},
            categorical={"op_kind": "unseen_op_xyz"},
            seq_tokens=("STAGE_A", "LOOP_B", "PIVOT_C", "EXIT_D", "EXIT_D"),
            seq_ts=(anom_ts, anom_ts + 1, anom_ts + 2, anom_ts + 3, anom_ts + 500),
            edges=(
                {"source": "mixer_0", "target": "fresh-actor-9", "edge_type": "FUND", "timestamp": anom_ts - 5},
                {"source": "fresh-actor-9", "target": "vault_x", "edge_type": "BORROW", "timestamp": anom_ts - 2},
                {"source": "vault_x", "target": "bridge_z", "edge_type": "EXIT", "timestamp": anom_ts},
            ),
            exact_amounts={"borrowed": "1000.00", "repaid": "100.00"},
            texts=("abnormal nested borrow exit sequence",),
            envelope_ids=("env-anom-1",),
        )
        v_anom = pipe.assess(anom_obs, as_of_ts=anom_ts + 10)
        self.assertIn(v_anom.subsystem_verdicts["statistical"].label, {"anomalous", "critical"})
        self.assertIn(v_anom.subsystem_verdicts["temporal"].label, {"anomalous", "critical"})
        self.assertIn(v_anom.subsystem_verdicts["deterministic"].label, {"anomalous", "critical", "contradicted"})
        self.assertGreater(v_anom.overall_risk_score, 0.70)

        # High-disagreement case: extreme statistical OOD vs completely normal sequence, graph, & exact balance
        dis_ts = anom_ts + 100
        dis_obs = _obs(
            "probe-disagree",
            subject_id="subj-2",
            ts=dis_ts,
            numeric={"f1": 80.0, "f2": -40.0, "f3": 300.0},
            categorical={"op_kind": "never_seen_before"},
            seq_tokens=("INIT", "READ", "CHECK", "WRITE", "DONE"),
            seq_ts=(dis_ts, dis_ts + 5, dis_ts + 10, dis_ts + 15, dis_ts + 20),
            edges=(
                {"source": "subj-2", "target": "router_1", "edge_type": "CALL", "timestamp": dis_ts},
                {"source": "router_1", "target": "pool_1", "edge_type": "SWAP", "timestamp": dis_ts + 1},
            ),
            exact_amounts={"gross": "100.00", "recovered": "0.00", "net": "100.00"},
            envelope_ids=("env-disagree",),
        )
        v_dis = pipe.assess(dis_obs, as_of_ts=dis_ts + 10)
        self.assertEqual(
            v_dis.disagreement.escalation_route,
            "escalate_deep_investigation_and_human_review",
        )
        self.assertGreater(len(v_dis.disagreement.pairwise_dissents), 0)

    def test_anti_self_reinforcing_gate_promote_poison_block_and_rollback(self) -> None:
        pipe, cutoff, base_bundle_id = self._build_fitted_pipeline()
        base_manifest = pipe.registry.get_manifest(base_bundle_id)
        base_probe = _obs(
            "eval-probe-1",
            subject_id="subj-1",
            ts=cutoff + 50,
            numeric={"f1": 10.1, "f2": 20.2, "f3": 50.0},
            categorical={"op_kind": "standard_swap"},
            seq_tokens=("INIT", "READ", "CHECK", "WRITE", "DONE"),
            seq_ts=(cutoff + 50, cutoff + 55, cutoff + 60, cutoff + 65, cutoff + 70),
            exact_amounts={"gross": "100.00", "recovered": "0.00", "net": "100.00"},
            envelope_ids=("env-eval-1",),
        )
        pre_verdict = pipe.assess(base_probe, as_of_ts=cutoff + 80)

        # Submit an anomaly observation to the learning loop
        anom_obs = _obs(
            "cand-anom-1",
            subject_id="actor-x",
            ts=cutoff + 100,
            numeric={"f1": 40.0, "f2": -10.0, "f3": 150.0},
            categorical={"op_kind": "rare_op"},
            seq_tokens=("PREP", "PIVOT", "EXIT", "EXIT"),
            seq_ts=(cutoff + 100, cutoff + 101, cutoff + 102, cutoff + 103),
            edges=(
                {"source": "funder_a", "target": "actor-x", "edge_type": "FUND", "timestamp": cutoff + 99},
                {"source": "actor-x", "target": "vault_1", "edge_type": "DRAIN", "timestamp": cutoff + 100},
            ),
            exact_amounts={"borrowed": "500.00", "repaid": "50.00"},
            envelope_ids=("env-cand-1",),
        )
        v_cand = pipe.assess(anom_obs, as_of_ts=cutoff + 110, record_for_learning=True)
        cand_id = pipe.learning_loop.list_candidates()[0].candidate_id

        # Hard gate: unadjudicated candidate CANNOT be admitted to replay buffer or training
        with self.assertRaises(LearningGateViolationError):
            pipe.learning_loop.assert_eligible_for_learning(cand_id)

        # Submit a false-positive candidate and reject it -> becomes negative control
        fp_obs = _obs(
            "cand-fp-1",
            subject_id="subj-3",
            ts=cutoff + 120,
            numeric={"f1": 10.5, "f2": 21.0, "f3": 51.0},
            categorical={"op_kind": "standard_swap"},
            seq_tokens=("INIT", "READ", "CHECK", "WRITE", "DONE"),
            seq_ts=(cutoff + 120, cutoff + 125, cutoff + 130, cutoff + 135, cutoff + 140),
            exact_amounts={"gross": "100.00", "recovered": "0.00", "net": "100.00"},
            envelope_ids=("env-cand-fp",),
        )
        pipe.assess(fp_obs, as_of_ts=cutoff + 130, record_for_learning=True)
        fp_cand_id = [
            c.candidate_id for c in pipe.learning_loop.list_candidates() if c.observation.observation_id == "cand-fp-1"
        ][0]

        # Adjudicate: approve true anomaly, reject false positive
        pipe.learning_loop.adjudicate(
            cand_id,
            decision="approved",
            reviewer_id="analyst-1",
            rationale="Confirmed broken invariant & novel sequence",
            label_override="anomalous",
            verified_evidence_refs=("env-cand-1",),
            created_ts=cutoff + 200,
        )
        pipe.learning_loop.adjudicate(
            fp_cand_id,
            decision="rejected",
            reviewer_id="analyst-1",
            rationale="Benign normal swap misflagged",
            verified_evidence_refs=("env-cand-fp",),
            created_ts=cutoff + 205,
        )
        self.assertEqual(len(pipe.learning_loop.list_negative_controls()), 1)

        # 1. Clean update cycle -> PROMOTED & live pipeline synced
        res_clean = pipe.run_update_cycle_and_sync(
            offline_eval_fn=lambda _states: {
                "invariant_violations": 0,
                "regression_suite_passed": True,
                "benign_fpr": 0.01,
                "brier_score": 0.09,
                "forward_transfer_score": 0.72,
                "retention_scores": {"W0": 0.91},
            },
            version="v0.5.1-clean",
            training_cutoff_ts=cutoff + 220,
            created_ts=cutoff + 220,
            actor="analyst-1",
        )
        self.assertTrue(res_clean.promoted)
        clean_bundle_id = res_clean.bundle_manifest.bundle_id
        self.assertNotEqual(clean_bundle_id, base_bundle_id)
        self.assertEqual(pipe.active_bundle_id, clean_bundle_id)
        # Validated episodic memory entry was created after approved adjudication
        mem_counts = pipe.memory.counts()
        self.assertGreaterEqual(mem_counts["episodic"], 1)

        # 2. Poisoned / forgetting update cycle -> BLOCKED/QUARANTINED (live pipeline untouched!)
        res_bad = pipe.run_update_cycle_and_sync(
            offline_eval_fn=lambda _states: {
                "invariant_violations": 0,
                "regression_suite_passed": True,
                "benign_fpr": 0.45,
                "brier_score": 0.40,
                "forward_transfer_score": 0.50,
                "retention_scores": {"W0": 0.40},  # catastrophic forgetting!
            },
            version="v0.5.2-poisoned",
            training_cutoff_ts=cutoff + 300,
            created_ts=cutoff + 300,
            actor="attacker-sim",
        )
        self.assertFalse(res_bad.promoted)
        self.assertEqual(res_bad.bundle_manifest.status, "quarantined")
        self.assertEqual(pipe.active_bundle_id, clean_bundle_id)

        # 3. Roll back to base_bundle_id & restore_active_bundle() -> exact SHA-256 & verdict restored!
        rolled_manifest, _audit = pipe.registry.rollback_to(
            base_bundle_id,
            reason="manual_rollback_test",
            actor="ops",
            timestamp=cutoff + 400,
        )
        self.assertEqual(rolled_manifest.bundle_sha256, base_manifest.bundle_sha256)
        pipe.restore_active_bundle()
        post_rollback_verdict = pipe.assess(base_probe, as_of_ts=cutoff + 80)
        self.assertEqual(post_rollback_verdict.verdict_sha256, pre_verdict.verdict_sha256)
        self.assertEqual(pipe.active_bundle_id, base_bundle_id)

    def test_observer_callback_bridge(self) -> None:
        pipe, cutoff, _ = self._build_fitted_pipeline()
        cb = pipe.make_observer_callback(record_for_learning=True)
        obs_dict = {
            "observation_id": "obs-eth-123",
            "chain": "ethereum",
            "chain_id": 1,
            "block_number": 123,
            "block_timestamp": cutoff + 10,
            "observed_ts": cutoff + 10,
            "contract_address": "0x1111111111111111111111111111111111111111",
            "deployer": "0x2222222222222222222222222222222222222222",
            "deployer_nonce": 0,
            "deployer_balance_wei": "1000000000000000000",
            "code_size": 450,
            "creation_size": 600,
        }
        verdict = cb(obs_dict)
        self.assertIsNotNone(verdict)
        self.assertEqual(set(verdict.subsystem_verdicts.keys()), set(MODALITY_NAMES))
        self.assertEqual(len(pipe.learning_loop.list_candidates()), 1)


if __name__ == "__main__":
    unittest.main()
