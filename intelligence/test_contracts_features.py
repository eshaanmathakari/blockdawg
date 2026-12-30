"""Unit tests for BlockDawg v0.5 shared contracts and blind feature extraction.

Runs under strict stdlib-only mode:
    python3 -B -S -m unittest intelligence/test_contracts_features.py
"""

from __future__ import annotations

from decimal import Decimal
import json
from pathlib import Path
import unittest

from intelligence import (
    AdjudicationRecord,
    ClaimRecord,
    DegradationEvent,
    DegradationReport,
    DisagreementReport,
    IntelligenceSubsystem,
    IntelligenceVerdict,
    LearningCandidate,
    ModelBundleManifest,
    PairwiseDissent,
    ResearchDocument,
    SemanticMemoryEntry,
    SignalObservation,
    SubsystemVerdict,
    VerificationReport,
    assert_blind_observation_clean,
    build_intelligence_verdict,
    extract_signal_from_corpus_record,
    extract_signal_from_envelopes,
    extract_signal_from_watchdog_features,
    sanitize_blind_observation,
    sha256_canonical,
    validate_exact_decimal_str,
    validate_non_negative_float,
    validate_unit_float,
)
from observatory.evidence_envelope import build_evidence_envelope, mark_reorg_superseded

REPO_ROOT = Path(__file__).resolve().parents[1]
CORPUS_DATA_DIR = REPO_ROOT / "corpus" / "data"


def _make_sample_verdict(obs_id: str = "obs-001", as_of_ts: int = 1_700_000_000) -> IntelligenceVerdict:
    sv_stat = SubsystemVerdict(
        modality="statistical",
        risk_score=0.82,
        confidence=0.9,
        epistemic_uncertainty=0.15,
        aleatoric_uncertainty=0.1,
        label="anomalous",
        hypothesis_tags=("mahalanobis_outlier",),
        evidence_refs=("env-1",),
        reasons=("d2 above tail cutoff",),
        metrics={"mahalanobis_d2": 24.5},
        backend_provenance={"backend_mode": "stdlib_online_stats"},
    )
    sv_graph = SubsystemVerdict(
        modality="graph",
        risk_score=0.25,
        confidence=0.7,
        epistemic_uncertainty=0.35,
        aleatoric_uncertainty=0.2,
        label="normal",
        evidence_refs=("env-1",),
        backend_provenance={"backend_mode": "stdlib_temporal_graph"},
    )
    dis = DisagreementReport(
        conflict_score=0.52,
        modality_jsd=0.41,
        mean_epistemic_uncertainty=0.25,
        hard_veto_conflicts=(),
        pairwise_dissents=(
            PairwiseDissent(
                modality_a="statistical",
                modality_b="graph",
                score_delta=0.57,
                weighted_conflict=0.36,
                reason_code="score_divergence",
                conflicting_evidence_refs=("env-1",),
            ),
        ),
        escalation_route="escalate_deep_investigation_and_human_review",
        summary_reasons=("stat vs graph divergence",),
    )
    ver = VerificationReport(
        passed=True,
        verified_claims=("c-1",),
        rejected_claims=(),
        invariant_checks={"conservation_ok": True},
        contradictions=(),
    )
    claim = ClaimRecord(
        claim_id="c-1",
        statement="Observed numeric delta exceeds baseline.",
        source_modality="statistical",
        evidence_refs=("env-1",),
        claimed_timestamp=as_of_ts - 10,
        financial_fields={"delta_usd_exact": "12500.50"},
    )
    return build_intelligence_verdict(
        verdict_id="ver-001",
        observation_id=obs_id,
        subject_id="proto_abc",
        as_of_ts=as_of_ts,
        model_bundle_id="bundle-v0",
        subsystem_verdicts={"graph": sv_graph, "statistical": sv_stat},
        disagreement=dis,
        verification=ver,
        claims=(claim,),
        overall_risk_score=0.61,
        overall_label="watch",
        overall_epistemic_uncertainty=0.25,
    )


class TestValidationAndADR001(unittest.TestCase):
    def test_exact_decimal_rejects_float_and_bool(self) -> None:
        with self.assertRaises(ValueError):
            validate_exact_decimal_str(12.34)
        with self.assertRaises(ValueError):
            validate_exact_decimal_str(True)
        with self.assertRaises(ValueError):
            validate_exact_decimal_str("NaN")
        with self.assertRaises(ValueError):
            validate_exact_decimal_str("Infinity")
        self.assertEqual(validate_exact_decimal_str(100), "100")
        self.assertEqual(validate_exact_decimal_str("1,234.50"), "1234.50")
        self.assertEqual(validate_exact_decimal_str(Decimal("42.005")), "42.005")

    def test_unit_and_non_negative_float_validation(self) -> None:
        self.assertEqual(validate_unit_float(0.0), 0.0)
        self.assertEqual(validate_unit_float(1.0), 1.0)
        self.assertEqual(validate_unit_float(-0.0), 0.0)
        for bad in (-0.01, 1.01, float("nan"), float("inf"), True, False, "0.5"):
            with self.assertRaises(ValueError):
                validate_unit_float(bad)
        self.assertEqual(validate_non_negative_float(3.5), 3.5)
        for bad in (-0.1, float("nan"), float("inf"), True):
            with self.assertRaises(ValueError):
                validate_non_negative_float(bad)

    def test_signal_observation_and_claim_reject_float_money(self) -> None:
        with self.assertRaises(ValueError):
            SignalObservation(
                observation_id="obs-bad",
                subject_id="proto_1",
                chain_id=1,
                event_time=100,
                observation_time=100,
                exact_amounts={"loss_usd": 100.5},  # type: ignore[dict-item]
            )
        with self.assertRaises(ValueError):
            ClaimRecord(
                claim_id="c-bad",
                statement="Amount check",
                source_modality="deterministic",
                financial_fields={"net": True},  # type: ignore[dict-item]
            )


class TestContractsRoundTripAndDeterminism(unittest.TestCase):
    def test_intelligence_verdict_round_trip_and_order_independent_hash(self) -> None:
        v1 = _make_sample_verdict()
        d1 = v1.to_dict()
        v1_rt = IntelligenceVerdict.from_dict(d1)
        self.assertEqual(v1_rt.verdict_sha256, v1.verdict_sha256)
        self.assertEqual(v1_rt.to_dict(), d1)

        # Reverse dict insertion order -> identical SHA-256
        sv_rev = {k: v1.subsystem_verdicts[k] for k in ("statistical", "graph")}
        v2 = build_intelligence_verdict(
            verdict_id=v1.verdict_id,
            observation_id=v1.observation_id,
            subject_id=v1.subject_id,
            as_of_ts=v1.as_of_ts,
            model_bundle_id=v1.model_bundle_id,
            subsystem_verdicts=sv_rev,
            disagreement=v1.disagreement,
            verification=v1.verification,
            claims=v1.claims,
            overall_risk_score=v1.overall_risk_score,
            overall_label=v1.overall_label,
            overall_epistemic_uncertainty=v1.overall_epistemic_uncertainty,
        )
        self.assertEqual(v1.verdict_sha256, v2.verdict_sha256)

    def test_subsystem_protocol_runtime_checkable(self) -> None:
        class DummySubsystem:
            modality = "statistical"

            def assess(self, observation: SignalObservation, *, as_of_ts: int) -> SubsystemVerdict:
                return SubsystemVerdict(
                    modality=self.modality,
                    risk_score=0.1,
                    confidence=0.8,
                    epistemic_uncertainty=0.2,
                    aleatoric_uncertainty=0.1,
                    label="normal",
                )

        self.assertIsInstance(DummySubsystem(), IntelligenceSubsystem)

    def test_signal_observation_three_clock_visibility(self) -> None:
        obs = SignalObservation(
            observation_id="obs-clock",
            subject_id="proto_x",
            chain_id=1,
            event_time=100,
            observation_time=120,
            publication_time=200,
        )
        self.assertFalse(obs.is_visible_at(110))
        self.assertFalse(obs.is_visible_at(150))  # publication_time=200 > 150
        self.assertTrue(obs.is_visible_at(200))

        obs_no_pub = SignalObservation(
            observation_id="obs-nopub",
            subject_id="proto_x",
            chain_id=1,
            event_time=100,
            observation_time=120,
            publication_time=None,
        )
        self.assertTrue(obs_no_pub.is_visible_at(150))
        self.assertFalse(obs_no_pub.is_visible_at(150, require_publication_time=True))

    def test_research_document_temporal_gate(self) -> None:
        doc_no_pub = ResearchDocument(
            doc_id="res-1",
            title="Undated advisory",
            source_url="https://example.org/advisory",
            source_type="public_disclosure",
            publication_time=None,
            acquisition_time=1000,
            content_text="Some text",
        )
        self.assertTrue(doc_no_pub.temporal_gate_blocked)
        self.assertFalse(doc_no_pub.is_visible_at(10_000))
        self.assertEqual(ResearchDocument.from_dict(doc_no_pub.to_dict()).content_sha256, doc_no_pub.content_sha256)

        doc_dated = ResearchDocument(
            doc_id="res-2",
            title="Dated research note",
            source_url="https://example.org/note",
            source_type="public_disclosure",
            publication_time=500,
            acquisition_time=1000,
            content_text="Observable pattern",
            extracted_mechanics=("sequence_anomaly",),
            testable_observables=("edge_burst",),
        )
        self.assertFalse(doc_dated.temporal_gate_blocked)
        self.assertFalse(doc_dated.is_visible_at(499))
        self.assertTrue(doc_dated.is_visible_at(500))

    def test_semantic_memory_anti_self_reinforcing_gate(self) -> None:
        # Default for ai_hypothesis without adjudication_id MUST be quarantined
        mem_q = SemanticMemoryEntry(
            memory_id="mem-1",
            memory_kind="conceptual",
            text="AI guessed pattern",
            provenance="ai_hypothesis",
            observation_time=100,
        )
        self.assertEqual(mem_q.adjudication_status, "quarantined")
        self.assertFalse(mem_q.is_visible_at(500))
        self.assertTrue(mem_q.is_visible_at(500, include_unvalidated=True))

        # Explicitly trying to mark AI hypothesis validated without adjudication_id MUST fail
        with self.assertRaises(ValueError):
            SemanticMemoryEntry(
                memory_id="mem-bad-1",
                memory_kind="episodic",
                text="Self-promoted AI guess",
                provenance="ai_hypothesis",
                adjudication_status="validated",
                adjudication_id=None,
                observation_time=100,
            )

        with self.assertRaises(ValueError):
            SemanticMemoryEntry(
                memory_id="mem-bad-2",
                memory_kind="conceptual",
                text="Self-promoted AI concept",
                provenance="adjudicated_hypothesis",
                adjudication_status="validated",
                adjudication_id="",
                observation_time=100,
            )

        # With adjudication_id it validates and round-trips cleanly
        mem_ok = SemanticMemoryEntry(
            memory_id="mem-ok",
            memory_kind="conceptual",
            text="Human-approved pattern",
            provenance="adjudicated_hypothesis",
            adjudication_id="adj-001",
            observation_time=100,
        )
        self.assertEqual(mem_ok.adjudication_status, "validated")
        self.assertTrue(mem_ok.is_visible_at(100))
        self.assertEqual(SemanticMemoryEntry.from_dict(mem_ok.to_dict()).to_dict(), mem_ok.to_dict())

    def test_learning_candidate_gate_and_bundle_round_trips(self) -> None:
        obs = SignalObservation(
            observation_id="obs-001",
            subject_id="proto_abc",
            chain_id=1,
            event_time=1_699_999_990,
            observation_time=1_700_000_000,
            blind_sanitized=True,
        )
        verdict = _make_sample_verdict()
        adj_ok = AdjudicationRecord(
            adjudication_id="adj-1",
            verdict_id=verdict.verdict_id,
            observation_id=obs.observation_id,
            decision="approved",
            reviewer_id="sec-lead",
            rationale="Confirmed on-chain invariant break",
            label_override="anomalous",
            verified_evidence_refs=("env-1",),
            created_ts=1_700_000_100,
        )
        adj_rej = AdjudicationRecord(
            adjudication_id="adj-2",
            verdict_id=verdict.verdict_id,
            observation_id=obs.observation_id,
            decision="rejected",
            reviewer_id="sec-lead",
            rationale="Benign cohort shift",
            created_ts=1_700_000_100,
        )

        # Cannot approve without verification
        with self.assertRaises(ValueError):
            LearningCandidate("cand-bad-1", obs, verdict, verification_passed=False, adjudication=adj_ok, status="approved_for_learning")
        # Cannot approve without adjudication
        with self.assertRaises(ValueError):
            LearningCandidate("cand-bad-2", obs, verdict, verification_passed=True, adjudication=None, status="approved_for_learning")
        # Cannot approve with rejected adjudication
        with self.assertRaises(ValueError):
            LearningCandidate("cand-bad-3", obs, verdict, verification_passed=True, adjudication=adj_rej, status="approved_for_learning")

        cand = LearningCandidate("cand-ok", obs, verdict, verification_passed=True, adjudication=adj_ok, status="approved_for_learning")
        self.assertEqual(LearningCandidate.from_dict(cand.to_dict()).to_dict(), cand.to_dict())

        bundle = ModelBundleManifest(
            bundle_id="bundle-v1",
            version="0.5.1",
            parent_bundle_id="bundle-v0",
            status="active",
            training_cutoff_ts=1_700_000_000,
            adjudication_ids=("adj-1",),
            component_hashes={"statistical": sha256_canonical("s1")},
            offline_eval_metrics={"retention_drop": 0.004},
            created_ts=1_700_000_200,
            promoted_ts=1_700_000_300,
        )
        self.assertEqual(ModelBundleManifest.from_dict(bundle.to_dict()).to_dict(), bundle.to_dict())

        ev = DegradationEvent(
            event_id="deg-1",
            bundle_id="bundle-v1",
            metric_name="benign_fpr",
            baseline_value=0.01,
            observed_value=0.14,
            threshold=0.03,
            delta=0.13,
            detected_ts=1_700_001_000,
            severity="critical",
            message="Benign FPR spike detected",
        )
        rep = DegradationReport(
            degraded=True,
            severity="critical",
            breached_metrics=("benign_fpr",),
            recommended_action="rollback",
            details=(ev,),
        )
        self.assertEqual(DegradationReport.from_dict(rep.to_dict()).to_dict(), rep.to_dict())


class TestBlindFeatureExtractionAndLeakageAudit(unittest.TestCase):
    def test_all_100_corpus_records_extract_clean_with_zero_leakage(self) -> None:
        files = sorted(CORPUS_DATA_DIR.glob("*.json"))
        self.assertTrue(files, "Expected corpus/data/*.json files")
        total = 0
        euler_checked = False
        for path in files:
            records = json.loads(path.read_text(encoding="utf-8"))
            for rec in records:
                total += 1
                obs = extract_signal_from_corpus_record(
                    rec,
                    as_of_ts=1_800_000_000,
                    anonymize_protocol=True,
                )
                assert_blind_observation_clean(obs)
                serialized = json.dumps(obs.to_dict(), sort_keys=True).lower()
                self.assertNotIn("recovered_usd_exact", serialized)
                self.assertNotIn("attack_vectors", serialized)
                self.assertNotIn("evidence_gaps", serialized)
                self.assertEqual(obs.raw_evidence_texts, ())
                if rec.get("incident_id") == "hist-euler-2023":
                    euler_checked = True
                    # Protocol name must be anonymized & post-hoc recovery amount absent
                    self.assertNotIn("euler", serialized)
                    self.assertNotIn("197000000", serialized)
                    self.assertNotIn("donatetoreserves", serialized)
                    self.assertNotIn("checkliquidity", serialized)
        self.assertEqual(total, 100)
        self.assertTrue(euler_checked)

    def test_watchdog_feature_extraction_strips_triage_and_keeps_exact_balance(self) -> None:
        raw_obs = {
            "observation_id": "obs-wd-1",
            "chain": "ethereum",
            "provenance": "live_observed",
            "observed_ts": 1_700_000_000,
            "payload": {
                "chain": "ethereum",
                "chain_id": 1,
                "block_timestamp": 1_699_999_990,
                "deployer": "0x1111111111111111111111111111111111111111",
                "contract_address": "0x2222222222222222222222222222222222222222",
                "deployer_nonce": 4,
                "deployer_balance_wei": "1234567890123456789",
                "code_size": 2400,
                "creation_size": 2900,
                "unreviewed_heuristic_alert": True,
                "triage": {"label": "CRITICAL", "score": 95},
                "attack_vectors": ["flash_loan_manipulation"],
                "feature_vector": {
                    "delegatecall_count": 1,
                    "is_proxy": False,
                    "score": 99,
                    "label": "exploit",
                },
            },
        }
        obs = extract_signal_from_watchdog_features(raw_obs, as_of_ts=1_700_000_000)
        assert_blind_observation_clean(obs)
        self.assertEqual(obs.provenance_class, "live_mainnet_observed")
        self.assertEqual(obs.exact_amounts["deployer_balance_wei"], "1234567890123456789")
        self.assertEqual(obs.numeric_features["code_size"], 2400.0)
        self.assertEqual(obs.numeric_features["delegatecall_count"], 1.0)
        self.assertEqual(obs.numeric_features["is_proxy"], 0.0)
        self.assertNotIn("score", obs.numeric_features)
        self.assertNotIn("triage", obs.to_dict())

    def test_envelope_extraction_enforces_three_clocks_and_drops_reorg(self) -> None:
        e_visible = build_evidence_envelope(
            evidence_id="env-vis",
            source_type="rpc_deployment_observation",
            source_reference="rpc:ethereum:100:tx:0xabc",
            chain_id=1,
            event_time=1000,
            observation_time=1005,
            acquisition_time=1006,
            payload={"tx_count": 12, "code_size": 500, "deployer": "0xaaa", "contract_address": "0xbbb"},
        )
        e_reorg = mark_reorg_superseded(
            e_visible,
            new_evidence_id="env-reorg",
            replacement_block_hash="0xdef",
            timestamp=1010,
        )
        e_retro = build_evidence_envelope(
            evidence_id="env-retro",
            source_type="public_disclosure",
            source_reference="https://example.org/post",
            chain_id=1,
            event_time=1000,
            observation_time=1010,
            publication_time=1020,
            acquisition_time=1010,
            payload={"is_retrospective": True},
        )
        e_nopub = build_evidence_envelope(
            evidence_id="env-nopub",
            source_type="public_disclosure",
            source_reference="https://example.org/undated",
            chain_id=1,
            event_time=1000,
            observation_time=1010,
            publication_time=None,
            acquisition_time=1010,
            payload={},
        )
        e_future = build_evidence_envelope(
            evidence_id="env-future",
            source_type="rpc_block_observation",
            source_reference="rpc:ethereum:105",
            chain_id=1,
            event_time=2000,
            observation_time=2001,
            acquisition_time=2001,
            payload={"tx_count": 999},
        )
        e_valid_disc = build_evidence_envelope(
            evidence_id="env-disc-ok",
            source_type="public_disclosure",
            source_reference="https://example.org/alert",
            chain_id=1,
            event_time=1000,
            observation_time=1050,
            publication_time=1040,
            acquisition_time=1050,
            payload={},
        )

        obs = extract_signal_from_envelopes(
            [e_visible, e_reorg, e_retro, e_nopub, e_future, e_valid_disc],
            subject_id="proto_env",
            chain_id=1,
            as_of_ts=1500,
        )
        assert_blind_observation_clean(obs)
        self.assertEqual(set(obs.envelope_ids), {"env-vis", "env-disc-ok"})
        self.assertEqual(obs.numeric_features["visible_envelope_count"], 2.0)
        self.assertEqual(obs.numeric_features["tx_count_sum"], 12.0)

    def test_sanitize_and_leakage_audit_catch_injected_leaks(self) -> None:
        leaky = SignalObservation(
            observation_id="obs-leaky",
            subject_id="proto_ok",
            chain_id=1,
            event_time=100,
            observation_time=100,
            numeric_features={"reentrancy_flag": 1.0, "tx_count": 5.0},
            categorical_features={"attack_vectors": "flash_loan_manipulation", "chain": "ethereum"},
            sequence_tokens=("swap", "future_step"),
            sequence_timestamps=(100, 999),
            graph_edges=(
                {"source": "a", "target": "b", "edge_type": "call", "observed_at": 100, "note": "exploit"},
                {"source": "a", "target": "c", "edge_type": "call", "observed_at": 999},
            ),
            raw_evidence_texts=("Normal block observed", "Root cause was flash loan exploit"),
            exact_amounts={"recovered_usd_exact": "500.00", "value_wei": "1000"},
            blind_sanitized=False,
        )
        with self.assertRaises(ValueError):
            assert_blind_observation_clean(leaky)

        clean = sanitize_blind_observation(leaky, as_of_ts=200)
        assert_blind_observation_clean(clean)
        self.assertEqual(clean.numeric_features, {"tx_count": 5.0})
        self.assertEqual(clean.categorical_features, {"chain": "ethereum"})
        self.assertEqual(clean.sequence_tokens, ("swap",))
        self.assertEqual(len(clean.graph_edges), 1)
        self.assertNotIn("note", clean.graph_edges[0])
        self.assertEqual(clean.raw_evidence_texts, ("Normal block observed",))
        self.assertEqual(clean.exact_amounts, {"value_wei": "1000"})


class TestAdversarialRegressionsContractsFeatures(unittest.TestCase):
    def test_model_bundle_manifest_requires_and_verifies_sha256(self) -> None:
        b = ModelBundleManifest(
            bundle_id="b-sha",
            version="0.5.1",
            parent_bundle_id=None,
            status="candidate",
            training_cutoff_ts=1000,
            created_ts=1000,
        )
        d = b.to_dict()
        # Missing / empty bundle_sha256 rejected by default
        d_missing = dict(d)
        del d_missing["bundle_sha256"]
        with self.assertRaises(ValueError):
            ModelBundleManifest.from_dict(d_missing)
        d_empty = dict(d, bundle_sha256="")
        with self.assertRaises(ValueError):
            ModelBundleManifest.from_dict(d_empty)
        # Explicit opt-out allowed
        self.assertEqual(ModelBundleManifest.from_dict(d_missing, require_sha256=False).bundle_sha256, b.bundle_sha256)
        # Tampered SHA-256 rejected
        d_tampered = dict(d, bundle_sha256="0" * 64)
        with self.assertRaises(ValueError):
            ModelBundleManifest.from_dict(d_tampered)

    def test_from_dict_rejects_bool_and_float_ints(self) -> None:
        with self.assertRaises(ValueError):
            SignalObservation.from_dict({"observation_id": "o", "subject_id": "s", "chain_id": True, "observation_time": 10})
        with self.assertRaises(ValueError):
            SignalObservation.from_dict({"observation_id": "o", "subject_id": "s", "chain_id": 1, "observation_time": 10.5})
        with self.assertRaises(ValueError):
            ResearchDocument.from_dict({
                "doc_id": "r", "title": "t", "source_url": "https://x.y", "source_type": "public_disclosure",
                "acquisition_time": True, "content_text": "hi",
            })
        with self.assertRaises(ValueError):
            SemanticMemoryEntry.from_dict({
                "memory_id": "m", "memory_kind": "episodic", "text": "ok", "observation_time": 10.0,
            })
        with self.assertRaises(ValueError):
            AdjudicationRecord.from_dict({
                "adjudication_id": "a", "verdict_id": "v", "observation_id": "o",
                "decision": "approved", "reviewer_id": "r", "rationale": "ok", "created_ts": False,
            })
        with self.assertRaises(ValueError):
            DegradationEvent.from_dict({
                "event_id": "e", "bundle_id": "b", "metric_name": "fpr",
                "baseline_value": 0.01, "observed_value": 0.2, "threshold": 0.05, "delta": 0.19,
                "detected_ts": 100.5,
            })

    def test_semantic_memory_honors_temporal_gate_blocked_flag(self) -> None:
        m = SemanticMemoryEntry(
            memory_id="mem-blk",
            memory_kind="episodic",
            text="Blocked entry",
            provenance="verified_observation",
            observation_time=100,
            publication_time=100,
            observable_features={"temporal_gate_blocked": True},
        )
        self.assertFalse(m.is_visible_at(9999))

    def test_recursive_edge_sanitization_and_timestamp_keys_and_iso_envelopes(self) -> None:
        obs = SignalObservation(
            observation_id="obs-deep",
            subject_id="proto_ok",
            chain_id=1,
            event_time=100,
            observation_time=100,
            graph_edges=(
                {
                    "source": "a",
                    "target": "b",
                    "timestamp": 100,
                    "meta": {"nested": [{"note": "exploit", "safe": "ok"}, "flash loan"]},
                },
                {"source": "a", "target": "c", "event_time": 999},  # future event_time
                {"source": "a", "target": "d", "timestamp": True},  # bool ts
                {"source": "a", "target": "e"},  # missing ts
            ),
            blind_sanitized=False,
        )
        clean = sanitize_blind_observation(obs, as_of_ts=200)
        assert_blind_observation_clean(clean)
        self.assertEqual(len(clean.graph_edges), 1)
        self.assertEqual(clean.graph_edges[0]["meta"]["nested"], [{"safe": "ok"}])

        # ISO-8601 observation_time inside envelope dict must parse cleanly
        env_iso = {
            "evidence_id": "env-iso",
            "source_type": "rpc_block_observation",
            "chain_id": 1,
            "event_time": "2023-03-13T08:56:00Z",
            "observation_time": "2023-03-13T08:57:00Z",
            "publication_time": None,
            "verification_status": "runtime_observed",
            "payload": {"tx_count": 7},
        }
        obs_iso = extract_signal_from_envelopes(
            [env_iso],
            subject_id="proto_iso",
            chain_id=1,
            as_of_ts=1_678_700_000,
        )
        self.assertEqual(obs_iso.envelope_ids, ("env-iso",))
        self.assertEqual(obs_iso.numeric_features["tx_count_sum"], 7.0)


if __name__ == "__main__":
    unittest.main()
