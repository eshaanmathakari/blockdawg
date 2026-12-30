"""Unit tests for StatisticalIntelligence and TemporalIntelligence (Slice A).

Run strictly with:
    python3 -B -S -m unittest -v intelligence/test_stat_temporal.py
"""

from __future__ import annotations

import copy
import math
import unittest

from intelligence.contracts import IntelligenceSubsystem, SignalObservation
from intelligence.statistical import (
    StatisticalIntelligence,
    chi2_survival,
    jensen_shannon_divergence,
    population_stability_index,
)
from intelligence.temporal import (
    TEMPORAL_STATES,
    TemporalIntelligence,
    compute_burstiness,
)


def _make_obs(
    obs_id: str,
    *,
    subject_id: str = "subj-1",
    cohort_id: str = "defi-pool",
    ts: int = 1_700_000_000,
    numeric: dict[str, float] | None = None,
    categorical: dict[str, str] | None = None,
    seq_tokens: tuple[str, ...] = (),
    seq_ts: tuple[int, ...] = (),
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
        cohort_id=cohort_id,
        provenance_class="controlled_synthetic_control",
        blind_sanitized=True,
    )


class TestStatisticalMathHelpers(unittest.TestCase):
    def test_chi2_survival_reference_values(self) -> None:
        # P(chi2_2 >= 0) = 1.0, P(chi2_2 >= 5.991) ~ 0.05, P(chi2_2 >= 9.210) ~ 0.01
        self.assertAlmostEqual(chi2_survival(0.0, 2), 1.0, places=6)
        self.assertAlmostEqual(chi2_survival(5.99146, 2), 0.05, places=3)
        self.assertAlmostEqual(chi2_survival(9.21034, 2), 0.01, places=3)
        # P(chi2_4 >= 9.4877) ~ 0.05
        self.assertAlmostEqual(chi2_survival(9.48773, 4), 0.05, places=3)
        # Large df tail
        self.assertLess(chi2_survival(80.0, 10), 1e-6)
        self.assertGreater(chi2_survival(10.0, 10), 0.3)

    def test_jsd_and_psi_properties(self) -> None:
        p = [0.25, 0.25, 0.25, 0.25]
        q = [0.97, 0.01, 0.01, 0.01]
        self.assertAlmostEqual(jensen_shannon_divergence(p, p), 0.0, places=6)
        self.assertAlmostEqual(population_stability_index(p, p), 0.0, places=6)
        self.assertGreater(jensen_shannon_divergence(p, q), 0.45)
        self.assertLessEqual(jensen_shannon_divergence(p, q), 1.0)
        self.assertAlmostEqual(
            jensen_shannon_divergence([1.0, 0.0, 0.0, 0.0], [0.0, 1.0, 0.0, 0.0]),
            1.0,
            places=6,
        )
        self.assertGreater(population_stability_index(q, p), 1.0)


class TestStatisticalIntelligence(unittest.TestCase):
    def _trained_model(self) -> StatisticalIntelligence:
        stat = StatisticalIntelligence(min_samples=6, fast_half_life=6.0, slow_half_life=48.0)
        self.assertIsInstance(stat, IntelligenceSubsystem)
        self.assertEqual(stat.modality, "statistical")

        base_ts = 1_700_000_000
        # Deterministic correlated normal data: f2 ~ 2 * f1 + small noise
        for i in range(40):
            f1 = 10.0 + ((i % 7) - 3) * 0.4
            f2 = 2.0 * f1 + ((i % 5) - 2) * 0.25
            f3 = 50.0 + ((i % 9) - 4) * 0.8
            subj = f"subj-{(i % 6) + 1}"
            stat.update(
                _make_obs(
                    f"norm-{i}",
                    subject_id=subj,
                    ts=base_ts + i * 60,
                    numeric={"f1": f1, "f2": f2, "f3": f3},
                    categorical={"op_kind": "standard_call" if i % 4 != 0 else "batch_call"},
                )
            )
        return stat

    def test_protocol_and_as_of_visibility_gating(self) -> None:
        stat = self._trained_model()
        future = _make_obs(
            "future-1",
            ts=2_000_000_000,
            numeric={"f1": 99.0, "f2": -50.0, "f3": 500.0},
        )
        verdict = stat.assess(future, as_of_ts=1_700_010_000)
        self.assertEqual(verdict.label, "abstain")
        self.assertEqual(verdict.epistemic_uncertainty, 1.0)
        self.assertEqual(verdict.confidence, 0.0)
        self.assertIn("observation_not_visible_at_as_of", verdict.reasons)

    def test_insufficient_baseline_abstains_honestly(self) -> None:
        stat = StatisticalIntelligence(min_samples=8)
        obs = _make_obs("only-1", numeric={"f1": 1.0, "f2": 2.0})
        verdict = stat.assess(obs, as_of_ts=1_700_000_100)
        self.assertEqual(verdict.label, "abstain")
        self.assertGreaterEqual(verdict.epistemic_uncertainty, 0.85)
        self.assertLessEqual(verdict.confidence, 0.2)

    def test_detects_in_dist_normal_vs_ood_and_correlation_breaking_anomaly(self) -> None:
        stat = self._trained_model()
        ts = 1_700_010_000

        # Normal in-distribution point
        v_norm = stat.assess(
            _make_obs(
                "check-norm",
                subject_id="subj-1",
                ts=ts,
                numeric={"f1": 10.2, "f2": 20.4, "f3": 50.5},
                categorical={"op_kind": "standard_call"},
            ),
            as_of_ts=ts,
        )
        self.assertEqual(v_norm.label, "normal")
        self.assertLess(v_norm.risk_score, 0.35)

        # Extreme out-of-distribution anomaly with unseen category
        v_anom = stat.assess(
            _make_obs(
                "check-anom",
                subject_id="fresh-actor",
                ts=ts,
                numeric={"f1": 35.0, "f2": -10.0, "f3": 140.0},
                categorical={"op_kind": "never_seen_pattern"},
            ),
            as_of_ts=ts,
        )
        self.assertIn(v_anom.label, {"anomalous", "critical"})
        self.assertGreater(v_anom.risk_score, 0.75)
        self.assertGreater(v_anom.metrics["mahalanobis_d2"], 20.0)
        self.assertGreater(v_anom.metrics["categorical_surprise"], 0.65)
        # Epistemic uncertainty must be strictly higher on OOD vs in-distribution!
        self.assertGreater(v_anom.epistemic_uncertainty, v_norm.epistemic_uncertainty)

        # Subtle correlation-breaking point: marginal values are near mean (~11, ~18),
        # yet f2 ~ 2*f1 is broken (expected ~22, observed 17)!
        v_corr = stat.assess(
            _make_obs(
                "check-corr",
                subject_id="subj-2",
                ts=ts,
                numeric={"f1": 11.2, "f2": 17.5, "f3": 50.2},
                categorical={"op_kind": "standard_call"},
            ),
            as_of_ts=ts,
        )
        self.assertGreater(v_corr.metrics["mahalanobis_d2"], v_norm.metrics["mahalanobis_d2"] * 5.0)
        self.assertGreater(v_corr.risk_score, v_norm.risk_score + 0.3)

    def test_benign_regime_shift_vs_isolated_anomaly(self) -> None:
        stat = self._trained_model()
        base_ts = 1_700_020_000

        # Smooth cohort-wide upward shift across 6 DISTINCT established subjects
        for step in range(18):
            subj = f"subj-{(step % 6) + 1}"
            shift = 6.0  # strong shift vs slow baseline std (~1.0)
            stat.update(
                _make_obs(
                    f"shift-{step}",
                    subject_id=subj,
                    ts=base_ts + step * 60,
                    numeric={"f1": 10.0 + shift + ((step % 3) - 1) * 0.2,
                             "f2": 20.0 + 2.0 * shift + ((step % 3) - 1) * 0.2,
                             "f3": 50.0 + shift * 1.5},
                    categorical={"op_kind": "standard_call"},
                )
            )

        # A peer moving WITH the shifted cohort must be labeled benign_regime_shift!
        v_shift = stat.assess(
            _make_obs(
                "peer-shifted",
                subject_id="subj-1",
                ts=base_ts + 2000,
                numeric={"f1": 16.0, "f2": 32.0, "f3": 59.0},
                categorical={"op_kind": "standard_call"},
            ),
            as_of_ts=base_ts + 2000,
        )
        self.assertEqual(v_shift.label, "benign_regime_shift")
        self.assertLessEqual(v_shift.risk_score, 0.35)
        self.assertGreaterEqual(v_shift.metrics["cohort_diffusion_ratio"], 0.45)

        # Meanwhile, an isolated extreme outlier FAR from the new fast regime is STILL flagged!
        v_iso = stat.assess(
            _make_obs(
                "isolated-outlier",
                subject_id="fresh-x",
                ts=base_ts + 2000,
                numeric={"f1": 55.0, "f2": -15.0, "f3": 200.0},
                categorical={"op_kind": "never_seen_pattern"},
            ),
            as_of_ts=base_ts + 2000,
        )
        self.assertIn(v_iso.label, {"anomalous", "critical"})
        self.assertGreater(v_iso.risk_score, 0.75)

    def test_epistemic_uncertainty_drops_with_more_samples_and_cohort_fallback(self) -> None:
        stat = StatisticalIntelligence(min_samples=4)
        base_ts = 1_700_000_000
        for i in range(6):
            stat.update(_make_obs(f"s-{i}", cohort_id="c1", ts=base_ts + i, numeric={"x": 10.0 + (i % 3) * 0.1}))
        v_early = stat.assess(_make_obs("e", cohort_id="c1", ts=base_ts + 10, numeric={"x": 10.1}), as_of_ts=base_ts + 10)

        for i in range(6, 50):
            stat.update(_make_obs(f"s-{i}", cohort_id="c1", ts=base_ts + i, numeric={"x": 10.0 + (i % 3) * 0.1}))
        v_late = stat.assess(_make_obs("l", cohort_id="c1", ts=base_ts + 60, numeric={"x": 10.1}), as_of_ts=base_ts + 60)

        self.assertLess(v_late.epistemic_uncertainty, v_early.epistemic_uncertainty)

        # Unseen cohort uses global_fallback with higher epistemic uncertainty
        v_unseen_cohort = stat.assess(
            _make_obs("uc", cohort_id="brand_new_cohort", ts=base_ts + 60, numeric={"x": 10.1}),
            as_of_ts=base_ts + 60,
        )
        self.assertEqual(v_unseen_cohort.metrics["baseline_scope"], "global_fallback")
        self.assertGreater(v_unseen_cohort.epistemic_uncertainty, v_late.epistemic_uncertainty)

    def test_assess_is_side_effect_free_and_weight_clamping(self) -> None:
        stat = self._trained_model()
        before = stat.to_state_dict()
        # Multiple assess calls must never mutate state!
        stat.assess(_make_obs("p1", ts=1_700_010_000, numeric={"f1": 999.0, "f2": -999.0, "f3": 999.0}), as_of_ts=1_700_010_000)
        after = stat.to_state_dict()
        self.assertEqual(before["state_sha256"], after["state_sha256"])

        # Huge weight is clamped to max_weight=1.0
        stat.update(_make_obs("poison", ts=1_700_010_001, numeric={"f1": 100.0, "f2": 100.0, "f3": 100.0}), weight=1000.0)
        delta_count = stat._cohorts["__global__"].sample_count - 40.0
        self.assertAlmostEqual(delta_count, 1.0, places=4)

    def test_platt_calibration_and_serialization_integrity(self) -> None:
        stat = self._trained_model()
        cal = stat.update_calibration(
            raw_scores=[0.1, 0.2, 0.15, 0.8, 0.85, 0.9],
            labels=[0, 0, 0, 1, 1, 1],
            max_steps=40,
        )
        self.assertEqual(cal["calibration_samples"], 6.0)

        state = stat.to_state_dict()
        restored = StatisticalIntelligence.from_state_dict(state)
        self.assertEqual(restored.to_state_dict()["state_sha256"], state["state_sha256"])

        probe = _make_obs("probe", ts=1_700_010_000, numeric={"f1": 15.0, "f2": 12.0, "f3": 60.0})
        self.assertEqual(
            stat.assess(probe, as_of_ts=1_700_010_000).to_dict(),
            restored.assess(probe, as_of_ts=1_700_010_000).to_dict(),
        )

        # Tampering with serialized state MUST raise ValueError
        tampered = copy.deepcopy(state)
        tampered["calibration"]["platt_b"] = 3.99
        with self.assertRaises(ValueError):
            StatisticalIntelligence.from_state_dict(tampered)


class TestTemporalIntelligence(unittest.TestCase):
    def test_burstiness_helper(self) -> None:
        # Strictly periodic timestamps -> B = -1.0
        b_per, ooo, _, _ = compute_burstiness([0, 10, 20, 30, 40, 50])
        self.assertFalse(ooo)
        self.assertAlmostEqual(b_per, -1.0, places=5)

        # Bursty timestamps (many 1s gaps, one huge 1000s gap) -> B > 0.4
        b_burst, ooo2, _, _ = compute_burstiness([0, 1, 2, 3, 4, 1004, 1005, 1006])
        self.assertFalse(ooo2)
        self.assertGreater(b_burst, 0.4)

        # Out-of-order flagged
        _, ooo3, _, _ = compute_burstiness([10, 5, 20])
        self.assertTrue(ooo3)

    def _trained_temporal(self) -> TemporalIntelligence:
        temp = TemporalIntelligence(min_episodes=4, bocpd_hazard=0.05)
        self.assertIsInstance(temp, IntelligenceSubsystem)
        self.assertEqual(temp.modality, "temporal")
        self.assertEqual(len(TEMPORAL_STATES), 4)

        base_ts = 1_700_000_000
        normal_seqs = [
            ("INIT", "READ", "CHECK", "WRITE", "DONE"),
            ("INIT", "READ", "READ", "CHECK", "WRITE", "DONE"),
            ("INIT", "CHECK", "READ", "WRITE", "DONE"),
        ]
        for i in range(24):
            seq = normal_seqs[i % len(normal_seqs)]
            # Regular ~10s spacing
            seq_ts = tuple(base_ts + i * 100 + j * 10 for j in range(len(seq)))
            temp.update_normal(
                _make_obs(
                    f"t-norm-{i}",
                    ts=base_ts + i * 100,
                    seq_tokens=seq,
                    seq_ts=seq_ts,
                )
            )
        return temp

    def test_as_of_gating_and_insufficient_baseline_abstention(self) -> None:
        fresh = TemporalIntelligence(min_episodes=5)
        obs = _make_obs("t-0", seq_tokens=("A", "B", "C"))
        v_abs = fresh.assess(obs, as_of_ts=1_700_000_100)
        self.assertEqual(v_abs.label, "abstain")
        self.assertGreaterEqual(v_abs.epistemic_uncertainty, 0.85)

        temp = self._trained_temporal()
        future = _make_obs("t-future", ts=2_000_000_000, seq_tokens=("X", "Y", "Z"))
        v_fut = temp.assess(future, as_of_ts=1_700_050_000)
        self.assertEqual(v_fut.label, "abstain")
        self.assertIn("observation_not_visible_at_as_of", v_fut.reasons)

    def test_ppm_surprisal_catches_unseen_sequence_without_hardcoded_rules(self) -> None:
        temp = self._trained_temporal()
        ts = 1_700_010_000

        v_norm = temp.assess(
            _make_obs(
                "probe-norm",
                ts=ts,
                seq_tokens=("INIT", "READ", "CHECK", "WRITE", "DONE"),
                seq_ts=(ts, ts + 10, ts + 20, ts + 30, ts + 40),
            ),
            as_of_ts=ts,
        )
        self.assertEqual(v_norm.label, "normal")
        self.assertLess(v_norm.metrics["mean_surprisal_bits"], 2.0)

        # Completely unseen multi-step sequence + bursty timing
        v_novel = temp.assess(
            _make_obs(
                "probe-novel",
                ts=ts,
                seq_tokens=("STAGE_A", "LOOP_X", "INVOKE_Y", "LOOP_X", "EXIT_Z", "EXIT_Z"),
                seq_ts=(ts, ts + 1, ts + 2, ts + 3, ts + 500, ts + 501),
            ),
            as_of_ts=ts,
        )
        self.assertIn(v_novel.label, {"anomalous", "critical"})
        self.assertGreater(v_novel.metrics["mean_surprisal_bits"], v_norm.metrics["mean_surprisal_bits"] + 2.0)
        self.assertGreater(v_novel.epistemic_uncertainty, v_norm.epistemic_uncertainty)
        self.assertIn("sequence_transition_surprise", v_novel.hypothesis_tags)
        self.assertFalse(v_novel.metrics["hmm_trained"])

    def test_cusum_and_bocpd_detect_abrupt_scalar_shift(self) -> None:
        temp = TemporalIntelligence(min_episodes=5, bocpd_hazard=0.04, cusum_threshold_sigma=3.5)
        base_ts = 1_700_000_000
        for i in range(25):
            val = 10.0 + ((i % 5) - 2) * 0.2
            temp.update_normal(_make_obs(f"sc-{i}", ts=base_ts + i, numeric={"rate": val}))

        # Stable point produces no change point
        v_ok = temp.assess(_make_obs("sc-ok", ts=base_ts + 30, numeric={"rate": 10.1}), as_of_ts=base_ts + 30)
        self.assertFalse(v_ok.metrics["cusum_alarm"])
        self.assertFalse(v_ok.metrics["bocpd_change_detected"])
        self.assertLess(v_ok.risk_score, 0.35)

        # Abrupt jump triggers BOCPD change-point / short-run collapse AND high CUSUM
        v_jump = temp.assess(_make_obs("sc-jump", ts=base_ts + 31, numeric={"rate": 25.0}), as_of_ts=base_ts + 31)
        self.assertTrue(v_jump.metrics["cusum_alarm"] or v_jump.metrics["bocpd_change_detected"])
        self.assertGreater(v_jump.metrics["bocpd_short_run_mass"], 0.45)
        self.assertLess(v_jump.metrics["bocpd_map_run_length"], 5)
        self.assertGreater(v_jump.risk_score, 0.55)

        # Verify observe_stream_point helper advances run length drop on sustained jump
        diag1 = temp.observe_stream_point(25.0, cohort_id="defi-pool")
        self.assertTrue(diag1["bocpd"]["bocpd_change_detected"] or diag1["cusum"]["alarm"])

    def test_four_state_hmm_llr_learned_from_validated_episodes(self) -> None:
        temp = self._trained_temporal()
        ts = 1_700_010_000

        # Teach anomalous HMM strictly from validated episodes (generic tokens)
        anom_seq = ("PREP_1", "PREP_2", "PIVOT", "EXTRACT_1", "EXTRACT_2")
        for i in range(6):
            temp.update_validated_episode(
                _make_obs(f"val-anom-{i}", ts=ts + i, seq_tokens=anom_seq),
                is_anomalous=True,
            )

        v_anom = temp.assess(_make_obs("eval-anom", ts=ts + 20, seq_tokens=anom_seq), as_of_ts=ts + 20)
        v_norm = temp.assess(
            _make_obs("eval-norm", ts=ts + 20, seq_tokens=("INIT", "READ", "CHECK", "WRITE", "DONE")),
            as_of_ts=ts + 20,
        )
        self.assertTrue(v_anom.metrics["hmm_trained"])
        self.assertGreater(v_anom.metrics["hmm_llr_per_token"], 0.5)
        self.assertLess(v_norm.metrics["hmm_llr_per_token"], -0.5)
        self.assertGreater(v_anom.risk_score, v_norm.risk_score + 0.5)

        # Verify continual learning retained normal behavior after anomalous episode updates
        self.assertEqual(v_norm.label, "normal")

    def test_assess_side_effect_free_and_serialization_integrity(self) -> None:
        temp = self._trained_temporal()
        temp.update_validated_episode(
            _make_obs("val-a", ts=1_700_010_000, seq_tokens=("S1", "S2", "S3", "S4")),
            is_anomalous=True,
        )
        before = temp.to_state_dict()
        probe = _make_obs(
            "probe-ser",
            ts=1_700_010_010,
            seq_tokens=("S1", "S2", "S3", "S4"),
            seq_ts=(1_700_010_010, 1_700_010_011, 1_700_010_012, 1_700_010_100),
        )
        v1 = temp.assess(probe, as_of_ts=1_700_010_010)
        after = temp.to_state_dict()
        self.assertEqual(before["state_sha256"], after["state_sha256"])

        restored = TemporalIntelligence.from_state_dict(before)
        self.assertEqual(restored.to_state_dict()["state_sha256"], before["state_sha256"])
        v2 = restored.assess(probe, as_of_ts=1_700_010_010)
        self.assertEqual(v1.to_dict(), v2.to_dict())

        # Tampered state MUST raise ValueError
        tampered = copy.deepcopy(before)
        tampered["params"]["bocpd_hazard"] = 0.49
        with self.assertRaises(ValueError):
            TemporalIntelligence.from_state_dict(tampered)

        # Missing / blank state_sha256 MUST fail closed
        missing_sha = copy.deepcopy(before)
        del missing_sha["state_sha256"]
        with self.assertRaises(ValueError):
            TemporalIntelligence.from_state_dict(missing_sha)
        blank_sha = copy.deepcopy(before)
        blank_sha["state_sha256"] = ""
        with self.assertRaises(ValueError):
            TemporalIntelligence.from_state_dict(blank_sha)

    def test_adversarial_nan_inf_overflow_and_ppm_key_collision(self) -> None:
        import json
        from intelligence.temporal import _BOCPDState, _PPMModel

        # 1. PPM context key collision resistance
        self.assertNotEqual(_PPMModel._ctx_key(["a\x1fb"]), _PPMModel._ctx_key(["a", "b"]))

        # 2. BOCPD rejects NaN/Inf without corrupting state
        bocpd = _BOCPDState()
        bocpd.update(1.0)
        snap_before = bocpd.to_dict()
        for bad in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(ValueError):
                bocpd.evaluate(bad)
            with self.assertRaises(ValueError):
                bocpd.update(bad)
        self.assertEqual(bocpd.to_dict(), snap_before)

        # 3. Extreme finite values (1e200) must NOT overflow or break JSON serialization
        temp = TemporalIntelligence(min_episodes=4)
        base_ts = 1_700_000_000
        for i in range(6):
            temp.update_normal(_make_obs(f"ext-{i}", ts=base_ts + i, numeric={"x": 10.0 + i * 0.1}))
        temp.update_normal(_make_obs("ext-huge", ts=base_ts + 10, numeric={"x": 1e200, "y": -1e200}))
        verdict = temp.assess(
            _make_obs("ext-probe", ts=base_ts + 11, numeric={"x": 1e200, "y": 1e200}),
            as_of_ts=base_ts + 11,
        )
        self.assertTrue(math.isfinite(verdict.risk_score))
        # Must remain strictly JSON-compliant (no inf/nan!)
        serialized = temp.to_state_dict()
        json.dumps(serialized, allow_nan=False)
        restored = TemporalIntelligence.from_state_dict(serialized)
        self.assertEqual(restored.to_state_dict()["state_sha256"], serialized["state_sha256"])

        # observe_stream_point rejects NaN/Inf
        with self.assertRaises(ValueError):
            temp.observe_stream_point(float("nan"), cohort_id="defi-pool")
        with self.assertRaises(ValueError):
            temp.observe_stream_point(float("inf"), cohort_id="defi-pool")


class TestStatisticalAdversarialRegressions(unittest.TestCase):
    def test_fail_closed_nan_inf_mismatch_and_large_df(self) -> None:
        from intelligence.statistical import _FeatureState, _mahalanobis_sq

        # chi2_survival rejects NaN/Inf & handles df > 1000 via Wilson-Hilferty
        for bad in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(ValueError):
                chi2_survival(bad, 3)
        self.assertAlmostEqual(chi2_survival(2000.0, 2000), 0.50, places=2)
        self.assertLess(chi2_survival(2500.0, 2000), 1e-6)
        self.assertGreater(chi2_survival(1500.0, 2000), 0.999999)

        # JSD / PSI reject NaN, Inf, negatives, and length mismatches
        with self.assertRaises(ValueError):
            jensen_shannon_divergence([0.5, 0.5], [1.0])
        with self.assertRaises(ValueError):
            jensen_shannon_divergence([float("nan"), 0.5], [0.5, 0.5])
        with self.assertRaises(ValueError):
            population_stability_index([0.5, 0.5], [0.2, 0.3, 0.5])
        with self.assertRaises(ValueError):
            population_stability_index([float("inf"), 0.5], [0.5, 0.5])

        # _mahalanobis_sq rejects NaN and stays finite on 1e200
        with self.assertRaises(ValueError):
            _mahalanobis_sq([float("nan")], [[1.0]], 0.0)
        d2_huge = _mahalanobis_sq([1e200, -1e200], [[1.0, 0.0], [0.0, 1.0]], 0.0)
        self.assertTrue(math.isfinite(d2_huge))
        self.assertEqual(d2_huge, 1e300)

        # Calibration rejects NaN
        stat = StatisticalIntelligence(min_samples=4)
        with self.assertRaises(ValueError):
            stat.update_calibration([float("nan")], [1])
        stat.calibration_samples = 5
        stat.platt_a = float("nan")
        with self.assertRaises(ValueError):
            stat._calibrate(0.5)

        # Missing / blank state_sha256 fails closed
        stat_ok = StatisticalIntelligence(min_samples=4)
        state = stat_ok.to_state_dict()
        missing = copy.deepcopy(state)
        del missing["state_sha256"]
        with self.assertRaises(ValueError):
            StatisticalIntelligence.from_state_dict(missing)
        blank = copy.deepcopy(state)
        blank["state_sha256"] = ""
        with self.assertRaises(ValueError):
            StatisticalIntelligence.from_state_dict(blank)

        # Histogram anchoring does NOT double-count sample #8 and decays all bins uniformly
        fs = _FeatureState()
        for i in range(8):
            fs.update(
                float(i),
                weight=1.0,
                fast_decay=0.5,
                slow_decay=0.9,
                reservoir_size=32,
                anchor_cap=500.0,
            )
        self.assertTrue(fs.hist_anchored)
        self.assertAlmostEqual(sum(fs.slow_hist), 8.0, places=6)
        # Geometric sum of 8 ones with decay 0.5: sum_{k=0..7} 0.5^k = 2 - 2^-7
        expected_fast_sum = sum(0.5 ** k for k in range(8))
        self.assertAlmostEqual(sum(fs.fast_hist), expected_fast_sum, places=6)


if __name__ == "__main__":
    unittest.main()
