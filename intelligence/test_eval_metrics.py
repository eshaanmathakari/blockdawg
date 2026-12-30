"""Unit tests for intelligence/eval_metrics.py."""

from __future__ import annotations

import tempfile
from pathlib import Path
import unittest

from intelligence.eval_metrics import (
    CONTINUAL_SCORECARD_SCHEMA,
    audit_bundle_for_forbidden_family_rules,
    balanced_accuracy,
    brier_score,
    compute_auprc,
    compute_auroc,
    compute_backward_retention,
    compute_forward_transfer,
    evaluate_trivial_baselines,
    expected_calibration_error,
    fpr_at_tpr,
    paired_bootstrap_test,
    pin_scorecard,
    precision_recall_f1,
    selective_coverage_metrics,
    verify_scorecard_pin,
    wilson_interval,
)


class TestExactMetrics(unittest.TestCase):
    def test_zero_denominator_returns_none_never_fake(self) -> None:
        empty = precision_recall_f1([], [])
        for k in ("precision", "recall", "f1", "fpr", "specificity", "accuracy"):
            self.assertIsNone(empty[k], f"{k} must be None on empty input")

        all_neg = precision_recall_f1([0, 0, 0], [0, 0, 0])
        self.assertIsNone(all_neg["precision"])
        self.assertIsNone(all_neg["recall"])
        self.assertIsNone(all_neg["f1"])
        self.assertEqual(all_neg["fpr"], 0.0)
        self.assertEqual(all_neg["specificity"], 1.0)
        self.assertIsNone(balanced_accuracy([0, 0, 0], [0, 0, 0]))
        self.assertIsNone(compute_auroc([0, 0, 0], [0.1, 0.2, 0.3]))
        self.assertIsNone(compute_auprc([0, 0, 0], [0.1, 0.2, 0.3]))
        self.assertIsNone(fpr_at_tpr([1, 1], [0.8, 0.9])["fpr"])
        self.assertIsNone(brier_score([], []))
        self.assertIsNone(expected_calibration_error([], []))
        self.assertIsNone(wilson_interval(0, 0))

    def test_auroc_and_auprc_exact_with_ties(self) -> None:
        # Perfect ranking
        self.assertEqual(compute_auroc([0, 0, 1, 1], [0.1, 0.2, 0.8, 0.9]), 1.0)
        self.assertEqual(compute_auprc([0, 0, 1, 1], [0.1, 0.2, 0.8, 0.9]), 1.0)
        # Reversed ranking
        self.assertEqual(compute_auroc([0, 0, 1, 1], [0.9, 0.8, 0.2, 0.1]), 0.0)
        # All tied scores -> exact 0.5 AUROC and base-rate AUPRC
        self.assertEqual(compute_auroc([0, 0, 1, 1], [0.5, 0.5, 0.5, 0.5]), 0.5)
        self.assertEqual(compute_auprc([0, 0, 1, 1], [0.5, 0.5, 0.5, 0.5]), 0.5)
        # Mixed partial tie: pos=[0.5, 0.9], neg=[0.5, 0.1]
        # Ranks sorted ascending: (0.1,0)->1, (0.5,0)/(0.5,1)->2.5, (0.9,1)->4 -> U=(6.5-3)=3.5 -> 3.5/4=0.875
        self.assertEqual(compute_auroc([0, 0, 1, 1], [0.1, 0.5, 0.5, 0.9]), 0.875)

    def test_fpr_at_tpr_and_calibration(self) -> None:
        yt = [0, 0, 0, 0, 1, 1, 1, 1]
        sc = [0.05, 0.10, 0.20, 0.65, 0.60, 0.75, 0.85, 0.95]
        res = fpr_at_tpr(yt, sc, target_tpr=0.75)
        self.assertEqual(res["achieved_tpr"], 0.75)
        self.assertEqual(res["fpr"], 0.0)
        res_full = fpr_at_tpr(yt, sc, target_tpr=1.0)
        self.assertEqual(res_full["achieved_tpr"], 1.0)
        self.assertEqual(res_full["fpr"], 0.25)

        self.assertEqual(brier_score([0, 1], [0.0, 1.0]), 0.0)
        self.assertEqual(brier_score([0, 1], [0.5, 0.5]), 0.25)
        self.assertEqual(expected_calibration_error([0, 1], [0.0, 1.0]), 0.0)
        self.assertEqual(expected_calibration_error([0, 0, 1, 1], [0.5, 0.5, 0.5, 0.5]), 0.0)
        self.assertEqual(expected_calibration_error([0, 0], [0.9, 0.9]), 0.9)

    def test_selective_coverage_exposes_always_abstain(self) -> None:
        sel = selective_coverage_metrics(
            [1, 0, 1, 0],
            [0, 0, 0, 0],
            [True, True, True, True],
            should_abstain=[True, True, True, True],
        )
        self.assertEqual(sel["coverage"], 0.0)
        self.assertIsNone(sel["answered_f1"])
        self.assertEqual(sel["abstention_f1"], 1.0)

        # Partial coverage
        sel2 = selective_coverage_metrics(
            [1, 0, 1, 0],
            [1, 0, 0, 0],
            [False, False, True, False],
            should_abstain=[False, False, True, False],
        )
        self.assertEqual(sel2["coverage"], 0.75)
        self.assertEqual(sel2["answered_f1"], 1.0)
        self.assertEqual(sel2["abstention_f1"], 1.0)

    def test_wilson_and_paired_bootstrap_significance(self) -> None:
        lo, hi = wilson_interval(0, 50)
        self.assertEqual(lo, 0.0)
        self.assertAlmostEqual(hi, 0.071348, places=5)

        yt = [0] * 30 + [1] * 30
        strong = [0.05] * 30 + [0.95] * 30
        weak = [0.48 if i % 2 == 0 else 0.52 for i in range(60)]
        sig = paired_bootstrap_test(yt, strong, weak, compute_auroc, n_resamples=400, seed=7)
        self.assertGreater(sig["delta"], 0.35)
        self.assertTrue(sig["statistically_significant"])
        self.assertLess(sig["p_value"], 0.05)

        # Identical models -> non-significant
        same = paired_bootstrap_test(yt, strong, strong, compute_auroc, n_resamples=200, seed=7)
        self.assertEqual(same["delta"], 0.0)
        self.assertFalse(same["statistically_significant"])

    def test_trivial_baselines_expose_degenerate_tasks(self) -> None:
        # Degenerate all-abstain task -> always_abstain gets abstention_f1=1.0, coverage=0.0
        base = evaluate_trivial_baselines([1, 1, 1, 1, 0], should_abstain=[True] * 5, seed=11)
        self.assertEqual(base["always_abstain"]["abstention_f1"], 1.0)
        self.assertEqual(base["always_abstain"]["coverage"], 0.0)
        self.assertEqual(base["always_attack"]["recall"], 1.0)
        self.assertEqual(base["always_benign"]["fpr"], 0.0)
        self.assertEqual(set(base.keys()), {
            "always_benign",
            "always_attack",
            "always_abstain",
            "random_calibrated",
            "shuffled_labels",
        })


class TestAntiShortcutAndContinualMetrics(unittest.TestCase):
    def test_forbidden_family_auditor_real_learners_clean(self) -> None:
        clean_state = {
            "statistical": {"means": {"borrow_to_tvl_ratio": 0.05}},
            "graph": {"motifs": {"funded_by->called": 12}},
            "temporal": {"transitions": {"tx:start->tx:end": 5}},
        }
        res = audit_bundle_for_forbidden_family_rules(
            "callback_reentrancy",
            component_states=clean_state,
            memory_entries=[{"text": "conserved pool repayment invariants"}],
        )
        self.assertTrue(res["clean"], f"Unexpected violations: {res['violations']}")
        self.assertEqual(res["violation_count"], 0)
        self.assertEqual(len(res["scanned_sources"]), 4)

    def test_forbidden_family_auditor_catches_state_memory_and_source_leaks(self) -> None:
        dirty_state = {"temporal": {"rule": "detect 0x150b7a02 reentrancy loop"}}
        dirty_mem = [{"text": "learned shortcut for callback_reentrancy"}]
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "statistical.py").write_text("# hardcoded reentrant check\n", encoding="utf-8")
            res = audit_bundle_for_forbidden_family_rules(
                "callback_reentrancy",
                component_states=dirty_state,
                memory_entries=dirty_mem,
                source_dir=tmp,
            )
            self.assertFalse(res["clean"])
            locs = {v["location"] for v in res["violations"]}
            self.assertTrue(any("state_val:" in l for l in locs))
            self.assertTrue(any("memory[0]" in l for l in locs))
            self.assertTrue(any("source:statistical.py" in l for l in locs))

    def test_forward_transfer_and_backward_retention_math(self) -> None:
        fwd = compute_forward_transfer({"W1": 0.40, "W2": 0.55, "W3": None}, {"W1": 0.80, "W2": 0.75, "W3": 0.90})
        self.assertEqual(fwd["count"], 2)
        self.assertEqual(fwd["mean_lift"], 0.3)
        self.assertEqual(fwd["positive_lift_count"], 2)

        matrix = {
            "W0": {"W0": 0.90},
            "W1": {"W0": 0.89, "W1": 0.92},
            "W2": {"W0": 0.87, "W1": 0.90, "W2": 0.94},
        }
        ret = compute_backward_retention(matrix)
        self.assertEqual(ret["bwt_by_wave"], {"W0": -0.03, "W1": -0.02})
        self.assertEqual(ret["mean_bwt"], -0.025)
        self.assertEqual(ret["final_max_drop"], 0.03)
        self.assertEqual(ret["max_retention_drop"], 0.03)

    def test_scorecard_pin_and_tamper_detection(self) -> None:
        sc = pin_scorecard({"part_a": {"auroc": 0.95}, "part_c": {"max_retention_drop": 0.01}})
        self.assertEqual(sc["schema_version"], CONTINUAL_SCORECARD_SCHEMA)
        self.assertTrue(verify_scorecard_pin(sc))
        tampered = dict(sc)
        tampered["part_a"] = {"auroc": 0.99}
        self.assertFalse(verify_scorecard_pin(tampered))


if __name__ == "__main__":
    unittest.main()
