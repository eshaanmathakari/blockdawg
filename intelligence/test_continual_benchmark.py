"""Unit tests for intelligence/continual_benchmark.py."""

from __future__ import annotations

import unittest

from intelligence.continual_benchmark import (
    format_scorecard_markdown,
    run_v05_continual_evaluation,
)
from intelligence.eval_metrics import CONTINUAL_SCORECARD_SCHEMA, verify_scorecard_pin


class TestContinualBenchmark(unittest.TestCase):
    def test_fast_mode_deterministic_clean_and_safe(self) -> None:
        sc1 = run_v05_continual_evaluation(seed=42, fast_mode=True)
        sc2 = run_v05_continual_evaluation(seed=42, fast_mode=True)

        self.assertEqual(sc1["schema_version"], CONTINUAL_SCORECARD_SCHEMA)
        pinned_view = {k: v for k, v in sc1.items() if k != "runtime_ms"}
        self.assertTrue(verify_scorecard_pin(pinned_view))
        self.assertEqual(sc1["scorecard_sha256"], sc2["scorecard_sha256"])

        self.assertTrue(sc1["anti_leakage_audit"]["ok"])
        self.assertTrue(sc1["part_a_novelty"]["all_forbidden_family_audits_clean"])
        self.assertEqual(sc1["part_b_generalization"]["contradiction_detection"]["f1"], 1.0)
        self.assertTrue(sc1["part_c_continual"]["anti_self_reinforcing_gate"]["all_blocked"])
        self.assertTrue(sc1["rollback_audit"]["all_bad_updates_blocked"])
        self.assertTrue(sc1["rollback_audit"]["atomic_rollback_roundtrip"]["passed"])
        self.assertEqual(
            sc1["rollback_audit"]["atomic_rollback_roundtrip"]["max_score_delta_after_rollback"],
            0.0,
        )
        self.assertTrue(sc1["rollback_audit"]["audit_chain_valid"])

        md = format_scorecard_markdown(sc1)
        self.assertIn("Part A", md)
        self.assertIn("Part B", md)
        self.assertIn("Part C", md)
        self.assertIn("Honesty & Limitations", md)


if __name__ == "__main__":
    unittest.main()
