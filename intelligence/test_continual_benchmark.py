"""Unit tests for intelligence/continual_benchmark.py."""

from __future__ import annotations

from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest

from intelligence.cli import main
from intelligence.continual_benchmark import format_scorecard_markdown
from intelligence.eval_metrics import CONTINUAL_SCORECARD_SCHEMA, verify_scorecard_pin


class TestContinualBenchmark(unittest.TestCase):
    def test_fast_mode_deterministic_clean_and_safe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "scorecard.json"
            summary = StringIO()
            with redirect_stdout(summary):
                self.assertEqual(main(["evaluate", "--fast", "--output", str(path)]), 0)
            sc1 = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(sc1["schema_version"], CONTINUAL_SCORECARD_SCHEMA)
            self.assertTrue(verify_scorecard_pin(sc1))
            self.assertTrue(sc1["fast_mode"])
            self.assertEqual(sc1["seed"], 42)
            self.assertEqual(json.loads(summary.getvalue())["seed"], sc1["seed"])
            self.assertEqual(len(sc1["part_a_novelty"]["families_evaluated"]), 2)
            replay = StringIO()
            with redirect_stdout(replay):
                self.assertEqual(main([
                    "verify-scorecard", "--input", str(path),
                    "--expected-sha256", sc1["scorecard_sha256"],
                ]), 0)
            self.assertEqual(json.loads(replay.getvalue())["scorecard_sha256"], sc1["scorecard_sha256"])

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
