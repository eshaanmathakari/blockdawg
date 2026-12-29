"""Unit tests for the honest out-of-sample & adversarial holdout benchmark."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest

from scanner.holdout_benchmark import (
    HOLDOUT_BENCHMARK_VERSION,
    HoldoutCase,
    format_holdout_summary,
    holdout_corpus,
    run_holdout_benchmark,
)
from scanner.schema import canonical_json, sha256_hex


class HoldoutBenchmarkTest(unittest.TestCase):
    def test_holdout_corpus_size_and_separation(self) -> None:
        corpus = holdout_corpus()
        self.assertGreaterEqual(len(corpus), 24)
        vulns = [c for c in corpus if c.is_vulnerable]
        safes = [c for c in corpus if not c.is_vulnerable]
        self.assertGreaterEqual(len(vulns), 15)
        self.assertGreaterEqual(len(safes), 10)
        vectors = {c.attack_vector for c in corpus}
        self.assertTrue(
            {
                "reentrancy_callback",
                "access_control_hijack",
                "oracle_manipulation",
                "flash_loan_manipulation",
                "governance_bypass",
                "approval_delegate_drain",
                "accounting_share_inflation",
                "bridge_validator_compromise",
            }.issubset(vectors)
        )

    def test_run_holdout_benchmark_structure_and_pin(self) -> None:
        first = run_holdout_benchmark()
        second = run_holdout_benchmark(tuple(reversed(holdout_corpus())))
        self.assertEqual(first["version"], HOLDOUT_BENCHMARK_VERSION)
        self.assertEqual(first["report_sha256"], second["report_sha256"])

        pin = first["report_sha256"]
        body = {k: v for k, v in first.items() if k != "report_sha256"}
        self.assertEqual(sha256_hex(canonical_json(body)), pin)

        reg = first["in_distribution_regression"]
        ho = first["out_of_sample_holdout"]
        self.assertEqual(reg["label"], "in_distribution_regression")
        self.assertEqual(ho["label"], "out_of_sample_holdout")
        self.assertNotEqual(reg["total_cases"], ho["total_cases"])

        self.assertEqual(ho["true_positives"] + ho["false_negatives"], ho["vulnerable_cases"])
        self.assertEqual(ho["true_negatives"] + ho["false_positives"], ho["safe_control_cases"])
        self.assertGreaterEqual(ho["recall"], 0.90)
        self.assertGreaterEqual(ho["precision"], 0.90)
        self.assertLessEqual(ho["false_positive_rate"], 0.10)

        self.assertIsInstance(first["limitations"], list)
        self.assertGreaterEqual(len(first["limitations"]), 4)

        rendered = format_holdout_summary(first)
        self.assertIn("IN-DISTRIBUTION REGRESSION", rendered)
        self.assertIn("OUT-OF-SAMPLE HOLDOUT", rendered)
        self.assertIn("Limitations:", rendered)

    def test_holdout_metrics_math_on_mixed_outcomes(self) -> None:
        cases = (
            HoldoutCase(
                case_id="tp",
                file_path="tp.sol",
                source="pragma solidity 0.8.24; contract A { uint256 x; function set(uint256 v) external { x = v; } }",
                is_vulnerable=True,
                attack_vector="access_control_hijack",
                expected_rules_any=("SOL-001",),
                category="test",
            ),
            HoldoutCase(
                case_id="fn",
                file_path="fn.sol",
                source="pragma solidity 0.8.24; contract B { function id() external pure returns (uint256) { return 1; } }",
                is_vulnerable=True,
                attack_vector="oracle_manipulation",
                expected_rules_any=("SOL-013",),
                category="test",
            ),
            HoldoutCase(
                case_id="fp",
                file_path="fp.sol",
                source="pragma solidity 0.8.24; contract C { uint256 x; function set(uint256 v) external { x = v; } }",
                is_vulnerable=False,
                attack_vector="access_control_hijack",
                expected_rules_any=(),
                forbidden_rules=("SOL-001",),
                category="test",
            ),
            HoldoutCase(
                case_id="tn",
                file_path="tn.sol",
                source="pragma solidity 0.8.24; contract D { function id() external pure returns (uint256) { return 2; } }",
                is_vulnerable=False,
                attack_vector="reentrancy_callback",
                expected_rules_any=(),
                forbidden_rules=("SOL-004",),
                category="test",
            ),
        )
        res = run_holdout_benchmark(cases, include_regression=False)
        self.assertIsNone(res["in_distribution_regression"])
        ho = res["out_of_sample_holdout"]
        self.assertEqual((ho["true_positives"], ho["false_positives"], ho["false_negatives"], ho["true_negatives"]), (1, 1, 1, 1))
        self.assertEqual(ho["precision"], 0.5)
        self.assertEqual(ho["recall"], 0.5)
        self.assertEqual(ho["f1"], 0.5)
        self.assertEqual(ho["false_positive_rate"], 0.5)

    def test_cli_json_output(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", "-S", "-m", "scanner.holdout_benchmark", "--json"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        doc = json.loads(proc.stdout)
        self.assertEqual(doc["version"], HOLDOUT_BENCHMARK_VERSION)
        self.assertIn("out_of_sample_holdout", doc)
        self.assertIn("in_distribution_regression", doc)


if __name__ == "__main__":
    unittest.main()
