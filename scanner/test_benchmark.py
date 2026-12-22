"""Unit tests for the defensive scanner calibration benchmark."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from scanner.benchmark import (
    BENCHMARK_VERSION,
    BenchmarkCase,
    builtin_corpus,
    format_summary,
    run_benchmark,
    verify_benchmark_pin,
)


class ScannerBenchmarkTest(unittest.TestCase):
    def test_builtin_corpus_scoring_and_pin_determinism(self) -> None:
        corpus = builtin_corpus()
        first = run_benchmark(corpus)
        second = run_benchmark(tuple(reversed(corpus)))

        self.assertEqual(first.version, BENCHMARK_VERSION)
        self.assertEqual(first.benchmark_sha256, second.benchmark_sha256)
        self.assertEqual(first.corpus_sha256, second.corpus_sha256)
        self.assertTrue(verify_benchmark_pin(first.to_dict()))

        # Tampering with any field invalidates the SHA-256 content pin.
        tampered = first.to_dict()
        tampered["overall"]["false_positives"] = 999
        self.assertFalse(verify_benchmark_pin(tampered))

        # Every built-in rule SOL-001..007 and SCR-001..003 must be covered.
        rule_ids = {r.rule_id for r in first.per_rule}
        expected_rules = {f"SOL-00{i}" for i in range(1, 8)} | {f"SCR-00{i}" for i in range(1, 4)}
        self.assertEqual(rule_ids, expected_rules)
        self.assertEqual(first.clean_zero_fp_cases, first.clean_cases)
        self.assertEqual(first.false_positives, 0)
        self.assertEqual(first.false_negatives, 0)
        self.assertEqual(first.precision, 1.0)
        self.assertEqual(first.recall, 1.0)
        self.assertEqual(first.f1, 1.0)

        text = format_summary(first)
        self.assertIn("SOL-001", text)
        self.assertIn("SCR-003", text)
        self.assertIn(first.benchmark_sha256, text)

    def test_precision_recall_and_f1_math(self) -> None:
        cases = (
            # Expected SOL-001 only, actually emits SOL-001 + SOL-007 (1 TP, 1 FP)
            BenchmarkCase(
                case_id="fp_case",
                file_path="fp.sol",
                language="solidity",
                expected_rules=("SOL-001",),
                source="""pragma solidity ^0.8.0;
contract A { uint256 x; function set(uint256 v) public { x = v; } }
""",
            ),
            # Expected SOL-002 on a clean file (1 FN)
            BenchmarkCase(
                case_id="fn_case",
                file_path="fn.sol",
                language="solidity",
                expected_rules=("SOL-002",),
                source="""pragma solidity 0.8.24;
contract B { function id() external pure returns (uint256) { return 1; } }
""",
            ),
        )
        res = run_benchmark(cases)
        self.assertEqual((res.true_positives, res.false_positives, res.false_negatives), (1, 1, 1))
        self.assertEqual(res.precision, 0.5)
        self.assertEqual(res.recall, 0.5)
        self.assertEqual(res.f1, 0.5)
        by_rule = {r.rule_id: r for r in res.per_rule}
        self.assertEqual(by_rule["SOL-001"].precision, 1.0)
        self.assertEqual(by_rule["SOL-001"].recall, 1.0)
        self.assertEqual(by_rule["SOL-007"].precision, 0.0)
        self.assertIsNone(by_rule["SOL-007"].recall)
        self.assertIsNone(by_rule["SOL-002"].precision)
        self.assertEqual(by_rule["SOL-002"].recall, 0.0)

    def test_rejects_empty_or_duplicate_corpus(self) -> None:
        with self.assertRaises(ValueError):
            run_benchmark(())
        sample = BenchmarkCase(
            case_id="dup",
            file_path="a.sol",
            language="solidity",
            expected_rules=(),
            source="pragma solidity 0.8.24; contract C {}",
        )
        with self.assertRaises(ValueError):
            run_benchmark((sample, sample))

    def test_cli_json_and_output_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "bench.json"
            proc = subprocess.run(
                [sys.executable, "-B", "-S", "-m", "scanner.benchmark", "--json", "--out", str(out_path)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            stdout_doc = json.loads(proc.stdout)
            file_doc = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(stdout_doc, file_doc)
            self.assertTrue(verify_benchmark_pin(file_doc))


if __name__ == "__main__":
    unittest.main()
