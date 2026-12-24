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
    load_corpus_manifest,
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

        # Every built-in rule SOL-001..017 and SCR-001..003 must be covered.
        rule_ids = {r.rule_id for r in first.per_rule}
        expected_rules = {f"SOL-{i:03d}" for i in range(1, 18)} | {f"SCR-00{i}" for i in range(1, 4)}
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

    def test_load_corpus_manifest_and_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "contracts").mkdir()
            (root / "scripts").mkdir()
            (root / "contracts" / "Safe.sol").write_text(
                "pragma solidity 0.8.24;\ncontract Safe { uint256 public v; }\n",
                encoding="utf-8",
            )
            (root / "scripts" / "bad.py").write_text(
                'import requests\nrequests.get("https://example.invalid", verify=False)\n',
                encoding="utf-8",
            )
            manifest = root / "manifest.json"
            manifest.write_text(
                json.dumps(
                    {
                        "cases": [
                            {
                                "id": "ext_clean",
                                "file": "contracts/Safe.sol",
                                "expected_rules": [],
                                "notes": "Clean external contract",
                            },
                            {
                                "id": "ext_tls",
                                "file": "scripts/bad.py",
                                "expected_rules": ["SCR-002"],
                            },
                        ]
                    }
                ),
                encoding="utf-8",
            )
            cases = load_corpus_manifest(manifest)
            self.assertEqual(len(cases), 2)
            self.assertEqual({c.language for c in cases}, {"solidity", "python"})

            out_path = root / "out.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-S",
                    "-m",
                    "scanner.benchmark",
                    "--manifest",
                    str(manifest),
                    "--json",
                    "--out",
                    str(out_path),
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            doc = json.loads(proc.stdout)
            self.assertEqual(doc, json.loads(out_path.read_text(encoding="utf-8")))
            self.assertEqual(doc["overall"]["total_cases"], 2)
            self.assertEqual(doc["overall"]["exact_match_cases"], 2)
            self.assertEqual(doc["overall"]["precision"], 1.0)
            self.assertEqual(doc["overall"]["recall"], 1.0)
            self.assertTrue(verify_benchmark_pin(doc))

    def test_manifest_validation_and_path_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as outer:
            outer_root = Path(outer)
            corpus_dir = outer_root / "corpus"
            corpus_dir.mkdir()
            secret = outer_root / "outside.sol"
            secret.write_text("pragma solidity 0.8.24; contract Outside {}\n", encoding="utf-8")
            (corpus_dir / "ok.sol").write_text(
                "pragma solidity 0.8.24; contract Ok {}\n", encoding="utf-8"
            )
            escape_link = corpus_dir / "escape.sol"
            escape_link.symlink_to(secret)
            manifest = corpus_dir / "manifest.json"

            def _write(entries: list[dict]) -> None:
                manifest.write_text(json.dumps({"cases": entries}), encoding="utf-8")

            # Missing manifest
            with self.assertRaises(FileNotFoundError):
                load_corpus_manifest(corpus_dir / "does_not_exist.json")

            # ../ path traversal rejected
            _write([{"id": "trav", "file": "../outside.sol", "expected_rules": []}])
            with self.assertRaises(ValueError):
                load_corpus_manifest(manifest)

            # Absolute path rejected
            _write([{"id": "abs", "file": str(secret), "expected_rules": []}])
            with self.assertRaises(ValueError):
                load_corpus_manifest(manifest)

            # Symlink escaping manifest dir rejected
            _write([{"id": "sym", "file": "escape.sol", "expected_rules": []}])
            with self.assertRaises(ValueError):
                load_corpus_manifest(manifest)

            # Missing referenced file rejected
            _write([{"id": "miss", "file": "missing.sol", "expected_rules": []}])
            with self.assertRaises(FileNotFoundError):
                load_corpus_manifest(manifest)

            # Duplicate ID rejected
            _write(
                [
                    {"id": "dup", "file": "ok.sol", "expected_rules": []},
                    {"id": "dup", "file": "ok.sol", "expected_rules": []},
                ]
            )
            with self.assertRaises(ValueError):
                load_corpus_manifest(manifest)

            # Unsupported extension rejected
            (corpus_dir / "notes.txt").write_text("hello", encoding="utf-8")
            _write([{"id": "badext", "file": "notes.txt", "expected_rules": []}])
            with self.assertRaises(ValueError):
                load_corpus_manifest(manifest)


if __name__ == "__main__":
    unittest.main()
