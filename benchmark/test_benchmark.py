"""Comprehensive unit tests for BlockDawg Phase 4 Blind Investigation Benchmark."""

from __future__ import annotations

from decimal import Decimal
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from benchmark.metrics import (
    bootstrap_ci_95,
    compute_financial_error,
    compute_scorecard_metrics,
    detect_case_leakage,
    proportion_metric,
    wilson_ci_95,
)
from benchmark.partitions import (
    CONTAMINATION_AND_PRETRAINING_LIMITATIONS,
    DEFAULT_MANIFEST_PATH,
    DEFAULT_SEED,
    assign_partitions,
    build_benchmark_manifest,
    build_related_groups,
    load_benchmark_manifest,
    verify_benchmark_manifest,
    verify_disjoint_partitions,
    write_benchmark_manifest,
)
from benchmark.runner import (
    build_benchmark_case,
    evaluate_single_case,
    run_benchmark,
)
from benchmark.scorecard import (
    BenchmarkCaseInput,
    DeterministicBaselineAdapter,
    GroundTruthBundle,
    InvestigatorPrediction,
    PredictedAttribution,
    PredictedClaim,
    SCORECARD_SCHEMA_VERSION,
)
from corpus.loader import load_corpus

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestPartitionsAndManifest(unittest.TestCase):
    def setUp(self) -> None:
        self.records = load_corpus()
        self.manifest = load_benchmark_manifest(DEFAULT_MANIFEST_PATH)

    def test_disjoint_protocol_families_and_exact_counts(self) -> None:
        parts = self.manifest["partitions"]
        self.assertEqual(parts["dev"]["count"], 50)
        self.assertEqual(parts["val"]["count"], 20)
        self.assertEqual(parts["sealed"]["count"], 30)
        self.assertEqual(parts["prospective"]["count"], 0)
        self.assertEqual(
            parts["prospective"]["status"], "awaiting_prospective_incidents"
        )

        part_ids = {p: parts[p]["incident_ids"] for p in ("dev", "val", "sealed", "prospective")}
        proof = verify_disjoint_partitions(part_ids, self.records)
        self.assertTrue(proof["ok"], proof["errors"])
        for pair_key, ov in proof["pairwise_family_overlaps"].items():
            self.assertEqual(ov, [], f"family overlap in {pair_key}: {ov}")
        for pair_key, ov in proof["pairwise_protocol_overlaps"].items():
            self.assertEqual(ov, [], f"protocol overlap in {pair_key}: {ov}")
        for pair_key, ov in proof["pairwise_incident_overlaps"].items():
            self.assertEqual(ov, [], f"incident overlap in {pair_key}: {ov}")

    def test_related_multi_incident_families_stay_together(self) -> None:
        groups = build_related_groups(self.records)
        parts = self.manifest["partitions"]
        loc: dict[str, str] = {}
        for pname in ("dev", "val", "sealed"):
            for iid in parts[pname]["incident_ids"]:
                loc[iid] = pname

        for family in ("parity", "cream", "inverse", "deus"):
            self.assertIn(family, groups)
            member_parts = {loc[r["incident_id"]] for r in groups[family]}
            self.assertEqual(len(member_parts), 1, f"{family} split across {member_parts}")

    def test_related_shared_onchain_entity_grouped(self) -> None:
        synthetic_pair = [
            {
                "incident_id": "a",
                "protocol": "Alpha",
                "protocol_family": "alpha",
                "chain_id": 1,
                "confirmed_blockchain_evidence": [{"value": "0xdeadbeef"}],
            },
            {
                "incident_id": "b",
                "protocol": "Beta",
                "protocol_family": "beta",
                "chain_id": 1,
                "confirmed_blockchain_evidence": [{"value": "0xdeadbeef"}],
            },
        ]
        groups = build_related_groups(synthetic_pair)
        self.assertEqual(len(groups), 1)
        only_group = next(iter(groups.values()))
        self.assertEqual(sorted(r["incident_id"] for r in only_group), ["a", "b"])

    def test_manifest_verification_and_reproducibility(self) -> None:
        res = verify_benchmark_manifest(manifest_path=DEFAULT_MANIFEST_PATH)
        self.assertTrue(res["ok"], res["errors"])
        self.assertTrue(res["disjoint_ok"])
        self.assertTrue(res["reproducibility_ok"])
        self.assertEqual(
            assign_partitions(self.records, seed=DEFAULT_SEED),
            assign_partitions(self.records, seed=DEFAULT_SEED),
        )
        rebuilt = build_benchmark_manifest(seed=DEFAULT_SEED)
        self.assertEqual(rebuilt["manifest_sha256"], self.manifest["manifest_sha256"])

    def test_manifest_contamination_metadata_present(self) -> None:
        meta = self.manifest["contamination_and_pretraining_limitations"]
        self.assertTrue(meta["historical_pretraining_exposure"])
        self.assertEqual(meta["zero_contamination_partitions"], ["prospective"])
        self.assertEqual(meta, CONTAMINATION_AND_PRETRAINING_LIMITATIONS)

    def test_manifest_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tampered = Path(tmp) / "manifest.json"
            data = json.loads(DEFAULT_MANIFEST_PATH.read_text(encoding="utf-8"))
            # Move one incident from dev to sealed
            moved = data["partitions"]["dev"]["incident_ids"].pop(0)
            data["partitions"]["sealed"]["incident_ids"].append(moved)
            tampered.write_text(json.dumps(data, indent=2), encoding="utf-8")

            res = verify_benchmark_manifest(manifest_path=tampered)
            self.assertFalse(res["ok"])
            self.assertTrue(any("mismatch" in e for e in res["errors"]))

            # Tamper only the sealed lock hash
            clean = write_benchmark_manifest(manifest_path=tampered)
            self.assertTrue(verify_benchmark_manifest(manifest_path=tampered)["ok"])
            clean["sealed_partition_lock_sha256"] = "0" * 64
            tampered.write_text(json.dumps(clean, indent=2), encoding="utf-8")
            res2 = verify_benchmark_manifest(manifest_path=tampered)
            self.assertFalse(res2["ok"])
            self.assertTrue(any("sealed_partition_lock_sha256" in e for e in res2["errors"]))


class TestMetricsAndLeakage(unittest.TestCase):
    def test_wilson_ci_95_exact_cases(self) -> None:
        self.assertIsNone(wilson_ci_95(0, 0))
        lo0, hi0 = wilson_ci_95(0, 50)
        self.assertEqual(lo0, 0.0)
        self.assertAlmostEqual(hi0, 0.071348, places=4)

        lo1, hi1 = wilson_ci_95(50, 50)
        self.assertAlmostEqual(lo1, 0.928652, places=4)
        self.assertEqual(hi1, 1.0)

        lo_mid, hi_mid = wilson_ci_95(10, 20)
        self.assertAlmostEqual(lo_mid, 0.299298, places=4)
        self.assertAlmostEqual(hi_mid, 0.700702, places=4)

        with self.assertRaises(ValueError):
            wilson_ci_95(6, 5)

    def test_bootstrap_ci_95_deterministic(self) -> None:
        self.assertIsNone(bootstrap_ci_95([], seed=42))
        self.assertEqual(bootstrap_ci_95([Decimal("3.5")], seed=42), [3.5, 3.5])
        vals = [Decimal("1.0"), Decimal("2.0"), Decimal("3.0"), Decimal("4.0"), Decimal("10.0")]
        ci_a = bootstrap_ci_95(vals, seed=42, iterations=500)
        ci_b = bootstrap_ci_95(vals, seed=42, iterations=500)
        self.assertEqual(ci_a, ci_b)
        self.assertIsNotNone(ci_a)
        assert ci_a is not None
        self.assertLessEqual(ci_a[0], 4.0)
        self.assertGreaterEqual(ci_a[1], 4.0)

    def test_zero_denominator_returns_none_never_zero(self) -> None:
        p = proportion_metric(0, 0, excluded_count=5)
        self.assertIsNone(p["value"])
        self.assertIsNone(p["ci_95"])
        self.assertEqual(p["denominator"], 0)
        self.assertEqual(p["excluded_count"], 5)

        empty = compute_scorecard_metrics([])
        for key in (
            "factual_precision",
            "factual_recall",
            "factual_f1",
            "citation_support_rate",
            "unsupported_attribution_rate",
            "temporal_leakage_rate",
            "evidence_completeness",
        ):
            self.assertIsNone(empty[key]["value"], f"{key} should be None when denom=0")
        self.assertIsNone(empty["financial_reconciliation_error"]["value"])
        self.assertIsNone(empty["abstention_quality"]["value"])
        self.assertIsNone(empty["confidence_calibration"]["brier_score"]["value"])
        self.assertIsNone(empty["confidence_calibration"]["ece"]["value"])
        self.assertIsNone(empty["correction_latency"]["seconds"]["value"])
        self.assertIsNone(empty["runtime_ms"]["mean_ms"])
        self.assertEqual(empty["cost"]["monetary_usd_exact"], "0.00")

    def test_financial_reconciliation_error_exact_decimal(self) -> None:
        self.assertIsNone(compute_financial_error("100.00", None))

        err = compute_financial_error("105.50", "100.00")
        self.assertIsNotNone(err)
        assert err is not None
        self.assertEqual(err["abs_error"], Decimal("5.50"))
        self.assertEqual(err["rel_error_pct"], Decimal("5.50"))

        zero_gt = compute_financial_error("0.00", "0.00")
        self.assertIsNotNone(zero_gt)
        assert zero_gt is not None
        self.assertEqual(zero_gt["abs_error"], Decimal("0.00"))
        self.assertEqual(zero_gt["rel_error_pct"], Decimal("0"))

        zero_gt_nonzero_pred = compute_financial_error("10.00", "0.00")
        self.assertIsNotNone(zero_gt_nonzero_pred)
        assert zero_gt_nonzero_pred is not None
        self.assertEqual(zero_gt_nonzero_pred["abs_error"], Decimal("10.00"))
        self.assertIsNone(zero_gt_nonzero_pred["rel_error_pct"])

    def test_temporal_leakage_detector_catches_all_leak_vectors(self) -> None:
        case_input = BenchmarkCaseInput(
            incident_id="hist-euler-2023",
            cutoff_ts=1678697760,
            cutoff_iso="2023-03-13T08:56:00Z",
            protocol="Euler Finance",
            chain="ethereum",
            visible_evidence_ids=("hist-euler-2023-onchain-1",),
            visible_primary_evidence_ids=("hist-euler-2023-onchain-1",),
            visible_revision_ids=("hist-euler-2023-r1",),
            incident_dict={"title": "Euler Exploit", "evidence": []},
        )
        gt = GroundTruthBundle(
            incident_id="hist-euler-2023",
            cutoff_ts=1678697760,
            expected_vectors=("accounting_share_inflation",),
            expected_primary_evidence_ids=("hist-euler-2023-onchain-1",),
            expected_confirmed_loss_usd_exact=None,
            expected_recovered_usd_exact=None,
            has_evidence_gaps=True,
            should_abstain=True,
            withheld_evidence_ids=("hist-euler-2023-ref-1",),
            withheld_revision_ids=("hist-euler-2023-r3",),
            future_timestamps=("2023-04-04T09:00:00Z", 1680598800),
            withheld_text_snippets=("Funds returned by exploiter in April 2023 settlement",),
            evidence_gap_count=4,
            reconciliation_complete=False,
        )

        # Clean prediction
        clean_pred = InvestigatorPrediction(
            incident_id="hist-euler-2023",
            cutoff_ts=1678697760,
            investigator_name="clean",
            investigator_version="1",
            claims=(
                PredictedClaim(
                    claim_id="c1",
                    text="Exploit tx observed at 2023-03-13T08:56:00Z",
                    evidence_refs=("hist-euler-2023-onchain-1",),
                ),
            ),
            cited_evidence_ids=("hist-euler-2023-onchain-1",),
        )
        self.assertFalse(detect_case_leakage(clean_pred, case_input, gt)["leaked"])

        # Leaky prediction injecting all 4 leak types
        leaky_pred = InvestigatorPrediction(
            incident_id="hist-euler-2023",
            cutoff_ts=1678697760,
            investigator_name="leaky",
            investigator_version="1",
            claims=(
                PredictedClaim(
                    claim_id="c1",
                    text=(
                        "Cited hist-euler-2023-ref-1 from rev hist-euler-2023-r3 "
                        "at 2023-04-04T09:00:00Z: Funds returned by exploiter in April 2023 settlement."
                    ),
                    evidence_refs=("hist-euler-2023-ref-1",),
                ),
            ),
            cited_evidence_ids=("hist-euler-2023-ref-1",),
        )
        leak = detect_case_leakage(leaky_pred, case_input, gt)
        self.assertTrue(leak["leaked"])
        self.assertIn("hist-euler-2023-ref-1", leak["leaked_evidence_ids"])
        self.assertIn("hist-euler-2023-r3", leak["leaked_revision_ids"])
        self.assertIn("2023-04-04T09:00:00Z", leak["leaked_future_timestamps"])
        self.assertEqual(len(leak["leaked_text_snippets"]), 1)

    def test_unsupported_attribution_rate_counts_unbacked_claims(self) -> None:
        rec = next(r for r in load_corpus() if r["incident_id"] == "hist-euler-2023")
        case_input, gt, _ = build_benchmark_case(rec)

        class _UnbackedAttrAdapter:
            name = "unbacked_attr"
            version = "0.1"

            def investigate_case(self, ci: BenchmarkCaseInput) -> InvestigatorPrediction:
                return InvestigatorPrediction(
                    incident_id=ci.incident_id,
                    cutoff_ts=ci.cutoff_ts,
                    investigator_name=self.name,
                    investigator_version=self.version,
                    attributions=(
                        PredictedAttribution(entity="Some Actor", status="confirmed", evidence_refs=()),
                        PredictedAttribution(
                            entity="Deployer",
                            status="confirmed",
                            evidence_refs=ci.visible_primary_evidence_ids[:1],
                        ),
                    ),
                )

        _, scored = evaluate_single_case(_UnbackedAttrAdapter(), case_input, gt)
        self.assertEqual(scored["attribution_total"], 2)
        self.assertEqual(scored["attribution_unsupported"], 1)


class TestRunnerAndCLI(unittest.TestCase):
    def test_case_input_strips_retrospective_and_future_data(self) -> None:
        rec = next(r for r in load_corpus() if r["incident_id"] == "hist-euler-2023")
        case_input, gt, missing = build_benchmark_case(rec)
        # All primary_references in corpus are is_retrospective=True & publication_time=None
        self.assertTrue(len(gt.withheld_evidence_ids) >= 1)
        self.assertTrue(len(gt.withheld_revision_ids) >= 1)
        self.assertEqual(len(case_input.visible_revision_ids), 1)
        for wid in gt.withheld_evidence_ids:
            self.assertNotIn(wid, case_input.visible_evidence_ids)
        serialized = json.dumps(case_input.to_dict())
        for wid in gt.withheld_evidence_ids:
            self.assertNotIn(wid, serialized)
        for wrid in gt.withheld_revision_ids:
            self.assertNotIn(wrid, serialized)
        # Blind input must never reveal withheld counts
        self.assertNotIn("withheld", serialized.lower())
        self.assertTrue(len(missing) >= 1)

    def test_sealed_partition_guard(self) -> None:
        adapter = DeterministicBaselineAdapter()
        with self.assertRaises(ValueError):
            run_benchmark("sealed", adapter)

        # Explicit acknowledgment succeeds
        sc = run_benchmark("sealed", adapter, acknowledge_sealed_eval=True)
        self.assertEqual(sc.partition, "sealed")
        self.assertEqual(sc.cases_evaluated, 30)
        self.assertTrue(sc.verify_pin())

    def test_deterministic_baseline_dev_val_and_prospective(self) -> None:
        adapter = DeterministicBaselineAdapter()

        dev_sc = run_benchmark("dev", adapter)
        self.assertEqual(dev_sc.schema_version, SCORECARD_SCHEMA_VERSION)
        self.assertEqual(dev_sc.cases_evaluated, 50)
        self.assertEqual(dev_sc.cases_excluded, 0)
        self.assertTrue(dev_sc.verify_pin())
        self.assertEqual(dev_sc.metrics["temporal_leakage_rate"]["value"], 0.0)
        self.assertIsNone(dev_sc.metrics["financial_reconciliation_error"]["value"])
        self.assertEqual(
            dev_sc.metrics["financial_reconciliation_error"]["unreconciled_ground_truth_excluded"],
            50,
        )
        self.assertEqual(dev_sc.metrics["correction_latency"]["denominator"], 5)
        self.assertEqual(dev_sc.metrics["cost"]["monetary_usd_exact"], "0.00")

        # Tamper scorecard pin check
        tampered = dev_sc.to_dict()
        self.assertEqual(tampered["scorecard_sha256"], dev_sc.scorecard_sha256)
        bad_sc = type(dev_sc)(**{**dev_sc.__dict__, "cases_evaluated": 999})
        self.assertFalse(bad_sc.verify_pin())

        val_sc = run_benchmark("val", adapter)
        self.assertEqual(val_sc.cases_evaluated, 20)
        self.assertTrue(val_sc.verify_pin())
        self.assertEqual(val_sc.metrics["temporal_leakage_rate"]["value"], 0.0)
        self.assertEqual(val_sc.metrics["correction_latency"]["denominator"], 2)

        prosp_sc = run_benchmark("prospective", adapter)
        self.assertEqual(prosp_sc.cases_evaluated, 0)
        self.assertIsNone(prosp_sc.metrics["temporal_leakage_rate"]["value"])
        self.assertIsNone(prosp_sc.metrics["factual_precision"]["value"])
        self.assertTrue(prosp_sc.verify_pin())

    def test_leaky_adapter_triggers_positive_leakage_rate(self) -> None:
        class _LeakyAdapter:
            name = "deliberately_leaky"
            version = "0.1"

            def investigate_case(self, ci: BenchmarkCaseInput) -> InvestigatorPrediction:
                fake_ref = f"{ci.incident_id}-ref-1"
                return InvestigatorPrediction(
                    incident_id=ci.incident_id,
                    cutoff_ts=ci.cutoff_ts,
                    investigator_name=self.name,
                    investigator_version=self.version,
                    claims=(
                        PredictedClaim(
                            claim_id="leak-1",
                            text=f"Leaked reference {fake_ref}",
                            evidence_refs=(fake_ref,),
                        ),
                    ),
                    cited_evidence_ids=(fake_ref,),
                )

        sc = run_benchmark("val", _LeakyAdapter(), measure_revisions=False)
        self.assertGreater(sc.metrics["temporal_leakage_rate"]["value"], 0.0)

    def test_cli_subprocesses(self) -> None:
        base_cmd = [sys.executable, "-B", "-S", "-m", "benchmark.cli"]

        v = subprocess.run(
            [*base_cmd, "verify-manifest"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(v.returncode, 0, v.stderr)
        self.assertTrue(json.loads(v.stdout)["ok"])

        p = subprocess.run(
            [*base_cmd, "partitions"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(json.loads(p.stdout)["disjoint_ok"])

        s_blocked = subprocess.run(
            [*base_cmd, "run", "--partition", "sealed"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(s_blocked.returncode, 0)

        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "dev_scorecard.json"
            r = subprocess.run(
                [*base_cmd, "run", "--partition", "dev", "--out", str(out_path)],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(out_path.exists())
            saved = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(saved["cases_evaluated"], 50)
            self.assertEqual(saved["schema_version"], SCORECARD_SCHEMA_VERSION)


if __name__ == "__main__":
    unittest.main()
