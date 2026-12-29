"""Tests for unknown attack-vector generalization, contextual verification honesty,
strict as_of temporal anti-leakage, and unbiased replay benchmark parity.
"""

from __future__ import annotations

import unittest

from watchdog import (
    ContextualVerification,
    ContextualVerifier,
    DeepVerification,
    DeepVerifier,
)
from watchdog.bytecode import extract_features
from watchdog.models import DeploymentEvent
from watchdog.registry import (
    count_registry_excluded_as_of,
    is_benign_factory,
    lookup_funder,
    lookup_protocol,
)
from watchdog.replay_benchmark import (
    _offline_fixtures,
    run_benchmark_summary,
    run_replay_benchmark,
)
from watchdog.scorer import HeuristicDecisionModel, score_deployment


def _push4(sel_hex: str) -> str:
    return "63" + sel_hex.removeprefix("0x").lower()


def _push20(addr_hex: str) -> str:
    return "73" + addr_hex.removeprefix("0x").lower()


def _push32(word_hex: str) -> str:
    return "7f" + word_hex.removeprefix("0x").lower().rjust(64, "0")


def _make_event(
    *,
    creation: str = "0x6001",
    deployed: str = "0x",
    nonce: int = 0,
    block_timestamp: int = 1735000000,
    factory: str | None = None,
    logs: tuple[dict, ...] = (),
) -> DeploymentEvent:
    return DeploymentEvent(
        chain="ethereum",
        chain_id=1,
        block_number=21_100_000,
        block_timestamp=block_timestamp,
        tx_hash="0x" + "cd" * 32,
        tx_index=0,
        deployer="0x" + "12" * 20,
        contract_address="0x" + "34" * 20,
        creation_bytecode=creation,
        deployed_bytecode=deployed,
        deployer_nonce=nonce,
        deployer_balance_wei=str(10**18),
        deploy_logs=logs,
        is_factory_clone=factory is not None,
        factory_address=factory,
    )


class TestContextualVerificationHonesty(unittest.TestCase):
    def test_backward_compatible_aliases(self) -> None:
        self.assertIs(DeepVerification, ContextualVerification)
        self.assertIs(DeepVerifier, ContextualVerifier)

    def test_offline_verifier_declares_contextual_only_and_limitations(self) -> None:
        event = _make_event(deployed="0x" + _push4("920f5c84") + "6000ff")
        features = extract_features(event.creation_bytecode, event.deployed_bytecode)
        triage = score_deployment(event, features)
        verifier = ContextualVerifier(
            rpc_client=None,
            index_fetch=lambda action, addr, start, end: ([], "empty", ""),
            run_fork=False,
        )
        res = verifier.verify(event, features, triage)
        self.assertIsInstance(res, ContextualVerification)
        self.assertEqual(res.verification_mode, "contextual_only")
        self.assertTrue(len(res.limitations) >= 3)
        self.assertTrue(any("do NOT prove exploitability" in lim for lim in res.limitations))
        self.assertIn("mode=contextual_only", res.summary)
        self.assertGreater(res.confidence, 0.0)
        self.assertLess(res.confidence, 1.0)
        self.assertTrue(len(res.defensible_actions) >= 1)


class TestAsOfAntiLeakage(unittest.TestCase):
    def test_registry_strictly_excludes_future_labels(self) -> None:
        aave_v3 = "0x87870bca3f3fd6335c3f4ce8392d69350b4fa4e2"  # added 2023-01-27
        across_v3 = "0x5c7bcd6e7de5423a257d81b442095a1a6ced35c5"  # added 2024-03-01
        safe_v141 = "0x4e1dcf7ad4e460cfd30791ccc4f9c8a4f820ec67"  # added 2023-07-04

        # Before Aave V3 launch (Beanstalk date: 2022-04-17)
        self.assertIsNone(lookup_protocol(aave_v3, as_of="2022-04-17"))
        self.assertIsNone(lookup_funder(across_v3, as_of="2022-04-17"))
        self.assertFalse(is_benign_factory(safe_v141, as_of="2022-04-17"))

        # After launch dates
        self.assertIsNotNone(lookup_protocol(aave_v3, as_of="2023-03-13"))
        self.assertIsNotNone(lookup_funder(across_v3, as_of="2024-06-01"))
        self.assertTrue(is_benign_factory(safe_v141, as_of="2024-06-01"))

        audit_2022 = count_registry_excluded_as_of(1650195000)  # 2022-04-17
        audit_2025 = count_registry_excluded_as_of("2025-01-01")
        self.assertGreater(audit_2022["protocols_excluded"], audit_2025["protocols_excluded"])
        self.assertGreater(audit_2022["funders_excluded"], audit_2025["funders_excluded"])

    def test_scorer_does_not_leak_future_protocol_in_historical_replay(self) -> None:
        # Deploy referencing Aave V3 (2023-01-27) evaluated at Beanstalk timestamp (2022-04-17)
        event_2022 = _make_event(
            deployed="0x" + _push20("87870bca3f3fd6335c3f4ce8392d69350b4fa4e2") + "00",
            block_timestamp=1650195000,
        )
        verdict_2022 = score_deployment(event_2022)
        self.assertEqual(verdict_2022.matched_protocols, ())

        # Same bytecode evaluated in 2024 DOES resolve Aave V3
        event_2024 = _make_event(
            deployed="0x" + _push20("87870bca3f3fd6335c3f4ce8392d69350b4fa4e2") + "00",
            block_timestamp=1735000000,
        )
        verdict_2024 = score_deployment(event_2024)
        self.assertEqual(len(verdict_2024.matched_protocols), 1)
        self.assertIn("Aave V3", verdict_2024.matched_protocols[0]["name"])


class TestMultiVectorGeneralization(unittest.TestCase):
    def test_all_generalization_synthetic_vectors_detected_without_registry_hits(self) -> None:
        attacks, _ = _offline_fixtures()
        gen_attacks = [(m, e) for m, e in attacks if m["category"] == "generalization_synthetic"]
        self.assertEqual(len(gen_attacks), 8)
        scorer = HeuristicDecisionModel()
        for meta, event in gen_attacks:
            feats = extract_features(event.creation_bytecode, event.deployed_bytecode)
            verdict = scorer.score(event, feats, as_of=event.block_timestamp)
            self.assertEqual(verdict.matched_protocols, (), f"unexpected registry hit for {meta['incident']}")
            self.assertIn(verdict.label, ("SUSPICIOUS", "CRITICAL"), f"{meta['incident']} scored {verdict.score}")
            detected_vectors = {v["vector"] for v in verdict.attack_vectors}
            self.assertIn(
                meta["expected_vector"],
                detected_vectors,
                f"{meta['incident']}: expected {meta['expected_vector']}, got {detected_vectors}",
            )
            self.assertTrue(len(verdict.defensible_actions) >= 1, meta["incident"])
            self.assertTrue(0.0 < verdict.confidence < 1.0, meta["incident"])

    def test_beanstalk_style_governance_bypass_flagged_without_address_hardcoding(self) -> None:
        unknown_gov = "7373737373737373737373737373737373737373"
        code = (
            "0x"
            + _push4("73015684")  # emergencyCommit(uint32)
            + _push4("9094c763")  # vote(uint32)
            + _push4("5c38449e")  # flashLoan
            + _push20(unknown_gov)
            + "6000f400"
        )
        event = _make_event(deployed=code, nonce=0, block_timestamp=1650195000)
        verdict = score_deployment(event)
        self.assertIn(verdict.label, ("SUSPICIOUS", "CRITICAL"))
        self.assertIn("governance_bypass", {v["vector"] for v in verdict.attack_vectors})
        self.assertTrue(any(a["action"] == "check_active_governance_proposals" for a in verdict.defensible_actions))

    def test_benign_nft_with_receipt_callback_is_not_flagged(self) -> None:
        nft = (
            "0x"
            + _push4("6352211e")  # ownerOf
            + _push4("c87b56dd")  # tokenURI
            + _push4("42842e0e")  # safeTransferFrom
            + _push4("a22cb465")  # setApprovalForAll
            + _push4("150b7a02")  # onERC721Received
            + "00"
        )
        verdict = score_deployment(_make_event(deployed=nft, nonce=0))
        self.assertEqual(verdict.label, "BENIGN")
        self.assertEqual(verdict.attack_vectors, ())

    def test_run_benchmark_summary_api_and_timing_separation(self) -> None:
        summary = run_benchmark_summary()
        self.assertEqual(summary["evaluation_policy"]["attack_and_benign_same_scorer"], True)
        self.assertEqual(
            summary["evaluation_policy"]["attack_and_benign_same_deep_threshold"],
            summary["deep_threshold"],
        )
        self.assertEqual(
            summary["evaluation_policy"]["attack_and_benign_same_deep_all"],
            summary["deep_all"],
        )

        # Verify strict pre- vs post-exploit timing separation for Euler #1 vs Euler #2
        by_name = {row["incident"]: row for row in summary["attacks"]}
        euler1 = by_name["Euler Finance (2023-03-13, contract #1)"]
        euler2 = by_name["Euler Finance (2023-03-13, contract #2)"]
        beanstalk = by_name["Beanstalk Farms (2022-04-17, malicious BIP-18 contract)"]

        self.assertEqual(euler1["timing_classification"], "pre_exploit_early_warning")
        self.assertEqual(euler1["lead_time_blocks"], 2)
        self.assertEqual(euler1["lead_time_seconds"], 24)

        self.assertEqual(euler2["timing_classification"], "post_exploit_detection")
        self.assertEqual(euler2["lead_time_blocks"], -17)
        self.assertEqual(euler2["lead_time_seconds"], -204)

        self.assertEqual(beanstalk["timing_classification"], "pre_exploit_early_warning")
        self.assertEqual(beanstalk["lead_time_blocks"], 269)
        self.assertGreater(beanstalk["registry_protocols_excluded"], 10)

        m = summary["metrics"]
        self.assertEqual(m["coverage_availability"], 1.0)
        self.assertTrue(0.0 <= m["brier_score"] <= 0.25)
        self.assertIsNotNone(m["estimated_false_alarms_per_day"])
        self.assertIsNotNone(m["precision"])


class TestPhase06ProvenanceAndCalibration(unittest.TestCase):
    def test_offline_benchmark_provenance_classes_and_warnings(self) -> None:
        summary = run_benchmark_summary()
        self.assertEqual(summary["status"], "ok")
        self.assertEqual(summary["evidence_classification"], "reconstructed_and_synthetic_fixtures_only")
        self.assertFalse(summary["demonstrates_real_world_accuracy"])
        self.assertIn("reconstructed bytecode stubs", summary["representation_warning"])
        self.assertIn("NOT as demonstrated real-world historical detection accuracy", summary["representation_warning"])

        self.assertEqual(summary["failed_cases"], [])
        self.assertEqual(summary["skipped_cases"], [])
        self.assertEqual(len(summary["unavailable_checks"]), 3)
        unavailable_names = {c["check"] for c in summary["unavailable_checks"]}
        self.assertEqual(
            unavailable_names,
            {"archive_rpc_bytecode_fetch", "routescan_funder_history", "anvil_fork_state_probe"},
        )

        by_class = summary["by_provenance_class"]
        self.assertEqual(set(by_class.keys()), {
            "reconstructed_bytecode",
            "synthetic_fixture",
            "historical_verified",
            "live_observed",
        })
        self.assertEqual(by_class["reconstructed_bytecode"]["total"], 3)
        self.assertEqual(by_class["reconstructed_bytecode"]["attack_count"], 3)
        self.assertEqual(by_class["synthetic_fixture"]["attack_count"], 8)
        self.assertEqual(by_class["synthetic_fixture"]["benign_count"], 30)
        self.assertEqual(by_class["historical_verified"]["total"], 0)
        self.assertEqual(by_class["live_observed"]["total"], 0)

        for row in summary["attacks"]:
            self.assertFalse(row["independently_verified_onchain"])
            if row["category"] == "historical_replay":
                self.assertEqual(row["provenance_class"], "reconstructed_bytecode")
            else:
                self.assertEqual(row["provenance_class"], "synthetic_fixture")
        for row in summary["normal_deployments"]:
            self.assertEqual(row["provenance_class"], "synthetic_fixture")
            self.assertFalse(row["independently_verified_onchain"])

    def test_benchmark_surfaces_partial_and_total_evaluation_failures(self) -> None:
        real_scorer = HeuristicDecisionModel()

        class _FlakyScorer(HeuristicDecisionModel):
            def score(self, event, features, *, as_of=None):
                if event.block_number == 16817994:
                    raise RuntimeError("boom on euler #1")
                return real_scorer.score(event, features, as_of=as_of)

        partial = run_replay_benchmark(live=False, _scorer=_FlakyScorer())
        self.assertEqual(partial["status"], "degraded")
        self.assertEqual(len(partial["failed_cases"]), 1)
        self.assertEqual(partial["failed_cases"][0]["error_type"], "RuntimeError")
        self.assertEqual(partial["metrics"]["failed_case_count"], 1)
        self.assertLess(partial["metrics"]["coverage_availability"], 1.0)

        class _AlwaysFailScorer(HeuristicDecisionModel):
            def score(self, event, features, *, as_of=None):
                raise RuntimeError("total scorer crash")

        failed = run_replay_benchmark(live=False, _scorer=_AlwaysFailScorer())
        self.assertEqual(failed["status"], "failed")
        self.assertEqual(failed["metrics"]["overall_attack_recall"], None)
        self.assertEqual(failed["metrics"]["precision"], None)
        self.assertEqual(failed["metrics"]["brier_score"], None)
        self.assertEqual(failed["metrics"]["failed_case_count"], 41)

    def test_established_deployer_context_flags_without_suppressing_alerts(self) -> None:
        # High-nonce (140) wallet deploying flash-loan callback + Uniswap V3 router
        uni_v3_router = "e592427a0aece92de3edee1f18e0157c05861564"
        code = "0x" + _push4("fa461e33") + _push4("414bf389") + _push20(uni_v3_router) + "6000f100"
        event = _make_event(deployed=code, nonce=140)
        features = extract_features(event.creation_bytecode, event.deployed_bytecode)
        triage = score_deployment(event, features)
        self.assertEqual(triage.label, "SUSPICIOUS")
        self.assertEqual(triage.score, 55)  # NOT suppressed!
        self.assertTrue(triage.established_deployer_context)
        self.assertIn("established_deployer_context", triage.uncertainty_reasons)
        self.assertIsNotNone(triage.live_mainnet_calibration_note)
        self.assertIn("MEV/arbitrage bots", triage.live_mainnet_calibration_note)

        # Fresh nonce-0 wallet MUST NOT receive established_deployer_context
        fresh_triage = score_deployment(_make_event(deployed=code, nonce=0))
        self.assertFalse(fresh_triage.established_deployer_context)
        self.assertNotIn("established_deployer_context", fresh_triage.uncertainty_reasons)
        self.assertIsNone(fresh_triage.live_mainnet_calibration_note)

        # Propagates cleanly through ContextualVerifier
        verifier = ContextualVerifier(
            rpc_client=None,
            index_fetch=lambda action, addr, start, end: ([], "empty", ""),
            run_fork=False,
        )
        ctx = verifier.verify(event, features, triage)
        self.assertTrue(ctx.established_deployer_context)
        self.assertIn("established_deployer_context", ctx.uncertainty_reasons)
        self.assertEqual(ctx.final_score, 55)
        self.assertEqual(ctx.to_dict()["established_deployer_context"], True)
        self.assertIsNotNone(ctx.to_dict()["live_mainnet_calibration_note"])


if __name__ == "__main__":
    unittest.main()
