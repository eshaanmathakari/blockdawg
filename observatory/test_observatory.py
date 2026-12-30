"""Unit tests for taxonomy, defense_engine, incident_model, corpus, and store."""

from __future__ import annotations

from decimal import Decimal
import tempfile
import unittest
from pathlib import Path

from observatory.corpus import build_seed_corpus
from observatory.defense_engine import CATEGORIES, PRIORITIES, recommend_defenses
from observatory.incident_model import (
    INCIDENT_SCHEMA_VERSION,
    AttributionRecord,
    CoverageSummary,
    EvidenceItem,
    FinancialImpact,
    IncidentRecord,
    append_revision,
    build_incident_record,
    cents_to_exact_usd,
    decimal_to_cents,
    format_base_units,
    incident_from_scan_report,
    incident_from_trace_summary,
    incident_from_watchdog_alert,
    validate_exact_decimal,
    validate_exact_int_str,
    verify_record_pin,
)
from observatory.store import IncidentNotFoundError, ObservatoryStore
from observatory.taxonomy import (
    ATTACK_VECTORS,
    CANONICAL_VECTOR_IDS,
    VectorAssessment,
    assess_from_features,
    assess_from_scanner,
    assess_from_watchdog,
    merge_assessments,
    normalize_signals,
    resolve_vector_id,
)


class TaxonomyTests(unittest.TestCase):
    def test_canonical_vectors_present(self) -> None:
        self.assertGreaterEqual(len(CANONICAL_VECTOR_IDS), 10)
        self.assertIn("unknown_anomalous_behavior", ATTACK_VECTORS)
        for vid in CANONICAL_VECTOR_IDS:
            self.assertEqual(resolve_vector_id(vid), vid)

    def test_alias_and_unknown_resolution(self) -> None:
        self.assertEqual(resolve_vector_id("flashloan"), "flash_loan_manipulation")
        self.assertEqual(resolve_vector_id("erc4626_inflation"), "accounting_share_inflation")
        self.assertEqual(resolve_vector_id("totally_novel_xyz"), "unknown_anomalous_behavior")

    def test_normalize_signals_matches_known_and_abstains_on_unknown(self) -> None:
        known = normalize_signals(["flash_loan_voting", "quorum_bypass"])
        self.assertEqual(known[0].vector_id, "governance_bypass")
        self.assertTrue(known[0].primary)
        self.assertGreater(known[0].confidence, 0.7)

        novel = normalize_signals(["brand_new_opcode_pattern", "TARGETS_DEFI_PROTOCOL"])
        self.assertEqual(len(novel), 1)
        self.assertEqual(novel[0].vector_id, "unknown_anomalous_behavior")
        self.assertTrue(novel[0].is_unknown)
        self.assertIn("no_known_attack_vector_matched_threshold", novel[0].uncertainty_reasons)

        empty = normalize_signals([])
        self.assertEqual(empty[0].vector_id, "unknown_anomalous_behavior")

    def test_assess_from_features_and_merge(self) -> None:
        f_res = assess_from_features({"donation_attack": True, "share_inflation": 1, "spot_price_oracle": False})
        self.assertEqual(f_res[0].vector_id, "accounting_share_inflation")
        unknown_res = normalize_signals(["unseen_sig"])
        merged = merge_assessments(f_res, unknown_res)
        self.assertEqual(merged[0].vector_id, "accounting_share_inflation")
        self.assertTrue(merged[0].primary)

    def test_watchdog_and_scanner_assessment(self) -> None:
        wd_alert = {
            "triage": {
                "label": "CRITICAL",
                "score": 90,
                "signals": [
                    {"code": "FLASHLOAN_CALLBACK", "weight": 35, "detail": "flash"},
                    {"code": "EMPTY_RUNTIME_IN_CONSTRUCTOR", "weight": 40, "detail": "ctor"},
                ],
            },
            "features": {"has_selfdestruct": True, "matched_flashloan_selectors": ["0x1b11d0ff"]},
        }
        wd_vecs = assess_from_watchdog(wd_alert)
        vids = {v.vector_id for v in wd_vecs}
        self.assertIn("flash_loan_manipulation", vids)
        self.assertIn("atomic_constructor_attack", vids)

        scan_report = {
            "findings": [
                {"rule_id": "SOL-004", "category": "reentrancy", "severity": "high", "title": "reentrancy"},
                {"rule_id": "SCR-003", "category": "token-approval", "severity": "medium", "title": "approve"},
            ]
        }
        sc_vecs = assess_from_scanner(scan_report)
        sc_ids = {v.vector_id for v in sc_vecs}
        self.assertIn("reentrancy_callback", sc_ids)
        self.assertIn("approval_delegate_drain", sc_ids)

    def test_watchdog_v2_signals_vectors_and_benign_suppression(self) -> None:
        # 1. Watchdog v2 signal code mappings
        code_expectations = {
            "ORACLE_SWAP_LENDING_COMBO": "oracle_manipulation",
            "GOVERNANCE_BYPASS_CLUSTER": "governance_bypass",
            "GOVERNANCE_EMERGENCY_COMMIT": "governance_bypass",
            "ACCOUNTING_SHARE_INFLATION_COMBO": "accounting_share_inflation",
            "ACCOUNTING_WITH_SWAP": "accounting_share_inflation",
            "FLASHLOAN_INITIATOR_COMBO": "flash_loan_manipulation",
            "REENTRANCY_CALLBACK_PATTERN": "reentrancy_callback",
            "ACCESS_CONTROL_PROXY_HIJACK": "access_control_hijack",
            "APPROVAL_DELEGATE_DRAIN": "approval_delegate_drain",
            "CREATE2_SELFDESTRUCT_PATTERN": "atomic_constructor_attack",
            "CONSTRUCTOR_VALUE_EXTRACTION": "atomic_constructor_attack",
        }
        for code, expected_vec in code_expectations.items():
            res = normalize_signals([code])
            self.assertEqual(res[0].vector_id, expected_vec, f"{code} mapped to {res[0].vector_id}")

        # 2. deep.attack_vectors natively consumed with score->confidence and uncertainty_reasons
        gov_alert = {
            "triage": {
                "label": "SUSPICIOUS",
                "score": 72,
                "signals": [{"code": "GOVERNANCE_BYPASS_CLUSTER", "weight": 40, "detail": "gov"}],
                "uncertainty_reasons": ["static_bytecode_only"],
                "attack_vectors": [],
            },
            "deep": {
                "final_label": "SUSPICIOUS",
                "attack_vectors": [
                    {"vector": "governance_bypass", "score": 82, "evidence": ["propose + emergencyCommit"]},
                ],
                "uncertainty_reasons": ["offline_contextual_mode"],
            },
            "features": {},
        }
        gov_vecs = assess_from_watchdog(gov_alert)
        self.assertEqual(gov_vecs[0].vector_id, "governance_bypass")
        self.assertGreaterEqual(gov_vecs[0].confidence, 0.82)
        self.assertIn("offline_contextual_mode", gov_vecs[0].uncertainty_reasons)

        # 3. BENIGN proxy control with HAS_DELEGATECALL_CUSTOM must NOT emit approval_delegate_drain
        benign_proxy = {
            "triage": {
                "label": "BENIGN",
                "score": 0,
                "signals": [
                    {"code": "ESTABLISHED_DEPLOYER_STANDARD_PROXY", "weight": -40, "detail": "known deployer"},
                    {"code": "HAS_DELEGATECALL_CUSTOM", "weight": 15, "detail": "proxy delegatecall"},
                ],
                "attack_vectors": [],
            },
            "deep": {"final_label": "BENIGN", "attack_vectors": []},
            "features": {"has_delegatecall": True, "is_eip1167_minimal_proxy": False},
        }
        benign_vecs = assess_from_watchdog(benign_proxy)
        self.assertEqual(len(benign_vecs), 1)
        self.assertEqual(benign_vecs[0].vector_id, "unknown_anomalous_behavior")
        self.assertNotIn("approval_delegate_drain", {v.vector_id for v in benign_vecs})
        self.assertIn("benign_verdict_suppressed_risk_vectors", benign_vecs[0].uncertainty_reasons)

        # 4. Unseen anomaly alert stays in abstention bucket
        unseen_alert = {
            "triage": {
                "label": "WATCH",
                "score": 35,
                "signals": [{"code": "UNKNOWN_ANOMALOUS_BEHAVIOR", "weight": 20, "detail": "novel"}],
                "attack_vectors": [
                    {"vector": "unknown_anomalous_behavior", "score": 35, "evidence": ["unseen opcode mix"]},
                ],
            },
            "features": {},
        }
        unseen_vecs = assess_from_watchdog(unseen_alert)
        self.assertEqual(unseen_vecs[0].vector_id, "unknown_anomalous_behavior")
        self.assertTrue(unseen_vecs[0].is_unknown)


class DefenseEngineTests(unittest.TestCase):
    def test_all_four_categories_and_required_fields(self) -> None:
        vecs = normalize_signals(["validator_compromise", "bridge_drain"])
        plan = recommend_defenses(vecs, context={"protocol": "TestBridge", "chain": "ethereum", "incident_id": "inc-1"})
        cats = {a.category for a in plan.actions}
        self.assertEqual(cats, set(CATEGORIES))
        self.assertEqual(plan.posture, "emergency_containment")
        for act in plan.actions:
            self.assertIn(act.priority, PRIORITIES)
            self.assertTrue(act.action_id)
            self.assertTrue(act.title)
            self.assertTrue(act.rationale)
            self.assertTrue(act.preconditions)
            self.assertTrue(act.verification_check)
            self.assertTrue(act.rollback_safety)
            self.assertTrue(act.applicable_vectors)
            self.assertTrue(act.evidence_basis)

    def test_unknown_and_empty_vectors_safe_fallback(self) -> None:
        for vec_input in ([], [VectorAssessment("unknown_anomalous_behavior", 0.3, ("novel_sig",))]):
            plan = recommend_defenses(vec_input, context={"protocol": "MysteryProtocol", "has_coverage_gap": True})
            self.assertEqual(plan.posture, "conservative_abstention")
            cats = {a.category for a in plan.actions}
            self.assertEqual(cats, set(CATEGORIES))
            self.assertTrue(any(a.priority == "P0_IMMEDIATE" for a in plan.actions))
            self.assertIn("conservative abstention", plan.summary.lower())

    def test_benign_closed_posture(self) -> None:
        vecs = normalize_signals(["BENIGN_FACTORY_DEPLOYMENT"])
        plan = recommend_defenses(vecs, context={"status": "false_positive", "protocol": "SafeFactory"})
        self.assertEqual(plan.posture, "standard_hardening")
        self.assertFalse(any(a.priority == "P0_IMMEDIATE" for a in plan.actions))


class IncidentModelTests(unittest.TestCase):
    def test_exact_financial_math_rejects_floats_and_bools(self) -> None:
        with self.assertRaises(ValueError):
            validate_exact_decimal(12.34)
        with self.assertRaises(ValueError):
            validate_exact_decimal(True)
        with self.assertRaises(ValueError):
            validate_exact_int_str(1.5)
        with self.assertRaises(ValueError):
            FinancialImpact(confirmed_loss_usd_exact=100.0)  # type: ignore[arg-type]

        self.assertEqual(decimal_to_cents("197000000.55"), 19700000055)
        self.assertEqual(cents_to_exact_usd(19700000055), "197000000.55")
        self.assertEqual(format_base_units("1500000000000000000", 18), "1.5")

        fin = FinancialImpact(
            confirmed_loss_usd_exact="625000000.00",
            recovered_usd_exact="30000000.00",
            native_amounts=({"asset": "ETH", "chain": "ethereum", "raw_amount": "173600000000000000000000", "decimals": 18},),
        )
        self.assertEqual(fin.net_loss_usd_exact, "595000000.00")
        self.assertEqual(fin.native_amounts[0]["formatted_amount"], "173600")
        self.assertEqual(Decimal(fin.confirmed_loss_usd_exact) - Decimal(fin.recovered_usd_exact), Decimal("595000000.00"))

    def test_sha256_pin_and_tamper_detection(self) -> None:
        rec = build_incident_record(
            incident_id="inc-pin-test",
            title="Pin test",
            protocol="Demo",
            chain="ethereum",
            first_observed_at="2025-01-01T00:00:00Z",
            evidence=(
                EvidenceItem(
                    evidence_id="ev-1",
                    kind="on_chain_tx",
                    fact_type="on_chain_fact",
                    source="https://etherscan.io/tx/0xabc",
                    observed_at="2025-01-01T00:00:00Z",
                    summary="Sample tx",
                ),
            ),
        )
        self.assertEqual(rec.schema_version, INCIDENT_SCHEMA_VERSION)
        self.assertTrue(verify_record_pin(rec))

        tampered = rec.to_dict()
        tampered["title"] = "Tampered title"
        self.assertFalse(verify_record_pin(tampered))

        rebuilt = IncidentRecord.from_dict(rec.to_dict())
        self.assertEqual(rebuilt.record_sha256, rec.record_sha256)
        self.assertTrue(verify_record_pin(rebuilt))

    def test_append_revision_preserves_history_and_updates_pin(self) -> None:
        rec = build_incident_record(
            incident_id="inc-rev",
            title="Revision test",
            protocol="Vault",
            chain="base",
            first_observed_at="2025-02-01T00:00:00Z",
            financial_impact=FinancialImpact(confirmed_loss_usd_exact="1000.00"),
        )
        updated = append_revision(
            rec,
            actor="analyst",
            reason="Partial recovery confirmed",
            timestamp="2025-02-02T00:00:00Z",
            status="mitigated",
            financial_impact=FinancialImpact(confirmed_loss_usd_exact="1000.00", recovered_usd_exact="400.00"),
            new_evidence=(
                EvidenceItem(
                    evidence_id="ev-rec",
                    kind="recovery_event",
                    fact_type="on_chain_fact",
                    source="https://basescan.org/tx/0x123",
                    observed_at="2025-02-02T00:00:00Z",
                    summary="400 USD returned",
                ),
            ),
        )
        self.assertEqual(len(rec.revisions), 1)
        self.assertEqual(len(updated.revisions), 2)
        self.assertNotEqual(rec.record_sha256, updated.record_sha256)
        self.assertTrue(verify_record_pin(updated))
        self.assertEqual(updated.financial_impact.net_loss_usd_exact, "600.00")

    def test_ingestion_adapters(self) -> None:
        wd = incident_from_watchdog_alert(
            {
                "version": "watchdog-alert/1",
                "alertSha256": "a" * 64,
                "deployment": {
                    "chain": "ethereum",
                    "chain_id": 1,
                    "block_number": 20000000,
                    "block_timestamp": 1730000000,
                    "tx_hash": "0x" + "1" * 64,
                    "deployer": "0x" + "2" * 40,
                    "contract_address": "0x" + "3" * 40,
                },
                "features": {"code_sha256": "b" * 64, "matched_flashloan_selectors": ["0x1b11d0ff"]},
                "triage": {
                    "label": "SUSPICIOUS",
                    "score": 68,
                    "scorer_id": "test",
                    "feature_sha256": "c" * 64,
                    "signals": [{"code": "FLASHLOAN_CALLBACK", "weight": 35, "detail": "flash"}],
                    "matched_protocols": [{"name": "Aave"}],
                },
                "deep": None,
            }
        )
        self.assertTrue(verify_record_pin(wd))
        self.assertEqual(wd.protocol, "Aave")
        self.assertEqual(wd.attack_vectors[0].vector_id, "flash_loan_manipulation")

        sc = incident_from_scan_report(
            {
                "version": "scan-report/1",
                "chain_id": 8453,
                "target": "contracts/Vault.sol",
                "report_sha256": "d" * 64,
                "findings": [
                    {
                        "rule_id": "SOL-004",
                        "title": "Reentrancy risk",
                        "severity": "high",
                        "confidence": "medium",
                        "category": "reentrancy",
                        "file": "contracts/Vault.sol",
                        "line": 42,
                        "snippet": "call()",
                    }
                ],
            }
        )
        self.assertTrue(verify_record_pin(sc))
        self.assertEqual(sc.chain, "base")
        self.assertEqual(sc.attack_vectors[0].vector_id, "reentrancy_callback")

        tr = incident_from_trace_summary(
            {
                "version": "dual-trace-report/1",
                "chainId": 1,
                "asset": "ETH",
                "seedPrincipalRaw": "5000000000000000000",
                "conserved": False,
                "reportSha256": "e" * 64,
                "methods": {
                    "fifo": {"labeledTerminalShareDecimal": "0.500000", "conserved": False, "coverageGaps": {"unserved_by_rpc": "1000"}},
                    "haircut": {"labeledTerminalShareDecimal": "0.500000", "conserved": False, "coverageGaps": {}},
                },
            },
            protocol="TracedProto",
        )
        self.assertTrue(verify_record_pin(tr))
        self.assertEqual(tr.coverage.status, "partial")
        self.assertTrue(tr.coverage.has_gaps)
        self.assertFalse(tr.financial_impact.conservation_ok)


class CorpusAndStoreTests(unittest.TestCase):
    def test_corpus_pins_and_provenance(self) -> None:
        corpus = build_seed_corpus()
        self.assertGreaterEqual(len(corpus), 9)
        provenances = {i.provenance for i in corpus}
        self.assertIn("historical_reconstruction", provenances)
        self.assertIn("synthetic_fixture", provenances)
        for inc in corpus:
            self.assertTrue(verify_record_pin(inc), f"Pin failed for {inc.incident_id}")
            if inc.provenance == "synthetic_fixture":
                self.assertIn("SYNTHETIC", inc.title)

    def test_sqlite_store_memory_and_file_roundtrip(self) -> None:
        empty_store = ObservatoryStore(":memory:")
        try:
            self.assertEqual(empty_store.list_incidents(), [])
        finally:
            empty_store.close()

        store = ObservatoryStore(":memory:", auto_seed=True)
        try:
            all_inc = store.list_incidents()
            self.assertGreaterEqual(len(all_inc), 9)
            # Idempotent re-seed does not duplicate or overwrite
            self.assertEqual(store.seed_demo_corpus(), 0)

            eth_only = store.list_incidents(chain="ethereum")
            self.assertTrue(all(i.chain == "ethereum" for i in eth_only))

            synth_only = store.list_incidents(provenance="synthetic_fixture")
            self.assertTrue(all(i.provenance == "synthetic_fixture" for i in synth_only))

            ronin = store.get_incident("hist-ronin-2022")
            self.assertEqual(len(store.list_revisions("hist-ronin-2022")), 3)
            self.assertGreaterEqual(len(store.list_evidence("hist-ronin-2022")), 4)
            self.assertTrue(verify_record_pin(ronin))

            self.assertIsNotNone(store.get_graph_snapshot("corpus-baseline"))
            with self.assertRaises(IncidentNotFoundError):
                store.get_incident("does-not-exist")
        finally:
            store.close()

        with tempfile.TemporaryDirectory() as tmp:
            db_file = Path(tmp) / "observatory.db"
            s1 = ObservatoryStore(db_file, auto_seed=True)
            custom = build_incident_record(
                incident_id="custom-001",
                title="Persisted incident",
                protocol="PersistProto",
                chain="arbitrum",
                first_observed_at="2026-06-01T00:00:00Z",
                attributions=(AttributionRecord(entity="unknown", status="unknown"),),
            )
            s1.save_incident(custom)
            s1.close()

            s2 = ObservatoryStore(db_file, auto_seed=True)
            try:
                loaded = s2.get_incident("custom-001")
                self.assertEqual(loaded.record_sha256, custom.record_sha256)
                self.assertTrue(verify_record_pin(loaded))
            finally:
                s2.close()


if __name__ == "__main__":
    unittest.main()
