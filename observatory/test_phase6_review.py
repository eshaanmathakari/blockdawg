"""Unit tests for Phase 6 schema v4 review governance, visibility isolation & evidence bundles."""

from __future__ import annotations

import sqlite3
import unittest

from observatory.evidence_envelope import build_evidence_envelope
from observatory.incident_model import EvidenceItem, build_incident_record
from observatory.store import (
    CURRENT_SCHEMA_VERSION,
    EVIDENCE_BUNDLE_VERSION,
    ObservatoryStore,
    verify_evidence_bundle,
)


class Phase6ReviewGovernanceTests(unittest.TestCase):
    def test_v4_migration_and_rollback_cycle(self) -> None:
        store = ObservatoryStore(":memory:")
        try:
            self.assertEqual(store.schema_version(), CURRENT_SCHEMA_VERSION)
            self.assertGreaterEqual(CURRENT_SCHEMA_VERSION, 4)

            # Create an incident under v4, roll back to v3, re-migrate to v4 -> backfill preserves state
            inc = build_incident_record(
                incident_id="mig-v4-1",
                title="Migration test",
                protocol="MigProto",
                chain="ethereum",
                provenance="user_submitted_unverified",
                first_observed_at="2026-12-01T00:00:00Z",
            )
            store.save_incident(inc)
            self.assertEqual(store.get_review_state("mig-v4-1")["visibility"], "private_unreviewed")

            self.assertEqual(store.rollback_to(3), 3)
            self.assertEqual(store.rollback_to(2), 2)
            self.assertEqual(store.rollback_to(1), 1)
            self.assertEqual(store.migrate(4), 4)

            # After re-migrating v1->v4, pre-existing user_submitted_unverified row is backfilled private_unreviewed
            self.assertEqual(store.get_review_state("mig-v4-1")["visibility"], "private_unreviewed")
        finally:
            store.close()

    def test_visibility_isolation_admin_promotion_and_immutable_audit_log(self) -> None:
        store = ObservatoryStore(":memory:")
        try:
            pub_inc = build_incident_record(
                incident_id="pub-001",
                title="[SYNTHETIC] Public Demo Incident",
                protocol="DemoProto",
                chain="ethereum",
                provenance="synthetic_fixture",
                first_observed_at="2026-12-01T00:00:00Z",
            )
            priv_inc = build_incident_record(
                incident_id="priv-001",
                title="Undisclosed Vault Reentrancy Scan",
                protocol="SecretVault",
                chain="ethereum",
                provenance="user_submitted_unverified",
                first_observed_at="2026-12-02T00:00:00Z",
            )
            restr_inc = build_incident_record(
                incident_id="restr-001",
                title="Restricted Critical Finding",
                protocol="RestrictedProto",
                chain="base",
                provenance="synthetic_fixture",
                first_observed_at="2026-12-03T00:00:00Z",
            )
            store.save_incident(pub_inc)
            store.save_incident(priv_inc)
            store.save_incident(restr_inc, visibility="private_restricted")

            # Default public query MUST exclude private_unreviewed and private_restricted
            public_ids = {i.incident_id for i in store.list_incidents()}
            self.assertEqual(public_ids, {"pub-001"})

            all_ids = {i.incident_id for i in store.list_incidents(include_private=True)}
            self.assertEqual(all_ids, {"pub-001", "priv-001", "restr-001"})

            queue_ids = {q["incident_id"] for q in store.list_review_queue()}
            self.assertEqual(queue_ids, {"priv-001", "restr-001"})

            # Validation rejects empty reviewer/rationale or invalid decision
            with self.assertRaises(ValueError):
                store.set_review_decision("priv-001", decision="invalid", reviewer="alice", rationale="ok")
            with self.assertRaises(ValueError):
                store.set_review_decision("priv-001", decision="approve_public", reviewer="", rationale="ok")
            with self.assertRaises(ValueError):
                store.set_review_decision("priv-001", decision="approve_public", reviewer="alice", rationale=" ")

            # Admin approves priv-001 -> becomes publicly visible & audit entry recorded
            res = store.set_review_decision(
                "priv-001",
                decision="approve_public",
                reviewer="security-lead",
                rationale="Patch deployed and disclosure window cleared.",
            )
            self.assertEqual(res["review_state"]["visibility"], "public_reviewed")
            self.assertEqual(res["review_state"]["review_status"], "approved_public")
            self.assertEqual(res["audit_entry"]["prior_visibility"], "private_unreviewed")
            self.assertEqual(res["audit_entry"]["new_visibility"], "public_reviewed")

            public_ids_after = {i.incident_id for i in store.list_incidents()}
            self.assertEqual(public_ids_after, {"pub-001", "priv-001"})

            audit_entries = store.list_review_audit_log("priv-001")
            self.assertEqual(len(audit_entries), 1)
            self.assertEqual(audit_entries[0]["reviewer"], "security-lead")

            # DB immutability triggers block UPDATE/DELETE on review_audit_log
            with self.assertRaises(sqlite3.IntegrityError):
                store._conn.execute("UPDATE review_audit_log SET rationale = 'forged'")
            with self.assertRaises(sqlite3.IntegrityError):
                store._conn.execute("DELETE FROM review_audit_log")
        finally:
            store.close()

    def test_evidence_bundle_export_and_tamper_detection(self) -> None:
        store = ObservatoryStore(":memory:")
        try:
            inc = build_incident_record(
                incident_id="bnd-001",
                title="[SYNTHETIC] Bundle Export Test",
                protocol="BundleProto",
                chain="ethereum",
                provenance="synthetic_fixture",
                first_observed_at="2026-12-05T00:00:00Z",
                evidence=(
                    EvidenceItem(
                        evidence_id="bnd-ev-1",
                        kind="static_observation",
                        fact_type="static_observation",
                        source="scanner:SOL-004:Vault.sol:12",
                        observed_at="2026-12-05T00:00:00Z",
                        summary="Reentrancy risk observation.",
                    ),
                ),
            )
            store.save_incident(inc)
            env = build_evidence_envelope(
                evidence_id="bnd-env-1",
                source_type="static_analysis",
                source_reference="incident:bnd-001",
                chain_id=1,
                event_time=None,
                observation_time=1796428800,
                publication_time=None,
                acquisition_time=1796428800,
                verification_status="unreviewed",
                payload={"incident_id": "bnd-001", "rule_id": "SOL-004"},
            )
            store.save_evidence_envelope(env)
            store.set_review_decision(
                "bnd-001",
                decision="approve_public",
                reviewer="reviewer-1",
                rationale="Verified synthetic test fixture.",
            )

            bundle = store.export_evidence_bundle("bnd-001")
            self.assertEqual(bundle["schema_version"], EVIDENCE_BUNDLE_VERSION)
            self.assertEqual(len(bundle["evidence_envelopes"]), 1)
            self.assertEqual(len(bundle["review_audit_log"]), 1)

            ver_ok = verify_evidence_bundle(bundle)
            self.assertTrue(ver_ok["valid"])
            self.assertEqual(ver_ok["errors"], [])
            self.assertEqual(ver_ok["checked_pins"], 4)  # bundle + incident + 1 envelope + 1 audit entry

            # Tamper with incident title inside exported bundle -> fails verification
            tampered = dict(bundle)
            tampered_inc = dict(bundle["incident"])
            tampered_inc["title"] = "Tampered title"
            tampered["incident"] = tampered_inc
            ver_bad = verify_evidence_bundle(tampered)
            self.assertFalse(ver_bad["valid"])
            self.assertTrue(any("bundle_sha256" in e for e in ver_bad["errors"]))
            self.assertTrue(any("incident" in e for e in ver_bad["errors"]))

            # Tamper with envelope payload inside bundle -> fails envelope check
            tampered_env_bundle = dict(bundle)
            bad_env = dict(bundle["evidence_envelopes"][0])
            bad_env["payload"] = {"incident_id": "bnd-001", "rule_id": "FORGED"}
            tampered_env_bundle["evidence_envelopes"] = [bad_env]
            ver_bad_env = verify_evidence_bundle(tampered_env_bundle)
            self.assertFalse(ver_bad_env["valid"])
            self.assertTrue(any("evidence_envelopes[0]" in e for e in ver_bad_env["errors"]))
        finally:
            store.close()


if __name__ == "__main__":
    unittest.main()
