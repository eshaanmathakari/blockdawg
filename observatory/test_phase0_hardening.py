"""Comprehensive Phase 0 hardening tests for BlockDawg Observatory core.

Covers:
  - 0.2 Provenance integrity, operational vs demo separation, anti-forgery guards
  - 0.3 ObservationRecord / AlertRecord separation & fingerprint deduplication
  - 0.4 Complete temporal anti-leakage & strict future-append invariance
  - 0.5 Migrations/rollback, DB immutability triggers, OCC, concurrency & crash safety
"""

from __future__ import annotations

from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest

from observatory.corpus import build_seed_corpus
from observatory.incident_model import (
    AlertRecord,
    CoverageSummary,
    EvidenceItem,
    FinancialImpact,
    ObservationRecord,
    append_revision,
    build_incident_record,
    compute_event_fingerprint,
    incident_from_scan_report,
    incident_from_trace_summary,
    incident_from_watchdog_alert,
    reconstruct_incident_as_of,
    ts_from_iso_utc,
    verify_record_pin,
)
from observatory.investigator import EvidenceInvestigator
from observatory.knowledge_graph import (
    TemporalKnowledgeGraph,
    build_corpus_graph,
    build_incident_graph,
    timeline_milestones,
)
from observatory.store import (
    CURRENT_SCHEMA_VERSION,
    ImmutableHistoryError,
    ObservatoryStore,
    StaleRevisionError,
)
from observatory.taxonomy import normalize_signals


def _verified_live_evidence(ev_id: str = "ev-live-1") -> EvidenceItem:
    return EvidenceItem(
        evidence_id=ev_id,
        kind="on_chain_deployment",
        fact_type="on_chain_fact",
        source="rpc://ethereum/tx/0x" + "a" * 64,
        observed_at="2026-12-01T00:00:00Z",
        summary="Runtime-verified deployment receipt fetched from archive RPC.",
        data={
            "chain_id": 1,
            "block_number": 21300000,
            "tx_hash": "0x" + "a" * 64,
            "provider_url": "https://eth-mainnet.example/rpc",
            "observation_verified_by_runtime": True,
        },
    )


class ProvenanceIntegrityTests(unittest.TestCase):
    def test_empty_production_store_by_default_and_separated_counts(self) -> None:
        store = ObservatoryStore(":memory:")
        try:
            self.assertEqual(store.list_incidents(), [])
            counts = store.provenance_counts()
            self.assertEqual(counts["total_incidents"], 0)
            self.assertEqual(counts["operational_incidents"], 0)
            self.assertEqual(counts["demonstration_incidents"], 0)
            self.assertEqual(counts["synthetic_incidents"], 0)

            seeded = store.seed_demo_corpus()
            self.assertEqual(seeded, 10)
            counts2 = store.provenance_counts()
            self.assertEqual(counts2["operational_incidents"], 0)
            self.assertEqual(counts2["demonstration_incidents"], 10)
            self.assertEqual(counts2["synthetic_incidents"], 4)
            self.assertEqual(counts2["by_provenance"]["historical_reconstruction"], 6)
            self.assertEqual(counts2["by_provenance"]["synthetic_fixture"], 4)
        finally:
            store.close()

    def test_cannot_forge_live_observed_or_independently_confirmed(self) -> None:
        # 1. Raw caller without trusted_runtime_verification=True is rejected even with fake flag
        with self.assertRaises(ValueError):
            build_incident_record(
                incident_id="forge-1",
                title="Forged live",
                protocol="P",
                chain="ethereum",
                provenance="live_observed",
                evidence=(_verified_live_evidence(),),
            )

        # 2. Preset metadata cannot claim operational provenance even with trusted flag
        with self.assertRaises(ValueError):
            build_incident_record(
                incident_id="forge-2",
                title="Preset claiming live",
                protocol="P",
                chain="ethereum",
                provenance="live_observed",
                evidence=(_verified_live_evidence(),),
                metadata={"preset_id": "deploy-unknown-oracle-borrow"},
                trusted_runtime_verification=True,
            )

        # 3. Missing runtime verification field in evidence is rejected
        unverified_ev = EvidenceItem(
            evidence_id="ev-unv",
            kind="on_chain_tx",
            fact_type="on_chain_fact",
            source="https://etherscan.io/tx/0x" + "1" * 64,
            observed_at="2026-12-01T00:00:00Z",
            summary="No runtime verified flag",
            data={"chain_id": 1, "block_number": 100, "tx_hash": "0x" + "1" * 64},
        )
        with self.assertRaises(ValueError):
            build_incident_record(
                incident_id="forge-3",
                title="Missing runtime flag",
                protocol="P",
                chain="ethereum",
                provenance="live_observed",
                evidence=(unverified_ev,),
                trusted_runtime_verification=True,
            )

        # 4. Legitimate runtime-verified live_observed succeeds
        live_inc = build_incident_record(
            incident_id="live-ok",
            title="Real verified observation",
            protocol="LiveProto",
            chain="ethereum",
            provenance="live_observed",
            first_observed_at="2026-12-01T00:00:00Z",
            evidence=(_verified_live_evidence(),),
            trusted_runtime_verification=True,
        )
        self.assertEqual(live_inc.provenance, "live_observed")
        self.assertTrue(verify_record_pin(live_inc))

        # 5. independently_confirmed fails without corroborating reference, succeeds with one
        with self.assertRaises(ValueError):
            build_incident_record(
                incident_id="ind-fail",
                title="Missing corroboration",
                protocol="LiveProto",
                chain="ethereum",
                provenance="independently_confirmed",
                evidence=(_verified_live_evidence(),),
                trusted_runtime_verification=True,
            )

        corroboration = EvidenceItem(
            evidence_id="ev-corr",
            kind="external_audit",
            fact_type="external_claim",
            source="https://independent-audit.example/report/2026-12",
            observed_at="2026-12-01T01:00:00Z",
            summary="Independent security review corroborated primary on-chain observation.",
            data={"approved": True, "corroborates": ["ev-live-1"]},
        )
        ind_inc = build_incident_record(
            incident_id="ind-ok",
            title="Independently confirmed",
            protocol="LiveProto",
            chain="ethereum",
            provenance="independently_confirmed",
            first_observed_at="2026-12-01T00:00:00Z",
            evidence=(_verified_live_evidence(), corroboration),
            trusted_runtime_verification=True,
        )
        self.assertEqual(ind_inc.provenance, "independently_confirmed")
        self.assertTrue(verify_record_pin(ind_inc))

    def test_adapters_force_synthetic_for_presets_and_unverified_by_default(self) -> None:
        wd_raw = {
            "deployment": {
                "chain": "ethereum",
                "chain_id": 1,
                "block_number": 21000000,
                "block_timestamp": 1730000000,
                "tx_hash": "0x" + "1" * 64,
                "deployer": "0x" + "2" * 40,
                "contract_address": "0x" + "3" * 40,
            },
            "features": {"code_sha256": "b" * 64},
            "triage": {"label": "SUSPICIOUS", "score": 65, "signals": [{"code": "ORACLE_SWAP_LENDING_COMBO", "weight": 35, "detail": "x"}]},
        }
        inc_user = incident_from_watchdog_alert(wd_raw)
        self.assertEqual(inc_user.provenance, "user_submitted_unverified")

        inc_preset = incident_from_watchdog_alert(wd_raw, preset_id="deploy-unknown-oracle-borrow", trusted_runtime_verification=True)
        self.assertEqual(inc_preset.provenance, "synthetic_fixture")

        inc_scan = incident_from_scan_report({"chain_id": 1, "target": "Vault.sol", "findings": []}, preset_id="scan-preset-1")
        self.assertEqual(inc_scan.provenance, "synthetic_fixture")

        inc_trace = incident_from_trace_summary(
            {"chainId": 1, "asset": "ETH", "seedPrincipalRaw": "1000", "conserved": True, "methods": {"fifo": {}, "haircut": {}}},
            preset_id="trace-preset-1",
        )
        self.assertEqual(inc_trace.provenance, "synthetic_fixture")


class DeduplicationTests(unittest.TestCase):
    def test_fingerprint_validation_and_idempotent_dedup_with_conflicting_evidence(self) -> None:
        with self.assertRaises(ValueError):
            compute_event_fingerprint("watchdog_deployment", "ethereum")

        fp1 = compute_event_fingerprint("watchdog_deployment", "ethereum", preset_id="demo-oracle")
        fp2 = compute_event_fingerprint("watchdog_deployment", "ETHEREUM", preset_id="DEMO-ORACLE")
        self.assertEqual(fp1, fp2)

        store = ObservatoryStore(":memory:")
        try:
            inc1 = build_incident_record(
                incident_id="dedup-001",
                title="Oracle deployment",
                protocol="Unknown",
                chain="ethereum",
                provenance="synthetic_fixture",
                first_observed_at="2026-12-01T00:00:00Z",
                attack_vectors=normalize_signals(["ORACLE_SWAP_LENDING_COMBO"]),
                evidence=(
                    EvidenceItem(
                        evidence_id="dedup-ev-1",
                        kind="static_observation",
                        fact_type="static_observation",
                        source="preset:demo-oracle",
                        observed_at="2026-12-01T00:00:00Z",
                        summary="Initial observation",
                    ),
                ),
                event_fingerprint=fp1,
                metadata={"preset_id": "demo-oracle", "is_preset": True},
            )
            obs1 = ObservationRecord(
                observation_id="obs-1",
                event_fingerprint=fp1,
                chain="ethereum",
                source_type="watchdog_preset",
                provenance="synthetic_fixture",
                observed_at="2026-12-01T00:00:00Z",
                observed_ts=ts_from_iso_utc("2026-12-01T00:00:00Z"),
                payload={"attempt": 1},
            )
            alert1 = AlertRecord(
                alert_id="alert-1",
                observation_id="obs-1",
                event_fingerprint=fp1,
                verdict="SUSPICIOUS",
                score=53,
                vectors=({"vector": "oracle_manipulation", "confidence": 0.64},),
                created_at="2026-12-01T00:00:00Z",
            )

            saved1, created1 = store.ingest_observation_for_incident(obs1, inc1, alert=alert1)
            self.assertTrue(created1)
            self.assertEqual(saved1.incident_id, "dedup-001")

            # Re-submit identical event with new observation_id & alert_id -> NO duplicate incident
            obs2 = ObservationRecord(
                observation_id="obs-2",
                event_fingerprint=fp1,
                chain="ethereum",
                source_type="watchdog_preset",
                provenance="synthetic_fixture",
                observed_at="2026-12-01T00:05:00Z",
                observed_ts=ts_from_iso_utc("2026-12-01T00:05:00Z"),
                payload={"attempt": 2},
            )
            alert2 = AlertRecord(
                alert_id="alert-2",
                observation_id="obs-2",
                event_fingerprint=fp1,
                verdict="SUSPICIOUS",
                score=53,
                vectors=({"vector": "oracle_manipulation", "confidence": 0.64},),
                created_at="2026-12-01T00:05:00Z",
            )
            inc2_dup = build_incident_record(
                incident_id="dedup-002-should-not-exist",
                title="Oracle deployment duplicate",
                protocol="Unknown",
                chain="ethereum",
                provenance="synthetic_fixture",
                first_observed_at="2026-12-01T00:05:00Z",
                evidence=(inc1.evidence[0],),
                event_fingerprint=fp1,
            )
            saved2, created2 = store.ingest_observation_for_incident(obs2, inc2_dup, alert=alert2)
            self.assertFalse(created2)
            self.assertEqual(saved2.incident_id, "dedup-001")
            self.assertEqual(len(store.list_incidents()), 1)
            self.assertEqual(len(store.list_observations("dedup-001")), 2)
            self.assertEqual(len(store.list_alerts("dedup-001")), 2)

            # Third observation brings conflicting evidence -> STILL 1 incident, appended revision!
            obs3 = ObservationRecord(
                observation_id="obs-3",
                event_fingerprint=fp1,
                chain="ethereum",
                source_type="external_report",
                provenance="user_submitted_unverified",
                observed_at="2026-12-01T01:00:00Z",
                observed_ts=ts_from_iso_utc("2026-12-01T01:00:00Z"),
                payload={"claim": "conflicting loss $999"},
            )
            inc3_conflict = build_incident_record(
                incident_id="dedup-003-should-not-exist",
                title="Conflicting report",
                protocol="Unknown",
                chain="ethereum",
                provenance="user_submitted_unverified",
                first_observed_at="2026-12-01T01:00:00Z",
                evidence=(
                    EvidenceItem(
                        evidence_id="dedup-ev-conflict",
                        kind="external_claim",
                        fact_type="external_claim",
                        source="rumor://conflict",
                        observed_at="2026-12-01T01:00:00Z",
                        summary="Conflicting claim attached to same fingerprint.",
                        data={"claimed_loss_usd_exact": "999.00"},
                    ),
                ),
                event_fingerprint=fp1,
            )
            saved3, created3 = store.ingest_observation_for_incident(obs3, inc3_conflict)
            self.assertFalse(created3)
            self.assertEqual(saved3.incident_id, "dedup-001")
            self.assertEqual(len(store.list_incidents()), 1)
            self.assertEqual(len(saved3.revisions), 2)
            self.assertEqual(len(store.list_observations("dedup-001")), 3)
            self.assertTrue(any("Conflicting claim" in e.summary for e in saved3.evidence))
            self.assertTrue(verify_record_pin(saved3))
        finally:
            store.close()


class TemporalAntiLeakageInvarianceTests(unittest.TestCase):
    def test_all_six_historical_incidents_zero_future_leakage_and_append_invariance(self) -> None:
        corpus = build_seed_corpus()
        historical = [i for i in corpus if i.provenance == "historical_reconstruction"]
        self.assertEqual(len(historical), 6)
        inv = EvidenceInvestigator()

        for inc in historical:
            t0 = inc.first_observed_ts
            future_revs = [r for r in inc.revisions if r.timestamp_ts > t0]
            future_reasons = {r.reason for r in future_revs}
            future_ev_ids = {e.evidence_id for e in inc.evidence if e.observed_at_ts > t0}

            rec_t0 = reconstruct_incident_as_of(inc, t0)
            self.assertTrue(verify_record_pin(rec_t0))
            self.assertTrue(all(r.timestamp_ts <= t0 for r in rec_t0.revisions))
            self.assertTrue(all(e.observed_at_ts <= t0 for e in rec_t0.evidence))
            for r in rec_t0.revisions:
                self.assertNotIn(r.reason, future_reasons)
            for e in rec_t0.evidence:
                self.assertNotIn(e.evidence_id, future_ev_ids)

            # Graph & timeline at t0 must contain ZERO future reasons/timestamps/evidence
            g_t0 = build_incident_graph(inc, as_of_ts=t0)
            snap_t0 = g_t0.snapshot_as_of(t0)
            ms_t0 = timeline_milestones(inc, as_of_ts=t0)
            self.assertTrue(all(m["timestamp"] <= t0 for m in ms_t0))
            self.assertTrue(all(m["reason"] not in future_reasons for m in ms_t0))
            self.assertTrue(all(n.created_at <= t0 for n in snap_t0.nodes))
            self.assertTrue(all(e.observed_at <= t0 for e in snap_t0.edges))
            self.assertEqual(
                next(n for n in snap_t0.nodes if n.node_id == f"inc:{inc.incident_id}").attributes["status"],
                rec_t0.status,
            )

            # Brief at t0 must contain ZERO future evidence IDs
            brief_t0 = inv.investigate(inc, as_of_ts=t0)
            cited_in_brief = {eid for f in brief_t0.verified_facts for eid in f.evidence_ids}
            self.assertFalse(cited_in_brief & future_ev_ids)

            # Similarity at t0 strictly against reconstructed corpus
            sim_t0 = TemporalKnowledgeGraph().find_similar_incidents(inc, as_of_ts=t0, incidents=corpus)
            self.assertTrue(all(m.first_observed_ts <= t0 for m in sim_t0))

            # Append a brand-new future revision + evidence at T_future > max timestamp
            t_future = max([inc.first_observed_ts, *(r.timestamp_ts for r in inc.revisions), *(e.observed_at_ts for e in inc.evidence)]) + 86400 * 30
            inc_plus_future = append_revision(
                inc,
                actor="future-analyst",
                reason="FUTURE_SECRET_REVISION_REASON_2029",
                timestamp=f"2029-01-01T00:00:00Z",
                status="resolved",
                financial_impact=FinancialImpact(confirmed_loss_usd_exact="999999999.00", recovered_usd_exact="123456.00"),
                new_evidence=(
                    EvidenceItem(
                        evidence_id=f"{inc.incident_id}-ev-future-999",
                        kind="recovery_event",
                        fact_type="on_chain_fact",
                        source="https://etherscan.io/tx/0x" + "f" * 64,
                        observed_at="2029-01-01T00:00:00Z",
                        summary="FUTURE_SECRET_RECOVERY_EVENT",
                    ),
                ),
            )
            self.assertGreater(t_future, t0)

            # Strict invariance: NOTHING at t0 may change by a single bit!
            rec_t0_after = reconstruct_incident_as_of(inc_plus_future, t0)
            self.assertEqual(rec_t0_after.record_sha256, rec_t0.record_sha256)
            self.assertEqual(rec_t0_after.to_dict(), rec_t0.to_dict())

            snap_t0_after = build_incident_graph(inc_plus_future, as_of_ts=t0).snapshot_as_of(t0)
            self.assertEqual(snap_t0_after.snapshot_sha256, snap_t0.snapshot_sha256)

            ms_t0_after = timeline_milestones(inc_plus_future, as_of_ts=t0)
            self.assertEqual(ms_t0_after, ms_t0)

            brief_t0_after = inv.investigate(inc_plus_future, as_of_ts=t0)
            self.assertEqual(brief_t0_after.brief_sha256, brief_t0.brief_sha256)

            corpus_after = [inc_plus_future if x.incident_id == inc.incident_id else x for x in corpus]
            sim_t0_after = TemporalKnowledgeGraph().find_similar_incidents(inc_plus_future, as_of_ts=t0, incidents=corpus_after)
            self.assertEqual([m.to_dict() for m in sim_t0_after], [m.to_dict() for m in sim_t0])


class StoreOCCMigrationsAndImmutabilityTests(unittest.TestCase):
    def test_schema_migrations_and_rollback(self) -> None:
        store = ObservatoryStore(":memory:")
        try:
            self.assertEqual(store.schema_version(), CURRENT_SCHEMA_VERSION)
            self.assertEqual(store.rollback_to(1), 1)
            self.assertEqual(store.rollback_to(0), 0)
            self.assertEqual(store.migrate(CURRENT_SCHEMA_VERSION), CURRENT_SCHEMA_VERSION)
        finally:
            store.close()

    def test_db_immutability_triggers_and_occ_guards(self) -> None:
        store = ObservatoryStore(":memory:")
        try:
            inc = build_incident_record(
                incident_id="occ-001",
                title="OCC test",
                protocol="OccProto",
                chain="ethereum",
                first_observed_at="2026-01-01T00:00:00Z",
                evidence=(
                    EvidenceItem(
                        evidence_id="occ-ev-1",
                        kind="on_chain_tx",
                        fact_type="on_chain_fact",
                        source="https://etherscan.io/tx/0x1",
                        observed_at="2026-01-01T00:00:00Z",
                        summary="Initial fact",
                    ),
                ),
            )
            store.save_incident(inc)

            # Direct SQL UPDATE/DELETE on revisions and evidence must ABORT via triggers
            with self.assertRaises(sqlite3.IntegrityError):
                store._conn.execute("UPDATE revisions SET reason = 'tampered' WHERE incident_id = 'occ-001'")
            with self.assertRaises(sqlite3.IntegrityError):
                store._conn.execute("DELETE FROM revisions WHERE incident_id = 'occ-001'")
            with self.assertRaises(sqlite3.IntegrityError):
                store._conn.execute("UPDATE evidence SET evidence_json = '{}' WHERE incident_id = 'occ-001'")
            with self.assertRaises(sqlite3.IntegrityError):
                store._conn.execute("DELETE FROM evidence WHERE incident_id = 'occ-001'")

            # delete_incident() must raise ImmutableHistoryError
            with self.assertRaises(ImmutableHistoryError):
                store.delete_incident("occ-001")

            # Missing OCC args rejected
            r2 = append_revision(inc, actor="a", reason="Second rev", timestamp="2026-01-02T00:00:00Z", status="confirmed")
            with self.assertRaises(StaleRevisionError):
                store.save_incident(r2)

            # Valid OCC succeeds
            store.save_incident(
                r2,
                expected_parent_revision_id="rev-001",
                expected_record_sha256=inc.record_sha256,
            )

            # Overwriting newer incident with older valid record raises StaleRevisionError
            with self.assertRaises(StaleRevisionError):
                store.save_incident(
                    inc,
                    expected_parent_revision_id="rev-001",
                    expected_record_sha256=inc.record_sha256,
                )

            # Mutating/deleting existing revision or evidence rejected with ImmutableHistoryError
            bad_trunc = r2
            with self.assertRaises(ImmutableHistoryError):
                # Force head to match r2 while stripping rev-001
                stripped = type(r2)(
                    schema_version=r2.schema_version,
                    incident_id=r2.incident_id,
                    title=r2.title,
                    protocol=r2.protocol,
                    chain=r2.chain,
                    status=r2.status,
                    first_observed_at=r2.first_observed_at,
                    first_observed_ts=r2.first_observed_ts,
                    first_observed_block=r2.first_observed_block,
                    coverage=r2.coverage,
                    attack_vectors=r2.attack_vectors,
                    financial_impact=r2.financial_impact,
                    evidence=r2.evidence,
                    attributions=r2.attributions,
                    defensive_plan=r2.defensive_plan,
                    revisions=(r2.revisions[1],),
                    record_sha256="",
                    provenance=r2.provenance,
                    metadata=r2.metadata,
                )
                from observatory.incident_model import compute_record_sha256

                pinned_stripped = type(r2)(**{**stripped.__dict__, "record_sha256": compute_record_sha256(stripped.to_dict())})
                store.save_incident(
                    pinned_stripped,
                    expected_parent_revision_id="rev-002",
                    expected_record_sha256=bad_trunc.record_sha256,
                )

            # get_incident_at_revision & get_incident_as_of return exact historical state
            at_rev1 = store.get_incident_at_revision("occ-001", "rev-001")
            self.assertEqual(at_rev1.status, "investigating")
            self.assertEqual(len(at_rev1.revisions), 1)
            self.assertTrue(verify_record_pin(at_rev1))

            as_of_d1 = store.get_incident_as_of("occ-001", ts_from_iso_utc("2026-01-01T12:00:00Z"))
            self.assertEqual(as_of_d1.record_sha256, at_rev1.record_sha256)
        finally:
            store.close()

    def test_concurrent_writers_occ_and_crash_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "occ_race.db"
            store = ObservatoryStore(db_path)
            try:
                base = build_incident_record(
                    incident_id="race-001",
                    title="Race test",
                    protocol="RaceProto",
                    chain="ethereum",
                    first_observed_at="2026-02-01T00:00:00Z",
                )
                store.save_incident(base)

                cand_a = append_revision(base, actor="writer-a", reason="Branch A", timestamp="2026-02-02T00:00:00Z", status="confirmed")
                cand_b = append_revision(base, actor="writer-b", reason="Branch B", timestamp="2026-02-02T00:00:01Z", status="disputed")

                barrier = threading.Barrier(2)
                outcomes: list[str] = []
                out_lock = threading.Lock()

                def _worker(cand):
                    barrier.wait()
                    try:
                        store.save_incident(
                            cand,
                            expected_parent_revision_id="rev-001",
                            expected_record_sha256=base.record_sha256,
                        )
                        with out_lock:
                            outcomes.append("ok")
                    except StaleRevisionError:
                        with out_lock:
                            outcomes.append("stale")

                t1 = threading.Thread(target=_worker, args=(cand_a,))
                t2 = threading.Thread(target=_worker, args=(cand_b,))
                t1.start()
                t2.start()
                t1.join()
                t2.join()

                self.assertEqual(sorted(outcomes), ["ok", "stale"])
                final = store.get_incident("race-001")
                self.assertEqual(len(final.revisions), 2)
                self.assertTrue(verify_record_pin(final))

                # Simulated crash / failure mid-transaction rolls back cleanly
                prior_sha = final.record_sha256
                bad_rev = append_revision(
                    final,
                    actor="crash-writer",
                    reason="Will fail mid-tx",
                    timestamp="2026-02-03T00:00:00Z",
                    new_evidence=(
                        EvidenceItem(
                            evidence_id="ev-ok",
                            kind="note",
                            fact_type="analyst_inference",
                            source="test",
                            observed_at="2026-02-03T00:00:00Z",
                            summary="Valid row inserted before crash",
                        ),
                    ),
                )
                with store._lock:
                    store._conn.execute("BEGIN IMMEDIATE;")
                    try:
                        store._conn.execute(
                            "INSERT INTO revisions (incident_id, revision_id, timestamp_ts, timestamp_iso, actor, reason, record_sha256, revision_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                            ("race-001", "rev-003", 1770076800, "2026-02-03T00:00:00Z", "crash", "partial", "0" * 64, "{}"),
                        )
                        raise RuntimeError("simulated mid-transaction crash")
                    except RuntimeError:
                        store._conn.execute("ROLLBACK;")

                after_crash = store.get_incident("race-001")
                self.assertEqual(after_crash.record_sha256, prior_sha)
                self.assertEqual(len(store.list_revisions("race-001")), 2)
                self.assertTrue(verify_record_pin(after_crash))
                self.assertTrue(verify_record_pin(bad_rev))
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
