"""Unit tests for schema v5 continual-intelligence tables, triggers, CRUD, and observer hook.

Runs under strict stdlib-only mode:
    python3 -B -S -m unittest -v observatory/test_schema_v5.py
"""

from __future__ import annotations

import sqlite3
import unittest

from observatory.observer import DurableObserver
from observatory.store import CURRENT_SCHEMA_VERSION, ImmutableHistoryError, ObservatoryStore


class _StubRPCClient:
    """Minimal read-only RPC stub returning one block with one contract deployment."""

    rpc_urls = ("https://stub.invalid/rpc",)

    def __init__(self) -> None:
        self.tx_hash = "0x" + "ab" * 32
        self.block_hash = "0x" + "11" * 32
        self.parent_hash = "0x" + "00" * 32
        self.contract = "0x" + "22" * 20
        self.deployer = "0x" + "33" * 20

    def call(self, method: str, params: list[object]) -> object:
        if method == "eth_getBlockByNumber":
            return {
                "number": hex(100),
                "hash": self.block_hash,
                "parentHash": self.parent_hash,
                "timestamp": hex(1_700_000_000),
                "transactions": [
                    {
                        "hash": self.tx_hash,
                        "from": self.deployer,
                        "to": None,
                        "input": "0x6080604052",
                        "value": "0x0",
                    }
                ],
            }
        if method == "eth_getCode":
            return "0x6080604052"
        if method == "eth_getTransactionCount":
            return hex(5)
        if method == "eth_getBalance":
            return hex(10 ** 18)
        return None

    def batch_call_safe(self, reqs: list[tuple[str, list[object]]]) -> list[tuple[object, str | None]]:
        out: list[tuple[object, str | None]] = []
        for method, params in reqs:
            if method == "eth_getTransactionReceipt":
                out.append(
                    (
                        {
                            "transactionHash": self.tx_hash,
                            "contractAddress": self.contract,
                            "status": "0x1",
                        },
                        None,
                    )
                )
            else:
                out.append((self.call(method, params), None))
        return out


class TestSchemaV5MigrationAndTriggers(unittest.TestCase):
    def test_v4_to_v5_migration_and_rollback(self) -> None:
        store = ObservatoryStore(":memory:")
        try:
            self.assertEqual(CURRENT_SCHEMA_VERSION, 5)
            self.assertEqual(store.schema_version(), 5)

            # Roll back v5 -> v4: v5 tables must disappear
            self.assertEqual(store.rollback_to(4), 4)
            v5_tables = (
                "intelligence_baselines",
                "intelligence_verdicts",
                "semantic_memory_entries",
                "adjudication_records",
                "model_bundles",
                "model_promotions_log",
            )
            for tbl in v5_tables:
                row = store._conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name=?",
                    (tbl,),
                ).fetchone()
                self.assertIsNone(row, f"Table {tbl} should be dropped on rollback to v4")

            # Re-migrate v4 -> v5: all v5 tables restored
            self.assertEqual(store.migrate(5), 5)
            for tbl in v5_tables:
                row = store._conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name=?",
                    (tbl,),
                ).fetchone()
                self.assertIsNotNone(row, f"Table {tbl} should exist after migration to v5")
        finally:
            store.close()

    def test_immutability_triggers_on_verdicts_adjudications_and_promotion_logs(self) -> None:
        store = ObservatoryStore(":memory:")
        try:
            store.record_intelligence_verdict(
                {
                    "verdict_id": "ver-1",
                    "subject_id": "proto_a",
                    "observation_id": "obs-1",
                    "as_of_ts": 1000,
                    "model_bundle_id": "b-0",
                    "subsystem_verdicts": {"deterministic": {"risk_score": 0.1, "label": "normal"}},
                    "disagreement": {"conflict_score": 0.05},
                    "verification": {"passed": True},
                    "overall_risk_score": 0.1,
                    "overall_label": "normal",
                }
            )
            store.record_adjudication(
                {
                    "adjudication_id": "adj-1",
                    "verdict_id": "ver-1",
                    "observation_id": "obs-1",
                    "decision": "approved",
                    "reviewer_id": "reviewer-1",
                    "rationale": "Confirmed by replay",
                    "created_ts": 1010,
                }
            )
            store.save_model_bundle(
                {
                    "bundle_id": "b-0",
                    "version": "0.5.0",
                    "status": "active",
                    "training_cutoff_ts": 900,
                    "created_ts": 900,
                    "promoted_ts": 950,
                }
            )
            store.record_model_promotion_log(
                {
                    "log_id": "log-1",
                    "bundle_id": "b-0",
                    "action": "promote",
                    "actor": "admin",
                    "reason": "Initial champion",
                    "created_at": 950,
                }
            )

            for tbl, pk_col, pk_val in (
                ("intelligence_verdicts", "verdict_id", "ver-1"),
                ("adjudication_records", "adjudication_id", "adj-1"),
                ("model_promotions_log", "log_id", "log-1"),
            ):
                with self.assertRaises(sqlite3.IntegrityError):
                    store._conn.execute(f"DELETE FROM {tbl} WHERE {pk_col} = ?", (pk_val,))

            with self.assertRaises(sqlite3.IntegrityError):
                store._conn.execute(
                    "UPDATE intelligence_verdicts SET overall_label = 'critical' WHERE verdict_id = 'ver-1'"
                )
            with self.assertRaises(sqlite3.IntegrityError):
                store._conn.execute(
                    "UPDATE adjudication_records SET decision = 'rejected' WHERE adjudication_id = 'adj-1'"
                )
            with self.assertRaises(sqlite3.IntegrityError):
                store._conn.execute(
                    "UPDATE model_promotions_log SET action = 'rollback' WHERE log_id = 'log-1'"
                )

            # Duplicate verdict ID cannot overwrite via record method
            with self.assertRaises(sqlite3.IntegrityError):
                store.record_intelligence_verdict(
                    {
                        "verdict_id": "ver-1",
                        "subject_id": "proto_a",
                        "observation_id": "obs-1",
                        "as_of_ts": 1000,
                        "model_bundle_id": "b-0",
                    }
                )
        finally:
            store.close()

    def test_semantic_memory_admission_gate_python_and_sql(self) -> None:
        store = ObservatoryStore(":memory:")
        try:
            # Python-level rejection
            with self.assertRaises(ValueError):
                store.save_semantic_memory_entry(
                    {
                        "memory_id": "mem-bad",
                        "memory_kind": "conceptual",
                        "provenance": "ai_hypothesis",
                        "adjudication_status": "validated",
                        "adjudication_id": None,
                        "observation_time": 100,
                        "text": "Unverified self-promoted guess",
                    }
                )

            # Direct SQL INSERT bypass blocked by trigger
            with self.assertRaises(sqlite3.IntegrityError):
                store._conn.execute(
                    """
                    INSERT INTO semantic_memory_entries (
                        memory_id, memory_kind, source_envelope_id, publication_time,
                        observation_time, adjudication_id, adjudication_status, provenance,
                        text, features_json, content_sha256, created_at, superseded_by, entry_json
                    ) VALUES ('mem-sql-bad', 'episodic', NULL, NULL, 100, NULL, 'validated',
                              'ai_hypothesis', 'bypass', '{}', 'abc', 100, NULL, '{}')
                    """
                )

            # Quarantined AI hypothesis IS allowed and hidden from default listing
            store.save_semantic_memory_entry(
                {
                    "memory_id": "mem-q",
                    "memory_kind": "conceptual",
                    "provenance": "ai_hypothesis",
                    "observation_time": 100,
                    "text": "Pending review hypothesis",
                }
            )
            self.assertEqual(store.list_semantic_memory_entries(as_of_ts=500), [])
            self.assertEqual(
                len(store.list_semantic_memory_entries(as_of_ts=500, include_unvalidated=True)),
                1,
            )

            # Direct SQL UPDATE flipping to validated without adjudication_id blocked by trigger
            with self.assertRaises(sqlite3.IntegrityError):
                store._conn.execute(
                    "UPDATE semantic_memory_entries SET adjudication_status = 'validated' WHERE memory_id = 'mem-q'"
                )

            # Validated with adjudication_id succeeds and becomes visible
            store.save_semantic_memory_entry(
                {
                    "memory_id": "mem-q",
                    "memory_kind": "conceptual",
                    "provenance": "adjudicated_hypothesis",
                    "adjudication_status": "validated",
                    "adjudication_id": "adj-ok",
                    "observation_time": 100,
                    "text": "Pending review hypothesis",
                }
            )
            vis = store.list_semantic_memory_entries(as_of_ts=500)
            self.assertEqual(len(vis), 1)
            self.assertEqual(vis[0]["adjudication_id"], "adj-ok")
        finally:
            store.close()

    def test_full_v5_crud_round_trips_and_temporal_filtering(self) -> None:
        store = ObservatoryStore(":memory:")
        try:
            # Baselines
            saved_bl = store.save_intelligence_baseline(
                {
                    "baseline_id": "bl-eth",
                    "scope": "chain:1",
                    "model_version": "0.5.0",
                    "feature_schema": "v1",
                    "stats": {"mean": [1.0, 2.0]},
                    "sample_count": 42,
                    "updated_at": 1000,
                }
            )
            loaded_bl = store.get_intelligence_baseline("bl-eth")
            self.assertIsNotNone(loaded_bl)
            self.assertEqual(loaded_bl["content_sha256"], saved_bl["content_sha256"])
            self.assertEqual(loaded_bl["sample_count"], 42)

            # Verdicts filtered by as_of_ts
            store.record_intelligence_verdict(
                {
                    "verdict_id": "ver-t1",
                    "subject_id": "proto_1",
                    "observation_id": "obs-t1",
                    "as_of_ts": 1000,
                    "model_bundle_id": "b-1",
                    "verification": {"passed": True},
                    "overall_risk_score": 0.2,
                    "overall_label": "normal",
                }
            )
            store.record_intelligence_verdict(
                {
                    "verdict_id": "ver-t2",
                    "subject_id": "proto_1",
                    "observation_id": "obs-t2",
                    "as_of_ts": 2000,
                    "model_bundle_id": "b-1",
                    "verification": {"passed": True},
                    "overall_risk_score": 0.8,
                    "overall_label": "anomalous",
                }
            )
            self.assertEqual(len(store.list_intelligence_verdicts(subject_id="proto_1", as_of_ts=1500)), 1)
            self.assertEqual(len(store.list_intelligence_verdicts(subject_id="proto_1", as_of_ts=2500)), 2)

            # Research memory gated strictly on publication_time <= as_of_ts
            store.save_semantic_memory_entry(
                {
                    "memory_id": "mem-res-nopub",
                    "memory_kind": "research",
                    "provenance": "published_research",
                    "publication_time": None,
                    "observation_time": 100,
                    "text": "Undated research note",
                }
            )
            store.save_semantic_memory_entry(
                {
                    "memory_id": "mem-res-ok",
                    "memory_kind": "research",
                    "provenance": "published_research",
                    "publication_time": 1200,
                    "observation_time": 1300,
                    "text": "Dated research note",
                }
            )
            self.assertEqual(store.list_semantic_memory_entries(memory_kind="research", as_of_ts=1250), [])
            res_vis = store.list_semantic_memory_entries(memory_kind="research", as_of_ts=1500)
            self.assertEqual([r["memory_id"] for r in res_vis], ["mem-res-ok"])

            # Adjudications
            store.record_adjudication(
                {
                    "adjudication_id": "adj-10",
                    "verdict_id": "ver-t2",
                    "observation_id": "obs-t2",
                    "decision": "approved",
                    "reviewer_id": "lead",
                    "rationale": "Verified",
                    "created_ts": 2100,
                }
            )
            self.assertEqual(len(store.list_adjudications(verdict_id="ver-t2", decision="approved")), 1)

            # Model bundles & promotion logs
            store.save_model_bundle(
                {
                    "bundle_id": "b-0",
                    "version": "0.5.0",
                    "status": "archived",
                    "training_cutoff_ts": 1000,
                    "created_ts": 1000,
                    "promoted_ts": 1005,
                }
            )
            store.save_model_bundle(
                {
                    "bundle_id": "b-1",
                    "version": "0.5.1",
                    "parent_bundle_id": "b-0",
                    "status": "active",
                    "training_cutoff_ts": 2000,
                    "offline_eval_metrics": {"f1": 0.91},
                    "created_ts": 2000,
                    "promoted_ts": 2010,
                }
            )
            active = store.get_active_model_bundle()
            self.assertIsNotNone(active)
            self.assertEqual(active["bundle_id"], "b-1")
            self.assertEqual(len(store.list_model_bundles(status="archived")), 1)
            self.assertEqual(store.get_model_bundle("b-1")["metrics"]["f1"], 0.91)

            store.record_model_promotion_log(
                {
                    "log_id": "promo-1",
                    "bundle_id": "b-1",
                    "action": "promote",
                    "actor": "admin",
                    "reason": "Offline gate passed",
                    "metrics_snapshot": {"f1": 0.91},
                    "created_at": 2010,
                }
            )
            logs = store.list_model_promotion_logs(bundle_id="b-1")
            self.assertEqual(len(logs), 1)
            self.assertEqual(logs[0]["action"], "promote")
        finally:
            store.close()


class TestDurableObserverCallbackHook(unittest.TestCase):
    def test_on_observation_receives_events_and_is_fail_safe(self) -> None:
        received: list[dict[str, object]] = []
        store = ObservatoryStore(":memory:")
        try:
            obs = DurableObserver(
                store,
                chain="ethereum",
                client=_StubRPCClient(),
                clock_fn=lambda: 1_700_000_010.0,
                on_observation=received.append,
            )
            res = obs.scan_range(100, 100)
            self.assertEqual(res["status"], "ok")
            self.assertEqual(res["blocks_observed"], 1)
            self.assertEqual(res["deployments_observed"], 1)
            kinds = [e["event_kind"] for e in received]
            self.assertIn("block_envelope", kinds)
            self.assertIn("deployment_observation", kinds)
            self.assertEqual(obs.observation_callback_errors, 0)
        finally:
            store.close()

        # Callback raising an exception must NOT abort durable persistence
        store2 = ObservatoryStore(":memory:")
        try:
            def _boom(_event: dict[str, object]) -> None:
                raise RuntimeError("subscriber crashed")

            obs2 = DurableObserver(
                store2,
                chain="ethereum",
                client=_StubRPCClient(),
                clock_fn=lambda: 1_700_000_010.0,
                on_observation=_boom,
            )
            res2 = obs2.scan_range(100, 100)
            self.assertEqual(res2["status"], "ok")
            self.assertEqual(res2["blocks_observed"], 1)
            self.assertEqual(res2["deployments_observed"], 1)
            self.assertEqual(obs2.observation_callback_errors, 2)
            self.assertEqual(len(store2.list_evidence_envelopes()), 2)
        finally:
            store2.close()


if __name__ == "__main__":
    unittest.main()
