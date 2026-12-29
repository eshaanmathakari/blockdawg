"""Unit tests for Phase 1 Durable Read-Only Observation Pipeline & Evidence Envelope."""

from __future__ import annotations

import sqlite3
import threading
import unittest
from typing import Any

from observatory.evidence_envelope import (
    ENVELOPE_SCHEMA_VERSION,
    EvidenceEnvelope,
    append_transformation,
    build_evidence_envelope,
    mark_reorg_superseded,
    verify_envelope_integrity,
)
from observatory.incident_model import build_incident_record, CoverageSummary
from observatory.observer import DurableObserver
from observatory.store import CURRENT_SCHEMA_VERSION, ImmutableHistoryError, ObservatoryStore


class FakeRpcClient:
    """Deterministic in-memory EVM JSON-RPC client supporting faults, reorgs, and stop hooks."""

    def __init__(
        self,
        blocks: dict[int, dict[str, Any]],
        *,
        receipts: dict[str, dict[str, Any]] | None = None,
        code_map: dict[str, str] | None = None,
        fail_counts: dict[int, int] | None = None,
        on_block_call: Any | None = None,
    ) -> None:
        self.rpc_urls = ("https://fake-rpc.example/mainnet",)
        self.blocks = dict(blocks)
        self.receipts = dict(receipts or {})
        self.code_map = dict(code_map or {})
        self.fail_counts = dict(fail_counts or {})
        self.on_block_call = on_block_call
        self.calls: list[tuple[str, list[Any]]] = []

    def call(self, method: str, params: list[Any]) -> Any:
        self.calls.append((method, list(params)))
        if method == "eth_blockNumber":
            return hex(max(self.blocks)) if self.blocks else "0x0"
        if method == "eth_getBlockByNumber":
            bn = int(params[0], 16)
            if self.fail_counts.get(bn, 0) > 0:
                self.fail_counts[bn] -= 1
                raise RuntimeError(f"Injected RPC 503 on block {bn}")
            if self.on_block_call is not None:
                self.on_block_call(bn)
            return self.blocks.get(bn)
        raise RuntimeError(f"Unexpected RPC method {method}")

    def batch_call_safe(self, requests: list[tuple[str, list[Any]]]) -> list[tuple[Any, str | None]]:
        out: list[tuple[Any, str | None]] = []
        for method, params in requests:
            self.calls.append((method, list(params)))
            if method == "eth_getTransactionReceipt":
                txh = str(params[0]).lower()
                out.append((self.receipts.get(txh), None))
            elif method == "eth_getCode":
                addr = str(params[0]).lower()
                out.append((self.code_map.get(addr, "0x6000"), None))
            elif method == "eth_getTransactionCount":
                out.append(("0x0", None))
            elif method == "eth_getBalance":
                out.append(("0xde0b6b3a7640000", None))
            else:
                out.append((None, f"unsupported:{method}"))
        return out


def _make_chain(start: int, count: int, *, hash_tag: str = "a", tx_at: dict[int, list[dict[str, Any]]] | None = None) -> dict[int, dict[str, Any]]:
    blocks: dict[int, dict[str, Any]] = {}
    prev = "0x" + "0" * 64
    for i in range(count):
        bn = start + i
        bh = f"0x{hash_tag}{bn:063x}"
        blocks[bn] = {
            "number": hex(bn),
            "hash": bh,
            "parentHash": prev,
            "timestamp": hex(1735000000 + i * 12),
            "transactions": list((tx_at or {}).get(bn, ())),
        }
        prev = bh
    return blocks


class EvidenceEnvelopeTests(unittest.TestCase):
    def test_all_14_fields_integrity_transformation_and_immutability(self) -> None:
        env = build_evidence_envelope(
            evidence_id="env-001",
            source_type="rpc_block_observation",
            source_reference="rpc:ethereum:21000001",
            chain_id=1,
            event_time=1735000000,
            observation_time=1735000005,
            publication_time=None,
            acquisition_time=1735000004,
            verification_status="runtime_observed",
            payload={"block_number": 21000001, "block_hash": "0x" + "a" * 64},
        )
        d = env.to_dict()
        for req_key in (
            "schema_version",
            "evidence_id",
            "source_type",
            "source_reference",
            "chain_id",
            "event_time",
            "observation_time",
            "publication_time",
            "acquisition_time",
            "content_sha256",
            "parent_revision",
            "verification_status",
            "uncertainty",
            "transformation_history",
            "envelope_sha256",
        ):
            self.assertIn(req_key, d)
        self.assertEqual(d["schema_version"], ENVELOPE_SCHEMA_VERSION)
        self.assertIsNone(d["publication_time"])
        self.assertTrue(d["uncertainty"]["publication_time_unavailable"])
        self.assertTrue(verify_envelope_integrity(env))

        tampered = dict(d)
        tampered["payload"] = {"block_number": 99999999}
        self.assertFalse(verify_envelope_integrity(tampered))

        child = append_transformation(
            env,
            new_evidence_id="env-002",
            step="enrich",
            timestamp=1735000010,
            actor="tester",
            note="added metadata",
            new_payload={**env.payload, "enriched": True},
        )
        self.assertEqual(child.parent_revision, env.envelope_sha256)
        self.assertEqual(len(child.transformation_history), 2)
        self.assertTrue(verify_envelope_integrity(child))

        sup = mark_reorg_superseded(
            env,
            new_evidence_id="env-001-reorg",
            replacement_block_hash="0x" + "b" * 64,
            timestamp=1735000020,
        )
        self.assertEqual(sup.verification_status, "superseded_reorg")
        self.assertEqual(sup.parent_revision, env.envelope_sha256)

        store = ObservatoryStore(":memory:")
        try:
            store.save_evidence_envelope(env)
            store.save_evidence_envelope(sup)
            loaded = store.get_evidence_envelope("env-001")
            assert loaded is not None
            self.assertEqual(loaded.envelope_sha256, env.envelope_sha256)
            with self.assertRaises(sqlite3.IntegrityError):
                store._conn.execute("UPDATE evidence_envelopes SET verification_status = 'disputed'")
            with self.assertRaises(sqlite3.IntegrityError):
                store._conn.execute("DELETE FROM evidence_envelopes")
        finally:
            store.close()


class Phase1SchemaMigrationTests(unittest.TestCase):
    def test_v3_migration_and_rollback_cycle(self) -> None:
        store = ObservatoryStore(":memory:")
        try:
            self.assertEqual(store.schema_version(), CURRENT_SCHEMA_VERSION)
            self.assertGreaterEqual(CURRENT_SCHEMA_VERSION, 3)
            self.assertEqual(store.rollback_to(2), 2)
            self.assertEqual(store.rollback_to(1), 1)
            self.assertEqual(store.rollback_to(0), 0)
            self.assertEqual(store.migrate(3), 3)
            # Re-verify immutability trigger restored on v3
            env = build_evidence_envelope(
                evidence_id="env-mig",
                source_type="public_disclosure",
                source_reference="https://example.org/disclosure",
                chain_id=1,
                event_time=None,
                observation_time=1735000100,
                publication_time=1735000090,
                acquisition_time=1735000100,
                payload={"ok": True},
            )
            store.save_evidence_envelope(env)
            self.assertEqual(len(store.list_evidence_envelopes(source_type="public_disclosure")), 1)
        finally:
            store.close()


class DurableObserverTests(unittest.TestCase):
    def test_graceful_stop_checkpoint_resume_and_idempotency(self) -> None:
        blocks = _make_chain(100, 10)
        stop_ev = threading.Event()

        def _trigger_stop(bn: int) -> None:
            if bn == 105:
                stop_ev.set()

        client = FakeRpcClient(blocks, on_block_call=_trigger_stop)
        store = ObservatoryStore(":memory:")
        try:
            logs: list[dict[str, Any]] = []
            obs = DurableObserver(store, chain="ethereum", client=client, sleep_fn=lambda _: None, log_fn=logs.append)
            r1 = obs.scan_range(100, 109, stop_event=stop_ev)
            self.assertTrue(r1["stopped_early"])
            self.assertEqual(r1["status"], "stopped")
            self.assertEqual(r1["blocks_observed"], 6)  # 100..105 observed, stopped before 106

            cp = store.get_observation_checkpoint("ethereum")
            assert cp is not None
            self.assertEqual(cp["last_observed_block"], 105)

            # Resume without stop_event -> finishes 106..109 cleanly
            r2 = obs.resume(to_block=109, max_blocks=20)
            self.assertEqual(r2["status"], "ok")
            self.assertEqual(r2["from_block"], 106)
            self.assertEqual(r2["blocks_observed"], 4)

            # Idempotent re-scan over 100..109 -> ZERO duplicates written!
            r3 = obs.scan_range(100, 109)
            self.assertEqual(r3["status"], "ok")
            self.assertEqual(r3["blocks_observed"], 0)
            self.assertEqual(r3["duplicates_skipped"], 10)

            envs = store.list_evidence_envelopes(source_type="rpc_block_observation")
            self.assertEqual(len(envs), 10)
            health = obs.get_health_metrics()
            self.assertEqual(health["observation_coverage"]["observed_blocks"], 10)
            self.assertEqual(health["duplicates_skipped"], 10)
            self.assertEqual(health["recoveries"], 2)
        finally:
            store.close()

    def test_retries_backoff_unavailable_and_skipped_ranges(self) -> None:
        blocks = _make_chain(200, 5)
        sleeps: list[float] = []
        # Block 201 fails once (recovers on retry); block 202 fails always (exhausts retries -> unavailable)
        client = FakeRpcClient(blocks, fail_counts={201: 1, 202: 99})
        store = ObservatoryStore(":memory:")
        try:
            obs = DurableObserver(
                store,
                chain="ethereum",
                client=client,
                max_retries=2,
                base_backoff_s=0.1,
                max_backoff_s=0.5,
                sleep_fn=sleeps.append,
            )
            res = obs.scan_range(200, 204, skip_blocks=(203,))
            self.assertEqual(res["status"], "partial")
            self.assertEqual(res["blocks_attempted"], 4)
            self.assertEqual(res["blocks_observed"], 3)  # 200, 201 (retried), 204
            self.assertEqual(res["blocks_unavailable"], 1)  # 202
            self.assertEqual(res["blocks_skipped"], 1)  # 203
            self.assertEqual(res["provider_errors"], 4)  # 1 on 201 + 3 on 202
            self.assertGreaterEqual(len(sleeps), 3)

            unavail = store.list_coverage_ranges("ethereum", status="unavailable")
            self.assertEqual([r["from_block"] for r in unavail], [202])
            skipped = store.list_coverage_ranges("ethereum", status="skipped")
            self.assertEqual([r["from_block"] for r in skipped], [203])
        finally:
            store.close()

    def test_reorg_detection_versions_block_hash_and_supersedes_envelope(self) -> None:
        blocks_a = _make_chain(300, 4, hash_tag="a")
        store = ObservatoryStore(":memory:")
        try:
            obs_a = DurableObserver(store, chain="ethereum", client=FakeRpcClient(blocks_a), sleep_fn=lambda _: None)
            r1 = obs_a.scan_range(300, 303)
            self.assertEqual(r1["reorgs_detected"], 0)

            # Simulate chain reorg starting at block 302 with new hash_tag="b"
            blocks_b = _make_chain(300, 4, hash_tag="b")
            # Keep 300 & 301 canonical so reorg happens at 302
            blocks_b[300] = blocks_a[300]
            blocks_b[301] = blocks_a[301]
            blocks_b[302]["parentHash"] = blocks_a[301]["hash"]
            blocks_b[303]["parentHash"] = blocks_b[302]["hash"]

            obs_b = DurableObserver(store, chain="ethereum", client=FakeRpcClient(blocks_b), sleep_fn=lambda _: None)
            r2 = obs_b.scan_range(300, 303)
            self.assertEqual(r2["duplicates_skipped"], 2)  # 300, 301 unchanged
            self.assertEqual(r2["blocks_observed"], 2)  # 302, 303 re-observed
            self.assertEqual(r2["reorgs_detected"], 2)

            vers_302 = store.list_block_hash_versions("ethereum", 302)
            self.assertEqual(len(vers_302), 2)
            self.assertEqual(vers_302[0]["superseded_by_version"], 2)
            self.assertIsNone(vers_302[1]["superseded_by_version"])

            superseded = store.list_evidence_envelopes(verification_status="superseded_reorg")
            self.assertEqual(len(superseded), 2)
            self.assertTrue(all(e.parent_revision is not None for e in superseded))
        finally:
            store.close()

    def test_unreviewed_alert_never_classified_confirmed_and_coverage_separated(self) -> None:
        tx_hash = "0x" + "f" * 64
        contract_addr = "0x" + "c" * 40
        # Flash-loan + selfdestruct minimal creation bytecode triggers non-benign alert
        creation = "0x" + "631b11d0ff" + "ff" + "00" * 64
        tx = {
            "hash": tx_hash,
            "from": "0x" + "d" * 40,
            "to": None,
            "input": creation,
            "transactionIndex": "0x0",
            "gas": "0x100000",
        }
        blocks = _make_chain(400, 2, tx_at={400: [tx]})
        receipts = {
            tx_hash: {
                "contractAddress": contract_addr,
                "status": "0x1",
                "gasUsed": "0x50000",
                "logs": [{"address": contract_addr, "topics": [], "data": "0x"} for _ in range(5)],
            }
        }
        code_map = {contract_addr: "0x"}  # empty runtime -> atomic constructor signal
        store = ObservatoryStore(":memory:")
        try:
            # Add a separate incident with partial incident coverage to verify separation
            store.save_incident(
                build_incident_record(
                    incident_id="inc-sep",
                    title="Separate partial incident",
                    protocol="Sep",
                    chain="ethereum",
                    first_observed_at="2026-01-01T00:00:00Z",
                    coverage=CoverageSummary(status="partial", blocks_attempted=5, blocks_observed=3, blocks_failed=2),
                )
            )
            obs = DurableObserver(
                store,
                chain="ethereum",
                client=FakeRpcClient(blocks, receipts=receipts, code_map=code_map),
                sleep_fn=lambda _: None,
            )
            res = obs.scan_range(400, 401)
            self.assertEqual(res["deployments_observed"], 1)
            self.assertEqual(res["alerts_emitted"], 1)

            # Unreviewed alert MUST NOT auto-promote to confirmed malicious incident!
            self.assertEqual(len(store.list_incidents()), 0)  # inc-sep is user_submitted_unverified -> private by default
            self.assertEqual(len(store.list_incidents(include_private=True)), 1)
            dep_envs = store.list_evidence_envelopes(source_type="rpc_deployment_observation")
            self.assertEqual(len(dep_envs), 1)
            self.assertEqual(dep_envs[0].verification_status, "runtime_observed")
            self.assertTrue(dep_envs[0].uncertainty["unreviewed_heuristic_alert"])
            self.assertFalse(dep_envs[0].uncertainty["confirmed_malicious"])
            self.assertIsNone(dep_envs[0].publication_time)

            health = obs.get_health_metrics()
            self.assertEqual(health["observation_coverage"]["observed_blocks"], 2)
            self.assertEqual(health["incident_coverage"]["partial"], 1)
        finally:
            store.close()

    def test_receipt_batch_and_per_tx_errors_record_unavailable_coverage(self) -> None:
        tx_a = {"hash": "0x" + "1" * 64, "from": "0x" + "a" * 40, "to": None, "input": "0x6000", "transactionIndex": "0x0"}
        tx_b = {"hash": "0x" + "2" * 64, "from": "0x" + "b" * 40, "to": None, "input": "0x6000", "transactionIndex": "0x0"}
        blocks = _make_chain(500, 2, tx_at={500: [tx_a], 501: [tx_b]})

        class BatchFailClient(FakeRpcClient):
            def batch_call_safe(self, requests: list[tuple[str, list[Any]]]) -> list[tuple[Any, str | None]]:
                if requests and requests[0][1][0] == tx_a["hash"]:
                    raise RuntimeError("503 batch failure")
                # Per-tx error on tx_b
                return [(None, "receipt_timeout")]

        store = ObservatoryStore(":memory:")
        try:
            obs = DurableObserver(store, chain="ethereum", client=BatchFailClient(blocks), sleep_fn=lambda _: None)
            res = obs.scan_range(500, 501)
            self.assertEqual(res["provider_errors"], 2)
            self.assertEqual(res["deployments_observed"], 0)
            unavail = store.list_coverage_ranges("ethereum", status="unavailable")
            self.assertEqual(len(unavail), 2)
            details = " ".join(str(r["error_detail"]) for r in unavail)
            self.assertIn("receipt_batch_error", details)
            self.assertIn("receipt_error", details)
        finally:
            store.close()


if __name__ == "__main__":
    unittest.main()
