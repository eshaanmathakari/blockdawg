"""Defensive tests for bounded live watch polling and durable alert history."""

import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from observatory.trace_store import TraceStore
from observatory.watch_store import WatchStore
from tracer.live_orchestrator import _int
from tracer.live_watch import poll_node


class LiveWatchTests(unittest.TestCase):
    def test_poll_returns_normalized_row_and_exact_cursor(self):
        address = "0x" + "c" * 40
        record = {
            "isError": "0",
            "txreceipt_status": "1",
            "to": address,
            "value": "0x10",
            "hash": "0x" + "a" * 64,
            "blockNumber": "0x65",
            "timeStamp": "1700000000",
            "from": "0x" + "b" * 40,
            "tokenSymbol": "ETH",
            "tokenDecimal": "18",
        }

        class Provider:
            def __init__(self, budget, cancelled):
                pass

            def rpc(self, chain, method, args):
                return "0x68"

            def history(self, chain, wallet, asset, start, end):
                self.asserted = (start, end)
                return [record], False

        with patch("tracer.live_watch.Client", Provider):
            rows, cursor, gap = poll_node(
                {"chain_id": 1, "address": address, "metadata": {"asset": "native"}},
                100,
            )
        self.assertEqual((cursor, gap), (104, None))
        self.assertEqual(rows[0]["block_number"], 101)
        self.assertEqual(rows[0]["raw_amount"], "16")
        self.assertEqual(_int("0x10"), 16)

    def test_provider_failure_does_not_advance_cursor(self):
        class Broken:
            def __init__(self, budget, cancelled):
                pass

            def rpc(self, *args):
                raise RuntimeError("provider down")

        with patch("tracer.live_watch.Client", Broken):
            rows, cursor, gap = poll_node(
                {
                    "chain_id": 1,
                    "address": "0x" + "c" * 40,
                    "metadata": {"asset": "native"},
                },
                42,
            )
        self.assertEqual((rows, cursor, gap), ([], 42, "watch_invalid_provider_record"))

    def test_alerts_are_append_only_deduplicated_and_inactive_safe(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = TraceStore(Path(tmp) / "trace.sqlite")
            watches = WatchStore(store)
            jid = store.create_job({"mode": "live", "chain_id": 1})
            watches.put(jid, ["n1", "n2"])
            first = watches.append_observation(jid, "n1", "0xABC")
            self.assertIsNotNone(first)
            self.assertIsNone(watches.append_observation(jid, "n2", "0xabc"))
            with self.assertRaises(sqlite3.IntegrityError):
                store.db.execute("UPDATE trace_watch_alerts SET tx_hash='bad'")
            with self.assertRaises(sqlite3.IntegrityError):
                store.db.execute("DELETE FROM trace_watch_alerts")
            watches.delete(jid)
            self.assertIsNone(watches.append_observation(jid, "n1", "0xdef"))
            self.assertEqual(len(watches.alerts_after(jid)), 1)
            store.close()


class ReceiptWatchTests(unittest.TestCase):
    def poll_sample(self, key, index, asset, log_index, direction, labels=None):
        from tracer.historical_tapes import _Offline, observations

        sample = observations(key)[index]
        tx = sample["tx"]
        log = sample["receipt"]["logs"][log_index]
        address = "0x" + log["topics"][direction][-40:]
        end = int(tx["blockNumber"], 16)

        class Tape(_Offline):
            def rpc(self, c, method, args):
                if method == "eth_blockNumber":
                    return hex(end)
                return super().rpc(c, method, args)

        node = {
            "chain_id": sample["chain_id"],
            "address": address,
            "metadata": {"asset": asset},
        }
        with (
            patch("tracer.live_watch.Client", return_value=Tape([sample])),
            patch("tracer.live_watch.load_labels", return_value=labels or {}),
        ):
            rows, cursor, gap = poll_node(node, end - 1)
        self.assertIsNone(gap)
        self.assertEqual(cursor, end)
        self.assertEqual(len(rows), 1)
        return rows[0]

    def test_receipt_proven_swap_and_bridge_alerts(self):
        from tracer.historical_tapes import BASE_USDC, WETH

        self.assertEqual(
            self.poll_sample("uniswap", 0, WETH, 1, 1)["event_type"],
            "dex_swap_detected",
        )
        payout = self.poll_sample("across", 2, BASE_USDC, 1, 2)
        self.assertEqual(payout["event_type"], "bridge_exit_detected")
        self.assertEqual(payout["bridge_correlation_id"], "1:8453:1545019")

    def test_exchange_label_and_movement_dedup(self):
        from tracer.historical_tapes import USDT, observations

        dest = (
            "0x" + observations("uniswap")[2]["receipt"]["logs"][4]["topics"][2][-40:]
        )
        # Exercise a label lookup independently of any claim about this address.
        row = self.poll_sample(
            "uniswap", 2, USDT, 4, 1, {(1, dest): {"entity_class": "cex_deposit"}}
        )
        self.assertEqual(row["event_type"], "cex_deposit_detected")
        with tempfile.TemporaryDirectory() as tmp:
            store = TraceStore(Path(tmp) / "watch.sqlite")
            try:
                watches = WatchStore(store)
                jid = store.create_job({"mode": "live", "chain_id": 1})
                watches.put(jid, ["a"])
                node = {"node_id": "a", "address": row["from_address"]}
                watches.record_rows(jid, node, [dict(row, event_type=None), row])
                self.assertEqual(
                    [e["event_type"] for e in watches.alerts_after(jid)],
                    ["cex_deposit_detected"],
                )
            finally:
                store.close()

    def test_background_cap_and_worker_lifecycle(self):
        import threading

        with tempfile.TemporaryDirectory() as tmp:
            store = TraceStore(Path(tmp) / "watch.sqlite")
            watches = WatchStore(store)
            try:
                for _ in range(10):
                    jid = store.create_job({"mode": "live", "chain_id": 1})
                    store.update(
                        jid, "complete", dag={"edges": [], "nodes": [{"node_id": "n"}]}
                    )
                    watches.put(jid, ["n"])
                self.assertEqual(len(watches._active()), 8)
                polled = threading.Event()

                def poll(*args, **kwargs):
                    polled.set()
                    return [], 0, None

                with patch("tracer.live_watch.poll_node", side_effect=poll) as p:
                    self.assertTrue(watches.start_background())
                    self.assertTrue(polled.wait(3))
                    self.assertFalse(watches.start_background())
                    watches.stop_background()
                    self.assertFalse(watches._worker.is_alive())
                    self.assertEqual(p.call_count, 1)
            finally:
                watches.stop_background()
                store.close()


if __name__ == "__main__":
    unittest.main()
