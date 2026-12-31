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


if __name__ == "__main__":
    unittest.main()
