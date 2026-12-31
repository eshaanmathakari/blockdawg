"""Persistent watch and append-only alert behavior."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from observatory.trace_store import TraceStore
from observatory.watch_store import WatchStore


class WatchStoreTests(unittest.TestCase):
    def test_live_poll_is_bounded_and_returns_observed_transfer(self):
        from tracer.live_watch import poll_node

        class FakeClient:
            def __init__(self, budget, cancelled):
                self.budget = budget

            def rpc(self, chain, method, args):
                self.asserted = (chain, method, args)
                return "0x70"

            def history(self, chain, address, asset, start, end):
                self.range = (start, end)
                return (
                    [
                        {
                            "isError": "0",
                            "txreceipt_status": "1",
                            "to": address,
                            "value": "7",
                            "hash": "0x" + "a" * 64,
                            "blockNumber": "101",
                            "timeStamp": "1700000000",
                            "from": "0x" + "b" * 40,
                            "tokenSymbol": "ETH",
                            "tokenDecimal": "18",
                        }
                    ],
                    False,
                )

        with patch("tracer.live_watch.Client", FakeClient):
            rows, next_block, gap = poll_node(
                {
                    "chain_id": 1,
                    "address": "0x" + "c" * 40,
                    "metadata": {"asset": "native"},
                },
                100,
            )
        self.assertEqual(next_block, 104)
        self.assertIsNone(gap)
        self.assertEqual(rows[0]["tx_hash"], "0x" + "a" * 64)

    def test_live_observations_append_and_ignore_synthetic(self):
        with tempfile.TemporaryDirectory() as tmp:
            trace = TraceStore(Path(tmp) / "trace.sqlite")
            watches = WatchStore(trace)
            jid = trace.create_job({"mode": "live", "chain_id": 1})
            dag = {"provenance_class": "observed_live", "edges": []}
            watches.put(jid, ["n1"])
            watches.baseline(jid, dag, ["n1"])
            edge = {
                "edge_id": "e1",
                "source_node_id": "n1",
                "target_node_id": "n2",
                "tx_hash": "0xabc",
                "leg_type": "dex_swap",
            }
            self.assertEqual(
                watches.observe(
                    jid, {"provenance_class": "observed_live", "edges": [edge]}
                ),
                [
                    {
                        "event_type": "dex_swap_detected",
                        "node_id": "n1",
                        "tx_hash": "0xabc",
                    }
                ],
            )
            self.assertEqual(
                watches.observe(
                    jid, {"provenance_class": "observed_live", "edges": [edge]}
                ),
                [],
            )
            self.assertEqual(watches.latest_id(jid), 1)
            self.assertEqual(watches.alerts_after(jid, 0)[0]["tx_hash"], "0xabc")
            self.assertEqual(
                watches.observe(
                    jid,
                    {
                        "provenance_class": "synthetic_fixture",
                        "edges": [dict(edge, edge_id="e2", tx_hash="0xdef")],
                    },
                ),
                [],
            )
            self.assertEqual(watches.latest_id(jid), 1)
            watches.delete(jid)
            self.assertFalse(watches.get(jid)["active"])
            trace.close()


if __name__ == "__main__":
    unittest.main()
