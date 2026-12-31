import unittest
from tracer.bridge_stitcher import stitch
from tracer.bridge_correlate import PROTOCOL_OFT


class BridgeStitcherTests(unittest.TestCase):
    def row(self, tx, chain, typ, who, dest, log):
        return {
            "chain_id": chain,
            "tx_hash": "0x" + tx * 64,
            "block_number": 10 + log,
            "timestamp_utc": "2025-01-01T00:00:00Z",
            "from_address": "0x" + "1" * 40,
            "to_address": "0x" + "2" * 40,
            "asset": "ETH",
            "raw_amount": "100",
            "log_index": log,
            "leg_type": typ,
            "bridge_protocol": PROTOCOL_OFT,
            "bridge_correlation_id": "guid-1",
            "bridge_contract": "0x" + "3" * 40,
            "source_chain_id": 1,
            "dest_chain_id": 42161,
            "dest_asset": "ETH",
        }

    def test_correlator_marks_matching_explicit_pair(self):
        # Tx hashes must differ, but the explicit correlation key links the legs.
        src = self.row("a", 1, "bridge_out", None, None, 0)
        dst = self.row("b", 42161, "bridge_in", None, None, 0)
        rows, gaps = stitch([src, dst])
        self.assertTrue(all(r.get("bridge_correlated") for r in rows))
        self.assertEqual(gaps, [])

    def test_unmatched_leg_is_a_gap(self):
        rows, gaps = stitch([self.row("a", 1, "bridge_out", None, None, 0)])
        self.assertFalse(rows[0].get("bridge_correlated"))
        self.assertEqual(gaps[0]["reason"], "unmatched_or_ambiguous_bridge_leg")


if __name__ == "__main__":
    unittest.main()
