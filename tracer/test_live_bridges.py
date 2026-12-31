import unittest


class MultiProtocolBridgeTests(unittest.TestCase):
    def _leg(self, tx, chain, typ, protocol, cid, src, dst, amt="100"):
        return {
            "chain_id": chain,
            "tx_hash": "0x" + tx * 64,
            "block_number": 10,
            "timestamp_utc": "2025-01-01T00:00:00Z",
            "from_address": src,
            "to_address": dst,
            "asset": "USDC",
            "raw_amount": amt,
            "log_index": 0,
            "leg_type": typ,
            "bridge_protocol": protocol,
            "bridge_correlation_id": cid,
            "bridge_contract": "0x" + "3" * 40,
            "bridge_recipient": dst,
            "source_chain_id": 1,
            "dest_chain_id": 42161,
            "dest_asset": "USDC",
        }

    def test_cctp_and_oft_match_and_thorchain_stays_gap(self):
        a = "0x" + "1" * 40
        b = "0x" + "2" * 40
        rows = [
            self._leg("a", 1, "bridge_out", "cctp-v1", "c1", a, b),
            self._leg("b", 42161, "bridge_in", "cctp-v1", "c1", a, b),
            self._leg("c", 1, "bridge_out", "layerzero-oft-v2", "o1", a, b),
            self._leg("d", 42161, "bridge_in", "layerzero-oft-v2", "o1", a, b),
            self._leg("e", 1, "bridge_out", "thorchain", "t1", a, b),
        ]
        from tracer.live_bridges import match

        matched, gaps = match(rows)
        self.assertTrue(all(x.get("bridge_correlated") for x in matched[:4]))
        self.assertFalse(matched[4].get("bridge_correlated"))
        self.assertEqual(len(gaps), 1)
        self.assertEqual(gaps[0]["reason"], "unmatched_or_ambiguous_bridge_leg")

    def test_transaction_tape_pins_cctp_and_rejects_mismatched_log(self):
        from tracer.live_orchestrator import _transaction
        from tracer.test_bridge_correlate import addr, make_cctp_burn_log

        log = make_cctp_burn_log(12345, addr(1), addr(2), 10**18, addr(3), 6)
        txid = log["transactionHash"]
        block_hash = log["blockHash"]

        class Client:
            def __init__(self):
                self.failures = []

            def rpc(self, chain, method, params):
                return {
                    "eth_getTransactionByHash": {
                        "hash": txid,
                        "blockHash": block_hash,
                        "blockNumber": log["blockNumber"],
                        "from": addr(2),
                        "to": addr(4),
                        "value": "0x1",
                    },
                    "eth_getTransactionReceipt": {
                        "transactionHash": txid,
                        "blockHash": block_hash,
                        "blockNumber": log["blockNumber"],
                        "status": "0x1",
                        "logs": [log],
                    },
                    "eth_getBlockByNumber": {
                        "hash": block_hash,
                        "timestamp": "0x66300100",
                    },
                }[method]

        client = Client()
        seed = _transaction(client, 1, txid, "ETH")
        self.assertEqual(seed["bridge_logs"][0]["correlation_key"], "0:6:12345")
        self.assertEqual(client.failures[-1]["reason"], "unresolved_bridge")
        self.assertEqual(seed["raw_amount"], "1")
        log["transactionHash"] = "0x" + "a" * 64
        self.assertNotIn("bridge_logs", _transaction(client, 1, txid, "ETH"))
        self.assertEqual(client.failures[-1]["reason"], "invalid_bridge_evidence")


class ReceiptStatusTests(unittest.TestCase):
    def test_reject_non_integer_success(self):
        from tracer.live_bridges import decode_receipt_logs
        from tracer.live_orchestrator import Gap

        for status in (True, 1.0):
            with (
                self.subTest(status=status),
                self.assertRaisesRegex(Gap, "invalid_bridge_receipt"),
            ):
                decode_receipt_logs({"status": status, "logs": []}, 1)
