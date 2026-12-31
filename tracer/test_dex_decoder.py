import unittest

from tracer.dex_decoder import V2_SWAP, decode_receipt
from tracer.live_orchestrator import Gap


class DexDecoderTests(unittest.TestCase):
    def test_decodes_v2_swap_from_successful_receipt(self):
        words = [1, 0, 0, 2]
        receipt = {
            "status": "0x1",
            "transactionHash": "0x" + "a" * 64,
            "logs": [
                {
                    "address": "0x" + "b" * 40,
                    "topics": [V2_SWAP],
                    "data": "0x" + "".join(f"{n:064x}" for n in words),
                    "logIndex": "0x2",
                    "blockNumber": "0x10",
                }
            ],
        }
        row = decode_receipt(receipt)[0]
        self.assertEqual(row["amounts"], ["1", "0", "0", "2"])
        self.assertEqual(row["protocol"], "uniswap_v2")

    def test_rejects_failed_receipt(self):
        with self.assertRaises(Gap):
            decode_receipt({"status": "0x0", "transactionHash": "0x" + "a" * 64})


class ReceiptEvidence(unittest.TestCase):
    def test_signed_exact_and_curve(self):
        from tracer.dex_decoder import CURVE, V3_SWAP

        tx = "0x" + "3" * 64
        for topic, words in [
            (V3_SWAP, [2**120, 2**256 - 21, 5, 3, 0]),
            (CURVE, [0, 2**120, 1, 21]),
        ]:
            log = {
                "topics": [topic],
                "address": "0x" + "4" * 40,
                "blockNumber": "0x10",
                "logIndex": "0x1",
                "data": "0x" + "".join(f"{n:064x}" for n in words),
            }
            receipt = {"transactionHash": tx, "status": 1, "logs": [log]}
            event = decode_receipt(receipt)[0]
            self.assertEqual(
                (event["amount_in_raw"], event["amount_out_raw"]), (str(2**120), "21")
            )
            log["removed"] = True
            with self.assertRaises(Gap):
                decode_receipt(receipt)


if __name__ == "__main__":
    unittest.main()
