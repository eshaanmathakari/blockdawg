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


class ReceiptPairs(unittest.TestCase):
    @staticmethod
    def addr(n):
        return "0x" + f"{n:040x}"

    @staticmethod
    def topic(n):
        return "0x" + f"{n:064x}"

    def log(self, token, index, sig, args, data):
        return dict(
            address=self.addr(token),
            blockNumber="0x56",
            logIndex=hex(index),
            topics=[sig, *map(self.topic, args)],
            data="0x" + "".join(f"{v:064x}" for v in data),
        )

    def receipt(self, sig, args, words):
        from tracer.dex_decoder import TRANSFER

        return dict(
            status=1,
            transactionHash="0x" + "a" * 64,
            blockNumber="0x56",
            logs=[
                self.log(10, 1, TRANSFER, [5, 7], [30]),
                self.log(11, 2, TRANSFER, [7, 6], [50]),
                self.log(7, 3, sig, args, words),
            ],
        )

    def test_six_families_and_variants(self):
        from tracer.dex_decoder import (
            BALANCER_SWAP,
            CURVE,
            ONEINCH_SWAPPED,
            ONEINCH_V2,
            RFQ_ORDER_FILLED,
            TRANSFORMED_ERC20,
            UNDERLYING,
            V3_SWAP,
            conversions,
        )

        for sig, args, words in [
            (V2_SWAP, [8, 6], [30, 0, 0, 50]),
            (V3_SWAP, [8, 6], [30, 2**256 - 50, 1, 2, 3]),
            (CURVE, [5], [1, 30, 2, 50]),
            (UNDERLYING, [5], [1, 30, 2, 50]),
            (BALANCER_SWAP, [13, 10, 11], [30, 50]),
            (ONEINCH_SWAPPED, [], [5, 10, 11, 6, 30, 50]),
            (ONEINCH_V2, [5, 10, 11], [6, 35, 30, 50, 1, 1, 0]),
            (TRANSFORMED_ERC20, [5], [10, 11, 30, 50]),
            (RFQ_ORDER_FILLED, [], [0, 7, 5, 11, 10, 30, 50, 0]),
        ]:
            with self.subTest(signature=sig):
                receipt = self.receipt(sig, args, words)
                if sig in (TRANSFORMED_ERC20, RFQ_ORDER_FILLED):
                    receipt["logs"][1]["topics"][2] = self.topic(5)
                row = conversions(receipt, 1)[0]
                meta = row["metadata"]
                self.assertEqual(
                    (row["asset"], meta["token_out"]), (self.addr(10), self.addr(11))
                )
                self.assertEqual(
                    (meta["exact_ratio_num"], meta["exact_ratio_den"]), ("5", "3")
                )
                self.assertEqual(
                    (meta["input_log_index"], meta["output_log_index"]), (1, 2)
                )

    def test_ambiguous_or_invalid_evidence(self):
        from tracer.dex_decoder import conversions

        for mutation in (
            dict(removed=True),
            dict(blockNumber=1),
            dict(transactionHash="0x" + "b" * 64),
            dict(data="0x1"),
            dict(logIndex=True),
            dict(data=30.0),
            dict(logIndex=3),
        ):
            receipt = self.receipt(V2_SWAP, [8, 6], [30, 0, 0, 50])
            receipt["logs"][0].update(mutation)
            with self.assertRaisesRegex(Gap, "ambiguous_swap"):
                conversions(receipt, 1)
        for index in (0, 1, 2):
            receipt = self.receipt(V2_SWAP, [8, 6], [30, 0, 0, 50])
            receipt["logs"].append(dict(receipt["logs"][index], logIndex=50))
            with self.assertRaisesRegex(Gap, "ambiguous_swap"):
                conversions(receipt, 1)

    def test_weth_native_boundaries(self):
        from tracer.dex_decoder import DEPOSIT, WITHDRAWAL, conversions

        weth = int("c02aaa39b223fe8d0a0e5c4f27ead9083c756cc2", 16)
        receipt = self.receipt(V2_SWAP, [8, 6], [0, 30, 50, 0])
        receipt["logs"][0]["address"] = self.addr(weth)
        receipt["logs"].insert(0, self.log(weth, 0, DEPOSIT, [5], [30]))
        receipt.update({"from": self.addr(1), "to": self.addr(5), "value": "0x1e"})
        row = conversions(receipt, 1)[0]
        self.assertEqual((row["asset"], row["from_address"]), ("ETH", self.addr(1)))
        receipt["value"] = "0x1f"
        self.assertEqual(conversions(receipt, 1)[0]["asset"], self.addr(weth))
        receipt = self.receipt(V2_SWAP, [8, 6], [30, 0, 0, 50])
        receipt["logs"][1]["address"] = self.addr(weth)
        receipt["logs"].append(self.log(weth, 4, WITHDRAWAL, [6], [50]))
        row = conversions(receipt, 1)[0]
        self.assertEqual(
            (row["metadata"]["token_out"], row["to_address"]), ("ETH", self.addr(6))
        )


if __name__ == "__main__":
    unittest.main()
