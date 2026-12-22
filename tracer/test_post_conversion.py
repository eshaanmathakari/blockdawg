"""Unit tests for deterministic post-conversion FIFO lot promotion."""
from fractions import Fraction
import unittest

import post_conversion as pc


WALLET_A = "0x" + "11" * 20
WALLET_B = "0x" + "22" * 20
WALLET_C = "0x" + "33" * 20
POOL = "0x" + "aa" * 20
ROUTER = "0x" + "bb" * 20
USDC = "0x" + "44" * 20
DAI = "0x" + "55" * 20
TX1 = "0x" + "01" * 32
TX2 = "0x" + "02" * 32
TX3 = "0x" + "03" * 32
TX4 = "0x" + "04" * 32
BH = "0x" + "ff" * 32


def _single_pool_record(*, tx=TX1, block=100, index=2, input_wei="1000", output_raw="2000", credits=None):
    if credits is None:
        credits = [dict(origin=1, nativeWei=input_wei, tokenRaw=output_raw)]
    return dict(
        tx=tx,
        block=block,
        blockHash=BH,
        index=index,
        pool=POOL,
        inputWei=input_wei,
        feeWei="21000",
        outputAsset=USDC,
        outputRaw=output_raw,
        credits=credits,
        deposit=1,
        swap=4,
        transfers=[2, 3],
        providers=["dRPC", "SQD"],
        profile="single-pool",
        source="https://uniswap.org/v3",
    )


class TestPostConversion(unittest.TestCase):
    def test_full_single_origin_swap_promotion(self):
        rec = _single_pool_record()
        lots = pc.promote_exchange_record(
            rec, WALLET_A, parent_hop=1, parent_lot_ids={1: "parent-1"}
        )
        self.assertEqual(len(lots), 1)
        lot = lots[0]
        self.assertEqual(lot["holder"], WALLET_A)
        self.assertEqual(lot["asset"], USDC)
        self.assertEqual(lot["raw"], "2000")
        self.assertEqual(lot["exactShare"], "2000")
        self.assertEqual(lot["hop"], 2)
        self.assertEqual(lot["confidence"], "Probable")
        self.assertEqual(lot["provenance"]["parentLotId"], "parent-1")
        self.assertEqual(lot["unallocatedOutputRaw"], "0")

    def test_split_multi_origin_largest_remainder_conservation(self):
        # 10 units split across 3 equal origins -> 10/3 each -> integers 4, 3, 3 (tie broken by lowest origin).
        rec = _single_pool_record(
            input_wei="300",
            output_raw="10",
            credits=[
                dict(origin=1, nativeWei="100", tokenRaw=str(Fraction(10, 3))),
                dict(origin=2, nativeWei="100", tokenRaw=str(Fraction(10, 3))),
                dict(origin=3, nativeWei="100", tokenRaw=str(Fraction(10, 3))),
            ],
        )
        lots = pc.promote_exchange_record(rec, WALLET_A)
        self.assertEqual([int(l["raw"]) for l in lots], [4, 3, 3])
        self.assertEqual(sum(int(l["raw"]) for l in lots), 10)
        self.assertEqual(sum(Fraction(l["exactShare"]) for l in lots), Fraction(10))

    def test_partial_allocation_leaves_remainder_separate(self):
        rec = _single_pool_record(
            input_wei="1000",
            output_raw="500",
            credits=[dict(origin=1, nativeWei="400", tokenRaw="200")],
        )
        lots = pc.promote_exchange_record(rec, WALLET_A, allocated_input="400")
        self.assertEqual(len(lots), 1)
        self.assertEqual(lots[0]["raw"], "200")
        self.assertEqual(lots[0]["unallocatedOutputRaw"], "300")
        with self.assertRaisesRegex(ValueError, "do not sum to full output"):
            pc.promote_exchange_record(rec, WALLET_A)

    def test_rejects_mismatched_credit_proportion(self):
        rec = _single_pool_record(
            input_wei="1000",
            output_raw="500",
            credits=[dict(origin=1, nativeWei="1000", tokenRaw="499")],
        )
        with self.assertRaisesRegex(ValueError, "disagrees with input proportion"):
            pc.promote_exchange_record(rec, WALLET_A)

    def test_promote_exchange_review_preserves_abstained(self):
        rec = _single_pool_record()
        review = dict(
            bound=[rec],
            abstained=[dict(tx=TX2, reason="unsupported exchange route")],
        )
        promoted = pc.promote_exchange_review(review, {TX1: WALLET_A})
        self.assertEqual(promoted["version"], "post-conversion-lots/1")
        self.assertEqual(promoted["boundCount"], 1)
        self.assertEqual(promoted["abstainedCount"], 1)
        self.assertEqual(promoted["outputTotals"][USDC]["raw"], "2000")

    def test_router_record_promotion(self):
        rec = dict(
            tx=TX1,
            block=101,
            blockHash=BH,
            index=0,
            router=ROUTER,
            inputWei="500",
            feeWei="42000",
            outputAsset=USDC,
            outputRaw="1500",
            orderLog=9,
            outputLogs=[dict(logIndex=7, raw="1500")],
            credits=[dict(origin=1, nativeWei="500", tokenRaw="1500")],
            providers=["dRPC", "Routescan"],
            profile="router",
            source="https://okx.com/dex",
        )
        lot = pc.promote_exchange_record(rec, WALLET_A)[0]
        self.assertEqual(lot["profile"], "router")
        self.assertEqual(lot["sequence"], 9)
        self.assertEqual(lot["provenance"]["poolOrRouter"], ROUTER)

    def test_multi_hop_downstream_and_chained_conversion(self):
        # Hop 2: WALLET_A gets 2000 USDC from promoted ETH->USDC swap.
        # Hop 3: WALLET_A sends 1200 USDC to WALLET_B (TX2), leaving 800 USDC at WALLET_A.
        # Hop 4: WALLET_B swaps 1000 USDC -> 1000 DAI (TX3), leaving 200 USDC at WALLET_B.
        # Hop 5: WALLET_B sends 600 DAI to WALLET_C (TX4), leaving 400 DAI at WALLET_B.
        lots = pc.promote_exchange_record(_single_pool_record(input_wei="1000", output_raw="2000"), WALLET_A)
        events = [
            # Same-tx debit as TX1 must NOT spend the lot born in TX1.
            dict(tx=TX1, block=100, index=2, sequence=5, asset=USDC, raw="500",
                 **{"from": WALLET_A, "to": WALLET_B}),
            dict(tx=TX2, block=105, index=0, sequence=1, asset=USDC, raw="1200",
                 **{"from": WALLET_A, "to": WALLET_B}),
            dict(tx=TX3, block=110, index=0, sequence=1, asset=USDC, raw="1000",
                 **{"from": WALLET_B, "to": POOL}),
            dict(tx=TX4, block=115, index=0, sequence=1, asset=DAI, raw="600",
                 **{"from": WALLET_B, "to": WALLET_C}),
        ]
        chained = [
            dict(tx=TX3, holder=WALLET_B, inputAsset=USDC, outputAsset=DAI, outputRaw="1000", sequence=2)
        ]
        result = pc.allocate_downstream(lots, events, conversions=chained, max_hops=8, stops={WALLET_C})
        self.assertTrue(result["conserved"])
        self.assertEqual(len(result["flows"]), 3)
        self.assertEqual([f["hop"] for f in result["flows"]], [3, 4, 5])
        self.assertEqual(result["flows"][1]["swapOutput"], DAI)
        self.assertEqual(result["flows"][1]["swapRaw"], "1000")
        self.assertEqual(len(result["chainedConversions"]), 1)

        by_addr = {}
        for row in result["remaining"]:
            by_addr[row["address"], row["asset"]] = (row["raw"], row["ending"])
        self.assertEqual(by_addr[WALLET_A, USDC], ("800", "open"))
        self.assertEqual(by_addr[WALLET_B, USDC], ("200", "open"))
        self.assertEqual(by_addr[WALLET_B, DAI], ("400", "open"))
        self.assertEqual(by_addr[WALLET_C, DAI], ("600", "stop"))

    def test_hop_limit_stops_propagation(self):
        lots = pc.promote_exchange_record(_single_pool_record(output_raw="100"), WALLET_A, parent_hop=1)
        events = [
            dict(tx=TX2, block=101, index=0, sequence=0, asset=USDC, raw="100",
                 **{"from": WALLET_A, "to": WALLET_B}),
            dict(tx=TX3, block=102, index=0, sequence=0, asset=USDC, raw="100",
                 **{"from": WALLET_B, "to": WALLET_C}),
        ]
        res = pc.allocate_downstream(lots, events, max_hops=3)
        self.assertTrue(res["conserved"])
        self.assertEqual(len(res["flows"]), 1)
        self.assertEqual(res["remaining"][0]["address"], WALLET_B)
        self.assertEqual(res["remaining"][0]["ending"], "hop limit")

    def test_chained_conversion_zero_int_output_preserves_basis(self):
        # Two 500-unit lots from origins 1 and 2 share a 1000 -> 1 chained swap.
        # Origin 1's cumulative integer slice is 0, origin 2's is 1; both bases must conserve.
        rec = _single_pool_record(
            input_wei="1000",
            output_raw="1000",
            credits=[
                dict(origin=1, nativeWei="500", tokenRaw="500"),
                dict(origin=2, nativeWei="500", tokenRaw="500"),
            ],
        )
        lots = pc.promote_exchange_record(rec, WALLET_A)
        events = [
            dict(tx=TX2, block=101, index=0, sequence=0, asset=USDC, raw="1000",
                 **{"from": WALLET_A, "to": POOL}),
        ]
        chained = [
            dict(tx=TX2, holder=WALLET_A, inputAsset=USDC, outputAsset=DAI, outputRaw="1", sequence=1)
        ]
        res = pc.allocate_downstream(lots, events, conversions=chained)
        self.assertTrue(res["conserved"])
        self.assertEqual(len(res["chainedConversions"]), 1)
        self.assertEqual(res["chainedConversions"][0]["origin"], 2)
        self.assertEqual(res["chainedConversions"][0]["raw"], "1")
        by_origin = {r["origin"]: (r["raw"], r["basis"], r["ending"]) for r in res["remaining"]}
        self.assertEqual(by_origin[1], ("0", "500", "rounding dust"))
        self.assertEqual(by_origin[2], ("1", "500", "open"))


if __name__ == "__main__":
    unittest.main()
