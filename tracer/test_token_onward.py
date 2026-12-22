"""Only synthetic BNB log sequences. No provider access."""
from copy import deepcopy
import unittest

from live import TRANSFER
from test_bnb_token import Fixture, word, addr
import token_onward as onward


class History(Fixture):
    def __init__(self):
        self.data, self.blocks, self.parents = {}, [], []
        self.add(10, 1, 3, 40, 40)
        self.add(11, 3, 4, 60)
        self.add(12, 9, 3, 1000)
        self.add(13, 1, 3, 70, 60)
        self.add(14, 3, 6, 20)
        self.add(15, 3, 7, 90)

    def add(self, n, a, b, x, assigned=None):
        h = word(n)
        tx = dict(hash=h, blockHash=word(500+n), blockNumber=n, transactionIndex=1,
                  value="0x0", **{"from": addr(a), "to": addr(5)})
        log = dict(address=addr(5), topics=[TRANSFER, word(a), word(b)], data=word(x),
                   logIndex=0, transactionIndex=1, transactionHash=h)
        receipt = dict(tx, transactionHash=h, status=1, gasUsed=10, effectiveGasPrice=3,
                       logs=[deepcopy(log)])
        header = dict(hash=tx["blockHash"], number=n, timestamp=n)
        self.data[n] = [tx, receipt, header]
        self.blocks.append(dict(header=header.copy(), transactions=[dict(tx, status=1)], logs=[log]))
        if assigned:
            event, = onward.token(log, h, n, 1, True)
            self.parents.append(dict(event, amount=assigned))

    def ask(self, host, suffix="", payload=None):
        if host == "SQD":
            if not suffix:
                return [self.net.dataset]
            return [b for b in self.blocks if b["header"]["number"] >= payload["fromBlock"]][:3]
        return self.data[int(payload[0]["params"][0], 16)]


class SecondWallet(unittest.TestCase):
    def setUp(self):
        self.t = History()
        self.plan = dict(recipient=addr(1), tx=word(9), asset=addr(5), through=15,
                         throughHash=word(515), raw="100", observeOnly=[])

    def run_case(self):
        return onward.review(self.t, self.plan, dict(movements=self.t.parents,
                             directToken=dict(allocatedRaw="100")))

    def test_other_credit_does_not_replenish_or_borrow_from_future(self):
        r = self.run_case()
        b, = r["branches"]
        self.assertEqual([p["allocatedRaw"] for p in b["payments"]], ["40", "20", "40"])
        self.assertEqual((b["otherIndexedRaw"], r["observedRaw"], r["feeBNBWei"]),
                         ("1000", "170", "90"))
        self.assertEqual((r["allocatedRaw"], r["unextendedRaw"]), ("100", "0"))
        self.assertIsNone(r["terminalShare"])

    def test_shared_payment_keeps_origin_and_capacity(self):
        self.t.blocks.pop(1)
        p, q = self.run_case()["branches"][0]["payments"]
        self.assertEqual([c["raw"] for c in q["claims"]], ["20", "60"])
        self.assertEqual([c["tx"] for c in q["claims"]], [word(10), word(13)])
        self.assertEqual(p["allocatedRaw"], "20")

    def test_stop_keeps_observed_activity_only(self):
        self.plan["observeOnly"] = [addr(3)]
        r = self.run_case()
        self.assertEqual((r["directPayments"], r["unextendedRaw"]), (3, "100"))
        self.assertFalse(any(p["claims"] for p in r["branches"][0]["payments"]))

    def test_delegated_or_shared_payment_holds_branch(self):
        self.t.blocks[1]["transactions"][0]["from"] = addr(8)
        r = self.run_case()
        self.assertEqual((r["directPayments"], r["allocatedRaw"]), (2, "0"))
        self.assertIn("ambiguous-debit", r["branches"][0]["holds"])

    def test_other_transfer_in_receipt(self):
        self.t.data[11][1]["logs"].append(dict(self.t.data[11][1]["logs"][0],
                                                address=addr(8), logIndex=1))
        self.assertEqual(self.run_case()["allocatedRaw"], "0")

    def test_missing_and_duplicate(self):
        first = self.t.blocks.pop(0)
        with self.assertRaisesRegex(ValueError, "credit mismatch"):
            self.run_case()
        first["logs"] *= 2
        self.t.blocks.insert(0, first)
        with self.assertRaisesRegex(ValueError, "ambiguous token log"):
            self.run_case()

    def test_contradiction_and_unsuccessful_receipt(self):
        self.t.data[11][1]["logs"][0]["data"] = word(99)
        with self.assertRaisesRegex(ValueError, "log disagreement"):
            self.run_case()
        self.t.data[11][1]["status"] = 0
        with self.assertRaisesRegex(ValueError, "mismatch"):
            self.run_case()

    def test_short_page_without_end(self):
        self.t.blocks.pop()
        with self.assertRaisesRegex(ValueError, "empty page"):
            self.run_case()

    def test_no_later_observation_is_unknown(self):
        for b in self.t.blocks:
            if b["header"]["number"] in (11, 14, 15):
                b["logs"] = []
        r = self.run_case()
        self.assertEqual((r["directPayments"], r["status"], r["branches"][0]["state"]),
                         (0, "partial", "unknown"))

    def test_isolate_unclassified_debit_keeps_direct_allocation(self):
        # Block 11 (tx 60) becomes delegated/excluded; blocks 14 (20) and 15 (90) remain valid direct sends.
        # Selected credits: 40 (block 10) + 60 (block 13) = 100.
        # Chronology: blk11 excluded consumes 40 -> blk14 allocates 20 (from blk13's 60) -> blk15 allocates 40.
        self.t.blocks[1]["transactions"][0]["from"] = addr(8)
        strict = self.run_case()
        self.assertEqual((strict["directPayments"], strict["allocatedRaw"]), (2, "0"))
        self.assertEqual(strict["branches"][0]["state"], "unknown")

        iso = onward.review(
            self.t, self.plan, dict(movements=self.t.parents, directToken=dict(allocatedRaw="100")),
            isolate_unclassified=True, provisional=True, max_hops=6,
        )
        b, = iso["branches"]
        self.assertEqual(b["state"], "isolated")
        self.assertEqual(b["unclassifiedRaw"], "40")
        self.assertEqual([p["allocatedRaw"] for p in b["payments"]], ["20", "40"])
        self.assertEqual(iso["allocatedRaw"], "60")
        self.assertEqual(iso["unclassifiedRaw"], "40")
        self.assertEqual(iso["finality"], "provisional")
        self.assertIn("ambiguous-debit", b["holds"])

    def test_isolate_respects_reviewed_stop(self):
        self.t.blocks[1]["transactions"][0]["from"] = addr(8)
        self.plan["observeOnly"] = [addr(3)]
        iso = onward.review(
            self.t, self.plan, dict(movements=self.t.parents, directToken=dict(allocatedRaw="100")),
            isolate_unclassified=True,
        )
        self.assertEqual(iso["allocatedRaw"], "0")
        self.assertEqual(iso["unclassifiedRaw"], "0")
        self.assertEqual(iso["branches"][0]["state"], "unknown")

    def test_max_wallets_limit_enforced(self):
        with self.assertRaisesRegex(ValueError, "wallet limit"):
            onward.review(
                self.t, self.plan, dict(movements=self.t.parents, directToken=dict(allocatedRaw="100")),
                max_wallets=0,
            )

