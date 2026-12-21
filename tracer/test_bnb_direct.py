"""Synthetic payments only."""
import json
import unittest
from unittest.mock import patch

import bnb_direct as b
from fetch import Missing


def addr(i):
    return f"0x{i:040x}"


def block(n, sender, receiver, amount, nonce):
    tx = dict(hash=f"0x{n:064x}", transactionIndex=0, to=addr(receiver), value=amount,
              nonce=nonce, gasUsed=21000, effectiveGasPrice=1, status=1)
    tx["from"] = addr(sender)
    return dict(header=dict(number=n, hash=f"0x{n+100:064x}"), transactions=[tx])


class Records:
    used = set()
    cache = {}

    def __init__(self):
        self.credit = block(1, 1, 2, 0, 1)
        self.pay = block(2, 2, 3, 100000, 2)
        self.out = block(3, 3, 4, 79000, 0)
        self.later = block(4, 4, 5, 90000, 6)
        self.rows = {}
        self.second = [self.pay, self.out, dict(header=dict(number=5, hash="unused"))]
        for x in [self.pay, self.out, self.later]:
            row = x["transactions"][0]
            tx = dict(row, blockHash=x["header"]["hash"], blockNumber=x["header"]["number"],
                      chainId=56, empty=True, type=2)
            receipt = dict(tx, transactionHash=row["hash"], logCount=0, logs=[])
            self.rows[row["hash"]] = tx, receipt
            self.rows[hex(tx["blockNumber"])] = x["header"]

    def ask(self, host, suffix, payload):
        return self.second if "traces" in payload else [self.later]

    def official(self, method, key, *params):
        if method == "eth_getBlockByNumber":
            return self.rows[key]
        return self.rows[key][int(method == "eth_getTransactionReceipt")]


class Direct(unittest.TestCase):
    def setUp(self):
        self.r = Records()

    def check(self):
        x = self.r.credit
        c = {"to": addr(2), "block": 1, "index": 0, "raw": 121000,
             "tx": x["transactions"][0]["hash"], "execution": {"blockHash": x["header"]["hash"]}}
        with patch.object(b, "seed", return_value=c), patch.object(b, "history", return_value=[x, self.r.pay]):
            return b.review(self.r, dict(through=5))

    def test_wallet_spend_not_gross_or_later_evidence(self):
        r = self.check()
        self.assertEqual((r["walletContinuationWei"], r["unclassifiedWei"], r["chargedWei"]),
                         ("79000", "79000", "42000"))
        self.assertEqual(len(r["payments"]), 2)
        self.assertEqual(len(r["observedSenders"]), 1)
        self.assertEqual(r["status"], "partial")
        self.assertIsNone(r["terminalShare"])

    def test_non_simple_entry_never_expands(self):
        self.r.rows[f"0x{2:064x}"][0]["empty"] = False
        r = self.check()
        self.assertEqual((r["walletContinuationWei"], r["unclassifiedWei"]), ("0", "100000"))

    def test_non_simple_next_send_is_not_wallet_evidence(self):
        self.r.rows[f"0x{3:064x}"][1]["logCount"] = 1
        self.assertEqual(self.check()["observedSenders"], [])

    def test_unrelated_credit_stays_out(self):
        x = block(3, 8, 3, 170000, 1)["transactions"][0]
        self.r.out["transactions"].append(dict(x, hash=f"0x{9:064x}", transactionIndex=1))
        r = self.check()
        self.assertEqual(r["branches"][0]["otherIncomingPositions"], [(3, 1)])
        self.assertEqual(r["walletContinuationWei"], "79000")

    def test_rejected_fields(self):
        for i, key, value in [(0, "nonce", 5), (1, "status", 0), (1, "gasUsed", 5),
                              (0, "chainId", 1), (0, "value", 999), (1, "blockHash", "x")]:
            self.r = Records()
            self.r.rows[f"0x{3:064x}"][i][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.check()

    def test_missing_history(self):
        self.r.second = []
        with self.assertRaises(ValueError):
            self.check()

    def test_one_sided(self):
        self.r.second.pop(0)
        with self.assertRaisesRegex(ValueError, "one-sided"):
            self.check()

    def test_duplicate(self):
        self.r.out["transactions"] *= 2
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.check()

    def test_missing_data_is_not_a_holding(self):
        self.r.second.pop(1)
        r = self.check()
        self.assertEqual(r["endings"][0]["reason"], "history incomplete")
        self.assertIsNone(r["observedHistoryComplete"])

    def test_no_online_fallback(self):
        with self.assertRaises(Missing):
            b.Evidence([]).official("eth_chainId")

    def test_gap_before_exhaustion(self):
        r = self.r
        ledger, _ = b.index([r.pay, block(3, 2, 8, 1, 4)], {addr(2)})
        with self.assertRaisesRegex(ValueError, "nonce gap"):
            b.allocate(r, ledger, addr(2), (1, 0), 250000, 1)

    def test_projection_discards_input(self):
        v = dict(input="0x01", nonce="0x0", chainId="0x38", type="0x2")
        q = dict(method="eth_getTransactionByHash", id=1)
        result = b.projection("BSC", q, json.dumps(dict(id=1, result=v)))
        self.assertFalse(result["empty"])
        self.assertNotIn("input", result)
