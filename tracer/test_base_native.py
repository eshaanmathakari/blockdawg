import unittest
from copy import deepcopy

import base_native as n
from base_weth import WETH

A, B = "0x" + "11"*20, "0x" + "22"*20
T, U, H = ("0x" + c*64 for c in "abc")
TX = {"from": A, "to": WETH, "hash": T, "transactionIndex": 2, "nonce": 5, "status": 1, "value": 0}
ANCHOR = dict(tx=T, log=4, height=10, position=2, blockHash=H, raw="100")


def trace(sender, receiver, value, path):
    return dict(type="call", traceAddress=path, error=None, transactionIndex=2,
                action={"type": "call", "from": sender, "to": receiver, "value": value})


def item(height, fee=0, value=0, sender=True, withdrawal=0):
    return dict(height=height, index=2, fee=str(fee), sender=sender, value=str(value), peer=B, status=1,
                withdrawal=str(withdrawal), tx=T if withdrawal else U)


class NativeTests(unittest.TestCase):
    def setUp(self):
        self.traces = [trace(A, WETH, 0, []), trace(WETH, A, 100, [0])]
        self.header = dict(number=10, hash=H)
        self.outer = dict(TX, chainId=8453, blockNumber=10, blockHash=H, type=2)
        self.rc = dict(self.outer, transactionHash=T)
        self.ledger = [item(9, value=13, sender=False), item(10, fee=3, withdrawal=100),
                       item(11, value=30, sender=False), item(12, fee=2, value=94)]
        self.points = [dict(height=i, balance=b) for i, b in [(8, 0), (9, 13), (10, 110), (12, 44)]]

    def test_credit(self):
        self.assertEqual(n.trace_value(TX, self.traces, ANCHOR, A), 100)
        self.assertEqual(n.trace_value(dict(TX, hash=U), self.traces[:1], ANCHOR, A), 0)

    def test_reverted_or_ambiguous(self):
        for i in [0, 1]:
            data = deepcopy(self.traces)
            data[i]["error"] = "reverted"
            with self.assertRaises(ValueError):
                n.trace_value(TX, data, ANCHOR, A)
        for data in [self.traces*2, self.traces[:1], self.traces[1:],
                     [self.traces[0], trace(WETH, A, 99, [0])],
                     [self.traces[0], trace(B, A, 100, [0])],
                     [self.traces[0], trace(WETH, A, 100, [0, 0])]]:
            with self.assertRaises(ValueError):
                n.trace_value(TX, data, ANCHOR, A)

    def test_chain_position_and_value(self):
        n.binding(TX, self.rc, self.header, self.outer)
        for bad in [dict(chainId=1), dict(type=126), dict(value=100), dict(nonce=7), dict(to=B),
                    dict(blockHash=U), dict(transactionIndex=3)]:
            with self.assertRaises(ValueError):
                n.binding(TX, self.rc, self.header, self.outer | bad)
        with self.assertRaises(ValueError):
            n.binding(TX, dict(self.rc, status=0), self.header, self.outer)

    def test_separate_deposit_and_payout(self):
        x = n.settle(self.ledger, self.points, lambda peer, height: False)
        self.assertEqual(x["externalIn"], "43")
        self.assertEqual(x["totalFees"], "5")
        self.assertEqual(x["selectedFees"], "2")
        self.assertEqual(x["selectedPayments"], "94")
        self.assertEqual(x["selectedRemaining"], "4")
        self.assertEqual(x["otherClosing"], "40")
        self.assertEqual(x["nextWallet"]["allocatedRaw"], "94")
        self.assertEqual(x["nextWallet"]["address"], B)
        self.assertIsNone(n.settle(self.ledger, self.points, lambda *_: True)["nextWallet"])

    def test_limit_and_fee_exhaustion(self):
        self.ledger[-1]["value"] = "110"
        self.points[-1]["balance"] = 28
        result = n.settle(self.ledger, self.points, lambda *_: False)
        self.assertEqual(result["selectedPayments"], "98")
        self.assertEqual(result["nextWallet"]["observedRaw"], "110")
        self.ledger[-1].update(fee="110", value="2")
        result = n.settle(self.ledger, self.points, lambda *_: False)
        self.assertEqual(result["selectedFees"], "100")
        self.assertIsNone(result["nextWallet"])

    def test_holds(self):
        with self.assertRaisesRegex(ValueError, "recipient code"):
            n.settle(self.ledger, self.points, lambda *_: None)
        for i in [1, 2, 3]:
            p = deepcopy(self.points)
            p[i]["balance"] += 1
            with self.assertRaisesRegex(ValueError, "boundary"):
                n.settle(self.ledger, p, lambda *_: False)
        self.ledger[-1]["fee"] = None
        with self.assertRaisesRegex(ValueError, "unconfirmed fee"):
            n.settle(self.ledger, self.points, lambda *_: False)
        self.ledger.insert(2, item(11, withdrawal=100))
        with self.assertRaisesRegex(ValueError, "duplicate withdrawal"):
            n.settle(self.ledger, self.points, lambda *_: False)

    def test_failed_outer_keeps_only_fee(self):
        tx = dict(TX, hash=U, to=B, value=5, status=0, gasUsed=2, effectiveGasPrice=1)
        outer = dict(self.outer, hash=U, to=B, value=5)
        receipt = dict(self.rc, transactionHash=U, to=B, status=0, gasUsed=2, effectiveGasPrice=1)
        base = dict(self.header, timestamp=100)
        credit = dict(TX, gasUsed=2, effectiveGasPrice=1)
        failed = dict(tx, transactionIndex=3, nonce=6)
        records = [dict(header=base, transactions=[credit, failed], traces=self.traces+[
            dict(trace(A, B, 5, []), error="reverted", transactionIndex=3)])]
        lookup = {("eth_getBlockByNumber", "0xa", False): base,
                  ("eth_getTransactionByHash", T): self.outer,
                  ("eth_getTransactionReceipt", T): dict(self.rc, gasUsed=2, effectiveGasPrice=1),
                  ("eth_getTransactionByHash", U): dict(outer, transactionIndex=3, nonce=6),
                  ("eth_getTransactionReceipt", U): dict(receipt, transactionIndex=3)}
        paid = [dict(tx=h, height=10, index=i+2, nonce=5+i, status=1-i, fees={"total":"2"})
                for i, h in enumerate((T, U))]
        def fetch(*args):
            return lookup.get(args)
        v = n.journal(records, A, 10, 10, ANCHOR, paid, fetch, fetch)
        self.assertEqual((v[-1]["fee"], v[-1]["value"]), ("2", "0"))
        with self.assertRaises(ValueError):
            n.journal(records, A, 10, 10, ANCHOR, paid[:1], fetch, fetch)
        with self.assertRaises(ValueError):
            n.journal(records*2, A, 10, 10, ANCHOR, paid, fetch, fetch)
