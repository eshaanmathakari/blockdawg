"""Synthetic Ethereum projections only."""
from copy import deepcopy
import unittest

from check_graph import History
from ledger_review import evaluate, coverage, TRANSFER
from test_graph_checkpoint import A, B, S, ident, rpc, trace, tx


class LedgerChecks(unittest.TestCase):
    def setUp(self):
        self.h = ident(1)
        self.rpc = {}
        def value(m, *params):
            self.rpc[m, params] = [rpc(dict(method=m, params=params, id=1))["result"]]
        value("eth_getTransactionByHash", self.h)
        value("eth_getTransactionReceipt", self.h)
        value("trace_transaction", self.h)
        self.rpc["eth_getBalance", (A, "0x0")] = ["0x1"]
        self.rpc["eth_getBalance", (A, "0x2")] = ["0x3c"]
        topics = [TRANSFER, "0x"+S[2:].zfill(64), "0x"+A[2:].zfill(64)]
        self.logs = [dict(address=B, data=ident(123), topics=topics, logIndex=i,
                          transactionHash=self.h, transactionIndex=0) for i in (8, 9)]
        self.receipt = self.rpc["eth_getTransactionReceipt", (self.h,)][0]
        self.receipt["logs"] = deepcopy(self.logs)
        self.hist = History([], 1, 2)
        self.hist.answers = self.rpc
        for n in (1, 2):
            t = tx(n)
            self.hist.index_block(dict(header=dict(number=n,hash=t["blockHash"]),
                                       transactions=[t],logs=self.logs if n==1 else [],
                                       traces=[trace(True)] if n==1 else []))

    def result(self, requested=True, covered=True):
        return evaluate(self.hist,{A:1},{A} if covered else set(),{self.h} if requested else set(),0)

    def test_payment_and_gas_and_two_equal_logs(self):
        r = self.result()
        self.assertEqual(r["status"], "reconciled")
        self.assertEqual([e["state"] for e in r["tokens"]], ["matched", "matched"])
        self.assertEqual(r["balances"][0]["delta"], "0")
        self.assertEqual(r["balances"][0]["fees"], "1")

    def test_missing_receipt_is_not_negative_evidence(self):
        self.rpc.pop(("eth_getTransactionReceipt", (self.h,)))
        r = self.result()
        self.assertEqual(r["status"], "partial")
        self.assertEqual(r["counts"]["tokens"]["missing"], 2)
        self.assertIsNone(r["balances"][0]["delta"])

    def test_unchecked_internal_blocks_balance(self):
        r = self.result(False)
        self.assertEqual(r["internal"][0]["state"], "not-checked")
        self.assertEqual(r["balances"][0]["state"], "missing")

    def test_trace_conflict_never_overridden(self):
        rows = self.rpc["trace_transaction", (self.h,)]
        rows.append(deepcopy(rows[0]))
        rows[0][1]["action"]["value"] = "0x1"
        self.assertEqual(self.result()["status"], "held")

    def test_altered_receipt_separates_logs(self):
        self.receipt["logs"][0]["data"] = ident(7)
        r = self.result()
        self.assertEqual(r["status"], "held")
        self.assertEqual([e["state"] for e in r["tokens"]], ["conflicting", "matched"])
        self.assertEqual(r["balances"][0]["state"], "matched")

    def test_duplicate_receipt_log(self):
        self.receipt["logs"].append(self.logs[0])
        self.assertEqual(self.result()["tokens"][0]["state"], "conflicting")

    def test_state_gap_and_conflict(self):
        self.assertEqual(self.result(covered=False)["status"], "partial")
        key = ("eth_getBalance", (A, "0x2"))
        self.rpc[key] = ["0x3b"]
        self.assertEqual(self.result()["balances"][0]["delta"], "-1")
        self.assertEqual(self.result()["status"], "held")
        self.rpc.pop(key)
        self.assertEqual(self.result()["balances"][0]["state"], "missing")

    def test_header_disagreement(self):
        self.rpc["eth_getBlockByNumber", ("0x1", False)] = [dict(number=1, hash=ident(88))]
        self.assertEqual(self.result()["status"], "held")

    def test_foreign_log_position(self):
        self.receipt["logs"][0]["transactionIndex"] = 1
        self.assertEqual(self.result()["tokens"][0]["state"], "conflicting")

    def test_wrong_tx_and_block_hash(self):
        with self.assertRaises(ValueError):
            evaluate(self.hist,{A:1},{A},{ident(89)},0)
        self.receipt["blockHash"] = ident(88)
        self.assertEqual(self.result()["status"], "held")

    def test_scope_demands_both_directions_and_no_gap(self):
        def page(n):
            q = dict(fromBlock=n,toBlock=4,transactions=[{"from":[A]},{"to":[A]}],
                     traces=[{"callTo":[A]},{"callFrom":[A]}])
            return dict(provider="SQD",url="https://portal.sqd.dev/datasets/ethereum-mainnet/stream",
                        status=200,payload=q,value=[dict(header=dict(number=n))])
        self.assertEqual(coverage([page(1),page(2)],1,2),{A})
        self.assertFalse(coverage([page(1),page(3)],1,3))
        row=page(1)
        row["payload"]["traces"].pop()
        self.assertFalse(coverage([row],1,1))


class PacketProfile(unittest.TestCase):
    def test_held_observation_cannot_surface_ledger(self):
        import json
        import packet
        import test_packet

        f = test_packet.Packets()
        self.addCleanup(f.doCleanups)
        f.setUp()
        f.plan.update(version="historical-packet/3", ledger=dict(early=dict(pins=[], requested=[])))
        with self.assertRaisesRegex(ValueError, "requires Ethereum"):
            f.build()
        f.early.rename(f.base/"unselected")
        f.plan.update(chainId=1, marker=None, observations=[dict(asOf=None, selection=None)])
        self.assertEqual(f.build(), "held")
        self.assertEqual(f.build(), "held")
        self.assertFalse((f.out/"early/check/ledger.json").exists())
        self.assertIsNone(json.loads((f.out/"early/decision.json").read_bytes())["ledgerReview"])
        self.assertEqual(json.loads((f.out/"manifest.json").read_bytes())["version"], "review-manifest/3")
