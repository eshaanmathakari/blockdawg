"""Offline synthetic controls for entry evidence."""
import json
import unittest
from copy import deepcopy
from fractions import Fraction
from unittest.mock import Mock

from bridge import attach, classify
from bridge_reads import DEPOSIT, EntryTape, candidates, collect, deposit_log


def hx(n, size=64):
    return "0x" + format(n, f"0{size}x")


def sample(n=7):
    router = hx(20, 40)
    sender = hx(13, 40)
    policy = dict(address=router, chainId=1, fromBlock=5, toBlock=22,
                  source="https://example.invalid/router", retrieved="2025-01-01",
                  eventSource="https://example.invalid/event")
    flow = {"tx": hx(n), "to": router, "from": sender, "asset": "ETH", "raw": 22,
            "basis": Fraction(12), "amount": 12, "kind": "outer", "location": "outer", "hop": 1,
            "confidence": "Probable", "sources": {"index": "outer"}, "ok": True,
            "block": 18, "index": 3}
    position = dict(blockHash=hx(9), blockNumber="0x12", transactionIndex="0x3")
    tx = dict(position, hash=hx(n), value=hex(22), to=router)
    tx["from"] = sender
    log = dict(position, transactionHash=hx(n), address=router, removed=False,
               topics=[DEPOSIT, hx(5), hx(0)], amount=hx(22)[2:], memoBytes=0, logIndex="0xb")
    receipt = dict(position, transactionHash=hx(n), to=router, status="0x1", deposits=[log])
    receipt["from"] = sender
    records = {"eth_getTransactionByHash": ("dRPC", tx), "eth_getTransactionReceipt": ("dRPC", receipt)}
    return policy, flow, records, tx, receipt, log


class BridgeTests(unittest.TestCase):
    def setUp(self):
        self.p, self.m, self.records, self.tx, self.rec, self.log = sample()

    def check(self):
        return classify(self.m, self.records, self.p)

    def test_entry(self):
        self.assertEqual(self.check()["result"], "bridge entry")
        self.assertEqual(self.check()["logIndex"], 11)
        self.assertNotIn("destination", self.check())

    def test_lookalikes(self):
        for obj, key, bad in (
            (self.m, "asset", hx(9,40)), (self.m, "kind", "trace"), (self.m, "ok", False),
            (self.m, "to", hx(21,40)), (self.p, "fromBlock", 19), (self.p, "toBlock", 17),
            (self.rec, "status", "0x0"), (self.tx, "value", "0x1"), (self.tx,"from", hx(4,40)),
            (self.rec,"blockHash",hx(22)), (self.rec,"transactionHash",hx(3)),
            (self.log,"removed",True), (self.log,"removed",None), (self.log,"address",hx(11,40)),
            (self.log,"blockNumber","0x11"), (self.log,"blockHash",hx(4)), (self.log,"logIndex","-2"),
            (self.log,"transactionIndex","0x2"), (self.log,"transactionHash",hx(2)),
            (self.log,"amount",hx(1)[2:]), (self.log,"topics",[hx(8),hx(5),hx(0)]),
            (self.log,"topics",[DEPOSIT,hx(0),hx(0)]), (self.log,"topics",[DEPOSIT,hx(3),hx(1)]),
            (self.log,"topics",[DEPOSIT,hx(3)])):
            with self.subTest(key=key, bad=bad):
                old = obj[key]
                obj[key] = bad
                self.assertNotEqual(self.check()["result"], "bridge entry")
                obj[key] = old

    def test_chain_and_swap(self):
        self.assertEqual(classify(self.m,self.records,self.p,56)["result"], "outside scope")
        self.m["swapOutput"]="ABC"
        self.assertEqual(self.check()["result"], "outside scope")

    def test_no_event_ambiguous_missing(self):
        self.rec["deposits"] *= 2
        self.assertEqual(self.check()["result"], "ambiguous deposit")
        self.rec["deposits"] = []
        self.assertEqual(self.check()["result"], "no deposit event")
        self.records.clear()
        self.assertEqual(self.check()["result"], "missing pair")

    def test_projection(self):
        log = self.log
        log["data"] = hx(22) + hx(64)[2:] + hx(1)[2:] + "41" + "00"*31
        row = deposit_log(log)
        self.assertEqual(row["amount"], hx(22)[2:])
        self.assertEqual(row["memoBytes"], 1)
        self.assertNotIn("data", row)
        data = log["data"]
        for bad in [data[:194], data[:-1]+"f", data+"0"*64, "0x", data.replace(hx(64)[2:], hx(32)[2:])]:
            self.assertEqual(deposit_log({"data":bad}), {"invalid":True})

    def test_batch_duplicate_reply(self):
        payload = [dict(id=1,method="eth_getTransactionReceipt")]
        body = json.dumps([dict(id=1,result=self.rec)]*2)
        self.assertEqual(EntryTape.projection("dRPC",payload,body), [])

    def report(self):
        addr=self.p["address"]
        return dict(chainId=1,cutoff=22,seed=dict(raw=12),nodes={addr:dict(label=None)},
                    summary=dict(endings={"unresolved contract":12,"bridge":0},labelledBasis=0,
                                 terminalEdgeBasis={}),movements=[self.m],
                    endpoints=[dict(address=addr,asset="ETH",ending="unresolved contract",raw=12,basis=12)])

    def test_wholly_supported_split_lots(self):
        rep=self.report()
        rep["movements"].append(deepcopy(self.m))
        for flow in rep["movements"]:
            flow.update(amount=6,basis=6)
        attach(rep,self.p,{hx(7):self.records},3)
        self.assertEqual(rep["bridgeReview"]["finalTransfers"],{"Confirmed":1})
        self.assertEqual(rep["bridgeReview"]["seedUnits"],"12")
        self.assertEqual(rep["summary"]["labelledBasis"],12)
        self.assertEqual(rep["summary"]["endings"]["unresolved contract"],0)
        self.assertEqual(rep["endpoints"][0]["ending"],"bridge")
        self.assertEqual(rep["edges"][0]["count"],1)

    def test_mixed_node(self):
        rep=self.report()
        _,flow,pair,_,rec,_=sample(8)
        rec["deposits"]=[]
        rep["movements"].append(flow)
        attach(rep,self.p,{hx(7):self.records,hx(8):pair},4)
        self.assertFalse(rep["bridgeReview"]["nodeLabelApplied"])
        self.assertEqual(rep["bridgeReview"]["outcomes"],{"bridge entry":1,"no deposit event":1})
        self.assertEqual(rep["summary"]["labelledBasis"],0)
        self.assertEqual(rep["bridgeReview"]["seedUnits"],"12")
        self.assertIsNone(rep["nodes"][self.p["address"]]["label"])
        self.assertEqual(rep["bridgeReview"]["paymentsWithReceipts"],{"Confirmed":2})
        self.assertEqual(rep["bridgeReview"]["finalTransfers"],{"Confirmed":1})
        self.assertNotIn("bridgeEntry",rep["movements"][1])

    def test_receipt_mismatch_does_not_promote(self):
        rep=self.report()
        self.rec["blockHash"]=hx(999)
        attach(rep,self.p,{hx(7):self.records},3)
        self.assertEqual(rep["bridgeReview"]["paymentsWithReceipts"],{})
        self.assertEqual(rep["movements"][0]["confidence"],"Probable")
        self.assertNotIn("bridgeEntry",rep["movements"][0])

    def test_excess_lots(self):
        rep=self.report()
        rep["movements"].append(deepcopy(self.m))
        attach(rep,self.p,{hx(7):self.records},1)
        self.assertEqual(rep["bridgeReview"]["outcomes"],{"inconsistent lots":1})

    def test_single_source(self):
        self.m["sources"]={"dRPC":"outer"}
        rep=self.report()
        attach(rep,self.p,{hx(7):self.records},3)
        self.assertEqual(rep["bridgeReview"]["finalTransfers"],{"Probable":1})

    def test_only_existing_contract_stops_are_eligible(self):
        rep=self.report()
        self.assertEqual(candidates(rep,self.p),[hx(7)])
        self.assertEqual(candidates(rep,dict(self.p,address=hx(23,40))),[])
        rep["endpoints"][0]["ending"]="holding"
        self.assertEqual(candidates(rep,self.p),[])
        rep=self.report()
        rep["movements"].append(dict(self.m,**{"from":self.p["address"]}))
        self.assertEqual(candidates(rep,self.p),[])

    def test_missing_tape_cannot_label(self):
        rep=self.report()
        attach(rep,self.p,{},0)
        self.assertEqual(rep["bridgeReview"]["outcomes"],{"missing pair":1})
        self.assertEqual(rep["summary"]["labelledBasis"],0)

    def test_historical_only(self):
        tape=Mock()
        tape.rpc.side_effect=["0x1",hex(22+64)]
        with self.assertRaises(ValueError):
            collect(tape,self.report(),self.p)
        tape.ask.assert_not_called()
