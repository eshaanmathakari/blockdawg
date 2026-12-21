"""Synthetic direct token allocations only."""
import unittest
from copy import deepcopy
from unittest.mock import Mock

from return_summary import project

TOKEN, START, DEST, OTHER = ("0x"+k*40 for k in "1234")
PIN = "b"*64
TX = "0x"+"a"*64
HASH = "0x"+"d"*64


class Returns(unittest.TestCase):
    def setUp(self):
        self.tape = Mock()
        self.tape.rpc.return_value = dict(timestamp=1704153600, hash=HASH, number=10)
        part = dict(tx=TX, location="log:2", block=10, index=1, asset=TOKEN, confidence="Probable",
                    to=DEST, raw="120", **{"from": START})
        event = dict(chainId=137, block=10, transactionIndex=1, tx=TX, logIndex=2, receiver=DEST,
                     blockHash=HASH, sender=START, raw="120", token=TOKEN, state="match",
                     interfaces=["SQD", "dRPC"], receiptRecords=[5])
        self.a = dict(asset=TOKEN, lastBlock=11, lastBlockTime="2024-01-03T00:00:00Z",
                      payments=1, movements=[dict(part, amount="60"), dict(part, amount="35")],
                      totals=dict(principal="100", fees="2"), endings={DEST:"95", START:"3"},
                      credits=[dict(recipient=START, raw=v) for v in ("60","40")],
                      tokenEvidence=dict(status="matched", payments=[event]))
        self.snap = dict(accounting=self.a, caseId="example", chainId=137, asOf="2024-01-04T00:00:00Z",
                         status="reconciled", reviewStatus="reconciled")
        self.ref = dict(source="https://example.org/update", purpose="documented-return",
                        designation="Polygon: "+DEST, context="Address for return of funds",
                        published="2024-01-02", reviewedAt="2024-01-03T00:00:00Z", firstBlock=8, lastBlock=11)
        self.doc = dict(version="return-source/1", chainId=137, caseId="example",
                        inputPin=PIN, asset=TOKEN, destination=DEST, citations=[self.ref])

    def check(self, **options):
        args = dict(snap=self.snap, packet_status="partial", pin=PIN, doc=self.doc, services=None, tape=self.tape)
        return project(**{**args, **options})

    def test_split_credit_counts_gross_once(self):
        d = self.check()
        self.assertEqual([d[k] for k in ("gross","credited","fees","overage","remaining","service","share")],
                         ["120","95","2","25","3","0","95.00000%"])
        self.assertEqual(len(d["payments"]), 1)
        self.assertEqual(d["payments"][0]["confidence"], "Probable")

    def test_absence_zero_and_hold(self):
        self.assertIsNone(self.check(doc=None)["share"])
        self.assertEqual(self.check(doc=None)["state"], "unavailable")
        self.assertEqual(self.check(packet_status="held")["state"], "withheld")
        zero = self.check(doc=dict(self.doc, destination=OTHER, citations=[
            dict(self.ref, designation="Polygon: "+OTHER)]))
        self.assertEqual((zero["state"], zero["share"]), ("no-match","0.00000%"))

    def test_scope(self):
        for k,v in dict(chainId=1, inputPin="a"*64, asset=OTHER, caseId="other", destination=START).items():
            with self.subTest(field=k), self.assertRaises(ValueError):
                self.check(doc={**self.doc,k:v})

    def test_wrong_role_late_or_unsupported(self):
        for k,v in dict(purpose="deposit", published="2024-01-03", reviewedAt="2024-01-04T00:00:01Z",
                        designation="Polygon: "+OTHER, context="outbound", lastBlock=9,
                        source="file:///path").items():
            with self.subTest(field=k), self.assertRaises(ValueError):
                self.check(doc=dict(self.doc,citations=[{**self.ref,k:v}]))

    def test_disallow_double_classification_and_conflicting_citations(self):
        with self.assertRaises(ValueError):
            self.check(services=dict(supported="95",services=[dict(address=DEST)]))
        for second in (self.ref,dict(self.ref,source="https://example.org/other",designation="Polygon: "+OTHER)):
            with self.assertRaises(ValueError):
                self.check(doc=dict(self.doc,citations=[self.ref,second]))

    def test_missing_or_conflicting_payment(self):
        for state in ("missing","conflict"):
            self.a["tokenEvidence"]["payments"][0]["state"]=state
            self.assertEqual(self.check()["credited"], "0")
            self.assertIsNone(self.check()["share"])

    def test_duplicate_event_and_overallocation(self):
        events=self.a["tokenEvidence"]["payments"]
        events.append(deepcopy(events[0]))
        with self.assertRaises(ValueError):
            self.check()
        events.pop()
        self.a["movements"].append(dict(self.a["movements"][0]))
        with self.assertRaises(ValueError):
            self.check()

    def test_receipt_or_header_disagreement(self):
        event=self.a["tokenEvidence"]["payments"][0]
        for field,value in dict(receiver=OTHER, raw="121", blockHash=TX, token=OTHER,
                                interfaces=["SQD","SQD"]).items():
            before=event[field]
            event[field]=value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.check()
            event[field]=before
