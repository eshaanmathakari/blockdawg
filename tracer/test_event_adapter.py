"""Synthetic native payment and deposit-event joins."""
import unittest
from copy import deepcopy
from bridge_reads import DEPOSIT
from event_benchmark import bridge_claims


class Adapter(unittest.TestCase):
    def setUp(self):
        self.tx="0x"+format(82,"064x")
        self.target="0x"+format(43,"040x")
        self.event=dict(result="bridge entry",topic=DEPOSIT,logIndex=3)
        self.row=dict(self.event,tx=self.tx,block=23,observed="15",allocated="11",confidence="Confirmed")
        self.lot=dict(tx=self.tx,block=23,confidence="Confirmed",bridgeEntry=self.event,
                      to=self.target,kind="outer",asset="ETH",raw="15",ok=True,amount="5")
        self.r=dict(chainId=1,movements=[self.lot,dict(self.lot,amount=6)],
                    bridgeReview=dict(transactions=[self.row],manifest=dict(chainId=1,
                          eventSource="https://example.invalid/abi",address=self.target)))

    def test_fifo_pieces_once(self):
        items=bridge_claims(self.r)
        self.assertEqual(len(items),1)
        self.assertEqual((items[0]["allocated"],items[0]["location"]),("11","log:3"))

    def test_same_contract_different_payment(self):
        self.r["bridgeReview"]["transactions"].append(dict(tx="0x"+format(88,"064x"),
                                                           result="no deposit event"))
        self.r["movements"].append(dict(to=self.target,tx="0x"+format(88,"064x")))
        self.assertEqual(len(bridge_claims(self.r)),1)

    def test_wrong_topic_and_location(self):
        self.event["topic"]="0x"+format(0,"064x")
        with self.assertRaises(ValueError):bridge_claims(self.r)
        self.event.update(topic=DEPOSIT,logIndex=9)
        with self.assertRaises(ValueError):bridge_claims(self.r)

    def test_partial_lots_cannot_disappear(self):
        self.r["movements"].pop()
        with self.assertRaises(ValueError):bridge_claims(self.r)

    def test_inconsistent_terminal(self):
        self.lot["to"]="0x"+format(222,"040x")
        with self.assertRaises(ValueError):bridge_claims(self.r)

    def test_review_duplicate(self):
        self.r["bridgeReview"]["transactions"].append(deepcopy(self.row))
        with self.assertRaises(ValueError):bridge_claims(self.r)
