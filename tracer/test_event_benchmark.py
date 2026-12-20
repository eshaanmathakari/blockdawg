"""Synthetic controls for event identity and chronological balance consumption."""
import random
import unittest
from copy import deepcopy
from fractions import Fraction
from event_benchmark import VERSION, controls, score
from flow import allocate
from normalize import ETH, row


def hx(n, length=64):
    return "0x"+format(n, f"0{length}x")


class Scorer(unittest.TestCase):
    def setUp(self):
        source="https://example.invalid/sample"
        self.e=dict(tx=hx(2), location="log:0", block=4, asset="ETH", category="bridge",
                    raw=str(2**160), terminal=hx(3,40), source=source)
        self.c=dict(id="a", split="development", chainId=1, start=1, cutoff=9,
                    seedTx=hx(1), cutoffUtc="2020-01-01T00:00:00Z", publicationDate="2020-01-02",
                    source=source, publishedHashes=[hx(2)], support="published-tx",
                    events=[self.e], negatives=[dict(tx=hx(5),category="bridge")])
        self.panel=dict(version=VERSION,cases=[self.c])
        self.p=dict(self.e, confidence="Probable", allocated=str(2**159))
        self.r=dict(chainId=1,seed=dict(tx=hx(1),block=1),cutoff=9,
                    movements=[dict(tx=hx(2))],terminalEvents=[self.p])

    def result(self):
        return score(self.panel,{"a":self.r})

    def test_blank_exact(self):
        result=controls(self.panel)
        for name,value in [("exact","1"),("blank","0")]:
            self.assertEqual(result[name]["recall"]["fraction"],value)
            self.assertEqual(result[name]["material"]["1/ETH"]["fraction"],value)

    def test_partial_amount_is_distinct(self):
        r=self.result()
        self.assertEqual(r["overall"]["recall"]["fraction"],"1")
        self.assertEqual(r["overall"]["material"]["1/ETH"]["fraction"],"1/2")
        self.assertEqual(r["overall"]["tiers"],{"Probable":1})
        self.assertIsNone(r["categories"]["exchange"]["recall"]["fraction"])

    def test_abstain_on_address_alone(self):
        self.r["terminalEvents"]=[]
        self.r["endpoints"]=[dict(label={"category":"bridge"},address=self.e["terminal"])]
        self.assertEqual(self.result()["overall"]["abstentions"],1)
        self.assertEqual(self.result()["rows"][0]["outcome"],"no event identity")

    def test_wrong_identity(self):
        for key,bad in [("raw",str(2**160+1)),("asset",hx(4,40)),("block",3),
                        ("category","mixer"),("terminal",hx(8,40)),("location","trace:0.1"),
                        ("tx",hx(33)),("confidence","Possible")]:
            old=self.p[key]
            self.p[key]=bad
            self.assertEqual(self.result()["overall"]["recall"]["fraction"],"0",key)
            self.p[key]=old

    def test_wrong_window_or_network(self):
        for key in ["chainId","cutoff"]:
            self.r[key]+=1
            with self.assertRaises(ValueError):self.result()
            self.r[key]-=1

    def test_distinct_same_tx_logs_traces_and_assets(self):
        second=dict(self.e,location="trace:1.2",asset=hx(7,40),raw="8",category="mixer")
        self.c["events"].append(second)
        self.r["terminalEvents"].append(dict(second,allocated="8",confidence="Confirmed"))
        s=self.result()["overall"]
        self.assertEqual(len(s["material"]),2)
        self.assertEqual(s["recall"]["numerator"],"2")

    def test_no_repeat_or_overcredit(self):
        self.r["terminalEvents"].append(deepcopy(self.p))
        with self.assertRaises(ValueError):self.result()
        self.r["terminalEvents"].pop()
        self.p["allocated"]=2**160+1
        with self.assertRaises(ValueError):self.result()
        self.c["events"].append(deepcopy(self.e))
        with self.assertRaisesRegex(ValueError,"duplicate reference"):self.result()

    def test_explicit_negative(self):
        self.r["terminalEvents"].append(dict(self.p,tx=hx(5)))
        self.assertEqual(self.result()["cases"]["a"]["contradicted"],[(hx(5),"bridge")])

    def test_ambiguous_reference(self):
        for location in ["outer","log:unknown","trace:", "log:01"]:
            self.e["location"]=location
            with self.assertRaises(ValueError):self.result()

    def test_no_unsupported_blind_label_or_undated_source(self):
        self.c["split"]="blind"
        with self.assertRaises(ValueError):self.result()
        self.c["split"]="development"
        self.c["publicationDate"]=None
        with self.assertRaises(ValueError):self.result()

    def test_absent_report(self):
        self.assertEqual(score(self.panel,{})["overall"]["outcomes"],{"missing report":1})


A,B,C,D,X=[hx(i,40) for i in range(1,6)]
def movement(i,a,b,n):
    return row(hx(i),i,0,"outer",a,b,n,"outer")


class Exhaustion(unittest.TestCase):
    def run_case(self, sends, fees=()):
        return allocate(movement(1,X,A,100),sends,{A,B,C},{D},hops=100,fees=fees)

    def test_unrelated_cannot_restore_later_traced_credit_can(self):
        sends=[movement(2,B,D,6),movement(3,A,B,40),movement(4,B,D,50),
               movement(5,X,B,200),movement(6,B,D,5),movement(7,A,B,60),movement(8,B,D,63)]
        r=self.run_case(sends[::-1])
        self.assertEqual([(x["block"],x["amount"]) for x in r["flows"] if x["to"]==D],[(4,40),(8,60)])

    def test_same_block_order(self):
        sends=[movement(i,a,b,v)|dict(block=2,index=i) for i,a,b,v in
               [(2,B,D,20),(3,A,B,100),(4,B,D,99),(5,B,D,10)]]
        r=self.run_case(sends[::-1])
        self.assertEqual([x["amount"] for x in r["flows"] if x["to"]==D],[99,1])

    def test_fee_only_failed_execution_and_debit_cap(self):
        f=movement(3,B,X,0)|dict(fee=8,ok=False)
        r=self.run_case([movement(2,A,B,100),movement(4,B,D,100)],fees=[f])
        self.assertEqual((r["fees"],r["flows"][-1]["amount"]),(8,92))

    def test_conservation_against_independent_integer_model(self):
        # Flat one-asset model with no depth stop, swaps or self-transfers.
        rnd=random.Random(2026)
        for trial in range(100):
            sends=[];fees=[];expected=[];spent=0
            funds={A:100,B:0,C:0,D:0,X:0}
            for i in range(2,42):
                a=rnd.choice((A,B,C,X))
                b=rnd.choice([v for v in (A,B,C,D) if v!=a])
                n=rnd.randint(1,65);gas=rnd.randint(0,3)
                m=movement(i,a,b,n); sends.append(m); fees.append(m|dict(fee=gas))
                q=min(n,funds[a]); funds[a]-=q; funds[b]+=q
                if q:expected.append((i,q))
                fee=min(funds[a],gas);funds[a]-=fee;spent+=fee
            rnd.shuffle(sends)
            r=self.run_case(sends,fees)
            actual={}
            for x in r["flows"]:actual[x["block"]]=actual.get(x["block"],0)+x["amount"]
            self.assertEqual(list(actual.items()),expected,trial)
            self.assertEqual(r["fees"],spent)
            for a,n in funds.items():
                self.assertEqual(sum(x["basis"] for x in r["left"] if x["address"]==a),n)
