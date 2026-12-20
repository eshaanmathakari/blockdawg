import gzip
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import base_packet
import base_weth as w
from fetch import digest, encode
import packet


A = "0x" + "11"*20
B = "0x" + "22"*20
H = "0x" + "aa"*32
T = "0x" + "bb"*32
S = "0x" + "cc"*32
BLOCK = dict(number=12, hash=H, baseFeePerGas="0x2", timestamp=1711000000)
REC = dict(transactionHash=T, blockNumber=12, blockHash=H, transactionIndex=2, type=2,
           gasUsed=50, effectiveGasPrice=3, status=1, l1Fee=4, to=B, **{"from": A})


def log(n=1):
    return dict(address=w.WETH, transactionHash=T, transactionIndex=2, logIndex=n, removed=False,
                blockNumber=12, blockHash=H, data="0x"+format(7,"064x"),
                topics=[w.TRANSFER, "0x"+B[2:].zfill(64), "0x"+A[2:].zfill(64)])


def scope():
    return dict(version="base-weth/1", chainId=8453, wallet=A, first=12, cutoffs=[12],
                asset=w.WETH, credits=[dict(tx=T, log=1, raw="7")])


def row(n, kind, amt):
    return (12, 2, n, T, H, kind, B, amt)


class TestReview(unittest.TestCase):
    def test_chronological(self):
        events = [row(1,"out",4), row(2,"in",3), row(3,"deposit",7), row(4,"self",11),
                  row(5,"in",5), row(6,"out",6), row(7,"withdraw",4)]
        v = w.account(events, {(T,2):3, (T,5):5}, 5, 6)
        self.assertEqual([x["raw"] for x in v["ledger"][5]["draws"]], ["3","3"])
        self.assertEqual((v["selectedWithdrawn"], v["selectedRemaining"], v["otherCredits"]), ("2","0","7"))
        self.assertEqual(v["ledger"][0]["draws"], [])

    def test_bad_chronology(self):
        a, b = row(1,"in",2), row(2,"out",2)
        for seq in ([a,a], [b,a], [a,b,b], [a,row(2,"out",3)], [row(1,"deposit",2)]):
            with self.subTest(seq=seq), self.assertRaises(ValueError):
                w.account(seq, {(T,1):2}, 0, 0)
        with self.assertRaisesRegex(ValueError, "closing mismatch"):
            w.account([a,b], {(T,1):2}, 0, 1)
        self.assertEqual(w.account([a,b], {(T,1):2})["state"], "missing boundary")

    def test_scope(self):
        s = scope()
        for bad in [dict(chainId=1), dict(asset=B), dict(cutoffs=[13,12]), dict(credits=s["credits"]*2),
                    dict(credits=[dict(tx=T, log=True, raw="7")]), dict(cutoffs=[7000])]:
            with self.assertRaises(ValueError):
                w.validate_scope(s | bad)

    def test_failed_receipt_cost(self):
        r = dict(REC, status=0)
        self.assertEqual(w.fees(r, BLOCK), dict(l2Base="100", l2Priority="50", l2Execution="150",
                                                l1Data="4", total="154"))
        self.assertIsNone(w.fees(dict(r,l1Fee=None), BLOCK)["total"])
        for bad in [dict(type=126), dict(gasUsed=False), dict(l1Fee=-1), dict(operatorFeeScalar=3),
                    dict(blockHash=S), dict(effectiveGasPrice=1)]:
            with self.assertRaises(ValueError):
                w.fees(r | bad, BLOCK)
        with self.assertRaises(ValueError):
            w.fees(r, dict(BLOCK, timestamp=1720627201))

    def test_unsafe_receipts(self):
        t = dict(REC, hash=T, nonce=0)
        for bad in [dict(removed=True), dict(address=A), dict(blockHash=S), dict(transactionIndex=1),
                    dict(topics=[w.DEPOSIT, S]), dict(transactionHash=S)]:
            with self.assertRaises(ValueError):
                w.receipt_rows(t, dict(REC, logs=[log() | bad]), BLOCK, A)
        with self.assertRaises(ValueError):
            w.receipt_rows(dict(t,status=0),dict(REC,status=0,logs=[log()]),BLOCK,A)
        with self.assertRaises(ValueError):
            w.receipt_rows(dict(t,gasUsed=3),dict(REC,logs=[]),BLOCK,A)

    def fixture(self):
        records = []
        def add(provider, url, q, v):
            records.append(dict(provider=provider, url=url, payload=q, value=v, status=200,
                                key=digest(encode([url,q]))))
        def rpc(m, v, *params):
            add("dRPC","https://base.drpc.org",dict(id=1,jsonrpc="2.0",method=m,params=list(params)), v)
        tx = dict(REC, hash=T, nonce=0)
        add("SQD","https://portal.sqd.dev/datasets/base-mainnet/stream",base_packet.query(A,12,12),
            [dict(header=BLOCK, transactions=[tx], logs=[{k:v for k,v in log().items() if k not in ("blockNumber", "blockHash", "removed")}])])
        rpc("eth_chainId",8453)
        rpc("eth_blockNumber",300)
        for n in [11,12]:
            rpc("eth_getBlockByNumber",dict(BLOCK,number=n,timestamp=1711000000+2*(n-12)),hex(n),False)
            rpc("eth_getCode",w.RUNTIME,w.WETH,hex(n))
            rpc("eth_getTransactionCount",n-11,A,hex(n))
            rpc("eth_getStorageAt","0x"+format((n-11)*7,"064x"),w.WETH,S,hex(n))
        rpc("eth_getTransactionReceipt",dict(REC,logs=[log()]),T)
        addr="0x"+A[2:].zfill(64)
        for topics, events in [([[w.TRANSFER,w.DEPOSIT,w.WITHDRAWAL],addr],[]),([w.TRANSFER,None,addr],[log()])]:
            rpc("eth_getLogs", events, dict(fromBlock="0xc",toBlock="0xc",address=w.WETH,topics=topics))
        return records

    @patch("base_weth.balance_key", return_value=S)
    def test_mutations(self, _key):
        def run(rows):
            return w.review(scope(), *base_packet.observations(scope(),rows))[0]
        for idx, v in [(1,1),(4,"wrong"),(9,2),(10,"0x"+"0"*64),(13,[])]:
            r=self.fixture()
            r[idx]["value"]=v
            with self.assertRaises(ValueError):
                run(r)
        for idx in [4,5,10,12]:
            rows=self.fixture()
            rows.pop(idx)
            self.assertEqual(run(rows)["status"],"partial")
        r=self.fixture()
        r[11]["value"]["l1Fee"]=None
        self.assertIsNone(run(r)["senderFees"]["total"])
        for i in [0,11]:
            r=self.fixture()
            r.pop(i)
            with self.assertRaises(ValueError):
                run(r)
        r=self.fixture()
        r[1]["url"]="https://example.invalid/"
        r[1]["key"]=digest(encode([r[1]["url"],r[1]["payload"]]))
        with self.assertRaises(ValueError):
            run(r)
        r=self.fixture()
        with self.assertRaises(ValueError):
            run(r+r[-1:])

    @patch("base_weth.balance_key", return_value=S)
    def test_packet(self, _key):
        with TemporaryDirectory() as d:
            source=Path(d)/"input"
            folder=source/"history"
            folder.mkdir(parents=True)
            pins=[]
            for i,r in enumerate(self.fixture(),1):
                item=gzip.compress(encode(r))
                pins.append(digest(item))
                (folder / f"{i:05d}.gz").write_bytes(item)
            raw=encode(dict(scope(),history=pins))
            (source/"packet.json").write_bytes(raw)
            target=Path(d)/"result"
            for _ in range(2):
                self.assertEqual(packet.run(source,digest(raw),target),"reconciled")
            self.assertEqual(json.loads((target/"early.json").read_text())["senderFees"]["total"], "154")
            with self.assertRaises(ValueError):
                packet.run(source,"0"*64,target)
            (folder/"00001.gz").write_bytes(b"bad")
            with self.assertRaises(ValueError):
                packet.run(source,digest(raw),target)

    def test_pages(self):
        keys=[]
        def rpc(m, q):
            interval=(int(q["fromBlock"],16),int(q["toBlock"],16))
            keys.append(interval)
            return []
        self.assertTrue(w.check_logs(A,10,210,[],rpc))
        self.assertEqual(keys, [(10,109),(110,209),(210,210)]*2)
        self.assertFalse(w.check_logs(A,10,210,[],lambda m,q: None if q["fromBlock"]==hex(110) else []))
        with self.assertRaisesRegex(ValueError, "filter disagreement"):
            w.check_logs(A,10,210,[w.event(log(),A)],lambda m,q: [log()])
