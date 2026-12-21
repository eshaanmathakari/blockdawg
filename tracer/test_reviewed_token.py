"""Generate an isolated synthetic reviewed credit. No live provider or incident data."""
import io
import json
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from fetch import digest, encode
from live import TRANSFER
from networks import hosts
import prepare_packet
from test_bnb_token import addr, word


class TokenSeedWorkflow(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.source = self.root/"input"
        self.source.mkdir()
        self.plan = dict(version="ethereum-token-review/1", incident="Synthetic", chainId=1,
                         source="https://example.org/review", publishedDay="2020-01-01",
                         reviewedAt="2020-01-02T00:00:00Z", maxAttempts=60, traceBudget=50,
                         tx=word(10), block=10, index=1, blockHash=word(110), logIndex=0,
                         sender=addr(1), recipient=addr(2), asset=addr(9), raw="100",
                         through=13, throughHash=word(113))
        self.blocks = {}
        self.calls = []
        self.refuse = False
        for n, amount in [(10, 100), (11, 100), (12, 60), (13, 7)]:
            header = dict(number=n, timestamp=n, hash=word(100+n))
            tx = dict(hash=word(n), blockNumber=n, blockHash=header["hash"], nonce=0,
                      transactionIndex=1, value="0x0", gasUsed=2, effectiveGasPrice=3,
                      status=1, **{"from": addr(n-9), "to": addr(9)})
            log = dict(address=addr(9), topics=[TRANSFER, word(n-9), word(n-8)], data=word(amount),
                       logIndex=0, transactionIndex=1, transactionHash=word(n))
            self.blocks[n] = dict(header=header, transactions=[tx], logs=[log])

    def rpc(self, q):
        m, p = q["method"], q["params"]
        simple = dict(eth_chainId=1, eth_blockNumber=1000, eth_getBalance=0, eth_getCode="0x",
                      trace_transaction=[])
        if m in simple:
            result = simple[m]
        elif m == "eth_getTransactionCount":
            result = int(int(p[1], 16) == 13)
        else:
            b = self.blocks[int(p[0], 16)]
            tx = b["transactions"][0]
            result = dict(eth_getBlockByNumber=b["header"], eth_getTransactionByHash=tx,
                          eth_getTransactionReceipt=dict(tx, transactionHash=tx["hash"], logs=b["logs"]))[m]
        return dict(id=q["id"], jsonrpc="2.0", result=result)

    def response(self, req, **_):
        url = req.full_url
        self.calls.append(url)
        q = json.loads(req.data) if req.data else None
        if url == hosts(1)["dRPC"]:
            data = encode([self.rpc(x) for x in q] if type(q) is list else self.rpc(q))
        elif url == hosts(1)["SQD"]:
            data = encode(["ethereum-mainnet"])
        elif url == hosts(1)["SQD"]+"/ethereum-mainnet/stream":
            w, = q["transactions"][0]["from"]
            data = b"\n".join(encode(b if w in (addr(n-9), addr(n-8)) else dict(header=b["header"]))
                              for n, b in self.blocks.items())
        else:
            self.assertTrue(url.startswith(hosts(1)["Routescan"]+"?"))
            query = parse_qs(urlsplit(url).query)
            action, w = query["action"][0], query["address"][0]
            rows = []
            for n, block in self.blocks.items():
                tx = block["transactions"][0]
                if action == "tokentx" and w in (addr(n-9), addr(n-8)):
                    rows.append(dict(tx, contractAddress=addr(9), to=addr(n-8), value=block["logs"][0]["data"]))
                elif action == "txlist" and tx["from"] == w:
                    rows.append(dict(tx, gasPrice=3))
            data = encode(dict(result=rows))
        r = io.BytesIO(data)
        r.code, r.headers = (403 if self.refuse else 200), {}
        return r

    def invoke(self, name, source=None, *, replay=False, expected=2, pin=None, extra=()):
        if source is None:
            source = self.source
            (source/"plan.json").write_bytes(encode(self.plan))
            mode, doc = "--acquire", "plan.json"
        else:
            mode, doc = ("--replay" if replay else "--supplement"), "capture.json"
        out = self.root/name
        args = ["prepare_packet.py", "--token-seed", mode, str(source), "--out", str(out),
                "--pin", pin or digest((source/doc).read_bytes()), *extra]
        transport = AssertionError("offline") if replay else self.response
        with patch("sys.argv", args), patch("urllib.request.OpenerDirector.open", side_effect=transport), \
                patch("acquire_history.INTERVAL", dict(SQD=0, dRPC=0, Routescan=0, BSC=0)), \
                redirect_stdout(io.StringIO()) as log, redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(prepare_packet.main(), expected, log.getvalue()+errors.getvalue())
        if expected != 1:
            return json.loads(log.getvalue())

    def test_one_command(self):
        data = self.invoke("run")
        self.assertEqual(data["newAttempts"], len(self.calls))
        self.assertLessEqual(len(self.calls), self.plan["maxAttempts"])
        self.assertIsNone(data["terminalShare"])
        root = self.root/"run"
        check = json.loads((root/"review/summary.json").read_bytes())
        self.assertEqual((check["allocated"], check["unextended"]), ("60", "40"))
        copy = self.invoke("again", root/"capture", replay=True, pin=data["capturePin"])
        self.assertEqual((copy["newAttempts"], copy["summaryPin"]), (0, data["summaryPin"]))
        for file in ("result/report.json", "result/report.md", "review/summary.json", "status.json"):
            self.assertEqual((root/file).read_bytes(), (self.root/"again"/file).read_bytes())

    def test_pause_and_resume(self):
        first = self.invoke("first", extra=("--ledger-calls", "1"), expected=3)
        self.assertEqual(first["reason"], "checkpoint")
        self.assertFalse((self.root/"first/result").exists())
        more = self.invoke("resumed", self.root/"first/capture", pin=first["capturePin"])
        self.assertEqual(more["newAttempts"], more["supportAttempts"]-1)
        self.assertEqual(more["traceAttempts"], first["traceAttempts"])

    def test_refusal(self):
        self.refuse = True
        a = self.invoke("denied", expected=3)
        self.assertEqual((a["reason"], len(self.calls)), ("provider-refusal", 1))
        blocked = self.invoke("blocked", self.root/"denied/capture", expected=3)
        self.assertEqual(blocked["reason"], a["reason"])
        self.assertEqual(len(self.calls), 1)

    def test_mismatched_seed(self):
        self.plan["logIndex"] = 2
        self.invoke("wrong", expected=3)
        self.assertTrue(all(x == hosts(1)["dRPC"] for x in self.calls))
        self.assertFalse((self.root/"wrong/result").exists())

    def test_reject_plan(self):
        for i, change in enumerate((dict(chainId=56), dict(url="https://example.org"),
                                    dict(traceBudget=60), dict(source="http://localhost"))):
            with patch.dict(self.plan, change):
                self.invoke(str(i), expected=1)
        self.assertFalse(self.calls)

    def test_bnb_keeps_observation_separate(self):
        import test_prepare_token
        original = test_prepare_token.PreparedTokenTest("test_onward_preparation")
        original.setUp()
        self.addCleanup(original.doCleanups)
        original.test_onward_preparation()
        self.plan = dict(original.plan, version="bnb-token-review/2", observeOnly=[])
        self.response = original.response
        out = self.invoke("observed", extra=("--bnb-token",), expected=3)
        self.assertEqual(out["reason"], "single-index")
        saved = self.root/"observed"
        replay = self.invoke("again", saved/"capture", replay=True, extra=("--bnb-token",), expected=3)
        self.assertEqual((replay["newAttempts"], replay["summaryPin"]), (0, out["summaryPin"]))
        check = json.loads((saved/"review/summary.json").read_bytes())
        self.assertEqual((check["observed"], check["allocated"]), ("70", "0"))

    def test_stale_capture(self):
        self.invoke("original")
        folder = self.root/"original/capture"
        (folder/"plan.json").write_bytes(encode(dict(self.plan, raw="99")))
        self.invoke("changed", folder, replay=True, expected=1)
        self.assertFalse((self.root/"changed").exists())

    def test_low_trace_budget(self):
        self.plan["traceBudget"] = 2
        low = self.invoke("limited", expected=3)
        self.assertEqual((low["traceAttempts"], low["reason"]), (2, "attempt-budget"))
        replay = self.invoke("again", self.root/"limited/capture", replay=True, expected=3)
        self.assertEqual(replay["reason"], low["reason"])
