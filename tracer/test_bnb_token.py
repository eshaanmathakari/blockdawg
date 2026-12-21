"""Synthetic wallet observations only."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import bnb_token as direct
from live import TRANSFER
from networks import NETWORKS


def word(n):
    return "0x" + format(n, "064x")


def addr(n):
    return "0x" + word(n)[-40:]


class Fixture:
    net = NETWORKS[56]
    calls, counts, budget = 0, {}, 50
    other = None

    def __init__(self):
        self.blocks, self.data = [], {}
        for n, events in [(10, [(2, 1, 100)]), (11, [(2, 1, 20)]),
                          (12, [(1, 3, 60), (1, 3, 60)])]:
            h = word(n)
            tx = dict(hash=h, blockHash=word(500+n), blockNumber=n, transactionIndex=1,
                      **{"from": addr(1), "to": addr(5)})
            logs = [dict(address=addr(5), topics=[TRANSFER, word(a), word(b)], data=word(x),
                         logIndex=i, transactionIndex=1, transactionHash=h)
                    for i, (a, b, x) in enumerate(events)]
            receipt = dict(tx, transactionHash=h, status=1, gasUsed=10, effectiveGasPrice=3,
                           logs=[dict(e) for e in logs])
            header = dict(hash=tx["blockHash"], number=n, timestamp=n)
            self.data[n] = [tx, receipt, header]
            self.blocks.append(dict(header=header.copy(), transactions=[dict(tx, status=1)], logs=logs))

    def cached(self, host, suffix, request):
        return request["method"] == "eth_getTransactionReceipt" and self.other is not None

    def rpc(self, method, *args, host="dRPC"):
        if method == "eth_blockNumber":
            return 200
        if method == "eth_chainId":
            return 56
        if method == "eth_getBlockByNumber":
            return self.data[int(args[0], 16)][2]
        if host == "dRPC":
            return self.other
        return self.data[10][int(method == "eth_getTransactionReceipt")]

    def ask(self, host, suffix, batch):
        return self.data[12]


class DirectTest(unittest.TestCase):
    def setUp(self):
        self.t = Fixture()

    def run_review(self):
        with patch.object(direct, "stream", return_value=self.t.blocks):
            return direct.review(self.t, word(10), addr(1), addr(5), 12)

    def test_same_value_distinct_logs(self):
        r = self.run_review()
        d = r["directToken"]
        self.assertEqual([m["amount"] for m in r["movements"]], [60, 40])
        self.assertEqual((d["outsidePrincipalRaw"], d["paidBNBWei"], d["otherIndexedRaw"]),
                         ("20", "30", "20"))
        self.assertEqual(r["summary"]["confirmedGroups"], 1)
        self.assertIsNone(d["terminalShare"])

    def test_duplicate(self):
        self.t.blocks[-1]["logs"][1]["logIndex"] = 0
        with self.assertRaisesRegex(ValueError, "repeated"):
            self.run_review()

    def test_changed_amount(self):
        self.t.data[12][1]["logs"][0]["data"] = word(59)
        with self.assertRaisesRegex(ValueError, "log disagreement"):
            self.run_review()

    def test_missing_sibling(self):
        self.t.blocks[-1]["logs"].pop()
        with self.assertRaisesRegex(ValueError, "log disagreement"):
            self.run_review()

    def test_block_conflict(self):
        self.t.blocks[-1]["header"]["hash"] = word(998)
        with self.assertRaisesRegex(ValueError, "boundary"):
            self.run_review()

    def test_failed(self):
        self.t.data[12][1]["status"] = 0
        with self.assertRaisesRegex(ValueError, "receipt"):
            self.run_review()

    def test_no_payment(self):
        self.t.blocks[-1]["logs"] = []
        r = self.run_review()
        self.assertEqual(r["summary"]["endings"]["history incomplete"], 100)
        self.assertEqual(r["directToken"]["unallocatedRaw"], "100")

    def test_early_stop(self):
        self.t.blocks.pop()
        with self.assertRaisesRegex(ValueError, "incomplete"):
            self.run_review()

    def test_ambiguous_seed(self):
        rows = self.t.data[10][1]["logs"]
        rows.append(dict(rows[0], logIndex=2))
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            self.run_review()

    def test_disagreement(self):
        self.t.other = dict(self.t.data[10][1], status=0)
        with self.assertRaisesRegex(ValueError, "conflicting seed"):
            self.run_review()

    def test_no_network_missing_evidence(self):
        import cli
        with TemporaryDirectory() as root, patch("urllib.request.OpenerDirector.open",
                                                side_effect=AssertionError("network")):
            out = Path(root)/"out"
            args = ["cli.py", "--bnb-token", "--tx", word(10), "--recipient", addr(1),
                    "--asset", addr(5), "--chain", "56", "--through", "12", "--hops", "1",
                    "--replay", root, "--out", str(out)]
            with patch("sys.argv", args), self.assertRaises(SystemExit) as stopped:
                cli.main()
            self.assertEqual(stopped.exception.code, 2)
            self.assertEqual(json.loads((out/"held.json").read_bytes())["status"], "held")
            self.assertFalse((out/"report.json").exists())

    def test_transport_capture_and_replay(self):
        import cli
        import io

        def response(request, **kwargs):
            def answer(q):
                params, method = q["params"], q["method"]
                if method in ("eth_chainId", "eth_blockNumber", "eth_getBlockByNumber"):
                    result = self.t.rpc(method, *params)
                else:
                    assert method in ("eth_getTransactionByHash", "eth_getTransactionReceipt")
                    result = self.t.data[int(params[0], 16)][int(method.endswith("Receipt"))]
                return dict(id=q["id"], jsonrpc="2.0", result=result)
            if not request.data:
                body = '["binance-mainnet"]'
            else:
                q = json.loads(request.data)
                if isinstance(q, list):
                    body = json.dumps([answer(p) for p in q])
                elif "fromBlock" in q:
                    body = "\n".join(map(json.dumps, self.t.blocks))
                else:
                    body = json.dumps(answer(q))
            stream = io.BytesIO(body.encode())
            stream.code, stream.headers = 200, {}
            return stream

        with TemporaryDirectory() as d:
            tape = Path(d)/"records"
            for mode in ("live", "replay"):
                out = Path(d)/mode
                args = ["cli.py", "--bnb-token", "--tx", word(10), "--recipient", addr(1),
                        "--asset", addr(5), "--chain", "56", "--through", "12", "--hops", "1",
                        "--"+mode, str(tape), "--out", str(out)]
                with patch("sys.argv", args), patch("fetch.time.sleep"), \
                        patch("urllib.request.OpenerDirector.open", side_effect=response) as http, \
                        self.assertRaises(SystemExit) as result:
                    cli.main()
                self.assertEqual(result.exception.code, 2)
                self.assertEqual(http.call_count, 10 if mode == "live" else 0)
                self.assertTrue((out/"report.json").is_file())
            for name in ("report.json", "report.md"):
                self.assertEqual((Path(d)/"live"/name).read_bytes(), (out/name).read_bytes())
