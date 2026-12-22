"""Synthetic public-interface projections. No network or incident files."""
import io
import json
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import cli
import test_graph_checkpoint as synthetic
from fetch import encode
from test_graph_checkpoint import A, B, C, ident, answer
from resume_packet import fingerprint
from route_review import check_nonce, ReviewTape


class RoutescanFirst(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.fault = None
        self.hosts = []
        for ctx in (patch("socket.socket.connect", side_effect=AssertionError("network")),
                    patch("socket.getaddrinfo", side_effect=AssertionError("network")),
                    patch("fetch.time.sleep"), patch("fetch.http.build_opener")):
            mock = ctx.start()
            self.addCleanup(ctx.stop)
        self.send = mock.return_value.open
        self.send.side_effect = self.reply

    def reply(self, request, timeout):
        u = urlsplit(request.full_url)
        self.assertIn(u.hostname, ("api.routescan.io", "eth.drpc.org"))
        self.hosts.append(u.hostname)
        response = synthetic.ResumeGraph.reply(self, request, timeout)
        if u.hostname == "eth.drpc.org":
            return response
        params = parse_qs(u.query)
        self.assertEqual(params["offset"], ["10000"])
        self.assertEqual(params["page"], ["1"])
        if params["address"] != [A]:
            return response
        if self.fault == "denial":
            return answer(b"", 403)
        obj = json.loads(response.read())
        rows = obj["result"]
        if params["action"] == ["txlistinternal"] and self.fault == "no-seed":
            rows.clear()
        if params["action"] == ["txlistinternal"] and self.fault == "no-status":
            rows[0].pop("isError")
        if params["action"] == ["txlist"]:
            if self.fault == "bad-gas":
                rows[0]["gasUsed"] = 77
            if self.fault == "position":
                rows[0]["transactionIndex"] = 7
            if self.fault == "duplicate":
                rows.append(rows[0])
            if self.fault == "wrong-nonce":
                rows[0]["nonce"] = 42
            if self.fault == "missing":
                rows.clear()
            if self.fault == "failed":
                rows[0].update(isError="1", txreceipt_status="0")
        if params["action"] == ["tokentx"] and self.fault == "token":
            rows.append(dict(hash=ident(2), blockNumber=2, to=A, value="1", **{"from": B}))
        return answer(encode(obj))

    def invoke(self, name, *extra, mode=None, seed=1, recipient=A):
        mode = mode or ["--live", str(self.root/(name+"-tape"))]
        args = ["cli.py", "--routescan-first", "--tx", ident(seed), "--recipient", recipient, "--through", "6",
                "--out", str(self.root/name), *mode, *extra]
        with patch("sys.argv", args), self.assertRaises(SystemExit) as ctx, redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            cli.main()
        return ctx.exception.code

    def test_full_graph_and_replay(self):
        self.assertEqual(self.invoke("fresh"), 0)
        tape = self.root/"fresh-tape"
        raw = (self.root/"fresh/report.json").read_bytes()
        r = json.loads(raw)
        self.assertEqual(set(r["routeReview"]["pages"]), {A, B, C})
        self.assertEqual(r["routeReview"]["externalTransactions"], 4)
        self.assertEqual(r["summary"]["feeBasis"], "4")
        self.assertEqual(len(r["movements"]), 4)
        self.assertTrue(all(m["confidence"] == "Confirmed" for m in r["movements"]))
        self.assertIn("unresolved contract", r["summary"]["endings"])
        self.assertEqual(r["seed"]["sources"]["Routescan"], "index:0")
        self.assertEqual(r["seed"]["location"], "trace:0")
        count = self.send.call_count
        self.assertEqual(self.invoke("again", mode=["--replay", str(tape), "--pin", fingerprint(tape)]), 0)
        self.assertEqual(raw, (self.root/"again/report.json").read_bytes())
        self.assertEqual(count, self.send.call_count)
        self.assertEqual(self.invoke("bad", mode=["--replay", str(tape), "--pin", "0"*64]), 2)
        self.assertFalse((self.root/"bad").exists())

    def test_disagreements_abstain(self):
        for fault in ("bad-gas", "position", "wrong-nonce", "failed", "duplicate", "no-seed", "no-status", "missing", "token"):
            with self.subTest(fault=fault):
                self.fault = fault
                self.assertEqual(self.invoke(fault), 2)
                self.assertTrue((self.root/fault/"held.json").is_file())
                self.assertFalse((self.root/fault/"report.json").exists())

    def test_direct_credit(self):
        self.assertEqual(self.invoke("direct", seed=2, recipient=B), 0)
        r = json.loads((self.root/"direct/report.json").read_bytes())
        self.assertEqual(r["seed"]["location"], "outer")
        self.assertEqual(r["seed"]["confidence"], "Confirmed")
        self.assertEqual(len(r["movements"]), 1)

    def test_no_outgoing_does_not_imply_holding(self):
        with patch.dict(synthetic.PAY, {1: synthetic.PAY[1]}, clear=True):
            self.assertEqual(self.invoke("quiet"), 0)
        r = json.loads((self.root/"quiet/report.json").read_bytes())
        self.assertEqual(r["summary"]["endings"]["history incomplete"], "100")
        self.assertNotIn("holding", r["summary"]["endings"])

    def test_denial_stops_provider(self):
        self.fault = "denial"
        self.assertEqual(self.invoke("denied"), 2)
        self.assertEqual(self.hosts.count("api.routescan.io"), 1)

    def test_budget_pauses_without_a_false_holding(self):
        self.assertEqual(self.invoke("low", "--budget", "2"), 2)
        self.assertEqual(self.send.call_count, 2)
        self.assertFalse((self.root/"low/report.json").exists())

    def test_full_page_is_inconclusive(self):
        t = ReviewTape(self.root, False, 1)
        t.pages[A] = {}
        with patch.object(t, "ask", return_value=[{}]*10000):
            with self.assertRaisesRegex(ValueError, "full account page"):
                t.history(A, "txlist", 1, 6)
        self.assertFalse(t.pages[A]["txlist"]["shortPage"])

    def test_missing_state(self):
        with self.assertRaisesRegex(ValueError, "wallet state"):
            check_nonce([], dict(code=False, priorWei=1, nonceStart=None, nonceEnd=0))

    def test_pagination_dedup_and_max_pages_cap(self):
        def make_row(i):
            return {"hash": ident(i + 1), "blockNumber": str(1 + i // 100), "transactionIndex": str(i % 100),
                    "nonce": str(i), "from": A, "to": B, "value": "1"}

        page1 = [make_row(i) for i in range(10000)]
        # Boundary overlap: last row of page1 repeats as first row of page2.
        page2 = [make_row(9999), make_row(10000), make_row(10001)]
        t = ReviewTape(self.root, False, 5, paginate=True, max_pages=3)
        t.pages[A] = {}
        with patch.object(t, "ask", side_effect=[page1, page2]):
            rows = t.history(A, "txlist", 1, 200)
        self.assertEqual(len(rows), 10002)
        meta = t.pages[A]["txlist"]
        self.assertTrue(meta["shortPage"])
        self.assertEqual(meta["pagesFetched"], 2)
        self.assertEqual(meta["duplicatesDropped"], 1)

        # Exhausting max_pages must still hold cleanly with explicit reason.
        t_cap = ReviewTape(self.root, False, 5, paginate=True, max_pages=2)
        t_cap.pages[A] = {}
        full1 = [make_row(i) for i in range(10000)]
        full2 = [make_row(10000 + i) for i in range(10000)]
        with patch.object(t_cap, "ask", side_effect=[full1, full2]):
            with self.assertRaisesRegex(ValueError, "max account pages exhausted"):
                t_cap.history(A, "txlist", 1, 500)
        self.assertFalse(t_cap.pages[A]["txlist"]["shortPage"])
        self.assertEqual(t_cap.pages[A]["txlist"]["pagesFetched"], 2)

    def test_provisional_cutoff_bypasses_age_gate_and_tags_output(self):
        import time as _time
        recent_ts = int(_time.time())
        t = ReviewTape(self.root, False, 20, provisional=True)
        seed_tx = dict(hash=ident(1), blockNumber=hex(100), blockHash=ident(100),
                       transactionIndex="0x0", to=A, value="0x5", **{"from": B})
        seed_rec = dict(transactionHash=ident(1), blockNumber=hex(100), blockHash=ident(100),
                        transactionIndex="0x0", status="0x1", gasUsed="0x5208",
                        effectiveGasPrice="0x1", to=A, logs=[], **{"from": B})
        header = dict(number=hex(100), hash=ident(100), timestamp=hex(recent_ts))

        def fake_rpc(method, *args):
            if method == "eth_chainId":
                return "0x1"
            if method == "eth_blockNumber":
                return hex(102)  # Only 2 blocks ahead — well below 64-block depth gate.
            if method == "eth_getTransactionByHash":
                return seed_tx
            if method == "eth_getTransactionReceipt":
                return seed_rec
            raise AssertionError(method)

        with patch.object(t, "rpc", side_effect=fake_rpc), \
             patch.object(t, "blocks", side_effect=lambda nums: t.headers.update({100: header})):
            credit = t.seed(ident(1), A, 100)
            self.assertEqual(credit["raw"], 5)

        # Strict default must reject the same recent cutoff.
        t_strict = ReviewTape(self.root, False, 20, provisional=False)
        with patch.object(t_strict, "rpc", side_effect=fake_rpc):
            with self.assertRaisesRegex(ValueError, "wrong chain or cutoff"):
                t_strict.seed(ident(1), A, 100)

        # Provisional review() output tags finality="provisional".
        self.assertEqual(self.invoke("prov", "--provisional"), 0)
        report = json.loads((self.root/"prov/report.json").read_bytes())
        self.assertEqual(report["routeReview"]["finality"], "provisional")

