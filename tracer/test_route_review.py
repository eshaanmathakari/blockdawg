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
