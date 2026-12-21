"""Synthetic reviewed credits only. Transport is isolated and replay is offline."""
from contextlib import redirect_stdout, redirect_stderr
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from fetch import encode, digest
import prepare_packet
from test_bnb_token import Fixture, word, addr


class PreparedTokenTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.source = self.root/"approval"
        self.source.mkdir()
        self.data = Fixture()
        self.plan = dict(version="bnb-token-review/1", incident="Example", chainId=56,
                         source="https://example.org/record", publishedDay="2020-01-01",
                         reviewedAt="2020-01-02T00:00:00Z", maxAttempts=25,
                         tx=word(10), block=10, blockHash=word(510), index=1, logIndex=0,
                         asset=addr(5), sender=addr(2), recipient=addr(1), raw="100",
                         through=12, throughHash=word(512))
        self.deny = self.missing = self.truncate = False
        self.calls = []

    def response(self, request, **options):
        def answer(q):
            method, params = q["method"], q["params"]
            if method in ("eth_chainId", "eth_blockNumber", "eth_getBlockByNumber"):
                value = self.data.rpc(method, *params)
            else:
                is_receipt = method == "eth_getTransactionReceipt"
                value = self.data.data[int(params[0], 16)][int(is_receipt)]
                if is_receipt and self.missing:
                    value = None
            return dict(id=q["id"], jsonrpc="2.0", result=value)

        self.assertNotIn("example.org", request.full_url)
        self.calls.append(request.full_url)
        if not request.data:
            raw = encode(["binance-mainnet"])
        else:
            q = json.loads(request.data)
            if isinstance(q, list):
                raw = encode([answer(p) for p in reversed(q)])
            elif "fromBlock" in q:
                self.assertEqual(q["toBlock"], 12)
                blocks = [b for b in self.data.blocks if b["header"]["number"] >= q["fromBlock"]]
                if self.truncate:
                    blocks = blocks[:2] if q["fromBlock"] == 10 else []
                raw = b"\n".join(map(encode, blocks))
            else:
                raw = encode(answer(q))
        result = io.BytesIO(raw)
        result.code, result.headers = (403 if self.deny else 200), {}
        return result

    def command(self, source, dest, pin, live, expected):
        args = ["prepare_packet.py", "--bnb-token", "--acquire" if live else "--replay",
                str(source), "--pin", pin, "--out", str(dest)]
        action = self.response if live else AssertionError("attempted online replay")
        with patch("sys.argv", args), patch("urllib.request.OpenerDirector.open", side_effect=action), \
                patch("acquire_history.INTERVAL", dict(BSC=0, SQD=0, dRPC=0)), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(prepare_packet.main(), expected)

    def check(self, reject=False, **values):
        raw = encode(dict(self.plan, **values))
        (self.source/"plan.json").write_bytes(raw)
        out = self.root/"first"
        self.command(self.source, out, digest(raw), True, 1 if reject else 2)
        if reject:
            self.assertFalse(out.exists())
            self.assertFalse(self.calls)
            return
        meta = json.loads((out/"review/summary.json").read_bytes())
        self.assertEqual(meta["attempts"], len(self.calls))
        self.assertIsNone(meta["terminalShare"])
        replay = self.root/"second"
        self.command(out/"evidence", replay, meta["capturePin"], False, 2)
        for name in ("report.md", "report.json", "summary.json"):
            first, second = out/"review"/name, replay/"review"/name
            if meta["status"] == "held" and name != "summary.json":
                self.assertFalse(first.exists() or second.exists())
            else:
                self.assertEqual(first.read_bytes(), second.read_bytes())
        return meta

    def test_live_then_offline(self):
        s = self.check()
        self.assertEqual(s["status"], "partial")
        self.assertEqual((s["payments"], s["allocatedRaw"]), (2, "100"))
        self.assertEqual(s["checkedDebitTransactions"], 1)
        self.assertEqual(s["indexedThrough"], 12)
        self.assertEqual(s["reviewedSeed"], self.plan)
        self.assertEqual(len(self.calls), 10)

    def test_wrong_log(self):
        self.assertEqual(self.check(logIndex=1)["reason"], "seed log mismatch")
        self.assertFalse(any("sqd" in url for url in self.calls))

    def test_wrong_position(self):
        self.assertEqual(self.check(index=0)["reason"], "seed position mismatch")

    def test_wrong_asset(self):
        self.assertEqual(self.check(asset=addr(8))["reason"], "selected asset or recipient missing")

    def test_wrong_credit(self):
        self.assertEqual(self.check(raw="99")["reason"], "seed transfer mismatch")

    def test_wrong_chain(self):
        self.check(True, chainId=1)

    def test_wrong_cutoff(self):
        self.assertEqual(self.check(throughHash=word(88))["reason"], "cutoff mismatch")

    def test_no_downstream_hints(self):
        self.check(True, destinations=[addr(3)])

    def test_source_is_not_a_route(self):
        self.check(True, source="https://example.org/page?next=123")

    def test_missing_receipt(self):
        self.missing = True
        s = self.check()
        self.assertEqual(s["reason"], "rpc-missing-or-unsupported")
        self.assertEqual(s["operation"], "BSC eth_getTransactionReceipt")

    def test_incomplete_history(self):
        self.truncate = True
        s = self.check()
        self.assertEqual((s["reason"], s["indexedThrough"]), ("empty page", 11))

    def test_denial(self):
        self.deny = True
        self.assertEqual(self.check()["reason"], "provider-refusal")
        self.assertEqual(len(self.calls), 1)

    def test_no_spare_budget(self):
        self.assertEqual(self.check(maxAttempts=2)["reason"], "attempt-budget")
        self.assertEqual(len(self.calls), 2)

    def test_changed_record_or_output(self):
        s = self.check()
        src = self.root/"first/evidence"
        self.command(src, self.root/"first", s["capturePin"], False, 1)
        next((src/"history").glob("*.gz")).write_bytes(b"changed")
        self.command(src, self.root/"changed", s["capturePin"], False, 1)
        self.assertFalse((self.root/"changed").exists())

    def test_changed_approval(self):
        (self.source/"plan.json").write_bytes(encode(self.plan))
        self.command(self.source, self.root/"out", "0"*64, True, 1)
        self.assertFalse(self.calls)

    def test_extension_needs_explicit_restrictions(self):
        self.check(True, version="bnb-token-review/2")

    def test_duplicate_stop(self):
        self.check(True, version="bnb-token-review/2", observeOnly=[addr(3)]*2)

    def test_stop_cannot_add_destination(self):
        result = self.check(version="bnb-token-review/2", observeOnly=[addr(7)])
        self.assertEqual(result["reason"], "recipient scope")

    def test_onward_preparation(self):
        from test_token_onward import History
        data = History()
        # Keep the seed and two independent direct ledger payments.
        self.data.data[10][0]["value"] = "0x0"
        self.data.blocks[0]["transactions"][0]["value"] = "0x0"
        for i, a, b in ((11, 1, 3), (12, 3, 4)):
            data.blocks = []
            data.add(i, a, b, 70)
            self.data.data[i] = data.data[i]
            self.data.blocks[i-10] = data.blocks[0]
        result = self.check(version="bnb-token-review/2", observeOnly=[])
        self.assertEqual((result["allocatedRaw"], result["continuation"]["allocatedRaw"]),
                         ("70", "70"))
        self.assertEqual(result["continuation"]["unextendedRaw"], "30")
