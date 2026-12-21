"""Local token preparation controls. Only synthetic historical events and isolated transport."""
from contextlib import redirect_stderr, redirect_stdout
import gzip
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from fetch import encode, digest
from networks import hosts
import prepare_packet
import token_review as review
from test_bnb_token import addr, word
import test_prepare_token


class ContinuationPreparation(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.source = self.root/"trace"
        self.history = self.source/"history"
        self.history.mkdir(parents=True)
        self.result = self.source/"result"
        self.result.mkdir()
        self.asset = addr(9)
        self.requests = []
        self.refuse = False
        self.events = []
        self.data = {}
        self.blocks = []
        for n, a, b, amount in [(10, 1, 2, 100), (11, 2, 3, 100), (12, 3, 4, 60)]:
            tx = dict(hash=word(n), blockHash=word(100+n), blockNumber=n, transactionIndex=1,
                      value="0x0", **{"from": addr(a), "to": self.asset})
            log = dict(address=self.asset, topics=[review.TRANSFER, word(a), word(b)], data=word(amount),
                       logIndex=0, transactionIndex=1, transactionHash=word(n))
            header = dict(number=n, timestamp=n, hash=word(100+n))
            receipt = dict(tx, transactionHash=word(n), status=1, gasUsed=5, effectiveGasPrice=2, logs=[log])
            self.blocks.append(dict(header=header, transactions=[dict(tx, nonce=0, status=1)], logs=[log]))
            self.events.append(dict(tx=word(n), index=1, block=n, location="log:0", kind="log", raw=str(amount),
                                    amount=str(amount), basis=str(amount), asset=self.asset, ok=True,
                                    hop=n-10, confidence="Probable", **{"from": addr(a), "to": addr(b)}))
            for method, params, value in [("eth_getTransactionByHash", [word(n)], tx),
                                          ("eth_getTransactionReceipt", [word(n)], receipt),
                                          ("eth_getBlockByNumber", [hex(n), False], header)]:
                if n == 11 and method == "eth_getBlockByNumber" or n == 12 and method != "eth_getBlockByNumber":
                    self.data[method] = value
                else:
                    self.rpc(method, params, value)
        self.rpc("eth_chainId", [], 1)
        self.rpc("eth_blockNumber", [], 1000)
        for w in (addr(2), addr(3)):
            for block, nonce in ((9, 0), (12, 1)):
                self.rpc("eth_getTransactionCount", [w, hex(block)], nonce)
            for action in ("tokentx", "txlist"):
                values = [dict(hash=e["tx"], blockNumber=e["block"], transactionIndex=1, nonce=0,
                               contractAddress=self.asset, value=e["raw"], **{"from": e["from"], "to": e["to"]})
                          for e in self.events if w in (e["from"], e["to"])]
                self.record("Routescan", None, values,
                            f"?module=account&action={action}&address={w}&startblock=10&endblock=12&page=1&offset=10000&sort=asc")
        wallets = [addr(2), addr(3)]
        query = dict(type="evm", fromBlock=10, toBlock=12, transactions=[{"from": wallets}, {"to": wallets}],
                     logs=[{"topic0": [review.TRANSFER], k: [word(2), word(3)], "transaction": True}
                           for k in ("topic1", "topic2")])
        self.record("SQD", query, self.blocks, "/ethereum-mainnet/stream")
        self.report = dict(chainId=1, maxHops=2, aggregateFloor="1/1000", cutoff=12,
                           seed=self.events[0], movements=self.events[1:], version="first-pass-1",
                           notice=review.WARNING, nodes={addr(3): dict(label=None, checks=dict(code=False))})
        (self.result/"report.md").write_text("Synthetic")
        (self.result/"report.json").write_bytes(encode(self.report))
        self.pin = review.inputs(self.source)[0]

    def record(self, host, payload, value, suffix="", status=200):
        url = hosts(1)[host]+suffix
        row = dict(provider=host, status=status, url=url, payload=payload, value=value,
                   key=digest(encode([url, payload])))
        path = self.history/f"{len(list(self.history.iterdir()))+1:05d}.gz"
        path.write_bytes(gzip.compress(encode(row)))

    def rpc(self, method, params, value):
        self.record("dRPC", dict(jsonrpc="2.0", method=method, params=params, id=1), value)

    def respond(self, request, **opts):
        self.assertEqual(request.full_url, hosts(1)["dRPC"])
        batch = json.loads(request.data)
        self.requests.append(batch)
        rows = [dict(jsonrpc="2.0", id=q["id"], result=self.data.get(q["method"], "0x"))
                for q in reversed(batch)]
        res = io.BytesIO(encode(rows))
        res.code, res.headers = (403 if self.refuse else 200), {}
        return res

    def run_cli(self, out, *options, expected=2, source=None, pin=None, replay=False):
        args = ["prepare_packet.py", "--token-continuation", "--replay" if replay else "--supplement",
                str(source or self.source), "--pin", pin or self.pin, "--out", str(self.root/out), *options]
        with patch("sys.argv", args), patch("acquire_history.INTERVAL", {"dRPC": 0}), \
                patch("urllib.request.OpenerDirector.open", side_effect=AssertionError("offline") if replay else self.respond), \
                redirect_stdout(io.StringIO()) as buf, redirect_stderr(io.StringIO()):
            self.assertEqual(prepare_packet.main(), expected)
        if expected == 2:
            return json.loads(buf.getvalue())

    def test_resume_and_replay(self):
        first = self.run_cli("first", "--collect-ledger", "5", "--ledger-calls", "1")
        self.assertEqual((first["status"], first["stop"]), ("held", "checkpoint"))
        options = ("--ledger-from", str(self.root/"first/ledger"), "--ledger-pin", first["ledgerPin"])
        second = self.run_cli("second", "--collect-ledger", "5", *options)
        self.assertEqual((second["status"], second["resumedAttempts"], second["newAttempts"]), ("partial", 1, 2))
        self.assertEqual(len(self.requests), 3)
        s = json.loads((self.root/"second/review/summary.json").read_bytes())
        self.assertEqual((s["allocated"], s["branches"][0]["payments"][0]["tier"]), ("60", "Probable"))
        again = self.run_cli("again", replay=True, source=self.root/"second/evidence", pin=second["packetPin"])
        self.assertEqual((again["summaryPin"], again["newAttempts"]), (second["summaryPin"], 0))
        self.run_cli("wrong", "--collect-ledger", "4", *options, expected=1)
        self.assertEqual(len(self.requests), 3)

    def test_budget_and_corrupt_checkpoint(self):
        result = self.run_cli("limited", "--collect-ledger", "1")
        self.assertEqual((result["stop"], result["status"]), ("attempt-budget", "held"))
        folder = self.root/"limited/ledger"
        next((folder/"journal").glob("*.seal")).write_bytes(b"changed")
        self.run_cli("bad", "--ledger-from", str(folder), "--ledger-pin", result["ledgerPin"], expected=1, replay=True)

    def test_no_retry_after_refusal(self):
        self.refuse = True
        result = self.run_cli("refused", "--collect-ledger", "3")
        self.assertEqual((result["stop"], result["status"]), ("provider-refusal", "held"))
        again = self.run_cli("again", "--collect-ledger", "3", "--ledger-from", str(self.root/"refused/ledger"),
                             "--ledger-pin", result["ledgerPin"])
        self.assertEqual((again["stop"], len(self.requests)), ("provider-refusal", 1))

    def test_scope_conflict_no_network(self):
        self.report["cutoff"] = 11
        (self.result/"report.json").write_bytes(encode(self.report))
        self.run_cli("stale", "--collect-ledger", "5", expected=1)
        held = self.run_cli("bad", "--collect-ledger", "5", pin=review.inputs(self.source)[0])
        self.assertEqual((held["status"], held["stop"]), ("held", "missing-prerequisite"))
        self.assertFalse(self.requests)

    def test_wrong_amount_no_network(self):
        self.report["movements"][0]["amount"] = "99"
        (self.result/"report.json").write_bytes(encode(self.report))
        held = self.run_cli("bad", "--collect-ledger", "5", pin=review.inputs(self.source)[0])
        self.assertEqual((held["status"], held["stop"]), ("held", "conflict-or-unsupported"))
        self.assertFalse(self.requests)

    def test_empty_source_stays_unknown(self):
        self.history.rename(self.root/"original")
        self.history.mkdir()
        value = self.run_cli("gap", "--collect-ledger", "5", pin=review.inputs(self.source)[0])
        self.assertEqual((value["status"], value["stop"]), ("held", "missing-prerequisite"))
        self.assertNotIn("allocated", json.loads((self.root/"gap/review/summary.json").read_bytes()))
        self.assertFalse(self.requests)

    def test_conflicting_header_stops_resume(self):
        self.data["eth_getBlockByNumber"]["hash"] = word(999)
        first = self.run_cli("first", "--collect-ledger", "5", "--ledger-calls", "1")
        second = self.run_cli("second", "--collect-ledger", "5", "--ledger-from",
                              str(self.root/"first/ledger"), "--ledger-pin", first["ledgerPin"])
        self.assertEqual((second["stop"], second["status"]), ("prefix-conflict", "held"))
        self.assertEqual(len(self.requests), 1)

    def test_bnb_observation_only(self):
        fixture = test_prepare_token.PreparedTokenTest("test_onward_preparation")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.test_onward_preparation()
        folder = fixture.root/"first/evidence"
        meta = self.run_cli("bnb", "--bnb-token", replay=True, source=folder,
                            pin=digest((folder/"capture.json").read_bytes()))
        self.assertEqual((meta["status"], meta["newAttempts"]), ("held", 0))
        s = json.loads((self.root/"bnb/review/summary.json").read_bytes())
        self.assertEqual((s["observed"], s["allocated"]), ("70", "0"))
