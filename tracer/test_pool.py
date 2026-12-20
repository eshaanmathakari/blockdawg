"""Synthetic historical movement controls. No live reads."""
import json
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace

from pool import check, classify, keys, registry, review


def hexid(i, digits=40):
    return "0x" + format(i, f"0{digits}x")


A, ROUTER, POOL, OTHER = map(hexid, range(1, 5))
H, B = hexid(9, 64), hexid(10, 64)
URL = "https://example.org/registry"


class PoolTest(unittest.TestCase):
    def setUp(self):
        self.policy = dict(router=ROUTER, pools={POOL: "100"}, chainId=1, asset="ETH",
                           fromBlock=9, throughBlock=11, source=URL, retrieved="2024-01-01")
        self.row = dict(tx=H, block=10, index=3, kind="outer", location="outer", to=ROUTER,
                        asset="ETH", raw="100", amount="60", basis="41/2", ok=True,
                        confidence="Confirmed", **{"from": A})
        self.receipt = dict(transactionHash=H, blockHash=B, transactionIndex="0x3", blockNumber="0xa",
                            status="0x1", to=ROUTER, **{"from": A})
        self.header = dict(number="0xa", hash=B)
        self.trace = [self.call([], A, ROUTER), self.call([0], ROUTER, POOL)]

    def call(self, path, src, dest, value="0x64"):
        return dict(transactionHash=H, blockNumber=10, transactionPosition=3,
                    type="call", traceAddress=path, error=None,
                    action=dict(callType="call", to=dest, value=value, **{"from": src}))

    def read(self):
        return check(self.row, self.policy, self.receipt, self.header, self.trace)

    def index(self):
        return {("eth_chainId", ()): "0x1", ("eth_blockNumber", ()): "0x64",
                **dict(zip(keys(H, 10), (self.trace, self.receipt, self.header)))}

    def evaluate(self, movements=None, source=URL):
        report = dict(chainId=1, movements=movements or [self.row],
                      nodes={ROUTER: dict(label=dict(category="mixer", source=source))})
        tape = SimpleNamespace(chain=1, calls=5, cache={})
        for i, ((method, params), value) in enumerate(self.index().items()):
            tape.cache[i] = dict(status=200, value=value, provider="dRPC",
                                 payload=dict(method=method, params=list(params)))
        review(report, self.policy, tape)
        return report

    def test_exact_single_provider(self):
        e, = self.evaluate()["terminalEvents"]
        self.assertEqual((e["tx"], e["location"], e["terminal"], e["raw"], e["allocated"],
                          e["asset"], e["confidence"]), (H, "trace:0", POOL, "100", "60", "ETH", "Probable"))
        self.assertNotIn("destination", e)

    def test_arbitrary_child_and_lots(self):
        self.trace[1]["traceAddress"] = [1]
        self.trace.append(self.call([0], ROUTER, OTHER, "0x0"))
        e, = self.evaluate([self.row, dict(self.row, amount="25", basis="1/2")])["terminalEvents"]
        self.assertEqual((e["location"], e["allocated"], e["seedUnits"]), ("trace:1", "85", "21"))

    def test_excess_lots(self):
        self.assertFalse(self.evaluate([self.row, self.row])["terminalEvents"])

    def test_failed_receipt(self):
        self.receipt["status"] = "0x0"
        self.assertFalse(self.evaluate()["terminalEvents"])

    def test_root_and_child_failure(self):
        for i in range(2):
            self.trace[i]["error"] = "failed"
            self.assertFalse(self.evaluate()["terminalEvents"])
            self.trace[i]["error"] = None

    def test_mismatch(self):
        for obj, name, value in [(self.header, "hash", H), (self.receipt, "transactionIndex", 0),
                                 (self.receipt, "transactionHash", B), (self.trace[1], "transactionPosition", 4),
                                 (self.trace[1], "blockNumber", 8), (self.trace[1]["action"], "value", "0x1"),
                                 (self.trace[1]["action"], "from", OTHER), (self.trace[1]["action"], "to", OTHER),
                                 (self.trace[1]["action"], "callType", "delegatecall"),
                                 (self.row, "asset", OTHER), (self.row, "ok", False), (self.row, "block", 12)]:
            old, obj[name] = obj[name], value
            with self.assertRaises(ValueError):
                self.read()
            obj[name] = old

    def test_missing_paths(self):
        for path in [[0, 0], [1], [-1], [True], [], None]:
            self.trace[1]["traceAddress"] = path
            with self.assertRaises(ValueError):
                self.read()

    def test_duplicate_competing_and_failed_attempt(self):
        for extra in [self.trace[1], self.call([1], ROUTER, POOL), self.call([1], ROUTER, OTHER),
                      dict(self.call([1], ROUTER, POOL), error="reverted")]:
            self.trace.append(extra)
            self.assertFalse(self.evaluate()["terminalEvents"])
            self.trace.pop()

    def test_no_crossing(self):
        with self.assertRaises(ValueError):
            self.evaluate(source="")
        with self.assertRaises(ValueError):
            self.evaluate([self.row, dict(self.row, to=OTHER, **{"from": ROUTER})])

    def test_multiple_sources(self):
        sources = {"dRPC": self.index(), "PublicNode": deepcopy(self.index())}
        self.assertEqual(classify(self.row, self.policy, sources)["confidence"], "Confirmed")
        sources["PublicNode"][keys(H, 10)[1]]["blockHash"] = H
        sources["PublicNode"][keys(H, 10)[2]]["hash"] = H
        with self.assertRaises(ValueError):
            classify(self.row, self.policy, sources)

    def test_no_evidence_or_recent(self):
        with self.assertRaises(ValueError):
            classify(self.row, self.policy, {})
        index = self.index()
        index["eth_blockNumber", ()] = 74
        with self.assertRaises(ValueError):
            classify(self.row, self.policy, {"dRPC": index})

    def test_registry(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "service.json"
            p.write_text(json.dumps(self.policy))
            self.assertEqual(registry(p), self.policy)
            for changes in [dict(source="unknown"), dict(chainId=2), dict(router=POOL), dict(pools={})]:
                p.write_text(json.dumps(self.policy | changes))
                with self.assertRaises(ValueError):
                    registry(p)
