"""Synthetic BNB route and replay controls. Never use a network transport here."""
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from fetch import encode, digest
import prepare_bnb as b
from test_bnb_direct import block, addr


def fake_reply(value, status=200):
    if isinstance(value, list) and isinstance(value[0], dict):
        result = io.BytesIO(b"\n".join(map(encode, value)))
    else:
        result = io.BytesIO(encode(value))
    result.code = status
    result.headers = {}
    return result


class Preparation(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.case = self.root/"source"
        self.case.mkdir()
        self.plan = dict(version="bnb-preparation/1", chainId=56, tx=f"0x{1:064x}", recipient=addr(2),
                         location="trace:0", amount="121000", first=1, through=6, maxAttempts=80)
        self.rows = [None, block(1, 1, 6, 0, 0), block(2, 2, 3, 100000, 1),
                     block(3, 3, 4, 79000, 0), block(4, 4, 5, 20000, 8), block(5, 7, 3, 8, 1),
                     block(6, 8, 9, 1, 0)]
        self.rows[1]["traces"] = [
            dict(transactionIndex=0, traceAddress=path, type="call", error=None,
                 action={"from": addr(src), "to": addr(dst), "type": "call", "value": val})
            for path, src, dst, val in [([], 1, 6, 0), ([0], 6, 2, 121000)]]
        self.calls = []
        for name in ("socket.getaddrinfo", "socket.socket.connect"):
            guard = patch(name, side_effect=AssertionError("unexpected network"))
            guard.start()
            self.addCleanup(guard.stop)

    def pin(self):
        data = encode(self.plan)
        (self.case/"plan.json").write_bytes(data)
        return digest(data)

    def answer(self, request, timeout):
        q = json.loads(request.data) if request.data else None
        self.calls.append((request.full_url, request.data))
        if not q:
            return fake_reply(["binance-mainnet"])
        if "fromBlock" in q:
            tail = dict(header=dict(self.rows[6]["header"], timestamp=1))
            if "logs" in q:
                return fake_reply([self.rows[1], self.rows[2], tail])
            if q["transactions"][0].get("traces"):
                return fake_reply([self.rows[1]])
            if "traces" in q:
                self.assertEqual(q["transactions"][0]["from"], [addr(3)])
                return fake_reply([self.rows[2], self.rows[3], self.rows[5], tail])
            self.assertEqual(q["transactions"][0]["from"], [addr(4)])
            return fake_reply([self.rows[4], tail])
        m, params = q["method"], q["params"]
        if m in ("eth_chainId", "eth_blockNumber"):
            value = "0x38" if m == "eth_chainId" else "0x100"
        else:
            row = self.rows[int(params[0], 16)]
            if m == "eth_getBlockByNumber":
                value = dict(row["header"], timestamp=1)
            else:
                self.assertIn(m, ("eth_getTransactionByHash", "eth_getTransactionReceipt"))
                tx = row["transactions"][0]
                value = dict(tx, blockHash=row["header"]["hash"], blockNumber=row["header"]["number"],
                             transactionHash=tx["hash"], logs=[], input="0x", chainId=56, type=2)
        return fake_reply(dict(id=1, jsonrpc="2.0", result=value))

    def collect(self, handler=None):
        with patch("urllib.request.OpenerDirector.open", side_effect=handler or self.answer), \
                patch("acquire_history.INTERVAL", dict(BSC=0, dRPC=0, SQD=0)):
            return b.run(self.case, self.root/"out", self.pin(), True)

    def replay(self, pin):
        with patch("acquire_history.build_opener", side_effect=AssertionError("offline")):
            return b.run(self.root/"out/evidence", self.root/"repeat", pin, False)

    def test_no_hop_inputs_and_byte_replay(self):
        r = self.collect()
        self.assertEqual((r["status"], r["walletContinuationWei"], r["unclassifiedWei"]),
                         ("partial", "79000", "79000"))
        self.assertIsNone(r["terminalShare"])
        self.assertEqual(len(self.calls), len(set(self.calls)))
        self.assertEqual(self.replay(r["capturePin"])["newAttempts"], 0)
        self.assertEqual(b.packet.inventory(self.root/"out/review"),
                         b.packet.inventory(self.root/"repeat/review"))

    def test_budget_retains_checkpoint(self):
        self.plan["maxAttempts"] = 1
        r = self.collect()
        self.assertEqual((r["status"], r["reason"]), ("held", "attempt-budget"))
        self.assertEqual(self.replay(r["capturePin"])["attempts"], 1)
        self.assertFalse((self.root/"out/review/packet").exists())

    def test_refusal_stops(self):
        r = self.collect(lambda *args, **kw: fake_reply({}, 403))
        self.assertEqual((r["attempts"], r["reason"]), (1, "provider-refusal"))
        self.assertEqual(self.replay(r["capturePin"])["status"], "held")

    def test_wrong_chain_or_preselected_destinations(self):
        for k, v in [("chainId", 1), ("through", 0), ("through", True), ("receiver", addr(3)),
                     ("url", "invalid"), ("amount", "-1"), ("location", "trace:00")]:
            old = self.plan
            self.plan = dict(old, **{k: v})
            with self.assertRaises(ValueError):
                self.collect()
            self.plan = old
        self.assertFalse(self.calls)

    def test_out_of_scope_credit(self):
        self.plan["amount"] = "1"
        r = self.collect()
        self.assertEqual(r["status"], "held")
        self.assertIsNone(r["packetPin"])

    def test_no_overwrite(self):
        self.collect()
        with self.assertRaises(ValueError):
            self.collect()

    def test_changed_row(self):
        r = self.collect()
        next((self.root/"out/evidence/history").glob("*.gz")).write_bytes(b"bad")
        with self.assertRaises(ValueError):
            self.replay(r["capturePin"])

    def test_disallow_state_and_other_networks(self):
        t = b.Reads(self.root/"tmp", dict(chainId=56, credits=[dict(block=1)], cutoff=6), 5)
        for provider, method, params in [("BSC", "eth_getBalance", [addr(2), "0x1"]),
                                         ("BSC", "eth_getBlockByNumber", ["0x7", False]),
                                         ("dRPC", "eth_chainId", []), ("PublicNode", "eth_chainId", [])]:
            self.assertFalse(t.permit(provider, "", dict(method=method, params=params)))

    def prefix(self):
        initial = self.collect()
        packet = self.root/"out/review/packet"
        self.plan["maxAttempts"] = 8
        with patch("urllib.request.OpenerDirector.open", side_effect=self.answer), \
                patch("acquire_history.INTERVAL", dict(BSC=0, dRPC=0, SQD=0)):
            r = b.run(self.case, self.root/"limited", self.pin(), True)
        self.assertEqual(r["reason"], "attempt-budget")
        return packet, initial["packetPin"], r["capturePin"]

    def test_pinned_prior_recovery_only(self):
        prior, key, capture = self.prefix()
        with patch("acquire_history.build_opener", side_effect=AssertionError("offline")):
            r = b.run(self.root/"limited/evidence", self.root/"recovered", capture, False,
                      cache=prior, cache_pin=key)
        self.assertEqual((r["newAttempts"], r["acquisitionStatus"], r["walletContinuationWei"]),
                         (0, "held", "79000"))
        self.assertGreater(r["reusedResponses"], 0)
        self.assertFalse((self.root/"limited/review/packet").exists())

    def test_cross_scope_cache(self):
        prior, _, capture = self.prefix()
        raw = json.loads((prior/"packet.json").read_bytes())
        raw["through"] += 1
        (prior/"packet.json").write_bytes(encode(raw))
        with self.assertRaisesRegex(ValueError, "scope"):
            b.run(self.root/"limited/evidence", self.root/"bad", capture, False,
                  cache=prior, cache_pin=digest(encode(raw)))

    def test_prior_receipt_conflict_rejected_even_with_new_pin(self):
        import gzip
        prior, _, capture = self.prefix()
        doc = json.loads((prior/"packet.json").read_bytes())
        for i, path in enumerate(sorted((prior/"history").iterdir())):
            row = json.loads(gzip.decompress(path.read_bytes()))
            if (row["payload"] or {}).get("method") == "eth_getTransactionReceipt":
                row["value"]["status"] = 0
                data = gzip.compress(encode(row))
                path.write_bytes(data)
                doc["history"][i] = digest(data)
                break
        (prior/"packet.json").write_bytes(encode(doc))
        with self.assertRaisesRegex(ValueError, "RPC conflict"):
            b.run(self.root/"limited/evidence", self.root/"bad", capture, False,
                  cache=prior, cache_pin=digest(encode(doc)))

    def test_index_cutoff_disagreement(self):
        def changed(request, timeout):
            result = self.answer(request, timeout)
            q = json.loads(request.data) if request.data else {}
            if q.get("method") == "eth_getBlockByNumber" and q["params"][0] == "0x6":
                d = json.loads(result.getvalue())
                d["result"]["hash"] = f"0x{999:064x}"
                return fake_reply(d)
            return result
        self.assertEqual(self.collect(changed)["reason"], "invalid-or-conflicting-source-history")

    def test_refusal_cannot_be_filled_from_cache(self):
        r = self.collect(lambda *args, **kw: fake_reply({}, 401))
        with self.assertRaisesRegex(ValueError, "unsupported recovery"):
            b.run(self.root/"out/evidence", self.root/"bad", r["capturePin"], False,
                  cache=self.case, cache_pin=r["planPin"])

    def linked_cache(self, change=None):
        import gzip

        def source(request, timeout):
            q = json.loads(request.data) if request.data else {}
            if "logs" in q:
                if q["fromBlock"] == 1:
                    return fake_reply([self.rows[1], self.rows[2]])
                return fake_reply([dict(header=dict(self.rows[6]["header"], timestamp=1))])
            return self.answer(request, timeout)

        self.collect(source)
        self.plan["maxAttempts"] = 9
        with patch("urllib.request.OpenerDirector.open", side_effect=source), \
                patch("acquire_history.INTERVAL", dict(BSC=0, dRPC=0, SQD=0)):
            limited = b.run(self.case, self.root/"limited", self.pin(), True)
        self.assertEqual(limited["sourceThrough"], 2)
        prior = self.root/"out/review/packet"
        doc = json.loads((prior/"packet.json").read_bytes())
        dest = self.root/"linked"
        (dest/"history").mkdir(parents=True)
        doc["history"] = []

        def add(raw):
            doc["history"].append(digest(raw))
            (dest/"history"/f"{len(doc['history']):05d}.gz").write_bytes(raw)

        for f in sorted((prior/"history").iterdir()):
            row = json.loads(gzip.decompress(f.read_bytes()))
            q = row["payload"] or {}
            if "logs" not in q or q["fromBlock"] != 3:
                add(f.read_bytes())
                continue
            for start, high in ((3, 4), (5, 6)):
                req = dict(q, fromBlock=start, toBlock=high,
                           parentBlockHash=self.rows[start-1]["header"]["hash"])
                result = [dict(header=dict(self.rows[high]["header"], timestamp=1))]
                if change and change(req, result):
                    continue
                data = dict(row, payload=req, value=result, key=digest(encode([row["url"], req])))
                add(gzip.compress(encode(data)))
        (dest/"packet.json").write_bytes(encode(doc))
        return b.run(self.root/"limited/evidence", self.root/"linked-result", limited["capturePin"], False,
                     cache=dest, cache_pin=digest(encode(doc)))

    def test_linked_replay(self):
        r = self.linked_cache()
        self.assertEqual((r["linkedSourcePages"], r["sourceThrough"], r["preparedSourceThrough"]),
                         (2, 2, 6))
        self.assertEqual((r["newAttempts"], r["acquisitionStatus"], r["status"]), (0, "held", "partial"))
        orig = self.root/"out/review/checked/review.json"
        expected = json.loads(orig.read_bytes())
        expected["records"] += 1  # One archived interval now uses two physical responses.
        self.assertEqual(expected, json.loads((self.root/"linked-result/review/checked/review.json").read_bytes()))

    def test_parent_conflict(self):
        with self.assertRaises(ValueError):
            self.linked_cache(lambda q, r: q.update(parentBlockHash=f"0x{999:064x}"))

    def test_filter_change(self):
        with self.assertRaises(ValueError):
            self.linked_cache(lambda q, r: q.update(logs=[]))

    def test_incomplete_interval(self):
        with self.assertRaises(ValueError):
            self.linked_cache(lambda q, r: q["fromBlock"] == 5)

    def test_truncated_page(self):
        with self.assertRaises(ValueError):
            self.linked_cache(lambda q, r: r[0]["header"].update(number=3))

    def test_overlap(self):
        with self.assertRaises(ValueError):
            self.linked_cache(lambda q, r: q.update(fromBlock=4) if q["fromBlock"] == 5 else None)
