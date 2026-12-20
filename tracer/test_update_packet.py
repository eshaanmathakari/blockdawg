"""Only synthetic ledger projections. No sockets or external calls."""
import gzip
import io
import json
import shutil
import unittest
from unittest.mock import patch, Mock

import acquire_history
from batch import state
import extend_history as ext
from fetch import encode
from handoff import sha
from live import routes, stream
import prepare_packet as pp
import test_prepare_packet
from test_reconcile import ident
from test_snapshot import save
import update_packet as up


def header(n):
    return dict(number=hex(n), hash=ident(n+10), parentHash=ident(n+9), timestamp=hex(1704067200+20*n))


class Update(unittest.TestCase):
    def setUp(self):
        f = test_prepare_packet.Plan()
        self.addCleanup(f.doCleanups)
        f.setUp()
        self.root = f.base
        src, pin = f.sample_packet()
        self.prior = f.base/"before"/"review"
        pp.run(src, self.prior.parent, pin, False)
        shutil.copytree(src, self.prior/"evidence")
        self.before = pp.packet.inventory(self.prior)
        self.plan = dict(version="historical-extension/1", capturePin=pin, chainId=137, cutoff=7,
                         resultPin=self.before["result.json"], endBy="2024-01-01T00:04:00Z",
                         sourcesBy="2024-02-01T00:02:00Z", maxAttempts=2)
        self.path = f.base/"plan.json"
        self.out = f.base/"after"
        self.requests = []
        self.parent = ident(15)
        self.logs = []
        opener = patch.object(acquire_history, "build_opener")
        self.addCleanup(opener.stop)
        self.mock = opener.start()
        self.mock.return_value.open.side_effect = self.response

    def response(self, request, **kwargs):
        batch = json.loads(request.data)
        self.requests.append(batch)
        rows = []
        for q in reversed(batch):
            if q["method"] == "eth_getBlockByNumber":
                n = int(q["params"][0], 0)
                item = header(n)
                if n == 6:
                    item.update(parentHash=self.parent)
            else:
                self.assertEqual(q["method"], "eth_getLogs")
                item = self.logs
            rows.append(dict(jsonrpc="2.0", id=q["id"], result=item))
        obj = io.BytesIO(encode(rows))
        obj.code, obj.headers = 200, {}
        return obj

    def acquire(self):
        pin = save(self.path, self.plan)
        return up.run(self.prior, self.path, pin, self.out, True)

    def replay(self, result):
        directory = self.out/"review"
        self.mock.reset_mock()
        r = up.run(self.prior, directory/"delta", result["capturePin"], self.root/"again", False)
        self.mock.assert_not_called()
        self.assertEqual(r["newAttempts"], 0)
        self.assertEqual((directory/"result.json").read_bytes(), (self.root/"again/review/result.json").read_bytes())
        self.assertEqual(self.before, pp.packet.inventory(self.prior))

    def test_suffix_only_and_stable_pair(self):
        r = self.acquire()
        self.assertEqual(r["status"], "reconciled", r)
        self.assertEqual(r["newAttempts"], 2)
        headers, logs = self.requests
        self.assertEqual([q["params"] for q in headers], [[hex(n), False] for n in (6, 7, 8)])
        bounds = logs[0]["params"][0]
        self.assertEqual((bounds["fromBlock"], bounds["toBlock"]), ("0x5", "0x7"))
        self.replay(r)
        self.assertTrue((self.out/"review/packet/update/trace/incident.json").is_file())
        self.assertEqual(up.load(self.out/"review/result.json")["comparison"]["change"], "0 additional payments")
        with self.assertRaises(ValueError):
            self.acquire()
        self.mock.assert_not_called()

    def test_anchor_conflict_holds_before_logs(self):
        self.parent = ident(3)
        r = self.acquire()
        self.assertEqual((r["status"], r["newAttempts"]), ("held", 1))
        self.replay(r)
        self.assertFalse((self.out/"review/packet").exists())

    def test_not_enough_attempts(self):
        self.plan.update(maxAttempts=1)
        result = self.acquire()
        self.assertEqual(result["reason"], "attempt-budget")
        self.assertEqual(self.requests, [])
        self.replay(result)

    def test_no_query_if_original_changed(self):
        (self.prior/"packet/REVIEW.md").write_text("changed")
        with self.assertRaises(ValueError):
            self.acquire()
        self.mock.assert_not_called()

    def test_no_query_if_input_changed(self):
        (self.prior/"evidence/history/00001.gz").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            self.acquire()
        self.mock.assert_not_called()

    def test_scope(self):
        for invalid in [dict(cutoff=4), dict(cutoff=True), dict(maxAttempts=5000),
                        dict(chainId=1), dict(sourcesBy="2024-01-01T00:00:00Z"),
                        dict(capturePin="a"*64), dict(resultPin="a"*64), dict(url="https://example.org")]:
            prior = self.plan
            self.plan = dict(prior, **invalid)
            with self.assertRaises(ValueError):
                self.acquire()
            self.plan = prior
        self.mock.assert_not_called()

    def test_tampered_delta(self):
        r = self.acquire()
        d = self.out/"review/delta"
        (d/"history/00002.gz").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            up.run(self.prior, d, r["capturePin"], self.root/"again", False)

    def test_repin_cannot_accept_conflict(self):
        self.acquire()
        d = self.out/"review/delta"
        path = d/"history/00001.gz"
        row = json.loads(gzip.decompress(path.read_bytes()))
        row["value"][1]["parentHash"] = ident(5)
        path.write_bytes(gzip.compress(encode(row)))
        meta = up.load(d/"capture.json")
        meta["records"][0] = sha(path.read_bytes())
        pin = save(d/"capture.json", meta)
        r = up.run(self.prior, d, pin, self.root/"again", False)
        self.assertEqual(r["status"], "held")


class Boundaries(unittest.TestCase):
    def test_link_conflicts(self):
        ext.link(header(3), header(4), 4)
        for change in [dict(number="0x6"), dict(timestamp="0x1"), dict(hash=ident(13)),
                       dict(parentHash=ident(99))]:
            with self.assertRaises(ValueError):
                ext.link(header(3), dict(header(4), **change), 4)

    def test_mismatched_index(self):
        row = dict(provider="SQD", payload=dict(fromBlock=4, toBlock=4),
                   value=[dict(header=dict(number=4, hash=ident(1), timestamp=1704067280))])
        with self.assertRaises(ValueError):
            ext.validate(row, {4: header(4)}, 4)

    def test_split_ranges(self):
        t = Mock(history_split=4)
        t.net.dataset = "test"
        t.ask.side_effect = ["test", [dict(header=dict(number=4))], "test", [dict(header=dict(number=5))], [], []]
        self.assertEqual(len(list(stream(t, ["a"], 1, 5))), 2)
        self.assertEqual(list(routes(t, "a", 1, 5, "txlist")), [])
        calls = [c.args for c in t.ask.call_args_list]
        self.assertEqual([(calls[i][2]["fromBlock"], calls[i][2]["toBlock"]) for i in (1, 3)], [(1, 4), (5, 5)])
        self.assertIn("startblock=5&endblock=5", calls[5][1])

    def test_opening_reused_closing_replaced(self):
        t = Mock(history_split=4, chain=1)
        t.ask.return_value = [1, 2, 3]
        t.rpc.side_effect = [False, 6]
        r = state(t, [("a", 1, 1, 5)])["a"]
        self.assertEqual(t.ask.call_args.args[-1][-1]["params"][-1], "0x4")
        self.assertEqual((r["nonceStart"], r["nonceEnd"]), (2, 6))

    def test_no_unobserved_hash_or_old_state(self):
        from types import SimpleNamespace
        t = SimpleNamespace(start=5, end=7, log_pages=set())
        q = dict(id=1, method="eth_getTransactionReceipt", params=[ident(20)])
        self.assertFalse(ext.permitted(t, "dRPC", "", [q], set()))
        self.assertTrue(ext.permitted(t, "dRPC", "", [q], {ident(20)}))
        for method, params in [("eth_getBalance", ["0x"+"a"*40, "0x4"]),
                               ("eth_getBlockByNumber", ["0x5", False]), ("eth_blockNumber", [])]:
            self.assertFalse(ext.permitted(t, "dRPC", "", [dict(q, method=method, params=params)], set()))

    def test_nonempty_revision_never_sums_versions(self):
        from pathlib import Path
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for phase in ("original", "early", "update"):
                n = 2 if phase == "update" else 1
                movements = [dict(block=i+1, fee=str(i), raw="4") for i in range(n)]
                accounting = dict(asset="ETH", credits=[1], movements=movements, payments=n,
                                  allocations=n, lastBlock=n, lastBlockTime=n, endings=n,
                                  totals=dict(principal="12", fees=str(n-1), unresolved=str(12-n+1)))
                (root/phase/"check").mkdir(parents=True)
                (root/phase/"trace").mkdir()
                save(root/phase/"check/snapshot.json", dict(accounting=accounting))
                save(root/phase/"trace/incident.json", dict(movements=movements))
            result = up.changes(root/"original", root)
            self.assertEqual(result["change"], "1 additional payment")
            self.assertEqual(result["delta"], dict(principal="0", fees="1", unresolved="-1"))
            movements[0]["fee"] = "1"
            save(root/"update/trace/incident.json", dict(movements=movements))
            with self.assertRaises(ValueError):
                up.changes(root/"original", root)
