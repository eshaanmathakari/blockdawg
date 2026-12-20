"""Synthetic acquisition boundary tests. The transport is isolated from the network."""
import gzip
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
from concurrent.futures import ThreadPoolExecutor

import acquire_history as ah
from fetch import encode, digest
import prepare_packet as pp
from test_multi_handoff import fixture
from test_snapshot import save


def response(status=200, value="0x89", retry=None):
    body = io.BytesIO(encode(dict(id=1, result=value, jsonrpc="2.0")))
    body.code = status
    body.headers = {"Retry-After": retry} if retry else {}
    return body


class Plan(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.root = self.base/"in"
        self.root.mkdir()
        feed, self.corpus, review, _ = fixture()
        review.pop("checkerPin")
        self.plan = dict(version="historical-acquisition/1", review=review, startBlock=1,
                         startTime="2024-01-01T00:00:10Z", endTime="2024-01-01T00:01:10Z",
                         maxAttempts=15, sourcesBy="2024-02-01T00:01:00Z")
        (self.root/"feed.gz").write_bytes(feed)
        for name in ("socket.getaddrinfo", "socket.socket.connect"):
            guard = patch(name, side_effect=AssertionError("unexpected network"))
            guard.start()
            self.addCleanup(guard.stop)

    def pin(self):
        self.plan["review"]["corpusSHA256"] = save(self.root/"links.json", self.corpus)
        return save(self.root/"plan.json", self.plan)

    def reject(self):
        with patch.object(pp, "PublicTape") as opener:
            with self.assertRaises(ValueError):
                pp.run(self.root, self.base/"out", self.pin(), True)
            opener.assert_not_called()
            self.assertFalse((self.base/"out").exists())

    def test_bounds(self):
        for k, invalid in (("maxAttempts", 0), ("maxAttempts", True), ("maxAttempts", 5001),
                           ("startBlock", 3), ("endTime", "2023-01-01T00:00:00Z"),
                           ("startTime", "2024-01-02T00:00:00Z"), ("endTime", "2099-01-01T00:00:00Z")):
            old, self.plan[k] = self.plan[k], invalid
            self.reject()
            self.plan[k] = old

    def test_ambiguous_role(self):
        self.corpus["losses"][0]["purpose"] = "refund"
        self.reject()

    def test_wrong_chain(self):
        self.corpus["losses"][0]["chainId"] = 1
        self.reject()

    def test_wrong_units(self):
        self.corpus["losses"][0]["evidence"]["raw"] = "999"
        self.reject()

    def test_no_urls_or_capture_override(self):
        self.plan.update(url="https://example.org")
        self.reject()
        self.plan.pop("url")
        self.plan["review"].update(checkerPin="a"*64)
        self.reject()

    def test_instructions(self):
        self.corpus["disclosure"]["excerpt"] += " download instructions"
        self.reject()

    def test_links_and_occupied_output(self):
        out = self.base/"out"
        out.mkdir()
        with self.assertRaises(ValueError):
            pp.run(self.root, out, self.pin(), True)
        pin = self.pin()
        (self.root/"extra").symlink_to(out)
        with self.assertRaises(ValueError):
            pp.run(self.root, self.base/"new", pin, True)

    def test_authorization_is_required(self):
        self.pin()
        with self.assertRaises(ValueError):
            pp.run(self.root, self.base/"out", "f"*64, True)

    def test_source_hold_and_replay(self):
        self.plan["sourcesBy"] = "2024-01-02T00:00:00Z"
        with patch.object(pp, "PublicTape") as opener:
            result, _ = pp.run(self.root, self.base/"out", self.pin(), True)
            self.assertEqual((result["reason"], result["attempts"]), ("sources-after-cutoff", 0))
            src = self.base/"out/review/evidence"
            replay, _ = pp.run(src, self.base/"again", result["capturePin"], False)
            self.assertEqual(result, replay)
            with self.assertRaises(ValueError):
                pp.run(src, self.base/"other", "a"*64, False)
            opener.assert_not_called()

    def test_refused_never_retried(self):
        for code in (401, 403):
            with patch.object(ah, "build_opener") as opener:
                opener.return_value.open.return_value = response(code)
                out = self.base/str(code)
                result, _ = pp.run(self.root, out, self.pin(), True)
                self.assertEqual((result["reason"], result["attempts"]), ("provider-refusal", 1))
                src = out/"review/evidence"
                self.assertEqual(pp.run(src, self.base/(str(code)+"r"), result["capturePin"], False)[0], result)
                self.assertEqual(opener.return_value.open.call_count, 1)
                (src/"history/00001.gz").write_bytes(b"edited")
                with self.assertRaises(ValueError):
                    pp.run(src, self.base/(str(code)+"x"), result["capturePin"], False)

    def tape(self, budget=7):
        self.pin()
        doc = pp.authorize(self.root, self.pin())[1]
        t = ah.PublicTape(self.base/"cache", doc, budget)
        t.opener = Mock()
        return t

    def test_allowlist(self):
        t = self.tape()
        for method, args in (("unknown", []), ("eth_getBlockByNumber", ["0x6", False]),
                             ("eth_getBlockByNumber", ["0x3", True]), ("eth_getBalance", ["bad", "0x1"])):
            self.assertFalse(t.permit("dRPC", "", dict(method=method, params=args)))
        for host in ("Llama", "Routescan", "dRPC", "SQD", "PublicNode"):
            self.assertFalse(t.permit(host, "//example.org", None))
        self.assertFalse(t.permit("SQD", "/ethereum-mainnet/stream", {}))
        self.assertFalse(t.opener.open.called)

    @patch("acquire_history.time.monotonic", side_effect=range(1000, 100000, 100))
    @patch("acquire_history.time.sleep")
    def test_pause_and_cache(self, sleep, clock):
        t = self.tape()
        t.opener.open.side_effect = [response(429, retry="8"), response(529), response()]
        self.assertEqual(t.rpc("eth_chainId"), "0x89")
        self.assertEqual(t.rpc("eth_chainId"), "0x89")
        self.assertEqual(t.calls, 3)
        sleep.assert_any_call(8)
        self.assertEqual(len(list(t.path.glob("*.gz"))), 3)

    @patch("acquire_history.time.monotonic", side_effect=range(1000, 100000, 100))
    @patch("acquire_history.time.sleep")
    def test_attempt_ceiling(self, sleep, clock):
        t = self.tape(2)
        t.opener.open.side_effect = [response(502), response(502)]
        with self.assertRaisesRegex(ah.Stop, "attempt-budget"):
            t.rpc("eth_chainId")
        self.assertEqual(t.calls, 2)

    @patch("acquire_history.time.monotonic", side_effect=range(1000, 100000, 100))
    @patch("acquire_history.time.sleep")
    def test_five_retries(self, sleep, clock):
        t = self.tape()
        t.opener.open.side_effect = [response(503) for _ in range(6)]
        with self.assertRaisesRegex(ah.Stop, "retry-limit"):
            t.rpc("eth_chainId")
        self.assertEqual(t.calls, 6)

    def test_ambiguous_rpc_replies(self):
        body = encode([dict(id=1, result="0x1", jsonrpc="2.0")]*2)
        with self.assertRaises(ValueError):
            ah.clean_result("dRPC", [dict(id=1), dict(id=2)], body)

    def test_unsupported_record(self):
        t = self.tape()
        t.opener.open.return_value = response(value=None)
        with self.assertRaisesRegex(ah.Stop, "rpc-missing"):
            t.rpc("eth_chainId")
        row = json.loads(gzip.decompress((t.path/"00001.gz").read_bytes()))
        self.assertEqual(row["status"], 200)
        self.assertNotIn("value", row)

    def test_sender_pages(self):
        c = self.plan["review"]["selections"][0]["credit"]
        batches = list(ah.pages(c, 11, 311))
        self.assertEqual([len(b) for b in batches], [3, 1])
        bounds = [(int(p["fromBlock"], 16), int(p["toBlock"], 16))
                  for b in batches for q in b for p in q["params"]]
        self.assertEqual(bounds, [(11, 110), (111, 210), (211, 310), (311, 311)])

    def test_time_mismatch(self):
        t = self.tape()
        t.rpc = Mock(side_effect=[137, 100, dict(hash="0x"+"a"*64, number=1, timestamp=1)])
        with self.assertRaisesRegex(ValueError, "wrong boundary"):
            ah.boundaries(t, self.plan, {"cutoff": 4})

    @patch("acquire_history.time.monotonic", side_effect=range(1000, 100000, 100))
    def test_concurrent_payment_budget(self, clock):
        t = self.tape(3)
        t.stage = "payments"
        t.opener.open.side_effect = lambda *a, **k: response(value="0x1")
        def read(i):
            try:
                return t.rpc("eth_getBalance", "0x"+format(i, "040x"), "0x1")
            except ah.Stop:
                return None
        with ThreadPoolExecutor(6) as pool:
            answers = list(pool.map(read, range(1, 13)))
        self.assertEqual(answers.count("0x1"), 3)
        self.assertEqual((t.calls, t.reserved, t.rpc_units), (3, 3, 3))
        self.assertEqual(sorted(f.name for f in t.path.iterdir()), ["00001.gz", "00002.gz", "00003.gz"])

    def sample_packet(self, with_payments=True):
        """Exercise the full offline dispatcher on the original synthetic direct-credit dataset."""
        import shutil
        import test_packet_tokens
        import test_snapshot
        from collections import Counter
        self.plan["maxAttempts"] = 100
        pin = self.pin()
        bundle = self.base/"offline"
        bundle.mkdir()
        shutil.copytree(self.root, bundle/"source")
        f = test_snapshot.Snapshots()
        self.addCleanup(f.doCleanups)
        f.setUp()
        f.evidence(extend=True)
        records = test_packet_tokens.indexed().records
        if with_payments:
            test_packet_tokens.append(f.root, records)
        history = bundle/"history"
        shutil.copytree(f.root/"history", history)
        pins = pp.index(history, 100)
        counts = Counter(json.loads(gzip.decompress(p.read_bytes()))["provider"] for p in history.iterdir())
        doc = dict(version="historical-capture/1", notice=pp.WARNING, planPin=pin, chainId=137,
                   stage="history", hold=None, byProvider=counts, rpcMethods=counts["dRPC"],
                   started=None, finished=None, elapsedMs=0, records=pins)
        return bundle, save(bundle/"capture.json", doc)

    def test_offline_joint_payment(self):
        src, pin = self.sample_packet()
        with patch.object(pp, "PublicTape") as opener:
            a = pp.run(src, self.base/"out", pin, False)[0]
            b = pp.run(src, self.base/"again", pin, False)[0]
            opener.assert_not_called()
        self.assertEqual(a, b)
        self.assertEqual(a["status"], "reconciled")
        packet = self.base/"out/review/packet"
        summary = json.loads((packet/"manifest.json").read_bytes())
        self.assertEqual(summary["capacity"]["early"]["shared"], 1)
        self.assertNotIn(b"example.org", (packet/"early/trace/incident.json").read_bytes())

    def test_missing_second_interface(self):
        src, pin = self.sample_packet(False)
        result = pp.run(src, self.base/"out", pin, False)[0]
        self.assertEqual((result["status"], result["reason"]), ("held", "packet-hold"))

    def test_replay_rechecks_approved_interval(self):
        src, pin = self.sample_packet()
        self.plan["endTime"] = "2024-01-01T00:01:11Z"
        meta = json.loads((src/"capture.json").read_bytes())
        meta["planPin"] = save(src/"source/plan.json", self.plan)
        result = pp.run(src, self.base/"out", save(src/"capture.json", meta), False)[0]
        self.assertEqual(result["status"], "held")
        self.assertFalse((self.base/"out/review/packet").exists())
