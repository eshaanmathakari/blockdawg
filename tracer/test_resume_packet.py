"""Only synthetic HTTP responses. Exercise the actual collector and packet checker."""
import gzip
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import demo
from fetch import encode, digest
import resume_packet as rp


class Checkpoint(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.source = self.base/"plan"
        self.pin = demo.plan(self.source)
        demo.history(self.base/"inputs")
        self.values, self.blocks = {}, {}
        for path in (self.base/"inputs").iterdir():
            r = rp.unpack(path.read_bytes())
            q, v = r["payload"], r["value"]
            if r["provider"] == "SQD":
                self.blocks[q["fromBlock"]] = v[0]
            elif isinstance(q, list):
                self.values[encode(q[0]["params"])] = v[0]
            else:
                self.values[q["method"], encode(q["params"])] = v
        for name in ("socket.socket.connect", "socket.getaddrinfo"):
            guard = patch(name, side_effect=AssertionError("unexpected network"))
            guard.start()
            self.addCleanup(guard.stop)
        for ctx in (patch.dict(rp.INTERVAL, {"SQD": 0, "dRPC": 0}),
                    patch("acquire_history.build_opener")):
            mock = ctx.start()
            self.addCleanup(ctx.stop)
        self.http = mock.return_value.open
        self.http.side_effect = self.reply

    def reply(self, req, timeout):
        def rpc(row):
            k, args = row["method"], encode(row["params"])
            value = self.values[args] if k == "eth_getLogs" else self.values[k, args]
            return dict(jsonrpc="2.0", id=row["id"], result=value)
        if req.data is None:
            data = ["polygon-mainnet"]
        else:
            q = json.loads(req.data)
            if isinstance(q, list):
                data = [rpc(r) for r in q]
            elif "type" in q:
                data = self.blocks[q["fromBlock"]]
            else:
                data = rpc(q)
        out = io.BytesIO(encode(data))
        out.headers = {}
        out.code = 200
        return out

    def start(self, calls=2):
        return rp.run(self.source, self.base/"a", self.pin, calls)

    def again(self, state, calls=0, name="b"):
        return rp.run(self.base/"a", self.base/name, state["checkpointPin"], calls, resume=True)

    def test_next_request_and_real_checker(self):
        a = self.start()
        self.assertEqual((a["fresh"], a["status"]), (2, "paused"))
        b = self.again(a, 40)
        self.assertEqual(b["status"], "reconciled")
        self.assertEqual(self.http.call_count, b["fresh"]+2)
        self.assertEqual(b["cursor"]["senderPagesThrough"], 3)
        c = rp.run(self.base/"b", self.base/"c", b["checkpointPin"], 20, resume=True)
        self.assertEqual((c["checkpointPin"], c["fresh"]), (b["checkpointPin"], 0))
        (self.base/"b/checked/review/result.json").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            rp.run(self.base/"b", self.base/"d", b["checkpointPin"], 1, resume=True)

    def test_paused_idempotence_and_no_overwrite(self):
        a = self.start()
        self.assertEqual(self.again(a)["checkpointPin"], a["checkpointPin"])
        with self.assertRaises(ValueError):
            self.again(a, 1)
        self.assertEqual(self.http.call_count, 2)

    def test_plan_or_checkpoint_change(self):
        a = self.start()
        with self.assertRaises(ValueError):
            self.again(dict(a, checkpointPin="0"*64), 1)
        (self.base/"a/evidence/source/links.json").write_bytes(b"{}")
        with self.assertRaises(ValueError):
            self.again(a, 1)
        self.assertEqual(self.http.call_count, 2)

    def test_corrupt_capture_and_unsealed_tail(self):
        a = self.start()
        history = self.base/"a/evidence/history"
        last = sorted(history.iterdir())[-1]
        last.write_bytes(last.read_bytes()[:-5])
        with self.assertRaises((ValueError, EOFError, OSError)):
            self.again(a, 1)
        self.assertEqual(self.http.call_count, 2)

    def test_uncommitted_request(self):
        a = self.start()
        (self.base/"a/journal/extra.intent").write_bytes(b"x")
        with self.assertRaises(ValueError):
            self.again(a, 1)
        self.assertEqual(self.http.call_count, 2)

    def test_duplicate_and_changed_filter(self):
        self.start(40)
        history = self.base/"a/evidence/history"
        files = sorted(history.iterdir())
        logs = next(f for f in files if b'eth_getLogs' in gzip.decompress(f.read_bytes()))
        row = rp.unpack(logs.read_bytes())
        row["payload"][0]["params"][0]["address"] = demo.A
        row["key"] = digest(encode([row["url"], row["payload"]]))
        before = self.http.call_count
        for index, data in enumerate([files[0].read_bytes(), demo.compressed(row)]):
            logs.write_bytes(data)
            with self.assertRaises(ValueError):
                rp.run(self.source, self.base/str(index), self.pin,
                       prior=history, history_pin=rp.fingerprint(history))
        self.assertEqual(self.http.call_count, before)

    def test_conflicting_duplicate_event(self):
        logs = next(v for k, v in self.values.items() if type(k) is bytes)
        logs.append(dict(logs[0], data=demo.word(1)))
        a = self.start(40)
        self.assertEqual(a["status"], "held")
        self.assertIsNone(a["cursor"]["senderPagesThrough"])

    def test_refusal_latched(self):
        for status in (401, 403):
            value = io.BytesIO()
            value.code = status
            value.headers = {}
            self.http.side_effect = [value]
            root = self.base/str(status)
            a = rp.run(self.source, root, self.pin, 3)
            self.assertEqual((a["reason"], a["fresh"]), ("provider-refusal", 1))
            with self.assertRaises(ValueError):
                rp.run(root, self.base/"retry", a["checkpointPin"], 1, resume=True)
        self.assertEqual(self.http.call_count, 2)

    def test_recover_only_sealed_attempts(self):
        import shutil
        self.start()
        interrupted = self.base/"interrupted"
        interrupted.mkdir()
        for name in ("journal", "evidence"):
            shutil.copytree(self.base/"a"/name, interrupted/name)
        pin = rp.fingerprint(interrupted/"evidence/history")
        a = rp.recover(interrupted, self.base/"checkpoint", self.pin, pin)
        self.assertEqual((a["reused"], a["fresh"], a["status"]), (2, 0, "paused"))
        (interrupted/"journal/00003.intent").write_bytes(b"unknown response")
        with self.assertRaises(ValueError):
            rp.recover(interrupted, self.base/"retry", self.pin, pin)
        self.assertEqual(self.http.call_count, 2)

    def test_cursor_disagreement_and_wrong_history_pin(self):
        self.start()
        state = rp.parse((self.base/"a/state.json").read_bytes())
        state["cursor"]["senderPagesThrough"] = 2
        (self.base/"a/state.json").write_bytes(encode(state))
        with self.assertRaisesRegex(ValueError, "cursor disagreement"):
            self.again(dict(checkpointPin=digest(encode(state))), 1)
        with self.assertRaisesRegex(ValueError, "history pin"):
            rp.run(self.source, self.base/"bad", self.pin,
                   prior=self.base/"a/evidence/history", history_pin="0"*64)
        self.assertEqual(self.http.call_count, 2)

    def test_no_calls_and_unfinished_retry(self):
        a = self.start(0)
        self.assertEqual(self.again(a, 1)["fresh"], 1)
        response = io.BytesIO()
        response.code = 529
        response.headers = {}
        self.http.side_effect = [response]
        with patch("acquire_history.time.sleep"):
            c = self.again(a, 1, "c")
        self.assertEqual(c["status"], "held")
        with self.assertRaises(ValueError):
            rp.run(self.base/"c", self.base/"retry", c["checkpointPin"], 1, resume=True)
        self.assertEqual(self.http.call_count, 2)

    def test_no_payment_report_is_held_but_replayable(self):
        for key in self.values:
            if type(key) is bytes:
                self.values[key] = []
        a = self.start(40)
        self.assertEqual((a["status"], a["reason"]), ("held", "packet-hold"))
        b = self.again(a)
        self.assertEqual((b["checkpointPin"], b["fresh"]), (a["checkpointPin"], 0))
        with self.assertRaises(ValueError):
            self.again(a, 1, name="live")

    def test_stop_during_response_commits_before_pause(self):
        def request(*args, **kwargs):
            nonlocal stop
            stop = True
            return self.reply(*args, **kwargs)
        stop = False
        self.http.side_effect = request
        a = rp.run(self.source, self.base/"a", self.pin, 30, stopping=lambda: stop)
        self.assertEqual((a["status"], a["fresh"]), ("paused", 1))
        self.http.side_effect = self.reply
        b = self.again(a, 2)
        self.assertEqual((b["status"], b["reused"], b["fresh"]), ("paused", 1, 2))
        self.assertEqual(self.http.call_count, 3)

    def test_offline_import_is_repeatable(self):
        self.start(40)
        path = self.base/"a/evidence/history"
        pin = rp.fingerprint(path)
        before = self.http.call_count
        checks = [rp.run(self.source, self.base/name, self.pin, prior=path, history_pin=pin)
                  for name in ("one", "two")]
        self.assertEqual(before, self.http.call_count)
        self.assertEqual(checks[0]["checkpointPin"], checks[1]["checkpointPin"])
        self.assertEqual(checks[0]["status"], "reconciled")
