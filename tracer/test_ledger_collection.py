"""Synthetic approved Ethereum observations. No network access."""
from contextlib import redirect_stdout, redirect_stderr
import io
import json
import sys
import unittest
from unittest.mock import patch

from fetch import encode
from handoff import sha
import ledger_collection as lc
import prepare_packet as pp
import test_graph_checkpoint as fixture
import test_ledger_review


class Collect(unittest.TestCase):
    def setUp(self):
        f = fixture.ResumeGraph()
        self.addCleanup(f.doCleanups)
        f.setUp()
        self.f = f
        self.root = f.base
        f.start()
        self.capture = self.root/"a/evidence"
        self.pin = sha((self.capture/"capture.json").read_bytes())
        self.requests = []
        self.f.send.side_effect = self.balance

    def balance(self, request, timeout):
        batch = json.loads(request.data)
        amounts = {fixture.A: 8, fixture.B: 4, fixture.C: 4}
        out = []
        for q in batch:
            self.assertEqual(q["method"], "eth_getBalance")
            self.assertEqual(q["params"][1], "0x6")
            self.requests.append(q["params"][0])
            out.append(dict(jsonrpc="2.0", id=q["id"], result=hex(amounts[q["params"][0]])))
        return fixture.answer(encode(out))

    def cli(self, name, *flags, offline=False, invalid=False):
        stream = io.StringIO()
        args = ["prepare_packet.py", "--replay" if offline else "--supplement", str(self.capture),
                "--pin", self.pin, "--out", str(self.root/name), *map(str, flags)]
        with patch.object(sys, "argv", args), redirect_stdout(stream), redirect_stderr(io.StringIO()):
            code = pp.main()
        if invalid:
            self.assertEqual(code, 1)
            return
        self.assertIn(code, (0, 2))
        result = json.loads(stream.getvalue())
        self.assertEqual(code == 0, result["status"] == "reconciled")
        return result

    def resume(self, out, prior, extra=(), **kw):
        return self.cli(out, "--ledger-from", self.root/prior/"ledger", "--ledger-pin",
                        lc.read(self.root/prior/"ledger/result.json")["ledgerPin"], *extra, **kw)

    def test_pause_resume_and_replay(self):
        one = self.cli("one", "--collect-ledger", 5, "--ledger-calls", 1)
        self.assertEqual(one["ledgerReason"], "paused")
        two = self.resume("two", "one", ("--collect-ledger", 5))
        self.assertEqual(two["newLedgerAttempts"], 2)
        self.assertEqual(two["resumedAttempts"], 1)
        self.assertEqual(self.requests, [fixture.A, fixture.B, fixture.C])
        self.assertEqual(two["counts"]["balances"]["matched"], 3)
        self.f.send.side_effect = AssertionError("offline")
        replay = self.resume("copy", "two", offline=True)
        self.assertEqual(replay["newLedgerAttempts"], 0)
        self.assertEqual(replay["ledgerPin"], two["ledgerPin"])
        for rel in ("ledger/ledger.json", "ledger/result.json", "review/result.json"):
            self.assertEqual((self.root/"two"/rel).read_bytes(), (self.root/"copy"/rel).read_bytes())

    def test_budget_is_pinned(self):
        one = self.cli("one", "--collect-ledger", 1)
        self.assertEqual(one["ledgerReason"], "attempt-budget")
        self.assertEqual(one["pendingBatches"], 2)
        self.resume("bad", "one", ("--collect-ledger", 2), invalid=True)
        self.assertEqual(self.requests, [fixture.A])

    def test_refusal_latches_across_continuation(self):
        self.f.send.side_effect = lambda *a, **k: fixture.answer(b"", 403)
        one = self.cli("one", "--collect-ledger", 5)
        self.assertEqual(one["ledgerReason"], "provider-refusal")
        self.assertEqual(one["status"], "held")
        self.f.send.side_effect = AssertionError("denied provider")
        self.assertEqual(self.resume("two", "one", ("--collect-ledger", 5))["newLedgerAttempts"], 0)

    def test_null_is_unavailable(self):
        self.f.send.side_effect = lambda *a, **k: fixture.answer(encode([dict(id=1,jsonrpc="2.0",result=None)]))
        one = self.cli("one", "--collect-ledger", 5)
        self.assertEqual(one["ledgerReason"], "rpc-missing-or-unsupported")
        self.assertEqual(one["counts"]["balances"]["missing"], 3)
        self.assertEqual(one["newLedgerAttempts"], 1)

    def test_observed_conflict_holds(self):
        self.f.send.side_effect = lambda *a, **k: fixture.answer(encode([dict(id=1,jsonrpc="2.0",result="0x1")]))
        one = self.cli("one", "--collect-ledger", 5)
        self.assertEqual(one["status"], "held")
        self.assertGreater(one["counts"]["balances"]["conflicting"], 0)

    def test_torn_record_and_foreign_plan(self):
        self.cli("one", "--collect-ledger", 5, "--ledger-calls", 1)
        prefix = self.root/"one/ledger"
        raw = (prefix/"plan.json").read_bytes()
        plan = json.loads(raw)
        plan["cutoff"] += 1
        (prefix/"plan.json").write_bytes(encode(plan))
        self.resume("foreign", "one", ("--collect-ledger", 5), invalid=True)
        (prefix/"plan.json").write_bytes(raw)
        next((prefix/"journal").glob("*.seal")).write_bytes(b"")
        self.resume("torn", "one", ("--collect-ledger", 5), invalid=True)
        self.assertEqual(self.requests, [fixture.A])

    def test_replay_cannot_acquire(self):
        self.cli("no", "--collect-ledger", 4, offline=True, invalid=True)
        self.cli("no", "--ledger-calls", 1, invalid=True)
        self.assertEqual(self.requests, [])

    def test_event_priority_and_exact_cache(self):
        ev = test_ledger_review.LedgerChecks()
        ev.setUp()
        h = ev.hist
        del h.answers["trace_transaction", (ev.h,)]
        del h.answers["eth_getBalance", (fixture.A, "0x2")]
        tasks, checked, cached = lc.schedule(h, {fixture.A:1}, {"credits":[], "movements":[]})
        self.assertEqual([q["method"] for t in tasks for q in t], ["trace_transaction","eth_getBalance"])
        self.assertEqual(cached, 3)
        self.assertEqual(checked, set())
        self.assertEqual(tasks[0][0]["params"], [ev.h])

    def test_full_prepare_with_supplement(self):
        def dispatch(request, timeout):
            q = json.loads(request.data) if request.data else None
            if isinstance(q, list) and q[0]["method"] == "eth_getBalance" and q[0]["params"][1] == "0x6":
                return self.balance(request, timeout)
            return self.f.reply(request, timeout)
        self.f.send.side_effect = dispatch
        stream = io.StringIO()
        args = ["prepare_packet.py", "--acquire", str(self.f.root), "--pin", self.f.pin,
                "--collect-ledger", "6", "--out", str(self.root/"online")]
        with patch.object(sys, "argv", args), redirect_stdout(stream), redirect_stderr(io.StringIO()):
            code = pp.main()
        self.assertIn(code, (0, 2))
        r = json.loads(stream.getvalue())
        self.assertEqual(r["newAttempts"], r["newBaseAttempts"]+3)
        self.assertEqual(r["counts"]["balances"]["matched"], 3)
        self.assertEqual(sorted(self.requests), sorted([fixture.A, fixture.B, fixture.C]))

    def test_closed_prefix_cannot_change(self):
        self.cli("one", "--collect-ledger", 4, "--ledger-calls", 1)
        path = next((self.root/"one/ledger/evidence/history").iterdir())
        path.write_bytes(path.read_bytes()+b"extra")
        self.resume("bad", "one", ("--collect-ledger", 4), invalid=True)
        self.assertEqual(self.requests, [fixture.A])

    def test_retry_is_charged_and_replayed_once(self):
        first = True
        def retry(request, timeout):
            nonlocal first
            if first:
                first = False
                return fixture.answer(b"", 529)
            return self.balance(request, timeout)
        self.f.send.side_effect = retry
        with patch("acquire_history.time.sleep"):
            r = self.cli("one", "--collect-ledger", 5)
        self.assertEqual(r["newLedgerAttempts"], 4)
        self.assertEqual(r["counts"]["balances"]["matched"], 3)
        self.resume("copy", "one", offline=True)
        self.assertEqual(len(self.requests), 3)
