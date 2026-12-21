"""Synthetic split, merge and interrupted Ethereum histories. No external requests."""
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit, parse_qs

import demo
import resume_packet as cp
from fetch import encode, digest
from graph_checkpoint import Graph, GraphError
from test_check_graph import A, B, C, D, S, L, ident

PAY = {1: (L, S, 0, 0), 2: (A, B, 40, 0), 3: (A, C, 50, 1),
       4: (B, D, 35, 0), 5: (C, D, 45, 0)}


def plan(path):
    demo.plan(path)
    meta = json.loads((path/"plan.json").read_bytes())
    review = meta["review"]
    feed = cp.unpack((path/"feed.gz").read_bytes())
    feed["value"]["rows"][0]["chain"] = ["Ethereum"]
    raw = demo.compressed(feed)
    (path/"feed.gz").write_bytes(raw)
    corpus = json.loads((path/"links.json").read_bytes())
    corpus["losses"] = corpus["losses"][:1]
    corpus["losses"][0].update(chainId=1, evidence=dict(transaction=ident(1), recipient=A,
                                                       asset="ETH", raw="100"))
    review.update(chainId=1, cutoff=6, feedSHA256=digest(raw), selections=review["selections"][:1],
                  corpusSHA256=demo.store(path/"links.json", corpus))
    review["selections"][0]["credit"].update(sender=S, recipient=A, kind="trace", location="trace:0",
                                             raw="100", asset="ETH")
    meta.update(endTime="2024-01-01T00:01:00Z", maxAttempts=100)
    return demo.store(path/"plan.json", meta)


def tx(n):
    src, dest, value, nonce = PAY[n]
    return {"from": src, "to": dest, "hash": ident(n), "value": hex(value), "nonce": nonce,
            "transactionIndex": 0, "blockNumber": n, "blockHash": demo.header(n)["hash"],
            "gasUsed": 1, "effectiveGasPrice": 1, "status": 1}


def trace(inner):
    return dict(transactionIndex=0, transactionHash=ident(1), transactionPosition=0, blockNumber=1,
                blockHash=demo.header(1)["hash"], traceAddress=[0] if inner else [], type="call", error=None,
                action={"from": S if inner else L, "to": A if inner else S,
                        "value": hex(100 if inner else 0), "callType": "call", "type": "call"})


def answer(data, status=200):
    response = io.BytesIO(data)
    response.headers = {}
    response.code = status
    return response


def rpc(q):
    m, args = q["method"], q["params"]
    if m == "eth_getBlockByNumber":
        result = demo.header(int(args[0], 16))
    elif m in ("eth_getTransactionByHash", "eth_getTransactionReceipt"):
        n = int(args[0], 16)
        result = tx(n)
        if m == "eth_getTransactionReceipt":
            result.update(transactionHash=ident(n), logs=[])
    elif m == "eth_getTransactionCount":
        result = hex(sum(src == args[0] and n <= int(args[1], 16)
                         for n, (src, *_) in PAY.items()))
    elif m == "eth_getCode":
        result = "0x01" if args[0] == D else "0x"
    else:
        result = {"eth_chainId": "0x1", "eth_blockNumber": "0x100", "eth_getBalance": "0x0",
                  "trace_transaction": [trace(False), trace(True)]}[m]
    return dict(id=q["id"], jsonrpc="2.0", result=result)


class ResumeGraph(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.root = self.base/"plan"
        self.pin = plan(self.root)
        self.fault = None
        for ctx in (patch("socket.socket.connect", side_effect=AssertionError("network")),
                    patch("socket.getaddrinfo", side_effect=AssertionError("network")),
                    patch.dict(cp.INTERVAL, dict(SQD=0, dRPC=0, Routescan=0)),
                    patch("acquire_history.build_opener")):
            obj = ctx.start()
            self.addCleanup(ctx.stop)
        self.send = obj.return_value.open
        self.send.side_effect = self.reply

    def reply(self, request, timeout):
        url = urlsplit(request.full_url)
        if url.hostname == "api.routescan.io":
            query = parse_qs(url.query)
            addr, kind = query["address"][0], query["action"][0]
            rows = []
            if kind == "txlist":
                rows = [dict(tx(n), isError="0", gasPrice=1, txreceipt_status="1")
                        for n in PAY if addr in PAY[n][:2]]
                if addr == B and self.fault == "absent":
                    rows = []
                if addr == B and self.fault == "conflict":
                    rows[-1]["value"] = "0x1"
            elif kind == "txlistinternal" and addr == A:
                rows = [{"from": S, "to": A, "value": 100, "hash": ident(1), "type": "call",
                         "traceId": "0", "blockNumber": 1, "isError": "0"}]
            return answer(encode(dict(result=rows)))
        if request.data is None:
            return answer(encode(["ethereum-mainnet"]))
        q = json.loads(request.data)
        if url.hostname == "eth.drpc.org":
            return answer(encode([rpc(v) for v in q] if isinstance(q, list) else rpc(q)))
        addrs = set(q["transactions"][0]["from"])
        lo, hi = q["fromBlock"], q["toBlock"]
        if lo == 4 and self.fault == "denied":
            return answer(b"", 403)
        if lo == 4 and self.fault == "stall":
            return answer(encode(dict(header=demo.header(3))))
        blocks = []
        for n in range(lo, min(hi, lo+2)+1):
            block = dict(header=dict(demo.header(n), number=n, timestamp=demo.DAY+10*n))
            if n == 1 and A in addrs:
                block.update(transactions=[tx(1)], traces=[trace(True)])
            elif n in PAY and addrs.intersection(PAY[n][:2]):
                block.update(transactions=[tx(n)])
                if self.fault == "duplicate" and n == 2:
                    block["transactions"].append(tx(n))
                if self.fault == "header" and B in addrs and n == 2:
                    block["header"]["hash"] = ident(700)
            blocks.append(encode(block))
        return answer(b"\n".join(blocks))

    def start(self, limit=100):
        return cp.run(self.root, self.base/"a", self.pin, limit)

    def test_midpage_then_two_branches_and_merge(self):
        first = self.start(11)
        self.assertEqual(first["status"], "paused")
        self.assertEqual(first["cursor"]["graph"]["waves"][0]["through"], 3)
        done = cp.run(self.base/"a", self.base/"b", first["checkpointPin"], 85, resume=True)
        graph = done["cursor"]["graph"]
        self.assertEqual([w["planned"] for w in graph["waves"]], [[A], [B, C], [D]])
        self.assertTrue(graph["traversalFinished"])
        self.assertEqual(graph["expanded"], [A, B, C])
        self.assertEqual(graph["stops"], {D: "unresolved contract"})
        self.assertEqual(graph["finishedChecks"], 4)
        self.assertEqual(self.send.call_count, done["cursor"]["attempts"])
        self.assertEqual(done["status"], "reconciled")
        again = cp.run(self.base/"b", self.base/"c", done["checkpointPin"], resume=True)
        self.assertEqual(again["checkpointPin"], done["checkpointPin"])
        self.assertEqual(again["fresh"], 0)

    def test_fail_closed(self):
        for case, reason in [("absent", "outgoing-index-disagreement"),
                             ("conflict", "conflicting-event"), ("denied", "provider-refusal"),
                             ("stall", "stalled-or-invalid-stream"), ("duplicate", "duplicate-transaction"),
                             ("header", "conflicting-event")]:
            with self.subTest(case=case):
                self.fault = case
                r = cp.run(self.root, self.base/case, self.pin, 100)
                self.assertEqual((r["status"], r["reason"]), ("held", reason))
                self.assertFalse(r["cursor"]["graph"]["traversalFinished"])
                self.assertFalse((self.base/case/"checked").exists())

    def test_stop_in_second_wave_and_restore_all_obligations(self):
        first = self.start(20)
        self.assertEqual(first["status"], "paused")
        self.assertEqual(first["cursor"]["graph"]["waves"][-1]["planned"], [B, C])
        self.assertFalse(first["cursor"]["graph"]["traversalFinished"])
        partial = cp.run(self.base/"a", self.base/"b", first["checkpointPin"], 11, resume=True)
        self.assertEqual(partial["cursor"]["graph"]["finishedChecks"], 2)
        self.assertIsNone(json.loads((self.base/"b/state.json").read_bytes())["capturePin"])
        done = cp.run(self.base/"b", self.base/"c", partial["checkpointPin"], 5, resume=True)
        self.assertEqual(done["status"], "reconciled")
        self.assertEqual(done["cursor"]["graph"]["finishedChecks"], 4)
        self.assertEqual(self.send.call_count, 33)

    def test_rewritten_branch_or_policy_cannot_authorize_requests(self):
        self.start(21)
        path = self.base/"a/state.json"
        orig = path.read_bytes()
        for field in ("planned", "policy"):
            state = json.loads(orig)
            graph = state["cursor"]["graph"]
            if field == "planned":
                graph["waves"][-1]["planned"].pop()
            else:
                graph["policy"]["hops"] = 4
            path.write_bytes(encode(state))
            with self.assertRaisesRegex(ValueError, "cursor disagreement"):
                cp.run(self.base/"a", self.base/field, digest(encode(state)), 5, resume=True)
        self.assertEqual(self.send.call_count, 21)

    def test_append_requires_identical_prefix_and_pending_request(self):
        first = self.start(11)
        cp.run(self.base/"a", self.base/"b", first["checkpointPin"], 3, resume=True)
        folder = self.base/"b/evidence/history"
        def extend(name):
            return cp.run(self.base/"a", self.base/name, first["checkpointPin"], resume=True,
                          prior=folder, history_pin=cp.fingerprint(folder))
        self.assertEqual(extend("ok")["reused"], 14)
        files = sorted(folder.iterdir())
        files[11].write_bytes(files[12].read_bytes())
        with self.assertRaisesRegex(ValueError, "wrong continuation"):
            extend("wrong")
        files[2].write_bytes(files[3].read_bytes())
        with self.assertRaisesRegex(ValueError, "not an exact extension"):
            extend("bad")
        self.assertEqual(self.send.call_count, 14)

    def test_closed_refusal_keeps_diagnostic_request_on_cold_import(self):
        self.fault = "denied"
        original = self.start()
        self.assertEqual(original["reason"], "provider-refusal")
        self.assertTrue(original["cursor"]["nextRequest"])
        history = self.base/"a/evidence/history"
        count = self.send.call_count
        cold = cp.run(self.root, self.base/"cold", self.pin, prior=history,
                      history_pin=cp.fingerprint(history))
        self.assertEqual(cold["reason"], "provider-refusal")
        self.assertEqual(cold["cursor"]["nextRequest"], original["cursor"]["nextRequest"])
        self.assertEqual(cold["cursor"]["graph"], original["cursor"]["graph"])
        self.assertEqual(self.send.call_count, count)
        with self.assertRaisesRegex(ValueError, "held checkpoint"):
            cp.run(self.base/"cold", self.base/"blocked", cold["checkpointPin"], 1, resume=True)

    def test_filters_and_stops_fail_closed(self):
        g = Graph(type("Tape", (), dict(stage="history", start=1, end=6))())
        g.begin([A, B])
        with self.assertRaisesRegex(GraphError, "lost-branch"):
            g.active([A], {})
        g.active([A, B], {})
        with self.assertRaisesRegex(GraphError, "filter"):
            g.stream(dict(fromBlock=1, toBlock=6, transactions=[{k: [A, B]} for k in ("from", "to")],
                          traces=[], logs=[]), [{}])


class TokenProjection(unittest.TestCase):
    def setUp(self):
        self.g = Graph(type("Tape", (), dict(stage="history", start=1, end=6))())
        self.g.begin([A])
        self.g.active([A], {})
        self.g.waves[-1]["through"] = 6
        self.token = dict(tx=ident(2), block=2, index=0, kind="log", raw=17, asset=L,
                          location="log:5", ok=True, **{"from": S, "to": A})
        self.g.movement(self.token, "SQD", set())
        self.row = dict(self.token, location="log:unindexed")

    def test_unique_projection_does_not_create_event(self):
        events = self.g.events.copy()
        seen = set()
        self.g.movement(self.row, "Routescan", seen)
        self.assertEqual(events, self.g.events)
        self.assertTrue(self.g.notes)
        for loc in ("log:unindexed", "log:5"):
            with self.assertRaisesRegex(GraphError, "duplicate-event"):
                self.g.movement(dict(self.row, location=loc), "Routescan", seen)

    def test_missing_changed_or_ambiguous_holds(self):
        for field, value in (("asset", B), ("block", 3), ("raw", 16), ("from", C),
                             ("to", D), ("tx", ident(3)), ("index", None)):
            with self.subTest(field=field), self.assertRaises(GraphError):
                self.g.movement(dict(self.row, **{field: value}), "Routescan", set())
        self.g.movement(dict(self.token, location="log:6"), "SQD", set())
        with self.assertRaisesRegex(GraphError, "ambiguous"):
            self.g.movement(self.row, "Routescan", set())

    def test_new_frontier_cannot_borrow_preceding_log(self):
        self.g.begin([S])
        self.g.active([S], {})
        with self.assertRaisesRegex(GraphError, "incomplete-stream"):
            self.g.movement(self.row, "Routescan", set())
        self.g.waves[-1]["through"] = 6
        with self.assertRaisesRegex(GraphError, "missing-token-log"):
            self.g.movement(self.row, "Routescan", set())


class ServiceBoundary(unittest.TestCase):
    def test_service_keeps_last_rows_without_requesting_another_page(self):
        from discover import read_index
        from normalize import Book
        # All but the last transaction are incoming. A local row cutoff
        # would lose the outgoing transaction needed to check the nonce.
        for checkpoint, count, expected in [(False, 5002, 0), (True, 5002, 1), (True, 10000, 1)]:
            with self.subTest(checkpoint=checkpoint, count=count):
                class Pages:
                    graph = checkpoint
                    def ask(self, host, suffix):
                        q = parse_qs(urlsplit(suffix).query)
                        if q["page"] != ["1"]:
                            raise AssertionError("unexpected next page")
                        if q["action"] != ["txlist"]:
                            return []
                        return [dict(tx(2), hash=ident(i), blockNumber=i+1, isError="0",
                                     gasPrice=1, txreceipt_status="1",
                                     **{"from": A if i == count-1 else B,
                                        "to": B if i == count-1 else A}) for i in range(count)]
                book = Book()
                read_index(Pages(), book, [A], 1, count)
                self.assertFalse(book.issues)
                self.assertGreater(len(book.accounts[A]), 5000)
                self.assertEqual(len(book.outgoing(A)), expected)

    def test_unindexed_projection_is_not_a_second_token_source(self):
        from discover import read_index
        from normalize import Book
        from types import SimpleNamespace

        class Pages:
            graph = Graph(SimpleNamespace(stage="history", start=1, end=6))

            def ask(self, host, suffix):
                rows = []
                if "action=tokentx" in suffix:
                    rows.append(dict(hash=ident(2), blockNumber=2, transactionIndex=0, value="17",
                                     contractAddress=L, **{"from": S, "to": A}))
                self.graph.route("https://example.org/"+suffix, rows)
                return rows

        tape = Pages()
        graph = tape.graph
        graph.begin([A])
        graph.active([A], {})
        graph.waves[-1]["through"] = 6
        book = Book()
        token = dict(tx=ident(2), block=2, index=0, kind="log", raw=17, asset=L,
                     location="log:5", ok=True, **{"from": S, "to": A})
        graph.movement(token, "SQD", set())
        book.add([token], "SQD")
        read_index(tape, book, [A], 1, 6)
        event, = book.events()
        self.assertEqual(event["confidence"], "Probable")
        self.assertEqual(event["sources"], {"SQD": "log:5"})
        self.assertTrue(graph.waves[0]["routes"][A]["tokentx"]["finished"])
