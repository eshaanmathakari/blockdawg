import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import arena_capture as ac
import arena_events
from arena_reads import Readers
from arena_sqd import History, movements, query

A, B, C, D = ["0x" + c * 40 for c in "abcd"]
TX = "0x" + "1" * 64


def tx(i, src, dst):
    return {"hash": "0x"+str(i)*64, "from": src, "to": dst, "value": "0x20",
            "gasUsed": "0xa", "effectiveGasPrice": "0x3", "transactionIndex": i, "status": 1}


def call(path, kind="call"):
    return dict(type="call", transactionIndex=1, traceAddress=path,
                action={"from": B, "to": C, "callType": kind, "value": "0x10"})


def block(n, transactions=(), traces=()):
    return dict(header=dict(number=n), transactions=transactions, traces=traces)


class TestHistory(unittest.TestCase):
    def test_paths_fees_and_ancestry(self):
        traces = [call([]), call([10]), call([2], "delegatecall"),
                  dict(call([3]), error="revert"), call([3, 0])]
        rows = list(movements(block(2, [tx(1, A, B), dict(tx(2, B, A), status=0)], traces)))
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[2][1]["traceId"], "10")
        self.assertEqual(rows[2][1]["transactionIndex"], 1)
        self.assertEqual(rows[1][1]["value"], "0")
        self.assertEqual(ac.rc._row_to_transfer(*rows[1], 0)["gasFeeWei"], "30")
        with self.assertRaises(KeyError):
            list(movements(block(2, [tx(1, A, B)], [call([0])])))

    def test_router_direction(self):
        payout = dict(tx(1, B, arena_events.ROUTER), sighash="0x574da717")
        row = next(movements(block(1, [payout])))[1]
        self.assertEqual(arena_events.router_operation(row), "unresolved")
        edge = ac.rc._row_to_transfer("txlist", row, 0)
        self.assertFalse(arena_events.evidence(edge, {"status": 1, "logs": []}))

    def test_gap_resume_and_batch(self):
        with tempfile.TemporaryDirectory() as directory:
            def run(offline, pages):
                h = History(Readers(Path(directory), offline=offline), 2, 100)
                h.download = Mock(side_effect=pages)
                result = ac.capture_arena_slice(
                    "example", B, [TX], 10, "30m", index_fetch=None, sqd=h,
                    actions=("txlist", "txlistinternal"), min_expand_wei=1,
                    check_code_hashes=False, max_addresses=3)
                return result, [json.loads(c.args[0]) for c in h.download.call_args_list]

            first = json.dumps(block(10, [tx(1, A, B), tx(2, B, C), tx(3, B, D)])).encode()
            last = json.dumps(block(160)).encode()
            partial, calls = run(False, [first, OSError("timeout")])
            self.assertEqual(calls[1]["fromBlock"], 11)
            self.assertIn(B, partial["unexpandedAccounts"])
            self.assertEqual(partial["unservedAccounts"][0]["provider"], "SQD")
            full, calls = run(False, [last, first + b"\n" + last])
            self.assertEqual(calls, [query([B], 11, 160), query([C, D], 10, 160)])
            self.assertEqual(len(full["transfers"]), 3)
            self.assertEqual(full["crawlStats"]["addressesWithRequestedHistory"], 3)
            replay, calls = run(True, [])
            self.assertEqual(calls, [])
            self.assertEqual(replay, full)

    def test_page_cap(self):
        h = History(Readers(), 1, 100)
        h.download = lambda _: b'{"header":{"number":10}}'
        h.prepare([A], 10, 15)
        self.assertEqual(h.results[A][1], "truncated")

    def test_wide_frontier_and_receipt_guard(self):
        recipients = ["0x" + format(i, "040x") for i in range(10000, 10350)]
        rows = [tx(1, A, B)]
        for i, dst in enumerate(recipients + [arena_events.ROUTER], start=2):
            row = tx(i, B, dst)
            row.update(hash="0x"+format(i, "064x"), blobGasUsed="0x2", blobGasPrice="0x4",
                       sighash="0x574da717")
            rows.append(row)
        h = History(Readers(), 1, 100)
        h.download = Mock(side_effect=[json.dumps(block(160, rows)).encode()] +
                          [json.dumps(block(160)).encode()] * 4)
        result = ac.capture_arena_slice("wide", B, [TX], 10, "30m", index_fetch=None,
                                        sqd=h, actions=("txlist", "txlistinternal"),
                                        max_addresses=500, min_expand_wei=1,
                                        check_code_hashes=False)
        self.assertEqual(result["crawlStats"]["addressesCrawled"], 351)
        self.assertEqual(result["crawlStats"]["sqdBatches"], 5)
        edge, = [t for t in result["transfers"] if t["to"] == arena_events.ROUTER]
        self.assertEqual(edge["routerOperation"], "payout")
        self.assertEqual(edge["gasFeeWei"], "38")

    def test_provider_refusal_stops_future_pages(self):
        from urllib.error import HTTPError
        from unittest.mock import patch
        h = History(Readers(), 1, 1)
        with patch("arena_sqd.request.build_opener") as opener:
            opener.return_value.open.side_effect = HTTPError("https://example.org", 403, "", {}, None)
            h.prepare([A], 10, 20)
            h.prepare([B], 10, 20)
            self.assertEqual(opener.return_value.open.call_count, 1)
            self.assertIn("HTTP 403", h.results[B][2])

    def test_cli_offline_replay(self):
        from contextlib import redirect_stdout
        import io
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "slice.json"
            args = ["--incident", "sample", "--source", "sqd", "--seed-address", B,
                    "--seed-tx", TX, "--seed-block", "10", "--window", "30m",
                    "--checkpoint-dir", tmp, "--out", str(out), "--no-code-check"]
            page = json.dumps(block(10, [tx(1, A, B)])).encode() + b"\n" + json.dumps(block(160)).encode()
            receipt = dict(status="0x1", blockNumber="0xa", transactionHash=TX, logs=[])
            with redirect_stdout(io.StringIO()), patch.object(History, "download", return_value=page), \
                    patch.object(Readers, "_read", side_effect=[("0x1", "complete", ""),
                                                               (receipt, "complete", "")]):
                self.assertEqual(ac.main(args), 0)
            original = ac.rc.load_historical_slice(out)
            with redirect_stdout(io.StringIO()), patch("urllib.request.build_opener", side_effect=AssertionError):
                self.assertEqual(ac.main(args + ["--offline"]), 0)
            self.assertEqual(original, ac.rc.load_historical_slice(out))
            self.assertEqual(original["seedTotalsByAsset"], {"ETH": "32"})

    def test_create_and_refund(self):
        create = dict(type="create", transactionIndex=1, traceAddress=[0],
                      action={"from": B, "value": "0x3"}, result={"address": C})
        refund = dict(type="suicide", transactionIndex=1, traceAddress=[0, 1],
                      action={"address": C, "refundAddress": D, "balance": "0x2"})
        rows = list(movements(block(10, [tx(1, A, B)], [call([]), create, refund])))
        self.assertEqual([(r["from"], r["to"], r["value"]) for _, r in rows[1:]],
                         [(B, C, "3"), (C, D, "2")])
