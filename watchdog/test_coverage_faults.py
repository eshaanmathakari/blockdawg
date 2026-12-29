"""Fault-injection tests verifying zero silent coverage loss across Watchdog ingestion, sinks, and CLI."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from watchdog.cli import EXIT_OK, EXIT_PARTIAL_COVERAGE, EXIT_UNAVAILABLE_COVERAGE, main
from watchdog.evm_adapter import EvmChainAdapter, EvmRpcClient, EvmRpcError
from watchdog.models import build_coverage_report, summarize_coverage
from watchdog.sinks import JsonlSink, StdoutSink, WebhookSink


class _FaultTransport:
    def __init__(self, handler) -> None:
        self.handler = handler

    def __call__(self, url: str, payload: bytes, timeout: float) -> bytes:
        decoded = json.loads(payload.decode("utf-8"))
        response = self.handler(decoded)
        return json.dumps(response).encode("utf-8")


def _make_adapter(handler) -> EvmChainAdapter:
    client = EvmRpcClient(
        ["https://mock-rpc.local"],
        max_retries=0,
        backoff_seconds=0.0,
        transport=_FaultTransport(handler),
    )
    return EvmChainAdapter(chain="ethereum", client=client)


class TestCoverageFaultInjection(unittest.TestCase):
    def test_one_of_two_blocks_fails_rpc_reports_partial_and_nonzero_exit(self) -> None:
        # Block 100 succeeds with 0 creation txs; block 101 fails RPC!
        def handler(req):
            if isinstance(req, dict) and req["method"] == "eth_getBlockByNumber":
                blk = int(req["params"][0], 16)
                if blk == 101:
                    return {"jsonrpc": "2.0", "id": req["id"], "error": {"code": -32000, "message": "upstream timeout"}}
                return {"jsonrpc": "2.0", "id": req["id"], "result": {"timestamp": hex(1735000000), "transactions": []}}
            raise AssertionError(f"Unexpected request: {req}")

        adapter = _make_adapter(handler)
        events, report = adapter.scan_block_range(100, 101)
        self.assertEqual(events, [])
        self.assertEqual(report.blocks_attempted, 2)
        self.assertEqual(report.blocks_observed, 1)
        self.assertEqual(report.blocks_failed, 1)
        self.assertEqual(report.coverage_status, "partial")
        self.assertEqual(len(report.gaps), 1)
        self.assertEqual(report.gaps[0].block_number, 101)
        self.assertEqual(report.gaps[0].stage, "eth_getBlockByNumber")
        self.assertIn("PARTIAL", summarize_coverage(report, 0))
        self.assertIn("1 block(s) unobserved", summarize_coverage(report, 0))

        # CLI scan-blocks MUST propagate partial coverage warning & exit non-zero!
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "alerts.jsonl"
            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with (
                mock.patch("watchdog.cli._make_adapter", return_value=adapter),
                contextlib.redirect_stdout(stdout_buf),
                contextlib.redirect_stderr(stderr_buf),
            ):
                rc = main([
                    "scan-blocks",
                    "--chain", "ethereum",
                    "--from-block", "100",
                    "--to-block", "101",
                    "--no-deep",
                    "--out", str(out_path),
                ])
            self.assertEqual(rc, EXIT_PARTIAL_COVERAGE)
            self.assertNotEqual(rc, 0)
            self.assertIn("COVERAGE WARNING [PARTIAL]", stderr_buf.getvalue())
            self.assertIn("[COVERAGE:PARTIAL]", stdout_buf.getvalue())
            lines = out_path.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 1)
            cov_line = json.loads(lines[0])
            self.assertEqual(cov_line["type"], "coverage_report")
            self.assertEqual(cov_line["coverage"]["blocks_attempted"], 2)
            self.assertEqual(cov_line["coverage"]["blocks_observed"], 1)
            self.assertEqual(cov_line["coverage"]["blocks_failed"], 1)
            self.assertEqual(cov_line["coverage"]["coverage_status"], "partial")
            self.assertEqual(cov_line["coverage"]["gap_count"], 1)

    def test_all_blocks_fail_rpc_reports_unavailable_and_nonzero_exit(self) -> None:
        def handler(req):
            if isinstance(req, dict) and req["method"] == "eth_getBlockByNumber":
                return {"jsonrpc": "2.0", "id": req["id"], "error": {"code": -32005, "message": "node unavailable"}}
            raise AssertionError(f"Unexpected request: {req}")

        adapter = _make_adapter(handler)
        stderr_buf = io.StringIO()
        stdout_buf = io.StringIO()
        with (
            mock.patch("watchdog.cli._make_adapter", return_value=adapter),
            contextlib.redirect_stdout(stdout_buf),
            contextlib.redirect_stderr(stderr_buf),
        ):
            rc = main([
                "scan-blocks",
                "--chain", "ethereum",
                "--from-block", "200",
                "--to-block", "201",
                "--no-deep",
            ])
        self.assertEqual(rc, EXIT_UNAVAILABLE_COVERAGE)
        self.assertNotEqual(rc, 0)
        self.assertIn("COVERAGE WARNING [UNAVAILABLE]", stderr_buf.getvalue())
        self.assertIn("UNAVAILABLE coverage", stderr_buf.getvalue())
        self.assertIn("[COVERAGE:UNAVAILABLE]", stdout_buf.getvalue())

    def test_partial_receipt_and_code_fetch_failures_recorded_as_gaps(self) -> None:
        tx_good = {
            "hash": "0x" + "11" * 32,
            "to": None,
            "from": "0x" + "aa" * 20,
            "input": "0x6001",
            "transactionIndex": "0x0",
        }
        tx_bad_receipt = {
            "hash": "0x" + "22" * 32,
            "to": None,
            "from": "0x" + "bb" * 20,
            "input": "0x6002",
            "transactionIndex": "0x1",
        }

        def handler(req):
            if isinstance(req, dict) and req["method"] == "eth_getBlockByNumber":
                return {
                    "jsonrpc": "2.0",
                    "id": req["id"],
                    "result": {"timestamp": hex(1735000012), "transactions": [tx_good, tx_bad_receipt]},
                }
            assert isinstance(req, list)
            out = []
            for item in req:
                m, params = item["method"], item["params"]
                if m == "eth_getTransactionReceipt":
                    if params[0] == tx_good["hash"]:
                        out.append({
                            "jsonrpc": "2.0",
                            "id": item["id"],
                            "result": {
                                "status": "0x1",
                                "contractAddress": "0x" + "cc" * 20,
                                "gasUsed": "0x5208",
                                "logs": [],
                            },
                        })
                    else:
                        out.append({"jsonrpc": "2.0", "id": item["id"], "error": {"code": -32000, "message": "receipt missing"}})
                elif m == "eth_getCode":
                    # Inject code fetch failure for the good receipt tx!
                    out.append({"jsonrpc": "2.0", "id": item["id"], "error": {"code": -32000, "message": "code timeout"}})
                elif m == "eth_getTransactionCount":
                    out.append({"jsonrpc": "2.0", "id": item["id"], "result": "0x0"})
                elif m == "eth_getBalance":
                    out.append({"jsonrpc": "2.0", "id": item["id"], "result": "0x10"})
            return out

        adapter = _make_adapter(handler)
        events, report = adapter.scan_block_range(300, 300)
        self.assertEqual(len(events), 1)
        self.assertEqual(report.blocks_attempted, 1)
        self.assertEqual(report.blocks_observed, 1)
        self.assertEqual(report.blocks_failed, 0)
        self.assertEqual(report.coverage_status, "partial")
        self.assertEqual(len(report.gaps), 2)
        stages = {(g.stage, g.tx_hash) for g in report.gaps}
        self.assertIn(("eth_getTransactionReceipt", tx_bad_receipt["hash"]), stages)
        self.assertIn(("eth_getCode", tx_good["hash"]), stages)

    def test_complete_coverage_clean_message_and_exit_zero(self) -> None:
        def handler(req):
            if isinstance(req, dict) and req["method"] == "eth_getBlockByNumber":
                return {"jsonrpc": "2.0", "id": req["id"], "result": {"timestamp": hex(1735000000), "transactions": []}}
            raise AssertionError(f"Unexpected request: {req}")

        adapter = _make_adapter(handler)
        stderr_buf = io.StringIO()
        stdout_buf = io.StringIO()
        with (
            mock.patch("watchdog.cli._make_adapter", return_value=adapter),
            contextlib.redirect_stdout(stdout_buf),
            contextlib.redirect_stderr(stderr_buf),
        ):
            rc = main(["scan-blocks", "--chain", "ethereum", "--from-block", "50", "--to-block", "51", "--no-deep"])
        self.assertEqual(rc, EXIT_OK)
        self.assertIn("observed 0 suspicious deployment(s) with 100% coverage", stderr_buf.getvalue())

    def test_watch_command_propagates_block_gap_and_exits_partial(self) -> None:
        calls = {"block_num": 0}

        def handler(req):
            if isinstance(req, dict) and req["method"] == "eth_blockNumber":
                calls["block_num"] += 1
                # First call returns head=10, second returns head=12 so we attempt 11 and 12
                return {"jsonrpc": "2.0", "id": req["id"], "result": hex(10 if calls["block_num"] == 1 else 12)}
            if isinstance(req, dict) and req["method"] == "eth_getBlockByNumber":
                blk = int(req["params"][0], 16)
                if blk == 11:
                    return {"jsonrpc": "2.0", "id": req["id"], "error": {"code": -32000, "message": "dropped"}}
                return {"jsonrpc": "2.0", "id": req["id"], "result": {"timestamp": hex(1735000000), "transactions": []}}
            raise AssertionError(f"Unexpected request: {req}")

        adapter = _make_adapter(handler)
        stderr_buf = io.StringIO()
        stdout_buf = io.StringIO()
        with (
            mock.patch("watchdog.cli._make_adapter", return_value=adapter),
            contextlib.redirect_stdout(stdout_buf),
            contextlib.redirect_stderr(stderr_buf),
        ):
            rc = main(["watch", "--chain", "ethereum", "--max-blocks", "2", "--poll-interval", "0", "--no-deep"])
        self.assertEqual(rc, EXIT_PARTIAL_COVERAGE)
        self.assertIn("PARTIAL coverage", stderr_buf.getvalue())

    def test_webhook_and_jsonl_emit_coverage_warning_only_when_degraded_for_webhook(self) -> None:
        complete = build_coverage_report("ethereum", 2, 0, ())
        partial = build_coverage_report(
            "ethereum",
            2,
            1,
            (
                # Use make_coverage_gap indirectly via scan failure
                build_coverage_report("ethereum", 1, 1, ()).gaps
            ),
        )
        posted: list[bytes] = []
        hook = WebhookSink(
            "https://alerts.example.com/hook",
            dry_run=False,
            poster=lambda url, payload, timeout: (posted.append(payload) or 200),
        )
        hook.emit_coverage(complete)
        self.assertEqual(len(posted), 0)
        hook.emit_coverage(partial)
        self.assertEqual(len(posted), 1)
        payload = json.loads(posted[0].decode("utf-8"))
        self.assertEqual(payload["type"], "coverage_warning")
        self.assertEqual(payload["coverage"]["coverage_status"], "partial")

        buf = io.StringIO()
        ssink = StdoutSink(as_json=True, stream=buf)
        ssink.emit_coverage(complete)
        self.assertEqual(json.loads(buf.getvalue())["coverage"]["complete"], True)

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "cov.jsonl"
            jsink = JsonlSink(p)
            jsink.emit_coverage(complete)
            self.assertEqual(json.loads(p.read_text(encoding="utf-8"))["type"], "coverage_report")


if __name__ == "__main__":
    unittest.main()
