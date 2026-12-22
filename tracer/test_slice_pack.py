"""Deterministic offline tests for tracer/slice_pack.py (pure stdlib)."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

_TRACER_DIR = str(Path(__file__).resolve().parent)
_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _TRACER_DIR not in sys.path:
    sys.path.insert(0, _TRACER_DIR)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

import bridge_correlate as bc
from reorg_guard import ProviderEndpoint, ProviderFailure, ProviderPool
import slice_pack as sp


def hx32(n: int) -> str:
    return "0x" + f"{n:064x}"


def addr(n: int) -> str:
    return "0x" + f"{n:040x}"


class SlicePackTests(unittest.TestCase):
    def test_demo_slice_replay_and_perfect_scorecard(self) -> None:
        demo = sp.build_demo_slice()
        self.assertTrue(sp.verify_slice_pin(demo))
        snap, elapsed_ms = sp.replay_slice(demo)
        self.assertGreaterEqual(elapsed_ms, 0.0)

        card = sp.score_replay(snap, demo["groundTruth"], elapsed_ms=elapsed_ms)
        self.assertEqual(card["endpointPrecision"], 1.0)
        self.assertEqual(card["endpointRecall"], 1.0)
        self.assertEqual(card["endpointF1"], 1.0)
        self.assertEqual(card["missedEndpoints"], [])
        self.assertEqual(card["extraEndpoints"], [])
        self.assertEqual(card["bridgeMatchRate"], 1.0)
        self.assertEqual(card["swapContinuity"], 1.0)
        self.assertTrue(card["reorgRecovered"])
        self.assertGreaterEqual(card["reorgCount"], 1)
        self.assertTrue(card["basisConserved"])

    def test_save_load_json_and_gzip_plus_tamper_rejection(self) -> None:
        demo = sp.build_demo_slice()
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "slice.json"
            gz_path = Path(tmp) / "slice.json.gz"
            pin1 = sp.save_slice(demo, json_path)
            pin2 = sp.save_slice(demo, gz_path)
            self.assertEqual(pin1, pin2)

            self.assertEqual(sp.load_slice(json_path)["sliceSha256"], pin1)
            self.assertEqual(sp.load_slice(gz_path)["sliceSha256"], pin2)

            tampered = dict(demo, seed=dict(demo["seed"], rawAmount="1"))
            json_path.write_text(json.dumps(tampered), encoding="utf-8")
            with self.assertRaises(ValueError):
                sp.load_slice(json_path)

    def test_capture_slice_with_failover_and_adaptive_log_splitting(self) -> None:
        pool = ProviderPool([
            ProviderEndpoint("primary", "https://primary.example", priority=0),
            ProviderEndpoint("backup", "https://backup.example", priority=1),
        ])
        calls: list[tuple[str, str, list]] = []
        guid = hx32(0x4242)
        oft_log = {
            "address": addr(0xB001),
            "transactionHash": hx32(0x77),
            "blockNumber": hex(101),
            "blockHash": hx32(101),
            "transactionIndex": hex(0),
            "logIndex": hex(3),
            "removed": False,
            "topics": [bc.TOPIC_OFT_SENT, guid, "0x" + "0" * 24 + addr(0x11)[2:]],
            "data": "0x" + f"{30110:064x}" + f"{10**18:064x}" + f"{995 * 10**15:064x}",
        }

        def fake_rpc(ep: ProviderEndpoint, method: str, params: list) -> object:
            calls.append((ep.name, method, params))
            if ep.name == "primary" and method == "eth_getBlockByNumber" and params[0] == hex(100):
                raise ProviderFailure("rate limited", status=429, retry_after=10.0)
            if method == "eth_getBlockByNumber":
                bn = int(params[0], 0)
                return {
                    "number": hex(bn),
                    "hash": hx32(bn),
                    "parentHash": hx32(bn - 1),
                    "timestamp": hex(1_735_000_000 + bn),
                }
            if method == "eth_getLogs":
                f = params[0]
                lo, hi = int(f["fromBlock"], 0), int(f["toBlock"], 0)
                if hi - lo + 1 > 2:
                    raise ProviderFailure("query returned more than 10000 results", status=400)
                return [oft_log] if lo <= 101 <= hi else []
            if method == "eth_getTransactionReceipt":
                return {
                    "transactionHash": params[0],
                    "blockNumber": hex(101),
                    "transactionIndex": hex(0),
                    "status": "0x1",
                    "from": addr(0x11),
                    "to": addr(0xB001),
                    "logs": [oft_log],
                }
            raise AssertionError(f"unexpected RPC {method}")

        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "captured.json.gz"
            captured = sp.capture_slice(
                {1: pool},
                [{"chainId": 1, "fromBlock": 100, "toBlock": 103, "logFilter": {"address": addr(0xB001)}}],
                out_path,
                rpc_call=fake_rpc,
                initial_log_span=4,
            )
            self.assertTrue(sp.verify_slice_pin(captured))
            self.assertEqual(len(captured["chains"]["1"]["headers"]), 4)
            self.assertEqual(len(captured["chains"]["1"]["bridgeLogs"]), 1)
            self.assertEqual(len(captured["chains"]["1"]["receipts"]), 1)
            # Confirm adaptive split occurred on eth_getLogs (span 4 -> [100..101], [102..103]).
            log_ranges = [
                (int(p[0]["fromBlock"], 0), int(p[0]["toBlock"], 0))
                for _, m, p in calls
                if m == "eth_getLogs"
            ]
            self.assertIn((100, 103), log_ranges)
            self.assertIn((100, 101), log_ranges)
            self.assertIn((102, 103), log_ranges)
            # Confirm primary failed over to backup.
            self.assertEqual(pool.health["primary"].throttled_count, 1)
            self.assertTrue(out_path.is_file())
            self.assertEqual(sp.load_slice(out_path)["sliceSha256"], captured["sliceSha256"])

    def test_cli_demo_slice_and_replay(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            slice_file = Path(tmp) / "demo.json.gz"
            score_file = Path(tmp) / "scorecard.json"
            self.assertEqual(sp.main(["demo-slice", "--out", str(slice_file)]), 0)
            self.assertEqual(sp.main(["replay", str(slice_file), "--out", str(score_file)]), 0)
            card = json.loads(score_file.read_text(encoding="utf-8"))
            self.assertEqual(card["endpointF1"], 1.0)
            self.assertTrue(card["reorgRecovered"])


if __name__ == "__main__":
    unittest.main()
