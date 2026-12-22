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

    def test_decode_native_and_erc20_and_skipped_bridge_dedup(self) -> None:
        alice, bob, token = addr(0x11), addr(0x22), addr(0xA0B8)
        blk = {
            "number": hex(100),
            "transactions": [
                {"hash": hx32(1), "from": alice, "to": bob, "value": hex(2 * 10**18), "transactionIndex": hex(0)},
                {"hash": hx32(2), "from": alice, "to": None, "value": hex(10**18), "transactionIndex": hex(1)},  # creation
                {"hash": hx32(3), "from": alice, "to": bob, "value": hex(0), "transactionIndex": hex(2)},       # zero
                {"hash": hx32(4), "from": alice, "to": bob, "value": hex(10**18), "transactionIndex": hex(3)},  # reverted
            ],
        }
        native = sp.decode_native_transfers_from_block(blk, 1, failed_txs={hx32(4)})
        self.assertEqual(len(native), 1)
        self.assertEqual(native[0]["raw"], str(2 * 10**18))

        good_log = {
            "address": token,
            "topics": [
                "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
                "0x" + "0" * 24 + alice[2:],
                "0x" + "0" * 24 + bob[2:],
            ],
            "data": "0x" + f"{500_000:064x}",
            "transactionHash": hx32(5),
            "blockNumber": hex(100),
            "transactionIndex": hex(4),
            "logIndex": hex(1),
            "removed": False,
        }
        nft_log = dict(good_log, logIndex=hex(2), topics=good_log["topics"] + [hx32(7)], data="0x")
        removed_log = dict(good_log, logIndex=hex(3), removed=True)
        erc20, skipped = sp.decode_erc20_transfers_from_logs([good_log, good_log, nft_log, removed_log], 1)
        self.assertEqual(len(erc20), 1)
        self.assertEqual(erc20[0]["raw"], "500000")
        self.assertEqual(skipped, 2)

        # THORChain TRADE+ Deposit log appears in both raw_logs and receipt logs -> counted once.
        trade_memo = b"TRADE+:ETH.ETH"
        padded = trade_memo.hex().ljust(((len(trade_memo) + 31) // 32) * 64, "0")
        tc_trade_log = {
            "address": addr(0x7001),
            "topics": [bc.TOPIC_THORCHAIN_DEPOSIT, hx32(0x11), hx32(0)],
            "data": "0x" + f"{10**18:064x}" + f"{64:064x}" + f"{len(trade_memo):064x}" + padded,
            "transactionHash": hx32(9),
            "blockNumber": hex(100),
            "transactionIndex": hex(0),
            "logIndex": hex(0),
            "removed": False,
        }
        pool = ProviderPool([ProviderEndpoint("p", "https://p.example", priority=0)])

        def rpc(_ep: ProviderEndpoint, method: str, params: list) -> object:
            if method == "eth_getBlockByNumber":
                return {"number": hex(100), "hash": hx32(100), "parentHash": hx32(99), "timestamp": hex(1_735_000_000), "transactions": []}
            if method == "eth_getLogs":
                return [tc_trade_log]
            if method == "eth_getTransactionReceipt":
                return {"transactionHash": hx32(9), "blockNumber": hex(100), "transactionIndex": hex(0), "status": "0x1", "from": alice, "to": addr(0x7001), "logs": [tc_trade_log]}
            raise AssertionError(method)

        cap = sp.capture_slice({1: pool}, [{"chainId": 1, "fromBlock": 100, "toBlock": 100, "logFilter": {"topics": [[bc.TOPIC_THORCHAIN_DEPOSIT]]}}], rpc_call=rpc)
        self.assertEqual(cap["chains"]["1"]["captureMeta"]["skippedBridgeLogs"], 1)
        self.assertEqual(cap["chains"]["1"]["captureMeta"]["bridgeLogCount"], 0)


if __name__ == "__main__":
    unittest.main()
