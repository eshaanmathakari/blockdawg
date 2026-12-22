"""Offline deterministic unit tests for tracer/arena_capture.py (pure stdlib, no network)."""
from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest

_TRACER_DIR = str(Path(__file__).resolve().parent)
if _TRACER_DIR not in sys.path:
    sys.path.insert(0, _TRACER_DIR)

import arena_capture as ac
import ronin_capture as rc


def hx32(n: int) -> str:
    return "0x" + f"{n:064x}"


def addr(n: int) -> str:
    return "0x" + f"{n:040x}"


class ArenaCaptureTests(unittest.TestCase):
    def test_window_bounds_calculation(self) -> None:
        self.assertEqual(ac.compute_window_bounds(14_442_835, "30m"), (14_442_835, 14_442_985))
        self.assertEqual(ac.compute_window_bounds(14_442_835, "48h"), (14_442_835, 14_457_235))
        self.assertEqual(ac.compute_window_bounds(21_895_251, "extended"), (21_895_251, 21_967_251))
        self.assertEqual(
            ac.compute_window_bounds(16_817_996, "extended", end_block=16_980_000, lookback_blocks=6),
            (16_817_990, 16_980_000),
        )
        with self.assertRaises(ValueError):
            ac.compute_window_bounds(100, "invalid")
        with self.assertRaises(ValueError):
            ac.compute_window_bounds(100, "extended", end_block=99)

    def test_watched_token_filtering_and_out_of_coverage_chains(self) -> None:
        seed = addr(0xE001)
        hop1 = addr(0xE002)
        dai = "0x6b175474e89094c44da98b954eedeac495271d0f"
        spam = addr(0xBAD1)
        seed_tx = hx32(0x7001)
        bridge_thor = "0xd37bbe5744d730a1d98d8dc97c42f0ca46ad7146"

        def fake_index(action: str, address: str, _s: int, _e: int, _p: int, _o: int) -> tuple[list[dict], str, str]:
            if address == seed and action == "tokentx":
                return [
                    {"hash": seed_tx, "blockNumber": "16818102", "transactionIndex": "0", "logIndex": "0", "from": addr(0x9999), "to": seed, "value": str(34_000_000 * 10**18), "contractAddress": dai},
                    {"hash": hx32(0x7002), "blockNumber": "16818105", "transactionIndex": "1", "logIndex": "0", "from": seed, "to": hop1, "value": str(10_000_000 * 10**18), "contractAddress": dai},
                    # Unwatched spam airdrop must be dropped.
                    {"hash": hx32(0x7003), "blockNumber": "16818106", "transactionIndex": "2", "logIndex": "0", "from": addr(0x8888), "to": seed, "value": "999999", "contractAddress": spam},
                ], "complete", ""
            if address == hop1 and action == "txlist":
                return [
                    {"hash": hx32(0x7004), "blockNumber": "16818120", "transactionIndex": "0", "from": hop1, "to": bridge_thor, "value": str(50 * 10**18), "gasUsed": "50000", "gasPrice": "10", "isError": "0", "txreceipt_status": "1"},
                ], "complete", ""
            return [], "complete", ""

        def fake_rpc(method: str, params: list) -> tuple[object, str, str]:
            if method == "eth_getCode":
                return "0x", "complete", ""
            if method == "eth_getTransactionReceipt":
                return {"status": "0x1", "logs": [{}, {}]}, "complete", ""
            raise AssertionError(method)

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "euler-30m.json.gz"
            res = ac.capture_arena_slice(
                "euler-2023",
                seed,
                [seed_tx],
                16_818_100,
                "30m",
                index_fetch=fake_index,
                rpc_call=fake_rpc,
                watched_tokens=[dai],
                out_of_coverage_chains=["bitcoin", "tron", "solana"],
                out_path=out,
            )
            self.assertTrue(rc.verify_slice_pin(res))
            self.assertEqual(res["version"], rc.SLICE_VERSION)
            self.assertEqual(res["windowName"], "30m")
            self.assertEqual(res["windowBlocks"], 150)
            self.assertEqual(res["outOfCoverageChains"], ["bitcoin", "solana", "tron"])
            self.assertEqual(res["crawlStats"]["droppedUnwatchedTokens"], 1)
            self.assertEqual(res["crawlStats"]["addressesCrawled"], 2)
            # THORChain Router v4.1.1 stop respected.
            self.assertEqual(res["crawlStats"]["addressesStoppedAtTerminal"], 1)
            self.assertEqual(res["seedTotalsByAsset"][dai], str(34_000_000 * 10**18))
            loaded = rc.load_historical_slice(out)
            self.assertEqual(loaded["sliceSha256"], res["sliceSha256"])

    def test_resolve_seed_block_and_unserved_tracking(self) -> None:
        blk, tx = ac.resolve_seed_block(
            hx32(0x111),
            lambda m, p: ({"blockNumber": hex(21_895_251), "hash": p[0]}, "complete", ""),
        )
        self.assertEqual(blk, 21_895_251)
        self.assertIsNotNone(tx)
        with self.assertRaises(ValueError):
            ac.resolve_seed_block(hx32(0x222), lambda m, p: (None, "error", "timeout"))

        res = ac.capture_arena_slice(
            "test-gap",
            addr(0x1),
            [hx32(0x111)],
            21_895_251,
            "48h",
            index_fetch=lambda *_: ([], "rate_limited", "HTTP 429"),
            rpc_call=None,
        )
        self.assertEqual(res["crawlStats"]["unservedCount"], 3)
        self.assertTrue(rc.verify_slice_pin(res))


if __name__ == "__main__":
    unittest.main()
