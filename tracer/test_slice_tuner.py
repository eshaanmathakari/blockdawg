"""Deterministic offline tests for tracer/slice_tuner.py (pure stdlib)."""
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

import slice_pack as sp
import slice_tuner as st


class SliceTunerTests(unittest.TestCase):
    def test_builtin_scenarios_cover_all_four_required_cases(self) -> None:
        scenarios = st.builtin_scenarios()
        ids = [s["id"] for s in scenarios]
        self.assertEqual(
            ids,
            [
                "multi-bridge-split",
                "peel-chain-merge",
                "dex-swap-reorg-pending",
                "watchlist-drain-auto",
            ],
        )
        for s in scenarios:
            self.assertTrue(sp.verify_slice_pin(s["slice"]))

    def test_run_tuning_suite_metrics_and_determinism(self) -> None:
        s1 = st.run_tuning_suite()
        s2 = st.run_tuning_suite()
        self.assertEqual(s1["version"], st.TUNER_VERSION)
        self.assertEqual(s1["scenarioCount"], 4)
        self.assertEqual(s1["passedCount"], 4, st.format_tuning_summary(s1))
        self.assertEqual(s1["overallPrecision"], 1.0)
        self.assertEqual(s1["overallRecall"], 1.0)
        self.assertEqual(s1["overallF1"], 1.0)
        self.assertEqual(s1["avgBridgeMatchRate"], 1.0)
        self.assertEqual(s1["avgSwapContinuity"], 1.0)
        self.assertEqual(s1["reorgScenariosExpected"], 1)
        self.assertEqual(s1["reorgScenariosRecovered"], 1)
        self.assertEqual(s1["missedEndpoints"], {})
        self.assertEqual(s1["extraEndpoints"], {})
        self.assertIn(s1["slowestScenario"], {x["id"] for x in s1["scenarios"]})
        self.assertGreaterEqual(s2["totalElapsedMs"], 0.0)

        # Plain-English formatter includes key diagnostics.
        text = st.format_tuning_summary(s1)
        self.assertIn("4/4 scenarios passed", text)
        self.assertIn("multi-bridge-split", text)
        self.assertIn("peel-chain-merge", text)

    def test_cli_run_json_and_out_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "tuner.json"
            rc = st.main(["run", "--json", "--out", str(out)])
            self.assertEqual(rc, 0)
            payload = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(payload["version"], st.TUNER_VERSION)
            self.assertEqual(payload["passedCount"], 4)

    def test_capture_slice_real_format_rpc_end_to_end(self) -> None:
        from reorg_guard import ProviderEndpoint, ProviderPool

        pool = ProviderPool([ProviderEndpoint("mock-node", "https://rpc.example", priority=0)])
        tx_native = "0x" + "1" * 64
        tx_erc20 = "0x" + "2" * 64
        tx_reverted = "0x" + "3" * 64
        alice = "0x" + "a" * 40
        bob = "0x" + "b" * 40
        usdc = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"
        erc20_log = {
            "address": usdc,
            "topics": [
                "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
                "0x" + "0" * 24 + alice[2:],
                "0x" + "0" * 24 + bob[2:],
            ],
            "data": "0x" + f"{250_000_000:064x}",
            "transactionHash": tx_erc20,
            "blockNumber": hex(20_000_001),
            "transactionIndex": hex(1),
            "logIndex": hex(5),
            "removed": False,
        }
        # ERC-721 Transfer shares topic0 but has 4 topics (must be skipped safely).
        erc721_log = {
            "address": "0x" + "c" * 40,
            "topics": [
                "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
                "0x" + "0" * 24 + alice[2:],
                "0x" + "0" * 24 + bob[2:],
                "0x" + f"{99:064x}",
            ],
            "data": "0x",
            "transactionHash": tx_erc20,
            "blockNumber": hex(20_000_001),
            "transactionIndex": hex(1),
            "logIndex": hex(6),
            "removed": False,
        }

        def fake_rpc(_ep: ProviderEndpoint, method: str, params: list) -> object:
            if method == "eth_getBlockByNumber":
                bn = int(params[0], 0)
                txs = []
                if bn == 20_000_001:
                    txs = [
                        {"hash": tx_native, "from": alice, "to": bob, "value": hex(10**18), "transactionIndex": hex(0), "blockNumber": hex(bn)},
                        {"hash": tx_reverted, "from": alice, "to": bob, "value": hex(5 * 10**18), "transactionIndex": hex(2), "blockNumber": hex(bn)},
                    ]
                return {"number": hex(bn), "hash": "0x" + f"{bn:064x}", "parentHash": "0x" + f"{bn - 1:064x}", "timestamp": hex(1_735_000_000), "transactions": txs}
            if method == "eth_getLogs":
                return [erc20_log, erc721_log]
            if method == "eth_getTransactionReceipt":
                if params[0] == tx_reverted:
                    return {"transactionHash": tx_reverted, "blockNumber": hex(20_000_001), "transactionIndex": hex(2), "status": "0x0", "from": alice, "to": bob, "logs": []}
                return {"transactionHash": params[0], "blockNumber": hex(20_000_001), "transactionIndex": hex(1), "status": "0x1", "from": alice, "to": usdc, "logs": [erc20_log, erc721_log]}
            raise AssertionError(method)

        captured = sp.capture_slice(
            {1: pool},
            [{"chainId": 1, "fromBlock": 20_000_001, "toBlock": 20_000_001, "logFilter": {"topics": [["0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"]]}, "txHashes": [tx_reverted]}],
            rpc_call=fake_rpc,
            include_native_transfers=True,
            include_erc20_transfers=True,
        )
        ch = captured["chains"]["1"]
        self.assertEqual(ch["captureMeta"]["nativeTransferCount"], 1)  # reverted tx excluded
        self.assertEqual(ch["captureMeta"]["erc20TransferCount"], 1)   # deduped + ERC-721 skipped
        self.assertEqual(ch["captureMeta"]["skippedNonErc20Transfers"], 1)
        self.assertEqual(ch["captureMeta"]["revertedTxs"], 1)
        assets = {t["asset"]: t["raw"] for t in ch["transfers"]}
        self.assertEqual(assets["ETH"], str(10**18))
        self.assertEqual(assets[usdc], "250000000")


if __name__ == "__main__":
    unittest.main()
