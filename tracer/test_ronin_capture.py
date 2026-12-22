"""Offline deterministic unit tests for tracer/ronin_capture.py (pure stdlib, no network)."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

_TRACER_DIR = str(Path(__file__).resolve().parent)
if _TRACER_DIR not in sys.path:
    sys.path.insert(0, _TRACER_DIR)

import ronin_capture as rc


def hx32(n: int) -> str:
    return "0x" + f"{n:064x}"


def addr(n: int) -> str:
    return "0x" + f"{n:040x}"


class RoninCaptureTests(unittest.TestCase):
    def test_bfs_crawl_terminal_and_contract_stops_and_exact_ints(self) -> None:
        bridge = rc.RONIN_BRIDGE_CONTRACT
        seed = rc.RONIN_EXPLOITER
        hop1 = addr(0x1111)
        hop2 = addr(0x2222)
        unknown_contract = addr(0x3333)
        tornado_router = "0xd90e2f925da726b50c4ed8d0fb90ad053324f31b"
        usdc = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"
        seed_eth_tx = hx32(0x101)
        seed_usdc_tx = hx32(0x102)
        gas_tx = hx32(0x100)

        data: dict[tuple[str, str], list[dict]] = {
            ("txlist", seed): [
                # Small prior gas funding tx must NOT be chosen as primary seedTx.
                {"hash": gas_tx, "blockNumber": "14442778", "transactionIndex": "1", "from": addr(0x9999), "to": seed, "value": str(10**18), "gasUsed": "21000", "gasPrice": "100", "isError": "0", "txreceipt_status": "1"},
                # Forward 100 ETH to hop1, 10 ETH to unknown_contract.
                {"hash": hx32(0x201), "blockNumber": "14442900", "transactionIndex": "0", "from": seed, "to": hop1, "value": str(100 * 10**18), "gasUsed": "21000", "gasPrice": "200", "isError": "0", "txreceipt_status": "1"},
                {"hash": hx32(0x202), "blockNumber": "14442901", "transactionIndex": "0", "from": seed, "to": unknown_contract, "value": str(10 * 10**18), "gasUsed": "21000", "gasPrice": "200", "isError": "0", "txreceipt_status": "1"},
                # Reverted tx must be skipped.
                {"hash": hx32(0x299), "blockNumber": "14442902", "transactionIndex": "0", "from": seed, "to": addr(0xDEAD), "value": str(50 * 10**18), "gasUsed": "21000", "gasPrice": "200", "isError": "1", "txreceipt_status": "0"},
            ],
            ("txlistinternal", seed): [
                {"hash": seed_eth_tx, "blockNumber": "14442835", "transactionIndex": "0", "traceId": "23", "from": bridge, "to": seed, "value": str(173600 * 10**18), "isError": "0"},
            ],
            ("tokentx", seed): [
                {"hash": seed_usdc_tx, "blockNumber": "14442840", "transactionIndex": "9", "logIndex": "0", "from": bridge, "to": seed, "value": "25500000000000", "contractAddress": usdc},
            ],
            ("txlist", hop1): [
                {"hash": hx32(0x301), "blockNumber": "14443000", "transactionIndex": "2", "from": hop1, "to": hop2, "value": str(100 * 10**18), "gasUsed": "21000", "gasPrice": "300", "isError": "0", "txreceipt_status": "1"},
            ],
            ("txlist", hop2): [
                {"hash": hx32(0x401), "blockNumber": "14443100", "transactionIndex": "3", "from": hop2, "to": tornado_router, "value": str(100 * 10**18), "gasUsed": "100000", "gasPrice": "400", "isError": "0", "txreceipt_status": "1"},
            ],
        }

        fetched_actions: list[tuple[str, str]] = []

        def fake_index(action: str, address: str, _s: int, _e: int, _p: int, _o: int) -> tuple[list[dict], str, str]:
            fetched_actions.append((action, address))
            return data.get((action, address), []), "complete", ""

        def fake_rpc(method: str, params: list) -> tuple[object, str, str]:
            if method == "eth_getCode":
                return ("0x60806040" if params[0] == unknown_contract else "0x"), "complete", ""
            if method == "eth_getTransactionReceipt":
                return {"status": "0x1", "transactionHash": params[0]}, "complete", ""
            if method == "trace_transaction":
                return [{"action": {"value": hex(173600 * 10**18)}}], "complete", ""
            raise AssertionError(method)

        result = rc.capture_historical_slice(
            seed,
            14_442_000,
            14_900_000,
            index_fetch=fake_index,
            rpc_call=fake_rpc,
            max_hops=3,
            max_addresses=20,
            seed_tx_filter=[seed_eth_tx, seed_usdc_tx],
        )

        self.assertTrue(rc.verify_slice_pin(result))
        self.assertEqual(result["version"], rc.SLICE_VERSION)
        self.assertEqual(result["seedTx"], seed_eth_tx)
        self.assertEqual(result["seedBlock"], 14_442_835)
        self.assertEqual(len(result["seedTransfers"]), 2)
        self.assertEqual(result["crawlStats"]["ethToTornadoRaw"], str(100 * 10**18))
        # Tornado router and unknown contract must NOT be expanded via Routescan.
        self.assertFalse(any(a == tornado_router for _, a in fetched_actions))
        self.assertFalse(any(a == unknown_contract for _, a in fetched_actions))
        # Reverted tx to 0xDEAD must be excluded.
        self.assertFalse(any(t["to"] == addr(0xDEAD) for t in result["transfers"]))
        # Code hashes recorded for contracts.
        self.assertTrue(result["contractFlags"][unknown_contract])
        self.assertIn(unknown_contract, result["knownCodeHashes"])
        # Internal & token rows carry zero gasFeeWei (no double-counting).
        for t in result["transfers"]:
            self.assertIsInstance(t["raw"], str)
            if t["location"] != "outer":
                self.assertEqual(t["gasFeeWei"], "0")
        # Seed verification populated.
        self.assertTrue(result["seedVerification"][seed_eth_tx]["receiptOk"])
        self.assertEqual(result["seedVerification"][seed_eth_tx]["traceCount"], 1)

    def test_provider_provenance_and_unserved_accounts(self) -> None:
        seed = rc.RONIN_EXPLOITER
        hop_a = addr(0xAAAA)
        hop_b = addr(0xBBBB)

        def fake_index(action: str, address: str, _s: int, _e: int, _p: int, _o: int) -> tuple[list[dict], str, str]:
            if address == seed and action == "txlist":
                return [
                    {"hash": hx32(1), "blockNumber": "14442900", "transactionIndex": "0", "from": seed, "to": hop_a, "value": str(5 * 10**18), "gasUsed": "21000", "gasPrice": "1", "isError": "0", "txreceipt_status": "1"},
                    {"hash": hx32(2), "blockNumber": "14442901", "transactionIndex": "0", "from": seed, "to": hop_b, "value": str(5 * 10**18), "gasUsed": "21000", "gasPrice": "1", "isError": "0", "txreceipt_status": "1"},
                ], "complete", ""
            if address == seed and action == "tokentx":
                return [], "truncated", "page 1 hit offset limit 1000"
            if address == hop_a and action == "txlist":
                return [], "rate_limited", "HTTP 429"
            if address == hop_b and action == "txlistinternal":
                return [], "unserved_archive_limit", "HTTP 403"
            return [], "complete", ""

        res = rc.capture_historical_slice(
            seed, 14_442_000, 14_450_000,
            index_fetch=fake_index, rpc_call=None, max_hops=2,
        )
        self.assertTrue(rc.verify_slice_pin(res))
        unserved = {(u["address"], u["method"]): u["status"] for u in res["unservedAccounts"]}
        # tokentx truncation on seed is logged, while ETH hops still expanded!
        self.assertEqual(unserved[(seed, "tokentx")], "truncated")
        self.assertEqual(unserved[(hop_a, "txlist")], "rate_limited")
        self.assertEqual(unserved[(hop_b, "txlistinternal")], "unserved_archive_limit")
        self.assertEqual(res["crawlStats"]["addressesCrawled"], 3)
        self.assertEqual(res["crawlStats"]["unservedCount"], 3)

    def test_high_activity_cap_halts_expansion(self) -> None:
        seed = rc.RONIN_EXPLOITER
        hot_wallet = addr(0x7777)

        def fake_index(action: str, address: str, _s: int, _e: int, _p: int, _o: int) -> tuple[list[dict], str, str]:
            if address == seed and action == "txlist":
                return [
                    {"hash": hx32(1), "blockNumber": "14442900", "transactionIndex": "0", "from": seed, "to": hot_wallet, "value": str(10**18), "gasUsed": "21000", "gasPrice": "1", "isError": "0", "txreceipt_status": "1"},
                ], "complete", ""
            if address == hot_wallet and action == "txlist":
                return [
                    {"hash": hx32(10 + i), "blockNumber": "14442910", "transactionIndex": str(i), "from": hot_wallet, "to": addr(0x9000 + i), "value": str(10**18), "gasUsed": "21000", "gasPrice": "1", "isError": "0", "txreceipt_status": "1"}
                    for i in range(5)
                ], "complete", ""
            return [], "complete", ""

        res = rc.capture_historical_slice(
            seed, 14_442_000, 14_450_000,
            index_fetch=fake_index, rpc_call=None, max_hops=3, max_txs_per_address=3,
        )
        self.assertEqual(res["crawlStats"]["addressesStoppedHighActivity"], 1)
        self.assertEqual(res["crawlStats"]["addressesCrawled"], 2)

    def test_save_load_json_and_gzip_plus_tamper_rejection(self) -> None:
        res = rc.capture_historical_slice(
            rc.RONIN_EXPLOITER, 14_442_000, 14_450_000,
            index_fetch=lambda *_: ([], "complete", ""), rpc_call=None,
        )
        with tempfile.TemporaryDirectory() as tmp:
            p_json = Path(tmp) / "ronin.json"
            p_gz = Path(tmp) / "ronin.json.gz"
            pin1 = rc.save_historical_slice(res, p_json)
            pin2 = rc.save_historical_slice(res, p_gz)
            self.assertEqual(pin1, pin2)
            self.assertEqual(rc.load_historical_slice(p_json)["sliceSha256"], pin1)
            self.assertEqual(rc.load_historical_slice(p_gz)["sliceSha256"], pin2)

            tampered = dict(res, cutoffBlock=1)
            p_json.write_text(json.dumps(tampered), encoding="utf-8")
            with self.assertRaises(ValueError):
                rc.load_historical_slice(p_json)

    def test_value_ordered_min_expand_wei_and_extra_stops(self) -> None:
        seed = rc.RONIN_EXPLOITER
        small = addr(0x1001)
        big = addr(0x1002)
        dust = addr(0x1003)
        exchange = addr(0x2FAF)
        seen_order: list[str] = []

        def fake_index(action: str, address: str, _s: int, _e: int, _p: int, _o: int) -> tuple[list[dict], str, str]:
            if action == "txlist":
                seen_order.append(address)
            if address == seed and action == "txlist":
                return [
                    {"hash": hx32(1), "blockNumber": "14442900", "transactionIndex": "0", "from": seed, "to": dust, "value": str(10**14), "gasUsed": "21000", "gasPrice": "1", "isError": "0", "txreceipt_status": "1"},
                    {"hash": hx32(2), "blockNumber": "14442901", "transactionIndex": "0", "from": seed, "to": small, "value": str(10**18), "gasUsed": "21000", "gasPrice": "1", "isError": "0", "txreceipt_status": "1"},
                    {"hash": hx32(3), "blockNumber": "14442902", "transactionIndex": "0", "from": seed, "to": big, "value": str(500 * 10**18), "gasUsed": "21000", "gasPrice": "1", "isError": "0", "txreceipt_status": "1"},
                    {"hash": hx32(4), "blockNumber": "14442903", "transactionIndex": "0", "from": seed, "to": exchange, "value": str(1000 * 10**18), "gasUsed": "21000", "gasPrice": "1", "isError": "0", "txreceipt_status": "1"},
                ], "complete", ""
            return [], "complete", ""

        res = rc.capture_historical_slice(
            seed, 14_442_000, 15_305_000,
            index_fetch=fake_index, rpc_call=None,
            extra_stop_addresses=[exchange],
            actions=("txlist", "txlistinternal"),
            max_hops=4, max_addresses=2,
            min_expand_wei=10**16,
        )
        # Value-ordered heap visits big (500 ETH) before small (1 ETH), skips dust, stops at exchange.
        self.assertEqual(seen_order, [seed, big])
        self.assertEqual(res["crawlStats"]["skippedDustRecipients"], 1)
        self.assertEqual(res["crawlStats"]["addressesStoppedAtTerminal"], 1)
        # Dust transfer itself is STILL preserved on the seed account.
        self.assertTrue(any(t["to"] == dust for t in res["transfers"]))
        self.assertEqual(res["crawlStats"]["erc20TransfersCount"], 0)


if __name__ == "__main__":
    unittest.main()
