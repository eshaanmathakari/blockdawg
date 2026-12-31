"""Only deterministic clock and fake HTTP replies. No public requests."""

import json
import os
import unittest
from unittest.mock import patch

from tracer.live_orchestrator import TRANSFER, Client, run_live
from tracer.provider_pool import Gap, ProviderPool, providers


@patch.dict(os.environ, {}, clear=True)
class ProviderTests(unittest.TestCase):
    def test_chain_registry_and_private_modes(self):
        pool = ProviderPool()
        with patch.dict(
            os.environ,
            dict(
                ALCHEMY_API_KEY="PRIVATE123",
                ETHERSCAN_API_KEY="PRIVATE456",
                BLOCKDAWG_RPC_ETH="https://PRIVATE.example",
            ),
        ):
            for chain in (1, 42161, 8453, 137, 56):
                indexes = list(providers(chain, "indexer"))
                names = ["routescan", "blockscout", "etherscan", "alchemy_transfers"]
                if chain == 56:
                    names.remove("blockscout")
                self.assertEqual([p.provider for p in indexes], names)
                self.assertEqual(
                    [p.mode for p in indexes],
                    ["keyless"] * (len(names) - 2) + ["keyed", "keyed"],
                )
            rpc = list(providers(1, "rpc"))
            self.assertEqual(
                [p.provider for p in rpc],
                ["configured", "alchemy", "drpc", "publicnode"],
            )
            client = Client(3, lambda: False, pool=pool)
            with patch(
                "tracer.live_orchestrator._request",
                side_effect=[
                    OSError("PRIVATE123"),
                    {"result": {"secret": "PRIVATE123"}},
                    {"result": "0xf"},
                ],
            ):
                self.assertEqual(client.rpc(1, "eth_blockNumber", []), "0xf")
            self.assertNotIn("PRIVATE", json.dumps([pool.health(), client.tape]))
            self.assertEqual(sum(r["errors"] for r in pool.health()["providers"]), 2)

    def test_rate_window_and_single_recovery_probe(self):
        t = 0
        pool = ProviderPool(
            clock=lambda: t,
            jitter=lambda: 0,
            burst=1,
            rate=2,
            threshold=2,
            window=5,
            cooldown=8,
        )
        p = next(providers(1, "rpc"))

        def state():
            return next(
                row["state"]
                for row in pool.health()["providers"]
                if row["chain_id"] == 1 and row["provider"] == p.provider
            )

        pool.acquire(p)
        pool.finish(p)
        with self.assertRaisesRegex(Gap, "local_rate_limit"):
            pool.acquire(p)
        for t in (1, 8, 9):
            self.assertEqual(state(), "closed")
            pool.acquire(p)
            pool.finish(p, "rate_limit")
            with self.assertRaises(Gap):
                pool.acquire(p)
        self.assertEqual(state(), "open")
        t = 17
        self.assertEqual(state(), "half_open")
        pool.acquire(p)
        with self.assertRaisesRegex(Gap, "circuit_open"):
            pool.acquire(p)
        pool.finish(p)
        self.assertEqual(state(), "closed")

    def test_full_job_replays_success_and_failed_requests(self):
        tx = {
            "hash": "0x" + "b" * 64,
            "blockNumber": "0x10",
            "from": "0x" + "1" * 40,
            "to": "0x" + "2" * 40,
            "blockHash": "0x" + "f" * 64,
            "value": "0x1",
        }
        receipt = dict(
            transactionHash=tx["hash"],
            blockHash=tx["blockHash"],
            blockNumber="0x10",
            logs=[],
            status=1,
        )
        block = dict(hash=tx["blockHash"], timestamp="0x12")
        req = dict(chain_id=1, tx_hash=tx["hash"])
        client = Client(7, lambda: False, pool=ProviderPool())
        with patch(
            "tracer.live_orchestrator._request",
            side_effect=[
                TimeoutError(),
                {"result": tx},
                {"result": receipt},
                {"result": block},
                {"result": [], "truncated": True},
                {"result": []},
            ],
        ) as http:
            live = run_live(req, lambda *_: None, client.cancelled, client=client)
            copied = Client(
                7, lambda: False, replay=json.loads(json.dumps(client.tape))
            )
            offline = run_live(req, lambda *_: None, copied.cancelled, client=copied)
            self.assertEqual(live, offline)
            self.assertEqual(client.remaining, copied.remaining)
            self.assertEqual(http.call_count, 6)
        self.assertTrue(live["edges"])
        self.assertIn(
            "truncated_page", [g["reason"] for g in live["summary"]["coverage_gaps"]]
        )
        with self.assertRaisesRegex(Gap, "replay_request_mismatch"):
            copied.rpc(1, "eth_blockNumber", [])

    def test_indexer_missing_erc20_position_is_receipt_bound(self):
        asset = "0x" + "6" * 40
        raw = {
            "from": "0x" + "1" * 40,
            "to": "0x" + "2" * 40,
            "hash": "0x" + "3" * 64,
            "value": "100",
            "blockNumber": "12",
            "timeStamp": "200",
            "tokenSymbol": "ABC",
            "tokenDecimal": "6",
            "contractAddress": asset,
        }
        log = {
            "topics": [
                TRANSFER,
                *["0x" + raw[k][2:].rjust(64, "0") for k in ("from", "to")],
            ],
            "address": asset,
            "data": hex(100),
            "logIndex": "0x11",
            "transactionHash": raw["hash"],
            "blockNumber": "0xc",
            "blockHash": "0x" + "5" * 64,
        }
        receipt = dict(log, transactionIndex=1, logs=[log], status=1)
        for count in (1, 2):
            client = Client(2, lambda: False, pool=ProviderPool())
            with patch(
                "tracer.live_orchestrator._request",
                side_effect=[
                    {"result": [raw]},
                    {"result": dict(receipt, logs=[log] * count)},
                ],
            ):
                page, full = client.history(1, raw["from"], asset, 1, 12)
            if count == 1:
                self.assertFalse(full)
                self.assertEqual(page[0]["logIndex"], "0x11")
            else:
                self.assertTrue(full)
                self.assertEqual(page, [])
                self.assertEqual(
                    client.failures[0]["reason"], "ambiguous_token_log_index"
                )

    def test_cancelled_and_exhausted_never_issue_another_request(self):
        client = Client(1, lambda: False, pool=ProviderPool())
        with patch(
            "tracer.live_orchestrator._request", side_effect=TimeoutError()
        ) as http:
            with self.assertRaises(Gap):
                client.rpc(1, "eth_blockNumber", [])
            with self.assertRaisesRegex(Gap, "budget_exhausted"):
                client.rpc(1, "eth_blockNumber", [])
            with self.assertRaisesRegex(Gap, "cancelled"):
                Client(1, lambda: True).rpc(1, "eth_blockNumber", [])
            self.assertEqual(http.call_count, 1)

    def test_keyed_transfer_fallback_is_bidirectional_and_uses_only_raw(self):
        address = "0x" + "2" * 40
        txhash = "0x" + "b" * 64
        asset = "0x" + "7" * 40
        transfer = {
            "blockNum": "0x10",
            "uniqueId": txhash + ":log:4",
            "hash": txhash,
            "asset": "XYZ",
            "value": 1.25,
            "rawContract": {"value": "0x7d", "decimal": "0x2", "address": asset},
            "metadata": {"blockTimestamp": "2026-01-01T00:00:00Z"},
            "from": "0x" + "1" * 40,
            "to": address,
        }
        with patch.dict(
            os.environ,
            {"ETHERSCAN_API_KEY": "hidden123", "ALCHEMY_API_KEY": "hidden456"},
        ):
            client = Client(5, lambda: False, pool=ProviderPool())
            with patch(
                "tracer.live_orchestrator._request",
                side_effect=[
                    TimeoutError(),
                    TimeoutError(),
                    {"result": "Max rate limit reached"},
                    {"result": {"transfers": []}},
                    {"result": {"transfers": [transfer]}},
                ],
            ) as net:
                page, full = client.history(1, address, asset, 12, 16)
                self.assertEqual(net.call_count, 5)
                self.assertIn("chainid=1", net.call_args_list[2].args[0])
                for i, key in ((3, "fromAddress"), (4, "toAddress")):
                    self.assertEqual(
                        net.call_args_list[i].args[1]["params"][0][key], address
                    )
                self.assertEqual(page[0]["logIndex"], "4")
                self.assertEqual(page[0]["value"], "0x7d")
                self.assertFalse(full)
                self.assertNotIn("hidden", json.dumps(client.tape))
                self.assertNotIn("1.25", json.dumps(client.tape))

    def test_truncated_page_followed_by_empty_does_not_erase_known_payment(self):
        row = {
            "from": "0x" + "a" * 40,
            "to": "0x" + "b" * 40,
            "value": "100",
            "hash": "0x" + "e" * 64,
            "blockNumber": "40",
            "timeStamp": "100",
        }
        client = Client(2, lambda: False, pool=ProviderPool())
        with patch(
            "tracer.live_orchestrator._request",
            side_effect=[{"result": [row], "truncated": True}, {"result": []}],
        ):
            self.assertEqual(client.history(1, row["to"], "ETH", 1, 50), ([row], True))
        self.assertEqual(
            [x["reason"] for x in client.failures],
            ["truncated_page", "indexer_disagreement"],
        )

    def test_equal_length_conflicting_pages_keep_both_payments_and_cursor(self):
        first = {
            "from": "0x" + "a" * 40,
            "to": "0x" + "b" * 40,
            "value": "100",
            "hash": "0x" + "c" * 64,
            "blockNumber": "2",
            "timeStamp": "100",
        }
        second = dict(first, hash="0x" + "d" * 64)
        client = Client(2, lambda: False, pool=ProviderPool())
        with patch(
            "tracer.live_orchestrator._request",
            side_effect=[{"result": [first], "truncated": True}, {"result": [second]}],
        ):
            self.assertEqual(
                client.history(1, first["to"], "ETH", 2, 2), ([first, second], True)
            )
        self.assertEqual(client.tape[0]["attempts"][0]["response"], [first])
        self.assertEqual(client.failures[-1]["reason"], "indexer_disagreement")
        replay = Client(2, lambda: False, replay=client.tape)
        self.assertEqual(
            replay.history(1, first["to"], "ETH", 2, 2), ([first, second], True)
        )
        self.assertEqual(replay.failures, client.failures)
