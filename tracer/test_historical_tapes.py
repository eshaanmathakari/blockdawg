"""Receipt replay and transport fault injection, with no live network dependency."""

import os
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from tracer.dag_schema import canonical
from tracer.field_replay import scorecard
from tracer.freeze_packet import build_packet
from tracer.historical_tapes import TAPES, observations, replay
from tracer.live_orchestrator import Client
from tracer.provider_pool import ProviderPool
from tracer.verify_freeze_packet import verify


class HistoricalTests(unittest.TestCase):
    def test_field_tapes_are_disjoint_verified_and_offline(self):
        with patch(
            "tracer.live_orchestrator._request",
            side_effect=AssertionError("network access"),
        ):
            card = scorecard()
            self.assertEqual(canonical(card), canonical(scorecard()))
        self.assertEqual(card["synthetic_scenarios"], card["cases"])
        self.assertEqual(
            {c["id"] for c in card["historical_verified_tapes"]}, set(TAPES)
        )
        for case in card["historical_verified_tapes"]:
            self.assertEqual(case["provenance_class"], "historical_verified")
            self.assertTrue(
                case["reproducible"]
                and case["fifo_conserved"]
                and case["haircut_conserved"]
            )
            self.assertEqual(case["tape_sha256"], TAPES[case["id"]][2])
        for case in card["synthetic_scenarios"]:
            self.assertEqual(case["provenance_class"], "synthetic_fixture")

    def test_raw_and_packet_tamper(self):
        with (
            patch("pathlib.Path.read_text", return_value="[]"),
            self.assertRaisesRegex(ValueError, "SHA-256"),
        ):
            observations("ltc")
        for key in TAPES:
            packet = build_packet(replay(key))
            verify(packet)
            packet["packet_id"] += "x"
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                verify(packet)

    def test_real_paths(self):
        swaps = replay("uniswap")["edges"]
        self.assertEqual(swaps[0]["metadata"]["amount_out_raw"], "13121619603")
        self.assertEqual(swaps[1]["metadata"]["amount_out_raw"], "14046404724")
        self.assertEqual(swaps[-1]["raw_amount"], "347307203")
        self.assertEqual(replay("across")["edges"][-1]["chain_id"], 8453)
        self.assertTrue(replay("ltc")["summary"]["unresolved_bridges"])


@patch.dict(os.environ, {}, clear=True)
class InjectedTransportTests(unittest.TestCase):
    def test_http_faults_are_visible_and_replay_without_network(self):
        for fault in (
            HTTPError("rpc", 429, "", {}, None),
            HTTPError("rpc", 503, "", {}, None),
            TimeoutError(),
        ):
            pool = ProviderPool(threshold=1)
            client = Client(2, lambda: False, pool=pool)
            with patch(
                "tracer.live_orchestrator._request",
                side_effect=[fault, {"result": "0x123"}],
            ) as network:
                self.assertEqual(client.rpc(1, "eth_blockNumber", []), "0x123")
                offline = Client(2, lambda: False, replay=client.tape)
                self.assertEqual(offline.rpc(1, "eth_blockNumber", []), "0x123")
                self.assertEqual(network.call_count, 2)
            self.assertTrue(client.failures)
            self.assertEqual(client.failures, offline.failures)
            self.assertEqual(client.remaining, 0)
            self.assertTrue(
                any(p["state"] == "open" for p in pool.health()["providers"])
            )

    def test_truncated_page_retries_and_retains_gap(self):
        client = Client(2, lambda: False, pool=ProviderPool())
        sample = observations("ethereum")[0]
        row = dict(sample["tx"], timeStamp=sample["timestamp"])
        partial = {"result": [], "truncated": True}
        with patch(
            "tracer.live_orchestrator._request",
            side_effect=[partial, {"result": [row]}],
        ):
            self.assertEqual(
                client.history(1, row["from"], "ETH", 1, None), ([row], False)
            )
        self.assertEqual(client.failures[0]["reason"], "truncated_page")
