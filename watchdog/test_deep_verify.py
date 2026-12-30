"""Offline deterministic unit tests for watchdog Layer 3, replay benchmark, and CLI."""

from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest

from watchdog.bytecode import extract_features
from watchdog.cli import build_parser, main
from watchdog.deep_verify import (
    TRANSFER_TOPIC0,
    DeepVerifier,
    _extract_inflows,
    _parse_erc20_transfers,
)
from watchdog.models import DeploymentEvent, RiskSignal, TriageVerdict
from watchdog.replay_benchmark import run_replay_benchmark, write_summary

TORNADO_ROUTER = "0xd90e2f925da726b50c4ed8d0fb90ad053324f31b"
EULER_MAIN = "0x27182842e098f60e3d576794a5bffb0777e025d3"
AAVE_V2 = "0x7d2768de32b0b80b7a3454c06bdac94a69ddc7a9"


class _FakeRpcClient:
    def __init__(self, balances: dict[tuple[str, int], int] | None = None, urls: list[str] | None = None) -> None:
        self._balances = {
            (addr.lower(), blk): val for (addr, blk), val in (balances or {}).items()
        }
        self.rpc_urls = urls or ["https://mock-rpc.local"]

    def call(self, method: str, params: list[object]) -> str:
        if method == "eth_getBalance":
            addr = str(params[0]).lower()
            blk_hex = str(params[1])
            blk = int(blk_hex, 16)
            return hex(self._balances.get((addr, blk), 0))
        raise ValueError(f"Unexpected RPC method {method}")


def _pad_topic_addr(addr: str) -> str:
    return "0x" + addr.lower().removeprefix("0x").rjust(64, "0")


def _make_event(
    *,
    block_number: int = 16817994,
    deployer: str = "0x5f259d0b76665c337c6104145894f4d1d2758b8c",
    contract: str = "0xebc29199c817dc47ba12e3f86102564d640cbf99",
    deployer_nonce: int = 0,
    deploy_logs: tuple[dict[str, object], ...] = (),
) -> DeploymentEvent:
    code = "0x63920f5c8473" + EULER_MAIN[2:] + "ff"
    return DeploymentEvent(
        chain="ethereum",
        chain_id=1,
        block_number=block_number,
        block_timestamp=1678701000,
        tx_hash="0x" + "ab" * 32,
        tx_index=1,
        deployer=deployer,
        contract_address=contract,
        creation_bytecode=code,
        deployed_bytecode=code,
        deployer_nonce=deployer_nonce,
        deployer_balance_wei=str(2 * 10**18),
        deploy_logs=deploy_logs,
    )


def _make_triage(score: int = 55, label: str = "SUSPICIOUS") -> TriageVerdict:
    return TriageVerdict(
        label=label,
        score=score,
        signals=(RiskSignal(code="FLASHLOAN_CALLBACK", weight=30, detail="matched executeOperation"),),
        matched_protocols=(
            {"address": EULER_MAIN, "name": "Euler Finance", "category": "lending", "source": "https://example.com"},
        ),
        feature_vector={"code_size": 26},
        feature_sha256="0" * 64,
        scorer_id="blockdawg-heuristic-v1",
    )


class TestHelpers(unittest.TestCase):
    def test_extract_inflows_filters_creations_errors_and_future_blocks(self) -> None:
        target = "0x5f259d0b76665c337c6104145894f4d1d2758b8c"
        rows = [
            # Valid inflow
            {"from": TORNADO_ROUTER, "to": target, "value": "1000", "blockNumber": "100", "transactionIndex": "1", "hash": "0x1", "isError": "0", "contractAddress": ""},
            # Contract creation (Routescan sets to = contractAddress)
            {"from": "0x" + "1" * 40, "to": target, "value": "5000", "blockNumber": "99", "transactionIndex": "0", "hash": "0x2", "isError": "0", "contractAddress": target},
            # Failed tx
            {"from": TORNADO_ROUTER, "to": target, "value": "9999", "blockNumber": "98", "transactionIndex": "0", "hash": "0x3", "isError": "1", "contractAddress": ""},
            # Zero value
            {"from": TORNADO_ROUTER, "to": target, "value": "0", "blockNumber": "97", "transactionIndex": "0", "hash": "0x4", "isError": "0", "contractAddress": ""},
            # Future block
            {"from": TORNADO_ROUTER, "to": target, "value": "5000", "blockNumber": "105", "transactionIndex": "0", "hash": "0x5", "isError": "0", "contractAddress": ""},
        ]
        inflows = _extract_inflows(rows, target, max_block=100)
        self.assertEqual(len(inflows), 1)
        self.assertEqual(inflows[0]["tx_hash"], "0x1")
        self.assertEqual(inflows[0]["value_wei"], "1000")

    def test_parse_erc20_transfers(self) -> None:
        deployer = "0x5f259d0b76665c337c6104145894f4d1d2758b8c"
        token = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"
        logs = (
            {
                "address": token,
                "topics": [TRANSFER_TOPIC0, _pad_topic_addr(AAVE_V2), _pad_topic_addr(deployer)],
                "data": hex(123456789),
                "logIndex": "0x2",
            },
            # Non-Transfer topic ignored
            {
                "address": token,
                "topics": ["0x" + "00" * 32, _pad_topic_addr(AAVE_V2), _pad_topic_addr(deployer)],
                "data": hex(1),
                "logIndex": "0x3",
            },
            # ERC-721-style empty data ignored
            {
                "address": token,
                "topics": [TRANSFER_TOPIC0, _pad_topic_addr(AAVE_V2), _pad_topic_addr(deployer), "0x" + "01" * 32],
                "data": "0x",
                "logIndex": "0x4",
            },
        )
        transfers = _parse_erc20_transfers(logs)
        self.assertEqual(len(transfers), 1)
        self.assertEqual(transfers[0]["token"], token)
        self.assertEqual(transfers[0]["from"], AAVE_V2)
        self.assertEqual(transfers[0]["to"], deployer)
        self.assertEqual(transfers[0]["amount_raw"], "123456789")


class TestDeepVerifier(unittest.TestCase):
    def test_hop1_mixer_and_same_block_funding_and_value_extraction(self) -> None:
        event = _make_event(
            block_number=16817994,
            deploy_logs=(
                {
                    "address": AAVE_V2,
                    "topics": [TRANSFER_TOPIC0, _pad_topic_addr(EULER_MAIN), _pad_topic_addr("0xebc29199c817dc47ba12e3f86102564d640cbf99")],
                    "data": hex(500 * 10**6),
                    "logIndex": "0x0",
                },
            ),
        )
        features = extract_features(event.creation_bytecode, event.deployed_bytecode)
        triage = _make_triage(score=55, label="SUSPICIOUS")

        def fake_fetch(action: str, address: str, start: int, end: int):
            if action == "txlist" and address.lower() == event.deployer.lower():
                return (
                    [
                        {
                            "from": TORNADO_ROUTER,
                            "to": event.deployer,
                            "value": str(10**18),
                            "blockNumber": "16817994",
                            "transactionIndex": "0",
                            "hash": "0xaaa",
                            "isError": "0",
                        }
                    ],
                    "ok",
                    "",
                )
            return ([], "empty", "")

        rpc = _FakeRpcClient(
            balances={
                (event.deployer, 16817993): 10**18,
                (event.deployer, 16817994): 2 * 10**18,
                (event.contract_address, 16817994): 2 * 10**18,
            }
        )
        verifier = DeepVerifier(rpc, index_fetch=fake_fetch, run_fork=False)
        res = verifier.verify(event, features, triage)

        codes = {s.code for s in res.funding_risk_signals}
        self.assertIn("MIXER_FUNDED_DEPLOYER", codes)
        self.assertIn("SAME_BLOCK_FUND_AND_DEPLOY", codes)
        self.assertIn("CONSTRUCTOR_VALUE_EXTRACTION", codes)
        self.assertEqual(res.final_label, "CRITICAL")
        self.assertEqual(res.final_score, 100)  # clamped
        self.assertEqual(res.fork_simulation["mode"], "archive_state_diff")
        self.assertEqual(len(res.deploy_tx_token_flows), 1)
        proto_addrs = {p["address"] for p in res.target_protocols}
        self.assertIn(EULER_MAIN, proto_addrs)
        self.assertIn(AAVE_V2, proto_addrs)
        self.assertIn("mixer-funded", res.summary)

    def test_hop2_mixer_attribution(self) -> None:
        hop1 = "0x" + "12" * 20
        event = _make_event(block_number=16817994)
        features = extract_features(event.creation_bytecode, event.deployed_bytecode)
        triage = _make_triage(score=50, label="SUSPICIOUS")

        def fake_fetch(action: str, address: str, start: int, end: int):
            if action == "txlist" and address.lower() == event.deployer.lower():
                return (
                    [{"from": hop1, "to": event.deployer, "value": "500000000000000000", "blockNumber": "16817000", "transactionIndex": "0", "hash": "0x1", "isError": "0"}],
                    "ok",
                    "",
                )
            if action == "txlistinternal" and address.lower() == hop1:
                return (
                    [{"from": TORNADO_ROUTER, "to": hop1, "value": "1000000000000000000", "blockNumber": "16816000", "transactionIndex": "0", "hash": "0x2", "isError": "0"}],
                    "ok",
                    "",
                )
            return ([], "empty", "")

        verifier = DeepVerifier(_FakeRpcClient(), index_fetch=fake_fetch, run_fork=False)
        res = verifier.verify(event, features, triage)

        codes = {s.code for s in res.funding_risk_signals}
        self.assertIn("MIXER_FUNDED_DEPLOYER", codes)
        self.assertTrue(any(f["hop"] == 2 and f["address"] == TORNADO_ROUTER for f in res.deployer_funders))
        self.assertEqual(res.final_label, "CRITICAL")
        self.assertEqual(res.final_score, 85)

    def test_funder_history_unavailable_is_honest(self) -> None:
        event = _make_event()
        features = extract_features(event.creation_bytecode, event.deployed_bytecode)
        triage = _make_triage(score=55, label="SUSPICIOUS")

        def failing_fetch(action: str, address: str, start: int, end: int):
            return ([], "rate_limited", "HTTP 429")

        verifier = DeepVerifier(_FakeRpcClient(), index_fetch=failing_fetch, run_fork=False)
        res = verifier.verify(event, features, triage)

        codes = {s.code for s in res.funding_risk_signals}
        self.assertEqual(codes, {"FUNDER_HISTORY_UNAVAILABLE"})
        self.assertEqual(res.final_score, 55)
        self.assertEqual(res.final_label, "SUSPICIOUS")
        self.assertIn("funder history unavailable", res.summary)


class TestReplayAndCli(unittest.TestCase):
    def test_offline_replay_benchmark(self) -> None:
        summary = run_replay_benchmark(live=False)
        self.assertEqual(summary["mode"], "offline_benchmark")
        self.assertTrue(summary["threshold_parity_verified"])
        self.assertTrue(summary["as_of_cutoff_enforced"])
        m = summary["metrics"]
        self.assertEqual(m["attack_count"], 11)
        self.assertEqual(m["historical_attack_count"], 3)
        self.assertEqual(m["historical_pre_exploit_eligible_count"], 2)
        self.assertEqual(m["historical_post_exploit_count"], 1)
        self.assertEqual(m["generalization_attack_count"], 8)
        self.assertEqual(m["historical_pre_exploit_recall"], 1.0)
        self.assertEqual(m["generalization_recall"], 1.0)
        self.assertGreaterEqual(m["normal_deployment_count"], 25)
        self.assertLessEqual(m["false_positive_rate"], 0.15)
        self.assertIsNotNone(m["brier_score"])

    def test_write_summary_and_git_guard(self) -> None:
        summary = run_replay_benchmark(live=False)
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = os.path.join(tmpdir, "summary.json")
            write_summary(summary, out_path)
            with open(out_path, encoding="utf-8") as fh:
                loaded = json.load(fh)
            self.assertEqual(loaded["mode"], "offline_benchmark")
            with self.assertRaises(ValueError):
                write_summary(summary, os.path.join(tmpdir, ".git", "bad.json"))

    def test_cli_parser_and_offline_replay_eval(self) -> None:
        parser = build_parser()
        args = parser.parse_args(["scan-blocks", "--chain", "ethereum", "--from-block", "1", "--to-block", "2"])
        self.assertEqual(args.command, "scan-blocks")
        args2 = parser.parse_args(["inspect-tx", "--chain", "ethereum", "--tx", "0x" + "1" * 64])
        self.assertEqual(args2.command, "inspect-tx")
        args3 = parser.parse_args(["watch", "--chain", "ethereum", "--max-blocks", "3"])
        self.assertEqual(args3.command, "watch")

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main(["replay-eval"])
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["mode"], "offline_benchmark")
        self.assertEqual(payload["metrics"]["overall_attack_recall"], 1.0)


if __name__ == "__main__":
    unittest.main()
