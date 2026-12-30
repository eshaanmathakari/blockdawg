"""Offline unit tests for watchdog Layer 1 (models, evm_adapter, sinks)."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
import urllib.error

from watchdog import (
    CHAIN_CONFIGS,
    SCHEMA_VERSION,
    VERDICT_LEVELS,
    AlertSink,
    BytecodeFeatures,
    ChainAdapter,
    DeepVerification,
    DeploymentEvent,
    EvmChainAdapter,
    EvmRpcClient,
    EvmRpcError,
    JsonlSink,
    RiskSignal,
    StdoutSink,
    TriageVerdict,
    WebhookSink,
    build_alert,
    canonical_json,
    redact_url,
    resolve_rpc_urls,
    sha256_hex,
    verdict_rank,
)


def _sample_deployment() -> DeploymentEvent:
    return DeploymentEvent(
        chain="ethereum",
        chain_id=1,
        block_number=21000000,
        block_timestamp=1730000000,
        tx_hash="0x" + "ab" * 32,
        tx_index=3,
        deployer="0x" + "11" * 20,
        contract_address="0x" + "22" * 20,
        creation_bytecode="0x6080604052",
        deployed_bytecode="0x608060405200",
        deployer_nonce=0,
        deployer_balance_wei="1000000000000000000",
        deploy_status=1,
        deploy_gas_used=250000,
        deploy_logs=({"address": "0x" + "22" * 20, "topics": [], "data": "0x"},),
    )


def _sample_features() -> BytecodeFeatures:
    return BytecodeFeatures(
        code_sha256="c" * 64,
        code_size=6,
        creation_size=5,
        embedded_addresses=("0x" + "33" * 20,),
        selectors=("0x12345678",),
        matched_flashloan_selectors=("0x920f5c84",),
        has_delegatecall=True,
        has_selfdestruct=False,
        has_create2=False,
        has_callcode=False,
        is_eip1167_minimal_proxy=False,
        proxy_target=None,
        is_erc20_like=False,
        opcode_counts={"PUSH1": 2, "DELEGATECALL": 1},
    )


def _sample_triage(label: str = "SUSPICIOUS", score: int = 72) -> TriageVerdict:
    return TriageVerdict(
        label=label,
        score=score,
        signals=(RiskSignal(code="FLASHLOAN_SELECTOR", weight=35, detail="Matched executeOperation"),),
        matched_protocols=({"name": "aave-v3", "address": "0x" + "33" * 20},),
        feature_vector={"code_size": 6, "has_delegatecall": True, "chain": "ethereum"},
        feature_sha256="d" * 64,
        scorer_id="rule-v1",
    )


def _sample_deep(final_label: str = "CRITICAL", final_score: int = 91) -> DeepVerification:
    return DeepVerification(
        deployer_funders=({"address": "0x" + "44" * 20, "value_wei": "500000000000000000"},),
        funding_risk_signals=(RiskSignal(code="FRESH_FUNDER", weight=20, detail="Funded 1 block prior"),),
        target_protocols=({"name": "aave-v3", "address": "0x" + "33" * 20},),
        deploy_tx_token_flows=(),
        fork_simulation={"status": "skipped"},
        final_label=final_label,
        final_score=final_score,
        summary="High-risk fresh deployer targeting Aave v3",
    )


class TestModels(unittest.TestCase):
    def test_schema_and_verdict_levels(self) -> None:
        self.assertEqual(SCHEMA_VERSION, "watchdog-alert/1")
        self.assertEqual(VERDICT_LEVELS, ("BENIGN", "WATCH", "SUSPICIOUS", "CRITICAL"))
        self.assertEqual([verdict_rank(lvl) for lvl in VERDICT_LEVELS], [0, 1, 2, 3])
        with self.assertRaises(ValueError):
            verdict_rank("UNKNOWN")

    def test_canonical_json_rejects_nan_and_sorts_keys(self) -> None:
        self.assertEqual(canonical_json({"b": 1, "a": 2}), b'{"a":2,"b":1}')
        with self.assertRaises(ValueError):
            canonical_json({"x": float("nan")})

    def test_build_alert_digest_and_immutability(self) -> None:
        dep = _sample_deployment()
        feat = _sample_features()
        tri = _sample_triage()
        alert = build_alert(dep, feat, tri)

        d = alert.to_dict()
        digest = d.pop("alertSha256")
        self.assertEqual(digest, alert.alert_sha256)
        self.assertEqual(digest, sha256_hex(d))
        self.assertEqual(d["version"], SCHEMA_VERSION)
        self.assertIsNone(d["deep"])

        deep_alert = build_alert(dep, feat, tri, deep=_sample_deep())
        self.assertNotEqual(alert.alert_sha256, deep_alert.alert_sha256)
        dd = deep_alert.to_dict()
        dd_digest = dd.pop("alertSha256")
        self.assertEqual(dd_digest, sha256_hex(dd))

        with self.assertRaises(FrozenInstanceError):
            dep.block_number = 999  # type: ignore[misc]

    def test_protocols_runtime_checkable(self) -> None:
        adapter = EvmChainAdapter(client=EvmRpcClient(["https://example.invalid"]))
        self.assertIsInstance(adapter, ChainAdapter)
        self.assertIsInstance(StdoutSink(), AlertSink)


class _MockRpcTransport:
    def __init__(self, handler) -> None:
        self.handler = handler
        self.calls: list[tuple[str, object]] = []

    def __call__(self, url: str, payload: bytes, timeout: float) -> bytes:
        decoded = json.loads(payload.decode("utf-8"))
        self.calls.append((url, decoded))
        response = self.handler(url, decoded)
        return json.dumps(response).encode("utf-8")


class TestEvmAdapter(unittest.TestCase):
    def test_chain_configs_and_rpc_resolution(self) -> None:
        expected = {"ethereum": 1, "base": 8453, "arbitrum": 42161, "optimism": 10, "polygon": 137, "bsc": 56}
        for name, cid in expected.items():
            self.assertIn(name, CHAIN_CONFIGS)
            self.assertEqual(CHAIN_CONFIGS[name]["chain_id"], cid)
            self.assertGreaterEqual(len(CHAIN_CONFIGS[name]["rpcs"]), 2)

        self.assertEqual(
            resolve_rpc_urls("ethereum"),
            ("https://eth.drpc.org", "https://ethereum-rpc.publicnode.com"),
        )
        self.assertEqual(
            resolve_rpc_urls("ethereum", rpc_urls=["https://custom.rpc"]),
            ("https://custom.rpc",),
        )
        self.assertEqual(
            resolve_rpc_urls("base", rpc_source="alchemy", environ={"ALCHEMY_API_KEY": "secret123"}),
            ("https://base-mainnet.g.alchemy.com/v2/secret123",),
        )
        with self.assertRaises(ValueError):
            resolve_rpc_urls("ethereum", rpc_source="alchemy", environ={})

    def test_redact_url_strips_secrets(self) -> None:
        self.assertEqual(
            redact_url("https://eth-mainnet.g.alchemy.com/v2/my_super_secret?token=abc"),
            "https://eth-mainnet.g.alchemy.com/v2/<redacted>?<redacted>",
        )
        self.assertEqual(
            redact_url("https://user:pass@rpc.example.com:8545/path"),
            "https://<redacted>@rpc.example.com:8545/path",
        )

    def test_rpc_failover_and_redaction_on_failure(self) -> None:
        attempts: list[str] = []
        sleeps: list[float] = []

        def flaky(url: str, payload: bytes, timeout: float) -> bytes:
            attempts.append(url)
            if "primary" in url:
                raise urllib.error.URLError("boom")
            req = json.loads(payload.decode("utf-8"))
            return json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": "0x10"}).encode("utf-8")

        client = EvmRpcClient(
            ["https://primary.example/v2/TOPSECRET", "https://backup.example"],
            max_retries=1,
            backoff_seconds=0.1,
            transport=flaky,
            sleep_fn=sleeps.append,
        )
        self.assertEqual(client.call("eth_blockNumber", []), "0x10")
        self.assertEqual(len(attempts), 3)
        self.assertEqual(sleeps, [0.1])

        def always_fail(url: str, payload: bytes, timeout: float) -> bytes:
            raise urllib.error.URLError("down")

        failing = EvmRpcClient(
            ["https://primary.example/v2/TOPSECRET"],
            max_retries=0,
            transport=always_fail,
        )
        with self.assertRaises(EvmRpcError) as ctx:
            failing.call("eth_blockNumber", [])
        self.assertNotIn("TOPSECRET", str(ctx.exception))
        self.assertIn("<redacted>", str(ctx.exception))

    def test_get_block_deployments_filters_and_enriches(self) -> None:
        block_num = 21000000
        tx_ok = {
            "hash": "0x" + "aa" * 32,
            "to": None,
            "from": "0x" + "11" * 20,
            "input": "0x60806040",
            "transactionIndex": "0x1",
        }
        tx_reverted = {
            "hash": "0x" + "bb" * 32,
            "to": "0x",
            "from": "0x" + "55" * 20,
            "input": "0x60006000",
            "transactionIndex": "0x2",
        }
        tx_normal = {
            "hash": "0x" + "cc" * 32,
            "to": "0x" + "99" * 20,
            "from": "0x" + "88" * 20,
            "input": "0x",
            "transactionIndex": "0x0",
        }
        tx_bad_receipt = {
            "hash": "0x" + "dd" * 32,
            "to": "",
            "from": "0x" + "77" * 20,
            "input": "0x6001",
            "transactionIndex": "0x3",
        }

        def handler(url: str, req: object) -> object:
            if isinstance(req, dict):
                method = req["method"]
                if method == "eth_blockNumber":
                    return {"jsonrpc": "2.0", "id": req["id"], "result": hex(block_num)}
                if method == "eth_getBlockByNumber":
                    return {
                        "jsonrpc": "2.0",
                        "id": req["id"],
                        "result": {
                            "timestamp": hex(1730000123),
                            "transactions": [tx_normal, tx_ok, tx_reverted, tx_bad_receipt],
                        },
                    }
            assert isinstance(req, list)
            out = []
            for item in req:
                m, params = item["method"], item["params"]
                if m == "eth_getTransactionReceipt":
                    if params[0] == tx_ok["hash"]:
                        out.append(
                            {
                                "jsonrpc": "2.0",
                                "id": item["id"],
                                "result": {
                                    "status": "0x1",
                                    "contractAddress": "0x" + "22" * 20,
                                    "gasUsed": hex(123456),
                                    "logs": [{"topics": ["0x01"], "data": "0x"}],
                                },
                            }
                        )
                    elif params[0] == tx_reverted["hash"]:
                        out.append(
                            {
                                "jsonrpc": "2.0",
                                "id": item["id"],
                                "result": {
                                    "status": "0x0",
                                    "contractAddress": "0x" + "66" * 20,
                                    "gasUsed": hex(50000),
                                    "logs": [],
                                },
                            }
                        )
                    else:
                        out.append({"jsonrpc": "2.0", "id": item["id"], "error": {"code": -32000, "message": "boom"}})
                elif m == "eth_getCode":
                    out.append({"jsonrpc": "2.0", "id": item["id"], "result": "0x608060405200"})
                elif m == "eth_getTransactionCount":
                    self.assertEqual(params[1], hex(block_num - 1))
                    out.append({"jsonrpc": "2.0", "id": item["id"], "result": "0x0"})
                elif m == "eth_getBalance":
                    self.assertEqual(params[1], hex(block_num - 1))
                    out.append({"jsonrpc": "2.0", "id": item["id"], "result": hex(10**18 + 7)})
            return out

        adapter = EvmChainAdapter(client=EvmRpcClient(["https://mock.rpc"], transport=_MockRpcTransport(handler)))
        self.assertEqual(adapter.get_latest_block(), block_num)

        events = adapter.get_block_deployments(block_num)
        self.assertEqual(len(events), 1)
        ev = events[0]
        self.assertEqual(ev.chain, "ethereum")
        self.assertEqual(ev.chain_id, 1)
        self.assertEqual(ev.tx_hash, tx_ok["hash"])
        self.assertEqual(ev.contract_address, "0x" + "22" * 20)
        self.assertEqual(ev.deployed_bytecode, "0x608060405200")
        self.assertEqual(ev.deployer_nonce, 0)
        self.assertEqual(ev.deployer_balance_wei, str(10**18 + 7))
        self.assertEqual(ev.deploy_gas_used, 123456)
        self.assertEqual(len(adapter.last_errors), 1)
        self.assertEqual(adapter.last_errors[0]["stage"], "eth_getTransactionReceipt")

        adapter_inc = EvmChainAdapter(
            client=EvmRpcClient(["https://mock.rpc"], transport=_MockRpcTransport(handler)),
            include_reverted=True,
        )
        self.assertEqual(len(adapter_inc.get_block_deployments(block_num)), 2)

    def test_get_tx_deployment(self) -> None:
        tx_hash = "0x" + "ab" * 32

        def handler(url: str, req: object) -> object:
            if isinstance(req, dict) and req["method"] == "eth_getBlockByNumber":
                return {"jsonrpc": "2.0", "id": req["id"], "result": {"timestamp": hex(1730000555)}}
            assert isinstance(req, list)
            out = []
            for item in req:
                m = item["method"]
                if m == "eth_getTransactionByHash":
                    out.append(
                        {
                            "jsonrpc": "2.0",
                            "id": item["id"],
                            "result": {
                                "hash": tx_hash,
                                "to": None,
                                "from": "0x" + "11" * 20,
                                "input": "0x6080",
                                "transactionIndex": "0x4",
                                "blockNumber": hex(21000001),
                            },
                        }
                    )
                elif m == "eth_getTransactionReceipt":
                    out.append(
                        {
                            "jsonrpc": "2.0",
                            "id": item["id"],
                            "result": {
                                "status": "0x1",
                                "contractAddress": "0x" + "22" * 20,
                                "blockNumber": hex(21000001),
                                "gasUsed": hex(210000),
                                "logs": [],
                            },
                        }
                    )
                elif m == "eth_getCode":
                    out.append({"jsonrpc": "2.0", "id": item["id"], "result": "0x608000"})
                elif m == "eth_getTransactionCount":
                    out.append({"jsonrpc": "2.0", "id": item["id"], "result": "0x2"})
                elif m == "eth_getBalance":
                    out.append({"jsonrpc": "2.0", "id": item["id"], "result": hex(5000)})
            return out

        adapter = EvmChainAdapter(client=EvmRpcClient(["https://mock.rpc"], transport=_MockRpcTransport(handler)))
        ev = adapter.get_tx_deployment(tx_hash)
        self.assertIsNotNone(ev)
        assert ev is not None
        self.assertEqual(ev.block_number, 21000001)
        self.assertEqual(ev.block_timestamp, 1730000555)
        self.assertEqual(ev.deployer_nonce, 2)
        self.assertEqual(ev.deployer_balance_wei, "5000")


class TestSinks(unittest.TestCase):
    def test_jsonl_sink_permissions_and_git_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "alerts.jsonl"
            sink = JsonlSink(out_path, min_level="WATCH")
            benign = build_alert(_sample_deployment(), _sample_features(), _sample_triage("BENIGN", 5))
            suspicious = build_alert(_sample_deployment(), _sample_features(), _sample_triage("SUSPICIOUS", 75))
            sink.emit(benign)
            self.assertFalse(out_path.exists())
            sink.emit(suspicious)
            mode = stat.S_IMODE(os.stat(out_path).st_mode)
            self.assertEqual(mode, 0o600)
            lines = out_path.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 1)
            parsed = json.loads(lines[0])
            self.assertEqual(parsed["alertSha256"], suspicious.alert_sha256)

            with self.assertRaises(ValueError):
                JsonlSink(Path(tmp) / ".git" / "alerts.jsonl")

    def test_stdout_sink_summary_and_json(self) -> None:
        buf = io.StringIO()
        sink = StdoutSink(min_level="WATCH", stream=buf)
        sink.emit(build_alert(_sample_deployment(), _sample_features(), _sample_triage("BENIGN", 0)))
        self.assertEqual(buf.getvalue(), "")

        deep_alert = build_alert(_sample_deployment(), _sample_features(), _sample_triage("WATCH", 35), _sample_deep())
        sink.emit(deep_alert)
        out = buf.getvalue()
        self.assertIn("[CRITICAL]", out)
        self.assertIn("score=91", out)
        self.assertIn("(contextual:contextual_only)", out)
        self.assertIn("aave-v3", out)

        jbuf = io.StringIO()
        jsink = StdoutSink(min_level="WATCH", as_json=True, stream=jbuf)
        jsink.emit(deep_alert)
        self.assertEqual(json.loads(jbuf.getvalue())["alertSha256"], deep_alert.alert_sha256)

    def test_webhook_sink_validation_and_dry_run(self) -> None:
        with self.assertRaises(ValueError):
            WebhookSink("http://insecure.example/hook")
        with self.assertRaises(ValueError):
            WebhookSink("https://user:pass@example.com/hook")

        posted: list[tuple[str, bytes]] = []
        sink = WebhookSink(
            "https://alerts.example.com/hook",
            min_level="SUSPICIOUS",
            dry_run=True,
            poster=lambda url, payload, timeout: (posted.append((url, payload)) or 200),
        )
        sink.emit(build_alert(_sample_deployment(), _sample_features(), _sample_triage("WATCH", 30)))
        self.assertEqual(len(sink.recorded), 0)
        sink.emit(build_alert(_sample_deployment(), _sample_features(), _sample_triage("CRITICAL", 95)))
        self.assertEqual(len(sink.recorded), 1)
        self.assertEqual(len(posted), 0)

        live_sink = WebhookSink(
            "https://alerts.example.com/hook",
            min_level="SUSPICIOUS",
            dry_run=False,
            poster=lambda url, payload, timeout: (posted.append((url, payload)) or 200),
        )
        live_sink.emit(build_alert(_sample_deployment(), _sample_features(), _sample_triage("SUSPICIOUS", 70)))
        self.assertEqual(len(posted), 1)


if __name__ == "__main__":
    unittest.main()
