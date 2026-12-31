"""Pinned, offline replays of selected public EVM transactions.

Each JSON file holds reduced getTransactionByHash results, all receipt logs and
block timestamps. PublicNode Ethereum supplied Ethereum, Uniswap and THORChain.
Across used Ethereum BlockPI, mainnet.base.org and Across deposit/status.
Public reads on 2026-12-31. Token display decimals use public ERC20 decimals()
metadata. Replay indexes only captured transfers, never assuming full history.
"""

import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from .dag_engine import replay_dag
from .dag_schema import canonical, digest
from .freeze_packet import build_packet
from .live_orchestrator import TRANSFER, _int, run_live
from .open_labels import load_labels
from .verify_freeze_packet import verify

WETH = "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2"
USDC = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"
USDT = "0xdac17f958d2ee523a2206206994597c13d831ec7"
BASE_USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"
TOKENS = {
    WETH: ("WETH", 18),
    USDC: ("USDC", 6),
    USDT: ("USDT", 6),
    BASE_USDC: ("USDC", 6),
}

# Pins cover the original observations, independently of decoder or DAG versions.
TAPES = {
    "ethereum": (
        "Ethereum · two native transfers",
        "ETH",
        "d3e606471fc7886a1c899a9f2c7e7885dcd7ab316163740279d0cac53910b6d0",
    ),
    "uniswap": (
        "Uniswap V3 · WETH → USDC → USDT and onward transfer",
        WETH,
        "50c988b099c1e8c967b6ddaaa390104567bdb0aeac96bb651978090c7af8d780",
    ),
    "across": (
        "Across V3 · USDC from Ethereum to Base",
        USDC,
        "057f01d5c05d660429eddbb9c660586d6ed038e82805b1971fd66aae9468ad36",
    ),
    "ltc": (
        "THORChain · ETH deposit with unresolved Litecoin exit",
        "ETH",
        "49d4ce92b38abdb84a447f2806a26d5a9996d6904168a038c3d36d94ed48c7f5",
    ),
}


def observations(key):
    _, _, expected = TAPES[key]
    path = Path(__file__).with_name("historical_fixtures") / (key + ".json")
    samples = json.loads(path.read_text(encoding="utf-8"))
    if digest(samples) != expected:
        raise ValueError("historical tape SHA-256 mismatch")
    for sample in samples:
        tx, receipt = sample["tx"], sample["receipt"]
        if (
            _int(receipt["status"]) != 1
            or tx["hash"] != receipt["transactionHash"]
            or any(
                tx[k] != receipt[k]
                for k in ("blockHash", "blockNumber", "transactionIndex")
            )
            or any(
                log.get("removed")
                or any(
                    log[k] != receipt[k]
                    for k in (
                        "transactionHash",
                        "blockHash",
                        "blockNumber",
                        "transactionIndex",
                    )
                )
                for log in receipt["logs"]
            )
        ):
            raise ValueError("historical receipt mismatch")
    return samples


class _Offline:
    """Closed-world RPC adapter. An unexpected request fails the benchmark."""

    remaining = 100

    def __init__(self, samples):
        self.samples = samples
        self.failures = [
            {
                "chain_id": samples[0]["chain_id"],
                "address": "",
                "reason": "selected_receipts_only",
            }
        ]

    @staticmethod
    def cancelled():
        return False

    def read(self, url, payload=None):
        loc = urlsplit(url)
        if (
            loc.hostname == "app.across.to"
            and loc.path == "/api/deposit/status"
            and parse_qs(loc.query)
            == {"originChainId": ["1"], "depositId": ["1545019"]}
        ):
            return {
                "fillTx": "0x609cca40bb839a1a7ae8ce678852f40bb17309f4da2c036ff9907490f709eb69"
            }
        raise AssertionError("missing locator observation")

    def rpc(self, c, method, args):
        for sample in self.samples:
            tx = sample["tx"]
            if sample["chain_id"] != c:
                continue
            if method == "eth_getBlockByNumber" and args[0] == tx["blockNumber"]:
                return {
                    "hash": tx["blockHash"],
                    "timestamp": sample["timestamp"],
                    "number": tx["blockNumber"],
                }
            if (
                method == "eth_call"
                and args[0]["data"] == "0x313ce567"
                and args[1] == tx["blockNumber"]
            ):
                return hex(TOKENS[args[0]["to"]][1])
            if args[0] == tx["hash"]:
                if method == "eth_getTransactionByHash":
                    return tx
                if method == "eth_getTransactionReceipt":
                    return sample["receipt"]
        raise AssertionError(f"missing RPC observation {c} {method} {args}")

    def history(self, c, address, asset, start, end):
        rows = []
        for sample in self.samples:
            tx = sample["tx"]
            if sample["chain_id"] != c or not start <= _int(tx["blockNumber"]) <= (
                end or 2**64
            ):
                continue
            base = dict(tx, timeStamp=sample["timestamp"])
            if asset == "ETH":
                if address in (tx["from"], tx["to"]) and _int(tx["value"]):
                    rows.append(base)
                continue
            for log in sample["receipt"]["logs"]:
                topics = log["topics"]
                if log["address"] != asset or len(topics) != 3 or topics[0] != TRANSFER:
                    continue
                sender, recipient = ("0x" + topic[-40:] for topic in topics[1:])
                if address in (sender, recipient):
                    symbol, decimals = TOKENS[asset]
                    rows.append(
                        {
                            **base,
                            "from": sender,
                            "to": recipient,
                            "value": log["data"],
                            "contractAddress": asset,
                            "logIndex": log["logIndex"],
                            "tokenSymbol": symbol,
                            "tokenDecimal": str(decimals),
                        }
                    )
        return rows, False


def replay(key):
    samples = observations(key)
    seed = samples[0]
    request = {
        "chain_id": seed["chain_id"],
        "tx_hash": seed["tx"]["hash"],
        "asset": TAPES[key][1],
        "max_hops": 6,
    }
    client = _Offline(samples)
    return run_live(
        request, lambda *_: None, client.cancelled, client=client, labels=load_labels()
    )


def historical_verified_tapes():
    cases = []
    for key, (title, _, source_pin) in TAPES.items():
        dag = replay(key)
        packet = build_packet(dag)
        verify(packet)
        summary = dag["summary"]
        checks = summary["conservation_check"]
        txs = [
            {"chain_id": s["chain_id"], "tx_hash": s["tx"]["hash"]}
            for s in observations(key)
        ]
        edges = dag["edges"]
        expected = {
            "ethereum": ["native", "native"],
            "uniswap": ["dex_swap", "dex_swap", "erc20"],
            "across": ["erc20", "bridge_out", "bridge_in"],
            "ltc": ["native"],
        }[key]
        if (
            [e["tx_hash"] for e in edges] != [x["tx_hash"] for x in txs]
            or [e["leg_type"] for e in edges] != expected
            or (key == "ltc" and not summary["unresolved_bridges"])
        ):
            raise ValueError(f"incomplete historical replay: {key}")
        again = replay(key)
        cases.append(
            {
                "id": key,
                "title": title,
                "provenance_class": "historical_verified",
                "transactions": txs,
                "tape_sha256": source_pin,
                "normalized_tape_sha256": dag["tape_sha256"],
                "dag_sha256": dag["content_sha256"],
                "packet_sha256": packet["packet_sha256"],
                "fifo_conserved": checks["fifo_balanced"],
                "haircut_conserved": checks["haircut_balanced"],
                "reproducible": canonical(dag)
                == canonical(again)
                == canonical(replay_dag(dag["tape"]))
                and canonical(packet) == canonical(build_packet(again)),
                "coverage_gaps": summary["coverage_gaps"],
            }
        )
    return cases
