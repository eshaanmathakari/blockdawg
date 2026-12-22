"""Multi-scenario offline slice tuning harness and real-RPC capture CLI.

Pure Python 3.12 stdlib. Runs deterministic multi-chain benchmark scenarios
through ``slice_pack.replay_slice`` and ``score_replay`` to measure endpoint
precision/recall/F1, cross-chain bridge matching, DEX swap continuity, reorg
recovery, and replay latency. Also provides a CLI subcommand to capture real
historical EVM block windows into content-pinned ``blockchain-slice/1`` bundles.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any, Mapping, Sequence

_TRACER_DIR = str(Path(__file__).resolve().parent)
_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _TRACER_DIR not in sys.path:
    sys.path.insert(0, _TRACER_DIR)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

import bridge_correlate as bc
from first_responder import TRANSFER_TOPIC
from networks import NETWORKS
from reorg_guard import ProviderEndpoint, ProviderPool
from scanner.schema import Finding, build_scan_report, build_watchlist
import slice_pack as sp

TUNER_VERSION = "slice-tuner-summary/1"


def _hx32(n: int) -> str:
    return "0x" + f"{n:064x}"


def _addr(n: int) -> str:
    return "0x" + f"{n:040x}"


def _word_uint(n: int) -> str:
    return f"{n:064x}"


def _word_addr(a: str) -> str:
    return "0" * 24 + a.lower()[2:]


def _word_bytes32(b: str) -> str:
    low = b.lower()
    if low.startswith("0x"):
        low = low[2:]
    return low.zfill(64)


def _encode_dyn_bytes(payload: bytes) -> str:
    padded_len = ((len(payload) + 31) // 32) * 32
    return _word_uint(len(payload)) + payload.hex().ljust(padded_len * 2, "0")


def _encode_cctp_burn_body(burn_token: str, mint_recipient: str, amount: int, msg_sender: str) -> bytes:
    return (
        (0).to_bytes(4, "big")
        + bytes.fromhex(_word_addr(burn_token))
        + bytes.fromhex(_word_addr(mint_recipient))
        + amount.to_bytes(32, "big")
        + bytes.fromhex(_word_addr(msg_sender))
    )


def _make_service_registry(entries: list[tuple[int, str, str]]) -> dict[str, Any]:
    return {
        "version": "service-tiers/1",
        "maxAgeDays": 30,
        "entries": [
            {
                "chainId": cid,
                "address": address,
                "category": category,
                "tier": "post-incident-corroborated",
                "validFrom": "2024-01-01T00:00:00Z",
                "validUntil": "2027-01-01T00:00:00Z",
                "addressSource": {
                    "source": "https://example.org/disclosures/addr",
                    "pageSHA256": "a" * 64,
                    "observedAt": "2024-12-24T00:05:00Z",
                    "collectedAt": "2024-12-24T00:06:00Z",
                },
                "categorySource": {
                    "source": "https://example.org/disclosures/cat",
                    "pageSHA256": "b" * 64,
                    "observedAt": "2024-12-24T00:05:00Z",
                    "collectedAt": "2024-12-24T00:06:00Z",
                },
            }
            for cid, address, category in entries
        ],
        "revocations": [],
    }


def _make_oft_sent(guid: str, sender: str, dst_eid: int, sent: int, quoted: int, *, tx_n: int, block: int, bhash: str, log_index: int = 1) -> dict[str, Any]:
    return {
        "address": _addr(0xB001),
        "transactionHash": _hx32(tx_n),
        "blockNumber": hex(block),
        "blockHash": bhash,
        "transactionIndex": hex(0),
        "logIndex": hex(log_index),
        "removed": False,
        "topics": [bc.TOPIC_OFT_SENT, guid, "0x" + _word_addr(sender)],
        "data": "0x" + _word_uint(dst_eid) + _word_uint(sent) + _word_uint(quoted),
    }


def _make_oft_recv(guid: str, to_addr: str, src_eid: int, recv: int, *, tx_n: int, block: int, bhash: str, log_index: int = 1) -> dict[str, Any]:
    return {
        "address": _addr(0xB002),
        "transactionHash": _hx32(tx_n),
        "blockNumber": hex(block),
        "blockHash": bhash,
        "transactionIndex": hex(0),
        "logIndex": hex(log_index),
        "removed": False,
        "topics": [bc.TOPIC_OFT_RECEIVED, guid, "0x" + _word_addr(to_addr)],
        "data": "0x" + _word_uint(src_eid) + _word_uint(recv),
    }


def _make_across_deposit(dst_cid: int, deposit_id: int, depositor: str, token: str, in_amt: int, out_amt: int, recipient: str, *, tx_n: int, block: int, log_index: int = 2) -> dict[str, Any]:
    head = (
        _word_addr(token)
        + _word_addr(token)
        + _word_uint(in_amt)
        + _word_uint(out_amt)
        + _word_uint(1_735_000_000)
        + _word_uint(1_735_003_600)
        + _word_uint(0)
        + _word_addr(recipient)
        + _word_addr(_addr(0))
        + _word_uint(320)
    )
    return {
        "address": _addr(0xAC01),
        "transactionHash": _hx32(tx_n),
        "blockNumber": hex(block),
        "transactionIndex": hex(0),
        "logIndex": hex(log_index),
        "removed": False,
        "topics": [bc.TOPIC_ACROSS_V3_DEPOSITED, _hx32(dst_cid), _hx32(deposit_id), "0x" + _word_addr(depositor)],
        "data": "0x" + head + _encode_dyn_bytes(b""),
    }


def _make_across_fill(origin_cid: int, deposit_id: int, relayer: str, token: str, in_amt: int, out_amt: int, depositor: str, recipient: str, *, tx_n: int, block: int, log_index: int = 2) -> dict[str, Any]:
    msg_enc = _encode_dyn_bytes(b"")
    msg_offset = 12 * 32
    exec_offset = msg_offset + len(msg_enc) // 2
    exec_tuple = _word_addr(recipient) + _word_uint(128) + _word_uint(out_amt) + _word_uint(0) + _encode_dyn_bytes(b"")
    head = (
        _word_addr(token)
        + _word_addr(token)
        + _word_uint(in_amt)
        + _word_uint(out_amt)
        + _word_uint(origin_cid)
        + _word_uint(1_735_003_600)
        + _word_uint(0)
        + _word_addr(depositor)
        + _word_addr(recipient)
        + _word_addr(_addr(0))
        + _word_uint(msg_offset)
        + _word_uint(exec_offset)
    )
    return {
        "address": _addr(0xAC02),
        "transactionHash": _hx32(tx_n),
        "blockNumber": hex(block),
        "transactionIndex": hex(0),
        "logIndex": hex(log_index),
        "removed": False,
        "topics": [bc.TOPIC_ACROSS_V3_FILLED, _hx32(origin_cid), _hx32(deposit_id), "0x" + _word_addr(relayer)],
        "data": "0x" + head + msg_enc + exec_tuple,
    }


def _make_cctp_burn(nonce: int, burn_token: str, depositor: str, amount: int, recipient: str, dst_domain: int, *, tx_n: int, block: int, log_index: int = 3) -> dict[str, Any]:
    return {
        "address": _addr(0xCC01),
        "transactionHash": _hx32(tx_n),
        "blockNumber": hex(block),
        "transactionIndex": hex(0),
        "logIndex": hex(log_index),
        "removed": False,
        "topics": [bc.TOPIC_CCTP_DEPOSIT_FOR_BURN, _hx32(nonce), "0x" + _word_addr(burn_token), "0x" + _word_addr(depositor)],
        "data": "0x" + _word_uint(amount) + _word_addr(recipient) + _word_uint(dst_domain) + _word_bytes32(_addr(0xCC02)) + _word_bytes32(_addr(0)),
    }


def _make_cctp_recv(caller: str, nonce: int, src_domain: int, sender: str, body: bytes, *, tx_n: int, block: int, log_index: int = 1) -> dict[str, Any]:
    data = "0x" + _word_uint(src_domain) + _word_addr(sender) + _word_uint(96) + _encode_dyn_bytes(body)
    return {
        "address": _addr(0xCC03),
        "transactionHash": _hx32(tx_n),
        "blockNumber": hex(block),
        "transactionIndex": hex(0),
        "logIndex": hex(log_index),
        "removed": False,
        "topics": [bc.TOPIC_CCTP_MESSAGE_RECEIVED, "0x" + _word_addr(caller), _hx32(nonce)],
        "data": data,
    }


def _make_thorchain_deposit(vault: str, asset_addr: str, amount: int, memo: str, *, tx_n: int, block: int, log_index: int = 1) -> dict[str, Any]:
    data = "0x" + _word_uint(amount) + _word_uint(64) + _encode_dyn_bytes(memo.encode("utf-8"))
    return {
        "address": _addr(0x7001),
        "transactionHash": _hx32(tx_n),
        "blockNumber": hex(block),
        "transactionIndex": hex(0),
        "logIndex": hex(log_index),
        "removed": False,
        "topics": [bc.TOPIC_THORCHAIN_DEPOSIT, "0x" + _word_addr(vault), "0x" + _word_addr(asset_addr)],
        "data": data,
    }


def _scenario_multi_bridge_split() -> dict[str, Any]:
    """Scenario 1: CCTP + Across V3 + LayerZero OFT + THORChain across ETH, ARB, BASE."""
    ts = 1_735_000_000
    attacker = _addr(0xA101)
    router = _addr(0xD101)
    weth = _addr(0xC02A)
    usdc = _addr(0xA0B8)
    vault = _addr(0x7777)

    arb_oft_dest = _addr(0xE201)
    arb_tc_dest = _addr(0xE202)
    arb_cex = _addr(0xE203)
    base_across_dest = _addr(0xE301)
    base_cctp_dest = _addr(0xE302)
    base_cex = _addr(0xE303)

    guid = _hx32(0xAAA1)
    eth_tx_oft = 0x1101
    eth_tx_tc = 0x1102
    eth_tx_wrap = 0x1103
    eth_tx_across = 0x1104
    eth_tx_swap_usdc = 0x1105
    eth_tx_cctp = 0x1106

    cctp_amt = 30_000 * 10**6
    cctp_body = _encode_cctp_burn_body(usdc, base_cctp_dest, cctp_amt, _addr(0xCC01))

    body = {
        "version": sp.SLICE_VERSION,
        "seed": {
            "chainId": 1, "tx": _hx32(0x1001), "asset": "ETH", "recipient": attacker,
            "rawAmount": str(40 * 10**18), "blockNumber": 21_000_000, "blockTime": ts,
            "blockHash": _hx32(0x100), "parentHash": _hx32(0x0FF),
        },
        "serviceRegistry": _make_service_registry([
            (42161, arb_cex, "exchange"),
            (8453, base_cex, "exchange"),
        ]),
        "chains": {
            "1": {
                "chainId": 1,
                "headers": [
                    {"blockNumber": 21_000_001, "blockHash": _hx32(0x101), "parentHash": _hx32(0x100), "blockTime": ts + 12},
                    {"blockNumber": 21_000_002, "blockHash": _hx32(0x102), "parentHash": _hx32(0x101), "blockTime": ts + 24},
                    {"blockNumber": 21_000_003, "blockHash": _hx32(0x103), "parentHash": _hx32(0x102), "blockTime": ts + 36},
                ],
                "transfers": [
                    {"tx": _hx32(eth_tx_oft), "block": 21_000_001, "index": 0, "from": attacker, "to": _addr(0xB001), "asset": "ETH", "raw": str(10 * 10**18)},
                    {"tx": _hx32(eth_tx_tc), "block": 21_000_001, "index": 1, "from": attacker, "to": _addr(0x7001), "asset": "ETH", "raw": str(10 * 10**18)},
                    {"tx": _hx32(eth_tx_wrap), "block": 21_000_001, "index": 2, "from": attacker, "to": router, "asset": "ETH", "raw": str(10 * 10**18)},
                    {"tx": _hx32(eth_tx_swap_usdc), "block": 21_000_001, "index": 3, "from": attacker, "to": router, "asset": "ETH", "raw": str(10 * 10**18)},
                    {"tx": _hx32(eth_tx_across), "block": 21_000_002, "index": 0, "from": attacker, "to": _addr(0xAC01), "asset": weth, "raw": str(10 * 10**18)},
                    {"tx": _hx32(eth_tx_cctp), "block": 21_000_002, "index": 1, "from": attacker, "to": _addr(0xCC01), "asset": usdc, "raw": str(cctp_amt)},
                ],
                "conversions": [
                    {
                        "tx": _hx32(eth_tx_wrap), "block": 21_000_001, "index": 2, "blockHash": _hx32(0x101),
                        "holder": attacker, "inputAsset": "ETH", "inputWei": str(10 * 10**18),
                        "outputAsset": weth, "outputRaw": str(10 * 10**18), "router": router,
                    },
                    {
                        "tx": _hx32(eth_tx_swap_usdc), "block": 21_000_001, "index": 3, "blockHash": _hx32(0x101),
                        "holder": attacker, "inputAsset": "ETH", "inputWei": str(10 * 10**18),
                        "outputAsset": usdc, "outputRaw": str(cctp_amt), "router": router,
                    },
                ],
                "bridgeLogs": [
                    _make_oft_sent(guid, attacker, 30110, 10 * 10**18, 9_990_000_000_000_000_000, tx_n=eth_tx_oft, block=21_000_001, bhash=_hx32(0x101)),
                    _make_thorchain_deposit(vault, _addr(0), 10 * 10**18, f"=:ARB.ETH:{arb_tc_dest}", tx_n=eth_tx_tc, block=21_000_001),
                    _make_across_deposit(8453, 501, attacker, weth, 10 * 10**18, 9_980_000_000_000_000_000, base_across_dest, tx_n=eth_tx_across, block=21_000_002),
                    _make_cctp_burn(901, usdc, attacker, cctp_amt, base_cctp_dest, 6, tx_n=eth_tx_cctp, block=21_000_002),
                ],
                "branches": [],
            },
            "42161": {
                "chainId": 42161,
                "headers": [
                    {"blockNumber": 290_000_001, "blockHash": _hx32(0x201), "parentHash": _hx32(0x200), "blockTime": ts + 30},
                    {"blockNumber": 290_000_002, "blockHash": _hx32(0x202), "parentHash": _hx32(0x201), "blockTime": ts + 31},
                ],
                "transfers": [
                    {"tx": _hx32(0x2201), "block": 290_000_002, "index": 0, "from": arb_oft_dest, "to": arb_cex, "asset": "ETH", "raw": "9990000000000000000"},
                    {"tx": _hx32(0x2202), "block": 290_000_002, "index": 1, "from": arb_tc_dest, "to": arb_cex, "asset": "ETH", "raw": "9950000000000000000"},
                ],
                "conversions": [],
                "bridgeLogs": [
                    _make_oft_recv(guid, arb_oft_dest, 30101, 9_990_000_000_000_000_000, tx_n=0x2101, block=290_000_001, bhash=_hx32(0x201)),
                    {
                        "log": _make_thorchain_deposit(vault, _addr(0), 9_950_000_000_000_000_000, f"OUT:{_hx32(eth_tx_tc)[2:].upper()}", tx_n=0x2102, block=290_000_001),
                        "sender": arb_tc_dest,
                    },
                ],
                "branches": [],
            },
            "8453": {
                "chainId": 8453,
                "headers": [
                    {"blockNumber": 25_000_001, "blockHash": _hx32(0x301), "parentHash": _hx32(0x300), "blockTime": ts + 32},
                    {"blockNumber": 25_000_002, "blockHash": _hx32(0x302), "parentHash": _hx32(0x301), "blockTime": ts + 34},
                ],
                "transfers": [
                    {"tx": _hx32(0x3201), "block": 25_000_002, "index": 0, "from": base_across_dest, "to": base_cex, "asset": weth, "raw": "9980000000000000000"},
                    {"tx": _hx32(0x3202), "block": 25_000_002, "index": 1, "from": base_cctp_dest, "to": base_cex, "asset": "USDC", "raw": str(cctp_amt)},
                ],
                "conversions": [],
                "bridgeLogs": [
                    _make_across_fill(1, 501, _addr(0xF999), weth, 10 * 10**18, 9_980_000_000_000_000_000, attacker, base_across_dest, tx_n=0x3101, block=25_000_001),
                    _make_cctp_recv(_addr(0xF888), 901, 0, _addr(0xCC01), cctp_body, tx_n=0x3102, block=25_000_001),
                ],
                "branches": [],
            },
        },
        "groundTruth": {
            "expectedEndpoints": [
                {"chainId": 42161, "address": arb_cex},
                {"chainId": 8453, "address": base_cex},
            ],
            "expectedBridgeMatches": [
                guid,
                _hx32(eth_tx_tc),
                "1:8453:501",
                "0:6:901",
            ],
            "expectedConversions": [weth, usdc],
            "expectReorgRecovered": False,
        },
    }
    return {
        "id": "multi-bridge-split",
        "description": "4-protocol split (OFT + Across V3 + CCTP + THORChain) across ETH/ARB/BASE",
        "slice": sp._pin_slice(body),
    }


def _scenario_peel_chain_merge() -> dict[str, Any]:
    """Scenario 2: 7-hop peel chain with partial splits reconverging into a CEX deposit."""
    ts = 1_735_001_000
    attacker = _addr(0xA200)
    peels = [_addr(0xA201 + i) for i in range(7)]
    cex = _addr(0xC299)
    headers = []
    transfers = []
    prev_hash = _hx32(0x400)
    cur_wallet = attacker
    cur_amt = 100 * 10**18
    peel_slice = 10 * 10**18
    tx_n = 0x4000
    for idx, nxt in enumerate(peels):
        blk = 21_100_001 + idx
        bhash = _hx32(0x401 + idx)
        headers.append({"blockNumber": blk, "blockHash": bhash, "parentHash": prev_hash, "blockTime": ts + 12 * (idx + 1)})
        prev_hash = bhash
        # Main peel forward to next hop, peeled slice sent straight to CEX consolidation.
        rem = cur_amt - peel_slice
        transfers.append({"tx": _hx32(tx_n), "block": blk, "index": 0, "from": cur_wallet, "to": nxt, "asset": "ETH", "raw": str(rem)})
        tx_n += 1
        transfers.append({"tx": _hx32(tx_n), "block": blk, "index": 1, "from": cur_wallet, "to": cex, "asset": "ETH", "raw": str(peel_slice)})
        tx_n += 1
        cur_wallet = nxt
        cur_amt = rem

    # Final hop merges remainder into the same CEX deposit address.
    final_blk = 21_100_001 + len(peels)
    headers.append({"blockNumber": final_blk, "blockHash": _hx32(0x499), "parentHash": prev_hash, "blockTime": ts + 120})
    transfers.append({"tx": _hx32(tx_n), "block": final_blk, "index": 0, "from": cur_wallet, "to": cex, "asset": "ETH", "raw": str(cur_amt)})

    body = {
        "version": sp.SLICE_VERSION,
        "seed": {
            "chainId": 1, "tx": _hx32(0x3999), "asset": "ETH", "recipient": attacker,
            "rawAmount": str(100 * 10**18), "blockNumber": 21_100_000, "blockTime": ts,
            "blockHash": _hx32(0x400), "parentHash": _hx32(0x3FF),
        },
        "serviceRegistry": _make_service_registry([(1, cex, "exchange")]),
        "chains": {
            "1": {
                "chainId": 1,
                "headers": headers,
                "transfers": transfers,
                "conversions": [],
                "bridgeLogs": [],
                "branches": [],
            }
        },
        "groundTruth": {
            "expectedEndpoints": [{"chainId": 1, "address": cex}],
            "expectedBridgeMatches": [],
            "expectedConversions": [],
            "expectReorgRecovered": False,
        },
    }
    return {
        "id": "peel-chain-merge",
        "description": "7-hop peel chain with side splits merging into a single CEX deposit",
        "slice": sp._pin_slice(body),
    }


def _scenario_dex_swap_reorg_pending() -> dict[str, Any]:
    """Scenario 3: DEX swap + 3-block reorg + matched OFT + pending Base bridge exit."""
    ts = 1_735_002_000
    attacker = _addr(0xA300)
    router = _addr(0xD300)
    usdc = _addr(0xA0B8)
    decoy = _addr(0xDEAD)
    arb_dest = _addr(0xE310)
    arb_cex = _addr(0xE311)
    bridge_pool_eth = _addr(0xB001)
    guid_matched = _hx32(0xBBB1)
    guid_pending = _hx32(0xBBB2)

    body = {
        "version": sp.SLICE_VERSION,
        "seed": {
            "chainId": 1, "tx": _hx32(0x5000), "asset": "ETH", "recipient": attacker,
            "rawAmount": str(12 * 10**18), "blockNumber": 21_200_000, "blockTime": ts,
            "blockHash": _hx32(0x500), "parentHash": _hx32(0x4FF),
        },
        "serviceRegistry": _make_service_registry([(42161, arb_cex, "exchange")]),
        "chains": {
            "1": {
                "chainId": 1,
                "headers": [
                    {"blockNumber": 21_200_001, "blockHash": _hx32(0x501), "parentHash": _hx32(0x500), "blockTime": ts + 12},
                    {"blockNumber": 21_200_002, "blockHash": _hx32(0x502), "parentHash": _hx32(0x501), "blockTime": ts + 24},
                    {"blockNumber": 21_200_003, "blockHash": _hx32(0x503), "parentHash": _hx32(0x502), "blockTime": ts + 36},
                ],
                "transfers": [
                    {"tx": _hx32(0x5901), "block": 21_200_001, "index": 0, "from": attacker, "to": decoy, "asset": "ETH", "raw": str(12 * 10**18)},
                ],
                "conversions": [],
                "bridgeLogs": [],
                "branches": [[
                    {
                        "header": {"blockNumber": 21_200_001, "blockHash": _hx32(0x601), "parentHash": _hx32(0x500)},
                        "blockTime": ts + 13,
                        "transfers": [
                            {"tx": _hx32(0x5101), "block": 21_200_001, "index": 0, "from": attacker, "to": router, "asset": "ETH", "raw": str(4 * 10**18)},
                        ],
                        "conversions": [{
                            "tx": _hx32(0x5101), "block": 21_200_001, "index": 0, "blockHash": _hx32(0x601),
                            "holder": attacker, "inputAsset": "ETH", "inputWei": str(4 * 10**18),
                            "outputAsset": usdc, "outputRaw": str(12_000 * 10**6), "router": router,
                        }],
                        "bridgeLogs": [],
                    },
                    {
                        "header": {"blockNumber": 21_200_002, "blockHash": _hx32(0x602), "parentHash": _hx32(0x601)},
                        "blockTime": ts + 25,
                        "transfers": [
                            {"tx": _hx32(0x5102), "block": 21_200_002, "index": 0, "from": attacker, "to": bridge_pool_eth, "asset": "ETH", "raw": str(4 * 10**18)},
                        ],
                        "conversions": [],
                        "bridgeLogs": [
                            _make_oft_sent(guid_matched, attacker, 30110, 4 * 10**18, 3_990_000_000_000_000_000, tx_n=0x5102, block=21_200_002, bhash=_hx32(0x602)),
                        ],
                    },
                    {
                        "header": {"blockNumber": 21_200_003, "blockHash": _hx32(0x603), "parentHash": _hx32(0x602)},
                        "blockTime": ts + 37,
                        "transfers": [
                            {"tx": _hx32(0x5103), "block": 21_200_003, "index": 0, "from": attacker, "to": bridge_pool_eth, "asset": "ETH", "raw": str(4 * 10**18)},
                        ],
                        "conversions": [],
                        "bridgeLogs": [
                            _make_oft_sent(guid_pending, attacker, 30184, 4 * 10**18, 3_990_000_000_000_000_000, tx_n=0x5103, block=21_200_003, bhash=_hx32(0x603)),
                        ],
                    },
                    {
                        "header": {"blockNumber": 21_200_004, "blockHash": _hx32(0x604), "parentHash": _hx32(0x603)},
                        "blockTime": ts + 49,
                        "transfers": [], "conversions": [], "bridgeLogs": [],
                    },
                ]],
            },
            "42161": {
                "chainId": 42161,
                "headers": [
                    {"blockNumber": 290_100_001, "blockHash": _hx32(0x701), "parentHash": _hx32(0x700), "blockTime": ts + 40},
                    {"blockNumber": 290_100_002, "blockHash": _hx32(0x702), "parentHash": _hx32(0x701), "blockTime": ts + 41},
                ],
                "transfers": [
                    {"tx": _hx32(0x5202), "block": 290_100_002, "index": 0, "from": arb_dest, "to": arb_cex, "asset": "ETH", "raw": "3990000000000000000"},
                ],
                "conversions": [],
                "bridgeLogs": [
                    _make_oft_recv(guid_matched, arb_dest, 30101, 3_990_000_000_000_000_000, tx_n=0x5201, block=290_100_001, bhash=_hx32(0x701)),
                ],
                "branches": [],
            },
        },
        "groundTruth": {
            "expectedEndpoints": [
                {"chainId": 1, "address": attacker},
                {"chainId": 1, "address": bridge_pool_eth},
                {"chainId": 42161, "address": arb_cex},
            ],
            "expectedBridgeMatches": [guid_matched],
            "expectedConversions": [usdc],
            "invalidatedDecoyAddresses": [decoy],
            "expectReorgRecovered": True,
        },
    }
    return {
        "id": "dex-swap-reorg-pending",
        "description": "DEX swap + 3-block reorg + matched OFT + pending destination bridge leg",
        "slice": sp._pin_slice(body),
    }


def _scenario_watchlist_drain_auto() -> dict[str, Any]:
    """Scenario 4: Scanner watchlist-target/1 auto-trigger on Base contract drain."""
    ts = 1_735_003_000
    vault = _addr(0x5011)
    drainer = _addr(0xD00D)
    cex = _addr(0xC00D)
    finding = Finding(
        rule_id="SOL-001",
        title="Permissionless state change",
        severity="high",
        confidence="high",
        category="access-control",
        file="VulnerableVault.sol",
        line=18,
        snippet="function withdraw() public",
        evidence_sha256="c" * 64,
        remediation="Restrict access with onlyOwner/onlyAuthorized.",
    )
    report = build_scan_report(
        target="VulnerableVault.sol",
        files_scanned=[{"path": "VulnerableVault.sol", "sha256": "d" * 64, "label": "VulnerableVault"}],
        findings=[finding],
        chain_id=8453,
    )
    wl = build_watchlist(report, address_map={"VulnerableVault.sol": vault})

    body = {
        "version": sp.SLICE_VERSION,
        "seed": None,
        "watchlist": wl.to_dict(),
        "serviceRegistry": _make_service_registry([(8453, cex, "exchange")]),
        "chains": {
            "8453": {
                "chainId": 8453,
                "headers": [
                    {"blockNumber": 25_100_001, "blockHash": _hx32(0x801), "parentHash": _hx32(0x800), "blockTime": ts},
                    {"blockNumber": 25_100_002, "blockHash": _hx32(0x802), "parentHash": _hx32(0x801), "blockTime": ts + 2},
                    {"blockNumber": 25_100_003, "blockHash": _hx32(0x803), "parentHash": _hx32(0x802), "blockTime": ts + 4},
                ],
                "transfers": [
                    # Dust below min_drain_raw ignored
                    {"tx": _hx32(0x6001), "block": 25_100_001, "index": 0, "from": vault, "to": _addr(0x1111), "asset": "ETH", "raw": "100"},
                    # Actual drain auto-triggers provisional trace
                    {"tx": _hx32(0x6002), "block": 25_100_002, "index": 0, "from": vault, "to": drainer, "asset": "ETH", "raw": str(5 * 10**18)},
                    # Forwarded to CEX deposit
                    {"tx": _hx32(0x6003), "block": 25_100_003, "index": 0, "from": drainer, "to": cex, "asset": "ETH", "raw": str(5 * 10**18)},
                ],
                "conversions": [],
                "bridgeLogs": [],
                "branches": [],
            }
        },
        "groundTruth": {
            "expectedEndpoints": [{"chainId": 8453, "address": cex}],
            "expectedBridgeMatches": [],
            "expectedConversions": [],
            "expectReorgRecovered": False,
        },
    }
    return {
        "id": "watchlist-drain-auto",
        "description": "Watchlist-triggered Base contract drain -> immediate provisional trace to CEX",
        "slice": sp._pin_slice(body),
        "minDrainRaw": str(10**18),
    }


def builtin_scenarios() -> list[dict[str, Any]]:
    """Return the 4 built-in multi-scenario incident packs for offline tuning."""
    return [
        _scenario_multi_bridge_split(),
        _scenario_peel_chain_merge(),
        _scenario_dex_swap_reorg_pending(),
        _scenario_watchlist_drain_auto(),
    ]


def run_tuning_suite(
    scenarios: Sequence[Mapping[str, Any]] | None = None,
    *,
    mode: str = "provisional",
    max_hops: int = 8,
) -> dict[str, Any]:
    """Replay and score every scenario, returning an aggregate content-pinned summary."""
    items = list(builtin_scenarios() if scenarios is None else scenarios)
    if not items:
        raise ValueError("scenarios must be non-empty")

    results: list[dict[str, Any]] = []
    precisions: list[float] = []
    recalls: list[float] = []
    f1s: list[float] = []
    bridge_rates: list[float] = []
    swap_rates: list[float] = []
    reorg_expected = 0
    reorg_recovered = 0
    missed_all: dict[str, list[str]] = {}
    extra_all: dict[str, list[str]] = {}
    total_ms = 0.0
    slowest_id = ""
    slowest_ms = -1.0

    for item in items:
        sid = str(item["id"])
        slice_data = item["slice"]
        min_drain = item.get("minDrainRaw", "1")
        snap, elapsed_ms = sp.replay_slice(
            slice_data,
            mode=mode,
            max_hops=max_hops,
            min_drain_raw=min_drain,
        )
        gt = slice_data.get("groundTruth") or {}
        card = sp.score_replay(snap, gt, elapsed_ms=elapsed_ms)
        expect_reorg = bool(gt.get("expectReorgRecovered", gt.get("expect_reorg_recovered", False)))

        passed = (
            card["endpointF1"] == 1.0
            and card["basisConserved"]
            and (card["bridgeMatchRate"] in (None, 1.0))
            and (card["swapContinuity"] in (None, 1.0))
            and card["reorgRecovered"]
        )
        if item.get("slice", {}).get("watchlist") is not None and item["slice"].get("seed") is None:
            passed = passed and (snap.get("watchlistTrigger") is not None)

        precisions.append(card["endpointPrecision"])
        recalls.append(card["endpointRecall"])
        f1s.append(card["endpointF1"])
        if card["bridgeMatchRate"] is not None:
            bridge_rates.append(card["bridgeMatchRate"])
        if card["swapContinuity"] is not None:
            swap_rates.append(card["swapContinuity"])
        if expect_reorg:
            reorg_expected += 1
            if card["reorgRecovered"]:
                reorg_recovered += 1
        if card["missedEndpoints"]:
            missed_all[sid] = card["missedEndpoints"]
        if card["extraEndpoints"]:
            extra_all[sid] = card["extraEndpoints"]
        total_ms += elapsed_ms
        if elapsed_ms > slowest_ms:
            slowest_ms = elapsed_ms
            slowest_id = sid

        results.append({
            "id": sid,
            "description": str(item.get("description", "")),
            "sliceSha256": slice_data["sliceSha256"],
            "passed": passed,
            "watchlistTriggered": snap.get("watchlistTrigger") is not None,
            "scorecard": card,
        })

    n = len(results)
    summary_body: dict[str, Any] = {
        "version": TUNER_VERSION,
        "mode": mode,
        "scenarioCount": n,
        "passedCount": sum(1 for r in results if r["passed"]),
        "overallPrecision": round(sum(precisions) / n, 4),
        "overallRecall": round(sum(recalls) / n, 4),
        "overallF1": round(sum(f1s) / n, 4),
        "avgBridgeMatchRate": round(sum(bridge_rates) / len(bridge_rates), 4) if bridge_rates else None,
        "avgSwapContinuity": round(sum(swap_rates) / len(swap_rates), 4) if swap_rates else None,
        "reorgScenariosExpected": reorg_expected,
        "reorgScenariosRecovered": reorg_recovered,
        "totalElapsedMs": round(total_ms, 3),
        "slowestScenario": slowest_id,
        "slowestElapsedMs": round(slowest_ms, 3),
        "missedEndpoints": missed_all,
        "extraEndpoints": extra_all,
        "scenarios": results,
    }
    summary_body["tunerSha256"] = bc.sha256_hex(summary_body)
    return summary_body


def format_tuning_summary(summary: Mapping[str, Any]) -> str:
    """Format a concise plain-English summary alongside key accuracy metrics."""
    lines = [
        f"BlockDawg Slice Tuner ({summary['version']}) — {summary['passedCount']}/{summary['scenarioCount']} scenarios passed",
        f"  Endpoints: precision={summary['overallPrecision']:.4f} recall={summary['overallRecall']:.4f} F1={summary['overallF1']:.4f}",
        f"  Bridge match rate: {summary['avgBridgeMatchRate']} | Swap continuity: {summary['avgSwapContinuity']}",
        f"  Reorg recovery: {summary['reorgScenariosRecovered']}/{summary['reorgScenariosExpected']}",
        f"  Timing: total={summary['totalElapsedMs']:.3f} ms | slowest={summary['slowestScenario']} ({summary['slowestElapsedMs']:.3f} ms)",
    ]
    for sc in summary["scenarios"]:
        c = sc["scorecard"]
        mark = "PASS" if sc["passed"] else "FAIL"
        lines.append(
            f"  [{mark}] {sc['id']}: F1={c['endpointF1']:.2f} bridge={c['bridgeMatchRate']} "
            f"swap={c['swapContinuity']} reorg={c['reorgCount']} ({c['elapsedMs']:.2f} ms)"
        )
    if summary["missedEndpoints"]:
        lines.append(f"  Missed endpoints: {summary['missedEndpoints']}")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="BlockDawg multi-scenario slice tuner & real-RPC capture CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run", help="Run the built-in multi-scenario tuning suite")
    run_p.add_argument("--mode", choices=("provisional", "finalized"), default="provisional")
    run_p.add_argument("--max-hops", type=int, default=8)
    run_p.add_argument("--json", action="store_true", help="Print JSON summary instead of plain text")
    run_p.add_argument("--out", type=Path, help="Optional path to write full JSON summary")

    cap_p = sub.add_parser("capture", help="Capture a real EVM block range into a blockchain-slice/1 bundle")
    cap_p.add_argument("--chain", type=int, required=True, choices=sorted(NETWORKS))
    cap_p.add_argument("--from-block", type=int, required=True)
    cap_p.add_argument("--to-block", type=int, required=True)
    cap_p.add_argument("--rpc", required=True, help="Primary JSON-RPC HTTPS URL")
    cap_p.add_argument("--fallback-rpc", help="Optional fallback JSON-RPC HTTPS URL")
    cap_p.add_argument("--log-address", help="Optional contract address filter for eth_getLogs")
    cap_p.add_argument("--topic0", action="append", help="Optional topic0 filter (repeatable)")
    cap_p.add_argument("--seed-tx", action="append", help="Optional tx hash to fetch receipt for (repeatable)")
    cap_p.add_argument("--out", type=Path, required=True)
    cap_p.add_argument("--no-native", action="store_true", help="Skip full-tx native transfer decoding")
    cap_p.add_argument("--timeout", type=float, default=20.0)

    args = parser.parse_args(argv)
    if args.command == "run":
        summary = run_tuning_suite(mode=args.mode, max_hops=args.max_hops)
        if args.out is not None:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps(summary, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        if args.json:
            print(json.dumps(summary, sort_keys=True, indent=2))
        else:
            print(format_tuning_summary(summary))
        return 0 if summary["passedCount"] == summary["scenarioCount"] else 1

    endpoints = [ProviderEndpoint("primary", args.rpc, priority=0)]
    if args.fallback_rpc:
        endpoints.append(ProviderEndpoint("fallback", args.fallback_rpc, priority=1))
    pool = ProviderPool(endpoints)
    log_filter: dict[str, Any] | None = None
    if args.log_address or args.topic0:
        log_filter = {}
        if args.log_address:
            log_filter["address"] = args.log_address.lower()
        if args.topic0:
            log_filter["topics"] = [[t.lower() for t in args.topic0]]
    else:
        log_filter = {"topics": [[TRANSFER_TOPIC]]}

    req: dict[str, Any] = {
        "chainId": args.chain,
        "fromBlock": args.from_block,
        "toBlock": args.to_block,
        "logFilter": log_filter,
        "txHashes": list(args.seed_tx or ()),
    }
    captured = sp.capture_slice(
        {args.chain: pool},
        [req],
        args.out,
        rpc_call=sp.make_json_rpc_transport(timeout=args.timeout),
        include_native_transfers=not args.no_native,
    )
    meta = captured["chains"][str(args.chain)].get("captureMeta", {})
    print(json.dumps({
        "out": str(args.out),
        "sliceSha256": captured["sliceSha256"],
        "chainId": args.chain,
        "fromBlock": args.from_block,
        "toBlock": args.to_block,
        "captureMeta": meta,
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
