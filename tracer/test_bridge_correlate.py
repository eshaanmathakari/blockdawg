"""Offline deterministic tests for tracer/bridge_correlate.py (pure stdlib)."""
from __future__ import annotations

import json
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import bridge_correlate as bc
from bridge_reads import DEPOSIT as THOR_DEPOSIT_CONST
from oft_records import SENT as OFT_SENT_CONST


def hx32(n: int) -> str:
    return "0x" + f"{n:064x}"


def addr(n: int) -> str:
    return "0x" + f"{n:040x}"


def word_uint(n: int) -> str:
    return f"{n:064x}"


def word_addr(a: str) -> str:
    return "0" * 24 + a.lower()[2:]


def word_bytes32(b: str) -> str:
    low = b.lower()
    if low.startswith("0x"):
        low = low[2:]
    return low.zfill(64)


def encode_dyn_bytes(payload: bytes) -> str:
    padded_len = ((len(payload) + 31) // 32) * 32
    return word_uint(len(payload)) + payload.hex().ljust(padded_len * 2, "0")


def encode_thorchain_memo_data(amount: int, memo: str) -> str:
    memo_bytes = memo.encode("utf-8")
    return "0x" + word_uint(amount) + word_uint(64) + encode_dyn_bytes(memo_bytes)


def encode_cctp_burn_body(
    burn_token: str, mint_recipient: str, amount: int, message_sender: str, version: int = 0
) -> bytes:
    return (
        version.to_bytes(4, "big")
        + bytes.fromhex(word_addr(burn_token))
        + bytes.fromhex(word_addr(mint_recipient))
        + amount.to_bytes(32, "big")
        + bytes.fromhex(word_addr(message_sender))
    )


def make_oft_sent_log(
    guid_n: int,
    sender: str,
    dst_eid: int,
    sent: int,
    quoted: int,
    *,
    tx_n: int = 1,
    block: int = 20_000_000,
    log_index: int = 3,
    contract: str | None = None,
) -> dict:
    return {
        "address": contract or addr(0xAA01),
        "transactionHash": hx32(tx_n),
        "blockNumber": hex(block),
        "blockHash": hx32(0xB000 + block),
        "transactionIndex": hex(2),
        "logIndex": hex(log_index),
        "removed": False,
        "topics": [bc.TOPIC_OFT_SENT, hx32(guid_n), "0x" + word_addr(sender)],
        "data": "0x" + word_uint(dst_eid) + word_uint(sent) + word_uint(quoted),
    }


def make_oft_received_log(
    guid_n: int,
    to_addr: str,
    src_eid: int,
    received: int,
    *,
    tx_n: int = 2,
    block: int = 250_000_000,
    log_index: int = 5,
    contract: str | None = None,
) -> dict:
    return {
        "address": contract or addr(0xBB01),
        "transactionHash": hx32(tx_n),
        "blockNumber": hex(block),
        "blockHash": hx32(0xC000 + block),
        "transactionIndex": hex(1),
        "logIndex": hex(log_index),
        "removed": False,
        "topics": [bc.TOPIC_OFT_RECEIVED, hx32(guid_n), "0x" + word_addr(to_addr)],
        "data": "0x" + word_uint(src_eid) + word_uint(received),
    }


def make_cctp_burn_log(
    nonce: int,
    burn_token: str,
    depositor: str,
    amount: int,
    mint_recipient: str,
    dst_domain: int,
    *,
    tx_n: int = 10,
    block: int = 20_000_100,
    log_index: int = 4,
) -> dict:
    return {
        "address": addr(0xCC01),
        "transactionHash": hx32(tx_n),
        "blockNumber": hex(block),
        "blockHash": hx32(0xD000 + block),
        "transactionIndex": hex(0),
        "logIndex": hex(log_index),
        "removed": False,
        "topics": [
            bc.TOPIC_CCTP_DEPOSIT_FOR_BURN,
            hx32(nonce),
            "0x" + word_addr(burn_token),
            "0x" + word_addr(depositor),
        ],
        "data": "0x"
        + word_uint(amount)
        + word_addr(mint_recipient)
        + word_uint(dst_domain)
        + word_bytes32(addr(0xCC02))
        + word_bytes32(addr(0)),
    }


def make_cctp_message_log(
    caller: str,
    nonce: int,
    src_domain: int,
    sender: str,
    burn_body: bytes,
    *,
    tx_n: int = 11,
    block: int = 25_000_100,
    log_index: int = 1,
) -> dict:
    data = "0x" + word_uint(src_domain) + word_addr(sender) + word_uint(96) + encode_dyn_bytes(burn_body)
    return {
        "address": addr(0xCC03),
        "transactionHash": hx32(tx_n),
        "blockNumber": hex(block),
        "transactionIndex": hex(0),
        "logIndex": hex(log_index),
        "removed": False,
        "topics": [bc.TOPIC_CCTP_MESSAGE_RECEIVED, "0x" + word_addr(caller), hx32(nonce)],
        "data": data,
    }


def make_cctp_mint_log(
    mint_recipient: str,
    mint_token: str,
    amount: int,
    *,
    tx_n: int = 11,
    block: int = 25_000_100,
    log_index: int = 2,
) -> dict:
    return {
        "address": addr(0xCC04),
        "transactionHash": hx32(tx_n),
        "blockNumber": hex(block),
        "transactionIndex": hex(0),
        "logIndex": hex(log_index),
        "removed": False,
        "topics": [
            bc.TOPIC_CCTP_MINT_AND_WITHDRAW,
            "0x" + word_addr(mint_recipient),
            "0x" + word_addr(mint_token),
        ],
        "data": "0x" + word_uint(amount),
    }


def make_across_deposit_log(
    dst_chain_id: int,
    deposit_id: int,
    depositor: str,
    input_token: str,
    output_token: str,
    input_amount: int,
    output_amount: int,
    recipient: str,
    message: bytes = b"",
    *,
    tx_n: int = 20,
    block: int = 20_000_200,
    log_index: int = 7,
) -> dict:
    head = (
        word_addr(input_token)
        + word_addr(output_token)
        + word_uint(input_amount)
        + word_uint(output_amount)
        + word_uint(1_700_000_000)
        + word_uint(1_700_003_600)
        + word_uint(0)
        + word_addr(recipient)
        + word_addr(addr(0))
        + word_uint(320)  # 10 * 32
    )
    return {
        "address": addr(0xAC01),
        "transactionHash": hx32(tx_n),
        "blockNumber": hex(block),
        "transactionIndex": hex(3),
        "logIndex": hex(log_index),
        "removed": False,
        "topics": [
            bc.TOPIC_ACROSS_V3_DEPOSITED,
            hx32(dst_chain_id),
            hx32(deposit_id),
            "0x" + word_addr(depositor),
        ],
        "data": "0x" + head + encode_dyn_bytes(message),
    }


def make_across_fill_log(
    origin_chain_id: int,
    deposit_id: int,
    relayer: str,
    input_token: str,
    output_token: str,
    input_amount: int,
    output_amount: int,
    depositor: str,
    recipient: str,
    *,
    updated_recipient: str | None = None,
    updated_output_amount: int | None = None,
    fill_type: int = 0,
    message: bytes = b"",
    updated_message: bytes = b"",
    tx_n: int = 21,
    block: int = 250_000_200,
    log_index: int = 9,
) -> dict:
    msg_enc = encode_dyn_bytes(message)
    msg_offset = 12 * 32  # 384
    exec_offset = msg_offset + len(msg_enc) // 2

    upd_msg_enc = encode_dyn_bytes(updated_message)
    exec_tuple = (
        word_addr(updated_recipient or recipient)
        + word_uint(128)  # 4 * 32 inside tuple
        + word_uint(output_amount if updated_output_amount is None else updated_output_amount)
        + word_uint(fill_type)
        + upd_msg_enc
    )
    head = (
        word_addr(input_token)
        + word_addr(output_token)
        + word_uint(input_amount)
        + word_uint(output_amount)
        + word_uint(origin_chain_id)
        + word_uint(1_700_003_600)
        + word_uint(0)
        + word_addr(depositor)
        + word_addr(recipient)
        + word_addr(addr(0))
        + word_uint(msg_offset)
        + word_uint(exec_offset)
    )
    return {
        "address": addr(0xAC02),
        "transactionHash": hx32(tx_n),
        "blockNumber": hex(block),
        "transactionIndex": hex(1),
        "logIndex": hex(log_index),
        "removed": False,
        "topics": [
            bc.TOPIC_ACROSS_V3_FILLED,
            hx32(origin_chain_id),
            hx32(deposit_id),
            "0x" + word_addr(relayer),
        ],
        "data": "0x" + head + msg_enc + exec_tuple,
    }


def make_thorchain_deposit_log(
    vault: str,
    asset_addr: str,
    amount: int,
    memo: str,
    *,
    tx_n: int = 30,
    block: int = 20_000_300,
    log_index: int = 1,
) -> dict:
    return {
        "address": addr(0x7001),
        "transactionHash": hx32(tx_n),
        "blockNumber": hex(block),
        "transactionIndex": hex(0),
        "logIndex": hex(log_index),
        "removed": False,
        "topics": [
            bc.TOPIC_THORCHAIN_DEPOSIT,
            "0x" + word_addr(vault),
            "0x" + word_addr(asset_addr),
        ],
        "data": encode_thorchain_memo_data(amount, memo),
    }


class BridgeCorrelateTests(unittest.TestCase):
    def test_topic_constants_match_existing_tracer_modules(self) -> None:
        self.assertEqual(bc.TOPIC_OFT_SENT, OFT_SENT_CONST)
        self.assertEqual(bc.TOPIC_THORCHAIN_DEPOSIT, THOR_DEPOSIT_CONST)

    def test_leg_roundtrip_hash_pin_and_float_rejection(self) -> None:
        leg = bc.extract_oft_sent(
            make_oft_sent_log(77, addr(1), 30110, 10**18, 995 * 10**15),
            chain_id=1,
            asset="ETH",
            recipient=addr(2),
        )
        encoded = leg.to_dict()
        roundtripped = bc.CrossChainLeg.from_dict(json.loads(json.dumps(encoded)))
        self.assertEqual(roundtripped, leg)
        self.assertEqual(roundtripped.leg_hash, encoded["legHash"])

        tampered = dict(encoded, rawAmount="999")
        with self.assertRaises(ValueError):
            bc.CrossChainLeg.from_dict(tampered)

        with self.assertRaises(ValueError):
            bc.CrossChainLeg(
                protocol=bc.PROTOCOL_OFT,
                direction="source",
                chain_id=1,
                tx=hx32(1),
                block=100,
                log_index=0,
                contract=addr(0xAA),
                asset="ETH",
                sender=addr(1),
                recipient=addr(2),
                raw_amount=1.5,  # type: ignore[arg-type]
                correlation_key=hx32(77),
            )

        with self.assertRaises(ValueError):
            bc.CrossChainLeg(
                protocol=bc.PROTOCOL_OFT,
                direction="source",
                chain_id=999999,
                tx=hx32(1),
                block=100,
                log_index=0,
                contract=addr(0xAA),
                asset="ETH",
                sender=addr(1),
                recipient=addr(2),
                raw_amount="100",
                correlation_key=hx32(77),
            )

    def test_oft_sent_and_received_correlation(self) -> None:
        sender, recipient = addr(1), addr(2)
        src = bc.extract_oft_sent(
            make_oft_sent_log(42, sender, 30110, 1_000_000_000_000_000_000, 998_000_000_000_000_000),
            chain_id=1,
            asset="ETH",
            recipient=recipient,
        )
        dst = bc.extract_oft_received(
            make_oft_received_log(42, recipient, 30101, 998_000_000_000_000_000),
            chain_id=42161,
            asset="ETH",
        )
        self.assertEqual(src.dest_chain_id, 42161)
        self.assertEqual(dst.source_chain_id, 1)

        res = bc.correlate_legs([src], [dst])
        self.assertEqual(res.counts["matched"], 1)
        hop = res.hops[0]
        self.assertEqual(hop.status, "matched")
        self.assertEqual(hop.fee_delta_raw, "2000000000000000")
        self.assertTrue(hop.principal_transferred)
        # Anti-double-counting: source retired, principal tracked once on dest.
        self.assertEqual(res.accounting["activeSourceRawByChainAsset"], {})
        self.assertEqual(res.accounting["matchedRetiredSourceRawByChainAsset"], {"1:ETH": "1000000000000000000"})
        self.assertEqual(res.accounting["matchedDestinationRawByChainAsset"], {"42161:ETH": "998000000000000000"})
        self.assertEqual(res.accounting["bridgeFeeRawByAsset"], {"ETH": "2000000000000000"})
        self.assertEqual(res.accounting["trackedPrincipalByAsset"], {"ETH": "998000000000000000"})

    def test_oft_mismatch_and_unbacked_inbound_mint(self) -> None:
        src = bc.extract_oft_sent(
            make_oft_sent_log(99, addr(1), 30184, 500, 490),
            chain_id=1,
            asset="ETH",
            recipient=addr(2),
        )
        wrong_recip = bc.extract_oft_received(
            make_oft_received_log(99, addr(9), 30101, 490),
            chain_id=8453,
            asset="ETH",
        )
        forged_inbound = bc.extract_oft_received(
            make_oft_received_log(777, addr(0xDEAD), 30101, 116_500 * 10**18, tx_n=99),
            chain_id=1,
            asset="ETH",
        )
        res = bc.correlate_legs([src], [wrong_recip, forged_inbound])
        self.assertEqual(res.counts["unmatched"], 1)
        self.assertEqual(res.hops[0].reason, "recipient mismatch")
        self.assertEqual(res.counts["unmatchedDestinations"], 2)
        self.assertIn(forged_inbound, res.unmatched_destinations)

    def test_cctp_burn_receive_and_mint_cross_check(self) -> None:
        eth_usdc = addr(0xA0B8)
        base_usdc = addr(0x8335)
        depositor, recipient = addr(0x11), addr(0x22)
        amount = 250_000_000  # 250 USDC (6 decimals)

        burn = bc.extract_cctp_burn(
            make_cctp_burn_log(12345, eth_usdc, depositor, amount, recipient, 6),
            chain_id=1,
        )
        body = encode_cctp_burn_body(eth_usdc, recipient, amount, addr(0xCC01))
        msg_log = make_cctp_message_log(addr(0xF001), 12345, 0, addr(0xCC01), body)
        mint_log = make_cctp_mint_log(recipient, base_usdc, amount)
        recv = bc.extract_cctp_received(msg_log, chain_id=8453, mint_log=mint_log)

        self.assertEqual(burn.dest_chain_id, 8453)
        self.assertEqual(recv.correlation_key, "0:6:12345")
        self.assertEqual(recv.metadata["mintToken"], base_usdc)

        res = bc.correlate_legs([burn], [recv])
        self.assertEqual(res.counts["matched"], 1)
        self.assertEqual(res.hops[0].fee_delta_raw, "0")
        self.assertEqual(res.accounting["trackedPrincipalByAsset"], {"USDC": str(amount)})

        # Disagreeing MintAndWithdraw amount must fail closed.
        bad_mint = make_cctp_mint_log(recipient, base_usdc, amount - 1)
        with self.assertRaises(ValueError):
            bc.extract_cctp_received(msg_log, chain_id=8453, mint_log=bad_mint)

        # Non-EVM Solana domain (5) stays pending with dest_chain_id=None.
        sol_burn = bc.extract_cctp_burn(
            make_cctp_burn_log(12346, eth_usdc, depositor, amount, addr(0x33), 5, tx_n=12),
            chain_id=1,
        )
        self.assertIsNone(sol_burn.dest_chain_id)
        self.assertEqual(sol_burn.dest_chain_name, "solana")
        res_sol = bc.correlate_legs([sol_burn], [])
        self.assertEqual(res_sol.counts["pending"], 1)

        # BNB Chain (56) has no native CCTP V1 domain.
        with self.assertRaises(ValueError):
            bc.extract_cctp_burn(
                make_cctp_burn_log(1, eth_usdc, depositor, amount, recipient, 0),
                chain_id=56,
            )

    def test_across_v3_same_asset_and_cross_asset_swap(self) -> None:
        weth_eth = addr(0xC02A)
        weth_arb = addr(0x82AF)
        usdc_arb = addr(0xAF88)
        depositor, recipient, relayer = addr(0x101), addr(0x202), addr(0x303)

        # Same-token bridge (inputToken == outputToken) tracks fee delta accurately.
        dep = bc.extract_across_v3_deposit(
            make_across_deposit_log(
                42161, 888, depositor, weth_eth, weth_eth, 10**18, 997 * 10**15, recipient, b"hello"
            ),
            chain_id=1,
        )
        fill = bc.extract_across_v3_fill(
            make_across_fill_log(
                1, 888, relayer, weth_eth, weth_eth, 10**18, 997 * 10**15, depositor, recipient,
                fill_type=0, message=b"hello",
            ),
            chain_id=42161,
        )
        self.assertEqual(dep.metadata["messageBytes"], 5)
        self.assertEqual(fill.metadata["fillType"], "FastFill")
        res = bc.correlate_legs([dep], [fill])
        self.assertEqual(res.counts["matched"], 1)
        self.assertEqual(res.hops[0].fee_delta_raw, "3000000000000000")

        # Cross-asset Across V3 swap must NOT subtract incompatible units.
        swap_dep = bc.extract_across_v3_deposit(
            make_across_deposit_log(
                42161, 889, depositor, weth_eth, usdc_arb, 10**18, 3_500_000_000, recipient, tx_n=22
            ),
            chain_id=1,
        )
        swap_fill = bc.extract_across_v3_fill(
            make_across_fill_log(
                1, 889, relayer, weth_eth, usdc_arb, 10**18, 3_500_000_000, depositor, recipient,
                fill_type=2, tx_n=23,
            ),
            chain_id=42161,
        )
        swap_res = bc.correlate_legs([swap_dep], [swap_fill])
        self.assertEqual(swap_res.counts["matched"], 1)
        self.assertIsNone(swap_res.hops[0].fee_delta_raw)
        self.assertEqual(len(swap_res.accounting["crossAssetConversions"]), 1)

        # Below-quoted fill output is rejected as unmatched.
        underfill = bc.extract_across_v3_fill(
            make_across_fill_log(
                1, 888, relayer, weth_eth, weth_eth, 10**18, 997 * 10**15, depositor, recipient,
                updated_output_amount=900 * 10**15, tx_n=24,
            ),
            chain_id=42161,
        )
        bad_res = bc.correlate_legs([dep], [underfill])
        self.assertEqual(bad_res.counts["unmatched"], 1)
        self.assertEqual(bad_res.hops[0].reason, "fill amount below deposited outputAmount")
        self.assertNotEqual(weth_arb, weth_eth)

    def test_thorchain_memo_parser_and_correlation(self) -> None:
        evm_dest = addr(0x5555)
        m1 = bc.parse_thorchain_memo(f"SWAP:ARB.ETH:{evm_dest}:1000000/1/5:dx:25")
        self.assertEqual(m1.action, "SWAP")
        self.assertEqual(m1.dest_chain, "ARB")
        self.assertEqual(m1.dest_chain_id, 42161)
        self.assertEqual(m1.dest_asset, "ETH")
        self.assertEqual(m1.limit_raw, "1000000")
        self.assertEqual(m1.stream_interval, "1")
        self.assertEqual(m1.stream_quantity, "5")
        self.assertEqual(m1.affiliate, "dx")
        self.assertEqual(m1.affiliate_fee_bps, "25")

        # Shorthand `=` with contract-suffixed asset.
        usdc = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
        m2 = bc.parse_thorchain_memo(f"=:BASE.USDC-{usdc}:{evm_dest}")
        self.assertEqual(m2.dest_chain_id, 8453)
        self.assertEqual(m2.dest_asset, usdc.lower())

        # Non-EVM BTC destination.
        m3 = bc.parse_thorchain_memo("=:BTC.BTC:bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh")
        self.assertIsNone(m3.dest_chain_id)
        self.assertEqual(m3.dest_chain, "BTC")

        # Malformed memos must raise ValueError cleanly.
        for bad in (
            "",
            "   ",
            "SWAP:ETH.ETH",
            f"SWAP:NOPE.ETH:{evm_dest}",
            f"ADD:ETH.ETH:{evm_dest}",
            f"SWAP:ETH.ETH:{addr(0)}",
            f"SWAP:ETH.ETH:{evm_dest}\nINJECT",
            f"SWAP:ETH.ETH:{evm_dest}:notanumber",
            f"SWAP:ETH.ETH:{evm_dest}:1:dx:1001",
            "OUT:not-a-hash",
            "OUT:" + "0" * 64,
            "SWAP:ETH.ETH:" + "a" * 1050,
        ):
            with self.subTest(memo=bad[:40]):
                with self.assertRaises(ValueError):
                    bc.parse_thorchain_memo(bad)

        # Full log extraction and OUT:<tx> correlation.
        vault = addr(0x7777)
        src_log = make_thorchain_deposit_log(
            vault, addr(0), 2 * 10**18, f"=:MATIC.POL:{evm_dest}", tx_n=0x1234
        )
        src_leg = bc.extract_thorchain_deposit(src_log, chain_id=1, sender=addr(0x12))
        dst_log = make_thorchain_deposit_log(
            vault, addr(0), 5000 * 10**18, f"OUT:{hx32(0x1234)[2:].upper()}", tx_n=0x5678
        )
        dst_leg = bc.extract_thorchain_deposit(dst_log, chain_id=137, sender=evm_dest)
        res = bc.correlate_legs([src_leg], [dst_leg])
        self.assertEqual(res.counts["matched"], 1)
        self.assertIsNone(res.hops[0].fee_delta_raw)  # ETH -> POL conversion

    def test_ambiguous_pending_unmatched_and_conservation_invariant(self) -> None:
        s1 = bc.extract_oft_sent(
            make_oft_sent_log(1, addr(1), 30110, 1000, 990, tx_n=1),
            chain_id=1, asset="ETH", recipient=addr(2),
        )
        s2 = bc.extract_oft_sent(
            make_oft_sent_log(2, addr(1), 30184, 2000, 1980, tx_n=2),
            chain_id=1, asset="ETH", recipient=addr(2),
        )
        s3 = bc.extract_oft_sent(
            make_oft_sent_log(3, addr(1), 30102, 3000, 2970, tx_n=3),
            chain_id=1, asset="ETH", recipient=addr(2),
        )
        s4 = bc.extract_oft_sent(
            make_oft_sent_log(4, addr(1), 30109, 4000, 3960, tx_n=4),
            chain_id=1, asset="ETH", recipient=addr(2),
        )

        # s1 matched (Arb), s2 missing while Base scanned (unmatched),
        # s3 BSC not scanned (pending), s4 duplicate dest (ambiguous).
        d1 = bc.extract_oft_received(
            make_oft_received_log(1, addr(2), 30101, 990, tx_n=10),
            chain_id=42161, asset="ETH",
        )
        d_base_other = bc.extract_oft_received(
            make_oft_received_log(999, addr(9), 30101, 100, tx_n=11),
            chain_id=8453, asset="ETH",
        )
        d4a = bc.extract_oft_received(
            make_oft_received_log(4, addr(2), 30101, 3960, tx_n=12, log_index=1),
            chain_id=137, asset="ETH",
        )
        d4b = bc.extract_oft_received(
            make_oft_received_log(4, addr(2), 30101, 3960, tx_n=13, log_index=2),
            chain_id=137, asset="ETH",
        )

        res_a = bc.correlate_legs([s4, s2, s3, s1], [d4b, d1, d4a, d_base_other])
        res_b = bc.correlate_legs([s1, s2, s3, s4], [d1, d_base_other, d4a, d4b])
        self.assertEqual(res_a.result_sha256, res_b.result_sha256)
        self.assertEqual(
            res_a.counts,
            {"matched": 1, "pending": 1, "unmatched": 1, "ambiguous": 1, "unmatchedDestinations": 3},
        )

        # Exact conservation: active_source + matched_dest + bridge_fees == source_total.
        src_total = sum(int(v) for v in res_a.accounting["sourceTotalRawByChainAsset"].values())
        active = sum(int(v) for v in res_a.accounting["activeSourceRawByChainAsset"].values())
        matched_dst = sum(int(v) for v in res_a.accounting["matchedDestinationRawByChainAsset"].values())
        fees = sum(int(v) for v in res_a.accounting["bridgeFeeRawByAsset"].values())
        self.assertEqual(src_total, 10_000)
        self.assertEqual(active + matched_dst + fees, src_total)
        self.assertEqual(int(res_a.accounting["trackedPrincipalByAsset"]["ETH"]) + fees, src_total)

        # Dispatcher returns None for unrelated ERC-20 Transfer log.
        transfer_log = {
            "topics": ["0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"],
            "data": "0x",
        }
        self.assertIsNone(bc.extract_leg_from_log(transfer_log, 1))

        # Duplicate leg_id rejected.
        with self.assertRaises(ValueError):
            bc.correlate_legs([s1, s1], [])


if __name__ == "__main__":
    unittest.main()
