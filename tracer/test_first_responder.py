"""Deterministic offline tests for tracer/first_responder.py (pure stdlib)."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import unittest

_TRACER_DIR = str(Path(__file__).resolve().parent)
_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _TRACER_DIR not in sys.path:
    sys.path.insert(0, _TRACER_DIR)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

import bridge_correlate as bc
from first_responder import FirstResponderSession, verify_snapshot_pin
from scanner.schema import Finding, build_scan_report, build_watchlist


def hx32(n: int) -> str:
    return "0x" + f"{n:064x}"


def addr(n: int) -> str:
    return "0x" + f"{n:040x}"


def word_uint(n: int) -> str:
    return f"{n:064x}"


def word_addr(a: str) -> str:
    return "0" * 24 + a.lower()[2:]


def make_oft_sent(guid: str, sender: str, dst_eid: int, sent: int, quoted: int, *, tx_n: int, block: int, bhash: str) -> dict:
    return {
        "address": addr(0xB001),
        "transactionHash": hx32(tx_n),
        "blockNumber": hex(block),
        "blockHash": bhash,
        "transactionIndex": hex(1),
        "logIndex": hex(2),
        "removed": False,
        "topics": [bc.TOPIC_OFT_SENT, guid, "0x" + word_addr(sender)],
        "data": "0x" + word_uint(dst_eid) + word_uint(sent) + word_uint(quoted),
    }


def make_oft_recv(guid: str, to_addr: str, src_eid: int, recv: int, *, tx_n: int, block: int, bhash: str) -> dict:
    return {
        "address": addr(0xB002),
        "transactionHash": hx32(tx_n),
        "blockNumber": hex(block),
        "blockHash": bhash,
        "transactionIndex": hex(0),
        "logIndex": hex(1),
        "removed": False,
        "topics": [bc.TOPIC_OFT_RECEIVED, guid, "0x" + word_addr(to_addr)],
        "data": "0x" + word_uint(src_eid) + word_uint(recv),
    }


def make_service_registry(chain_id: int, address: str, category: str = "exchange") -> dict:
    return {
        "version": "service-tiers/1",
        "maxAgeDays": 30,
        "entries": [
            {
                "chainId": chain_id,
                "address": address,
                "category": category,
                "tier": "post-incident-corroborated",
                "validFrom": "2024-01-01T00:00:00Z",
                "validUntil": "2027-01-01T00:00:00Z",
                "addressSource": {
                    "source": "https://example.org/alerts/addr",
                    "pageSHA256": "a" * 64,
                    "observedAt": "2024-12-24T00:05:00Z",
                    "collectedAt": "2024-12-24T00:06:00Z",
                },
                "categorySource": {
                    "source": "https://example.org/alerts/cat",
                    "pageSHA256": "b" * 64,
                    "observedAt": "2024-12-24T00:05:00Z",
                    "collectedAt": "2024-12-24T00:06:00Z",
                },
            }
        ],
        "revocations": [],
    }


class FirstResponderTests(unittest.TestCase):
    def test_end_to_end_swap_bridge_label_and_finality(self) -> None:
        attacker = addr(0xA1)
        hop1 = addr(0xB2)
        dex = addr(0xD3)
        usdc = addr(0xA0B8)
        usdc_sink = addr(0xE4)
        arb_wallet = addr(0xC5)
        cex = addr(0xF6)
        guid = hx32(0x123456)
        ts = 1_735_000_000

        session = FirstResponderSession(
            mode="provisional",
            finality_depth_by_chain={1: 2, 42161: 2},
            service_registry=make_service_registry(42161, cex, "exchange"),
        )
        session.ingest_seed({
            "chainId": 1,
            "tx": hx32(1),
            "asset": "ETH",
            "sender": addr(0x99),
            "recipient": attacker,
            "rawAmount": str(10 * 10**18),
            "blockNumber": 100,
            "blockTime": ts,
            "blockHash": hx32(100),
            "parentHash": hx32(99),
        })

        # Block 101: attacker -> hop1 (10 ETH)
        session.process_block(
            1,
            {"blockNumber": 101, "blockHash": hx32(101), "parentHash": hx32(100)},
            transfers=[{
                "tx": hx32(2), "index": 0, "from": attacker, "to": hop1,
                "asset": "ETH", "raw": str(10 * 10**18),
            }],
            block_time=ts + 12,
        )
        # Block 102: hop1 swaps 4 ETH -> 12,000 USDC + sends 6 ETH across Stargate V2 to Arb
        session.process_block(
            1,
            {"blockNumber": 102, "blockHash": hx32(102), "parentHash": hx32(101)},
            transfers=[
                {"tx": hx32(3), "index": 0, "from": hop1, "to": dex, "asset": "ETH", "raw": str(4 * 10**18)},
                {"tx": hx32(4), "index": 1, "from": hop1, "to": addr(0xB001), "asset": "ETH", "raw": str(6 * 10**18)},
            ],
            conversions=[{
                "tx": hx32(3), "index": 0, "blockHash": hx32(102),
                "holder": hop1, "inputAsset": "ETH", "inputWei": str(4 * 10**18),
                "outputAsset": usdc, "outputRaw": str(12_000 * 10**6), "router": dex,
            }],
            bridge_logs=[make_oft_sent(guid, hop1, 30110, 6 * 10**18, 5_990_000_000_000_000_000, tx_n=4, block=102, bhash=hx32(102))],
            block_time=ts + 24,
        )
        # Block 103: hop1 forwards 12,000 USDC to usdc_sink (also promotes block 100-101 to finalized!)
        session.process_block(
            1,
            {"blockNumber": 103, "blockHash": hx32(103), "parentHash": hx32(102)},
            transfers=[
                {"tx": hx32(5), "index": 0, "from": hop1, "to": usdc_sink, "asset": usdc, "raw": str(12_000 * 10**6)},
            ],
            block_time=ts + 36,
        )
        # Arbitrum block 501 receives OFT, block 502 sends to CEX
        session.process_block(
            42161,
            {"blockNumber": 501, "blockHash": hx32(501), "parentHash": hx32(500)},
            bridge_logs=[make_oft_recv(guid, arb_wallet, 30101, 5_990_000_000_000_000_000, tx_n=6, block=501, bhash=hx32(501))],
            block_time=ts + 38,
        )
        session.process_block(
            42161,
            {"blockNumber": 502, "blockHash": hx32(502), "parentHash": hx32(501)},
            transfers=[{
                "tx": hx32(7), "index": 0, "from": arb_wallet, "to": cex,
                "asset": "ETH", "raw": "5990000000000000000",
            }],
            block_time=ts + 40,
        )

        snap = session.snapshot()
        self.assertTrue(verify_snapshot_pin(snap))
        self.assertFalse(verify_snapshot_pin(dict(snap, mode="finalized")))
        self.assertTrue(snap["accounting"]["basisConserved"])
        self.assertTrue(snap["accounting"]["doubleCountPrevented"])
        self.assertEqual(snap["bridgeCorrelation"]["counts"]["matched"], 1)
        self.assertEqual(snap["accounting"]["bridgeFeeRawByAsset"], {"ETH": "10000000000000000"})

        ep_map = {(e["chainId"], e["address"], e["asset"]): e for e in snap["endpoints"]}
        self.assertIn((1, usdc_sink, usdc), ep_map)
        self.assertEqual(ep_map[(1, usdc_sink, usdc)]["raw"], str(12_000 * 10**6))
        self.assertIn((42161, cex, "ETH"), ep_map)
        self.assertEqual(ep_map[(42161, cex, "ETH")]["ending"], "exchange")
        self.assertEqual(ep_map[(42161, cex, "ETH")]["label"]["tier"], "post-incident-corroborated")
        self.assertTrue(ep_map[(42161, cex, "ETH")]["label"]["verified"])

        alert_kinds = {a["kind"] for a in snap["alerts"]}
        for required in ("seed_ingested", "hop_traced", "swap_promoted", "bridge_exit", "bridge_matched", "endpoint_labeled", "block_finalized"):
            self.assertIn(required, alert_kinds)

    def test_two_block_reorg_unwinds_decoy_and_reapplies_canonical_branch(self) -> None:
        attacker = addr(0xA1)
        decoy = addr(0xDEAD)
        canonical_dest = addr(0xBEEF)
        ts = 1_735_000_000

        session = FirstResponderSession(mode="provisional", finality_depth_by_chain={1: 10})
        session.ingest_seed({
            "chainId": 1,
            "tx": hx32(10),
            "asset": "ETH",
            "recipient": attacker,
            "rawAmount": str(5 * 10**18),
            "blockNumber": 100,
            "blockTime": ts,
            "blockHash": hx32(100),
            "parentHash": hx32(99),
        })
        session.process_block(
            1,
            {"blockNumber": 101, "blockHash": hx32(101), "parentHash": hx32(100)},
            transfers=[{"tx": hx32(11), "from": attacker, "to": decoy, "asset": "ETH", "raw": str(5 * 10**18)}],
            block_time=ts + 12,
        )
        session.process_block(
            1,
            {"blockNumber": 102, "blockHash": hx32(102), "parentHash": hx32(101)},
            block_time=ts + 24,
        )
        self.assertEqual([e["address"] for e in session.snapshot()["endpoints"]], [decoy])

        # 2-block reorg replacing 101 & 102 with canonical branch to canonical_dest
        update = session.process_branch(
            1,
            [
                {
                    "header": {"blockNumber": 101, "blockHash": hx32(201), "parentHash": hx32(100)},
                    "blockTime": ts + 13,
                    "transfers": [{"tx": hx32(21), "from": attacker, "to": canonical_dest, "asset": "ETH", "raw": str(5 * 10**18)}],
                },
                {
                    "header": {"blockNumber": 102, "blockHash": hx32(202), "parentHash": hx32(201)},
                    "blockTime": ts + 25,
                    "transfers": [],
                },
                {
                    "header": {"blockNumber": 103, "blockHash": hx32(203), "parentHash": hx32(202)},
                    "blockTime": ts + 37,
                    "transfers": [],
                },
            ],
        )
        self.assertEqual(update["status"], "reorg")
        self.assertEqual(update["reorg"]["invalidatedBlocks"], [101, 102])
        snap = session.snapshot()
        self.assertTrue(session.trackers[1].canonical_chain_valid())
        self.assertEqual([e["address"] for e in snap["endpoints"]], [canonical_dest])
        self.assertTrue(snap["accounting"]["basisConserved"])
        self.assertTrue(any(a["kind"] == "reorg_rewound" for a in snap["alerts"]))

    def test_watchlist_auto_trigger_respects_threshold(self) -> None:
        vault = addr(0x5011)
        drainer = addr(0xD00D)
        finding = Finding(
            rule_id="SOL-001",
            title="Permissionless state change",
            severity="high",
            confidence="high",
            category="access-control",
            file="Vault.sol",
            line=18,
            snippet="function withdraw() public",
            evidence_sha256="c" * 64,
            remediation="Add access control.",
        )
        report = build_scan_report(
            target="Vault.sol",
            files_scanned=[{"path": "Vault.sol", "sha256": "d" * 64, "label": "Vault"}],
            findings=[finding],
            chain_id=8453,
        )
        wl = build_watchlist(report, address_map={"Vault.sol": vault})
        wl_dict = json.loads(wl.to_json())

        session = FirstResponderSession(watchlist=wl_dict, min_drain_raw=str(10**18))
        # Dust below threshold must NOT trigger.
        session.process_block(
            8453,
            {"blockNumber": 25_000_000, "blockHash": hx32(500), "parentHash": hx32(499)},
            transfers=[{"tx": hx32(1), "from": vault, "to": drainer, "asset": "ETH", "raw": "1000"}],
            block_time=1_735_000_000,
        )
        self.assertIsNone(session.seed)

        # Drain >= threshold auto-triggers with full scanner provenance.
        session.process_block(
            8453,
            {"blockNumber": 25_000_001, "blockHash": hx32(501), "parentHash": hx32(500)},
            transfers=[{"tx": hx32(2), "from": vault, "to": drainer, "asset": "ETH", "raw": str(2 * 10**18)}],
            block_time=1_735_000_002,
        )
        snap = session.snapshot()
        self.assertIsNotNone(snap["seed"])
        self.assertEqual(snap["seed"]["recipient"], drainer)
        self.assertEqual(snap["watchlistTrigger"]["watchedContract"], vault)
        self.assertEqual(snap["watchlistTrigger"]["findingIds"], ["SOL-001"])
        self.assertEqual(snap["watchlistTrigger"]["watchlistSha256"], wl.watchlist_sha256)

    def test_pending_bridge_and_float_rejection(self) -> None:
        session = FirstResponderSession()
        with self.assertRaises(ValueError):
            session.ingest_seed({
                "chainId": 1, "tx": hx32(1), "asset": "ETH", "recipient": addr(1),
                "rawAmount": 1.5, "blockNumber": 100,
            })

        session.ingest_seed({
            "chainId": 1, "tx": hx32(1), "asset": "ETH", "recipient": addr(1),
            "rawAmount": str(10**18), "blockNumber": 100,
            "blockHash": hx32(100), "parentHash": hx32(99),
        })
        guid = hx32(888)
        session.process_block(
            1,
            {"blockNumber": 101, "blockHash": hx32(101), "parentHash": hx32(100)},
            transfers=[{"tx": hx32(2), "from": addr(1), "to": addr(0xB001), "asset": "ETH", "raw": str(10**18)}],
            bridge_logs=[make_oft_sent(guid, addr(1), 30184, 10**18, 990 * 10**15, tx_n=2, block=101, bhash=hx32(101))],
        )
        snap = session.snapshot()
        self.assertEqual(snap["bridgeCorrelation"]["counts"]["pending"], 1)
        self.assertEqual(snap["endpoints"][0]["ending"], "bridge_pending")
        self.assertEqual(snap["endpoints"][0]["destChainId"], 8453)
        self.assertTrue(snap["accounting"]["basisConserved"])

    def test_parent_mismatch_reorg_does_not_store_orphan_payload(self) -> None:
        attacker = addr(0xA1)
        decoy = addr(0xDEAD)
        orphan_dest = addr(0xCAFE)
        ts = 1_735_000_000

        session = FirstResponderSession(mode="provisional", finality_depth_by_chain={1: 10})
        session.ingest_seed({
            "chainId": 1,
            "tx": hx32(10),
            "asset": "ETH",
            "recipient": attacker,
            "rawAmount": str(5 * 10**18),
            "blockNumber": 100,
            "blockTime": ts,
            "blockHash": hx32(100),
            "parentHash": hx32(99),
        })
        session.process_block(
            1,
            {"blockNumber": 101, "blockHash": hx32(101), "parentHash": hx32(100)},
            transfers=[{"tx": hx32(11), "from": attacker, "to": decoy, "asset": "ETH", "raw": str(5 * 10**18)}],
            block_time=ts + 12,
        )
        # Incoming block 102 with mismatched parentHash (does not chain onto 101).
        update = session.process_block(
            1,
            {"blockNumber": 102, "blockHash": hx32(999), "parentHash": hx32(888)},
            transfers=[{"tx": hx32(12), "from": attacker, "to": orphan_dest, "asset": "ETH", "raw": str(5 * 10**18)}],
            block_time=ts + 24,
        )
        self.assertEqual(update["status"], "reorg")
        self.assertNotIn(102, session.trackers[1].headers)
        self.assertNotIn(102, session._payloads[1])
        self.assertNotIn(orphan_dest, [e["address"] for e in session.snapshot()["endpoints"]])
        self.assertTrue(session.snapshot()["accounting"]["basisConserved"])

    def test_min_transfer_raw_filters_dust_and_address_poisoning(self) -> None:
        attacker = addr(0xA1)
        spoof_src = addr(0xA999)
        real_dest = addr(0xB2)
        dust_dest = addr(0xB999)
        ts = 1_735_000_000

        session = FirstResponderSession(
            mode="provisional",
            min_transfer_raw="1000",
            finality_depth_by_chain={1: 10},
        )
        session.ingest_seed({
            "chainId": 1,
            "tx": hx32(1),
            "asset": "ETH",
            "recipient": attacker,
            "rawAmount": str(10_000),
            "blockNumber": 100,
            "blockTime": ts,
            "blockHash": hx32(100),
            "parentHash": hx32(99),
        })
        session.process_block(
            1,
            {"blockNumber": 101, "blockHash": hx32(101), "parentHash": hx32(100)},
            transfers=[
                # Outbound 1-wei dust spam
                {"tx": hx32(2), "index": 0, "from": attacker, "to": dust_dest, "asset": "ETH", "raw": "1"},
                # Inbound address-poisoning 5-wei dust
                {"tx": hx32(3), "index": 1, "from": spoof_src, "to": attacker, "asset": "ETH", "raw": "5"},
                # Legitimate transfer
                {"tx": hx32(4), "index": 2, "from": attacker, "to": real_dest, "asset": "ETH", "raw": "10000"},
            ],
            block_time=ts + 12,
        )
        snap = session.snapshot()
        self.assertEqual(session.filtered_dust_count, 2)
        self.assertEqual(snap["accounting"]["filtered_dust_count"], 2)
        self.assertEqual([e["address"] for e in snap["endpoints"]], [real_dest])
        self.assertEqual(snap["endpoints"][0]["raw"], "10000")
        self.assertTrue(snap["accounting"]["basisConserved"])
        self.assertEqual(len(snap["hops"]), 1)

    def test_eight_hop_peel_chain_split_and_merge_conservation(self) -> None:
        # Split 1000 into 600 (peel branch A, 8 hops) and 400 (branch B, 4 hops), reconverging into CEX.
        ts = 1_735_000_000
        attacker = addr(0xA0)
        cex = addr(0xCE)
        peel_a = [addr(0x100 + i) for i in range(1, 8)]  # 7 intermediate wallets -> hop 8 into cex
        peel_b = [addr(0x200 + i) for i in range(1, 4)]  # 3 intermediate wallets -> hop 4 into cex

        session = FirstResponderSession(
            mode="provisional",
            max_hops=10,
            finality_depth_by_chain={1: 20},
            service_registry=make_service_registry(1, cex, "exchange"),
        )
        session.ingest_seed({
            "chainId": 1,
            "tx": hx32(1),
            "asset": "ETH",
            "recipient": attacker,
            "rawAmount": "1000",
            "blockNumber": 100,
            "blockTime": ts,
            "blockHash": hx32(100),
            "parentHash": hx32(99),
        })
        blk = 100
        tx_n = 1
        prev_hash = hx32(100)

        def send(frm: str, to: str, amt: int) -> None:
            nonlocal blk, tx_n, prev_hash
            blk += 1
            tx_n += 1
            bh = hx32(blk)
            session.process_block(
                1,
                {"blockNumber": blk, "blockHash": bh, "parentHash": prev_hash},
                transfers=[{"tx": hx32(tx_n), "from": frm, "to": to, "asset": "ETH", "raw": str(amt)}],
                block_time=ts + 12 * (blk - 100),
            )
            prev_hash = bh

        # Branch A: attacker -> peel_a[0] -> ... -> peel_a[6] -> cex (8 hops, 600 wei)
        send(attacker, peel_a[0], 600)
        for i in range(6):
            send(peel_a[i], peel_a[i + 1], 600)
        send(peel_a[6], cex, 600)

        # Branch B: attacker -> peel_b[0] -> peel_b[1] -> peel_b[2] -> cex (4 hops, 400 wei)
        send(attacker, peel_b[0], 400)
        for i in range(2):
            send(peel_b[i], peel_b[i + 1], 400)
        send(peel_b[2], cex, 400)

        snap = session.snapshot()
        self.assertTrue(snap["accounting"]["basisConserved"])
        self.assertTrue(snap["accounting"]["doubleCountPrevented"])
        self.assertEqual(len(snap["endpoints"]), 1)
        ep = snap["endpoints"][0]
        self.assertEqual(ep["address"], cex)
        self.assertEqual(ep["raw"], "1000")
        self.assertEqual(ep["hop"], 8)
        self.assertEqual(ep["ending"], "exchange")

    def test_hop_limit_lot_does_not_block_shorter_path_merged_lot(self) -> None:
        ts = 1_735_000_000
        attacker = addr(0xA0)
        w1 = addr(0xB1)
        hub = addr(0xB2)
        final_dest = addr(0xC3)

        session = FirstResponderSession(mode="provisional", max_hops=2, finality_depth_by_chain={1: 10})
        session.ingest_seed({
            "chainId": 1, "tx": hx32(1), "asset": "ETH", "recipient": attacker,
            "rawAmount": "100", "blockNumber": 100, "blockTime": ts,
            "blockHash": hx32(100), "parentHash": hx32(99),
        })
        # Hop 1: 60 to w1, 40 directly to hub (hop 1 at hub).
        session.process_block(
            1, {"blockNumber": 101, "blockHash": hx32(101), "parentHash": hx32(100)},
            transfers=[
                {"tx": hx32(2), "index": 0, "from": attacker, "to": w1, "asset": "ETH", "raw": "60"},
            ],
            block_time=ts + 12,
        )
        # Hop 2: w1 -> hub (60 arrives at hub at hop 2 == max_hops FIRST).
        session.process_block(
            1, {"blockNumber": 102, "blockHash": hx32(102), "parentHash": hx32(101)},
            transfers=[{"tx": hx32(3), "index": 0, "from": w1, "to": hub, "asset": "ETH", "raw": "60"}],
            block_time=ts + 24,
        )
        # Hop 1: attacker -> hub (40 arrives at hub at hop 1 < max_hops SECOND).
        session.process_block(
            1, {"blockNumber": 103, "blockHash": hx32(103), "parentHash": hx32(102)},
            transfers=[{"tx": hx32(4), "index": 0, "from": attacker, "to": hub, "asset": "ETH", "raw": "40"}],
            block_time=ts + 36,
        )
        # hub -> final_dest (40): must skip the parked hop-2 lot and forward the hop-1 lot!
        session.process_block(
            1, {"blockNumber": 104, "blockHash": hx32(104), "parentHash": hx32(103)},
            transfers=[{"tx": hx32(5), "index": 0, "from": hub, "to": final_dest, "asset": "ETH", "raw": "40"}],
            block_time=ts + 48,
        )
        snap = session.snapshot()
        self.assertTrue(snap["accounting"]["basisConserved"])
        ep_map = {e["address"]: e for e in snap["endpoints"]}
        self.assertEqual(ep_map[hub]["raw"], "60")
        self.assertEqual(ep_map[hub]["ending"], "hop_limit")
        self.assertEqual(ep_map[final_dest]["raw"], "40")


if __name__ == "__main__":
    unittest.main()
