"""Pure-stdlib unit tests for IncidentService/Store, /scan integration, and hardened ingestors."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "tracer") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "tracer"))

from backend.incident_api import (
    INCIDENT_RECORD_VERSION,
    IncidentNotFoundError,
    IncidentService,
    IncidentStore,
    IncidentValidationError,
)
from backend.ingestion.evm import EVM_CHAIN_CONFIG, EVMIngestor, IngestionError as EVMIngestionError, format_units
from backend.ingestion.icp import ICPIngestor, IngestionError as ICPIngestionError
from backend.ingestion.solana import (
    SPL_TOKEN_2022_PROGRAM_ID,
    SPL_TOKEN_PROGRAM_ID,
    SYSTEM_PROGRAM_ID,
    IngestionError as SolanaIngestionError,
    SolanaIngestor,
    parse_solana_transaction,
)
from bridge_correlate import PROTOCOL_OFT, CrossChainLeg
from scanner.schema import verify_report_pin, verify_watchlist_pin

ADDR_A = "0x1111111111111111111111111111111111111111"
ADDR_B = "0x2222222222222222222222222222222222222222"
ADDR_C = "0x3333333333333333333333333333333333333333"
TOKEN_USDC = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"
TX_1 = "0x" + "a1" * 32
TX_2 = "0x" + "b2" * 32
BLK_100 = "0x" + "10" * 32
BLK_101A = "0x" + "11" * 32
BLK_101B = "0x" + "22" * 32
GUID_1 = "0x" + "cc" * 32


class _FakeResponse:
    def __init__(self, status_code: int, payload: dict):
        self.status_code = status_code
        self._payload = payload

    def json(self) -> dict:
        return self._payload


class _FakeDB:
    def __init__(self) -> None:
        self.rows: list[tuple] = []

    def add_transaction(self, *args, **kwargs) -> bool:
        self.rows.append((args, kwargs))
        return True


class IncidentServiceTest(unittest.TestCase):
    def test_create_persist_reload_and_sse_with_reorg_and_bridge(self) -> None:
        src_leg = CrossChainLeg(
            protocol=PROTOCOL_OFT,
            direction="source",
            chain_id=1,
            tx=TX_1,
            block=100,
            log_index=3,
            contract=ADDR_C,
            asset=TOKEN_USDC,
            sender=ADDR_A,
            recipient=ADDR_B,
            raw_amount="1000000",
            correlation_key=GUID_1,
            dest_chain_id=42161,
        )
        dst_leg = CrossChainLeg(
            protocol=PROTOCOL_OFT,
            direction="destination",
            chain_id=42161,
            tx=TX_2,
            block=290000010,
            log_index=1,
            contract=ADDR_C,
            asset=TOKEN_USDC,
            sender=ADDR_A,
            recipient=ADDR_B,
            raw_amount="999000",
            correlation_key=GUID_1,
            source_chain_id=1,
        )
        conv_lots = [
            {
                "lotId": "lot-1",
                "origin": 1,
                "tx": TX_1,
                "hop": 1,
                "holder": ADDR_A,
                "asset": TOKEN_USDC,
                "raw": "1000000",
                "exactShare": "500000000000000000",
                "block": 100,
                "index": 1,
                "sequence": 0,
            }
        ]
        conv_events = [
            {
                "tx": TX_2,
                "block": 101,
                "index": 0,
                "sequence": 0,
                "from": ADDR_A,
                "to": ADDR_C,
                "asset": TOKEN_USDC,
                "raw": "600000",
            }
        ]

        with tempfile.TemporaryDirectory() as tmp:
            store = IncidentStore(storage_dir=tmp)
            service = IncidentService(store=store)
            created = service.create_incident(
                {
                    "incident_id": "inc-test-001",
                    "chain_id": 1,
                    "finality_mode": "provisional",
                    "finality_depth": 5,
                    "seed": {
                        "tx": TX_1,
                        "asset": "ETH",
                        "raw": "500000000000000000",
                        "recipient": ADDR_A,
                        "blockNumber": 100,
                    },
                    "headers": [
                        {"block_number": 100, "block_hash": BLK_100, "parent_hash": "0x" + "00" * 32, "timestamp": 1000},
                        {"block_number": 101, "block_hash": BLK_101A, "parent_hash": BLK_100, "timestamp": 1012},
                        {"block_number": 101, "block_hash": BLK_101B, "parent_hash": BLK_100, "timestamp": 1012},
                    ],
                    "bridge_source_legs": [src_leg.to_dict()],
                    "bridge_dest_events": [dst_leg.to_dict()],
                    "conversion_lots": conv_lots,
                    "conversion_events": conv_events,
                    "scan_report_pin": "ab" * 32,
                }
            )
            self.assertEqual(created["version"], INCIDENT_RECORD_VERSION)
            self.assertEqual(created["status"], "active")
            self.assertTrue(IncidentStore.verify_pin(created))
            self.assertEqual(created["trace"]["bridge_correlation"]["counts"]["matched"], 1)
            self.assertTrue(created["trace"]["post_conversion"]["conserved"])
            self.assertEqual(created["trace"]["headers"]["reorgCount"], 1)

            # Reload from disk into a fresh store/service instance
            reloaded_service = IncidentService(store=IncidentStore(storage_dir=tmp))
            fetched = reloaded_service.get_incident("inc-test-001")
            self.assertEqual(fetched["manifest_pin"], created["manifest_pin"])
            self.assertEqual(reloaded_service.list_incidents()["count"], 1)

            tampered = dict(fetched)
            tampered["manifest"] = {**fetched["manifest"], "chain_id": 137}
            self.assertFalse(IncidentStore.verify_pin(tampered))

            sse = reloaded_service.format_incident_sse("inc-test-001", since_seq=0)
            self.assertIn("event: incident_created", sse)
            self.assertIn("event: reorg_detected", sse)
            self.assertIn("event: bridge_correlated", sse)
            self.assertIn("event: conversion_allocated", sse)

            tail_sse = reloaded_service.format_incident_sse("inc-test-001", since_seq=len(created["events"]) - 1)
            self.assertEqual(tail_sse.count("event: "), 1)

    def test_scan_endpoint_and_validation(self) -> None:
        service = IncidentService()
        hardened = """\
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract CaseRegistry {
    address public owner;
    mapping(address => bool) public authorizedReporters;
    mapping(uint256 => bytes32) public manifests;
    uint256 public caseCount;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    modifier onlyAuthorized() {
        require(msg.sender == owner || authorizedReporters[msg.sender], "not authorized");
        _;
    }

    constructor() {
        owner = msg.sender;
        authorizedReporters[msg.sender] = true;
    }

    function setReporter(address _reporter, bool _authorized) external onlyOwner {
        require(_reporter != address(0), "zero address");
        authorizedReporters[_reporter] = _authorized;
    }

    function fileCase(bytes32 _manifestPin) external onlyAuthorized returns (uint256) {
        require(_manifestPin != bytes32(0), "empty manifest pin");
        caseCount++;
        manifests[caseCount] = _manifestPin;
        return caseCount;
    }
}
"""
        clean_res = service.scan_code({"source": hardened, "file_path": "CaseRegistry.sol", "chain_id": 8453})
        self.assertTrue(verify_report_pin(clean_res["report"]))
        self.assertEqual(clean_res["report"]["findings"], [])
        self.assertTrue(verify_watchlist_pin(clean_res["watchlist"]))

        vuln_res = service.scan_code(
            {
                "source": "pragma solidity ^0.8.0;\ncontract R { uint256 x; function bump() external { x++; } }\n",
                "file_path": "R.sol",
                "chain_id": 1,
                "address": ADDR_B,
            }
        )
        self.assertTrue(verify_report_pin(vuln_res["report"]))
        self.assertIn("SOL-001", {f["rule_id"] for f in vuln_res["report"]["findings"]})
        self.assertEqual(vuln_res["watchlist"]["entries"][0]["address"], ADDR_B.lower())

        with self.assertRaises(IncidentValidationError):
            service.create_incident({"chain_id": 999999, "seed": {"tx": TX_1, "asset": "ETH", "raw": "1", "recipient": ADDR_A}})
        with self.assertRaises(IncidentValidationError):
            service.create_incident({"chain_id": 1, "seed": {"tx": TX_1, "asset": "ETH", "raw": 1.5, "recipient": ADDR_A}})
        with self.assertRaises(IncidentNotFoundError):
            service.get_incident("does-not-exist")

    def test_service_registry_tuple_path_traversal_and_status_guard(self) -> None:
        svc_ev = {
            "source": "https://example.org/exchange",
            "observedAt": "2026-01-01T00:00:00Z",
            "collectedAt": "2026-01-02T00:00:00Z",
            "pageSHA256": "b" * 64,
        }
        svc_reg = {
            "version": "service-tiers/1",
            "maxAgeDays": 30,
            "entries": [
                {
                    "chainId": 1,
                    "address": ADDR_B,
                    "category": "exchange",
                    "tier": "post-incident-corroborated",
                    "validFrom": "2026-01-01T00:00:00Z",
                    "validUntil": "2026-01-31T00:00:00Z",
                    "addressSource": svc_ev,
                    "categorySource": svc_ev,
                }
            ],
            "revocations": [],
        }
        svc_snapshot = {
            "chainId": 1,
            "asOf": "2026-01-05T00:00:00Z",
            "accounting": {
                "credits": [{"blockTime": "2026-01-02T00:00:00Z"}],
                "lastBlockTime": "2026-01-03T00:00:00Z",
                "endings": {ADDR_B: "100"},
            },
        }
        pending_src = CrossChainLeg(
            protocol=PROTOCOL_OFT,
            direction="source",
            chain_id=1,
            tx=TX_1,
            block=100,
            log_index=0,
            contract=ADDR_C,
            asset=TOKEN_USDC,
            sender=ADDR_A,
            recipient=ADDR_B,
            raw_amount="1000",
            correlation_key=GUID_1,
            dest_chain_id=42161,
        )

        with tempfile.TemporaryDirectory() as tmp:
            service = IncidentService(store=IncidentStore(storage_dir=tmp))
            created = service.create_incident(
                {
                    "incident_id": "inc_svc_01",
                    "chain_id": 1,
                    "finality_mode": "finalized",
                    "seed": {"tx": TX_1, "asset": "ETH", "raw": "100", "recipient": ADDR_A},
                    "headers": [
                        {"blockNumber": 100, "blockHash": BLK_100, "parentHash": "0x" + "00" * 32},
                    ],
                    "bridge_source_legs": [pending_src.to_dict()],
                    "pending_chains": [42161],
                    "service_registry": svc_reg,
                    "service_snapshot": svc_snapshot,
                }
            )
            self.assertIn(ADDR_B, created["trace"]["service_labels"]["labels"])
            self.assertEqual(created["trace"]["service_labels"]["excluded"], {})
            svc_events = [e for e in created["events"] if e["event_type"] == "services_resolved"]
            self.assertEqual(svc_events[0]["payload"], {"labeled": 1, "excluded": 0})
            # Finalized mode must stay active while bridge correlation is still pending
            self.assertEqual(created["status"], "active")

            # Path traversal IDs rejected
            for bad_id in ("../escape", "a/b", "inc.json", "", "x" * 65):
                with self.assertRaises(IncidentValidationError, msg=f"Should reject {bad_id!r}"):
                    service.create_incident(
                        {
                            "incident_id": bad_id,
                            "chain_id": 1,
                            "seed": {"tx": TX_1, "asset": "ETH", "raw": "1", "recipient": ADDR_A},
                        }
                    )


class HardenedIngestorsTest(unittest.TestCase):
    def test_evm_supports_five_chains_and_fails_loud_without_mock_data(self) -> None:
        self.assertEqual(sorted(EVM_CHAIN_CONFIG), [1, 56, 137, 8453, 42161])
        for cid in EVM_CHAIN_CONFIG:
            ing = EVMIngestor(chain_id=cid, alchemy_api_key="", etherscan_api_key="")
            self.assertTrue(ing.base_url)
            with self.assertRaises(EVMIngestionError) as ctx:
                ing.fetch_transactions(ADDR_A)
            self.assertEqual(ctx.exception.code, "missing_api_key")

        with self.assertRaises(EVMIngestionError):
            EVMIngestor(chain_id=999)

    def test_evm_exact_raw_integers_code_cache_and_retry(self) -> None:
        calls: list[tuple[str, dict]] = []
        state = {"code_calls": 0, "transfer_attempts": 0}

        def fake_post(url: str, json: dict, timeout: int = 30):
            calls.append((url, json))
            method = json["method"]
            if method == "alchemy_getAssetTransfers":
                state["transfer_attempts"] += 1
                if state["transfer_attempts"] == 1:
                    return _FakeResponse(429, {"error": "rate limited"})
                return _FakeResponse(
                    200,
                    {
                        "result": {
                            "transfers": [
                                {
                                    "hash": TX_1,
                                    "from": ADDR_A,
                                    "to": ADDR_B,
                                    "asset": "ETH",
                                    "blockNum": "0x100",
                                    "rawContract": {"value": "0xde0b6b3a7640001", "decimal": "0x12"},
                                    "metadata": {"blockTimestamp": "2026-01-01T00:00:00Z"},
                                },
                                {
                                    "hash": TX_2,
                                    "from": ADDR_A,
                                    "to": ADDR_B,
                                    "asset": "ETH",
                                    "blockNum": "0x101",
                                    "rawContract": {"value": "0x1", "decimal": "0x12"},
                                    "metadata": {"blockTimestamp": "2026-01-01T00:00:12Z"},
                                },
                            ]
                        }
                    },
                )
            if method == "eth_getCode":
                state["code_calls"] += 1
                return _FakeResponse(200, {"result": "0x6080604052"})
            raise AssertionError(f"Unexpected method {method}")

        db = _FakeDB()
        ing = EVMIngestor(
            chain_id=8453,
            alchemy_api_key="test-key",
            etherscan_api_key="",
            http_post=fake_post,
            db_client=db,
            sleep_fn=lambda _: None,
            max_retries=2,
        )
        txs = ing.fetch_transactions_metadata(ADDR_A, limit=10)
        self.assertEqual(len(txs), 2)
        self.assertEqual(state["transfer_attempts"], 2)  # retried 429 once
        self.assertEqual(state["code_calls"], 1)  # cached eth_getCode for ADDR_B!
        by_hash = {t["hash"]: t for t in txs}
        self.assertEqual(by_hash[TX_1]["raw_value"], str(0xDE0B6B3A7640001))
        self.assertEqual(by_hash[TX_1]["value"], "1.000000000000000001")
        self.assertEqual(by_hash[TX_2]["value"], format_units(1, 18))
        self.assertTrue(by_hash[TX_1]["is_contract"])

    def test_solana_exact_sol_spl_and_inner_instruction_parsing(self) -> None:
        wallet = "11111111111111111111111111111111"
        dest_sol = "22222222222222222222222222222222"
        src_ata = "33333333333333333333333333333333"
        dst_ata = "44444444444444444444444444444444"
        mint = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"

        tx_data = {
            "blockTime": 1700000000,
            "meta": {
                "err": None,
                "preTokenBalances": [
                    {"accountIndex": 1, "owner": wallet, "mint": mint, "uiTokenAmount": {"decimals": 6}},
                    {"accountIndex": 2, "owner": dest_sol, "mint": mint, "uiTokenAmount": {"decimals": 6}},
                ],
                "postTokenBalances": [],
                "innerInstructions": [
                    {
                        "index": 1,
                        "instructions": [
                            {
                                "program": "spl-token-2022",
                                "programId": SPL_TOKEN_2022_PROGRAM_ID,
                                "parsed": {
                                    "type": "transfer",
                                    "info": {
                                        "source": src_ata,
                                        "destination": dst_ata,
                                        "authority": wallet,
                                        "amount": "2500001",
                                    },
                                },
                            }
                        ],
                    }
                ],
            },
            "transaction": {
                "message": {
                    "accountKeys": [wallet, src_ata, dst_ata, dest_sol],
                    "instructions": [
                        {
                            "program": "system",
                            "programId": SYSTEM_PROGRAM_ID,
                            "parsed": {
                                "type": "transfer",
                                "info": {"source": wallet, "destination": dest_sol, "lamports": 1000000001},
                            },
                        },
                        {
                            "program": "spl-token",
                            "programId": SPL_TOKEN_PROGRAM_ID,
                            "parsed": {
                                "type": "transferChecked",
                                "info": {
                                    "source": src_ata,
                                    "destination": dst_ata,
                                    "authority": wallet,
                                    "mint": mint,
                                    "tokenAmount": {"amount": "5000000", "decimals": 6},
                                },
                            },
                        },
                    ],
                }
            },
        }
        parsed = parse_solana_transaction("sig123", tx_data, focus_address=wallet)
        self.assertEqual(len(parsed), 3)
        self.assertEqual(parsed[0]["asset"], "SOL")
        self.assertEqual(parsed[0]["raw_value"], "1000000001")
        self.assertEqual(parsed[0]["value"], "1.000000001")
        self.assertEqual(parsed[0]["location"], "ix:0")
        self.assertEqual(parsed[0]["direction"], "outgoing")

        self.assertEqual(parsed[1]["asset"], mint)
        self.assertEqual(parsed[1]["raw_value"], "5000000")
        self.assertEqual(parsed[1]["value"], "5")
        self.assertEqual(parsed[1]["location"], "ix:1")

        self.assertEqual(parsed[2]["asset"], mint)
        self.assertEqual(parsed[2]["raw_value"], "2500001")
        self.assertEqual(parsed[2]["value"], "2.500001")
        self.assertEqual(parsed[2]["location"], "ix:1.inner:0")

        # Failed tx returns empty list
        failed_tx = {**tx_data, "meta": {**tx_data["meta"], "err": {"InstructionError": [0, "Custom"]}}}
        self.assertEqual(parse_solana_transaction("sig_fail", failed_tx), [])

        # RPC failure raises IngestionError (no silent drop)
        ing = SolanaIngestor(
            http_post=lambda *a, **kw: _FakeResponse(503, {}),
            sleep_fn=lambda _: None,
            max_retries=1,
        )
        with self.assertRaises(SolanaIngestionError):
            ing.fetch_parsed_transfers(dest_sol)

    def test_icp_fails_loud_and_uses_exact_e8s(self) -> None:
        addr = "a" * 64
        ing_fail = ICPIngestor(http_get=lambda *a, **kw: _FakeResponse(502, {}))
        with self.assertRaises(ICPIngestionError) as ctx:
            ing_fail.fetch_transactions(addr)
        self.assertEqual(ctx.exception.code, "http_502")

        ing_err = ICPIngestor(http_get=lambda *a, **kw: _FakeResponse(200, {"error": "down"}))
        with self.assertRaises(ICPIngestionError):
            ing_err.fetch_parsed_transfers(addr)

        ing_ok = ICPIngestor(
            http_get=lambda *a, **kw: _FakeResponse(
                200,
                {
                    "data": [
                        {
                            "hash": "icp1",
                            "from": addr,
                            "to": "b" * 64,
                            "amount": 100000001,
                            "timestamp": "1700000000",
                        }
                    ]
                },
            )
        )
        rows = ing_ok.fetch_parsed_transfers(addr)
        self.assertEqual(rows[0]["raw_value"], "100000001")
        self.assertEqual(rows[0]["value"], "1.00000001")
        self.assertEqual(rows[0]["direction"], "outgoing")


class LiveIncidentAPITest(unittest.TestCase):
    def test_live_session_streaming_reorg_and_sse(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            service = IncidentService(store=IncidentStore(storage_dir=tmp))
            created = service.start_live_incident(
                {
                    "incident_id": "live-api-01",
                    "chain_id": 1,
                    "finality_mode": "provisional",
                    "min_transfer_raw": "1000",
                    "finality_depth_by_chain": {1: 10},
                    "seed": {
                        "tx": TX_1,
                        "asset": "ETH",
                        "recipient": ADDR_A,
                        "rawAmount": "1000000",
                        "blockNumber": 100,
                        "blockHash": BLK_100,
                        "parentHash": "0x" + "00" * 32,
                    },
                }
            )
            self.assertEqual(created["revision"], 1)
            self.assertTrue(IncidentStore.verify_pin(created))
            self.assertEqual(created["events"][0]["event_type"], "seed_ingested")
            seq_after_seed = created["events"][-1]["seq"]

            # Block 101: 1-wei dust spam filtered + valid transfer to decoy ADDR_B
            res1 = service.ingest_live_blocks(
                "live-api-01",
                {
                    "blocks": [
                        {
                            "header": {"blockNumber": 101, "blockHash": BLK_101A, "parentHash": BLK_100},
                            "transfers": [
                                {"tx": "0x" + "d1" * 32, "index": 0, "from": ADDR_A, "to": ADDR_C, "asset": "ETH", "raw": "1"},
                                {"tx": TX_2, "index": 1, "from": ADDR_A, "to": ADDR_B, "asset": "ETH", "raw": "1000000"},
                            ],
                        }
                    ]
                },
            )
            inc1 = res1["incident"]
            self.assertEqual(inc1["revision"], 2)
            self.assertTrue(IncidentStore.verify_pin(inc1))
            snap1 = inc1["trace"]["live_snapshot"]
            self.assertEqual(snap1["accounting"]["filtered_dust_count"], 1)
            self.assertEqual([e["address"] for e in snap1["endpoints"]], [ADDR_B])

            # 1-block reorg replacing BLK_101A with BLK_101B routing funds to ADDR_C
            res2 = service.ingest_live_blocks(
                "live-api-01",
                {
                    "branch": {
                        "chain_id": 1,
                        "blocks": [
                            {
                                "header": {"blockNumber": 101, "blockHash": BLK_101B, "parentHash": BLK_100},
                                "transfers": [
                                    {"tx": "0x" + "e1" * 32, "index": 0, "from": ADDR_A, "to": ADDR_C, "asset": "ETH", "raw": "1000000"},
                                ],
                            },
                            {
                                "header": {"blockNumber": 102, "blockHash": "0x" + "33" * 32, "parentHash": BLK_101B},
                                "transfers": [],
                            },
                        ],
                    }
                },
            )
            inc2 = res2["incident"]
            self.assertEqual(inc2["revision"], 3)
            self.assertTrue(IncidentStore.verify_pin(inc2))
            snap2 = inc2["trace"]["live_snapshot"]
            self.assertEqual([e["address"] for e in snap2["endpoints"]], [ADDR_C])
            self.assertTrue(snap2["accounting"]["basisConserved"])

            sse = service.format_incident_sse("live-api-01", since_seq=seq_after_seed)
            self.assertIn("event: hop_traced", sse)
            self.assertIn("event: reorg_rewound", sse)

    def test_replay_slice_incident_persists_scorecard_and_pin(self) -> None:
        import slice_pack as sp

        demo_slice = sp.build_demo_slice()
        with tempfile.TemporaryDirectory() as tmp:
            service = IncidentService(store=IncidentStore(storage_dir=tmp))
            result = service.replay_slice_incident({"incident_id": "replay-demo-01", "slice": demo_slice})
            inc = result["incident"]
            score = result["scorecard"]
            self.assertTrue(IncidentStore.verify_pin(inc))
            self.assertEqual(inc["manifest"]["source_slice_pin"], demo_slice["sliceSha256"])
            self.assertIsNotNone(score)
            self.assertEqual(score["endpointF1"], 1.0)
            self.assertEqual(score["bridgeMatchRate"], 1.0)
            self.assertTrue(score["basisConserved"])

            # Tampered slice pin must be rejected.
            bad_slice = dict(demo_slice, sliceSha256="0" * 64)
            with self.assertRaises(IncidentValidationError):
                service.replay_slice_incident(bad_slice)

            # Non-existent session block ingest raises IncidentNotFoundError.
            with self.assertRaises(IncidentNotFoundError):
                service.ingest_live_blocks("missing-id", {"blocks": [{"header": {"blockNumber": 1, "blockHash": BLK_100, "parentHash": "0x" + "00" * 32}}]})

            # Wrapped bridgeLogs (e.g., THORChain) + CCTP burnToken must replay at 1.0/1.0.
            import slice_tuner as st

            multi_slice = st._scenario_multi_bridge_split()["slice"]
            multi_res = service.replay_slice_incident({"incident_id": "replay-multi-01", "slice": multi_slice})
            multi_score = multi_res["scorecard"]
            self.assertEqual(multi_score["bridgeMatchRate"], 1.0)
            self.assertEqual(multi_score["endpointF1"], 1.0)
            self.assertEqual(multi_score["extraEndpoints"], [])
            self.assertTrue(multi_score["basisConserved"])


if __name__ == "__main__":
    unittest.main()
