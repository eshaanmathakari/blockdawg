"""Unified BlockDawg Observatory Backend API (v2 / v0.3.0).

Pure Python 3.12 stdlib service core (``ObservatoryService``) backed by
``observatory.store.ObservatoryStore`` (SQLite), integrating:
  - ``observatory``: taxonomy, defense_engine, incident_model, knowledge_graph,
    investigator, corpus, store
  - ``watchdog``: bytecode, scorer (``HeuristicDecisionModel``), deep_verify
    (``ContextualVerifier``), models, evm_adapter, replay_benchmark
  - ``scanner``: ``scan_source_string``, ``holdout_benchmark.run_holdout_benchmark``
  - ``tracer``: ``dual_accounting.trace_dual`` (exact int/Fraction FIFO vs Haircut)

Optional FastAPI/Pydantic router (``create_observatory_router``) mounts all
endpoints under ``/api/v2/observatory``. Zero silent fallbacks, zero float
monetary math, and zero mock data pretending to be live.
"""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timezone
from decimal import Decimal
import json
import os
from pathlib import Path
import re
import sys
import threading
import time
from typing import Any, Mapping, Sequence
import uuid

_REPO_ROOT = Path(__file__).resolve().parents[1]
_TRACER_DIR = _REPO_ROOT / "tracer"
if str(_TRACER_DIR) not in sys.path:
    sys.path.append(str(_TRACER_DIR))
if str(_REPO_ROOT) in sys.path:
    sys.path.remove(str(_REPO_ROOT))
sys.path.insert(0, str(_REPO_ROOT))

from observatory import (  # noqa: E402
    COVERAGE_STATUSES,
    DEMONSTRATION_PROVENANCES,
    FACT_TYPES,
    INCIDENT_STATUSES,
    OPERATIONAL_PROVENANCES,
    PROVENANCE_TYPES,
    TAXONOMY_VERSION,
    AlertRecord,
    AttributionRecord,
    CoverageSummary,
    EvidenceInvestigator,
    EvidenceItem,
    FinancialImpact,
    ImmutableHistoryError,
    IncidentNotFoundError,
    IncidentRecord,
    ObservationRecord,
    ObservatoryStore,
    StaleRevisionError,
    VectorAssessment,
    append_revision,
    assess_from_scanner,
    assess_from_watchdog,
    build_corpus_graph,
    build_evidence_envelope,
    build_incident_graph,
    build_incident_record,
    canonical_json,
    compute_event_fingerprint,
    format_base_units,
    is_operational_provenance,
    is_preset_or_synthetic_metadata,
    iso_utc_from_ts,
    list_vectors,
    merge_assessments,
    recommend_defenses,
    reconstruct_incident_as_of,
    resolve_vector_id,
    sha256_hex,
    timeline_milestones,
    ts_from_iso_utc,
    utc_now_iso,
    validate_exact_decimal,
    validate_exact_int_str,
    validate_provenance_evidence,
    verify_envelope_integrity,
    verify_record_pin,
)
from corpus.loader import (  # noqa: E402
    convert_to_observatory_dict,
    get_incident as get_corpus_incident,
    load_corpus,
    load_manifest as load_corpus_manifest,
)
from corpus.validator import validate_corpus  # noqa: E402
from observatory.store import (  # noqa: E402
    EVIDENCE_BUNDLE_VERSION,
    REVIEW_DECISIONS,
    VISIBILITY_LEVELS,
    verify_evidence_bundle,
)
try:
    from backend.auth import (  # noqa: E402
        AdminAuthError,
        is_admin_authenticated,
        get_configured_admin_token,
        require_admin_auth,
    )
except ImportError:
    from auth import (  # noqa: E402
        AdminAuthError,
        is_admin_authenticated,
        get_configured_admin_token,
        require_admin_auth,
    )
from observatory.time_machine import (  # noqa: E402
    compare_snapshots,
    generate_interval_snapshots,
    replay_at,
)
from benchmark.partitions import (  # noqa: E402
    load_benchmark_manifest,
    verify_benchmark_manifest,
)
from benchmark.runner import run_benchmark  # noqa: E402
from benchmark.scorecard import (  # noqa: E402
    BenchmarkCaseInput,
    DeterministicBaselineAdapter,
    InvestigatorPrediction,
    PredictedAttribution,
    PredictedClaim,
)
from investigators.ablation import run_ablation  # noqa: E402
from investigators.combined import CombinedGraphAccountingInvestigator  # noqa: E402
from investigators.deterministic import DeterministicInvestigator  # noqa: E402
from investigators.graph_assisted import TemporalGraphInvestigator  # noqa: E402
from investigators.local_llm import (  # noqa: E402
    LocalHTTPAdapter,
    LocalLLMInvestigator,
    MLXLocalAdapter,
    OfflineExtractiveFallbackAdapter,
)
from investigators.retrieval import RetrievalOnlyInvestigator  # noqa: E402
from scanner.detectors import scan_source_string  # noqa: E402
from scanner.holdout_benchmark import (  # noqa: E402
    STATIC_ANALYSIS_LIMITATIONS,
    run_holdout_benchmark,
)
from tracer.dual_accounting import trace_dual  # noqa: E402
from watchdog.bytecode import extract_features  # noqa: E402
from watchdog.deep_verify import ContextualVerifier  # noqa: E402
from watchdog.evm_adapter import EvmChainAdapter, EvmRpcClient  # noqa: E402
from watchdog.models import (  # noqa: E402
    DeploymentEvent,
    build_alert,
)
from watchdog.replay_benchmark import run_benchmark_summary  # noqa: E402
from watchdog.scorer import HeuristicDecisionModel  # noqa: E402

OBSERVATORY_API_VERSION = "0.3.0"
OBSERVATORY_SERVICE_NAME = "blockdawg-observatory"

_INCIDENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_HEX_RE = re.compile(r"^(?:0x)?[0-9a-fA-F]*$")
_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_TX_HASH_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")

_CHAIN_TO_ID: dict[str, int] = {
    "ethereum": 1,
    "bsc": 56,
    "bnb": 56,
    "polygon": 137,
    "base": 8453,
    "arbitrum": 42161,
}


class ObservatoryValidationError(ValueError):
    """Raised when an Observatory API request payload is invalid (maps to HTTP 400)."""


def _default_db_path() -> str:
    env_path = os.getenv("BLOCKDAWG_OBSERVATORY_DB")
    if env_path and env_path.strip():
        return env_path.strip()
    return str(_REPO_ROOT / "data" / "observatory.db")


def _validate_incident_id(incident_id: str) -> str:
    if not isinstance(incident_id, str) or not _INCIDENT_ID_RE.fullmatch(incident_id):
        raise ObservatoryValidationError(
            f"Invalid incident_id={incident_id!r}; expected 1-64 chars matching [A-Za-z0-9][A-Za-z0-9._-]*"
        )
    if ".." in incident_id:
        raise ObservatoryValidationError(f"Invalid incident_id={incident_id!r}; '..' is not allowed")
    return incident_id


def _normalize_hex(value: str, field_name: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise ObservatoryValidationError(f"{field_name} must be a hex string")
    stripped = value.strip()
    if not stripped:
        if allow_empty:
            return "0x"
        raise ObservatoryValidationError(f"{field_name} must be a non-empty hex string")
    if not _HEX_RE.fullmatch(stripped):
        raise ObservatoryValidationError(f"{field_name} contains non-hex characters")
    hex_body = stripped[2:] if stripped.lower().startswith("0x") else stripped
    if len(hex_body) % 2 != 0:
        raise ObservatoryValidationError(f"{field_name} must have even hex length")
    if not hex_body and not allow_empty:
        raise ObservatoryValidationError(f"{field_name} must be non-empty")
    return "0x" + hex_body.lower()


def _normalize_address(value: str | None, field_name: str, *, fallback: str | None = None) -> str:
    if value is None or not str(value).strip():
        if fallback is not None:
            return fallback
        raise ObservatoryValidationError(f"{field_name} is required")
    s = str(value).strip()
    if not _ADDR_RE.fullmatch(s):
        raise ObservatoryValidationError(f"{field_name} must be a valid 20-byte 0x hex address, got {value!r}")
    return s.lower()


def _normalize_tx_hash(value: str | None, field_name: str, *, fallback: str | None = None) -> str:
    if value is None or not str(value).strip():
        if fallback is not None:
            return fallback
        raise ObservatoryValidationError(f"{field_name} is required")
    s = str(value).strip()
    if not _TX_HASH_RE.fullmatch(s):
        raise ObservatoryValidationError(f"{field_name} must be a valid 32-byte 0x hex hash, got {value!r}")
    return s.lower()


def _validate_exact_int_input(value: Any, field_name: str, *, allow_zero: bool = False) -> str:
    if isinstance(value, (bool, float)):
        raise ObservatoryValidationError(
            f"{field_name} must be an exact integer or decimal digit string (never float/bool)"
        )
    try:
        s = validate_exact_int_str(value, field_name)
    except (TypeError, ValueError) as exc:
        raise ObservatoryValidationError(str(exc)) from exc
    if not allow_zero and int(s) <= 0:
        raise ObservatoryValidationError(f"{field_name} must be > 0, got {s}")
    return s


def _validate_exact_dec_input(value: Any, field_name: str) -> str:
    if isinstance(value, (bool, float)):
        raise ObservatoryValidationError(
            f"{field_name} must be an exact decimal string (never float/bool)"
        )
    try:
        return validate_exact_decimal(value, field_name)
    except (TypeError, ValueError) as exc:
        raise ObservatoryValidationError(str(exc)) from exc


def _resolve_chain(chain: str | None, chain_id: int | None) -> tuple[str, int]:
    ch = (chain or "ethereum").strip().lower()
    if chain_id is not None:
        if type(chain_id) is not int or chain_id <= 0:
            raise ObservatoryValidationError(f"chain_id must be a positive integer, got {chain_id!r}")
        return ch, chain_id
    return ch, _CHAIN_TO_ID.get(ch, 1)


def _offline_index_fetch(chain: str, address: str) -> None:
    """Explicit offline indexer stub: returns None so ContextualVerifier records unavailability honestly."""
    return None


def _run_coverage_fault_injection() -> dict[str, Any]:
    """Run live in-process RPC fault-injection verifying zero silent coverage loss."""
    def _make_adapter(handler: Any) -> EvmChainAdapter:
        def _transport(url: str, payload: bytes, timeout: float) -> bytes:
            req = json.loads(payload.decode("utf-8"))
            resp = handler(req)
            return json.dumps(resp).encode("utf-8")

        client = EvmRpcClient(
            ["https://fault-injection.local"],
            max_retries=0,
            backoff_seconds=0.0,
            transport=_transport,
        )
        return EvmChainAdapter(chain="ethereum", client=client)

    # Scenario A: 1 of 2 blocks fails RPC -> MUST report coverage_status == "partial"
    def _partial_handler(req: dict[str, Any]) -> dict[str, Any]:
        blk = int(req["params"][0], 16)
        if blk == 101:
            return {
                "jsonrpc": "2.0",
                "id": req["id"],
                "error": {"code": -32000, "message": "simulated upstream timeout"},
            }
        return {
            "jsonrpc": "2.0",
            "id": req["id"],
            "result": {"timestamp": hex(1735000000), "transactions": []},
        }

    # Scenario B: 2 of 2 blocks fail RPC -> MUST report coverage_status == "unavailable"
    def _unavailable_handler(req: dict[str, Any]) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": req["id"],
            "error": {"code": -32005, "message": "simulated node unavailable"},
        }

    _, partial_report = _make_adapter(_partial_handler).scan_block_range(100, 101)
    _, unavailable_report = _make_adapter(_unavailable_handler).scan_block_range(200, 201)

    partial_ok = (
        partial_report.coverage_status == "partial"
        and partial_report.blocks_attempted == 2
        and partial_report.blocks_observed == 1
        and partial_report.blocks_failed == 1
        and len(partial_report.gaps) == 1
        and partial_report.gaps[0].block_number == 101
    )
    unavailable_ok = (
        unavailable_report.coverage_status == "unavailable"
        and unavailable_report.blocks_attempted == 2
        and unavailable_report.blocks_observed == 0
        and unavailable_report.blocks_failed == 2
        and len(unavailable_report.gaps) == 2
    )
    verified = partial_ok and unavailable_ok

    return {
        "verified": verified,
        "zero_silent_coverage_loss": verified,
        "scenarios": [
            {
                "name": "one_of_two_blocks_rpc_failure",
                "expected_status": "partial",
                "passed": partial_ok,
                "report": partial_report.to_dict(),
            },
            {
                "name": "two_of_two_blocks_rpc_failure",
                "expected_status": "unavailable",
                "passed": unavailable_ok,
                "report": unavailable_report.to_dict(),
            },
        ],
    }


def _push4(sel: str) -> str:
    return "63" + sel.removeprefix("0x").lower()


def _push20(addr: str) -> str:
    return "73" + addr.removeprefix("0x").lower()


def _push32(word: str) -> str:
    return "7f" + word.removeprefix("0x").lower()


def _build_presets() -> dict[str, list[dict[str, Any]]]:
    """Return realistic, immediately runnable presets for /analyze endpoints."""
    unknown_dex = "9191919191919191919191919191919191919191"
    unknown_lending = "8282828282828282828282828282828282828282"
    unknown_gov = "7373737373737373737373737373737373737373"
    unknown_vault = "6464646464646464646464646464646464646464"
    eip1967_impl = "360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"

    deployments = [
        {
            "preset_id": "deploy-unknown-oracle-borrow",
            "label": "Unknown Spot-Oracle Manipulation Contract",
            "description": (
                "Non-registry contract referencing getReserves(), slot0(), swap(), and borrow() "
                "from a fresh deployer (nonce=0). Tests out-of-distribution oracle manipulation triage."
            ),
            "expected_profile": "suspicious_multi_vector",
            "payload": {
                "chain": "ethereum",
                "chain_id": 1,
                "block_number": 21100001,
                "block_timestamp": 1735000012,
                "tx_hash": "0x" + "11" * 32,
                "deployer": "0x" + "aa" * 20,
                "contract_address": "0x" + "bb" * 20,
                "creation_bytecode": "0x60806040526001",
                "deployed_bytecode": (
                    "0x"
                    + _push4("0902f1ac")  # getReserves()
                    + _push4("3850c7bd")  # slot0()
                    + _push4("022c0d9f")  # swap(...)
                    + _push4("c5ebeaec")  # borrow(uint256)
                    + _push20(unknown_dex)
                    + _push20(unknown_lending)
                    + "6000f100"
                ),
                "deployer_nonce": 0,
                "deployer_balance_wei": str(5 * 10**17),
                "protocol_name": "Unknown Lending Market",
            },
        },
        {
            "preset_id": "deploy-unknown-gov-flashvote",
            "label": "Unknown Governance Flash-Vote & Delegatecall",
            "description": (
                "Unseen contract combining propose(), castVote(), execute(), emergencyCommit(), "
                "and raw DELEGATECALL without referencing any hardcoded protocol address."
            ),
            "expected_profile": "high_risk_governance",
            "payload": {
                "chain": "ethereum",
                "chain_id": 1,
                "block_number": 21100003,
                "block_timestamp": 1735000036,
                "tx_hash": "0x" + "13" * 32,
                "deployer": "0x" + "cc" * 20,
                "contract_address": "0x" + "dd" * 20,
                "creation_bytecode": "0x60806040526001",
                "deployed_bytecode": (
                    "0x"
                    + _push4("da95691a")  # propose(...)
                    + _push4("56781388")  # castVote(...)
                    + _push4("fe0d94c1")  # execute(uint256)
                    + _push4("73015684")  # emergencyCommit(uint32)
                    + _push20(unknown_gov)
                    + "6000f400"
                ),
                "deployer_nonce": 0,
                "deployer_balance_wei": str(2 * 10**18),
                "protocol_name": "Unknown DAO Timelock",
            },
        },
        {
            "preset_id": "deploy-unknown-share-inflation",
            "label": "Unknown Vault Donation / Share Inflation Contract",
            "description": (
                "Targets ERC-4626 style deposit/redeem with donateToReserves, skim, and swap "
                "selectors targeting an unknown vault address."
            ),
            "expected_profile": "accounting_share_inflation",
            "payload": {
                "chain": "base",
                "chain_id": 8453,
                "block_number": 24100005,
                "block_timestamp": 1735000060,
                "tx_hash": "0x" + "15" * 32,
                "deployer": "0x" + "ee" * 20,
                "contract_address": "0x" + "ff" * 20,
                "creation_bytecode": "0x60806040526001",
                "deployed_bytecode": (
                    "0x"
                    + _push4("6e553f65")  # deposit(uint256,address)
                    + _push4("ba087652")  # redeem(uint256,address,address)
                    + _push4("36f022aa")  # donateToReserves(uint256,uint256)
                    + _push4("bc25cf77")  # skim(address)
                    + _push4("022c0d9f")  # swap(...)
                    + _push20(unknown_vault)
                    + "6000f100"
                ),
                "deployer_nonce": 0,
                "deployer_balance_wei": str(4 * 10**17),
                "protocol_name": "Unknown Yield Vault",
            },
        },
        {
            "preset_id": "deploy-benign-erc1967-proxy",
            "label": "Benign Control: Standard EIP-1967 Proxy (Experienced Deployer)",
            "description": (
                "Standard minimal EIP-1967 delegatecall proxy deployed by an established account "
                "(nonce=42) with zero flash-loan, governance, or destructive indicators."
            ),
            "expected_profile": "benign_control",
            "payload": {
                "chain": "ethereum",
                "chain_id": 1,
                "block_number": 21100009,
                "block_timestamp": 1735000108,
                "tx_hash": "0x" + "19" * 32,
                "deployer": "0x" + "42" * 20,
                "contract_address": "0x" + "43" * 20,
                "creation_bytecode": "0x6080604052",
                "deployed_bytecode": "0x" + _push32(eip1967_impl) + "6000546000f400",
                "deployer_nonce": 42,
                "deployer_balance_wei": str(5 * 10**18),
                "protocol_name": "Standard Proxy Control",
            },
        },
    ]

    sources = [
        {
            "preset_id": "src-cross-helper-reentrancy",
            "label": "Vulnerable Cross-Helper Reentrancy Vault",
            "description": (
                "External payout happens through an internal helper before debiting user balance "
                "with no reentrancy guard."
            ),
            "expected_profile": "vulnerable",
            "payload": {
                "filename": "CrossHelperVault.sol",
                "chain_id": 1,
                "min_severity": "low",
                "protocol_name": "CrossHelperVault",
                "source": (
                    "// SPDX-License-Identifier: MIT\n"
                    "pragma solidity 0.8.24;\n\n"
                    "contract CrossHelperVault {\n"
                    "    mapping(address => uint256) public balances;\n\n"
                    "    function deposit() external payable {\n"
                    "        balances[msg.sender] += msg.value;\n"
                    "    }\n\n"
                    "    function _sendEth(address to, uint256 amount) internal {\n"
                    "        (bool ok, ) = to.call{value: amount}(\"\");\n"
                    "        require(ok, \"transfer failed\");\n"
                    "    }\n\n"
                    "    function withdraw(uint256 amount) external {\n"
                    "        require(balances[msg.sender] >= amount, \"insufficient\");\n"
                    "        _sendEth(msg.sender, amount);\n"
                    "        balances[msg.sender] -= amount;\n"
                    "    }\n"
                    "}\n"
                ),
            },
        },
        {
            "preset_id": "src-oracle-unprotected-upgrade",
            "label": "Vulnerable Spot-Price Lending & Missing Auth",
            "description": (
                "Calculates collateral directly from AMM getReserves() spot ratio and exposes "
                "an unguarded emergency sweep."
            ),
            "expected_profile": "vulnerable",
            "payload": {
                "filename": "SpotLending.sol",
                "chain_id": 8453,
                "min_severity": "low",
                "protocol_name": "SpotLending",
                "source": (
                    "// SPDX-License-Identifier: MIT\n"
                    "pragma solidity ^0.8.20;\n\n"
                    "interface IPair {\n"
                    "    function getReserves() external view returns (uint112, uint112, uint32);\n"
                    "}\n\n"
                    "contract SpotLending {\n"
                    "    IPair public pair;\n"
                    "    mapping(address => uint256) public debt;\n\n"
                    "    constructor(address _pair) {\n"
                    "        pair = IPair(_pair);\n"
                    "    }\n\n"
                    "    function collateralPrice() public view returns (uint256) {\n"
                    "        (uint112 r0, uint112 r1, ) = pair.getReserves();\n"
                    "        return (uint256(r1) * 1e18) / uint256(r0);\n"
                    "    }\n\n"
                    "    function setPair(address _pair) external {\n"
                    "        pair = IPair(_pair);\n"
                    "    }\n\n"
                    "    function borrow(uint256 amount) external {\n"
                    "        require(collateralPrice() > 0, \"bad price\");\n"
                    "        debt[msg.sender] += amount;\n"
                    "    }\n"
                    "}\n"
                ),
            },
        },
        {
            "preset_id": "src-hardened-safe-registry",
            "label": "Hardened Control: Access-Controlled Case Registry",
            "description": (
                "Pinned Solidity 0.8.24 contract with explicit owner/role modifiers, zero-address "
                "checks, and no external calls or spot-price reads."
            ),
            "expected_profile": "safe_control",
            "payload": {
                "filename": "SafeCaseRegistry.sol",
                "chain_id": 1,
                "min_severity": "low",
                "protocol_name": "SafeCaseRegistry",
                "source": (
                    "// SPDX-License-Identifier: MIT\n"
                    "pragma solidity 0.8.24;\n\n"
                    "contract SafeCaseRegistry {\n"
                    "    address public immutable owner;\n"
                    "    mapping(address => bool) public reporters;\n"
                    "    mapping(uint256 => bytes32) public recordPins;\n"
                    "    uint256 public count;\n\n"
                    "    modifier onlyOwner() {\n"
                    "        require(msg.sender == owner, \"not owner\");\n"
                    "        _;\n"
                    "    }\n\n"
                    "    modifier onlyReporter() {\n"
                    "        require(msg.sender == owner || reporters[msg.sender], \"not reporter\");\n"
                    "        _;\n"
                    "    }\n\n"
                    "    constructor() {\n"
                    "        owner = msg.sender;\n"
                    "        reporters[msg.sender] = true;\n"
                    "    }\n\n"
                    "    function setReporter(address account, bool allowed) external onlyOwner {\n"
                    "        require(account != address(0), \"zero addr\");\n"
                    "        reporters[account] = allowed;\n"
                    "    }\n\n"
                    "    function anchorPin(bytes32 digest) external onlyReporter returns (uint256) {\n"
                    "        require(digest != bytes32(0), \"empty digest\");\n"
                    "        count += 1;\n"
                    "        recordPins[count] = digest;\n"
                    "        return count;\n"
                    "    }\n"
                    "}\n"
                ),
            },
        },
    ]

    tx_bundles = [
        {
            "preset_id": "tx-complete-fifo-vs-haircut",
            "label": "Complete Coverage: Commingled Wallet FIFO vs Haircut Divergence",
            "description": (
                "An exploiter receives 100 ETH tainted funds, mixes 100 ETH clean funds via a "
                "prior/interleaved wallet deposit, then splits 100 ETH to a cited exchange and "
                "100 ETH to a cold wallet — illustrating exact FIFO (100% exit) vs Haircut (50% exit) divergence."
            ),
            "expected_profile": "complete_coverage",
            "payload": {
                "incident_title": "Commingled Exit FIFO vs Haircut Analysis",
                "protocol": "DemoVault",
                "chain": "ethereum",
                "chain_id": 1,
                "seed_tx_hash": "0x" + "a1" * 32,
                "seed_address": "0x1111111111111111111111111111111111111111",
                "seed_amount_raw": "100000000000000000000",
                "asset_symbol": "ETH",
                "decimals": 18,
                "transfers": [
                    {
                        "tx_hash": "0x" + "a2" * 32,
                        "block_number": 21000001,
                        "timestamp": 1735000012,
                        "from_address": "0x9999999999999999999999999999999999999999",
                        "to_address": "0x1111111111111111111111111111111111111111",
                        "amount_raw": "100000000000000000000",
                        "asset": "ETH",
                        "tx_index": 0,
                    },
                    {
                        "tx_hash": "0x" + "a3" * 32,
                        "block_number": 21000002,
                        "timestamp": 1735000024,
                        "from_address": "0x1111111111111111111111111111111111111111",
                        "to_address": "0x2222222222222222222222222222222222222222",
                        "amount_raw": "100000000000000000000",
                        "asset": "ETH",
                        "tx_index": 1,
                    },
                    {
                        "tx_hash": "0x" + "a4" * 32,
                        "block_number": 21000003,
                        "timestamp": 1735000036,
                        "from_address": "0x1111111111111111111111111111111111111111",
                        "to_address": "0x3333333333333333333333333333333333333333",
                        "amount_raw": "100000000000000000000",
                        "asset": "ETH",
                        "tx_index": 2,
                    },
                ],
                "terminal_labels": {
                    "0x2222222222222222222222222222222222222222": {
                        "label": "Cited Exchange Hot Wallet (Example)",
                        "category": "exchange",
                        "source": "https://etherscan.io/address/0x2222222222222222222222222222222222222222",
                        "date": "2024-12-24",
                        "labelSetId": "preset-demo-labels-v1",
                    }
                },
                "missing_blocks": [],
            },
        },
        {
            "preset_id": "tx-partial-coverage-gap",
            "label": "Partial Coverage: Simulated RPC Block Gap & Unserved Intermediary",
            "description": (
                "Traces 50 ETH split across a cited mixer and an unserved intermediary while "
                "explicitly flagging missing blocks [21000012, 21000013] — proving zero silent loss."
            ),
            "expected_profile": "partial_coverage",
            "payload": {
                "incident_title": "Partial-Coverage Exit Trace (RPC Gap Audit)",
                "protocol": "DemoBridge",
                "chain": "ethereum",
                "chain_id": 1,
                "seed_tx_hash": "0x" + "b1" * 32,
                "seed_address": "0x4444444444444444444444444444444444444444",
                "seed_amount_raw": "50000000000000000000",
                "asset_symbol": "ETH",
                "decimals": 18,
                "transfers": [
                    {
                        "tx_hash": "0x" + "b2" * 32,
                        "block_number": 21000011,
                        "timestamp": 1735000120,
                        "from_address": "0x4444444444444444444444444444444444444444",
                        "to_address": "0x5555555555555555555555555555555555555555",
                        "amount_raw": "20000000000000000000",
                        "asset": "ETH",
                        "tx_index": 0,
                    },
                    {
                        "tx_hash": "0x" + "b3" * 32,
                        "block_number": 21000014,
                        "timestamp": 1735000156,
                        "from_address": "0x4444444444444444444444444444444444444444",
                        "to_address": "0x6666666666666666666666666666666666666666",
                        "amount_raw": "30000000000000000000",
                        "asset": "ETH",
                        "tx_index": 1,
                    },
                ],
                "terminal_labels": {
                    "0x5555555555555555555555555555555555555555": {
                        "label": "Cited Mixer Pool (Example)",
                        "category": "mixer",
                        "source": "https://etherscan.io/address/0x5555555555555555555555555555555555555555",
                        "date": "2024-12-24",
                        "labelSetId": "preset-demo-labels-v1",
                    }
                },
                "unserved_accounts": {
                    "0x6666666666666666666666666666666666666666": "simulated_archive_rpc_timeout"
                },
                "missing_blocks": [21000012, 21000013],
            },
        },
    ]

    return {
        "deployments": deployments,
        "sources": sources,
        "tx_bundles": tx_bundles,
    }


def _env_seed_demo_enabled() -> bool:
    return os.getenv("BLOCKDAWG_SEED_DEMO", "").strip().lower() in {"1", "true", "yes"}


def _match_deployment_preset_id(creation_code: str, deployed_code: str) -> str | None:
    for p in _build_presets()["deployments"]:
        pl = p["payload"]
        if (
            _normalize_hex(pl["creation_bytecode"], "creation_bytecode") == creation_code
            and _normalize_hex(pl["deployed_bytecode"], "deployed_bytecode", allow_empty=True) == deployed_code
        ):
            return p["preset_id"]
    return None


def _match_source_preset_id(source: str) -> str | None:
    for p in _build_presets()["sources"]:
        if p["payload"]["source"].strip() == source.strip():
            return p["preset_id"]
    return None


def _match_tx_bundle_preset_id(seed_addr: str, seed_tx: str, seed_raw: str) -> str | None:
    for p in _build_presets()["tx_bundles"]:
        pl = p["payload"]
        if (
            pl["seed_address"].lower() == seed_addr.lower()
            and pl["seed_tx_hash"].lower() == seed_tx.lower()
            and str(pl["seed_amount_raw"]) == str(seed_raw)
        ):
            return p["preset_id"]
    return None


class ObservatoryService:
    """Thread-safe orchestration layer for the unified BlockDawg Observatory API."""

    def __init__(
        self,
        store: ObservatoryStore | None = None,
        *,
        db_path: str | Path | None = None,
        seed_demo: bool | None = None,
        admin_token: str | None = None,
    ) -> None:
        should_seed = _env_seed_demo_enabled() if seed_demo is None else bool(seed_demo)
        if store is not None:
            self.store = store
            if seed_demo is True:
                self.store.seed_demo_corpus()
        else:
            target_path = str(db_path) if db_path is not None else _default_db_path()
            self.store = ObservatoryStore(target_path, auto_seed=should_seed)
        self._admin_token_override = admin_token
        self._scorer = HeuristicDecisionModel()
        self._verifier = ContextualVerifier(rpc_client=None, index_fetch=_offline_index_fetch)
        self._investigator = EvidenceInvestigator()
        self._bench_lock = threading.Lock()
        self._bench_cache: dict[str, Any] | None = None
        self._fault_cache: dict[str, Any] | None = None

    # ------------------------------------------------------------------
    # Phase 6: Public/Private Visibility, Evidence Bundles & Admin RBAC
    # ------------------------------------------------------------------

    def _assert_visible(self, incident_id: str, *, is_admin: bool = False) -> dict[str, Any]:
        """Return review_state if caller may access incident, else raise 404 (no existence leak)."""
        state = self.store.get_review_state(incident_id)
        if state["visibility"] in {"private_unreviewed", "private_restricted"} and not is_admin:
            raise IncidentNotFoundError(f"Incident not found: {incident_id}")
        return state

    def _validate_visibility_opt(self, value: Any) -> str | None:
        if value is None or not str(value).strip():
            return None
        vis = str(value).strip().lower()
        if vis not in VISIBILITY_LEVELS:
            raise ObservatoryValidationError(
                f"Invalid visibility={vis!r}; expected one of {VISIBILITY_LEVELS}"
            )
        return vis

    def get_evidence_bundle(self, incident_id: str, *, is_admin: bool = False) -> dict[str, Any]:
        _validate_incident_id(incident_id)
        self._assert_visible(incident_id, is_admin=is_admin)
        return self.store.export_evidence_bundle(incident_id)

    def verify_evidence_or_envelope(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, Mapping):
            raise ObservatoryValidationError("Verification payload must be a JSON object")
        if (
            payload.get("schema_version") == EVIDENCE_BUNDLE_VERSION
            or payload.get("version") == EVIDENCE_BUNDLE_VERSION
            or "bundle_sha256" in payload
        ):
            return verify_evidence_bundle(dict(payload))
        if payload.get("schema_version") == "evidence-envelope/1" or "envelope_sha256" in payload:
            ok = verify_envelope_integrity(payload)
            return {
                "valid": ok,
                "kind": "evidence-envelope/1",
                "checked_pins": ["envelope_sha256", "content_sha256"] if ok else ["envelope_sha256"],
                "errors": [] if ok else ["Evidence envelope SHA-256 integrity verification failed."],
            }
        return {
            "valid": False,
            "kind": "unknown",
            "checked_pins": [],
            "errors": [
                "Unsupported payload schema; expected 'evidence-bundle/1' or 'evidence-envelope/1'."
            ],
        }

    def get_admin_status(
        self,
        *,
        authorization: str | None = None,
        x_admin_token: str | None = None,
    ) -> dict[str, Any]:
        configured = get_configured_admin_token(self._admin_token_override) is not None
        authed = is_admin_authenticated(
            authorization=authorization,
            x_admin_token=x_admin_token,
            configured_token=self._admin_token_override,
        )
        return {
            "admin_configured": configured,
            "authenticated": authed,
            "public_access_mode": "read_only_default",
        }

    def get_admin_review_queue(
        self,
        *,
        authorization: str | None = None,
        x_admin_token: str | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        require_admin_auth(
            authorization=authorization,
            x_admin_token=x_admin_token,
            configured_token=self._admin_token_override,
        )
        if type(limit) is not int or limit < 1 or limit > 500:
            raise ObservatoryValidationError("limit must be an integer between 1 and 500")
        items = self.store.list_review_queue(limit=limit)
        audit = self.store.list_review_audit_log(limit=25)
        return {
            "count": len(items),
            "items": items,
            "audit_log": audit,
        }

    def submit_admin_review(
        self,
        incident_id: str,
        payload: Mapping[str, Any],
        *,
        authorization: str | None = None,
        x_admin_token: str | None = None,
    ) -> dict[str, Any]:
        require_admin_auth(
            authorization=authorization,
            x_admin_token=x_admin_token,
            configured_token=self._admin_token_override,
        )
        _validate_incident_id(incident_id)
        decision = str(payload.get("decision") or "").strip().lower()
        reviewer = str(payload.get("reviewer") or "").strip()
        rationale = str(payload.get("rationale") or "").strip()
        if decision not in REVIEW_DECISIONS:
            raise ObservatoryValidationError(
                f"Invalid decision={decision!r}; expected one of {REVIEW_DECISIONS}"
            )
        if not reviewer:
            raise ObservatoryValidationError("reviewer is required")
        if not rationale:
            raise ObservatoryValidationError("rationale is required")
        try:
            return self.store.set_review_decision(
                incident_id,
                decision=decision,
                reviewer=reviewer,
                rationale=rationale,
            )
        except ValueError as exc:
            raise ObservatoryValidationError(str(exc)) from exc

    def get_admin_audit_log(
        self,
        *,
        incident_id: str | None = None,
        authorization: str | None = None,
        x_admin_token: str | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        require_admin_auth(
            authorization=authorization,
            x_admin_token=x_admin_token,
            configured_token=self._admin_token_override,
        )
        if type(limit) is not int or limit < 1 or limit > 500:
            raise ObservatoryValidationError("limit must be an integer between 1 and 500")
        entries = self.store.list_review_audit_log(
            incident_id=incident_id.strip() if incident_id and incident_id.strip() else None,
            limit=limit,
        )
        return {
            "count": len(entries),
            "entries": entries,
        }

    def seed_demo_corpus(self) -> dict[str, Any]:
        """Explicitly seed the demonstration corpus idempotently (demo/test use only)."""
        added = self.store.seed_demo_corpus()
        with self._bench_lock:
            self._bench_cache = None
        counts = self.store.provenance_counts()
        return {
            "seeded": added,
            "provenance_counts": counts,
            "notice": "Demonstration corpus contains historical_reconstruction and synthetic_fixture records, NOT live operational incidents.",
        }

    # ------------------------------------------------------------------
    # Health, taxonomy, coverage, presets
    # ------------------------------------------------------------------

    def get_coverage(self) -> dict[str, Any]:
        incidents = self.store.list_incidents()
        prov_counts = self.store.provenance_counts()

        op_complete = op_partial = op_unavailable = 0
        demo_complete = demo_partial = demo_unavailable = 0
        complete_count = partial_count = unavailable_count = 0
        open_gaps: list[dict[str, Any]] = []
        operational_open_gaps: list[dict[str, Any]] = []

        for inc in incidents:
            cov = inc.coverage
            is_op = is_operational_provenance(inc.provenance)
            if cov.status == "complete":
                complete_count += 1
                if is_op:
                    op_complete += 1
                else:
                    demo_complete += 1
            elif cov.status == "partial":
                partial_count += 1
                if is_op:
                    op_partial += 1
                else:
                    demo_partial += 1
            else:
                unavailable_count += 1
                if is_op:
                    op_unavailable += 1
                else:
                    demo_unavailable += 1
            for gap in cov.gaps:
                gap_entry = {
                    "incident_id": inc.incident_id,
                    "title": inc.title,
                    "chain": inc.chain,
                    "provenance": inc.provenance,
                    "is_operational": is_op,
                    "coverage_status": cov.status,
                    **dict(gap),
                }
                open_gaps.append(gap_entry)
                if is_op:
                    operational_open_gaps.append(gap_entry)

        with self._bench_lock:
            if self._fault_cache is None:
                self._fault_cache = _run_coverage_fault_injection()
            fault_verified = bool(self._fault_cache["verified"])

        return {
            "total_incidents": len(incidents),
            "operational_incidents": prov_counts["operational_incidents"],
            "demonstration_incidents": prov_counts["demonstration_incidents"],
            "synthetic_incidents": prov_counts["synthetic_incidents"],
            "by_provenance": prov_counts["by_provenance"],
            "complete_count": complete_count,
            "partial_count": partial_count,
            "unavailable_count": unavailable_count,
            "operational_coverage": {
                "total": prov_counts["operational_incidents"],
                "complete_count": op_complete,
                "partial_count": op_partial,
                "unavailable_count": op_unavailable,
                "open_gap_count": len(operational_open_gaps),
            },
            "demonstration_coverage": {
                "total": prov_counts["demonstration_incidents"],
                "complete_count": demo_complete,
                "partial_count": demo_partial,
                "unavailable_count": demo_unavailable,
                "open_gap_count": len(open_gaps) - len(operational_open_gaps),
            },
            "open_gaps": open_gaps,
            "fault_injection_verified": fault_verified,
        }

    def get_health(self) -> dict[str, Any]:
        cov = self.get_coverage()
        return {
            "status": "ok",
            "service": OBSERVATORY_SERVICE_NAME,
            "version": OBSERVATORY_API_VERSION,
            "incident_count": cov["total_incidents"],
            "operational_incidents": cov["operational_incidents"],
            "demonstration_incidents": cov["demonstration_incidents"],
            "synthetic_incidents": cov["synthetic_incidents"],
            "by_provenance": cov["by_provenance"],
            "schema_version": self.store.schema_version(),
            "coverage_summary": {
                "complete_count": cov["complete_count"],
                "partial_count": cov["partial_count"],
                "unavailable_count": cov["unavailable_count"],
                "open_gap_count": len(cov["open_gaps"]),
                "operational_open_gap_count": cov["operational_coverage"]["open_gap_count"],
                "fault_injection_verified": cov["fault_injection_verified"],
            },
            "db_path": self.store.db_path,
            "modules": {
                "observatory": "ok",
                "watchdog": "ok",
                "scanner": "ok",
                "tracer": "ok",
            },
        }

    def get_taxonomy(self) -> dict[str, Any]:
        return {
            "version": TAXONOMY_VERSION,
            "vectors": [v.to_dict() for v in list_vectors()],
        }

    def get_presets(self) -> dict[str, list[dict[str, Any]]]:
        return _build_presets()

    # ------------------------------------------------------------------
    # Phase 1: Durable Observation & Canonical Evidence Envelopes
    # ------------------------------------------------------------------

    def get_observation_status(self, *, chain: str | None = None) -> dict[str, Any]:
        return self.store.observation_health_summary(
            chain=chain.strip().lower() if chain and chain.strip() else None
        )

    def get_observation_coverage(
        self,
        *,
        chain: str | None = None,
        status: str | None = None,
        limit: int = 200,
    ) -> dict[str, Any]:
        if type(limit) is not int or limit < 1 or limit > 2000:
            raise ObservatoryValidationError("limit must be an integer between 1 and 2000")
        ranges = self.store.list_coverage_ranges(
            chain=chain.strip().lower() if chain and chain.strip() else None,
            status=status.strip().lower() if status and status.strip() else None,
        )
        sliced = ranges[:limit]
        health = self.store.observation_health_summary(
            chain=chain.strip().lower() if chain and chain.strip() else None
        )
        return {
            "count": len(sliced),
            "total_ranges": len(ranges),
            "observation_coverage": health["observation_coverage"],
            "incident_coverage": health["incident_coverage"],
            "ranges": sliced,
        }

    def get_observation_runs(
        self,
        *,
        chain: str | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        if type(limit) is not int or limit < 1 or limit > 1000:
            raise ObservatoryValidationError("limit must be an integer between 1 and 1000")
        runs = self.store.list_observation_runs(
            chain=chain.strip().lower() if chain and chain.strip() else None
        )
        sliced = runs[:limit]
        return {
            "count": len(sliced),
            "total_runs": len(runs),
            "runs": sliced,
        }

    def list_envelopes(
        self,
        *,
        source_type: str | None = None,
        verification_status: str | None = None,
        chain_id: int | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        if type(limit) is not int or limit < 1 or limit > 1000:
            raise ObservatoryValidationError("limit must be an integer between 1 and 1000")
        envs = self.store.list_evidence_envelopes(
            source_type=source_type.strip() if source_type and source_type.strip() else None,
            verification_status=(
                verification_status.strip()
                if verification_status and verification_status.strip()
                else None
            ),
            chain_id=chain_id,
        )
        sliced = envs[:limit]
        return {
            "count": len(sliced),
            "total_envelopes": len(envs),
            "envelopes": [
                {
                    **env.to_dict(),
                    "integrity_valid": verify_envelope_integrity(env),
                }
                for env in sliced
            ],
        }

    def get_envelope(self, evidence_id: str) -> dict[str, Any]:
        _validate_incident_id(evidence_id) if "/" in evidence_id or ".." in evidence_id else None
        if not evidence_id or not evidence_id.strip():
            raise ObservatoryValidationError("evidence_id is required")
        env = self.store.get_evidence_envelope(evidence_id.strip())
        if env is None:
            raise IncidentNotFoundError(f"Evidence envelope not found: {evidence_id}")
        return {
            "envelope": env.to_dict(),
            "integrity_valid": verify_envelope_integrity(env),
        }

    # ------------------------------------------------------------------
    # Phase 2: Documented Historical Incident Corpus (0 synthetic)
    # ------------------------------------------------------------------

    def get_corpus_manifest(self, *, refresh: bool = False) -> dict[str, Any]:
        manifest = load_corpus_manifest()
        with self._bench_lock:
            cached = getattr(self, "_corpus_val_cache", None)
            if cached is None or refresh:
                cached = validate_corpus().to_dict()
                self._corpus_val_cache = cached
        return {
            "manifest": manifest,
            "validation": cached,
            "synthetic_incidents": 0,
            "separation_notice": (
                "Documented historical corpus records are strictly separated from live operational "
                "observations and synthetic fixtures."
            ),
        }

    def list_corpus_incidents(
        self,
        *,
        tier: str | None = None,
        chain: str | None = None,
        vector: str | None = None,
        protocol_family: str | None = None,
        provenance: str | None = None,
        q: str | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        if type(limit) is not int or limit < 1 or limit > 500:
            raise ObservatoryValidationError("limit must be an integer between 1 and 500")
        all_records = load_corpus(tier=tier.strip() if tier and tier.strip() else None)
        total_corpus = len(load_corpus()) if tier else len(all_records)
        filtered = all_records
        if chain and chain.strip():
            ch_low = chain.strip().lower()
            filtered = [r for r in filtered if str(r.get("chain", "")).lower() == ch_low]
        if vector and vector.strip():
            v_low = vector.strip().lower()
            filtered = [
                r for r in filtered
                if v_low in {str(v).lower() for v in (r.get("attack_vectors") or ())}
            ]
        if protocol_family and protocol_family.strip():
            pf_low = protocol_family.strip().lower()
            filtered = [r for r in filtered if str(r.get("protocol_family", "")).lower() == pf_low]
        if provenance and provenance.strip():
            p_low = provenance.strip().lower()
            filtered = [r for r in filtered if str(r.get("provenance", "")).lower() == p_low]
        if q and q.strip():
            ql = q.strip().lower()
            filtered = [
                r for r in filtered
                if ql in str(r.get("title", "")).lower()
                or ql in str(r.get("protocol", "")).lower()
                or ql in str(r.get("incident_id", "")).lower()
                or ql in str(r.get("protocol_family", "")).lower()
            ]
        sliced = filtered[:limit]
        return {
            "count": len(sliced),
            "total_matched": len(filtered),
            "total_corpus_incidents": total_corpus,
            "synthetic_incidents": 0,
            "incidents": sliced,
        }

    def get_corpus_incident_detail(self, incident_id: str) -> dict[str, Any]:
        _validate_incident_id(incident_id)
        rec = get_corpus_incident(incident_id)
        if rec is None:
            raise IncidentNotFoundError(f"Corpus incident not found: {incident_id}")
        return {
            "incident": rec,
            "observatory_record": convert_to_observatory_dict(rec),
        }

    # ------------------------------------------------------------------
    # Phase 3: Blockchain Time Machine
    # ------------------------------------------------------------------

    def _resolve_incident_or_corpus(
        self,
        incident_id: str,
        *,
        is_admin: bool = False,
    ) -> IncidentRecord | dict[str, Any]:
        _validate_incident_id(incident_id)
        try:
            self._assert_visible(incident_id, is_admin=is_admin)
            return self.store.get_incident(incident_id)
        except IncidentNotFoundError:
            rec = get_corpus_incident(incident_id)
            if rec is None:
                raise IncidentNotFoundError(f"Incident not found in store or corpus: {incident_id}")
            return rec

    def _all_similarity_candidates(self, target: IncidentRecord | dict[str, Any]) -> list[IncidentRecord | dict[str, Any]]:
        if isinstance(target, IncidentRecord):
            return self.store.list_incidents()
        return load_corpus()

    def get_time_machine_snapshots(self, incident_id: str, *, is_admin: bool = False) -> dict[str, Any]:
        target = self._resolve_incident_or_corpus(incident_id, is_admin=is_admin)
        candidates = self._all_similarity_candidates(target)
        snaps = generate_interval_snapshots(target, corpus_incidents=candidates)
        return {
            "incident_id": incident_id,
            "count": len(snaps),
            "snapshots": [s.to_dict() for s in snaps],
        }

    def get_time_machine_replay(
        self,
        incident_id: str,
        *,
        cutoff_ts: int,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        target = self._resolve_incident_or_corpus(incident_id, is_admin=is_admin)
        candidates = self._all_similarity_candidates(target)
        snap = replay_at(target, int(cutoff_ts), corpus_incidents=candidates)
        return snap.to_dict()

    def get_time_machine_compare(
        self,
        incident_id: str,
        *,
        from_ts: int,
        to_ts: int,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        target = self._resolve_incident_or_corpus(incident_id, is_admin=is_admin)
        candidates = self._all_similarity_candidates(target)
        snap_a = replay_at(target, int(from_ts), corpus_incidents=candidates)
        snap_b = replay_at(target, int(to_ts), corpus_incidents=candidates)
        diff = compare_snapshots(snap_a, snap_b)
        return {
            "from_snapshot": snap_a.to_dict(),
            "to_snapshot": snap_b.to_dict(),
            "diff": diff.to_dict(),
        }

    # ------------------------------------------------------------------
    # Phase 4: Blind Investigation Benchmark Arena
    # ------------------------------------------------------------------

    def get_arena_manifest(self, *, refresh: bool = False) -> dict[str, Any]:
        manifest = load_benchmark_manifest()
        with self._bench_lock:
            cached = getattr(self, "_arena_verify_cache", None)
            if cached is None or refresh:
                cached = verify_benchmark_manifest()
                self._arena_verify_cache = cached
        return {
            "manifest": manifest,
            "verification": cached,
        }

    def _build_investigator_instance(self, name: str):
        key = name.strip().lower()
        builders = {
            "deterministic": DeterministicInvestigator,
            "retrieval_only": RetrievalOnlyInvestigator,
            "local_llm": LocalLLMInvestigator,
            "temporal_graph": TemporalGraphInvestigator,
            "combined": CombinedGraphAccountingInvestigator,
        }
        factory = builders.get(key)
        if factory is None:
            raise ObservatoryValidationError(
                f"Unknown investigator={name!r}; expected one of {sorted(builders)}"
            )
        return factory()

    def _build_arena_adapter(self, investigator_name: str):
        key = investigator_name.strip().lower()
        if key == "deterministic":
            return DeterministicBaselineAdapter()

        inv = self._build_investigator_instance(key)

        class _InvestigatorBenchmarkAdapter:
            name = inv.name
            version = getattr(inv, "version", "0.4.0")

            def investigate_case(self, case_input: BenchmarkCaseInput) -> InvestigatorPrediction:
                res = inv.investigate(case_input.incident_dict, cutoff_ts=case_input.cutoff_ts)
                all_claims = (*res.verified_facts, *res.inferences, *res.disputed_claims)
                pred_claims = tuple(
                    PredictedClaim(
                        claim_id=c.claim_id,
                        text=c.text,
                        evidence_refs=tuple(c.evidence_refs),
                        claim_type=c.claim_type,
                        confidence=float(c.confidence),
                        amount_usd_exact=c.amount_usd_exact,
                        fact_key=c.evidence_refs[0] if c.evidence_refs else c.claim_id,
                    )
                    for c in all_claims
                )
                fact_dicts = tuple(
                    {
                        "fact_id": c.claim_id,
                        "statement": c.text,
                        "evidence_ids": list(c.evidence_refs),
                        "confidence": float(c.confidence),
                    }
                    for c in res.verified_facts
                )
                inf_dicts = tuple(
                    {
                        "inference_id": c.claim_id,
                        "statement": c.text,
                        "evidence_ids": list(c.evidence_refs),
                        "confidence": float(c.confidence),
                    }
                    for c in res.inferences
                )
                pred_attrs = tuple(
                    PredictedAttribution(
                        entity=a.entity,
                        status=a.status,
                        evidence_refs=tuple(a.evidence_refs),
                    )
                    for a in res.attributions
                    if not (a.status == "unknown" and a.entity.strip().lower() in {"", "unknown", "unattributed"})
                )
                cited = tuple(sorted({ref for c in all_claims for ref in c.evidence_refs}))
                unknown_texts = tuple(u.text if hasattr(u, "text") else str(u) for u in res.unknowns)
                abstained = bool(res.unknowns)
                conf_vals = [float(c.confidence) for c in all_claims]
                avg_conf = (sum(conf_vals) / len(conf_vals)) if conf_vals else 0.25
                fin = res.financial_summary or {}
                raw_texts = tuple(c.text for c in all_claims) + unknown_texts
                return InvestigatorPrediction(
                    incident_id=res.incident_id,
                    cutoff_ts=res.cutoff_ts,
                    investigator_name=res.investigator_name,
                    investigator_version=res.investigator_version,
                    claims=pred_claims,
                    verified_facts=fact_dicts,
                    inferences=inf_dicts,
                    attributions=pred_attrs,
                    predicted_vectors=(),
                    confirmed_loss_usd_exact=fin.get("confirmed_loss_usd_exact"),
                    recovered_usd_exact=fin.get("recovered_usd_exact"),
                    uncertain_exposure_usd_exact=fin.get("uncertain_exposure_usd_exact"),
                    abstained=abstained,
                    abstention_reasons=unknown_texts[:5],
                    confidence=round(min(0.35 if (abstained and not res.verified_facts) else 1.0, avg_conf), 4),
                    cited_evidence_ids=cited,
                    state_signature=res.result_sha256[:16],
                    runtime_ms=float(res.runtime_ms),
                    cpu_time_ms=float(res.runtime_ms),
                    estimated_tokens=int(res.estimated_tokens),
                    monetary_usd_exact=str(res.usd_cost_exact),
                    raw_text_outputs=raw_texts,
                    metadata={"backend_info": dict(res.backend_info)},
                )

        return _InvestigatorBenchmarkAdapter()

    def get_arena_scorecard(
        self,
        *,
        partition: str = "dev",
        investigator: str = "deterministic",
        acknowledge_sealed_eval: bool = False,
        refresh: bool = False,
    ) -> dict[str, Any]:
        part = partition.strip().lower()
        inv_key = investigator.strip().lower()
        if part not in {"dev", "val", "sealed", "prospective"}:
            raise ObservatoryValidationError(
                f"Invalid partition={partition!r}; expected dev, val, sealed, or prospective"
            )
        if part == "sealed" and not acknowledge_sealed_eval:
            raise ObservatoryValidationError(
                "Refusing to run sealed partition without acknowledge_sealed_eval=true. "
                "Optimize on dev/val only."
            )

        cache_key = (part, inv_key)
        with self._bench_lock:
            cache: dict[tuple[str, str], dict[str, Any]] = getattr(self, "_arena_cache", {})
            if cache_key in cache and not refresh and part != "sealed":
                return cache[cache_key]

        adapter = self._build_arena_adapter(inv_key)
        try:
            scorecard = run_benchmark(
                part,
                adapter,
                acknowledge_sealed_eval=acknowledge_sealed_eval,
            )
        except ValueError as exc:
            raise ObservatoryValidationError(str(exc)) from exc

        result = scorecard.to_dict()
        if part != "sealed":
            with self._bench_lock:
                cache = getattr(self, "_arena_cache", {})
                cache[cache_key] = result
                self._arena_cache = cache
        return result

    # ------------------------------------------------------------------
    # Phase 5: Evidence-Grounded Investigators & Controlled Ablations
    # ------------------------------------------------------------------

    def list_investigators(self) -> dict[str, Any]:
        mlx_ok, mlx_reason = MLXLocalAdapter().is_available()
        http_ok, http_reason = LocalHTTPAdapter().is_available()
        offline_ok, offline_reason = OfflineExtractiveFallbackAdapter().is_available()
        items = [
            {
                "name": "deterministic",
                "version": "0.4.0",
                "description": "Deterministic evidence-grounded baseline wrapping EvidenceInvestigator (strict as_of cutoff).",
                "uses_llm": False,
                "uses_graph": False,
                "uses_accounting_guard": True,
                "available": True,
            },
            {
                "name": "retrieval_only",
                "version": "0.4.0",
                "description": "Pure-Python BM25 lexical retrieval over cutoff-visible evidence only.",
                "uses_llm": False,
                "uses_graph": False,
                "uses_accounting_guard": False,
                "available": True,
            },
            {
                "name": "local_llm",
                "version": "0.4.0",
                "description": "Local LLM investigator (MLX / loopback Ollama-llama.cpp / honest offline extractive fallback) with citation & financial guardrails.",
                "uses_llm": True,
                "uses_graph": False,
                "uses_accounting_guard": True,
                "available": True,
                "active_backend_mode": (
                    "mlx_local"
                    if mlx_ok
                    else "local_http"
                    if http_ok
                    else "offline_extractive_fallback"
                ),
            },
            {
                "name": "temporal_graph",
                "version": "0.4.0",
                "description": "Retrieval + local reasoning augmented with as_of-bounded TemporalKnowledgeGraph neighborhood and similarity.",
                "uses_llm": True,
                "uses_graph": True,
                "uses_accounting_guard": False,
                "available": True,
            },
            {
                "name": "combined",
                "version": "0.4.0",
                "description": "Combined TemporalKnowledgeGraph + BM25 retrieval + deterministic exact-Decimal accounting + contradiction resolution + hard citation/attribution guardrails.",
                "uses_llm": True,
                "uses_graph": True,
                "uses_accounting_guard": True,
                "available": True,
            },
        ]
        return {
            "count": len(items),
            "investigators": items,
            "adapters": {
                "mlx_local": {"available": mlx_ok, "reason": mlx_reason},
                "local_http": {"available": http_ok, "reason": http_reason},
                "offline_extractive_fallback": {"available": offline_ok, "reason": offline_reason},
            },
            "paid_api_required": False,
        }

    def run_investigator(self, payload: Mapping[str, Any], *, is_admin: bool = False) -> dict[str, Any]:
        if not isinstance(payload, Mapping):
            raise ObservatoryValidationError("Investigator run payload must be a JSON object")
        incident_id = str(payload.get("incident_id") or "").strip()
        if not incident_id:
            raise ObservatoryValidationError("incident_id is required")
        investigator_name = str(payload.get("investigator") or "combined").strip().lower()
        cutoff_raw = payload.get("cutoff_ts")
        cutoff_ts = int(cutoff_raw) if cutoff_raw is not None else None

        target = self._resolve_incident_or_corpus(incident_id, is_admin=is_admin)
        candidates = self._all_similarity_candidates(target)
        inv = self._build_investigator_instance(investigator_name)
        res = inv.investigate(target, cutoff_ts=cutoff_ts, corpus_incidents=candidates)
        return res.to_dict()

    def get_investigator_ablation(self, *, refresh: bool = False) -> dict[str, Any]:
        with self._bench_lock:
            cached = getattr(self, "_ablation_cache", None)
            if cached is not None and not refresh:
                return cached
        report = run_ablation()
        with self._bench_lock:
            self._ablation_cache = report
        return report

    # ------------------------------------------------------------------
    # Incidents CRUD
    # ------------------------------------------------------------------

    def list_incidents(
        self,
        *,
        status: str | None = None,
        chain: str | None = None,
        vector: str | None = None,
        provenance: str | None = None,
        q: str | None = None,
        limit: int = 50,
        include_private: bool = False,
    ) -> dict[str, Any]:
        if type(limit) is not int or limit < 1 or limit > 500:
            raise ObservatoryValidationError("limit must be an integer between 1 and 500")
        records = self.store.list_incidents(
            status=status.strip() if status and status.strip() else None,
            chain=chain.strip() if chain and chain.strip() else None,
            vector_id=vector.strip() if vector and vector.strip() else None,
            provenance=provenance.strip() if provenance and provenance.strip() else None,
            search=q.strip() if q and q.strip() else None,
            include_private=include_private,
        )
        sliced = records[:limit]
        return {
            "count": len(sliced),
            "incidents": [r.to_dict() for r in sliced],
        }

    def get_incident(
        self,
        incident_id: str,
        *,
        as_of: int | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        _validate_incident_id(incident_id)
        review_state = self._assert_visible(incident_id, is_admin=is_admin)
        record = self.store.get_incident(incident_id)
        if as_of is not None:
            record = reconstruct_incident_as_of(record, int(as_of))
        obs = self.store.list_observations(incident_id=incident_id)
        alerts = self.store.list_alerts(incident_id=incident_id)
        return {
            "incident": record.to_dict(),
            "pin_valid": verify_record_pin(record),
            "observation_count": len(obs),
            "alert_count": len(alerts),
            "review_state": review_state,
        }

    def list_incident_observations(self, incident_id: str, *, is_admin: bool = False) -> dict[str, Any]:
        _validate_incident_id(incident_id)
        self._assert_visible(incident_id, is_admin=is_admin)
        obs = self.store.list_observations(incident_id=incident_id)
        alerts = self.store.list_alerts(incident_id=incident_id)
        return {
            "incident_id": incident_id,
            "observation_count": len(obs),
            "alert_count": len(alerts),
            "observations": [o.to_dict() for o in obs],
            "alerts": [a.to_dict() for a in alerts],
        }

    def create_incident(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, Mapping):
            raise ObservatoryValidationError("Incident payload must be a JSON object")

        raw_id = payload.get("incident_id")
        incident_id = _validate_incident_id(
            str(raw_id).strip() if raw_id is not None and str(raw_id).strip() else f"obs-{uuid.uuid4().hex[:12]}"
        )
        title = str(payload.get("title") or "").strip()
        protocol = str(payload.get("protocol") or "").strip()
        chain = str(payload.get("chain") or "ethereum").strip().lower()
        if not title:
            raise ObservatoryValidationError("title is required")
        if not protocol:
            raise ObservatoryValidationError("protocol is required")

        status = str(payload.get("status") or "investigating").strip().lower()
        if status not in INCIDENT_STATUSES:
            raise ObservatoryValidationError(f"Invalid status={status!r}; expected one of {INCIDENT_STATUSES}")

        provenance = str(payload.get("provenance") or "user_submitted_unverified").strip().lower()
        if provenance not in PROVENANCE_TYPES:
            raise ObservatoryValidationError(
                f"Invalid provenance={provenance!r}; expected one of {PROVENANCE_TYPES}"
            )
        if is_operational_provenance(provenance):
            raise ObservatoryValidationError(
                f"Caller-submitted incidents cannot claim operational provenance={provenance!r}; "
                "use 'user_submitted_unverified' or 'synthetic_fixture'."
            )

        # Coverage
        cov_raw = payload.get("coverage")
        if isinstance(cov_raw, Mapping):
            cov_status = str(cov_raw.get("status") or "complete").strip().lower()
            if cov_status not in COVERAGE_STATUSES:
                raise ObservatoryValidationError(f"Invalid coverage.status={cov_status!r}")
            coverage = CoverageSummary(
                status=cov_status,
                blocks_attempted=int(cov_raw.get("blocks_attempted", 0)),
                blocks_observed=int(cov_raw.get("blocks_observed", 0)),
                blocks_failed=int(cov_raw.get("blocks_failed", 0)),
                gaps=tuple(dict(g) for g in (cov_raw.get("gaps") or ())),
            )
        else:
            coverage = CoverageSummary(status="complete")

        # Financial impact (strict exact Decimal strings, never float)
        fin_raw = payload.get("financial_impact")
        if isinstance(fin_raw, Mapping):
            confirmed = _validate_exact_dec_input(
                fin_raw.get("confirmed_loss_usd_exact", "0.00"), "financial_impact.confirmed_loss_usd_exact"
            )
            uncertain = _validate_exact_dec_input(
                fin_raw.get("uncertain_exposure_usd_exact", "0.00"), "financial_impact.uncertain_exposure_usd_exact"
            )
            recovered = _validate_exact_dec_input(
                fin_raw.get("recovered_usd_exact", "0.00"), "financial_impact.recovered_usd_exact"
            )
            financial = FinancialImpact(
                confirmed_loss_usd_exact=confirmed,
                uncertain_exposure_usd_exact=uncertain,
                recovered_usd_exact=recovered,
                native_amounts=tuple(dict(x) for x in (fin_raw.get("native_amounts") or ())),
                accounting_conventions=dict(fin_raw.get("accounting_conventions") or {}),
                uncertainty_notes=tuple(str(n) for n in (fin_raw.get("uncertainty_notes") or ())),
            )
        else:
            financial = FinancialImpact()

        # Attack vectors
        vectors_raw = payload.get("attack_vectors") or ()
        vectors: list[VectorAssessment] = []
        for v in vectors_raw:
            if isinstance(v, VectorAssessment):
                vectors.append(v)
            elif isinstance(v, Mapping):
                vectors.append(VectorAssessment.from_dict(v))
            else:
                raise ObservatoryValidationError("attack_vectors entries must be objects")

        # Evidence items
        ev_raw = payload.get("evidence") or ()
        evidence_items: list[EvidenceItem] = []
        for idx, item in enumerate(ev_raw):
            if not isinstance(item, Mapping):
                raise ObservatoryValidationError("evidence entries must be objects")
            fact_type = str(item.get("fact_type") or "external_claim").strip()
            if fact_type not in FACT_TYPES:
                raise ObservatoryValidationError(f"Invalid evidence fact_type={fact_type!r}")
            evidence_items.append(
                EvidenceItem(
                    evidence_id=str(item.get("evidence_id") or f"{incident_id}-ev-{idx + 1:03d}"),
                    kind=str(item.get("kind") or "analyst_note"),
                    fact_type=fact_type,
                    source=str(item.get("source") or "analyst://submission"),
                    observed_at=str(item.get("observed_at") or utc_now_iso()),
                    summary=str(item.get("summary") or "").strip(),
                    data=dict(item.get("data") or {}),
                )
            )

        # Attributions
        attr_raw = payload.get("attributions") or ()
        attributions = [
            AttributionRecord.from_dict(a) if isinstance(a, Mapping) else a for a in attr_raw
        ]

        first_observed_at = payload.get("first_observed_at")
        first_observed_ts = payload.get("first_observed_ts")
        if first_observed_at is None and first_observed_ts is not None:
            first_observed_at = iso_utc_from_ts(int(first_observed_ts))

        try:
            record = build_incident_record(
                incident_id=incident_id,
                title=title,
                protocol=protocol,
                chain=chain,
                status=status,
                first_observed_at=str(first_observed_at) if first_observed_at else None,
                first_observed_ts=int(first_observed_ts) if first_observed_ts is not None else None,
                first_observed_block=(
                    int(payload["first_observed_block"])
                    if payload.get("first_observed_block") is not None
                    else None
                ),
                provenance=provenance,
                coverage=coverage,
                attack_vectors=vectors,
                financial_impact=financial,
                evidence=evidence_items,
                attributions=attributions,
                metadata=dict(payload.get("metadata") or {}),
            )
        except Exception as exc:
            raise ObservatoryValidationError(str(exc)) from exc

        visibility = self._validate_visibility_opt(payload.get("visibility"))
        self.store.save_incident(record, visibility=visibility)
        review_state = self.store.get_review_state(record.incident_id)
        return {
            "incident": record.to_dict(),
            "pin_valid": verify_record_pin(record),
            "review_state": review_state,
        }

    # ------------------------------------------------------------------
    # Temporal Knowledge Graph & Time-Travel
    # ------------------------------------------------------------------

    def get_incident_graph(
        self,
        incident_id: str,
        *,
        as_of: int | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        _validate_incident_id(incident_id)
        self._assert_visible(incident_id, is_admin=is_admin)
        full_incident = self.store.get_incident(incident_id)

        if as_of is not None:
            effective_as_of = int(as_of)
            reconstructed = reconstruct_incident_as_of(full_incident, effective_as_of)
            inc_graph = build_incident_graph(full_incident, as_of_ts=effective_as_of)
            milestones = timeline_milestones(full_incident, as_of_ts=effective_as_of)
            ts_set: set[int] = {reconstructed.first_observed_ts} if reconstructed.first_observed_ts <= effective_as_of else set()
            for rev in reconstructed.revisions:
                ts_set.add(rev.timestamp_ts)
            for ev in reconstructed.evidence:
                ts_set.add(ev.observed_at_ts)
            timeline_timestamps = sorted(ts_set)
            all_incidents = self.store.list_incidents()
            corpus_graph = build_corpus_graph(all_incidents, add_similarity_edges=False, as_of_ts=effective_as_of)
            similar = corpus_graph.find_similar_incidents(
                reconstructed,
                as_of_ts=effective_as_of,
                top_k=5,
                min_similarity=0.05,
                incidents=all_incidents,
            )
            snapshot = inc_graph.snapshot_as_of(effective_as_of)
            reconstructed_status = reconstructed.status
            reconstructed_sha = reconstructed.record_sha256
        else:
            all_ts: set[int] = {full_incident.first_observed_ts}
            for rev in full_incident.revisions:
                all_ts.add(rev.timestamp_ts)
            for ev in full_incident.evidence:
                all_ts.add(ev.observed_at_ts)
            timeline_timestamps = sorted(all_ts)
            effective_as_of = max(timeline_timestamps)
            milestones = timeline_milestones(full_incident)
            inc_graph = build_incident_graph(full_incident)
            snapshot = inc_graph.snapshot_as_of(effective_as_of)
            all_incidents = self.store.list_incidents()
            corpus_graph = build_corpus_graph(all_incidents, add_similarity_edges=False, as_of_ts=effective_as_of)
            similar = corpus_graph.find_similar_incidents(
                full_incident,
                as_of_ts=effective_as_of,
                top_k=5,
                min_similarity=0.05,
                incidents=all_incidents,
            )
            reconstructed_status = full_incident.status
            reconstructed_sha = full_incident.record_sha256

        return {
            "incident_id": full_incident.incident_id,
            "as_of_ts": effective_as_of,
            "status": reconstructed_status,
            "record_sha256": reconstructed_sha,
            "timeline_timestamps": timeline_timestamps,
            "revision_milestones": milestones,
            "snapshot": snapshot.to_dict(),
            "similar_incidents": [m.to_dict() for m in similar],
        }

    # ------------------------------------------------------------------
    # Investigation, Claim Reconciliation & Evidence Append
    # ------------------------------------------------------------------

    def get_investigation(
        self,
        incident_id: str,
        *,
        as_of: int | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        _validate_incident_id(incident_id)
        self._assert_visible(incident_id, is_admin=is_admin)
        incident = self.store.get_incident(incident_id)
        brief = self._investigator.investigate(incident, as_of_ts=int(as_of) if as_of is not None else None)
        return brief.to_dict()

    def submit_claim(
        self,
        incident_id: str,
        payload: Mapping[str, Any],
        *,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        _validate_incident_id(incident_id)
        self._assert_visible(incident_id, is_admin=is_admin)
        incident = self.store.get_incident(incident_id)
        head_rev_id = incident.revisions[-1].revision_id if incident.revisions else None
        expected_parent = payload.get("expected_parent_revision_id") or head_rev_id
        expected_sha = payload.get("expected_record_sha256") or incident.record_sha256

        summary = str(payload.get("summary") or "").strip()
        source = str(payload.get("source") or "").strip()
        if not summary:
            raise ObservatoryValidationError("summary is required")
        if not source:
            raise ObservatoryValidationError("source is required")

        fact_type = str(payload.get("fact_type") or "external_claim").strip()
        if fact_type not in FACT_TYPES:
            raise ObservatoryValidationError(f"Invalid fact_type={fact_type!r}; expected one of {FACT_TYPES}")

        claim_data: dict[str, Any] = {}
        if payload.get("claimed_loss_usd_exact") is not None and str(payload.get("claimed_loss_usd_exact")).strip():
            claim_data["claimed_loss_usd_exact"] = _validate_exact_dec_input(
                payload["claimed_loss_usd_exact"], "claimed_loss_usd_exact"
            )
        if payload.get("claimed_status") is not None and str(payload.get("claimed_status")).strip():
            claim_data["claimed_status"] = str(payload["claimed_status"]).strip()
        if payload.get("claimed_attribution") is not None and str(payload.get("claimed_attribution")).strip():
            claim_data["claimed_attribution"] = str(payload["claimed_attribution"]).strip()
        if payload.get("evidence_refs"):
            claim_data["evidence_refs"] = [str(r) for r in payload["evidence_refs"]]

        observed_at = str(payload.get("observed_at") or utc_now_iso())
        try:
            ts_from_iso_utc(observed_at)
        except Exception as exc:
            raise ObservatoryValidationError(f"Invalid observed_at ISO timestamp: {observed_at!r}") from exc

        claim_id = f"{incident.incident_id}-clm-{len(incident.evidence) + 1:03d}"
        claim_item = EvidenceItem(
            evidence_id=claim_id,
            kind="external_claim",
            fact_type=fact_type,
            source=source,
            observed_at=observed_at,
            summary=summary,
            data=claim_data,
        )
        actor = str(payload.get("actor") or "analyst").strip() or "analyst"
        promote_status = bool(payload.get("promote_status_on_conflict", False))

        updated_incident, brief = self._investigator.reconcile_new_claim(
            incident,
            claim_item,
            actor=actor,
            timestamp=observed_at,
            promote_status_on_conflict=promote_status,
        )
        self.store.save_incident(
            updated_incident,
            expected_parent_revision_id=str(expected_parent) if expected_parent is not None else None,
            expected_record_sha256=str(expected_sha) if expected_sha is not None else None,
        )
        now_env_ts = int(time.time())
        obs_ts_int = ts_from_iso_utc(observed_at)
        chain_id_val = _CHAIN_TO_ID.get(updated_incident.chain.lower(), 1)
        self.store.save_evidence_envelope(
            build_evidence_envelope(
                evidence_id=claim_id,
                source_type="external_claim",
                source_reference=source,
                chain_id=chain_id_val,
                event_time=None,
                observation_time=obs_ts_int,
                publication_time=None,
                acquisition_time=now_env_ts,
                payload=claim_item.to_dict(),
                verification_status="unreviewed",
                uncertainty={
                    "fact_type": fact_type,
                    "publication_time_verified": False,
                },
                actor=actor,
            )
        )
        latest_rev = updated_incident.revisions[-1].to_dict() if updated_incident.revisions else None

        return {
            "incident": updated_incident.to_dict(),
            "pin_valid": verify_record_pin(updated_incident),
            "brief": brief.to_dict(),
            "revision_added": latest_rev,
        }

    def submit_evidence(
        self,
        incident_id: str,
        payload: Mapping[str, Any],
        *,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        _validate_incident_id(incident_id)
        self._assert_visible(incident_id, is_admin=is_admin)
        incident = self.store.get_incident(incident_id)
        head_rev_id = incident.revisions[-1].revision_id if incident.revisions else None
        expected_parent = payload.get("expected_parent_revision_id") or head_rev_id
        expected_sha = payload.get("expected_record_sha256") or incident.record_sha256

        kind = str(payload.get("kind") or "").strip()
        fact_type = str(payload.get("fact_type") or "").strip()
        source = str(payload.get("source") or "").strip()
        summary = str(payload.get("summary") or "").strip()
        if not kind or not source or not summary:
            raise ObservatoryValidationError("kind, source, and summary are required")
        if fact_type not in FACT_TYPES:
            raise ObservatoryValidationError(f"Invalid fact_type={fact_type!r}; expected one of {FACT_TYPES}")

        new_status = payload.get("new_status")
        if new_status is not None:
            new_status = str(new_status).strip().lower()
            if new_status not in INCIDENT_STATUSES:
                raise ObservatoryValidationError(f"Invalid new_status={new_status!r}; expected one of {INCIDENT_STATUSES}")

        observed_at = str(payload.get("observed_at") or utc_now_iso())
        try:
            ts_from_iso_utc(observed_at)
        except Exception as exc:
            raise ObservatoryValidationError(f"Invalid observed_at ISO timestamp: {observed_at!r}") from exc

        ev_id = f"{incident.incident_id}-ev-{len(incident.evidence) + 1:03d}"
        ev_item = EvidenceItem(
            evidence_id=ev_id,
            kind=kind,
            fact_type=fact_type,
            source=source,
            observed_at=observed_at,
            summary=summary,
            data=dict(payload.get("data") or {}),
        )
        actor = str(payload.get("actor") or "analyst").strip() or "analyst"

        updated_incident = append_revision(
            incident,
            actor=actor,
            reason=f"Added {fact_type} ({ev_id}): {summary[:80]}",
            timestamp=observed_at,
            status=new_status,
            new_evidence=(ev_item,),
            evidence_refs=(ev_id,),
            changes={"evidence_added": [ev_id], **({"status": new_status} if new_status else {})},
            recompute_defenses=True,
        )
        self.store.save_incident(
            updated_incident,
            expected_parent_revision_id=str(expected_parent) if expected_parent is not None else None,
            expected_record_sha256=str(expected_sha) if expected_sha is not None else None,
        )
        env_src_type = (
            "dual_accounting_report"
            if kind in {"accounting_report", "dual_accounting"}
            else "static_analysis"
            if kind in {"static_scan_report", "watchdog_alert"}
            else "public_disclosure"
            if fact_type == "on_chain_fact"
            else "external_claim"
        )
        self.store.save_evidence_envelope(
            build_evidence_envelope(
                evidence_id=ev_id,
                source_type=env_src_type,
                source_reference=source,
                chain_id=_CHAIN_TO_ID.get(updated_incident.chain.lower(), 1),
                event_time=None,
                observation_time=ts_from_iso_utc(observed_at),
                publication_time=None,
                acquisition_time=int(time.time()),
                payload=ev_item.to_dict(),
                verification_status="unreviewed",
                uncertainty={"fact_type": fact_type},
                actor=actor,
            )
        )
        brief = self._investigator.investigate(updated_incident)

        return {
            "incident": updated_incident.to_dict(),
            "pin_valid": verify_record_pin(updated_incident),
            "brief": brief.to_dict(),
        }

    # ------------------------------------------------------------------
    # Drop-In Analyzers: Deployment Bytecode / Solidity Source / Tx Bundle
    # ------------------------------------------------------------------

    def analyze_deployment(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, Mapping):
            raise ObservatoryValidationError("Deployment analysis payload must be a JSON object")

        chain, chain_id = _resolve_chain(payload.get("chain"), payload.get("chain_id"))
        creation_code = _normalize_hex(payload.get("creation_bytecode", ""), "creation_bytecode", allow_empty=False)
        deployed_code = _normalize_hex(payload.get("deployed_bytecode", ""), "deployed_bytecode", allow_empty=True)

        now_ts = int(time.time())
        block_timestamp = int(payload["block_timestamp"]) if payload.get("block_timestamp") is not None else now_ts
        block_number = int(payload["block_number"]) if payload.get("block_number") is not None else 0
        tx_hash = _normalize_tx_hash(payload.get("tx_hash"), "tx_hash", fallback="0x" + "00" * 32)
        deployer = _normalize_address(payload.get("deployer"), "deployer", fallback="0x" + "00" * 20)
        contract_address = _normalize_address(
            payload.get("contract_address"), "contract_address", fallback="0x" + "00" * 20
        )

        deployer_nonce = payload.get("deployer_nonce")
        if deployer_nonce is not None and (type(deployer_nonce) is not int or deployer_nonce < 0):
            raise ObservatoryValidationError("deployer_nonce must be a non-negative integer")

        deployer_balance_wei: str | None = None
        if payload.get("deployer_balance_wei") is not None and str(payload["deployer_balance_wei"]).strip():
            deployer_balance_wei = _validate_exact_int_input(
                payload["deployer_balance_wei"], "deployer_balance_wei", allow_zero=True
            )

        is_factory_clone = bool(payload.get("is_factory_clone", False))
        factory_address: str | None = None
        if payload.get("factory_address"):
            factory_address = _normalize_address(payload["factory_address"], "factory_address")

        event = DeploymentEvent(
            chain=chain,
            chain_id=chain_id,
            block_number=block_number,
            block_timestamp=block_timestamp,
            tx_hash=tx_hash,
            tx_index=0,
            deployer=deployer,
            contract_address=contract_address,
            creation_bytecode=creation_code,
            deployed_bytecode=deployed_code,
            deployer_nonce=deployer_nonce,
            deployer_balance_wei=deployer_balance_wei,
            is_factory_clone=is_factory_clone,
            factory_address=factory_address,
        )

        features = extract_features(event.creation_bytecode, event.deployed_bytecode)
        triage = self._scorer.score(event, features, as_of=event.block_timestamp)
        deep = self._verifier.verify(event, features, triage, as_of=event.block_timestamp)
        alert = build_alert(event, features, triage, deep)

        vectors = assess_from_watchdog(alert)
        deep_vectors_raw = deep.attack_vectors if hasattr(deep, "attack_vectors") else ()
        if deep_vectors_raw:
            deep_assessments = [
                VectorAssessment(
                    vector_id=resolve_vector_id(str(dv.get("vector", "unknown_anomalous_behavior"))),
                    confidence=round(min(1.0, max(0.05, float(dv.get("score", 50)) / 100.0)), 4),
                    primary=idx == 0,
                    supporting_signals=tuple(str(e) for e in (dv.get("evidence") or ())),
                    uncertainty_reasons=("contextual_only_verification",),
                )
                for idx, dv in enumerate(deep_vectors_raw)
                if isinstance(dv, Mapping)
            ]
            # Drop generic unknown fallback when ContextualVerifier emitted specific vectors
            non_unknown = [v for v in vectors if not v.is_unknown]
            vectors = merge_assessments(deep_assessments, non_unknown)
        elif triage.label == "BENIGN" and any(s.code == "ESTABLISHED_DEPLOYER_STANDARD_PROXY" for s in triage.signals):
            vectors = [
                VectorAssessment(
                    vector_id="unknown_anomalous_behavior",
                    confidence=0.1,
                    primary=True,
                    supporting_signals=("ESTABLISHED_DEPLOYER_STANDARD_PROXY",),
                    uncertainty_reasons=("benign_standard_proxy_control",),
                )
            ]
        protocol_name = str(payload.get("protocol_name") or f"Deployment {contract_address[:10]}").strip()
        defense_plan = recommend_defenses(
            vectors,
            context={
                "chain": chain,
                "protocol": protocol_name,
                "status": "monitoring",
                "coverage_status": "partial",
                "triage_label": triage.label,
            },
        )

        # Strictly time-bounded similarity lookup (zero future leakage!)
        corpus_graph = self.store.build_graph(add_similarity_edges=False)
        similar = corpus_graph.find_similar_incidents(
            vectors,
            as_of_ts=block_timestamp,
            top_k=5,
            min_similarity=0.05,
        )

        coverage = CoverageSummary(
            status="partial",
            blocks_attempted=1,
            blocks_observed=1,
            blocks_failed=0,
            gaps=(
                {
                    "reason": "contextual_only_offline_analysis",
                    "detail": (
                        "Static bytecode & offline contextual check only; no live archive RPC funding trace "
                        "or fork simulation executed."
                    ),
                },
            ),
        )

        raw_prov = payload.get("provenance")
        if raw_prov is not None and str(raw_prov).strip():
            req_prov = str(raw_prov).strip().lower()
            if req_prov not in PROVENANCE_TYPES:
                raise ObservatoryValidationError(
                    f"Invalid provenance={req_prov!r}; expected one of {PROVENANCE_TYPES}"
                )
            if is_operational_provenance(req_prov):
                raise ObservatoryValidationError(
                    f"Caller-submitted deployments cannot claim operational provenance={req_prov!r}; "
                    "use 'user_submitted_unverified' or 'synthetic_fixture'."
                )
        else:
            req_prov = None

        explicit_preset_id = str(payload.get("preset_id")).strip() if payload.get("preset_id") else None
        matched_preset_id = explicit_preset_id or _match_deployment_preset_id(creation_code, deployed_code)
        effective_provenance = "synthetic_fixture" if matched_preset_id else (req_prov or "user_submitted_unverified")

        bytecode_digest = sha256_hex(f"{creation_code}:{deployed_code}")
        has_real_tx = tx_hash != "0x" + "00" * 32
        has_real_addr = contract_address != "0x" + "00" * 20
        event_fp = compute_event_fingerprint(
            "deployment",
            chain,
            tx_hash=tx_hash if has_real_tx else None,
            contract_address=contract_address if has_real_addr else None,
            bytecode_sha256=bytecode_digest,
            preset_id=matched_preset_id,
        )

        promoted_id: str | None = None
        observation_id: str | None = None
        observation_count = 0
        deduplicated = False
        created_new = False
        if bool(payload.get("promote_to_incident", False)):
            obs_iso = iso_utc_from_ts(block_timestamp)
            obs_id = f"obs-{uuid.uuid4().hex[:12]}"
            observation_id = obs_id
            obs_rec = ObservationRecord(
                observation_id=obs_id,
                event_fingerprint=event_fp,
                chain=chain,
                source_type="watchdog_deployment",
                provenance=effective_provenance,
                observed_at=obs_iso,
                observed_ts=block_timestamp,
                payload={
                    "tx_hash": tx_hash,
                    "contract_address": contract_address,
                    "deployer": deployer,
                    "bytecode_sha256": bytecode_digest,
                    "triage_label": triage.label,
                    "triage_score": triage.score,
                    "verification_mode": deep.verification_mode,
                    "alert_sha256": alert.alert_sha256,
                    **({"preset_id": matched_preset_id} if matched_preset_id else {}),
                },
            )
            alert_rec = AlertRecord(
                alert_id=f"alt-{uuid.uuid4().hex[:12]}",
                observation_id=obs_id,
                event_fingerprint=event_fp,
                verdict=triage.label,
                score=int(triage.score),
                vectors=tuple(v.to_dict() for v in vectors),
                created_at=obs_iso,
            )
            cand_id = f"wd-{event_fp[:10]}"
            ev_item = EvidenceItem(
                evidence_id=f"{cand_id}-ev-{obs_rec.content_sha256[:8]}",
                kind="watchdog_alert",
                fact_type="static_observation",
                source=f"watchdog://deployment/{chain}/{contract_address}",
                observed_at=obs_iso,
                summary=(
                    f"Bytecode triage returned {triage.label} (score={triage.score}) "
                    f"with {len(triage.signals)} signal(s) in {deep.verification_mode} mode."
                ),
                data={
                    "tx_hash": tx_hash,
                    "contract_address": contract_address,
                    "deployer": deployer,
                    "triage_label": triage.label,
                    "triage_score": triage.score,
                    "verification_mode": deep.verification_mode,
                    "alert_sha256": alert.alert_sha256,
                    "bytecode_sha256": bytecode_digest,
                    **({"preset_id": matched_preset_id} if matched_preset_id else {}),
                },
            )
            candidate_record = build_incident_record(
                incident_id=cand_id,
                title=f"Watchdog Triage: {protocol_name} ({triage.label})",
                protocol=protocol_name,
                chain=chain,
                status="monitoring" if triage.label in {"BENIGN", "WATCH"} else "investigating",
                first_observed_at=obs_iso,
                first_observed_ts=block_timestamp,
                first_observed_block=block_number if block_number > 0 else None,
                provenance=effective_provenance,
                event_fingerprint=event_fp,
                coverage=coverage,
                attack_vectors=vectors,
                financial_impact=FinancialImpact(
                    uncertainty_notes=("Pre-exploit or static triage; no realized loss recorded.",)
                ),
                evidence=(ev_item,),
                defensive_plan=defense_plan,
                metadata={
                    "contract_address": contract_address,
                    "deployer": deployer,
                    "tx_hash": tx_hash,
                    "verification_mode": deep.verification_mode,
                    "alert_sha256": alert.alert_sha256,
                    "bytecode_sha256": bytecode_digest,
                    **({"preset_id": matched_preset_id} if matched_preset_id else {}),
                },
            )
            requested_vis = self._validate_visibility_opt(payload.get("visibility"))
            persisted, created_new = self.store.ingest_observation_for_incident(
                obs_rec, candidate_record, alert=alert_rec, visibility=requested_vis
            )
            self.store.save_evidence_envelope(
                build_evidence_envelope(
                    evidence_id=obs_id,
                    source_type="static_analysis",
                    source_reference=f"watchdog://deployment/{chain}/{contract_address}",
                    chain_id=chain_id,
                    event_time=block_timestamp if block_number > 0 else None,
                    observation_time=int(time.time()),
                    publication_time=None,
                    acquisition_time=int(time.time()),
                    payload=obs_rec.payload,
                    verification_status="unreviewed",
                    uncertainty={
                        "unreviewed_heuristic_alert": True,
                        "verification_mode": deep.verification_mode,
                        "provenance": effective_provenance,
                        "confirmed_malicious": False,
                    },
                    actor="backend.observatory_api",
                )
            )
            promoted_id = persisted.incident_id
            deduplicated = not created_new
            observation_count = len(self.store.list_observations(incident_id=promoted_id))

        deep_dict = deep.to_dict()
        return {
            "features": asdict(features),
            "triage": triage.to_dict(),
            "contextual_verification": deep_dict,
            "attack_vectors": [v.to_dict() for v in vectors],
            "defense_plan": defense_plan.to_dict(),
            "similar_incidents": [m.to_dict() for m in similar],
            "coverage": coverage.to_dict(),
            "provenance": effective_provenance,
            "preset_id": matched_preset_id,
            "event_fingerprint": event_fp,
            "incident_id": promoted_id,
            "created_new": created_new,
            "deduplicated": deduplicated,
            "observation_id": observation_id,
            "observation_count": observation_count,
        }

    def analyze_source(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, Mapping):
            raise ObservatoryValidationError("Source analysis payload must be a JSON object")

        source = payload.get("source")
        if not isinstance(source, str) or not source.strip():
            raise ObservatoryValidationError("source must be a non-empty Solidity string")

        filename = str(payload.get("filename") or "Submitted.sol").strip()
        if (
            not filename
            or "\x00" in filename
            or ".." in filename
            or "/" in filename
            or "\\" in filename
            or filename.startswith(".")
        ):
            raise ObservatoryValidationError(
                f"Invalid filename={filename!r}; provide a plain basename with no path separators or '..'"
            )
        chain_id = payload.get("chain_id", 1)
        if type(chain_id) is not int or chain_id <= 0:
            raise ObservatoryValidationError(f"chain_id must be a positive integer, got {chain_id!r}")
        min_severity = str(payload.get("min_severity") or "low").strip().lower()

        try:
            scan_report = scan_source_string(
                source,
                filename=filename,
                chain_id=chain_id,
                min_severity=min_severity,
            )
        except ValueError as exc:
            raise ObservatoryValidationError(str(exc)) from exc

        vectors = assess_from_scanner(scan_report)
        chain_name = {1: "ethereum", 56: "bsc", 137: "polygon", 8453: "base", 42161: "arbitrum"}.get(
            chain_id, f"chain-{chain_id}"
        )
        protocol_name = str(payload.get("protocol_name") or Path(filename).stem).strip() or "SubmittedContract"
        has_findings = bool(scan_report.get("findings"))

        defense_plan = recommend_defenses(
            vectors,
            context={
                "chain": chain_name,
                "protocol": protocol_name,
                "status": "investigating" if has_findings else "false_positive",
                "coverage_status": "partial",
            },
        )

        now_ts = int(time.time())
        corpus_graph = self.store.build_graph(add_similarity_edges=False)
        similar = (
            corpus_graph.find_similar_incidents(vectors, as_of_ts=now_ts, top_k=5, min_similarity=0.05)
            if has_findings
            else []
        )

        raw_prov = payload.get("provenance")
        if raw_prov is not None and str(raw_prov).strip():
            req_prov = str(raw_prov).strip().lower()
            if req_prov not in PROVENANCE_TYPES:
                raise ObservatoryValidationError(
                    f"Invalid provenance={req_prov!r}; expected one of {PROVENANCE_TYPES}"
                )
            if is_operational_provenance(req_prov):
                raise ObservatoryValidationError(
                    f"Caller-submitted source scans cannot claim operational provenance={req_prov!r}; "
                    "use 'user_submitted_unverified' or 'synthetic_fixture'."
                )
        else:
            req_prov = None

        explicit_preset_id = str(payload.get("preset_id")).strip() if payload.get("preset_id") else None
        matched_preset_id = explicit_preset_id or _match_source_preset_id(source)
        effective_provenance = "synthetic_fixture" if matched_preset_id else (req_prov or "user_submitted_unverified")
        source_digest = sha256_hex(source)
        event_fp = compute_event_fingerprint(
            "source_scan",
            chain_name,
            source_sha256=source_digest,
            preset_id=matched_preset_id,
        )

        promoted_id: str | None = None
        observation_id: str | None = None
        observation_count = 0
        deduplicated = False
        created_new = False
        if bool(payload.get("promote_to_incident", False)):
            obs_iso = iso_utc_from_ts(now_ts)
            obs_id = f"obs-{uuid.uuid4().hex[:12]}"
            observation_id = obs_id
            finding_count = len(scan_report.get("findings") or ())
            obs_rec = ObservationRecord(
                observation_id=obs_id,
                event_fingerprint=event_fp,
                chain=chain_name,
                source_type="scanner_source",
                provenance=effective_provenance,
                observed_at=obs_iso,
                observed_ts=now_ts,
                payload={
                    "filename": Path(filename).name,
                    "source_sha256": source_digest,
                    "report_sha256": scan_report["report_sha256"],
                    "finding_count": finding_count,
                    **({"preset_id": matched_preset_id} if matched_preset_id else {}),
                },
            )
            alert_rec = AlertRecord(
                alert_id=f"alt-{uuid.uuid4().hex[:12]}",
                observation_id=obs_id,
                event_fingerprint=event_fp,
                verdict="FINDINGS" if has_findings else "CLEAN",
                score=min(100, finding_count * 25),
                vectors=tuple(v.to_dict() for v in vectors),
                created_at=obs_iso,
            )
            cand_id = f"scn-{event_fp[:10]}"
            ev_item = EvidenceItem(
                evidence_id=f"{cand_id}-ev-{obs_rec.content_sha256[:8]}",
                kind="static_scan_report",
                fact_type="static_observation",
                source=f"scanner://source/{Path(filename).name}",
                observed_at=obs_iso,
                summary=(
                    f"Static scan of {Path(filename).name} found {finding_count} finding(s) "
                    f"(report_sha256={scan_report['report_sha256'][:12]}...)."
                ),
                data={
                    "filename": Path(filename).name,
                    "finding_count": finding_count,
                    "report_sha256": scan_report["report_sha256"],
                    "source_sha256": source_digest,
                    "summary": scan_report.get("summary", {}),
                    **({"preset_id": matched_preset_id} if matched_preset_id else {}),
                },
            )
            candidate_record = build_incident_record(
                incident_id=cand_id,
                title=f"Static Scan: {protocol_name} ({finding_count} finding{'s' if finding_count != 1 else ''})",
                protocol=protocol_name,
                chain=chain_name,
                status="investigating" if has_findings else "false_positive",
                first_observed_at=obs_iso,
                first_observed_ts=now_ts,
                provenance=effective_provenance,
                event_fingerprint=event_fp,
                coverage=CoverageSummary(
                    status="partial",
                    blocks_attempted=0,
                    blocks_observed=0,
                    blocks_failed=0,
                    gaps=(
                        {
                            "reason": "static_analysis_only",
                            "detail": (
                                "Single-file static analysis cannot verify runtime exploitability, "
                                "external contracts, or economic profitability."
                            ),
                        },
                    ),
                ),
                attack_vectors=vectors,
                financial_impact=FinancialImpact(
                    uncertainty_notes=("Static source scan; zero on-chain loss observed.",)
                ),
                evidence=(ev_item,),
                defensive_plan=defense_plan,
                metadata={
                    "filename": Path(filename).name,
                    "report_sha256": scan_report["report_sha256"],
                    "source_sha256": source_digest,
                    **({"preset_id": matched_preset_id} if matched_preset_id else {}),
                },
            )
            requested_vis = self._validate_visibility_opt(payload.get("visibility"))
            persisted, created_new = self.store.ingest_observation_for_incident(
                obs_rec, candidate_record, alert=alert_rec, visibility=requested_vis
            )
            self.store.save_evidence_envelope(
                build_evidence_envelope(
                    evidence_id=obs_id,
                    source_type="static_analysis",
                    source_reference=f"scanner://source/{Path(filename).name}",
                    chain_id=chain_id,
                    event_time=None,
                    observation_time=now_ts,
                    publication_time=None,
                    acquisition_time=now_ts,
                    payload=obs_rec.payload,
                    verification_status="unreviewed",
                    uncertainty={
                        "static_analysis_only": True,
                        "provenance": effective_provenance,
                    },
                    actor="backend.observatory_api",
                )
            )
            promoted_id = persisted.incident_id
            deduplicated = not created_new
            observation_count = len(self.store.list_observations(incident_id=promoted_id))

        return {
            "scan_report": scan_report,
            "attack_vectors": [v.to_dict() for v in vectors],
            "defense_plan": defense_plan.to_dict(),
            "similar_incidents": [m.to_dict() for m in similar],
            "provenance": effective_provenance,
            "preset_id": matched_preset_id,
            "event_fingerprint": event_fp,
            "incident_id": promoted_id,
            "created_new": created_new,
            "deduplicated": deduplicated,
            "observation_id": observation_id,
            "observation_count": observation_count,
        }

    def analyze_tx_bundle(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, Mapping):
            raise ObservatoryValidationError("Tx bundle payload must be a JSON object")

        chain, chain_id = _resolve_chain(payload.get("chain"), payload.get("chain_id"))
        seed_addr = _normalize_address(payload.get("seed_address"), "seed_address")
        seed_tx = _normalize_tx_hash(payload.get("seed_tx_hash"), "seed_tx_hash", fallback="0x" + "aa" * 32)
        seed_raw = _validate_exact_int_input(payload.get("seed_amount_raw"), "seed_amount_raw", allow_zero=False)
        asset_symbol = str(payload.get("asset_symbol") or "ETH").strip().upper()
        decimals = int(payload.get("decimals", 18))
        if decimals < 0 or decimals > 36:
            raise ObservatoryValidationError("decimals must be between 0 and 36")

        raw_transfers = payload.get("transfers")
        if not isinstance(raw_transfers, Sequence) or isinstance(raw_transfers, (str, bytes)):
            raise ObservatoryValidationError("transfers must be a list of transfer objects")

        transfers_for_slice: list[dict[str, Any]] = []
        observed_blocks: set[int] = set()
        timestamps: list[int] = []

        for idx, t in enumerate(raw_transfers):
            if not isinstance(t, Mapping):
                raise ObservatoryValidationError(f"transfers[{idx}] must be an object")
            tx_h = _normalize_tx_hash(t.get("tx_hash"), f"transfers[{idx}].tx_hash")
            blk = t.get("block_number")
            if type(blk) is not int or blk <= 0:
                raise ObservatoryValidationError(f"transfers[{idx}].block_number must be a positive int")
            from_a = _normalize_address(t.get("from_address"), f"transfers[{idx}].from_address")
            to_a = _normalize_address(t.get("to_address"), f"transfers[{idx}].to_address")
            amt_raw = _validate_exact_int_input(t.get("amount_raw"), f"transfers[{idx}].amount_raw", allow_zero=True)
            t_asset = str(t.get("asset") or asset_symbol).strip()
            t_idx = int(t.get("tx_index", idx))
            gas_raw = _validate_exact_int_input(t.get("gas_fee_wei", "0"), f"transfers[{idx}].gas_fee_wei", allow_zero=True)

            observed_blocks.add(blk)
            if t.get("timestamp") is not None:
                timestamps.append(int(t["timestamp"]))

            transfers_for_slice.append(
                {
                    "tx": tx_h,
                    "block": blk,
                    "txIndex": t_idx,
                    "location": str(t.get("location") or "outer"),
                    "from": from_a,
                    "to": to_a,
                    "asset": t_asset,
                    "raw": amt_raw,
                    "gasFeeWei": gas_raw,
                }
            )

        seed_block = (min(observed_blocks) - 1) if observed_blocks and min(observed_blocks) > 1 else 1
        if observed_blocks:
            observed_blocks.add(seed_block)

        missing_blocks_raw = payload.get("missing_blocks") or []
        if not isinstance(missing_blocks_raw, Sequence) or isinstance(missing_blocks_raw, (str, bytes)):
            raise ObservatoryValidationError("missing_blocks must be a list of integers")
        missing_blocks = sorted({int(b) for b in missing_blocks_raw})
        for b in missing_blocks:
            if b <= 0:
                raise ObservatoryValidationError(f"Invalid missing block number: {b}")

        unserved_raw = payload.get("unserved_accounts") or {}
        if not isinstance(unserved_raw, Mapping):
            raise ObservatoryValidationError("unserved_accounts must be an object mapping address -> reason")
        unserved_accounts = {
            _normalize_address(k, "unserved_accounts key"): str(v or "unserved_by_rpc")
            for k, v in unserved_raw.items()
        }

        terminal_labels_raw = payload.get("terminal_labels") or {}
        if not isinstance(terminal_labels_raw, Mapping):
            raise ObservatoryValidationError("terminal_labels must be an object")

        slice_data: dict[str, Any] = {
            "version": "historical-graph-slice/1",
            "chainId": chain_id,
            "seed": {
                "tx": seed_tx,
                "block": seed_block,
                "txIndex": 0,
                "location": "outer",
                "from": "0x" + "00" * 20,
                "to": seed_addr,
                "asset": asset_symbol,
                "raw": seed_raw,
            },
            "transfers": transfers_for_slice,
            "unservedAccounts": unserved_accounts,
        }
        slice_data["sliceSha256"] = sha256_hex(slice_data)

        max_hops = int(payload.get("max_hops", 12))
        min_transfer_raw = _validate_exact_int_input(
            payload.get("min_transfer_raw", "0"), "min_transfer_raw", allow_zero=True
        )

        try:
            dual_report = trace_dual(
                slice_data,
                terminal_labels_raw,
                asset=asset_symbol,
                max_hops=max_hops,
                min_transfer_raw=min_transfer_raw,
            )
        except ValueError as exc:
            raise ObservatoryValidationError(f"Dual accounting failed: {exc}") from exc

        # Attach exact integer formatted amounts for human readability (zero floats!)
        dual_report["decimals"] = decimals
        dual_report["seedPrincipalFormatted"] = format_base_units(int(seed_raw), decimals)
        dual_report["assetSymbol"] = asset_symbol

        # Coverage summary explicitly reports missing blocks & unserved accounts
        gaps: list[dict[str, Any]] = []
        for blk in missing_blocks:
            gaps.append(
                {
                    "block_number": blk,
                    "reason": "missing_block",
                    "detail": f"Block {blk} was not supplied or failed RPC fetch; outflows in this block are unobserved.",
                }
            )
        for addr, reason in sorted(unserved_accounts.items()):
            gaps.append(
                {
                    "address": addr,
                    "reason": "unserved_account",
                    "detail": f"Account {addr} history marked unserved ({reason}).",
                }
            )

        blocks_observed = len(observed_blocks)
        blocks_failed = len(missing_blocks)
        blocks_attempted = blocks_observed + blocks_failed
        cov_status = "partial" if gaps else "complete"
        coverage = CoverageSummary(
            status=cov_status,
            blocks_attempted=blocks_attempted,
            blocks_observed=blocks_observed,
            blocks_failed=blocks_failed,
            gaps=tuple(gaps),
        )

        protocol = str(payload.get("protocol") or "Forensic Intake").strip()
        title = str(payload.get("incident_title") or f"Dual-Accounting Trace ({protocol})").strip()
        defense_plan = recommend_defenses(
            ["unknown_anomalous_behavior"],
            context={
                "chain": chain,
                "protocol": protocol,
                "status": "investigating",
                "coverage_status": coverage.status,
            },
        )
        report_sha256 = dual_report["reportSha256"]

        raw_prov = payload.get("provenance")
        if raw_prov is not None and str(raw_prov).strip():
            req_prov = str(raw_prov).strip().lower()
            if req_prov not in PROVENANCE_TYPES:
                raise ObservatoryValidationError(
                    f"Invalid provenance={req_prov!r}; expected one of {PROVENANCE_TYPES}"
                )
            if is_operational_provenance(req_prov):
                raise ObservatoryValidationError(
                    f"Caller-submitted tx bundles cannot claim operational provenance={req_prov!r}; "
                    "use 'user_submitted_unverified' or 'synthetic_fixture'."
                )
        else:
            req_prov = None

        explicit_preset_id = str(payload.get("preset_id")).strip() if payload.get("preset_id") else None
        matched_preset_id = explicit_preset_id or _match_tx_bundle_preset_id(seed_addr, seed_tx, seed_raw)
        effective_provenance = "synthetic_fixture" if matched_preset_id else (req_prov or "user_submitted_unverified")

        has_real_seed_tx = seed_tx != "0x" + "aa" * 32
        event_fp = compute_event_fingerprint(
            "tx_bundle",
            chain,
            tx_hash=seed_tx if has_real_seed_tx else None,
            contract_address=seed_addr,
            preset_id=matched_preset_id,
        )

        promoted_id: str | None = None
        observation_id: str | None = None
        observation_count = 0
        deduplicated = False
        created_new = False
        if bool(payload.get("promote_to_incident", False)):
            obs_ts = min(timestamps) if timestamps else int(time.time())
            obs_iso = iso_utc_from_ts(obs_ts)
            fifo_sum = dual_report["methods"]["fifo"]
            hc_sum = dual_report["methods"]["haircut"]

            obs_id = f"obs-{uuid.uuid4().hex[:12]}"
            observation_id = obs_id
            obs_rec = ObservationRecord(
                observation_id=obs_id,
                event_fingerprint=event_fp,
                chain=chain,
                source_type="tracer_tx_bundle",
                provenance=effective_provenance,
                observed_at=obs_iso,
                observed_ts=obs_ts,
                payload={
                    "report_sha256": report_sha256,
                    "seed_tx_hash": seed_tx,
                    "seed_address": seed_addr,
                    "seed_amount_raw": seed_raw,
                    "transfer_count": len(transfers_for_slice),
                    "coverage_status": coverage.status,
                    **({"preset_id": matched_preset_id} if matched_preset_id else {}),
                },
            )
            cand_id = f"trc-{event_fp[:10]}"
            ev_item = EvidenceItem(
                evidence_id=f"{cand_id}-ev-{obs_rec.content_sha256[:8]}",
                kind="accounting_report",
                fact_type="on_chain_fact",
                source=f"tracer://dual-accounting/{report_sha256[:16]}",
                observed_at=obs_iso,
                summary=(
                    f"Exact FIFO/Haircut dual accounting over {len(transfers_for_slice)} transfer(s) "
                    f"for {dual_report['seedPrincipalFormatted']} {asset_symbol} "
                    f"(conserved={dual_report['conserved']}, coverage={coverage.status})."
                ),
                data={
                    "report_sha256": report_sha256,
                    "conserved": dual_report["conserved"],
                    "fifo_labeled_terminal_share": fifo_sum["labeledTerminalShareDecimal"],
                    "haircut_labeled_terminal_share": hc_sum["labeledTerminalShareDecimal"],
                    "seed_tx_hash": seed_tx,
                    "seed_address": seed_addr,
                    **({"preset_id": matched_preset_id} if matched_preset_id else {}),
                },
            )
            fin = FinancialImpact(
                confirmed_loss_usd_exact="0.00",
                uncertain_exposure_usd_exact="0.00",
                recovered_usd_exact="0.00",
                native_amounts=(
                    {
                        "asset": asset_symbol,
                        "chain": chain,
                        "decimals": decimals,
                        "raw_amount": seed_raw,
                        "formatted_amount": dual_report["seedPrincipalFormatted"],
                    },
                ),
                accounting_conventions={
                    "conservation_ok": bool(dual_report["conserved"]),
                    "seed_principal_raw": seed_raw,
                    "fifo": {
                        "conserved": bool(fifo_sum["conserved"]),
                        "labeled_terminal_share": fifo_sum["labeledTerminalShareDecimal"],
                    },
                    "haircut": {
                        "conserved": bool(hc_sum["conserved"]),
                        "labeled_terminal_share": hc_sum["labeledTerminalShareDecimal"],
                    },
                },
                uncertainty_notes=(
                    "Native-asset exact conservation computed; USD valuation omitted pending verified price feed.",
                    *(
                        ("Partial coverage: missing blocks or unserved accounts present.",)
                        if coverage.has_gaps
                        else ()
                    ),
                ),
            )
            candidate_record = build_incident_record(
                incident_id=cand_id,
                title=title,
                protocol=protocol,
                chain=chain,
                status="investigating",
                first_observed_at=obs_iso,
                first_observed_ts=obs_ts,
                first_observed_block=seed_block,
                provenance=effective_provenance,
                event_fingerprint=event_fp,
                coverage=coverage,
                attack_vectors=(),
                financial_impact=fin,
                evidence=(ev_item,),
                defensive_plan=defense_plan,
                metadata={
                    "seed_tx_hash": seed_tx,
                    "seed_address": seed_addr,
                    "report_sha256": report_sha256,
                    **({"preset_id": matched_preset_id} if matched_preset_id else {}),
                },
            )
            requested_vis = self._validate_visibility_opt(payload.get("visibility"))
            persisted, created_new = self.store.ingest_observation_for_incident(
                obs_rec, candidate_record, visibility=requested_vis
            )
            self.store.save_evidence_envelope(
                build_evidence_envelope(
                    evidence_id=obs_id,
                    source_type="dual_accounting_report",
                    source_reference=f"tracer://dual-accounting/{report_sha256[:16]}",
                    chain_id=chain_id,
                    event_time=min(timestamps) if timestamps else None,
                    observation_time=int(time.time()),
                    publication_time=None,
                    acquisition_time=int(time.time()),
                    payload=obs_rec.payload,
                    verification_status="unreviewed",
                    uncertainty={
                        "coverage_status": coverage.status,
                        "provenance": effective_provenance,
                        "has_gaps": coverage.has_gaps,
                    },
                    actor="backend.observatory_api",
                )
            )
            promoted_id = persisted.incident_id
            deduplicated = not created_new
            observation_count = len(self.store.list_observations(incident_id=promoted_id))

        return {
            "accounting": dual_report,
            "coverage": coverage.to_dict(),
            "defense_plan": defense_plan.to_dict(),
            "report_sha256": report_sha256,
            "provenance": effective_provenance,
            "preset_id": matched_preset_id,
            "event_fingerprint": event_fp,
            "incident_id": promoted_id,
            "created_new": created_new,
            "deduplicated": deduplicated,
            "observation_id": observation_id,
            "observation_count": observation_count,
        }

    # ------------------------------------------------------------------
    # Live Honest Benchmarks
    # ------------------------------------------------------------------

    def get_benchmarks(self, *, refresh: bool = False) -> dict[str, Any]:
        with self._bench_lock:
            if self._bench_cache is not None and not refresh:
                return self._bench_cache

        watchdog_summary = run_benchmark_summary()
        scanner_summary = run_holdout_benchmark(include_regression=True)
        fault_summary = _run_coverage_fault_injection()

        # Live EvidenceInvestigator evaluation across stored corpus
        incidents = self.store.list_incidents()
        verified_facts_total = 0
        conflicts_total = 0
        unsupported_total = 0
        unknowns_total = 0
        partial_coverage_total = 0
        abstentions_on_partial = 0
        accounting_reconciled = 0
        accounting_discrepancies = 0
        accounting_incomplete = 0
        per_incident: list[dict[str, Any]] = []

        for inc in incidents:
            brief = self._investigator.investigate(inc)
            cs = brief.calibration_summary
            verified_facts_total += cs.primary_fact_count
            conflicts_total += cs.conflict_count
            unsupported_total += cs.unsupported_claim_count
            unknowns_total += cs.explicit_unknown_count
            if inc.coverage.has_gaps:
                partial_coverage_total += 1
                if cs.abstention_triggered:
                    abstentions_on_partial += 1
            acct_status = brief.accounting_reconciliation.status
            if acct_status == "reconciled":
                accounting_reconciled += 1
            elif acct_status == "discrepancy_detected":
                accounting_discrepancies += 1
            else:
                accounting_incomplete += 1
            per_incident.append(
                {
                    "incident_id": inc.incident_id,
                    "provenance": inc.provenance,
                    "coverage_status": inc.coverage.status,
                    "primary_fact_count": cs.primary_fact_count,
                    "conflict_count": cs.conflict_count,
                    "unsupported_claim_count": cs.unsupported_claim_count,
                    "explicit_unknown_count": cs.explicit_unknown_count,
                    "abstention_triggered": cs.abstention_triggered,
                    "accounting_status": acct_status,
                }
            )

        prov_counts = self.store.provenance_counts()
        investigator_summary = {
            "incidents_evaluated": len(incidents),
            "operational_incidents": prov_counts["operational_incidents"],
            "demonstration_incidents": prov_counts["demonstration_incidents"],
            "synthetic_incidents": prov_counts["synthetic_incidents"],
            "verified_facts_total": verified_facts_total,
            "conflicts_caught_total": conflicts_total,
            "unsupported_claims_flagged_total": unsupported_total,
            "explicit_unknowns_total": unknowns_total,
            "partial_coverage_incidents": partial_coverage_total,
            "abstentions_on_partial_coverage": abstentions_on_partial,
            "accounting_checks": {
                "reconciled": accounting_reconciled,
                "discrepancy_detected": accounting_discrepancies,
                "incomplete": accounting_incomplete,
            },
            "per_incident": per_incident,
        }

        wd_status = str(watchdog_summary.get("status", "ok"))
        if wd_status == "failed" or not fault_summary.get("verified", False):
            overall_status = "failed"
        elif (
            wd_status == "degraded"
            or watchdog_summary.get("failed_cases")
            or watchdog_summary.get("errors")
        ):
            overall_status = "degraded"
        else:
            overall_status = "ok"

        honest_limitations = [
            *(
                [watchdog_summary["representation_warning"]]
                if watchdog_summary.get("representation_warning")
                else []
            ),
            *list(watchdog_summary.get("limitations") or ()),
            *list(STATIC_ANALYSIS_LIMITATIONS),
            "Offline contextual verification does not execute live fork simulations or claim runtime exploitability.",
            "Corpus investigator metrics reflect only the incidents currently persisted in the local SQLite store (demonstration and operational counts separated explicitly).",
        ]

        result = {
            "status": overall_status,
            "evidence_classification": watchdog_summary.get(
                "evidence_classification", "reconstructed_and_synthetic_fixtures_only"
            ),
            "demonstrates_real_world_accuracy": bool(
                watchdog_summary.get("demonstrates_real_world_accuracy", False)
            ),
            "representation_warning": watchdog_summary.get("representation_warning"),
            "watchdog": watchdog_summary,
            "scanner": scanner_summary,
            "coverage_fault_injection": fault_summary,
            "investigator": investigator_summary,
            "generated_at": utc_now_iso(),
            "honest_limitations": honest_limitations,
        }
        with self._bench_lock:
            self._fault_cache = fault_summary
            self._bench_cache = result
        return result


_DEFAULT_SERVICE: ObservatoryService | None = None
_DEFAULT_SERVICE_LOCK = threading.Lock()


def get_default_observatory_service() -> ObservatoryService:
    global _DEFAULT_SERVICE
    if _DEFAULT_SERVICE is None:
        with _DEFAULT_SERVICE_LOCK:
            if _DEFAULT_SERVICE is None:
                _DEFAULT_SERVICE = ObservatoryService()
    return _DEFAULT_SERVICE


try:
    from pydantic import BaseModel as _PydanticBaseModel, Field as _PydanticField  # type: ignore

    class ClaimRequest(_PydanticBaseModel):
        summary: str = _PydanticField(..., min_length=1)
        source: str = _PydanticField(..., min_length=1)
        fact_type: str = "external_claim"
        claimed_loss_usd_exact: str | None = None
        claimed_status: str | None = None
        claimed_attribution: str | None = None
        evidence_refs: list[str] | None = None
        actor: str = "analyst"
        observed_at: str | None = None
        promote_status_on_conflict: bool = False
        expected_parent_revision_id: str | None = None
        expected_record_sha256: str | None = None

    class EvidenceRequest(_PydanticBaseModel):
        kind: str = _PydanticField(..., min_length=1)
        fact_type: str = _PydanticField(..., min_length=1)
        source: str = _PydanticField(..., min_length=1)
        summary: str = _PydanticField(..., min_length=1)
        data: dict[str, Any] = _PydanticField(default_factory=dict)
        actor: str = "analyst"
        new_status: str | None = None
        observed_at: str | None = None
        expected_parent_revision_id: str | None = None
        expected_record_sha256: str | None = None

    class DeploymentAnalysisRequest(_PydanticBaseModel):
        chain: str = "ethereum"
        chain_id: int = 1
        block_number: int | None = None
        block_timestamp: int | None = None
        tx_hash: str | None = None
        deployer: str | None = None
        contract_address: str | None = None
        creation_bytecode: str
        deployed_bytecode: str = ""
        deployer_nonce: int | None = None
        deployer_balance_wei: str | None = None
        is_factory_clone: bool = False
        factory_address: str | None = None
        protocol_name: str | None = None
        preset_id: str | None = None
        provenance: str | None = None
        visibility: str | None = None
        promote_to_incident: bool = False

    class SourceAnalysisRequest(_PydanticBaseModel):
        source: str = _PydanticField(..., min_length=1)
        filename: str = "Submitted.sol"
        chain_id: int = 1
        min_severity: str = "low"
        protocol_name: str | None = None
        preset_id: str | None = None
        provenance: str | None = None
        visibility: str | None = None
        promote_to_incident: bool = False

    class TransferInput(_PydanticBaseModel):
        tx_hash: str
        block_number: int
        timestamp: int | None = None
        from_address: str
        to_address: str
        amount_raw: Any
        asset: str | None = None
        tx_index: int | None = None
        location: str | None = None
        gas_fee_wei: Any = None

    class TxBundleAnalysisRequest(_PydanticBaseModel):
        incident_title: str | None = None
        protocol: str | None = None
        chain: str = "ethereum"
        chain_id: int | None = None
        seed_tx_hash: str | None = None
        seed_address: str
        seed_amount_raw: Any
        asset_symbol: str = "ETH"
        decimals: int = 18
        transfers: list[TransferInput]
        terminal_labels: dict[str, dict[str, Any]] | None = None
        unserved_accounts: dict[str, str] | None = None
        missing_blocks: list[int] | None = None
        max_hops: int = 12
        min_transfer_raw: Any = "0"
        preset_id: str | None = None
        provenance: str | None = None
        visibility: str | None = None
        promote_to_incident: bool = False

    class IncidentCreateRequest(_PydanticBaseModel):
        incident_id: str | None = None
        title: str = _PydanticField(..., min_length=1)
        protocol: str = _PydanticField(..., min_length=1)
        chain: str = "ethereum"
        status: str = "investigating"
        provenance: str = "user_submitted_unverified"
        visibility: str | None = None
        first_observed_at: str | None = None
        first_observed_ts: int | None = None
        first_observed_block: int | None = None
        coverage: dict[str, Any] | None = None
        attack_vectors: list[dict[str, Any]] = _PydanticField(default_factory=list)
        financial_impact: dict[str, Any] | None = None
        evidence: list[dict[str, Any]] = _PydanticField(default_factory=list)
        attributions: list[dict[str, Any]] = _PydanticField(default_factory=list)
        metadata: dict[str, Any] = _PydanticField(default_factory=dict)

    class InvestigatorRunRequest(_PydanticBaseModel):
        incident_id: str = _PydanticField(..., min_length=1)
        investigator: str = "combined"
        cutoff_ts: int | None = None

    class AdminReviewRequest(_PydanticBaseModel):
        decision: str = _PydanticField(..., min_length=1)
        reviewer: str = _PydanticField(..., min_length=1)
        rationale: str = _PydanticField(..., min_length=1)

    _PYDANTIC_AVAILABLE = True
except ImportError:
    _PYDANTIC_AVAILABLE = False


def create_observatory_router(service: ObservatoryService | None = None):
    """Build a FastAPI APIRouter for /api/v2/observatory/* with Pydantic validation."""
    if not _PYDANTIC_AVAILABLE:
        return None
    try:
        from fastapi import APIRouter, Header, HTTPException, Query  # type: ignore
    except ImportError:
        return None

    svc = service or get_default_observatory_service()
    router = APIRouter(prefix="/api/v2/observatory", tags=["observatory"])

    def _caller_is_admin(authorization: str | None, x_admin_token: str | None) -> bool:
        return is_admin_authenticated(
            authorization=authorization,
            x_admin_token=x_admin_token,
            configured_token=svc._admin_token_override,
        )

    @router.get("/health")
    def health() -> dict[str, Any]:
        return svc.get_health()

    @router.post("/demo/seed")
    def seed_demo() -> dict[str, Any]:
        return svc.seed_demo_corpus()

    @router.get("/taxonomy")
    def taxonomy() -> dict[str, Any]:
        return svc.get_taxonomy()

    @router.get("/incidents")
    def list_incidents(
        status: str | None = Query(None),
        chain: str | None = Query(None),
        vector: str | None = Query(None),
        provenance: str | None = Query(None),
        q: str | None = Query(None),
        limit: int = Query(50, ge=1, le=500),
        authorization: str | None = Header(default=None),
        x_blockdawg_admin_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        try:
            return svc.list_incidents(
                status=status,
                chain=chain,
                vector=vector,
                provenance=provenance,
                q=q,
                limit=limit,
                include_private=_caller_is_admin(authorization, x_blockdawg_admin_token),
            )
        except ObservatoryValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/incidents/{incident_id}")
    def get_incident(
        incident_id: str,
        as_of: int | None = Query(None),
        authorization: str | None = Header(default=None),
        x_blockdawg_admin_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        try:
            return svc.get_incident(
                incident_id,
                as_of=as_of,
                is_admin=_caller_is_admin(authorization, x_blockdawg_admin_token),
            )
        except IncidentNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ObservatoryValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/incidents/{incident_id}/evidence-bundle")
    def get_evidence_bundle(
        incident_id: str,
        authorization: str | None = Header(default=None),
        x_blockdawg_admin_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        try:
            return svc.get_evidence_bundle(
                incident_id,
                is_admin=_caller_is_admin(authorization, x_blockdawg_admin_token),
            )
        except IncidentNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ObservatoryValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.post("/evidence/verify")
    def verify_evidence(payload: dict[str, Any]) -> dict[str, Any]:
        try:
            return svc.verify_evidence_or_envelope(payload)
        except ObservatoryValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/incidents/{incident_id}/observations")
    def list_incident_observations(
        incident_id: str,
        authorization: str | None = Header(default=None),
        x_blockdawg_admin_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        try:
            return svc.list_incident_observations(
                incident_id,
                is_admin=_caller_is_admin(authorization, x_blockdawg_admin_token),
            )
        except IncidentNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ObservatoryValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.post("/incidents", status_code=201)
    def create_incident(payload: IncidentCreateRequest) -> dict[str, Any]:
        try:
            return svc.create_incident(payload.model_dump())
        except (StaleRevisionError, ImmutableHistoryError) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ObservatoryValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/incidents/{incident_id}/graph")
    def get_incident_graph(
        incident_id: str,
        as_of: int | None = Query(None),
        authorization: str | None = Header(default=None),
        x_blockdawg_admin_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        try:
            return svc.get_incident_graph(
                incident_id,
                as_of=as_of,
                is_admin=_caller_is_admin(authorization, x_blockdawg_admin_token),
            )
        except IncidentNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ObservatoryValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/incidents/{incident_id}/investigation")
    def get_investigation(
        incident_id: str,
        as_of: int | None = Query(None),
        authorization: str | None = Header(default=None),
        x_blockdawg_admin_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        try:
            return svc.get_investigation(
                incident_id,
                as_of=as_of,
                is_admin=_caller_is_admin(authorization, x_blockdawg_admin_token),
            )
        except IncidentNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ObservatoryValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.post("/incidents/{incident_id}/claims")
    def submit_claim(
        incident_id: str,
        payload: ClaimRequest,
        authorization: str | None = Header(default=None),
        x_blockdawg_admin_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        try:
            return svc.submit_claim(
                incident_id,
                payload.model_dump(),
                is_admin=_caller_is_admin(authorization, x_blockdawg_admin_token),
            )
        except IncidentNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except (StaleRevisionError, ImmutableHistoryError) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ObservatoryValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.post("/incidents/{incident_id}/evidence")
    def submit_evidence(
        incident_id: str,
        payload: EvidenceRequest,
        authorization: str | None = Header(default=None),
        x_blockdawg_admin_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        try:
            return svc.submit_evidence(
                incident_id,
                payload.model_dump(),
                is_admin=_caller_is_admin(authorization, x_blockdawg_admin_token),
            )
        except IncidentNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except (StaleRevisionError, ImmutableHistoryError) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ObservatoryValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.post("/analyze/deployment")
    def analyze_deployment(payload: DeploymentAnalysisRequest) -> dict[str, Any]:
        try:
            return svc.analyze_deployment(payload.model_dump())
        except (StaleRevisionError, ImmutableHistoryError) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ObservatoryValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.post("/analyze/source")
    def analyze_source(payload: SourceAnalysisRequest) -> dict[str, Any]:
        try:
            return svc.analyze_source(payload.model_dump())
        except (StaleRevisionError, ImmutableHistoryError) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ObservatoryValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.post("/analyze/tx-bundle")
    def analyze_tx_bundle(payload: TxBundleAnalysisRequest) -> dict[str, Any]:
        try:
            raw = payload.model_dump()
            # Keep raw integer/string values intact without None placeholders
            cleaned_transfers = []
            for t in raw["transfers"]:
                ct = {k: v for k, v in t.items() if v is not None}
                cleaned_transfers.append(ct)
            raw["transfers"] = cleaned_transfers
            return svc.analyze_tx_bundle(raw)
        except (StaleRevisionError, ImmutableHistoryError) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ObservatoryValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/benchmarks")
    def benchmarks(refresh: bool = Query(False)) -> dict[str, Any]:
        return svc.get_benchmarks(refresh=refresh)

    @router.get("/coverage")
    def coverage() -> dict[str, Any]:
        return svc.get_coverage()

    @router.get("/presets")
    def presets() -> dict[str, list[dict[str, Any]]]:
        return svc.get_presets()

    # Phase 1: Durable Observation & Canonical Evidence Envelopes
    @router.get("/observation/status")
    def observation_status(chain: str | None = Query(None)) -> dict[str, Any]:
        return svc.get_observation_status(chain=chain)

    @router.get("/observation/coverage")
    def observation_coverage(
        chain: str | None = Query(None),
        status: str | None = Query(None),
        limit: int = Query(200, ge=1, le=2000),
    ) -> dict[str, Any]:
        try:
            return svc.get_observation_coverage(chain=chain, status=status, limit=limit)
        except ObservatoryValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/observation/runs")
    def observation_runs(
        chain: str | None = Query(None),
        limit: int = Query(100, ge=1, le=1000),
    ) -> dict[str, Any]:
        try:
            return svc.get_observation_runs(chain=chain, limit=limit)
        except ObservatoryValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/envelopes")
    def list_envelopes(
        source_type: str | None = Query(None),
        verification_status: str | None = Query(None),
        chain_id: int | None = Query(None),
        limit: int = Query(100, ge=1, le=1000),
    ) -> dict[str, Any]:
        try:
            return svc.list_envelopes(
                source_type=source_type,
                verification_status=verification_status,
                chain_id=chain_id,
                limit=limit,
            )
        except ObservatoryValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/envelopes/{evidence_id}")
    def get_envelope(evidence_id: str) -> dict[str, Any]:
        try:
            return svc.get_envelope(evidence_id)
        except IncidentNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ObservatoryValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # Phase 2: Documented Historical Incident Corpus (0 synthetic)
    @router.get("/corpus/manifest")
    def corpus_manifest(refresh: bool = Query(False)) -> dict[str, Any]:
        return svc.get_corpus_manifest(refresh=refresh)

    @router.get("/corpus/incidents")
    def list_corpus_incidents(
        tier: str | None = Query(None),
        chain: str | None = Query(None),
        vector: str | None = Query(None),
        protocol_family: str | None = Query(None),
        provenance: str | None = Query(None),
        q: str | None = Query(None),
        limit: int = Query(100, ge=1, le=500),
    ) -> dict[str, Any]:
        try:
            return svc.list_corpus_incidents(
                tier=tier,
                chain=chain,
                vector=vector,
                protocol_family=protocol_family,
                provenance=provenance,
                q=q,
                limit=limit,
            )
        except (ObservatoryValidationError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/corpus/incidents/{incident_id}")
    def get_corpus_incident_detail(incident_id: str) -> dict[str, Any]:
        try:
            return svc.get_corpus_incident_detail(incident_id)
        except IncidentNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ObservatoryValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # Phase 3: Blockchain Time Machine
    @router.get("/time-machine/{incident_id}/snapshots")
    def time_machine_snapshots(
        incident_id: str,
        authorization: str | None = Header(default=None),
        x_blockdawg_admin_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        try:
            return svc.get_time_machine_snapshots(
                incident_id,
                is_admin=_caller_is_admin(authorization, x_blockdawg_admin_token),
            )
        except IncidentNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ObservatoryValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/time-machine/{incident_id}/replay")
    def time_machine_replay(
        incident_id: str,
        cutoff_ts: int = Query(...),
        authorization: str | None = Header(default=None),
        x_blockdawg_admin_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        try:
            return svc.get_time_machine_replay(
                incident_id,
                cutoff_ts=cutoff_ts,
                is_admin=_caller_is_admin(authorization, x_blockdawg_admin_token),
            )
        except IncidentNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ObservatoryValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/time-machine/{incident_id}/compare")
    def time_machine_compare(
        incident_id: str,
        from_ts: int = Query(...),
        to_ts: int = Query(...),
        authorization: str | None = Header(default=None),
        x_blockdawg_admin_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        try:
            return svc.get_time_machine_compare(
                incident_id,
                from_ts=from_ts,
                to_ts=to_ts,
                is_admin=_caller_is_admin(authorization, x_blockdawg_admin_token),
            )
        except IncidentNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ObservatoryValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # Phase 4: Blind Investigation Benchmark Arena
    @router.get("/arena/manifest")
    def arena_manifest(refresh: bool = Query(False)) -> dict[str, Any]:
        return svc.get_arena_manifest(refresh=refresh)

    @router.get("/arena/scorecard")
    def arena_scorecard(
        partition: str = Query("dev"),
        investigator: str = Query("deterministic"),
        acknowledge_sealed_eval: bool = Query(False),
        refresh: bool = Query(False),
    ) -> dict[str, Any]:
        try:
            return svc.get_arena_scorecard(
                partition=partition,
                investigator=investigator,
                acknowledge_sealed_eval=acknowledge_sealed_eval,
                refresh=refresh,
            )
        except ObservatoryValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # Phase 5: Evidence-Grounded Investigators & Controlled Ablations
    @router.get("/investigators")
    def list_investigators() -> dict[str, Any]:
        return svc.list_investigators()

    @router.post("/investigators/run")
    def run_investigator(
        payload: InvestigatorRunRequest,
        authorization: str | None = Header(default=None),
        x_blockdawg_admin_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        try:
            return svc.run_investigator(
                payload.model_dump(),
                is_admin=_caller_is_admin(authorization, x_blockdawg_admin_token),
            )
        except IncidentNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ObservatoryValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/investigators/ablation")
    def investigator_ablation(refresh: bool = Query(False)) -> dict[str, Any]:
        return svc.get_investigator_ablation(refresh=refresh)

    # Phase 6: Authenticated Admin Review Governance (Fail-Closed RBAC)
    @router.get("/admin/status")
    def admin_status(
        authorization: str | None = Header(default=None),
        x_blockdawg_admin_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        return svc.get_admin_status(
            authorization=authorization,
            x_admin_token=x_blockdawg_admin_token,
        )

    @router.get("/admin/review-queue")
    def admin_review_queue(
        limit: int = Query(100, ge=1, le=500),
        authorization: str | None = Header(default=None),
        x_blockdawg_admin_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        try:
            return svc.get_admin_review_queue(
                authorization=authorization,
                x_admin_token=x_blockdawg_admin_token,
                limit=limit,
            )
        except AdminAuthError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
        except ObservatoryValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.post("/admin/incidents/{incident_id}/review")
    def admin_submit_review(
        incident_id: str,
        payload: AdminReviewRequest,
        authorization: str | None = Header(default=None),
        x_blockdawg_admin_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        try:
            return svc.submit_admin_review(
                incident_id,
                payload.model_dump(),
                authorization=authorization,
                x_admin_token=x_blockdawg_admin_token,
            )
        except AdminAuthError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
        except IncidentNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ObservatoryValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/admin/audit-log")
    def admin_audit_log(
        incident_id: str | None = Query(None),
        limit: int = Query(100, ge=1, le=500),
        authorization: str | None = Header(default=None),
        x_blockdawg_admin_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        try:
            return svc.get_admin_audit_log(
                incident_id=incident_id,
                authorization=authorization,
                x_admin_token=x_blockdawg_admin_token,
                limit=limit,
            )
        except AdminAuthError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
        except ObservatoryValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    return router
