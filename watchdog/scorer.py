"""Transparent, pluggable Stage-1 heuristic & multi-vector decision model for BlockDawg Watchdog.

Pure Python 3.12 stdlib only. Scores raw EVM bytecode features and deployment
context into BENIGN / WATCH / SUSPICIOUS / CRITICAL with:
- explicit weighted signal breakdown
- protocol-agnostic attack-vector classification (works on unknown contracts!)
- calibrated confidence score and explicit uncertainty reasons
- concrete defensible operational actions per vector
- strict ``as_of`` temporal registry filtering to prevent historical leakage
- deterministic flat ``feature_vector`` ready for ML training
"""

from __future__ import annotations

from typing import Any

from watchdog.bytecode import extract_features
from watchdog.models import (
    BytecodeFeatures,
    DeploymentEvent,
    RiskSignal,
    Scorer,
    TriageVerdict,
    sha256_hex,
)
from watchdog.registry import (
    is_benign_factory,
    is_known_benign_code_hash,
    lookup_funder,
    lookup_protocol,
)

# Callback prefixes that represent true flash-loan or DEX swap callbacks
# (distinct from benign token/NFT receipt hooks like onERC721Received).
_FLASHLOAN_PREFIXES: tuple[str, ...] = (
    "aave_v2_v3:",
    "aave:",
    "erc3156:",
    "uniswap_v2:",
    "uniswap_v3:",
    "balancer_v2:",
    "dydx:",
    "morpho_blue:",
    "euler:",
    "pancakeswap_v2:",
    "pancakeswap_v3:",
)

_NON_TOKEN_CATEGORIES: frozenset[str] = frozenset(
    {
        "lending",
        "dex_lending",
        "dex_factory",
        "dex_pool",
        "defi_pool",
        "bridge",
        "bridge_aggregator",
        "mixer",
        "oracle",
        "stablecoin_psm",
        "yield",
    }
)

_EMERGENCY_GOV_SELECTORS: frozenset[str] = frozenset({"0x73015684"})  # emergencyCommit(uint32)
_FLASHLOAN_INIT_SELECTORS: frozenset[str] = frozenset(
    {"0x5c38449e", "0xab9c4b5d", "0x42b0b77c"}  # flashLoan / flashLoanSimple
)
_DONATION_OR_SKIM_SELECTORS: frozenset[str] = frozenset(
    {"0x36f022aa", "0xbc25cf77", "0xfff6cae9"}  # donateToReserves / skim / sync
)
_VAULT_ACCOUNTING_SELECTORS: frozenset[str] = frozenset(
    {
        "0x6e553f65",
        "0xb6b55f25",
        "0xb460af94",
        "0x2e1a7d4d",
        "0x94bf804d",
        "0x6a627842",
        "0xba087652",
        "0xc6e6f592",
        "0x07a2d13a",
        "0x86b9d81f",
        "0xf5e3c462",
    }
)
_BORROW_OR_LIQUIDATE_SELECTORS: frozenset[str] = frozenset(
    {"0xc5ebeaec", "0xa415bcad", "0x86b9d81f", "0xf5e3c462"}
)
_APPROVAL_DRAIN_SELECTORS: frozenset[str] = frozenset(
    {"0x23b872dd", "0xd505accf", "0xa22cb465", "0xac9650d8", "0x5ae401dc"}
)

DEFENSIBLE_ACTIONS_BY_VECTOR: dict[str, tuple[dict[str, str], ...]] = {
    "flash_loan_manipulation": (
        {
            "priority": "high",
            "action": "enable_protocol_circuit_breaker",
            "rationale": "Monitor sudden borrow/repay spikes and arm guardian pause thresholds on exposed lending pools.",
        },
        {
            "priority": "medium",
            "action": "trace_deployer_funding_source",
            "rationale": "Check 1-2 hop deployer inflows for mixer/bridge staging before executing transactions against the contract.",
        },
    ),
    "governance_bypass": (
        {
            "priority": "critical",
            "action": "check_active_governance_proposals",
            "rationale": "Audit queued/emergency proposals for unreviewed bytecode calls, especially flash-vote or short-delay commits.",
        },
        {
            "priority": "high",
            "action": "enforce_snapshot_and_timelock",
            "rationale": "Verify voting power uses checkpointed snapshots (e.g. getPastVotes) and require timelock delay prior to execution.",
        },
    ),
    "reentrancy_callback": (
        {
            "priority": "high",
            "action": "verify_reentrancy_guards_on_targets",
            "rationale": "Confirm external token/NFT/swap callback hooks cannot re-enter state-mutating accounting paths before state updates.",
        },
        {
            "priority": "medium",
            "action": "stage_tx_simulation_alert",
            "rationale": "Watch mempool/block calls invoking callback selectors on this contract for repeated nested external calls.",
        },
    ),
    "oracle_manipulation": (
        {
            "priority": "high",
            "action": "monitor_spot_price_divergence",
            "rationale": "Compare AMM spot reserves/slot0 against TWAP or Chainlink feeds and pause collateral borrows on deviation.",
        },
        {
            "priority": "medium",
            "action": "cap_single_block_borrow_liquidity",
            "rationale": "Apply per-block borrow/mint rate limits to reduce single-transaction spot-oracle distortion blast radius.",
        },
    ),
    "access_control_hijack": (
        {
            "priority": "critical",
            "action": "verify_proxy_initializer_and_admin_slot",
            "rationale": "Confirm implementation/admin EIP-1967 slots and initializer guards (_disableInitializers / owner checks) are intact.",
        },
        {
            "priority": "high",
            "action": "alert_on_ownership_or_upgrade_events",
            "rationale": "Trigger paging alert on OwnershipTransferred, AdminChanged, or Upgraded events linked to this deployer.",
        },
    ),
    "approval_delegate_drain": (
        {
            "priority": "high",
            "action": "monitor_allowance_and_permit_usage",
            "rationale": "Watch for permit/transferFrom/setApprovalForAll bursts routing user balances through unverified delegatecall contracts.",
        },
        {
            "priority": "medium",
            "action": "flag_wallet_phishing_allowances",
            "rationale": "Warn wallet integrators and users not to sign blind Permit/SetApprovalForAll messages targeting this address.",
        },
    ),
    "accounting_share_inflation": (
        {
            "priority": "high",
            "action": "audit_vault_share_exchange_rate",
            "rationale": "Alert on abnormal jumps in totalAssets/totalSupply, donateToReserves, or skim/sync flows within a single block.",
        },
        {
            "priority": "medium",
            "action": "verify_virtual_offset_or_dead_shares",
            "rationale": "Confirm impacted vaults seed dead shares or ERC-4626 virtual offsets to mitigate first-depositor inflation.",
        },
    ),
    "atomic_constructor_attack": (
        {
            "priority": "critical",
            "action": "inspect_creation_tx_internal_traces",
            "rationale": "Constructor-only deployments leave no runtime bytecode; immediately trace internal calls and token balance deltas in the deploy tx.",
        },
        {
            "priority": "high",
            "action": "blocklist_deployer_and_monitor_related_nonces",
            "rationale": "Track subsequent transactions from the deployer EOA and its funding source for follow-up staging attempts.",
        },
    ),
    "unknown_anomalous_behavior": (
        {
            "priority": "medium",
            "action": "queue_analyst_manual_review",
            "rationale": "Unfamiliar bytecode structure triggered anomaly heuristics without matching known protocol templates; perform manual trace review.",
        },
        {
            "priority": "medium",
            "action": "monitor_first_interaction_events",
            "rationale": "Alert when this fresh contract executes high-value token transfers or nested external calls on mainnet.",
        },
    ),
}


def _score_to_label(score: int) -> str:
    if score >= 75:
        return "CRITICAL"
    if score >= 50:
        return "SUSPICIOUS"
    if score >= 25:
        return "WATCH"
    return "BENIGN"


def _is_true_flashloan_callback(entry: str) -> bool:
    # Format from bytecode.py: "<0xselector>:<protocol>:<signature>"
    parts = entry.split(":", 1)
    if len(parts) != 2:
        return False
    return parts[1].startswith(_FLASHLOAN_PREFIXES)


def _selector_ids(entries: tuple[str, ...]) -> set[str]:
    return {e.split(":", 1)[0] for e in entries if e}


def _build_defensible_actions(attack_vectors: list[dict[str, Any]]) -> tuple[dict[str, Any], ...]:
    actions: list[dict[str, Any]] = []
    seen: set[str] = set()
    for vec in sorted(attack_vectors, key=lambda v: v["score"], reverse=True):
        vec_id = vec["vector"]
        for item in DEFENSIBLE_ACTIONS_BY_VECTOR.get(vec_id, ()):
            action_key = item["action"]
            if action_key in seen:
                continue
            seen.add(action_key)
            actions.append(
                {
                    "priority": item["priority"],
                    "action": item["action"],
                    "rationale": item["rationale"],
                    "target_vector": vec_id,
                }
            )
    return tuple(actions)


def _estimate_confidence(
    *,
    score: int,
    label: str,
    event: DeploymentEvent,
    features: BytecodeFeatures,
    attack_vectors: list[dict[str, Any]],
    has_benign_dampening: bool,
) -> tuple[float, tuple[str, ...]]:
    """Compute a calibrated [0.05, 0.99] confidence estimate and uncertainty reasons.

    Confidence represents estimated probability that the deployment represents
    malicious/high-risk activity (for Brier score calibration).
    """
    uncertainty: list[str] = []

    if event.deployer_nonce is None:
        uncertainty.append("deployer_nonce_unavailable")
    if event.deployer_balance_wei is None:
        uncertainty.append("deployer_balance_unavailable")
    if features.code_size == 0 and features.creation_size > 0:
        uncertainty.append("constructor_only_no_runtime_bytecode")
    if not features.embedded_addresses:
        uncertainty.append("no_embedded_known_protocol_addresses")
    uncertainty.append("static_bytecode_and_context_heuristic_only")

    # Smooth monotonic mapping from triage score -> probability estimate.
    if score <= 0:
        prob = 0.03
    elif score < 25:
        prob = 0.04 + (score / 25.0) * 0.14  # 0.04..0.18
    elif score < 50:
        prob = 0.25 + ((score - 25) / 25.0) * 0.27  # 0.25..0.52
    elif score < 75:
        prob = 0.58 + ((score - 50) / 25.0) * 0.24  # 0.58..0.82
    else:
        prob = 0.84 + ((score - 75) / 25.0) * 0.13  # 0.84..0.97

    # Slight calibration penalty when evidence is sparse or conflicting.
    if event.deployer_nonce is None and prob > 0.2:
        prob -= 0.06
    if has_benign_dampening and attack_vectors:
        uncertainty.append("conflicting_benign_and_risk_signals")
        prob *= 0.85
    if len(attack_vectors) >= 2 and label in ("SUSPICIOUS", "CRITICAL"):
        prob = min(0.97, prob + 0.04)

    return round(max(0.02, min(0.98, prob)), 4), tuple(uncertainty)


class HeuristicDecisionModel(Scorer):
    """Deterministic, protocol-agnostic Stage-1 triage & multi-vector scorer."""

    scorer_id = "blockdawg-heuristic-v2"

    def score(
        self,
        event: DeploymentEvent,
        features: BytecodeFeatures,
        *,
        as_of: int | str | None = None,
    ) -> TriageVerdict:
        # Default temporal cutoff to the deployment's own block timestamp to prevent
        # future registry label leakage during historical replay.
        effective_as_of: int | str | None = (
            as_of if as_of is not None else (event.block_timestamp if event.block_timestamp > 0 else None)
        )

        signals: list[RiskSignal] = []
        attack_vectors: list[dict[str, Any]] = []

        matched_protocols_list: list[dict[str, str]] = []
        non_token_protocols: list[dict[str, str]] = []
        for addr in features.embedded_addresses:
            info = lookup_protocol(addr, as_of=effective_as_of)
            if info is not None:
                matched_protocols_list.append(info)
                if info["category"] in _NON_TOKEN_CATEGORIES:
                    non_token_protocols.append(info)

        true_flashloan_callbacks = [
            cb for cb in features.matched_flashloan_selectors if _is_true_flashloan_callback(cb)
        ]
        flashloan_count = len(true_flashloan_callbacks)
        has_flashloan = flashloan_count > 0

        benign_factory = is_benign_factory(event.factory_address, as_of=effective_as_of)
        benign_code_hash = is_known_benign_code_hash(features.code_sha256)
        proxy_target_info = (
            lookup_funder(features.proxy_target, as_of=effective_as_of)
            if features.is_eip1167_minimal_proxy
            else None
        )
        is_benign_proxy = features.is_eip1167_minimal_proxy and proxy_target_info is None

        is_fresh = event.deployer_nonce is not None and event.deployer_nonce <= 3
        is_zero_nonce = event.deployer_nonce == 0
        is_established_deployer = event.deployer_nonce is not None and event.deployer_nonce >= 20
        is_standard_token_like = features.is_erc20_like or features.is_erc721_like or features.is_erc1155_like

        gov_sels = _selector_ids(features.matched_governance_selectors)
        oracle_sels = _selector_ids(features.matched_oracle_selectors)
        swap_sels = _selector_ids(features.matched_swap_selectors)
        lending_sels = _selector_ids(features.matched_lending_vault_selectors)
        access_sels = _selector_ids(features.matched_access_control_selectors)
        approval_sels = _selector_ids(features.matched_approval_selectors)
        callback_sels = _selector_ids(features.matched_callback_selectors)

        has_emergency_gov = bool(gov_sels & _EMERGENCY_GOV_SELECTORS)
        has_flashloan_init = bool(lending_sels & _FLASHLOAN_INIT_SELECTORS)
        has_donation_or_skim = bool(lending_sels & _DONATION_OR_SKIM_SELECTORS)
        has_vault_accounting = bool(lending_sels & _VAULT_ACCOUNTING_SELECTORS)
        has_borrow_or_liquidate = bool(lending_sels & _BORROW_OR_LIQUIDATE_SELECTORS)
        has_approval_combo = len(approval_sels & _APPROVAL_DRAIN_SELECTORS) >= 2

        # --- Core deployment & opcode signals (backward compatible codes) ---
        empty_runtime_in_constructor = (
            event.deploy_status == 1 and features.code_size == 0 and features.creation_size > 100
        )
        if empty_runtime_in_constructor:
            signals.append(
                RiskSignal(
                    code="EMPTY_RUNTIME_IN_CONSTRUCTOR",
                    weight=40,
                    detail=(
                        f"Succeeded deployment with empty runtime bytecode and "
                        f"{features.creation_size}B creation bytecode (constructor-only execution or SELFDESTRUCT)."
                    ),
                )
            )
            attack_vectors.append(
                {
                    "vector": "atomic_constructor_attack",
                    "score": 85 if (features.has_selfdestruct or len(event.deploy_logs) >= 4) else 65,
                    "evidence": [
                        f"empty runtime with {features.creation_size}B creation bytecode",
                        "selfdestruct opcode present" if features.has_selfdestruct else "no runtime retained",
                    ],
                }
            )
        elif features.has_selfdestruct and features.has_create2 and is_fresh:
            signals.append(
                RiskSignal(
                    code="CREATE2_SELFDESTRUCT_PATTERN",
                    weight=25,
                    detail="Fresh deployer combines CREATE2 and SELFDESTRUCT (metamorphic/atomic staging pattern).",
                )
            )
            attack_vectors.append(
                {
                    "vector": "atomic_constructor_attack",
                    "score": 70,
                    "evidence": ["CREATE2 + SELFDESTRUCT from fresh deployer"],
                }
            )

        if has_flashloan:
            signals.append(
                RiskSignal(
                    code="FLASHLOAN_CALLBACK",
                    weight=35,
                    detail=f"Detected {flashloan_count} flash-loan/DEX callback selector(s): {', '.join(true_flashloan_callbacks[:4])}.",
                )
            )
            if flashloan_count >= 2:
                signals.append(
                    RiskSignal(
                        code="MULTIPLE_FLASHLOAN_CALLBACKS",
                        weight=10,
                        detail=f"Embeds {flashloan_count} distinct flash-loan/DEX callback selectors.",
                    )
                )
            attack_vectors.append(
                {
                    "vector": "flash_loan_manipulation",
                    "score": min(95, 55 + 12 * flashloan_count + (15 if is_fresh else 0)),
                    "evidence": list(true_flashloan_callbacks[:4]),
                }
            )
        elif has_flashloan_init and (swap_sels or has_borrow_or_liquidate) and not benign_factory:
            signals.append(
                RiskSignal(
                    code="FLASHLOAN_INITIATOR_COMBO",
                    weight=28,
                    detail="Combines flashLoan initiator selector with swap/borrow/liquidation selectors.",
                )
            )
            attack_vectors.append(
                {
                    "vector": "flash_loan_manipulation",
                    "score": 68 if is_fresh else 52,
                    "evidence": ["flashLoan initiator + swap/lending selector cluster"],
                }
            )

        if non_token_protocols and not is_benign_proxy:
            names = ", ".join(p["name"] for p in non_token_protocols[:4])
            signals.append(
                RiskSignal(
                    code="TARGETS_DEFI_PROTOCOL",
                    weight=20,
                    detail=f"Hardcoded PUSH20 reference(s) to high-TVL protocol(s): {names}.",
                )
            )
            if len(non_token_protocols) >= 2 and not features.is_erc20_like:
                signals.append(
                    RiskSignal(
                        code="TARGETS_MULTIPLE_PROTOCOLS",
                        weight=25,
                        detail=f"Custom non-ERC20 bytecode embeds {len(non_token_protocols)} distinct DeFi protocols.",
                    )
                )

        if is_fresh:
            if is_zero_nonce:
                signals.append(
                    RiskSignal(
                        code="FRESH_DEPLOYER",
                        weight=15,
                        detail="Deployer EOA nonce is 0 (brand-new account).",
                    )
                )
            else:
                signals.append(
                    RiskSignal(
                        code="FRESH_DEPLOYER",
                        weight=10,
                        detail=f"Deployer EOA nonce is low ({event.deployer_nonce}).",
                    )
                )

        if features.has_selfdestruct:
            signals.append(
                RiskSignal(
                    code="HAS_SELFDESTRUCT",
                    weight=20,
                    detail="Bytecode contains SELFDESTRUCT opcode (0xff).",
                )
            )

        if features.has_delegatecall and not is_benign_proxy and not benign_factory:
            signals.append(
                RiskSignal(
                    code="HAS_DELEGATECALL_CUSTOM",
                    weight=10,
                    detail="Custom bytecode contains DELEGATECALL opcode (0xf4).",
                )
            )

        if features.has_create2 and not benign_factory:
            signals.append(
                RiskSignal(
                    code="HAS_CREATE2_CUSTOM",
                    weight=8,
                    detail="Custom bytecode contains CREATE2 opcode (0xf5).",
                )
            )

        if features.has_callcode:
            signals.append(
                RiskSignal(
                    code="HAS_CALLCODE",
                    weight=12,
                    detail="Bytecode contains deprecated CALLCODE opcode (0xf2).",
                )
            )

        deploy_log_count = len(event.deploy_logs)
        if deploy_log_count >= 6:
            signals.append(
                RiskSignal(
                    code="HIGH_CONSTRUCTOR_ACTIVITY",
                    weight=25,
                    detail=f"Deployment transaction emitted {deploy_log_count} logs during construction.",
                )
            )

        if event.factory_address and lookup_funder(event.factory_address, as_of=effective_as_of) is not None:
            signals.append(
                RiskSignal(
                    code="RISKY_FACTORY_ORIGIN",
                    weight=25,
                    detail=f"Factory address {event.factory_address} matches risky funder/mixer/bridge registry.",
                )
            )

        # --- Protocol-agnostic multi-vector structural signals ---

        # 1. Governance bypass / flash-vote / emergency commit (e.g. Beanstalk BIP-18 pattern, NO hardcoded address!)
        gov_cluster_hit = len(gov_sels) >= 2 or has_emergency_gov
        if gov_cluster_hit and not is_benign_proxy and not benign_factory:
            risky_gov_context = (
                has_emergency_gov
                or has_flashloan
                or has_flashloan_init
                or features.has_delegatecall
                or is_fresh
            )
            if risky_gov_context and not is_established_deployer:
                weight = 32 if (has_emergency_gov or has_flashloan or has_flashloan_init) else 26
                signals.append(
                    RiskSignal(
                        code="GOVERNANCE_BYPASS_CLUSTER",
                        weight=weight,
                        detail=(
                            f"Governance selector cluster ({len(gov_sels)} hit(s); "
                            f"emergencyCommit={has_emergency_gov}) combined with "
                            f"{'fresh deployer' if is_fresh else 'delegatecall/flashloan context'}."
                        ),
                    )
                )
                if has_emergency_gov:
                    signals.append(
                        RiskSignal(
                            code="GOVERNANCE_EMERGENCY_COMMIT",
                            weight=15,
                            detail="Embeds emergencyCommit(uint32) governance bypass selector.",
                        )
                    )
                attack_vectors.append(
                    {
                        "vector": "governance_bypass",
                        "score": min(95, 58 + (18 if has_emergency_gov else 0) + (12 if is_fresh else 0)),
                        "evidence": list(features.matched_governance_selectors[:4]),
                    }
                )

        # 2. Oracle manipulation (spot-price/reserve query + swap + borrow/mint/liquidate)
        if (
            oracle_sels
            and swap_sels
            and (has_borrow_or_liquidate or has_vault_accounting)
            and not benign_factory
            and not is_benign_proxy
        ):
            weight = 38 if (is_fresh or has_borrow_or_liquidate) else 28
            signals.append(
                RiskSignal(
                    code="ORACLE_SWAP_LENDING_COMBO",
                    weight=weight,
                    detail=(
                        f"Combines spot-oracle queries ({len(oracle_sels)}), swap ({len(swap_sels)}), "
                        f"and lending/vault selectors ({len(lending_sels)}) in one contract."
                    ),
                )
            )
            attack_vectors.append(
                {
                    "vector": "oracle_manipulation",
                    "score": min(92, 60 + (15 if is_fresh else 0) + (10 if has_borrow_or_liquidate else 0)),
                    "evidence": [
                        *features.matched_oracle_selectors[:2],
                        *features.matched_swap_selectors[:2],
                    ],
                }
            )

        # 3. Reentrancy callback pattern (callback selector + linear CALL-before-SSTORE heuristic)
        if (
            callback_sels
            and features.has_call_before_sstore
            and not is_standard_token_like
            and not benign_factory
            and not is_benign_proxy
        ):
            signals.append(
                RiskSignal(
                    code="REENTRANCY_CALLBACK_PATTERN",
                    weight=36 if is_fresh else 26,
                    detail=(
                        f"Embeds {len(callback_sels)} callback hook(s) with linear CALL-before-SSTORE "
                        f"bytecode ordering (heuristic indicator, not CFG proof)."
                    ),
                )
            )
            attack_vectors.append(
                {
                    "vector": "reentrancy_callback",
                    "score": min(92, 58 + (15 if is_fresh else 0) + (8 if len(callback_sels) >= 2 else 0)),
                    "evidence": list(features.matched_callback_selectors[:3]),
                }
            )

        # 4. Access-control / EIP-1967 proxy hijack (custom/fresh deployer with upgrade/init + DELEGATECALL/slot)
        if (
            (access_sels and (features.has_delegatecall or features.has_eip1967_slot))
            and not benign_factory
            and not is_benign_proxy
            and not (is_established_deployer and not has_flashloan and not features.has_selfdestruct and not features.has_callcode)
        ):
            weight = 35 if (features.has_eip1967_slot and is_fresh) else 25
            signals.append(
                RiskSignal(
                    code="ACCESS_CONTROL_PROXY_HIJACK",
                    weight=weight,
                    detail=(
                        f"Combines initializer/upgrade/admin selectors ({len(access_sels)}) with "
                        f"{'EIP-1967 slot + ' if features.has_eip1967_slot else ''}DELEGATECALL."
                    ),
                )
            )
            attack_vectors.append(
                {
                    "vector": "access_control_hijack",
                    "score": min(90, 56 + (16 if features.has_eip1967_slot else 0) + (10 if is_fresh else 0)),
                    "evidence": [
                        *features.matched_access_control_selectors[:3],
                        *(["eip1967_slot"] if features.has_eip1967_slot else []),
                    ],
                }
            )

        # 5. Approval / permit / multicall delegate drain
        if (
            has_approval_combo
            and (features.has_delegatecall or features.has_callcode)
            and not is_standard_token_like
            and not benign_factory
            and not is_benign_proxy
        ):
            signals.append(
                RiskSignal(
                    code="APPROVAL_DELEGATE_DRAIN",
                    weight=32 if is_fresh else 22,
                    detail=(
                        f"Combines {len(approval_sels)} approval/permit/multicall selector(s) with "
                        f"DELEGATECALL/CALLCODE in non-standard contract."
                    ),
                )
            )
            attack_vectors.append(
                {
                    "vector": "approval_delegate_drain",
                    "score": min(90, 56 + (14 if features.has_callcode else 0) + (12 if is_fresh else 0)),
                    "evidence": list(features.matched_approval_selectors[:3]),
                }
            )

        # 6. Accounting / share-inflation / donation / skim attack combo
        if (
            has_donation_or_skim
            and has_vault_accounting
            and not benign_factory
            and not is_benign_proxy
            and not is_established_deployer
        ):
            weight = 34 if (swap_sels or is_fresh) else 24
            signals.append(
                RiskSignal(
                    code="ACCOUNTING_SHARE_INFLATION_COMBO",
                    weight=weight,
                    detail="Combines vault deposit/mint/redeem accounting with donateToReserves/skim/sync selectors.",
                )
            )
            if swap_sels:
                signals.append(
                    RiskSignal(
                        code="ACCOUNTING_WITH_SWAP",
                        weight=10,
                        detail="Share-inflation/donation selectors paired with AMM swap selector.",
                    )
                )
            attack_vectors.append(
                {
                    "vector": "accounting_share_inflation",
                    "score": min(88, 54 + (14 if swap_sels else 0) + (12 if is_fresh else 0)),
                    "evidence": list(features.matched_lending_vault_selectors[:4]),
                }
            )

        # 7. Unknown anomalous structural behavior (when NO known protocol or specific vector hit yet)
        if (
            not attack_vectors
            and not is_standard_token_like
            and not is_benign_proxy
            and not benign_factory
            and not is_established_deployer
            and is_fresh
            and (
                features.call_density >= 3.0
                or (features.has_delegatecall and features.has_selfdestruct)
                or (features.has_callcode and features.has_delegatecall)
            )
        ):
            signals.append(
                RiskSignal(
                    code="UNKNOWN_ANOMALOUS_BEHAVIOR",
                    weight=28,
                    detail=(
                        f"Fresh non-standard contract with elevated structural anomaly "
                        f"(call_density={features.call_density}/100B, delegatecall={features.has_delegatecall}, "
                        f"selfdestruct={features.has_selfdestruct})."
                    ),
                )
            )
            attack_vectors.append(
                {
                    "vector": "unknown_anomalous_behavior",
                    "score": 52,
                    "evidence": [
                        f"call_density={features.call_density}/100B",
                        f"deployer_nonce={event.deployer_nonce}",
                    ],
                }
            )

        # --- Strong benign dampening ---
        has_benign_dampening = False
        if benign_factory:
            has_benign_dampening = True
            signals.append(
                RiskSignal(
                    code="BENIGN_FACTORY_DEPLOYMENT",
                    weight=-45,
                    detail=f"Deployed by known benign factory {event.factory_address}.",
                )
            )

        if benign_code_hash:
            has_benign_dampening = True
            signals.append(
                RiskSignal(
                    code="KNOWN_BENIGN_CODE_HASH",
                    weight=-50,
                    detail="Deployed bytecode hash matches known benign template.",
                )
            )

        if is_benign_proxy:
            has_benign_dampening = True
            signals.append(
                RiskSignal(
                    code="EIP1167_MINIMAL_PROXY",
                    weight=-40,
                    detail=f"EIP-1167 minimal proxy clone pointing to non-flagged target {features.proxy_target}.",
                )
            )

        if features.is_erc20_like and not has_flashloan and not features.has_selfdestruct:
            has_benign_dampening = True
            signals.append(
                RiskSignal(
                    code="STANDARD_ERC20_NO_CALLBACK",
                    weight=-35,
                    detail="Standard ERC-20 selector profile with no flash-loan callbacks and no SELFDESTRUCT.",
                )
            )
        elif (
            (features.is_erc721_like or features.is_erc1155_like)
            and not has_flashloan
            and not features.has_selfdestruct
            and not features.has_callcode
            and not features.has_call_before_sstore
        ):
            has_benign_dampening = True
            signals.append(
                RiskSignal(
                    code="STANDARD_NFT_NO_EXPLOIT_COMBO",
                    weight=-35,
                    detail="Standard ERC-721/ERC-1155 selector profile with no exploit combinations.",
                )
            )

        if (
            is_established_deployer
            and not has_flashloan
            and not features.has_selfdestruct
            and not features.has_callcode
            and not empty_runtime_in_constructor
            and not (oracle_sels and swap_sels and has_borrow_or_liquidate)
        ):
            if gov_sels and not has_emergency_gov:
                has_benign_dampening = True
                signals.append(
                    RiskSignal(
                        code="ESTABLISHED_DEPLOYER_STANDARD_GOVERNANCE",
                        weight=-25,
                        detail=f"Standard governance contract from established deployer (nonce {event.deployer_nonce}).",
                    )
                )
            elif (features.has_eip1967_slot or access_sels) and not has_approval_combo:
                has_benign_dampening = True
                signals.append(
                    RiskSignal(
                        code="ESTABLISHED_DEPLOYER_STANDARD_PROXY",
                        weight=-25,
                        detail=f"Standard proxy/admin contract from established deployer (nonce {event.deployer_nonce}).",
                    )
                )

        raw_score = sum(s.weight for s in signals)
        clamped_score = max(0, min(100, raw_score))
        label = _score_to_label(clamped_score)

        # Only attach attack vectors & actionable steps when score is elevated (>= WATCH).
        effective_vectors = tuple(attack_vectors) if label != "BENIGN" else ()
        defensible_actions = _build_defensible_actions(list(effective_vectors)) if effective_vectors else ()
        confidence, uncertainty_reasons = _estimate_confidence(
            score=clamped_score,
            label=label,
            event=event,
            features=features,
            attack_vectors=list(effective_vectors),
            has_benign_dampening=has_benign_dampening,
        )

        # Non-suppressing live mainnet calibration context:
        # High-nonce (>= 10) established wallets deploying flash-loan/constructor
        # bytecode can represent legitimate MEV/arbitrage bots.
        established_deployer_context = (
            event.deployer_nonce is not None
            and event.deployer_nonce >= 10
            and (
                has_flashloan
                or has_flashloan_init
                or empty_runtime_in_constructor
                or features.has_selfdestruct
                or features.has_create2
            )
        )
        live_mainnet_calibration_note: str | None = None
        if established_deployer_context:
            if "established_deployer_context" not in uncertainty_reasons:
                uncertainty_reasons = (*uncertainty_reasons, "established_deployer_context")
            live_mainnet_calibration_note = (
                f"Established deployer wallet (nonce={event.deployer_nonce} >= 10) deployed "
                f"flash-loan/constructor bytecode; live Ethereum mainnet 50-block calibration "
                f"observed 4/13 real deployments from nonce 13-101 wallets consistent with "
                f"MEV/arbitrage bots. Score is NOT suppressed; verify intent manually."
            )

        # Flat, deterministic feature vector (numeric/bool/str only) for ML readiness.
        feature_vector: dict[str, int | bool | str] = {
            "access_control_selector_count": len(access_sels),
            "approval_selector_count": len(approval_sels),
            "attack_vector_count": len(effective_vectors),
            "benign_code_hash": benign_code_hash,
            "benign_factory": benign_factory,
            "call_density_x100": int(round(features.call_density * 100)),
            "code_sha256": features.code_sha256,
            "code_size": features.code_size,
            "creation_size": features.creation_size,
            "deploy_log_count": deploy_log_count,
            "deploy_status": event.deploy_status,
            "deployer_nonce": -1 if event.deployer_nonce is None else event.deployer_nonce,
            "embedded_address_count": len(features.embedded_addresses),
            "empty_runtime_in_constructor": empty_runtime_in_constructor,
            "established_deployer_context": established_deployer_context,
            "flashloan_callback_count": flashloan_count,
            "governance_selector_count": len(gov_sels),
            "has_call_before_sstore": features.has_call_before_sstore,
            "has_callcode": features.has_callcode,
            "has_create2": features.has_create2,
            "has_delegatecall": features.has_delegatecall,
            "has_eip1967_slot": features.has_eip1967_slot,
            "has_flashloan_callback": has_flashloan,
            "has_selfdestruct": features.has_selfdestruct,
            "is_eip1167_minimal_proxy": features.is_eip1167_minimal_proxy,
            "is_erc1155_like": features.is_erc1155_like,
            "is_erc20_like": features.is_erc20_like,
            "is_erc721_like": features.is_erc721_like,
            "lending_vault_selector_count": len(lending_sels),
            "matched_non_token_protocol_count": len(non_token_protocols),
            "matched_protocol_count": len(matched_protocols_list),
            "op_call_count": features.opcode_counts.get("CALL", 0),
            "op_create2_count": features.opcode_counts.get("CREATE2", 0),
            "op_create_count": features.opcode_counts.get("CREATE", 0),
            "op_delegatecall_count": features.opcode_counts.get("DELEGATECALL", 0),
            "op_selfdestruct_count": features.opcode_counts.get("SELFDESTRUCT", 0),
            "op_sstore_count": features.opcode_counts.get("SSTORE", 0),
            "op_staticcall_count": features.opcode_counts.get("STATICCALL", 0),
            "oracle_selector_count": len(oracle_sels),
            "raw_score": raw_score,
            "scorer_id": self.scorer_id,
            "selector_count": len(features.selectors),
            "swap_selector_count": len(swap_sels),
            "total_callback_selector_count": len(features.matched_flashloan_selectors),
        }

        feature_sha256 = sha256_hex(feature_vector)

        return TriageVerdict(
            label=label,
            score=clamped_score,
            signals=tuple(signals),
            matched_protocols=tuple(matched_protocols_list),
            feature_vector=feature_vector,
            feature_sha256=feature_sha256,
            scorer_id=self.scorer_id,
            attack_vectors=effective_vectors,
            confidence=confidence,
            uncertainty_reasons=uncertainty_reasons,
            defensible_actions=defensible_actions,
            established_deployer_context=established_deployer_context,
            live_mainnet_calibration_note=live_mainnet_calibration_note,
        )


def score_deployment(
    event: DeploymentEvent,
    features: BytecodeFeatures | None = None,
    scorer: Scorer | None = None,
    *,
    as_of: int | str | None = None,
) -> TriageVerdict:
    """Extract features (if omitted) and score a deployment with the active scorer."""
    feats = (
        features
        if features is not None
        else extract_features(event.creation_bytecode, event.deployed_bytecode)
    )
    active_scorer = scorer if scorer is not None else HeuristicDecisionModel()
    if isinstance(active_scorer, HeuristicDecisionModel):
        return active_scorer.score(event, feats, as_of=as_of)
    return active_scorer.score(event, feats)
