"""Transparent, pluggable Stage-1 heuristic decision model for BlockDawg Watchdog.

Pure Python 3.12 stdlib only. Scores raw EVM bytecode features and deployment
context into BENIGN / WATCH / SUSPICIOUS / CRITICAL with an explicit signal
breakdown and a deterministic flat feature_vector ready for future ML training.
"""

from __future__ import annotations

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


class HeuristicDecisionModel(Scorer):
    """Deterministic, noise-resistant Stage-1 heuristic triage scorer."""

    scorer_id = "blockdawg-heuristic-v1"

    def score(self, event: DeploymentEvent, features: BytecodeFeatures) -> TriageVerdict:
        signals: list[RiskSignal] = []

        matched_protocols_list: list[dict[str, str]] = []
        non_token_protocols: list[dict[str, str]] = []
        for addr in features.embedded_addresses:
            info = lookup_protocol(addr)
            if info is not None:
                matched_protocols_list.append(info)
                if info["category"] in _NON_TOKEN_CATEGORIES:
                    non_token_protocols.append(info)

        true_flashloan_callbacks = [
            cb for cb in features.matched_flashloan_selectors if _is_true_flashloan_callback(cb)
        ]
        flashloan_count = len(true_flashloan_callbacks)
        has_flashloan = flashloan_count > 0

        benign_factory = is_benign_factory(event.factory_address)
        benign_code_hash = is_known_benign_code_hash(features.code_sha256)
        proxy_target_info = lookup_funder(features.proxy_target) if features.is_eip1167_minimal_proxy else None
        is_benign_proxy = features.is_eip1167_minimal_proxy and proxy_target_info is None

        # --- Strong attack-staging signals ---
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

        if event.deployer_nonce is not None and event.deployer_nonce <= 3:
            if event.deployer_nonce == 0:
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

        if event.factory_address and lookup_funder(event.factory_address) is not None:
            signals.append(
                RiskSignal(
                    code="RISKY_FACTORY_ORIGIN",
                    weight=25,
                    detail=f"Factory address {event.factory_address} matches risky funder/mixer/bridge registry.",
                )
            )

        # --- Strong benign dampening ---
        if benign_factory:
            signals.append(
                RiskSignal(
                    code="BENIGN_FACTORY_DEPLOYMENT",
                    weight=-45,
                    detail=f"Deployed by known benign factory {event.factory_address}.",
                )
            )

        if benign_code_hash:
            signals.append(
                RiskSignal(
                    code="KNOWN_BENIGN_CODE_HASH",
                    weight=-50,
                    detail="Deployed bytecode hash matches known benign template.",
                )
            )

        if is_benign_proxy:
            signals.append(
                RiskSignal(
                    code="EIP1167_MINIMAL_PROXY",
                    weight=-40,
                    detail=f"EIP-1167 minimal proxy clone pointing to non-flagged target {features.proxy_target}.",
                )
            )

        if features.is_erc20_like and not has_flashloan and not features.has_selfdestruct:
            signals.append(
                RiskSignal(
                    code="STANDARD_ERC20_NO_CALLBACK",
                    weight=-35,
                    detail="Standard ERC-20 selector profile with no flash-loan callbacks and no SELFDESTRUCT.",
                )
            )

        raw_score = sum(s.weight for s in signals)
        clamped_score = max(0, min(100, raw_score))
        label = _score_to_label(clamped_score)

        # Flat, deterministic feature vector (numeric/bool/str only) for ML readiness.
        feature_vector: dict[str, int | bool | str] = {
            "benign_code_hash": benign_code_hash,
            "benign_factory": benign_factory,
            "code_sha256": features.code_sha256,
            "code_size": features.code_size,
            "creation_size": features.creation_size,
            "deploy_log_count": deploy_log_count,
            "deploy_status": event.deploy_status,
            "deployer_nonce": -1 if event.deployer_nonce is None else event.deployer_nonce,
            "embedded_address_count": len(features.embedded_addresses),
            "empty_runtime_in_constructor": empty_runtime_in_constructor,
            "flashloan_callback_count": flashloan_count,
            "has_callcode": features.has_callcode,
            "has_create2": features.has_create2,
            "has_delegatecall": features.has_delegatecall,
            "has_flashloan_callback": has_flashloan,
            "has_selfdestruct": features.has_selfdestruct,
            "is_eip1167_minimal_proxy": features.is_eip1167_minimal_proxy,
            "is_erc20_like": features.is_erc20_like,
            "matched_non_token_protocol_count": len(non_token_protocols),
            "matched_protocol_count": len(matched_protocols_list),
            "op_call_count": features.opcode_counts.get("CALL", 0),
            "op_create2_count": features.opcode_counts.get("CREATE2", 0),
            "op_create_count": features.opcode_counts.get("CREATE", 0),
            "op_delegatecall_count": features.opcode_counts.get("DELEGATECALL", 0),
            "op_selfdestruct_count": features.opcode_counts.get("SELFDESTRUCT", 0),
            "op_staticcall_count": features.opcode_counts.get("STATICCALL", 0),
            "raw_score": raw_score,
            "scorer_id": self.scorer_id,
            "selector_count": len(features.selectors),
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
        )


def score_deployment(
    event: DeploymentEvent,
    features: BytecodeFeatures | None = None,
    scorer: Scorer | None = None,
) -> TriageVerdict:
    """Extract features (if omitted) and score a deployment with the active scorer."""
    feats = features if features is not None else extract_features(event.creation_bytecode, event.deployed_bytecode)
    active_scorer = scorer if scorer is not None else HeuristicDecisionModel()
    return active_scorer.score(event, feats)
