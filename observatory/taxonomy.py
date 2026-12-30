"""Protocol-agnostic attack vector taxonomy and signal normalization.

Pure Python 3.12 stdlib. Maps heterogeneous signals from BlockDawg Watchdog,
defensive static Scanner, tracer summaries, or raw behavioral features into
scored, explainable ``VectorAssessment`` records. Unknown or ambiguous signals
explicitly route to ``unknown_anomalous_behavior`` (abstention bucket).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

TAXONOMY_VERSION = "attack-taxonomy/1"

CANONICAL_VECTOR_IDS: tuple[str, ...] = (
    "flash_loan_manipulation",
    "governance_bypass",
    "reentrancy_callback",
    "oracle_manipulation",
    "access_control_hijack",
    "approval_delegate_drain",
    "accounting_share_inflation",
    "bridge_validator_compromise",
    "atomic_constructor_attack",
    "unknown_anomalous_behavior",
)


@dataclass(frozen=True)
class VectorDefinition:
    """Metadata describing a canonical, protocol-agnostic attack vector."""

    vector_id: str
    label: str
    description: str
    severity_baseline: str  # low | medium | high | critical
    indicators: tuple[str, ...]
    aliases: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "vector_id": self.vector_id,
            "label": self.label,
            "description": self.description,
            "severity_baseline": self.severity_baseline,
            "indicators": list(self.indicators),
            "aliases": list(self.aliases),
        }


ATTACK_VECTORS: dict[str, VectorDefinition] = {
    "flash_loan_manipulation": VectorDefinition(
        vector_id="flash_loan_manipulation",
        label="Flash Loan State Manipulation",
        description=(
            "Atomic borrow-manipulate-repay execution exploiting single-block "
            "liquidity concentration, collateral ratios, or pool invariants."
        ),
        severity_baseline="high",
        indicators=(
            "FLASHLOAN_CALLBACK",
            "MULTIPLE_FLASHLOAN_CALLBACKS",
            "single_tx_borrow_repay",
            "atomic_arbitrage_drain",
            "liquidity_imbalance",
        ),
        aliases=("flash_loan", "flashloan", "flash_loan_exploit"),
    ),
    "governance_bypass": VectorDefinition(
        vector_id="governance_bypass",
        label="Governance & Timelock Bypass",
        description=(
            "Subversion of on-chain voting power, quorum thresholds, timelocks, "
            "or emergency proposal execution (including flash-loan voting)."
        ),
        severity_baseline="critical",
        indicators=(
            "flash_loan_voting",
            "quorum_bypass",
            "timelock_bypass",
            "proposal_hijack",
            "emergency_execute_abuse",
        ),
        aliases=("governance", "gov_bypass", "flash_loan_governance"),
    ),
    "reentrancy_callback": VectorDefinition(
        vector_id="reentrancy_callback",
        label="Reentrancy & Callback Exploitation",
        description=(
            "Cross-function, single-function, cross-contract, or read-only "
            "reentrancy via external calls or token/ETH callbacks before state settlement."
        ),
        severity_baseline="high",
        indicators=(
            "SOL-004",
            "reentrancy",
            "read_only_reentrancy",
            "external_call_before_state_update",
            "callback_state_desync",
            "compiler_reentrancy_lock_bug",
        ),
        aliases=("reentrancy", "read_only_reentrancy", "callback_exploit"),
    ),
    "oracle_manipulation": VectorDefinition(
        vector_id="oracle_manipulation",
        label="Oracle & Price Feed Manipulation",
        description=(
            "Exploitation of manipulable spot prices, AMM reserve ratios, "
            "thin-liquidity markets, or stale/unchecked price oracle responses."
        ),
        severity_baseline="high",
        indicators=(
            "spot_price_oracle",
            "amm_reserve_manipulation",
            "stale_oracle_price",
            "low_liquidity_mark_price",
            "price_skew_collateral_borrow",
        ),
        aliases=("oracle", "price_manipulation", "market_manipulation"),
    ),
    "access_control_hijack": VectorDefinition(
        vector_id="access_control_hijack",
        label="Access Control & Upgrade Hijack",
        description=(
            "Missing or broken caller authorization, tx.origin authentication, "
            "uninitialized proxy implementation, or privileged role takeover."
        ),
        severity_baseline="critical",
        indicators=(
            "SOL-001",
            "SOL-002",
            "SCR-001",
            "access-control",
            "authentication",
            "secrets",
            "missing_auth",
            "uninitialized_proxy",
            "initializer_hijack",
            "privilege_escalation",
            "key_leak",
        ),
        aliases=("access_control", "auth_bypass", "proxy_takeover", "initializer_bypass"),
    ),
    "approval_delegate_drain": VectorDefinition(
        vector_id="approval_delegate_drain",
        label="Approval, Permit & Delegatecall Drain",
        description=(
            "Arbitrary transferFrom drains, unpinned unlimited ERC-20 approvals, "
            "permit/signature phishing, or untrusted delegatecall execution."
        ),
        severity_baseline="high",
        indicators=(
            "SOL-005",
            "SCR-003",
            "token-approval",
            "delegatecall",
            "HAS_DELEGATECALL_CUSTOM",
            "HAS_CALLCODE",
            "unlimited_approval",
            "permit_phishing",
            "arbitrary_transfer_from",
        ),
        aliases=("approval_drain", "delegatecall_exploit", "permit_drain"),
    ),
    "accounting_share_inflation": VectorDefinition(
        vector_id="accounting_share_inflation",
        label="Accounting, Donation & Share Inflation",
        description=(
            "ERC-4626 first-depositor inflation, unbacked donation attacks, "
            "rounding drift, or liquidation/solvency invariant breaks."
        ),
        severity_baseline="high",
        indicators=(
            "donation_attack",
            "share_inflation",
            "erc4626_rounding",
            "liquidation_invariant_break",
            "health_factor_desync",
            "conservation_violation",
        ),
        aliases=("share_inflation", "donation", "erc4626_inflation", "liquidation_exploit"),
    ),
    "bridge_validator_compromise": VectorDefinition(
        vector_id="bridge_validator_compromise",
        label="Bridge & Cross-Chain Proof Compromise",
        description=(
            "Compromised validator/multisig quorums, forged cross-chain messages, "
            "zero-root/merkle proof bypass, or replay across chains."
        ),
        severity_baseline="critical",
        indicators=(
            "validator_compromise",
            "multisig_quorum_compromise",
            "merkle_proof_bypass",
            "forged_cross_chain_message",
            "zero_root_acceptance",
            "bridge_drain",
        ),
        aliases=("bridge", "bridge_exploit", "validator_compromise", "cross_chain_exploit"),
    ),
    "atomic_constructor_attack": VectorDefinition(
        vector_id="atomic_constructor_attack",
        label="Atomic Constructor / Ephemeral Contract",
        description=(
            "Single-transaction exploit executed inside a contract constructor "
            "with empty runtime bytecode, CREATE2 staging, or SELFDESTRUCT cleanup."
        ),
        severity_baseline="high",
        indicators=(
            "EMPTY_RUNTIME_IN_CONSTRUCTOR",
            "HAS_SELFDESTRUCT",
            "HAS_CREATE2_CUSTOM",
            "HIGH_CONSTRUCTOR_ACTIVITY",
            "SOL-006",
            "selfdestruct",
            "ephemeral_contract",
        ),
        aliases=("constructor_attack", "ephemeral_exploit", "create2_selfdestruct"),
    ),
    "unknown_anomalous_behavior": VectorDefinition(
        vector_id="unknown_anomalous_behavior",
        label="Unknown Anomalous Behavior (Abstention)",
        description=(
            "Explicit abstention bucket for anomalous on-chain or static signals "
            "that do not cleanly match a known attack vector with sufficient confidence."
        ),
        severity_baseline="medium",
        indicators=(
            "novel_anomaly",
            "unclassified_drain",
            "insufficient_signal_match",
            "TARGETS_DEFI_PROTOCOL",
            "TARGETS_MULTIPLE_PROTOCOLS",
            "FRESH_DEPLOYER",
            "RISKY_FACTORY_ORIGIN",
        ),
        aliases=("unknown", "novel", "unclassified"),
    ),
}

_ALIAS_TO_VECTOR: dict[str, str] = {}
for _vid, _vdef in ATTACK_VECTORS.items():
    _ALIAS_TO_VECTOR[_vid] = _vid
    for _alias in _vdef.aliases:
        _ALIAS_TO_VECTOR[_alias.lower()] = _vid


def resolve_vector_id(raw: str) -> str:
    """Resolve a vector ID or alias to a canonical vector ID (or unknown)."""
    key = str(raw or "").strip().lower().replace("-", "_").replace(" ", "_")
    return _ALIAS_TO_VECTOR.get(key, "unknown_anomalous_behavior")


def get_vector_definition(vector_id: str) -> VectorDefinition:
    """Return the canonical VectorDefinition for an ID or alias."""
    return ATTACK_VECTORS[resolve_vector_id(vector_id)]


def list_vectors() -> list[VectorDefinition]:
    """Return all canonical attack vector definitions in stable order."""
    return [ATTACK_VECTORS[vid] for vid in CANONICAL_VECTOR_IDS]


def _clamp_confidence(value: float) -> float:
    if isinstance(value, bool):
        raise ValueError("confidence must be numeric, not bool")
    num = float(value)
    if num != num or num in (float("inf"), float("-inf")):
        raise ValueError("confidence must be finite")
    if num < 0.0:
        return 0.0
    if num > 1.0:
        return 1.0
    return round(num, 4)


@dataclass(frozen=True)
class VectorAssessment:
    """Scored mapping from observed signals to a canonical attack vector."""

    vector_id: str
    confidence: float
    supporting_signals: tuple[str, ...] = ()
    uncertainty_reasons: tuple[str, ...] = ()
    primary: bool = False

    def __post_init__(self) -> None:
        resolved = resolve_vector_id(self.vector_id)
        object.__setattr__(self, "vector_id", resolved)
        object.__setattr__(self, "confidence", _clamp_confidence(self.confidence))
        object.__setattr__(self, "supporting_signals", tuple(dict.fromkeys(str(s) for s in self.supporting_signals if str(s))))
        object.__setattr__(self, "uncertainty_reasons", tuple(dict.fromkeys(str(u) for u in self.uncertainty_reasons if str(u))))

    @property
    def definition(self) -> VectorDefinition:
        return ATTACK_VECTORS[self.vector_id]

    @property
    def is_unknown(self) -> bool:
        return self.vector_id == "unknown_anomalous_behavior"

    def to_dict(self) -> dict[str, Any]:
        defn = self.definition
        return {
            "vector_id": self.vector_id,
            "label": defn.label,
            "severity_baseline": defn.severity_baseline,
            "confidence": self.confidence,
            "primary": self.primary,
            "supporting_signals": list(self.supporting_signals),
            "uncertainty_reasons": list(self.uncertainty_reasons),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "VectorAssessment":
        return cls(
            vector_id=str(data.get("vector_id", "unknown_anomalous_behavior")),
            confidence=float(data.get("confidence", 0.0)),
            supporting_signals=tuple(data.get("supporting_signals", ()) or ()),
            uncertainty_reasons=tuple(data.get("uncertainty_reasons", ()) or ()),
            primary=bool(data.get("primary", False)),
        )


# Explicit weighted signal mapping table: signal/rule/category -> list[(vector_id, weight)]
SIGNAL_WEIGHTS: dict[str, tuple[tuple[str, float], ...]] = {
    # Watchdog RiskSignal codes (v1 + v2)
    "FLASHLOAN_CALLBACK": (("flash_loan_manipulation", 0.55),),
    "MULTIPLE_FLASHLOAN_CALLBACKS": (("flash_loan_manipulation", 0.72),),
    "FLASHLOAN_INITIATOR_COMBO": (("flash_loan_manipulation", 0.62),),
    "GOVERNANCE_BYPASS_CLUSTER": (("governance_bypass", 0.68),),
    "GOVERNANCE_EMERGENCY_COMMIT": (("governance_bypass", 0.72),),
    "ORACLE_SWAP_LENDING_COMBO": (("oracle_manipulation", 0.64),),
    "ACCOUNTING_SHARE_INFLATION_COMBO": (("accounting_share_inflation", 0.68),),
    "ACCOUNTING_WITH_SWAP": (("accounting_share_inflation", 0.45),),
    "REENTRANCY_CALLBACK_PATTERN": (("reentrancy_callback", 0.65),),
    "ACCESS_CONTROL_PROXY_HIJACK": (("access_control_hijack", 0.65),),
    "APPROVAL_DELEGATE_DRAIN": (("approval_delegate_drain", 0.65),),
    "EMPTY_RUNTIME_IN_CONSTRUCTOR": (("atomic_constructor_attack", 0.55),),
    "CREATE2_SELFDESTRUCT_PATTERN": (("atomic_constructor_attack", 0.62),),
    "CONSTRUCTOR_VALUE_EXTRACTION": (("atomic_constructor_attack", 0.58),),
    "HAS_SELFDESTRUCT": (("atomic_constructor_attack", 0.40),),
    "HAS_CREATE2_CUSTOM": (("atomic_constructor_attack", 0.30),),
    "HIGH_CONSTRUCTOR_ACTIVITY": (("atomic_constructor_attack", 0.35),),
    "HAS_DELEGATECALL_CUSTOM": (("approval_delegate_drain", 0.42),),
    "HAS_CALLCODE": (("approval_delegate_drain", 0.45),),
    # Scanner rule IDs
    "SOL-001": (("access_control_hijack", 0.45),),
    "SOL-002": (("access_control_hijack", 0.50),),
    "SOL-003": (("reentrancy_callback", 0.20),),
    "SOL-004": (("reentrancy_callback", 0.65),),
    "SOL-005": (("approval_delegate_drain", 0.62),),
    "SOL-006": (("atomic_constructor_attack", 0.48), ("access_control_hijack", 0.25)),
    "SOL-007": (),  # compiler hygiene alone does not imply an exploit vector
    "SCR-001": (("access_control_hijack", 0.55),),
    "SCR-002": (),  # transport security issue; handled as uncertainty/hygiene
    "SCR-003": (("approval_delegate_drain", 0.55),),
    # Scanner categories
    "reentrancy": (("reentrancy_callback", 0.60),),
    "access-control": (("access_control_hijack", 0.45),),
    "authentication": (("access_control_hijack", 0.50),),
    "secrets": (("access_control_hijack", 0.50),),
    "delegatecall": (("approval_delegate_drain", 0.55),),
    "token-approval": (("approval_delegate_drain", 0.55),),
    "selfdestruct": (("atomic_constructor_attack", 0.45),),
    # Protocol-agnostic behavioral features
    "single_tx_borrow_repay": (("flash_loan_manipulation", 0.55),),
    "atomic_arbitrage_drain": (("flash_loan_manipulation", 0.45), ("oracle_manipulation", 0.30)),
    "liquidity_imbalance": (("flash_loan_manipulation", 0.30), ("oracle_manipulation", 0.25)),
    "flash_loan_voting": (("governance_bypass", 0.72), ("flash_loan_manipulation", 0.40)),
    "quorum_bypass": (("governance_bypass", 0.65),),
    "timelock_bypass": (("governance_bypass", 0.60), ("access_control_hijack", 0.25)),
    "proposal_hijack": (("governance_bypass", 0.65),),
    "emergency_execute_abuse": (("governance_bypass", 0.55), ("access_control_hijack", 0.35)),
    "read_only_reentrancy": (("reentrancy_callback", 0.68),),
    "external_call_before_state_update": (("reentrancy_callback", 0.55),),
    "callback_state_desync": (("reentrancy_callback", 0.55),),
    "compiler_reentrancy_lock_bug": (("reentrancy_callback", 0.70),),
    "spot_price_oracle": (("oracle_manipulation", 0.60),),
    "amm_reserve_manipulation": (("oracle_manipulation", 0.62),),
    "stale_oracle_price": (("oracle_manipulation", 0.50),),
    "low_liquidity_mark_price": (("oracle_manipulation", 0.55),),
    "price_skew_collateral_borrow": (("oracle_manipulation", 0.60),),
    "missing_auth": (("access_control_hijack", 0.60),),
    "uninitialized_proxy": (("access_control_hijack", 0.68),),
    "initializer_hijack": (("access_control_hijack", 0.72), ("bridge_validator_compromise", 0.25)),
    "privilege_escalation": (("access_control_hijack", 0.62),),
    "key_leak": (("access_control_hijack", 0.60),),
    "unlimited_approval": (("approval_delegate_drain", 0.50),),
    "permit_phishing": (("approval_delegate_drain", 0.68),),
    "arbitrary_transfer_from": (("approval_delegate_drain", 0.65),),
    "donation_attack": (("accounting_share_inflation", 0.68),),
    "share_inflation": (("accounting_share_inflation", 0.70),),
    "erc4626_rounding": (("accounting_share_inflation", 0.58),),
    "liquidation_invariant_break": (("accounting_share_inflation", 0.62),),
    "health_factor_desync": (("accounting_share_inflation", 0.55),),
    "conservation_violation": (("accounting_share_inflation", 0.45),),
    "validator_compromise": (("bridge_validator_compromise", 0.78),),
    "multisig_quorum_compromise": (("bridge_validator_compromise", 0.75),),
    "merkle_proof_bypass": (("bridge_validator_compromise", 0.72),),
    "forged_cross_chain_message": (("bridge_validator_compromise", 0.75),),
    "zero_root_acceptance": (("bridge_validator_compromise", 0.75),),
    "bridge_drain": (("bridge_validator_compromise", 0.65),),
    "ephemeral_contract": (("atomic_constructor_attack", 0.50),),
}

# Benign-indicator suppression codes (reduce false positives when no exploit vector fires)
_BENIGN_SUPPRESSORS: frozenset[str] = frozenset({
    "BENIGN_FACTORY_DEPLOYMENT",
    "KNOWN_BENIGN_CODE_HASH",
    "ESTABLISHED_DEPLOYER_STANDARD_PROXY",
    "ESTABLISHED_DEPLOYER_STANDARD_GOVERNANCE",
    "EIP1167_MINIMAL_PROXY",
    "STANDARD_ERC20_NO_CALLBACK",
    "STANDARD_NFT_NO_EXPLOIT_COMBO",
})

# Weak contextual signals that alone justify abstention rather than strong attribution
_CONTEXT_ONLY_SIGNALS: frozenset[str] = frozenset({
    "TARGETS_DEFI_PROTOCOL",
    "TARGETS_MULTIPLE_PROTOCOLS",
    "FRESH_DEPLOYER",
    "RISKY_FACTORY_ORIGIN",
    "UNKNOWN_ANOMALOUS_BEHAVIOR",
    "novel_anomaly",
    "unclassified_drain",
})


def _extract_signal_code(item: Any) -> str:
    if isinstance(item, str):
        return item.strip()
    if isinstance(item, Mapping):
        for key in ("code", "rule_id", "category", "signal", "name"):
            val = item.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    for attr in ("code", "rule_id", "category"):
        val = getattr(item, attr, None)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def _lookup_signal_weights(code: str) -> tuple[tuple[str, float], ...] | None:
    if code in SIGNAL_WEIGHTS:
        return SIGNAL_WEIGHTS[code]
    upper = code.upper()
    if upper in SIGNAL_WEIGHTS:
        return SIGNAL_WEIGHTS[upper]
    lower = code.lower().replace("-", "_").replace(" ", "_")
    if lower in SIGNAL_WEIGHTS:
        return SIGNAL_WEIGHTS[lower]
    low_dash = code.lower()
    if low_dash in SIGNAL_WEIGHTS:
        return SIGNAL_WEIGHTS[low_dash]
    return None


def _finalize_assessments(
    scores: dict[str, float],
    evidence_map: dict[str, list[str]],
    *,
    unmatched_signals: Sequence[str] = (),
    context_signals: Sequence[str] = (),
    min_confidence: float = 0.25,
    extra_uncertainty: Sequence[str] = (),
) -> list[VectorAssessment]:
    assessments: list[VectorAssessment] = []
    for vid, raw_score in scores.items():
        if raw_score < min_confidence:
            continue
        conf = _clamp_confidence(min(0.97, raw_score))
        reasons: list[str] = list(extra_uncertainty)
        if conf < 0.55:
            reasons.append("moderate_signal_strength_requires_on_chain_verification")
        if unmatched_signals:
            reasons.append(f"unmapped_signals_present:{','.join(sorted(set(unmatched_signals))[:5])}")
        assessments.append(
            VectorAssessment(
                vector_id=vid,
                confidence=conf,
                supporting_signals=tuple(evidence_map.get(vid, ())),
                uncertainty_reasons=tuple(reasons),
                primary=False,
            )
        )

    assessments.sort(key=lambda a: (-a.confidence, a.vector_id))

    if not assessments:
        all_unknown_sigs = tuple(dict.fromkeys([*unmatched_signals, *context_signals]))
        reasons = ["no_known_attack_vector_matched_threshold"]
        if extra_uncertainty:
            reasons.extend(extra_uncertainty)
        if all_unknown_sigs:
            conf = 0.35 if unmatched_signals else 0.25
        else:
            conf = 0.15
            reasons.append("insufficient_signals_supplied")
        return [
            VectorAssessment(
                vector_id="unknown_anomalous_behavior",
                confidence=conf,
                supporting_signals=all_unknown_sigs or ("insufficient_signal_match",),
                uncertainty_reasons=tuple(dict.fromkeys(reasons)),
                primary=True,
            )
        ]

    top = assessments[0]
    assessments[0] = VectorAssessment(
        vector_id=top.vector_id,
        confidence=top.confidence,
        supporting_signals=top.supporting_signals,
        uncertainty_reasons=top.uncertainty_reasons,
        primary=True,
    )
    return assessments


def normalize_signals(
    signals: Iterable[Any],
    *,
    min_confidence: float = 0.25,
    extra_uncertainty: Sequence[str] = (),
) -> list[VectorAssessment]:
    """Map arbitrary signal codes, dicts, or objects to scored ``VectorAssessment``s.

    Always returns at least one assessment; falls back explicitly to
    ``unknown_anomalous_behavior`` when signals don't match known vectors.
    """
    scores: dict[str, float] = {}
    evidence_map: dict[str, list[str]] = {}
    unmatched: list[str] = []
    context_sigs: list[str] = []
    has_benign_marker = False

    for raw in signals:
        code = _extract_signal_code(raw)
        if not code:
            continue
        if code in _BENIGN_SUPPRESSORS:
            has_benign_marker = True
            continue
        if code in _CONTEXT_ONLY_SIGNALS:
            context_sigs.append(code)
            continue
        weights = _lookup_signal_weights(code)
        if weights is None:
            unmatched.append(code)
            continue
        if not weights:
            # Known hygiene-only signal (e.g., SOL-007)
            continue
        for vid, w in weights:
            # Diminishing-returns combination: 1 - (1 - s) * (1 - w)
            prev = scores.get(vid, 0.0)
            scores[vid] = 1.0 - (1.0 - prev) * (1.0 - w)
            evidence_map.setdefault(vid, []).append(code)

    uncertainty = list(extra_uncertainty)
    if has_benign_marker and not scores:
        uncertainty.append("benign_deployment_markers_present")
    return _finalize_assessments(
        scores,
        evidence_map,
        unmatched_signals=unmatched,
        context_signals=context_sigs,
        min_confidence=min_confidence,
        extra_uncertainty=uncertainty,
    )


def _parse_watchdog_attack_vectors(
    raw_vectors: Sequence[Any],
    *,
    extra_uncertainty: Sequence[str] = (),
) -> list[VectorAssessment]:
    parsed: list[VectorAssessment] = []
    for item in raw_vectors:
        if not isinstance(item, Mapping):
            continue
        vid = str(item.get("vector") or item.get("vector_id") or "unknown_anomalous_behavior")
        if "confidence" in item and isinstance(item["confidence"], (int, float)) and not isinstance(item["confidence"], bool):
            conf = float(item["confidence"])
        elif "score" in item and isinstance(item["score"], (int, float)) and not isinstance(item["score"], bool):
            raw_score = float(item["score"])
            conf = raw_score / 100.0 if raw_score > 1.0 else raw_score
        else:
            conf = 0.5
        ev_raw = item.get("evidence") or item.get("supporting_signals") or ()
        evidence = tuple(str(e) for e in ev_raw if str(e))
        unc_raw = item.get("uncertainty_reasons") or ()
        unc = tuple(dict.fromkeys([*(str(u) for u in unc_raw if str(u)), *extra_uncertainty]))
        parsed.append(
            VectorAssessment(
                vector_id=vid,
                confidence=min(0.97, max(0.0, conf)),
                supporting_signals=evidence,
                uncertainty_reasons=unc,
                primary=False,
            )
        )
    return parsed


def assess_from_watchdog(alert: Any) -> list[VectorAssessment]:
    """Map a ``WatchdogAlert`` instance or serialized alert dict to assessments."""
    if hasattr(alert, "to_dict"):
        data = alert.to_dict()
    elif isinstance(alert, Mapping):
        data = alert
    else:
        raise TypeError(f"Expected WatchdogAlert or mapping, got {type(alert).__name__}")

    triage = data.get("triage") or {}
    deep = data.get("deep") or {}
    features = data.get("features") or {}
    signals: list[Any] = list(triage.get("signals") or ())
    signals.extend(deep.get("funding_risk_signals") or ())

    triage_label = str(triage.get("label") or "").upper()
    final_label = str(deep.get("final_label") or triage_label).upper()

    uncertainty: list[str] = []
    for src in (triage, deep):
        for r in src.get("uncertainty_reasons") or ():
            rs = str(r).strip()
            if rs and rs not in uncertainty:
                uncertainty.append(rs)
    if deep.get("fork_simulation", {}).get("status") in {"unavailable", "error", "skipped"}:
        uncertainty.append("fork_simulation_not_completed")

    existing_codes = {_extract_signal_code(s) for s in signals}
    has_benign_suppressor = bool(existing_codes & _BENIGN_SUPPRESSORS)

    # When Watchdog yields BENIGN (e.g. ESTABLISHED_DEPLOYER_STANDARD_PROXY dampening),
    # do NOT escalate raw opcodes like HAS_DELEGATECALL_CUSTOM into exploit vectors.
    if final_label == "BENIGN":
        benign_markers = tuple(sorted(existing_codes & _BENIGN_SUPPRESSORS))
        reasons = list(dict.fromkeys([
            "triage_label_benign",
            "benign_verdict_suppressed_risk_vectors",
            *(["benign_deployment_markers_present"] if has_benign_suppressor else []),
            *uncertainty,
        ]))
        return [
            VectorAssessment(
                vector_id="unknown_anomalous_behavior",
                confidence=0.1,
                supporting_signals=benign_markers or ("benign_verdict",),
                uncertainty_reasons=tuple(reasons),
                primary=True,
            )
        ]

    # Supplement from raw bytecode feature flags when signal codes are absent
    if features.get("matched_flashloan_selectors") and "FLASHLOAN_CALLBACK" not in existing_codes:
        signals.append("FLASHLOAN_CALLBACK")
    if features.get("has_selfdestruct") and "HAS_SELFDESTRUCT" not in existing_codes:
        signals.append("HAS_SELFDESTRUCT")
    if (
        features.get("has_delegatecall")
        and not features.get("is_eip1167_minimal_proxy")
        and not has_benign_suppressor
        and "HAS_DELEGATECALL_CUSTOM" not in existing_codes
    ):
        signals.append("HAS_DELEGATECALL_CUSTOM")

    if final_label == "WATCH" and not any(
        _lookup_signal_weights(_extract_signal_code(s)) for s in signals
    ):
        uncertainty.append("triage_label_watch")

    sig_assessments = normalize_signals(signals, extra_uncertainty=uncertainty)

    # Natively consume Watchdog v2 explicit attack_vectors from deep/triage
    explicit_raw: list[Any] = []
    if deep.get("attack_vectors"):
        explicit_raw.extend(deep["attack_vectors"])
    elif triage.get("attack_vectors"):
        explicit_raw.extend(triage["attack_vectors"])

    if explicit_raw:
        explicit_assessments = _parse_watchdog_attack_vectors(explicit_raw, extra_uncertainty=uncertainty)
        if explicit_assessments:
            return merge_assessments(explicit_assessments, sig_assessments)

    return sig_assessments


def assess_from_scanner(report: Any) -> list[VectorAssessment]:
    """Map a ``ScanReport`` instance or serialized scan-report/1 dict to assessments."""
    if hasattr(report, "to_dict"):
        data = report.to_dict()
    elif isinstance(report, Mapping):
        data = report
    else:
        raise TypeError(f"Expected ScanReport or mapping, got {type(report).__name__}")

    findings = data.get("findings") or ()
    signals: list[str] = []
    for finding in findings:
        rule_id = _extract_signal_code(finding)
        if rule_id:
            signals.append(rule_id)
        if isinstance(finding, Mapping):
            cat = finding.get("category")
            if isinstance(cat, str) and cat.strip() and cat.strip() != rule_id:
                if _lookup_signal_weights(rule_id) is None:
                    signals.append(cat.strip())

    uncertainty: list[str] = ["static_analysis_only_runtime_exploitability_unverified"]
    return normalize_signals(signals, extra_uncertainty=uncertainty)


def assess_from_features(
    features: Mapping[str, Any],
    *,
    extra_uncertainty: Sequence[str] = (),
) -> list[VectorAssessment]:
    """Map a dict of boolean/numeric behavioral features to ``VectorAssessment``s."""
    active_signals: list[str] = []
    for key, value in features.items():
        if isinstance(value, bool):
            if value:
                active_signals.append(key)
        elif isinstance(value, (int, float)) and not isinstance(value, bool):
            if value > 0:
                active_signals.append(key)
    return normalize_signals(active_signals, extra_uncertainty=extra_uncertainty)


def merge_assessments(*groups: Sequence[VectorAssessment]) -> list[VectorAssessment]:
    """Combine assessments from multiple detectors, preserving highest confidence."""
    best: dict[str, VectorAssessment] = {}
    for group in groups:
        for item in group:
            existing = best.get(item.vector_id)
            if existing is None:
                best[item.vector_id] = item
                continue
            combined_sigs = tuple(dict.fromkeys([*existing.supporting_signals, *item.supporting_signals]))
            combined_unc = tuple(dict.fromkeys([*existing.uncertainty_reasons, *item.uncertainty_reasons]))
            # Combine confidence deterministically via noisy-OR capped at 0.99
            conf = min(0.99, 1.0 - (1.0 - existing.confidence) * (1.0 - item.confidence))
            best[item.vector_id] = VectorAssessment(
                vector_id=item.vector_id,
                confidence=max(existing.confidence, item.confidence, conf),
                supporting_signals=combined_sigs,
                uncertainty_reasons=combined_unc,
                primary=False,
            )

    # Drop explicit unknown if a concrete vector was found with confidence >= 0.40
    concrete = [v for v in best.values() if not v.is_unknown and v.confidence >= 0.40]
    chosen = concrete if concrete else list(best.values())
    if not chosen:
        return [
            VectorAssessment(
                vector_id="unknown_anomalous_behavior",
                confidence=0.15,
                supporting_signals=("insufficient_signal_match",),
                uncertainty_reasons=("no_assessments_provided",),
                primary=True,
            )
        ]
    chosen.sort(key=lambda a: (-a.confidence, a.vector_id))
    top = chosen[0]
    chosen[0] = VectorAssessment(
        vector_id=top.vector_id,
        confidence=top.confidence,
        supporting_signals=top.supporting_signals,
        uncertainty_reasons=top.uncertainty_reasons,
        primary=True,
    )
    return chosen
