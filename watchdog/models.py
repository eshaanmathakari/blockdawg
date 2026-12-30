"""Shared immutable data models and protocols for BlockDawg Watchdog.

Pure Python 3.12 standard library only. Monetary amounts are represented as
exact integer strings (wei), never binary floats.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
import hashlib
import json
import time
from typing import Any, Protocol, runtime_checkable

SCHEMA_VERSION = "watchdog-alert/1"
VERDICT_LEVELS = ("BENIGN", "WATCH", "SUSPICIOUS", "CRITICAL")
_VERDICT_RANKS = {level: idx for idx, level in enumerate(VERDICT_LEVELS)}

COVERAGE_STATUSES = ("complete", "partial", "unavailable")
VERIFICATION_MODES = ("contextual_only", "anvil_state_probe", "fork_call_simulated")


def verdict_rank(label: str) -> int:
    """Return ordinal severity rank for a verdict label."""
    if label not in _VERDICT_RANKS:
        raise ValueError(f"Unknown verdict label {label!r}; expected one of {VERDICT_LEVELS}")
    return _VERDICT_RANKS[label]


def canonical_json(obj: Any) -> bytes:
    """Serialize obj deterministically to UTF-8 JSON bytes."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def sha256_hex(obj: Any) -> str:
    """Return lowercase hex SHA-256 digest of the canonical JSON of obj."""
    return hashlib.sha256(canonical_json(obj)).hexdigest()


@dataclass(frozen=True)
class CoverageGap:
    """Explicit record of an RPC, receipt, bytecode, or log observation failure."""

    chain: str
    block_number: int | None
    stage: str
    error_type: str
    error_message: str
    timestamp: int
    tx_hash: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "chain": self.chain,
            "block_number": self.block_number,
            "stage": self.stage,
            "error_type": self.error_type,
            "error_message": self.error_message,
            "timestamp": self.timestamp,
        }
        if self.tx_hash is not None:
            payload["tx_hash"] = self.tx_hash
        return payload


@dataclass(frozen=True)
class CoverageReport:
    """First-class accounting of observation coverage across a scan or watch session."""

    chain: str
    blocks_attempted: int
    blocks_observed: int
    blocks_failed: int
    coverage_status: str
    gaps: tuple[CoverageGap, ...] = ()

    def __post_init__(self) -> None:
        if self.coverage_status not in COVERAGE_STATUSES:
            raise ValueError(
                f"Invalid coverage_status {self.coverage_status!r}; expected one of {COVERAGE_STATUSES}"
            )

    @property
    def coverage_pct(self) -> float:
        if self.blocks_attempted <= 0:
            return 100.0 if self.coverage_status == "complete" else 0.0
        return round((self.blocks_observed / self.blocks_attempted) * 100.0, 2)

    @property
    def is_complete(self) -> bool:
        return self.coverage_status == "complete" and self.blocks_failed == 0 and len(self.gaps) == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "chain": self.chain,
            "blocks_attempted": self.blocks_attempted,
            "blocks_observed": self.blocks_observed,
            "blocks_failed": self.blocks_failed,
            "coverage_status": self.coverage_status,
            "coverage_pct": self.coverage_pct,
            "complete": self.is_complete,
            "gap_count": len(self.gaps),
            "gaps": [g.to_dict() for g in self.gaps],
        }


def build_coverage_report(
    chain: str,
    blocks_attempted: int,
    blocks_failed: int,
    gaps: Sequence[CoverageGap],
    *,
    blocks_observed: int | None = None,
) -> CoverageReport:
    """Build a consistent CoverageReport with derived coverage_status."""
    attempted = max(0, int(blocks_attempted))
    failed = max(0, min(attempted, int(blocks_failed)))
    observed = (
        max(0, attempted - failed)
        if blocks_observed is None
        else max(0, min(attempted, int(blocks_observed)))
    )
    if attempted == 0:
        status = "complete" if not gaps else "partial"
    elif observed == 0 and failed > 0:
        status = "unavailable"
    elif failed > 0 or len(gaps) > 0:
        status = "partial"
    else:
        status = "complete"
    return CoverageReport(
        chain=chain,
        blocks_attempted=attempted,
        blocks_observed=observed,
        blocks_failed=failed,
        coverage_status=status,
        gaps=tuple(gaps),
    )


def summarize_coverage(report: CoverageReport, suspicious_count: int) -> str:
    """Format an unambiguous plain-English coverage & observation statement."""
    if report.coverage_status == "complete":
        return (
            f"Coverage complete ({report.blocks_observed}/{report.blocks_attempted} blocks observed, "
            f"0 failed, 0 gaps): observed {suspicious_count} suspicious deployment(s) with 100% coverage."
        )
    if report.coverage_status == "unavailable":
        return (
            f"COVERAGE WARNING [UNAVAILABLE] ({report.blocks_observed}/{report.blocks_attempted} blocks observed, "
            f"{report.blocks_failed} failed, {len(report.gaps)} gap(s)): "
            f"observed {suspicious_count} suspicious deployment(s) with UNAVAILABLE coverage "
            f"({report.blocks_failed} block(s) unobserved)."
        )
    return (
        f"COVERAGE WARNING [PARTIAL] ({report.blocks_observed}/{report.blocks_attempted} blocks observed, "
        f"{report.blocks_failed} failed, {len(report.gaps)} gap(s)): "
        f"observed {suspicious_count} suspicious deployment(s) with PARTIAL coverage "
        f"({report.blocks_failed} block(s) unobserved)."
    )


def make_coverage_gap(
    chain: str,
    block_number: int | None,
    stage: str,
    error_type: str,
    error_message: str,
    *,
    tx_hash: str | None = None,
    timestamp: int | None = None,
) -> CoverageGap:
    """Convenience constructor populating current UTC unix timestamp when omitted."""
    return CoverageGap(
        chain=chain,
        block_number=block_number,
        stage=stage,
        error_type=error_type,
        error_message=error_message[:500],
        timestamp=int(time.time()) if timestamp is None else int(timestamp),
        tx_hash=tx_hash,
    )


@dataclass(frozen=True)
class DeploymentEvent:
    """Normalized on-chain contract deployment record."""

    chain: str
    chain_id: int
    block_number: int
    block_timestamp: int
    tx_hash: str
    tx_index: int
    deployer: str
    contract_address: str
    creation_bytecode: str
    deployed_bytecode: str
    deployer_nonce: int | None = None
    deployer_balance_wei: str | None = None
    deploy_status: int = 1
    deploy_gas_used: int = 0
    deploy_logs: tuple[dict[str, Any], ...] = ()
    is_factory_clone: bool = False
    factory_address: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "chain": self.chain,
            "chain_id": self.chain_id,
            "block_number": self.block_number,
            "block_timestamp": self.block_timestamp,
            "tx_hash": self.tx_hash,
            "tx_index": self.tx_index,
            "deployer": self.deployer,
            "contract_address": self.contract_address,
            "creation_bytecode": self.creation_bytecode,
            "deployed_bytecode": self.deployed_bytecode,
            "deployer_nonce": self.deployer_nonce,
            "deployer_balance_wei": self.deployer_balance_wei,
            "deploy_status": self.deploy_status,
            "deploy_gas_used": self.deploy_gas_used,
            "deploy_logs": list(self.deploy_logs),
            "is_factory_clone": self.is_factory_clone,
            "factory_address": self.factory_address,
        }


@dataclass(frozen=True)
class BytecodeFeatures:
    """Static structural and semantic features extracted from creation and deployed EVM bytecode."""

    code_sha256: str
    code_size: int
    creation_size: int
    embedded_addresses: tuple[str, ...]
    selectors: tuple[str, ...]
    matched_flashloan_selectors: tuple[str, ...]
    has_delegatecall: bool
    has_selfdestruct: bool
    has_create2: bool
    has_callcode: bool
    is_eip1167_minimal_proxy: bool
    proxy_target: str | None
    is_erc20_like: bool
    opcode_counts: dict[str, int]
    # Extended structural & multi-vector features (with defaults for backward compatibility)
    matched_governance_selectors: tuple[str, ...] = ()
    matched_oracle_selectors: tuple[str, ...] = ()
    matched_swap_selectors: tuple[str, ...] = ()
    matched_lending_vault_selectors: tuple[str, ...] = ()
    matched_access_control_selectors: tuple[str, ...] = ()
    matched_approval_selectors: tuple[str, ...] = ()
    matched_callback_selectors: tuple[str, ...] = ()
    has_eip1967_slot: bool = False
    has_delegatecall_with_storage: bool = False
    has_call_before_sstore: bool = False
    is_erc721_like: bool = False
    is_erc1155_like: bool = False
    call_density: float = 0.0
    creation_to_runtime_ratio: float = 0.0
    selector_cluster_tags: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "code_sha256": self.code_sha256,
            "code_size": self.code_size,
            "creation_size": self.creation_size,
            "embedded_addresses": list(self.embedded_addresses),
            "selectors": list(self.selectors),
            "matched_flashloan_selectors": list(self.matched_flashloan_selectors),
            "has_delegatecall": self.has_delegatecall,
            "has_selfdestruct": self.has_selfdestruct,
            "has_create2": self.has_create2,
            "has_callcode": self.has_callcode,
            "is_eip1167_minimal_proxy": self.is_eip1167_minimal_proxy,
            "proxy_target": self.proxy_target,
            "is_erc20_like": self.is_erc20_like,
            "opcode_counts": dict(self.opcode_counts),
            "matched_governance_selectors": list(self.matched_governance_selectors),
            "matched_oracle_selectors": list(self.matched_oracle_selectors),
            "matched_swap_selectors": list(self.matched_swap_selectors),
            "matched_lending_vault_selectors": list(self.matched_lending_vault_selectors),
            "matched_access_control_selectors": list(self.matched_access_control_selectors),
            "matched_approval_selectors": list(self.matched_approval_selectors),
            "matched_callback_selectors": list(self.matched_callback_selectors),
            "has_eip1967_slot": self.has_eip1967_slot,
            "has_delegatecall_with_storage": self.has_delegatecall_with_storage,
            "has_call_before_sstore": self.has_call_before_sstore,
            "is_erc721_like": self.is_erc721_like,
            "is_erc1155_like": self.is_erc1155_like,
            "call_density": self.call_density,
            "creation_to_runtime_ratio": self.creation_to_runtime_ratio,
            "selector_cluster_tags": list(self.selector_cluster_tags),
        }


@dataclass(frozen=True)
class RiskSignal:
    """Individual weighted signal contributing to a verdict."""

    code: str
    weight: int
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "weight": self.weight,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class TriageVerdict:
    """Fast deterministic Stage-1 triage verdict."""

    label: str
    score: int
    signals: tuple[RiskSignal, ...]
    matched_protocols: tuple[dict[str, str], ...]
    feature_vector: dict[str, int | bool | str]
    feature_sha256: str
    scorer_id: str
    # Extended multi-vector classification & uncertainty fields (backward compatible defaults)
    attack_vectors: tuple[dict[str, Any], ...] = ()
    confidence: float = 0.0
    uncertainty_reasons: tuple[str, ...] = ()
    defensible_actions: tuple[dict[str, Any], ...] = ()
    established_deployer_context: bool = False
    live_mainnet_calibration_note: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "score": self.score,
            "signals": [s.to_dict() for s in self.signals],
            "matched_protocols": [dict(p) for p in self.matched_protocols],
            "feature_vector": dict(self.feature_vector),
            "feature_sha256": self.feature_sha256,
            "scorer_id": self.scorer_id,
            "attack_vectors": [dict(v) for v in self.attack_vectors],
            "confidence": self.confidence,
            "uncertainty_reasons": list(self.uncertainty_reasons),
            "defensible_actions": [dict(a) for a in self.defensible_actions],
            "established_deployer_context": self.established_deployer_context,
            "live_mainnet_calibration_note": self.live_mainnet_calibration_note,
        }


@dataclass(frozen=True)
class ContextualVerification:
    """Stage-2 contextual enrichment and optional state-probe result.

    Explicitly records ``verification_mode`` and ``limitations`` so callers
    never confuse funding/balance observations with a proof of exploitability.
    """

    deployer_funders: tuple[dict[str, Any], ...]
    funding_risk_signals: tuple[RiskSignal, ...]
    target_protocols: tuple[dict[str, str], ...]
    deploy_tx_token_flows: tuple[dict[str, Any], ...]
    fork_simulation: dict[str, Any]
    final_label: str
    final_score: int
    summary: str
    verification_mode: str = "contextual_only"
    limitations: tuple[str, ...] = ()
    confidence: float = 0.0
    uncertainty_reasons: tuple[str, ...] = ()
    attack_vectors: tuple[dict[str, Any], ...] = ()
    defensible_actions: tuple[dict[str, Any], ...] = ()
    established_deployer_context: bool = False
    live_mainnet_calibration_note: str | None = None

    def __post_init__(self) -> None:
        if self.verification_mode not in VERIFICATION_MODES:
            raise ValueError(
                f"Invalid verification_mode {self.verification_mode!r}; expected one of {VERIFICATION_MODES}"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "deployer_funders": [dict(f) for f in self.deployer_funders],
            "funding_risk_signals": [s.to_dict() for s in self.funding_risk_signals],
            "target_protocols": [dict(p) for p in self.target_protocols],
            "deploy_tx_token_flows": [dict(f) for f in self.deploy_tx_token_flows],
            "fork_simulation": dict(self.fork_simulation),
            "final_label": self.final_label,
            "final_score": self.final_score,
            "summary": self.summary,
            "verification_mode": self.verification_mode,
            "limitations": list(self.limitations),
            "confidence": self.confidence,
            "uncertainty_reasons": list(self.uncertainty_reasons),
            "attack_vectors": [dict(v) for v in self.attack_vectors],
            "defensible_actions": [dict(a) for a in self.defensible_actions],
            "established_deployer_context": self.established_deployer_context,
            "live_mainnet_calibration_note": self.live_mainnet_calibration_note,
        }


# Backward-compatible alias for legacy imports.
DeepVerification = ContextualVerification


def _alert_body(
    version: str,
    deployment: DeploymentEvent,
    features: BytecodeFeatures,
    triage: TriageVerdict,
    deep: ContextualVerification | None,
) -> dict[str, Any]:
    return {
        "version": version,
        "deployment": deployment.to_dict(),
        "features": features.to_dict(),
        "triage": triage.to_dict(),
        "deep": deep.to_dict() if deep is not None else None,
    }


@dataclass(frozen=True)
class WatchdogAlert:
    """Top-level canonical alert emitted by BlockDawg Watchdog."""

    version: str
    deployment: DeploymentEvent
    features: BytecodeFeatures
    triage: TriageVerdict
    deep: ContextualVerification | None
    alert_sha256: str

    @property
    def contextual(self) -> ContextualVerification | None:
        """Honest alias for the Stage-2 contextual verification record."""
        return self.deep

    def to_dict(self) -> dict[str, Any]:
        body = _alert_body(
            self.version,
            self.deployment,
            self.features,
            self.triage,
            self.deep,
        )
        body["alertSha256"] = self.alert_sha256
        return body


def build_alert(
    deployment: DeploymentEvent,
    features: BytecodeFeatures,
    triage: TriageVerdict,
    deep: ContextualVerification | None = None,
    version: str = SCHEMA_VERSION,
) -> WatchdogAlert:
    """Construct a WatchdogAlert with a canonical alert_sha256 digest."""
    body = _alert_body(version, deployment, features, triage, deep)
    digest = sha256_hex(body)
    return WatchdogAlert(
        version=version,
        deployment=deployment,
        features=features,
        triage=triage,
        deep=deep,
        alert_sha256=digest,
    )


@runtime_checkable
class ChainAdapter(Protocol):
    """Protocol for chain-specific block/deployment ingestion adapters."""

    chain: str
    chain_id: int

    def get_latest_block(self) -> int:
        ...

    def get_block_deployments(self, block_number: int) -> list[DeploymentEvent]:
        ...


@runtime_checkable
class Scorer(Protocol):
    """Protocol for Stage-1 triage scorers."""

    scorer_id: str

    def score(self, event: DeploymentEvent, features: BytecodeFeatures) -> TriageVerdict:
        ...


@runtime_checkable
class AlertSink(Protocol):
    """Protocol for alert delivery sinks."""

    def emit(self, alert: WatchdogAlert) -> None:
        ...
