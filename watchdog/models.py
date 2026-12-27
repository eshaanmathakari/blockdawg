"""Shared immutable data models and protocols for BlockDawg Watchdog.

Pure Python 3.12 standard library only. Monetary amounts are represented as
exact integer strings (wei), never binary floats.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from typing import Any, Protocol, runtime_checkable

SCHEMA_VERSION = "watchdog-alert/1"
VERDICT_LEVELS = ("BENIGN", "WATCH", "SUSPICIOUS", "CRITICAL")
_VERDICT_RANKS = {level: idx for idx, level in enumerate(VERDICT_LEVELS)}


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
    """Static features extracted from creation and deployed EVM bytecode."""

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

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "score": self.score,
            "signals": [s.to_dict() for s in self.signals],
            "matched_protocols": [dict(p) for p in self.matched_protocols],
            "feature_vector": dict(self.feature_vector),
            "feature_sha256": self.feature_sha256,
            "scorer_id": self.scorer_id,
        }


@dataclass(frozen=True)
class DeepVerification:
    """Stage-2 enrichment and fork verification result."""

    deployer_funders: tuple[dict[str, Any], ...]
    funding_risk_signals: tuple[RiskSignal, ...]
    target_protocols: tuple[dict[str, str], ...]
    deploy_tx_token_flows: tuple[dict[str, Any], ...]
    fork_simulation: dict[str, Any]
    final_label: str
    final_score: int
    summary: str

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
        }


def _alert_body(
    version: str,
    deployment: DeploymentEvent,
    features: BytecodeFeatures,
    triage: TriageVerdict,
    deep: DeepVerification | None,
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
    deep: DeepVerification | None
    alert_sha256: str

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
    deep: DeepVerification | None = None,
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
