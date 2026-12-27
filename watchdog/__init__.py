"""BlockDawg real-time blue-team contract deployment watchdog."""

from .evm_adapter import CHAIN_CONFIGS, EvmChainAdapter, EvmRpcClient, EvmRpcError, redact_url, resolve_rpc_urls
from .models import (
    SCHEMA_VERSION,
    VERDICT_LEVELS,
    AlertSink,
    BytecodeFeatures,
    ChainAdapter,
    DeepVerification,
    DeploymentEvent,
    RiskSignal,
    Scorer,
    TriageVerdict,
    WatchdogAlert,
    build_alert,
    canonical_json,
    sha256_hex,
    verdict_rank,
)
from .sinks import JsonlSink, StdoutSink, WebhookSink

__all__ = [
    "CHAIN_CONFIGS",
    "SCHEMA_VERSION",
    "VERDICT_LEVELS",
    "AlertSink",
    "BytecodeFeatures",
    "ChainAdapter",
    "DeepVerification",
    "DeploymentEvent",
    "EvmChainAdapter",
    "EvmRpcClient",
    "EvmRpcError",
    "JsonlSink",
    "RiskSignal",
    "Scorer",
    "StdoutSink",
    "TriageVerdict",
    "WatchdogAlert",
    "WebhookSink",
    "build_alert",
    "canonical_json",
    "redact_url",
    "resolve_rpc_urls",
    "sha256_hex",
    "verdict_rank",
]
