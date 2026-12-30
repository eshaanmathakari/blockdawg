"""BlockDawg v0.5 Continual Intelligence core package (pure Python 3.12 stdlib).

Shared immutable contracts, SHA-256 content pinning, anti-self-reinforcing
learning gates, and strict blind zero-leakage feature extraction.
"""

from __future__ import annotations

from intelligence.contracts import (
    ADJUDICATION_DECISIONS,
    ADJUDICATION_SCHEMA_VERSION,
    BUNDLE_STATUSES,
    DEGRADATION_ACTIONS,
    DEGRADATION_REPORT_SCHEMA_VERSION,
    DEGRADATION_SEVERITIES,
    ESCALATION_ROUTES,
    INTELLIGENCE_SCHEMA_VERSION,
    LEARNING_STATUSES,
    MEMORY_ADJUDICATION_STATUSES,
    MEMORY_ENTRY_SCHEMA_VERSION,
    MEMORY_KINDS,
    MEMORY_PROVENANCES,
    MODALITY_NAMES,
    MODEL_BUNDLE_SCHEMA_VERSION,
    PROVENANCE_CLASSES,
    RESEARCH_DOC_SCHEMA_VERSION,
    SUBSYSTEM_LABELS,
    AdjudicationRecord,
    ClaimRecord,
    DegradationEvent,
    DegradationReport,
    DisagreementReport,
    IntelligenceSubsystem,
    IntelligenceVerdict,
    LearningCandidate,
    ModelBundleManifest,
    PairwiseDissent,
    ResearchDocument,
    SemanticMemoryEntry,
    SignalObservation,
    SubsystemVerdict,
    VerificationReport,
    build_intelligence_verdict,
    canonical_json,
    sha256_canonical,
    validate_exact_decimal_str,
    validate_non_negative_float,
    validate_unit_float,
)
from intelligence.features import (
    DEFAULT_FORBIDDEN_TERMS,
    FORBIDDEN_LEAKAGE_KEYS,
    assert_blind_observation_clean,
    extract_signal_from_corpus_record,
    extract_signal_from_envelopes,
    extract_signal_from_watchdog_features,
    sanitize_blind_observation,
)

__all__ = [
    # Schema versions & constants
    "INTELLIGENCE_SCHEMA_VERSION",
    "RESEARCH_DOC_SCHEMA_VERSION",
    "MEMORY_ENTRY_SCHEMA_VERSION",
    "ADJUDICATION_SCHEMA_VERSION",
    "MODEL_BUNDLE_SCHEMA_VERSION",
    "DEGRADATION_REPORT_SCHEMA_VERSION",
    "MODALITY_NAMES",
    "SUBSYSTEM_LABELS",
    "ESCALATION_ROUTES",
    "PROVENANCE_CLASSES",
    "MEMORY_KINDS",
    "MEMORY_PROVENANCES",
    "MEMORY_ADJUDICATION_STATUSES",
    "ADJUDICATION_DECISIONS",
    "LEARNING_STATUSES",
    "BUNDLE_STATUSES",
    "DEGRADATION_SEVERITIES",
    "DEGRADATION_ACTIONS",
    # Helpers
    "canonical_json",
    "sha256_canonical",
    "validate_unit_float",
    "validate_non_negative_float",
    "validate_exact_decimal_str",
    # Contracts & protocols
    "SignalObservation",
    "SubsystemVerdict",
    "ClaimRecord",
    "VerificationReport",
    "PairwiseDissent",
    "DisagreementReport",
    "IntelligenceVerdict",
    "build_intelligence_verdict",
    "ResearchDocument",
    "SemanticMemoryEntry",
    "AdjudicationRecord",
    "LearningCandidate",
    "ModelBundleManifest",
    "DegradationEvent",
    "DegradationReport",
    "IntelligenceSubsystem",
    # Blind feature extraction & auditing
    "FORBIDDEN_LEAKAGE_KEYS",
    "DEFAULT_FORBIDDEN_TERMS",
    "sanitize_blind_observation",
    "extract_signal_from_corpus_record",
    "extract_signal_from_watchdog_features",
    "extract_signal_from_envelopes",
    "assert_blind_observation_clean",
    # Lazy-exported core subsystems & orchestrator
    "StatisticalIntelligence",
    "GraphIntelligence",
    "TemporalIntelligence",
    "DeterministicIntelligence",
    "DisagreementEngine",
    "ThreeTierLLMIntelligence",
    "SpecializedSmallModel",
    "IndependentReasoningVerifier",
    "ResearchIngestor",
    "LongTermSemanticMemory",
    "StratifiedReplayBuffer",
    "DegradationDetector",
    "OfflinePromotionGate",
    "ModelRegistry",
    "ContinuousLearningLoop",
    "IntelligencePipeline",
]

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "StatisticalIntelligence": ("intelligence.statistical", "StatisticalIntelligence"),
    "GraphIntelligence": ("intelligence.graph_intel", "GraphIntelligence"),
    "TemporalIntelligence": ("intelligence.temporal", "TemporalIntelligence"),
    "DeterministicIntelligence": ("intelligence.deterministic", "DeterministicIntelligence"),
    "DisagreementEngine": ("intelligence.disagreement", "DisagreementEngine"),
    "ThreeTierLLMIntelligence": ("intelligence.llm_router", "ThreeTierLLMIntelligence"),
    "SpecializedSmallModel": ("intelligence.llm_router", "SpecializedSmallModel"),
    "IndependentReasoningVerifier": ("intelligence.verifier", "IndependentReasoningVerifier"),
    "ResearchIngestor": ("intelligence.research", "ResearchIngestor"),
    "LongTermSemanticMemory": ("intelligence.memory", "LongTermSemanticMemory"),
    "StratifiedReplayBuffer": ("intelligence.model_registry", "StratifiedReplayBuffer"),
    "DegradationDetector": ("intelligence.model_registry", "DegradationDetector"),
    "OfflinePromotionGate": ("intelligence.model_registry", "OfflinePromotionGate"),
    "ModelRegistry": ("intelligence.model_registry", "ModelRegistry"),
    "ContinuousLearningLoop": ("intelligence.learning_loop", "ContinuousLearningLoop"),
    "IntelligencePipeline": ("intelligence.pipeline", "IntelligencePipeline"),
}


def __getattr__(name: str):
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr_name = target
    import importlib

    module = importlib.import_module(module_name)
    value = getattr(module, attr_name)
    globals()[name] = value
    return value
