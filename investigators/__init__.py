"""BlockDawg Phase 5 — Evidence-Grounded AI Investigation & Controlled Ablations.

Pure Python 3.12 standard library core with zero paid API dependency.
"""

from __future__ import annotations

from investigators.ablation import (
    ABLATION_SCHEMA_VERSION,
    EvalCase,
    build_default_investigators,
    build_evaluation_suite,
    format_ablation_table,
    run_ablation,
)
from investigators.base import (
    INVESTIGATION_RESULT_VERSION,
    AttributionAssessment,
    BaseInvestigator,
    ContradictionResolution,
    InvestigationResult,
    StructuredClaim,
    build_investigation_result,
    compute_result_sha256,
    normalize_incident,
)
from investigators.combined import CombinedGraphAccountingInvestigator
from investigators.contradictions import resolve_contradictions
from investigators.deterministic import DeterministicInvestigator
from investigators.graph_assisted import TemporalGraphInvestigator, extract_graph_context
from investigators.local_llm import (
    LocalHTTPAdapter,
    LocalLLMAdapter,
    LocalLLMInvestigator,
    MLXLocalAdapter,
    OfflineExtractiveFallbackAdapter,
    select_local_adapter,
)
from investigators.retrieval import BM25Retriever, RetrievalOnlyInvestigator
from investigators.validator import (
    ValidationFilterResult,
    is_attribution_assertion,
    validate_and_filter_claims,
    validate_attribution_assessments,
)

__all__ = [
    # base
    "INVESTIGATION_RESULT_VERSION",
    "StructuredClaim",
    "AttributionAssessment",
    "ContradictionResolution",
    "InvestigationResult",
    "BaseInvestigator",
    "build_investigation_result",
    "compute_result_sha256",
    "normalize_incident",
    # validator
    "ValidationFilterResult",
    "validate_and_filter_claims",
    "validate_attribution_assessments",
    "is_attribution_assertion",
    # contradictions
    "resolve_contradictions",
    # investigators
    "DeterministicInvestigator",
    "BM25Retriever",
    "RetrievalOnlyInvestigator",
    "LocalLLMAdapter",
    "MLXLocalAdapter",
    "LocalHTTPAdapter",
    "OfflineExtractiveFallbackAdapter",
    "select_local_adapter",
    "LocalLLMInvestigator",
    "TemporalGraphInvestigator",
    "extract_graph_context",
    "CombinedGraphAccountingInvestigator",
    # ablation
    "ABLATION_SCHEMA_VERSION",
    "EvalCase",
    "build_default_investigators",
    "build_evaluation_suite",
    "run_ablation",
    "format_ablation_table",
]
