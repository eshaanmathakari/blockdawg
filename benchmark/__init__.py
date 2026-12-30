"""BlockDawg Phase 4 — Blind Investigation Benchmark.

Pure Python 3.12 stdlib benchmark suite providing:
  - Deterministic, hash-seeded, disjoint protocol-family partitions
    (``dev``, ``val``, ``sealed`` hash-locked, ``prospective`` template)
  - Exact-denominator metrics with Wilson & seeded bootstrap 95% CIs
  - Strict chronological cutoff isolation & temporal leakage detection
  - Pluggable ``InvestigatorAdapter`` harness + ``DeterministicBaselineAdapter``
  - Content-pinned ``BenchmarkScorecard`` (``blind-investigation-scorecard/1``)
"""

from __future__ import annotations

from benchmark.metrics import (
    bootstrap_ci_95,
    compute_f1_metric,
    compute_financial_error,
    compute_scorecard_metrics,
    continuous_metric,
    detect_case_leakage,
    proportion_metric,
    wilson_ci_95,
)
from benchmark.partitions import (
    CONTAMINATION_AND_PRETRAINING_LIMITATIONS,
    DEFAULT_MANIFEST_PATH,
    DEFAULT_SEED,
    HISTORICAL_PARTITIONS,
    MANIFEST_SCHEMA_VERSION,
    PARTITION_NAMES,
    PARTITION_SCHEMA_VERSION,
    PARTITION_TARGETS,
    PROSPECTIVE_CUTOFF_DATE,
    PROSPECTIVE_PARTITION_TEMPLATE,
    assign_partitions,
    build_benchmark_manifest,
    build_related_groups,
    compute_manifest_sha256,
    compute_partition_sha256,
    load_benchmark_manifest,
    verify_benchmark_manifest,
    verify_disjoint_partitions,
    write_benchmark_manifest,
)
from benchmark.runner import (
    build_benchmark_case,
    evaluate_single_case,
    run_benchmark,
)
from benchmark.scorecard import (
    SCORECARD_SCHEMA_VERSION,
    BenchmarkCaseInput,
    BenchmarkScorecard,
    DeterministicBaselineAdapter,
    GroundTruthBundle,
    InvestigatorAdapter,
    InvestigatorPrediction,
    PredictedAttribution,
    PredictedClaim,
    build_scorecard,
)

__all__ = [
    "BenchmarkCaseInput",
    "BenchmarkScorecard",
    "CONTAMINATION_AND_PRETRAINING_LIMITATIONS",
    "DEFAULT_MANIFEST_PATH",
    "DEFAULT_SEED",
    "DeterministicBaselineAdapter",
    "GroundTruthBundle",
    "HISTORICAL_PARTITIONS",
    "InvestigatorAdapter",
    "InvestigatorPrediction",
    "MANIFEST_SCHEMA_VERSION",
    "PARTITION_NAMES",
    "PARTITION_SCHEMA_VERSION",
    "PARTITION_TARGETS",
    "PROSPECTIVE_CUTOFF_DATE",
    "PROSPECTIVE_PARTITION_TEMPLATE",
    "PredictedAttribution",
    "PredictedClaim",
    "SCORECARD_SCHEMA_VERSION",
    "assign_partitions",
    "bootstrap_ci_95",
    "build_benchmark_case",
    "build_benchmark_manifest",
    "build_related_groups",
    "build_scorecard",
    "compute_f1_metric",
    "compute_financial_error",
    "compute_manifest_sha256",
    "compute_partition_sha256",
    "compute_scorecard_metrics",
    "continuous_metric",
    "detect_case_leakage",
    "evaluate_single_case",
    "load_benchmark_manifest",
    "proportion_metric",
    "run_benchmark",
    "verify_benchmark_manifest",
    "verify_disjoint_partitions",
    "wilson_ci_95",
    "write_benchmark_manifest",
]
