"""BlockDawg Phase 2 — Documented Historical Incident Corpus.

Pure Python 3.12 standard library package providing a versioned, SHA-256
content-pinned corpus of 100 real, publicly disclosed historical blockchain
security incidents (2016–2025) with strict scientific-honesty invariants.
"""

from __future__ import annotations

from corpus.loader import (
    convert_to_observatory_dict,
    get_incident,
    load_corpus,
    load_manifest,
)
from corpus.schema import (
    CANONICAL_VECTOR_IDS,
    CORPUS_MANIFEST_VERSION,
    CORPUS_RECORD_VERSION,
    CORPUS_VERSION,
    PROVENANCE_VALUES,
    TIER_EXPECTED_COUNTS,
    TIER_FILE_MAP,
    TIERS,
    canonical_json_bytes,
    compute_content_sha256,
    validate_record,
)
from corpus.validator import (
    ValidationIssue,
    ValidationReport,
    build_manifest_dict,
    check_duplicates,
    validate_corpus,
    write_manifest,
)

__all__ = [
    "CANONICAL_VECTOR_IDS",
    "CORPUS_MANIFEST_VERSION",
    "CORPUS_RECORD_VERSION",
    "CORPUS_VERSION",
    "PROVENANCE_VALUES",
    "TIER_EXPECTED_COUNTS",
    "TIER_FILE_MAP",
    "TIERS",
    "ValidationIssue",
    "ValidationReport",
    "build_manifest_dict",
    "canonical_json_bytes",
    "check_duplicates",
    "compute_content_sha256",
    "convert_to_observatory_dict",
    "get_incident",
    "load_corpus",
    "load_manifest",
    "validate_corpus",
    "validate_record",
    "write_manifest",
]
