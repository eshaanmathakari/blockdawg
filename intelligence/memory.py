"""Long-term hybrid semantic memory for BlockDawg v0.5.

Pure Python 3.12 standard library only (``python3 -B -S`` compatible).

Features:
  - Hybrid multi-channel retrieval fusing:
      1) Okapi BM25 lexical scoring (reuses ``investigators.retrieval.BM25Retriever``)
      2) L2-normalized word + character n-gram (3..5) TF-IDF sparse cosine similarity
         (captures 4-byte selectors, bytecode patterns, and terminology variations)
      3) Optional dense cosine similarity via pluggable ``EmbeddingProvider``
         (defaults to ``None`` so CI runs identically with zero external deps)
    combined via **Reciprocal Rank Fusion (RRF, k=60)** and modulated by
    exponential relevance decay + access/confirmation reinforcement:
      ``r(t) = r_0 * exp(-decay_rate * max(0, as_of_ts - last_accessed_ts))``
      ``       * (1 + reinforce_alpha * log1p(access_count + confirmed_bonus))``
  - Physical three-tier memory separation: ``episodic``, ``conceptual``, ``research``.
  - Anti-self-reinforcing admission gate:
      * Unadjudicated AI hypotheses are segregated in quarantine storage and
        NEVER returned by default retrieval (``include_quarantined=False``).
      * Promotion to validated memory requires ``AdjudicationRecord(decision="approved")``
        and records immutable provenance lineage.
  - Strict ADR-005 temporal gating: ``query(..., as_of_ts=...)`` computes corpus
    statistics (IDF / avgdl) and returns results strictly over entries visible
    at or before ``as_of_ts`` — zero future leakage.
  - Episodic-to-conceptual consolidation preserving full ``source_envelope_ids``
    and ``adjudication_id`` lineage.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import math
import re
from typing import Any, Mapping, Protocol, Sequence, runtime_checkable

from intelligence.contracts import (
    MEMORY_ENTRY_SCHEMA_VERSION,
    MEMORY_KINDS,
    AdjudicationRecord,
    SemanticMemoryEntry,
    sha256_canonical,
    validate_non_negative_float,
)
from investigators.retrieval import BM25Retriever, tokenize

MEMORY_STATE_SCHEMA_VERSION = "semantic-memory-state/1"

_SELECTOR_RE = re.compile(r"0x[0-9a-f]{4,}")
_NORM_WS_RE = re.compile(r"\s+")
_MAX_EXP_ARG = 700.0


@runtime_checkable
class EmbeddingProvider(Protocol):
    """Optional pluggable dense embedding backend (e.g., local Ollama/MLX)."""

    def embed(self, text: str) -> list[float]:
        """Return a dense finite float embedding vector for *text*."""
        ...


@dataclass(frozen=True)
class MemorySearchResult:
    """Ranked hybrid retrieval result with component scores and decay breakdown."""

    entry: SemanticMemoryEntry
    score: float
    rrf_score: float
    decay_factor: float
    reinforcement_factor: float
    component_scores: dict[str, float]
    component_ranks: dict[str, int]

    def to_dict(self) -> dict[str, Any]:
        return {
            "entry": self.entry.to_dict(),
            "score": self.score,
            "rrf_score": self.rrf_score,
            "decay_factor": self.decay_factor,
            "reinforcement_factor": self.reinforcement_factor,
            "component_scores": dict(self.component_scores),
            "component_ranks": dict(self.component_ranks),
        }


def compute_memory_content_sha256(entry: SemanticMemoryEntry) -> str:
    """Recompute the canonical ``content_sha256`` defined by ``SemanticMemoryEntry``."""
    body = {
        "schema_version": MEMORY_ENTRY_SCHEMA_VERSION,
        "memory_id": entry.memory_id,
        "memory_kind": entry.memory_kind,
        "text": entry.text,
        "keywords": list(entry.keywords),
        "observable_features": dict(entry.observable_features),
        "source_envelope_ids": list(entry.source_envelope_ids),
        "publication_time": entry.publication_time,
        "observation_time": entry.observation_time,
        "provenance": entry.provenance,
    }
    return sha256_canonical(body)


def _flatten_features_text(features: Mapping[str, Any]) -> str:
    if not features:
        return ""
    parts: list[str] = []
    for k in sorted(features):
        val = features[k]
        if isinstance(val, (list, tuple)):
            inner = " ".join(str(x) for x in val)
            parts.append(f"{k} {inner}")
        elif isinstance(val, Mapping):
            inner = " ".join(f"{sk} {val[sk]}" for sk in sorted(val))
            parts.append(f"{k} {inner}")
        elif val is not None:
            parts.append(f"{k} {val}")
    return " ".join(parts)


def _entry_index_text(entry: SemanticMemoryEntry) -> str:
    parts = [entry.text]
    if entry.keywords:
        parts.append(" ".join(entry.keywords))
    feat_text = _flatten_features_text(entry.observable_features)
    if feat_text:
        parts.append(feat_text)
    return " ".join(parts)


def _normalize_for_similarity(text: str) -> str:
    return _NORM_WS_RE.sub(" ", (text or "").strip().lower())


def _extract_word_and_char_features(
    text: str,
    *,
    ngram_min: int = 3,
    ngram_max: int = 5,
) -> Counter[str]:
    """Extract word tokens, hex selectors, and character n-grams (``ngram_min..ngram_max``)."""
    low = _normalize_for_similarity(text)
    if not low:
        return Counter()
    counts: Counter[str] = Counter()

    # Preserve word tokens from investigators.retrieval.tokenize
    words = tokenize(low)
    for w in words:
        counts[f"w:{w}"] += 1

    # Explicitly preserve hex selectors / bytecode prefixes (e.g. 0x095ea7b3)
    for sel in _SELECTOR_RE.findall(low):
        counts[f"sel:{sel}"] += 2

    # Extract character n-grams inside word boundaries for typo/bytecode/selector resilience
    for token in low.split(" "):
        cleaned = token.strip(".,;:!?()[]{}<>\"'")
        if not cleaned:
            continue
        padded = f"<{cleaned}>"
        p_len = len(padded)
        for n in range(ngram_min, ngram_max + 1):
            if p_len < n:
                continue
            for idx in range(p_len - n + 1):
                counts[f"c:{padded[idx : idx + n]}"] += 1
    return counts


def _build_tfidf_vectors(
    feature_counts: Sequence[Counter[str]],
) -> tuple[list[dict[str, float]], dict[str, float]]:
    """Build L2-normalized sublinear TF-IDF sparse vectors strictly from *feature_counts*."""
    n_docs = len(feature_counts)
    if n_docs == 0:
        return [], {}
    df: Counter[str] = Counter()
    for tf_map in feature_counts:
        for term in tf_map:
            df[term] += 1
    idf: dict[str, float] = {
        term: math.log((1.0 + n_docs) / (1.0 + freq)) + 1.0
        for term, freq in df.items()
    }
    vectors: list[dict[str, float]] = []
    for tf_map in feature_counts:
        raw_vec: dict[str, float] = {}
        sq_sum = 0.0
        for term, cnt in tf_map.items():
            weight = (1.0 + math.log(cnt)) * idf[term]
            raw_vec[term] = weight
            sq_sum += weight * weight
        norm = math.sqrt(sq_sum)
        if norm > 0.0:
            vectors.append({term: val / norm for term, val in raw_vec.items()})
        else:
            vectors.append({})
    return vectors, idf


def _build_query_tfidf_vector(
    query_counts: Counter[str],
    idf: Mapping[str, float],
) -> dict[str, float]:
    raw_vec: dict[str, float] = {}
    sq_sum = 0.0
    for term, cnt in query_counts.items():
        term_idf = idf.get(term)
        if term_idf is None:
            continue
        weight = (1.0 + math.log(cnt)) * term_idf
        raw_vec[term] = weight
        sq_sum += weight * weight
    norm = math.sqrt(sq_sum)
    if norm <= 0.0:
        return {}
    return {term: val / norm for term, val in raw_vec.items()}


def _sparse_cosine(vec_a: Mapping[str, float], vec_b: Mapping[str, float]) -> float:
    if not vec_a or not vec_b:
        return 0.0
    if len(vec_a) > len(vec_b):
        vec_a, vec_b = vec_b, vec_a
    dot = 0.0
    for k, va in vec_a.items():
        vb = vec_b.get(k)
        if vb is not None:
            dot += va * vb
    if dot <= 0.0:
        return 0.0
    return min(1.0, dot)


def _validate_dense_vector(vec: Sequence[Any]) -> list[float]:
    if not isinstance(vec, Sequence) or isinstance(vec, (str, bytes)):
        raise ValueError("EmbeddingProvider.embed must return a sequence of finite floats")
    out: list[float] = []
    for x in vec:
        if isinstance(x, bool) or not isinstance(x, (int, float)):
            raise ValueError(f"Embedding vector element must be numeric, got {type(x).__name__}")
        fx = float(x)
        if not math.isfinite(fx):
            raise ValueError(f"Embedding vector contains non-finite value: {x!r}")
        out.append(fx)
    return out


def _dense_cosine(vec_a: Sequence[float], vec_b: Sequence[float]) -> float:
    if not vec_a or not vec_b or len(vec_a) != len(vec_b):
        return 0.0
    dot = 0.0
    na = 0.0
    nb = 0.0
    for a, b in zip(vec_a, vec_b):
        dot += a * b
        na += a * a
        nb += b * b
    if na <= 0.0 or nb <= 0.0:
        return 0.0
    return max(-1.0, min(1.0, dot / (math.sqrt(na) * math.sqrt(nb))))


def _pairwise_text_similarity(
    entries: Sequence[SemanticMemoryEntry],
    *,
    ngram_min: int = 3,
    ngram_max: int = 5,
) -> list[list[float]]:
    """Compute deterministic pairwise cosine similarity over word + char n-gram TF-IDF."""
    n = len(entries)
    if n == 0:
        return []
    norms = [_normalize_for_similarity(e.text) for e in entries]
    feat_counts = [
        _extract_word_and_char_features(e.text, ngram_min=ngram_min, ngram_max=ngram_max)
        for e in entries
    ]
    vectors, _ = _build_tfidf_vectors(feat_counts)
    matrix: list[list[float]] = [[0.0] * n for _ in range(n)]
    for i in range(n):
        matrix[i][i] = 1.0
        for j in range(i + 1, n):
            if norms[i] and norms[i] == norms[j]:
                sim = 1.0
            else:
                sim = _sparse_cosine(vectors[i], vectors[j])
            matrix[i][j] = sim
            matrix[j][i] = sim
    return matrix


class LongTermSemanticMemory:
    """Three-tier, temporally-gated, anti-self-reinforcing hybrid semantic memory."""

    def __init__(
        self,
        *,
        embedding_provider: EmbeddingProvider | None = None,
        rrf_k: int = 60,
        decay_rate: float = 0.0,
        reinforce_alpha: float = 0.15,
        bm25_k1: float = 1.5,
        bm25_b: float = 0.75,
        ngram_min: int = 3,
        ngram_max: int = 5,
    ) -> None:
        if isinstance(rrf_k, bool) or not isinstance(rrf_k, int) or rrf_k < 1:
            raise ValueError(f"rrf_k must be int >= 1, got {rrf_k!r}")
        if isinstance(ngram_min, bool) or isinstance(ngram_max, bool) or ngram_min < 1 or ngram_max < ngram_min:
            raise ValueError(f"Invalid ngram range: ({ngram_min}, {ngram_max})")
        self.embedding_provider = embedding_provider
        self.rrf_k = int(rrf_k)
        self.decay_rate = validate_non_negative_float(decay_rate, "decay_rate")
        self.reinforce_alpha = validate_non_negative_float(reinforce_alpha, "reinforce_alpha")
        self.bm25_k1 = float(bm25_k1)
        self.bm25_b = float(bm25_b)
        self.ngram_min = int(ngram_min)
        self.ngram_max = int(ngram_max)

        # Physical separation prevents accidental leakage across tiers or quarantine.
        self._validated: dict[str, dict[str, SemanticMemoryEntry]] = {
            kind: {} for kind in MEMORY_KINDS
        }
        self._quarantine: dict[str, SemanticMemoryEntry] = {}
        self._rejected: dict[str, SemanticMemoryEntry] = {}
        self._adjudications: dict[str, AdjudicationRecord] = {}
        self._promotion_lineage: dict[str, dict[str, Any]] = {}
        self._consolidation_lineage: dict[str, dict[str, Any]] = {}
        self._embedding_cache: dict[tuple[str, str], list[float]] = {}

    def _find_location(self, memory_id: str) -> tuple[str, str | None, SemanticMemoryEntry | None]:
        for kind in MEMORY_KINDS:
            if memory_id in self._validated[kind]:
                return "validated", kind, self._validated[kind][memory_id]
        if memory_id in self._quarantine:
            e = self._quarantine[memory_id]
            return "quarantined", e.memory_kind, e
        if memory_id in self._rejected:
            e = self._rejected[memory_id]
            return "rejected", e.memory_kind, e
        return "missing", None, None

    @staticmethod
    def _is_temporal_gate_blocked(entry: SemanticMemoryEntry) -> bool:
        if entry.observable_features.get("temporal_gate_blocked") is True:
            return True
        if entry.memory_kind == "research" and entry.publication_time is None:
            return True
        return False

    @staticmethod
    def _requires_registered_adjudication(entry: SemanticMemoryEntry) -> bool:
        return entry.provenance in {"ai_hypothesis", "adjudicated_hypothesis"}

    def _is_entry_visible_by_id(self, memory_id: str, as_of_ts: int, *, include_quarantined: bool) -> bool:
        bucket, _, entry = self._find_location(memory_id)
        if entry is None:
            return False
        if bucket == "rejected":
            return False
        if bucket == "quarantined" and not include_quarantined:
            return False
        if self._is_temporal_gate_blocked(entry):
            return False
        return entry.is_visible_at(as_of_ts, include_unvalidated=include_quarantined)

    def _is_superseded_at(
        self,
        entry: SemanticMemoryEntry,
        as_of_ts: int,
        *,
        include_quarantined: bool,
    ) -> bool:
        if entry.superseded_by is None:
            return False
        bucket, _, successor = self._find_location(entry.superseded_by)
        if successor is None:
            return True
        if bucket == "rejected":
            return False
        if bucket == "quarantined" and not include_quarantined:
            return False
        if self._is_temporal_gate_blocked(successor):
            return False
        # Do not hide an episodic entry before its superseding conceptual entry is visible!
        return successor.is_visible_at(as_of_ts, include_unvalidated=include_quarantined)

    def add_entry(
        self,
        entry: SemanticMemoryEntry,
        *,
        adjudication: AdjudicationRecord | None = None,
    ) -> SemanticMemoryEntry:
        """Validate integrity & anti-self-reinforcing gate, then store in proper tier/quarantine."""
        if not isinstance(entry, SemanticMemoryEntry):
            raise TypeError(f"Expected SemanticMemoryEntry, got {type(entry).__name__}")
        expected_sha = compute_memory_content_sha256(entry)
        if entry.content_sha256 != expected_sha:
            raise ValueError(
                f"SemanticMemoryEntry content_sha256 mismatch for {entry.memory_id!r}: "
                f"expected {expected_sha}, got {entry.content_sha256}"
            )

        if adjudication is not None:
            if not isinstance(adjudication, AdjudicationRecord):
                raise TypeError(f"Expected AdjudicationRecord, got {type(adjudication).__name__}")
            if entry.adjudication_id is not None and entry.adjudication_id != adjudication.adjudication_id:
                raise ValueError(
                    f"adjudication_id mismatch: entry has {entry.adjudication_id!r}, "
                    f"record has {adjudication.adjudication_id!r}"
                )
            if entry.adjudication_status == "validated" and adjudication.decision != "approved":
                raise ValueError(
                    f"Cannot store validated entry with adjudication decision={adjudication.decision!r}"
                )
            existing_adj = self._adjudications.get(adjudication.adjudication_id)
            if existing_adj is not None and existing_adj.adjudication_sha256 != adjudication.adjudication_sha256:
                raise ValueError(
                    f"Conflicting AdjudicationRecord for adjudication_id={adjudication.adjudication_id!r}"
                )

        # Idempotent check on existing memory_id
        bucket, _, existing = self._find_location(entry.memory_id)
        if existing is not None:
            if existing.content_sha256 == entry.content_sha256 and existing.adjudication_status == entry.adjudication_status:
                return existing
            raise ValueError(f"memory_id {entry.memory_id!r} already exists in {bucket!r} with different content/status")

        # Anti-self-reinforcing gate enforcement
        effective_adj = adjudication or (
            self._adjudications.get(entry.adjudication_id) if entry.adjudication_id is not None else None
        )
        if entry.adjudication_status == "validated" and effective_adj is not None and effective_adj.decision != "approved":
            raise ValueError(
                f"Cannot store validated entry referencing non-approved adjudication {effective_adj.adjudication_id!r}"
            )

        if entry.adjudication_status == "rejected":
            if adjudication is not None:
                self._adjudications[adjudication.adjudication_id] = adjudication
            self._rejected[entry.memory_id] = entry
            return entry

        # Prevent fabricated adjudication_id bypass for validated AI hypotheses / AI-derived entries
        if entry.adjudication_status == "validated" and self._requires_registered_adjudication(entry):
            if entry.adjudication_id is None:
                raise ValueError(
                    f"Anti-self-reinforcing gate: {entry.provenance!r} cannot be validated without adjudication_id"
                )
            if effective_adj is None or effective_adj.decision != "approved":
                raise ValueError(
                    f"Anti-self-reinforcing gate: unverified/unregistered adjudication_id "
                    f"{entry.adjudication_id!r} for {entry.memory_id!r}; pass an approved "
                    f"AdjudicationRecord or use promote_to_validated()"
                )

        force_quarantine = (
            entry.adjudication_status == "quarantined"
            or (self._requires_registered_adjudication(entry) and entry.adjudication_id is None)
            or self._is_temporal_gate_blocked(entry)
        )
        if force_quarantine:
            if entry.adjudication_status != "quarantined":
                entry = SemanticMemoryEntry(
                    memory_id=entry.memory_id,
                    memory_kind=entry.memory_kind,
                    text=entry.text,
                    keywords=entry.keywords,
                    observable_features=entry.observable_features,
                    source_envelope_ids=entry.source_envelope_ids,
                    publication_time=entry.publication_time,
                    observation_time=entry.observation_time,
                    adjudication_id=entry.adjudication_id,
                    provenance=entry.provenance,
                    relevance_score=entry.relevance_score,
                    access_count=entry.access_count,
                    last_accessed_ts=entry.last_accessed_ts,
                    created_ts=entry.created_ts,
                    superseded_by=entry.superseded_by,
                    content_sha256=entry.content_sha256,
                    adjudication_status="quarantined",
                )
            if adjudication is not None:
                self._adjudications[adjudication.adjudication_id] = adjudication
            self._quarantine[entry.memory_id] = entry
            return entry

        if adjudication is not None:
            self._adjudications[adjudication.adjudication_id] = adjudication
        self._validated[entry.memory_kind][entry.memory_id] = entry
        return entry

    def promote_to_validated(
        self,
        memory_id: str,
        adjudication: AdjudicationRecord,
    ) -> SemanticMemoryEntry:
        """Promote a quarantined entry ONLY when ``adjudication.decision == 'approved'``."""
        if not isinstance(adjudication, AdjudicationRecord):
            raise TypeError(f"Expected AdjudicationRecord, got {type(adjudication).__name__}")
        if adjudication.decision != "approved":
            raise ValueError(
                f"Anti-self-reinforcing gate: cannot promote {memory_id!r} with "
                f"adjudication decision={adjudication.decision!r} (requires 'approved')"
            )

        bucket, _, old = self._find_location(memory_id)
        if old is None:
            raise KeyError(f"Memory entry not found in quarantine: {memory_id!r}")
        if bucket != "quarantined":
            raise ValueError(f"Memory entry {memory_id!r} is in {bucket!r}, not 'quarantined'")
        if self._is_temporal_gate_blocked(old):
            raise ValueError(
                f"ADR-005 temporal gate: cannot promote temporal_gate_blocked entry {memory_id!r} "
                f"to validated memory"
            )

        merged_env_ids = tuple(
            dict.fromkeys([*old.source_envelope_ids, *adjudication.verified_evidence_refs])
        )
        new_provenance = "adjudicated_hypothesis" if old.provenance == "ai_hypothesis" else old.provenance
        new_obs_feats = dict(old.observable_features)
        adj_ids = list(new_obs_feats.get("source_adjudication_ids") or [])
        if adjudication.adjudication_id not in adj_ids:
            adj_ids.append(adjudication.adjudication_id)
        new_obs_feats["source_adjudication_ids"] = adj_ids

        promoted = SemanticMemoryEntry(
            memory_id=old.memory_id,
            memory_kind=old.memory_kind,
            text=old.text,
            keywords=old.keywords,
            observable_features=new_obs_feats,
            source_envelope_ids=merged_env_ids,
            publication_time=old.publication_time,
            observation_time=old.observation_time,
            adjudication_id=adjudication.adjudication_id,
            provenance=new_provenance,
            relevance_score=old.relevance_score,
            access_count=old.access_count,
            last_accessed_ts=max(old.last_accessed_ts, adjudication.created_ts),
            created_ts=old.created_ts,
            superseded_by=old.superseded_by,
            content_sha256="",  # Recompute canonically with new provenance/envelope lineage
            adjudication_status="validated",
        )

        self._adjudications[adjudication.adjudication_id] = adjudication
        del self._quarantine[memory_id]
        self._validated[promoted.memory_kind][promoted.memory_id] = promoted
        self._promotion_lineage[memory_id] = {
            "memory_id": memory_id,
            "previous_provenance": old.provenance,
            "new_provenance": promoted.provenance,
            "previous_content_sha256": old.content_sha256,
            "new_content_sha256": promoted.content_sha256,
            "adjudication_id": adjudication.adjudication_id,
            "adjudication_sha256": adjudication.adjudication_sha256,
            "reviewer_id": adjudication.reviewer_id,
            "promoted_ts": adjudication.created_ts,
        }
        # Invalidate embedding cache if text/features changed
        self._embedding_cache.pop((old.memory_id, old.content_sha256), None)
        return promoted

    def reject_entry(
        self,
        memory_id: str,
        adjudication: AdjudicationRecord,
    ) -> SemanticMemoryEntry:
        """Move a quarantined entry to rejected storage with an immutable adjudication record."""
        if not isinstance(adjudication, AdjudicationRecord):
            raise TypeError(f"Expected AdjudicationRecord, got {type(adjudication).__name__}")
        if adjudication.decision != "rejected":
            raise ValueError(
                f"reject_entry requires adjudication decision='rejected', got {adjudication.decision!r}"
            )
        bucket, _, old = self._find_location(memory_id)
        if old is None:
            raise KeyError(f"Memory entry not found in quarantine: {memory_id!r}")
        if bucket != "quarantined":
            raise ValueError(f"Memory entry {memory_id!r} is in {bucket!r}, not 'quarantined'")

        rejected = SemanticMemoryEntry(
            memory_id=old.memory_id,
            memory_kind=old.memory_kind,
            text=old.text,
            keywords=old.keywords,
            observable_features=old.observable_features,
            source_envelope_ids=old.source_envelope_ids,
            publication_time=old.publication_time,
            observation_time=old.observation_time,
            adjudication_id=adjudication.adjudication_id,
            provenance=old.provenance,
            relevance_score=old.relevance_score,
            access_count=old.access_count,
            last_accessed_ts=old.last_accessed_ts,
            created_ts=old.created_ts,
            superseded_by=old.superseded_by,
            content_sha256=old.content_sha256,
            adjudication_status="rejected",
        )
        self._adjudications[adjudication.adjudication_id] = adjudication
        del self._quarantine[memory_id]
        self._rejected[memory_id] = rejected
        self._promotion_lineage[memory_id] = {
            "memory_id": memory_id,
            "decision": "rejected",
            "previous_content_sha256": old.content_sha256,
            "adjudication_id": adjudication.adjudication_id,
            "adjudication_sha256": adjudication.adjudication_sha256,
            "reviewer_id": adjudication.reviewer_id,
            "rejected_ts": adjudication.created_ts,
        }
        return rejected

    def record_access(
        self,
        memory_id: str,
        *,
        accessed_ts: int,
        relevance_boost: float = 0.0,
    ) -> SemanticMemoryEntry:
        """Explicitly reinforce access count & last_accessed_ts without polluting read-only queries."""
        if isinstance(accessed_ts, bool) or not isinstance(accessed_ts, int):
            raise ValueError(f"accessed_ts must be int, got {type(accessed_ts).__name__}")
        boost = validate_non_negative_float(relevance_boost, "relevance_boost")
        bucket, kind, old = self._find_location(memory_id)
        if old is None or bucket != "validated" or kind is None:
            raise KeyError(f"Validated memory entry not found: {memory_id!r}")
        updated = SemanticMemoryEntry(
            memory_id=old.memory_id,
            memory_kind=old.memory_kind,
            text=old.text,
            keywords=old.keywords,
            observable_features=old.observable_features,
            source_envelope_ids=old.source_envelope_ids,
            publication_time=old.publication_time,
            observation_time=old.observation_time,
            adjudication_id=old.adjudication_id,
            provenance=old.provenance,
            relevance_score=round(old.relevance_score + boost, 6),
            access_count=old.access_count + 1,
            last_accessed_ts=max(old.last_accessed_ts, accessed_ts),
            created_ts=old.created_ts,
            superseded_by=old.superseded_by,
            content_sha256=old.content_sha256,
            adjudication_status=old.adjudication_status,
        )
        self._validated[kind][memory_id] = updated
        return updated

    def _compute_decay_and_reinforcement(
        self,
        entry: SemanticMemoryEntry,
        as_of_ts: int,
    ) -> tuple[float, float]:
        dt = max(0, as_of_ts - entry.last_accessed_ts)
        arg = self.decay_rate * float(dt)
        decay_factor = 0.0 if arg > _MAX_EXP_ARG else math.exp(-arg)
        confirmed_bonus = 1 if entry.adjudication_id is not None else 0
        reinforce = 1.0 + self.reinforce_alpha * math.log1p(entry.access_count + confirmed_bonus)
        return decay_factor, reinforce

    def _get_entry_embedding(self, entry: SemanticMemoryEntry, doc_text: str) -> list[float]:
        assert self.embedding_provider is not None
        key = (entry.memory_id, entry.content_sha256)
        cached = self._embedding_cache.get(key)
        if cached is not None:
            return cached
        vec = _validate_dense_vector(self.embedding_provider.embed(doc_text))
        self._embedding_cache[key] = vec
        return vec

    def query(
        self,
        query_text: str,
        *,
        as_of_ts: int,
        top_k: int = 5,
        kinds: Sequence[str] | None = None,
        include_quarantined: bool = False,
        include_superseded: bool = False,
        record_access: bool = False,
    ) -> list[MemorySearchResult]:
        """Execute temporally-gated hybrid BM25 + TF-IDF (+ optional dense) RRF retrieval."""
        if isinstance(as_of_ts, bool) or not isinstance(as_of_ts, int):
            raise ValueError(f"as_of_ts must be int, got {type(as_of_ts).__name__}")
        if top_k <= 0 or not (query_text or "").strip():
            return []

        if kinds is None:
            allowed_kinds = set(MEMORY_KINDS)
        else:
            allowed_kinds = set(kinds)
            unknown = allowed_kinds - set(MEMORY_KINDS)
            if unknown:
                raise ValueError(f"Invalid memory kind(s): {sorted(unknown)}; expected subset of {MEMORY_KINDS}")

        # Gather ONLY eligible entries visible at as_of_ts (strict zero-leakage IDF pool!)
        candidates: list[SemanticMemoryEntry] = []
        for kind in MEMORY_KINDS:
            if kind not in allowed_kinds:
                continue
            for entry in self._validated[kind].values():
                if self._is_temporal_gate_blocked(entry):
                    continue
                if not entry.is_visible_at(as_of_ts, include_unvalidated=False):
                    continue
                if not include_superseded and self._is_superseded_at(
                    entry, as_of_ts, include_quarantined=include_quarantined
                ):
                    continue
                candidates.append(entry)

        if include_quarantined:
            for entry in self._quarantine.values():
                if entry.memory_kind not in allowed_kinds:
                    continue
                if self._is_temporal_gate_blocked(entry):
                    continue
                if not entry.is_visible_at(as_of_ts, include_unvalidated=True):
                    continue
                if not include_superseded and self._is_superseded_at(
                    entry, as_of_ts, include_quarantined=True
                ):
                    continue
                candidates.append(entry)

        if not candidates:
            return []

        # Deterministic ordering of candidate pool
        candidates.sort(key=lambda e: e.memory_id)
        entry_by_id = {e.memory_id: e for e in candidates}
        doc_texts = [_entry_index_text(e) for e in candidates]

        # Channel 1: Okapi BM25 lexical scoring (pure stdlib)
        bm25 = BM25Retriever(
            [(e.memory_id, txt) for e, txt in zip(candidates, doc_texts)],
            k1=self.bm25_k1,
            b=self.bm25_b,
        )
        bm25_hits = bm25.search(query_text, top_k=len(candidates))
        bm25_scores: dict[str, float] = {mid: score for mid, score, _ in bm25_hits if score > 0.0}
        bm25_ranked = sorted(bm25_scores.items(), key=lambda item: (-item[1], item[0]))

        # Channel 2: L2-normalized word + char n-gram (3..5) TF-IDF sparse cosine similarity
        doc_feat_counts = [
            _extract_word_and_char_features(txt, ngram_min=self.ngram_min, ngram_max=self.ngram_max)
            for txt in doc_texts
        ]
        doc_vecs, idf = _build_tfidf_vectors(doc_feat_counts)
        q_feat_counts = _extract_word_and_char_features(
            query_text, ngram_min=self.ngram_min, ngram_max=self.ngram_max
        )
        q_vec = _build_query_tfidf_vector(q_feat_counts, idf)
        tfidf_scores: dict[str, float] = {}
        if q_vec:
            for e, d_vec in zip(candidates, doc_vecs):
                sim = _sparse_cosine(q_vec, d_vec)
                if sim > 0.0:
                    tfidf_scores[e.memory_id] = round(sim, 6)
        tfidf_ranked = sorted(tfidf_scores.items(), key=lambda item: (-item[1], item[0]))

        # Channel 3: Optional dense cosine similarity via pluggable EmbeddingProvider
        dense_scores: dict[str, float] = {}
        dense_ranked: list[tuple[str, float]] = []
        if self.embedding_provider is not None:
            q_emb = _validate_dense_vector(self.embedding_provider.embed(query_text))
            for e, txt in zip(candidates, doc_texts):
                d_emb = self._get_entry_embedding(e, txt)
                sim = _dense_cosine(q_emb, d_emb)
                if sim > 0.0:
                    dense_scores[e.memory_id] = round(sim, 6)
            dense_ranked = sorted(dense_scores.items(), key=lambda item: (-item[1], item[0]))

        # Fuse channels via Reciprocal Rank Fusion (RRF, k=60)
        rrf_scores: dict[str, float] = {}
        comp_ranks: dict[str, dict[str, int]] = {}
        comp_scores: dict[str, dict[str, float]] = {}

        def _accumulate_channel(name: str, ranked: list[tuple[str, float]]) -> None:
            for rank_idx, (mid, score) in enumerate(ranked, start=1):
                rrf_scores[mid] = rrf_scores.get(mid, 0.0) + (1.0 / (self.rrf_k + rank_idx))
                comp_ranks.setdefault(mid, {})[name] = rank_idx
                comp_scores.setdefault(mid, {})[name] = score

        _accumulate_channel("bm25", bm25_ranked)
        _accumulate_channel("tfidf_cosine", tfidf_ranked)
        if self.embedding_provider is not None:
            _accumulate_channel("dense_cosine", dense_ranked)

        results: list[MemorySearchResult] = []
        for mid, rrf in rrf_scores.items():
            entry = entry_by_id[mid]
            decay_f, reinforce_f = self._compute_decay_and_reinforcement(entry, as_of_ts)
            final_score = rrf * entry.relevance_score * decay_f * reinforce_f
            results.append(
                MemorySearchResult(
                    entry=entry,
                    score=round(final_score, 8),
                    rrf_score=round(rrf, 8),
                    decay_factor=round(decay_f, 8),
                    reinforcement_factor=round(reinforce_f, 8),
                    component_scores=dict(sorted(comp_scores[mid].items())),
                    component_ranks=dict(sorted(comp_ranks[mid].items())),
                )
            )

        results.sort(key=lambda r: (-r.score, -r.rrf_score, r.entry.memory_id))
        top_results = results[:top_k]

        if record_access:
            updated_results: list[MemorySearchResult] = []
            for res in top_results:
                if res.entry.memory_id in self._validated[res.entry.memory_kind]:
                    updated_entry = self.record_access(res.entry.memory_id, accessed_ts=as_of_ts)
                    updated_results.append(
                        MemorySearchResult(
                            entry=updated_entry,
                            score=res.score,
                            rrf_score=res.rrf_score,
                            decay_factor=res.decay_factor,
                            reinforcement_factor=res.reinforcement_factor,
                            component_scores=res.component_scores,
                            component_ranks=res.component_ranks,
                        )
                    )
                else:
                    updated_results.append(res)
            return updated_results

        return top_results

    def consolidate(
        self,
        as_of_ts: int,
        *,
        similarity_threshold: float = 0.88,
        min_cluster_size: int = 2,
    ) -> list[SemanticMemoryEntry]:
        """Merge near-duplicate validated episodic entries into conceptual memory.

        Preserves all ``source_envelope_ids`` and ``adjudication_id`` lineage, marks
        constituent episodic entries with ``superseded_by``, and NEVER touches
        quarantined, rejected, research, or future entries.
        """
        if isinstance(as_of_ts, bool) or not isinstance(as_of_ts, int):
            raise ValueError(f"as_of_ts must be int, got {type(as_of_ts).__name__}")
        if similarity_threshold <= 0.0 or similarity_threshold > 1.0:
            raise ValueError(f"similarity_threshold must be in (0.0, 1.0], got {similarity_threshold}")
        if isinstance(min_cluster_size, bool) or not isinstance(min_cluster_size, int) or min_cluster_size < 2:
            raise ValueError(f"min_cluster_size must be int >= 2, got {min_cluster_size}")

        eligible = [
            e
            for e in self._validated["episodic"].values()
            if not self._is_temporal_gate_blocked(e)
            and e.is_visible_at(as_of_ts, include_unvalidated=False)
            and e.superseded_by is None
        ]
        if len(eligible) < min_cluster_size:
            return []

        eligible.sort(key=lambda e: (e.observation_time, e.memory_id))
        sim_matrix = _pairwise_text_similarity(
            eligible, ngram_min=self.ngram_min, ngram_max=self.ngram_max
        )

        # Deterministic union-find clustering
        n = len(eligible)
        parent = list(range(n))

        def _find(x: int) -> int:
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        def _union(a: int, b: int) -> None:
            ra, rb = _find(a), _find(b)
            if ra == rb:
                return
            if ra < rb:
                parent[rb] = ra
            else:
                parent[ra] = rb

        for i in range(n):
            for j in range(i + 1, n):
                if sim_matrix[i][j] >= similarity_threshold:
                    _union(i, j)

        clusters: dict[int, list[SemanticMemoryEntry]] = {}
        for idx, entry in enumerate(eligible):
            clusters.setdefault(_find(idx), []).append(entry)

        created: list[SemanticMemoryEntry] = []
        for root in sorted(clusters):
            members = sorted(clusters[root], key=lambda e: (e.observation_time, e.memory_id))
            if len(members) < min_cluster_size:
                continue

            member_ids = [m.memory_id for m in members]
            concept_id = f"concept-{sha256_canonical(sorted(member_ids))[:12]}"
            if concept_id in self._validated["conceptual"]:
                continue

            # Representative text: highest relevance, then longest, then deterministic memory_id
            rep = max(members, key=lambda m: (m.relevance_score, len(m.text), m.memory_id))
            merged_keywords = tuple(sorted({kw for m in members for kw in m.keywords}))
            merged_env_ids = tuple(
                dict.fromkeys(eid for m in members for eid in m.source_envelope_ids)
            )
            source_adj_ids: list[str] = []
            for m in members:
                if m.adjudication_id and m.adjudication_id not in source_adj_ids:
                    source_adj_ids.append(m.adjudication_id)
                for aid in (m.observable_features.get("source_adjudication_ids") or ()):
                    aid_s = str(aid)
                    if aid_s and aid_s not in source_adj_ids:
                        source_adj_ids.append(aid_s)
            source_adj_ids.sort()

            pub_times = [m.publication_time for m in members if m.publication_time is not None]
            merged_pub_time = max(pub_times) if pub_times else None
            merged_obs_time = max(m.observation_time for m in members)

            provs = {m.provenance for m in members}
            if "adjudicated_hypothesis" in provs or "ai_hypothesis" in provs:
                merged_prov = "adjudicated_hypothesis"
            elif "confirmed_incident" in provs:
                merged_prov = "confirmed_incident"
            else:
                merged_prov = "verified_observation"

            primary_adj_id = source_adj_ids[0] if source_adj_ids else None

            merged_features: dict[str, Any] = {}
            for m in members:
                for k in sorted(m.observable_features):
                    if k in {"source_memory_ids", "source_adjudication_ids", "consolidated_count"}:
                        continue
                    v = m.observable_features[k]
                    if k not in merged_features:
                        merged_features[k] = v
            merged_features["source_memory_ids"] = sorted(member_ids)
            merged_features["source_adjudication_ids"] = source_adj_ids
            merged_features["consolidated_count"] = len(members)

            base_rel = max(m.relevance_score for m in members)
            merged_rel = round(base_rel * (1.0 + 0.1 * math.log1p(len(members) - 1)), 6)

            concept = SemanticMemoryEntry(
                memory_id=concept_id,
                memory_kind="conceptual",
                text=rep.text,
                keywords=merged_keywords,
                observable_features=merged_features,
                source_envelope_ids=merged_env_ids,
                publication_time=merged_pub_time,
                observation_time=merged_obs_time,
                adjudication_id=primary_adj_id,
                provenance=merged_prov,
                relevance_score=merged_rel,
                access_count=sum(m.access_count for m in members),
                last_accessed_ts=max(m.last_accessed_ts for m in members),
                created_ts=as_of_ts,
                adjudication_status="validated",
            )
            self._validated["conceptual"][concept_id] = concept
            self._consolidation_lineage[concept_id] = {
                "concept_id": concept_id,
                "source_memory_ids": sorted(member_ids),
                "source_envelope_ids": list(merged_env_ids),
                "source_adjudication_ids": source_adj_ids,
                "consolidated_at": as_of_ts,
                "similarity_threshold": round(float(similarity_threshold), 6),
                "concept_content_sha256": concept.content_sha256,
            }

            # Mark source episodic entries superseded (preserving original content_sha256)
            for m in members:
                superseded = SemanticMemoryEntry(
                    memory_id=m.memory_id,
                    memory_kind=m.memory_kind,
                    text=m.text,
                    keywords=m.keywords,
                    observable_features=m.observable_features,
                    source_envelope_ids=m.source_envelope_ids,
                    publication_time=m.publication_time,
                    observation_time=m.observation_time,
                    adjudication_id=m.adjudication_id,
                    provenance=m.provenance,
                    relevance_score=m.relevance_score,
                    access_count=m.access_count,
                    last_accessed_ts=m.last_accessed_ts,
                    created_ts=m.created_ts,
                    superseded_by=concept_id,
                    content_sha256=m.content_sha256,
                    adjudication_status=m.adjudication_status,
                )
                self._validated["episodic"][m.memory_id] = superseded

            created.append(concept)

        return created

    def get_entry(
        self,
        memory_id: str,
        *,
        include_quarantined: bool = True,
        include_rejected: bool = False,
    ) -> SemanticMemoryEntry | None:
        bucket, _, entry = self._find_location(memory_id)
        if entry is None:
            return None
        if bucket == "quarantined" and not include_quarantined:
            return None
        if bucket == "rejected" and not include_rejected:
            return None
        return entry

    def list_entries(
        self,
        *,
        kind: str | None = None,
        status: str = "validated",
        include_superseded: bool = True,
    ) -> list[SemanticMemoryEntry]:
        if kind is not None and kind not in MEMORY_KINDS:
            raise ValueError(f"Invalid kind {kind!r}; expected one of {MEMORY_KINDS}")
        if status == "validated":
            kinds = [kind] if kind is not None else list(MEMORY_KINDS)
            entries = [e for k in kinds for e in self._validated[k].values()]
        elif status == "quarantined":
            entries = [e for e in self._quarantine.values() if kind is None or e.memory_kind == kind]
        elif status == "rejected":
            entries = [e for e in self._rejected.values() if kind is None or e.memory_kind == kind]
        else:
            raise ValueError(f"Invalid status {status!r}; expected validated|quarantined|rejected")
        if not include_superseded:
            entries = [e for e in entries if e.superseded_by is None]
        entries.sort(key=lambda e: (e.observation_time, e.memory_id))
        return entries

    def get_promotion_lineage(self, memory_id: str) -> dict[str, Any] | None:
        rec = self._promotion_lineage.get(memory_id)
        return dict(rec) if rec is not None else None

    def get_consolidation_lineage(self, concept_id: str) -> dict[str, Any] | None:
        rec = self._consolidation_lineage.get(concept_id)
        return dict(rec) if rec is not None else None

    def counts(self) -> dict[str, int]:
        return {
            "episodic": len(self._validated["episodic"]),
            "conceptual": len(self._validated["conceptual"]),
            "research": len(self._validated["research"]),
            "quarantined": len(self._quarantine),
            "rejected": len(self._rejected),
            "total": (
                len(self._validated["episodic"])
                + len(self._validated["conceptual"])
                + len(self._validated["research"])
                + len(self._quarantine)
                + len(self._rejected)
            ),
        }

    def _state_body(self) -> dict[str, Any]:
        return {
            "schema_version": MEMORY_STATE_SCHEMA_VERSION,
            "config": {
                "rrf_k": self.rrf_k,
                "decay_rate": self.decay_rate,
                "reinforce_alpha": self.reinforce_alpha,
                "bm25_k1": self.bm25_k1,
                "bm25_b": self.bm25_b,
                "ngram_min": self.ngram_min,
                "ngram_max": self.ngram_max,
            },
            "validated": {
                kind: {k: self._validated[kind][k].to_dict() for k in sorted(self._validated[kind])}
                for kind in MEMORY_KINDS
            },
            "quarantine": {k: self._quarantine[k].to_dict() for k in sorted(self._quarantine)},
            "rejected": {k: self._rejected[k].to_dict() for k in sorted(self._rejected)},
            "adjudications": {k: self._adjudications[k].to_dict() for k in sorted(self._adjudications)},
            "promotion_lineage": {k: dict(self._promotion_lineage[k]) for k in sorted(self._promotion_lineage)},
            "consolidation_lineage": {
                k: dict(self._consolidation_lineage[k]) for k in sorted(self._consolidation_lineage)
            },
        }

    def snapshot_sha256(self) -> str:
        """Return canonical SHA-256 digest of the full memory state."""
        return sha256_canonical(self._state_body())

    def to_state_dict(self) -> dict[str, Any]:
        """Serialize full memory state canonically with SHA-256 snapshot pin."""
        body = self._state_body()
        body["snapshot_sha256"] = sha256_canonical(body)
        return body

    @classmethod
    def from_state_dict(
        cls,
        data: Mapping[str, Any],
        *,
        embedding_provider: EmbeddingProvider | None = None,
    ) -> "LongTermSemanticMemory":
        """Restore a ``LongTermSemanticMemory`` verifying snapshot & entry SHA-256 integrity."""
        if data.get("schema_version") != MEMORY_STATE_SCHEMA_VERSION:
            raise ValueError(
                f"Unsupported semantic memory schema_version: {data.get('schema_version')!r}"
            )
        expected_snap = data.get("snapshot_sha256")
        if not isinstance(expected_snap, str) or len(expected_snap) != 64:
            raise ValueError("LongTermSemanticMemory snapshot_sha256 is required and must be a 64-char hex digest")
        body = {k: v for k, v in data.items() if k != "snapshot_sha256"}
        if sha256_canonical(body) != expected_snap:
            raise ValueError("LongTermSemanticMemory snapshot_sha256 mismatch")

        cfg = data.get("config") or {}
        mem = cls(
            embedding_provider=embedding_provider,
            rrf_k=int(cfg.get("rrf_k", 60)),
            decay_rate=float(cfg.get("decay_rate", 0.0)),
            reinforce_alpha=float(cfg.get("reinforce_alpha", 0.15)),
            bm25_k1=float(cfg.get("bm25_k1", 1.5)),
            bm25_b=float(cfg.get("bm25_b", 0.75)),
            ngram_min=int(cfg.get("ngram_min", 3)),
            ngram_max=int(cfg.get("ngram_max", 5)),
        )

        for aid, adj_raw in (data.get("adjudications") or {}).items():
            adj = AdjudicationRecord.from_dict(adj_raw)
            mem._adjudications[str(aid)] = adj

        val_map = data.get("validated") or {}
        for kind in MEMORY_KINDS:
            for mid, e_raw in (val_map.get(kind) or {}).items():
                entry = SemanticMemoryEntry.from_dict(e_raw)
                if entry.memory_kind != kind:
                    raise ValueError(f"Entry {mid!r} stored under wrong tier {kind!r} (has {entry.memory_kind!r})")
                if entry.adjudication_status != "validated":
                    raise ValueError(f"Entry {mid!r} in validated tier has status {entry.adjudication_status!r}")
                if entry.content_sha256 != compute_memory_content_sha256(entry):
                    raise ValueError(f"Entry content_sha256 mismatch for {mid!r}")
                if mem._is_temporal_gate_blocked(entry):
                    raise ValueError(f"Temporal-gate-blocked entry {mid!r} cannot reside in validated tier")
                if mem._requires_registered_adjudication(entry):
                    adj_rec = mem._adjudications.get(entry.adjudication_id) if entry.adjudication_id else None
                    if adj_rec is None or adj_rec.decision != "approved":
                        raise ValueError(
                            f"Validated AI entry {mid!r} lacks approved AdjudicationRecord {entry.adjudication_id!r}"
                        )
                mem._validated[kind][str(mid)] = entry

        for mid, e_raw in (data.get("quarantine") or {}).items():
            entry = SemanticMemoryEntry.from_dict(e_raw)
            if entry.content_sha256 != compute_memory_content_sha256(entry):
                raise ValueError(f"Quarantined entry content_sha256 mismatch for {mid!r}")
            mem._quarantine[str(mid)] = entry

        for mid, e_raw in (data.get("rejected") or {}).items():
            entry = SemanticMemoryEntry.from_dict(e_raw)
            if entry.content_sha256 != compute_memory_content_sha256(entry):
                raise ValueError(f"Rejected entry content_sha256 mismatch for {mid!r}")
            mem._rejected[str(mid)] = entry

        mem._promotion_lineage = {
            str(k): dict(v) for k, v in (data.get("promotion_lineage") or {}).items()
        }
        mem._consolidation_lineage = {
            str(k): dict(v) for k, v in (data.get("consolidation_lineage") or {}).items()
        }
        return mem
