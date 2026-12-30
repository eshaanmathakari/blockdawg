"""Shared contracts, schemas, canonical hashing, and protocols for BlockDawg v0.5.

Pure Python 3.12 standard library only (``python3 -B -S`` compatible).
Enforces:
  - ADR-001: Exact ``int``/``Decimal`` strings for financial amounts (rejects ``float``/``bool``).
  - ADR-005: Three-clock visibility metadata (``event_time``, ``observation_time``, ``publication_time``).
  - Anti-self-reinforcing learning: AI hypotheses and AI-derived conceptual memory
    cannot enter ``validated`` / ``approved_for_learning`` states without independent
    verification and a non-empty human adjudication record.
  - Honest provenance tagging across all subsystems and model bundles.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
import hashlib
import json
import math
from typing import Any, Mapping, Protocol, Sequence, runtime_checkable

# Schema & contract versions
INTELLIGENCE_SCHEMA_VERSION = "intelligence-verdict/1"
RESEARCH_DOC_SCHEMA_VERSION = "research-doc/1"
MEMORY_ENTRY_SCHEMA_VERSION = "semantic-memory-entry/1"
ADJUDICATION_SCHEMA_VERSION = "adjudication-record/1"
MODEL_BUNDLE_SCHEMA_VERSION = "model-bundle-manifest/1"
DEGRADATION_REPORT_SCHEMA_VERSION = "degradation-report/1"

# Canonical enums (tuples for deterministic ordering & membership checks)
MODALITY_NAMES: tuple[str, ...] = (
    "statistical",
    "graph",
    "temporal",
    "llm",
    "deterministic",
)

SUBSYSTEM_LABELS: tuple[str, ...] = (
    "normal",
    "benign_regime_shift",
    "watch",
    "anomalous",
    "critical",
    "abstain",
    "contradicted",
)

ESCALATION_ROUTES: tuple[str, ...] = (
    "consensus_normal",
    "benign_regime_shift",
    "verified_alert_candidate",
    "escalate_deep_investigation_and_human_review",
    "abstain_request_evidence",
)

PROVENANCE_CLASSES: tuple[str, ...] = (
    "live_mainnet_observed",
    "historical_verified_trace",
    "historical_behavioral_reconstruction",
    "controlled_synthetic_control",
)

MEMORY_KINDS: tuple[str, ...] = (
    "episodic",
    "conceptual",
    "research",
)

MEMORY_PROVENANCES: tuple[str, ...] = (
    "confirmed_incident",
    "published_research",
    "verified_observation",
    "ai_hypothesis",
    "adjudicated_hypothesis",
)

MEMORY_ADJUDICATION_STATUSES: tuple[str, ...] = (
    "quarantined",
    "validated",
    "rejected",
)

ADJUDICATION_DECISIONS: tuple[str, ...] = (
    "approved",
    "rejected",
    "deferred",
)

LEARNING_STATUSES: tuple[str, ...] = (
    "quarantined",
    "verified_pending_adjudication",
    "approved_for_learning",
    "rejected",
    "deferred",
)

BUNDLE_STATUSES: tuple[str, ...] = (
    "candidate",
    "active",
    "rolled_back",
    "quarantined",
    "archived",
)

DEGRADATION_SEVERITIES: tuple[str, ...] = (
    "none",
    "low",
    "medium",
    "high",
    "critical",
)

DEGRADATION_ACTIONS: tuple[str, ...] = (
    "keep",
    "alert",
    "rollback",
)


# ---------------------------------------------------------------------------
# Canonical serialization, hashing, and strict validation helpers
# ---------------------------------------------------------------------------

def canonical_json(obj: Any) -> bytes:
    """Serialize *obj* deterministically to UTF-8 canonical JSON bytes."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def sha256_canonical(obj: Any) -> str:
    """Return lowercase 64-char hex SHA-256 digest of bytes, str, or canonical JSON."""
    if isinstance(obj, (bytes, bytearray)):
        raw = bytes(obj)
    elif isinstance(obj, str):
        raw = obj.encode("utf-8")
    else:
        raw = canonical_json(obj)
    return hashlib.sha256(raw).hexdigest()


def _validate_finite_float(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float, Decimal)):
        raise ValueError(f"{name} must be a finite numeric value (not bool), got {type(value).__name__}")
    num = float(value)
    if not math.isfinite(num):
        raise ValueError(f"{name} must be finite, got {value!r}")
    if num == 0.0:
        return 0.0
    return num


def validate_unit_float(value: Any, name: str = "value") -> float:
    """Validate a finite float in ``[0.0, 1.0]`` (rejects bool, NaN, Inf)."""
    num = _validate_finite_float(value, name)
    if num < 0.0 or num > 1.0:
        raise ValueError(f"{name} must be in [0.0, 1.0], got {num}")
    return round(num, 6)


def validate_non_negative_float(value: Any, name: str = "value") -> float:
    """Validate a finite float ``>= 0.0`` (rejects bool, NaN, Inf)."""
    num = _validate_finite_float(value, name)
    if num < 0.0:
        raise ValueError(f"{name} must be >= 0.0, got {num}")
    return round(num, 6)


def validate_exact_decimal_str(value: Any, name: str = "amount") -> str:
    """Validate an exact decimal monetary/base-unit string (ADR-001: NO float/bool)."""
    if isinstance(value, bool) or isinstance(value, float):
        raise ValueError(f"{name} must be exact int/str/Decimal, never float or bool")
    if isinstance(value, int):
        return format(Decimal(value), "f")
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise ValueError(f"{name} must be finite Decimal, got {value!r}")
        return format(value, "f")
    if isinstance(value, str):
        cleaned = value.strip().replace(",", "")
        if not cleaned:
            raise ValueError(f"{name} must be a non-empty exact decimal string")
        try:
            d = Decimal(cleaned)
        except InvalidOperation as exc:
            raise ValueError(f"Invalid exact decimal string for {name}: {value!r}") from exc
        if not d.is_finite():
            raise ValueError(f"{name} must be finite, got {value!r}")
        return format(d, "f")
    raise ValueError(f"Unsupported type for exact decimal {name}: {type(value).__name__}")


def _req_non_empty_str(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value.strip()


def _req_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be int (not bool), got {type(value).__name__}")
    return int(value)


def _opt_int(value: Any, name: str) -> int | None:
    if value is None:
        return None
    return _req_int(value, name)


def _freeze_str_tuple(items: Sequence[Any] | None) -> tuple[str, ...]:
    if not items:
        return ()
    return tuple(str(x) for x in items)


def _freeze_int_tuple(items: Sequence[Any] | None, name: str) -> tuple[int, ...]:
    if not items:
        return ()
    return tuple(_req_int(x, name) for x in items)


def _freeze_float_dict(mapping: Mapping[str, Any] | None, name: str) -> dict[str, float]:
    if not mapping:
        return {}
    out: dict[str, float] = {}
    for k, v in mapping.items():
        out[str(k)] = round(_validate_finite_float(v, f"{name}[{k!r}]"), 6)
    return out


def _freeze_decimal_dict(mapping: Mapping[str, Any] | None, name: str) -> dict[str, str]:
    if not mapping:
        return {}
    out: dict[str, str] = {}
    for k, v in mapping.items():
        out[str(k)] = validate_exact_decimal_str(v, f"{name}[{k!r}]")
    return out


def _freeze_str_dict(mapping: Mapping[str, Any] | None) -> dict[str, str]:
    if not mapping:
        return {}
    return {str(k): str(v) for k, v in mapping.items()}


def _freeze_dict_tuple(items: Sequence[Mapping[str, Any]] | None) -> tuple[dict[str, Any], ...]:
    if not items:
        return ()
    return tuple(dict(item) for item in items)


# ---------------------------------------------------------------------------
# Core observation, verdict, claim, verification & disagreement contracts
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SignalObservation:
    """Blind-capable, temporally stamped observation fed to intelligence subsystems."""

    observation_id: str
    subject_id: str
    chain_id: int
    event_time: int | None
    observation_time: int
    publication_time: int | None = None
    envelope_ids: tuple[str, ...] = ()
    numeric_features: dict[str, float] = field(default_factory=dict)
    categorical_features: dict[str, str] = field(default_factory=dict)
    sequence_tokens: tuple[str, ...] = ()
    sequence_timestamps: tuple[int, ...] = ()
    graph_edges: tuple[dict[str, Any], ...] = ()
    raw_evidence_texts: tuple[str, ...] = ()
    exact_amounts: dict[str, str] = field(default_factory=dict)
    cohort_id: str = "default"
    provenance_class: str = "controlled_synthetic_control"
    blind_sanitized: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "observation_id", _req_non_empty_str(self.observation_id, "observation_id"))
        object.__setattr__(self, "subject_id", _req_non_empty_str(self.subject_id, "subject_id"))
        cid = _req_int(self.chain_id, "chain_id")
        if cid < 0:
            raise ValueError(f"chain_id must be >= 0, got {cid}")
        object.__setattr__(self, "chain_id", cid)
        object.__setattr__(self, "event_time", _opt_int(self.event_time, "event_time"))
        object.__setattr__(self, "observation_time", _req_int(self.observation_time, "observation_time"))
        object.__setattr__(self, "publication_time", _opt_int(self.publication_time, "publication_time"))
        object.__setattr__(self, "envelope_ids", _freeze_str_tuple(self.envelope_ids))
        object.__setattr__(self, "numeric_features", _freeze_float_dict(self.numeric_features, "numeric_features"))
        object.__setattr__(self, "categorical_features", _freeze_str_dict(self.categorical_features))
        tokens = _freeze_str_tuple(self.sequence_tokens)
        seq_ts = _freeze_int_tuple(self.sequence_timestamps, "sequence_timestamps")
        if seq_ts and len(seq_ts) != len(tokens):
            raise ValueError(
                f"sequence_timestamps length ({len(seq_ts)}) must match sequence_tokens length ({len(tokens)})"
            )
        object.__setattr__(self, "sequence_tokens", tokens)
        object.__setattr__(self, "sequence_timestamps", seq_ts)
        object.__setattr__(self, "graph_edges", _freeze_dict_tuple(self.graph_edges))
        object.__setattr__(self, "raw_evidence_texts", _freeze_str_tuple(self.raw_evidence_texts))
        object.__setattr__(self, "exact_amounts", _freeze_decimal_dict(self.exact_amounts, "exact_amounts"))
        object.__setattr__(self, "cohort_id", str(self.cohort_id or "default"))
        if self.provenance_class not in PROVENANCE_CLASSES:
            raise ValueError(
                f"Invalid provenance_class {self.provenance_class!r}; expected one of {PROVENANCE_CLASSES}"
            )
        if not isinstance(self.blind_sanitized, bool):
            raise ValueError("blind_sanitized must be bool")

    def is_visible_at(self, as_of_ts: int, *, require_publication_time: bool = False) -> bool:
        """Three-clock visibility check (ADR-005)."""
        cutoff = _req_int(as_of_ts, "as_of_ts")
        if self.observation_time > cutoff:
            return False
        if self.event_time is not None and self.event_time > cutoff:
            return False
        if require_publication_time and self.publication_time is None:
            return False
        if self.publication_time is not None and self.publication_time > cutoff:
            return False
        return True

    def to_dict(self) -> dict[str, Any]:
        return {
            "observation_id": self.observation_id,
            "subject_id": self.subject_id,
            "chain_id": self.chain_id,
            "event_time": self.event_time,
            "observation_time": self.observation_time,
            "publication_time": self.publication_time,
            "envelope_ids": list(self.envelope_ids),
            "numeric_features": dict(self.numeric_features),
            "categorical_features": dict(self.categorical_features),
            "sequence_tokens": list(self.sequence_tokens),
            "sequence_timestamps": list(self.sequence_timestamps),
            "graph_edges": [dict(e) for e in self.graph_edges],
            "raw_evidence_texts": list(self.raw_evidence_texts),
            "exact_amounts": dict(self.exact_amounts),
            "cohort_id": self.cohort_id,
            "provenance_class": self.provenance_class,
            "blind_sanitized": self.blind_sanitized,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "SignalObservation":
        return cls(
            observation_id=str(data["observation_id"]),
            subject_id=str(data["subject_id"]),
            chain_id=_req_int(data["chain_id"], "chain_id"),
            event_time=data.get("event_time"),
            observation_time=_req_int(data["observation_time"], "observation_time"),
            publication_time=data.get("publication_time"),
            envelope_ids=tuple(data.get("envelope_ids") or ()),
            numeric_features=dict(data.get("numeric_features") or {}),
            categorical_features=dict(data.get("categorical_features") or {}),
            sequence_tokens=tuple(data.get("sequence_tokens") or ()),
            sequence_timestamps=tuple(data.get("sequence_timestamps") or ()),
            graph_edges=tuple(dict(e) for e in (data.get("graph_edges") or ())),
            raw_evidence_texts=tuple(data.get("raw_evidence_texts") or ()),
            exact_amounts=dict(data.get("exact_amounts") or {}),
            cohort_id=str(data.get("cohort_id", "default")),
            provenance_class=str(data.get("provenance_class", "controlled_synthetic_control")),
            blind_sanitized=bool(data.get("blind_sanitized", False)),
        )


@dataclass(frozen=True)
class SubsystemVerdict:
    """Standardized output emitted by each of the 5 intelligence subsystems."""

    modality: str
    risk_score: float
    confidence: float
    epistemic_uncertainty: float
    aleatoric_uncertainty: float
    label: str
    hypothesis_tags: tuple[str, ...] = ()
    evidence_refs: tuple[str, ...] = ()
    reasons: tuple[str, ...] = ()
    metrics: dict[str, Any] = field(default_factory=dict)
    backend_provenance: dict[str, Any] = field(default_factory=dict)
    version: str = "0.5.0"

    def __post_init__(self) -> None:
        if self.modality not in MODALITY_NAMES:
            raise ValueError(f"Invalid modality {self.modality!r}; expected one of {MODALITY_NAMES}")
        object.__setattr__(self, "risk_score", validate_unit_float(self.risk_score, "risk_score"))
        object.__setattr__(self, "confidence", validate_unit_float(self.confidence, "confidence"))
        object.__setattr__(
            self,
            "epistemic_uncertainty",
            validate_unit_float(self.epistemic_uncertainty, "epistemic_uncertainty"),
        )
        object.__setattr__(
            self,
            "aleatoric_uncertainty",
            validate_unit_float(self.aleatoric_uncertainty, "aleatoric_uncertainty"),
        )
        if self.label not in SUBSYSTEM_LABELS:
            raise ValueError(f"Invalid label {self.label!r}; expected one of {SUBSYSTEM_LABELS}")
        object.__setattr__(self, "hypothesis_tags", _freeze_str_tuple(self.hypothesis_tags))
        object.__setattr__(self, "evidence_refs", _freeze_str_tuple(self.evidence_refs))
        object.__setattr__(self, "reasons", _freeze_str_tuple(self.reasons))
        object.__setattr__(self, "metrics", dict(self.metrics))
        object.__setattr__(self, "backend_provenance", dict(self.backend_provenance))
        object.__setattr__(self, "version", _req_non_empty_str(self.version, "version"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "modality": self.modality,
            "risk_score": self.risk_score,
            "confidence": self.confidence,
            "epistemic_uncertainty": self.epistemic_uncertainty,
            "aleatoric_uncertainty": self.aleatoric_uncertainty,
            "label": self.label,
            "hypothesis_tags": list(self.hypothesis_tags),
            "evidence_refs": list(self.evidence_refs),
            "reasons": list(self.reasons),
            "metrics": dict(self.metrics),
            "backend_provenance": dict(self.backend_provenance),
            "version": self.version,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "SubsystemVerdict":
        return cls(
            modality=str(data["modality"]),
            risk_score=data["risk_score"],
            confidence=data["confidence"],
            epistemic_uncertainty=data["epistemic_uncertainty"],
            aleatoric_uncertainty=data["aleatoric_uncertainty"],
            label=str(data["label"]),
            hypothesis_tags=tuple(data.get("hypothesis_tags") or ()),
            evidence_refs=tuple(data.get("evidence_refs") or ()),
            reasons=tuple(data.get("reasons") or ()),
            metrics=dict(data.get("metrics") or {}),
            backend_provenance=dict(data.get("backend_provenance") or {}),
            version=str(data.get("version", "0.5.0")),
        )


@dataclass(frozen=True)
class ClaimRecord:
    """Structured reasoning claim subject to independent verification."""

    claim_id: str
    statement: str
    source_modality: str
    evidence_refs: tuple[str, ...] = ()
    depends_on_claims: tuple[str, ...] = ()
    claimed_timestamp: int | None = None
    causal_predecessor_refs: tuple[str, ...] = ()
    financial_fields: dict[str, str] = field(default_factory=dict)
    attributes_actor: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "claim_id", _req_non_empty_str(self.claim_id, "claim_id"))
        object.__setattr__(self, "statement", _req_non_empty_str(self.statement, "statement"))
        if self.source_modality not in MODALITY_NAMES:
            raise ValueError(
                f"Invalid source_modality {self.source_modality!r}; expected one of {MODALITY_NAMES}"
            )
        object.__setattr__(self, "evidence_refs", _freeze_str_tuple(self.evidence_refs))
        object.__setattr__(self, "depends_on_claims", _freeze_str_tuple(self.depends_on_claims))
        object.__setattr__(self, "claimed_timestamp", _opt_int(self.claimed_timestamp, "claimed_timestamp"))
        object.__setattr__(self, "causal_predecessor_refs", _freeze_str_tuple(self.causal_predecessor_refs))
        object.__setattr__(self, "financial_fields", _freeze_decimal_dict(self.financial_fields, "financial_fields"))
        if not isinstance(self.attributes_actor, bool):
            raise ValueError("attributes_actor must be bool")

    def to_dict(self) -> dict[str, Any]:
        return {
            "claim_id": self.claim_id,
            "statement": self.statement,
            "source_modality": self.source_modality,
            "evidence_refs": list(self.evidence_refs),
            "depends_on_claims": list(self.depends_on_claims),
            "claimed_timestamp": self.claimed_timestamp,
            "causal_predecessor_refs": list(self.causal_predecessor_refs),
            "financial_fields": dict(self.financial_fields),
            "attributes_actor": self.attributes_actor,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ClaimRecord":
        return cls(
            claim_id=str(data["claim_id"]),
            statement=str(data["statement"]),
            source_modality=str(data["source_modality"]),
            evidence_refs=tuple(data.get("evidence_refs") or ()),
            depends_on_claims=tuple(data.get("depends_on_claims") or ()),
            claimed_timestamp=data.get("claimed_timestamp"),
            causal_predecessor_refs=tuple(data.get("causal_predecessor_refs") or ()),
            financial_fields=dict(data.get("financial_fields") or {}),
            attributes_actor=bool(data.get("attributes_actor", False)),
        )


@dataclass(frozen=True)
class VerificationReport:
    """Output of independent deterministic reasoning & citation verification."""

    passed: bool
    verified_claims: tuple[str, ...] = ()
    rejected_claims: tuple[dict[str, Any], ...] = ()
    invariant_checks: dict[str, Any] = field(default_factory=dict)
    contradictions: tuple[dict[str, Any], ...] = ()
    verification_sha256: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.passed, bool):
            raise ValueError("passed must be bool")
        object.__setattr__(self, "verified_claims", _freeze_str_tuple(self.verified_claims))
        object.__setattr__(self, "rejected_claims", _freeze_dict_tuple(self.rejected_claims))
        object.__setattr__(self, "invariant_checks", dict(self.invariant_checks))
        object.__setattr__(self, "contradictions", _freeze_dict_tuple(self.contradictions))
        if not self.verification_sha256:
            object.__setattr__(self, "verification_sha256", sha256_canonical(self._body_dict()))

    def _body_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "verified_claims": list(self.verified_claims),
            "rejected_claims": [dict(c) for c in self.rejected_claims],
            "invariant_checks": dict(self.invariant_checks),
            "contradictions": [dict(c) for c in self.contradictions],
        }

    def to_dict(self) -> dict[str, Any]:
        body = self._body_dict()
        body["verification_sha256"] = self.verification_sha256
        return body

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "VerificationReport":
        return cls(
            passed=bool(data["passed"]),
            verified_claims=tuple(data.get("verified_claims") or ()),
            rejected_claims=tuple(dict(c) for c in (data.get("rejected_claims") or ())),
            invariant_checks=dict(data.get("invariant_checks") or {}),
            contradictions=tuple(dict(c) for c in (data.get("contradictions") or ())),
            verification_sha256=str(data.get("verification_sha256", "")),
        )


@dataclass(frozen=True)
class PairwiseDissent:
    """Explicit disagreement record between two intelligence modalities."""

    modality_a: str
    modality_b: str
    score_delta: float
    weighted_conflict: float
    reason_code: str
    conflicting_evidence_refs: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.modality_a not in MODALITY_NAMES:
            raise ValueError(f"Invalid modality_a {self.modality_a!r}")
        if self.modality_b not in MODALITY_NAMES:
            raise ValueError(f"Invalid modality_b {self.modality_b!r}")
        object.__setattr__(self, "score_delta", validate_unit_float(self.score_delta, "score_delta"))
        object.__setattr__(self, "weighted_conflict", validate_unit_float(self.weighted_conflict, "weighted_conflict"))
        object.__setattr__(self, "reason_code", _req_non_empty_str(self.reason_code, "reason_code"))
        object.__setattr__(self, "conflicting_evidence_refs", _freeze_str_tuple(self.conflicting_evidence_refs))

    def to_dict(self) -> dict[str, Any]:
        return {
            "modality_a": self.modality_a,
            "modality_b": self.modality_b,
            "score_delta": self.score_delta,
            "weighted_conflict": self.weighted_conflict,
            "reason_code": self.reason_code,
            "conflicting_evidence_refs": list(self.conflicting_evidence_refs),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "PairwiseDissent":
        return cls(
            modality_a=str(data["modality_a"]),
            modality_b=str(data["modality_b"]),
            score_delta=data["score_delta"],
            weighted_conflict=data["weighted_conflict"],
            reason_code=str(data["reason_code"]),
            conflicting_evidence_refs=tuple(data.get("conflicting_evidence_refs") or ()),
        )


@dataclass(frozen=True)
class DisagreementReport:
    """Multi-modality disagreement metrics and escalation routing decision."""

    conflict_score: float
    modality_jsd: float
    mean_epistemic_uncertainty: float
    hard_veto_conflicts: tuple[str, ...] = ()
    pairwise_dissents: tuple[PairwiseDissent, ...] = ()
    escalation_route: str = "abstain_request_evidence"
    summary_reasons: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "conflict_score", validate_unit_float(self.conflict_score, "conflict_score"))
        object.__setattr__(self, "modality_jsd", validate_unit_float(self.modality_jsd, "modality_jsd"))
        object.__setattr__(
            self,
            "mean_epistemic_uncertainty",
            validate_unit_float(self.mean_epistemic_uncertainty, "mean_epistemic_uncertainty"),
        )
        object.__setattr__(self, "hard_veto_conflicts", _freeze_str_tuple(self.hard_veto_conflicts))
        object.__setattr__(self, "pairwise_dissents", tuple(self.pairwise_dissents))
        if self.escalation_route not in ESCALATION_ROUTES:
            raise ValueError(
                f"Invalid escalation_route {self.escalation_route!r}; expected one of {ESCALATION_ROUTES}"
            )
        object.__setattr__(self, "summary_reasons", _freeze_str_tuple(self.summary_reasons))

    def to_dict(self) -> dict[str, Any]:
        return {
            "conflict_score": self.conflict_score,
            "modality_jsd": self.modality_jsd,
            "mean_epistemic_uncertainty": self.mean_epistemic_uncertainty,
            "hard_veto_conflicts": list(self.hard_veto_conflicts),
            "pairwise_dissents": [d.to_dict() for d in self.pairwise_dissents],
            "escalation_route": self.escalation_route,
            "summary_reasons": list(self.summary_reasons),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "DisagreementReport":
        return cls(
            conflict_score=data["conflict_score"],
            modality_jsd=data["modality_jsd"],
            mean_epistemic_uncertainty=data["mean_epistemic_uncertainty"],
            hard_veto_conflicts=tuple(data.get("hard_veto_conflicts") or ()),
            pairwise_dissents=tuple(
                PairwiseDissent.from_dict(d) for d in (data.get("pairwise_dissents") or ())
            ),
            escalation_route=str(data.get("escalation_route", "abstain_request_evidence")),
            summary_reasons=tuple(data.get("summary_reasons") or ()),
        )


@dataclass(frozen=True)
class IntelligenceVerdict:
    """Immutable, SHA-256 content-pinned output of the 5-system intelligence stack."""

    verdict_id: str
    observation_id: str
    subject_id: str
    as_of_ts: int
    model_bundle_id: str
    subsystem_verdicts: dict[str, SubsystemVerdict]
    disagreement: DisagreementReport
    verification: VerificationReport
    claims: tuple[ClaimRecord, ...] = ()
    overall_risk_score: float = 0.0
    overall_label: str = "abstain"
    overall_epistemic_uncertainty: float = 1.0
    schema_version: str = INTELLIGENCE_SCHEMA_VERSION
    verdict_sha256: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "verdict_id", _req_non_empty_str(self.verdict_id, "verdict_id"))
        object.__setattr__(self, "observation_id", _req_non_empty_str(self.observation_id, "observation_id"))
        object.__setattr__(self, "subject_id", _req_non_empty_str(self.subject_id, "subject_id"))
        object.__setattr__(self, "as_of_ts", _req_int(self.as_of_ts, "as_of_ts"))
        object.__setattr__(self, "model_bundle_id", _req_non_empty_str(self.model_bundle_id, "model_bundle_id"))
        verdicts: dict[str, SubsystemVerdict] = {}
        for mod, sv in self.subsystem_verdicts.items():
            if mod not in MODALITY_NAMES:
                raise ValueError(f"Unknown modality key {mod!r}; expected one of {MODALITY_NAMES}")
            if sv.modality != mod:
                raise ValueError(f"SubsystemVerdict modality mismatch: key={mod!r}, value={sv.modality!r}")
            verdicts[mod] = sv
        object.__setattr__(self, "subsystem_verdicts", verdicts)
        object.__setattr__(self, "claims", tuple(self.claims))
        object.__setattr__(self, "overall_risk_score", validate_unit_float(self.overall_risk_score, "overall_risk_score"))
        if self.overall_label not in SUBSYSTEM_LABELS:
            raise ValueError(f"Invalid overall_label {self.overall_label!r}; expected one of {SUBSYSTEM_LABELS}")
        object.__setattr__(
            self,
            "overall_epistemic_uncertainty",
            validate_unit_float(self.overall_epistemic_uncertainty, "overall_epistemic_uncertainty"),
        )
        if not self.verdict_sha256:
            object.__setattr__(self, "verdict_sha256", sha256_canonical(self._body_dict()))

    def _body_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "verdict_id": self.verdict_id,
            "observation_id": self.observation_id,
            "subject_id": self.subject_id,
            "as_of_ts": self.as_of_ts,
            "model_bundle_id": self.model_bundle_id,
            "subsystem_verdicts": {k: self.subsystem_verdicts[k].to_dict() for k in sorted(self.subsystem_verdicts)},
            "disagreement": self.disagreement.to_dict(),
            "verification": self.verification.to_dict(),
            "claims": [c.to_dict() for c in self.claims],
            "overall_risk_score": self.overall_risk_score,
            "overall_label": self.overall_label,
            "overall_epistemic_uncertainty": self.overall_epistemic_uncertainty,
        }

    def to_dict(self) -> dict[str, Any]:
        body = self._body_dict()
        body["verdict_sha256"] = self.verdict_sha256
        return body

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "IntelligenceVerdict":
        sv_map = {
            str(k): SubsystemVerdict.from_dict(v)
            for k, v in (data.get("subsystem_verdicts") or {}).items()
        }
        return cls(
            verdict_id=str(data["verdict_id"]),
            schema_version=str(data.get("schema_version", INTELLIGENCE_SCHEMA_VERSION)),
            observation_id=str(data["observation_id"]),
            subject_id=str(data["subject_id"]),
            as_of_ts=_req_int(data["as_of_ts"], "as_of_ts"),
            model_bundle_id=str(data["model_bundle_id"]),
            subsystem_verdicts=sv_map,
            disagreement=DisagreementReport.from_dict(data["disagreement"]),
            verification=VerificationReport.from_dict(data["verification"]),
            claims=tuple(ClaimRecord.from_dict(c) for c in (data.get("claims") or ())),
            overall_risk_score=data["overall_risk_score"],
            overall_label=str(data["overall_label"]),
            overall_epistemic_uncertainty=data["overall_epistemic_uncertainty"],
            verdict_sha256=str(data.get("verdict_sha256", "")),
        )


def build_intelligence_verdict(
    *,
    verdict_id: str,
    observation_id: str,
    subject_id: str,
    as_of_ts: int,
    model_bundle_id: str,
    subsystem_verdicts: Mapping[str, SubsystemVerdict],
    disagreement: DisagreementReport,
    verification: VerificationReport,
    claims: Sequence[ClaimRecord] = (),
    overall_risk_score: float,
    overall_label: str,
    overall_epistemic_uncertainty: float,
) -> IntelligenceVerdict:
    """Construct an immutable, SHA-256 content-pinned ``IntelligenceVerdict``."""
    return IntelligenceVerdict(
        verdict_id=verdict_id,
        schema_version=INTELLIGENCE_SCHEMA_VERSION,
        observation_id=observation_id,
        subject_id=subject_id,
        as_of_ts=as_of_ts,
        model_bundle_id=model_bundle_id,
        subsystem_verdicts=dict(subsystem_verdicts),
        disagreement=disagreement,
        verification=verification,
        claims=tuple(claims),
        overall_risk_score=overall_risk_score,
        overall_label=overall_label,
        overall_epistemic_uncertainty=overall_epistemic_uncertainty,
        verdict_sha256="",
    )


# ---------------------------------------------------------------------------
# Research ingestion & long-term semantic memory contracts
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ResearchDocument:
    """Temporally gated security research document (never invents publication_time)."""

    doc_id: str
    title: str
    source_url: str
    source_type: str
    publication_time: int | None
    acquisition_time: int
    content_text: str
    extracted_mechanics: tuple[str, ...] = ()
    testable_observables: tuple[str, ...] = ()
    envelope_id: str | None = None
    content_sha256: str = ""
    temporal_gate_blocked: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "doc_id", _req_non_empty_str(self.doc_id, "doc_id"))
        object.__setattr__(self, "title", _req_non_empty_str(self.title, "title"))
        object.__setattr__(self, "source_url", _req_non_empty_str(self.source_url, "source_url"))
        object.__setattr__(self, "source_type", _req_non_empty_str(self.source_type, "source_type"))
        pub_t = _opt_int(self.publication_time, "publication_time")
        object.__setattr__(self, "publication_time", pub_t)
        object.__setattr__(self, "acquisition_time", _req_int(self.acquisition_time, "acquisition_time"))
        object.__setattr__(self, "content_text", str(self.content_text))
        object.__setattr__(self, "extracted_mechanics", _freeze_str_tuple(self.extracted_mechanics))
        object.__setattr__(self, "testable_observables", _freeze_str_tuple(self.testable_observables))
        if self.envelope_id is not None:
            object.__setattr__(self, "envelope_id", _req_non_empty_str(self.envelope_id, "envelope_id"))
        # Fail closed: missing publication_time ALWAYS blocks temporal-gated historical use.
        blocked = bool(self.temporal_gate_blocked or pub_t is None)
        object.__setattr__(self, "temporal_gate_blocked", blocked)
        if not self.content_sha256:
            body = {
                "schema_version": RESEARCH_DOC_SCHEMA_VERSION,
                "doc_id": self.doc_id,
                "title": self.title,
                "source_url": self.source_url,
                "source_type": self.source_type,
                "publication_time": self.publication_time,
                "content_text": self.content_text,
            }
            object.__setattr__(self, "content_sha256", sha256_canonical(body))

    def is_visible_at(self, as_of_ts: int) -> bool:
        """Strictly withheld when publication_time is None, blocked, or > as_of_ts."""
        cutoff = _req_int(as_of_ts, "as_of_ts")
        if self.temporal_gate_blocked or self.publication_time is None:
            return False
        return self.publication_time <= cutoff

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": RESEARCH_DOC_SCHEMA_VERSION,
            "doc_id": self.doc_id,
            "title": self.title,
            "source_url": self.source_url,
            "source_type": self.source_type,
            "publication_time": self.publication_time,
            "acquisition_time": self.acquisition_time,
            "content_text": self.content_text,
            "extracted_mechanics": list(self.extracted_mechanics),
            "testable_observables": list(self.testable_observables),
            "envelope_id": self.envelope_id,
            "content_sha256": self.content_sha256,
            "temporal_gate_blocked": self.temporal_gate_blocked,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ResearchDocument":
        return cls(
            doc_id=str(data["doc_id"]),
            title=str(data["title"]),
            source_url=str(data["source_url"]),
            source_type=str(data["source_type"]),
            publication_time=data.get("publication_time"),
            acquisition_time=_req_int(data["acquisition_time"], "acquisition_time"),
            content_text=str(data.get("content_text", "")),
            extracted_mechanics=tuple(data.get("extracted_mechanics") or ()),
            testable_observables=tuple(data.get("testable_observables") or ()),
            envelope_id=str(data["envelope_id"]) if data.get("envelope_id") is not None else None,
            content_sha256=str(data.get("content_sha256", "")),
            temporal_gate_blocked=bool(data.get("temporal_gate_blocked", False)),
        )


@dataclass(frozen=True)
class SemanticMemoryEntry:
    """Long-term memory record with anti-self-reinforcing adjudication gate."""

    memory_id: str
    memory_kind: str  # episodic | conceptual | research
    text: str
    keywords: tuple[str, ...] = ()
    observable_features: dict[str, Any] = field(default_factory=dict)
    source_envelope_ids: tuple[str, ...] = ()
    publication_time: int | None = None
    observation_time: int = 0
    adjudication_id: str | None = None
    provenance: str = "verified_observation"
    relevance_score: float = 1.0
    access_count: int = 0
    last_accessed_ts: int = 0
    created_ts: int = 0
    superseded_by: str | None = None
    content_sha256: str = ""
    adjudication_status: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "memory_id", _req_non_empty_str(self.memory_id, "memory_id"))
        if self.memory_kind not in MEMORY_KINDS:
            raise ValueError(f"Invalid memory_kind {self.memory_kind!r}; expected one of {MEMORY_KINDS}")
        object.__setattr__(self, "text", _req_non_empty_str(self.text, "text"))
        object.__setattr__(self, "keywords", _freeze_str_tuple(self.keywords))
        object.__setattr__(self, "observable_features", dict(self.observable_features))
        object.__setattr__(self, "source_envelope_ids", _freeze_str_tuple(self.source_envelope_ids))
        object.__setattr__(self, "publication_time", _opt_int(self.publication_time, "publication_time"))
        object.__setattr__(self, "observation_time", _req_int(self.observation_time, "observation_time"))
        adj_id = str(self.adjudication_id).strip() if self.adjudication_id is not None else None
        if adj_id == "":
            adj_id = None
        object.__setattr__(self, "adjudication_id", adj_id)
        if self.provenance not in MEMORY_PROVENANCES:
            raise ValueError(f"Invalid provenance {self.provenance!r}; expected one of {MEMORY_PROVENANCES}")
        object.__setattr__(self, "relevance_score", validate_non_negative_float(self.relevance_score, "relevance_score"))
        ac = _req_int(self.access_count, "access_count")
        if ac < 0:
            raise ValueError(f"access_count must be >= 0, got {ac}")
        object.__setattr__(self, "access_count", ac)
        object.__setattr__(self, "last_accessed_ts", _req_int(self.last_accessed_ts, "last_accessed_ts"))
        object.__setattr__(self, "created_ts", _req_int(self.created_ts, "created_ts"))
        if self.superseded_by is not None:
            object.__setattr__(self, "superseded_by", _req_non_empty_str(self.superseded_by, "superseded_by"))

        # Determine / validate anti-self-reinforcing adjudication status
        status = self.adjudication_status.strip() if self.adjudication_status else ""
        if not status:
            if adj_id is not None:
                status = "validated"
            elif self.provenance in {"ai_hypothesis", "adjudicated_hypothesis"}:
                status = "quarantined"
            elif self.memory_kind == "conceptual" and self.provenance not in {
                "confirmed_incident",
                "published_research",
                "verified_observation",
            }:
                status = "quarantined"
            else:
                status = "validated"
        if status not in MEMORY_ADJUDICATION_STATUSES:
            raise ValueError(
                f"Invalid adjudication_status {status!r}; expected one of {MEMORY_ADJUDICATION_STATUSES}"
            )
        if status == "validated":
            if self.provenance == "ai_hypothesis" and adj_id is None:
                raise ValueError(
                    "Anti-self-reinforcing gate: ai_hypothesis cannot be marked validated without adjudication_id"
                )
            if self.memory_kind == "conceptual" and self.provenance in {
                "ai_hypothesis",
                "adjudicated_hypothesis",
            } and adj_id is None:
                raise ValueError(
                    "Anti-self-reinforcing gate: AI-derived conceptual memory cannot be marked validated without adjudication_id"
                )
        object.__setattr__(self, "adjudication_status", status)

        if not self.content_sha256:
            body = {
                "schema_version": MEMORY_ENTRY_SCHEMA_VERSION,
                "memory_id": self.memory_id,
                "memory_kind": self.memory_kind,
                "text": self.text,
                "keywords": list(self.keywords),
                "observable_features": dict(self.observable_features),
                "source_envelope_ids": list(self.source_envelope_ids),
                "publication_time": self.publication_time,
                "observation_time": self.observation_time,
                "provenance": self.provenance,
            }
            object.__setattr__(self, "content_sha256", sha256_canonical(body))

    def is_visible_at(self, as_of_ts: int, *, include_unvalidated: bool = False) -> bool:
        """Strictly enforce temporal gating and validated-only default retrieval."""
        cutoff = _req_int(as_of_ts, "as_of_ts")
        if self.observable_features.get("temporal_gate_blocked") is True:
            return False
        if not include_unvalidated and self.adjudication_status != "validated":
            return False
        if self.observation_time > cutoff:
            return False
        if self.memory_kind == "research":
            if self.publication_time is None or self.publication_time > cutoff:
                return False
        elif self.publication_time is not None and self.publication_time > cutoff:
            return False
        return True

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": MEMORY_ENTRY_SCHEMA_VERSION,
            "memory_id": self.memory_id,
            "memory_kind": self.memory_kind,
            "text": self.text,
            "keywords": list(self.keywords),
            "observable_features": dict(self.observable_features),
            "source_envelope_ids": list(self.source_envelope_ids),
            "publication_time": self.publication_time,
            "observation_time": self.observation_time,
            "adjudication_id": self.adjudication_id,
            "provenance": self.provenance,
            "relevance_score": self.relevance_score,
            "access_count": self.access_count,
            "last_accessed_ts": self.last_accessed_ts,
            "created_ts": self.created_ts,
            "superseded_by": self.superseded_by,
            "content_sha256": self.content_sha256,
            "adjudication_status": self.adjudication_status,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "SemanticMemoryEntry":
        return cls(
            memory_id=str(data["memory_id"]),
            memory_kind=str(data["memory_kind"]),
            text=str(data["text"]),
            keywords=tuple(data.get("keywords") or ()),
            observable_features=dict(data.get("observable_features") or {}),
            source_envelope_ids=tuple(data.get("source_envelope_ids") or ()),
            publication_time=data.get("publication_time"),
            observation_time=_req_int(data.get("observation_time", 0), "observation_time"),
            adjudication_id=str(data["adjudication_id"]) if data.get("adjudication_id") is not None else None,
            provenance=str(data.get("provenance", "verified_observation")),
            relevance_score=data.get("relevance_score", 1.0),
            access_count=_req_int(data.get("access_count", 0), "access_count"),
            last_accessed_ts=_req_int(data.get("last_accessed_ts", 0), "last_accessed_ts"),
            created_ts=_req_int(data.get("created_ts", 0), "created_ts"),
            superseded_by=str(data["superseded_by"]) if data.get("superseded_by") is not None else None,
            content_sha256=str(data.get("content_sha256", "")),
            adjudication_status=str(data.get("adjudication_status", "")),
        )


# ---------------------------------------------------------------------------
# Continual learning, adjudication, versioning & degradation contracts
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class AdjudicationRecord:
    """Immutable human adjudication decision gating continual learning."""

    adjudication_id: str
    verdict_id: str
    observation_id: str
    decision: str  # approved | rejected | deferred
    reviewer_id: str
    rationale: str
    label_override: str | None = None
    verified_evidence_refs: tuple[str, ...] = ()
    created_ts: int = 0
    adjudication_sha256: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "adjudication_id", _req_non_empty_str(self.adjudication_id, "adjudication_id"))
        object.__setattr__(self, "verdict_id", _req_non_empty_str(self.verdict_id, "verdict_id"))
        object.__setattr__(self, "observation_id", _req_non_empty_str(self.observation_id, "observation_id"))
        if self.decision not in ADJUDICATION_DECISIONS:
            raise ValueError(
                f"Invalid decision {self.decision!r}; expected one of {ADJUDICATION_DECISIONS}"
            )
        object.__setattr__(self, "reviewer_id", _req_non_empty_str(self.reviewer_id, "reviewer_id"))
        object.__setattr__(self, "rationale", _req_non_empty_str(self.rationale, "rationale"))
        if self.label_override is not None:
            if self.label_override not in SUBSYSTEM_LABELS:
                raise ValueError(
                    f"Invalid label_override {self.label_override!r}; expected one of {SUBSYSTEM_LABELS}"
                )
        object.__setattr__(self, "verified_evidence_refs", _freeze_str_tuple(self.verified_evidence_refs))
        object.__setattr__(self, "created_ts", _req_int(self.created_ts, "created_ts"))
        if not self.adjudication_sha256:
            object.__setattr__(self, "adjudication_sha256", sha256_canonical(self._body_dict()))

    def _body_dict(self) -> dict[str, Any]:
        return {
            "schema_version": ADJUDICATION_SCHEMA_VERSION,
            "adjudication_id": self.adjudication_id,
            "verdict_id": self.verdict_id,
            "observation_id": self.observation_id,
            "decision": self.decision,
            "reviewer_id": self.reviewer_id,
            "rationale": self.rationale,
            "label_override": self.label_override,
            "verified_evidence_refs": list(self.verified_evidence_refs),
            "created_ts": self.created_ts,
        }

    def to_dict(self) -> dict[str, Any]:
        body = self._body_dict()
        body["adjudication_sha256"] = self.adjudication_sha256
        return body

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "AdjudicationRecord":
        return cls(
            adjudication_id=str(data["adjudication_id"]),
            verdict_id=str(data["verdict_id"]),
            observation_id=str(data["observation_id"]),
            decision=str(data["decision"]),
            reviewer_id=str(data["reviewer_id"]),
            rationale=str(data["rationale"]),
            label_override=str(data["label_override"]) if data.get("label_override") is not None else None,
            verified_evidence_refs=tuple(data.get("verified_evidence_refs") or ()),
            created_ts=_req_int(data.get("created_ts", 0), "created_ts"),
            adjudication_sha256=str(data.get("adjudication_sha256", "")),
        )


@dataclass(frozen=True)
class LearningCandidate:
    """State-machine envelope tracking a candidate through the anti-self-reinforcing gate."""

    candidate_id: str
    observation: SignalObservation
    verdict: IntelligenceVerdict
    verification_passed: bool
    adjudication: AdjudicationRecord | None = None
    status: str = "quarantined"

    def __post_init__(self) -> None:
        object.__setattr__(self, "candidate_id", _req_non_empty_str(self.candidate_id, "candidate_id"))
        if not isinstance(self.verification_passed, bool):
            raise ValueError("verification_passed must be bool")
        if self.status not in LEARNING_STATUSES:
            raise ValueError(f"Invalid status {self.status!r}; expected one of {LEARNING_STATUSES}")
        if self.status == "approved_for_learning":
            if not self.verification_passed:
                raise ValueError("approved_for_learning requires verification_passed=True")
            if self.adjudication is None or self.adjudication.decision != "approved":
                raise ValueError("approved_for_learning requires AdjudicationRecord with decision='approved'")
        if self.status == "verified_pending_adjudication" and not self.verification_passed:
            raise ValueError("verified_pending_adjudication requires verification_passed=True")

    def to_dict(self) -> dict[str, Any]:
        return {
            "candidate_id": self.candidate_id,
            "observation": self.observation.to_dict(),
            "verdict": self.verdict.to_dict(),
            "verification_passed": self.verification_passed,
            "adjudication": self.adjudication.to_dict() if self.adjudication is not None else None,
            "status": self.status,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "LearningCandidate":
        adj_raw = data.get("adjudication")
        return cls(
            candidate_id=str(data["candidate_id"]),
            observation=SignalObservation.from_dict(data["observation"]),
            verdict=IntelligenceVerdict.from_dict(data["verdict"]),
            verification_passed=bool(data["verification_passed"]),
            adjudication=AdjudicationRecord.from_dict(adj_raw) if isinstance(adj_raw, Mapping) else None,
            status=str(data.get("status", "quarantined")),
        )


@dataclass(frozen=True)
class ModelBundleManifest:
    """Immutable SHA-256 content-pinned manifest for a versioned model bundle."""

    bundle_id: str
    version: str
    parent_bundle_id: str | None
    status: str  # candidate | active | rolled_back | quarantined | archived
    training_cutoff_ts: int
    adjudication_ids: tuple[str, ...] = ()
    component_hashes: dict[str, str] = field(default_factory=dict)
    offline_eval_metrics: dict[str, Any] = field(default_factory=dict)
    created_ts: int = 0
    promoted_ts: int | None = None
    rolled_back_ts: int | None = None
    bundle_sha256: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "bundle_id", _req_non_empty_str(self.bundle_id, "bundle_id"))
        object.__setattr__(self, "version", _req_non_empty_str(self.version, "version"))
        if self.parent_bundle_id is not None:
            object.__setattr__(self, "parent_bundle_id", _req_non_empty_str(self.parent_bundle_id, "parent_bundle_id"))
        if self.status not in BUNDLE_STATUSES:
            raise ValueError(f"Invalid bundle status {self.status!r}; expected one of {BUNDLE_STATUSES}")
        object.__setattr__(self, "training_cutoff_ts", _req_int(self.training_cutoff_ts, "training_cutoff_ts"))
        object.__setattr__(self, "adjudication_ids", _freeze_str_tuple(self.adjudication_ids))
        object.__setattr__(self, "component_hashes", _freeze_str_dict(self.component_hashes))
        object.__setattr__(self, "offline_eval_metrics", dict(self.offline_eval_metrics))
        object.__setattr__(self, "created_ts", _req_int(self.created_ts, "created_ts"))
        object.__setattr__(self, "promoted_ts", _opt_int(self.promoted_ts, "promoted_ts"))
        object.__setattr__(self, "rolled_back_ts", _opt_int(self.rolled_back_ts, "rolled_back_ts"))
        if not self.bundle_sha256:
            object.__setattr__(self, "bundle_sha256", sha256_canonical(self._body_dict()))

    def _body_dict(self) -> dict[str, Any]:
        return {
            "schema_version": MODEL_BUNDLE_SCHEMA_VERSION,
            "bundle_id": self.bundle_id,
            "version": self.version,
            "parent_bundle_id": self.parent_bundle_id,
            "training_cutoff_ts": self.training_cutoff_ts,
            "adjudication_ids": list(self.adjudication_ids),
            "component_hashes": dict(self.component_hashes),
            "offline_eval_metrics": dict(self.offline_eval_metrics),
            "created_ts": self.created_ts,
        }

    def to_dict(self) -> dict[str, Any]:
        body = self._body_dict()
        body["status"] = self.status
        body["promoted_ts"] = self.promoted_ts
        body["rolled_back_ts"] = self.rolled_back_ts
        body["bundle_sha256"] = self.bundle_sha256
        return body

    @classmethod
    def from_dict(cls, data: Mapping[str, Any], *, require_sha256: bool = True) -> "ModelBundleManifest":
        raw_sha = data.get("bundle_sha256")
        sha_str = raw_sha.strip() if isinstance(raw_sha, str) else ""
        if require_sha256 and not sha_str:
            raise ValueError("ModelBundleManifest.from_dict requires a non-empty bundle_sha256")
        inst = cls(
            bundle_id=str(data["bundle_id"]),
            version=str(data["version"]),
            parent_bundle_id=str(data["parent_bundle_id"]) if data.get("parent_bundle_id") is not None else None,
            status=str(data.get("status", "candidate")),
            training_cutoff_ts=_req_int(data["training_cutoff_ts"], "training_cutoff_ts"),
            adjudication_ids=tuple(data.get("adjudication_ids") or ()),
            component_hashes=dict(data.get("component_hashes") or {}),
            offline_eval_metrics=dict(data.get("offline_eval_metrics") or {}),
            created_ts=_req_int(data.get("created_ts", 0), "created_ts"),
            promoted_ts=data.get("promoted_ts"),
            rolled_back_ts=data.get("rolled_back_ts"),
            bundle_sha256=sha_str,
        )
        if sha_str:
            expected = sha256_canonical(inst._body_dict())
            if sha_str != expected:
                raise ValueError(
                    f"ModelBundleManifest bundle_sha256 mismatch: expected {expected}, got {sha_str}"
                )
        return inst


@dataclass(frozen=True)
class DegradationEvent:
    """Single detected regression or drift event on a model bundle."""

    event_id: str
    bundle_id: str
    metric_name: str
    baseline_value: float
    observed_value: float
    threshold: float
    delta: float
    detected_ts: int
    severity: str = "high"
    message: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "event_id", _req_non_empty_str(self.event_id, "event_id"))
        object.__setattr__(self, "bundle_id", _req_non_empty_str(self.bundle_id, "bundle_id"))
        object.__setattr__(self, "metric_name", _req_non_empty_str(self.metric_name, "metric_name"))
        object.__setattr__(self, "baseline_value", round(_validate_finite_float(self.baseline_value, "baseline_value"), 6))
        object.__setattr__(self, "observed_value", round(_validate_finite_float(self.observed_value, "observed_value"), 6))
        object.__setattr__(self, "threshold", round(_validate_finite_float(self.threshold, "threshold"), 6))
        object.__setattr__(self, "delta", round(_validate_finite_float(self.delta, "delta"), 6))
        object.__setattr__(self, "detected_ts", _req_int(self.detected_ts, "detected_ts"))
        if self.severity not in DEGRADATION_SEVERITIES:
            raise ValueError(f"Invalid severity {self.severity!r}; expected one of {DEGRADATION_SEVERITIES}")
        object.__setattr__(self, "message", str(self.message))

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "bundle_id": self.bundle_id,
            "metric_name": self.metric_name,
            "baseline_value": self.baseline_value,
            "observed_value": self.observed_value,
            "threshold": self.threshold,
            "delta": self.delta,
            "detected_ts": self.detected_ts,
            "severity": self.severity,
            "message": self.message,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "DegradationEvent":
        return cls(
            event_id=str(data["event_id"]),
            bundle_id=str(data["bundle_id"]),
            metric_name=str(data["metric_name"]),
            baseline_value=data["baseline_value"],
            observed_value=data["observed_value"],
            threshold=data["threshold"],
            delta=data["delta"],
            detected_ts=_req_int(data["detected_ts"], "detected_ts"),
            severity=str(data.get("severity", "high")),
            message=str(data.get("message", "")),
        )


@dataclass(frozen=True)
class DegradationReport:
    """Aggregated regression/drift evaluation determining keep vs alert vs rollback."""

    degraded: bool
    severity: str
    breached_metrics: tuple[str, ...] = ()
    recommended_action: str = "keep"  # keep | alert | rollback
    details: tuple[DegradationEvent, ...] = ()
    report_sha256: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.degraded, bool):
            raise ValueError("degraded must be bool")
        if self.severity not in DEGRADATION_SEVERITIES:
            raise ValueError(f"Invalid severity {self.severity!r}; expected one of {DEGRADATION_SEVERITIES}")
        object.__setattr__(self, "breached_metrics", _freeze_str_tuple(self.breached_metrics))
        if self.recommended_action not in DEGRADATION_ACTIONS:
            raise ValueError(
                f"Invalid recommended_action {self.recommended_action!r}; expected one of {DEGRADATION_ACTIONS}"
            )
        object.__setattr__(self, "details", tuple(self.details))
        if not self.report_sha256:
            object.__setattr__(self, "report_sha256", sha256_canonical(self._body_dict()))

    def _body_dict(self) -> dict[str, Any]:
        return {
            "schema_version": DEGRADATION_REPORT_SCHEMA_VERSION,
            "degraded": self.degraded,
            "severity": self.severity,
            "breached_metrics": list(self.breached_metrics),
            "recommended_action": self.recommended_action,
            "details": [e.to_dict() for e in self.details],
        }

    def to_dict(self) -> dict[str, Any]:
        body = self._body_dict()
        body["report_sha256"] = self.report_sha256
        return body

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "DegradationReport":
        return cls(
            degraded=bool(data["degraded"]),
            severity=str(data["severity"]),
            breached_metrics=tuple(data.get("breached_metrics") or ()),
            recommended_action=str(data.get("recommended_action", "keep")),
            details=tuple(DegradationEvent.from_dict(e) for e in (data.get("details") or ())),
            report_sha256=str(data.get("report_sha256", "")),
        )


# ---------------------------------------------------------------------------
# Subsystem Protocol
# ---------------------------------------------------------------------------

@runtime_checkable
class IntelligenceSubsystem(Protocol):
    """Protocol implemented by Statistical, Graph, Temporal, LLM, and Deterministic subsystems."""

    modality: str

    def assess(self, observation: SignalObservation, *, as_of_ts: int) -> SubsystemVerdict:
        """Evaluate *observation* strictly using facts visible at or before *as_of_ts*."""
        ...
