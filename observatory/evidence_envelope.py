"""Canonical Evidence Envelope (evidence-envelope/1) for BlockDawg Observatory.

Pure Python 3.12 stdlib. Every observation, disclosure, trace, static finding,
or external claim is wrapped in an immutable, SHA-256 content-pinned envelope
distinguishing:
  - ``event_time`` (on-chain block timestamp; None if unavailable — NEVER invented)
  - ``observation_time`` (when observer recorded the item)
  - ``publication_time`` (earliest verifiable disclosure time; None if unavailable — NEVER inferred)
  - ``acquisition_time`` (when payload was fetched from source/provider)

Supports append-only ``transformation_history`` and versioned updates via
``parent_revision`` (including chain reorganizations).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from observatory.incident_model import sha256_hex

ENVELOPE_SCHEMA_VERSION = "evidence-envelope/1"

SOURCE_TYPES: tuple[str, ...] = (
    "rpc_block_observation",
    "rpc_deployment_observation",
    "rpc_receipt_trace",
    "public_disclosure",
    "static_analysis",
    "dual_accounting_report",
    "external_claim",
)

VERIFICATION_STATUSES: tuple[str, ...] = (
    "unreviewed",
    "runtime_observed",
    "independently_verified",
    "disputed",
    "superseded_reorg",
)


def _opt_int(value: Any, name: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be int or None, got {type(value).__name__}")
    return int(value)


def _req_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be int, got {type(value).__name__}")
    return int(value)


@dataclass(frozen=True)
class EvidenceEnvelope:
    """Immutable canonical evidence envelope with all 14 required provenance fields."""

    evidence_id: str
    source_type: str
    source_reference: str
    chain_id: int
    event_time: int | None
    observation_time: int
    publication_time: int | None
    acquisition_time: int
    content_sha256: str
    parent_revision: str | None
    verification_status: str
    uncertainty: dict[str, Any] = field(default_factory=dict)
    transformation_history: tuple[dict[str, Any], ...] = ()
    schema_version: str = ENVELOPE_SCHEMA_VERSION
    payload: dict[str, Any] = field(default_factory=dict)
    envelope_sha256: str = ""

    def __post_init__(self) -> None:
        if not self.evidence_id or not str(self.evidence_id).strip():
            raise ValueError("evidence_id must be non-empty")
        if self.source_type not in SOURCE_TYPES:
            raise ValueError(f"Invalid source_type {self.source_type!r}; expected one of {SOURCE_TYPES}")
        if not self.source_reference or not str(self.source_reference).strip():
            raise ValueError("source_reference must be non-empty")
        if isinstance(self.chain_id, bool) or not isinstance(self.chain_id, int) or self.chain_id < 0:
            raise ValueError(f"chain_id must be int >= 0, got {self.chain_id!r}")
        object.__setattr__(self, "event_time", _opt_int(self.event_time, "event_time"))
        object.__setattr__(self, "observation_time", _req_int(self.observation_time, "observation_time"))
        object.__setattr__(self, "publication_time", _opt_int(self.publication_time, "publication_time"))
        object.__setattr__(self, "acquisition_time", _req_int(self.acquisition_time, "acquisition_time"))
        if self.verification_status not in VERIFICATION_STATUSES:
            raise ValueError(
                f"Invalid verification_status {self.verification_status!r}; expected one of {VERIFICATION_STATUSES}"
            )
        if not isinstance(self.content_sha256, str) or len(self.content_sha256) != 64:
            raise ValueError("content_sha256 must be a 64-char lowercase hex SHA-256 string")
        object.__setattr__(self, "uncertainty", dict(self.uncertainty))
        object.__setattr__(self, "payload", dict(self.payload))
        object.__setattr__(
            self,
            "transformation_history",
            tuple(dict(step) for step in self.transformation_history),
        )
        if not self.envelope_sha256:
            object.__setattr__(self, "envelope_sha256", compute_envelope_sha256(self._body_dict()))

    def _body_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "evidence_id": self.evidence_id,
            "source_type": self.source_type,
            "source_reference": self.source_reference,
            "chain_id": self.chain_id,
            "event_time": self.event_time,
            "observation_time": self.observation_time,
            "publication_time": self.publication_time,
            "acquisition_time": self.acquisition_time,
            "content_sha256": self.content_sha256,
            "parent_revision": self.parent_revision,
            "verification_status": self.verification_status,
            "uncertainty": dict(self.uncertainty),
            "transformation_history": [dict(step) for step in self.transformation_history],
            "payload": dict(self.payload),
        }

    def to_dict(self) -> dict[str, Any]:
        body = self._body_dict()
        body["envelope_sha256"] = self.envelope_sha256
        return body

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "EvidenceEnvelope":
        return cls(
            schema_version=str(data.get("schema_version", ENVELOPE_SCHEMA_VERSION)),
            evidence_id=str(data["evidence_id"]),
            source_type=str(data["source_type"]),
            source_reference=str(data["source_reference"]),
            chain_id=int(data["chain_id"]),
            event_time=data.get("event_time"),
            observation_time=int(data["observation_time"]),
            publication_time=data.get("publication_time"),
            acquisition_time=int(data["acquisition_time"]),
            content_sha256=str(data["content_sha256"]),
            parent_revision=str(data["parent_revision"]) if data.get("parent_revision") is not None else None,
            verification_status=str(data.get("verification_status", "unreviewed")),
            uncertainty=dict(data.get("uncertainty") or {}),
            transformation_history=tuple(dict(s) for s in (data.get("transformation_history") or ())),
            payload=dict(data.get("payload") or {}),
            envelope_sha256=str(data.get("envelope_sha256", "")),
        )


def compute_envelope_sha256(body: Mapping[str, Any]) -> str:
    """Compute canonical SHA-256 digest of an envelope body (excluding ``envelope_sha256``)."""
    filtered = {k: v for k, v in body.items() if k != "envelope_sha256"}
    return sha256_hex(filtered)


def build_evidence_envelope(
    *,
    evidence_id: str,
    source_type: str,
    source_reference: str,
    chain_id: int,
    observation_time: int,
    acquisition_time: int,
    payload: Mapping[str, Any],
    event_time: int | None = None,
    publication_time: int | None = None,
    parent_revision: str | None = None,
    verification_status: str = "unreviewed",
    uncertainty: Mapping[str, Any] | None = None,
    transformation_history: Sequence[Mapping[str, Any]] = (),
    actor: str = "observatory.observer",
) -> EvidenceEnvelope:
    """Construct and SHA-256 pin a canonical ``EvidenceEnvelope`` (evidence-envelope/1)."""
    payload_dict = dict(payload)
    content_pin = sha256_hex(payload_dict)

    history = [dict(s) for s in transformation_history]
    if not history:
        history.append(
            {
                "step": "acquire",
                "timestamp": int(acquisition_time),
                "actor": actor,
                "input_sha256": content_pin,
                "output_sha256": content_pin,
                "note": f"Acquired from {source_reference}",
            }
        )

    unc = dict(uncertainty or {})
    if event_time is None:
        unc.setdefault("event_time_unavailable", True)
    if publication_time is None:
        unc.setdefault("publication_time_unavailable", True)

    return EvidenceEnvelope(
        evidence_id=evidence_id,
        source_type=source_type,
        source_reference=source_reference,
        chain_id=chain_id,
        event_time=event_time,
        observation_time=observation_time,
        publication_time=publication_time,
        acquisition_time=acquisition_time,
        content_sha256=content_pin,
        parent_revision=parent_revision,
        verification_status=verification_status,
        uncertainty=unc,
        transformation_history=tuple(history),
        schema_version=ENVELOPE_SCHEMA_VERSION,
        payload=payload_dict,
    )


def verify_envelope_integrity(envelope: EvidenceEnvelope | Mapping[str, Any]) -> bool:
    """Verify schema version, payload ``content_sha256``, and canonical ``envelope_sha256``."""
    data = envelope.to_dict() if isinstance(envelope, EvidenceEnvelope) else dict(envelope)
    if data.get("schema_version") != ENVELOPE_SCHEMA_VERSION:
        return False
    payload = data.get("payload")
    if not isinstance(payload, Mapping):
        return False
    content_pin = data.get("content_sha256")
    if not isinstance(content_pin, str) or sha256_hex(dict(payload)) != content_pin:
        return False
    env_pin = data.get("envelope_sha256")
    if not isinstance(env_pin, str) or compute_envelope_sha256(data) != env_pin:
        return False
    return True


def append_transformation(
    envelope: EvidenceEnvelope,
    *,
    new_evidence_id: str,
    step: str,
    timestamp: int,
    actor: str,
    note: str = "",
    new_payload: Mapping[str, Any] | None = None,
    verification_status: str | None = None,
    uncertainty_updates: Mapping[str, Any] | None = None,
) -> EvidenceEnvelope:
    """Return a NEW versioned ``EvidenceEnvelope`` chained via ``parent_revision``."""
    payload_dict = dict(new_payload) if new_payload is not None else dict(envelope.payload)
    out_pin = sha256_hex(payload_dict)
    entry = {
        "step": str(step),
        "timestamp": _req_int(timestamp, "timestamp"),
        "actor": str(actor),
        "input_sha256": envelope.content_sha256,
        "output_sha256": out_pin,
        "note": str(note),
    }
    new_unc = dict(envelope.uncertainty)
    if uncertainty_updates:
        new_unc.update(uncertainty_updates)
    return EvidenceEnvelope(
        evidence_id=new_evidence_id,
        source_type=envelope.source_type,
        source_reference=envelope.source_reference,
        chain_id=envelope.chain_id,
        event_time=envelope.event_time,
        observation_time=envelope.observation_time,
        publication_time=envelope.publication_time,
        acquisition_time=int(timestamp),
        content_sha256=out_pin,
        parent_revision=envelope.envelope_sha256,
        verification_status=verification_status or envelope.verification_status,
        uncertainty=new_unc,
        transformation_history=tuple([*envelope.transformation_history, entry]),
        schema_version=envelope.schema_version,
        payload=payload_dict,
    )


def mark_reorg_superseded(
    envelope: EvidenceEnvelope,
    *,
    new_evidence_id: str,
    replacement_block_hash: str,
    timestamp: int,
    actor: str = "observatory.observer",
) -> EvidenceEnvelope:
    """Emit a child envelope marking a prior envelope as ``superseded_reorg``."""
    return append_transformation(
        envelope,
        new_evidence_id=new_evidence_id,
        step="reorg_supersede",
        timestamp=timestamp,
        actor=actor,
        note=f"Superseded by chain reorganization (replacement block_hash={replacement_block_hash})",
        verification_status="superseded_reorg",
        uncertainty_updates={
            "superseded_by_reorg": True,
            "replacement_block_hash": replacement_block_hash,
        },
    )
