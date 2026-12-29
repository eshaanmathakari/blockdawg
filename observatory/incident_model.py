"""Canonical, SHA-256 content-pinned IncidentRecord model (incident-record/2).

Pure Python 3.12 stdlib. Uses exact integer strings and ``Decimal``/``Fraction``
arithmetic for all financial quantities — never binary floats for money.
Includes ingestion adapters for ``WatchdogAlert``, ``ScanReport``, and
``dual-trace-report/1`` summaries, plus append-only audited revisions.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
import hashlib
import json
import re
from typing import Any, Mapping, Sequence

from observatory.defense_engine import DefensePlan, recommend_defenses
from observatory.taxonomy import (
    VectorAssessment,
    assess_from_scanner,
    assess_from_watchdog,
)

INCIDENT_SCHEMA_VERSION = "incident-record/2"

INCIDENT_STATUSES: tuple[str, ...] = (
    "monitoring",
    "investigating",
    "confirmed",
    "mitigated",
    "resolved",
    "disputed",
    "false_positive",
)
COVERAGE_STATUSES: tuple[str, ...] = ("complete", "partial", "unavailable")
FACT_TYPES: tuple[str, ...] = (
    "on_chain_fact",
    "static_observation",
    "external_claim",
    "analyst_inference",
)
ATTRIBUTION_STATUSES: tuple[str, ...] = ("confirmed", "disputed", "unknown")
PROVENANCE_TYPES: tuple[str, ...] = (
    "synthetic_fixture",
    "historical_reconstruction",
    "historical_verified",
    "user_submitted_unverified",
    "live_observed",
    "independently_confirmed",
)
OPERATIONAL_PROVENANCES: tuple[str, ...] = (
    "live_observed",
    "independently_confirmed",
)
DEMONSTRATION_PROVENANCES: tuple[str, ...] = (
    "synthetic_fixture",
    "historical_reconstruction",
    "historical_verified",
    "user_submitted_unverified",
)


def is_operational_provenance(provenance: str) -> bool:
    """Return True iff provenance represents live-observed or independently confirmed data."""
    return provenance in OPERATIONAL_PROVENANCES


def is_synthetic_provenance(provenance: str) -> bool:
    """Return True iff provenance represents a synthetic fixture."""
    return provenance == "synthetic_fixture"


def is_preset_or_synthetic_metadata(metadata: Mapping[str, Any] | None) -> bool:
    """Detect whether metadata marks a record as coming from a built-in preset or synthetic source."""
    if not metadata:
        return False
    if metadata.get("is_preset") is True or metadata.get("is_synthetic") is True:
        return True
    preset_id = metadata.get("preset_id")
    if isinstance(preset_id, str) and preset_id.strip():
        return True
    return False


def compute_event_fingerprint(
    kind: str,
    chain: str,
    *,
    tx_hash: str | None = None,
    contract_address: str | None = None,
    bytecode_sha256: str | None = None,
    source_sha256: str | None = None,
    preset_id: str | None = None,
) -> str:
    """Compute a deterministic SHA-256 event fingerprint for incident deduplication."""
    norm_kind = str(kind or "").strip().lower()
    norm_chain = str(chain or "").strip().lower()
    if not norm_kind or not norm_chain:
        raise ValueError("kind and chain are required to compute event_fingerprint")
    identifiers: dict[str, str] = {}
    for key, raw in (
        ("tx_hash", tx_hash),
        ("contract_address", contract_address),
        ("bytecode_sha256", bytecode_sha256),
        ("source_sha256", source_sha256),
        ("preset_id", preset_id),
    ):
        if raw is not None and str(raw).strip():
            identifiers[key] = str(raw).strip().lower()
    if not identifiers:
        raise ValueError(
            "compute_event_fingerprint requires at least one identifier "
            "(tx_hash, contract_address, bytecode_sha256, source_sha256, or preset_id)"
        )
    payload = {
        "kind": norm_kind,
        "chain": norm_chain,
        **identifiers,
    }
    return sha256_hex(payload)


def _has_verifiable_live_observation_evidence(evidence: Sequence["EvidenceItem"]) -> tuple[bool, set[str]]:
    """Verify at least one on_chain_fact carries runtime-verified chain observation fields."""
    primary_sources: set[str] = set()
    for ev in evidence:
        if ev.fact_type != "on_chain_fact":
            continue
        d = ev.data or {}
        if d.get("observation_verified_by_runtime") is not True:
            continue
        chain_id = d.get("chain_id")
        block_number = d.get("block_number")
        if type(chain_id) is not int or chain_id <= 0:
            continue
        if type(block_number) is not int or block_number < 0:
            continue
        tx_hash = d.get("tx_hash")
        provider = d.get("provider_url") or d.get("rpc_provider")
        has_tx = isinstance(tx_hash, str) and tx_hash.strip().lower().startswith("0x") and len(tx_hash.strip()) >= 10
        has_provider = isinstance(provider, str) and bool(provider.strip())
        if not (has_tx or has_provider):
            continue
        primary_sources.add(ev.source.strip().lower())
    return bool(primary_sources), primary_sources


def validate_provenance_evidence(
    provenance: str,
    evidence: Sequence["EvidenceItem"],
    metadata: Mapping[str, Any] | None = None,
    *,
    trusted_runtime_verification: bool = False,
) -> None:
    """Enforce strict provenance invariants; raises ValueError on forged/unsupported claims."""
    if provenance not in PROVENANCE_TYPES:
        raise ValueError(f"Invalid provenance {provenance!r}; expected {PROVENANCE_TYPES}")
    if provenance not in OPERATIONAL_PROVENANCES:
        return
    if is_preset_or_synthetic_metadata(metadata):
        raise ValueError(
            f"Built-in presets or synthetic inputs cannot claim operational provenance {provenance!r}; "
            "use 'synthetic_fixture'."
        )
    if not trusted_runtime_verification:
        raise ValueError(
            f"Operational provenance {provenance!r} requires trusted_runtime_verification=True "
            "from a verified runtime observation pipeline; caller-supplied claims are rejected."
        )
    has_live_ev, primary_sources = _has_verifiable_live_observation_evidence(evidence)
    if not has_live_ev:
        raise ValueError(
            f"Provenance {provenance!r} requires at least one 'on_chain_fact' evidence item with "
            "chain_id (int > 0), block_number (int >= 0), tx_hash or provider_url/rpc_provider, "
            "and observation_verified_by_runtime=True."
        )
    if provenance == "independently_confirmed":
        corroborated = False
        for ev in evidence:
            src = ev.source.strip().lower()
            is_distinct_https = src.startswith("https://") and src not in primary_sources
            is_review_approval = (
                ev.kind in {"independent_review", "corroboration", "external_audit"}
                and ev.data.get("approved") is True
                and src not in primary_sources
            )
            if is_distinct_https and (ev.fact_type == "on_chain_fact" or ev.data.get("corroborates") or ev.kind in {"independent_review", "corroboration", "external_audit"}):
                corroborated = True
                break
            if is_review_approval:
                corroborated = True
                break
        if not corroborated:
            raise ValueError(
                "Provenance 'independently_confirmed' requires both runtime-verified on-chain evidence "
                "and an independent corroborating https:// primary reference or approved review record."
            )


_CHAIN_ID_TO_NAME: dict[int, str] = {
    1: "ethereum",
    56: "bsc",
    137: "polygon",
    42161: "arbitrum",
    8453: "base",
    10: "optimism",
    43114: "avalanche",
}
_INT_STR_RE = re.compile(r"^-?(?:0|[1-9][0-9]*)$")


def canonical_json(obj: Any) -> bytes:
    """Serialize *obj* deterministically to UTF-8 canonical JSON bytes."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def sha256_hex(obj: Any) -> str:
    """Return lowercase hex SHA-256 digest of bytes, string, or canonical JSON."""
    if isinstance(obj, (bytes, bytearray)):
        raw = bytes(obj)
    elif isinstance(obj, str):
        raw = obj.encode("utf-8")
    else:
        raw = canonical_json(obj)
    return hashlib.sha256(raw).hexdigest()


def iso_utc_from_ts(ts: int) -> str:
    """Convert Unix seconds timestamp to canonical ISO-8601 UTC string."""
    return datetime.fromtimestamp(int(ts), tz=timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def ts_from_iso_utc(value: str) -> int:
    """Parse an ISO-8601 UTC timestamp string into integer Unix seconds."""
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp())


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def validate_exact_decimal(value: Any, name: str = "amount") -> str:
    """Validate and normalize an exact decimal monetary string (no floats/bools)."""
    if isinstance(value, bool) or isinstance(value, float):
        raise ValueError(f"{name} must be an exact int/str/Decimal, never float or bool")
    if isinstance(value, int):
        return f"{Decimal(value):.2f}"
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise ValueError(f"{name} must be finite")
        return format(value, "f")
    if isinstance(value, str):
        cleaned = value.strip().replace(",", "")
        try:
            d = Decimal(cleaned)
        except InvalidOperation as exc:
            raise ValueError(f"Invalid exact decimal for {name}: {value!r}") from exc
        if not d.is_finite():
            raise ValueError(f"{name} must be finite")
        if "." not in cleaned:
            return f"{d:.2f}"
        return cleaned
    raise ValueError(f"Unsupported type for {name}: {type(value).__name__}")


def validate_exact_int_str(value: Any, name: str = "raw_amount") -> str:
    """Validate an exact integer string (e.g. wei / token base units)."""
    if isinstance(value, bool) or isinstance(value, float):
        raise ValueError(f"{name} must be an int or integer string, never float or bool")
    s = str(value).strip()
    if not _INT_STR_RE.fullmatch(s):
        raise ValueError(f"Invalid integer string for {name}: {value!r}")
    return s


def decimal_to_cents(value: Any) -> int:
    """Convert an exact decimal USD string into exact integer cents (half-up via Decimal)."""
    d = Decimal(validate_exact_decimal(value, "usd_amount"))
    cents = (d * Decimal("100")).quantize(Decimal("1"))
    return int(cents)


def cents_to_exact_usd(cents: int) -> str:
    """Format integer USD cents as an exact two-decimal string."""
    neg = cents < 0
    ac = -cents if neg else cents
    whole, frac = divmod(ac, 100)
    sign = "-" if neg else ""
    return f"{sign}{whole}.{frac:02d}"


def format_base_units(raw_amount: str, decimals: int) -> str:
    """Format an exact integer base-unit string with decimal point (zero floats)."""
    n = int(validate_exact_int_str(raw_amount, "raw_amount"))
    if decimals < 0:
        raise ValueError("decimals must be >= 0")
    if decimals == 0:
        return str(n)
    neg = n < 0
    an = -n if neg else n
    scale = 10 ** decimals
    whole, frac = divmod(an, scale)
    sign = "-" if neg else ""
    if frac == 0:
        return f"{sign}{whole}"
    frac_str = str(frac).rjust(decimals, "0").rstrip("0")
    return f"{sign}{whole}.{frac_str}"


@dataclass(frozen=True)
class CoverageSummary:
    """Explicit observation coverage metadata preventing silent missing-data gaps."""

    status: str = "complete"  # complete | partial | unavailable
    blocks_attempted: int = 0
    blocks_observed: int = 0
    blocks_failed: int = 0
    gaps: tuple[dict[str, Any], ...] = ()

    def __post_init__(self) -> None:
        if self.status not in COVERAGE_STATUSES:
            raise ValueError(f"Invalid coverage status {self.status!r}; expected {COVERAGE_STATUSES}")
        for name, val in (
            ("blocks_attempted", self.blocks_attempted),
            ("blocks_observed", self.blocks_observed),
            ("blocks_failed", self.blocks_failed),
        ):
            if val < 0:
                raise ValueError(f"{name} must be >= 0, got {val}")

    @property
    def has_gaps(self) -> bool:
        return self.status != "complete" or self.blocks_failed > 0 or bool(self.gaps)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "blocks_attempted": self.blocks_attempted,
            "blocks_observed": self.blocks_observed,
            "blocks_failed": self.blocks_failed,
            "gaps": [dict(g) for g in self.gaps],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "CoverageSummary":
        return cls(
            status=str(data.get("status", "complete")),
            blocks_attempted=int(data.get("blocks_attempted", 0)),
            blocks_observed=int(data.get("blocks_observed", 0)),
            blocks_failed=int(data.get("blocks_failed", 0)),
            gaps=tuple(dict(g) for g in (data.get("gaps") or ())),
        )


@dataclass(frozen=True)
class FinancialImpact:
    """Exact financial impact summary using integer/Decimal strings (never floats)."""

    confirmed_loss_usd_exact: str = "0.00"
    uncertain_exposure_usd_exact: str = "0.00"
    recovered_usd_exact: str = "0.00"
    native_amounts: tuple[dict[str, Any], ...] = ()
    accounting_conventions: dict[str, Any] = field(default_factory=dict)
    uncertainty_notes: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "confirmed_loss_usd_exact", validate_exact_decimal(self.confirmed_loss_usd_exact, "confirmed_loss_usd_exact"))
        object.__setattr__(self, "uncertain_exposure_usd_exact", validate_exact_decimal(self.uncertain_exposure_usd_exact, "uncertain_exposure_usd_exact"))
        object.__setattr__(self, "recovered_usd_exact", validate_exact_decimal(self.recovered_usd_exact, "recovered_usd_exact"))
        normalized_native: list[dict[str, Any]] = []
        for entry in self.native_amounts:
            item = dict(entry)
            if "raw_amount" in item:
                raw_str = validate_exact_int_str(item["raw_amount"], "native_amounts.raw_amount")
                item["raw_amount"] = raw_str
                if "decimals" in item and isinstance(item["decimals"], int):
                    item.setdefault("formatted_amount", format_base_units(raw_str, item["decimals"]))
            normalized_native.append(item)
        object.__setattr__(self, "native_amounts", tuple(normalized_native))
        object.__setattr__(self, "uncertainty_notes", tuple(str(n) for n in self.uncertainty_notes))

    @property
    def net_loss_usd_exact(self) -> str:
        """Exact confirmed loss minus recovered funds."""
        net = Decimal(self.confirmed_loss_usd_exact) - Decimal(self.recovered_usd_exact)
        if net < 0:
            return format(net, "f")
        return f"{net:.2f}"

    @property
    def conservation_ok(self) -> bool | None:
        val = self.accounting_conventions.get("conservation_ok")
        return bool(val) if isinstance(val, bool) else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "confirmed_loss_usd_exact": self.confirmed_loss_usd_exact,
            "uncertain_exposure_usd_exact": self.uncertain_exposure_usd_exact,
            "recovered_usd_exact": self.recovered_usd_exact,
            "net_loss_usd_exact": self.net_loss_usd_exact,
            "native_amounts": [dict(a) for a in self.native_amounts],
            "accounting_conventions": dict(self.accounting_conventions),
            "uncertainty_notes": list(self.uncertainty_notes),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "FinancialImpact":
        return cls(
            confirmed_loss_usd_exact=data.get("confirmed_loss_usd_exact", "0.00"),
            uncertain_exposure_usd_exact=data.get("uncertain_exposure_usd_exact", "0.00"),
            recovered_usd_exact=data.get("recovered_usd_exact", "0.00"),
            native_amounts=tuple(dict(a) for a in (data.get("native_amounts") or ())),
            accounting_conventions=dict(data.get("accounting_conventions") or {}),
            uncertainty_notes=tuple(data.get("uncertainty_notes") or ()),
        )


@dataclass(frozen=True)
class EvidenceItem:
    """Typed, SHA-256 content-pinned evidence item."""

    evidence_id: str
    kind: str
    fact_type: str  # on_chain_fact | static_observation | external_claim | analyst_inference
    source: str
    observed_at: str  # ISO-8601 UTC
    summary: str
    data: dict[str, Any] = field(default_factory=dict)
    sha256: str = ""

    def __post_init__(self) -> None:
        if self.fact_type not in FACT_TYPES:
            raise ValueError(f"Invalid fact_type {self.fact_type!r}; expected one of {FACT_TYPES}")
        ts = ts_from_iso_utc(self.observed_at)
        object.__setattr__(self, "observed_at", iso_utc_from_ts(ts))
        if not self.sha256:
            body = {
                "evidence_id": self.evidence_id,
                "kind": self.kind,
                "fact_type": self.fact_type,
                "source": self.source,
                "observed_at": self.observed_at,
                "summary": self.summary,
                "data": dict(self.data),
            }
            object.__setattr__(self, "sha256", sha256_hex(body))

    @property
    def observed_at_ts(self) -> int:
        return ts_from_iso_utc(self.observed_at)

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "kind": self.kind,
            "fact_type": self.fact_type,
            "source": self.source,
            "observed_at": self.observed_at,
            "summary": self.summary,
            "data": dict(self.data),
            "sha256": self.sha256,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "EvidenceItem":
        return cls(
            evidence_id=str(data["evidence_id"]),
            kind=str(data.get("kind", "note")),
            fact_type=str(data.get("fact_type", "external_claim")),
            source=str(data.get("source", "")),
            observed_at=str(data.get("observed_at", utc_now_iso())),
            summary=str(data.get("summary", "")),
            data=dict(data.get("data") or {}),
            sha256=str(data.get("sha256", "")),
        )


@dataclass(frozen=True)
class AttributionRecord:
    """Explicit attribution status with source requirements."""

    entity: str
    status: str = "unknown"  # confirmed | disputed | unknown
    sources: tuple[str, ...] = ()
    notes: str = ""

    def __post_init__(self) -> None:
        if self.status not in ATTRIBUTION_STATUSES:
            raise ValueError(f"Invalid attribution status {self.status!r}; expected {ATTRIBUTION_STATUSES}")
        object.__setattr__(self, "sources", tuple(str(s) for s in self.sources))

    def to_dict(self) -> dict[str, Any]:
        return {
            "entity": self.entity,
            "status": self.status,
            "sources": list(self.sources),
            "notes": self.notes,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "AttributionRecord":
        return cls(
            entity=str(data.get("entity", "unknown")),
            status=str(data.get("status", "unknown")),
            sources=tuple(data.get("sources") or ()),
            notes=str(data.get("notes", "")),
        )


@dataclass(frozen=True)
class ObservationRecord:
    """First-class raw observation record separated from deduced Incidents."""

    observation_id: str
    event_fingerprint: str
    chain: str
    source_type: str
    provenance: str
    observed_at: str
    observed_ts: int
    payload: dict[str, Any] = field(default_factory=dict)
    content_sha256: str = ""
    incident_id: str | None = None

    def __post_init__(self) -> None:
        if self.provenance not in PROVENANCE_TYPES:
            raise ValueError(f"Invalid observation provenance {self.provenance!r}; expected {PROVENANCE_TYPES}")
        ts = int(self.observed_ts)
        iso = iso_utc_from_ts(ts)
        object.__setattr__(self, "observed_ts", ts)
        object.__setattr__(self, "observed_at", iso)
        object.__setattr__(self, "chain", str(self.chain).strip().lower())
        if not self.content_sha256:
            body = {
                "event_fingerprint": self.event_fingerprint,
                "chain": self.chain,
                "source_type": self.source_type,
                "provenance": self.provenance,
                "observed_at": iso,
                "observed_ts": ts,
                "payload": dict(self.payload),
            }
            object.__setattr__(self, "content_sha256", sha256_hex(body))

    def to_dict(self) -> dict[str, Any]:
        return {
            "observation_id": self.observation_id,
            "event_fingerprint": self.event_fingerprint,
            "chain": self.chain,
            "source_type": self.source_type,
            "provenance": self.provenance,
            "observed_at": self.observed_at,
            "observed_ts": self.observed_ts,
            "payload": dict(self.payload),
            "content_sha256": self.content_sha256,
            "incident_id": self.incident_id,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ObservationRecord":
        if "observed_ts" in data and data["observed_ts"] is not None:
            obs_ts = int(data["observed_ts"])
            obs_iso = iso_utc_from_ts(obs_ts)
        else:
            obs_iso = str(data.get("observed_at") or utc_now_iso())
            obs_ts = ts_from_iso_utc(obs_iso)
        return cls(
            observation_id=str(data["observation_id"]),
            event_fingerprint=str(data["event_fingerprint"]),
            chain=str(data["chain"]),
            source_type=str(data.get("source_type", "unknown")),
            provenance=str(data.get("provenance", "user_submitted_unverified")),
            observed_at=obs_iso,
            observed_ts=obs_ts,
            payload=dict(data.get("payload") or {}),
            content_sha256=str(data.get("content_sha256", "")),
            incident_id=str(data["incident_id"]) if data.get("incident_id") is not None else None,
        )


@dataclass(frozen=True)
class AlertRecord:
    """First-class triage/scanner alert record linked to an Observation and optional Incident."""

    alert_id: str
    observation_id: str
    event_fingerprint: str
    verdict: str
    score: int
    vectors: tuple[dict[str, Any], ...]
    created_at: str
    content_sha256: str = ""
    incident_id: str | None = None

    def __post_init__(self) -> None:
        ts = ts_from_iso_utc(self.created_at)
        iso = iso_utc_from_ts(ts)
        object.__setattr__(self, "created_at", iso)
        object.__setattr__(self, "score", int(self.score))
        norm_vecs = tuple(dict(v) for v in self.vectors)
        object.__setattr__(self, "vectors", norm_vecs)
        if not self.content_sha256:
            body = {
                "observation_id": self.observation_id,
                "event_fingerprint": self.event_fingerprint,
                "verdict": self.verdict,
                "score": self.score,
                "vectors": [dict(v) for v in norm_vecs],
                "created_at": iso,
            }
            object.__setattr__(self, "content_sha256", sha256_hex(body))

    def to_dict(self) -> dict[str, Any]:
        return {
            "alert_id": self.alert_id,
            "observation_id": self.observation_id,
            "event_fingerprint": self.event_fingerprint,
            "verdict": self.verdict,
            "score": self.score,
            "vectors": [dict(v) for v in self.vectors],
            "created_at": self.created_at,
            "content_sha256": self.content_sha256,
            "incident_id": self.incident_id,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "AlertRecord":
        return cls(
            alert_id=str(data["alert_id"]),
            observation_id=str(data["observation_id"]),
            event_fingerprint=str(data["event_fingerprint"]),
            verdict=str(data.get("verdict", "WATCH")),
            score=int(data.get("score", 0)),
            vectors=tuple(dict(v) for v in (data.get("vectors") or ())),
            created_at=str(data.get("created_at") or utc_now_iso()),
            content_sha256=str(data.get("content_sha256", "")),
            incident_id=str(data["incident_id"]) if data.get("incident_id") is not None else None,
        )


def _make_state_snapshot(
    *,
    status: str,
    coverage: CoverageSummary,
    attack_vectors: Sequence[VectorAssessment],
    financial_impact: FinancialImpact,
    attributions: Sequence[AttributionRecord],
    defensive_plan: DefensePlan,
    metadata: Mapping[str, Any],
) -> dict[str, Any]:
    return {
        "status": status,
        "coverage": coverage.to_dict(),
        "attack_vectors": [v.to_dict() for v in attack_vectors],
        "financial_impact": financial_impact.to_dict(),
        "attributions": [a.to_dict() for a in attributions],
        "defensive_plan": defensive_plan.to_dict(),
        "metadata": dict(metadata),
    }


@dataclass(frozen=True)
class RevisionEntry:
    """Immutable append-only audit entry recording a change to an incident."""

    revision_id: str
    timestamp: str  # ISO-8601 UTC
    actor: str
    reason: str
    changes: dict[str, Any] = field(default_factory=dict)
    evidence_refs: tuple[str, ...] = ()
    record_sha256: str = ""
    state_snapshot: dict[str, Any] | None = None

    def __post_init__(self) -> None:
        ts = ts_from_iso_utc(self.timestamp)
        object.__setattr__(self, "timestamp", iso_utc_from_ts(ts))
        object.__setattr__(self, "evidence_refs", tuple(str(r) for r in self.evidence_refs))
        if self.state_snapshot is not None:
            object.__setattr__(self, "state_snapshot", dict(self.state_snapshot))

    @property
    def timestamp_ts(self) -> int:
        return ts_from_iso_utc(self.timestamp)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "revision_id": self.revision_id,
            "timestamp": self.timestamp,
            "actor": self.actor,
            "reason": self.reason,
            "changes": dict(self.changes),
            "evidence_refs": list(self.evidence_refs),
            "record_sha256": self.record_sha256,
        }
        if self.state_snapshot is not None:
            out["state_snapshot"] = dict(self.state_snapshot)
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "RevisionEntry":
        snap = data.get("state_snapshot")
        return cls(
            revision_id=str(data["revision_id"]),
            timestamp=str(data["timestamp"]),
            actor=str(data.get("actor", "system")),
            reason=str(data.get("reason", "")),
            changes=dict(data.get("changes") or {}),
            evidence_refs=tuple(data.get("evidence_refs") or ()),
            record_sha256=str(data.get("record_sha256", "")),
            state_snapshot=dict(snap) if isinstance(snap, Mapping) else None,
        )


def _record_body_dict(
    *,
    schema_version: str,
    incident_id: str,
    title: str,
    protocol: str,
    chain: str,
    status: str,
    first_observed_at: str,
    first_observed_ts: int,
    first_observed_block: int | None,
    provenance: str,
    coverage: CoverageSummary,
    attack_vectors: Sequence[VectorAssessment],
    financial_impact: FinancialImpact,
    evidence: Sequence[EvidenceItem],
    attributions: Sequence[AttributionRecord],
    defensive_plan: DefensePlan,
    revisions: Sequence[RevisionEntry],
    metadata: Mapping[str, Any],
    event_fingerprint: str | None = None,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "schema_version": schema_version,
        "incident_id": incident_id,
        "title": title,
        "protocol": protocol,
        "chain": chain,
        "status": status,
        "first_observed_at": first_observed_at,
        "first_observed_ts": first_observed_ts,
        "first_observed_block": first_observed_block,
        "provenance": provenance,
        "coverage": coverage.to_dict(),
        "attack_vectors": [v.to_dict() for v in attack_vectors],
        "financial_impact": financial_impact.to_dict(),
        "evidence": [e.to_dict() for e in evidence],
        "attributions": [a.to_dict() for a in attributions],
        "defensive_plan": defensive_plan.to_dict(),
        "revisions": [r.to_dict() for r in revisions],
        "metadata": dict(metadata),
    }
    if event_fingerprint is not None:
        body["event_fingerprint"] = event_fingerprint
    return body


@dataclass(frozen=True)
class IncidentRecord:
    """Canonical SHA-256 content-pinned incident record (incident-record/2)."""

    incident_id: str
    title: str
    protocol: str
    chain: str
    status: str
    first_observed_at: str
    first_observed_ts: int
    first_observed_block: int | None
    coverage: CoverageSummary
    attack_vectors: tuple[VectorAssessment, ...]
    financial_impact: FinancialImpact
    evidence: tuple[EvidenceItem, ...]
    attributions: tuple[AttributionRecord, ...]
    defensive_plan: DefensePlan
    revisions: tuple[RevisionEntry, ...]
    record_sha256: str
    provenance: str = "user_submitted_unverified"
    schema_version: str = INCIDENT_SCHEMA_VERSION
    metadata: dict[str, Any] = field(default_factory=dict)
    event_fingerprint: str | None = None

    def to_dict(self) -> dict[str, Any]:
        body = _record_body_dict(
            schema_version=self.schema_version,
            incident_id=self.incident_id,
            title=self.title,
            protocol=self.protocol,
            chain=self.chain,
            status=self.status,
            first_observed_at=self.first_observed_at,
            first_observed_ts=self.first_observed_ts,
            first_observed_block=self.first_observed_block,
            provenance=self.provenance,
            coverage=self.coverage,
            attack_vectors=self.attack_vectors,
            financial_impact=self.financial_impact,
            evidence=self.evidence,
            attributions=self.attributions,
            defensive_plan=self.defensive_plan,
            revisions=self.revisions,
            metadata=self.metadata,
            event_fingerprint=self.event_fingerprint,
        )
        body["record_sha256"] = self.record_sha256
        return body

    def to_json(self, *, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, indent=indent, ensure_ascii=True) + "\n"

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "IncidentRecord":
        fp = data.get("event_fingerprint")
        return cls(
            schema_version=str(data.get("schema_version", INCIDENT_SCHEMA_VERSION)),
            incident_id=str(data["incident_id"]),
            title=str(data["title"]),
            protocol=str(data.get("protocol", "unknown")),
            chain=str(data.get("chain", "ethereum")),
            status=str(data.get("status", "investigating")),
            first_observed_at=str(data["first_observed_at"]),
            first_observed_ts=int(data["first_observed_ts"]),
            first_observed_block=data.get("first_observed_block"),
            provenance=str(data.get("provenance", "user_submitted_unverified")),
            coverage=CoverageSummary.from_dict(data.get("coverage") or {}),
            attack_vectors=tuple(VectorAssessment.from_dict(v) for v in (data.get("attack_vectors") or ())),
            financial_impact=FinancialImpact.from_dict(data.get("financial_impact") or {}),
            evidence=tuple(EvidenceItem.from_dict(e) for e in (data.get("evidence") or ())),
            attributions=tuple(AttributionRecord.from_dict(a) for a in (data.get("attributions") or ())),
            defensive_plan=DefensePlan.from_dict(data.get("defensive_plan") or {}),
            revisions=tuple(RevisionEntry.from_dict(r) for r in (data.get("revisions") or ())),
            record_sha256=str(data.get("record_sha256", "")),
            metadata=dict(data.get("metadata") or {}),
            event_fingerprint=str(fp) if isinstance(fp, str) and fp.strip() else None,
        )


def compute_record_sha256(record_dict: Mapping[str, Any]) -> str:
    """Compute canonical SHA-256 content pin excluding top-level ``record_sha256``."""
    body = {k: v for k, v in record_dict.items() if k != "record_sha256"}
    return sha256_hex(body)


def verify_record_pin(record: IncidentRecord | Mapping[str, Any]) -> bool:
    """Verify the canonical SHA-256 content pin of an IncidentRecord or dict."""
    data = record.to_dict() if isinstance(record, IncidentRecord) else record
    pin = data.get("record_sha256")
    if not isinstance(pin, str) or not pin or data.get("schema_version") != INCIDENT_SCHEMA_VERSION:
        return False
    return compute_record_sha256(data) == pin


def build_incident_record(
    *,
    incident_id: str,
    title: str,
    protocol: str,
    chain: str,
    status: str = "investigating",
    first_observed_at: str | None = None,
    first_observed_ts: int | None = None,
    first_observed_block: int | None = None,
    provenance: str = "user_submitted_unverified",
    coverage: CoverageSummary | None = None,
    attack_vectors: Sequence[VectorAssessment] = (),
    financial_impact: FinancialImpact | None = None,
    evidence: Sequence[EvidenceItem] = (),
    attributions: Sequence[AttributionRecord] = (),
    defensive_plan: DefensePlan | None = None,
    revisions: Sequence[RevisionEntry] = (),
    metadata: Mapping[str, Any] | None = None,
    event_fingerprint: str | None = None,
    trusted_runtime_verification: bool = False,
) -> IncidentRecord:
    """Assemble and SHA-256 content-pin an ``IncidentRecord`` (v2)."""
    if status not in INCIDENT_STATUSES:
        raise ValueError(f"Invalid incident status {status!r}; expected {INCIDENT_STATUSES}")
    meta = dict(metadata or {})
    ev_tuple = tuple(evidence)
    validate_provenance_evidence(
        provenance,
        ev_tuple,
        meta,
        trusted_runtime_verification=trusted_runtime_verification,
    )

    if first_observed_ts is not None:
        obs_ts = int(first_observed_ts)
        obs_iso = iso_utc_from_ts(obs_ts)
    elif first_observed_at is not None:
        obs_ts = ts_from_iso_utc(first_observed_at)
        obs_iso = iso_utc_from_ts(obs_ts)
    else:
        obs_iso = utc_now_iso()
        obs_ts = ts_from_iso_utc(obs_iso)

    cov = coverage or CoverageSummary()
    fin = financial_impact or FinancialImpact()
    vecs = tuple(attack_vectors) or (
        VectorAssessment(
            vector_id="unknown_anomalous_behavior",
            confidence=0.2,
            supporting_signals=("insufficient_signal_match",),
            uncertainty_reasons=("no_vectors_supplied_at_creation",),
            primary=True,
        ),
    )
    attr_tuple = tuple(attributions) or (
        AttributionRecord(entity="unknown", status="unknown", notes="No verified attribution established yet."),
    )
    plan = defensive_plan or recommend_defenses(
        vecs,
        context={
            "incident_id": incident_id,
            "protocol": protocol,
            "chain": chain,
            "status": status,
            "has_coverage_gap": cov.has_gaps,
            "evidence_refs": [e.evidence_id for e in ev_tuple],
        },
    )

    rev_list = list(revisions)
    if not rev_list:
        seed_body = _record_body_dict(
            schema_version=INCIDENT_SCHEMA_VERSION,
            incident_id=incident_id,
            title=title,
            protocol=protocol,
            chain=chain,
            status=status,
            first_observed_at=obs_iso,
            first_observed_ts=obs_ts,
            first_observed_block=first_observed_block,
            provenance=provenance,
            coverage=cov,
            attack_vectors=vecs,
            financial_impact=fin,
            evidence=ev_tuple,
            attributions=attr_tuple,
            defensive_plan=plan,
            revisions=(),
            metadata=meta,
            event_fingerprint=event_fingerprint,
        )
        rev_list.append(
            RevisionEntry(
                revision_id="rev-001",
                timestamp=obs_iso,
                actor="observatory.ingest",
                reason="Initial incident record creation",
                changes={"status": status, "evidence_added": [e.evidence_id for e in ev_tuple]},
                evidence_refs=tuple(e.evidence_id for e in ev_tuple),
                record_sha256=sha256_hex(seed_body),
                state_snapshot=_make_state_snapshot(
                    status=status,
                    coverage=cov,
                    attack_vectors=vecs,
                    financial_impact=fin,
                    attributions=attr_tuple,
                    defensive_plan=plan,
                    metadata=meta,
                ),
            )
        )

    body = _record_body_dict(
        schema_version=INCIDENT_SCHEMA_VERSION,
        incident_id=incident_id,
        title=title,
        protocol=protocol,
        chain=chain,
        status=status,
        first_observed_at=obs_iso,
        first_observed_ts=obs_ts,
        first_observed_block=first_observed_block,
        provenance=provenance,
        coverage=cov,
        attack_vectors=vecs,
        financial_impact=fin,
        evidence=ev_tuple,
        attributions=attr_tuple,
        defensive_plan=plan,
        revisions=rev_list,
        metadata=meta,
        event_fingerprint=event_fingerprint,
    )
    digest = sha256_hex(body)
    return IncidentRecord(
        schema_version=INCIDENT_SCHEMA_VERSION,
        incident_id=incident_id,
        title=title,
        protocol=protocol,
        chain=chain,
        status=status,
        first_observed_at=obs_iso,
        first_observed_ts=obs_ts,
        first_observed_block=first_observed_block,
        provenance=provenance,
        coverage=cov,
        attack_vectors=vecs,
        financial_impact=fin,
        evidence=ev_tuple,
        attributions=attr_tuple,
        defensive_plan=plan,
        revisions=tuple(rev_list),
        record_sha256=digest,
        metadata=meta,
        event_fingerprint=event_fingerprint,
    )


def append_revision(
    record: IncidentRecord,
    *,
    actor: str,
    reason: str,
    timestamp: str | None = None,
    status: str | None = None,
    coverage: CoverageSummary | None = None,
    attack_vectors: Sequence[VectorAssessment] | None = None,
    financial_impact: FinancialImpact | None = None,
    new_evidence: Sequence[EvidenceItem] = (),
    attributions: Sequence[AttributionRecord] | None = None,
    changes: Mapping[str, Any] | None = None,
    evidence_refs: Sequence[str] = (),
    recompute_defenses: bool = True,
    metadata_updates: Mapping[str, Any] | None = None,
) -> IncidentRecord:
    """Return a NEW SHA-256 pinned IncidentRecord with an appended RevisionEntry."""
    rev_ts = timestamp or utc_now_iso()
    rev_iso = iso_utc_from_ts(ts_from_iso_utc(rev_ts))
    next_num = len(record.revisions) + 1
    rev_id = f"rev-{next_num:03d}"

    new_status = status if status is not None else record.status
    if new_status not in INCIDENT_STATUSES:
        raise ValueError(f"Invalid incident status {new_status!r}")
    new_cov = coverage if coverage is not None else record.coverage
    new_vecs = tuple(attack_vectors) if attack_vectors is not None else record.attack_vectors
    new_fin = financial_impact if financial_impact is not None else record.financial_impact
    new_ev_tuple = tuple([*record.evidence, *new_evidence])
    new_attr = tuple(attributions) if attributions is not None else record.attributions
    new_meta = dict(record.metadata)
    if metadata_updates:
        new_meta.update(metadata_updates)

    if recompute_defenses:
        new_plan = recommend_defenses(
            new_vecs,
            context={
                "incident_id": record.incident_id,
                "protocol": record.protocol,
                "chain": record.chain,
                "status": new_status,
                "has_coverage_gap": new_cov.has_gaps,
                "evidence_refs": [e.evidence_id for e in new_ev_tuple],
            },
        )
    else:
        new_plan = record.defensive_plan

    diff: dict[str, Any] = dict(changes or {})
    if status is not None and status != record.status:
        diff.setdefault("status", {"from": record.status, "to": status})
    if new_evidence:
        diff.setdefault("evidence_added", [e.evidence_id for e in new_evidence])
    if financial_impact is not None and financial_impact.to_dict() != record.financial_impact.to_dict():
        diff.setdefault(
            "financial_impact",
            {
                "from_confirmed_loss_usd": record.financial_impact.confirmed_loss_usd_exact,
                "to_confirmed_loss_usd": new_fin.confirmed_loss_usd_exact,
                "from_recovered_usd": record.financial_impact.recovered_usd_exact,
                "to_recovered_usd": new_fin.recovered_usd_exact,
            },
        )
    if coverage is not None and coverage.to_dict() != record.coverage.to_dict():
        diff.setdefault("coverage_status", {"from": record.coverage.status, "to": coverage.status})

    refs = tuple(dict.fromkeys([*evidence_refs, *(e.evidence_id for e in new_evidence)]))

    pre_body = _record_body_dict(
        schema_version=record.schema_version,
        incident_id=record.incident_id,
        title=record.title,
        protocol=record.protocol,
        chain=record.chain,
        status=new_status,
        first_observed_at=record.first_observed_at,
        first_observed_ts=record.first_observed_ts,
        first_observed_block=record.first_observed_block,
        provenance=record.provenance,
        coverage=new_cov,
        attack_vectors=new_vecs,
        financial_impact=new_fin,
        evidence=new_ev_tuple,
        attributions=new_attr,
        defensive_plan=new_plan,
        revisions=record.revisions,
        metadata=new_meta,
        event_fingerprint=record.event_fingerprint,
    )
    entry = RevisionEntry(
        revision_id=rev_id,
        timestamp=rev_iso,
        actor=actor,
        reason=reason,
        changes=diff,
        evidence_refs=refs,
        record_sha256=sha256_hex(pre_body),
        state_snapshot=_make_state_snapshot(
            status=new_status,
            coverage=new_cov,
            attack_vectors=new_vecs,
            financial_impact=new_fin,
            attributions=new_attr,
            defensive_plan=new_plan,
            metadata=new_meta,
        ),
    )
    all_revs = tuple([*record.revisions, entry])
    final_body = _record_body_dict(
        schema_version=record.schema_version,
        incident_id=record.incident_id,
        title=record.title,
        protocol=record.protocol,
        chain=record.chain,
        status=new_status,
        first_observed_at=record.first_observed_at,
        first_observed_ts=record.first_observed_ts,
        first_observed_block=record.first_observed_block,
        provenance=record.provenance,
        coverage=new_cov,
        attack_vectors=new_vecs,
        financial_impact=new_fin,
        evidence=new_ev_tuple,
        attributions=new_attr,
        defensive_plan=new_plan,
        revisions=all_revs,
        metadata=new_meta,
        event_fingerprint=record.event_fingerprint,
    )
    return IncidentRecord(
        schema_version=record.schema_version,
        incident_id=record.incident_id,
        title=record.title,
        protocol=record.protocol,
        chain=record.chain,
        status=new_status,
        first_observed_at=record.first_observed_at,
        first_observed_ts=record.first_observed_ts,
        first_observed_block=record.first_observed_block,
        provenance=record.provenance,
        coverage=new_cov,
        attack_vectors=new_vecs,
        financial_impact=new_fin,
        evidence=new_ev_tuple,
        attributions=new_attr,
        defensive_plan=new_plan,
        revisions=all_revs,
        record_sha256=sha256_hex(final_body),
        metadata=new_meta,
        event_fingerprint=record.event_fingerprint,
    )


def reconstruct_incident_as_of(incident: IncidentRecord, as_of_ts: int) -> IncidentRecord:
    """Deterministically reconstruct an ``IncidentRecord`` strictly as of ``as_of_ts``.

    Excludes ALL revisions with ``timestamp_ts > as_of_ts`` and ALL evidence with
    ``observed_at_ts > as_of_ts``, restores state strictly from revisions ``<= as_of_ts``
    (via ``state_snapshot`` when present, falling back to structured ``changes`` deltas
    with ``{"from": ..., "to": ...}`` handling), recomputes ``defensive_plan`` when
    future evidence was pruned so zero future evidence IDs leak, and recomputes
    ``record_sha256``.
    """
    t = int(as_of_ts)
    ordered_revs = sorted(incident.revisions, key=lambda r: (r.timestamp_ts, r.revision_id))
    kept_revs = tuple(r for r in ordered_revs if r.timestamp_ts <= t)
    kept_ev = tuple(e for e in incident.evidence if e.observed_at_ts <= t)

    # Restore state from the latest kept revision snapshot if available
    latest_with_snap = next((r for r in reversed(kept_revs) if r.state_snapshot is not None), None)
    if latest_with_snap is not None and latest_with_snap.state_snapshot is not None:
        snap = latest_with_snap.state_snapshot
        r_status = str(snap.get("status", incident.status))
        r_cov = CoverageSummary.from_dict(snap.get("coverage") or {})
        r_vecs = tuple(VectorAssessment.from_dict(v) for v in (snap.get("attack_vectors") or ()))
        r_fin = FinancialImpact.from_dict(snap.get("financial_impact") or {})
        r_attr = tuple(AttributionRecord.from_dict(a) for a in (snap.get("attributions") or ()))
        r_meta = dict(snap.get("metadata") or {})
        snap_plan = DefensePlan.from_dict(snap["defensive_plan"]) if snap.get("defensive_plan") else None
    else:
        # Delta fallback for legacy RevisionEntries lacking state_snapshot
        r_status = incident.status
        r_cov = incident.coverage
        r_vecs = incident.attack_vectors
        r_fin = incident.financial_impact
        r_attr = incident.attributions
        r_meta = dict(incident.metadata)
        snap_plan = None

        future_revs = [r for r in ordered_revs if r.timestamp_ts > t]
        # Walk backwards over future revisions using {"from": ..., "to": ...}
        for rev in reversed(future_revs):
            st_chg = rev.changes.get("status")
            if isinstance(st_chg, Mapping) and "from" in st_chg:
                r_status = str(st_chg["from"])
            cov_chg = rev.changes.get("coverage_status")
            if isinstance(cov_chg, Mapping) and "from" in cov_chg:
                r_cov = CoverageSummary(
                    status=str(cov_chg["from"]),
                    blocks_attempted=r_cov.blocks_attempted,
                    blocks_observed=r_cov.blocks_observed,
                    blocks_failed=r_cov.blocks_failed,
                    gaps=r_cov.gaps,
                )
            fin_chg = rev.changes.get("financial_impact")
            if isinstance(fin_chg, Mapping):
                r_fin = FinancialImpact(
                    confirmed_loss_usd_exact=fin_chg.get("from_confirmed_loss_usd", r_fin.confirmed_loss_usd_exact),
                    uncertain_exposure_usd_exact=r_fin.uncertain_exposure_usd_exact,
                    recovered_usd_exact=fin_chg.get("from_recovered_usd", r_fin.recovered_usd_exact),
                    native_amounts=r_fin.native_amounts,
                    accounting_conventions=r_fin.accounting_conventions,
                    uncertainty_notes=r_fin.uncertainty_notes,
                )
        # Apply kept revisions forward where explicit string/dict values exist
        for rev in kept_revs:
            st_chg = rev.changes.get("status")
            if isinstance(st_chg, str) and st_chg in INCIDENT_STATUSES:
                r_status = st_chg
            elif isinstance(st_chg, Mapping) and "to" in st_chg and str(st_chg["to"]) in INCIDENT_STATUSES:
                r_status = str(st_chg["to"])
            cov_chg = rev.changes.get("coverage_status")
            if isinstance(cov_chg, Mapping) and "to" in cov_chg:
                r_cov = CoverageSummary(
                    status=str(cov_chg["to"]),
                    blocks_attempted=r_cov.blocks_attempted,
                    blocks_observed=r_cov.blocks_observed,
                    blocks_failed=r_cov.blocks_failed,
                    gaps=r_cov.gaps,
                )
            fin_chg = rev.changes.get("financial_impact")
            if isinstance(fin_chg, Mapping):
                r_fin = FinancialImpact(
                    confirmed_loss_usd_exact=fin_chg.get("to_confirmed_loss_usd", r_fin.confirmed_loss_usd_exact),
                    uncertain_exposure_usd_exact=r_fin.uncertain_exposure_usd_exact,
                    recovered_usd_exact=fin_chg.get("to_recovered_usd", r_fin.recovered_usd_exact),
                    native_amounts=r_fin.native_amounts,
                    accounting_conventions=r_fin.accounting_conventions,
                    uncertainty_notes=r_fin.uncertainty_notes,
                )

    kept_ev_ids = {e.evidence_id for e in kept_ev}
    if snap_plan is not None:
        # Check if any action evidence_basis references a pruned future evidence ID
        pruned_ids = {e.evidence_id for e in incident.evidence if e.evidence_id not in kept_ev_ids}
        leaks_future_ev = bool(
            pruned_ids
            and any(
                any(ref in pruned_ids for ref in act.evidence_basis)
                for act in snap_plan.actions
            )
        )
        r_plan = (
            recommend_defenses(
                r_vecs,
                context={
                    "incident_id": incident.incident_id,
                    "protocol": incident.protocol,
                    "chain": incident.chain,
                    "status": r_status,
                    "has_coverage_gap": r_cov.has_gaps,
                    "evidence_refs": [e.evidence_id for e in kept_ev],
                },
            )
            if leaks_future_ev
            else snap_plan
        )
    else:
        r_plan = recommend_defenses(
            r_vecs,
            context={
                "incident_id": incident.incident_id,
                "protocol": incident.protocol,
                "chain": incident.chain,
                "status": r_status,
                "has_coverage_gap": r_cov.has_gaps,
                "evidence_refs": [e.evidence_id for e in kept_ev],
            },
        )

    body = _record_body_dict(
        schema_version=incident.schema_version,
        incident_id=incident.incident_id,
        title=incident.title,
        protocol=incident.protocol,
        chain=incident.chain,
        status=r_status,
        first_observed_at=incident.first_observed_at,
        first_observed_ts=incident.first_observed_ts,
        first_observed_block=incident.first_observed_block,
        provenance=incident.provenance,
        coverage=r_cov,
        attack_vectors=r_vecs,
        financial_impact=r_fin,
        evidence=kept_ev,
        attributions=r_attr,
        defensive_plan=r_plan,
        revisions=kept_revs,
        metadata=r_meta,
        event_fingerprint=incident.event_fingerprint,
    )
    return IncidentRecord(
        schema_version=incident.schema_version,
        incident_id=incident.incident_id,
        title=incident.title,
        protocol=incident.protocol,
        chain=incident.chain,
        status=r_status,
        first_observed_at=incident.first_observed_at,
        first_observed_ts=incident.first_observed_ts,
        first_observed_block=incident.first_observed_block,
        provenance=incident.provenance,
        coverage=r_cov,
        attack_vectors=r_vecs,
        financial_impact=r_fin,
        evidence=kept_ev,
        attributions=r_attr,
        defensive_plan=r_plan,
        revisions=kept_revs,
        record_sha256=sha256_hex(body),
        metadata=r_meta,
        event_fingerprint=incident.event_fingerprint,
    )


def incident_from_watchdog_alert(
    alert: Any,
    *,
    incident_id: str | None = None,
    title: str | None = None,
    provenance: str | None = None,
    preset_id: str | None = None,
    provider_url: str | None = None,
    trusted_runtime_verification: bool = False,
) -> IncidentRecord:
    """Adapt a ``WatchdogAlert`` instance or dict into an ``IncidentRecord`` (v2)."""
    data = alert.to_dict() if hasattr(alert, "to_dict") else dict(alert)
    dep = data.get("deployment") or {}
    triage = data.get("triage") or {}
    deep = data.get("deep") or None
    features = data.get("features") or {}
    pin = str(data.get("alertSha256") or sha256_hex(data))

    chain_id = int(dep.get("chain_id", 1))
    chain = str(dep.get("chain") or _CHAIN_ID_TO_NAME.get(chain_id, "ethereum")).lower()
    block_ts = int(dep.get("block_timestamp") or ts_from_iso_utc(utc_now_iso()))
    block_num = int(dep["block_number"]) if dep.get("block_number") is not None else None
    contract_addr = str(dep.get("contract_address") or "").lower()
    tx_hash = str(dep.get("tx_hash") or "").lower()
    code_sha256 = str(features.get("code_sha256") or "").lower()
    eff_provider = provider_url or dep.get("provider_url") or dep.get("rpc_provider")
    eff_preset_id = preset_id or data.get("preset_id") or dep.get("preset_id")

    meta: dict[str, Any] = {
        "source_alert_sha256": pin,
        "contract_address": contract_addr,
        "deployer": dep.get("deployer"),
        "tx_hash": tx_hash,
        "chain_id": chain_id,
    }
    if eff_provider:
        meta["provider_url"] = str(eff_provider)
    if eff_preset_id:
        meta["preset_id"] = str(eff_preset_id)
        meta["is_preset"] = True
    if data.get("is_synthetic") is True or dep.get("is_synthetic") is True:
        meta["is_synthetic"] = True

    if is_preset_or_synthetic_metadata(meta):
        resolved_provenance = "synthetic_fixture"
    elif provenance is not None:
        resolved_provenance = provenance
    elif trusted_runtime_verification and block_num is not None and (tx_hash.startswith("0x") or eff_provider):
        resolved_provenance = "live_observed"
    else:
        resolved_provenance = "user_submitted_unverified"

    fp_kwargs: dict[str, str | None] = {}
    if eff_preset_id:
        fp_kwargs["preset_id"] = str(eff_preset_id)
    if tx_hash:
        fp_kwargs["tx_hash"] = tx_hash
    if contract_addr:
        fp_kwargs["contract_address"] = contract_addr
    if code_sha256:
        fp_kwargs["bytecode_sha256"] = code_sha256
    if not fp_kwargs:
        fp_kwargs["bytecode_sha256"] = pin
    event_fp = compute_event_fingerprint("watchdog_deployment", chain, **fp_kwargs)

    matched_protocols = list(triage.get("matched_protocols") or ())
    if deep and deep.get("target_protocols"):
        matched_protocols.extend(deep["target_protocols"])
    protocol = str(matched_protocols[0].get("name") or matched_protocols[0].get("protocol")) if matched_protocols else (contract_addr[:10] or "unknown-contract")

    vectors = assess_from_watchdog(data)
    label = str((deep or {}).get("final_label") or triage.get("label") or "WATCH").upper()
    status = "false_positive" if label == "BENIGN" else ("monitoring" if label == "WATCH" else "investigating")

    inc_id = incident_id or f"wd-{chain}-{pin[:12]}"
    inc_title = title or f"Watchdog {label} deployment alert on {protocol} ({chain})"
    obs_iso = iso_utc_from_ts(block_ts)

    deploy_ev_data: dict[str, Any] = {
        "contract_address": contract_addr,
        "deployer": dep.get("deployer"),
        "tx_hash": tx_hash,
        "block_number": block_num,
        "chain_id": chain_id,
        "code_sha256": features.get("code_sha256"),
        "alert_sha256": pin,
    }
    if eff_provider:
        deploy_ev_data["provider_url"] = str(eff_provider)
    if trusted_runtime_verification and resolved_provenance in OPERATIONAL_PROVENANCES:
        deploy_ev_data["observation_verified_by_runtime"] = True

    ev_items: list[EvidenceItem] = [
        EvidenceItem(
            evidence_id=f"{inc_id}-ev-deploy",
            kind="watchdog_deployment",
            fact_type="on_chain_fact" if resolved_provenance in OPERATIONAL_PROVENANCES else "static_observation",
            source=f"watchdog:{chain}:tx:{tx_hash}" if tx_hash else f"watchdog:{chain}",
            observed_at=obs_iso,
            summary=f"Contract {contract_addr} deployed by {dep.get('deployer', '')} at block {block_num}.",
            data=deploy_ev_data,
        ),
        EvidenceItem(
            evidence_id=f"{inc_id}-ev-triage",
            kind="watchdog_triage",
            fact_type="static_observation",
            source=f"watchdog:scorer:{triage.get('scorer_id', 'default')}",
            observed_at=obs_iso,
            summary=f"Stage-1 triage scored {triage.get('score', 0)} ({triage.get('label', 'WATCH')}) with {len(triage.get('signals') or ())} signals.",
            data={
                "score": triage.get("score"),
                "label": triage.get("label"),
                "signals": list(triage.get("signals") or ()),
                "feature_sha256": triage.get("feature_sha256"),
            },
        ),
    ]
    if deep:
        ev_items.append(
            EvidenceItem(
                evidence_id=f"{inc_id}-ev-deep",
                kind="watchdog_deep_verify",
                fact_type="static_observation",
                source="watchdog:deep_verify",
                observed_at=obs_iso,
                summary=str(deep.get("summary") or f"Deep verification scored {deep.get('final_score', 0)} ({label})."),
                data={
                    "final_score": deep.get("final_score"),
                    "final_label": deep.get("final_label"),
                    "fork_simulation": deep.get("fork_simulation"),
                },
            )
        )

    cov = CoverageSummary(
        status="complete" if (block_num is not None) else "partial",
        blocks_attempted=1,
        blocks_observed=1 if block_num is not None else 0,
        blocks_failed=0 if block_num is not None else 1,
        gaps=() if block_num is not None else ({"reason": "missing_block_number"},),
    )

    return build_incident_record(
        incident_id=inc_id,
        title=inc_title,
        protocol=protocol,
        chain=chain,
        status=status,
        first_observed_ts=block_ts,
        first_observed_block=block_num,
        provenance=resolved_provenance,
        coverage=cov,
        attack_vectors=vectors,
        evidence=ev_items,
        metadata=meta,
        event_fingerprint=event_fp,
        trusted_runtime_verification=trusted_runtime_verification,
    )


def incident_from_scan_report(
    report: Any,
    *,
    incident_id: str | None = None,
    title: str | None = None,
    protocol: str | None = None,
    observed_at: str | None = None,
    provenance: str | None = None,
    preset_id: str | None = None,
) -> IncidentRecord:
    """Adapt a ``ScanReport`` instance or scan-report/1 dict into an ``IncidentRecord``."""
    data = report.to_dict() if hasattr(report, "to_dict") else dict(report)
    chain_id = int(data.get("chain_id", 1))
    chain = _CHAIN_ID_TO_NAME.get(chain_id, f"chain-{chain_id}")
    pin = str(data.get("report_sha256") or sha256_hex(data))
    target = str(data.get("target") or "unknown-target")
    proto = protocol or target
    obs_iso = observed_at or utc_now_iso()
    eff_preset_id = preset_id or data.get("preset_id")

    meta: dict[str, Any] = {"source_report_sha256": pin, "target": target, "chain_id": chain_id}
    if eff_preset_id:
        meta["preset_id"] = str(eff_preset_id)
        meta["is_preset"] = True
    if data.get("is_synthetic") is True:
        meta["is_synthetic"] = True

    if is_preset_or_synthetic_metadata(meta):
        resolved_provenance = "synthetic_fixture"
    elif provenance is not None:
        resolved_provenance = provenance
    else:
        resolved_provenance = "user_submitted_unverified"

    event_fp = compute_event_fingerprint(
        "source_scan",
        chain,
        source_sha256=pin,
        preset_id=str(eff_preset_id) if eff_preset_id else None,
    )

    vectors = assess_from_scanner(data)
    findings = list(data.get("findings") or ())
    inc_id = incident_id or f"scan-{chain}-{pin[:12]}"
    inc_title = title or f"Defensive static scan findings for {proto} ({len(findings)} findings)"

    ev_items = [
        EvidenceItem(
            evidence_id=f"{inc_id}-ev-{idx + 1:03d}",
            kind="static_finding",
            fact_type="static_observation",
            source=f"scanner:{f.get('rule_id', 'unknown')}:{f.get('file', '')}:{f.get('line', 0)}",
            observed_at=obs_iso,
            summary=f"[{f.get('severity', 'low').upper()}] {f.get('rule_id', '')}: {f.get('title', '')}",
            data=dict(f),
        )
        for idx, f in enumerate(findings)
    ]
    if not ev_items:
        ev_items.append(
            EvidenceItem(
                evidence_id=f"{inc_id}-ev-001",
                kind="static_scan_summary",
                fact_type="static_observation",
                source=f"scanner:report:{pin[:12]}",
                observed_at=obs_iso,
                summary=f"Static scan of {target} completed with 0 findings at min_severity={data.get('min_severity', 'low')}.",
                data={"report_sha256": pin, "summary": data.get("summary", {})},
            )
        )

    status = "false_positive" if not findings else "monitoring"
    return build_incident_record(
        incident_id=inc_id,
        title=inc_title,
        protocol=proto,
        chain=chain,
        status=status,
        first_observed_at=obs_iso,
        first_observed_block=None,
        provenance=resolved_provenance,
        coverage=CoverageSummary(status="complete", blocks_attempted=0, blocks_observed=0, blocks_failed=0),
        attack_vectors=vectors,
        evidence=ev_items,
        financial_impact=FinancialImpact(
            uncertainty_notes=("Static scan does not measure realized on-chain loss.",),
        ),
        metadata=meta,
        event_fingerprint=event_fp,
    )


def incident_from_trace_summary(
    report: Mapping[str, Any],
    *,
    incident_id: str | None = None,
    title: str | None = None,
    protocol: str = "traced-protocol",
    observed_at: str | None = None,
    confirmed_loss_usd_exact: str = "0.00",
    recovered_usd_exact: str = "0.00",
    vector_hints: Sequence[str] = (),
    provenance: str | None = None,
    preset_id: str | None = None,
    provider_url: str | None = None,
    trusted_runtime_verification: bool = False,
) -> IncidentRecord:
    """Adapt a ``dual-trace-report/1`` dict into an ``IncidentRecord`` (v2)."""
    data = dict(report)
    chain_id = int(data.get("chainId", 1))
    chain = _CHAIN_ID_TO_NAME.get(chain_id, f"chain-{chain_id}")
    asset = str(data.get("asset") or "ETH")
    pin = str(data.get("reportSha256") or sha256_hex(data))
    seed_raw = validate_exact_int_str(data.get("seedPrincipalRaw", "0"), "seedPrincipalRaw")
    conserved = bool(data.get("conserved", False))
    methods = data.get("methods") or {}
    fifo = dict(methods.get("fifo") or {})
    haircut = dict(methods.get("haircut") or {})
    obs_iso = observed_at or utc_now_iso()
    eff_preset_id = preset_id or data.get("preset_id")

    meta: dict[str, Any] = {"source_trace_sha256": pin, "chain_id": chain_id, "asset": asset}
    if eff_preset_id:
        meta["preset_id"] = str(eff_preset_id)
        meta["is_preset"] = True
    if provider_url:
        meta["provider_url"] = str(provider_url)
    if data.get("is_synthetic") is True:
        meta["is_synthetic"] = True

    if is_preset_or_synthetic_metadata(meta):
        resolved_provenance = "synthetic_fixture"
    elif provenance is not None:
        resolved_provenance = provenance
    elif trusted_runtime_verification and provider_url:
        resolved_provenance = "live_observed"
    else:
        resolved_provenance = "user_submitted_unverified"

    slice_pin = str(data.get("sliceSha256") or "").strip()
    event_fp = compute_event_fingerprint(
        "trace_bundle",
        chain,
        source_sha256=slice_pin or pin,
        preset_id=str(eff_preset_id) if eff_preset_id else None,
    )

    inc_id = incident_id or f"trace-{chain}-{pin[:12]}"
    inc_title = title or f"Dual-accounting trace for {protocol} ({asset} on {chain})"

    gaps: list[dict[str, Any]] = []
    fifo_gaps = dict(fifo.get("coverageGaps") or {})
    unserved_raw = str(fifo_gaps.get("unserved_by_rpc", "0"))
    if unserved_raw not in ("0", "0/1"):
        gaps.append({"bucket": "unserved_by_rpc", "raw_amount": unserved_raw})
    if not conserved:
        gaps.append({"bucket": "conservation_mismatch", "detail": "FIFO/Haircut conservation invariant did not hold"})

    cov = CoverageSummary(
        status="partial" if gaps else "complete",
        blocks_attempted=0,
        blocks_observed=0,
        blocks_failed=len(gaps),
        gaps=tuple(gaps),
    )

    from observatory.taxonomy import normalize_signals

    signals = list(vector_hints)
    if not conserved:
        signals.append("conservation_violation")
    vectors = normalize_signals(
        signals,
        extra_uncertainty=("trace_report_tracks_fund_flow_not_root_cause",) if not vector_hints else (),
    )

    fin = FinancialImpact(
        confirmed_loss_usd_exact=confirmed_loss_usd_exact,
        uncertain_exposure_usd_exact="0.00",
        recovered_usd_exact=recovered_usd_exact,
        native_amounts=({"asset": asset, "chain": chain, "raw_amount": seed_raw, "decimals": 18 if asset == "ETH" else 0},),
        accounting_conventions={
            "fifo": {
                "labeled_terminal_share": fifo.get("labeledTerminalShareDecimal"),
                "conserved": fifo.get("conserved"),
                "coverage_gaps": fifo_gaps,
            },
            "haircut": {
                "labeled_terminal_share": haircut.get("labeledTerminalShareDecimal"),
                "conserved": haircut.get("conserved"),
                "coverage_gaps": dict(haircut.get("coverageGaps") or {}),
            },
            "conservation_ok": conserved,
            "seed_principal_raw": seed_raw,
            "report_sha256": pin,
        },
        uncertainty_notes=("USD valuation requires external price feed pinned to incident timestamp.",) if confirmed_loss_usd_exact == "0.00" else (),
    )

    ev_data: dict[str, Any] = {
        "report_sha256": pin,
        "slice_sha256": data.get("sliceSha256"),
        "seed_principal_raw": seed_raw,
        "conserved": conserved,
        "chain_id": chain_id,
        "label_sources": list(data.get("labelSources") or ()),
    }
    if provider_url:
        ev_data["provider_url"] = str(provider_url)
    if trusted_runtime_verification and resolved_provenance in OPERATIONAL_PROVENANCES:
        ev_data["observation_verified_by_runtime"] = True

    ev = EvidenceItem(
        evidence_id=f"{inc_id}-ev-trace",
        kind="dual_accounting_report",
        fact_type="on_chain_fact" if resolved_provenance in OPERATIONAL_PROVENANCES else "static_observation",
        source=f"tracer:dual-trace-report/1:{pin[:12]}",
        observed_at=obs_iso,
        summary=(
            f"Dual FIFO/Haircut trace on {chain} ({asset}): seed_raw={seed_raw}, "
            f"conserved={conserved}, fifo_labeled={fifo.get('labeledTerminalShareDecimal')}."
        ),
        data=ev_data,
    )

    return build_incident_record(
        incident_id=inc_id,
        title=inc_title,
        protocol=protocol,
        chain=chain,
        status="investigating",
        first_observed_at=obs_iso,
        first_observed_block=None,
        provenance=resolved_provenance,
        coverage=cov,
        attack_vectors=vectors,
        financial_impact=fin,
        evidence=(ev,),
        metadata=meta,
        event_fingerprint=event_fp,
        trusted_runtime_verification=trusted_runtime_verification,
    )
