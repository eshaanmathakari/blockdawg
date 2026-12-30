"""Immutable versioned model bundles, stratified replay buffer, promotion gate,
degradation detection, and atomic rollback for BlockDawg v0.5.

Pure Python 3.12 standard library only (``python3 -B -S`` compatible).

Key guarantees:
  - ``StratifiedReplayBuffer``: fixed-capacity deterministic reservoir stratified
    by ``(cohort_id, label_bucket, chain_id)`` preserving historical exemplars and
    hard edge cases across continual learning waves. Rejects samples without a
    verified ``adjudication_id`` unless ``provenance == "initial_normal_baseline"``.
  - ``ModelBundle`` / ``ModelRegistry``: append-only, immutable SHA-256 pinned
    bundles storing ``statistical``, ``graph``, ``temporal``, ``small_model``,
    ``memory_snapshot_hash``, and ``replay_buffer`` states with tamper-evident
    per-component and manifest integrity verification (in-memory and optional disk
    or SQLite callback persistence).
  - ``OfflinePromotionGate``: enforces retention, benign FPR, Brier calibration,
    zero invariant violations, and forward-transfer lift against the active
    champion and frozen regression suite; quarantines failing candidates.
  - ``DegradationDetector``: detects both offline wave-by-wave regressions and
    online streaming drift/spikes via rolling Page-Hinkley / CUSUM monitors.
  - Atomic ``rollback_to`` restores exact prior SHA-256 verified bundle state
    and appends a hash-chained immutable audit entry.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import math
import os
from pathlib import Path
import re
import tempfile
from typing import Any, Callable, Mapping, Sequence

from intelligence.contracts import (
    BUNDLE_STATUSES,
    DegradationEvent,
    DegradationReport,
    ModelBundleManifest,
    SignalObservation,
    canonical_json,
    sha256_canonical,
    validate_non_negative_float,
    validate_unit_float,
)

# Canonical schema tags for Slice E artifacts
REPLAY_BUFFER_SCHEMA_VERSION = "stratified-replay-buffer/1"
REGISTRY_AUDIT_SCHEMA_VERSION = "registry-audit-entry/1"
STANDARD_COMPONENT_KEYS: tuple[str, ...] = (
    "statistical",
    "graph",
    "temporal",
    "small_model",
    "memory_snapshot_hash",
    "replay_buffer",
)
INITIAL_BASELINE_PROVENANCE = "initial_normal_baseline"

REGISTRY_AUDIT_ACTIONS: tuple[str, ...] = (
    "register_candidate",
    "promote",
    "quarantine",
    "archive",
    "rollback",
    "degradation_alert",
    "integrity_failure",
)

_SAFE_PATH_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class ReplayProvenanceError(ValueError):
    """Raised when an unadjudicated non-baseline sample enters the replay buffer."""


class BundleNotFoundError(KeyError):
    """Raised when a referenced model bundle ID does not exist in the registry."""


class BundleIntegrityError(RuntimeError):
    """Raised when a model bundle fails SHA-256 tamper verification."""


class BundleImmutableError(ValueError):
    """Raised when attempting to overwrite an existing immutable bundle ID."""


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _deep_copy_canonical(obj: Any) -> Any:
    """Return an isolated deep copy verified to be strictly canonical JSON."""
    return json.loads(canonical_json(obj).decode("utf-8"))


def _req_non_empty_str(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value.strip()


def _validate_bundle_id(bundle_id: Any) -> str:
    bid = _req_non_empty_str(bundle_id, "bundle_id")
    if ".." in bid or bid == "." or not _SAFE_PATH_ID_RE.fullmatch(bid):
        raise ValueError(
            f"Invalid bundle_id {bid!r}: must match ^[A-Za-z0-9._-]+$ without path traversal"
        )
    return bid


def _validate_component_name(name: Any) -> str:
    cname = _req_non_empty_str(name, "component_name")
    if ".." in cname or cname == "." or not _SAFE_PATH_ID_RE.fullmatch(cname):
        raise ValueError(
            f"Invalid component name {cname!r}: must match ^[A-Za-z0-9._-]+$ without path traversal"
        )
    return cname


def _req_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be int (not bool), got {type(value).__name__}")
    return int(value)


def _req_finite_float(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite numeric value (not bool), got {type(value).__name__}")
    num = float(value)
    if not math.isfinite(num):
        raise ValueError(f"{name} must be finite, got {value!r}")
    return 0.0 if num == 0.0 else num


def _deterministic_unit_hash(seed: int, key: str) -> float:
    """Map ``(seed, key)`` deterministically to ``(0.0, 1.0)`` using SHA-256."""
    digest = sha256_canonical({"seed": int(seed), "key": str(key)})
    # Use top 52 bits for exact IEEE-754 float64 precision strictly inside (0, 1)
    raw = int(digest[:13], 16)
    denom = float(1 << 52)
    return (raw + 1.0) / (denom + 2.0)


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    """Atomically write *data* to *path* using temp file + fsync + os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _stratum_key_str(cohort_id: str, label_bucket: str, chain_id: int) -> str:
    return f"{cohort_id}|{label_bucket}|{int(chain_id)}"


# ---------------------------------------------------------------------------
# Stratified Replay Buffer
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ReplaySample:
    """Single immutable exemplar stored in ``StratifiedReplayBuffer``."""

    sample_id: str
    observation: dict[str, Any]
    cohort_id: str
    label_bucket: str
    chain_id: int
    adjudication_id: str | None = None
    provenance: str = "adjudicated"
    is_negative_control: bool = False
    edge_case_priority: float = 0.0
    created_ts: int = 0
    sample_sha256: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "sample_id", _req_non_empty_str(self.sample_id, "sample_id"))
        if not isinstance(self.observation, Mapping):
            raise ValueError("observation must be a mapping")
        object.__setattr__(self, "observation", _deep_copy_canonical(dict(self.observation)))
        object.__setattr__(self, "cohort_id", _req_non_empty_str(self.cohort_id, "cohort_id"))
        object.__setattr__(self, "label_bucket", _req_non_empty_str(self.label_bucket, "label_bucket"))
        cid = _req_int(self.chain_id, "chain_id")
        if cid < 0:
            raise ValueError(f"chain_id must be >= 0, got {cid}")
        object.__setattr__(self, "chain_id", cid)
        prov = _req_non_empty_str(self.provenance, "provenance")
        object.__setattr__(self, "provenance", prov)

        adj_raw = self.adjudication_id
        adj_clean = str(adj_raw).strip() if adj_raw is not None else None
        if adj_clean == "":
            adj_clean = None
        if prov != INITIAL_BASELINE_PROVENANCE and adj_clean is None:
            raise ReplayProvenanceError(
                f"ReplaySample {self.sample_id!r} rejected: missing verified adjudication_id "
                f"(only provenance={INITIAL_BASELINE_PROVENANCE!r} may omit adjudication_id)"
            )
        object.__setattr__(self, "adjudication_id", adj_clean)

        if not isinstance(self.is_negative_control, bool):
            raise ValueError("is_negative_control must be bool")
        object.__setattr__(
            self,
            "edge_case_priority",
            validate_non_negative_float(self.edge_case_priority, "edge_case_priority"),
        )
        object.__setattr__(self, "created_ts", _req_int(self.created_ts, "created_ts"))
        if not self.sample_sha256:
            object.__setattr__(self, "sample_sha256", sha256_canonical(self._body_dict()))

    @property
    def stratum(self) -> tuple[str, str, int]:
        return (self.cohort_id, self.label_bucket, self.chain_id)

    @property
    def stratum_key(self) -> str:
        return _stratum_key_str(self.cohort_id, self.label_bucket, self.chain_id)

    def to_observation(self) -> SignalObservation:
        """Reconstruct a ``SignalObservation`` from the stored observation dict."""
        return SignalObservation.from_dict(self.observation)

    def _body_dict(self) -> dict[str, Any]:
        return {
            "sample_id": self.sample_id,
            "observation": _deep_copy_canonical(self.observation),
            "cohort_id": self.cohort_id,
            "label_bucket": self.label_bucket,
            "chain_id": self.chain_id,
            "adjudication_id": self.adjudication_id,
            "provenance": self.provenance,
            "is_negative_control": self.is_negative_control,
            "edge_case_priority": self.edge_case_priority,
            "created_ts": self.created_ts,
        }

    def to_dict(self) -> dict[str, Any]:
        body = self._body_dict()
        body["sample_sha256"] = self.sample_sha256
        return body

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ReplaySample":
        return cls(
            sample_id=str(data["sample_id"]),
            observation=dict(data["observation"]),
            cohort_id=str(data["cohort_id"]),
            label_bucket=str(data["label_bucket"]),
            chain_id=int(data["chain_id"]),
            adjudication_id=str(data["adjudication_id"]) if data.get("adjudication_id") is not None else None,
            provenance=str(data.get("provenance", "adjudicated")),
            is_negative_control=bool(data.get("is_negative_control", False)),
            edge_case_priority=data.get("edge_case_priority", 0.0),
            created_ts=int(data.get("created_ts", 0)),
            sample_sha256=str(data.get("sample_sha256", "")),
        )


class StratifiedReplayBuffer:
    """Fixed-capacity deterministic reservoir stratified by ``(cohort_id, label_bucket, chain_id)``.

    Uses weighted SHA-256 reservoir keys (A-Res style, zero dependency on Python's
    salted ``hash()``) so retention is completely deterministic across runs and
    serialization round-trips, preserves historical exemplars across waves, and
    favors high ``edge_case_priority`` examples (e.g., hard negative controls or
    high-disagreement adjudicated cases).
    """

    def __init__(
        self,
        capacity: int = 256,
        *,
        seed: int = 42,
        min_per_stratum: int = 1,
    ) -> None:
        cap = _req_int(capacity, "capacity")
        if cap <= 0:
            raise ValueError(f"capacity must be > 0, got {cap}")
        mps = _req_int(min_per_stratum, "min_per_stratum")
        if mps < 1:
            raise ValueError(f"min_per_stratum must be >= 1, got {mps}")
        self._capacity = cap
        self._seed = _req_int(seed, "seed")
        self._min_per_stratum = mps
        self._strata: dict[str, list[ReplaySample]] = {}
        self._sample_ids: dict[str, str] = {}  # sample_id -> stratum_key
        self._seen_counts: dict[str, int] = {}

    @property
    def capacity(self) -> int:
        return self._capacity

    @property
    def seed(self) -> int:
        return self._seed

    @property
    def min_per_stratum(self) -> int:
        return self._min_per_stratum

    def __len__(self) -> int:
        return sum(len(items) for items in self._strata.values())

    def _retention_score(self, sample: ReplaySample) -> float:
        """Higher score => more likely to be retained in the bounded reservoir."""
        u = _deterministic_unit_hash(self._seed, f"{sample.stratum_key}:{sample.sample_id}")
        # Weighted A-Res key: u^(1/w), w >= 1.0 (negative controls get slight boost)
        weight = 1.0 + sample.edge_case_priority + (0.5 if sample.is_negative_control else 0.0)
        return math.pow(u, 1.0 / weight)

    def _rebalance(self) -> None:
        """Evict excess items down to ``self._capacity`` while preserving rare strata."""
        total = len(self)
        if total <= self._capacity:
            return
        while total > self._capacity:
            # Prefer evicting from the largest stratum that has > min_per_stratum;
            # if all strata are at/below min_per_stratum (more strata than capacity),
            # evict from the stratum with the lowest minimum-priority sample.
            eligible = [k for k, v in self._strata.items() if len(v) > self._min_per_stratum]
            if eligible:
                # Choose largest stratum (deterministic tie-break by key name)
                target_key = max(eligible, key=lambda k: (len(self._strata[k]), k))
            else:
                non_empty = [k for k, v in self._strata.items() if v]
                if not non_empty:
                    break
                target_key = max(non_empty, key=lambda k: (len(self._strata[k]), k))
            bucket = self._strata[target_key]
            # Evict the lowest retention-score item (deterministic tie-break by sample_id)
            evict_idx = min(
                range(len(bucket)),
                key=lambda i: (self._retention_score(bucket[i]), bucket[i].sample_id),
            )
            evicted = bucket.pop(evict_idx)
            self._sample_ids.pop(evicted.sample_id, None)
            if not bucket:
                self._strata.pop(target_key, None)
            total -= 1

    def add(self, sample: ReplaySample) -> bool:
        """Insert a validated ``ReplaySample``. Returns True if retained in buffer."""
        if not isinstance(sample, ReplaySample):
            raise TypeError(f"Expected ReplaySample, got {type(sample).__name__}")
        # Re-enforce provenance invariant defensively
        if sample.provenance != INITIAL_BASELINE_PROVENANCE and not sample.adjudication_id:
            raise ReplayProvenanceError(
                f"ReplaySample {sample.sample_id!r} missing verified adjudication_id"
            )
        skey = sample.stratum_key
        # Idempotent replace by sample_id if already present
        if sample.sample_id in self._sample_ids:
            old_key = self._sample_ids[sample.sample_id]
            old_bucket = self._strata.get(old_key, [])
            self._strata[old_key] = [s for s in old_bucket if s.sample_id != sample.sample_id]
            if not self._strata[old_key]:
                self._strata.pop(old_key, None)
            self._sample_ids.pop(sample.sample_id, None)
        else:
            self._seen_counts[skey] = self._seen_counts.get(skey, 0) + 1

        bucket = self._strata.setdefault(skey, [])
        bucket.append(sample)
        bucket.sort(key=lambda s: (-self._retention_score(s), s.sample_id))
        self._sample_ids[sample.sample_id] = skey
        self._rebalance()
        return sample.sample_id in self._sample_ids

    def add_observation(
        self,
        observation: SignalObservation | Mapping[str, Any],
        *,
        label_bucket: str,
        adjudication_id: str | None = None,
        provenance: str = "adjudicated",
        is_negative_control: bool = False,
        edge_case_priority: float = 0.0,
        created_ts: int | None = None,
        sample_id: str | None = None,
    ) -> bool:
        """Convenience wrapper constructing a ``ReplaySample`` from a ``SignalObservation``."""
        if isinstance(observation, SignalObservation):
            obs_dict = observation.to_dict()
            obs_id = observation.observation_id
            cohort_id = observation.cohort_id
            chain_id = observation.chain_id
            obs_ts = observation.observation_time
        elif isinstance(observation, Mapping):
            obs_dict = dict(observation)
            obs_id = str(obs_dict.get("observation_id") or "")
            cohort_id = str(obs_dict.get("cohort_id") or "default")
            chain_id = int(obs_dict.get("chain_id", 0))
            obs_ts = int(obs_dict.get("observation_time", 0))
        else:
            raise TypeError(f"Expected SignalObservation or Mapping, got {type(observation).__name__}")

        sid = sample_id or f"replay:{obs_id}:{label_bucket}:{adjudication_id or provenance}"
        ts = obs_ts if created_ts is None else created_ts
        sample = ReplaySample(
            sample_id=sid,
            observation=obs_dict,
            cohort_id=cohort_id,
            label_bucket=label_bucket,
            chain_id=chain_id,
            adjudication_id=adjudication_id,
            provenance=provenance,
            is_negative_control=is_negative_control,
            edge_case_priority=edge_case_priority,
            created_ts=ts,
        )
        return self.add(sample)

    def sample(
        self,
        limit: int | None = None,
        *,
        stratum: tuple[str, str, int] | None = None,
        seed: int | None = None,
    ) -> list[ReplaySample]:
        """Return a deterministic stratified selection of replay exemplars."""
        if limit is not None:
            lim = _req_int(limit, "limit")
            if lim <= 0:
                return []
        else:
            lim = None

        if stratum is not None:
            skey = _stratum_key_str(stratum[0], stratum[1], stratum[2])
            pool = list(self._strata.get(skey, ()))
            if seed is not None:
                pool.sort(key=lambda s: (-_deterministic_unit_hash(seed, s.sample_id), s.sample_id))
            else:
                pool.sort(key=lambda s: (s.created_ts, s.sample_id))
            return pool[:lim] if lim is not None else pool

        # Round-robin across sorted strata so every stratum is fairly represented
        ordered_keys = sorted(self._strata.keys())
        ranked_buckets: list[list[ReplaySample]] = []
        for k in ordered_keys:
            items = list(self._strata[k])
            if seed is not None:
                items.sort(key=lambda s: (-_deterministic_unit_hash(seed, s.sample_id), s.sample_id))
            else:
                items.sort(key=lambda s: (-self._retention_score(s), s.sample_id))
            ranked_buckets.append(items)

        out: list[ReplaySample] = []
        idx = 0
        while True:
            added_any = False
            for bucket in ranked_buckets:
                if idx < len(bucket):
                    out.append(bucket[idx])
                    added_any = True
                    if lim is not None and len(out) >= lim:
                        out.sort(key=lambda s: (s.stratum_key, s.created_ts, s.sample_id))
                        return out
            if not added_any:
                break
            idx += 1

        out.sort(key=lambda s: (s.stratum_key, s.created_ts, s.sample_id))
        return out

    def strata_counts(self) -> dict[str, int]:
        return {k: len(self._strata[k]) for k in sorted(self._strata)}

    def clone(self) -> "StratifiedReplayBuffer":
        return StratifiedReplayBuffer.from_state_dict(self.to_state_dict())

    def to_state_dict(self) -> dict[str, Any]:
        samples = [
            s.to_dict()
            for k in sorted(self._strata)
            for s in sorted(self._strata[k], key=lambda item: (item.created_ts, item.sample_id))
        ]
        return {
            "schema_version": REPLAY_BUFFER_SCHEMA_VERSION,
            "capacity": self._capacity,
            "seed": self._seed,
            "min_per_stratum": self._min_per_stratum,
            "seen_counts": {k: int(self._seen_counts[k]) for k in sorted(self._seen_counts)},
            "samples": samples,
        }

    def state_sha256(self) -> str:
        return sha256_canonical(self.to_state_dict())

    @classmethod
    def from_state_dict(cls, state: Mapping[str, Any]) -> "StratifiedReplayBuffer":
        buf = cls(
            capacity=int(state.get("capacity", 256)),
            seed=int(state.get("seed", 42)),
            min_per_stratum=int(state.get("min_per_stratum", 1)),
        )
        raw_seen = state.get("seen_counts") or {}
        if isinstance(raw_seen, Mapping):
            buf._seen_counts = {str(k): int(v) for k, v in raw_seen.items()}
        for item in state.get("samples") or ():
            if not isinstance(item, Mapping):
                raise BundleIntegrityError("Replay buffer sample entry must be a mapping")
            raw_sha = item.get("sample_sha256")
            if not isinstance(raw_sha, str) or not raw_sha.strip():
                raise BundleIntegrityError(
                    f"ReplaySample {item.get('sample_id')!r} missing required sample_sha256"
                )
            sample = ReplaySample.from_dict(item)
            expected_sha = sha256_canonical(sample._body_dict())
            if sample.sample_sha256 != expected_sha:
                raise BundleIntegrityError(
                    f"ReplaySample {sample.sample_id!r} SHA-256 mismatch: "
                    f"recorded {sample.sample_sha256}, expected {expected_sha}"
                )
            skey = sample.stratum_key
            buf._strata.setdefault(skey, []).append(sample)
            buf._sample_ids[sample.sample_id] = skey
        for skey, bucket in buf._strata.items():
            bucket.sort(key=lambda s: (-buf._retention_score(s), s.sample_id))
        buf._rebalance()
        return buf


# ---------------------------------------------------------------------------
# Promotion Gate
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class PromotionGateConfig:
    """Thresholds enforced by ``OfflinePromotionGate``."""

    max_retention_drop_tol: float = 0.02
    max_fpr_delta_tol: float = 0.02
    max_brier_delta_tol: float = 0.03
    min_forward_gain: float = 0.0
    require_zero_invariant_violations: bool = True
    allow_maintenance_update: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "max_retention_drop_tol",
            validate_non_negative_float(self.max_retention_drop_tol, "max_retention_drop_tol"),
        )
        object.__setattr__(
            self,
            "max_fpr_delta_tol",
            validate_non_negative_float(self.max_fpr_delta_tol, "max_fpr_delta_tol"),
        )
        object.__setattr__(
            self,
            "max_brier_delta_tol",
            validate_non_negative_float(self.max_brier_delta_tol, "max_brier_delta_tol"),
        )
        object.__setattr__(
            self,
            "min_forward_gain",
            round(_req_finite_float(self.min_forward_gain, "min_forward_gain"), 6),
        )
        if not isinstance(self.require_zero_invariant_violations, bool):
            raise ValueError("require_zero_invariant_violations must be bool")
        if not isinstance(self.allow_maintenance_update, bool):
            raise ValueError("allow_maintenance_update must be bool")

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_retention_drop_tol": self.max_retention_drop_tol,
            "max_fpr_delta_tol": self.max_fpr_delta_tol,
            "max_brier_delta_tol": self.max_brier_delta_tol,
            "min_forward_gain": self.min_forward_gain,
            "require_zero_invariant_violations": self.require_zero_invariant_violations,
            "allow_maintenance_update": self.allow_maintenance_update,
        }


@dataclass(frozen=True)
class PromotionGateResult:
    """Deterministic result of comparing a candidate bundle against champion."""

    passed: bool
    failures: tuple[str, ...] = ()
    reasons: tuple[str, ...] = ()
    deltas: dict[str, float] = field(default_factory=dict)
    invariant_violations: int = 0
    thresholds: dict[str, Any] = field(default_factory=dict)
    result_sha256: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.passed, bool):
            raise ValueError("passed must be bool")
        object.__setattr__(self, "failures", tuple(str(f) for f in self.failures))
        object.__setattr__(self, "reasons", tuple(str(r) for r in self.reasons))
        object.__setattr__(self, "deltas", {str(k): round(float(v), 6) for k, v in self.deltas.items()})
        object.__setattr__(self, "invariant_violations", _req_int(self.invariant_violations, "invariant_violations"))
        object.__setattr__(self, "thresholds", dict(self.thresholds))
        if not self.result_sha256:
            object.__setattr__(
                self,
                "result_sha256",
                sha256_canonical(
                    {
                        "passed": self.passed,
                        "failures": list(self.failures),
                        "reasons": list(self.reasons),
                        "deltas": dict(self.deltas),
                        "invariant_violations": self.invariant_violations,
                        "thresholds": dict(self.thresholds),
                    }
                ),
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "failures": list(self.failures),
            "reasons": list(self.reasons),
            "deltas": dict(self.deltas),
            "invariant_violations": self.invariant_violations,
            "thresholds": dict(self.thresholds),
            "result_sha256": self.result_sha256,
        }


def _extract_wave_retention_drop(
    candidate_metrics: Mapping[str, Any],
    champion_metrics: Mapping[str, Any] | None,
) -> tuple[float, dict[str, float]]:
    """Compute worst-case retention drop from raw metrics first (anti-spoofing)."""
    raw_drops: dict[str, float] = {}
    reported_drops: dict[str, float] = {}

    if "max_retention_drop" in candidate_metrics:
        reported_drops["reported_max_retention_drop"] = _req_finite_float(
            candidate_metrics["max_retention_drop"], "max_retention_drop"
        )
    elif "retention_drop" in candidate_metrics:
        reported_drops["reported_retention_drop"] = _req_finite_float(
            candidate_metrics["retention_drop"], "retention_drop"
        )

    if champion_metrics is not None:
        for key in ("retention_score", "prior_wave_retention", "prior_wave_recall", "f1_prior"):
            if key in champion_metrics:
                if key not in candidate_metrics:
                    raise ValueError(f"Missing required candidate metric {key!r} present on champion")
                cand_v = _req_finite_float(candidate_metrics[key], f"candidate.{key}")
                champ_v = _req_finite_float(champion_metrics[key], f"champion.{key}")
                raw_drops[key] = champ_v - cand_v

        champ_waves = champion_metrics.get("per_wave_retention")
        if isinstance(champ_waves, Mapping) and champ_waves:
            cand_waves = candidate_metrics.get("per_wave_retention")
            if not isinstance(cand_waves, Mapping):
                raise ValueError("Missing required candidate metric 'per_wave_retention' present on champion")
            for wave_id in sorted(champ_waves):
                if wave_id not in cand_waves:
                    raise ValueError(f"Missing required candidate wave retention metric {wave_id!r}")
                cv = _req_finite_float(cand_waves[wave_id], f"candidate.per_wave_retention[{wave_id}]")
                bv = _req_finite_float(champ_waves[wave_id], f"champion.per_wave_retention[{wave_id}]")
                raw_drops[f"wave:{wave_id}"] = bv - cv

    # Prefer raw computed drops so spoofed small reported_drops cannot mask regression.
    # If a candidate ALSO self-reports a worse drop than raw, honor the conservative max.
    drops = dict(raw_drops)
    if raw_drops:
        max_raw = max(raw_drops.values())
        for rk, rv in reported_drops.items():
            if rv > max_raw:
                drops[rk] = rv
    else:
        drops.update(reported_drops)

    max_drop = max(drops.values()) if drops else 0.0
    return round(max_drop, 6), drops


def _extract_delta(
    candidate_metrics: Mapping[str, Any],
    champion_metrics: Mapping[str, Any] | None,
    *,
    delta_keys: Sequence[str],
    level_keys: Sequence[str],
    sign: float = 1.0,
    required_when_champion_has_level: bool = True,
) -> float:
    """Compute ``sign * (candidate - champion)`` from raw level keys before any delta key."""
    if champion_metrics is not None:
        # ALWAYS compute directly from raw metrics whenever champion defines a raw metric.
        for lk in level_keys:
            if lk in champion_metrics:
                if lk not in candidate_metrics:
                    if required_when_champion_has_level:
                        raise ValueError(f"Missing required candidate metric {lk!r} present on champion")
                    continue
                cv = _req_finite_float(candidate_metrics[lk], f"candidate.{lk}")
                bv = _req_finite_float(champion_metrics[lk], f"champion.{lk}")
                return round(sign * (cv - bv), 6)
        # If candidate has a raw level key not on champion, validate it is finite (no spoofing).
        for lk in level_keys:
            if lk in candidate_metrics:
                _req_finite_float(candidate_metrics[lk], f"candidate.{lk}")

    for dk in delta_keys:
        if dk in candidate_metrics:
            return round(_req_finite_float(candidate_metrics[dk], dk), 6)
    return 0.0


def _extract_invariant_violations(metrics: Mapping[str, Any]) -> int:
    raw = metrics.get("invariant_violations", 0)
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ValueError(f"invariant_violations must be int (not bool), got {type(raw).__name__}")
    if raw < 0:
        raise ValueError(f"invariant_violations must be >= 0, got {raw}")
    return int(raw)


class OfflinePromotionGate:
    """Compares candidate offline evaluation metrics against the active champion."""

    def __init__(self, config: PromotionGateConfig | None = None, **kwargs: Any) -> None:
        if config is not None and kwargs:
            raise ValueError("Provide either config or keyword overrides, not both")
        self.config = config if config is not None else PromotionGateConfig(**kwargs)

    def evaluate(
        self,
        candidate_metrics: Mapping[str, Any],
        champion_metrics: Mapping[str, Any] | None = None,
        *,
        allow_maintenance_update: bool | None = None,
    ) -> PromotionGateResult:
        cfg = self.config
        maintenance = cfg.allow_maintenance_update if allow_maintenance_update is None else bool(allow_maintenance_update)
        failures: list[str] = []
        reasons: list[str] = []

        if not isinstance(candidate_metrics, Mapping):
            return PromotionGateResult(
                passed=False,
                failures=("missing_required_metrics",),
                reasons=("candidate_metrics must be a mapping",),
                deltas={},
                invariant_violations=1,
                thresholds=cfg.to_dict(),
            )

        if champion_metrics is not None and not candidate_metrics:
            return PromotionGateResult(
                passed=False,
                failures=("missing_required_metrics",),
                reasons=("candidate_metrics is empty; refusing promotion against active champion",),
                deltas={},
                invariant_violations=0,
                thresholds={**cfg.to_dict(), "allow_maintenance_update": maintenance},
            )

        # Validate invariant violations strictly
        try:
            inv_violations = _extract_invariant_violations(candidate_metrics)
        except ValueError as exc:
            inv_violations = 1
            failures.append("invalid_invariant_violations_metric")
            reasons.append(str(exc))

        if cfg.require_zero_invariant_violations and inv_violations > 0:
            failures.append("invariant_violations_nonzero")
            reasons.append(f"invariant_violations={inv_violations} (must be 0)")

        if candidate_metrics.get("regression_suite_passed") is False:
            failures.append("regression_suite_failed")
            reasons.append("Frozen regression suite reported passed=False")

        # Validate numeric deltas (fail closed on missing required metrics or NaN/Inf/bool)
        max_retention_drop = 0.0
        benign_fpr_delta = 0.0
        brier_delta = 0.0
        forward_transfer_gain = 0.0
        wave_drops: dict[str, float] = {}

        try:
            max_retention_drop, wave_drops = _extract_wave_retention_drop(candidate_metrics, champion_metrics)
        except ValueError as exc:
            tag = "missing_required_metrics" if "Missing required" in str(exc) else "invalid_metric_value"
            if tag not in failures:
                failures.append(tag)
            reasons.append(str(exc))

        try:
            benign_fpr_delta = _extract_delta(
                candidate_metrics,
                champion_metrics,
                delta_keys=("benign_fpr_delta", "fpr_delta"),
                level_keys=("benign_fpr", "fpr"),
                sign=1.0,
            )
        except ValueError as exc:
            tag = "missing_required_metrics" if "Missing required" in str(exc) else "invalid_metric_value"
            if tag not in failures:
                failures.append(tag)
            reasons.append(str(exc))

        try:
            brier_delta = _extract_delta(
                candidate_metrics,
                champion_metrics,
                delta_keys=("brier_delta",),
                level_keys=("brier_score", "brier"),
                sign=1.0,
            )
        except ValueError as exc:
            tag = "missing_required_metrics" if "Missing required" in str(exc) else "invalid_metric_value"
            if tag not in failures:
                failures.append(tag)
            reasons.append(str(exc))

        try:
            forward_transfer_gain = _extract_delta(
                candidate_metrics,
                champion_metrics,
                delta_keys=("forward_transfer_gain", "forward_gain"),
                level_keys=("forward_transfer_score", "forward_f1", "new_wave_f1", "new_wave_recall"),
                sign=1.0,
                required_when_champion_has_level=not maintenance,
            )
        except ValueError as exc:
            tag = "missing_required_metrics" if "Missing required" in str(exc) else "invalid_metric_value"
            if tag not in failures:
                failures.append(tag)
            reasons.append(str(exc))

        # When champion has non-empty metrics, ensure candidate supplied at least one
        # comparable evaluation metric (retention, fpr, brier, or forward transfer).
        if champion_metrics is not None and champion_metrics:
            comparable_keys = (
                "retention_score",
                "prior_wave_retention",
                "prior_wave_recall",
                "f1_prior",
                "per_wave_retention",
                "max_retention_drop",
                "retention_drop",
                "benign_fpr",
                "fpr",
                "benign_fpr_delta",
                "fpr_delta",
                "brier_score",
                "brier",
                "brier_delta",
                "forward_transfer_score",
                "forward_f1",
                "new_wave_f1",
                "new_wave_recall",
                "forward_transfer_gain",
                "forward_gain",
            )
            if not any(k in candidate_metrics for k in comparable_keys):
                if "missing_required_metrics" not in failures:
                    failures.append("missing_required_metrics")
                reasons.append("Candidate provided no comparable evaluation metrics against active champion")

        if max_retention_drop > cfg.max_retention_drop_tol:
            failures.append("retention_drop_exceeded")
            reasons.append(
                f"max_retention_drop={max_retention_drop:.6f} > tol={cfg.max_retention_drop_tol:.6f}"
            )
        if benign_fpr_delta > cfg.max_fpr_delta_tol:
            failures.append("benign_fpr_delta_exceeded")
            reasons.append(
                f"benign_fpr_delta={benign_fpr_delta:.6f} > tol={cfg.max_fpr_delta_tol:.6f}"
            )
        if brier_delta > cfg.max_brier_delta_tol:
            failures.append("brier_delta_exceeded")
            reasons.append(
                f"brier_delta={brier_delta:.6f} > tol={cfg.max_brier_delta_tol:.6f}"
            )
        if champion_metrics is not None and not maintenance and forward_transfer_gain < cfg.min_forward_gain:
            failures.append("forward_transfer_gain_below_min")
            reasons.append(
                f"forward_transfer_gain={forward_transfer_gain:.6f} < min={cfg.min_forward_gain:.6f}"
            )

        deltas: dict[str, float] = {
            "max_retention_drop": max_retention_drop,
            "benign_fpr_delta": benign_fpr_delta,
            "brier_delta": brier_delta,
            "forward_transfer_gain": forward_transfer_gain,
        }
        for wk, wv in wave_drops.items():
            if wk.startswith("wave:"):
                deltas[f"drop_{wk}"] = wv

        thresholds = cfg.to_dict()
        thresholds["allow_maintenance_update"] = maintenance
        passed = len(failures) == 0
        if passed:
            reasons.append("Candidate satisfied all offline promotion gate invariants.")
        return PromotionGateResult(
            passed=passed,
            failures=tuple(failures),
            reasons=tuple(reasons),
            deltas=deltas,
            invariant_violations=inv_violations,
            thresholds=thresholds,
        )


# ---------------------------------------------------------------------------
# Degradation Detector (Offline Wave + Online Streaming Page-Hinkley/CUSUM)
# ---------------------------------------------------------------------------

@dataclass
class _CUSUMMonitor:
    """One-sided upward Page-Hinkley / CUSUM drift monitor for a badness metric."""

    name: str
    baseline: float
    slack: float
    warn_threshold: float
    critical_threshold: float
    critical_spike_delta: float
    stat: float = 0.0
    n_obs: int = 0
    ewma: float = 0.0
    ewma_alpha: float = 0.3

    def update(self, value: float) -> tuple[float, float, str]:
        """Update accumulator with *value*. Returns ``(cusum_stat, delta, severity)``."""
        v = _req_finite_float(value, self.name)
        self.n_obs += 1
        if self.n_obs == 1:
            self.ewma = v
        else:
            self.ewma = self.ewma_alpha * v + (1.0 - self.ewma_alpha) * self.ewma
        delta = v - self.baseline
        self.stat = max(0.0, self.stat + (delta - self.slack))
        if self.stat >= self.critical_threshold or delta >= self.critical_spike_delta:
            return round(self.stat, 6), round(delta, 6), "critical"
        if self.stat >= self.warn_threshold or delta >= self.critical_spike_delta * 0.55:
            return round(self.stat, 6), round(delta, 6), "medium"
        return round(self.stat, 6), round(delta, 6), "none"

    def reset(self) -> None:
        self.stat = 0.0
        self.n_obs = 0
        self.ewma = self.baseline

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "baseline": self.baseline,
            "slack": self.slack,
            "warn_threshold": self.warn_threshold,
            "critical_threshold": self.critical_threshold,
            "critical_spike_delta": self.critical_spike_delta,
            "stat": round(self.stat, 6),
            "n_obs": self.n_obs,
            "ewma": round(self.ewma, 6),
            "ewma_alpha": self.ewma_alpha,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "_CUSUMMonitor":
        return cls(
            name=str(data["name"]),
            baseline=float(data["baseline"]),
            slack=float(data["slack"]),
            warn_threshold=float(data["warn_threshold"]),
            critical_threshold=float(data["critical_threshold"]),
            critical_spike_delta=float(data["critical_spike_delta"]),
            stat=float(data.get("stat", 0.0)),
            n_obs=int(data.get("n_obs", 0)),
            ewma=float(data.get("ewma", data["baseline"])),
            ewma_alpha=float(data.get("ewma_alpha", 0.3)),
        )


def _default_cusum_monitors(baselines: Mapping[str, float] | None = None) -> dict[str, _CUSUMMonitor]:
    b = dict(baselines or {})
    return {
        "benign_fpr": _CUSUMMonitor(
            name="benign_fpr",
            baseline=float(b.get("benign_fpr", 0.02)),
            slack=0.01,
            warn_threshold=0.05,
            critical_threshold=0.10,
            critical_spike_delta=0.06,
        ),
        "abstain_rate": _CUSUMMonitor(
            name="abstain_rate",
            baseline=float(b.get("abstain_rate", 0.10)),
            slack=0.03,
            warn_threshold=0.15,
            critical_threshold=0.35,
            critical_spike_delta=0.25,
        ),
        "disagreement_conflict": _CUSUMMonitor(
            name="disagreement_conflict",
            baseline=float(b.get("disagreement_conflict", 0.20)),
            slack=0.05,
            warn_threshold=0.20,
            critical_threshold=0.45,
            critical_spike_delta=0.35,
        ),
        "human_override_rate": _CUSUMMonitor(
            name="human_override_rate",
            baseline=float(b.get("human_override_rate", 0.05)),
            slack=0.02,
            warn_threshold=0.10,
            critical_threshold=0.20,
            critical_spike_delta=0.15,
        ),
    }


_SEVERITY_RANK = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


class DegradationDetector:
    """Offline wave-by-wave and online streaming Page-Hinkley / CUSUM degradation detector.

    Note: ``DegradationReport.severity`` uses the canonical ``contracts.py`` enum
    ``("none", "low", "medium", "high", "critical")``, where ``"medium"``/``"high"``
    represent warning/alert states and ``"critical"`` recommends ``"rollback"``.
    """

    def __init__(
        self,
        *,
        gate_config: PromotionGateConfig | None = None,
        streaming_baselines: Mapping[str, float] | None = None,
        warn_fraction: float = 0.75,
    ) -> None:
        self.gate_config = gate_config if gate_config is not None else PromotionGateConfig()
        self.warn_fraction = validate_unit_float(warn_fraction, "warn_fraction")
        self._monitors: dict[str, _CUSUMMonitor] = _default_cusum_monitors(streaming_baselines)
        self._event_seq: int = 0

    def _next_event_id(self, bundle_id: str, metric: str, ts: int) -> str:
        self._event_seq += 1
        return f"deg-{bundle_id}-{metric}-{ts}-{self._event_seq}"

    def set_baselines(self, baselines: Mapping[str, float], *, reset: bool = False) -> None:
        for name, val in baselines.items():
            if name in self._monitors:
                self._monitors[name].baseline = _req_finite_float(val, f"baseline[{name}]")
                if reset:
                    self._monitors[name].reset()

    def reset_streaming_state(self) -> None:
        for mon in self._monitors.values():
            mon.reset()

    def evaluate_candidate_vs_champion(
        self,
        candidate_metrics: Mapping[str, Any],
        champion_metrics: Mapping[str, Any] | None = None,
        *,
        bundle_id: str = "candidate",
        detected_ts: int = 0,
        tolerances: PromotionGateConfig | None = None,
    ) -> DegradationReport:
        """Offline wave-by-wave comparison emitting a SHA-256 pinned ``DegradationReport``."""
        cfg = tolerances if tolerances is not None else self.gate_config
        events: list[DegradationEvent] = []
        breached: list[str] = []
        max_sev = "none"

        def _record(metric: str, base: float, obs: float, thr: float, delta: float, sev: str, msg: str) -> None:
            nonlocal max_sev
            events.append(
                DegradationEvent(
                    event_id=self._next_event_id(bundle_id, metric, detected_ts),
                    bundle_id=bundle_id,
                    metric_name=metric,
                    baseline_value=base,
                    observed_value=obs,
                    threshold=thr,
                    delta=delta,
                    detected_ts=detected_ts,
                    severity=sev,
                    message=msg,
                )
            )
            breached.append(metric)
            if _SEVERITY_RANK[sev] > _SEVERITY_RANK[max_sev]:
                max_sev = sev

        inv_violations = _extract_invariant_violations(candidate_metrics)
        if cfg.require_zero_invariant_violations and inv_violations > 0:
            _record(
                "invariant_violations",
                0.0,
                float(inv_violations),
                0.0,
                float(inv_violations),
                "critical",
                f"Candidate introduced {inv_violations} invariant violation(s)",
            )

        if candidate_metrics.get("regression_suite_passed") is False:
            _record(
                "regression_suite_passed",
                1.0,
                0.0,
                1.0,
                -1.0,
                "critical",
                "Frozen regression suite failed",
            )

        max_drop, wave_drops = _extract_wave_retention_drop(candidate_metrics, champion_metrics)
        if max_drop > cfg.max_retention_drop_tol:
            _record(
                "max_retention_drop",
                0.0,
                max_drop,
                cfg.max_retention_drop_tol,
                max_drop,
                "critical",
                f"Retention drop {max_drop:.6f} exceeded tolerance {cfg.max_retention_drop_tol:.6f}",
            )
        elif max_drop > cfg.max_retention_drop_tol * self.warn_fraction and cfg.max_retention_drop_tol > 0:
            _record(
                "max_retention_drop",
                0.0,
                max_drop,
                cfg.max_retention_drop_tol,
                max_drop,
                "medium",
                f"Retention drop {max_drop:.6f} approaching tolerance {cfg.max_retention_drop_tol:.6f}",
            )

        # Report individual regressed waves when per-wave retention is supplied
        for wk, wdrop in sorted(wave_drops.items()):
            if wk.startswith("wave:") and wdrop > cfg.max_retention_drop_tol:
                _record(
                    wk,
                    0.0,
                    wdrop,
                    cfg.max_retention_drop_tol,
                    wdrop,
                    "critical",
                    f"Prior wave {wk} dropped by {wdrop:.6f}",
                )

        fpr_delta = _extract_delta(
            candidate_metrics,
            champion_metrics,
            delta_keys=("benign_fpr_delta", "fpr_delta"),
            level_keys=("benign_fpr", "fpr"),
            sign=1.0,
        )
        if fpr_delta > cfg.max_fpr_delta_tol:
            _record(
                "benign_fpr_delta",
                0.0,
                fpr_delta,
                cfg.max_fpr_delta_tol,
                fpr_delta,
                "critical",
                f"Benign FPR increased by {fpr_delta:.6f} > {cfg.max_fpr_delta_tol:.6f}",
            )
        elif fpr_delta > cfg.max_fpr_delta_tol * self.warn_fraction and cfg.max_fpr_delta_tol > 0:
            _record(
                "benign_fpr_delta",
                0.0,
                fpr_delta,
                cfg.max_fpr_delta_tol,
                fpr_delta,
                "medium",
                f"Benign FPR delta {fpr_delta:.6f} approaching tolerance {cfg.max_fpr_delta_tol:.6f}",
            )

        brier_delta = _extract_delta(
            candidate_metrics,
            champion_metrics,
            delta_keys=("brier_delta",),
            level_keys=("brier_score", "brier"),
            sign=1.0,
        )
        if brier_delta > cfg.max_brier_delta_tol:
            _record(
                "brier_delta",
                0.0,
                brier_delta,
                cfg.max_brier_delta_tol,
                brier_delta,
                "critical",
                f"Brier calibration score degraded by {brier_delta:.6f} > {cfg.max_brier_delta_tol:.6f}",
            )
        elif brier_delta > cfg.max_brier_delta_tol * self.warn_fraction and cfg.max_brier_delta_tol > 0:
            _record(
                "brier_delta",
                0.0,
                brier_delta,
                cfg.max_brier_delta_tol,
                brier_delta,
                "medium",
                f"Brier delta {brier_delta:.6f} approaching tolerance {cfg.max_brier_delta_tol:.6f}",
            )

        if max_sev == "critical":
            action = "rollback"
        elif max_sev in ("medium", "high"):
            action = "alert"
        else:
            action = "keep"

        return DegradationReport(
            degraded=bool(breached),
            severity=max_sev,
            breached_metrics=tuple(dict.fromkeys(breached)),
            recommended_action=action,
            details=tuple(events),
        )

    def _normalize_telemetry_point(self, point: Mapping[str, Any]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if "benign_fpr" in point:
            out["benign_fpr"] = _req_finite_float(point["benign_fpr"], "benign_fpr")
        elif "fpr" in point:
            out["benign_fpr"] = _req_finite_float(point["fpr"], "fpr")
        if "abstain_rate" in point:
            out["abstain_rate"] = _req_finite_float(point["abstain_rate"], "abstain_rate")
        if "disagreement_conflict" in point:
            out["disagreement_conflict"] = _req_finite_float(point["disagreement_conflict"], "disagreement_conflict")
        elif "conflict_score" in point:
            out["disagreement_conflict"] = _req_finite_float(point["conflict_score"], "conflict_score")
        if "human_override_rate" in point:
            out["human_override_rate"] = _req_finite_float(point["human_override_rate"], "human_override_rate")
        elif "override_rate" in point:
            out["human_override_rate"] = _req_finite_float(point["override_rate"], "override_rate")
        if "invariant_violations" in point:
            out["invariant_violations"] = _extract_invariant_violations(point)
        if "timestamp" in point and point["timestamp"] is not None:
            out["timestamp"] = _req_int(point["timestamp"], "timestamp")
        return out

    def observe_telemetry(
        self,
        snapshot: Mapping[str, Any],
        *,
        bundle_id: str = "active",
        detected_ts: int | None = None,
    ) -> DegradationReport:
        """Process a single online telemetry snapshot through Page-Hinkley/CUSUM."""
        return self.evaluate_telemetry_window((snapshot,), bundle_id=bundle_id, detected_ts=detected_ts)

    def evaluate_telemetry_window(
        self,
        telemetry_window: Mapping[str, Any] | Sequence[Mapping[str, Any]],
        *,
        bundle_id: str = "active",
        detected_ts: int | None = None,
    ) -> DegradationReport:
        """Evaluate one or a sequence of online telemetry points via rolling CUSUM."""
        if isinstance(telemetry_window, Mapping):
            points = [telemetry_window]
        else:
            points = list(telemetry_window)

        events: list[DegradationEvent] = []
        breached_set: dict[str, str] = {}  # metric -> worst severity
        max_sev = "none"
        rollback_trigger = False

        for raw_pt in points:
            pt = self._normalize_telemetry_point(raw_pt)
            ts = int(pt.get("timestamp", detected_ts if detected_ts is not None else 0))

            inv = int(pt.get("invariant_violations", 0))
            if inv > 0:
                max_sev = "critical"
                rollback_trigger = True
                breached_set["invariant_violations"] = "critical"
                events.append(
                    DegradationEvent(
                        event_id=self._next_event_id(bundle_id, "invariant_violations", ts),
                        bundle_id=bundle_id,
                        metric_name="invariant_violations",
                        baseline_value=0.0,
                        observed_value=float(inv),
                        threshold=0.0,
                        delta=float(inv),
                        detected_ts=ts,
                        severity="critical",
                        message=f"Online telemetry reported {inv} invariant violation(s)",
                    )
                )

            for mname, mon in self._monitors.items():
                if mname not in pt:
                    continue
                val = float(pt[mname])
                stat, delta, sev = mon.update(val)
                if sev != "none":
                    prev_sev = breached_set.get(mname, "none")
                    if _SEVERITY_RANK[sev] > _SEVERITY_RANK[prev_sev]:
                        breached_set[mname] = sev
                    if _SEVERITY_RANK[sev] > _SEVERITY_RANK[max_sev]:
                        max_sev = sev
                    thr = mon.critical_threshold if sev == "critical" else mon.warn_threshold
                    events.append(
                        DegradationEvent(
                            event_id=self._next_event_id(bundle_id, mname, ts),
                            bundle_id=bundle_id,
                            metric_name=mname,
                            baseline_value=mon.baseline,
                            observed_value=val,
                            threshold=thr,
                            delta=delta,
                            detected_ts=ts,
                            severity=sev,
                            message=(
                                f"CUSUM {mname} stat={stat:.6f} (val={val:.6f}, "
                                f"baseline={mon.baseline:.6f}, delta={delta:.6f})"
                            ),
                        )
                    )
                    if sev == "critical" and mname in ("benign_fpr", "human_override_rate"):
                        rollback_trigger = True

        # Escalate to rollback if 2+ distinct metrics reached critical simultaneously
        critical_metrics = [m for m, s in breached_set.items() if s == "critical"]
        if len(critical_metrics) >= 2:
            rollback_trigger = True
            max_sev = "critical"

        if rollback_trigger:
            action = "rollback"
        elif breached_set:
            action = "alert"
        else:
            action = "keep"

        return DegradationReport(
            degraded=bool(breached_set),
            severity=max_sev,
            breached_metrics=tuple(sorted(breached_set.keys())),
            recommended_action=action,
            details=tuple(events),
        )

    def to_state_dict(self) -> dict[str, Any]:
        return {
            "gate_config": self.gate_config.to_dict(),
            "warn_fraction": self.warn_fraction,
            "event_seq": self._event_seq,
            "monitors": {k: self._monitors[k].to_dict() for k in sorted(self._monitors)},
        }

    @classmethod
    def from_state_dict(cls, state: Mapping[str, Any]) -> "DegradationDetector":
        det = cls(
            gate_config=PromotionGateConfig(**dict(state.get("gate_config") or {})),
            warn_fraction=float(state.get("warn_fraction", 0.75)),
        )
        det._event_seq = int(state.get("event_seq", 0))
        raw_mons = state.get("monitors") or {}
        if isinstance(raw_mons, Mapping):
            det._monitors = {str(k): _CUSUMMonitor.from_dict(v) for k, v in raw_mons.items()}
        return det


# ---------------------------------------------------------------------------
# Immutable Audit Entry, Model Bundle, Integrity Report & Model Registry
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class RegistryAuditEntry:
    """Hash-chained append-only audit entry for model lifecycle events."""

    entry_id: str
    action: str
    bundle_id: str
    parent_or_target_id: str | None
    actor: str
    reason: str
    metrics_snapshot: dict[str, Any] = field(default_factory=dict)
    timestamp: int = 0
    prev_entry_sha256: str | None = None
    entry_sha256: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "entry_id", _req_non_empty_str(self.entry_id, "entry_id"))
        if self.action not in REGISTRY_AUDIT_ACTIONS:
            raise ValueError(f"Invalid audit action {self.action!r}; expected one of {REGISTRY_AUDIT_ACTIONS}")
        object.__setattr__(self, "bundle_id", _req_non_empty_str(self.bundle_id, "bundle_id"))
        object.__setattr__(self, "actor", _req_non_empty_str(self.actor, "actor"))
        object.__setattr__(self, "reason", str(self.reason))
        object.__setattr__(self, "metrics_snapshot", _deep_copy_canonical(dict(self.metrics_snapshot)))
        object.__setattr__(self, "timestamp", _req_int(self.timestamp, "timestamp"))
        if not self.entry_sha256:
            object.__setattr__(self, "entry_sha256", sha256_canonical(self._body_dict()))

    def _body_dict(self) -> dict[str, Any]:
        return {
            "schema_version": REGISTRY_AUDIT_SCHEMA_VERSION,
            "entry_id": self.entry_id,
            "action": self.action,
            "bundle_id": self.bundle_id,
            "parent_or_target_id": self.parent_or_target_id,
            "actor": self.actor,
            "reason": self.reason,
            "metrics_snapshot": _deep_copy_canonical(self.metrics_snapshot),
            "timestamp": self.timestamp,
            "prev_entry_sha256": self.prev_entry_sha256,
        }

    def to_dict(self) -> dict[str, Any]:
        body = self._body_dict()
        body["entry_sha256"] = self.entry_sha256
        return body

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "RegistryAuditEntry":
        raw_sha = data.get("entry_sha256")
        if not isinstance(raw_sha, str) or not raw_sha.strip():
            raise BundleIntegrityError(
                f"RegistryAuditEntry {data.get('entry_id')!r} missing required entry_sha256"
            )
        entry = cls(
            entry_id=str(data["entry_id"]),
            action=str(data["action"]),
            bundle_id=str(data["bundle_id"]),
            parent_or_target_id=str(data["parent_or_target_id"]) if data.get("parent_or_target_id") is not None else None,
            actor=str(data["actor"]),
            reason=str(data.get("reason", "")),
            metrics_snapshot=dict(data.get("metrics_snapshot") or {}),
            timestamp=int(data.get("timestamp", 0)),
            prev_entry_sha256=str(data["prev_entry_sha256"]) if data.get("prev_entry_sha256") is not None else None,
            entry_sha256=raw_sha.strip(),
        )
        expected_sha = sha256_canonical(entry._body_dict())
        if entry.entry_sha256 != expected_sha:
            raise BundleIntegrityError(
                f"RegistryAuditEntry {entry.entry_id!r} SHA-256 mismatch: "
                f"recorded {entry.entry_sha256}, expected {expected_sha}"
            )
        return entry


@dataclass(frozen=True)
class BundleIntegrityReport:
    """Tamper-evident integrity check result for a stored model bundle."""

    valid: bool
    bundle_id: str
    manifest_sha256_ok: bool
    mismatched_components: tuple[str, ...] = ()
    missing_components: tuple[str, ...] = ()
    extra_components: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()

    def __bool__(self) -> bool:
        return self.valid

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "bundle_id": self.bundle_id,
            "manifest_sha256_ok": self.manifest_sha256_ok,
            "mismatched_components": list(self.mismatched_components),
            "missing_components": list(self.missing_components),
            "extra_components": list(self.extra_components),
            "errors": list(self.errors),
        }


@dataclass(frozen=True)
class ModelBundle:
    """Immutable manifest paired with canonically copied component states."""

    manifest: ModelBundleManifest
    component_states: dict[str, Any]

    def get_states_copy(self) -> dict[str, Any]:
        return _deep_copy_canonical(self.component_states)


def compute_component_hashes(component_states: Mapping[str, Any]) -> dict[str, str]:
    """Compute canonical SHA-256 digest for each named component state."""
    return {
        str(name): sha256_canonical(component_states[name])
        for name in sorted(component_states)
    }


def _with_manifest_status(
    manifest: ModelBundleManifest,
    *,
    status: str,
    promoted_ts: int | None = None,
    rolled_back_ts: int | None = None,
) -> ModelBundleManifest:
    """Transition mutable lifecycle metadata while preserving immutable ``bundle_sha256``."""
    if status not in BUNDLE_STATUSES:
        raise ValueError(f"Invalid bundle status {status!r}")
    return ModelBundleManifest(
        bundle_id=manifest.bundle_id,
        version=manifest.version,
        parent_bundle_id=manifest.parent_bundle_id,
        status=status,
        training_cutoff_ts=manifest.training_cutoff_ts,
        adjudication_ids=manifest.adjudication_ids,
        component_hashes=dict(manifest.component_hashes),
        offline_eval_metrics=dict(manifest.offline_eval_metrics),
        created_ts=manifest.created_ts,
        promoted_ts=manifest.promoted_ts if promoted_ts is None else promoted_ts,
        rolled_back_ts=manifest.rolled_back_ts if rolled_back_ts is None else rolled_back_ts,
        bundle_sha256=manifest.bundle_sha256,
    )


class ModelRegistry:
    """Append-only versioned model bundle registry with promotion gate & rollback."""

    def __init__(
        self,
        *,
        storage_dir: str | Path | None = None,
        promotion_gate: OfflinePromotionGate | None = None,
        on_bundle_saved: Callable[[ModelBundleManifest, dict[str, Any]], None] | None = None,
        on_audit_entry: Callable[[RegistryAuditEntry], None] | None = None,
        on_active_changed: Callable[[str | None], None] | None = None,
    ) -> None:
        self._storage_dir = Path(storage_dir) if storage_dir is not None else None
        self.promotion_gate = promotion_gate if promotion_gate is not None else OfflinePromotionGate()
        self._on_bundle_saved = on_bundle_saved
        self._on_audit_entry = on_audit_entry
        self._on_active_changed = on_active_changed

        self._manifests: dict[str, ModelBundleManifest] = {}
        self._components: dict[str, dict[str, Any]] = {}
        self._active_bundle_id: str | None = None
        self._audit_log: list[RegistryAuditEntry] = []
        self._audit_seq: int = 0
        self._bundle_seq: int = 0

        if self._storage_dir is not None and self._storage_dir.exists():
            self._load_from_disk()

    @property
    def storage_dir(self) -> Path | None:
        return self._storage_dir

    @property
    def active_bundle_id(self) -> str | None:
        return self._active_bundle_id

    @property
    def active_manifest(self) -> ModelBundleManifest | None:
        if self._active_bundle_id is None:
            return None
        return self._manifests.get(self._active_bundle_id)

    @property
    def audit_log(self) -> tuple[RegistryAuditEntry, ...]:
        return tuple(self._audit_log)

    def _bundle_dir(self, bundle_id: str) -> Path:
        assert self._storage_dir is not None
        bid = _validate_bundle_id(bundle_id)
        base_dir = (self._storage_dir.resolve() / "bundles").resolve()
        candidate_dir = (base_dir / bid).resolve()
        if candidate_dir == base_dir or base_dir not in candidate_dir.parents:
            raise ValueError(f"Path traversal blocked for bundle_id {bundle_id!r}")
        return candidate_dir

    def _load_from_disk(self) -> None:
        assert self._storage_dir is not None
        bundles_root = self._storage_dir / "bundles"
        if bundles_root.exists():
            resolved_root = bundles_root.resolve()
            for bdir in sorted(bundles_root.iterdir()):
                mpath = bdir / "manifest.json"
                if not bdir.is_dir() or not mpath.exists():
                    continue
                if resolved_root not in bdir.resolve().parents:
                    raise BundleIntegrityError(f"Bundle directory escapes storage root: {bdir}")
                try:
                    mdata = json.loads(mpath.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError) as exc:
                    raise BundleIntegrityError(f"Corrupt manifest JSON at {mpath}: {exc}") from exc
                if not isinstance(mdata, Mapping):
                    raise BundleIntegrityError(f"Manifest JSON at {mpath} must be an object")
                raw_sha = mdata.get("bundle_sha256")
                if not isinstance(raw_sha, str) or not raw_sha.strip():
                    raise BundleIntegrityError(
                        f"Manifest at {mpath} missing required bundle_sha256"
                    )
                manifest = ModelBundleManifest.from_dict(mdata)
                try:
                    _validate_bundle_id(manifest.bundle_id)
                except ValueError as exc:
                    raise BundleIntegrityError(str(exc)) from exc
                if bdir.name != manifest.bundle_id:
                    raise BundleIntegrityError(
                        f"Manifest bundle_id {manifest.bundle_id!r} does not match directory {bdir.name!r}"
                    )
                expected_manifest_sha = sha256_canonical(manifest._body_dict())
                if manifest.bundle_sha256 != expected_manifest_sha:
                    raise BundleIntegrityError(
                        f"Manifest {manifest.bundle_id!r} SHA-256 mismatch on reload: "
                        f"recorded {manifest.bundle_sha256}, expected {expected_manifest_sha}"
                    )

                comp_dir = bdir / "components"
                comps: dict[str, Any] = {}
                if comp_dir.exists():
                    for cpath in sorted(comp_dir.glob("*.json")):
                        comps[cpath.stem] = json.loads(cpath.read_text(encoding="utf-8"))
                self._manifests[manifest.bundle_id] = manifest
                self._components[manifest.bundle_id] = comps
                self._bundle_seq += 1

        active_path = self._storage_dir / "active_bundle.json"
        if active_path.exists():
            adata = json.loads(active_path.read_text(encoding="utf-8"))
            raw_active = adata.get("active_bundle_id")
            if raw_active is not None:
                _validate_bundle_id(raw_active)
            self._active_bundle_id = raw_active

        audit_path = self._storage_dir / "audit_log.jsonl"
        if audit_path.exists():
            for line_no, line in enumerate(audit_path.read_text(encoding="utf-8").splitlines(), start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    adata = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise BundleIntegrityError(f"Corrupt audit_log.jsonl line {line_no}: {exc}") from exc
                if not isinstance(adata, Mapping):
                    raise BundleIntegrityError(f"audit_log.jsonl line {line_no} must be an object")
                entry = RegistryAuditEntry.from_dict(adata)
                self._audit_log.append(entry)
                self._audit_seq += 1

        if not self.verify_audit_chain():
            raise BundleIntegrityError("Persisted audit_log.jsonl hash chain verification failed")

        # Cross-check loaded manifest hashes & registered metrics against audit entries
        for entry in self._audit_log:
            manifest = self._manifests.get(entry.bundle_id)
            if manifest is None:
                continue
            snap = entry.metrics_snapshot or {}
            recorded_sha = snap.get("bundle_sha256")
            if isinstance(recorded_sha, str) and recorded_sha and recorded_sha != manifest.bundle_sha256:
                raise BundleIntegrityError(
                    f"Manifest {manifest.bundle_id!r} bundle_sha256 does not match audit entry {entry.entry_id!r}"
                )
            restored_sha = snap.get("restored_bundle_sha256")
            if isinstance(restored_sha, str) and restored_sha and restored_sha != manifest.bundle_sha256:
                raise BundleIntegrityError(
                    f"Manifest {manifest.bundle_id!r} bundle_sha256 does not match rollback audit entry {entry.entry_id!r}"
                )
            if entry.action == "register_candidate":
                audited_metrics = (
                    snap.get("offline_eval_metrics")
                    if "offline_eval_metrics" in snap
                    else snap
                )
                if (
                    isinstance(audited_metrics, Mapping)
                    and sha256_canonical(dict(audited_metrics)) != sha256_canonical(manifest.offline_eval_metrics)
                ):
                    raise BundleIntegrityError(
                        f"Manifest {manifest.bundle_id!r} offline_eval_metrics tampered relative to audit entry {entry.entry_id!r}"
                    )

    def _persist_bundle_full(self, manifest: ModelBundleManifest, states: Mapping[str, Any]) -> None:
        if self._storage_dir is None:
            return
        bdir = self._bundle_dir(manifest.bundle_id)
        comp_dir = bdir / "components"
        for cname in sorted(states):
            safe_cname = _validate_component_name(cname)
            _atomic_write_bytes(comp_dir / f"{safe_cname}.json", canonical_json(states[cname]))
        _atomic_write_bytes(bdir / "manifest.json", canonical_json(manifest.to_dict()))

    def _persist_manifest_only(self, manifest: ModelBundleManifest) -> None:
        if self._storage_dir is None:
            return
        bdir = self._bundle_dir(manifest.bundle_id)
        _atomic_write_bytes(bdir / "manifest.json", canonical_json(manifest.to_dict()))

    def _persist_active_pointer(self) -> None:
        if self._storage_dir is None:
            return
        payload = {"active_bundle_id": self._active_bundle_id}
        _atomic_write_bytes(self._storage_dir / "active_bundle.json", canonical_json(payload))

    def _append_audit(
        self,
        *,
        action: str,
        bundle_id: str,
        parent_or_target_id: str | None,
        actor: str,
        reason: str,
        metrics_snapshot: Mapping[str, Any] | None,
        timestamp: int,
    ) -> RegistryAuditEntry:
        self._audit_seq += 1
        prev_sha = self._audit_log[-1].entry_sha256 if self._audit_log else None
        entry = RegistryAuditEntry(
            entry_id=f"reg-audit-{self._audit_seq:06d}",
            action=action,
            bundle_id=bundle_id,
            parent_or_target_id=parent_or_target_id,
            actor=actor,
            reason=reason,
            metrics_snapshot=dict(metrics_snapshot or {}),
            timestamp=timestamp,
            prev_entry_sha256=prev_sha,
        )
        self._audit_log.append(entry)
        if self._storage_dir is not None:
            audit_path = self._storage_dir / "audit_log.jsonl"
            audit_path.parent.mkdir(parents=True, exist_ok=True)
            with audit_path.open("ab") as fh:
                fh.write(canonical_json(entry.to_dict()) + b"\n")
                fh.flush()
                os.fsync(fh.fileno())
        if self._on_audit_entry is not None:
            self._on_audit_entry(entry)
        return entry

    def verify_audit_chain(self) -> bool:
        """Verify SHA-256 hash chain integrity across the full audit log."""
        prev: str | None = None
        for entry in self._audit_log:
            if entry.prev_entry_sha256 != prev:
                return False
            if sha256_canonical(entry._body_dict()) != entry.entry_sha256:
                return False
            prev = entry.entry_sha256
        return True

    def register_candidate(
        self,
        parent_bundle_id: str | None,
        version: str,
        training_cutoff_ts: int,
        adjudication_ids: Sequence[str],
        component_states: Mapping[str, Any],
        offline_eval_metrics: Mapping[str, Any],
        created_ts: int,
        *,
        bundle_id: str | None = None,
        actor: str = "system",
    ) -> ModelBundleManifest:
        """Register an immutable candidate bundle with per-component SHA-256 digests."""
        if parent_bundle_id is not None and parent_bundle_id not in self._manifests:
            raise BundleNotFoundError(f"parent_bundle_id {parent_bundle_id!r} not found")
        if not isinstance(component_states, Mapping) or not component_states:
            raise ValueError("component_states must be a non-empty mapping")

        frozen_states = _deep_copy_canonical(dict(component_states))
        for cname in frozen_states:
            _validate_component_name(cname)
        comp_hashes = compute_component_hashes(frozen_states)
        frozen_metrics = _deep_copy_canonical(dict(offline_eval_metrics))
        adj_tuple = tuple(str(x).strip() for x in adjudication_ids if str(x).strip())

        self._bundle_seq += 1
        if bundle_id is not None:
            bid = _validate_bundle_id(bundle_id)
        else:
            digest_tag = sha256_canonical(
                {
                    "version": version,
                    "parent": parent_bundle_id,
                    "cutoff": training_cutoff_ts,
                    "components": comp_hashes,
                    "created_ts": created_ts,
                    "seq": self._bundle_seq,
                }
            )[:12]
            bid = f"bundle-{version}-{digest_tag}"
            bid = _validate_bundle_id(bid)

        if bid in self._manifests:
            raise BundleImmutableError(f"Bundle {bid!r} already exists and is immutable")

        manifest = ModelBundleManifest(
            bundle_id=bid,
            version=version,
            parent_bundle_id=parent_bundle_id,
            status="candidate",
            training_cutoff_ts=training_cutoff_ts,
            adjudication_ids=adj_tuple,
            component_hashes=comp_hashes,
            offline_eval_metrics=frozen_metrics,
            created_ts=created_ts,
        )

        self._manifests[bid] = manifest
        self._components[bid] = frozen_states
        self._persist_bundle_full(manifest, frozen_states)
        if self._on_bundle_saved is not None:
            self._on_bundle_saved(manifest, _deep_copy_canonical(frozen_states))

        self._append_audit(
            action="register_candidate",
            bundle_id=bid,
            parent_or_target_id=parent_bundle_id,
            actor=actor,
            reason=f"Registered candidate bundle version={version}",
            metrics_snapshot={
                "bundle_sha256": manifest.bundle_sha256,
                "offline_eval_metrics": frozen_metrics,
            },
            timestamp=created_ts,
        )
        return manifest

    def get_manifest(self, bundle_id: str) -> ModelBundleManifest:
        if bundle_id not in self._manifests:
            raise BundleNotFoundError(f"Bundle {bundle_id!r} not found")
        return self._manifests[bundle_id]

    def get_component_states(self, bundle_id: str) -> dict[str, Any]:
        if bundle_id not in self._components:
            raise BundleNotFoundError(f"Bundle {bundle_id!r} not found")
        return _deep_copy_canonical(self._components[bundle_id])

    def get_bundle(self, bundle_id: str) -> ModelBundle:
        return ModelBundle(
            manifest=self.get_manifest(bundle_id),
            component_states=self.get_component_states(bundle_id),
        )

    def list_manifests(self, *, status: str | None = None) -> list[ModelBundleManifest]:
        items = list(self._manifests.values())
        if status is not None:
            items = [m for m in items if m.status == status]
        items.sort(key=lambda m: (m.created_ts, m.bundle_id))
        return items

    def verify_bundle_integrity(self, bundle_id: str) -> BundleIntegrityReport:
        """Verify manifest SHA-256 and every component SHA-256 (memory + disk if present)."""
        if bundle_id not in self._manifests:
            raise BundleNotFoundError(f"Bundle {bundle_id!r} not found")

        manifest = self._manifests[bundle_id]
        errors: list[str] = []
        mismatched: list[str] = []
        missing: list[str] = []
        extra: list[str] = []

        # 1. Verify manifest canonical body SHA-256
        expected_manifest_sha = sha256_canonical(manifest._body_dict())
        manifest_ok = expected_manifest_sha == manifest.bundle_sha256
        if not manifest_ok:
            errors.append(
                f"Manifest SHA-256 mismatch: expected {expected_manifest_sha}, recorded {manifest.bundle_sha256}"
            )

        # 2. Verify in-memory components
        mem_states = self._components.get(bundle_id, {})
        expected_keys = set(manifest.component_hashes.keys())
        actual_keys = set(mem_states.keys())
        for k in sorted(expected_keys - actual_keys):
            missing.append(k)
            errors.append(f"Missing component in memory: {k}")
        for k in sorted(actual_keys - expected_keys):
            extra.append(k)
            errors.append(f"Unexpected extra component in memory: {k}")
        for k in sorted(expected_keys & actual_keys):
            actual_sha = sha256_canonical(mem_states[k])
            if actual_sha != manifest.component_hashes[k]:
                mismatched.append(k)
                errors.append(
                    f"Component {k!r} SHA-256 mismatch in memory: "
                    f"computed {actual_sha}, expected {manifest.component_hashes[k]}"
                )

        # 3. Verify persisted disk files when storage_dir is enabled
        if self._storage_dir is not None:
            bdir = self._bundle_dir(bundle_id)
            mpath = bdir / "manifest.json"
            if not mpath.exists():
                manifest_ok = False
                errors.append(f"Missing persisted manifest file: {mpath}")
            else:
                try:
                    raw_disk = json.loads(mpath.read_text(encoding="utf-8"))
                    if not isinstance(raw_disk, Mapping) or not isinstance(raw_disk.get("bundle_sha256"), str) or not raw_disk["bundle_sha256"].strip():
                        manifest_ok = False
                        errors.append("Persisted manifest missing required bundle_sha256")
                    else:
                        disk_m = ModelBundleManifest.from_dict(raw_disk)
                        if (
                            disk_m.bundle_sha256 != manifest.bundle_sha256
                            or sha256_canonical(disk_m._body_dict()) != disk_m.bundle_sha256
                        ):
                            manifest_ok = False
                            errors.append("Persisted manifest SHA-256 tampered on disk")
                except (ValueError, KeyError, json.JSONDecodeError) as exc:
                    manifest_ok = False
                    errors.append(f"Corrupt persisted manifest JSON: {exc}")

            comp_dir = bdir / "components"
            for k in sorted(expected_keys):
                cpath = comp_dir / f"{k}.json"
                if not cpath.exists():
                    if k not in missing:
                        missing.append(k)
                    errors.append(f"Missing persisted component file: {cpath}")
                else:
                    try:
                        disk_obj = json.loads(cpath.read_text(encoding="utf-8"))
                        disk_sha = sha256_canonical(disk_obj)
                        if disk_sha != manifest.component_hashes[k]:
                            if k not in mismatched:
                                mismatched.append(k)
                            errors.append(
                                f"Component {k!r} SHA-256 mismatch on disk: "
                                f"computed {disk_sha}, expected {manifest.component_hashes[k]}"
                            )
                    except (ValueError, json.JSONDecodeError) as exc:
                        if k not in mismatched:
                            mismatched.append(k)
                        errors.append(f"Corrupt persisted component JSON for {k!r}: {exc}")

            if comp_dir.exists():
                disk_keys = {p.stem for p in comp_dir.glob("*.json")}
                for k in sorted(disk_keys - expected_keys):
                    if k not in extra:
                        extra.append(k)
                    errors.append(f"Unexpected extra component file on disk: {k}")

        valid = manifest_ok and not mismatched and not missing and not extra and not errors
        return BundleIntegrityReport(
            valid=valid,
            bundle_id=bundle_id,
            manifest_sha256_ok=manifest_ok,
            mismatched_components=tuple(mismatched),
            missing_components=tuple(missing),
            extra_components=tuple(extra),
            errors=tuple(errors),
        )

    def quarantine_bundle(
        self,
        bundle_id: str,
        *,
        reason: str,
        actor: str = "system",
        timestamp: int = 0,
    ) -> ModelBundleManifest:
        manifest = self.get_manifest(bundle_id)
        quarantined = _with_manifest_status(manifest, status="quarantined")
        self._manifests[bundle_id] = quarantined
        self._persist_manifest_only(quarantined)
        if self._active_bundle_id == bundle_id:
            self._active_bundle_id = None
            self._persist_active_pointer()
            if self._on_active_changed is not None:
                self._on_active_changed(None)
        self._append_audit(
            action="quarantine",
            bundle_id=bundle_id,
            parent_or_target_id=manifest.parent_bundle_id,
            actor=actor,
            reason=reason,
            metrics_snapshot=manifest.offline_eval_metrics,
            timestamp=timestamp,
        )
        return quarantined

    def evaluate_and_promote(
        self,
        bundle_id: str,
        *,
        champion_bundle_id: str | None = None,
        gate: OfflinePromotionGate | None = None,
        allow_maintenance_update: bool | None = None,
        actor: str = "system",
        timestamp: int = 0,
        reason: str = "",
    ) -> tuple[ModelBundleManifest, PromotionGateResult]:
        """Verify integrity, run ``OfflinePromotionGate``, and promote or quarantine."""
        manifest = self.get_manifest(bundle_id)
        integrity = self.verify_bundle_integrity(bundle_id)
        if not integrity.valid:
            self._append_audit(
                action="integrity_failure",
                bundle_id=bundle_id,
                parent_or_target_id=manifest.parent_bundle_id,
                actor=actor,
                reason="; ".join(integrity.errors),
                metrics_snapshot=manifest.offline_eval_metrics,
                timestamp=timestamp,
            )
            quarantined = self.quarantine_bundle(
                bundle_id,
                reason=f"Integrity verification failed: {'; '.join(integrity.errors)}",
                actor=actor,
                timestamp=timestamp,
            )
            fail_result = PromotionGateResult(
                passed=False,
                failures=("bundle_integrity_failed",),
                reasons=integrity.errors,
                deltas={},
                invariant_violations=1,
            )
            return quarantined, fail_result

        champ_id = champion_bundle_id if champion_bundle_id is not None else self._active_bundle_id
        champion_manifest = self.get_manifest(champ_id) if champ_id is not None else None
        champion_metrics = champion_manifest.offline_eval_metrics if champion_manifest is not None else None

        active_gate = gate if gate is not None else self.promotion_gate
        gate_result = active_gate.evaluate(
            manifest.offline_eval_metrics,
            champion_metrics,
            allow_maintenance_update=allow_maintenance_update,
        )

        if not gate_result.passed:
            fail_reason = reason or f"Promotion gate failed: {', '.join(gate_result.failures)}"
            quarantined = self.quarantine_bundle(
                bundle_id,
                reason=fail_reason,
                actor=actor,
                timestamp=timestamp,
            )
            return quarantined, gate_result

        # Atomically archive prior active champion and promote candidate
        prev_active_id = self._active_bundle_id
        if prev_active_id is not None and prev_active_id != bundle_id:
            prev_manifest = self._manifests[prev_active_id]
            archived = _with_manifest_status(prev_manifest, status="archived")
            self._manifests[prev_active_id] = archived
            self._persist_manifest_only(archived)
            self._append_audit(
                action="archive",
                bundle_id=prev_active_id,
                parent_or_target_id=bundle_id,
                actor=actor,
                reason=f"Superseded by promoted bundle {bundle_id}",
                metrics_snapshot=prev_manifest.offline_eval_metrics,
                timestamp=timestamp,
            )

        promoted = _with_manifest_status(manifest, status="active", promoted_ts=timestamp)
        self._manifests[bundle_id] = promoted
        self._active_bundle_id = bundle_id
        self._persist_manifest_only(promoted)
        self._persist_active_pointer()
        if self._on_active_changed is not None:
            self._on_active_changed(bundle_id)

        self._append_audit(
            action="promote",
            bundle_id=bundle_id,
            parent_or_target_id=prev_active_id,
            actor=actor,
            reason=reason or "Promotion gate passed",
            metrics_snapshot={
                "bundle_sha256": promoted.bundle_sha256,
                "offline_eval_metrics": manifest.offline_eval_metrics,
                "gate_deltas": gate_result.deltas,
            },
            timestamp=timestamp,
        )
        return promoted, gate_result

    def promote_bundle(
        self,
        bundle_id: str,
        *,
        champion_bundle_id: str | None = None,
        gate: OfflinePromotionGate | None = None,
        allow_maintenance_update: bool | None = None,
        actor: str = "system",
        timestamp: int = 0,
        reason: str = "",
    ) -> tuple[ModelBundleManifest, PromotionGateResult]:
        """Alias for ``evaluate_and_promote``."""
        return self.evaluate_and_promote(
            bundle_id,
            champion_bundle_id=champion_bundle_id,
            gate=gate,
            allow_maintenance_update=allow_maintenance_update,
            actor=actor,
            timestamp=timestamp,
            reason=reason,
        )

    def rollback_to(
        self,
        target_bundle_id: str | None = None,
        *,
        reason: str,
        actor: str,
        timestamp: int,
        offending_status: str = "rolled_back",
    ) -> tuple[ModelBundleManifest, dict[str, Any]]:
        """Atomically roll back active pointer to parent (or explicit target) bundle."""
        if offending_status not in ("rolled_back", "quarantined"):
            raise ValueError(f"offending_status must be 'rolled_back' or 'quarantined', got {offending_status!r}")

        offending_id = self._active_bundle_id
        if target_bundle_id is None:
            if offending_id is None:
                raise ValueError("Cannot rollback: no active bundle and no target_bundle_id provided")
            offending_manifest = self._manifests[offending_id]
            if offending_manifest.parent_bundle_id is None:
                raise ValueError(f"Cannot rollback bundle {offending_id!r}: parent_bundle_id is None")
            resolved_target_id = offending_manifest.parent_bundle_id
        else:
            resolved_target_id = target_bundle_id

        target_manifest = self.get_manifest(resolved_target_id)
        if target_manifest.status == "quarantined":
            raise ValueError("cannot_rollback_to_quarantined_bundle")
        integrity = self.verify_bundle_integrity(resolved_target_id)
        if not integrity.valid:
            self._append_audit(
                action="integrity_failure",
                bundle_id=resolved_target_id,
                parent_or_target_id=offending_id,
                actor=actor,
                reason=f"Rollback target failed integrity check: {'; '.join(integrity.errors)}",
                metrics_snapshot=target_manifest.offline_eval_metrics,
                timestamp=timestamp,
            )
            raise BundleIntegrityError(
                f"Refusing to rollback to tampered bundle {resolved_target_id!r}: {'; '.join(integrity.errors)}"
            )

        # Transition offending bundle and restore target bundle atomically
        if offending_id is not None and offending_id != resolved_target_id:
            off_manifest = self._manifests[offending_id]
            marked_offending = _with_manifest_status(
                off_manifest,
                status=offending_status,
                rolled_back_ts=timestamp,
            )
            self._manifests[offending_id] = marked_offending
            self._persist_manifest_only(marked_offending)

        restored = _with_manifest_status(target_manifest, status="active")
        self._manifests[resolved_target_id] = restored
        self._active_bundle_id = resolved_target_id
        self._persist_manifest_only(restored)
        self._persist_active_pointer()
        if self._on_active_changed is not None:
            self._on_active_changed(resolved_target_id)

        self._append_audit(
            action="rollback",
            bundle_id=resolved_target_id,
            parent_or_target_id=offending_id,
            actor=actor,
            reason=reason,
            metrics_snapshot={
                "restored_bundle_sha256": restored.bundle_sha256,
                "offending_bundle_id": offending_id,
                "offending_status": offending_status,
            },
            timestamp=timestamp,
        )
        return restored, self.get_component_states(resolved_target_id)
