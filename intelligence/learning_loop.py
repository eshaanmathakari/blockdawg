"""Safe, anti-self-reinforcing continuous learning loop for BlockDawg v0.5.

Pure Python 3.12 standard library only (``python3 -B -S`` compatible).

Enforces the closed-loop workflow:
  ``observation + verdict``
    -> ``independent verification gate`` (unverified verdicts quarantined)
    -> ``prioritized human adjudication queue`` (ranked by disagreement + epistemic uncertainty)
    -> ``validated knowledge`` (approved positives + rejected false positives as negative controls)
    -> ``stratified replay buffer & anchored model update``
    -> ``offline evaluation gate & degradation detector``
    -> ``atomic promotion (or quarantine / rollback)``

Hard Anti-Self-Reinforcing Invariant:
  NO unverified or unadjudicated AI output may ever enter training batches,
  the stratified replay buffer, or validated memory. Direct injection attempts
  raise ``LearningGateViolationError``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Sequence

from intelligence.contracts import (
    ADJUDICATION_DECISIONS,
    AdjudicationRecord,
    DegradationReport,
    IntelligenceVerdict,
    LearningCandidate,
    ModelBundleManifest,
    SemanticMemoryEntry,
    SignalObservation,
    sha256_canonical,
)
from intelligence.model_registry import (
    DegradationDetector,
    ModelRegistry,
    OfflinePromotionGate,
    PromotionGateResult,
    ReplaySample,
    StratifiedReplayBuffer,
)

LEARNING_AUDIT_SCHEMA_VERSION = "learning-audit-entry/1"

LEARNING_AUDIT_ACTIONS: tuple[str, ...] = (
    "quarantine_unverified",
    "enqueue_for_adjudication",
    "reverify_resubmit",
    "adjudicate_approved",
    "adjudicate_rejected_negative_control",
    "adjudicate_deferred",
    "gate_violation_blocked",
    "admit_replay_sample",
    "cycle_promoted",
    "cycle_quarantined",
    "degradation_alert",
    "auto_rollback",
)


class LearningGateViolationError(RuntimeError):
    """Raised when unverified or unadjudicated outputs try to enter learning/memory."""


# ---------------------------------------------------------------------------
# Data records
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class TrainingSample:
    """Validated training exemplar produced strictly from verified + adjudicated records."""

    candidate_id: str
    observation: SignalObservation
    verdict_id: str
    adjudication_id: str
    effective_label: str
    is_negative_control: bool
    cohort_id: str
    chain_id: int
    priority_score: float
    adjudication_decision: str  # approved | rejected
    verified_evidence_refs: tuple[str, ...] = ()
    created_ts: int = 0

    def __post_init__(self) -> None:
        if not self.adjudication_id or not str(self.adjudication_id).strip():
            raise LearningGateViolationError(
                f"TrainingSample {self.candidate_id!r} requires a non-empty adjudication_id"
            )
        if self.adjudication_decision not in ("approved", "rejected"):
            raise LearningGateViolationError(
                f"TrainingSample requires adjudication_decision in ('approved', 'rejected'), "
                f"got {self.adjudication_decision!r}"
            )
        if self.adjudication_decision == "rejected" and not self.is_negative_control:
            raise LearningGateViolationError(
                "Rejected false positives must be explicitly flagged is_negative_control=True"
            )

    def to_replay_sample(self) -> ReplaySample:
        return ReplaySample(
            sample_id=f"learn:{self.candidate_id}:{self.adjudication_id}",
            observation=self.observation.to_dict(),
            cohort_id=self.cohort_id,
            label_bucket=self.effective_label,
            chain_id=self.chain_id,
            adjudication_id=self.adjudication_id,
            provenance="adjudicated_negative_control" if self.is_negative_control else "adjudicated_approved",
            is_negative_control=self.is_negative_control,
            edge_case_priority=self.priority_score,
            created_ts=self.created_ts,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "candidate_id": self.candidate_id,
            "observation": self.observation.to_dict(),
            "verdict_id": self.verdict_id,
            "adjudication_id": self.adjudication_id,
            "effective_label": self.effective_label,
            "is_negative_control": self.is_negative_control,
            "cohort_id": self.cohort_id,
            "chain_id": self.chain_id,
            "priority_score": self.priority_score,
            "adjudication_decision": self.adjudication_decision,
            "verified_evidence_refs": list(self.verified_evidence_refs),
            "created_ts": self.created_ts,
        }


@dataclass(frozen=True)
class QueueEntry:
    """Prioritized human adjudication queue entry."""

    candidate_id: str
    priority_score: float
    conflict_score: float
    epistemic_uncertainty: float
    has_hard_veto: bool
    observation_id: str
    verdict_id: str
    overall_label: str
    escalation_route: str
    created_ts: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "candidate_id": self.candidate_id,
            "priority_score": self.priority_score,
            "conflict_score": self.conflict_score,
            "epistemic_uncertainty": self.epistemic_uncertainty,
            "has_hard_veto": self.has_hard_veto,
            "observation_id": self.observation_id,
            "verdict_id": self.verdict_id,
            "overall_label": self.overall_label,
            "escalation_route": self.escalation_route,
            "created_ts": self.created_ts,
        }


@dataclass(frozen=True)
class LearningAuditEntry:
    """Hash-chained immutable audit entry for the continual learning loop."""

    entry_id: str
    action: str
    candidate_id: str | None
    actor: str
    reason: str
    details: dict[str, Any] = field(default_factory=dict)
    timestamp: int = 0
    prev_entry_sha256: str | None = None
    entry_sha256: str = ""

    def __post_init__(self) -> None:
        if self.action not in LEARNING_AUDIT_ACTIONS:
            raise ValueError(f"Invalid learning audit action {self.action!r}")
        if not self.entry_sha256:
            object.__setattr__(self, "entry_sha256", sha256_canonical(self._body_dict()))

    def _body_dict(self) -> dict[str, Any]:
        return {
            "schema_version": LEARNING_AUDIT_SCHEMA_VERSION,
            "entry_id": self.entry_id,
            "action": self.action,
            "candidate_id": self.candidate_id,
            "actor": self.actor,
            "reason": self.reason,
            "details": dict(self.details),
            "timestamp": self.timestamp,
            "prev_entry_sha256": self.prev_entry_sha256,
        }

    def to_dict(self) -> dict[str, Any]:
        body = self._body_dict()
        body["entry_sha256"] = self.entry_sha256
        return body


@dataclass(frozen=True)
class UpdateCycleResult:
    """Summary returned by ``ContinuousLearningLoop.run_update_cycle``."""

    bundle_manifest: ModelBundleManifest
    gate_result: PromotionGateResult
    degradation_report: DegradationReport
    promoted: bool
    approved_sample_count: int
    negative_control_count: int
    replay_sample_count: int
    adjudication_ids: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "bundle_manifest": self.bundle_manifest.to_dict(),
            "gate_result": self.gate_result.to_dict(),
            "degradation_report": self.degradation_report.to_dict(),
            "promoted": self.promoted,
            "approved_sample_count": self.approved_sample_count,
            "negative_control_count": self.negative_control_count,
            "replay_sample_count": self.replay_sample_count,
            "adjudication_ids": list(self.adjudication_ids),
        }


def compute_adjudication_priority(verdict: IntelligenceVerdict) -> float:
    """Rank contested and high-uncertainty verdicts first for human review."""
    conflict = float(verdict.disagreement.conflict_score)
    epistemic = float(verdict.overall_epistemic_uncertainty)
    hard_veto_bonus = 0.25 if verdict.disagreement.hard_veto_conflicts else 0.0
    return round(conflict + epistemic + hard_veto_bonus, 6)


# ---------------------------------------------------------------------------
# Continuous Learning Loop
# ---------------------------------------------------------------------------

ModelUpdaterFn = Callable[
    [dict[str, Any] | None, list[TrainingSample], list[ReplaySample]],
    dict[str, Any],
]
OfflineEvalFn = Callable[[dict[str, Any]], Mapping[str, Any]]


class ContinuousLearningLoop:
    """Anti-self-reinforcing continual learning orchestrator for BlockDawg v0.5."""

    def __init__(
        self,
        registry: ModelRegistry | None = None,
        *,
        replay_buffer: StratifiedReplayBuffer | None = None,
        promotion_gate: OfflinePromotionGate | None = None,
        degradation_detector: DegradationDetector | None = None,
        hard_veto_priority_bonus: float = 0.25,
    ) -> None:
        self.promotion_gate = promotion_gate if promotion_gate is not None else OfflinePromotionGate()
        self.registry = registry if registry is not None else ModelRegistry(promotion_gate=self.promotion_gate)
        self.replay_buffer = replay_buffer if replay_buffer is not None else StratifiedReplayBuffer()
        self.degradation_detector = (
            degradation_detector
            if degradation_detector is not None
            else DegradationDetector(gate_config=self.promotion_gate.config)
        )
        self._hard_veto_priority_bonus = float(hard_veto_priority_bonus)

        self._candidates: dict[str, LearningCandidate] = {}
        self._candidate_created_ts: dict[str, int] = {}
        self._negative_controls: dict[str, TrainingSample] = {}
        self._consumed_candidate_ids: set[str] = set()
        self._consumed_negative_ids: set[str] = set()
        self._audit_log: list[LearningAuditEntry] = []
        self._audit_seq: int = 0
        self._candidate_seq: int = 0
        self._adjudication_seq: int = 0

    @property
    def audit_log(self) -> tuple[LearningAuditEntry, ...]:
        return tuple(self._audit_log)

    def _append_audit(
        self,
        *,
        action: str,
        candidate_id: str | None,
        actor: str,
        reason: str,
        details: Mapping[str, Any] | None = None,
        timestamp: int = 0,
    ) -> LearningAuditEntry:
        self._audit_seq += 1
        prev_sha = self._audit_log[-1].entry_sha256 if self._audit_log else None
        entry = LearningAuditEntry(
            entry_id=f"learn-audit-{self._audit_seq:06d}",
            action=action,
            candidate_id=candidate_id,
            actor=actor,
            reason=reason,
            details=dict(details or {}),
            timestamp=timestamp,
            prev_entry_sha256=prev_sha,
        )
        self._audit_log.append(entry)
        return entry

    def verify_audit_chain(self) -> bool:
        """Verify SHA-256 hash chain integrity across the learning audit log."""
        prev: str | None = None
        for entry in self._audit_log:
            if entry.prev_entry_sha256 != prev:
                return False
            if sha256_canonical(entry._body_dict()) != entry.entry_sha256:
                return False
            prev = entry.entry_sha256
        return True

    def _priority_for_verdict(self, verdict: IntelligenceVerdict) -> float:
        conflict = float(verdict.disagreement.conflict_score)
        epistemic = float(verdict.overall_epistemic_uncertainty)
        bonus = self._hard_veto_priority_bonus if verdict.disagreement.hard_veto_conflicts else 0.0
        return round(conflict + epistemic + bonus, 6)

    def get_candidate(self, candidate_id: str) -> LearningCandidate:
        if candidate_id not in self._candidates:
            raise KeyError(f"LearningCandidate {candidate_id!r} not found")
        return self._candidates[candidate_id]

    def list_candidates(self, *, status: str | None = None) -> list[LearningCandidate]:
        items = list(self._candidates.values())
        if status is not None:
            items = [c for c in items if c.status == status]
        items.sort(key=lambda c: (self._candidate_created_ts.get(c.candidate_id, 0), c.candidate_id))
        return items

    def list_negative_controls(self) -> list[TrainingSample]:
        return [self._negative_controls[k] for k in sorted(self._negative_controls)]

    def submit_verdict(
        self,
        observation: SignalObservation,
        verdict: IntelligenceVerdict,
        *,
        candidate_id: str | None = None,
        timestamp: int | None = None,
    ) -> LearningCandidate:
        """Gate an observation + verdict through independent verification.

        - ``verdict.verification.passed == False`` -> quarantined immediately;
          NEVER enters the human adjudication queue as validated material.
        - ``verdict.verification.passed == True`` -> enters prioritized
          ``adjudication_queue`` with status ``"verified_pending_adjudication"``.
        """
        if observation.observation_id != verdict.observation_id:
            raise ValueError(
                f"Observation ID mismatch: observation={observation.observation_id!r}, "
                f"verdict={verdict.observation_id!r}"
            )
        self._candidate_seq += 1
        cid = candidate_id or f"cand-{verdict.verdict_id}-{self._candidate_seq:04d}"
        if cid in self._candidates:
            raise ValueError(f"LearningCandidate {cid!r} already exists")

        ts = verdict.as_of_ts if timestamp is None else int(timestamp)
        verified = bool(verdict.verification.passed)
        if not verified:
            cand = LearningCandidate(
                candidate_id=cid,
                observation=observation,
                verdict=verdict,
                verification_passed=False,
                adjudication=None,
                status="quarantined",
            )
            self._candidates[cid] = cand
            self._candidate_created_ts[cid] = ts
            self._append_audit(
                action="quarantine_unverified",
                candidate_id=cid,
                actor="independent_verifier",
                reason="Verdict failed independent verification and is quarantined from learning",
                details={
                    "verdict_id": verdict.verdict_id,
                    "observation_id": observation.observation_id,
                    "rejected_claim_count": len(verdict.verification.rejected_claims),
                    "contradiction_count": len(verdict.verification.contradictions),
                },
                timestamp=ts,
            )
            return cand

        cand = LearningCandidate(
            candidate_id=cid,
            observation=observation,
            verdict=verdict,
            verification_passed=True,
            adjudication=None,
            status="verified_pending_adjudication",
        )
        self._candidates[cid] = cand
        self._candidate_created_ts[cid] = ts
        self._append_audit(
            action="enqueue_for_adjudication",
            candidate_id=cid,
            actor="independent_verifier",
            reason="Verdict passed independent verification; queued for human adjudication",
            details={
                "verdict_id": verdict.verdict_id,
                "observation_id": observation.observation_id,
                "priority_score": self._priority_for_verdict(verdict),
                "conflict_score": verdict.disagreement.conflict_score,
                "epistemic_uncertainty": verdict.overall_epistemic_uncertainty,
            },
            timestamp=ts,
        )
        return cand

    def reverify_and_resubmit(
        self,
        candidate_id: str,
        *,
        new_verdict: IntelligenceVerdict,
        timestamp: int | None = None,
    ) -> LearningCandidate:
        """Re-submit a quarantined candidate after independent re-verification."""
        existing = self.get_candidate(candidate_id)
        if existing.observation.observation_id != new_verdict.observation_id:
            raise LearningGateViolationError(
                f"Re-verified verdict observation_id {new_verdict.observation_id!r} "
                f"does not match candidate observation_id {existing.observation.observation_id!r}"
            )
        ts = new_verdict.as_of_ts if timestamp is None else int(timestamp)
        if not new_verdict.verification.passed:
            self._append_audit(
                action="quarantine_unverified",
                candidate_id=candidate_id,
                actor="independent_verifier",
                reason="Re-verification still failed; candidate remains quarantined",
                details={"verdict_id": new_verdict.verdict_id},
                timestamp=ts,
            )
            raise LearningGateViolationError(
                f"Candidate {candidate_id!r} failed re-verification and remains quarantined"
            )
        updated = LearningCandidate(
            candidate_id=candidate_id,
            observation=existing.observation,
            verdict=new_verdict,
            verification_passed=True,
            adjudication=None,
            status="verified_pending_adjudication",
        )
        self._candidates[candidate_id] = updated
        self._candidate_created_ts[candidate_id] = ts
        self._negative_controls.pop(candidate_id, None)
        self._consumed_negative_ids.discard(candidate_id)
        self._consumed_candidate_ids.discard(candidate_id)
        self._append_audit(
            action="reverify_resubmit",
            candidate_id=candidate_id,
            actor="independent_verifier",
            reason="Candidate passed re-verification and entered adjudication queue",
            details={"verdict_id": new_verdict.verdict_id},
            timestamp=ts,
        )
        return updated

    def adjudication_queue(self, *, limit: int | None = None) -> list[QueueEntry]:
        """Return verified pending candidates ranked by disagreement + epistemic uncertainty."""
        entries: list[QueueEntry] = []
        for cid, cand in self._candidates.items():
            if cand.status != "verified_pending_adjudication" or not cand.verification_passed:
                continue
            v = cand.verdict
            entries.append(
                QueueEntry(
                    candidate_id=cid,
                    priority_score=self._priority_for_verdict(v),
                    conflict_score=v.disagreement.conflict_score,
                    epistemic_uncertainty=v.overall_epistemic_uncertainty,
                    has_hard_veto=bool(v.disagreement.hard_veto_conflicts),
                    observation_id=cand.observation.observation_id,
                    verdict_id=v.verdict_id,
                    overall_label=v.overall_label,
                    escalation_route=v.disagreement.escalation_route,
                    created_ts=self._candidate_created_ts.get(cid, v.as_of_ts),
                )
            )
        entries.sort(key=lambda e: (-e.priority_score, e.created_ts, e.candidate_id))
        if limit is not None:
            return entries[: max(0, int(limit))]
        return entries

    def adjudicate(
        self,
        candidate_id: str,
        *,
        decision: str,
        reviewer_id: str,
        rationale: str,
        label_override: str | None = None,
        verified_evidence_refs: Sequence[str] = (),
        created_ts: int,
        adjudication_id: str | None = None,
    ) -> LearningCandidate:
        """Record a SHA-256 pinned human adjudication decision for a candidate.

        - Unverified candidates (``verification_passed == False``) CANNOT be approved.
        - Rejected false positives (``decision == "rejected"``) are explicitly
          converted into validated negative controls (``is_negative_control=True``)
          so the system learns from mistakes instead of self-reinforcing them.
        """
        cand = self.get_candidate(candidate_id)
        if decision not in ADJUDICATION_DECISIONS:
            raise ValueError(f"Invalid decision {decision!r}; expected one of {ADJUDICATION_DECISIONS}")

        if decision == "approved" and (not cand.verification_passed or not cand.verdict.verification.passed):
            self._append_audit(
                action="gate_violation_blocked",
                candidate_id=candidate_id,
                actor=reviewer_id,
                reason="Blocked attempt to approve unverified candidate without re-verification",
                details={"verdict_id": cand.verdict.verdict_id},
                timestamp=created_ts,
            )
            raise LearningGateViolationError(
                f"Anti-self-reinforcing gate: unverified candidate {candidate_id!r} cannot be approved "
                "for learning without passing independent verification"
            )

        self._adjudication_seq += 1
        adj_id = adjudication_id or f"adj-{candidate_id}-{self._adjudication_seq:04d}"
        record = AdjudicationRecord(
            adjudication_id=adj_id,
            verdict_id=cand.verdict.verdict_id,
            observation_id=cand.observation.observation_id,
            decision=decision,
            reviewer_id=reviewer_id,
            rationale=rationale,
            label_override=label_override,
            verified_evidence_refs=tuple(verified_evidence_refs),
            created_ts=created_ts,
        )

        if decision == "approved":
            new_status = "approved_for_learning"
            audit_action = "adjudicate_approved"
        elif decision == "rejected":
            new_status = "rejected"
            audit_action = "adjudicate_rejected_negative_control"
        else:
            new_status = "deferred"
            audit_action = "adjudicate_deferred"

        updated = LearningCandidate(
            candidate_id=cand.candidate_id,
            observation=cand.observation,
            verdict=cand.verdict,
            verification_passed=cand.verification_passed,
            adjudication=record,
            status=new_status,
        )
        self._candidates[candidate_id] = updated

        details: dict[str, Any] = {
            "adjudication_id": record.adjudication_id,
            "adjudication_sha256": record.adjudication_sha256,
            "decision": decision,
            "label_override": label_override,
            "original_label": cand.verdict.overall_label,
        }

        if decision == "rejected":
            self._consumed_candidate_ids.discard(candidate_id)
            neg_label = label_override if label_override is not None else "normal"
            neg_sample = TrainingSample(
                candidate_id=cand.candidate_id,
                observation=cand.observation,
                verdict_id=cand.verdict.verdict_id,
                adjudication_id=record.adjudication_id,
                effective_label=neg_label,
                is_negative_control=True,
                cohort_id=cand.observation.cohort_id,
                chain_id=cand.observation.chain_id,
                priority_score=round(self._priority_for_verdict(cand.verdict) + 0.5, 6),
                adjudication_decision="rejected",
                verified_evidence_refs=record.verified_evidence_refs,
                created_ts=created_ts,
            )
            self._negative_controls[candidate_id] = neg_sample
            details["negative_control_label"] = neg_label
        else:
            self._negative_controls.pop(candidate_id, None)
            self._consumed_negative_ids.discard(candidate_id)

        self._append_audit(
            action=audit_action,
            candidate_id=candidate_id,
            actor=reviewer_id,
            reason=rationale,
            details=details,
            timestamp=created_ts,
        )
        return updated

    # ------------------------------------------------------------------
    # Hard Anti-Self-Reinforcing Guards & Direct Injection Protection
    # ------------------------------------------------------------------

    def assert_eligible_for_learning(self, candidate: LearningCandidate) -> None:
        """Fail closed unless *candidate* passed BOTH verification and human approval."""
        if not isinstance(candidate, LearningCandidate):
            self._append_audit(
                action="gate_violation_blocked",
                candidate_id=None,
                actor="anti_self_reinforcement_guard",
                reason=f"Rejected direct injection of non-LearningCandidate ({type(candidate).__name__})",
            )
            raise LearningGateViolationError(
                f"Expected LearningCandidate, got {type(candidate).__name__}"
            )
        if not candidate.verification_passed or not candidate.verdict.verification.passed:
            self._append_audit(
                action="gate_violation_blocked",
                candidate_id=candidate.candidate_id,
                actor="anti_self_reinforcement_guard",
                reason="Blocked unverified candidate from entering learning/memory",
            )
            raise LearningGateViolationError(
                f"Candidate {candidate.candidate_id!r} failed or bypassed independent verification"
            )
        if candidate.adjudication is None or candidate.adjudication.decision != "approved":
            self._append_audit(
                action="gate_violation_blocked",
                candidate_id=candidate.candidate_id,
                actor="anti_self_reinforcement_guard",
                reason="Blocked unadjudicated or non-approved candidate from entering learning/memory",
            )
            raise LearningGateViolationError(
                f"Candidate {candidate.candidate_id!r} lacks AdjudicationRecord(decision='approved')"
            )
        if candidate.status != "approved_for_learning":
            self._append_audit(
                action="gate_violation_blocked",
                candidate_id=candidate.candidate_id,
                actor="anti_self_reinforcement_guard",
                reason=f"Blocked candidate with status={candidate.status!r}",
            )
            raise LearningGateViolationError(
                f"Candidate {candidate.candidate_id!r} status is {candidate.status!r}, expected 'approved_for_learning'"
            )

    def admit_to_replay_buffer(self, candidate_or_hypothesis: Any) -> ReplaySample:
        """Admit a candidate into the stratified replay buffer ONLY if fully gated.

        Direct injection of raw verdicts, observations, unverified candidates,
        or unadjudicated hypotheses raises ``LearningGateViolationError``.
        """
        if isinstance(candidate_or_hypothesis, SemanticMemoryEntry):
            if candidate_or_hypothesis.adjudication_status != "validated" or not candidate_or_hypothesis.adjudication_id:
                self._append_audit(
                    action="gate_violation_blocked",
                    candidate_id=candidate_or_hypothesis.memory_id,
                    actor="anti_self_reinforcement_guard",
                    reason="Blocked unvalidated SemanticMemoryEntry from replay buffer",
                )
                raise LearningGateViolationError(
                    f"SemanticMemoryEntry {candidate_or_hypothesis.memory_id!r} is not validated with adjudication_id"
                )
        if not isinstance(candidate_or_hypothesis, LearningCandidate):
            self._append_audit(
                action="gate_violation_blocked",
                candidate_id=None,
                actor="anti_self_reinforcement_guard",
                reason=f"Blocked direct injection of {type(candidate_or_hypothesis).__name__} into replay buffer",
            )
            raise LearningGateViolationError(
                f"Direct injection rejected: {type(candidate_or_hypothesis).__name__} cannot enter replay buffer "
                "without independent verification and human adjudication"
            )

        self.assert_eligible_for_learning(candidate_or_hypothesis)
        assert candidate_or_hypothesis.adjudication is not None
        sample = TrainingSample(
            candidate_id=candidate_or_hypothesis.candidate_id,
            observation=candidate_or_hypothesis.observation,
            verdict_id=candidate_or_hypothesis.verdict.verdict_id,
            adjudication_id=candidate_or_hypothesis.adjudication.adjudication_id,
            effective_label=(
                candidate_or_hypothesis.adjudication.label_override
                or candidate_or_hypothesis.verdict.overall_label
            ),
            is_negative_control=False,
            cohort_id=candidate_or_hypothesis.observation.cohort_id,
            chain_id=candidate_or_hypothesis.observation.chain_id,
            priority_score=self._priority_for_verdict(candidate_or_hypothesis.verdict),
            adjudication_decision="approved",
            verified_evidence_refs=candidate_or_hypothesis.adjudication.verified_evidence_refs,
            created_ts=candidate_or_hypothesis.adjudication.created_ts,
        ).to_replay_sample()
        self.replay_buffer.add(sample)
        self._append_audit(
            action="admit_replay_sample",
            candidate_id=candidate_or_hypothesis.candidate_id,
            actor="learning_loop",
            reason="Admitted verified and adjudicated sample to stratified replay buffer",
            details={
                "sample_id": sample.sample_id,
                "adjudication_id": sample.adjudication_id,
                "stratum": sample.stratum_key,
            },
            timestamp=sample.created_ts,
        )
        return sample

    def promote_to_memory_entry(
        self,
        candidate_or_hypothesis: Any,
        *,
        memory_id: str,
        memory_kind: str = "conceptual",
        text: str,
        keywords: Sequence[str] = (),
        created_ts: int,
    ) -> SemanticMemoryEntry:
        """Promote a candidate to validated ``SemanticMemoryEntry`` ONLY if fully gated."""
        self.assert_eligible_for_learning(candidate_or_hypothesis)
        assert candidate_or_hypothesis.adjudication is not None
        return SemanticMemoryEntry(
            memory_id=memory_id,
            memory_kind=memory_kind,
            text=text,
            keywords=tuple(keywords),
            source_envelope_ids=candidate_or_hypothesis.observation.envelope_ids,
            publication_time=candidate_or_hypothesis.observation.publication_time,
            observation_time=candidate_or_hypothesis.observation.observation_time,
            adjudication_id=candidate_or_hypothesis.adjudication.adjudication_id,
            provenance="adjudicated_hypothesis",
            created_ts=created_ts,
            adjudication_status="validated",
        )

    def extract_negative_controls(
        self,
        *,
        only_unconsumed: bool = False,
        as_of_ts: int | None = None,
    ) -> list[TrainingSample]:
        """Return validated negative controls created from rejected false positives."""
        out: list[TrainingSample] = []
        for cid in sorted(self._negative_controls):
            if only_unconsumed and cid in self._consumed_negative_ids:
                continue
            sample = self._negative_controls[cid]
            if as_of_ts is not None and (
                not sample.observation.is_visible_at(as_of_ts) or sample.created_ts > as_of_ts
            ):
                continue
            out.append(sample)
        return out

    def extract_approved_training_batch(
        self,
        *,
        only_unconsumed: bool = False,
        include_negative_controls: bool = False,
        as_of_ts: int | None = None,
    ) -> list[TrainingSample]:
        """Extract ONLY items with ``verification_passed == True`` AND ``adjudication.decision == 'approved'``.

        When ``include_negative_controls=True``, also appends validated negative
        controls derived from human-rejected false positives (``is_negative_control=True``).
        """
        batch: list[TrainingSample] = []
        for cid in sorted(self._candidates):
            if only_unconsumed and cid in self._consumed_candidate_ids:
                continue
            cand = self._candidates[cid]
            if (
                cand.verification_passed is not True
                or cand.verdict.verification.passed is not True
                or cand.adjudication is None
                or cand.adjudication.decision != "approved"
                or cand.status != "approved_for_learning"
            ):
                continue
            if as_of_ts is not None and (
                not cand.observation.is_visible_at(as_of_ts) or cand.adjudication.created_ts > as_of_ts
            ):
                continue
            effective_label = cand.adjudication.label_override or cand.verdict.overall_label
            batch.append(
                TrainingSample(
                    candidate_id=cand.candidate_id,
                    observation=cand.observation,
                    verdict_id=cand.verdict.verdict_id,
                    adjudication_id=cand.adjudication.adjudication_id,
                    effective_label=effective_label,
                    is_negative_control=False,
                    cohort_id=cand.observation.cohort_id,
                    chain_id=cand.observation.chain_id,
                    priority_score=self._priority_for_verdict(cand.verdict),
                    adjudication_decision="approved",
                    verified_evidence_refs=cand.adjudication.verified_evidence_refs,
                    created_ts=cand.adjudication.created_ts,
                )
            )
        if include_negative_controls:
            batch.extend(
                self.extract_negative_controls(
                    only_unconsumed=only_unconsumed,
                    as_of_ts=as_of_ts,
                )
            )
        return batch

    # ------------------------------------------------------------------
    # Update Cycle & Streaming Auto-Rollback
    # ------------------------------------------------------------------

    def run_update_cycle(
        self,
        *,
        model_updater_fn: ModelUpdaterFn,
        offline_eval_fn: OfflineEvalFn,
        version: str,
        training_cutoff_ts: int,
        created_ts: int,
        actor: str = "system",
        allow_maintenance_update: bool | None = None,
        include_negative_controls: bool = True,
        replay_limit: int | None = None,
        bundle_id: str | None = None,
    ) -> UpdateCycleResult:
        """Execute a gated continual learning cycle with replay & rollback safety.

        If the offline promotion gate fails, the candidate bundle is quarantined
        and BOTH the active champion AND the live stratified replay buffer remain
        completely untouched.
        """
        approved_batch = self.extract_approved_training_batch(
            only_unconsumed=True,
            include_negative_controls=include_negative_controls,
            as_of_ts=training_cutoff_ts,
        )
        # Defense-in-depth invariant check on every extracted sample
        approved_pos_count = 0
        neg_ctrl_count = 0
        adjudication_ids: list[str] = []
        for sample in approved_batch:
            if not sample.adjudication_id:
                raise LearningGateViolationError(
                    f"Training batch item {sample.candidate_id!r} missing adjudication_id"
                )
            if sample.is_negative_control:
                neg_ctrl_count += 1
            else:
                self.assert_eligible_for_learning(self._candidates[sample.candidate_id])
                approved_pos_count += 1
            if sample.adjudication_id not in adjudication_ids:
                adjudication_ids.append(sample.adjudication_id)

        replay_batch = self.replay_buffer.sample(limit=replay_limit)
        parent_manifest = self.registry.active_manifest
        parent_bundle_id = parent_manifest.bundle_id if parent_manifest is not None else None
        parent_states = (
            self.registry.get_component_states(parent_bundle_id)
            if parent_bundle_id is not None
            else None
        )

        # Stage replay buffer updates so a quarantined update NEVER pollutes live replay
        staged_replay = self.replay_buffer.clone()
        for sample in approved_batch:
            staged_replay.add(sample.to_replay_sample())

        raw_new_states = model_updater_fn(parent_states, list(approved_batch), list(replay_batch))
        if not isinstance(raw_new_states, Mapping):
            raise ValueError("model_updater_fn must return a mapping of component states")
        new_states = dict(raw_new_states)
        new_states["replay_buffer"] = staged_replay.to_state_dict()

        candidate_metrics = dict(offline_eval_fn(new_states))
        champion_metrics = parent_manifest.offline_eval_metrics if parent_manifest is not None else None

        manifest = self.registry.register_candidate(
            parent_bundle_id=parent_bundle_id,
            version=version,
            training_cutoff_ts=training_cutoff_ts,
            adjudication_ids=adjudication_ids,
            component_states=new_states,
            offline_eval_metrics=candidate_metrics,
            created_ts=created_ts,
            bundle_id=bundle_id,
            actor=actor,
        )

        degradation_report = self.degradation_detector.evaluate_candidate_vs_champion(
            candidate_metrics,
            champion_metrics,
            bundle_id=manifest.bundle_id,
            detected_ts=created_ts,
        )

        if degradation_report.recommended_action == "rollback" or degradation_report.severity == "critical":
            reason = (
                f"Degradation detector blocked promotion "
                f"(severity={degradation_report.severity}, "
                f"metrics={', '.join(degradation_report.breached_metrics) or 'unspecified'})"
            )
            gate_preview = self.promotion_gate.evaluate(
                candidate_metrics,
                champion_metrics,
                allow_maintenance_update=allow_maintenance_update,
            )
            updated_manifest = self.registry.quarantine_bundle(
                manifest.bundle_id,
                reason=reason,
                actor=actor,
                timestamp=created_ts,
            )
            combined_failures = tuple(
                dict.fromkeys(("degradation_detector_blocked", *gate_preview.failures))
            )
            combined_reasons = (reason, *gate_preview.reasons)
            gate_result = PromotionGateResult(
                passed=False,
                failures=combined_failures,
                reasons=combined_reasons,
                deltas=gate_preview.deltas,
                invariant_violations=gate_preview.invariant_violations,
                thresholds=gate_preview.thresholds,
            )
        else:
            updated_manifest, gate_result = self.registry.evaluate_and_promote(
                manifest.bundle_id,
                gate=self.promotion_gate,
                allow_maintenance_update=allow_maintenance_update,
                actor=actor,
                timestamp=created_ts,
                reason="Continual learning update passed offline evaluation gate",
            )

        promoted = gate_result.passed and updated_manifest.status == "active"
        if promoted:
            self.replay_buffer = staged_replay
            for sample in approved_batch:
                if sample.is_negative_control:
                    self._consumed_negative_ids.add(sample.candidate_id)
                else:
                    self._consumed_candidate_ids.add(sample.candidate_id)
            self._append_audit(
                action="cycle_promoted",
                candidate_id=None,
                actor=actor,
                reason=f"Promoted bundle {updated_manifest.bundle_id} (version={version})",
                details={
                    "bundle_id": updated_manifest.bundle_id,
                    "bundle_sha256": updated_manifest.bundle_sha256,
                    "approved_sample_count": approved_pos_count,
                    "negative_control_count": neg_ctrl_count,
                    "replay_sample_count": len(replay_batch),
                    "adjudication_ids": adjudication_ids,
                },
                timestamp=created_ts,
            )
        else:
            self._append_audit(
                action="cycle_quarantined",
                candidate_id=None,
                actor=actor,
                reason=f"Quarantined bundle {updated_manifest.bundle_id}: {', '.join(gate_result.failures)}",
                details={
                    "bundle_id": updated_manifest.bundle_id,
                    "failures": list(gate_result.failures),
                    "degradation_severity": degradation_report.severity,
                    "active_bundle_preserved": self.registry.active_bundle_id,
                },
                timestamp=created_ts,
            )

        return UpdateCycleResult(
            bundle_manifest=updated_manifest,
            gate_result=gate_result,
            degradation_report=degradation_report,
            promoted=promoted,
            approved_sample_count=approved_pos_count,
            negative_control_count=neg_ctrl_count,
            replay_sample_count=len(replay_batch),
            adjudication_ids=tuple(adjudication_ids),
        )

    def monitor_and_auto_rollback(
        self,
        telemetry_window: Mapping[str, Any] | Sequence[Mapping[str, Any]],
        *,
        actor: str = "degradation_monitor",
        timestamp: int,
    ) -> tuple[DegradationReport, ModelBundleManifest | None]:
        """Run streaming ``DegradationDetector``; atomically roll back on critical drift."""
        active_manifest = self.registry.active_manifest
        active_id = active_manifest.bundle_id if active_manifest is not None else "active"
        report = self.degradation_detector.evaluate_telemetry_window(
            telemetry_window,
            bundle_id=active_id,
            detected_ts=timestamp,
        )

        if report.recommended_action == "rollback":
            if active_manifest is None or active_manifest.parent_bundle_id is None:
                self._append_audit(
                    action="degradation_alert",
                    candidate_id=None,
                    actor=actor,
                    reason="Critical degradation detected but no parent bundle available for rollback",
                    details={
                        "active_bundle_id": active_id,
                        "breached_metrics": list(report.breached_metrics),
                        "report_sha256": report.report_sha256,
                    },
                    timestamp=timestamp,
                )
                return report, None

            restored_manifest, restored_states = self.registry.rollback_to(
                target_bundle_id=None,
                reason=(
                    f"Auto-rollback triggered by degradation detector "
                    f"(metrics={', '.join(report.breached_metrics)}, report={report.report_sha256[:12]})"
                ),
                actor=actor,
                timestamp=timestamp,
                offending_status="rolled_back",
            )
            # Restore replay buffer snapshot from parent bundle if present
            if isinstance(restored_states.get("replay_buffer"), Mapping):
                self.replay_buffer = StratifiedReplayBuffer.from_state_dict(restored_states["replay_buffer"])
            # Reset streaming accumulators so old bundle drift does not re-trigger on healthy champion
            self.degradation_detector.reset_streaming_state()

            self._append_audit(
                action="auto_rollback",
                candidate_id=None,
                actor=actor,
                reason=f"Automatically rolled back from {active_id} to {restored_manifest.bundle_id}",
                details={
                    "offending_bundle_id": active_id,
                    "restored_bundle_id": restored_manifest.bundle_id,
                    "restored_bundle_sha256": restored_manifest.bundle_sha256,
                    "breached_metrics": list(report.breached_metrics),
                    "report_sha256": report.report_sha256,
                },
                timestamp=timestamp,
            )
            return report, restored_manifest

        if report.recommended_action == "alert":
            self._append_audit(
                action="degradation_alert",
                candidate_id=None,
                actor=actor,
                reason=f"Degradation alert on {active_id}: {', '.join(report.breached_metrics)}",
                details={
                    "active_bundle_id": active_id,
                    "severity": report.severity,
                    "breached_metrics": list(report.breached_metrics),
                    "report_sha256": report.report_sha256,
                },
                timestamp=timestamp,
            )
        return report, None
