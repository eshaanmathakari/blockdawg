"""Strictly defensive action playbook engine for BlockDawg Observatory.

Produces prioritized, evidence-grounded defensive recommendations across four
operational categories:
  - containment (P0 immediate operational risk reduction)
  - verification (invariant, storage, and state integrity checks)
  - forensics (tracer seed, exit monitoring, conservation reconciliation)
  - communication (evidence-pinned status draft with explicit abstentions)

ZERO exploit generation or offensive guidance. Handles novel / unknown
anomalous behavior gracefully with conservative containment and abstention.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from observatory.taxonomy import VectorAssessment, resolve_vector_id

DEFENSE_PLAYBOOK_VERSION = "defense-plan/1"
DEFENSIVE_ONLY_NOTICE = (
    "Strictly defensive remediation and incident response guidance only. "
    "No exploit payloads or offensive procedures are generated."
)

PRIORITIES: tuple[str, ...] = ("P0_IMMEDIATE", "P1_URGENT", "P2_FOLLOWUP")
CATEGORIES: tuple[str, ...] = ("containment", "verification", "forensics", "communication")
_PRIORITY_RANK = {p: i for i, p in enumerate(PRIORITIES)}
_CATEGORY_RANK = {c: i for i, c in enumerate(CATEGORIES)}


@dataclass(frozen=True)
class DefensibleAction:
    """Single prioritized, verifiable defensive action."""

    action_id: str
    priority: str  # P0_IMMEDIATE | P1_URGENT | P2_FOLLOWUP
    category: str  # containment | verification | forensics | communication
    title: str
    rationale: str
    preconditions: tuple[str, ...]
    verification_check: str
    rollback_safety: str
    applicable_vectors: tuple[str, ...]
    evidence_basis: tuple[str, ...]

    def __post_init__(self) -> None:
        if self.priority not in _PRIORITY_RANK:
            raise ValueError(f"Invalid priority {self.priority!r}; expected one of {PRIORITIES}")
        if self.category not in _CATEGORY_RANK:
            raise ValueError(f"Invalid category {self.category!r}; expected one of {CATEGORIES}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "action_id": self.action_id,
            "priority": self.priority,
            "category": self.category,
            "title": self.title,
            "rationale": self.rationale,
            "preconditions": list(self.preconditions),
            "verification_check": self.verification_check,
            "rollback_safety": self.rollback_safety,
            "applicable_vectors": list(self.applicable_vectors),
            "evidence_basis": list(self.evidence_basis),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "DefensibleAction":
        return cls(
            action_id=str(data["action_id"]),
            priority=str(data["priority"]),
            category=str(data["category"]),
            title=str(data["title"]),
            rationale=str(data["rationale"]),
            preconditions=tuple(data.get("preconditions", ()) or ()),
            verification_check=str(data.get("verification_check", "")),
            rollback_safety=str(data.get("rollback_safety", "")),
            applicable_vectors=tuple(data.get("applicable_vectors", ()) or ()),
            evidence_basis=tuple(data.get("evidence_basis", ()) or ()),
        )


@dataclass(frozen=True)
class DefensePlan:
    """Complete prioritized defensive playbook attached to an incident."""

    version: str
    notice: str
    posture: str  # emergency_containment | active_triage | standard_hardening | conservative_abstention
    actions: tuple[DefensibleAction, ...]
    summary: str

    def to_dict(self) -> dict[str, Any]:
        counts = {c: 0 for c in CATEGORIES}
        prio_counts = {p: 0 for p in PRIORITIES}
        for act in self.actions:
            counts[act.category] += 1
            prio_counts[act.priority] += 1
        return {
            "version": self.version,
            "notice": self.notice,
            "posture": self.posture,
            "summary": self.summary,
            "counts_by_category": counts,
            "counts_by_priority": prio_counts,
            "actions": [a.to_dict() for a in self.actions],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "DefensePlan":
        return cls(
            version=str(data.get("version", DEFENSE_PLAYBOOK_VERSION)),
            notice=str(data.get("notice", DEFENSIVE_ONLY_NOTICE)),
            posture=str(data.get("posture", "conservative_abstention")),
            summary=str(data.get("summary", "")),
            actions=tuple(DefensibleAction.from_dict(a) for a in (data.get("actions") or ())),
        )


@dataclass(frozen=True)
class _PlaybookTemplate:
    action_id: str
    priority: str
    category: str
    title: str
    rationale: str
    preconditions: tuple[str, ...]
    verification_check: str
    rollback_safety: str


_VECTOR_PLAYBOOKS: dict[str, tuple[_PlaybookTemplate, ...]] = {
    "flash_loan_manipulation": (
        _PlaybookTemplate(
            action_id="DEF-FL-CONTAIN-01",
            priority="P0_IMMEDIATE",
            category="containment",
            title="Activate borrow/mint circuit breakers and rate limits",
            rationale="Limits single-block liquidity swings and caps atomic capital amplification.",
            preconditions=("Authorized guardian or pauser multisig signer available.",),
            verification_check="Confirm pool borrow/mint calls revert with paused or rate-limited state on RPC.",
            rollback_safety="Fully reversible via timelocked unpause once invariant checks pass.",
        ),
        _PlaybookTemplate(
            action_id="DEF-FL-VERIFY-01",
            priority="P1_URGENT",
            category="verification",
            title="Audit collateral factor and same-block balance invariants",
            rationale="Detect whether liquidity snapshots or reward indexes rely on manipulable spot balances.",
            preconditions=("Archive RPC state pinned at pre-incident and post-incident blocks.",),
            verification_check="Verify totalAssets >= totalLiabilities and share-price delta stays within historical band.",
            rollback_safety="Read-only inspection; zero state mutation.",
        ),
    ),
    "governance_bypass": (
        _PlaybookTemplate(
            action_id="DEF-GOV-CONTAIN-01",
            priority="P0_IMMEDIATE",
            category="containment",
            title="Cancel queued malicious proposals and pause timelock execution",
            rationale="Prevents unauthorized governance actions from settling on treasury or protocol admins.",
            preconditions=("Emergency guardian veto role active and quorum verified.",),
            verification_check="Query timelock pending queue and confirm flagged proposal hashes are canceled or frozen.",
            rollback_safety="Safe hold; legitimate proposals can be re-queued under snapshot voting.",
        ),
        _PlaybookTemplate(
            action_id="DEF-GOV-VERIFY-01",
            priority="P1_URGENT",
            category="verification",
            title="Verify snapshot voting weights and quorum enforcement",
            rationale="Confirms voting power uses prior-block checkpoints rather than current-block balances.",
            preconditions=("Governance token and governor contract addresses identified.",),
            verification_check="Check governor getVotes() uses block.number - 1 or earlier checkpoint and timelock delay > 0.",
            rollback_safety="Read-only audit.",
        ),
    ),
    "reentrancy_callback": (
        _PlaybookTemplate(
            action_id="DEF-REEN-CONTAIN-01",
            priority="P0_IMMEDIATE",
            category="containment",
            title="Pause affected withdrawal, claim, or swap entrypoints",
            rationale="Halts repeated callback re-entry against stale accounting or lock states.",
            preconditions=("Pausable modifier or proxy guard available for target contract.",),
            verification_check="Static call to affected entrypoint returns paused error selector.",
            rollback_safety="Reversible after reentrancy lock/CEI patch is verified on fork.",
        ),
        _PlaybookTemplate(
            action_id="DEF-REEN-VERIFY-01",
            priority="P1_URGENT",
            category="verification",
            title="Verify checks-effects-interactions and compiler reentrancy guards",
            rationale="Identifies cross-function, read-only, or compiler-version lock failures (e.g. nonReentrant).",
            preconditions=("Verified contract source and compiler version metadata retrieved.",),
            verification_check="Confirm all balance/share updates precede external calls and compiler version is patched.",
            rollback_safety="Read-only static and fork verification.",
        ),
    ),
    "oracle_manipulation": (
        _PlaybookTemplate(
            action_id="DEF-ORAC-CONTAIN-01",
            priority="P0_IMMEDIATE",
            category="containment",
            title="Freeze oracle-dependent liquidations and borrowing",
            rationale="Prevents distorted spot or stale feeds from triggering bad debt or over-borrowing.",
            preconditions=("Risk guardian role has liquidation/borrow freeze authority.",),
            verification_check="Confirm market config reflects frozen borrow/liquidation flags on-chain.",
            rollback_safety="Reversible after TWAP/staleness bounds are validated.",
        ),
        _PlaybookTemplate(
            action_id="DEF-ORAC-VERIFY-01",
            priority="P1_URGENT",
            category="verification",
            title="Check oracle heartbeat staleness, deviation bounds, and liquidity depth",
            rationale="Measures divergence between protocol mark price and multi-venue reference TWAP.",
            preconditions=("Reference venue timestamps aligned to incident block.",),
            verification_check="Compare reported feed price against secondary TWAP; flag delta > 2% or stale updatedAt.",
            rollback_safety="Read-only comparison.",
        ),
    ),
    "access_control_hijack": (
        _PlaybookTemplate(
            action_id="DEF-AC-CONTAIN-01",
            priority="P0_IMMEDIATE",
            category="containment",
            title="Rotate compromised keys and revoke elevated admin/upgrade roles",
            rationale="Cuts off persistent privileged access to proxies, treasuries, and initializers.",
            preconditions=("Secondary cold multisig quorum intact for role revocation.",),
            verification_check="Emit/confirm RoleRevoked or OwnershipTransferred events and inspect EIP-1967 admin/impl slots.",
            rollback_safety="Preserve offline recovery multisig access; avoid bricking proxy admin.",
        ),
        _PlaybookTemplate(
            action_id="DEF-AC-VERIFY-01",
            priority="P1_URGENT",
            category="verification",
            title="Audit proxy implementation slots and initializer guards",
            rationale="Verifies no uninitialized implementation or tx.origin auth remains exposed.",
            preconditions=("List of deployed proxies and implementation addresses.",),
            verification_check="Inspect EIP-1967 slot values and confirm initializer state variable >= 1 on implementations.",
            rollback_safety="Read-only storage verification.",
        ),
    ),
    "approval_delegate_drain": (
        _PlaybookTemplate(
            action_id="DEF-APPR-CONTAIN-01",
            priority="P0_IMMEDIATE",
            category="containment",
            title="Publish allowance revocation notice and pause router/spender contracts",
            rationale="Limits onward transferFrom drains from exposed user approvals or delegatecall targets.",
            preconditions=("Confirmed compromised spender/router address list.",),
            verification_check="Verify router pause status and monitor Allowance/Approval reset transactions.",
            rollback_safety="Users retain custody; paused router can be replaced with audited deployment.",
        ),
        _PlaybookTemplate(
            action_id="DEF-APPR-VERIFY-01",
            priority="P1_URGENT",
            category="verification",
            title="Check untrusted delegatecall targets and unlimited approval paths",
            rationale="Ensures no call path accepts arbitrary target/calldata or sets unpinned MAX_UINT256 approvals.",
            preconditions=("Contract bytecode or verified source available.",),
            verification_check="Enumerate delegatecall/callcode opcodes and confirm strict allowlist enforcement.",
            rollback_safety="Read-only verification.",
        ),
    ),
    "accounting_share_inflation": (
        _PlaybookTemplate(
            action_id="DEF-ACCT-CONTAIN-01",
            priority="P0_IMMEDIATE",
            category="containment",
            title="Pause deposits, donations, and debt liquidations on affected vaults",
            rationale="Stops rounding drift, share-price inflation, or bad-debt liquidation loops.",
            preconditions=("Vault guardian pause permission verified.",),
            verification_check="Confirm deposit/mint/liquidate revert while safe read-only accounting remains queryable.",
            rollback_safety="Fully reversible after virtual offset / invariant patch review.",
        ),
        _PlaybookTemplate(
            action_id="DEF-ACCT-VERIFY-01",
            priority="P1_URGENT",
            category="verification",
            title="Recompute internal share-to-asset invariants using exact integer math",
            rationale="Checks for divergence between tracked internal reserves and actual ERC-20 balanceOf readings.",
            preconditions=("Archive snapshot before and after flagged transactions.",),
            verification_check="Assert sum(user_shares) * assets_per_share matches vault reserves within 1 wei rounding bound.",
            rollback_safety="Read-only exact arithmetic check.",
        ),
    ),
    "bridge_validator_compromise": (
        _PlaybookTemplate(
            action_id="DEF-BRG-CONTAIN-01",
            priority="P0_IMMEDIATE",
            category="containment",
            title="Halt cross-chain bridge minting, unlocking, and message processing",
            rationale="Prevents additional unbacked mints or cross-chain replay while quorum integrity is audited.",
            preconditions=("Independent circuit-breaker or chain guardian on both source and destination chains.",),
            verification_check="Confirm bridge gateway rejects new proof submissions on every connected chain.",
            rollback_safety="Safe halt; requires fresh validator key ceremony before reopening.",
        ),
        _PlaybookTemplate(
            action_id="DEF-BRG-VERIFY-01",
            priority="P1_URGENT",
            category="verification",
            title="Reconcile source lockbox balances against destination wrapped supply",
            rationale="Quantifies exact backing shortfall and checks for zero-root / forged merkle proofs.",
            preconditions=("Synced block heights on source and destination chains.",),
            verification_check="Verify source_locked_raw == destination_circulating_supply_raw per bridged asset.",
            rollback_safety="Read-only cross-chain reconciliation.",
        ),
    ),
    "atomic_constructor_attack": (
        _PlaybookTemplate(
            action_id="DEF-CTOR-CONTAIN-01",
            priority="P1_URGENT",
            category="containment",
            title="Add deployer, factory origin, and target pools to active watch/pause queue",
            rationale="Ephemeral constructor contracts leave minimal runtime code, requiring deployer-centric triage.",
            preconditions=("Deployment tx hash and deployer address recorded.",),
            verification_check="Confirm deployer and CREATE2 factory appear on active monitoring watchlist.",
            rollback_safety="Monitoring-only watchlist entry; zero user disruption.",
        ),
        _PlaybookTemplate(
            action_id="DEF-CTOR-VERIFY-01",
            priority="P1_URGENT",
            category="verification",
            title="Inspect constructor internal call trace and token balance deltas",
            rationale="Establishes whether the ephemeral contract interacted with live protocol pools or exited cleanly.",
            preconditions=("Trace-capable RPC or recorded deployment receipt logs.",),
            verification_check="Extract all internal Transfer/Swap logs from deploy tx and verify net pool deltas.",
            rollback_safety="Read-only forensic inspection.",
        ),
    ),
    "unknown_anomalous_behavior": (
        _PlaybookTemplate(
            action_id="DEF-UNK-CONTAIN-01",
            priority="P0_IMMEDIATE",
            category="containment",
            title="Apply conservative temporary rate limits / monitoring escalation",
            rationale=(
                "Signals did not cleanly match a known attack vector; apply low-regret containment "
                "without making unsupported root-cause claims."
            ),
            preconditions=("On-call responder acknowledges unclassified anomaly alert.",),
            verification_check="Confirm outflow rate-limit threshold or pause readiness armed for affected contracts.",
            rollback_safety="Low-regret monitoring/limit posture; lift after manual invariant verification.",
        ),
        _PlaybookTemplate(
            action_id="DEF-UNK-VERIFY-01",
            priority="P1_URGENT",
            category="verification",
            title="Run baseline conservation and storage-slot diff verification",
            rationale="Determines whether actual value loss or unexpected privileged state change occurred.",
            preconditions=("Pre-event and post-event block numbers identified.",),
            verification_check="Verify ERC-20/native balance deltas and EIP-1967 admin/implementation slot stability.",
            rollback_safety="Read-only verification.",
        ),
    ),
}


def _dedupe_evidence(vectors: Sequence[VectorAssessment], context: Mapping[str, Any]) -> tuple[str, ...]:
    items: list[str] = []
    for v in vectors:
        for sig in v.supporting_signals:
            items.append(sig)
    for ref in context.get("evidence_refs", ()) or ():
        items.append(str(ref))
    if not items:
        items.append("no_specific_signal_ids_attached")
    return tuple(dict.fromkeys(items))


def recommend_defenses(
    vectors: Sequence[VectorAssessment | Mapping[str, Any] | str],
    context: Mapping[str, Any] | None = None,
) -> DefensePlan:
    """Generate a prioritized, strictly defensive ``DefensePlan`` for any vectors.

    Works safely when ``vectors`` is empty, unknown, or low-confidence by
    emitting conservative containment, invariant verification, forensic seeding,
    and abstention-aware communication guidance.
    """
    ctx = dict(context or {})
    normalized: list[VectorAssessment] = []
    for item in vectors:
        if isinstance(item, VectorAssessment):
            normalized.append(item)
        elif isinstance(item, Mapping):
            normalized.append(VectorAssessment.from_dict(item))
        else:
            normalized.append(
                VectorAssessment(
                    vector_id=resolve_vector_id(str(item)),
                    confidence=0.5,
                    supporting_signals=(str(item),),
                    primary=not normalized,
                )
            )

    if not normalized:
        normalized = [
            VectorAssessment(
                vector_id="unknown_anomalous_behavior",
                confidence=0.2,
                supporting_signals=("insufficient_signal_match",),
                uncertainty_reasons=("empty_vector_list_supplied",),
                primary=True,
            )
        ]

    protocol = str(ctx.get("protocol") or "affected protocol")
    chain = str(ctx.get("chain") or "target chain")
    status = str(ctx.get("status") or "investigating").lower()
    has_coverage_gap = bool(ctx.get("has_coverage_gap", False))
    incident_id = str(ctx.get("incident_id") or "")

    only_unknown = all(v.is_unknown for v in normalized)
    max_conf = max(v.confidence for v in normalized)
    is_benign_closed = status in {"false_positive", "resolved"}

    if is_benign_closed:
        posture = "standard_hardening"
    elif only_unknown or max_conf < 0.45:
        posture = "conservative_abstention"
    elif max_conf >= 0.70 or status == "confirmed":
        posture = "emergency_containment"
    else:
        posture = "active_triage"

    actions: list[DefensibleAction] = []
    seen_ids: set[str] = set()

    for vec in normalized:
        basis = tuple(dict.fromkeys([*vec.supporting_signals, *([f"vector:{vec.vector_id}@{vec.confidence:.2f}"])]))
        templates = _VECTOR_PLAYBOOKS.get(vec.vector_id, _VECTOR_PLAYBOOKS["unknown_anomalous_behavior"])
        for tpl in templates:
            if tpl.action_id in seen_ids:
                continue
            seen_ids.add(tpl.action_id)
            priority = tpl.priority
            if is_benign_closed and priority == "P0_IMMEDIATE":
                priority = "P2_FOLLOWUP"
            actions.append(
                DefensibleAction(
                    action_id=tpl.action_id,
                    priority=priority,
                    category=tpl.category,
                    title=tpl.title,
                    rationale=tpl.rationale,
                    preconditions=tpl.preconditions,
                    verification_check=tpl.verification_check,
                    rollback_safety=tpl.rollback_safety,
                    applicable_vectors=(vec.vector_id,),
                    evidence_basis=basis,
                )
            )

    all_vector_ids = tuple(dict.fromkeys(v.vector_id for v in normalized))
    global_basis = _dedupe_evidence(normalized, ctx)

    # Always include forensics action (tracer seed / exit monitoring / conservation check)
    forensics_title = (
        f"Seed tracer intake and verify exact fund conservation on {chain}"
        if not only_unknown
        else f"Collect baseline transaction traces and monitor abnormal outflows on {chain}"
    )
    forensics_check = (
        "Run dual FIFO + Haircut accounting check and confirm labeledTerminalTotal + sum(coverageGaps) == seedPrincipal."
    )
    if has_coverage_gap:
        forensics_check += " Explicitly log RPC/archive coverage gaps in coverageGaps.unserved_by_rpc."
    actions.append(
        DefensibleAction(
            action_id="DEF-FOR-TRACE-01",
            priority="P1_URGENT" if not is_benign_closed else "P2_FOLLOWUP",
            category="forensics",
            title=forensics_title,
            rationale=(
                "Maintains an auditable, exact-integer money trail separating confirmed terminal exits, "
                "recovered funds, and unresolved coverage gaps."
            ),
            preconditions=(
                "Seed transaction hash, asset address/symbol, and recipient recorded.",
                "Cited https:// source labels required before tagging terminal services.",
            ),
            verification_check=forensics_check,
            rollback_safety="Read-only forensic analysis; produces SHA-256 content-pinned report.",
            applicable_vectors=all_vector_ids,
            evidence_basis=global_basis,
        )
    )

    # Always include evidence-pinned communication action
    if only_unknown or has_coverage_gap:
        comm_title = f"Draft conservative status advisory for {protocol} with explicit unknowns"
        comm_rationale = (
            "Avoids unverified loss figures, speculative attribution, or premature root-cause claims "
            "while facts remain incomplete."
        )
    elif is_benign_closed:
        comm_title = f"Publish closure note documenting verification outcome for {protocol}"
        comm_rationale = "Closes the monitoring loop with pinned evidence hashes and post-incident hardening notes."
    else:
        comm_title = f"Prepare evidence-pinned incident advisory for {protocol}"
        comm_rationale = (
            "Shares confirmed on-chain observations, containment status, and next update cadence "
            "without disclosing unverified claims."
        )
    comm_basis = global_basis + ((f"incident:{incident_id}",) if incident_id else ())
    actions.append(
        DefensibleAction(
            action_id="DEF-COM-STATUS-01",
            priority="P1_URGENT" if posture == "emergency_containment" else "P2_FOLLOWUP",
            category="communication",
            title=comm_title,
            rationale=comm_rationale,
            preconditions=("Incident record SHA-256 pin verified before external publication.",),
            verification_check="Every numeric figure and claim in the draft links to an evidence_id or is labeled unknown/unverified.",
            rollback_safety="Draft remains internal until human incident commander approves release.",
            applicable_vectors=all_vector_ids,
            evidence_basis=comm_basis,
        )
    )

    actions.sort(key=lambda a: (_PRIORITY_RANK[a.priority], _CATEGORY_RANK[a.category], a.action_id))

    if only_unknown:
        summary = (
            f"Conservative abstention playbook generated for {protocol}: signals do not match a known vector; "
            f"{len(actions)} low-regret defensive actions prioritized."
        )
    else:
        names = ", ".join(all_vector_ids)
        summary = (
            f"Playbook posture={posture} for {protocol} covering [{names}] with {len(actions)} "
            f"defensive actions across containment, verification, forensics, and communication."
        )

    return DefensePlan(
        version=DEFENSE_PLAYBOOK_VERSION,
        notice=DEFENSIVE_ONLY_NOTICE,
        posture=posture,
        actions=tuple(actions),
        summary=summary,
    )
