"""Blockchain Time Machine Core (time-machine-snapshot/1) for BlockDawg Observatory.

Pure Python 3.12 stdlib, exact Decimal financials, canonical SHA-256 content pins.

Maintains THREE distinct timestamps per evidence/reference/claim item:
  - ``event_time`` (on-chain occurrence timestamp; None if unavailable — NEVER invented)
  - ``observation_time`` (when observer recorded the item)
  - ``publication_time`` (earliest verifiable disclosure time; None if unavailable — NEVER inferred)

Strict Chronological Visibility Rule at cutoff ``T``:
  - On-chain / static items (``on_chain_fact`` / ``static_observation``):
    visible iff ``observation_time <= T`` and (``event_time is None or event_time <= T``).
  - External disclosures / references / claims (``external_claim`` or disclosure kinds):
    STRICTLY WITHHELD if ``is_retrospective=True``, ``publication_time is None``,
    ``publication_time > T``, or ``observation_time > T``.
  - Zero leakage: withheld items NEVER contribute their text, hash, source,
    timestamp, count, or existence into ``TimeMachineSnapshot`` or its SHA-256 pin.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

from observatory.defense_engine import recommend_defenses
from observatory.incident_model import (
    AttributionRecord,
    CoverageSummary,
    EvidenceItem,
    FinancialImpact,
    IncidentRecord,
    RevisionEntry,
    _record_body_dict,
    iso_utc_from_ts,
    sha256_hex,
    ts_from_iso_utc,
    validate_exact_decimal,
)
from observatory.investigator import EvidenceInvestigator
from observatory.knowledge_graph import (
    TemporalKnowledgeGraph,
    build_incident_graph,
)
from observatory.taxonomy import VectorAssessment

TIME_MACHINE_SCHEMA_VERSION = "time-machine-snapshot/1"
DIFF_SCHEMA_VERSION = "time-machine-diff/1"
DEFAULT_INTERVAL_OFFSETS: tuple[int, ...] = (0, 300, 1800, 3600, 21600, 86400, 604800)

_DISCLOSURE_KINDS: frozenset[str] = frozenset({
    "external_disclosure",
    "disclosure",
    "external_claim",
    "news_report",
    "primary_reference",
    "postmortem",
    "post_mortem",
    "announcement",
    "blog_post",
    "audit_report",
    "social_post",
})


def _parse_opt_ts(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return int(value)
    if isinstance(value, str) and value.strip():
        return ts_from_iso_utc(value.strip())
    return None


def extract_item_timestamps(ev: EvidenceItem) -> dict[str, int | None]:
    """Extract canonical ``event_time``, ``observation_time``, and ``publication_time``."""
    data = ev.data or {}
    if "observation_time" in data:
        obs_ts = _parse_opt_ts(data["observation_time"])
        if obs_ts is None:
            obs_ts = ev.observed_at_ts
    else:
        obs_ts = ev.observed_at_ts

    if "event_time" in data:
        event_ts = _parse_opt_ts(data["event_time"])
    elif ev.fact_type == "on_chain_fact":
        event_ts = ev.observed_at_ts
    else:
        event_ts = None

    # NEVER infer publication_time from observation_time or observed_at_ts!
    pub_ts = _parse_opt_ts(data["publication_time"]) if "publication_time" in data else None
    return {
        "event_time": event_ts,
        "observation_time": obs_ts,
        "publication_time": pub_ts,
    }


def _is_external_disclosure_item(ev: EvidenceItem) -> bool:
    return ev.fact_type == "external_claim" or ev.kind in _DISCLOSURE_KINDS


def is_evidence_visible_at(ev: EvidenceItem, cutoff_ts: int) -> bool:
    """Apply the strict three-timestamp chronological visibility rule at ``cutoff_ts``."""
    t = int(cutoff_ts)
    data = ev.data or {}
    ts = extract_item_timestamps(ev)
    obs_ts = ts["observation_time"]
    event_ts = ts["event_time"]
    pub_ts = ts["publication_time"]

    if obs_ts is None or obs_ts > t:
        return False
    if event_ts is not None and event_ts > t:
        return False

    if _is_external_disclosure_item(ev):
        if data.get("is_retrospective") is True:
            return False
        if pub_ts is None or pub_ts > t:
            return False
    elif pub_ts is not None and pub_ts > t:
        return False
    return True


def _load_repo_corpus_loader():
    """Load top-level ``corpus/loader.py`` safely even if ``observatory/corpus.py`` shadows ``corpus``."""
    import importlib.util
    from pathlib import Path
    import sys

    repo_root = str(Path(__file__).resolve().parents[1])
    if repo_root not in sys.path:
        sys.path.insert(0, repo_root)
    existing = sys.modules.get("corpus")
    if existing is not None and hasattr(existing, "__path__"):
        from corpus import loader as corpus_loader

        return corpus_loader
    # If observatory/corpus.py shadowed top-level corpus, load repo-root corpus/ directly via file path
    loader_path = Path(repo_root) / "corpus" / "loader.py"
    saved_corpus = sys.modules.pop("corpus", None)
    saved_sys_path = list(sys.path)
    try:
        sys.path = [p for p in sys.path if Path(p or ".").resolve() != Path(__file__).resolve().parent]
        spec = importlib.util.spec_from_file_location("repo_corpus_loader", loader_path)
        assert spec is not None and spec.loader is not None
        import corpus as repo_corpus_pkg  # noqa: F401
        from corpus import loader as corpus_loader

        return corpus_loader
    finally:
        sys.path = saved_sys_path
        if saved_corpus is not None and not hasattr(saved_corpus, "__path__"):
            sys.modules["corpus"] = saved_corpus


def _coerce_incident_record(source: IncidentRecord | Mapping[str, Any]) -> IncidentRecord:
    """Accept an ``IncidentRecord``, an ``incident-record/2`` dict, or a ``corpus/`` record dict."""
    if isinstance(source, IncidentRecord):
        return source
    if not isinstance(source, Mapping):
        raise TypeError(f"Expected IncidentRecord or mapping, got {type(source).__name__}")

    # Detect corpus/ historical-incident/1 record and enrich exact 3-timestamp fields
    if source.get("schema_version") == "historical-incident/1" or "event_chronology" in source:
        corpus_loader = _load_repo_corpus_loader()
        obs_dict = corpus_loader.convert_to_observatory_dict(source)
        chron = source.get("event_chronology") or {}
        chron_event_ts = _parse_opt_ts(chron.get("event_time"))
        chron_obs_ts = _parse_opt_ts(chron.get("observation_time"))

        ref_lookup: dict[str, Mapping[str, Any]] = {
            f"{source['incident_id']}-{r['ref_id']}": r
            for r in (source.get("primary_references") or ())
            if isinstance(r, Mapping) and "ref_id" in r
        }

        enriched_ev: list[dict[str, Any]] = []
        for ev in obs_dict.get("evidence") or ():
            ev_copy = dict(ev)
            ev_data = dict(ev_copy.get("data") or {})
            eid = str(ev_copy.get("evidence_id", ""))
            if eid in ref_lookup:
                raw_ref = ref_lookup[eid]
                ev_data["is_retrospective"] = bool(raw_ref.get("is_retrospective", True))
                ev_data["publication_time"] = _parse_opt_ts(raw_ref.get("publication_time"))
                ev_data["event_time"] = chron_event_ts
                ev_data["observation_time"] = (
                    _parse_opt_ts(raw_ref.get("publication_time"))
                    if raw_ref.get("publication_time") is not None
                    else ts_from_iso_utc(ev_copy["observed_at"])
                )
            elif ev_copy.get("fact_type") == "on_chain_fact":
                ev_data["event_time"] = chron_event_ts if chron_event_ts is not None else ts_from_iso_utc(ev_copy["observed_at"])
                ev_data["observation_time"] = chron_obs_ts if chron_obs_ts is not None else ts_from_iso_utc(ev_copy["observed_at"])
                ev_data["publication_time"] = None
            ev_copy["data"] = ev_data
            # Re-pin evidence item sha256 after enriching explicit timestamp fields
            ev_body = {k: v for k, v in ev_copy.items() if k != "sha256"}
            ev_copy["sha256"] = sha256_hex(ev_body)
            enriched_ev.append(ev_copy)
        obs_dict["evidence"] = enriched_ev
        # Recompute incident pin cleanly
        rec_body = {k: v for k, v in obs_dict.items() if k != "record_sha256"}
        obs_dict["record_sha256"] = sha256_hex(rec_body)
        return IncidentRecord.from_dict(obs_dict)

    return IncidentRecord.from_dict(source)


def _build_blind_record_at(incident: IncidentRecord, cutoff_ts: int) -> IncidentRecord:
    """Construct a completely blind ``IncidentRecord`` containing ONLY items visible at ``cutoff_ts``.

    Scrubs withheld evidence IDs from revision ``evidence_refs`` and
    ``changes["evidence_added"]`` so zero references to withheld retrospective
    or future items survive anywhere in the reconstructed record.
    """
    t = int(cutoff_ts)
    visible_ev = tuple(e for e in incident.evidence if is_evidence_visible_at(e, t))
    visible_ids = {e.evidence_id for e in visible_ev}

    ordered_revs = sorted(incident.revisions, key=lambda r: (r.timestamp_ts, r.revision_id))
    kept_revs: list[RevisionEntry] = []
    for rev in ordered_revs:
        if rev.timestamp_ts > t:
            continue
        clean_changes = dict(rev.changes)
        if "evidence_added" in clean_changes and isinstance(clean_changes["evidence_added"], Sequence) and not isinstance(clean_changes["evidence_added"], (str, bytes)):
            clean_changes["evidence_added"] = [str(eid) for eid in clean_changes["evidence_added"] if str(eid) in visible_ids]
        clean_refs = tuple(r for r in rev.evidence_refs if r in visible_ids)
        # Drop state_snapshot from scrubbed revision view to prevent leaking withheld refs inside cached plans
        kept_revs.append(
            RevisionEntry(
                revision_id=rev.revision_id,
                timestamp=rev.timestamp,
                actor=rev.actor,
                reason=rev.reason,
                changes=clean_changes,
                evidence_refs=clean_refs,
                record_sha256="",
                state_snapshot=None,
            )
        )

    # Restore state strictly from the latest revision <= t (using snapshot if present in original rev)
    orig_kept_revs = [r for r in ordered_revs if r.timestamp_ts <= t]
    latest_with_snap = next((r for r in reversed(orig_kept_revs) if r.state_snapshot is not None), None)
    if latest_with_snap is not None and latest_with_snap.state_snapshot is not None:
        snap = latest_with_snap.state_snapshot
        r_status = str(snap.get("status", incident.status))
        r_cov = CoverageSummary.from_dict(snap.get("coverage") or {})
        r_vecs = tuple(VectorAssessment.from_dict(v) for v in (snap.get("attack_vectors") or ()))
        r_fin = FinancialImpact.from_dict(snap.get("financial_impact") or {})
        r_attr = tuple(AttributionRecord.from_dict(a) for a in (snap.get("attributions") or ()))
        r_meta = dict(snap.get("metadata") or {})
    else:
        r_status = incident.status
        r_cov = incident.coverage
        r_vecs = incident.attack_vectors
        r_fin = incident.financial_impact
        r_attr = incident.attributions
        r_meta = dict(incident.metadata)
        # Rewind delta-only future revisions
        for rev in reversed([r for r in ordered_revs if r.timestamp_ts > t]):
            st_chg = rev.changes.get("status")
            if isinstance(st_chg, Mapping) and "from" in st_chg:
                r_status = str(st_chg["from"])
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

    r_plan = recommend_defenses(
        r_vecs,
        context={
            "incident_id": incident.incident_id,
            "protocol": incident.protocol,
            "chain": incident.chain,
            "status": r_status,
            "has_coverage_gap": r_cov.has_gaps,
            "evidence_refs": [e.evidence_id for e in visible_ev],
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
        evidence=visible_ev,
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
        evidence=visible_ev,
        attributions=r_attr,
        defensive_plan=r_plan,
        revisions=tuple(kept_revs),
        record_sha256=sha256_hex(body),
        metadata=r_meta,
        event_fingerprint=incident.event_fingerprint,
    )


@dataclass(frozen=True)
class TimeMachineSnapshot:
    """Canonical SHA-256 content-pinned chronological state snapshot at ``cutoff_ts``."""

    schema_version: str
    incident_id: str
    protocol: str
    chain: str
    provenance: str
    cutoff_ts: int
    cutoff_iso: str
    status: str
    available_evidence: tuple[dict[str, Any], ...]
    evidence_availability_progression: dict[str, Any]
    financial_reconciliation: dict[str, Any]
    claim_history: tuple[dict[str, Any], ...]
    source_conflicts: tuple[dict[str, Any], ...]
    recovery_updates: tuple[dict[str, Any], ...]
    knowledge_graph: dict[str, Any]
    similar_incidents: tuple[dict[str, Any], ...]
    investigation_brief: dict[str, Any]
    revisions: tuple[dict[str, Any], ...]
    snapshot_sha256: str = ""

    def _body_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "incident_id": self.incident_id,
            "protocol": self.protocol,
            "chain": self.chain,
            "provenance": self.provenance,
            "cutoff_ts": self.cutoff_ts,
            "cutoff_iso": self.cutoff_iso,
            "status": self.status,
            "available_evidence": [dict(e) for e in self.available_evidence],
            "evidence_availability_progression": dict(self.evidence_availability_progression),
            "financial_reconciliation": dict(self.financial_reconciliation),
            "claim_history": [dict(c) for c in self.claim_history],
            "source_conflicts": [dict(c) for c in self.source_conflicts],
            "recovery_updates": [dict(r) for r in self.recovery_updates],
            "knowledge_graph": dict(self.knowledge_graph),
            "similar_incidents": [dict(s) for s in self.similar_incidents],
            "investigation_brief": dict(self.investigation_brief),
            "revisions": [dict(r) for r in self.revisions],
        }

    def to_dict(self) -> dict[str, Any]:
        body = self._body_dict()
        body["snapshot_sha256"] = self.snapshot_sha256
        return body


@dataclass(frozen=True)
class SnapshotDiff:
    """Structured SHA-256 pinned diff between two ``TimeMachineSnapshot``s."""

    schema_version: str
    incident_id: str
    from_cutoff_ts: int
    to_cutoff_ts: int
    from_sha256: str
    to_sha256: str
    status_transition: dict[str, Any]
    evidence_added_ids: tuple[str, ...]
    financial_changes: dict[str, dict[str, str]]
    new_conflicts: tuple[dict[str, Any], ...]
    resolved_conflicts: tuple[dict[str, Any], ...]
    recovery_changes: tuple[dict[str, Any], ...]
    graph_nodes_added: tuple[str, ...]
    graph_edges_added: tuple[str, ...]
    claims_changed: tuple[dict[str, Any], ...]
    diff_sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        body = {
            "schema_version": self.schema_version,
            "incident_id": self.incident_id,
            "from_cutoff_ts": self.from_cutoff_ts,
            "to_cutoff_ts": self.to_cutoff_ts,
            "from_sha256": self.from_sha256,
            "to_sha256": self.to_sha256,
            "status_transition": dict(self.status_transition),
            "evidence_added_ids": list(self.evidence_added_ids),
            "financial_changes": {k: dict(v) for k, v in self.financial_changes.items()},
            "new_conflicts": [dict(c) for c in self.new_conflicts],
            "resolved_conflicts": [dict(c) for c in self.resolved_conflicts],
            "recovery_changes": [dict(r) for r in self.recovery_changes],
            "graph_nodes_added": list(self.graph_nodes_added),
            "graph_edges_added": list(self.graph_edges_added),
            "claims_changed": [dict(c) for c in self.claims_changed],
        }
        body["diff_sha256"] = self.diff_sha256
        return body


def replay_at(
    incident_or_corpus_record: IncidentRecord | Mapping[str, Any],
    cutoff_ts: int,
    *,
    corpus_incidents: Iterable[IncidentRecord | Mapping[str, Any]] | None = None,
) -> TimeMachineSnapshot:
    """Reconstruct the exact, strictly non-leaking state of an incident at ``cutoff_ts``."""
    t = int(cutoff_ts)
    incident = _coerce_incident_record(incident_or_corpus_record)
    blind_rec = _build_blind_record_at(incident, t)
    cutoff_iso = iso_utc_from_ts(t)

    # Sort visible evidence deterministically so order never depends on withheld items
    ordered_ev = sorted(blind_rec.evidence, key=lambda e: (e.observed_at_ts, e.evidence_id))
    available_ev_dicts: list[dict[str, Any]] = []
    claim_history: list[dict[str, Any]] = []
    recovery_updates: list[dict[str, Any]] = []
    primary_count = 0
    disclosure_count = 0
    claims_count = 0

    for ev in ordered_ev:
        ts_meta = extract_item_timestamps(ev)
        ev_dict = {
            **ev.to_dict(),
            "event_time": ts_meta["event_time"],
            "observation_time": ts_meta["observation_time"],
            "publication_time": ts_meta["publication_time"],
        }
        available_ev_dicts.append(ev_dict)
        if ev.fact_type in {"on_chain_fact", "static_observation"}:
            primary_count += 1
        if _is_external_disclosure_item(ev):
            disclosure_count += 1
        if ev.fact_type == "external_claim":
            claims_count += 1
            claim_history.append(
                {
                    "evidence_id": ev.evidence_id,
                    "source": ev.source,
                    "summary": ev.summary,
                    "publication_time": ts_meta["publication_time"],
                    "observation_time": ts_meta["observation_time"],
                    "claimed_loss_usd_exact": (ev.data or {}).get("claimed_loss_usd_exact"),
                    "claimed_recovered_usd_exact": (ev.data or {}).get("claimed_recovered_usd_exact"),
                    "claimed_status": (ev.data or {}).get("claimed_status"),
                    "evidence_refs": list((ev.data or {}).get("evidence_refs") or ()),
                }
            )
        if ev.kind in {"recovery_event", "whitehat_return", "funds_recovered"}:
            recovery_updates.append(
                {
                    "evidence_id": ev.evidence_id,
                    "source": ev.source,
                    "observed_at": ev.observed_at,
                    "summary": ev.summary,
                    "recovered_usd_exact": (ev.data or {}).get("claimed_recovered_usd_exact"),
                }
            )

    brief = EvidenceInvestigator().investigate(blind_rec, generated_at=cutoff_iso)
    kg = build_incident_graph(blind_rec)
    snap = kg.snapshot_as_of(t)

    # Strictly blind similarity search across corpus incidents reconstructed at cutoff_ts
    sim_dicts: list[dict[str, Any]] = []
    if corpus_incidents is not None:
        blind_candidates: list[IncidentRecord] = []
        for raw_cand in corpus_incidents:
            cand = _coerce_incident_record(raw_cand)
            if cand.incident_id == blind_rec.incident_id or cand.first_observed_ts > t:
                continue
            blind_candidates.append(_build_blind_record_at(cand, t))
        matches = TemporalKnowledgeGraph().find_similar_incidents(
            blind_rec,
            as_of_ts=t,
            top_k=5,
            incidents=blind_candidates,
        )
        sim_dicts = [m.to_dict() for m in matches]

    fin_recon = {
        "confirmed_loss_usd_exact": validate_exact_decimal(blind_rec.financial_impact.confirmed_loss_usd_exact),
        "uncertain_exposure_usd_exact": validate_exact_decimal(blind_rec.financial_impact.uncertain_exposure_usd_exact),
        "recovered_usd_exact": validate_exact_decimal(blind_rec.financial_impact.recovered_usd_exact),
        "net_loss_usd_exact": validate_exact_decimal(blind_rec.financial_impact.net_loss_usd_exact),
        "conservation_ok": blind_rec.financial_impact.conservation_ok,
        "reconciliation_status": brief.accounting_reconciliation.status,
        "visible_claims": len(claim_history),
    }

    progression = {
        "available_count": len(available_ev_dicts),
        "primary_onchain_count": primary_count,
        "disclosure_count": disclosure_count,
        "claims_count": claims_count,
        "coverage_status": blind_rec.coverage.status,
    }

    rev_dicts = tuple(
        {
            "revision_id": r.revision_id,
            "timestamp": r.timestamp_ts,
            "timestamp_iso": r.timestamp,
            "actor": r.actor,
            "reason": r.reason,
            "changes": dict(r.changes),
            "evidence_refs": list(r.evidence_refs),
        }
        for r in blind_rec.revisions
    )

    body_obj = TimeMachineSnapshot(
        schema_version=TIME_MACHINE_SCHEMA_VERSION,
        incident_id=blind_rec.incident_id,
        protocol=blind_rec.protocol,
        chain=blind_rec.chain,
        provenance=blind_rec.provenance,
        cutoff_ts=t,
        cutoff_iso=cutoff_iso,
        status=blind_rec.status,
        available_evidence=tuple(available_ev_dicts),
        evidence_availability_progression=progression,
        financial_reconciliation=fin_recon,
        claim_history=tuple(claim_history),
        source_conflicts=tuple(c.to_dict() for c in brief.conflicting_claims),
        recovery_updates=tuple(recovery_updates),
        knowledge_graph=snap.to_dict(),
        similar_incidents=tuple(sim_dicts),
        investigation_brief=brief.to_dict(),
        revisions=rev_dicts,
    )
    digest = sha256_hex(body_obj._body_dict())
    return TimeMachineSnapshot(
        schema_version=body_obj.schema_version,
        incident_id=body_obj.incident_id,
        protocol=body_obj.protocol,
        chain=body_obj.chain,
        provenance=body_obj.provenance,
        cutoff_ts=body_obj.cutoff_ts,
        cutoff_iso=body_obj.cutoff_iso,
        status=body_obj.status,
        available_evidence=body_obj.available_evidence,
        evidence_availability_progression=body_obj.evidence_availability_progression,
        financial_reconciliation=body_obj.financial_reconciliation,
        claim_history=body_obj.claim_history,
        source_conflicts=body_obj.source_conflicts,
        recovery_updates=body_obj.recovery_updates,
        knowledge_graph=body_obj.knowledge_graph,
        similar_incidents=body_obj.similar_incidents,
        investigation_brief=body_obj.investigation_brief,
        revisions=body_obj.revisions,
        snapshot_sha256=digest,
    )


def generate_interval_snapshots(
    incident_or_corpus_record: IncidentRecord | Mapping[str, Any],
    *,
    offsets_seconds: Sequence[int] = DEFAULT_INTERVAL_OFFSETS,
    corpus_incidents: Iterable[IncidentRecord | Mapping[str, Any]] | None = None,
) -> list[TimeMachineSnapshot]:
    """Generate deterministic chronological snapshots at interval offsets and event milestones."""
    incident = _coerce_incident_record(incident_or_corpus_record)
    base_ts = incident.first_observed_ts
    cutoffs: set[int] = {base_ts + int(off) for off in offsets_seconds if int(off) >= 0}
    for rev in incident.revisions:
        if rev.timestamp_ts >= base_ts:
            cutoffs.add(rev.timestamp_ts)
    for ev in incident.evidence:
        ts_meta = extract_item_timestamps(ev)
        for key in ("observation_time", "event_time", "publication_time"):
            val = ts_meta[key]
            if val is not None and val >= base_ts:
                cutoffs.add(val)

    return [
        replay_at(incident, ts, corpus_incidents=corpus_incidents)
        for ts in sorted(cutoffs)
    ]


def _conflict_key(conflict: Mapping[str, Any]) -> tuple[str, str, str]:
    return (
        str(conflict.get("field", "")),
        str(conflict.get("claim_evidence_id", "")),
        str(conflict.get("claimed_value", "")),
    )


def compare_snapshots(snap_a: TimeMachineSnapshot, snap_b: TimeMachineSnapshot) -> SnapshotDiff:
    """Compute a canonical SHA-256 pinned diff between two ``TimeMachineSnapshot``s."""
    ev_a = {str(e["evidence_id"]) for e in snap_a.available_evidence}
    ev_added = tuple(sorted(str(e["evidence_id"]) for e in snap_b.available_evidence if str(e["evidence_id"]) not in ev_a))

    fin_changes: dict[str, dict[str, str]] = {}
    for key in (
        "confirmed_loss_usd_exact",
        "uncertain_exposure_usd_exact",
        "recovered_usd_exact",
        "net_loss_usd_exact",
    ):
        va = str(snap_a.financial_reconciliation.get(key, "0.00"))
        vb = str(snap_b.financial_reconciliation.get(key, "0.00"))
        if va != vb:
            fin_changes[key] = {"from": va, "to": vb}

    cnf_a = {_conflict_key(c): c for c in snap_a.source_conflicts}
    cnf_b = {_conflict_key(c): c for c in snap_b.source_conflicts}
    new_conflicts = tuple(dict(cnf_b[k]) for k in sorted(set(cnf_b) - set(cnf_a)))
    resolved_conflicts = tuple(dict(cnf_a[k]) for k in sorted(set(cnf_a) - set(cnf_b)))

    rec_a = {str(r["evidence_id"]) for r in snap_a.recovery_updates}
    rec_changes = tuple(dict(r) for r in snap_b.recovery_updates if str(r["evidence_id"]) not in rec_a)

    nodes_a = {str(n["node_id"]) for n in (snap_a.knowledge_graph.get("nodes") or ())}
    nodes_added = tuple(sorted(str(n["node_id"]) for n in (snap_b.knowledge_graph.get("nodes") or ()) if str(n["node_id"]) not in nodes_a))

    edges_a = {str(e["edge_id"]) for e in (snap_a.knowledge_graph.get("edges") or ())}
    edges_added = tuple(sorted(str(e["edge_id"]) for e in (snap_b.knowledge_graph.get("edges") or ()) if str(e["edge_id"]) not in edges_a))

    claims_a = {str(c["evidence_id"]): dict(c) for c in snap_a.claim_history}
    claims_changed = tuple(
        dict(c)
        for c in snap_b.claim_history
        if str(c["evidence_id"]) not in claims_a or claims_a[str(c["evidence_id"])] != dict(c)
    )

    body = {
        "schema_version": DIFF_SCHEMA_VERSION,
        "incident_id": snap_b.incident_id,
        "from_cutoff_ts": snap_a.cutoff_ts,
        "to_cutoff_ts": snap_b.cutoff_ts,
        "from_sha256": snap_a.snapshot_sha256,
        "to_sha256": snap_b.snapshot_sha256,
        "status_transition": {
            "from": snap_a.status,
            "to": snap_b.status,
            "changed": snap_a.status != snap_b.status,
        },
        "evidence_added_ids": list(ev_added),
        "financial_changes": fin_changes,
        "new_conflicts": list(new_conflicts),
        "resolved_conflicts": list(resolved_conflicts),
        "recovery_changes": list(rec_changes),
        "graph_nodes_added": list(nodes_added),
        "graph_edges_added": list(edges_added),
        "claims_changed": list(claims_changed),
    }
    return SnapshotDiff(
        schema_version=DIFF_SCHEMA_VERSION,
        incident_id=snap_b.incident_id,
        from_cutoff_ts=snap_a.cutoff_ts,
        to_cutoff_ts=snap_b.cutoff_ts,
        from_sha256=snap_a.snapshot_sha256,
        to_sha256=snap_b.snapshot_sha256,
        status_transition=body["status_transition"],
        evidence_added_ids=ev_added,
        financial_changes=fin_changes,
        new_conflicts=new_conflicts,
        resolved_conflicts=resolved_conflicts,
        recovery_changes=rec_changes,
        graph_nodes_added=nodes_added,
        graph_edges_added=edges_added,
        claims_changed=claims_changed,
        diff_sha256=sha256_hex(body),
    )
