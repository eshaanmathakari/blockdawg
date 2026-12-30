"""Thin FastAPI v2 router for BlockDawg v0.5 Continual Intelligence.

Mounts under ``/api/v2/intelligence/*`` alongside existing Observatory and v2
incident routers. Reuses:
  - ``backend.auth.require_admin_auth`` (fail-closed HTTP 503/401)
  - ``observatory.store.ObservatoryStore`` (schema v5 persistence)
  - ``intelligence.pipeline.IntelligencePipeline`` (5-system stack + learning loop)

Public endpoints are strictly read-only, temporally gated by ``as_of_ts``, and
NEVER expose quarantined AI hypotheses. All mutating / admin endpoints require
valid ``BLOCKDAWG_ADMIN_TOKEN`` credentials.
"""

from __future__ import annotations

import threading
import time
from typing import Any, Mapping

try:
    from auth import AdminAuthError, require_admin_auth
except ImportError:
    from backend.auth import AdminAuthError, require_admin_auth

from intelligence.contracts import (
    AdjudicationRecord,
    ResearchDocument,
    SignalObservation,
    sha256_canonical,
)
from intelligence.features import sanitize_blind_observation
from intelligence.learning_loop import LearningGateViolationError
from intelligence.model_registry import BundleIntegrityError
from intelligence.pipeline import IntelligencePipeline
from observatory.store import ObservatoryStore

INTELLIGENCE_API_VERSION = "0.5.0"

try:
    from pydantic import BaseModel, Field  # type: ignore

    _PYDANTIC_AVAILABLE = True
except ImportError:
    _PYDANTIC_AVAILABLE = False

if _PYDANTIC_AVAILABLE:
    class AssessRequest(BaseModel):
        observation: dict[str, Any]
        as_of_ts: int
        blind_sanitize: bool = True
        submit_to_queue: bool = False
        top_k_memory: int = Field(default=4, ge=0, le=20)

    class ResearchIngestRequest(BaseModel):
        doc_id: str | None = None
        title: str
        source_url: str = "https://local.invalid/research"
        source_type: str = "public_disclosure"
        content_text: str
        publication_time: int | None = None
        acquisition_time: int | None = None
        is_retrospective: bool = False
        as_of_ts: int | None = None

    class AdjudicateRequest(BaseModel):
        decision: str
        reviewer_id: str
        rationale: str
        label_override: str | None = None
        verified_evidence_refs: list[str] = Field(default_factory=list)
        created_ts: int | None = None
        promote_to_memory: bool = False

    class RollbackRequest(BaseModel):
        target_bundle_id: str | None = None
        reason: str
        actor: str = "admin"
        timestamp: int | None = None
        offending_status: str = "rolled_back"


class IntelligenceAPIService:
    """Thread-safe application service backing ``/api/v2/intelligence/*``."""

    def __init__(
        self,
        *,
        store: ObservatoryStore | None = None,
        pipeline: IntelligencePipeline | None = None,
        admin_token_override: str | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self.store = store if store is not None else ObservatoryStore(":memory:")
        self.pipeline = pipeline if pipeline is not None else IntelligencePipeline()
        self._admin_token_override = admin_token_override

    def _sync_bundle_to_store(self, bundle_id: str) -> None:
        try:
            manifest = self.pipeline.registry.get_manifest(bundle_id)
        except KeyError:
            return
        self.store.save_model_bundle(manifest)

    def _llm_tier_status(self) -> dict[str, Any]:
        llm = self.pipeline.llm
        f_ok, f_reason = llm.frontier.is_available()
        l_ok, l_reason = llm.local.is_available()
        s_ok, s_reason = llm.small_model.is_available()
        o_ok, o_reason = llm.offline_reasoner.is_available()
        return {
            "frontier": {
                "tier": "frontier",
                "available": bool(f_ok),
                "reason": str(f_reason),
                "backend_mode": getattr(llm.frontier, "backend_mode", "frontier_http"),
                "is_neural_llm": True,
                "paid_api_used": bool(getattr(llm.frontier, "call_count", 0) > 0),
                "total_cost_usd_exact": str(getattr(llm.frontier, "total_cost_usd_exact", "0.00")),
            },
            "local_open_weight": {
                "tier": "local",
                "available": bool(l_ok),
                "reason": str(l_reason),
                "backend_mode": getattr(llm.local, "backend_mode", "local_open_weight"),
                "is_neural_llm": True,
                "paid_api_used": False,
            },
            "specialized_small": {
                "tier": "small",
                "available": bool(s_ok),
                "reason": str(s_reason),
                "backend_mode": getattr(llm.small_model, "backend_mode", "specialized_small_model"),
                "is_neural_llm": False,
                "paid_api_used": False,
            },
            "offline_fallback": {
                "tier": "offline_fallback",
                "available": bool(o_ok),
                "reason": str(o_reason),
                "backend_mode": getattr(llm.offline_reasoner, "backend_mode", "honest_offline_fallback"),
                "is_neural_llm": False,
                "paid_api_used": False,
            },
        }

    # ------------------------------------------------------------------
    # Public read-only operations
    # ------------------------------------------------------------------

    def get_status(self, *, as_of_ts: int | None = None) -> dict[str, Any]:
        cutoff = int(as_of_ts) if as_of_ts is not None else int(time.time())
        with self._lock:
            active_manifest = self.pipeline.registry.active_manifest
            return {
                "status": "ok",
                "version": INTELLIGENCE_API_VERSION,
                "schema_version": self.store.schema_version(),
                "pipeline_version": self.pipeline.version,
                "active_bundle_id": self.pipeline.active_bundle_id,
                "active_bundle": active_manifest.to_dict() if active_manifest is not None else None,
                "bundle_count": len(self.pipeline.registry.list_manifests()),
                "subsystem_versions": {
                    "statistical": getattr(self.pipeline.statistical, "version", "0.5.0"),
                    "graph": getattr(self.pipeline.graph, "version", "0.5.0"),
                    "temporal": getattr(self.pipeline.temporal, "version", "0.5.0"),
                    "llm": getattr(self.pipeline.llm, "version", "0.5.0"),
                    "deterministic": getattr(self.pipeline.deterministic, "version", "0.5.0"),
                },
                "llm_tiers": self._llm_tier_status(),
                "memory_counts": self.pipeline.memory.counts(),
                "adjudication_queue_depth": len(self.pipeline.learning_loop.adjudication_queue()),
                "research_counts": {
                    "visible_as_of": len(self.pipeline.research_ingestor.list_visible_as_of(cutoff)),
                    "blocked": len(self.pipeline.research_ingestor.list_blocked_documents()),
                },
            }

    def list_bundles(self, *, status: str | None = None) -> dict[str, Any]:
        with self._lock:
            manifests = [m.to_dict() for m in self.pipeline.registry.list_manifests(status=status)]
            if not manifests:
                manifests = self.store.list_model_bundles(status=status)
            return {
                "count": len(manifests),
                "active_bundle_id": self.pipeline.active_bundle_id,
                "bundles": manifests,
            }

    def get_bundle(self, bundle_id: str) -> dict[str, Any] | None:
        with self._lock:
            try:
                return self.pipeline.registry.get_manifest(bundle_id).to_dict()
            except KeyError:
                return self.store.get_model_bundle(bundle_id)

    def list_verdicts(
        self,
        *,
        subject_id: str | None = None,
        model_bundle_id: str | None = None,
        as_of_ts: int | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        rows = self.store.list_intelligence_verdicts(
            subject_id=subject_id,
            model_bundle_id=model_bundle_id,
            as_of_ts=as_of_ts,
            limit=limit,
        )
        return {"count": len(rows), "verdicts": rows}

    def query_memory(
        self,
        query: str,
        *,
        as_of_ts: int,
        top_k: int = 5,
        kinds: tuple[str, ...] | None = None,
    ) -> dict[str, Any]:
        """Public strictly temporally-gated retrieval; NEVER exposes quarantined entries."""
        cutoff = int(as_of_ts)
        k = max(1, min(int(top_k), 50))
        with self._lock:
            results = self.pipeline.memory.query(
                query,
                as_of_ts=cutoff,
                top_k=k,
                kinds=kinds,
                include_quarantined=False,
                record_access=False,
            )
            return {
                "query": query,
                "as_of_ts": cutoff,
                "include_quarantined": False,
                "count": len(results),
                "results": [r.to_dict() for r in results],
            }

    def list_research(self, *, as_of_ts: int) -> dict[str, Any]:
        """Public strictly temporally-gated research listing."""
        cutoff = int(as_of_ts)
        with self._lock:
            docs = self.pipeline.research_ingestor.list_visible_as_of(cutoff)
            return {
                "as_of_ts": cutoff,
                "count": len(docs),
                "documents": [d.to_dict() for d in docs],
            }

    # ------------------------------------------------------------------
    # Fail-closed admin operations
    # ------------------------------------------------------------------

    def assess_observation(
        self,
        *,
        observation_data: Mapping[str, Any],
        as_of_ts: int,
        blind_sanitize: bool = True,
        submit_to_queue: bool = False,
        top_k_memory: int = 4,
    ) -> dict[str, Any]:
        cutoff = int(as_of_ts)
        obs = SignalObservation.from_dict(observation_data)
        if blind_sanitize and not obs.blind_sanitized:
            obs = sanitize_blind_observation(obs, as_of_ts=cutoff)
        with self._lock:
            verdict = self.pipeline.assess(
                obs,
                as_of_ts=cutoff,
                record_for_learning=bool(submit_to_queue),
                top_k_memory=max(0, min(int(top_k_memory), 20)),
            )
            self.store.record_intelligence_verdict(verdict)
            candidate_info: dict[str, Any] | None = None
            if submit_to_queue:
                for cand in self.pipeline.learning_loop.list_candidates():
                    if cand.verdict.verdict_id == verdict.verdict_id:
                        candidate_info = {
                            "candidate_id": cand.candidate_id,
                            "status": cand.status,
                            "verification_passed": cand.verification_passed,
                        }
                        break
            return {
                "verdict": verdict.to_dict(),
                "submitted_to_queue": bool(submit_to_queue),
                "candidate": candidate_info,
                "queue_depth": len(self.pipeline.learning_loop.adjudication_queue()),
            }

    def ingest_research_doc(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Ingest research preserving explicit ``publication_time`` (never inferred)."""
        pub_raw = payload.get("publication_time", None)
        if pub_raw is not None and (isinstance(pub_raw, bool) or not isinstance(pub_raw, int)):
            raise ValueError("publication_time must be int or None (never bool/float)")
        acq_raw = payload.get("acquisition_time")
        acq_time = int(time.time()) if acq_raw is None else acq_raw
        if isinstance(acq_time, bool) or not isinstance(acq_time, int):
            raise ValueError("acquisition_time must be int (never bool/float)")

        doc_kwargs: dict[str, Any] = {
            "doc_id": str(payload.get("doc_id") or f"res-{sha256_canonical(dict(payload))[:12]}"),
            "title": str(payload["title"]),
            "source_url": str(payload.get("source_url") or "https://local.invalid/research"),
            "source_type": str(payload.get("source_type") or "public_disclosure"),
            "content_text": str(payload["content_text"]),
            "publication_time": pub_raw,
            "acquisition_time": acq_time,
            "is_retrospective": bool(payload.get("is_retrospective", False)),
        }
        as_of_ts = payload.get("as_of_ts")
        if as_of_ts is not None and (isinstance(as_of_ts, bool) or not isinstance(as_of_ts, int)):
            raise ValueError("as_of_ts must be int or None")

        with self._lock:
            doc, mem_entry = self.pipeline.ingest_research(doc_kwargs, as_of_ts=as_of_ts)
            env = self.pipeline.research_ingestor.get_envelope(doc.doc_id)
            if env is not None and self.store.get_evidence_envelope(env.evidence_id) is None:
                self.store.save_evidence_envelope(env)
            if mem_entry is not None:
                self.store.save_semantic_memory_entry(mem_entry)
            return {
                "document": doc.to_dict(),
                "temporal_gate_blocked": doc.temporal_gate_blocked,
                "envelope_id": env.evidence_id if env is not None else None,
                "memory_entry_id": mem_entry.memory_id if mem_entry is not None else None,
                "admitted_to_memory": mem_entry is not None,
            }

    def get_adjudication_queue(self, *, limit: int = 100) -> dict[str, Any]:
        with self._lock:
            entries = self.pipeline.learning_loop.adjudication_queue(limit=max(1, min(int(limit), 500)))
            return {
                "count": len(entries),
                "queue": [e.to_dict() for e in entries],
            }

    def adjudicate_candidate(
        self,
        candidate_id: str,
        *,
        decision: str,
        reviewer_id: str,
        rationale: str,
        label_override: str | None = None,
        verified_evidence_refs: tuple[str, ...] = (),
        created_ts: int | None = None,
        promote_to_memory: bool = False,
    ) -> dict[str, Any]:
        ts = int(created_ts) if created_ts is not None else int(time.time())
        with self._lock:
            cand = self.pipeline.learning_loop.adjudicate(
                candidate_id,
                decision=decision,
                reviewer_id=reviewer_id,
                rationale=rationale,
                label_override=label_override,
                verified_evidence_refs=verified_evidence_refs,
                created_ts=ts,
            )
            adj = cand.adjudication
            assert adj is not None
            self.store.record_adjudication(adj)

            mem_dict: dict[str, Any] | None = None
            if promote_to_memory and cand.status == "approved_for_learning":
                mem_entry = self.pipeline.learning_loop.promote_to_memory_entry(
                    cand,
                    memory_id=f"mem-{cand.candidate_id}-{adj.adjudication_id}",
                    memory_kind="conceptual",
                    text=f"Adjudicated pattern for observation {cand.observation.observation_id}: {rationale}",
                    created_ts=ts,
                )
                self.pipeline.memory.add_entry(mem_entry, adjudication=adj)
                self.store.save_semantic_memory_entry(mem_entry)
                mem_dict = mem_entry.to_dict()

            return {
                "candidate_id": cand.candidate_id,
                "status": cand.status,
                "adjudication": adj.to_dict(),
                "memory_entry": mem_dict,
            }

    def rollback_bundle(
        self,
        *,
        target_bundle_id: str | None = None,
        reason: str,
        actor: str,
        timestamp: int | None = None,
        offending_status: str = "rolled_back",
    ) -> dict[str, Any]:
        ts = int(timestamp) if timestamp is not None else int(time.time())
        with self._lock:
            offending_id = self.pipeline.registry.active_bundle_id
            restored_manifest, restored_states = self.pipeline.registry.rollback_to(
                target_bundle_id,
                reason=reason,
                actor=actor,
                timestamp=ts,
                offending_status=offending_status,
            )
            self.pipeline.load_component_states(restored_states)

            # Persist offending & restored bundle manifests plus immutable promotion log
            if offending_id is not None:
                self._sync_bundle_to_store(offending_id)
            self._sync_bundle_to_store(restored_manifest.bundle_id)
            log_entry = self.store.record_model_promotion_log(
                {
                    "bundle_id": restored_manifest.bundle_id,
                    "action": "rollback",
                    "actor": actor,
                    "reason": reason,
                    "metrics_snapshot": dict(restored_manifest.offline_eval_metrics),
                    "created_at": ts,
                }
            )
            return {
                "rolled_back_from": offending_id,
                "restored_bundle": restored_manifest.to_dict(),
                "promotion_log": log_entry,
            }


_default_service: IntelligenceAPIService | None = None


def get_default_intelligence_service() -> IntelligenceAPIService:
    global _default_service
    if _default_service is None:
        _default_service = IntelligenceAPIService()
    return _default_service


def create_intelligence_router(service: IntelligenceAPIService | None = None):
    """Build a FastAPI ``APIRouter`` for ``/api/v2/intelligence/*``."""
    if not _PYDANTIC_AVAILABLE:
        return None
    try:
        from fastapi import APIRouter, Depends, Header, HTTPException, Query  # type: ignore
    except ImportError:
        return None

    svc = service if service is not None else get_default_intelligence_service()
    router = APIRouter(prefix="/api/v2/intelligence", tags=["intelligence-v0.5"])

    def _require_admin(
        authorization: str | None = Header(default=None, alias="Authorization"),
        x_admin_token: str | None = Header(default=None, alias="X-BlockDawg-Admin-Token"),
    ) -> None:
        try:
            require_admin_auth(
                authorization=authorization,
                x_admin_token=x_admin_token,
                configured_token=svc._admin_token_override,
            )
        except AdminAuthError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc

    # --- Public read-only endpoints ---

    @router.get("/status")
    def get_status(as_of_ts: int | None = Query(default=None)) -> dict[str, Any]:
        return svc.get_status(as_of_ts=as_of_ts)

    @router.get("/bundles")
    def list_bundles(status: str | None = Query(default=None)) -> dict[str, Any]:
        return svc.list_bundles(status=status)

    @router.get("/bundles/{bundle_id}")
    def get_bundle(bundle_id: str) -> dict[str, Any]:
        res = svc.get_bundle(bundle_id)
        if res is None:
            raise HTTPException(status_code=404, detail=f"Model bundle not found: {bundle_id}")
        return res

    @router.get("/verdicts")
    def list_verdicts(
        subject_id: str | None = Query(default=None),
        model_bundle_id: str | None = Query(default=None),
        as_of_ts: int | None = Query(default=None),
        limit: int = Query(default=100, ge=1, le=500),
    ) -> dict[str, Any]:
        return svc.list_verdicts(
            subject_id=subject_id,
            model_bundle_id=model_bundle_id,
            as_of_ts=as_of_ts,
            limit=limit,
        )

    @router.get("/memory")
    def query_memory(
        q: str = Query(default=""),
        as_of_ts: int = Query(...),
        top_k: int = Query(default=5, ge=1, le=50),
        kind: str | None = Query(default=None),
    ) -> dict[str, Any]:
        kinds = (kind,) if kind else None
        return svc.query_memory(q, as_of_ts=as_of_ts, top_k=top_k, kinds=kinds)

    @router.get("/research")
    def list_research(as_of_ts: int = Query(...)) -> dict[str, Any]:
        return svc.list_research(as_of_ts=as_of_ts)

    # --- Fail-closed admin endpoints ---

    @router.post("/assess", dependencies=[Depends(_require_admin)])
    def assess(req: AssessRequest) -> dict[str, Any]:
        try:
            return svc.assess_observation(
                observation_data=req.observation,
                as_of_ts=req.as_of_ts,
                blind_sanitize=req.blind_sanitize,
                submit_to_queue=req.submit_to_queue,
                top_k_memory=req.top_k_memory,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.post("/research", dependencies=[Depends(_require_admin)])
    def ingest_research(req: ResearchIngestRequest) -> dict[str, Any]:
        try:
            return svc.ingest_research_doc(req.model_dump())
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/adjudication/queue", dependencies=[Depends(_require_admin)])
    def get_adjudication_queue(limit: int = Query(default=100, ge=1, le=500)) -> dict[str, Any]:
        return svc.get_adjudication_queue(limit=limit)

    @router.post("/adjudication/{candidate_id}", dependencies=[Depends(_require_admin)])
    def adjudicate(candidate_id: str, req: AdjudicateRequest) -> dict[str, Any]:
        try:
            return svc.adjudicate_candidate(
                candidate_id,
                decision=req.decision,
                reviewer_id=req.reviewer_id,
                rationale=req.rationale,
                label_override=req.label_override,
                verified_evidence_refs=tuple(req.verified_evidence_refs),
                created_ts=req.created_ts,
                promote_to_memory=req.promote_to_memory,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=f"Candidate not found: {candidate_id}") from exc
        except LearningGateViolationError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.post("/bundles/rollback", dependencies=[Depends(_require_admin)])
    def rollback(req: RollbackRequest) -> dict[str, Any]:
        try:
            return svc.rollback_bundle(
                target_bundle_id=req.target_bundle_id,
                reason=req.reason,
                actor=req.actor,
                timestamp=req.timestamp,
                offending_status=req.offending_status,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except BundleIntegrityError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    return router
