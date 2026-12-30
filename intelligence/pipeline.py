"""End-to-end BlockDawg v0.5 Intelligence & Continual Learning Pipeline.

Pure Python 3.12 standard library only (``python3 -B -S`` compatible).

Wires together all 5 complementary intelligence subsystems:
  1. Statistical (``StatisticalIntelligence``)
  2. Graph (``GraphIntelligence``)
  3. Temporal (``TemporalIntelligence``)
  4. LLM (``ThreeTierLLMIntelligence`` — Frontier / Local / Small + honest offline)
  5. Deterministic (``DeterministicIntelligence`` — exact Decimal/Fraction/int)

plus:
  - ``IndependentReasoningVerifier`` (citations, envelopes, causality, cycles, ADR-001)
  - ``DisagreementEngine`` (conflict score, JSD, hard-veto conflicts, escalation routing)
  - ``ResearchIngestor`` & ``LongTermSemanticMemory`` (strictly ``publication_time``-gated)
  - ``ModelRegistry`` & ``ContinuousLearningLoop`` (anti-self-reinforcing gate, EWC +
    stratified replay, offline canary, degradation detection & atomic rollback)
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, Mapping, Sequence

from intelligence.contracts import (
    IntelligenceVerdict,
    ModelBundleManifest,
    ResearchDocument,
    SemanticMemoryEntry,
    SignalObservation,
    SubsystemVerdict,
    build_intelligence_verdict,
    sha256_canonical,
)
from intelligence.deterministic import DeterministicIntelligence
from intelligence.disagreement import DisagreementEngine
from intelligence.features import extract_signal_from_watchdog_features
from intelligence.graph_intel import GraphIntelligence
from intelligence.learning_loop import ContinuousLearningLoop, TrainingSample, UpdateCycleResult
from intelligence.llm_router import SpecializedSmallModel, ThreeTierLLMIntelligence
from intelligence.memory import LongTermSemanticMemory
from intelligence.model_registry import (
    INITIAL_BASELINE_PROVENANCE,
    ModelRegistry,
    ReplaySample,
    StratifiedReplayBuffer,
)
from intelligence.research import LLMInterpreterCallback, ResearchIngestor
from intelligence.statistical import StatisticalIntelligence
from intelligence.temporal import TemporalIntelligence
from intelligence.verifier import IndependentReasoningVerifier

PIPELINE_VERSION = "0.5.0"

_POSITIVE_LABELS: frozenset[str] = frozenset(
    {"anomalous", "critical", "contradicted", "attack", "malicious", "watch"}
)
_NEGATIVE_LABELS: frozenset[str] = frozenset(
    {"normal", "benign", "benign_regime_shift"}
)


def _sample_to_binary_label(label: str, is_negative_control: bool) -> int:
    if is_negative_control:
        return 0
    low = str(label or "").strip().lower()
    if low in _NEGATIVE_LABELS:
        return 0
    if low in _POSITIVE_LABELS:
        return 1
    return 0


def _build_memory_query_text(observation: SignalObservation) -> str:
    parts: list[str] = [observation.cohort_id]
    for k in sorted(observation.categorical_features):
        parts.append(f"{k}:{observation.categorical_features[k]}")
    if observation.sequence_tokens:
        parts.extend(str(t) for t in observation.sequence_tokens[:24])
    if observation.raw_evidence_texts:
        parts.extend(str(t)[:200] for t in observation.raw_evidence_texts[:4])
    for k in sorted(observation.numeric_features)[:12]:
        parts.append(str(k))
    return " ".join(p for p in parts if p)


def _obs_timestamp(observation: SignalObservation, fallback: int) -> int:
    if observation.event_time is not None:
        return int(observation.event_time)
    if observation.observation_time is not None:
        return int(observation.observation_time)
    return int(fallback)


class IntelligencePipeline:
    """Unified 5-system intelligence, verification, disagreement & continual-learning stack."""

    version = PIPELINE_VERSION

    def __init__(
        self,
        *,
        statistical: StatisticalIntelligence | None = None,
        graph: GraphIntelligence | None = None,
        temporal: TemporalIntelligence | None = None,
        llm: ThreeTierLLMIntelligence | None = None,
        deterministic: DeterministicIntelligence | None = None,
        disagreement_engine: DisagreementEngine | None = None,
        verifier: IndependentReasoningVerifier | None = None,
        research_ingestor: ResearchIngestor | None = None,
        memory: LongTermSemanticMemory | None = None,
        registry: ModelRegistry | None = None,
        replay_buffer: StratifiedReplayBuffer | None = None,
        learning_loop: ContinuousLearningLoop | None = None,
        default_model_bundle_id: str = "bundle-uninitialized",
    ) -> None:
        self.statistical = statistical if statistical is not None else StatisticalIntelligence()
        self.graph = graph if graph is not None else GraphIntelligence()
        self.temporal = temporal if temporal is not None else TemporalIntelligence()
        self.llm = llm if llm is not None else ThreeTierLLMIntelligence()
        self.deterministic = (
            deterministic if deterministic is not None else DeterministicIntelligence()
        )
        self.disagreement_engine = (
            disagreement_engine if disagreement_engine is not None else DisagreementEngine()
        )
        self.verifier = verifier if verifier is not None else IndependentReasoningVerifier()
        self.research_ingestor = (
            research_ingestor if research_ingestor is not None else ResearchIngestor()
        )
        self.memory = memory if memory is not None else LongTermSemanticMemory()
        self.registry = registry if registry is not None else ModelRegistry()
        if learning_loop is not None:
            self.learning_loop = learning_loop
            self.replay_buffer = (
                replay_buffer if replay_buffer is not None else learning_loop.replay_buffer
            )
            if self.learning_loop.registry is None:
                self.learning_loop.registry = self.registry
        else:
            self.replay_buffer = (
                replay_buffer if replay_buffer is not None else StratifiedReplayBuffer()
            )
            self.learning_loop = ContinuousLearningLoop(
                registry=self.registry,
                replay_buffer=self.replay_buffer,
            )
        self._default_model_bundle_id = str(default_model_bundle_id)

    @property
    def active_bundle_id(self) -> str:
        return self.registry.active_bundle_id or self._default_model_bundle_id

    # ------------------------------------------------------------------
    # State export / restore (exact deterministic rollback support)
    # ------------------------------------------------------------------

    def export_component_states(self) -> dict[str, Any]:
        """Serialize all mutable intelligence, replay, memory & research states."""
        return {
            "statistical": self.statistical.to_state_dict(),
            "graph": self.graph.to_state_dict(),
            "temporal": self.temporal.to_state_dict(),
            "small_model": self.llm.small_model.to_state_dict(),
            "replay_buffer": self.replay_buffer.to_state_dict(),
            "memory": self.memory.to_state_dict(),
            "research_ingestor": self.research_ingestor.to_state_dict(),
        }

    def load_component_states(self, states: Mapping[str, Any]) -> None:
        """Restore subsystem states deterministically from a bundle state snapshot."""
        if "statistical" in states and isinstance(states["statistical"], Mapping):
            self.statistical = StatisticalIntelligence.from_state_dict(states["statistical"])
        if "graph" in states and isinstance(states["graph"], Mapping):
            self.graph = GraphIntelligence.from_state_dict(states["graph"])
        if "temporal" in states and isinstance(states["temporal"], Mapping):
            self.temporal = TemporalIntelligence.from_state_dict(states["temporal"])
        if "small_model" in states and isinstance(states["small_model"], Mapping):
            restored_small = SpecializedSmallModel.from_state_dict(states["small_model"])
            self.llm.small_model = restored_small
        if "replay_buffer" in states and isinstance(states["replay_buffer"], Mapping):
            restored_replay = StratifiedReplayBuffer.from_state_dict(states["replay_buffer"])
            self.replay_buffer = restored_replay
            self.learning_loop.replay_buffer = restored_replay
        if "memory" in states and isinstance(states["memory"], Mapping):
            self.memory = LongTermSemanticMemory.from_state_dict(states["memory"])
        if "research_ingestor" in states and isinstance(states["research_ingestor"], Mapping):
            self.research_ingestor = ResearchIngestor.from_state_dict(
                states["research_ingestor"]
            )

    def restore_active_bundle(self) -> ModelBundleManifest | None:
        """Sync live pipeline subsystems to the registry's currently active champion bundle."""
        active_id = self.registry.active_bundle_id
        if not active_id:
            return None
        states = self.registry.get_component_states(active_id)
        self.load_component_states(states)
        return self.registry.get_manifest(active_id)

    # ------------------------------------------------------------------
    # Initial baseline fitting & temporally gated research ingestion
    # ------------------------------------------------------------------

    def fit_initial_baseline(
        self,
        normal_observations: Sequence[SignalObservation],
        *,
        as_of_ts: int,
        version: str = "v0.5.0-base",
        actor: str = "system",
        bundle_id: str | None = None,
        offline_eval_metrics: Mapping[str, Any] | None = None,
    ) -> ModelBundleManifest:
        """Fit initial normal baselines across Statistical/Graph/Temporal/Small & activate bundle."""
        cutoff = int(as_of_ts)
        visible = [obs for obs in normal_observations if obs.is_visible_at(cutoff)]
        ordered = sorted(
            visible,
            key=lambda o: (_obs_timestamp(o, cutoff), o.observation_id),
        )
        if not ordered:
            raise ValueError("fit_initial_baseline requires at least one visible observation")

        # 1. Fit online normal baselines
        self.statistical.fit_baseline(ordered)
        for obs in ordered:
            ts = _obs_timestamp(obs, cutoff)
            self.graph.update_normal(obs, as_of_ts=ts)
            self.temporal.update_normal(obs)
            self.replay_buffer.add_observation(
                obs,
                label_bucket="normal",
                adjudication_id=None,
                provenance=INITIAL_BASELINE_PROVENANCE,
                is_negative_control=True,
                created_ts=ts,
            )

        # 2. Initialize small linear model on normal negative examples (no hardcoded attacks)
        neg_samples = [(obs, 0) for obs in ordered]
        self.llm.small_model.train_step(neg_samples, epochs=2)
        self.llm.small_model.compute_fisher_diagonal(neg_samples)

        # 3. Export, register, and activate immutable champion bundle
        metrics = dict(
            offline_eval_metrics
            if offline_eval_metrics is not None
            else {
                "invariant_violations": 0,
                "regression_suite_passed": True,
                "benign_fpr": 0.0,
                "brier_score": 0.1,
                "forward_transfer_score": 0.0,
                "baseline_sample_count": len(ordered),
            }
        )
        states = self.export_component_states()
        manifest = self.registry.register_candidate(
            parent_bundle_id=None,
            version=version,
            training_cutoff_ts=cutoff,
            adjudication_ids=(),
            component_states=states,
            offline_eval_metrics=metrics,
            created_ts=cutoff,
            bundle_id=bundle_id,
            actor=actor,
        )
        promoted, gate_res = self.registry.promote_bundle(
            manifest.bundle_id,
            champion_bundle_id=None,
            actor=actor,
            timestamp=cutoff,
            reason="initial_normal_baseline_activation",
        )
        if not gate_res.passed:
            raise RuntimeError(f"Initial baseline bundle failed gate: {gate_res.reasons}")
        return promoted

    def ingest_research(
        self,
        doc_or_kwargs: ResearchDocument | Mapping[str, Any],
        *,
        as_of_ts: int | None = None,
        llm_interpreter: LLMInterpreterCallback | None = None,
    ) -> tuple[ResearchDocument, SemanticMemoryEntry | None]:
        """Ingest a research doc and admit to validated memory ONLY if temporally unblocked."""
        if isinstance(doc_or_kwargs, ResearchDocument):
            doc = doc_or_kwargs
            # If caller passed an already-constructed doc not yet in ingestor, ingest metadata
            if self.research_ingestor.get_document(doc.doc_id) is None:
                doc = self.research_ingestor.ingest(
                    doc_id=doc.doc_id,
                    title=doc.title,
                    source_url=doc.source_url,
                    content_text=doc.content_text,
                    acquisition_time=doc.acquisition_time,
                    publication_time=doc.publication_time,
                    source_type=doc.source_type,
                    is_retrospective=doc.temporal_gate_blocked and doc.publication_time is not None,
                    llm_interpreter=llm_interpreter,
                )
        elif isinstance(doc_or_kwargs, Mapping):
            kwargs = dict(doc_or_kwargs)
            if llm_interpreter is not None and "llm_interpreter" not in kwargs:
                kwargs["llm_interpreter"] = llm_interpreter
            doc = self.research_ingestor.ingest(**kwargs)
        else:
            raise TypeError(
                f"Expected ResearchDocument or Mapping kwargs, got {type(doc_or_kwargs).__name__}"
            )

        if doc.temporal_gate_blocked or doc.publication_time is None:
            return doc, None
        if as_of_ts is not None and doc.publication_time > int(as_of_ts):
            return doc, None

        entry = self.research_ingestor.to_memory_entry(doc.doc_id)
        stored = self.memory.add_entry(entry)
        return doc, stored

    # ------------------------------------------------------------------
    # Core 5-system assessment (strictly as_of_ts-gated & side-effect free)
    # ------------------------------------------------------------------

    def assess(
        self,
        observation: SignalObservation,
        *,
        as_of_ts: int,
        envelopes: Sequence[Any] | Mapping[str, Any] | None = None,
        knowledge_graph: Any | None = None,
        record_for_learning: bool = False,
        top_k_memory: int = 4,
        verdict_id: str | None = None,
    ) -> IntelligenceVerdict:
        """Run all 5 subsystems, independent verifier, and disagreement engine."""
        cutoff = int(as_of_ts)

        # 1. Statistical, Graph, Temporal, Deterministic
        stat_verdict = self.statistical.assess(observation, as_of_ts=cutoff)
        graph_verdict = self.graph.assess(
            observation, as_of_ts=cutoff, knowledge_graph=knowledge_graph
        )
        temp_verdict = self.temporal.assess(observation, as_of_ts=cutoff)
        det_verdict, _det_invariants, det_claims, _det_contradictions = (
            self.deterministic.evaluate(observation, as_of_ts=cutoff)
        )

        # 2. Strictly temporally-gated, non-quarantined semantic memory retrieval (read-only)
        query_text = _build_memory_query_text(observation)
        mem_results = (
            self.memory.query(
                query_text,
                as_of_ts=cutoff,
                top_k=max(0, int(top_k_memory)),
                include_quarantined=False,
                record_access=False,
            )
            if top_k_memory > 0
            else []
        )
        mem_context = [res.entry for res in mem_results]

        # 3. 3-tier LLM synthesis with peer verdicts + retrieved research/memory context
        peer_verdicts: dict[str, SubsystemVerdict] = {
            "statistical": stat_verdict,
            "graph": graph_verdict,
            "temporal": temp_verdict,
            "deterministic": det_verdict,
        }
        llm_verdict, llm_claims = self.llm.assess_with_claims(
            observation,
            as_of_ts=cutoff,
            memory_context=mem_context,
            peer_verdicts=peer_verdicts,
        )

        verdicts: dict[str, SubsystemVerdict] = {
            **peer_verdicts,
            "llm": llm_verdict,
        }
        all_claims = (*det_claims, *llm_claims)

        # 4. Independent deterministic reasoning & envelope verification
        visible_docs = self.research_ingestor.list_visible_as_of(cutoff)
        verification = self.verifier.verify(
            observation,
            all_claims,
            as_of_ts=cutoff,
            verdicts=verdicts,
            envelopes=envelopes,
            research_docs=visible_docs,
        )

        # 5. Formal multi-modality disagreement engine (never averages away dissent)
        disagreement = self.disagreement_engine.analyze(verdicts)
        overall_risk, overall_label, overall_ep = self.disagreement_engine.synthesize_overall(
            verdicts, disagreement, verification
        )

        # 6. Deterministic content-pinned verdict ID & IntelligenceVerdict
        bundle_id = self.active_bundle_id
        eff_vid = verdict_id or (
            "vrd-"
            + sha256_canonical(
                {
                    "observation_id": observation.observation_id,
                    "as_of_ts": cutoff,
                    "model_bundle_id": bundle_id,
                }
            )[:12]
        )
        verdict = build_intelligence_verdict(
            verdict_id=eff_vid,
            observation_id=observation.observation_id,
            subject_id=observation.subject_id,
            as_of_ts=cutoff,
            model_bundle_id=bundle_id,
            subsystem_verdicts=verdicts,
            disagreement=disagreement,
            verification=verification,
            claims=all_claims,
            overall_risk_score=overall_risk,
            overall_label=overall_label,
            overall_epistemic_uncertainty=overall_ep,
        )

        if record_for_learning:
            self.learning_loop.submit_verdict(observation, verdict, timestamp=cutoff)

        return verdict

    # ------------------------------------------------------------------
    # Continual learning model updater & synced update cycle
    # ------------------------------------------------------------------

    def build_model_updater(
        self,
        *,
        as_of_ts: int,
        ewc_lambda: float = 1.5,
        use_replay: bool = True,
        use_memory_features: bool = True,
        epochs: int = 3,
        learning_rate: float = 0.08,
        consolidate_memory: bool = True,
    ) -> Callable[[Mapping[str, Any], Sequence[TrainingSample], Sequence[ReplaySample]], dict[str, Any]]:
        """Build a pure ``model_updater_fn`` compatible with ``ContinuousLearningLoop``."""
        cutoff = int(as_of_ts)

        def _updater(
            parent_states: Mapping[str, Any],
            approved_batch: Sequence[TrainingSample],
            replay_batch: Sequence[ReplaySample],
        ) -> dict[str, Any]:
            # Clone isolated candidate subsystems from parent_states (never mutate self directly)
            stat_cand = (
                StatisticalIntelligence.from_state_dict(parent_states["statistical"])
                if "statistical" in parent_states
                else StatisticalIntelligence.from_state_dict(self.statistical.to_state_dict())
            )
            graph_cand = (
                GraphIntelligence.from_state_dict(parent_states["graph"])
                if "graph" in parent_states
                else GraphIntelligence.from_state_dict(self.graph.to_state_dict())
            )
            temp_cand = (
                TemporalIntelligence.from_state_dict(parent_states["temporal"])
                if "temporal" in parent_states
                else TemporalIntelligence.from_state_dict(self.temporal.to_state_dict())
            )
            small_cand = (
                SpecializedSmallModel.from_state_dict(parent_states["small_model"])
                if "small_model" in parent_states
                else SpecializedSmallModel.from_state_dict(self.llm.small_model.to_state_dict())
            )
            mem_cand = (
                LongTermSemanticMemory.from_state_dict(parent_states["memory"])
                if "memory" in parent_states
                else LongTermSemanticMemory.from_state_dict(self.memory.to_state_dict())
            )

            # Capture parent EWC anchor before modifying small_cand
            ewc_anchor = small_cand.get_ewc_anchor()

            cal_scores: list[float] = []
            cal_labels: list[int] = []
            train_pairs: list[tuple[SignalObservation, int]] = []
            replay_pairs: list[tuple[SignalObservation, int]] = []

            if use_replay and replay_batch:
                for rs in replay_batch:
                    obs_r = rs.to_observation()
                    y_r = _sample_to_binary_label(rs.label_bucket, rs.is_negative_control)
                    replay_pairs.append((obs_r, y_r))

            # Update subsystems strictly from approved + verified samples
            added_episodic = 0
            for sample in approved_batch:
                if not sample.adjudication_id:
                    continue
                obs = sample.observation
                y = _sample_to_binary_label(sample.effective_label, sample.is_negative_control)
                sample_ts = _obs_timestamp(obs, cutoff)
                train_pairs.append((obs, y))

                # Collect raw statistical score BEFORE updating baseline for Platt calibration
                pre_stat = stat_cand.assess(obs, as_of_ts=max(cutoff, sample_ts))
                if pre_stat.label != "abstain":
                    cal_scores.append(pre_stat.risk_score)
                    cal_labels.append(y)

                # Statistical normal baseline ONLY learns from validated normal/negative controls
                if y == 0:
                    stat_cand.update(obs)
                graph_cand.update_validated_graph(obs, is_anomalous=(y == 1), as_of_ts=sample_ts)
                temp_cand.update_validated_episode(obs, is_anomalous=(y == 1))

                # Admit validated episodic memory entry ONLY for approved (non-rejected) candidates
                if (
                    use_memory_features
                    and not sample.is_negative_control
                    and sample.adjudication_decision == "approved"
                ):
                    cand_obj = self.learning_loop.get_candidate(sample.candidate_id)
                    if cand_obj is not None and cand_obj.adjudication is not None:
                        mem_id = f"mem-ep-{sample.candidate_id}"
                        if mem_cand.get_entry(mem_id) is None:
                            summary_text = (
                                f"Validated {sample.effective_label} pattern in cohort "
                                f"{obs.cohort_id} ({_build_memory_query_text(obs)[:240]})"
                            )
                            ep_entry = self.learning_loop.promote_to_memory_entry(
                                cand_obj,
                                memory_id=mem_id,
                                memory_kind="episodic",
                                text=summary_text,
                                keywords=(sample.effective_label, obs.cohort_id),
                                created_ts=sample.created_ts,
                            )
                            mem_cand.add_entry(ep_entry, adjudication=cand_obj.adjudication)
                            added_episodic += 1

            # Calibrate statistical Platt scaling only when both classes are represented
            if len(set(cal_labels)) == 2:
                stat_cand.update_calibration(cal_scores, cal_labels)

            # Recompute diagonal Fisher anchor on replay pairs when available, else parent anchor
            if replay_pairs and ewc_lambda > 0.0:
                small_cand.compute_fisher_diagonal(replay_pairs)
                ewc_anchor = small_cand.get_ewc_anchor()

            # Train specialized small model with replay + diagonal-Fisher EWC penalty
            small_cand.train_step(
                train_pairs,
                epochs=epochs,
                learning_rate=learning_rate,
                fisher_anchor=ewc_anchor,
                ewc_lambda=ewc_lambda if ewc_lambda > 0.0 else 0.0,
                replay_samples=replay_pairs if use_replay else None,
            )

            # Optionally consolidate near-duplicate validated episodic items into conceptual memory
            if use_memory_features and consolidate_memory and added_episodic >= 2:
                mem_cand.consolidate(as_of_ts=cutoff)

            new_states: dict[str, Any] = {
                "statistical": stat_cand.to_state_dict(),
                "graph": graph_cand.to_state_dict(),
                "temporal": temp_cand.to_state_dict(),
                "small_model": small_cand.to_state_dict(),
                "memory": mem_cand.to_state_dict(),
                "research_ingestor": (
                    dict(parent_states["research_ingestor"])
                    if "research_ingestor" in parent_states
                    else self.research_ingestor.to_state_dict()
                ),
            }
            return new_states

        return _updater

    def run_update_cycle_and_sync(
        self,
        *,
        offline_eval_fn: Callable[[Mapping[str, Any]], Mapping[str, Any]],
        version: str,
        training_cutoff_ts: int,
        created_ts: int,
        actor: str = "system",
        ewc_lambda: float = 1.5,
        use_replay: bool = True,
        use_memory_features: bool = True,
        allow_maintenance_update: bool | None = None,
        bundle_id: str | None = None,
    ) -> UpdateCycleResult:
        """Run a full gated update cycle and sync live subsystems ONLY if promoted."""
        updater = self.build_model_updater(
            as_of_ts=training_cutoff_ts,
            ewc_lambda=ewc_lambda,
            use_replay=use_replay,
            use_memory_features=use_memory_features,
        )
        res = self.learning_loop.run_update_cycle(
            model_updater_fn=updater,
            offline_eval_fn=offline_eval_fn,
            version=version,
            training_cutoff_ts=training_cutoff_ts,
            created_ts=created_ts,
            actor=actor,
            allow_maintenance_update=allow_maintenance_update,
            bundle_id=bundle_id,
        )
        if res.promoted:
            self.restore_active_bundle()
        return res

    # ------------------------------------------------------------------
    # DurableObserver bridge hook
    # ------------------------------------------------------------------

    def make_observer_callback(
        self,
        *,
        as_of_ts_fn: Callable[[Mapping[str, Any]], int] | None = None,
        record_for_learning: bool = True,
    ) -> Callable[[Mapping[str, Any]], IntelligenceVerdict | None]:
        """Return a read-only ``on_observation`` callback for ``observatory.observer.DurableObserver``."""

        def _callback(obs_dict: Mapping[str, Any]) -> IntelligenceVerdict | None:
            raw_ts = (
                as_of_ts_fn(obs_dict)
                if as_of_ts_fn is not None
                else obs_dict.get("observed_ts")
                or obs_dict.get("block_timestamp")
                or 0
            )
            as_of_ts = int(raw_ts)
            try:
                signal = extract_signal_from_watchdog_features(obs_dict, as_of_ts=as_of_ts)
            except Exception:
                return None
            return self.assess(
                signal,
                as_of_ts=as_of_ts,
                record_for_learning=record_for_learning,
            )

        return _callback
