# BlockDawg Architecture Decision Records (ADRs)

This document records the foundational technical and scientific decisions behind **BlockDawg Observatory v0.4**. Every decision is enforced by executable tests and database/runtime invariants rather than prose alone.

## ADR-001: Exact Integer & `Decimal` Financial Accounting (Zero Binary Floats)
- **Decision:** All on-chain quantities use exact integer strings (`wei`, token base units) and exact `Fraction` (in `tracer/dual_accounting.py`) or `Decimal` (in `observatory/`, `corpus/`, `benchmark/`, `investigators/`). Binary `float` and `bool` values are rejected with `ValueError` at validation boundaries.
- **Rationale:** Binary floating-point drift breaks fund conservation checks (`labeled + coverage_gaps == seed_principal`) and corrupts USD reconciliation deltas across multi-million-dollar incidents.
- **Enforced in:** `tracer/dual_accounting.py`, `observatory/incident_model.py` (`validate_exact_decimal`, `validate_exact_int_str`, `FinancialImpact`), `corpus/schema.py`, `benchmark/metrics.py`, `investigators/contradictions.py`.

## ADR-002: Six-Class Provenance Integrity & Anti-Forgery Guards
- **Decision:** Every incident record carries one of six explicit provenance classes split into:
  - **Operational:** `live_observed`, `independently_confirmed`
  - **Demonstration / Non-Operational:** `synthetic_fixture`, `historical_reconstruction`, `historical_verified`, `user_submitted_unverified`
- **Rules:**
  - Production `ObservatoryStore()` starts **empty** (`auto_seed=False`); demo seeding requires explicit `seed_demo_corpus()` or `POST /api/v2/observatory/demo/seed`.
  - Built-in presets and synthetic examples are forced to `synthetic_fixture`.
  - Caller-supplied requests cannot claim `live_observed` or `independently_confirmed` (rejected with `ValueError` / HTTP 400). Operational provenance requires `trusted_runtime_verification=True` plus runtime-verified `on_chain_fact` evidence (`chain_id`, `block_number`, `tx_hash` or `provider_url`/`rpc_provider`, `observation_verified_by_runtime=True`), and `independently_confirmed` additionally requires an independent corroborating `https://` reference or approved review record.
  - Operational and demonstration/synthetic counts are strictly separated in APIs and UI.
- **Enforced in:** `observatory/incident_model.py` (`validate_provenance_evidence`), `observatory/store.py` (`provenance_counts`), `backend/observatory_api.py`.

## ADR-003: Transactional SQLite OCC & Database-Level Immutability Triggers
- **Decision:** `ObservatoryStore` uses explicit `isolation_level=None` with `BEGIN IMMEDIATE` transactions, optimistic concurrency control (OCC), versioned schema migrations (`schema_migrations` v1 → v4 with tested rollbacks), and SQLite `BEFORE UPDATE` / `BEFORE DELETE` triggers raising `ABORT` on:
  - `revisions`
  - `evidence`
  - `evidence_envelopes`
  - `review_audit_log`
- **Rationale:** Updating an existing incident requires matching `expected_parent_revision_id` and `expected_record_sha256` (stale writers receive `StaleRevisionError` / HTTP 409 Conflict). Existing revisions, evidence, canonical envelopes, and review decisions cannot be silently overwritten or deleted even via direct SQL.
- **Enforced in:** `observatory/store.py`, `observatory/test_phase0_hardening.py`, `observatory/test_phase1_observation.py`, `observatory/test_phase6_review.py`.

## ADR-004: First-Class Entity Separation & Fingerprint Deduplication
- **Decision:** Raw `ObservationRecord`s, triage `AlertRecord`s, canonical `EvidenceEnvelope`s, and deduced `IncidentRecord`s are stored in separate tables linked by deterministic `event_fingerprint` (`compute_event_fingerprint`).
- **Rationale:** Repeated observations (e.g., re-scanning a block or re-promoting a preset) attach to the existing incident without duplicating it. New or conflicting evidence appends a new audited revision on the same incident.
- **Enforced in:** `observatory/incident_model.py`, `observatory/store.py` (`ingest_observation_for_incident`), `observatory/observer.py`.

## ADR-005: Three-Clock Chronological Anti-Leakage (Blockchain Time Machine)
- **Decision:** Every evidence envelope and Time Machine item tracks three distinct timestamps:
  1. `event_time` (on-chain occurrence timestamp, or `None` if unavailable — never invented)
  2. `observation_time` (when our observer recorded the item)
  3. `publication_time` (earliest verifiable disclosure timestamp, or `None` if unavailable — never inferred)
- **Visibility rule at cutoff `T`:**
  - On-chain / static items are visible iff `observation_time <= T` and (`event_time is None or event_time <= T`).
  - External disclosures/references/claims are **strictly withheld** if `is_retrospective=True`, `publication_time is None`, `publication_time > T`, or `observation_time > T`.
  - Withheld items never leak their text, hash, source, timestamp, or existence into snapshots, knowledge graphs, similarity searches, or investigation briefs. Appending future revisions/evidence leaves past SHA-256 digests byte-for-byte identical.
- **Enforced in:** `observatory/evidence_envelope.py`, `observatory/incident_model.py` (`reconstruct_incident_as_of`), `observatory/knowledge_graph.py`, `observatory/investigator.py`, `observatory/time_machine.py` (verified across 60 randomized property-based trials and independent truncated reconstructions).

## ADR-006: Disjoint Protocol-Family Benchmark Partitioning & Sealed Lock
- **Decision:** The 100-incident documented historical corpus (96 protocol families, 0 synthetic fixtures) is partitioned deterministically into disjoint protocol-family sets: `dev` (50), `val` (20), and `sealed` (30, hash-locked), plus an empty `prospective` partition (`cutoff_date="2026-01-01"`) awaiting post-cutoff incidents.
- **Guardrail:** Related incidents (same `protocol_family` or shared on-chain entity) are union-found into the same partition so zero family overlap exists across splits. `run_benchmark("sealed", ...)` raises `ValueError` (HTTP 400 on API) unless `acknowledge_sealed_eval=True`. Zero-denominator metrics return `None` rather than fabricating `0.0`.
- **Enforced in:** `benchmark/partitions.py`, `benchmark/runner.py`, `benchmark/metrics.py`, `benchmark/manifest.json`.

## ADR-007: LLM Financial Non-Authority (Fail-Closed Allowlist)
- **Decision:** Language models and non-deterministic extractors are never authoritative sources of on-chain financial amounts or actor attribution. `investigators/validator.py` enforces a **fail-closed allowlist** (`claim.provenance_class not in DETERMINISTIC_AUTHORITATIVE_PROVENANCE`): any unlisted, LLM, retrieved, or external provenance claiming a financial amount that does not match deterministic exact-`Decimal` accounting is rejected. Any claim with missing, hallucinated, or future citation IDs, or asserting unsupported wallet ownership / criminal attribution, is moved to `rejected_claims`.
- **Local-first honesty:** `MLXLocalAdapter` (Apple Silicon optional) and `LocalHTTPAdapter` (loopback-only Ollama/llama.cpp) require zero paid API keys. When unavailable, `OfflineExtractiveFallbackAdapter` explicitly reports `backend_mode="offline_extractive_fallback"` and `local_model_available=False` — never masquerading as a neural LLM.
- **Enforced in:** `investigators/validator.py`, `investigators/local_llm.py`, `investigators/test_investigators.py`.

## ADR-008: Public Read-Only Observatory vs. Authenticated Admin Review
- **Decision:** The public API is strictly read-only by default. `user_submitted_unverified` records (such as private local source vulnerability scans) and explicitly restricted items default to `private_unreviewed` / `private_restricted` visibility and are hidden from public listings (and return HTTP 404 on direct reads so existence is not leaked). Admin review actions (`approve_public`, `keep_private`, `restrict_private`, `dispute`, `mark_false_positive`) require constant-time bearer/header authentication via `BLOCKDAWG_ADMIN_TOKEN` (fail-closed HTTP 503 if unconfigured, HTTP 401 if invalid) and append immutable `review_audit_log` rows.
- **Enforced in:** `observatory/store.py` (schema v4), `backend/auth.py`, `backend/observatory_api.py`.

## ADR-009: Offline Stdlib-First Core Architecture
- **Decision:** Core packages (`observatory/`, `corpus/`, `benchmark/`, `investigators/`, `watchdog/`, `scanner/`, and the offline `tracer/demo.py` path) rely exclusively on Python 3.12 standard library modules with zero external runtime dependencies, keeping reproducible verification accessible without wallets, keys, paid APIs, or cloud services.

---

# BlockDawg v0.5 Decisions (Continual Security Intelligence)

*(Existing ADR-001 through ADR-009 are preserved verbatim above; v0.5 ADRs continue sequentially from ADR-010 to avoid numbering collisions.)*

## ADR-010: Five Complementary Intelligence Modalities & Disagreement as First-Class Escalation Signal
- **Decision:** BlockDawg v0.5 evaluates every blind `SignalObservation` through five distinct subsystems conforming to `IntelligenceSubsystem`: `StatisticalIntelligence` (`statistical`), `GraphIntelligence` (`graph`), `TemporalIntelligence` (`temporal`), `ThreeTierLLMIntelligence` (`llm`), and `DeterministicIntelligence` (`deterministic`). Outputs are combined by `DisagreementEngine`, which never silently averages away strong dissent.
- **Rules:**
  - `DisagreementEngine` computes confidence- and epistemic-uncertainty-weighted pairwise conflict, soft 3-class `(benign, anomalous, abstain)` Jensen–Shannon divergence, explicit `PairwiseDissent` records, and hard-veto conflicts (e.g., deterministic invariant failure contradicted by a benign assessment).
  - High conflict, high divergence, or any hard-veto routes to `escalate_deep_investigation_and_human_review`; high ensemble epistemic uncertainty routes to `abstain_request_evidence`.
  - Final bundle verdicts are emitted as immutable, SHA-256 content-pinned `IntelligenceVerdict` records (`build_intelligence_verdict`).
- **Enforced in:** `intelligence/contracts.py`, `intelligence/statistical.py`, `intelligence/graph_intel.py`, `intelligence/temporal.py`, `intelligence/deterministic.py`, `intelligence/disagreement.py`, `intelligence/pipeline.py`.

## ADR-011: Three-Tier LLM Architecture with Honest Provenance & Fail-Closed Deterministic Verification
- **Decision:** Language reasoning is routed across three explicit tiers behind `LLMBackendAdapter` — Tier 1 Frontier (`FrontierHTTPAdapter`, env-gated & disabled by default, HTTPS required unless explicitly overridden), Tier 2 Local Open-Weight (`LocalOpenWeightAdapter`, loopback-only with HTTP redirect blocking against SSRF), and Tier 3 Specialized Small Model (`SpecializedSmallModel` pure-Python classifier with mandatory `state_sha256` + optional loopback `SmallLLMHTTPAdapter`) — backed by `HonestOfflineReasoner`.
- **Rules:**
  - Every output records honest provenance (`is_neural_llm`, `paid_api_used`, `local_model_available`, backend mode). Fallback modes never masquerade as neural or frontier LLMs.
  - All non-deterministic claims pass through `IndependentReasoningVerifier` enforcing envelope SHA-256 integrity, `<= as_of_ts` citation visibility, financial non-authority (extending ADR-007), attribution guards independent of abstention disclaimers, causal/temporal ordering, and DAG cycle rejection.
  - Research extraction (`extract_research_structure`) strips incident IDs and attribution blame, and deterministically verifies optional LLM interpreter proposals (`>= 0.50` substantive-token overlap; ungrounded currency and attribution claims rejected).
- **Enforced in:** `intelligence/llm_router.py`, `intelligence/verifier.py`, `intelligence/research.py`.

## ADR-012: Anti-Self-Reinforcing Continual Learning Gate (Independent Verification + Human Adjudication Required)
- **Decision:** No AI-generated hypothesis, unverified verdict, or unreviewed research extraction may reinforce the system's own memory or weights.
- **Rules:**
  - State progression is strictly enforced: `quarantined -> verified_pending_adjudication -> approved_for_learning` (or `rejected` / `deferred`). Direct injection into training batches, `StratifiedReplayBuffer`, or validated memory raises `LearningGateViolationError` or `ValueError`.
  - In `LongTermSemanticMemory`, unadjudicated AI hypotheses reside in physically segregated `_quarantine` storage (`include_quarantined=False` by default). Promoting or storing validated AI entries requires a registered `AdjudicationRecord(decision="approved")` matching `adjudication_id` (fabricated IDs rejected).
  - Temporal anti-leakage (ADR-005) extends across memory & learning: `publication_time=None` or `is_retrospective=True` sets `temporal_gate_blocked=True`, blocking promotion, consolidation, and `query()`; BM25/TF-IDF IDF statistics are computed strictly over the `as_of_ts`-visible pool; `extract_approved_training_batch` enforces both observation visibility `<= as_of_ts` and `adjudication.created_ts <= as_of_ts`.
  - Rejected false positives become explicit negative controls in learning rather than silent drops.
- **Enforced in:** `intelligence/contracts.py`, `intelligence/memory.py`, `intelligence/research.py`, `intelligence/learning_loop.py`.

## ADR-013: Immutable SHA-256 Model Bundles, Replay Protection & Automated Degradation Rollback
- **Decision:** Model states are stored as append-only, SHA-256 content-pinned `ModelBundle` / `ModelBundleManifest` artifacts managed by `ModelRegistry` with chained `RegistryAuditEntry` logs and strict `bundle_id` path-traversal validation.
- **Rules:**
  - Disk reload (`ModelRegistry`), memory restore (`LongTermSemanticMemory.from_state_dict`), research restore (`ResearchIngestor.from_state_dict`), small-model restore (`SpecializedSmallModel.from_state_dict`), and replay restore (`StratifiedReplayBuffer.from_state_dict`) **fail closed** if any required SHA-256 hash is missing, blank, malformed, or mismatched.
  - `OfflinePromotionGate` rejects empty metric payloads against an active champion and recomputes retention, FPR, Brier, and forward-transfer deltas directly from raw candidate vs. champion metrics (never trusting spoofed self-reported `*_delta` fields).
  - `DegradationDetector` monitors post-promotion regressions; rollback (`rollback_to`) atomically restores a non-quarantined ancestor bundle and explicitly forbids activating any bundle with `status == "quarantined"`.
- **Enforced in:** `intelligence/model_registry.py`, `intelligence/learning_loop.py`, `intelligence/contracts.py`.

## ADR-014: Honest Blind & Continual Learning Evaluation Protocol
- **Decision:** v0.5 models are evaluated strictly on blind, temporally-gated, anti-shortcut protocols with explicit provenance separation rather than static accuracy numbers on labeled or retrospective text.
- **Rules:**
  - `intelligence/features.py` strips post-hoc/label/recovery/retrospective fields and anonymizes protocol names; `assert_blind_observation_clean` fails loudly on leaked keys or forbidden terms.
  - `intelligence/eval_dataset.py` (`v0.5-blind-eval-dataset/2`) uses opaque SHA-256 IDs, balanced chains (`{1, 42161, 56}`), overlapping individual feature distributions (preventing single-feature shortcuts), neutral tokens/edges, explicit provenance labels (`historical_behavioral_reconstruction` vs `controlled_synthetic_control`), 6 disjoint attack families for Leave-Attack-Family-Out testing, 4 hard benign regime shifts, and blind chronological splits of the 100-record `corpus/`.
  - `intelligence/eval_metrics.py` reports exact metrics with `wilson_interval`, `paired_bootstrap_test`, `evaluate_trivial_baselines`, `audit_bundle_for_forbidden_family_rules`, `compute_forward_transfer`, `compute_backward_retention`, and SHA-256 scorecard pinning (`pin_scorecard` / `verify_scorecard_pin`).
- **Enforced in:** `intelligence/features.py`, `intelligence/eval_dataset.py`, `intelligence/eval_metrics.py`, `intelligence/test_contracts_features.py`, `intelligence/test_eval_dataset.py`, `intelligence/test_eval_metrics.py`.

