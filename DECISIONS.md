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
