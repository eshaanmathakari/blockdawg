# BlockDawg Observatory Roadmap

Tracks completed verified milestones through **v0.4** and honest next milestones without speculative claims or invented timelines.

## Completed Milestones

### v0.3.0 — Unified Security Observatory (PR #12 / `da534f6`)
- Unified stdlib-first `observatory/` core (10-vector taxonomy, defensive action playbooks, SHA-256 pinned `incident-record/2`, `TemporalKnowledgeGraph`, deterministic `EvidenceInvestigator`, SQLite `ObservatoryStore`).
- Overhauled `watchdog/` v2 with explicit `CoverageGap`/`CoverageReport` tracking, offline-honest `ContextualVerifier`, and `as_of`-bounded replay benchmark.
- Semantic static `scanner/` with out-of-sample holdout benchmark.
- Backend API (`/api/v2/observatory/*`, preserving legacy `/api/v2/incidents*`) and live Next.js Observatory UI (leaving frozen `/live` and offline `/evidence` untouched).

### Phase 0 — Integrity, Anti-Leakage, Deduplication & CI Hardening (PR #12 / `86d7090`)
- Fixed CI workflow by pinning `backend/requirements.txt` and adding fail-fast subprocess stderr capture in the live `uvicorn` HTTP test.
- Enforced 6-class provenance taxonomy with anti-forgery guards and empty-by-default production SQLite store.
- Added `ObservationRecord`, `AlertRecord`, and `event_fingerprint` idempotent deduplication.
- Implemented `reconstruct_incident_as_of` across incidents, knowledge graphs, similarity search, and investigator briefs.
- Added schema migrations (`schema_migrations`), `BEGIN IMMEDIATE` transactional OCC, and SQLite immutability triggers.
- Hardened Watchdog benchmark provenance tagging (`reconstructed_bytecode`, `synthetic_fixture`, `demonstrates_real_world_accuracy=False`, explicit `failed_cases` / `unavailable_checks`) and non-suppressing `established_deployer_context` calibration note.

### Phase 1 — Durable Read-Only Observation Pipeline & Canonical Evidence Envelope (PR #13 / `d28faf2`)
- Implemented `observatory/evidence_envelope.py` (`evidence-envelope/1`, 14 required fields, distinct `event_time`/`observation_time`/`publication_time`/`acquisition_time`, append-only `transformation_history`).
- Schema v3 migration (`evidence_envelopes` immutability triggers, `observation_checkpoints`, `observation_coverage_ranges`, `observation_block_hashes`, `observation_runs`).
- Implemented `observatory/observer.py` (`DurableObserver` + CLI): checkpoint resume, exponential retry/backoff, explicit `unavailable`/`skipped` ranges (including per-tx receipt failures), reorg hash-versioning & `superseded_reorg` envelopes, idempotent re-scans, latency/throughput metrics, and safety rule ensuring unreviewed alerts are never classified confirmed malicious.
- Validated on a real 36-block read-only Ethereum mainnet window with mid-run graceful stop, disk reopen checkpoint resume, and overlapping duplicate re-scan.

### Phase 2 — Documented Historical Incident Corpus (PR #13 / `d28faf2`)
- Built `corpus/` with **100 real, publicly disclosed historical incidents** (2016–2025) across 4 tiers (`tier_10`: 10, `tier_25`: 15, `tier_50`: 25, `tier_100`: 50), 96 protocol families, **0 synthetic fixtures**, and canonical `manifest.json` SHA-256 lock.
- Enforced honest gap tracking (`617` explicit documented gaps; `0/100` unverified disclosure timestamps fabricated; `0/100` unreconciled USD estimates promoted as confirmed).

### Phase 3 — Blockchain Time Machine (PR #14 / `01d9032`)
- Implemented `observatory/time_machine.py` (`time-machine-snapshot/1`, `time-machine-diff/1`) enforcing strict 3-timestamp chronological visibility and zero retrospective leakage across both `observatory/` records and `corpus/` records.
- Verified with 60 randomized property-based anti-leakage trials and byte-for-byte independent truncated reconstruction tests.
- Wired `/api/v2/observatory/time-machine/*` endpoints and live `/time-machine` frontend route.

### Phase 4 — Blind Investigation Benchmark (PR #14 / `01d9032`)
- Built `benchmark/` with disjoint protocol-family partitions (`dev`: 50, `val`: 20, `sealed`: 30 hash-locked, `prospective`: 0 awaiting post-2026 events), Wilson & bootstrap 95% CIs across all 11 metrics, exact `Decimal` error math, leakage detector, sealed-eval guard, and deterministic baseline scorecard.
- Wired `/api/v2/observatory/arena/*` endpoints.

### Phase 5 — Evidence-Grounded AI Investigators & Controlled Ablations (PR #14 / `01d9032`)
- Built `investigators/` with all 5 modular investigators (`deterministic`, `retrieval_only`, `local_llm` with optional Apple Silicon MLX + loopback HTTP + honest offline extractive fallback, `temporal_graph`, `combined`), fail-closed financial non-authority validator, 4-category exact-`Decimal` contradiction resolver, and reproducible 45-case controlled ablation runner reporting honest negative/neutral findings.
- Wired `/api/v2/observatory/investigators/*` endpoints.

### Phase 6 — Public Read-Only Observatory, Admin Review Governance & Research Docs (`feat/v0.4-phase6-public-observatory-docs`, in progress)
- Schema v4 migration (`incident_review_state` + immutable `review_audit_log`), default private isolation for unreviewed submissions, downloadable SHA-256 `evidence-bundle/1` export & verification.
- Fail-closed admin authentication (`BLOCKDAWG_ADMIN_TOKEN`), public read-only API isolation, `/evidence-explorer`, `/arena`, `/admin` UI views, and governance/research docs (`DECISIONS.md`, `ROADMAP.md`, `RESEARCH.md`).

### v0.5.0 — Continual Intelligence & Blind Learning (`feat/v0.5-continual-intelligence`)
- **Scope freeze honored:** zero edits to `frontend/` and no new chains added; 100% focus on intelligence, safety, and honest continual-learning evaluation (pure Python 3.12 stdlib core, `python3 -B -S` compatible).
- **12 core engineering components delivered:**
  1. **Shared contracts & blind feature sanitization** (`intelligence/contracts.py`, `intelligence/features.py`) — ADR-001 exact math, ADR-005 3-clock visibility, anti-leakage auditing.
  2. **Statistical Intelligence** (`intelligence/statistical.py`) — Welford/EWMA dual-timescale baselines, shrunk Cholesky Mahalanobis `D²`, MAD z-scores, Dirichlet surprise, epistemic vs aleatoric uncertainty, cohort-wide benign regime-shift vs isolated anomaly separation, L2-anchored Platt calibration.
  3. **Graph Intelligence** (`intelligence/graph_intel.py`) — strict `as_of`-filtered evolving neighborhood drift, approximate PPR, canonical motif surprise, overflow-safe Gamma-Poisson edge-rate burstiness, active-window `valid_to` proximity BFS.
  4. **Temporal Intelligence** (`intelligence/temporal.py`) — variable-order Markov/PPM surprisal, one-sided/two-sided CUSUM, exact log-space Adams–MacKay BOCPD, generic 4-state learned HMM (`normal` vs `anomalous` LLR), burstiness.
  5. **3-Tier LLM Router & Specialized Small Model** (`intelligence/llm_router.py`) — Frontier HTTP (disabled by default), Local open-weight (MLX / loopback Ollama with SSRF & redirect blocking), trainable BLAKE2b-hashed EWC-anchored `SpecializedSmallModel`, and honest non-neural `HonestOfflineReasoner`.
  6. **Independent Reasoning Verification** (`intelligence/verifier.py`) — envelope SHA-256 & 3-clock checks, 3-color DFS cycle & primary-leaf grounding, attribution & USD-prose guards, exact `Decimal`/`Fraction` conservation cross-checks.
  7. **Deterministic Intelligence & Disagreement Engine** (`intelligence/deterministic.py`, `intelligence/disagreement.py`) — exact accounting & contradiction detection, confidence-weighted conflict score, normalized JSD, hard-veto rules, epistemic asymmetry (conserved math cannot silence multi-modal behavioral anomalies), escalation routing.
  8. **Temporally-Gated Research Ingestion** (`intelligence/research.py`) — `EvidenceEnvelope`-wrapped docs, mandatory `publication_time` (undated/retrospective docs blocked), SHA-256 dedup, revision lineage, grounded LLM interpreter callback.
  9. **Long-Term Hybrid Semantic Memory** (`intelligence/memory.py`) — BM25 + word/char n-gram TF-IDF + pluggable dense embeddings via RRF (`k=60`), physical quarantine/validated separation, decay/reinforcement, episodic-to-conceptual consolidation.
  10. **Immutable Model Registry, Degradation Detection & Atomic Rollback** (`intelligence/model_registry.py`) — SHA-256 content-pinned bundles, path-traversal guards, `StratifiedReplayBuffer`, anti-spoofing `OfflinePromotionGate`, rolling CUSUM `DegradationDetector`, hash-chained audit logs, exact rollback restoration.
  11. **Safe Continuous Learning Loop & End-to-End Pipeline** (`intelligence/learning_loop.py`, `intelligence/pipeline.py`, `intelligence/cli.py`, `observatory/store.py` v5, `backend/intelligence_api.py`) — hard anti-self-reinforcing gate (independent verification + human adjudication required), rejected false positives → negative controls, fail-safe `DurableObserver.on_observation` hook, SQLite schema v5 triggers, fail-closed FastAPI `/api/v2/intelligence/*` router, CLI (`assess`, `ingest-research`, `verify-bundle`, `llm-status`, `mac-studio-guide`, `evaluate`).
  12. **Genuine Blind & Continual Learning Evaluation Harness** (`intelligence/eval_dataset.py`, `intelligence/eval_metrics.py`, `intelligence/continual_benchmark.py`) — Leave-Attack-Family-Out novelty (6 families), strict chronological holdout (`W0+W1 → W3`), trivial baselines + paired bootstrap tests, dual-cutoff balanced abstention, exact-amount contradictions, 4-wave continual learning with ablations, anti-self-reinforcing audit, and 3 adversarial bad-update rollback audits.
- **Verified empirically:** `370/370` CI tests green, `17/17` core & `18/18` security adversarial audit findings closed, reproducible `continual-eval-scorecard/1` documented in `RESEARCH.md` Section 8.

## Planned Next Milestones (v0.6+)

1. **Validation-Wave Threshold & Probability Calibration**
   - Calibrate fusion decision thresholds and Platt/temperature scaling strictly on validation waves (`W2`) to close the v0.5 fixed-`0.50` recall gap on unseen attack families while preserving `FPR` and Brier calibration.
2. **Real Local & Frontier Neural LLM Evaluations (Apple Silicon Mac Studio)**
   - Run Part A/B/C benchmarks with quantized local open-weight models (MLX / loopback Ollama) and optional gated Frontier APIs to measure whether neural research interpretation moves `no_research` ablations above the non-neural `HonestOfflineReasoner` baseline.
3. **Live Archive On-Chain Verification & Raw Behavioral Traces**
   - Fetch and pin primary deployment/exploit tx hashes, block numbers, and receipt/call traces from archive RPC endpoints to upgrade historical corpus records from `historical_reconstruction` to `historical_verified` and evaluate on live mainnet traffic (`live_mainnet_observed`).
4. **Contemporaneous Primary Disclosure Timestamp Acquisition**
   - Archive verifiable earliest disclosure timestamps so `earliest_verifiable_disclosure_time` can move from `null` to verified values where primary evidence exists.
5. **Prospective Post-2026 Incident Partition**
   - Populate the empty `prospective` benchmark partition (`cutoff_date="2026-01-01"`) exclusively with newly observed incidents occurring after model training cutoffs to enable contamination-free LLM evaluation.
6. **Multi-Chain Continuous Read-Only Observers & Human Attestations**
   - Resume multi-chain `DurableObserver` rollout (Base, Arbitrum, Optimism, Polygon, BNB Chain) and add signed human reviewer attestations for exported `evidence-bundle/1` archives and continual-learning adjudications.
