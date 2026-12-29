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

## Planned Next Milestones

1. **Live Archive On-Chain Verification for Corpus Tiers 1–4**
   - Fetch and pin primary deployment/exploit tx hashes, block numbers, and receipt traces from archive RPC endpoints to upgrade verified records from `historical_reconstruction` to `historical_verified` and populate exact `independently_reconciled_amounts`.
2. **Contemporaneous Primary Disclosure Timestamp Acquisition**
   - Archive verifiable earliest disclosure timestamps (e.g., signed on-chain alerts, timestamped official status posts) so `earliest_verifiable_disclosure_time` can move from `null` to verified values where primary evidence exists.
3. **Prospective Post-2026 Incident Partition**
   - Populate the empty `prospective` benchmark partition (`cutoff_date="2026-01-01"`) exclusively with newly observed incidents occurring after model training cutoffs to enable contamination-free evaluation.
4. **Real Local Neural Model Evaluations (Apple Silicon MLX / Local Ollama)**
   - Run Phase 4/5 evaluations with real quantized local models (e.g., Llama / Qwen via `MLXLocalAdapter` or loopback `LocalHTTPAdapter`) alongside the `offline_extractive_fallback` baseline, keeping all outputs gated by the fail-closed validator.
5. **Multi-Chain Continuous Read-Only Observers**
   - Extend continuous `DurableObserver` deployments beyond Ethereum mainnet to Base, Arbitrum, Optimism, Polygon, and BNB Chain with provider-failover SLO tracking and Watchdog established-deployer calibration improvements.
6. **Human Security Review & External Verification Workflow**
   - Add signed reviewer attestations and reproducible third-party verification scripts for exported `evidence-bundle/1` archives.
