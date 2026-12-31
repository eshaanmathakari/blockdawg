# BlockDawg v0.5 — Continual Security Intelligence

Pure Python 3.12 standard-library intelligence & continual learning package (`python3 -B -S` compatible — zero `numpy`, `scipy`, `sklearn`, `torch`, `mlx`, or `faiss` runtime dependencies).

## North Star Question & Scope Freeze

BlockDawg v0.5 freezes frontend and multi-chain expansion to focus strictly on one core research question:

> **Can a multi-modality blockchain security system detect novel, previously unseen attack patterns from raw observable behavior — without hardcoded exploit signatures, without future/post-hoc leakage, and without self-reinforcing hallucination loops — while improving safely over time through human-adjudicated learning?**

Every module enforces:
- **ADR-001** exact `int` / `Decimal` / `Fraction` arithmetic for financial invariants (zero binary `float`/`bool`).
- **ADR-005** three-clock chronological anti-leakage (`event_time`, `observation_time`, `publication_time`).
- **Honest provenance** across live observations, verified traces, behavioral reconstructions, synthetic controls, and AI backends.
- **Anti-self-reinforcing learning**: unverified or unadjudicated AI outputs can never enter validated memory, replay buffers, or active model weights.

---

## Five Complementary Intelligence Systems + Disagreement Engine

Each subsystem implements `intelligence.contracts.IntelligenceSubsystem` (`assess(observation: SignalObservation, *, as_of_ts: int) -> SubsystemVerdict`) strictly over data visible at or before `as_of_ts`:

| Modality | Module & Class | Core Method |
|---|---|---|
| `statistical` | `intelligence/statistical.py` — `StatisticalIntelligence` | Online Welford/EWMA regularized Mahalanobis distance (`chi2_survival`), robust median/MAD, Dirichlet-Multinomial categorical surprise, fast-vs-slow `jensen_shannon_divergence` & `population_stability_index` separating `benign_regime_shift` from true anomalies, epistemic vs aleatoric uncertainty split, validated-only Platt calibration. |
| `graph` | `intelligence/graph_intel.py` — `GraphIntelligence` | Ego-net structural drift (in/out/weighted degree, 1-/2-hop density, clustering coefficient, sparse power-iteration Personalized PageRank, neighbor-type entropy), Dirichlet-smoothed canonical 2-path & 3-node triad motif surprise, Gamma-Poisson temporal edge-rate burstiness, and short-hop (`k <= 3`) proximity strictly over edges active `<= as_of_ts`. |
| `temporal` | `intelligence/temporal.py` — `TemporalIntelligence` | Variable-order Markov / PPM (`0..3`) token surprisal over `sequence_tokens`, two-sided Page-Hinkley/CUSUM drift & jump detector, log-space Normal-Inverse-Gamma BOCPD (`R_max = 200`), generic 4-state behavioral HMM (`idle -> staging -> trigger -> extraction`, zero hardcoded exploit names), and Goh-Barabasi inter-arrival `compute_burstiness`. |
| `llm` | `intelligence/llm_router.py` — `ThreeTierLLMIntelligence` | 3-tier router (Frontier HTTP, Local Open-Weight MLX/Ollama loopback, Specialized Small Model) + `HonestOfflineReasoner` fallback. Outputs structured hypotheses & observables that must pass independent verification before entering decisions or memory. |
| `deterministic` | `intelligence/deterministic.py` — `DeterministicIntelligence` | Exact `int` / `Decimal` / `Fraction` conservation invariants (inflow/outflow/fee, atomic repayment, `gross - recovered == net`, share-price ratio jumps), exact contradiction detection, causal timestamp ordering, and SHA-256 evidence checks. |

### Disagreement Engine (`intelligence/disagreement.py` — `DisagreementEngine`)

Rather than silently averaging away strong dissent, `DisagreementEngine` treats inter-modality disagreement as a first-class signal:
- Computes confidence- and uncertainty-weighted conflict score across modality pairs, soft 3-class `(benign, anomalous, abstain)` Jensen–Shannon divergence, explicit `PairwiseDissent` records, and hard-veto conflicts (e.g., deterministic invariant failure vs. benign LLM output).
- Emits an explicit `escalation_route`: `consensus_normal`, `benign_regime_shift`, `verified_alert_candidate`, `escalate_deep_investigation_and_human_review`, or `abstain_request_evidence`.
- Final outputs are packaged as immutable, SHA-256 content-pinned `IntelligenceVerdict` records (`build_intelligence_verdict`).

---

## Three-Tier LLM Strategy & Honest Provenance

`intelligence/llm_router.py` separates reasoning across three explicit tiers behind `LLMBackendAdapter`, keeping **zero paid API calls by default**:

1. **Tier 1 — Frontier (`FrontierHTTPAdapter`, `FrontierConfig`)**:
   - Controlled strictly by env vars: `BLOCKDAWG_FRONTIER_ENABLED`, `BLOCKDAWG_FRONTIER_PROVIDER`, `BLOCKDAWG_FRONTIER_MODEL`, `BLOCKDAWG_FRONTIER_API_KEY`, `BLOCKDAWG_FRONTIER_URL`, `BLOCKDAWG_FRONTIER_INPUT_RATE_PER_M`, `BLOCKDAWG_FRONTIER_OUTPUT_RATE_PER_M`, `BLOCKDAWG_FRONTIER_ALLOW_INSECURE_HTTP`.
   - Disabled by default (`frontier_disabled_by_default`); enforces `https://` unless explicitly overridden.
2. **Tier 2 — Local Open-Weight (`LocalOpenWeightAdapter`)**:
   - Private, zero-API-cost inference on Apple Silicon Mac Studio (e.g., local Ollama / llama.cpp OpenAI-compatible loopback endpoint).
   - Enforces strict loopback validation (`validate_http_url`) and blocks HTTP 301/302/303/307/308 redirects to prevent SSRF bypasses.
3. **Tier 3 — Specialized Small Model (`SmallLLMHTTPAdapter` / `SpecializedSmallModel`)**:
   - Trainable pure-Python statistical classifier/extractor (`SpecializedSmallModel`, mandatory `state_sha256` verification on restore) plus optional small local loopback HTTP LLM (`SmallLLMHTTPAdapter`).
4. **Honest Offline Fallback (`HonestOfflineReasoner`)**:
   - Always available (`offline_structured_reasoner`). Explicitly reports `is_neural_llm=False`, `paid_api_used=False`, and `local_model_available=False` — never masquerading as a neural or frontier model.

Every claim emitted by non-deterministic modalities passes through `intelligence/verifier.py` (`IndependentReasoningVerifier`), which enforces:
- Citation existence, `EvidenceEnvelope` SHA-256 integrity, and `<= as_of_ts` visibility.
- Financial non-authority (rejects LLM `financial_fields` and prose USD amounts unless deterministically backed).
- Attribution guards (independent of abstention disclaimers) and causal/temporal ordering checks.
- Directed claim-support DAG cycle detection (rejects circular/self-citing/ungrounded reasoning).

---

## Safe Continuous Learning Loop

`intelligence/learning_loop.py` (`ContinuousLearningLoop`) enforces a strict one-way gate from raw observations to promoted models:

```mermaid
flowchart TD
    Obs["SignalObservation (blind, as_of_ts-gated)"] --> Pipe["IntelligencePipeline (5 modalities + DisagreementEngine)"]
    Pipe --> Verify["IndependentReasoningVerifier"]
    Verify -->|failed| Quar["Quarantine (never trains or enters validated memory)"]
    Verify -->|passed| Queue["Prioritized Human Adjudication Queue (disagreement + epistemic uncertainty)"]
    Queue -->|approved| Valid["Validated Knowledge (positive examples + approved memory)"]
    Queue -->|rejected| Neg["Negative Controls (false-positive memory)"]
    Queue -->|deferred| Hold["Deferred Queue"]
    Valid --> Replay["StratifiedReplayBuffer (SHA-256 pinned)"]
    Neg --> Replay
    Replay --> Update["Anchored Model Update (replay + regularization)"]
    Update --> Gate["OfflinePromotionGate & DegradationDetector"]
    Gate -->|pass| Promote["Atomic Promote (immutable ModelBundle)"]
    Gate -->|fail / regression| Rollback["Quarantine Candidate or Atomic Rollback to Parent"]
```

**Hard Anti-Self-Reinforcing Invariant:** No unverified or unadjudicated AI output may ever enter validated conceptual memory, training batches, the `StratifiedReplayBuffer`, or active model weights. Direct injection raises `LearningGateViolationError`. Historical batch extraction (`extract_approved_training_batch`) enforces both observation visibility `<= as_of_ts` and `adjudication.created_ts <= as_of_ts`.

---

## Research Ingestion & Long-Term Semantic Memory

### Research Ingestion (`intelligence/research.py`)
- `ResearchIngestor` wraps each advisory/paper/note in an immutable `observatory.evidence_envelope.EvidenceEnvelope` (`source_type="public_disclosure"`).
- **Strict ADR-005 gating:** `publication_time` is **never** inferred from `acquisition_time` or `event_time`. Documents with `publication_time=None` or `is_retrospective=True` force `temporal_gate_blocked=True` and are excluded from all `list_visible_as_of(as_of_ts)` queries.
- **Deduplication & revision lineage:** exact normalized content SHA-256 deduplication; updated advisories chain via `parent_revision` while keeping prior revisions visible strictly before the newer revision's `publication_time`.
- **Deterministic observable extraction (`extract_research_structure`):** extracts abstract mechanics, invariant violations, structural/temporal observables, and 4-byte selectors — stripping incident IDs (`INC-*`, `CVE-*`, `case-*`) and attribution blame. Optional pluggable `llm_interpreter` proposals undergo deterministic grounding verification (rejecting currency/attribution claims and requiring `>= 0.50` substantive-token overlap).
- `ResearchIngestor.from_state_dict()` mandates a valid 64-char `snapshot_sha256` and verifies document/envelope integrity.

### Long-Term Hybrid Semantic Memory (`intelligence/memory.py`)
- **Physical tier separation:** `episodic`, `conceptual`, and `research` validated dicts, plus physically segregated `_quarantine` and `_rejected` stores.
- **Hybrid retrieval (`LongTermSemanticMemory.query`):**
  1. Okapi BM25 lexical scoring (reuses `investigators.retrieval.BM25Retriever`).
  2. L2-normalized word + character n-gram (`3..5`) TF-IDF sparse cosine similarity (captures hex selectors, bytecode patterns, and typos with zero external deps).
  3. Optional dense cosine similarity via pluggable `EmbeddingProvider` protocol (`embed(text: str) -> list[float]`; defaults to `None` in CI).
  4. Fused via **Reciprocal Rank Fusion (`rrf_k=60`)** and weighted by `exp(-decay_rate * max(0, as_of_ts - last_accessed_ts))` and `log1p` access/confirmation reinforcement.
- **Zero future leakage:** BM25/TF-IDF IDF statistics are computed strictly over the `as_of_ts`-visible candidate pool. Default `query()` is read-only (`record_access=False`, `include_quarantined=False`). Entries with `temporal_gate_blocked=True` are blocked from promotion, consolidation, and `query()`.
- **Anti-self-reinforcing admission:** `add_entry(entry, *, adjudication=None)` requires a matching registered `AdjudicationRecord(decision="approved")` for any validated `ai_hypothesis` / `adjudicated_hypothesis`. `promote_to_validated()` accepts only `decision == "approved"`.
- **Consolidation:** `consolidate(as_of_ts, similarity_threshold=0.88)` merges near-duplicate validated episodic entries into conceptual memory while preserving `source_envelope_ids` and `adjudication_id` lineage and keeping earlier episodes visible prior to the concept's `observation_time`.
- **Mandatory integrity pin:** `from_state_dict()` fails closed if `snapshot_sha256` is missing, malformed, or mismatched.

---

## Model Versioning, Tamper-Evident Bundles & Rollback

`intelligence/model_registry.py` provides:
- **Immutable SHA-256 bundles (`ModelBundle`, `ModelBundleManifest`, `ModelRegistry`):** append-only manifests with strict `bundle_id` path-traversal checks and chained `RegistryAuditEntry` logs. Reloading from disk fails closed (`BundleIntegrityError`) if `bundle_sha256` or `entry_sha256` is missing, blank, or mismatched, and cross-checks manifests against the verified audit chain.
- **Stratified Replay (`StratifiedReplayBuffer`, `ReplaySample`):** SHA-256-verified historical exemplars preserving prior classes and edge cases across updates.
- **Anti-spoofing Offline Gate (`OfflinePromotionGate`, `PromotionGateConfig`):** default tolerances `max_retention_drop_tol=0.02`, `max_fpr_delta_tol=0.02`, `max_brier_delta_tol=0.03`, `min_forward_gain=0.0`, `require_zero_invariant_violations=True`. Recomputes deltas from raw candidate vs. champion metrics rather than trusting self-reported delta fields, and rejects empty metric payloads when a champion exists.
- **Degradation Detection & Atomic Rollback (`DegradationDetector`, `rollback_to`):** tracks post-promotion regressions and atomically rolls back to a non-quarantined ancestor bundle (explicitly blocking rollback into any bundle with `status == "quarantined"`).

---

## Evaluation Foundation

- **`intelligence/features.py`:** blind, zero-leakage extraction (`extract_signal_from_corpus_record`, `extract_signal_from_watchdog_features`, `extract_signal_from_envelopes`, `sanitize_blind_observation`, `assert_blind_observation_clean`).
- **`intelligence/eval_dataset.py`** (`v0.5-blind-eval-dataset/2`): deterministic SHA-256-pinned dataset across 6 behavioral attack families (`flash_loan_oracle_skew`, `share_inflation_donation`, `callback_reentrancy`, `bridge_proof_bypass`, `approval_delegate_drain`, `governance_flash_vote`), 4 benign regime-shift types (`mev_flash_arb_surge`, `protocol_v2_migration`, `gas_fee_surge`, `high_tvl_gov_vote`), opaque hashed IDs, balanced chains (`{1, 42161, 56}`), and blind chronological splits of the 100-record `corpus/`.
- **`intelligence/eval_metrics.py`:** exact `precision_recall_f1`, `balanced_accuracy`, `compute_auroc`, `compute_auprc`, `fpr_at_tpr`, `brier_score`, `expected_calibration_error`, `selective_coverage_metrics`, `wilson_interval`, `paired_bootstrap_test`, `evaluate_trivial_baselines`, `audit_bundle_for_forbidden_family_rules`, `compute_forward_transfer`, `compute_backward_retention`, and `pin_scorecard` / `verify_scorecard_pin`.

---

## Quickstart & Mac Studio Workflow

### Run All v0.5 Tests (CI-Exact Stdlib Mode)
```bash
python3 -B -S -m unittest discover -s intelligence -p 'test_*.py' -v
```

### CLI Commands (`intelligence/cli.py`)
```bash
# Assess a blind SignalObservation strictly as of cutoff timestamp
python3 -B -S -m intelligence.cli assess --input obs.json --as-of 1700000000

# Ingest a dated or undated research document (undated -> temporal_gate_blocked=True)
python3 -B -S -m intelligence.cli ingest-research \
  --title "Vault Rounding Analysis" \
  --source-type public_disclosure \
  --content-file advisory.txt \
  --publication-time 1690000000

# Verify immutable model bundle & audit chain integrity (non-zero exit if tampered)
python3 -B -S -m intelligence.cli verify-bundle --bundle-dir ./bundles --bundle-id bundle-v1

# Inspect 3-tier LLM availability & honest provenance (zero outbound paid calls)
python3 -B -S -m intelligence.cli llm-status

# Print local Apple Silicon Mac Studio operational setup guide
python3 -B -S -m intelligence.cli mac-studio-guide

# Run blind continual-learning evaluation (fast smoke or full)
python3 -B -S -m intelligence.cli evaluate --fast --output eval.json --markdown eval.md
```

### Reproduce a published scorecard

The fast smoke run covers two held-out families, 200 bootstrap resamples, and one continual condition. For the six-family benchmark in PR #16, use the full profile and its independently recorded seed-42 pin from commit `86190a1`.

```bash
python3 -B -S -m intelligence.cli evaluate --seed 42 --output full.json --markdown full.md
python3 -B -S -m intelligence.cli verify-scorecard --input full.json \
  --expected-sha256 e0437ea2ee1c1702ac0e2ee9c586a901420700190710c494899d6dd4e84be7e3
```

Verification checks the semantic digest and reruns the recorded profile and seed against the local corpus. Only top-level `runtime_ms` can vary. A digest mismatch, different replay, or failed anti-leakage audit exits nonzero. For a new experiment, omit `--expected-sha256` to test local reproducibility alone. Use a trusted external pin to confirm the intended run.

The full run reproduced 33.3% mean recall across six held-out behavioral reconstructions. The separate 2024–25 historical probe had on-chain pointers for only one of 34 cases. Its coverage measures how often the system gave an answer. It cannot establish live detection accuracy.

### Package Layout
`contracts.py`, `features.py`, `statistical.py`, `graph_intel.py`, `temporal.py`, `llm_router.py`, `deterministic.py`, `verifier.py`, `disagreement.py`, `research.py`, `memory.py`, `model_registry.py`, `learning_loop.py`, `pipeline.py`, `eval_dataset.py`, `eval_metrics.py`, `cli.py`, and corresponding `test_*.py` suites.
