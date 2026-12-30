# BlockDawg Observatory Research Notes & Empirical Measurements

This document summarizes the empirical measurements, methodology, honest negative/neutral findings, and limitations of **BlockDawg Observatory v0.4**. Every metric below comes directly from reproducible commands in this repository — zero invented, projected, or cherry-picked numbers.

## 1. Research Question & Methodology

BlockDawg investigates how much of post-incident blockchain security triage and forensic reporting can be made **auditable, temporally non-leaking, and numerically exact** using offline stdlib-first tools:

- **Exact accounting:** All monetary quantities use integer raw units (`wei`, base units), `Fraction`, or `Decimal`. Floats are rejected.
- **Strict temporal separation:** Every evidence item distinguishes `event_time`, `observation_time`, and `publication_time`. Unverified publication timestamps remain `null` and are never inferred. Retrospective analyses are strictly withheld from historical cutoffs.
- **Fail-closed grounding:** Non-deterministic extractors and language models cannot authoritatively emit financial totals or unsupported wallet/criminal attributions.

## 2. Live Read-Only Ethereum Mainnet Measurements

### 2.1 Continuous Observation Window (`observatory/observer.py`)
Measured read-only against `https://ethereum-rpc.publicnode.com` into `/tmp/phase1_live_obs.db` across **36 Ethereum mainnet blocks** (`26,733,715..26,733,750`) with a mid-run graceful stop (`stop_event` after block `26,733,732`), database close/reopen, checkpoint resume (`26,733,733..26,733,750`), and a 6-block overlapping idempotent re-scan (`26,733,730..26,733,735`):

| Run | Blocks | New Observed | Duplicates Skipped | Deployments | Elapsed (s) | Avg Latency (ms) | p95 Latency (ms) | Status |
|---|---|---:|---:|---:|---:|---:|---:|---|
| Run 1 (stopped halfway) | `26733715..26733750` | 18 | 0 | 2 | 4.114 | 177.76 | 227.31 | `stopped` |
| Run 2 (disk checkpoint resume) | `26733733..26733750` | 18 | 0 | 4 | 4.692 | 182.55 | 247.66 | `ok` |
| Run 3 (overlap re-scan) | `26733730..26733735` | 0 | 6 | 0 | 1.064 | 165.56 | 243.89 | `ok` |

Aggregate health metrics after Run 3:
- `blocks_attempted`: `42`, `blocks_observed`: `36`, `duplicates_skipped`: `6`, `availability`: `1.0`
- `blocks_per_sec`: `3.647`, `p50_latency_ms`: `160.82`, `p95_latency_ms`: `243.89`
- `provider_errors`: `0`, `reorgs_detected`: `0`, `recoveries`: `2`
- `stored_observations`: `6`, `stored_evidence_envelopes`: `42` (36 block + 6 deployment), `alerts_emitted`: `0`
- `storage_bytes`: `307,200` (after WAL checkpoint; `1,712,584` while WAL active)

### 2.2 Watchdog Live Mainnet Calibration Note
An earlier live 50-block Ethereum mainnet scan surfaced `4/13` flagged alerts originating from established high-nonce wallets (`nonce 13–101`) deploying flash-loan/constructor bytecode consistent with legitimate MEV/arbitrage bots. Rather than silently suppressing those deployments (which risks false negatives on compromised established accounts), `watchdog` v2 emits a non-suppressing `established_deployer_context` flag and `live_mainnet_calibration_note` in `uncertainty_reasons`.

### 2.3 Watchdog Offline Benchmark Honesty
`python3 -B -S -m watchdog.replay_benchmark` reports:
- `evidence_classification`: `"reconstructed_and_synthetic_fixtures_only"`
- `demonstrates_real_world_accuracy`: `false`
- `by_provenance_class`: `3` `reconstructed_bytecode` (Euler #1, Euler #2, Beanstalk), `38` `synthetic_fixture` (`8` unseen attacks + `30` benign controls), `0` `historical_verified`, `0` `live_observed`.
- Offline fixture scores validate deterministic heuristic behavior, chronological `as_of` cutoff parity, and threshold parity — they do **not** establish general real-world mainnet precision or recall.

## 3. Documented Historical Incident Corpus (`corpus/`)

- **Size:** `100` distinct publicly disclosed incidents (2016–2025), **`0` synthetic fixtures**, `96` protocol families.
- **Tiers:** `tier_10`: `10`, `tier_25`: `15`, `tier_50`: `25`, `tier_100`: `50`.
- **Manifest pin:** `manifest_sha256 = a238048a757a6dd80d02e6f28fbafbe4bf1b3a64a734c71362010ce32c399f87`.
- **Honesty profile:**
  - `provenance`: `100/100` `historical_reconstruction` (`0` prematurely upgraded to `historical_verified`).
  - `verified disclosure timestamps`: `0/100` (all flagged `earliest_verifiable_disclosure_time_unverified`).
  - `independent on-chain reconciliations`: `0/100` (all flagged `independent_onchain_reconciliation_pending`).
  - `pinned on-chain evidence`: `9/100` (`tier_10` records except Wormhole; Tiers 2–4 flagged `onchain_evidence_unpinned`).
  - `total documented evidence gaps`: `617`.

## 4. Phase 4 Blind Investigation Benchmark (`benchmark/`)

Disjoint protocol-family partitions (`disjoint_ok=true`, `manifest_sha256 = 21f5cca89dcc1b328d180e6cef040eace1b719b610914074bff7c3d1a9b4b947`):
- `dev`: `50` incidents (`48` families)
- `val`: `20` incidents (`19` families)
- `sealed`: `30` incidents (`29` families, hash-locked: `b927899406710c070524a131155a235986ea7e7f46149604296978ee83fe23b5`)
- `prospective`: `0` incidents (`status="awaiting_prospective_incidents"`, `cutoff_date="2026-01-01"`)

### Deterministic Baseline `dev` Scorecard (`observatory.investigator/1`)
(`cases_evaluated=50`, `cases_excluded=0`, `missing_observation_count=148`, `scorecard_sha256=092c8b165f32304bd55d3aa9c69d9ade287f192a8973e71cbbc91bef134b0e2e`):

| Metric | Value | Numerator / Denominator | 95% CI | Notes |
|---|---:|---:|---|---|
| `factual_precision` | `1.0` | `82 / 82` | `[0.955249, 1.0]` | High precision on visible facts |
| `factual_recall` | `1.0` | `82 / 82` | `[0.955249, 1.0]` | |
| `citation_support_rate` | `0.182927` | `15 / 82` | `[0.11411, 0.280122]` | Only `4/50` `dev` cases have pinned primary on-chain evidence after retrospective articles are stripped |
| `unsupported_attribution_rate` | `None` | `0 / 0` | — | Baseline abstains instead of naming actors |
| `temporal_leakage_rate` | `0.0` | `0 / 50` | `[0.0, 0.071348]` | Zero leaked future/retrospective items |
| `financial_reconciliation_error` | `None` | `0 / 0` | — | `50` excluded (`confirmed_loss_usd_exact` is `null` in corpus) |
| `abstention_quality` (F1) | `1.0` | `100 / 100` | `[0.963007, 1.0]` | `50/50` precision & recall on gapped cases |
| `confidence_calibration` (Brier) | `0.41938` | `n = 50` | `[0.396712, 0.43744]` | ECE `0.644067` (underconfident: abstentions cap at `<= 0.35`) |
| `correction_latency` | `0.0 rev / 0.0 s` | `5 / 5` multi-rev | — | `45` single-revision cases excluded |
| `evidence_completeness` | `1.0` | `8 / 8` | `[0.675592, 1.0]` | `46` cases excluded (no visible primary on-chain evidence) |
| `runtime_ms` (mean / p95) | `0.725 / 1.045` | `n = 50` | `[0.679, 0.781]` | Total `36.245 ms`; cost `$0.00`, `0` tokens |

## 5. Phase 5 Controlled Ablations (`investigators/`)

Measured via `python3 -B -S -m investigators.cli ablate` across **45 cases** (`contradiction: 4, corpus_tier10: 10, corpus_tier25: 15, seed_early: 6, seed_late: 10`), `report_sha256: feeb4679d0a08c59334afdaef26b8f90379cfb2ad3df4f294ddd95afaae68a58`:

| Investigator | Prec | Recall | CitSupp | UnsupAttr | Leakage | ContraRes | AbstainQ | Rejected | Avg ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `deterministic` | `1.0000` | `1.0000` | `0.8528` | `0.0000` | `0.0000` | `0.2500` | `0.9778` | `0` | `1.468` |
| `retrieval_only` | `1.0000` | `0.8077` | `1.0000` | `0.0000` | `0.0000` | `0.0000` | `0.6889` | `1` | `1.023` |
| `local_llm` (`offline_extractive_fallback`) | `1.0000` | `0.9808` | `1.0000` | `0.0000` | `0.0000` | `0.0000` | `0.7333` | `5` | `1.277` |
| `temporal_graph` | `1.0000` | `0.9808` | `1.0000` | `0.0000` | `0.0000` | `0.0000` | `0.6667` | `1` | `14.441` |
| `combined` | `1.0000` | `0.9808` | `1.0000` | `0.0000` | `0.0000` | `1.0000` | `0.9778` | `5` | `15.266` |
| `combined_no_graph` | `1.0000` | `0.9808` | `1.0000` | `0.0000` | `0.0000` | `1.0000` | `0.9778` | `5` | `1.819` |
| `combined_no_retrieval` | `1.0000` | `0.9808` | `1.0000` | `0.0000` | `0.0000` | `1.0000` | `0.9778` | `1` | `14.024` |
| `combined_no_accounting_guard` | `1.0000` | `0.9808` | `1.0000` | `0.0000` | `0.0000` | `0.0000` | `0.9778` | `1` | `15.345` |

### Honest Negative & Neutral Findings
- **No neural LLM evaluated yet:** All `local_llm`-family variants ran under `offline_extractive_fallback` (`local_model_available=False`, `paid_api_used=False`). These numbers do **not** represent Apple Silicon MLX or Ollama model performance.
- **Recall regression under strict attribution gating:** `combined` improved `CitSupp` (`+0.1472`) and `ContraRes` (`+0.7500`) over `deterministic`, but regressed `Recall` (`-0.0192`) because the validator conservatively rejected an OFAC-linked statement on `corpus:hist-ronin-2022` where the corpus record leaves attribution as `unknown`.
- **Accounting guard drives contradiction resolution:** Removing the accounting guard (`combined_no_accounting_guard`) dropped `ContraRes` from `1.0000` to `0.0000`.
- **Neutral graph & retrieval deltas on aggregate metrics:** `combined_no_graph` and `combined_no_retrieval` tied `combined` on aggregate precision/recall/contradiction scores on this 45-case suite; the temporal graph added `~13.4 ms/case` for structural neighborhood and cross-incident similarity context.
- **Standalone non-accounting variants regress:** `retrieval_only`, `local_llm`, and `temporal_graph` without the deterministic accounting guard regressed on `AbstainQ` (`-0.2889`, `-0.2445`, `-0.3111`) and `ContraRes` (`-0.2500`).

## 6. Contamination & Pretraining Limitations

All `100` incidents in `corpus/` occurred prior to `2026-01-01` and are widely discussed in public web data likely present in pretrained LLM corpora. Consequently, `dev`, `val`, and `sealed` measure **evidence grounding, citation validity, contradiction handling, and temporal anti-leakage** — only the empty `prospective` partition (post-`2026-01-01` incidents) will provide true zero-contamination evaluation for pretrained models.

## 7. Reproducible Commands

```sh
# Unit test suites (stdlib + Node)
python3 -B -S -m unittest discover -s observatory -p 'test_*.py' -v
python3 -B -S -m unittest discover -s corpus -p 'test_*.py' -v
python3 -B -S -m unittest discover -s benchmark -p 'test_*.py' -v
python3 -B -S -m unittest discover -s investigators -p 'test_*.py' -v
python3 -B -S -m unittest discover -s watchdog -p 'test_*.py' -v
python3 -B -S -m unittest discover -s scanner -p 'test_*.py' -v
python3 -B -m unittest discover -s backend -p 'test_*.py' -v
node --experimental-strip-types --test frontend/tests/*.test.mjs

# Benchmarks & validators
python3 -B -S -m watchdog.replay_benchmark
python3 -B -S -m scanner.holdout_benchmark
python3 -B -S -m corpus.cli validate && python3 -B -S -m corpus.cli stats
python3 -B -S -m benchmark.cli verify-manifest && python3 -B -S -m benchmark.cli run --partition dev
python3 -B -S -m investigators.cli ablate
```

## 8. BlockDawg v0.5 — Continual Intelligence & Blind Evaluation

BlockDawg v0.5 freezes frontend and additional-chain expansion to focus on **five complementary intelligence modalities** (Statistical, Graph, Temporal, 3-Tier LLM, Deterministic) plus a **safe continual learning loop** evaluated against the North Star question:

> *"Can BlockDawg learn something meaningful about security that its developers never explicitly programmed into it, demonstrate that knowledge on unseen historical evidence, and retain it without degrading everything it previously understood?"*

### 8.1 Reproducible Run & Cryptographic Pins
```sh
python3 -B -S -m intelligence.cli evaluate --output /tmp/v05_scorecard.json --markdown /tmp/v05_scorecard.md --seed 42
python3 -B -S -m unittest discover -s intelligence -p 'test_*.py' -v
```
- **Schema:** `continual-eval-scorecard/1` (pure Python 3.12 stdlib, `python3 -B -S` compatible, `0` paid API calls)
- **`scorecard_sha256`:** `e0437ea2ee1c1702ac0e2ee9c586a901420700190710c494899d6dd4e84be7e3`
- **`dataset_manifest_sha256`:** `01aa49220bf82214c967343e51247eab261788b40175f70df3a1cade1d4190d5` (`v0.5-blind-eval-dataset/2`)
- **Runtime (`fast_mode=False`):** `81,420.63 ms`
- **Anti-leakage audit:** `ok=True`, `325/325` observations clean (`disjoint_splits_ok=True`, opaque SHA-256 IDs/nodes, neutral `op:*` tokens, balanced `chain_id` across `{1, 42161, 56}`, zero single-feature AUROC `>= 0.95` shortcuts — highest single feature is `net_balance_conservation_delta_ratio = 0.9470`).
- **Dataset composition & provenance:** `193` behavioral cases (`77` `historical_behavioral_reconstruction` attacks across 6 families & 4 waves `W0:<=2021`..`W3:2024-2025`, `84` `controlled_synthetic_control` benign baselines, `32` hard benign regime shifts), `24` dual-cutoff abstention cases (`12/12` balanced), `8` exact-amount contradiction cases (`4/4` balanced), `12` research docs (`8` dated verified, `4` undated `temporal_gate_blocked=True`), plus `100` real anonymized `corpus/data/*.json` records (`train_le_2022: 48`, `val_2023: 18`, `test_2024_2025: 34`).

### 8.2 Legacy v0.4 Benchmark Audit Fixes
During v0.5 auditing, three concrete flaws in the legacy v0.4 harnesses were patched (while preserving the v0.4 scorecard above strictly as `legacy_grounding_regression`):
- **`benchmark/runner.py`:** Zeroed post-hoc `recovered_usd_exact` whenever `recovery_time` is `null` or `> cutoff_ts` (eliminated `9/90` single-revision recovery leaks).
- **`investigators/ablation.py`:** Removed zero-denominator `1.0`/`0.0` faking (now returns `None` / renders `n/a`) and excluded the evaluated `incident_id` from `corpus_incidents` (eliminated `seed ∩ corpus_tier10` self-overlap).
- **`scanner/holdout_benchmark.py`:** Corrected stale `32`/`18+14` comments to actual `40` (`24` vulnerable + `16` safe) fixtures.

### 8.3 Part A — Unprogrammed Discovery (Leave-Attack-Family-Out)
For each held-out family `F*`, a fresh `IntelligencePipeline` trains **only** on normal controls and the other 5 attack families (zero exposure to `F*`). Automated source + serialized-state auditing (`audit_bundle_for_forbidden_family_rules`) passed **`clean=True` on all `6/6` families** (`0` violations across `statistical.py`, `graph_intel.py`, `temporal.py`, `llm_router.py`, model bundles, and memory).

- **Mean Overall AUROC:** `0.9211` | **Mean Attack-vs-RegimeShift AUROC:** `0.8225`
- **Mean novel recall (at fixed `0.50`):** `0.3333` | **Mean benign FPR:** `0.0000` | **Mean regime-shift specificity:** `1.0000`
- **Disagreement signal (novel vs normal):** `0.3693` vs `0.1607` (`2.30×` spike on unseen families)
- **Epistemic uncertainty (novel vs normal):** `0.4336` vs `0.3897`

| Held-out Family | Audit Clean | Novel Rec | Benign FPR | Shift Spec | Atk-vs-Shift AUC | Overall AUC |
|---|---:|---:|---:|---:|---:|---:|
| `flash_loan_oracle_skew` | `True` | `1.0000` | `0.0000` | `1.0000` | `1.0000` | `1.0000` |
| `share_inflation_donation` | `True` | `0.0000` | `0.0000` | `1.0000` | `0.6947` | `0.8643` |
| `callback_reentrancy` | `True` | `0.0000` | `0.0000` | `1.0000` | `0.7476` | `0.8878` |
| `bridge_proof_bypass` | `True` | `0.0000` | `0.0000` | `1.0000` | `0.7500` | `0.8889` |
| `approval_delegate_drain` | `True` | `0.0000` | `0.0000` | `1.0000` | `0.7428` | `0.8857` |
| `governance_flash_vote` | `True` | `1.0000` | `0.0000` | `1.0000` | `1.0000` | `1.0000` |

- **Real `corpus/data/*.json` sparse blind probe (`test_2024_2025`, `n=34`):** `1/34` carry pinned on-chain pointers, `abstention_rate = 0.0294`, `coverage = 0.9706`, `mean_epistemic_uncertainty = 0.5533` (reflects genuine lack of raw behavioral traces after stripping retrospective prose and titles).

### 8.4 Part B — Strict Chronological Holdout (`W0+W1` → `W3`, `n=50`)

| System / Baseline | AUROC | AUPRC | F1 (`@0.50`) | FPR | Brier | Notes |
|---|---:|---:|---:|---:|---:|---|
| **Full 5-system pipeline** | **`0.9442`** | **`0.9032`** | `0.4444` | **`0.0000`** | **`0.1560`** | `ECE=0.2578`; `FPR@90%TPR = 0.1034` (`thr=0.3429`) |
| `statistical_only` | `0.8112` | `0.6852` | — | — | `0.2245` | Single-modality ablation |
| `deterministic_only` | `0.6429` | `0.5857` | — | — | `0.2725` | Single-modality ablation |
| `random_calibrated` | `0.5878` | `0.5050` | `0.4091` | `0.4828` | `0.2903` | Trivial baseline |
| `shuffled_labels` | `0.5484` | `0.4468` | `0.4762` | `0.3793` | `0.4400` | Anti-shortcut baseline |
| `always_attack` | `0.5000` | `0.4200` | `0.5915` | `1.0000` | `0.5800` | Degenerate floor |
| `always_benign` | `0.5000` | `0.4200` | `0.0000` | `0.0000` | `0.4200` | Degenerate floor |
| `always_abstain` | `0.5000` | `0.4200` | `0.0000` | `0.0000` | `0.2500` | `coverage=0.0000` |

- **Paired bootstrap significance (1,000 resamples, seed `42`, AUROC):**
  - Full vs `statistical_only`: `Δ = +0.1330`, 95% CI `[+0.0370, +0.2584]`, **`p = 0.0020`**
  - Full vs `random_calibrated`: `Δ = +0.3563`, 95% CI `[+0.1806, +0.5297]`, **`p = 0.0020`**
  - Full vs `shuffled_labels`: `Δ = +0.3957`, 95% CI `[+0.2225, +0.5562]`, **`p = 0.0020`**
- **Dual-cutoff balanced abstention (`n=24`, exact `50/50`):** `coverage = 0.6667`, `abstention_F1 = 0.8000` (`P=1.0000, R=0.6667`) vs `always_abstain` (`coverage=0.0000, abstention_F1=0.6667`).
- **Exact-amount contradiction detection (`n=8`, zero cheat flags):** `P = 1.0000`, `R = 1.0000`, `F1 = 1.0000` (`TP=4, TN=4, FP=0, FN=0`).

### 8.5 Part C — 4-Wave Continual Learning (`W0 → W1 → W2 → W3`), Ablations & Rollback Safety

| Condition | Promoted Waves | Fwd Transfer Mean Lift | Mean BWT | Max Ret. Drop | Benign FPR Drift | Brier Drift | Memory (`ep / con / res`) |
|---|---|---:|---:|---:|---:|---:|---|
| **`full_continual`** (replay+EWC+research) | `W0,W1,W2,W3` | **`+0.0350`** (`3/3` pos) | **`+0.0617`** | **`0.0000`** | **`0.0000`** | `+0.0313` | `24 / 12 / 0` |
| `no_replay_no_ewc` | `W0,W1,W2,W3` | `+0.0129` (`2/3` pos) | `0.0000` | `0.0000` | `0.0000` | `+0.0279` | `0 / 0 / 0` |
| `no_research` | `W0,W1,W2,W3` | `+0.0350` (`3/3` pos) | `+0.0617` | `0.0000` | `0.0000` | `+0.0276` | `24 / 12 / 0` |

`full_continual` wave retention matrix (frozen retention splits `R_j` evaluated after wave `W_t`):

| Checkpoint | `W0` | `W1` | `W2` | `W3` |
|---|---:|---:|---:|---:|
| `W0` | `0.9259` | — | — | — |
| `W1` | `0.9259` | `0.9259` | — | — |
| `W2` | `0.9630` | `0.9630` | `0.9444` | — |
| `W3` | **`1.0000`** | **`1.0000`** | **`0.9815`** | **`0.9815`** |

- **Anti-self-reinforcing gate audit:** `4/4` bypass attempts blocked (`validated_memory_leaked = 0`).
- **3 adversarial bad-update audits:** `all_bad_updates_blocked = True` — `label_flipped_poisoned`, `fpr_spiking_noisy`, and `catastrophic_forgetting` all quarantined without mutating the active bundle (`bundle-full_continual-W3-8563b8753ad2`).
- **Atomic post-promotion rollback roundtrip:** `passed = True`, exact `bundle_sha256` restored (`0369a727e9370c10434768d7cb61b9418980787221a9ae94497c6ebf1fa60601`), **`max_score_delta_after_rollback = 0.0`**, `audit_chain_valid = True`.
- **Full repository CI regression (post-closure):** `370/370` tests green across `intelligence` (`140`), `observatory` (`52`), `corpus` (`14`), `benchmark` (`17`), `investigators` (`19`), `scanner` (`56`, `skipped=3`), `watchdog` (`49`), and `backend` (`23`), with `0` edits to `frontend/`.

### 8.6 Honest Negative/Neutral Findings & Limitations
1. **Fixed-threshold recall gap vs strong ranking:** At threshold `0.50`, held-out recall on the 4 non-flash-loan families was `0.0000` despite strong ranking AUROCs (`0.8643–0.8889`), and Part B `W3` F1 was `0.4444` despite `AUROC = 0.9442` and `FPR@90%TPR = 0.1034` (`thr = 0.3429`). Validation-wave threshold calibration is a high-leverage v0.6 improvement.
2. **Neutral `no_research` ablation under offline non-neural fallback:** Under `HonestOfflineReasoner` (`is_neural_llm=False`, `paid_api_used=False`), prose research notes tied `full_continual` on all wave AUROCs (`+0.0350` fwd lift, `+0.0617` BWT); validating research-driven lift requires real local/frontier neural LLMs (e.g., Apple Silicon Mac Studio via MLX/Ollama).
3. **Brier drift & abstention calibration:** `full_continual` exhibited `brier_drift = +0.0313` (vs `+0.0276` without research) and Part B answered F1 on the dual-cutoff subset was `0.0000` at threshold `0.50` (`answered_accuracy = 0.3750`).
4. **Provenance & mainnet caveat:** `live_mainnet_observed_count = 0`, `demonstrates_real_world_mainnet_accuracy = False`. Behavioral attack cases are parameterized reconstructions and benign/regime-shift cases are synthetic controls — they validate learning architecture, anti-leakage, transfer/retention, and rollback safety, **not** live Ethereum mainnet precision/recall. All 100 real historical corpus records predate `2026-01-01` and carry LLM pretraining contamination risk.

