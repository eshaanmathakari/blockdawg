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
