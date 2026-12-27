# BlockDawg Watchdog

Real-time, zero-dependency (Python 3.12 stdlib only) smart-contract deployment triage and verification pipeline for blue teams. It watches new contract deployments, scores them deterministically from bytecode and on-chain context, and runs deeper funder tracing and state-impact checks only on elevated-risk alerts.

## 4-Layer Architecture

1. **Layer 1 — Ingestion & Data Contracts (`models.py`, `evm_adapter.py`, `sinks.py`)**
   - Immutable frozen dataclasses (`DeploymentEvent`, `BytecodeFeatures`, `RiskSignal`, `TriageVerdict`, `DeepVerification`, `WatchdogAlert`) with canonical SHA-256 digests (`alertSha256`).
   - All monetary values are stored as exact decimal integer strings (wei / raw token units), never floats.
   - `EvmChainAdapter` wraps keyless public RPC failover (`ethereum`, `base`, `arbitrum`, `optimism`, `polygon`, `bsc`) with optional `ALCHEMY_API_KEY` support and URL redaction in error messages.
   - Sinks: `StdoutSink`, `JsonlSink` (`0600` file mode, refuses `.git/` paths), and `WebhookSink` (`https://` only, `dry_run=True` by default).

2. **Layer 2 — Static Bytecode & Heuristic Triage (`bytecode.py`, `registry.py`, `scorer.py`)**
   - Pure-Python linear EVM bytecode walker skipping `PUSH1`–`PUSH32` immediates and stripping Solidity CBOR metadata trailers.
   - Extracts `PUSH20` embedded addresses, `PUSH4` selectors (matched against 15 flash-loan / DEX / token callback signatures), opcode counts (`DELEGATECALL`, `SELFDESTRUCT`, `CREATE`, `CREATE2`, `CALLCODE`), EIP-1167 minimal proxy targets, and ERC-20-like traits.
   - `registry.py` provides cited mainnet high-TVL protocols, risky funders (mixers/bridges), benign factories, and known benign code hashes.
   - `HeuristicDecisionModel` (`blockdawg-heuristic-v1`) produces a clamped `0–100` score mapped to `BENIGN` (`<25`), `WATCH` (`25–49`), `SUSPICIOUS` (`50–74`), or `CRITICAL` (`75–100`), plus a flat `feature_vector` and `feature_sha256`.

3. **Layer 3 — Deep Verification (`deep_verify.py`)**
   - Runs **only** on `SUSPICIOUS` / `CRITICAL` alerts (or when `--deep-all` is set).
   - **Deployer funding trace (1–2 hops):** Queries Routescan's keyless Etherscan-compatible `txlist` + `txlistinternal` API backward before `block_number` and checks hop-1 and hop-2 funders against `lookup_funder()`. Emits `MIXER_FUNDED_DEPLOYER` (+35), `BRIDGE_FUNDED_DEPLOYER` (+15), `SAME_BLOCK_FUND_AND_DEPLOY` (+20), or honest `FUNDER_HISTORY_UNAVAILABLE` (+0) when rate-limited/offline.
   - **Target protocol resolution:** Merges `triage.matched_protocols` with addresses seen in `event.deploy_logs`.
   - **Execution / state-impact check:** Parses ERC-20 `Transfer(address,address,uint256)` logs emitted in the constructor and queries archive RPC `eth_getBalance` across `block_number - 1` → `block_number` for the deployer and created contract. Flags `CONSTRUCTOR_VALUE_EXTRACTION` (+30) on positive deployer ETH gain, high post-deploy contract ETH balance, or non-mint token transfers to the actor.
   - **Optional local `anvil` probe:** When `--run-fork` is passed and `anvil` + `cast` are installed on `PATH`, runs a bounded ephemeral fork probe at `block_number - 1`; otherwise records `"mode": "archive_state_diff"` with exact observed deltas.

4. **Layer 4 — CLI & Replay Benchmark (`cli.py`, `replay_benchmark.py`)**
   - Exposes `scan-blocks`, `inspect-tx`, `watch`, and `replay-eval`.
   - Includes a real historical Ethereum attack deployment benchmark (Euler Finance 2023-03-13 and Beanstalk Farms 2022-04-17) evaluated alongside a real window of normal mainnet blocks.

## Plug-In Interfaces (Multi-Chain & ML)

`watchdog/models.py` defines three runtime-checkable `Protocol`s so new chains, ML models, or alert destinations can plug in without modifying the pipeline:

- `ChainAdapter`: `get_latest_block() -> int` and `get_block_deployments(block_number: int) -> list[DeploymentEvent]` — implement this to add Solana, Move, or L2-specific indexers.
- `Scorer`: `scorer_id: str` and `score(event: DeploymentEvent, features: BytecodeFeatures) -> TriageVerdict` — train a classifier on the flat `triage.feature_vector` logged in JSONL alerts and swap it directly in place of `HeuristicDecisionModel`.
- `AlertSink`: `emit(alert: WatchdogAlert) -> None` — plug in Slack, PagerDuty, SIEM, or Discord delivery.

## CLI Commands

```bash
# Scan a historical block range
python3 -B -S -m watchdog.cli scan-blocks \
  --chain ethereum --from-block 16817990 --to-block 16817996 \
  --min-level WATCH --out /tmp/alerts.jsonl

# Inspect a single contract-creation transaction end-to-end (Stage 1 -> 2 -> 3)
python3 -B -S -m watchdog.cli inspect-tx \
  --chain ethereum \
  --tx 0x725db76cf4bf3bdc72be4f755ed72df4adbc8e4e803c044617cc11e34907ccdc \
  --out /tmp/euler-alert.json

# Watch live head blocks (Ctrl-C for clean shutdown)
python3 -B -S -m watchdog.cli watch \
  --chain ethereum --poll-interval 12 --max-blocks 10 \
  --min-level WATCH --out /tmp/live-alerts.jsonl

# Offline synthetic benchmark (zero network)
python3 -B -S -m watchdog.cli replay-eval

# Live historical attack + normal-block replay benchmark
python3 -B -S -m watchdog.cli replay-eval --live \
  --normal-from 16817960 --normal-to 16817979 \
  --out /tmp/replay-summary.json
```

## Running Tests

All unit tests are 100% deterministic and offline:

```bash
python3 -B -S -m unittest watchdog/test_ingest.py watchdog/test_classifier.py watchdog/test_deep_verify.py -v
```

## Honest Limitations

- **Heuristics are not proofs:** Static bytecode features catch common flash-loan/callback + fresh-deployer patterns early, but novel exploits that omit known callbacks or target unlisted protocols can score low (`BENIGN`/`WATCH`), and legitimate DeFi bots or keepers can trigger false positives.
- **No full exploit synthesis:** Without an external fuzzing/simulation harness (and with `anvil` optional), Stage 3 reports exact observed archive balance deltas and constructor ERC-20 flows rather than claiming to simulate future call transactions.
- **Public indexer coverage:** Routescan's keyless API may rate-limit or omit older/L2 histories; when that happens, `DeepVerifier` records `FUNDER_HISTORY_UNAVAILABLE` (+0) instead of guessing.
- **Contract-creation scope:** Top-level `tx.to == null` deployments are indexed; factory-deployed internal `CREATE`/`CREATE2` contracts are not automatically expanded unless surfaced through `event.is_factory_clone` or trace-enabled adapters.
- **Never commit raw RPC dumps:** Keep benchmark outputs and live alert logs under `/tmp/`.
