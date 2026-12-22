# Real-Hack Replay Arena

BlockDawg's Real-Hack Replay Arena evaluates historical blockchain tracing against
frozen, real-world exploits using **exact integer/`Fraction` accounting**, **independent
public protocol labels**, and **role-isolated blind answer keys**.

Never commit raw RPC captures, answer-key JSON files, or intermediate run outputs
into this repository. Keep them in `/tmp/` locally or in an external private store.

## Arena Incidents & Standard Windows

| Incident | Date | Primary Scope | Standard Windows | Notes |
|---|---|---|---|---|
| **Ronin Bridge** | Mar 23, 2022 | Ethereum (`ETH`) | `30m` (+150 blocks), `48h` (+14,400 blocks), `full` | 173,600 ETH seed; Tornado Cash Router deposits + OFAC Apr 22 / May 6 intermediate cluster recall |
| **Euler Finance** | Mar 13, 2023 | Ethereum (`ETH`/`WETH`/`DAI`) | `30m`, `48h`, `extended` (recovery through Apr 4, 2023) | DeFi flash-loan exploit with later protocol returns + Tornado deposits |
| **Bybit** | Feb 21, 2025 | Ethereum (`ETH`) | `30m`, `48h`, `extended` (`10d` = +72,000 blocks) | High-value multi-hop laundering via cross-chain routers/services |
| **Binance** | Oct 29, 2026 | Ethereum EVM scope | `30m`, `48h` | Non-EVM chains (BTC, Tron, Solana) are recorded explicitly under `out_of_coverage_chain` |

## End-to-End Local Workflow

Run all commands from the repository root using Python 3.12 (standard library only):

### 1. Export independent public protocol labels

Use only verified, public protocol/service contracts with primary `https://` citations
and dates — never law-enforcement or answer-key lists:

```sh
python3 -B -S -m tracer.protocol_labels --out /tmp/arena-labels.json
```

### 2. Capture pinned historical slices (outside Git)

For Ronin's dedicated capture script:

```sh
python3 -B -S -m tracer.ronin_capture \
  --from-block 14442000 --to-block 15305000 \
  --actions txlist,txlistinternal --max-hops 6 --max-addresses 300 \
  --min-expand-wei 10000000000000000 \
  --out /tmp/arena-slices/ronin-full.json.gz
```

For standard Replay Arena windows (`30m`, `48h`, `extended`):

```sh
python3 -B -S -m tracer.arena_capture \
  --incident bybit-2025 \
  --seed-tx 0xb61413c495fdad6114a7aa863a00b2e3c28945979a10885b12b30316ea9f072c \
  --seed-address 0x47666fab8bd0ac7003bce3f5c3585383f09486e2 \
  --window 48h \
  --out /tmp/arena-slices/bybit-48h.json.gz
```

Every capture logs `providerProvenance` and `unservedAccounts` so RPC timeouts,
archive limits, or `offset=10000` truncations are never silently disguised as zero
activity.

### 3. Run side-by-side FIFO + Haircut accounting

```sh
python3 -B -S -m tracer.dual_accounting \
  --slice /tmp/arena-slices/ronin-full.json.gz \
  --labels /tmp/arena-labels.json \
  --asset ETH \
  --haircut-mode exact \
  --out /tmp/arena-reports/ronin-full-dual.json
```

Use `--haircut-mode scaled` for dense high-volume graphs (50k–100k+ transactions):
it uses fixed-precision exact integer sub-wei scaling (`10^-36 ETH`, zero binary
floats) and records any rounding dust explicitly to preserve exact conservation.

### 4. Score against external blind answer keys

Single-incident scoring (`real-hack-scorecard/1`):

```sh
python3 -B -S -m tracer.real_scorecard score \
  --report /tmp/arena-reports/ronin-full-dual.json \
  --key /path/to/external-keys/ronin-2022.key.json \
  --out /tmp/arena-reports/ronin-scorecard.json \
  --markdown
```

Multi-incident Arena scoring (`arena-scorecard/1`):

```sh
python3 -B -S -m tracer.arena_runner \
  --manifest /tmp/arena-manifest.json \
  --keys-dir /path/to/external-keys \
  --out /tmp/arena-scorecard.json \
  --markdown
```

## Zero-Laptop Blind Answer-Key Setup (GitHub Actions)

To prevent coding agents from peeking at held-out answers — without needing a local
laptop — run [.github/workflows/arena-score.yml](../.github/workflows/arena-score.yml)
in GitHub Actions using either mode:

### Mode A: Repository Secret Bundle (fastest from a phone browser)

1. Package your `*.key.json` files as a JSON file or `.tar.gz`, base64-encode it:
   ```sh
   tar -czf - -C /path/to/keys . | base64 -w 0
   ```
2. Add it as repository secret **`ARENA_ANSWER_KEYS_BUNDLE`** in
   *GitHub → Settings → Secrets and variables → Actions*.
3. Dispatch **Arena Blind Score** from the *Actions* tab.

### Mode B: Separate Private Answer-Key Repository

1. Create a private repository (for example `owner/blockdawg-eval-keys`) holding your
   `answer-key/1` JSON files.
2. Create a fine-grained read-only PAT scoped strictly to that private repo and save
   it as repository secret **`EVAL_KEYS_TOKEN`**.
3. Save `owner/blockdawg-eval-keys` as repository variable **`EVAL_KEYS_REPO`**.
4. Dispatch **Arena Blind Score** (or uncomment the `pull_request` trigger inside
   `.github/workflows/arena-score.yml`).

Both modes extract keys exclusively under `$RUNNER_TEMP/eval-keys`, delete them in
an `if: always()` cleanup step, and write **only aggregate metrics and SHA-256 pins**
to `$GITHUB_STEP_SUMMARY` — raw answer-key addresses are never printed to CI logs.

## Scoring Guarantees

- **Zero unsourced attributions:** `dual_accounting.py` rejects any terminal label
  missing a valid `https://` `source` URL or ISO `date`; `real_scorecard.py` requires
  `falseAttributionCount == 0`.
- **Anti-circularity enforcement:** Scorecards compare `labelSetIds` and `labelSources`
  against the answer key's `keySetId` and `sources`, reporting separate `overall` and
  `nonCircular` metrics and setting `circularLabelsDetected: true` on any overlap.
- **Explicit coverage gaps:** Unaccounted value is never dropped — every wei/unit is
  itemized under `unserved_by_rpc`, `unknown_service`, `still_in_wallet`, `hop_limit`,
  `gas_fees`, or `out_of_coverage_chain`.
- **Content-pinned reproducibility:** Identical slices, reports, and keys produce the
  exact same `sliceSha256`, `reportSha256`, and `scorecardSha256` regardless of local
  file paths.
- **30-edge human audit sample:** Each scorecard exports a deterministic sample of up
  to 30 traced edges seeded from `reportSha256` for manual verification.

## Related Docs

- [README.md](../README.md) — repository overview and test commands
- [tracer/README.md](README.md) — chain-specific diagnostics and packet tools
- [tracer/BACKTEST.md](BACKTEST.md) — earlier bounded historical backtest notes
