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

For a bounded native-ETH run, use the reviewed seed and recipient for both
windows. Use an empty private checkpoint directory outside the checkout and
keep it for the second run. Commands below use the block-based windows above.

```sh
work=$(mktemp -d /tmp/arena.XXXXXXXX)
python3 -B -S -m tracer.protocol_labels --out "$work/labels.json"
capture() {
  window=$1
  shift
  python3 -B -S -m tracer.arena_capture \
    --incident "$INCIDENT" --seed-tx "$SEED_TX" --seed-address "$RECIPIENT" \
    --window "$window" --actions txlist,txlistinternal \
    --max-addresses 300 --max-hops 10 --max-txs 5000 --min-expand-wei 10000000000000000 \
    --workers 24 --checkpoint-dir "$work/cache" --max-pages 7 --event-checks 6 \
    --index-timeout 24 --index-retries 1 --out "$work/$window.json.gz" "$@" &&
  python3 -B -S -m tracer.dual_accounting --slice "$work/$window.json.gz" \
    --asset ETH --haircut-mode scaled --labels "$work/labels.json" --out "$work/$window-report.json"
}
capture extended
# Set EXTENDED_END to cutoffBlock from the preceding capture.
capture 48h --reuse-through "$EXTENDED_END"
```

- Restart with identical options to rebuild the priority queue from cached successful
  requests. Failed attempts preserve their gap status for offline use only. Add `--offline` to forbid network access. Preserve prior outputs before
  rerunning. Checkpoint misses remain visible and can change a partial slice pin.
  Use `--offline-index` to freeze the Routescan checkpoint while still fetching
  missing receipt, trace and code evidence via dRPC. Full offline takes precedence.
  For exact accounting replay, rerun only the dual command on the original slice.
  `--reuse-through` filters **unsaturated** cached histories with the same start
  block and query settings to the shorter cutoff. Code is checked at the new cutoff.
- Keyless Routescan uses at most two starts per second across workers. Run one
  process at a time and respect the shared 10,000 daily allowance across runs.
  [Routescan publishes these keyless limits per IP](https://docs.routescan.io/plans-and-limits/rate-limits).
  The local per-process ceiling is 9,500 attempts per provider. Retries share
  provider backoff, honor Retry-After, and stop on access refusal or excessive
  cooldown. Workers overlap latency only. CLI HTTP counts include retries and
  speculative reads. `indexRequests` counts logical history reads for visited
  accounts including cache hits and range probes.
- At the offset ceiling (default 10,000), replace a full page with disjoint
  ranges. `--max-pages` counts probes per account and action. Single-block
  saturation or exhaustion leaves a gap. `addressesWithRequestedHistory` counts
  usable index results, never proof of comprehensive history. Internal rows
  without a transaction position borrow a matching transaction index when
  available, otherwise retain the legacy zero fallback. See
  `transactionsMissingIndex` for ordering uncertainty. `index:` locations are
  local occurrence ranks, not verified log or trace paths.
- Queue priority is aggregate observed incoming wei, not attributed principal.
  Non-seed accounts above the distinct-transaction ceiling stop at
  `unknown_service`. Known infrastructure never expands. Below the ceiling,
  bytecode alone does not prevent expansion. Unserved history, address budget
  and below-floor stops have separate reasons within `unserved_by_rpc`.
  `still_in_wallet` denotes a modeled residual including expanded contracts.
  It cannot establish control or inactivity.
- A terminal denotes an observed transfer to a sourced protocol address.
  New native THORChain v4.1.1 records require a matching historical deposit
  method, input prefix and index description or a matched deposit event.
  Payouts, ambiguous directions and contradictory sampled receipts stay in
  `unknown_service`. Counts by operation include all observed traffic. Earlier
  slices without direction metadata retain address-based behavior.
  No destination-chain completion is inferred. Swap hops do not become
  terminals when exported. `--event-checks N` (0–100) records a bounded
  receipt sample for native THORChain deposits and WETH withdrawals, with
  successful call ancestry for internal value. These annotations never create
  new transfers, infer exchanges between assets, or credit a memo as a second
  terminal. The two accounting methods model flows, not coin provenance.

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

### Growing a native history checkpoint

Routescan is the only supported index provider in this checkout. The optional
`--index-providers routescan` explicitly selects it. Other values fail before
any network access. [Blockscout deprecated per-instance APIs](https://docs.blockscout.com/devs/apis).
A keyless Ethereum account preflight returned HTTP 403, so no second endpoint
was attempted and no live failover is offered.

Start with the private work directory and seed variables above. Check the
remaining **shared** daily allowance before each step. Set INDEX_BUDGET to
the available portion for that run, including retry and speculative requests.

```sh
grow() {
  python3 -B -S -m tracer.arena_capture --incident "$INCIDENT" \
    --seed-tx "$SEED_TX" --seed-address "$RECIPIENT" --window extended \
    --actions txlist,txlistinternal --index-providers routescan \
    --index-budget "${INDEX_BUDGET:?set the remaining per-run allowance}" \
    --checkpoint-dir "$work/cache" --max-addresses "$1" --workers 24 \
    --max-hops 10 --max-txs 5000 --max-pages 7 --event-checks 6 \
    --index-timeout 24 --index-retries 1 --out "$work/history-$1.json.gz" \
    > "$work/history-$1.stats.json"
}
INDEX_BUDGET=60 grow 10
# Review history-10.stats.json and remaining quota before increasing the cap.
INDEX_BUDGET=60 grow 20
```

The index budget is per process, not a cross-run quota tracker. Zero allows
cached index reads only. RPC reads have a separate gate. Use `--offline` to
forbid all network access. A provider refusal, persistent throttling after
retries, or five consecutive transient failures stops new starts on that gate.
Check `providerStops`, `httpAttempts`, `cachedReads` and the subset
`cachedFailures`. Counts include unused speculative work. Cache entries retain
provider identity and validate the request key and result digest. Existing
URL-keyed checkpoints remain readable. A live restart can repair transient
failures. Respect refusals and cooldowns before resuming.

Higher-value recipients may preempt completed lower-priority jobs. With a
checkpoint, successful reads can leave memory and be reused from disk later.
The priority queue still commits in deterministic order. Contradictory amounts,
parties, fees or router direction at one explicit execution location leave a
gap. Unlocated transfers retain the existing occurrence fallback. Compare
canonical transfer lists separately from pins, which also bind crawl settings
and provider provenance. Always retain the original slice for exact replay.
