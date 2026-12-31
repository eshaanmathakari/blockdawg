# BlockDawg forensic showcase and evidence viewer

Run locally with Node 22.18+ from this directory.

```sh
npm ci --ignore-scripts --no-audit --no-fund
node --experimental-strip-types --test tests/*.test.mjs
NEXT_TELEMETRY_DISABLED=1 npm run build
NEXT_TELEMETRY_DISABLED=1 node node_modules/next/dist/bin/next start --hostname 127.0.0.1 --port 3000
```

1. Open [the showcase](http://127.0.0.1:3000/). The Replay Arena snapshot contains fixed project figures. The browser does not recompute those benchmarks.
2. Choose **Explore demo** for a small, fictional chain 31337 report. It includes an illustrative example.org citation. In this example, 100 selected units and 100 other units fund a transfer of 60. FIFO assigns 60 selected units to that payment and proportional Haircut assigns 30.
3. Open [Evidence](http://127.0.0.1:3000/evidence) and choose a local JSON file. Web Crypto needs localhost or a secure context. File reading and verification run in the browser, without an upload, backend, API key or wallet. Following a citation or transaction link opens an external website. Only follow links you trust.

## Make a dual report

With Python 3.12 and an existing pinned historical ETH slice, run these commands from the repository root. Use new output paths outside Git. See [Arena instructions](../tracer/ARENA.md) for the producer workflow.

```sh
python3 -B -S -m tracer.protocol_labels --out /tmp/arena-labels.json
python3 -B -S -m tracer.dual_accounting \
  --slice /tmp/slice.json.gz --labels /tmp/arena-labels.json \
  --asset ETH --haircut-mode scaled --out /tmp/dual.json
```

Choose `/tmp/dual.json` in the viewer. Compare destination amounts, expand a coverage gap or filter transfers by hash or address. Deltas are Haircut minus FIFO in raw units. Multiple hops can carry the same principal. Summing edge amounts would count it repeatedly.

## Review a transfer selection

Open a dual report in [Evidence](http://127.0.0.1:3000/evidence). The [existing synthetic example](http://127.0.0.1:3000/evidence?demo=1) also exercises the inspector.

- Choose **Inspect transfers** from a destination or coverage gap. This searches both endpoints for that address and excludes transaction hashes. Use **Inspect sender** or **Inspect recipient** to follow another account. Each pivot clears the previous filters.
- Narrow the results by sender, recipient, hop or disagreement between FIFO and Haircut. Hop bars count transfers before the hop filter. The summary counts unique transaction hashes separately.
- **Export matches as JSON** includes all matching pages, raw amounts, source report and slice references, filter text and the synthetic flag. Keep exports private. A selection is a derived review copy, cannot be verified as an original report and does not establish ownership. Retain the original report for independent review.

## What the browser can verify

The worker recomputes SHA-256 over the producer's sorted, compact, ASCII-escaped JSON projection. A matching embedded digest checks integrity only. Anyone able to alter the file can also replace its digest. Check the full digest against a separately trusted record. References to other files, including a slice, remain unverified.

| Format | Digest scope | Other checks and limits |
| --- | --- | --- |
| `dual-trace-report/1` | All fields except `reportSha256` | Exact BigInt rational checks of both terminal sums, account breakdowns, shares and principal conservation across reported gaps. The viewer checks duplicated edge lists agree. It does not rerun the allocation algorithm. |
| `real-hack-scorecard/1` | Excludes `scorecardSha256` and `reproduceCommand` | Checks ratios and totals. Compare overall and non-circular metrics. Use the supplied sample of up to 30 edges for manual review. Its selection and the underlying references cannot be verified from this file alone. |
| `arena-scorecard/1` | Stable aggregate and entries under `arenaScorecardSha256`. Excludes per-row and total timing, budget outcome and integrity gate result. | Shows reported coverage, cluster recall, circularity and exceptions. The budget itself is covered. Aggregate rows cannot prove the underlying reports. |

Inputs are bounded to 96 MB, 100,000 edges per method, 5,000 terminals per method and 2,000 Arena rows. Tables show up to 50 rows at once. Fractions allow up to 4,096 digits per component, with separate work limits for intermediate denominators and canonical JSON. Exceeding a limit rejects the file. Large files still require memory for decoding and hashing. Earlier packets, ledgers and revisions keep their existing checks and smaller limits.

Percentages are rounded for display. Conservation accounts for the selected amount within each model. It cannot establish complete history, coin provenance or ownership. A wallet residual is a model balance at cutoff. Check the content and date of every citation independently.
