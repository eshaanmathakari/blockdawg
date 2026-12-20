# Offline terminal benchmark

Use Python 3.12 from the repository root. This tool makes no network requests.

```sh
python3 -m unittest discover -s tracer -p test_benchmark.py
python3 tracer/benchmark.py panel.json --report sample=report.json --out score.json
```

Before measuring, freeze a JSON object containing a list named `cases`. Keep the sources and a checksum with your private panel. `case()` in test_benchmark.py shows the minimal synthetic input. Supply each incident's original selection rationale, amount, time horizon and any scope exclusions with the panel. Separate previously explored cases from new pilots and reserve untouched cases for blind scoring.

* Each case needs a unique `id`, `chainId`, `source` URL, `split` (development, pilot, holdout), inclusive `cutoff` block, `seed` (tx, location, to, block, asset, raw) and `movements`.
* Each reference needs tx, block, index, location, from, to, asset and raw as in the CLI report. Use lowercase addresses and hashes, a native symbol or exact token contract, and integer raw units. Use outer, log:N or trace:N.M for the movement location. Add category (bridge, exchange, mixer), a source URL for that category and evidence (published for an explicitly cited transaction, ledger for an observation reconstructed using service addresses). Labels must be established externally. Checking the URL format alone cannot authenticate a source.
* Supply one `--report ID=PATH` per case. For a multiple-asset trace use the corresponding asset-specific report. Each movement must be unique across the panel by chain, hash and location. Prepare joint denominators separately if different seeds contribute to the same transfer. A missing report counts as a miss. A missing denominator has null fraction. Conflicts in scope or over-credit fail explicitly.

The output includes a panel SHA-256, per-movement diagnostics, unmatched extra labelled destinations, and two separate scopes. The published subset uses only explicitly cited terminal transfers. The scoped panel includes them alongside ledger observations. Each breaks down by case, split and category. Matching requires exact movement facts, positive successful Confirmed or Probable allocation, and a source-linked terminal holding that asset with the expected category. Same-transaction conversion legs are excluded. Final-edge confidence alone says nothing about earlier hops.

Endpoint recall counts distinct incident, chain, asset, destination and category combinations reached by at least one match. Movement recall counts individual transfers, including partially allocated ones. Material coverage measures credited units divided by gross reference units, separately for each network and asset. Before-classification amounts measure positive allocations even where a source label is absent or wrong. Gross observations can include unrelated activity and exceed the selected principal. None of these ratios proves provenance or measures total loss recovered.

The blank and exact controls exercise scorer arithmetic. The latter copies reference amounts through the matcher and can exceed actual principal. It is never a prediction. Keep real incident panels, results, labels, captures and private notes outside public version control.
