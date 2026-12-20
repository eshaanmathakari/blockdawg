# Historical Ethereum pool evidence

The optional CLI review adds exact internal movements to an existing single-seed trace. It accepts direct native ETH calls to documented pools via a single terminal router. It leaves all original movement amounts and endpoint balances unchanged.

1. Supply a JSON registry with numeric chainId 1, asset ETH, positive inclusive fromBlock and throughBlock, an HTTPS source, an ISO retrieval date in retrieved, a lowercase router address, and pools mapping lowercase pool addresses to positive decimal strings in wei. Check the source documents the service during that period. Use a router with an existing sourced mixer label.
2. From the repository root, use a saved historical report. Reserve an unused share of the incident attempt budget for the read-only capture. Set REMAINING to that integer. The capture uses at most three read methods per batch, with public RPC fallback. Preserve the capture directory.
3. Repeat the original CLI command with its original seed and cutoff, replacing the live directory option with replay, choosing a new output directory and adding the evidence options.

```sh
python3 tracer/pool.py old/report.json registry.json --capture executions --limit "$REMAINING"
python3 tracer/cli.py --tx "$TX" --recipient "$ADDRESS" --days "$DAYS" \
  --replay history --pools registry.json executions --out reviewed
```

One event requires a successful receipt matching the historical block header, the same transaction and position on all execution records, a successful root, one direct successful pool call of the documented denomination and no competing native transfer by the router. Duplicate or gapped execution paths, unsupported operations, discrepancies and missing records abstain. The parser relies on the provider's execution projection for completeness. The capture's header binds the receipt to its block. Older projected traces carry a transaction hash, position and block number but may omit the block hash.

A single complete execution source is Probable. Two agreeing sources are Confirmed. An outer payment alone never raises the tier. Count each covered transaction once across allocation lots. In JSON see terminalEvents for gross raw and credited allocated wei, exact trace location, block hash, provider and source, plus poolReview for abstentions. The Markdown lists evidence links. These records show historical movements into a pool. They do not establish mixing, subsequent disposition or coin provenance. Never add pool amounts to the original terminal totals.
