# Historical bridge entries

This optional check examines previously observed Ethereum native payments to an unresolved contract stop. It reads historical transactions and receipts. It never submits a transaction or evaluates contract code. It does not follow a bridge.

Prepare a private JSON manifest with chainId 1, lowercase router address in address, inclusive fromBlock and toBlock, retrieved date (YYYY-MM-DD), and HTTPS links in source, historicalSource and eventSource. Verify the protocol address, historical applicability and event ABI externally before using it. The loader checks formatting only. This reader supports the Deposit event with two indexed addresses (vault and asset), raw uint256 amount and dynamic memo string. The ETH asset is the zero address. Use separate capture directories for each network and task. Keep evidence and manifests private.

After running the standard single-seed CLI, point this supplementary reader at its report. Set the HTTP limit to a documented allowance, including chain checks and retries. Declare why the additional calls are needed and account for them separately.

```sh
python3 tracer/bridge_reads.py report/report.json router.json --capture event-tape --limit "$LIMIT" --reason "$REASON"
python3 tracer/cli.py --tx "$SEED" --recipient "$TO" --days "$DAYS" --replay discovery-tape --bridge router.json event-tape --out reviewed
python3 -m unittest discover -s tracer -p test_bridge.py
```

Use the same discovery arguments as the original trace. The second command is offline. It reads sanitized receipt projections alongside the original discovery tape. The receipt projection retains event positions, indexed topics, raw amounts and memo byte counts. It excludes memo content and transaction input. Captures preserve attempt status and raw response digests. They cannot reconstruct excluded fields.

The bridgeReview section itemizes payments. A match requires a successful outer transfer and one agreeing deposit event from the configured emitter with matching transaction, block, position and observed value. Confidence applies to the transfer. A receipt event alone does not establish an independent source or a completed cross-chain transfer. The separately calculated seed share follows the same allocation convention as the report. An address with mixed or incomplete evidence remains unresolved as a whole. Never add its individual matched amount to the unresolved balance. Only wholly supported stops receive a bridge label. When a node is labelled, the entry subtotal is already included in labelled share. No other assets, destinations, internal entries, protocol versions or event layouts are inferred.
