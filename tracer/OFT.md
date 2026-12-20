# Native OFT source events

For an already traced historical native payment, supply a reviewed deployment registry in JSON. Use integer chainId, fromBlock and throughBlock, native ticker asset, lowercase address for the native Stargate V2 pool, lowercase messaging for TokenMessaging, ISO date retrieved and HTTPS source, abiSource, feeSource and messagingSource. Verify the deployment and block range before using it. The tool uses these links as provenance only.

Run from the repository root. Set SEED, NETWORK, CUTOFF, HISTORY, POLICY and REMAINING to the seed transaction hash, numeric network ID, last historical block, existing trace tape, registry file and remaining request budget after earlier captures. Choose fresh output paths.

```sh
python3 tracer/cli.py --tx "$SEED" --chain "$NETWORK" --through "$CUTOFF" --replay "$HISTORY" --out initial
python3 tracer/oft_records.py initial/report.json "$POLICY" --capture source-tape --limit "$REMAINING"
python3 tracer/cli.py --tx "$SEED" --chain "$NETWORK" --through "$CUTOFF" --replay "$HISTORY" --native-bridge "$POLICY" source-tape --out reviewed
```

Only the middle command reads public historical records. Use the same recipient and scope flags in both trace commands. Keep all outputs private. A tape with missing evidence yields an abstention. Skip acquisition to reuse a saved tape.

The reader checks a direct positive payment, the matching successful transaction, receipt, header and OFTSent log, and the available execution tree. Only identical event facts on dRPC and SQD qualify. The root pays amountSentLD plus any gross native messaging payment to the registry service. Gas is separate. SQD supplies the fee path. Forwarded amounts within that subtree are never added again. Possible payer returns, competing payments, gaps, duplicates, prior expansion of the pool and unsupported executions abstain. The caller must supply trustworthy registry data. Coverage depends on the providers returning the relevant records. There is no independent execution proof.

terminalEvents contains source observations only. Each ID uses chainId, tx and location. nativeBridgeReview reports the gross split, any visible returns, other native transfers and sensitivity to the fee order. The default credits the event first up to the traced amount and then the messaging payment. A fee-first amount is also reported. These are accounting choices, with no coin-level attribution. The source word amountReceivedLD is retained for audit only. No destination or completion is inferred. Existing terminal balances are unchanged. Never add event amounts to address totals.
