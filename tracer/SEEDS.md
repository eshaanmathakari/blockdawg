# Historical execution credits

Use the usual transaction or address-plus-block CLI, with a historical recipient and an inclusive cutoff. Use the network's native ticker or an explicit token contract. Repeated assets must resolve distinct credits to the same address in the same block.

```sh
python3 tracer/cli.py --chain "$CHAIN" --tx "$HASH" --recipient "$RECIPIENT" \
  --through "$LAST_BLOCK" --live reads --out result
python3 tracer/cli.py --chain "$CHAIN" --tx "$HASH" --recipient "$RECIPIENT" \
  --through "$LAST_BLOCK" --replay reads --out replayed
```

If the execution method is unavailable for an internal native credit, the reader can request the sender's transactions and execution trees in the one historical block from SQD. It binds the selected tree to the RPC transaction, receipt, network, position, block hash and header. Missing evidence, ambiguous credits, duplicate or disconnected paths, failed ancestors, self-payments and zero transfers do not establish principal. Contract creation and delegated operations are not inferred credits.

For native balance-transfer records, retain the address, refundAddress and balance from the execution record. A previous projection lacking those fields requires the complete projection and matching header in the tape. The indexed row can corroborate a credit but its sequence number cannot establish the execution path. A transfer to the same account has no net effect. See [EIP-6780](https://eips.ethereum.org/EIPS/eip-6780) and [SQD EVM data](https://docs.sqd.dev/en/portal/evm/api). Neither an indexed record nor an execution type establishes the purpose of a transfer.

For these anchors see seed.execution in report.json. The movement ID includes chain, transaction and path. An independent receipt check alone does not count as a second observation of the internal value. Historical state fields remain null if unsupported. Missing downstream code stops expansion. A payment to an unresolved account cannot establish a bridge event. Review issues for missing history or disagreement. A report allocates principal by convention and cannot establish coin provenance.
