# Base ETH after a WETH9 withdrawal

This is a narrow offline extension to [Base WETH9 packets](BASE_WETH.md). Review both files first. Use Python 3.11+ with pycryptodome==3.23.0, and a private directory outside Git.

    python3 -B tracer/packet.py --root /private/input --pin "$APPROVED_SHA256" --out /private/result

The approved SHA256 covers the exact bytes of packet.json including all capture pins. Keep the complete WETH9 history and credit selection. Change version to `base-native/1` and add two fields.

* `withdrawal` has `tx` and integer `log` for the single WETH9 Withdrawal event. Require it within the first cutoff. The selected WETH must cover the whole withdrawal under first-out accounting.
* `nativeHistory` has consecutive SHA256 pins for the separate `native/00001.gz` through last projection. Follow the same file limits and Tape envelope as the WETH9 packet. The input root contains packet.json, history and native only.

## Required native records

Use the SQD Base mainnet wallet stream fields and filters in base_native.query, also used by live.stream. Capture the complete interval through the final cutoff. Include direct transaction rows, root traces, callFrom and callTo traces with their linked transactions. Preserve traceAddress, error and action fields. Ignore transactions attached solely to token logs. Only a direct zero-value outer call from the empty-code wallet to WETH9 with one successful matching child at [0] is supported. If other internal movements touch this wallet, hold the review. The withdrawal block must contain no second wallet transaction.

Use Base dRPC read-only historical projections. Retain chain ID and head, and for each wallet transaction retain eth_getTransactionByHash fields hash, chainId, type, nonce, from, to, value, blockNumber, blockHash and transactionIndex. Sender receipts and headers already belong in the WETH9 history. Include incoming receipts and block headers in native history. Use the existing fetch.compact projections plus chainId, nonce and type for transaction objects. No execution payloads are needed.

Include eth_getBalance and empty-code checks at the end of the opening block (first minus one), the block before withdrawal, the withdrawal block and all cutoffs. Include historical transaction counts and block headers at these heights wherever missing from the WETH packet. Code checks are booleans, true means non-empty. For any qualifying subsequent payment, also supply the recipient code check at that payment's block. The first later successful direct transfer carrying an allocation to an empty-code address above the low reserved range is a candidate. Empty code at block end does not prove ownership or account type.

## Interpretation

The two cumulative files include the parent WETH9 results and their own ETH checkpoints and journals. Count each withdrawal once. It moves the selected amount from WETH to ETH, and adds no second principal. Charge net sender fees including failed attempts before outer debits, then apply any withdrawal credit. Track unrelated deposits and the ordinary balance separately. Subsequent sender fees and successful net outflows use the selected ETH first. Allocation is an estimate. No earlier conversion is inferred.

Two interfaces confirm the event and direct external values. The internal child is Probable because its trace is indexed by one source. Verify the wallet's net change across the isolated withdrawal block against its receipt fees and credit. Closing balance agreement is a useful check, without proof of all internal execution or state roots.

A reconciled packet can still have an unresolved next wallet. The checker never follows a destination. Missing records, unclear positions, unconfirmed fee components, unexpected state, unsupported shapes and conflicts fail validation with exit 1 and no new packet. An earlier output must never be treated as evidence of a failed rerun.
