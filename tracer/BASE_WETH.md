# Base WETH9 packet review

For an offline, operator-reviewed set of Base WETH9 receipts during the Ecotone period, use the existing packet command outside any checkout. This mode only validates saved records. It never fetches data, follows ETH after withdrawal or establishes why WETH was received.

Install pycryptodome==3.23.0 in the review environment for the standard Ethereum Keccak public mapping index. The version 4 Ethereum creation-address comparison also uses this library. Use Python 3.11 or later.

    python3 -B tracer/packet.py --root /private/input --pin "$APPROVED_SHA256" --out /private/result

Use the reviewed SHA256 of packet.json from a trusted channel. The input contains only packet.json and history/00001.gz through the last consecutive capture. Record one attempt per file with the existing fetch.Tape envelope and ordered SHA256 pins over the compressed bytes. See test_base_weth.py for a small synthetic example of the projected data. Acquisition is separate. Supply only verified public historical projections, never execution inputs.

## Exact packet fields

- version is base-weth/1. chainId is 8453. asset is 0x4200000000000000000000000000000000000006. wallet is a lowercase address.
- first is the first inclusive block. cutoffs contains one or two increasing inclusive blocks within 5,000 blocks counting first. The opening observation is the end of first minus one.
- credits is a list of 1–256 objects with tx (lowercase hash), log (integer log index), raw (positive decimal string). Select direct incoming Transfer events only. Include at least one selected receipt by the first observation. Multiple selected logs may share one transaction. All selected events must exist by the last cutoff.
- history is the ordered list of lowercase SHA256 pins, at most 1,000 files, 4 MB compressed per file with 32 MB combined re-encoded JSON.

## Projected evidence

Use the SQD Base mainnet stream request from base_packet.query for all outgoing sender transactions plus inbound and outbound WETH9 Transfers, Deposits and Withdrawals, with linked transactions. Continue from the last reported height plus one through the last cutoff. Supply the projected rows in stream order.

Use the Base dRPC historical interface with JSON-RPC 2.0 ID 1 and single queries. Retain chain ID, head, headers with number, hash, timestamp and baseFeePerGas for each active and boundary block, external nonce at each boundary and successful or failed transaction receipts with identity, status, type, gasUsed, effectiveGasPrice, operator fields and l1Fee. Keep all wallet WETH9 receipt events with block and transaction identities, logIndex, address, topics, data and removed. Use consecutive inclusive pages of 100 blocks with a shorter final page when needed, using the same projections for both eth_getLogs filters in base_weth.check_logs. Keep the historical runtime SHA256 over raw WETH9 bytes as the projected eth_getCode result and the 32-byte balance word from eth_getStorageAt for the selected wallet only. No contract execution is needed.

For [Base WETH9](https://sourcify.dev/server/v2/contract/8453/0x4200000000000000000000000000000000000006?fields=storageLayout,compilation.name,runtimeBytecode.onchainBytecode), the verified balanceOf mapping is at slot 3. The validator requires the matching runtime fingerprint and derives the public balance index per [Solidity layout](https://docs.soliditylang.org/en/latest/internals/layout_in_storage.html). The predeploy is [non-proxied](https://specs.optimism.io/protocol/predeploys.html). This is a retrospective layout check. A pinned projection is trusted input, without authentication of the remote provider or a state proof.

## Meaning of the result

Review early.json and, if supplied, update.json and comparison.json. REVIEW.md links each event. Manifest status reconciled (exit 0) describes this limited WETH and sender fee scope. Missing boundaries, filters or L1 fields make it partial (2). Malformed, conflicting or unsupported records fail validation (1). Pin your input separately. Never treat an existing output as proof of a failed rerun.

Selected WETH credits leave first, FIFO. The full ledger includes unrelated credits, pre-credit debits, wrapping, withdrawals and self movements. A withdrawal ends the WETH leg. Transfers to other addresses end this review. The two cumulative observations share evidence and must never be summed. Event corroboration by two interfaces does not raise allocation confidence. A matching external nonce cannot establish internal history. Balances are checked against a single archive source at numbered blocks, without fork proofs.

The [Base activation schedule](https://github.com/ethereum-optimism/superchain-registry/blob/4791054602a56a72705ac7ecd601433c9c955791/superchain/configs/mainnet/base.toml) limits this review to Ecotone through the block before Fjord. Use the [pre-Isthmus fee rules](https://docs.optimism.io/op-stack/transactions/fees) on ordinary type 0, 1 and 2 transactions only. Execution equals gasUsed times effectiveGasPrice, split by block base fee and residual priority. Add the receipt's L1 data fee once without recomputing it. The selected-transaction subset is included in the full sender fee total. No ETH fee is subtracted from token amounts.
