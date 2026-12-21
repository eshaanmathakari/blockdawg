# Compare two historical Base observations

From a clean checkout, use Python 3.12 with pycryptodome 3.23.0 installed. Keep inputs and results in separate private directories outside Git. This mode reads only local files.

    python3 -B tracer/packet.py --base-pair --root "$INPUT" \
      --pin "$APPROVED_SHA256" --out "$NEW_RESULT"

Supply the independently approved SHA-256 of the exact packet.json bytes. Use the existing [Base native input](BASE_NATIVE.md) with exactly two ascending cutoffs, one wallet and a single selected withdrawal by the earlier cutoff. The pinned projections cover the entire interval. A [WETH-only input](BASE_WETH.md) gives a partial comparison with unknown native principal. Omit the flag for the original standalone formats. The general Ethereum and Polygon commands are unchanged.

Read REVIEW.md and comparison.md first. The machine comparison in comparison.json references the byte digests of both check/snapshot.json files. The update also pins the earlier snapshot. For each observation check these files inside early/ or update/.

* decision.json gives the observation status, reasons and HTTP counts for the full capture. Failed attempts can precede successful coverage. An HTTP success alone does not establish evidence.
* check/weth.json preserves the selected WETH credit ledger, individual log draws, state, sender receipts and fee components where available.
* check/native.json requires a checked withdrawal, native transaction and trace bindings, nonce checks and historical balances. Match the transaction and log to WETH and the internal trace path to ETH. A Confirmed event can have only a Probable internal execution. Selected allocations follow a first-out convention.
* check/snapshot.json separates WETH raw units and ETH wei. All changes use update minus early. Attempts, failures and credit counts are integers. Signed raw differences are decimal strings. The ETH credit continues the WETH withdrawal once. A second observation of that anchor adds zero principal. No combined total or upstream conversion is inferred.

The sender total includes failed attempts. L2 execution includes base and priority fees. L1 data is separate. The selected transaction subset refers to transactions carrying selected WETH credits. ETH selectedFees measures costs allocated after withdrawal. Both are views into sender costs. Adding these fields would double count.

Exit 0 means the scoped pair reconciled. Exit 2 retains a partial or held packet. Missing filters, nonces, fees or state can leave observed WETH records with limited coverage. A missing shared receipt can affect both observations. A conflict or unsupported execution holds the pair. Independently checked WETH can remain visible when ETH abstains. Unknown ETH never becomes a zero baseline. Exit 1 indicates input, dependency or output failure. Repeating identical output is safe. Supply a fresh result path for any change.

The historical fee schedule and supported execution shape are limited to the linked profiles. Check manifest.json for the input pin and output inventory. Capture availability at the past block time is unknown. No inference of complete chain activity, service use or control follows. The single-asset revision viewer does not import this dual-ledger format.

## Check a direct token payment and the next fee transfer

Use the same offline command above with an approved base-settlement/1 packet. This narrower historical format links one Base token selection to WETH credits, a withdrawal and ETH costs. It requires existing captures. It fetches nothing and never follows later activity from a pooled balance.

Prepare these private inputs outside Git.

- base/ contains the unchanged base-native/1 packet described above, including its packet.json.
- manifest.json and history/ contain the [direct token credit and capture](INCIDENT.md#direct-base-token-payments). Use the same wallet, first block and final cutoff as base/. Every selected payment must supply one entire debit and one WETH credit in the same successful transaction. Partial allocations and additional settlement legs are unsupported.
- events/ contains the additional dRPC receipt and SQD log projections described below. These retain event fields that the direct token projection omits.
- packet.json contains exactly version ("base-settlement/1"), chainId (8453), router (the independently reviewed lowercase router address), pairPin and creditPin (SHA-256 of base/packet.json and manifest.json respectively), plus history and events (each an ordered array of SHA-256 digests for the corresponding compressed captures, numbered in five-digit .gz files starting at one). Approve the outer packet digest independently.

Use the Tape envelope for events. Keep only Transfer, Fees and Swap logs in original order across the transaction. Preserve every occurrence, including unrelated transfers in the transaction. See the [pool event definitions](https://github.com/aerodrome-finance/contracts/blob/main/contracts/interfaces/IPool.sol) and [published router directory](https://github.com/aerodrome-finance/contracts). Check applicability independently. Similar signatures alone cannot identify a deployment.

- The Base dRPC batch contains eth_getTransactionReceipt requests numbered from 1 in each batch for the selected debits. Preserve each response's transactionHash, blockNumber, blockHash, transactionIndex, from, to, status and logs. Each retained log includes its transaction and block identifiers, position, logIndex, address, topics, data and removed.
- The SQD Base stream selects transactions from the wallet to the router with logs enabled. Include header number and hash, transaction hash, from, to, status and transactionIndex, and log address, logIndex, topics, data, transactionHash and transactionIndex. Use contiguous cursor requests through the inclusive cutoff. The exact filter and fields are checked in base_settlement.sources.

Read REVIEW.md and settlement.json. Each fully matched transaction must contain an input transfer, a WETH transfer back to the payer, a fee transfer in the input token and matching Fees and Swap events in this order. The two interfaces must agree on all five positions and quantities. The fee is the second observed hop **inside** the gross payment. Never add it again. Each WETH credit lists its later draws and remainder. Network fees in wei are a separate subset of the sender ledger. These are parallel asset ledgers with no combined principal, terminal credit or ownership inference. Movement agreement is Confirmed. Allocation remains Probable under the selected-first convention.

The direct/ and base/ directories preserve their existing reports when available. A gap, conflict or unsupported pattern prevents the combined result. Inspect status and reasons on exit 2. Invalid pins and structural input errors can stop the command before it writes output.
