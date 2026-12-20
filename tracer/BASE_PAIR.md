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
