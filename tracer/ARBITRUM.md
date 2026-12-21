# Verify an observed Arbitrum One source account offline

This profile checks a single historical internal ETH credit and first-hop debits in a first-pass-1 report. It always returns **partial** (exit 1 and JSON on stderr) when those observations reconcile. Check the status field. Missing or inconsistent evidence produces **unverified**. This profile cannot certify account history, endpoint identity or subsequent disposition.

Use Python 3.12 from the repository root. Store the private evidence outside Git. Set D to a private directory with a manifest, an empty JSON object as the label map, a tape and a report. Record the fingerprint separately from the report before checking it.

```sh
python3 -B tracer/check_graph.py --manifest "$D/manifest.json" --tape "$D/combined" \
  --labels "$D/empty.json" --fingerprint > "$D/source.pin"
python3 -B tracer/check_graph.py --manifest "$D/manifest.json" --tape "$D/combined" \
  --labels "$D/empty.json" --pin "$(cat "$D/source.pin")" --report "$D/report.json"
```

Use graph-scope/1, chainId 42161, integer cutoff, maxHops between 2 and 16 and an aggregateFloor fraction string. The sole credit supplies tx, block, index, sender, recipient, asset ETH, raw wei, kind trace and the exact trace location. Keep the original window. Supply consecutively numbered gzip JSON records as in CHECK.md. Each row must retain the provider, exact URL, query payload, status and projected response.

- Pin the dRPC Arbitrum chain ID, header by height, outer transaction and successful receipt for the seed and each external debit. Retain the ordinary capture fields plus transaction nonce and receipt gasUsedForL1 on debits. Older projections need a supplemental record for missing fields. Overlapping projections must agree. Total observed gas uses gasUsed times effectiveGasPrice. The L1 component is included once.
- Pin the SQD arbitrum-one seed transaction tree filtered by the outer sender and a separate account stream from the seed block through the inclusive cutoff. Include both directions for transactions, call traces and Transfer logs. Continue from the last block plus one. See the synthetic example in test_arb_check.py for exact fields. Missing pages, failed ancestors, ambiguous credits, token activity and unsupported debits stop reconciliation. A receipt confirms the outer transaction. Only the SQD path attests to the internal amount, which remains Probable.
- The checker compares native debits in chronological order by block and position and checks consecutive observed nonces. It spends the selected credit first and accounts for gas separately. Other incoming records are observations with unverified ancestry. They cannot increase the selected principal. The supported report ends with all selected funds allocated to unresolved first hops and fees. A same-transaction return on an allocated payment is outside the profile.
- Consecutive observed nonces cannot establish opening or closing state. The checker compares the report's missing-state disclosures, movement records, groupings, unresolved endpoints and totals. It does not verify prose, unselected credits, individual subroutes, bridge settlement, balance bounds or later transfers. No Ethereum label file is accepted.

See [Arbitrum receipt fields](https://docs.arbitrum.io/arbitrum-essentials/arbitrum-vs-ethereum/rpc-methods) and [SQD EVM streams](https://docs.sqd.dev/en/portal/evm/api).

## Compare two source observations in a private packet

Use the same reviewed graph scope, original report, empty labels and numbered archive as above. The earlier observation is the prefix through a chosen inclusive block. Choose it before examining results. The update ends at the original scope cutoff. This is retrospective and may use evidence acquired later.

Prepare a case directory outside Git. Put the original manifest.json, labels.json containing the empty object, report.json, history/ containing the exact original tape, and supplement/ there. Keep the labels file byte identical to the one used for the fingerprint. Include supplement/ even if empty. Use a separate packet.json with exactly these six fields.

| Field | Meaning |
|---|---|
| version | arb-source-pair/1 |
| chainId | 42161 |
| early | Integer block at or after the seed and strictly before the original cutoff |
| evidencePin | Original check_graph.py --fingerprint digest for manifest, tape and labels |
| reportPin | SHA-256 of the approved report bytes |
| supplement | Ordered list of SHA-256 digests for additional compressed receipt projections, or an empty list |

Each supplement file is an existing Tape record from the same dRPC Arbitrum endpoint, starting at 00001.gz. Use a JSON-RPC 2.0 batch with numeric IDs 1, 2 and 3 for eth_getTransactionByHash, eth_getTransactionReceipt and eth_getBlockByNumber with the hexadecimal historical height and false. Only add records for other incoming transactions. The selected credit, payments and any returns in payment transactions rely on the original evidence. The supplement cannot replace them. A matching outer receipt alone cannot establish the success of an internal path.

After separately approving the SHA-256 of packet.json run

    python3 -B tracer/packet.py --root "$CASE" --pin "$PACKET_PIN" --out "$RESULT"

Read comparison.md and comparison.json. Each of early/ and update/ has a decision.json and check/snapshot.json. The snapshot separates sender fees, selected fees, observed net and the unresolved part forwarded to the first hop. The selected principal repeats across observations. A change of zero in that principal does not rule out other activity.

* Account net uses all observed other credits, even internal amounts with unknown ancestor success. Direct incoming payments require matching outer evidence for Confirmed. Unrelated records never increase selected principal.
* Funding needed measures the maximum observed shortfall assuming only the listed entries, with outgoing value required before a same-transaction return and fees charged once at settlement. This arithmetic cannot determine an opening balance.
* A native balance residual is closing minus opening minus observed net. Missing balance or nonce evidence yields null. Boundary fields read the original pinned single-request dRPC balance, nonce and boolean code-presence projections at the block before the seed and each exact closing height. An observed consecutive nonce sequence alone cannot prove either boundary. Even an arithmetic match cannot rule out omitted internal activity.
* The receipt fee is gasUsed times effectiveGasPrice. Parent data uses gasUsedForL1 times the same price in child units. Child execution is the remainder. [Arbitrum gas documentation](https://docs.arbitrum.io/how-arbitrum-works/deep-dives/gas-and-fees) explains these units. The parent component is already included. The graph allocation convention spends principal on outgoing value before fees.

This version always exits 2 for a usable partial or held packet. A conflict holds the comparison and removes its delta. A bad input pin exits 1 with no new result. The command does no acquisition, assumes no service labels and never certifies downstream coverage. It leaves the original graph report unchanged.
