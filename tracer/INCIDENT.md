# Historical incident manifests

Run from the repository root with Python 3.12. Prepare the local Ethereum label file as described in tracer/README.md for an Ethereum history run. Keep the input, read cache and reports in separate private directories outside Git. An existing private checkout may already include the label file.

    python3 tracer/cli.py --incident "$MANIFEST" --chain 1 --live "$WORK/reads" --out "$WORK/run"
    python3 tracer/cli.py --incident "$MANIFEST" --chain 1 --replay "$WORK/reads" --out "$WORK/repeat"
    diff -r "$WORK/run" "$WORK/repeat"
    (cd tracer && python3 -m unittest test_incident)

Supply one JSON object with version "incident-credits/1", integer chainId, inclusive historical block cutoff and a nonempty credits array. Each entry needs these fields.

| Field | Meaning |
|---|---|
| tx, block, index | Lowercase transaction hash, block number and zero-based transaction position as integers for the last two fields |
| sender, recipient | Distinct lowercase addresses |
| kind, asset | outer or trace with the network native ticker, or log with a lowercase token contract |
| location | Required for tokens, e.g. log:4. For an internal credit an optional exact RPC path such as trace:1.0 |
| raw | Positive decimal integer string in base units |
| source, support | Public HTTPS citation without credentials or spaces. Choose published transaction, published aggregate or ledger only |
| pairedDebit | Optional object containing asset, raw and location for a unique token transfer back to the same sender in this transaction |

The caller documents independent inputs. The reader checks historical records, not the meaning of the citation. Enter one distinct credit per transaction. Do not include a downstream payment as a fresh input. A transaction spending an already traced balance is rejected. Unknown history can still conceal overlap. A credit needs successful RPC evidence and matching SQD block, transaction, amount and movement facts. The unique RPC execution path is retained separately from the index ordinal. Missing or ambiguous seed evidence stops that run. Use a dedicated tape for each chain and manifest.

The tracer activates each credit after its own transaction. FIFO queues are shared by address and asset. Fees and observed debits consume capacity once. The floor uses cumulative original basis divided by total principal for each original asset. The output files incident.json and incident.md keep origins separate, with no exchange-rate total. Movement rows split across lots can repeat a hash. Sum their allocated amounts once and use the grouped edges for counts. Labelled balances overlap event reviews. Lower bounds for individual credits are separate annotations and cannot be summed. This is a historical allocation convention without proof of coin provenance or full incident coverage.

On Ethereum replay, optional --pools REGISTRY EXECUTION_TAPE reviews historical source payments only. The separate --token-debits mode works only with --replay, one token and one receiving address. It requires contiguous historical dRPC sender-filtered Transfer log batches and matching receipts, transactions and headers. It reports one hop only, without token opening balances, native expenses or service classifications. General history mode does not generate the specialized token log tape. No bridge traversal or downstream identity inference.

## Inspect a report locally

From the repository root, build the web app and bind it to loopback.

    cd frontend
    npm ci
    npm run build
    npm run start -- -H 127.0.0.1 -p 3489

Open http://127.0.0.1:3489/evidence and choose the generated incident.json. The input credit list is a different file. The viewer checks the local report for consistency without calling a provider or uploading evidence. Clicking an explorer or label link opens that external website.

- Choose the original asset to inspect its principal, fees and endings. The transfer list includes all assets. Native currency uses 18 decimals. Token amounts start in raw units because the report lacks metadata. Use an independently known precision for the local display setting. A trailing ellipsis means the displayed fraction was shortened. The raw quantity remains exact.
- In Payments, search a group, filter by confidence or select Shared. Expand a payment for its transaction, location, observed amount and allocations by credit. A shared payment counts once. Totals at successive hops overlap.
- Credits lists the seed transactions. Endings gives remaining balances and stop reasons. Coverage lists limitations. Supplemental review events are outside the payment totals. No independent ledger verification occurs in this view.

Files are limited to 40,000,000 bytes. Incident reports support up to 2,000 credits, 128 original assets and 50,000 rows per movement or ending list. Ambiguous movement locations, unsupported data and inconsistent totals can prevent import. Keep the original private evidence for review. Run the synthetic viewer tests from frontend with Node 24.

    node --experimental-strip-types --test tests/incident.test.mjs
