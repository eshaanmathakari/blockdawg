# Historical transfer tracer

Run the read-only Python CLI from the repository root with Python 3.12. No backend, wallet or API key is needed. Use only confirmed historical public records within provider terms and rate limits. Keep all local evidence outside the checkout.

Never add separate reports for the same incident. Check shared payments with the [offline capacity review](CAPACITY.md).

For bounded public ledger reads followed by a private historical report and offline replay, see [Prepare a review packet](PREPARE.md).

To advance a verified historical cutoff without recollecting its covered interval, see [Extend a private review](UPDATE.md).

To compare earlier and later observations in the local browser, see [Compare a revision](VIEW.md).

For a single offline command that rebuilds and checks a frozen case, see [Private historical review](PACKET.md).
For reviewed feed and source projections with receipt-backed credits, see [Intake to packet](INTAKE_PACKET.md).

For a pinned cross-chain score and separate accounting results, see [Historical backtest](BACKTEST.md).

## Check historical coverage

    python3 -B tracer/cli.py --capabilities
    python3 -B tracer/cli.py --capabilities --chain 8453
    python3 -B tracer/cli.py --capabilities --json
    python3 -B tracer/cli.py --capabilities --chain 137 --replay "$work/reads" --json

The offline summary describes previously observed provider methods and the narrow checks each network supports. Availability and historical retention can change. Use the chain view for methods, limitations and a guide to result states. A one-hop lookup alone cannot demonstrate full incident coverage.

| Network | Historical evidence checked | Limit |
|---|---|---|
| Ethereum (1) | [ETH graphs](CHECK.md), fees, selected token and conversion events | Onward token allocation after conversion remains open |
| BNB Chain (56) | Outer payments and receipts | Missing historical state and a nonce gap prevent reconciliation |
| Arbitrum (42161) | [Internal credit and direct ETH payments](ARBITRUM.md) | Single execution source, partial accounting |
| Base (8453) | Ecotone [WETH9](BASE_WETH.md) and [withdrawal to ETH](BASE_NATIVE.md), including L1 and L2 costs in [paired historical reviews](BASE_PAIR.md) | Positive next-wallet payment tested with synthetic data only |
| Polygon (137) | [Selected ERC-20 credits and direct payments](PACKET.md) | One recipient and token, no second-wallet accounting |

In capability mode only, optional `--replay` counts projected results in a local chain-specific capture directory. Each numbered gzip file is one attempted request, including retries. A batch contributes one method result per item. Missing results, empty lists, provider errors, failed receipts and HTTP errors are separate. A returned value alone establishes neither validity nor completeness. The profile stays unchanged by local counts. Request keys check consistency. They cannot authenticate the source.

Use an absolute directory with consecutive files starting at `00001.gz`, up to 5,000 files. Size limits in decimal MB are 8 compressed and 40 expanded per file, 128 compressed and 300 expanded overall. Local diagnostics write only to standard output or error and make no network requests. Exit 0 means the summary ran, even when the capture contains errors. Exit 1 means the capture could not be summarized. Exit 2 indicates incompatible arguments. Use the accounting commands above to evaluate evidence.

## Prepare Ethereum labels

Create a working directory outside the repository and download the pinned public [eth-labels source](https://github.com/dawsbot/eth-labels/tree/d9b21aefeded56f7fce7208d6fa173d128526c1b). The importer checks the CSV digest and produces an ignored local category map. Its source rows are licensed under LABELS-LICENSE. Retain this local map for consistent replay.

    work=$(mktemp -d)
    curl --fail --location https://raw.githubusercontent.com/dawsbot/eth-labels/d9b21aefeded56f7fce7208d6fa173d128526c1b/data/csv/accounts.csv -o "$work/accounts.csv"
    python3 tracer/build_labels.py "$work/accounts.csv"

## Trace and replay

Set TX to the transaction hash and ADDRESS to the receiving address for one selected credit. Supply --asset with a token contract for a standard transfer. The default asset is native. Pick separate working folders per seed and network. Live mode caches attempts including errors. Replay uses the saved responses only.

    python3 tracer/cli.py --tx "$TX" --recipient "$ADDRESS" --days 1 --live "$work/reads" --out "$work/trace"
    python3 tracer/cli.py --tx "$TX" --recipient "$ADDRESS" --days 1 --replay "$work/reads" --out "$work/replay"
    cmp "$work/trace/report.json" "$work/replay/report.json"

Alternatively use --address "$ADDRESS" --block "$BLOCK" for a unique incoming credit. Use --through for an inclusive historical block cutoff. The tracer follows outgoing value after receipt, allocating traced units first. Fees are separate. Same-transaction asset changes require a supported pair. This convention does not prove ownership or unique coin provenance. Unresolved contracts, unlabelled services, incomplete history and expansion limits can end a path. Two sources agreeing support a Confirmed transfer. One source or a paired conversion is Probable. Always read the coverage notes.

Ethereum is the default. The other network IDs are 56, 42161, 8453 and 137. Historical data support varies. Service labels are Ethereum-only. Run python3 tracer/cli.py --help for options. The smoke.py entry point is a one-hop historical network check. intake.py screens one public historical incident list and does not choose a seed automatically.

## Viewer and tests

    python3 -B -m unittest discover -s tracer -v
    python3 -B -m unittest discover -s ethereum -v
    cd frontend
    npm ci
    npm run build
    npm run start -- -H 127.0.0.1 -p 3489

Open http://127.0.0.1:3489/evidence and select the local report.json. Filter by hop, confidence, address or transaction and expand the selected edge to inspect linked evidence. The file stays in the browser. The viewer also handles earlier evidence reports.

The public suites use synthetic inputs. Historical captures, generated reports and regressions requiring case-specific records are excluded. A fresh checkout can run all included tests without a provider call.

## Multiple credits

Use repeated --asset arguments with one recipient and block, or a single transaction with --recipient. Include the native ticker explicitly when tracing it alongside tokens. Each distinct asset must have a unique successful seed credit. Token names are never inferred. Supply the actual token contract addresses.

    python3 tracer/cli.py --address "$ADDRESS" --block "$BLOCK" --asset "$TOKEN_A" --asset "$TOKEN_B" --days 1 --live "$work/joint-reads" --out "$work/joint"
    python3 tracer/cli.py --address "$ADDRESS" --block "$BLOCK" --asset "$TOKEN_A" --asset "$TOKEN_B" --days 1 --replay "$work/joint-reads" --out "$work/joint-replay"
    diff -r "$work/joint" "$work/joint-replay"

Open portfolio.json in /evidence to switch assets. Each asset also has report.json and report.md. The original raw units are different denominators. Shared costs appear once at the portfolio level and are repeated for context in each report. A later debit consumes one FIFO queue per account and asset even when multiple origins converge after conversions. Do not add unlike amounts, percentages or per-report counts. Expansion uses a separate cumulative floor for each origin. A shared address is scanned when one origin qualifies. Reusing a traced balance to seed another origin is rejected.

For credits across separate transactions, see [incident manifests and local report viewing](INCIDENT.md). Open the generated incident.json on /evidence to inspect shared payments, individual seed credits and remaining balances.

## Reconcile direct historical reports

Use the [offline checker](CHECK.md) to compare per-credit allocations, payments, fees and endings with pinned historical records. It accepts a limited direct-transfer profile and reads no live data.

## Historical intake

For a single reviewed DefiLlama candidate, dated local source excerpts and recorded evidence, see [the offline handoff](HANDOFF.md). It produces the existing incident report format and a separate provenance record.

For explicit transaction lists, pinned review inputs and a built-in offline accounting check, see [reviewed historical credits](MULTI_HANDOFF.md).

See [Historical observation and update](SNAPSHOT.md) for private offline revisions with as-of cutoffs.

## Routescan first for historical Ethereum payments

Use this explicit route for a reviewed ETH credit to a plain wallet. Set TX, RECIPIENT and END to the historical transaction hash, receiving address and inclusive last block. END must be over 64 blocks deep and at least seven days old, within one million blocks of the seed. Use a fresh private directory outside Git.

```bash
D=$(mktemp -d)
args=(--routescan-first --chain 1 --tx "$TX" --recipient "$RECIPIENT" --through "$END" --budget 150)
python3 tracer/cli.py "${args[@]}" --live "$D/tape" --out "$D/review"
PIN=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["routeReview"]["historyPin"])' "$D/review/report.json")
python3 tracer/cli.py "${args[@]}" --replay "$D/tape" --pin "$PIN" --out "$D/replay"
diff -r "$D/review" "$D/replay"
```

- [Routescan accounts](https://docs.routescan.io/api/etherscan/accounts) enumerate normal, internal and token rows per expanded wallet. Each request uses the full 10,000-row account window. A full page holds the review. Only a short normal page plus exact ordered nonces between historical RPC boundaries supports external coverage. Internal and token history remain unverified even on short pages.
- [dRPC](https://drpc.org/docs/howitworks/ratelimiting) supplies chain, headers, state, transactions, receipts and internal seed execution when needed. The seed needs a unique matching indexed credit. An index ordinal is separate from a trace path. Each outgoing external transaction requires matching position, status, parties, amount and gas, including zero-value and failed transactions. Confirmed applies to agreement on the movement. Allocation remains a convention. Gas for the entire window differs from fees charged to traced principal.
- No service labels or conversion support. Internal outflows and possible token returns on successful ETH sends hold the review. Other unverified inbound internal candidates are listed separately. No allocated payment at a wallet does not establish custody. A hold writes held.json and exits 2. Invalid paths or capture pins fail before review.
- Budget counts HTTP attempts including retries and reused tape entries, up to 5,000. Respect [shared limits](https://docs.routescan.io/plans-and-limits/rate-limits) across runs. The keyless client spaces Routescan calls by at least 505 ms and uses at most three RPC reads per batch. Denials stop acquisition. Do not restart around provider refusal. Use --pin with --live only to supplement an approved compatible prefix. Preserve a separate copy first. Pins cover saved projections, not original provider authenticity.
- The older --index-fallback continues a partial discovery run with sampled checks. Its reports are unsuitable for a strict external-history review.
