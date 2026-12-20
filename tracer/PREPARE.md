# From reviewed historical selections to a private packet

Use Python 3.12 and pycryptodome==3.23.0. This command reads bounded public ledger records once or replays saved evidence offline. It never downloads the feed or source links, follows redirects, polls for new incidents, opens a wallet, runs contract calls or publishes. Keep inputs and results on private storage outside Git in separate directories without symlinks. Choose a fresh destination under an existing parent for each run.

## Approve the scope

Create a directory with exactly three files. Use unchanged feed.gz and links.json from the [reviewed source format](MULTI_HANDOFF.md). Verify the historical incident, eligible feed row, source dates and explicit initial credits independently. Put these exact fields in plan.json.

| Field | Required value |
|---|---|
| version | historical-acquisition/1 |
| review | The historical-review/2 object from MULTI_HANDOFF.md, **omitting checkerPin**. Keep both exact file SHA-256 values, chainId, inclusive cutoff, day, project, disclosure, sourceIndex and selections. |
| startBlock | Integer height of the earliest selected credit. |
| startTime | Exact UTC timestamp of that first block. |
| endTime | Exact UTC timestamp of review.cutoff. |
| sourcesBy | Fixed UTC limit for prior feed and source retrieval, at least endTime and no later than now. |
| maxAttempts | Integer 1–5000 covering all HTTP attempts including retries. |

Use UTC seconds such as 2020-01-02T03:04:05Z. The last block must be at least seven days old and more than 64 blocks behind the public height. Limit the interval to 365 days and a height difference of at most 1,000,000. The command checks both boundary times and reads the adjacent header to bracket the cutoff. The height probe and next header authorize no additional payments. Later acquisition cannot establish historical availability or alert timing. Every selected credit needs a successful canonical movement and agreement with a separate index.

Supported selections are Ethereum internal ETH credits with exact trace locations, or Polygon standard token credits to one receiver in a single denomination with exact log indices. The native review uses the existing eight-hop, aggregate 0.1% policy and the independent graph checker. Polygon covers direct outgoing token transfers only. Its accounting excludes native fees and onward hops. The joint checker counts shared payments once. Neither path establishes full incident coverage or uses present-day service labels.

## Run or replay

After reviewing the exact plan bytes, retain their SHA-256 separately as PLAN_PIN. Keep inputs stable. From the repository root run

```sh
python3 -B tracer/prepare_packet.py --acquire "$SOURCE" --pin "$PLAN_PIN" --out "$FRESH"
```

Keep the printed capturePin independently. It covers the plan pin and ordered hashes of every compressed attempt. The command derives the scope and checker fingerprint and runs the [version 4 intake checker](INTAKE_PACKET.md) on a private copy. The derived pins bind evidence to the reviewed plan. They confer no additional approval. Verify both the original planPin and capturePin before accepting a handoff.

```sh
python3 -B tracer/prepare_packet.py --replay "$FRESH/review/evidence" --pin "$CAPTURE_PIN" --out "$ANOTHER"
cmp "$FRESH/review/result.json" "$ANOTHER/review/result.json"
```

Replay opens no network adapter. It verifies source and capture bytes, recalculates the checker pin and re-runs packet checks for completed acquisitions. For a stopped acquisition it validates the hold and its hashes without filling any gaps. Preserve the original evidence folder separately.

* Exit 0 means reconciled within scope. Read review/result.json and review/packet/REVIEW.md. Look under early for the historical snapshot, trace and allocation evidence. Inspect token agreement and allocation confidence separately.
* Exit 2 preserves a hold. Sources unavailable at the selected time stop before any request. Refusals, retries, budgets, unsupported records and incomplete accounting are distinct stops. Inspect the acquisition stage, saved attempts and any available packet decision. A hold establishes no zero balance or combined total.
* Exit 1 indicates invalid input, digest, paths or local processing failure. Never rely on interrupted output.

Keep review/evidence/source and review/evidence/history private. Each request records an attempt time, provider and status, with response digest and limited projection where available. Read byProvider, rpcMethods, started, finished and elapsedMs in review/evidence/capture.json. Acquisition time includes traversal, pacing and retries. The CLI reports offlineMs separately. Replay reports zero new attempts. Neither duration measures live alert-to-report speed.

## Limits

Use only where the services permit this evaluation. Budget for other activity on the same connection and respect daily allowances across runs. All requests use fixed HTTPS hosts from networks.py. No user-supplied URL is requested.

* [dRPC](https://drpc.org/docs/howitworks/ratelimiting) handles chain and height probes, exact headers, historical transactions, receipts and execution traces, plus native code presence, balances and nonces. Polygon sender-filtered Transfer logs use non-overlapping pages of at most 100 blocks, three pages per request. An inclusive range of B blocks needs at least ceil(B/300) log requests plus seed, header, index and payment checks. Maximum three RPC methods per attempt. Starts are at least 400 ms apart with up to four already observed Ethereum payment checks in flight.
* [SQD](https://docs.sqd.dev/en/portal/evm/api) supplies datasets and filtered streams for credits, native frontiers and token payment blocks. Partial streams advance from the last block. [Prototype terms](https://docs.sqd.dev/en/portal/pricing) apply.
* [Routescan](https://docs.routescan.io/plans-and-limits/rate-limits) provides Ethereum account history only, up to 10,000 rows per page. Both index adapters space starts by at least 505 ms.

At most five retries follow transient transport errors, HTTP 429 or 5xx. Retry-After and exponential backoff apply. Delays above 120 seconds stop the run. HTTP 401/403 stop new reservations immediately. Already dispatched requests may finish. Responses are limited to 16 MB compressed and decoded with a 115 MB projected-data threshold. No claim about independent upstream operation follows from matching interfaces.
