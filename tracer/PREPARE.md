# From reviewed historical selections to a private packet

Use Python 3.12 and pycryptodome==3.23.0. This command reads bounded public ledger records once or replays saved evidence offline. It never downloads the feed or source links, follows redirects, polls for new incidents, opens a wallet, runs contract calls or publishes. Keep inputs and results on private storage outside Git in separate directories without symlinks. Choose a fresh destination under an existing parent for each run.

## One reviewed token seed

For a confirmed historical Ethereum token incident, use a private folder
containing only an operator-reviewed `plan.json`. Keep the plan SHA-256
from that review. The source link is a citation and is never fetched.
There is no separate label file or list of onward transactions.

```sh
python3 tracer/prepare_packet.py --token-seed --acquire "$PLAN_DIR" --pin "$PLAN_SHA" --out "$RUN"
```

The Ethereum plan is a single JSON object with the following exact keys.
Use lower-case 0x hex for addresses and hashes.

| Keys | Meaning |
|---|---|
| `version`, `chainId` | `ethereum-token-review/1`, integer 1 |
| `incident`, `source` | Short incident title and reviewed public HTTPS citation without query or fragment |
| `publishedDay`, `reviewedAt` | Publication day YYYY-MM-DD and UTC review timestamp, including seconds and Z |
| `tx`, `block`, `blockHash`, `index`, `logIndex` | Seed transaction hash, integer block, block hash, integer transaction position and integer block-wide Transfer log position |
| `asset`, `sender`, `recipient`, `raw` | Token contract, exact log sender and recipient, positive raw quantity as a decimal string |
| `through`, `throughHash` | Inclusive block and hash, at most 100,000 blocks after the seed and at least seven days before review |
| `traceBudget`, `maxAttempts` | Integer HTTP attempt caps including retries. Reserve part of the overall cap for checks. Require 1 ≤ traceBudget < maxAttempts ≤ 500. |

The command checks the unique seed receipt against the approval, acquires
bounded history, rebuilds the trace offline and checks selected direct
continuations against the evidence. It uses two hops and the 0.1% address
floor. See [second-wallet review](#prepare-a-second-wallet-token-review)
for required indexes, supplementary methods and branch limits. Unsupported
or ambiguous records can stop the run. There is no service registry in this
profile. Unchecked amounts do not establish holdings, terminal credit or
coin provenance.

Read `status.json` and the JSON line on stdout. This profile uses **2**
for a partial report, **3** for a hold and **1** for rejected input or
an invalid run. Invalid command syntax is a parser error. Always inspect
the saved status before using an output. A partial report includes
`result/report.md`, `result/report.json` and the checked subset in
`review/summary.json`. Open the graph or summary locally on `/evidence`.
Enter the printed summaryPin for the summary. A hold can have a review
without a usable graph. Never add the graph amounts to the checked amounts.

Pass `--ledger-calls N` to pause after N supplemental attempts. Retain
the printed capturePin from the trusted run. Use a fresh output path for
each command. Replay requires only the capture, with no existing report.

```sh
python3 tracer/prepare_packet.py --token-seed --replay "$RUN/capture" --pin "$CAPTURE_PIN" --out "$COPY"
python3 tracer/prepare_packet.py --token-seed --supplement "$RUN/capture" --pin "$CAPTURE_PIN" --out "$NEXT"
```

Only the second command permits further public reads. It resumes a sealed
supplemental checkpoint within the original budget. It cannot extend
the interval or remedy a missing index. A refusal ends acquisition. Do not start another run around it.

### Pause or resume initial Ethereum history

Add `--history-requests N` to `--token-seed --acquire` or to a history
restart to pause before the next uncached request after N request groups
(1–500). An HTTP retry belongs to its original group. Every actual attempt
still consumes the reviewed trace budget across restarts. A single Ctrl-C
or SIGTERM during history asks the CLI to finish the current group and
seal the prefix. Wait for exit 3 and `reason=history-checkpoint`. Save
the printed `checkpointPin` independently. An interrupted, unsealed
directory has no trusted restart point.

```sh
python3 tracer/prepare_packet.py --token-seed --acquire "$PLAN_DIR" --pin "$PLAN_SHA" --history-requests 20 --out "$FIRST"
# Only for a history-checkpoint result. Use a fresh directory each time.
python3 tracer/prepare_packet.py --token-seed --replay "$FIRST/checkpoint" --pin "$CHECKPOINT_PIN" --out "$OFFLINE"
python3 tracer/prepare_packet.py --token-seed --resume-history "$FIRST/checkpoint" --pin "$CHECKPOINT_PIN" --out "$NEXT"
```

Replay is offline. Restart allows bounded public reads after reproducing
the original request sequence, journal, cutoff and pending request.
Use only the latest trusted checkpoint, once, with the same code. Do not
fork it into concurrent runs. `streams` lists the last returned block by
address filter. It cannot establish complete coverage. The CLI reports
new and reused attempts separately. A changed plan, damaged page, missing
seal or mismatched cursor cannot authorize new reads. Conflicts and
provider refusals are holds, not resumable checkpoints.

If history finishes before the requested pause, the regular continuation
checks run. Use `--ledger-calls` separately to slice those requests.
When a capture pin is returned, replay or supplement the capture as
described above. Neither resume mode applies to the BNB profile.

### BNB review

For the existing BNB Chain `bnb-token-review/2` input, add `--bnb-token`
to acquisition or replay. Keep the original plan schema including the
explicit `observeOnly` list. The original report stays in
`observation/review/`. The separate continuation review stays held with
one history index. BNB supports replay only after acquisition.

For a network-isolated synthetic acquisition, resume and replay exercise,
run `python3 -B -S -m unittest discover -s tracer -p test_reviewed_token.py -v`.
It uses generated responses in temporary storage. No provider or credentials
are needed.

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

## Pause and resume Polygon sender logs

Use the same reviewed plan, private directories, quotas and historical cutoffs as above. The serial checkpoint reader supports Polygon direct token payments and Ethereum internal ETH selections. Use the same commands below for both. Horizon extensions remain separate. Use a single writer and a fresh directory per invocation on a local filesystem supporting directory fsync. Keep all checkpoint and source files outside Git.

From the repository root, start a bounded request slice. Keep its printed checkpointPin separately. For a pause, copy that value into CHECKPOINT_PIN and run the second command with a new destination.

```sh
python3 -B tracer/resume_packet.py --start "$SOURCE" --pin "$PLAN_PIN" --calls 30 --out "$FIRST"
python3 -B tracer/resume_packet.py --resume "$FIRST" --pin "$CHECKPOINT_PIN" --calls 30 --out "$SECOND"
```

* Omit --calls for offline verification. It defaults to zero. Positive values explicitly permit fresh HTTP attempts within the original plan budget, including retries. Never fork the same checkpoint into multiple live runs or restart against a refusal.
* Exit 3 means paused. Each generation contains the entire prefix. Previous files remain unchanged. The request cursor is reconstructed from exact ordered provider requests, block boundaries, receipt checks and filters before any new read. senderPagesThrough describes the accepted sender log range only. A pending receipt or index check may remain. The next request is bound by its digest.
* Exit 0 means the scoped checker reconciled. Exit 2 is a hold, including provider refusal, retry exhaustion and reports without matched payment evidence. Inspect state.json and, if present, checked/review/packet/REVIEW.md. A no-payment window can reconcile the ledger while the packet remains held. No inference follows about other assets or later activity.
* Exit 1 rejects invalid inputs or storage. Keep any interrupted folder isolated. Never edit the journal or use a partially written response. SIGINT and SIGTERM request a pause after the current logical read, including bounded retries. Allow time for that read and finalization. A slice ending partway through retries holds to prevent resetting a provider limit.
* To replay a completed report, omit --calls, use its final checkpointPin, and write a new destination. Alternatively use prepare_packet.py --replay on evidence with the separately saved capturePin. Reused and fresh counts cover HTTP attempts. acquisitionMs covers fresh acquisition in this invocation. offlineMs measures the final packet calculation only. The capture records span all generations.

### Interrupted generation or older approved capture

For a hard interruption without state.json, require every attempt to have a durable intent, response and seal. Recompute the history digest offline and verify it against the trusted private inventory and original plan before accepting it. A digest computed from suspect files cannot establish their origin.

```sh
PYTHONPATH=tracer python3 -B -c 'import sys; from pathlib import Path; from resume_packet import fingerprint; print(fingerprint(Path(sys.argv[1]).absolute()))' "$INTERRUPTED/evidence/history"
python3 -B tracer/resume_packet.py --recover "$INTERRUPTED" --pin "$PLAN_PIN" --history-pin "$HISTORY_PIN" --out "$INSPECTED"
```

Missing seals, pending requests, ambiguous order and unresolved refusals block recovery. Use --resume only on a newly checked paused generation. For a separately preserved legacy prefix without a journal, first verify all original archive hashes, the immutable plan, request history and absence of a refusal. The same digest command takes the legacy history directory. Import it offline with

```sh
python3 -B tracer/resume_packet.py --start "$SOURCE" --pin "$PLAN_PIN" --history "$HISTORY" --history-pin "$HISTORY_PIN" --out "$INSPECTED"
```

This reserves one extra budget slot for a possible interrupted legacy attempt. The operator must supply a trusted complete prefix. No tool can detect an omitted tail from an untrusted inventory. A held or unverified generation cannot authorize new requests. Keep unsuccessful attempts as evidence.

### Ethereum address frontiers

For an approved Ethereum source folder use the start and resume commands above. The output profile is `ethereum-checkpoint/1`. Use the original plan pin at start and the previous checkpoint pin on each resume. Use a fresh output folder even when replaying offline. Keep every input generation read-only.

* The saved plan pins selected credits, block and time bounds, source inputs and total budget. The cursor binds the request journal and policy (eight hops, 0.1% aggregate floor, no labels). Each run rebuilds the queue from evidence. New state, index and payment requests are serial. Existing payment order can be accepted within the same recomputed batch. Other historical parallel orders may be incompatible.
* Inspect `cursor.graph.waves` for planned and active accounts, the last SQD block accepted per wave (`through`), Routescan pages by account and action, and completion flags. A null boundary means no accepted page for that wave. Stream queries include both directions of transactions, internal calls and Transfer topics. A complete expansion requires the cutoff, closed index pages, agreeing outgoing external transaction sets and the expected nonce difference. These checks cannot establish full internal history. The service cutoff can leave a large index incomplete.
* Check `expanded`, `stops`, `notes` and `finishedChecks` against `plannedChecks`. The checks count selected transaction lookups under the existing grouping policy. The event digest includes provider-specific index locations for consistency checks. Do not count those observations as separate payments. Duplicate pages, conflicting positive movements and unfinished branches cannot reconcile. A zero-value outer destination disagreement can remain in notes without allocating any value.
* `traversalFinished` only covers acquisition. Require a reconciled packet separately. The cursor records provider attempts, RPC methods and remaining budget after any legacy uncertainty reserve. A pause has no completed packet. Never infer ownership or uninterrupted future inactivity from a stop.

To extend an Ethereum pause offline with separately verified archived evidence, supply a longer **full prefix**. Both the old prefix and the next request must match. Use the independent archive digest procedure above. This import reserves one uncertain attempt and cannot be combined with fresh calls.

```sh
python3 -B tracer/resume_packet.py --resume "$FIRST" --pin "$CHECKPOINT_PIN" --history "$LONGER_HISTORY" --history-pin "$LONGER_PIN" --out "$SECOND"
```

For Ethereum checkpoints the service threshold stops expansion after 5,000 distinct transactions. The reader still processes the entire received account-index page to check the external nonce count. A full page stopped at the service threshold leaves pagination incomplete and holds the result.

Some token history projections omit log indices. A positive unindexed row must match exactly one successful Transfer log from the completed SQD stream for that wave. The transaction hash, block, position, contract, sender, recipient and integer amount must agree. Such a match is recorded in the checkpoint notes and excluded from token corroboration. Missing, ambiguous and duplicated matches hold the checkpoint. This path only checks consistency during native ETH tracing.

For a paused checkpoint, `nextRequest` identifies the pending read. On an Ethereum hold during a read or its validation, this field can identify the attempted request for diagnosis only. A hold never authorizes a retry.

## Collect missing Ethereum ledger checks

This optional mode works on approved historical Ethereum native graphs. It keeps the original accounting packet and writes a separate ledger review next to it. Only `--collect-ledger` permits new supplemental network reads. Omit all ledger options to retain the previous output format.

To collect during initial acquisition, append `--collect-ledger 40` to the ordinary `--acquire` command. To reuse an existing approved capture, start with its independently saved capture pin.

```sh
python3 -B tracer/prepare_packet.py --supplement "$EVIDENCE" --pin "$CAPTURE_PIN" \
  --collect-ledger 40 --ledger-calls 5 --out "$FIRST"
```

Alternatively, for an already reviewed [version 1 Ethereum packet](PACKET.md) replace `--supplement "$EVIDENCE" --pin "$CAPTURE_PIN"` with `--packet "$CASE" --pin "$PACKET_PIN"`. The command checks the latest observation only and requires the chain probe and a ledger cutoff at least seven days old. A held base review cannot initiate supplemental calls. A version 1 packet stays a standalone review. For an [update](UPDATE.md), start with a prepared capture instead.

Keep the printed ledgerPin separately. Resume a paused collection with the same input, original budget, latest trusted pin and a new destination. After an initial acquisition use its `review/evidence` and capturePin with `--supplement`. To replay entirely offline choose `--replay` for a capture or keep `--packet` for a standalone packet. Supply the desired ledger directory and pin without a collection budget.

```sh
python3 -B tracer/prepare_packet.py --supplement "$EVIDENCE" --pin "$CAPTURE_PIN" \
  --collect-ledger 40 --ledger-from "$FIRST/ledger" --ledger-pin "$FIRST_LEDGER_PIN" --out "$NEXT"
python3 -B tracer/prepare_packet.py --replay "$EVIDENCE" --pin "$CAPTURE_PIN" \
  --ledger-from "$NEXT/ledger" --ledger-pin "$NEXT_LEDGER_PIN" --out "$COPY"
diff -r "$NEXT/ledger" "$COPY/ledger"
```

* The first number caps supplemental HTTP attempts including retries, from 1 through 2,000. The effective ceiling also respects unused plan attempts and the 5,000 combined cap. The optional ledger-calls limit pauses this invocation. A budget stop cannot be raised by resuming. Use newAttempts for all fresh HTTP attempts, newBaseAttempts and newLedgerAttempts for the breakdown, and ledgerWallMs for the supplemental transport and journal stage. Reused methods count exact cached lookups, not HTTP requests.
* Ethereum dRPC is the only supplemental route. Requests use the same limits and projection as preparation. Reuse is scoped to approved chain, method and exact parameters, including block height or transaction hash. Selected transactions and positive internal calls come first, followed by historical native balances at opening and closing, then other observed standard Transfer logs. Each transaction needs at most one batch, regardless of log count. Unrequested rows remain unchecked. A missing result, ambiguous path, provider refusal or exhausted retries cannot silently switch providers or replace earlier data.
* Keep the entire ledger directory private. The plan binds the original result or standalone packet pin, chain, range, provider, prior journal and budget. Every attempt has a synced intent and seal. The command emits each checkpoint digest to stderr. A controlled interrupt stops between batches. After interruption reuse only an intact sealed prefix with its independently retained digest. An unsealed request, a broken retry sequence or a refusal cannot be resumed into further requests. The supplemental journal covers the stage after base packet construction. For interruption during original history collection use resume_packet.py.
* Review ledger/result.json, ledger/REVIEW.md and review/packet/REVIEW.md together. The ledger result records counts before and after, pending batches, attempt counts and stop reason. Open ledger/ledger.json on the local /evidence page for individual comparisons. Exit 2 indicates a partial or held result, including a pause. Exit 1 rejects the request or evidence. Ignore incomplete output after an error. A matched net balance can hide offsetting omissions. Event agreement does not establish allocation, ownership, terminal classification or complete token history.

## Compare captured Ethereum indexes

Add `--compare-indexes` to check both directions of two independently queried account histories. For a pinned version 1 packet the following command is offline.

```sh
python3 -B tracer/prepare_packet.py --packet "$CASE" --pin "$PACKET_PIN" \
  --compare-indexes --out "$NEW_DIRECTORY"
```

For a prepared capture use `--replay "$EVIDENCE" --pin "$CAPTURE_PIN"` instead. Include the ledger directory and pin as above to reuse supplemental RPC evidence. The comparison itself adds no public requests. Acquisition and supplemental calls still require their usual explicit options. Use the flag again on replay. Without it the legacy profile is unchanged.

* Read the latest observation's ledger/REVIEW.md and ledger/indexes.json alongside ledger/ledger.json. The result and CLI summary include the comparison digest. A held base review stops before this step.
* The range is the full inclusive observation for each expanded Ethereum wallet with plain code and matching nonce checks. SQD address and topic streams are compared with Routescan account pages (tokentx and txlistinternal, ascending, 10,000 rows per page to a short page). Only three-topic Transfer records and positive non-root CALL values are in scope. Other balance changes and token mechanics remain unknown.
* Check both range boundaries before interpreting counts. Missing filters, unfinished pages and unsupported ranges leave coverage unknown. Matching rows alone cannot establish absence of other events. A self-transfer contributes to both directions. Counts of comparison groups can differ from counts of raw rows.
* Exact matches require the same transaction hash, block, transaction position, log index or execution path, parties, asset and raw amount. When an account row lacks a position, a unique corresponding receipt log or successful trace credit can supply it. An explorer trace ID is never an execution path. Duplicate and unresolved groups retain their observations and stay partial. An observation on just one covered side or a conflict holds the supplemental review. Partial and held results exit 2. Review the accounting and index statuses separately. Agreement does not establish independent upstreams, allocation or provenance.

## Open the latest reviewed Ethereum trace

For a private version 1 packet, run this offline command with its separately trusted input digest.

```sh
python3 -B tracer/prepare_packet.py --packet "$CASE" --pin "$PACKET_PIN" --out "$NEW_DIRECTORY"
```

This is equivalent to adding `--compare-indexes`. For preparation or updates with other ledger options, explicitly include `--compare-indexes` to request the same summary. A held base review stops before export. Exit 2 can still produce a partial or held supplemental review. Disregard incomplete output on exit 1.

Read `SUMMARY.md` or open `summary.json` in the local `/evidence` page and enter the **summaryPin** printed by the trusted CLI. Keep the pin separately. A checksum binds the file to that run. The browser does not authenticate the operator or query the chain. The export is limited to 40 MB. For an oversized export the terminal still returns `traceSummary`.

Selected principal includes allocated fees. Dated credit and unclassified principal exclude those fees. The percentage uses the full selected principal. A category requires a reviewed registry and evidence covering the observation. Late, expired, revoked or contradictory records cannot add credit. A held review withholds service credit. Missing required evidence rejects the packet. An absent optional registry means unavailable, and zero credited never establishes zero actual service exposure. A standalone `incident.json` retains its original trace stops and excludes this dated overlay.

## BNB Chain from a single approved historical native credit

Use `--bnb` to prepare the [two-hop direct payment profile](PACKET.md#bnb-chain-direct-payments).
This separate mode starts from a reviewed internal BNB credit. The operator is responsible
for the public source review. It does not use the feed or infer a native credit from a token debit.

Create a private directory containing only plan.json. Supply exactly these fields.

| Field | Value |
|---|---|
| version | bnb-preparation/1 |
| chainId | 56 |
| tx, recipient | Lowercase transaction hash and destination of the selected credit |
| location, amount | Exact internal path such as `trace:0.1`, and positive decimal string in wei |
| first, through | Integer seed block and fixed inclusive end, up to 500,000 blocks apart |
| maxAttempts | 1–500 HTTP attempts including failed calls and retries |

Review the plan and retain its SHA-256 separately. No branch, label, destination list or provider URL is accepted.

```sh
python3 -B tracer/prepare_packet.py --bnb --acquire "$PLAN" --pin "$PLAN_PIN" --out "$RUN"
python3 -B tracer/prepare_packet.py --bnb --replay "$RUN/evidence" --pin "$CAPTURE_PIN" --out "$REPLAY"
```

The online command checks the network, dRPC public height and historical BSC header before reading
the selected transaction. The cutoff must be at least seven days old and more than 64 blocks behind.
It uses the [BSC public RPC](https://docs.bnbchain.org/bnb-smart-chain/developers/json_rpc/json-rpc-endpoint/)
for transactions, receipts and headers, and the [SQD Portal](https://portal.sqd.dev/datasets)
for filtered history. SQD requests start at least 505 ms apart. BSC and dRPC each use at least 400 ms.
There are at most five retries for transient errors. Refusals stop collection.
There are no historical state, contract or write requests.

Discovery reuses the packet walk. The checker requests exact records on demand, derives recipients
from allocated payments and verifies later sender activity separately. No fee or observation is
added to principal. Sealed attempts, including errors, stay in evidence/. Retain the capturePin
from the command. If interrupted before sealing, preserve the raw checkpoint and do not trust it as a replay.

Read review/summary.json first. A held result has no payment packet. A partial result includes
review/packet/ and review/checked/REVIEW.md. Both exit 2. Code 1 rejects invalid inputs or paths.
A cursor shows the last returned page boundary only. Filtered pages cannot certify complete history.
The review reports observed nonce discontinuities and leaves account state and actual terminal shares unknown.

### Optional offline recovery

After a retry or attempt limit only, an earlier pinned `bnb-direct/1` packet for precisely the same
seed and bounds can supply cached responses. Point to its private input directory with packet.json
and history/. This reads no report or manually supplied hops.

```sh
python3 -B tracer/prepare_packet.py --bnb --replay "$RUN/evidence" --pin "$CAPTURE_PIN" \
  --bnb-cache "$OLD_PACKET" --bnb-cache-pin "$OLD_PACKET_PIN" --out "$RECOVERED"
```

The original capture stays held. The new summary separates original and combined page boundaries
and reports the reused response count. Successful reads take precedence only after agreement on
all previously captured fields. The public height may advance. Exact request keys, full traversal
and cutoff hashes must match. Missing responses, conflicts and unused cache entries reject recovery.
A changed split is accepted only for a parent-linked continuation of a held source history.
Recovery does not continue online or retry a denial.

To use smaller pages, supply a separately reviewed and re-pinned copy of the
[direct packet cache](PACKET.md#bnb-chain-direct-payments). Keep the original evidence unchanged.
In the copy, use the actual SQD Tape records for the missing sender interval. Omit superseded
page versions from the copy only after checking their overlapping records for agreement.
Never change response bytes to fit an old query. Keep the same approved credit and final cutoff.

The first linked query starts at the held source cursor plus one. Each successive query starts
one past the preceding page and must carry that block's hash as `parentBlockHash`.
Keep every filter, field and dataset unchanged. Each page must reach its own inclusive
`toBlock` and the last must reach the frozen cutoff. Missing links, changed filters, overlaps
or a conflicting final header reject recovery. Use the same replay command and pin the
new packet.json. The optional `linkedSourcePages` count is included in `reusedResponses`.
These checks bind page boundaries. They cannot detect every omitted event within a response.
The original acquisition remains held.

## BNB Chain direct standard token review

Use this explicit one-hop profile for an independently reviewed historical transfer to one
recipient. It handles missing general RPC receipts by requesting the official BSC receipt
directly. Set TX to the seed hash, WALLET to the receiving address, TOKEN to the contract
address and END to the fixed inclusive height. Use lowercase hex. Keep all paths private
and outside Git. Use new directories. This command takes no API keys.

    python3 -B tracer/cli.py --bnb-token --chain 56 --tx "$TX" --recipient "$WALLET" --asset "$TOKEN" --through "$END" --hops 1 --budget 150 --live "$TAPE" --out "$OUT"
    python3 -B tracer/cli.py --bnb-token --chain 56 --tx "$TX" --recipient "$WALLET" --asset "$TOKEN" --through "$END" --hops 1 --budget 150 --replay "$TAPE" --out "$REPLAY"

Exit 2 is intentional in both cases. Inspect the new output directory.

* A partial report.json and report.md require a single positive selected credit,
  an SQD wallet stream through END, and exact BSC transaction, receipt and header
  agreement for the seed and each subsequent observed positive debit. The cutoff
  must be at least seven days old, over 64 blocks deep and within 100,000 blocks
  of the seed. dRPC supplies chain and height checks. Save the tape privately.
* A held.json means missing or contradictory evidence prevented this report.
  Inspect the reason and preserve the original tape. Never retry around a refusal.

The directToken section separates raw selected, assigned, unallocated and excess
units. Other indexed credits never increase principal. BNB network fees cover
only checked debit transactions sent by this wallet. A single index can omit
entire transactions. Empty results imply no holding claim. Token mechanics,
opening balances, onward hops, service labels, recovery and cross-chain settlement
are outside this review. Use only for standard Transfer semantics. A matching
event establishes observed movement only. The usual prepared BNB native-credit
packet is a separate command.

## Prepare a reviewed BNB token seed

After a human has reviewed the disclosure and selected a specific historical
standard Transfer, create a private folder containing only plan.json. Use this
profile for a BNB Chain token, separate from the native --bnb mode. No feed
file, downstream transactions, account or API key is required. The citation
is local review metadata. The command never opens it or interprets its text.

| Key | Exact format |
|---|---|
| version | bnb-token-review/1 |
| incident | Short project or incident identifier, no personal labels |
| source | HTTPS disclosure URL with a plain path, no query or fragment |
| publishedDay, reviewedAt | Publication date YYYY-MM-DD and review instant with UTC offset |
| chainId | Integer 56 |
| tx, block, blockHash, index, logIndex | Seed transaction hash, height, block hash, transaction position and block-wide log position. Positions are zero-based integers |
| asset, sender, recipient | Token contract and exact Transfer sender and recipient |
| raw | Positive base-10 string in token base units |
| through, throughHash | Inclusive end height and its exact header hash |
| maxAttempts | Integer 1–500, all HTTP attempts including retries |

Use lowercase 0x identifiers. Review the plan independently before trusting
its SHA-256. Pass that digest as PLAN_PIN. Choose new private output paths
outside all repositories. Use Python 3.12 from the repository root.

    python3 -B tracer/prepare_packet.py --bnb-token --acquire "$SOURCE" --pin "$PLAN_PIN" --out "$RUN"
    python3 -B tracer/prepare_packet.py --bnb-token --replay "$RUN/evidence" --pin "$CAPTURE_PIN" --out "$REPLAY"

Keep the printed capturePin separately for the second command. It commits to
the plan, ordered historical records and collection status. Offline replay
checks those records against the same requests. It never fills missing data.
Acquisition time includes online validation. offlineMs measures the local
recheck. No timing measures first-alert latency.

* Exit 1 rejects invalid inputs, damaged captures or unsafe paths. Disregard
  incomplete directories. Preserve the previous evidence.
* Exit 2 with held in review/summary.json records the reason, operation, last
  indexed page boundary and number of matched debit transactions. No payment
  report is issued. A refusal stops collection.
* Exit 2 with partial includes review/report.json and review/report.md.
  As in the direct profile above, dRPC checks chain and depth. Official BSC
  receipts and headers must agree with the selected event and observed
  debits. SQD enumerates the wallet history through the fixed cutoff.
  The index can miss transactions. Service share stays unknown. No further
  hops, verified token balances, proof of recovery or incident-wide claim.

The same age, depth and range limits as the direct profile apply. The citation
URL never determines a provider or causes a request. All approval data
stays in the private plan and summary.

### Second-wallet BNB token observations

The optional `bnb-token-review/2` plan uses the same command, pins and fields as
version 1. Add `"observeOnly": []` or a sorted, unique array of lower-case
first-hop recipient addresses where the reviewer requires an allocation stop.
Include known service routes here. These restrictions cannot select a payment,
supply a label or add a recipient. An unmatched address holds the run. Pin the
complete amended plan before acquisition. Version 1 remains one hop.

The second query covers all positive allocated recipients (maximum 64) for
the selected asset from the earliest payment block through the original
cutoff. The same total HTTP budget applies. Missing pages or receipt mismatches
hold the review. A single filtered history cannot prove completeness.

Read `review/report.json` → `continuation` and the final section of
`report.md` separately from the original first-hop graph. Direct means a
distinct later successful transaction from that account to the token with
zero native value and one retained Transfer log, matched by index and
receipt. This does not establish wallet type or rule out other activity.
Indirect, shared, circular or ambiguous debits prevent onward allocation
for that branch. Counts and fee totals cover matched direct sends only.

`observedRaw` includes activity at review stops. Never add it to principal.
`allocatedRaw` in this section counts only the chronological selected portion
of those sends. Each claim references a first-hop transaction and log.
Other deposits add no capacity. `unextendedRaw` is selected principal
without a supported second allocation, including any first-hop residual.
It cannot be interpreted as a holding. All units are raw token integers
except BNB fees in wei. No third hop, destination label or settlement is inferred.

## Prepare a second-wallet token review

Use a reviewed historical Ethereum trace with a fixed numeric cutoff.
Keep the original two-hop CLI outputs together outside Git. Use
`--live "$CASE/history" --out "$CASE/result"` on the original trace
with `--hops 2 --floor 1/1000` and a single token selection.
The standard CLI writes the JSON and Markdown under `result/`.
The existing flat `report.json` and `history/` layout also works.
The checkpoint covers the JSON report and numbered evidence, including
an existing `support/` tape when present. Markdown is never evidence.

Record this digest at handoff. Verify the selected credit, cutoff and
digest independently before permitting any new calls.

```sh
python3 tracer/packet.py --token-continuation --root "$CASE" --digest
python3 tracer/prepare_packet.py --token-continuation --supplement "$CASE" \
  --pin "$PIN" --collect-ledger 24 --out "$DEST"
```

The example permits 24 additional HTTP attempts including retries. Use at
most 500 minus the number of previous support records. This budget is
separate from the original trace and counts against the incident budget.
Limit one invocation further with `--ledger-calls N`. Resume into a fresh
destination with the same input, pin and budget, adding
`--ledger-from "$DEST/ledger" --ledger-pin "$LEDGER_PIN"` using the last
sealed ledgerPin. A refusal or interrupted retry cannot be resumed as a
fresh request. Do not restart a denied acquisition.

The source must already contain the successful seed, cutoff header, nonce
observations and both SQD and Routescan histories for the root and selected
wallets. The window can span at most 100,000 block increments, ending at
least seven days ago. Initial direct receipts must already establish which
wallets qualify. Preparation checks up to four largest eligible recipients.
It requests only missing historical headers, transaction records,
receipts and code flags from dRPC in batches of up to three. It never
requests a balance from a token contract. Incomplete indexes or conflicting
records can hold the check. No report or address label alone authorizes a
new lookup.

Reproduce the assembled review offline using packetPin from stdout.
Alternatively replay the original base and sealed journal with
`--replay "$CASE" --pin "$PIN" --ledger-from "$DEST/ledger" --ledger-pin "$LEDGER_PIN"`.
For BNB use the version 2 token preparation's evidence directory and
capturePin. It stays observation-only with one index.

```sh
python3 tracer/prepare_packet.py --token-continuation --replay "$DEST/evidence" \
  --pin "$PACKET_PIN" --out "$REPLAY"
python3 tracer/prepare_packet.py --token-continuation --bnb-token \
  --replay "$BNB/evidence" --pin "$CAPTURE_PIN" --out "$CONTROL"
```

Exit 2 indicates a partial or held review. Inspect stdout for the stop
reason, pending batches, new attempts and timings. Acquisition includes
pacing and journal writes. Offline processing excludes that stage. Neither
measures alert latency. Exit 1 rejects input or paths. Keep the original
checkpoint. If a summary was produced, load `review/summary.json` on
local `/evidence` with summaryPin. See [per-credit limits](PACKET.md#review-direct-token-continuations-offline).
No observation establishes a holding or actual coin provenance.
