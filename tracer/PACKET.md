# One-command private historical review

Use Python 3.12 from a clean checkout. Start with a frozen, independently reviewed case directory and its separately trusted packet.json SHA-256. Use only permitted historical public records. This command never contacts a provider. The standard profile needs neither a current label map nor an existing report. For the [Arbitrum One source comparison](ARBITRUM.md#compare-two-source-observations-in-a-private-packet), include the approved first-pass report and original labels file. Keep inputs and output in separate private directories outside all Git checkouts. Supply an existing output parent.

```sh
python3 -B tracer/packet.py --root "$CASE" --pin "$PACKET_PIN" --out "$RESULT"
```

Read REVIEW.md first. A zero exit means the included observations reconciled against saved evidence. Code 2 means held or partial, with explicit decisions in the packet. Code 1 indicates an error such as a wrong pin, unsupported evidence, incomplete required history or a changed output directory. No new packet is committed on error. A reconciled selection can still have provider gaps and unknown service coverage. No status authorizes publication.

## Prepare a frozen case

The smallest example records a missing marker. Store the following as packet.json in an otherwise empty private directory.

```json
{
  "version": "historical-packet/1",
  "caseId": "example",
  "chainId": 1,
  "marker": null,
  "windowSeconds": 86400,
  "materialBps": 10,
  "registryPin": null,
  "observations": [{"asOf": null, "selection": null}]
}
```

Use a short lowercase case ID with digits and hyphens as needed. For a documented public marker, use UTC seconds for marker and asOf. The initial row corresponds to early/ and an optional second row to update/. Use chronological information cutoffs. Keep the same credits and earlier payment prefix for comparable revisions. The ledger ends at the earlier of the information cutoff and the first credit plus windowSeconds. For a retrospective control add observeUntil to each row with separate increasing UTC ledger cutoffs inside that window. Use materialBps from 1 through 10000 for the minimum material payment in a comparison.

For each non-null selection, supply only scope.json and history/ under its directory. Use the [snapshot scope and capture format](SNAPSHOT.md) with the [reviewed credit sources](SNAPSHOT.md#review-schema). Ethereum uses graph-scope/1 with eight hops and a 0.1% aggregate floor. Polygon uses incident-credits/1 with one recipient and token, direct debits only. No conversion, pooled allocation claim or bridge traversal is supported here. Up to 5,000 contiguous five-digit gzip records per observation and 128 MB per compressed and decoded set apply. Never include prior reports, executable files, private credentials or arbitrary links.

1. Review archival evidence and the marker manually. The exact initial credit must be documented, distinguishable from recoveries and corroborated on the correct chain. Capture time bounds demonstrated availability. A ledger timestamp cannot establish when an alert appeared.
2. From the checkout fingerprint each scope and history with the existing checker. For the first row use the command below and repeat with update as needed.

```sh
python3 -B tracer/reconcile.py --manifest "$CASE/early/scope.json" --tape "$CASE/early/history" --fingerprint
```

3. Set selection to an object containing only evidencePin from that command and references in scope credit order. Each reference has source, archive, pageSHA256, link and purpose as defined in the snapshot schema. Use null selection and omit that observation directory if the credit or complete evidence is unavailable. A missing public marker or a reference archived after the cutoff withholds the observation. Held output omits future links and amounts.
4. For optional service evidence place a [time-limited registry](SERVICE_REGISTRY.md) in registry.json and set registryPin to its SHA-256. Otherwise omit the file and leave the pin null. Current local discovery labels are disabled. A zero labelled subtotal in raw trace files has no historical meaning. Use the reviewed service share or unknown in REVIEW.md.
5. Freeze the entire input. Review its dates, purpose, source text, rights and hashes independently. Supply the trusted digest of the exact packet.json bytes through PACKET_PIN. Hashes bind supplied bytes and cannot authenticate the original publisher.

## Review or resume

Each available observation has decision.json, trace/incident.json and Markdown, check/snapshot.json and Markdown. The snapshot contains the separately recomputed payment, balance and fee checks. Optional services.json contains annotated balances, sources and exclusions. A comparable pair adds comparison.json and Markdown. A held first observation cannot supply a zero baseline for a later checked report. A failed required reconciliation stops the entire run. The checker and tracer share captures, so this is no independent acquisition.

manifest.json records input pins, statuses and SHA-256 for each generated file except itself. Directory entries use null. Retain the trusted pin, source version, inputs and manifest separately. Repeating the same command rebuilds from scratch and accepts an existing result only on an exact tree match. Existing partial or changed folders are never repaired in place. Use a new path. Avoid concurrent writers. For a separate replay use a fresh result path and compare the two folders with diff -ru.

```sh
python3 -B -m unittest discover -s tracer -p test_packet.py
```

## Version 2 direct token review

Use the same approved Polygon scope and historical files. Set the version in packet.json to `historical-packet/2` before approval, then independently review and pin the new bytes. The version is part of the pin. Use a fresh output directory outside any checkout.

```sh
python3 -B tracer/packet.py --root "$CASE" --pin "$PACKET_PIN" --out "$RESULT"
```

The command now performs the [two-interface check](CHECK.md#compare-direct-token-payments-with-a-second-source) automatically for each eligible observation. Version 1 still uses its original checks and output. Version 2 accepts Polygon direct token debits only. Supply the approved historical dRPC records and Polygon SQD stream observations in the same frozen history. No extra requests are made.

* Read manifest.json for the overall status and individual observation decisions. The version 2 snapshot records accounting in status and the stronger decision in reviewStatus. The packet decisions, CLI and summary use the stronger decision. Decision files include accountingStatus and tokenReview.
* See check/snapshot.json under each observation for accounting.tokenEvidence with the gross raw Transfer, state, mismatched fields and capture record numbers. Snapshot and trace Markdown show each event and the observed amount. Trace JSON, its digest and the allocated amounts and confidence retain their original meaning. Shared payments count once.
* Missing secondary evidence, no payments or a contradiction holds that observation. A contradiction holds the whole packet. An otherwise mixed pair is partial. Held and partial packets exit 2. Invalid primary records, unsupported scopes or broken pins exit 1 without committing output. A successful review exits 0. A withheld source reveals no payment data.
* When both ledgers reconcile, comparison.json and comparison.md separate new payments from evidence changes to old ones. The comparison uses chain, transaction and log index. Prior canonical identities and allocations must still agree. A missing observation cannot serve as a zero baseline. Service comparisons require both observations to have matched payment evidence.

The event comparator distinguishes multiple logs in a transaction, including equal values. Production direct accounting still rejects multiple qualifying debit logs in the same transaction. A second unrelated log alone does not establish a second debit. Agreement on a Transfer cannot prove coin provenance.

## Ethereum balances and direct events

For an offline Ethereum graph review, keep the version 1 observation and history format above. Change the version to `historical-packet/3` and add this top-level field for a single observation.

```json
"ledger": {"early": {"pins": [], "requested": []}}
```

For two observations also include an `update` entry inside `ledger` with its own two arrays. Run the same packet command with the new trusted packet digest. This option applies to frozen Ethereum graph packets only. Earlier profiles retain their original output.

* Put unique lowercase transaction hashes in `requested` for direct checks of observed positive internal calls and standard Transfer logs involving expanded plain wallets. Include the original transaction and successful receipt, plus trace_transaction for internal value. The checker compares SQD records with saved Ethereum dRPC records at the same block and position, using the exact call path or log index, parties, asset and raw amount. Internal credits require a unique qualifying path to that recipient. Ambiguous or inconsistent records cannot match.
* Use `pins` for optional supplemental dRPC captures. Keep the original history intact. Put contiguous gzip records in a sibling `early-rpc/` or `update-rpc/` directory, numbered from one with five digits and the .gz extension. Pin each compressed file by SHA-256 in order. Omit the directory for an empty array. Supply ordinary tracer captures only, up to 2,000 files, 4 MB compressed each and 32 MB decoded total per observation. Supported reads are eth_getBalance, eth_getBlockByNumber, eth_getTransactionByHash, eth_getTransactionReceipt and trace_transaction, individually or in batches of up to three.
* For expanded wallets with empty code and matching nonce counts, include balances at the block before first traced inflow and at cutoff. The difference in wei is closing minus opening minus net external and checked internal credits plus execution gas costs. The comparison requires contiguous index filters in both directions. Missing state, gaps or unverified internal legs leave it unavailable. Zero difference cannot exclude compensating omissions or prove complete history.

Read REVIEW.md and each decision.json for separate accounting and ledger outcomes. Open `early/check/ledger.json` or `update/check/ledger.json` locally on /evidence for individual rows. Matched covers only the specific comparison. Missing means required evidence was unavailable. Conflicting evidence holds the packet. Unrequested events are marked not-checked. Missing or unchecked records, no eligible wallets and trace provider issues leave an otherwise consistent review partial. Source holds still withhold the observation. The viewer validates the projection locally. Rebuild from the trusted packet pin to authenticate the underlying comparison. No movement check upgrades allocation confidence, validates token economics or establishes a service destination.

For paired Polygon observations, see [documented return destinations](RETURNS.md) for the optional pinned summary and local viewer.

## BNB Chain direct payments

Run the same packet command above with an independently pinned `bnb-direct/1` selection.
Read REVIEW.md and review.json. Exit 2 is intentional. This profile shows observed payments
from one native execution credit, including capped allocations through one intermediate sender.
It cannot prove a token conversion, wallet code, ownership, archive state, a terminal share or complete history.
External sender activity at a destination is supporting evidence only. It never adds a third hop.

Use exactly these packet.json fields

- `version` set to `bnb-direct/1`, integer `chainId` 56, lowercase `tx` and `recipient`,
  `location` such as `trace:1.0`, positive decimal string `amount` in wei,
  integer `first` at that credit and inclusive historical `through` up to 500,000 blocks later.
- `history` lists SHA-256 digests of up to 500 approved gzip Tape rows under history/
  in order, starting at the five-digit file for row one. Keep one successful record per required request.
  Retain raw attempts privately outside the packet. Never drop a conflict to create a packet.

Review the following inputs before pinning. The command reads locally only.

1. A saved dRPC head more than 64 blocks beyond the cutoff, BSC chain ID,
   transaction, successful receipt and header, SQD dataset index and
   `anchor.execution_query` tree for a zero-value outer with one matching internal credit.
2. The source's full `live.stream` query from first through cutoff. For all positive allocated
   destinations, use `bnb_direct.query(sorted_addresses, first_payment_block, through)`.
   Advance each cursor one past the last returned block. The two index views must agree on shared payments.
3. Official BSC transaction and receipt for each sender debit through exhaustion, including
   fee-only sends. Use `bnb_direct.projection` as the Tape projection for positive payments
   and sender witnesses, plus their headers. This retains nonce, chain ID, type,
   empty-input flag and log count. Only unique simple direct entries with 21,000 gas
   can expand. Calls or repeated entries remain unclassified.
4. For a second direct payment, use `bnb_direct.query([destination], payment_block, through, True)`
   up to the first subsequent successful external send with official confirmation, or through the cutoff.
   Failure to see one gives no evidence of a holding. A missing input, altered pin,
   duplicate, conflicting receipt or observed nonce gap before exhaustion rejects the packet.

Only successful native sends and observed gas enter the arithmetic. One selected lot leaves first,
payment before fee. Hop amounts overlap. Do not sum them or combine this result with separate seed runs.

## Review direct token continuations offline

Use the optional `--token-continuation` profile for a reviewed single-token
`first-pass-1` report. Make a new private input directory outside Git.
Copy the original `report.json` and exactly one of the following layouts.

* **Ethereum** — `history/` and `support/` numbered gzip tapes. The two-hop
  report must use the 1/1000 aggregate floor. Supply the original SQD and
  Routescan histories for the seed wallet and up to four largest eligible
  direct recipients, ordered by assigned amount then address. Include
  dRPC chain and cutoff headers, relevant payment headers, transactions,
  receipts, boundary nonces and code checks before first credit and at
  cutoff. Supplementary records must use the same capture format. A
  standalone CLI trace may lack these checks.
* **BNB Chain** — the complete `evidence/` folder from
  [reviewed token preparation](PREPARE.md) with a version 2 plan and its
  matching `review/report.json` copied to the input root. The packet
  replays the original plan and requires byte agreement. Single-index
  activity stays observation-only in this profile even when the original
  tracer proposed an allocation.

```sh
python3 tracer/packet.py --token-continuation --root "$INPUT" --digest
# Check that digest against the trusted private snapshot before use.
python3 tracer/packet.py --token-continuation --root "$INPUT" --pin "$CHECKPOINT" --out "$DEST"
```

Record the input digest independently at capture handoff. Recomputing it
from an untrusted folder cannot authenticate that folder. Each tape folder
starts at one, uses five-digit sequential filenames and allows 500 entries.
The packet binds filenames and file digests, with a 64 MB total input cap.
On localhost open `/evidence`, choose the resulting `summary.json` and
enter the printed `summaryPin`. The viewer checks integrity and per-credit
arithmetic. Use the CLI to recheck the underlying records.

Exit 2 includes partial reviews and holds. Missing and inconsistent evidence
can suppress all amounts. Invalid layouts, changed pins or occupied paths
return 1 without replacing a packet. Amounts use raw token units. The
native fee subtotal covers only the direct second-hop transactions shown.
Never add first and second hops. A payment can be Confirmed while its
allocation remains provisional. Credits leave first in chronological order
and other deposits add no capacity. Routed, shared or unsupported debits
block allocation through that branch. Unknown opening balances and terminal
share remain unknown. Neither two matching indexes nor a nonce match proves
complete token history. No conversion, coin provenance or recipient identity
is inferred.
