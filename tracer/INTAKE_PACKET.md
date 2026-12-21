# From reviewed source records to a private packet

Use this command with a trusted, frozen historical review. It combines the saved feed and [reviewed credit selector](MULTI_HANDOFF.md), receipt and index checks, and the [private packet command](PACKET.md). It has no network or publication mode. Use Python 3.12 from the repository root.

```sh
python3 -B tracer/intake_packet.py --root "$CASE" --pin "$INTAKE_PIN" --out "$RESULT"
```

Use a private case directory and a separate fresh output directory outside Git. Existing matching results are accepted only after a complete rebuild. No missing files are filled in and conflicting outputs are preserved. The output parent must already exist. Reject symlinks and keep all inputs stable during the run.

For new joint reviews use **intake-packet/4** below. Earlier versions remain available for byte replay. Never add separate reports, revisions, assets or coverage percentages.

## Freeze the input

1. Prepare the four fixed inputs from MULTI_HANDOFF.md. Use feed.gz, links.json, review.json and the history directory. Require a unique eligible project, UTC incident day and supported chain from the saved feed. The disclosure confirms context. Only explicitly reviewed initial loss links or transaction table entries can provide credits. Reject returns, incidental transfers, ambiguous clauses, personal identifiers, commands and unrelated text. Use only authorized public sources. Independently check publisher, source roles, units, timestamps and the ledger scope. Never let a source supply approvals or paths.
2. Keep credit dates, positions, integer units, hashes and the underlying evidence unchanged. Use the documented sorted, indented expected scope for the separate checker fingerprint. For Ethereum use graph-scope/1 with maxHops 8 and aggregateFloor "1/1000". For Polygon use incident-credits/1 with one token and one recipient. Include every ledger record, including failed attempts, the cutoff block, its next header, seed headers, depth and state checks. Use **no label file** with this profile. The current label map is disabled. If the approved history changes, review and pin a separate copy. The expected scope is a review aid outside CASE. The command derives it again from the selected sources.

```sh
python3 -B tracer/reconcile.py --manifest "$EXPECTED_SCOPE" --tape "$CASE/history" --fingerprint
```

3. Put that verified digest in checkerPin in review.json. Pin the exact feed and corpus bytes there too. Create intake.json beside it as shown below, replacing the placeholder with the exact review.json SHA-256. Take INTAKE_PIN from the independently reviewed intake.json bytes. No manually transcribed packet, report, archive URL or approval from the source document is used.

```json
{
  "version": "intake-packet/1",
  "reviewPin": "<review.json SHA-256>",
  "asOf": ["2024-06-01T16:00:00Z"],
  "extensionPin": null
}
```

Use one or two ordered information cutoffs in UTC seconds. Eligibility starts when the feed, project disclosure and **every** selected initial credit have been observed. Fractional retrieval times round up to the next second. The ledger is reconstructed retrospectively from saved captures. Its last block must fit within the information cutoff and the checked window must span at most 365 days. Verification still runs for withheld inputs. Invalid evidence stops the command.

For two cutoffs using one capture, the first must be held. To compare two checked ledger windows, put a second review.json and history directory under extension/ and supply the second review digest in extensionPin. The second review may change only cutoff and checkerPin. Preserve the earlier boundary header in the extension. Source and credit selections, including their order, must match. A checked update must preserve prior allocations and advance the ledger. After an initial hold, the checked ledger span must be positive.

## Read the result

* Exit 0 indicates that all included observations reconciled. Exit 2 marks a held or partial review. A hold contains no trace, projected credit or coverage estimate. A later checked observation does not turn the earlier hold into a zero baseline. Exit 1 indicates validation or output failure. Nothing is committed on that failure.
* REVIEW.md summarizes decisions and limits. frozen.json records the derived plan. manifest.json binds its digest, the original intake pin and the packet outputs. The original approved corpus and capture pins remain necessary for replay.
* For each checked observation inspect intake-audit.json for original and projected fingerprints, the verified manifest digest, source retrieval bounds, selected movement evidence and the separate feed estimate. scope.json contains the projected scope. See decision.json for provider issues, trace/ for allocations and check/ for the separately recomputed accounting.
* The original reviewed source URLs and prose stay in the operator corpus. Source fields in the projected scope and trace point to generated transaction explorer links for navigation only. The initial credit evidence can be a published table. A transaction link alone cannot prove its purpose. No label assignment is made in this intake profile. Unknown service coverage stays unknown.
* The review start is an operator information cutoff. No public alert time, archived publication date, completeness, independent acquisition or live response speed is inferred. This profile never invents an archive capture. The standalone snapshot and packet commands retain their archive-only reference requirements.

Run synthetic tests without an external provider.

```sh
python3 -B -m unittest discover -s tracer -p test_intake_packet.py
```

## Version 2 Polygon observations

For an approved direct Polygon review set the version in intake.json to `intake-packet/2`, review and pin that new file, and run the same intake command above with a fresh output. It prepares a `historical-packet/2` automatically. Both observations use their own pinned history and the [version 2 token review rules](PACKET.md#version-2-direct-token-review). The source eligibility, approval, privacy, cutoff and no-network rules still apply. An early review with no eligible evidence or no allocation stays held even when a later review matches. Version 1 remains supported.

## Version 3 payment capacity

Use the same command and source permissions. Set version to `intake-packet/3` and add an `exchange` array to intake.json before pinning it. Supply exactly one entry per asOf time. Use null without supplemental evidence. Two observations without supplements use `"exchange": [null, null]`.

For an eligible Ethereum observation, an optional entry has exactly `sha256` (lowercase digest of the exact bytes) and `observed` (approved UTC time in whole seconds ending in Z, at or before the information cutoff). Put the [exchange-receipts/1 evidence](CAPACITY.md) in early-exchange.json or update-exchange.json beside intake.json. Review the observation time, registry, provider projections and emitter scope outside this command. No source URL is fetched. Unselected exchange transactions, future evidence and unapproved files are rejected.

Each eligible window replays one joint selection against the pinned history. The guard groups gross amounts by chain, transaction and exact location, checks each credit in order, and withholds the whole combination on any overclaim. An internal Ethereum seed requires the approved dual-source execution check even when its outer amount is zero. Polygon retains the version 2 direct-token review and separate corroboration requirement. The original strict accounting must reproduce the same report bytes before any reconciliation. Zero observed payments within capacity cannot clear a missing observation. Check REVIEW.md and manifest.json for the packet decision. Each eligible directory has capacity.json with claims and the original input binding. The later window is cumulative. capacityComparison lists changes and counts new payments once.

An incomplete report, unsupported Ethereum asset scope or conversion produces a held diagnostic without a reconciled trace. This version permits explicitly approved Ethereum token seeds for that diagnostic alone. Withdrawal or receipt evidence cannot establish principal attribution. Conversion states describe the individual payment. Verified requires the supported receipt and execution proof. Partial means the token input receipt and router events matched but execution remains unresolved. Held covers missing or incompatible earlier evidence. Only a verified conversion can supply later capacity. Observed return transaction fees are separate wei amounts keyed by transaction. The command never computes a combined value.

For token-to-native execution, [receipt status](https://eips.ethereum.org/EIPS/eip-658) covers the outer call. [REVERT](https://eips.ethereum.org/EIPS/eip-140) rolls back the failed frame and descendants. The checker validates all [trace paths](https://openethereum.github.io/JSONRPC-trace-module#traceaddress-field), frame contexts and child counts before excluding any branch. It accepts only a projected null error or explicit Reverted. A reverted branch must carry no positive native value or payer interaction. Descendants cannot evidence any required payment. Unknown execution, unexplained legs, multiple withdrawals and unsupported token ordering remain unresolved. The legacy standalone check still rejects any failed call.

### Saved claims without reviewed source intake

For a diagnostic only, place the complete [payment-inputs/1](CAPACITY.md) directory under claims/ and put only intake.json beside it. That file has exactly `version` set to `saved-capacity/1` and `capacityPin` set to the approved digest of claims/review.json. Pin intake.json and use the ordinary command. This mode always exits 2 on valid input. See saved/capacity.json for the payment check. A within-capacity observation cannot grant source approval, verify fees generally, establish terminal coverage or authorize aggregation. Invalid inputs exit 1 without committing a packet.

## Version 4 evidence review

For a newly approved intake plan, use `intake-packet/4` in place of `intake-packet/3` with the same fields, re-pin the plan and choose a fresh output. Use Python 3.12 and pycryptodome==3.23.0 for the public address check. Keep original pins for prior versions. All earlier outputs and the saved-claims diagnostic retain their strict behavior.

Version 4 records an issueReview array for each eligible Ethereum observation. The original trace, issue strings and report digest remain unchanged. Read the decision alongside the original provider issues. Two cases have a precise interpretation in this profile.

* The exact coverage notice emitted only when the tracer recorded no issues is informational. It does not certify complete coverage. Other messages, modified notices and a notice mixed with a failure remain unresolved.
* A selected internal native credit can share a transaction with a zero-value outer creation. The transaction and receipt have a null destination. An account index may display the resulting address as both recipient and contractAddress. The comparison requires an explicit null RPC and stream destination, a successful creation root, the selected internal path, full transaction position, block, sender, zero outer value, status, matching timestamp, gas and price, and the same sender nonce from both indexes. Both displayed addresses must match the standard last 20 bytes of Keccak-256 of the [RLP](https://ethereum.org/en/developers/docs/data-structures-and-encoding/rlp/) sender and nonce list. See the [public Ethereum address definition](https://ethereum.org/en/developers/docs/accounts/#contract-accounts). This checks a historical field offline. It creates no new payment or destination. The outer transaction cost is a separate observation. Never add it to the later allocated fees.

Inspect capacity.json for the record numbers, block hash, internal location and fee observation. Any missing required field, unavailable hash library, unexplained disagreement or conflicting duplicate keeps the review held or invalid. The versioned comparison applies only to regenerated approved intake. It cannot promote an imported report or override the ordinary receipt, history, payment capacity or independent accounting checks. Polygon keeps the direct token and corroboration requirements from version 3. A reconciled update cannot clear a held earlier observation.

Run the isolated comparisons with `python3 -B -m unittest discover -s tracer -p test_packet_issues.py`.

## Optional ordered withdrawal evidence

For a reviewed Ethereum `intake-packet/4` plan with pinned exchange evidence, add the exact field `"withdrawals": "ordered-withdrawals/1"` to intake.json. The same option works on the always-held Ethereum `saved-capacity/1` diagnostic. Recompute the approval pin for the new plan, leave the originals untouched and use an empty destination outside the checkout.

```sh
python3 -B tracer/intake_packet.py --root "$CASE" --pin "$PIN" --out "$OUT"
python3 -B -m unittest discover -s tracer -p test_withdrawal_review.py
```

Inspect `capacity.<window>.withdrawals` in manifest.json and the corresponding `withdrawals.rows` in each eligible window's capacity.json. An absent window or zero candidates provides no positive evidence. The candidate set covers reported token payments with a native conversion claim only. The counts refer to observations in that window. They must never be added across revisions.

An ordered row requires a matched receipt and index, one supported router order, matching historical execution context and a unique return to the payer. The checker compares each wrapper Withdrawal log to a separate successful native credit in execution order, checking the wrapper, recipient and raw wei. It retains log indices and call paths. Equal amounts at distinct positions carry a flag. The join describes ordinal agreement. It cannot prove which frame emitted a log. A gap, repeated identity, unsupported context or conflicting amount holds the observation with a null gross subtotal.

Compare grossWei with returnWei and inspect otherNativeCalls in the same transaction. Do not add the return to its inputs or treat a difference as a fee or change. Network fees remain in the original accounting. Neither equality nor a complete ordered match establishes the token route or releases any conversion capacity. The independent conversion decision remains visible as conversionVerified. Missing token provenance or unexplained legs still block allocation. Removing the option restores the original output profile.

For paired Polygon observations, see [documented return destinations](RETURNS.md) for the optional pinned summary and local viewer.
