# Check a direct historical allocation offline

Run Python 3.12 from the repository root. This separate implementation uses only the standard library. It reads files supplied by the reviewer and prints JSON. No network or backend is involved. Keep private files outside Git.

## Prepare a trusted evidence set

Use the original [credit manifest](INCIDENT.md), a dedicated historical capture directory of consecutively numbered gzip files, and the matching report. Decide which inputs to trust independently of the report. Check the archive's prior checksum before extracting. Run these commands in Bash with paths to those files.

    evidence=(--manifest "$MANIFEST" --tape "$HISTORY")

For Ethereum native transfers, include the saved label snapshot. For a report with a supplemental pool review, include both the registry and the separate execution tape.

    evidence+=(--labels "$LABELS")
    evidence+=(--registry "$REGISTRY" --events "$EVENTS")

Omit those two lines for direct token debits. When freezing evidence, record this fingerprint separately from the files to be checked.

    python3 -B tracer/reconcile.py "${evidence[@]}" --fingerprint

The pin is SHA256 of the sorted logical names, each followed by a zero byte and the binary SHA256 of that file's original bytes. The names are manifest, labels, registry, history/00001.gz, events/00001.gz and so on for the files supplied. The report is excluded so modifications to it are checked against the same evidence. A fingerprint created from untrusted files during review cannot establish their origin.

## Run the check

Set PIN to the previously saved value. For a direct historical first-pass-1 Ethereum report, supply a pinned one-credit manifest with its exact cutoff and seed.

    python3 -B tracer/reconcile.py "${evidence[@]}" --pin "$PIN" --report "$REPORT"
    python3 -B -m unittest discover -s tracer -p test_reconcile.py

A reconciled result includes the report digest, counts, one row per seed, one row per allocated payment, evidence locations, and integer totals in base units. A missing record, mismatch or unsupported accounting path exits 1 with an error on stderr. Invalid arguments exit 2. Check the exit code before consuming output.

## Scope

- The incident-credits/1 profile accepts one receiving wallet, one original asset, distinct ordered seed transactions and direct payments with at most one relevant movement per transaction. Check different assets separately. Each payment draws from older credits in FIFO order. An allocation can span credits. Fees consume remaining native capacity once after value. Retained amounts and unclassified payments stay separate from labelled amounts.
- Ethereum native credits require unique successful call paths on the dRPC tape and matching SQD transaction and transfer facts. Trace numbering may differ. The checker tests paired token debits where specified. For outgoing outer transfers it checks contiguous SQD ranges, nonce continuity, Routescan records, dRPC transactions and receipts. This profile supports labelled receivers and retained root balances. Registry-backed internal pool calls are checked separately and add no second principal. The legacy seed additionally requires its Routescan internal record.
- The direct token profile accepts standard Transfer credits on Ethereum or Polygon corroborated by SQD and dRPC. It requires contiguous sender-filtered dRPC logs for debits and verifies corresponding headers and receipts. Debits retain one-provider confidence. No native fees, token opening balance, service classifications or receiver history are inferred.
- These checks do not cover general multi-hop graphs, swaps, cross-chain settlement, other seed kinds, multiple payments in one transaction or arbitrary capture layouts. Evidence is limited to 5,000 records per tape, 40 MB per decoded file and 128 MB combined decoded evidence. Missing data or conflicts can prevent reconciliation.
- The result concerns allocation fields and their supporting records. It does not certify every narrative, operational statistic, mixing note or counterfactual bound. A matching citation means it agrees with a pinned record. No external publication, provider independence, original data acquisition, live completeness, coin provenance or independent reviewer approval is established.

## Compare direct token payments with a second source

For a pinned Polygon incident-credits/1 direct debit report, use the same approved history, scope and report as above. The history must already contain both interfaces. No network calls or edits are made.

    python3 -B tracer/reconcile.py --manifest "$MANIFEST" --tape "$HISTORY" \
      --pin "$PIN" --report "$REPORT" --token-evidence

Omit the flag to retain the original output. The option checks allocated payments after the existing dRPC sender-log, transaction, receipt, block, seed and accounting checks. It compares each whole observed ERC-20 Transfer against the Polygon SQD stream. It requires the same chain, block hash and height, successful transaction hash and position, log index, contract, sender, receiver and exact raw amount. Multiple seed allocations consuming the same payment count once. The original limits on credit and payment multiplicity still apply.

Read tokenEvidence.payments for each result. The receiptRecords and observations record numbers refer to the numbered gzip files in the pinned history. A match requires the transaction and log together in one successful stream observation. Repeated observations from a provider count once. The provider name and exact endpoint must match the supported chain. Aliases, unrelated hosts and failed requests cannot supply a second vote. A competing value at the same slot, failed execution or ambiguous duplicate at that slot is a conflict. An incomplete index view alone is missing evidence. A conflict takes precedence over a match. Retain the original tape to inspect both observations.

* Exit 0 with this option means every allocated payment matched and at least one payment exists.
* Exit 3 returns held JSON with accountingStatus reconciled. Inspect the separate counts for match, missing and conflict. An empty payment set is held as no payments.
* Exit 1 rejects invalid primary evidence, accounting, unsupported input, malformed records or pin mismatches. The existing seed checks are still mandatory. Argument errors exit 2.

The option leaves the original confidence, per-credit allocations and endpoint amounts unchanged. Agreement concerns the transfer itself. It cannot establish the origin of fungible units, independent upstreams, completeness or service identity. Use trusted external pins. The checker cannot authenticate a fabricated capture.
