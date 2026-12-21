# Extend a private historical review once

Use Python 3.12 with pycryptodome 3.23.0. Start with a reconciled [prepared review](PREPARE.md) from an independently approved old incident. Keep the original review directory containing evidence, packet and result.json immutable, outside any checkout. Use private directories with no symlinks. Keep the plan separate and record its SHA-256 after operator review.

## Freeze the plan

Supply exactly these fields in one local JSON object.

| Field | Meaning |
|---|---|
| version | historical-extension/1 |
| chainId | Integer 1 for Ethereum native accounting or 137 for direct Polygon token debits. Must match the approved credits. |
| capturePin | SHA-256 of the original evidence/capture.json from the trusted first run |
| resultPin | SHA-256 of the original result.json, including its approved packet inventory |
| cutoff | Inclusive fixed block number strictly after the old cutoff |
| endBy | UTC upper bound for that block, later than the prior block time and at least seven days old |
| sourcesBy | Later UTC information cutoff at least endBy and no later than now. The reviewed source bytes remain fixed. |
| maxAttempts | Positive integer including retries. Original and fresh attempts together cannot exceed 5,000. |

Use UTC to seconds with a trailing Z. The complete interval must fit 365 days and a height difference of 1,000,000. The new cutoff must be more than 64 blocks behind the saved height. Plan one HTTP request per three added headers rounded up, plus history, any state, confirmations and retries. See PREPARE.md for provider limits. For Polygon allow one additional request per 300 blocks rounded up for sender logs, plus checks for each matching block and payment. For Ethereum account for each prior frontier, paginated index and closing state, even with no new payments.

## Acquire or replay

Run from the repository root. Set PRIOR to the original review directory, PLAN to the reviewed file, PLAN_PIN to its approved lowercase SHA-256 and OUT to a fresh path under an existing private parent.

    python3 -B tracer/update_packet.py --prior "$PRIOR" --acquire "$PLAN" --pin "$PLAN_PIN" --out "$OUT"

Record the printed capturePin as DELTA_PIN. Keep the entire delta directory with that pin. For offline replay set COPY to another unused destination.

    python3 -B tracer/update_packet.py --prior "$PRIOR" --replay "$OUT/review/delta" --pin "$DELTA_PIN" --out "$COPY"
    cmp "$OUT/review/result.json" "$COPY/review/result.json"

Exit 0 means both selected observations reconciled. Exit 1 rejects invalid inputs or an unsafe destination. Exit 2 preserves a held or incomplete review. A fresh attempt needs its own output path. Replay the delta to check a prior outcome without any public requests. Never sum observations or overwrite the prior evidence.

## Evidence and limits

The command rebuilds the original including every packet digest before opening the public reader. It reuses exact requests, the original depth observation, opening state and the saved header immediately after the old cutoff. That last header anchors a parent-linked sequence through the new adjacent block. The older capture did not store its parent link back to the old cutoff. This checks continuity relative to the pinned anchor, without fresh confirmation of the old chain or a consensus proof.

Only the uncovered interval is queried for activity. Ethereum joins disjoint SQD and Routescan intervals, reuses opening state and checks closing nonces and code. Missing prior observations for a newly reached wallet can hold a revision. Polygon joins sender-filtered log pages, with receipt checks and separate event corroboration where available. Polygon native fees, onward balances, conversions and undated service labels are outside this profile. Provider agreement on a transfer never upgrades the allocation convention. The standard intake, payment capacity and accounting checks run on both observations. Earlier movements and fees must remain unchanged.

Read review/result.json for status, reason, original and delta pins, attempts by provider, unique prior query count, output digests and per-asset changes in raw units. Prior counts include all records checked during reconstruction, including retries. Inspect review/packet/REVIEW.md, comparison.json and update/check/snapshot.json when available. Unknown and held results are not zero activity. The report describes the offline accounting step. The separate delta/capture.json lists actual acquisition timestamps, elapsed time, method counts, stage, hold and ordered per-attempt digests. Each digest maps to the corresponding five-digit gzip file starting at 00001. The CLI prints prior replay, acquisition wall and revision milliseconds separately. All times are retrospective processing measurements. The command does not refresh documentary sources, poll, publish, schedule, or automatically chain revisions.

## Continue an Ethereum ledger review

The same [optional Ethereum checks](PREPARE.md#collect-missing-ethereum-ledger-checks) apply to the later observation. Keep the original review and sibling ledger directory intact. Supply its separately trusted ledgerPin as PRIOR_LEDGER_PIN. Omit that flag only if the original preparation had no ledger supplement.

```sh
python3 -B tracer/update_packet.py --prior "$PRIOR" --prior-ledger-pin "$PRIOR_LEDGER_PIN" \
  --acquire "$PLAN" --pin "$PLAN_PIN" --collect-ledger 40 --out "$OUT"
python3 -B tracer/update_packet.py --prior "$PRIOR" --prior-ledger-pin "$PRIOR_LEDGER_PIN" \
  --replay "$OUT/review/delta" --pin "$DELTA_PIN" \
  --ledger-from "$OUT/ledger" --ledger-pin "$LEDGER_PIN" --out "$COPY"
```

If the delta has already been acquired, replace `--acquire "$PLAN" --pin "$PLAN_PIN"` with `--supplement "$DELTA" --pin "$DELTA_PIN"`. For a paused run add the later ledger-from and ledger-pin options to that supplement command. Use a new output path every time. The original and extension evidence are verified before supplemental reads. Prior exact reads remain available, but an earlier closing block cannot supply the new closing balance. A prior refusal or ledger conflict blocks continuation. Compare both ledger results separately from the original payment and fee comparison. The ledger option does not change earlier accounting.

Add [`--compare-indexes`](PREPARE.md#compare-captured-ethereum-indexes) to both the update and replay commands to compare the combined historical window. Inspect the new ledger/indexes.json for directional coverage and disagreements. The flag adds no acquisition, changes no earlier packet and cannot fill gaps in the original evidence.
