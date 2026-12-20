# One-command private historical review

Use Python 3.12 from a clean checkout. Start with a frozen, independently reviewed case directory and its separately trusted packet.json SHA-256. Use only permitted historical public records. This command never contacts a provider. It needs neither a current label map nor an existing report. Keep inputs and output in separate private directories outside all Git checkouts. Supply an existing output parent.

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
