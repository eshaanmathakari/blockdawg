# Documented return destinations

This optional offline summary covers the latest checked observation of a paired Polygon token review. It requires direct standard transfer logs with independent event checks and pinned block headers. Use Python 3.12 from the repository root. Keep inputs and outputs outside every checkout.

First run the ordinary [intake](INTAKE_PACKET.md) or [packet](PACKET.md) command with an approved version 2 input. Review the case ID, selected credits, ledger range, token contract and information cutoff. The same command with --return-summary alone shows that documentary evidence is unavailable. To include an independently reviewed designation, supply its file and a separately trusted SHA-256.

```sh
python3 -B tracer/intake_packet.py --root "$CASE" --pin "$INTAKE_PIN" --out "$RESULT" \
  --return-summary --return-source "$SOURCE" --return-pin "$SOURCE_PIN"

python3 -B tracer/packet.py --root "$DIRECT_CASE" --pin "$PACKET_PIN" --out "$DIRECT_RESULT" \
  --return-summary --return-source "$DIRECT_SOURCE" --return-pin "$DIRECT_SOURCE_PIN"
```

Open summary.json on the local /evidence page and enter the summaryPin printed by the CLI. SUMMARY.md includes transaction links. Use a new output path when changing any input. Without the option, existing output formats and bytes are preserved. A partial or held packet still exits 2. An invalid attachment, missing required payment header, conflicting designation or service overlap rejects the export with exit 1.

## Source review

Use an independently citable public project announcement or a dated independent publication explicitly documenting the incident's designated return address on Polygon. Review the source for applicability, changes, contradictions and withdrawals. If evidence is ambiguous or missing, omit the attachment. A matching transfer alone is insufficient. The operator is responsible for checking the publication and the incident relationship. The offline command validates the reviewed projection and its pin and does not authenticate or fetch the publisher.

Use a private JSON object under 32 KiB with exactly these fields.

* version is return-source/1. inputPin is the full SHA-256 of the exact intake.json or packet.json being checked. caseId matches the latest snapshot. chainId is 137. asset and destination are lowercase hex token and return addresses with 0x prefix.
* citations is an array of one to eight distinct records. Each record has source (public HTTPS article URL with plain path, no query or fragment), purpose (documented-return), designation (the exact address rendered as `Polygon: 0x…`), context (short source excerpt with explicit return language and no personal data), published (UTC calendar date YYYY-MM-DD), reviewedAt (actual review time in UTC seconds ending Z), firstBlock and lastBlock (inclusive integer bounds for which the reviewer substantiated the designation).
* Every citation must cover each matching payment, have a publication day no later than its UTC block day and have been reviewed by the information cutoff. Day precision cannot establish publication before a payment within that day. For a later documentary review, freeze a separate intake with a later information cutoff, retain the original and keep the ledger cutoff fixed. Never backdate the review.

## Reading the result

Amounts are integer units of one token. Each transaction and log position counts once even when multiple credits fund it. Gross less allocated amount is outside the selection. The credited share divides allocated payments by original selected principal. Allocated token fees and service credit stay separate. The remaining balance includes unclassified amounts. Native network fees are outside this token view.

Missing documentary evidence and withheld reviews have unknown shares. Zero percent requires an applicable reviewed designation and a checked selection with no matching payment. A prior held observation keeps its status. Missing or conflicting payment evidence withholds credit. Event agreement leaves allocation confidence unchanged. Traced funds leave first. Neither payment nor designation proves identity, control, restitution, coin provenance or actual recovery.
