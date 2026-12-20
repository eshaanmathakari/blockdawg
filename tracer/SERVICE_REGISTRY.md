# Reviewing historical service destinations

Use this offline [paired comparison](DATED.md) input to annotate ending balances at documented services. No addresses or catalog are supplied. Review the exact archived edition, source terms, permitted use and service context independently. Keep evidence and output private.

## Admission

Use a publisher's own public service documentation, a dated public agency record, or a licensed dataset with traceable primary citations. Require an exact Ethereum-compatible chain and address assignment plus an explicit service category in the same edition or in a clearly linked record for the same service. A name tag, similar address, unverified user submission, present-day page, approximate publication date or payment pattern alone is insufficient. Use only the categories exchange, bridge and mixer. Omit personal data. A category describes a destination. It cannot establish control, service use, responsibility, actual mixing or later disposition.

Predeclare the admissible sources, maximum age and review interval before examining results. Check reassignments, corrections and withdrawals. Record the earliest defensible start and a conservative exclusive end, shortened to any known assignment limit or review deadline. Distinguish these operator review limits from publisher-stated dates in your private rationale. Use null for uncertain bounds or missing evidence. Never invent an assignment period.

## Schema

Start with a private registry.json such as this empty catalog.

```json
{"version":"service-intervals/1","maxAgeDays":30,"entries":[],"revocations":[]}
```

The total entry and revocation count is bounded at 5,000 within 6 MB. Every object uses exactly the listed fields. Timestamps are UTC seconds in YYYY-MM-DDTHH:MM:SSZ form.

* An entry has chainId (integer), address (lowercase nonzero EVM address), category, validFrom (inclusive), validUntil (exclusive), addressSource and categorySource. Each non-null source is an observation. A single document supporting both facts can be used twice.
* An observation has source (original HTTPS URL with simple path), archive (the exact timestamped Web Archive HTTPS URL), pageSHA256 (64 lowercase hex digits of the archived response), observedAt (the archive's UTC capture time) and collectedAt (actual later retrieval time). Check the archived response timestamp and content yourself. The software binds the two URLs, times and pins. It does not fetch URLs or authenticate publisher content.
* A revocation has chainId, address, effectiveAt and evidence (the published correction observation). A known revocation effective by the last included block withdraws all claims for that chain and address. The resolver never automatically reactivates an address. A null effectiveAt or null evidence keeps the address unclassified. Future public observations have no effect before their capture date.
* maxAgeDays is an integer from 1 through 365. It limits the age of the most recent corroborating observation, measured to the last included block. Both records still have to support the assignment for the entire selected interval. Check each record's continued applicability separately. The age ceiling cannot establish continued validity.

## Evaluation

Each revision uses its own information cutoff. The entire ledger interval from the earliest selected credit through the final included block must fit within a single reviewed assignment. Both observations must be public by the first credit. This conservative rule can miss services first documented mid-window. Collection can occur later. Later evidence known by the information cutoff can invalidate an earlier assignment but cannot create positive credit for earlier movements. Unknown bounds or evidence suppress support when relevant. Invalid syntax, duplicate claims or inconsistent clocks reject the input.

The resolver isolates networks, withholds conflicting categories intersecting the ledger interval and never sums multiple sources for one destination. Among qualifying same-category records it selects the most recent corroboration with deterministic tie breaking. The comparison still refuses to treat a seed or crossed service as an endpoint.

After updating registryPin and the pair pin, run the command from DATED.md. The dated-endpoints/2 output keeps the original payment and principal fields. It adds exclusion reasons for relevant balances and two signed raw-unit changes. registryRevaluation measures the change in supported early balances under the update labels. movementAtUpdateLabels measures the change from those revalued early balances to the updated balances. Their sum is the change in admitted balances. supportedChange is null if either observation has no eligible labels. A zero in a supported subtotal when coverage is unknown cannot establish absence of movement.

Run the synthetic controls with the following command.

```sh
python3 -B -m unittest discover -s tracer -p test_service_registry.py
```
