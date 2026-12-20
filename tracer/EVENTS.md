# Terminal events v1

Run offline with Python 3.12 from the repository root. Use a previously frozen development panel and the SHA-256 recorded before evaluation.

```sh
python3 -m unittest discover -s tracer -p 'test_event*.py'
python3 tracer/event_benchmark.py events.json --sha256 "$DIGEST" --report sample=report.json --out result.json
```

The version is `terminal-events/1`. The original endpoint scorer remains separate. The tests show a complete minimal synthetic case. Keep real panels, captures, results, labels and case documentation private.

* Supply cases with unique id, development split, chainId, seedTx, inclusive start and cutoff blocks, cutoffUtc in UTC, incident source, ISO publicationDate where known, support, publishedHashes, events and negatives. Use support `published-tx` when a dated incident account links the particular transaction. Use `ledger` when a ledger observation supplements a service description. Record imprecise timestamps, observation windows, provenance, unexamined ranges and empty cases in the private manifest. External review must validate citations and the search universe.
* Every event needs tx, block, location (`log:12` or `trace:1.0` for example), terminal, category (bridge, mixer or exchange), asset, raw integer units and a source link. Use exact native symbols or lowercase token contracts. Hash and address strings are lowercase. Identity is unique by chain, transaction and log or trace location. Do not include multiple descriptions of a single economic event. An explicit negative has tx and category. Include one only when that category is excluded for that transaction. Unknowns are outside the reference denominator and must be recorded separately.
* Supply one --report ID=FILE per case. The reader uses bridgeReview transactions joined to their actual annotated FIFO lots. It never upgrades a payment from a router label. The optional terminalEvents field is a trusted, already normalized prediction interface for controls or additional readers. Each object has the same exact event fields plus allocated units and confidence. Never populate real predictions from the reference. No current mixer or exchange adapter is implied by this interface.
* A hit requires the exact event identity, block, category, asset, terminal and observed raw amount, with positive Confirmed or Probable allocation. Partial credit counts one event and only its allocated units. Missing reports, missing allocation, missing event identity and unsupported confidence are abstentions retained in recall. Wrong identities or facts count as misses. Extra predictions are unassessed unless contradicted by explicit negatives. Blank and exact controls test arithmetic only.
* Material coverage is credited / gross expected raw units per chain and asset. Do not add different assets, or treat gross reference volume as stolen principal. Null fractions mean no denominator. Review per-case, publication tier and category outputs before interpreting a pooled figure. No automatic inference of settlement, destination chain or control of funds.
