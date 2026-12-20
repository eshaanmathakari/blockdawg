# Comparing historical endpoints

Run from the repository root with Python 3.12. The command operates entirely offline on two private [review directories](SNAPSHOT.md), early and update, under an existing absolute WORK directory. Use one chain, one asset and one initial recipient. Keep all inputs and reports outside Git. The two reviews must have the same version, ordered cutoffs and the same selected credits.

For Ethereum CLI preparation only, use a fresh isolated checkout. Create the ignored tracer/labels.json with exactly {} before running the incident CLI. Never replace an existing label map. The comparison itself reads no local default map.

Prepare and pin the first review. Run snapshot.py once to obtain the previous snapshot digest required by the update. Prepare the update with that digest. For version 2 only, observeUntil is a UTC timestamp like asOf and limits the ledger independently of the evidence review time. Use this only for a retrospective comparison. Version 1 is unchanged.

In WORK put a registry.json and a pair.json beside the review directories. A minimal registry looks like this.

```json
{"version":"service-archives/1","chainId":1,"entries":[]}
```

Each entry has exactly four fields.

* address is the lowercase, nonzero EVM address on that network. Only one entry per address is allowed.
* category is exchange, bridge or mixer. Use service endpoints only. Omit ambiguous associations and any individual labels.
* addressSource and categorySource are each either null for unavailable evidence or an object containing archive and pageSHA256. Use a timestamped HTTPS capture such as https://web.archive.org/web/20230101000000/https://example.org/service and the 64 lowercase hex digits of the archived response body digest. Only simple hostnames and paths are accepted.

Review the archived text, exact capture time, original publisher, network, address and matching service category before pinning. Retain retrieval logs separately. Both captures must support that same service at the time of the payment and be available by the earliest selected credit. Set uncertain evidence to null. Later or missing sources are ineligible for both observations. Incorrect syntax or conflicting records fail the run. The software checks structure, timestamps and pins. It cannot authenticate an archive, detect stale assignments or verify the operator's interpretation.

Use the following pair.json structure, replacing the placeholders with SHA-256 digests of the exact bytes. Choose materialBps from 1 through 10000 before examining outcomes. Pin the completed pair.json separately and supply its trusted digest in PAIR_PIN.

```json
{"version":"dated-pair/1","earlyPin":"<early/review.json digest>","updatePin":"<update/review.json digest>","registryPin":"<registry.json digest>","materialBps":10}
```

```sh
python3 -B tracer/dated.py --root "$WORK" --pin "$PAIR_PIN" --out "$WORK/result"
python3 -B -m unittest discover -s tracer -p test_dated.py
```

The command rebuilds both snapshots, including their accounting checks. A hold, unchanged final block, changed prior payment, crossed service or service seed stops comparison without writing a partial result. Use a fresh output directory. On success inspect comparison.json and comparison.md plus the early and update snapshots. The registry annotates existing stops only. No historical labels are fed into discovery.

Each new payment is grouped by transaction and location. The threshold compares the allocated amount in that payment with the original selected principal. Sequential movements may reuse funds, so their sum cannot measure net coverage. Seed balance changes include fees. The supported share divides eligible ending balances by original principal, with fees shown separately. Unknown represents unclassified balances. The share is null without eligible registry records. Zero with an eligible registry means zero matches within that registry. The reports establish neither use of a service nor ultimate disposition.

## Time-limited registry

To compare both observations under a multi-network registry with validity intervals, conflicts and withdrawals, use [service-intervals/1](SERVICE_REGISTRY.md) as registry.json. Keep the same pair format. The original service-archives/1 inputs retain their original results.
