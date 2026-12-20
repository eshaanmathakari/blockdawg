# Historical cross-chain backtest

Run locally from the repository root on Python 3.12. Keep all inputs and outputs outside Git. All paths are fixed relative to an approved, immutable private directory. The runner reads projected historical evidence offline. It does not follow links, run a tracer, publish results or acquire new records.

    python3 -B -m unittest discover -s tracer -p test_backtest.py
    python3 -B tracer/backtest.py --root "$PRIVATE_DIR" --pin "$APPROVED_SUITE_SHA256" > "$FRESH_OUTPUT"

Use a fresh output file. Exit 1 indicates a fatal suite or reference error with no JSON. Exit 2 carries usable results with a hold, incomplete accounting, an explicit contradiction or a case without positive reference targets. Exit 0 means the run had none of those conditions. No exit code certifies accuracy. See test_backtest.py for a synthetic construction with blank, exact and partial controls.

## Freeze before scoring

Save suite.json and pin its exact SHA256 independently. Use version historical-suite/1, reservedCount as an integer, addresses and events as the SHA256 of addresses.json and events.json respectively, or null for a whole unavailable panel. Use unchanged [address](BENCHMARK.md) and [event](EVENTS.md) references with their own splits, categories, evidence tiers, sources and original cutoffs. Keep reserved cases physically separate. Include only their count here. Exclude reserved identifiers, references and reports at preparation time.

Include one to 100 entries in cases. Each entry contains the following fields.

| Field | Meaning |
|---|---|
| id | Unique case folder and panel ID, 1–64 ASCII letters, digits, underscores or hyphens |
| chainId, cutoff | Supported EVM chain ID and positive inclusive historical block |
| cohort | development or supplemental, separate from each original panel's split |
| source, scope | HTTPS citation and selected or incident. Incident scope also needs scopeSource citing the reviewed complete seed set |
| credits | Ordered objects with tx, location, block, asset and raw. Use the exact hash and outer, trace or log identity, canonical native symbol or lowercase token address and positive integer raw units |
| report | SHA256 of report.json, or null for a missing report |
| checker | graph, token or unsupported |
| evidence | Checker fingerprint from the approved inputs, null only for unsupported |
| bridge | Boolean for the optional graph event tape and registry |

Each case is a single chain and asset. Separate unlike units before scoring. Use one selection per incident within a cohort for incident-level interpretation. A given credit may appear only once in the entire batch. The existing terminal panels require one credit per referenced selection. Multi-credit reports can undergo accounting without invented endpoint references. An incident scope is an operator assertion. The runner cannot prove that a disclosed seed set covers the entire loss.

Use a folder named after each id. Place the original first-pass-1 or incident-credits/1 JSON there as report.json. For graph checks use [check_graph.py](CHECK.md) evidence named manifest.json, history/ and labels.json. Add registry.json and events/ if bridge is true. For direct Polygon token checks use [reconcile.py](CHECK.md) with manifest.json and history/ only. Freeze using the corresponding checker's --fingerprint with --manifest, --tape and, where applicable, --labels, --events and --registry. Use the exact reviewed checker manifest. Editing a projection changes its fingerprint. Unsupported cases have no checker files.

## Interpret the results

* Each cohort lists every configured network even with zero cases. Inspect chains, assets and caseIds before any combined count. Coverage denominators include all selected cases, including missing reports and holds. Missing or invalid reports produce no hits. Corrupt or missing required panels abort the suite. A null fraction means the reference denominator is unknown or empty.
* Address endpoint recall uses unique sourced destinations by case, asset and category. Exact events use transaction and event identity, observed facts and positive allocated value. A partial allocation can count one hit. Material measures credited raw units divided by gross reference units for that chain, asset and panel. Avoid combining panels or interpreting gross volume as principal. selectedRaw and byCredit describe the selected basis separately.
* Macro means average per-case recall among cases with references. Counts with and without references accompany them. The other ratios use integer totals. Evidence tiers and service categories remain distinct. Terminal classification, allocation confidence and payment agreement are independent questions.
* A pinned report is scored even if the independent accounting check holds. Use recallByAccounting to identify those hits. Reconciled covers only the indicated checker scope. Missing or conflicting evidence stays held. Supplemental event classifications, full incident history and independent upstream acquisition are outside these accounting checks.
* Published sources can postdate the observation block. Day comparisons use the original reference metadata. No timestamp is inferred from a chain record, and no alert latency or historical availability is assumed.
