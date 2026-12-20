# Historical observation and update

Run from the repository root with Python 3.12. This offline command writes two private files in a fresh directory per invocation. Keep inputs, output and pins outside Git. There is no scheduler or network lookup.

## Reproduce a pair

Use separate directories for each observation. Review the marker, archive evidence, cutoffs and hashes independently. Supply the two trusted SHA-256 digests of the exact review.json bytes via EARLY_PIN and UPDATE_PIN. Set WORK to an absolute, existing private directory with no symlinks.

```sh
python3 -B tracer/snapshot.py --root "$WORK/early" --pin "$EARLY_PIN" --out "$WORK/v1"
python3 -B tracer/snapshot.py --root "$WORK/update" --pin "$UPDATE_PIN" --previous "$WORK/v1/snapshot.json" --out "$WORK/v2"
python3 -B -m unittest discover -s tracer -p test_snapshot.py
```

The CLI prints held or reconciled and returns zero when it wrote snapshot.json and snapshot.md. A hold contains no credit data or coverage estimate. A validation error returns nonzero and writes no revision. Investigate errors separately. An unresolved evidence gap may be recorded by explicitly reviewing a null selection.

## Review schema

An observation without an eligible archived credit needs only review.json. For example, an unknown public marker is represented as follows.

```json
{
  "version": "snapshot-review/1",
  "caseId": "example",
  "chainId": 137,
  "marker": null,
  "asOf": null,
  "windowSeconds": 86400,
  "previous": null,
  "selection": null
}
```

For a known marker use UTC timestamps such as 2024-01-01T00:00:00Z for both marker and asOf. The latter is the knowledge cutoff and must be at or after the marker. Keep future material out of the directory. A public observation does not establish the first alert. The update pins the previous snapshot.json digest in previous, preserves the case, marker, chain and window, and advances asOf. Unknown times stay null.

For a supported selection, supply the following files.

* Use an unlabelled incident.json from [the incident CLI](INCIDENT.md). Prepare scopes with no current labels, swaps or supplemental events. Current labels could introduce hindsight.
* Use a scope.json and a numbered history/ capture directory. Ethereum uses graph-scope/1 with trace credits, eight hops and aggregateFloor "1/1000". Polygon uses incident-credits/1 with direct token log credits for one asset and recipient. Use positive decimal strings for raw units and "published transaction" for support. Include location and source on every credit. Use chronological order.
* Pin the capture set and scope with `python3 -B tracer/reconcile.py --manifest "$WORK/update/scope.json" --tape "$WORK/update/history" --fingerprint`. This uses the common fingerprint routine for both profiles without any label file. Record it as selection.evidencePin. Record the SHA-256 of incident.json as selection.reportSHA256.
* Set selection.references to one object per credit, in the same order, up to 64. Each has exactly five fields. Use purpose "initial-loss", source (original HTTPS page with a simple path), archive (https://web.archive.org/web/YYYYMMDDhhmmss/ followed by the exact source URL), pageSHA256 (digest of the observed archive response) and link (canonical HTTPS transaction link on the chain explorer). Use lowercase hashes. The operator checks the archive response time, body, link context and selected credit. The pin attests to that review. The command cannot authenticate web content or prove first publication.
* A single late reference withholds the entire selection. Each documented transaction must already exist by its archive timestamp. Provide the RPC chain ID, historical head more than 64 blocks above cutoff, seed headers and matching index, last included block and next header. The two headers must bracket the earlier of asOf and first credit time plus windowSeconds (1 to 31,536,000). Only headers and depth probes beyond this boundary are needed. For an extension retain the previous boundary header.

## Interpretation

The separate [direct](CHECK.md) or native graph checker reconstructs allocations. Totals and endings cover the selected credits only. Payment counts group shared allocations. Service coverage is unknown even when the internal labelled amount is zero. Ethereum supports external native payments after the seed. Polygon stops at the direct token payment and does not charge native gas against token units. Neither proves provenance, complete incident scope, later disposition, historical provider availability or response speed.

A reconciled update must preserve the original selection and payment prefix. A conflicting earlier allocation, changed evidence for a selected credit, unsupported conversion or missing corroboration requires separate review. The command will not silently replace a checked revision. Keep capture times and processing durations in separate operational logs so repeated runs produce identical report bytes.

## Comparing dated service evidence

Use the [paired comparison](DATED.md) to reproduce both revisions before adding a reviewed historical service registry. For retrospective controls only, snapshot-review/2 adds a separate observeUntil ledger boundary to both reviews. Each must fall within the original observation window and increase on update. Information available at asOf may then be later than the movement being studied. Keep the original review version for contemporaneous reconstructions.
