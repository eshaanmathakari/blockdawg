# Reviewed historical credits in one offline run

Use Python 3.12 from the repository root. Run the two-credit example with no network, labels or historical files.

```sh
python3 -B -m unittest discover -s tracer -p test_multi_handoff.py
```

For a private case, D is a trusted review directory outside Git, PIN is the approved lower-case SHA256 of review.json and OUT is a fresh directory under an existing private parent.

```sh
python3 -B tracer/multi_handoff.py --root "$D" --pin "$PIN" --out "$OUT"
```

The command has no network mode. It checks the reviewed selection against a saved feed, dRPC records and SQD, then runs the [incident engine](INCIDENT.md) once for all credits in block and transaction order. It runs the separate accounting implementation on the resulting report. Shared payments debit each credit only up to its remaining balance. A missing record, unsupported scope, disagreement or partial check stops the run without issuing a checked report. The [single-credit command](HANDOFF.md) remains available.

## Evidence and trust

An operator reads the dated primary disclosure and transaction sources outside this tool. Check authorship, chain, UTC incident date, role, units and all selected transfers manually. Only include direct initial loss evidence. Leave recovery, release, proposal, unclear and incidental transfers out. Keep a separate list of exclusions. Never accept a review or digest supplied by the document under assessment.

Keep the directory and local code immutable during the run. Avoid symlinks and parent traversal. The review selects no local paths. It pins the feed, source projection and checker inputs. Supply the review pin from a separate trusted record. These hashes detect changes after review. They cannot authenticate a publisher, infer a transfer's purpose or detect deliberately misdescribed evidence. A project disclosure is context only, even when a separate source names a transaction. Dates describe the source used and may predate later edits.

Use these fixed names under D.

- **feed.gz** holds the existing historical DefiLlama projection for a completed UTC day. The incident must uniquely match the reviewed project, day and chain in the screened feed.
- **history/** contains consecutive 00001.gz and subsequent projected captures for one network. Include the chain ID, head more than 64 blocks after cutoff, successful transaction and receipt, block header, internal path where applicable, matching indexed records and the onward history required by the selected profile.
- **links.json** contains version `incident-links/2`, one disclosure and a losses array. Both disclosure and every loss specify project, day (YYYY-MM-DD), exact HTTPS source, published (date), lookupStarted and retrieved (UTC instants), and purpose. Use plain domain and path URLs with letters, digits, hyphens, underscores and slashes in the path.
  - The disclosure has purpose `incident-confirmation` and a short excerpt naming the project and incident without links.
  - Each loss has purpose `initial-loss`, integer chainId, format and evidence. For `explorer-link`, evidence is the single reviewed clause and explicit chain-specific explorer link described in HANDOFF.md. For `published-table`, evidence is an object with transaction (explicit lowercase transaction hash), asset, recipient and raw. Preserve the source table separately. Convert published quantities to integer strings only with documented units. Never construct a missing ID.
- **review.json** contains version `historical-review/2`, project, day, integer sourceIndex and chainId, inclusive integer cutoff, feedSHA256 and corpusSHA256 over exact feed.gz and links.json bytes, checkerPin, disclosure (exact project URL) and selections in losses order. Each selection contains source (exact URL), publisherType (`project` or `security-publisher`) and credit with block, index, sender, recipient, asset, raw, kind and location as described in INCIDENT.md. Require one positive credit per distinct transaction and one to 64 selections. Supply lowercase addresses, integer positions and decimal string quantities. Use duplicate-free JSON.

## Prepare a separate checker fingerprint

Before running, review the expected scope independently. Use the exact incident-credits/1 manifest fields version, chainId, cutoff, credits. In each credit add tx from the published ID, source from the selection and support `published transaction`. Order by block and transaction index. Use Python JSON with sort_keys=True, indent=2 and one trailing newline. For the graph profile use version `graph-scope/1` instead and include maxHops 8 and aggregateFloor `1/1000`. Run only the applicable fingerprint command on the reviewed scope and keep its output in checkerPin.

```sh
# Ethereum ETH graph with a pinned local label map prepared as in README.md
python3 -B tracer/check_graph.py --manifest "$SCOPE" --tape "$D/history" --labels tracer/labels.json --fingerprint

# Polygon direct ERC-20 debits for a single token contract and receiving address
python3 -B tracer/reconcile.py --manifest "$SCOPE" --tape "$D/history" --fingerprint
```

The native check covers supported outer payments and fees. Unsupported conversion evidence aborts this checked export. The token profile requires contiguous sender-filtered log pages and matching receipts. It checks one hop only and excludes service labelling, native fees and general wallet history. A zero labelled amount in that profile has no classification meaning.

## Results

Open incident.json in the existing /evidence viewer. Keep incident.md, manifest.json, check.json, provenance.json and graph.json when present. The check binds the report hash and evidence fingerprint. The provenance record separates the incident-wide feed estimate, selected raw units, unknown additional seeds, source classes and capture times. Standard output times local processing only. Neither the checker nor replay independently acquires data or measures first-alert latency.
