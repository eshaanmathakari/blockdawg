# BlockDawg Observatory

**Trace Studio v0.7b** · Run `docker compose up --build`, then open
[Trace Studio](http://localhost:3000/trace) → **Inspect replay results**.
Choose the Uniswap V3 history and select **Open trace** to inspect two swaps
and an onward USDT transfer without an API key. See [live tracing](#live-scope)
for provider limits and [acceptance](#v07b-replay-and-acceptance) for verification.

**Open, reproducible, exact-accounting blockchain incident forensics and defensive observatory.**

BlockDawg unifies historical exact-accounting fund-flow tracing, Watchdog v2 deployment triage, defensive static source analysis, a temporal knowledge graph, an evidence-grounded deterministic investigator, and a strictly defensive action playbook engine behind one stdlib-first Python 3.12 core (`observatory/`), FastAPI service (`backend/`), and live Next.js Observatory (`frontend/`).

Every allocation states its convention explicitly — it measures flow under that accounting rule and cannot by itself establish ownership, guilt, or individual coin provenance.

## Core Principles

- **Exact accounting:** All monetary quantities use exact integer raw strings (`wei`, token base units) and exact `Decimal`/`Fraction` arithmetic — binary floats and booleans are rejected for money.
- **Content-pinned reproducibility:** Incident records (`incident-record/2`), trace reports (`dual-trace-report/1`), scan reports (`scan-report/1`), and investigation briefs (`investigation-brief/1`) carry canonical SHA-256 pins for tamper detection and byte-for-byte replay.
- **Explicit coverage gaps:** Missing, truncated, or failing RPC responses are recorded as explicit `CoverageGap` entries and non-zero CLI exit codes — never disguised as zero activity or silent success.
- **Anti-future-leakage time travel:** `TemporalKnowledgeGraph.snapshot_as_of(ts)`, `find_similar_incidents(..., as_of_ts=ts)`, and Watchdog's `replay_benchmark` enforce strict `as_of` cutoffs so future incidents, protocols, funders, and revision statuses never leak into historical views.
- **Evidence-grounded investigation:** Primary facts (`on_chain_fact` / `static_observation`) are separated from inferences, external claims, conflicts, unsupported claims (any external claim lacking primary `evidence_refs` backing), and explicit unknowns/abstentions.
- **Honest provenance & defensive posture:** Seeded historical incidents (`historical_documented`) are distinguished from clearly marked `[SYNTHETIC]` scenarios (`synthetic_scenario`). Playbooks are strictly defensive (`containment`, `verification`, `forensics`, `communication`) — zero exploit generation.

## Architecture

| Component | Path | Purpose |
|---|---|---|
| **Observatory Core** | `observatory/` | Pure Python 3.12 stdlib engine: 10-vector taxonomy (`taxonomy.py`), defensive playbook engine (`defense_engine.py`), content-pinned `IncidentRecord` v2 + Watchdog/Scanner/Tracer adapters (`incident_model.py`), time-aware `TemporalKnowledgeGraph` (`knowledge_graph.py`), deterministic `EvidenceInvestigator` with optional `VerifierPlugin` hook (`investigator.py`), curated 10-item seed corpus (`corpus.py`), and thread-safe SQLite `ObservatoryStore` (`store.py`). |
| **Backend API (v0.3.0)** | `backend/` | Mounts backward-compatible `/api/v2/incidents*` (`incident_api.py`) alongside 14 Observatory endpoints under `/api/v2/observatory/*` (`observatory_api.py`), backed by SQLite (`BLOCKDAWG_OBSERVATORY_DB`, auto-seeded idempotently). |
| **Live Observatory UI** | `frontend/` | Next.js App Router dashboard consuming live `/api/v2/observatory/*` endpoints across `/` (overview), `/incidents/[id]` (timeline, temporal graph, investigation brief, claim reconciliation, defensive playbook), `/analyze` (deployment triage, source scan, tx-bundle FIFO vs Haircut accounting, promote to incident), and `/benchmark` (live benchmark & fault-injection telemetry). |
| **Watchdog v2** | `watchdog/` | Protocol-agnostic deployment triage (`blockdawg-heuristic-v2`), explicit `CoverageReport` / `CoverageGap` tracking, offline-honest `ContextualVerifier` (`verification_mode="contextual_only"`), and strict `as_of` replay & generalization benchmark (`python3 -B -S -m watchdog.replay_benchmark`). |
| **Defensive Scanner** | `scanner/` | Authorized local static source analysis with semantic generalization checks, remediation advisories, and out-of-sample holdout benchmark (`python3 -B -S -m scanner.holdout_benchmark`). |
| **Forensic Tracer** | `tracer/` | Exact FIFO (Clayton's Case) + Haircut (pro-rata) dual-accounting engine (`dual_accounting.py`), content-pinned replayable slice bundles, cross-chain correlation, and multi-chain historical workflows. |

## Run the Observatory Locally

### 1. Start the Backend API

From the repository root (default SQLite database path is `data/observatory.db`, ignored by Git; override with `BLOCKDAWG_OBSERVATORY_DB`):

```sh
BLOCKDAWG_OBSERVATORY_DB=data/observatory.db uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Key endpoints under `/api/v2/observatory`:
- `GET /health`, `GET /taxonomy`, `GET /coverage`, `GET /presets`, `GET /benchmarks`
- `GET /incidents`, `POST /incidents`, `GET /incidents/{incident_id}`
- `GET /incidents/{incident_id}/graph?as_of=<unix_ts>`
- `GET /incidents/{incident_id}/investigation`
- `POST /incidents/{incident_id}/claims`, `POST /incidents/{incident_id}/evidence`
- `POST /analyze/deployment`, `POST /analyze/source`, `POST /analyze/tx-bundle`

### 2. Start the Frontend

```sh
cd frontend
npm ci --ignore-scripts --no-audit --no-fund
NEXT_PUBLIC_API_URL=http://127.0.0.1:8000 NEXT_TELEMETRY_DISABLED=1 npm run build
NEXT_TELEMETRY_DISABLED=1 node node_modules/next/dist/bin/next start --hostname 127.0.0.1 --port 3000
```

Active routes:
- `/` — Observatory overview (live health, taxonomy, corpus summary, filters)
- `/incidents/[id]` — Incident workspace with temporal graph time-travel, revision milestones, investigation brief, claim reconciliation, and defensive playbook
- `/analyze` — Interactive triage for deployments, source code, and transaction bundles (exact FIFO vs Haircut) with optional promotion into the SQLite incident store
- `/benchmark` — Live Watchdog replay/generalization metrics, Scanner in-distribution vs holdout metrics, RPC fault-injection verification, and corpus investigator checks
- `/evidence` — Local offline JSON evidence & scorecard verifier (unchanged; zero backend required)
- `/live` — Frozen legacy live view (unchanged per `frontend/app/live/FROZEN.md`)

## Offline Demos & Benchmarks

Pure Python 3.12 standard library commands from the repository root:

```sh
# Offline synthetic FIFO vs Haircut tracer demo
python3 -I -B -S tracer/demo.py

# Watchdog v2 time-bounded replay & generalization benchmark
python3 -B -S -m watchdog.replay_benchmark

# Defensive scanner curated & out-of-sample holdout benchmarks
python3 -B -S -m scanner.benchmark
python3 -B -S -m scanner.holdout_benchmark

# Offline multi-scenario slice tuner
python3 -B -S -m tracer.slice_tuner run
```

See [manual historical jobs and private local review](AUTONOMY.md) and [tracer/README.md](tracer/README.md) for historical packet workflows.

## Test Suites

Run all 7 test suites from the repository root:

```sh
python3 -B -S -m unittest discover -s observatory -p 'test_*.py' -v
python3 -B -S -m unittest discover -s watchdog -p 'test_*.py' -v
python3 -B -S -m unittest discover -s scanner -p 'test_*.py' -v
python3 -B -m unittest discover -s backend -p 'test_*.py' -v
python3 -B -S -m unittest discover -s tracer -p test_demo.py -v
python3 -B -S -m unittest discover -s ethereum -p 'test_*.py' -v
node --experimental-strip-types --test frontend/tests/*.test.mjs
```

Note: `backend/test_observatory_api.py` runs an ephemeral `uvicorn` HTTP integration test using stdlib `urllib.request`, so `uvicorn` and `fastapi` must be installed in the Python environment. Optional `solc` tests in `scanner/` skip cleanly when local `solc` is unavailable.

For the full `tracer/` suite, install test dependencies in an isolated venv:

```sh
env_dir=$(mktemp -d)
python3 -m venv "$env_dir"
. "$env_dir/bin/activate"
python -m pip install -r tracer/requirements-test.txt
python -B -m unittest discover -s tracer
```

## Historical Chain Coverage

| Chain | Available checks | Important limits |
|---|---|---|
| Ethereum | [Native graphs and accounting](tracer/CHECK.md), fees, selected token/conversion receipts, bridge extraction | Historical archive coverage depends on configured RPC/indexer endpoints. |
| BNB Chain | [Native transfers and outer receipts](tracer/README.md) | Unresolved nonce gaps and missing historical state prevent full reconciliation. |
| Arbitrum One | [Internal credit and paired first-hop fees](tracer/ARBITRUM.md) | Single-source internal execution and missing state boundaries can keep reviews partial. |
| Base | [Paired WETH/ETH accounting](tracer/BASE_PAIR.md), post-Fjord/Isthmus/Jovian fee schedules, direct token payments | Live archive completeness depends on provider support. |
| Polygon | [Same-token credits, shared payments, and event checks](tracer/PACKET.md) | Direct payments from selected accounts; onward multi-wallet coverage bounded by indexers. |

## Module Status

- **Active Unified Stack (`observatory/`, `backend/`, `watchdog/`, `scanner/`, `frontend/`):** BlockDawg Observatory v0.3.0 with SQLite persistence, exact accounting, explicit coverage reporting, and backward-compatible `/api/v2/incidents*` routes.
- **Frozen (`frontend/app/live/FROZEN.md`):** Legacy `/live` page and local `/evidence` verifier remain intact.
- **Archived (`archive/legacy-v1-stack` branch):** Legacy Neo4j/LLM/mock v1 backend, `docker-compose.yml`, and root Hardhat scaffold remain archived off `main`.

## Trace Studio

Run `docker compose up --build` from the repository root. Open
[localhost:3000/trace](http://localhost:3000/trace). The first image build
downloads dependencies. Once built, all three exercises run offline.
No wallet, RPC key, or .env file is required.

* **Bridge** follows synthetic ETH from Ethereum to Arbitrum, with an unresolved THORChain exit. To try expansion, launch with two hops, select the Arbitrum recipient and expand two more hops.
* **Divergence** sends 10 ETH into a wallet that receives another 90 ETH. FIFO allocates 9 ETH to exchange deposits and Haircut allocates 0.9 ETH.
* **Loop** splits the flow, revisits an earlier address in a new epoch, and reaches both a mixer and an exchange.

All exercises use `synthetic_fixture` provenance. A packet is a draft for
human review. The app never contacts an exchange, sends a transaction, or
freezes assets. FIFO (Clayton's Case) and Haircut (Pro-Rata) describe accounting
conventions. Neither proves ownership, criminal involvement, or coin provenance.

### Live scope

Select a transaction hash or wallet on Ethereum, Arbitrum, Base, Polygon or
BNB Chain. Wallet mode chooses the first observed inbound credit in the
available history. Select a transaction for a specific starting credit. Supply
an ERC-20 contract for token mode. Multiple same-token credits in a seed
receipt need separate review. The budget counts provider calls. Public
endpoints can reject, truncate or throttle queries. A native RPC fallback
covers up to four blocks and reports the missing history. Internal traces,
prior clean balances, gas and historical label coverage may be incomplete.
Treat remaining balances as ledger allocations, not current wallet balances.

The client tries public RPCs and indexers subject to a per-job request budget,
provider rate limits, backoff and circuit breakers. Routescan and Blockscout
coverage varies by chain. BNB has no hosted Blockscout fallback. Inspect
`GET /api/v2/observatory/trace/providers/health` for per-process counts,
key modes, backoff and circuit states. The private response tape stays in
memory for client replay. SQLite stores the normalized DAG tape.

The decoder checks Uniswap V2 and V3, Curve, Balancer V2, 1inch and 0x events
against same-receipt movements. Each verified swap carries FIFO and Haircut
allocations into the output token at the exact ratio of raw amounts. The
inspector shows both units. Ambiguous routing and missing payout evidence
leave gaps. Unknown clean balances can change the attribution.

| Bridge | Required evidence for supported live routes |
|---|---|
| Across V3 | SpokePool deposit and fill receipts with matching origin, destination and deposit ID |
| Circle CCTP V1 | USDC burn and destination mint with matching source domain and nonce |
| LayerZero OFT | Matching GUID on registered Stargate V2 ETH or USDC pools |
| THORChain | Same-unit EVM router payout with an OUT memo referencing the inbound transaction and matching recipient |

Across uses a fill locator. Other destination searches cover at most 1,920
blocks. Unsupported assets, non-EVM targets such as LTC, and missing exits
remain unresolved. A failed seed lookup produces no principal or packet.
Live investigations remain unverified on promotion.

Optional overrides are listed in [the environment example](.env.example).
Set `ALCHEMY_API_KEY`, `ETHERSCAN_API_KEY`, or a trusted
`BLOCKDAWG_RPC_ETH`, `BLOCKDAWG_RPC_ARB`, `BLOCKDAWG_RPC_BASE`,
`BLOCKDAWG_RPC_POLYGON` or `BLOCKDAWG_RPC_BSC` endpoint in a local .env.
For additional labels, mount the unmodified eth-labels accounts.csv read-only
and set `BLOCKDAWG_LABELS_CSV` inside the backend container. The existing
[CSV compiler](tracer/build_labels.py) checks the pinned revision and digest.

### Storage and offline review

Compose binds ports 3000 and 8000 to loopback and shares the backend
network namespace with Next.js. The trace proxy connects over loopback.
`BLOCKDAWG_LOCAL_TRACE=1` enables private local investigations. Outside
local mode, requests need `BLOCKDAWG_ADMIN_TOKEN` via Bearer or
`X-BlockDawg-Admin-Token`. Treat the local workspace as single-user.
Do not expose the UI or proxy to the public internet. Run one backend worker.
SQLite and embedded replay tapes persist in the `observatory_data` volume.
`docker compose down` retains it. Removing that volume erases investigations.

Download the JSON packet in the studio. From a checkout with Python 3.12, run

```sh
python3 -B -S -m tracer.verify_freeze_packet --packet packet.json
# Optionally compare with the saved dag object from the job response
python3 -B -S -m tracer.verify_freeze_packet --packet packet.json --dag dag.json
```

The pin detects changes relative to the saved evidence. Store it independently.
It does not authenticate a provider or prove that data was complete.
For an isolated smoke test install `backend/requirements.txt` into a local
Python 3.12 environment, activate it and run `scripts/smoke_dag_e2e.sh`.
See [the wire contract](docs/v0.6_dag_contract.md) for endpoint details.

## v0.7b replay and acceptance

Run `docker compose up --build` and open [Evidence review](http://localhost:3000/scan)
or [Trace Studio](http://localhost:3000/trace). No API key is required for
the offline examples. With the services running, execute
`scripts/smoke_v07_e2e.sh` from the repository root.

* **Evidence review** builds four synthetic reports from trace fixtures.
  Export canonical JSON, SARIF 2.1.0, Markdown or printable HTML. Verify a
  JSON export with `python3 -B -S -m scanner.verify_audit_report --report report.json`.
  A promotion creates a private, unreviewed synthetic incident.
* **Trace Studio** separates four historical tapes from five synthetic
  scenarios at `GET /api/v2/observatory/trace/field-scorecard`. The historical
  cases cover Ethereum transfers, Uniswap V3, an Across USDC fill on Base
  and a THORChain deposit with an unresolved Litecoin exit. These selected
  receipts cannot measure full historical recovery or provider reliability.
  The smoke script verifies collection hashes, conservation, the converted
  Uniswap packet and the synthetic bridge packet offline.
* **Wallet watches** persist selections and alerts in SQLite v6. Each open
  event stream polls one watched wallet at a time. To enable polling without
  an open browser, set `BLOCKDAWG_WATCH_BACKGROUND=1` in `.env` and restart
  with `docker compose up -d`. The worker rotates across the eight most
  recently updated live watches, polling one node per 30 seconds and stopping
  after 120 idle seconds. Historical replay jobs cannot be watched.

Inspect the [live tracing contract](docs/v0.7b_live_tracing_contract.md)
and the [v0.7 wire contract](docs/v0.7_unified_contract.md). Investigators
must verify evidence, labels and gaps independently before outreach.
