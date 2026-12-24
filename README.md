# BlockDawg

**Open, reproducible, exact-accounting blockchain hack forensics.**

BlockDawg traces historical public fund flows from verified exploit seeds using exact integer and rational (`Fraction`) arithmetic, content-pinned replayable slice bundles, side-by-side allocation conventions (FIFO and Haircut), and independent blind-key scorecards. No silent mock data. No unsourced attributions.

Every allocation states its convention explicitly — it measures flow under that accounting rule and cannot by itself establish ownership, guilt, or individual coin provenance.

## Core Principles

- **Exact accounting:** All on-chain amounts use exact integer raw strings (`wei`, token base units) and exact `Fraction` ratios internally — zero floating-point math on balances or shares.
- **Content-pinned reproducibility:** Slices, trace reports, and scorecards carry canonical SHA-256 pins so third parties can replay and verify results byte-for-byte.
- **Provider-limit provenance:** Missing, truncated, or unserved archive RPC responses are recorded explicitly rather than disguised as zero activity.
- **Zero unsourced attributions:** Terminal labels require cited `https://` primary sources and dates; independent scorecards detect and split out circular labels.
- **Fail loud:** Missing keys or unreachable providers raise explicit errors — never synthetic mock transactions.

## Try it offline (stdlib demo)

From the repository root, using Python 3.12 (standard library only, no wallet, keys, services, Node, or network required):

```sh
python3 -I -B -S tracer/demo.py
```

Run the demo integration tests:

```sh
python3 -B -S -m unittest discover -s tracer -p test_demo.py
```

## Real-hack & replayable workflows

See [manual historical jobs and private local review](AUTONOMY.md) for the bounded autopilot CLI and opt-in workflow.

- **Historical tracer & packet tools:** Start with [tracer/README.md](tracer/README.md), [tracer/PREPARE.md](tracer/PREPARE.md), [tracer/CHECK.md](tracer/CHECK.md), and [tracer/UPDATE.md](tracer/UPDATE.md).
- **One-command reviewed token seed:**
  ```sh
  python3 tracer/prepare_packet.py --token-seed --acquire "$PLAN_DIR" --pin "$PLAN_SHA" --out "$RUN"
  ```
- **Offline multi-scenario slice tuner:**
  ```sh
  python3 -B -S -m tracer.slice_tuner run
  ```
- **[Forensic showcase and Replay Arena](frontend/README.md)** — Start the local app below and open [the synthetic FIFO vs Haircut demo](http://127.0.0.1:3000/evidence?demo=1). The landing page shows fixed project benchmarks. For your own files, choose **Open report** on `/evidence`. The viewer checks dual reports and incident or Arena scorecards locally, without a backend or wallet. Embedded digests detect changes to covered fields. They cannot establish authenticity or verify referenced files.
- **Optional local evidence viewer (`/evidence`):** Generate a marked synthetic comparison outside Git and inspect it locally in Node 22.18+:
  ```sh
  demo_dir=$(mktemp -d)
  python3 -I -B -S tracer/demo.py --view "$demo_dir/demo.json"
  cd frontend
  npm ci --ignore-scripts --no-audit --no-fund
  node --experimental-strip-types --test tests/*.test.mjs
  NEXT_TELEMETRY_DISABLED=1 npm run build
  NEXT_TELEMETRY_DISABLED=1 node node_modules/next/dist/bin/next start --hostname 127.0.0.1 --port 3000
  ```
  Open [http://127.0.0.1:3000/evidence](http://127.0.0.1:3000/evidence), choose the printed file, enter its export SHA-256, and select **Verify and compare**.

## Historical Chain Coverage

| Chain | Available checks | Important limits |
|---|---|---|
| Ethereum | [Native graphs and accounting](tracer/CHECK.md), fees, selected token/conversion receipts, bridge extraction | Historical archive coverage depends on configured RPC/indexer endpoints. |
| BNB Chain | [Native transfers and outer receipts](tracer/README.md) | Unresolved nonce gaps and missing historical state prevent full reconciliation. |
| Arbitrum One | [Internal credit and paired first-hop fees](tracer/ARBITRUM.md) | Single-source internal execution and missing state boundaries can keep reviews partial. |
| Base | [Paired WETH/ETH accounting](tracer/BASE_PAIR.md), post-Fjord/Isthmus/Jovian fee schedules, direct token payments | Live archive completeness depends on provider support. |
| Polygon | [Same-token credits, shared payments, and event checks](tracer/PACKET.md) | Direct payments from selected accounts; onward multi-wallet coverage bounded by indexers. |

## Test Suites

Run the full stdlib and Node suites from the repository root:

```sh
python3 -B -S -m unittest discover -s backend -p 'test_*.py' -v
python3 -B -S -m unittest discover -s scanner -p 'test_*.py' -v
node --experimental-strip-types --test frontend/tests/*.test.mjs
```

For the full `tracer/` and `ethereum/` suites, install test dependencies in an isolated venv:

```sh
env_dir=$(mktemp -d)
python3 -m venv "$env_dir"
. "$env_dir/bin/activate"
python -m pip install -r tracer/requirements-test.txt
python -B -m unittest discover -s tracer
python -B -m unittest discover -s ethereum
```

## Local source review

The [defensive scanner](scanner/README.md) checks authorized local source files with Python 3.12 and no runtime dependencies. Run `python3 -B -S -m scanner.benchmark` to try the curated offline examples. Keep Markdown drafts and SARIF exports private until reviewed and authorized. No findings are uploaded.

## Module status

- **Archived (`archive/legacy-v1-stack` branch):** The legacy Neo4j/LLM/mock v1 backend (`agents/`, `cache/`, `filters/`, `validation/`, `graph_db.py`, `graph_builder.py`, `report_generator.py`, `verifier.py`, `ingestion.py`), `docker-compose.yml`, and root Hardhat scaffold (`hardhat.config.js`, `scripts/deploy.js`, root `package.json`) have been removed from `main` and preserved on branch `archive/legacy-v1-stack`.
- **Frozen** — [The live frontend](frontend/app/live/FROZEN.md) remains unchanged.
- **Active API (`backend/`):** `backend/main.py` mounts only the stdlib-first, tracer-backed `/api/v2/incidents*` router (`backend/incident_api.py`) and `/health` with zero Neo4j or LLM dependencies.
