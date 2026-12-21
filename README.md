# BlockDawg

Trace historical public transfers from reviewed credits, check the accounting against saved records and compare two cutoffs locally. Every allocation uses a stated first-out convention. It cannot establish ownership, guilt or which coins moved.

## From a reviewed token seed

Use the [one-command historical review](tracer/PREPARE.md#one-reviewed-token-seed)
with a pinned private plan and a fixed cutoff.

```sh
python3 tracer/prepare_packet.py --token-seed --acquire "$PLAN_DIR" --pin "$PLAN_SHA" --out "$RUN"
```

Ethereum checks a bounded subset of direct second-hop payments.
BNB Chain uses the additional `--bnb-token` flag and withholds onward
allocation with one history index. Inspect `status.json` for partial
(exit 2) or held (exit 3) results. The guide covers offline replay and
resuming the Ethereum supplement. No closing balance or service classification
is assumed.

## Try it offline

From the repository root, use Python 3.12. The demo uses only the standard library and writes no persistent files by default. It runs the preparation, trace, independent accounting and revision code on generated inputs. No wallet, keys, services, Node installation or network access required.

```sh
python3 -I -B -S tracer/demo.py
```

**Synthetic example only.** Two credits totaling 12 raw token units fund one payment of 9. Three units remain at the first cutoff. The next observed payment is 8, of which only 3 are allocated. The shared payment counts once. The checker compares the receipt and index records separately from the allocation. A matched event does not establish provenance.

To run the integration tests, including missing evidence, corrupted captures and changed originals, use

```sh
python3 -B -S -m unittest discover -s tracer -p test_demo.py
```

## Optional local viewer

Generate a marked synthetic comparison in a fresh directory outside Git. Keep the printed export SHA-256. These commands use a POSIX shell and Node 22.18 or newer. The first npm install normally requires network access to obtain locked packages. The build uses system fonts.

```sh
demo_dir=$(mktemp -d)
python3 -I -B -S tracer/demo.py --view "$demo_dir/demo.json"
cd frontend
npm ci --ignore-scripts --no-audit --no-fund
node --experimental-strip-types --test tests/incident.test.mjs tests/revision.test.mjs
NEXT_TELEMETRY_DISABLED=1 npm run build
NEXT_TELEMETRY_DISABLED=1 node node_modules/next/dist/bin/next start --hostname 127.0.0.1 --port 3000
```

Open [the evidence page](http://127.0.0.1:3000/evidence), choose the printed file, enter its export SHA-256 and select **Verify and compare**. The synthetic warning remains visible. The page processes files locally. Stop the server with Ctrl+C. The legacy backend is unnecessary.

## Historical coverage

These are bounded historical checks. A receipt lookup alone does not establish a complete account history.

| Chain | Available checks | Important limits |
|---|---|---|
| Ethereum | [Native graphs and accounting](tracer/CHECK.md), fees and selected token and conversion receipts | Onward token allocation after a conversion is incomplete. |
| BNB Chain | [Native transfers and outer receipts](tracer/README.md) | An unresolved nonce gap and missing historical state prevent reconciliation. |
| Arbitrum One | [Internal credit and paired first-hop fees](tracer/ARBITRUM.md) | Single-source internal execution and missing state boundaries keep the review partial. |
| Base | [Paired WETH and ETH accounting](tracer/BASE_PAIR.md), one direct withdrawal, network fees and [direct token payments](tracer/INCIDENT.md#direct-base-token-payments) | Limited historical fee schedule. A positive onward wallet payment has only synthetic coverage. |
| Polygon | [Same-token credits, shared payments and event checks](tracer/PACKET.md) | Direct payments from one selected account. Second-wallet accounting remains open. |

## Review a real historical selection

Keep approved sources, captures and outputs outside Git. Start with [the tracer and chain diagnostics](tracer/README.md). [Prepare a review](tracer/PREPARE.md) and [advance its cutoff](tracer/UPDATE.md) using approved inputs and explicit bounds. Use [offline revision export](tracer/VIEW.md) for compatible Ethereum and Polygon pairs. Read the Base and Arbitrum comparison files directly. A hold is an evidence gap. A zero payment change describes the selected window only.

For the full Python test suites create a separate environment and install the test dependencies. These steps are separate from the standard-library demo.

```sh
env_dir=$(mktemp -d)
python3 -m venv "$env_dir"
. "$env_dir/bin/activate"
python -m pip install -r tracer/requirements-test.txt
python -B -m unittest discover -s tracer
python -B -m unittest discover -s ethereum
```

[Historical backtests](tracer/BACKTEST.md) use separately pinned reference sets. Cross-bridge continuation, complete independently sourced endpoint validation, Solana and Hyperliquid remain open. This workflow provides no live monitoring, alert-speed measurement or automatic publication.
