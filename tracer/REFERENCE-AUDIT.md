# Historical transaction retrieval audit

Run from the repository root with Python 3.12. Use only private local files outside the checkout. This offline tool measures exact movement recovery given a known originating account and block. It does not measure tracing from a seed.

```sh
python3 tracer/recovery_benchmark.py "$MANIFEST" --sha256 "$HASH" --observed "$PREDICTIONS" --out "$RESULT"
python3 tracer/recovery_benchmark.py "$EVENT_SCORE" --sha256 "$SCORE_HASH" --out "$DEFICITS"
python3 -B -m unittest discover -s tracer -p test_recovery_benchmark.py
```

The first input has version record-recovery/1 and a references array. Each row has case, tier (published-return), date (ISO calendar date), source (HTTPS citation), success (true), chain (integer), tx, location (outer or log plus colon and decimal index), block, blockHash, index, sender, to, asset (ticker for native units or a lowercase contract address), raw (positive integer string) and provider. Supply a JSON array of independently parsed observations with the same movement fields, success and provider. See test_recovery_benchmark.py for synthetic examples.

Freeze sourced transaction identities before comparison. Independently check the source publication, its support for the category, chain, receipt, block, success and timestamp in the source adapter. The offline scorer trusts those inputs. It rejects same-provider matches and ambiguous identities. Provider names do not establish upstream independence. The score applies only to submitted eligible records. Report excluded and unavailable references separately. A successful transfer into a specified account makes no claim about recovery of an incident, custody, identity or further transfers.

The second invocation reads an existing terminal-events/1 score and separates deficits for each case, network, asset and outcome. A partially credited event counts toward event recall. Only its allocated amount counts toward material coverage.

The optional BSC host in fetch.Tape is restricted to network 56 and uses the [BNB Chain public RPC endpoint](https://docs.bnbchain.org/bnb-smart-chain/developers/json_rpc/json-rpc-endpoint/). Select it explicitly for historical receipts. This does not change the automatic history or state routes.
