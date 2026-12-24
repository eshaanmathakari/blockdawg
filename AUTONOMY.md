# Fixed historical jobs and private source review

Run from the repository root with Python 3.12. The runtime uses the standard library. Neither command watches current activity, selects targets, signs transactions, contacts maintainers or publishes findings.

## Historical Ethereum replay

Use a dedicated private directory outside every Git working tree. Start with the keyless provider.

```sh
python3 -B -S -m tracer.autopilot investigate --case euler_recovery \
  --source routescan --max-addresses 16 --work-dir /tmp/bd-euler
```

The same command can run as a one-shot agent or cron job. Keep the case, source and historical cutoff fixed. Do not install a recurring watcher. After a provider refusal, stop and review access before a manual retry.

| Case | Inclusive blocks | Native ETH seed |
|---|---|---|
| euler_recovery | 16818102–16980000 | [Euler](https://etherscan.io/tx/0x298bde3f9e53f7a5d870f7f5d56ee2f5e41fa25e6eb5e74611ac97025405db55) |
| ronin_full | 14442835–14900000 | [Ronin](https://etherscan.io/tx/0xc28fad5e8d5e0ce6a2eaf67b6687be5d58113e16be590824d6cfa1a94467d0b7) |
| bybit_10d | 21895251–21967251 | [Bybit](https://etherscan.io/tx/0xb61413c495fdad6114a7aa863a00b2e3c28945979a10885b12b30316ea9f072c) |

The presets cover one native principal each. The ten-day window assumes 12 seconds per block. Activity caps, prior balances, unindexed transfers, fees, provider omissions and other assets limit interpretation. Protocol labels come from the dated, cited registry in tracer/protocol_labels.py. Euler includes protocol returns. Verify each citation separately. A labeled share does not establish identity, ownership or actual recovery.

Read manifest.json first. Only use reportPath from the current manifest. Open that JSON in /evidence locally. Keep slices, reports, logs and checkpoints private. The autopilot-manifest/1 record includes the resume command, exact block bounds, read counts and, when available, slice and report pins, rational terminal shares and raw gaps.

| Exit | Status | Interpretation |
|---|---|---|
| 0 | complete | The bounded job passed its checks within declared scope. |
| 2 | partial_resumable | A verified report has known history limitations. Repeating the command reuses pinned reads. Structural omissions can persist. |
| 2 | provider_blocked | No usable seed or chain confirmation. Review access before resuming. |
| 1 | error | Invalid inputs, failed child or integrity failure. Do not use a prior report. |

Scaled Haircut uses integer sub-wei accounting. The independent check recomputes SHA-256 pins, sums terminal rows and account buckets with Fraction, and checks principal and shares for both methods. Conservation checks arithmetic on supplied history only.

## Sources and manual Actions job

Both investigate and tracer.arena_capture accept --source auto, routescan or alchemy. Auto selects Alchemy when ALCHEMY_API_KEY is set and otherwise uses Routescan plus dRPC. Resume keeps the original provider. Use separate work directories for different cases and sources. No automatic cross-provider fallback occurs.

Alchemy reads both directions of external and internal native transfers using [alchemy_getAssetTransfers](https://www.alchemy.com/docs/data/transfers-api/transfers-endpoints/alchemy-get-asset-transfers), following pageKey for at most 32 pages per direction. Receipts supply transaction indices and gasUsed times effectiveGasPrice. A unique successful [trace_transaction](https://www.alchemy.com/docs/reference/what-is-trace_transaction) path is required for internal transfers. Missing traces or ambiguous paths leave a history gap. Undecoded router operations stay unresolved. Transfer availability and trace support depend on the provider. A stale cursor can require a fresh private directory.

The credential is supplied by environment only. Request identities use a redacted endpoint and structured JSON. Errors omit provider text and the transport rejects credential echoes. Do not enable HTTP debugging. A shared gate spaces attempts by 500 ms, observes Retry-After, stops on refusal or five consecutive failures and limits the job to 9,500 attempts. These are request limits, not a guarantee of free usage or a validated provider quota.

After merge, the owner can dispatch **Historical Ethereum benchmark** on main. No trigger runs automatically. The default smoke_test checks chain ID 1 and a single bounded transfer request. The three historical modes run the CLI and the actual TypeScript verifier. Start at 20 addresses. Raise the ceiling only after confirming provider limits and usage. The runner times out after 95 minutes. Its private files are ephemeral. Only aggregate results reach the summary by default. Enabling publish_report can expose the verified JSON publicly for one day, including transaction and account data. Leave it off for private work.

## Private owner-controlled review

Only use an expressly authorized, owner-controlled local directory. Place outputs outside the source tree and Git. Use a trusted PATH.

```sh
python3 -B -S -m tracer.autopilot review-repo \
  --authorized-owner-source /absolute/path/to/owned-source --work-dir /tmp/bd-review
```

The summary contains counts, a report pin and a private disclosure flag. Keep review.json, review.sarif, draft.md and metadata.json local. The existing defensive rules still require human triage. Optional installed solc supplies contract-kind counts via standard JSON with file callbacks disabled. A diagnostic records unavailable metadata. No project build scripts, dependency installation, repository downloads, exploit tests or external disclosure run here.
