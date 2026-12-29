"""Autonomous Blue-Team CLI for BlockDawg Watchdog.

Usage (pure Python 3.12 stdlib, zero third-party deps):
    python3 -B -S -m watchdog.cli scan-blocks --chain ethereum --from-block N --to-block M
    python3 -B -S -m watchdog.cli inspect-tx --chain ethereum --tx 0x...
    python3 -B -S -m watchdog.cli watch --chain ethereum --max-blocks 5
    python3 -B -S -m watchdog.cli replay-eval [--live] [--out /tmp/replay-summary.json]

Exit codes:
    0 = complete coverage, command succeeded
    1 = requested deployment tx not found / not a contract creation
    2 = invalid arguments
    3 = partial coverage (one or more blocks or fields failed to fetch)
    4 = unavailable coverage (all attempted blocks failed)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from typing import Sequence

from watchdog.deep_verify import ContextualVerifier, make_routescan_index_fetch
from watchdog.evm_adapter import CHAIN_CONFIGS, EvmChainAdapter
from watchdog.models import (
    CoverageGap,
    CoverageReport,
    VERDICT_LEVELS,
    WatchdogAlert,
    build_coverage_report,
    make_coverage_gap,
    summarize_coverage,
    verdict_rank,
)
from watchdog.replay_benchmark import (
    DEFAULT_NORMAL_BLOCK_END,
    DEFAULT_NORMAL_BLOCK_START,
    evaluate_event,
    run_replay_benchmark,
    write_summary,
)
from watchdog.scorer import HeuristicDecisionModel
from watchdog.sinks import JsonlSink, StdoutSink, WebhookSink

EXIT_OK = 0
EXIT_NOT_FOUND = 1
EXIT_USAGE = 2
EXIT_PARTIAL_COVERAGE = 3
EXIT_UNAVAILABLE_COVERAGE = 4


def _make_adapter(chain: str, rpc_url: str | None) -> EvmChainAdapter:
    rpc_urls = [rpc_url] if rpc_url else None
    return EvmChainAdapter(chain=chain, rpc_urls=rpc_urls)


def _make_verifier(adapter: EvmChainAdapter, *, no_deep: bool, run_fork: bool) -> ContextualVerifier | None:
    if no_deep:
        return None
    return ContextualVerifier(
        adapter.client,
        index_fetch=make_routescan_index_fetch(chain_id=adapter.chain_id),
        run_fork=run_fork,
    )


def _build_sinks(
    *,
    out_path: str | None,
    min_level: str,
    as_json: bool = False,
    webhook_url: str | None = None,
    webhook_live: bool = False,
) -> list[object]:
    sinks: list[object] = [StdoutSink(min_level=min_level, as_json=as_json)]
    if out_path:
        sinks.append(JsonlSink(out_path, min_level=min_level))
    if webhook_url:
        sinks.append(WebhookSink(webhook_url, min_level="SUSPICIOUS", dry_run=not webhook_live))
    return sinks


def _emit_all(sinks: Sequence[object], alert: WatchdogAlert) -> None:
    for sink in sinks:
        sink.emit(alert)  # type: ignore[attr-defined]


def _emit_coverage_all(sinks: Sequence[object], report: CoverageReport) -> None:
    for sink in sinks:
        fn = getattr(sink, "emit_coverage", None)
        if fn is not None:
            fn(report)


def _coverage_exit_code(report: CoverageReport) -> int:
    if report.coverage_status == "unavailable":
        return EXIT_UNAVAILABLE_COVERAGE
    if report.coverage_status == "partial" or report.blocks_failed > 0 or len(report.gaps) > 0:
        return EXIT_PARTIAL_COVERAGE
    return EXIT_OK


def _write_single_json(path: str, data: dict[str, object]) -> None:
    abs_path = os.path.abspath(path)
    if ".git" in abs_path.split(os.sep):
        raise ValueError(f"Refusing to write inside .git: {abs_path}")
    parent = os.path.dirname(abs_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(abs_path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, sort_keys=True)
        fh.write("\n")


def _cmd_scan_blocks(args: argparse.Namespace) -> int:
    if args.to_block < args.from_block:
        print("Error: --to-block must be >= --from-block", file=sys.stderr)
        return EXIT_USAGE

    adapter = _make_adapter(args.chain, args.rpc_url)
    scorer = HeuristicDecisionModel()
    verifier = _make_verifier(adapter, no_deep=args.no_deep, run_fork=args.run_fork)
    sinks = _build_sinks(
        out_path=args.out,
        min_level=args.min_level,
        as_json=args.json,
        webhook_url=args.webhook_url,
        webhook_live=args.webhook_live,
    )

    total_deployments = 0
    total_contextual = 0
    suspicious_count = 0
    counts = {level: 0 for level in VERDICT_LEVELS}
    blocks_attempted = 0
    blocks_failed = 0
    all_gaps: list[CoverageGap] = []

    for block_num in range(args.from_block, args.to_block + 1):
        blocks_attempted += 1
        deployments, blk_gaps = adapter.get_block_deployments_with_coverage(block_num)
        all_gaps.extend(blk_gaps)
        if not adapter.last_block_observed:
            blocks_failed += 1
            continue
        for event in deployments:
            total_deployments += 1
            alert = evaluate_event(
                event,
                scorer=scorer,
                verifier=verifier,
                deep_threshold=args.deep_threshold,
                deep_all=args.deep_all,
            )
            if alert.deep is not None:
                total_contextual += 1
                effective_label = alert.deep.final_label
            else:
                effective_label = alert.triage.label
            counts[effective_label] += 1
            if verdict_rank(effective_label) >= verdict_rank("SUSPICIOUS"):
                suspicious_count += 1
            _emit_all(sinks, alert)

    report = build_coverage_report(args.chain, blocks_attempted, blocks_failed, all_gaps)
    _emit_coverage_all(sinks, report)
    print(
        f"Scanned blocks {args.from_block}..{args.to_block} on {args.chain}: "
        f"{total_deployments} deployments ({total_contextual} contextually verified) | "
        + " ".join(f"{k}={v}" for k, v in counts.items()),
        file=sys.stderr,
    )
    print(summarize_coverage(report, suspicious_count), file=sys.stderr)
    return _coverage_exit_code(report)


def _cmd_inspect_tx(args: argparse.Namespace) -> int:
    adapter = _make_adapter(args.chain, args.rpc_url)
    event = adapter.get_tx_deployment(args.tx)
    if event is None:
        if adapter.last_gaps:
            report = build_coverage_report(args.chain, 1, 1, adapter.last_gaps)
            print(summarize_coverage(report, 0), file=sys.stderr)
            return EXIT_UNAVAILABLE_COVERAGE
        print(f"No contract-creation deployment found for tx {args.tx} on {args.chain}.", file=sys.stderr)
        return EXIT_NOT_FOUND

    scorer = HeuristicDecisionModel()
    verifier = _make_verifier(adapter, no_deep=args.no_deep, run_fork=args.run_fork)
    alert = evaluate_event(
        event,
        scorer=scorer,
        verifier=verifier,
        deep_threshold="BENIGN",
        deep_all=not args.no_deep,
    )
    payload = alert.to_dict()
    if adapter.last_gaps:
        report = build_coverage_report(args.chain, 1, 0, adapter.last_gaps, blocks_observed=1)
        payload["coverage"] = report.to_dict()
        print(summarize_coverage(report, 0), file=sys.stderr)
        rc = EXIT_PARTIAL_COVERAGE
    else:
        payload["coverage"] = build_coverage_report(args.chain, 1, 0, ()).to_dict()
        rc = EXIT_OK
    if args.out:
        _write_single_json(args.out, payload)
        print(f"Wrote alert JSON to {args.out}", file=sys.stderr)
    print(json.dumps(payload, indent=2, sort_keys=True))
    return rc


def _cmd_watch(args: argparse.Namespace) -> int:
    adapter = _make_adapter(args.chain, args.rpc_url)
    scorer = HeuristicDecisionModel()
    verifier = _make_verifier(adapter, no_deep=args.no_deep, run_fork=args.run_fork)
    sinks = _build_sinks(
        out_path=args.out,
        min_level=args.min_level,
        as_json=args.json,
        webhook_url=args.webhook_url,
        webhook_live=args.webhook_live,
    )

    all_gaps: list[CoverageGap] = []
    blocks_attempted = 0
    blocks_failed = 0
    deployments_seen = 0
    suspicious_count = 0

    try:
        last_seen = adapter.get_latest_block()
    except Exception as exc:
        all_gaps.append(
            make_coverage_gap(
                args.chain,
                None,
                "eth_blockNumber",
                type(exc).__name__,
                str(exc),
            )
        )
        report = build_coverage_report(args.chain, 1, 1, all_gaps, blocks_observed=0)
        _emit_coverage_all(sinks, report)
        print(summarize_coverage(report, 0), file=sys.stderr)
        return EXIT_UNAVAILABLE_COVERAGE

    print(
        f"Watching {args.chain} starting after block {last_seen} "
        f"(poll_interval={args.poll_interval}s, max_blocks={args.max_blocks or 'unlimited'})...",
        file=sys.stderr,
    )
    try:
        while args.max_blocks == 0 or blocks_attempted < args.max_blocks:
            try:
                head = adapter.get_latest_block()
            except Exception as exc:
                all_gaps.append(
                    make_coverage_gap(
                        args.chain,
                        None,
                        "eth_blockNumber",
                        type(exc).__name__,
                        str(exc),
                    )
                )
                time.sleep(args.poll_interval)
                continue
            if head <= last_seen:
                time.sleep(args.poll_interval)
                continue
            for blk in range(last_seen + 1, head + 1):
                if args.max_blocks and blocks_attempted >= args.max_blocks:
                    break
                blocks_attempted += 1
                deployments, blk_gaps = adapter.get_block_deployments_with_coverage(blk)
                all_gaps.extend(blk_gaps)
                if not adapter.last_block_observed:
                    blocks_failed += 1
                    last_seen = blk
                    continue
                for event in deployments:
                    deployments_seen += 1
                    alert = evaluate_event(
                        event,
                        scorer=scorer,
                        verifier=verifier,
                        deep_threshold=args.deep_threshold,
                        deep_all=args.deep_all,
                    )
                    effective_label = (
                        alert.deep.final_label if alert.deep is not None else alert.triage.label
                    )
                    if verdict_rank(effective_label) >= verdict_rank("SUSPICIOUS"):
                        suspicious_count += 1
                    _emit_all(sinks, alert)
                last_seen = blk
    except KeyboardInterrupt:
        print("\nInterrupted; shutting down cleanly.", file=sys.stderr)

    report = build_coverage_report(args.chain, blocks_attempted, blocks_failed, all_gaps)
    _emit_coverage_all(sinks, report)
    print(
        f"Watch stopped after {blocks_attempted} block(s) attempted "
        f"({report.blocks_observed} observed, {report.blocks_failed} failed), "
        f"{deployments_seen} deployment(s).",
        file=sys.stderr,
    )
    print(summarize_coverage(report, suspicious_count), file=sys.stderr)
    return _coverage_exit_code(report)


def _cmd_replay_eval(args: argparse.Namespace) -> int:
    summary = run_replay_benchmark(
        live=args.live,
        chain=args.chain,
        normal_from=args.normal_from,
        normal_to=args.normal_to,
        deep_threshold=args.deep_threshold,
        deep_all=args.deep_all,
        rpc_url=args.rpc_url,
        alert_threshold=args.alert_threshold,
    )
    if args.out:
        write_summary(summary, args.out)
        print(f"Wrote replay summary to {args.out}", file=sys.stderr)
    print(json.dumps(summary, indent=2, sort_keys=True))
    cov = summary.get("coverage", {})
    if cov.get("coverage_status") == "unavailable":
        return EXIT_UNAVAILABLE_COVERAGE
    if cov.get("coverage_status") == "partial":
        return EXIT_PARTIAL_COVERAGE
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="watchdog",
        description="BlockDawg Watchdog: real-time EVM deployment triage & contextual verification",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    chains = tuple(sorted(CHAIN_CONFIGS.keys()))

    # scan-blocks
    p_scan = sub.add_parser("scan-blocks", help="Scan a historical block range for deployments")
    p_scan.add_argument("--chain", default="ethereum", choices=chains)
    p_scan.add_argument("--from-block", type=int, required=True)
    p_scan.add_argument("--to-block", type=int, required=True)
    p_scan.add_argument("--out", default=None, help="Optional JSONL output path (e.g. /tmp/alerts.jsonl)")
    p_scan.add_argument("--min-level", default="WATCH", choices=VERDICT_LEVELS)
    p_scan.add_argument("--deep-threshold", default="SUSPICIOUS", choices=VERDICT_LEVELS)
    p_scan.add_argument("--deep-all", action="store_true", help="Run Stage 3 contextual verifier on every deployment")
    p_scan.add_argument("--no-deep", action="store_true", help="Disable Stage 3 contextual verification")
    p_scan.add_argument("--run-fork", action="store_true", help="Enable optional local anvil state probe if installed")
    p_scan.add_argument("--rpc-url", default=None, help="Override RPC endpoint URL")
    p_scan.add_argument("--webhook-url", default=None, help="Optional HTTPS webhook URL (dry-run by default)")
    p_scan.add_argument("--webhook-live", action="store_true", help="Send live webhook POSTs instead of dry-run")
    p_scan.add_argument("--json", action="store_true", help="Emit full JSON alerts to stdout")
    p_scan.set_defaults(func=_cmd_scan_blocks)

    # inspect-tx
    p_tx = sub.add_parser("inspect-tx", help="Inspect a single contract-creation transaction end-to-end")
    p_tx.add_argument("--chain", default="ethereum", choices=chains)
    p_tx.add_argument("--tx", required=True, help="Contract-creation transaction hash (0x...)")
    p_tx.add_argument("--out", default=None, help="Optional JSON output path (e.g. /tmp/alert.json)")
    p_tx.add_argument("--no-deep", action="store_true", help="Skip Stage 3 contextual verification")
    p_tx.add_argument("--run-fork", action="store_true", help="Enable optional local anvil state probe if installed")
    p_tx.add_argument("--rpc-url", default=None, help="Override RPC endpoint URL")
    p_tx.set_defaults(func=_cmd_inspect_tx)

    # watch
    p_watch = sub.add_parser("watch", help="Watch live blocks for new contract deployments")
    p_watch.add_argument("--chain", default="ethereum", choices=chains)
    p_watch.add_argument("--poll-interval", type=float, default=12.0)
    p_watch.add_argument("--max-blocks", type=int, default=10, help="Stop after N blocks (0 = run until Ctrl-C)")
    p_watch.add_argument("--out", default=None, help="Optional JSONL output path")
    p_watch.add_argument("--min-level", default="WATCH", choices=VERDICT_LEVELS)
    p_watch.add_argument("--deep-threshold", default="SUSPICIOUS", choices=VERDICT_LEVELS)
    p_watch.add_argument("--deep-all", action="store_true")
    p_watch.add_argument("--no-deep", action="store_true")
    p_watch.add_argument("--run-fork", action="store_true")
    p_watch.add_argument("--rpc-url", default=None)
    p_watch.add_argument("--webhook-url", default=None)
    p_watch.add_argument("--webhook-live", action="store_true")
    p_watch.add_argument("--json", action="store_true")
    p_watch.set_defaults(func=_cmd_watch)

    # replay-eval
    p_eval = sub.add_parser("replay-eval", help="Run the unbiased historical & generalization replay benchmark")
    p_eval.add_argument("--live", action="store_true", help="Replay against live archive RPC instead of offline fixtures")
    p_eval.add_argument("--chain", default="ethereum", choices=chains)
    p_eval.add_argument("--normal-from", type=int, default=DEFAULT_NORMAL_BLOCK_START)
    p_eval.add_argument("--normal-to", type=int, default=DEFAULT_NORMAL_BLOCK_END)
    p_eval.add_argument("--deep-threshold", default="SUSPICIOUS", choices=VERDICT_LEVELS)
    p_eval.add_argument("--deep-all", action="store_true")
    p_eval.add_argument("--alert-threshold", default="WATCH", choices=VERDICT_LEVELS)
    p_eval.add_argument("--rpc-url", default=None)
    p_eval.add_argument("--out", default=None, help="Optional JSON summary output path (e.g. /tmp/replay-summary.json)")
    p_eval.set_defaults(func=_cmd_replay_eval)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
