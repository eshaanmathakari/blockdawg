"""Multi-incident historical replay-arena slice capturer.

Pure Python 3.12 stdlib. Generalizes ``tracer/ronin_capture.py`` (reusing its
helpers without modifying it) to capture standardized ``30m``, ``48h``, and
``extended`` Ethereum mainnet windows for real-hack replay benchmarks.

Strict blind-evaluation guarantee: uses ONLY on-chain seed transactions and
independent public protocol/infrastructure stop contracts. Never loads or
queries law-enforcement or private answer-key address lists.

Emits canonical SHA-256-pinned ``historical-graph-slice/1`` bundles (``.json``
or ``.json.gz``) consumable directly by ``tracer/dual_accounting.py`` and
``tracer/real_scorecard.py``.
"""
from __future__ import annotations

import argparse
from collections import Counter
import heapq
import json
from pathlib import Path
import sys
from typing import Any, Callable, Mapping, Sequence

_TRACER_DIR = str(Path(__file__).resolve().parent)
if _TRACER_DIR not in sys.path:
    sys.path.insert(0, _TRACER_DIR)

import ronin_capture as rc

# Standard Ethereum mainnet (~12s/block) evaluation windows.
WINDOW_BLOCKS: dict[str, int] = {
    "30m": 150,       # ~30 minutes
    "48h": 14_400,    # ~48 hours
    "extended": 72_000,  # ~10 days (overridable via --end-block)
}

# Independent public cross-chain/mixer/infra stop contracts (NO answer-key addresses).
PUBLIC_BRIDGE_ROUTER_STOPS: dict[str, str] = {
    "0xd37bbe5744d730a1d98d8dc97c42f0ca46ad7146": "THORChain Router v4.1.1",
    "0xc145990e84155416144c532e31f89b840ca8c2ce": "THORChain Router v3",
    "0xf5e10380213880111522dd0efd3dbb45b9f62bcc": "Chainflip Vault",
    "0x5c7bcd6e7de5423a257d81b442095a1a6ced35c5": "Across V3 SpokePool",
    "0xbd3fa81b58ba92a82136038b25adec7066af3155": "Circle CCTP TokenMessenger V1",
    "0x3ee18b2214aff97000d974cf647e7c347e8fa585": "Wormhole Token Bridge",
    "0x8731d54e9d02c286767d56ac03e8037c07e01e98": "Stargate Router",
}

ARENA_DEFAULT_STOP_ADDRESSES: frozenset[str] = (
    rc.DEFAULT_STOP_ADDRESSES | frozenset(PUBLIC_BRIDGE_ROUTER_STOPS.keys())
)


def compute_window_bounds(
    seed_block: int,
    window: str,
    *,
    lookback_blocks: int = 0,
    end_block: int | None = None,
) -> tuple[int, int]:
    """Compute inclusive ``(from_block, to_block)`` for a named Arena window."""
    if type(seed_block) is not int or seed_block <= 0:
        raise ValueError(f"seed_block must be positive int, got {seed_block!r}")
    if window not in WINDOW_BLOCKS:
        raise ValueError(f"unsupported window {window!r}; expected one of {tuple(WINDOW_BLOCKS)}")
    if type(lookback_blocks) is not int or lookback_blocks < 0:
        raise ValueError("lookback_blocks must be a non-negative int")
    from_blk = max(1, seed_block - lookback_blocks)
    if end_block is not None:
        if type(end_block) is not int or end_block < seed_block:
            raise ValueError(f"end_block ({end_block}) must be >= seed_block ({seed_block})")
        to_blk = end_block
    else:
        to_blk = seed_block + WINDOW_BLOCKS[window]
    return from_blk, to_blk


def resolve_seed_block(
    seed_tx: str,
    rpc_call: Callable[[str, list[Any]], tuple[Any, str, str]],
) -> tuple[int, dict[str, Any] | None]:
    """Resolve exact ``blockNumber`` for ``seed_tx`` via archive JSON-RPC."""
    norm_tx = rc._norm_hash(seed_tx)
    tx_obj, status, note = rpc_call("eth_getTransactionByHash", [norm_tx])
    if status != "complete" or not isinstance(tx_obj, dict) or not tx_obj.get("blockNumber"):
        raise ValueError(f"unable to resolve seed tx {norm_tx}: status={status} note={note}")
    return int(str(tx_obj["blockNumber"]), 0), tx_obj


def capture_arena_slice(
    incident: str,
    seed_address: str,
    seed_txs: Sequence[str],
    seed_block: int,
    window: str,
    *,
    end_block: int | None = None,
    lookback_blocks: int = 0,
    index_fetch: Callable[[str, str, int, int, int, int], tuple[list[dict[str, Any]], str, str]],
    rpc_call: Callable[[str, list[Any]], tuple[Any, str, str]] | None = None,
    actions: Sequence[str] = ("txlist", "txlistinternal", "tokentx"),
    watched_tokens: Sequence[str] = (),
    stop_addresses: Sequence[str] | set[str] | frozenset[str] = ARENA_DEFAULT_STOP_ADDRESSES,
    extra_stop_addresses: Sequence[str] | set[str] | frozenset[str] = (),
    max_hops: int = 6,
    max_addresses: int = 120,
    max_txs_per_address: int = 2000,
    page_size: int = 10000,
    min_expand_wei: int = 10**16,
    check_code_hashes: bool = True,
    out_of_coverage_chains: Sequence[str] = (),
    out_path: str | Path | None = None,
    progress: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Capture a standardized Arena window into a pinned ``historical-graph-slice/1`` pack.

    Supports both native ``ETH`` and watched ``ERC-20`` transfers cleanly: when
    ``watched_tokens`` is non-empty, ``tokentx`` rows for unlisted spam/airdrop
    tokens are dropped before storage and expansion (preventing ERC-20 dust
    floods from polluting real DeFi exploit slices like Euler Finance).
    """
    if not isinstance(incident, str) or not incident.strip():
        raise ValueError("incident name is required")
    seed_addr = rc._norm_addr(seed_address)
    norm_seed_txs = [rc._norm_hash(h) for h in seed_txs]
    if not norm_seed_txs:
        raise ValueError("at least one seed_tx is required")
    seed_filter = set(norm_seed_txs)

    from_block, to_block = compute_window_bounds(
        seed_block, window, lookback_blocks=lookback_blocks, end_block=end_block
    )
    watched_set = {rc._norm_addr(t) for t in watched_tokens}
    stops = {rc._norm_addr(a) for a in stop_addresses} | {rc._norm_addr(a) for a in extra_stop_addresses}
    ooc_chains = sorted({str(c).strip() for c in out_of_coverage_chains if str(c).strip()})

    if type(min_expand_wei) is not int or min_expand_wei < 0:
        raise ValueError("min_expand_wei must be a non-negative int")

    provenance: list[dict[str, Any]] = []
    unserved_map: dict[tuple[str, str], dict[str, str]] = {}
    contract_flags: dict[str, bool] = {}
    known_code_hashes: dict[str, str] = {}
    transfers_by_key: dict[tuple[str, str, str, str, str, str], dict[str, Any]] = {}
    seed_transfers_map: dict[tuple[str, str, str, str, str, str], dict[str, Any]] = {}
    seed_tx_verified: dict[str, dict[str, Any]] = {}

    visited: set[str] = set()
    stopped_terminal: set[str] = set()
    stopped_depth: set[str] = set()
    stopped_high_activity: set[str] = set()
    skipped_dust_recipients: set[str] = set()
    dropped_unwatched_tokens = 0

    candidate_inflow: Counter[str] = Counter({seed_addr: 1})
    candidate_hop: dict[str, int] = {seed_addr: 0}
    heap: list[tuple[int, int, str]] = [(-1, 0, seed_addr)]

    while heap and len(visited) < max_addresses:
        neg_val, hop, addr = heapq.heappop(heap)
        if addr in visited:
            continue
        if addr != seed_addr and addr in stops:
            stopped_terminal.add(addr)
            continue
        if hop > max_hops:
            stopped_depth.add(addr)
            continue
        if -neg_val < candidate_inflow[addr]:
            heapq.heappush(heap, (-candidate_inflow[addr], candidate_hop[addr], addr))
            continue

        visited.add(addr)
        if progress is not None:
            hint = candidate_inflow[addr] // 10**18 if addr != seed_addr else 0
            progress(f"[{incident}/{window}] [{len(visited)}/{max_addresses}] hop={hop} {addr} (~{hint} units)")

        if check_code_hashes and rpc_call is not None and addr not in contract_flags:
            code_res, code_status, code_note = rpc_call("eth_getCode", [addr, hex(to_block)])
            provenance.append(
                rc._make_provenance(
                    "dRPC", "eth_getCode", addr, to_block, to_block, code_status,
                    rows_returned=1 if code_res is not None else 0, limit_note=code_note,
                )
            )
            if code_status == "complete" and isinstance(code_res, str):
                is_contract = code_res.lower() not in ("0x", "0x0", "")
                contract_flags[addr] = is_contract
                if is_contract:
                    known_code_hashes[addr] = rc.sha256_hex(code_res.lower().encode("utf-8"))
                    if addr != seed_addr:
                        stopped_terminal.add(addr)
                        continue

        addr_rows: list[dict[str, Any]] = []
        eth_truncated = False
        token_truncated = False
        for action in actions:
            rows, status, note = index_fetch(action, addr, from_block, to_block, 1, page_size)
            provenance.append(
                rc._make_provenance(
                    "Routescan", action, addr, from_block, to_block, status,
                    rows_returned=len(rows), limit_note=note,
                )
            )
            if status != "complete":
                unserved_map[(addr, action)] = {
                    "address": addr,
                    "provider": "Routescan",
                    "method": action,
                    "status": status,
                    "reason": note or status,
                }
                if status == "truncated":
                    if action == "tokentx":
                        token_truncated = True
                    else:
                        eth_truncated = True
            if action == "txlist" and len(rows) > max_txs_per_address:
                stopped_high_activity.add(addr)
                eth_truncated = True
                provenance.append(
                    rc._make_provenance(
                        "Routescan", action, addr, from_block, to_block, "truncated",
                        rows_returned=len(rows),
                        limit_note=f"exceeded max_txs_per_address={max_txs_per_address}; halted expansion",
                    )
                )
                continue

            for idx, raw_row in enumerate(rows):
                t = rc._row_to_transfer(action, raw_row, idx)
                if t is None:
                    continue
                if not (from_block <= t["block"] <= to_block):
                    continue
                if t["asset"] != "ETH" and watched_set and t["asset"] not in watched_set:
                    dropped_unwatched_tokens += 1
                    continue
                dk = rc._dedup_key(t)
                transfers_by_key.setdefault(dk, t)
                addr_rows.append(t)
                if addr == seed_addr and t["to"] == seed_addr and int(t["raw"]) > 0:
                    if t["tx"] in seed_filter:
                        seed_transfers_map.setdefault(dk, t)

        if eth_truncated:
            continue

        if hop < max_hops:
            seen_out: set[tuple[str, str, str, str, str, str]] = set()
            for t in addr_rows:
                if t["from"] != addr or int(t["raw"]) == 0:
                    continue
                dk = rc._dedup_key(t)
                if dk in seen_out:
                    continue
                seen_out.add(dk)
                if t["asset"] != "ETH" and token_truncated and not watched_set:
                    continue
                amt = int(t["raw"])
                nxt = t["to"]
                if t["asset"] == "ETH" and amt < min_expand_wei:
                    if nxt not in stops and nxt not in visited:
                        skipped_dust_recipients.add(nxt)
                    continue
                if nxt in stops:
                    stopped_terminal.add(nxt)
                    continue
                if nxt in visited:
                    continue
                if t["asset"] == "ETH":
                    candidate_inflow[nxt] += amt
                else:
                    # Ensure ERC-20 hops still get visited with non-zero priority.
                    candidate_inflow[nxt] += max(1, amt)
                prev_hop = candidate_hop.get(nxt)
                if prev_hop is None or hop + 1 < prev_hop:
                    candidate_hop[nxt] = hop + 1
                heapq.heappush(heap, (-candidate_inflow[nxt], candidate_hop[nxt], nxt))

    # Fallback: cross-verify every requested seed tx via archive RPC.
    if rpc_call is not None:
        for txh in sorted(seed_filter):
            rc_obj, rc_status, rc_note = rpc_call("eth_getTransactionReceipt", [txh])
            provenance.append(
                rc._make_provenance(
                    "dRPC", "eth_getTransactionReceipt", seed_addr, from_block, to_block, rc_status,
                    rows_returned=1 if isinstance(rc_obj, dict) else 0, limit_note=rc_note,
                )
            )
            rc_ok = isinstance(rc_obj, dict) and str(rc_obj.get("status", "")).lower() in ("0x1", "1")
            seed_tx_verified[txh] = {
                "receiptStatus": rc_status,
                "receiptOk": rc_ok,
                "logCount": len(rc_obj.get("logs", [])) if isinstance(rc_obj, dict) else 0,
            }

    seed_transfers = sorted(
        seed_transfers_map.values(),
        key=lambda x: (x["block"], x["txIndex"], x["location"], x["tx"]),
    )
    transfers = sorted(
        transfers_by_key.values(),
        key=lambda x: (x["block"], x["txIndex"], x["location"], x["tx"]),
    )
    eth_seeds = [t for t in seed_transfers if t["asset"] == "ETH"]
    if eth_seeds:
        primary_seed_tx = max(eth_seeds, key=lambda t: (int(t["raw"]), -t["block"]))["tx"]
    elif seed_transfers:
        primary_seed_tx = seed_transfers[0]["tx"]
    else:
        primary_seed_tx = norm_seed_txs[0]

    total_gas_wei = sum(int(t["gasFeeWei"]) for t in transfers)
    seed_totals_by_asset: Counter[str] = Counter()
    for t in seed_transfers:
        seed_totals_by_asset[t["asset"]] += int(t["raw"])

    slice_body: dict[str, Any] = {
        "version": rc.SLICE_VERSION,
        "chainId": 1,
        "incident": incident.strip(),
        "windowName": window,
        "windowBlocks": to_block - from_block,
        "seedAddress": seed_addr,
        "seedTx": primary_seed_tx,
        "seedTxs": norm_seed_txs,
        "seedBlock": seed_block,
        "fromBlock": from_block,
        "cutoffBlock": to_block,
        "watchedTokens": sorted(watched_set),
        "outOfCoverageChains": ooc_chains,
        "seedTransfers": seed_transfers,
        "seedTotalsByAsset": {k: str(v) for k, v in sorted(seed_totals_by_asset.items())},
        "seedVerification": seed_tx_verified,
        "transfers": transfers,
        "contractFlags": dict(sorted(contract_flags.items())),
        "knownCodeHashes": dict(sorted(known_code_hashes.items())),
        "providerProvenance": provenance,
        "unservedAccounts": sorted(unserved_map.values(), key=lambda x: (x["address"], x["method"])),
        "crawlStats": {
            "addressesCrawled": len(visited),
            "addressesStoppedAtTerminal": len(stopped_terminal),
            "addressesStoppedAtDepth": len(stopped_depth),
            "addressesStoppedHighActivity": len(stopped_high_activity),
            "skippedDustRecipients": len(skipped_dust_recipients),
            "droppedUnwatchedTokens": dropped_unwatched_tokens,
            "transfersCount": len(transfers),
            "nativeTransfersCount": sum(1 for t in transfers if t["asset"] == "ETH"),
            "erc20TransfersCount": sum(1 for t in transfers if t["asset"] != "ETH"),
            "uniqueTxs": len({t["tx"] for t in transfers}),
            "gasFeesPaidWei": str(total_gas_wei),
            "unservedCount": len(unserved_map),
        },
    }
    pinned = rc._pin_slice(slice_body)
    if out_path is not None:
        rc.save_historical_slice(pinned, out_path)
    return pinned


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Capture a standardized Replay Arena historical slice")
    parser.add_argument("--incident", required=True)
    parser.add_argument("--seed-address", required=True)
    parser.add_argument("--seed-tx", action="append", required=True, help="Seed tx hash (repeatable)")
    parser.add_argument("--seed-block", type=int, default=None, help="Seed block number (auto-resolved via RPC if omitted)")
    parser.add_argument("--window", required=True, choices=tuple(WINDOW_BLOCKS))
    parser.add_argument("--end-block", type=int, default=None)
    parser.add_argument("--lookback-blocks", type=int, default=0)
    parser.add_argument("--actions", default="txlist,txlistinternal,tokentx")
    parser.add_argument("--watched-token", action="append", default=[], help="ERC-20 contract filter (repeatable)")
    parser.add_argument("--stop-addresses", action="append", default=[], help="Extra terminal stop address(es)")
    parser.add_argument("--out-of-coverage-chain", action="append", default=[], help="Non-EVM/uncovered chain name (repeatable)")
    parser.add_argument("--max-hops", type=int, default=6)
    parser.add_argument("--max-addresses", type=int, default=120)
    parser.add_argument("--max-txs", type=int, default=2000)
    parser.add_argument("--page-size", type=int, default=10000)
    parser.add_argument("--min-expand-wei", type=int, default=10**16)
    parser.add_argument("--index-timeout", type=float, default=12.0)
    parser.add_argument("--index-retries", type=int, default=2)
    parser.add_argument("--no-code-check", action="store_true")
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)

    rpc_call = rc.make_archive_rpc_client()
    seed_block = args.seed_block
    if seed_block is None:
        seed_block, _ = resolve_seed_block(args.seed_tx[0], rpc_call)

    extra_stops = [
        item.strip()
        for entry in args.stop_addresses
        for item in entry.split(",")
        if item.strip()
    ]
    action_list = tuple(a.strip() for a in args.actions.split(",") if a.strip())

    result = capture_arena_slice(
        args.incident,
        args.seed_address,
        args.seed_tx,
        seed_block,
        args.window,
        end_block=args.end_block,
        lookback_blocks=args.lookback_blocks,
        index_fetch=rc.make_routescan_client(timeout=args.index_timeout, max_retries=args.index_retries),
        rpc_call=rpc_call,
        actions=action_list,
        watched_tokens=args.watched_token,
        extra_stop_addresses=extra_stops,
        max_hops=args.max_hops,
        max_addresses=args.max_addresses,
        max_txs_per_address=args.max_txs,
        page_size=args.page_size,
        min_expand_wei=args.min_expand_wei,
        check_code_hashes=not args.no_code_check,
        out_of_coverage_chains=args.out_of_coverage_chain,
        out_path=args.out,
        progress=(lambda msg: print(msg, file=sys.stderr, flush=True)) if args.verbose else None,
    )
    print(json.dumps({
        "out": str(args.out),
        "incident": result["incident"],
        "windowName": result["windowName"],
        "fromBlock": result["fromBlock"],
        "cutoffBlock": result["cutoffBlock"],
        "sliceSha256": result["sliceSha256"],
        "seedTotalsByAsset": result["seedTotalsByAsset"],
        "outOfCoverageChains": result["outOfCoverageChains"],
        "crawlStats": result["crawlStats"],
    }, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
