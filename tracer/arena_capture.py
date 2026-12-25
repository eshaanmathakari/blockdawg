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
import os
from concurrent.futures import ThreadPoolExecutor
import re
from collections import Counter
import heapq
import json
from itertools import islice
from pathlib import Path
import sys
from typing import Any, Callable, Mapping, Sequence

_TRACER_DIR = str(Path(__file__).resolve().parent)
if _TRACER_DIR not in sys.path:
    sys.path.insert(0, _TRACER_DIR)

import ronin_capture as rc
import arena_events
from arena_reads import Readers
from protocol_labels import list_roles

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
    "0x28b5a0e9c621a5badaa536219b3a228c8168cf5d": "Circle CCTP TokenMessenger V2",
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
    if tx_obj.get("hash") != norm_tx:
        raise ValueError("seed hash disagreement")
    return int(str(tx_obj["blockNumber"]), 0), tx_obj


def _history(fetch, action, addr, start, end, size, max_requests, activity_cap=None):
    """Replace saturated parent ranges with disjoint children. Never merge a prefix twice."""
    pending = [(start, end)]
    rows, reads = [], []
    observed = {}
    while pending:
        lo, hi = pending.pop()
        if len(reads) == max_requests:
            return rows, "truncated", "range split limit", reads
        page, status, note = fetch(action, addr, lo, hi, 1, size)
        full = status in ("complete", "truncated") and len(page) >= size
        reads.append((lo, hi, "truncated" if full else status, len(page), note))
        try:
            if any(not lo <= int(str(r["blockNumber"]), 0) <= hi for r in page):
                return rows, "error", "index ignored range", reads
            for row in page:
                tx = rc._norm_hash(row.get("hash") or row.get("transactionHash"))
                observed.setdefault(tx, row)
        except (AttributeError, TypeError, KeyError, ValueError):
            return rows, "error", "invalid index record", reads
        if activity_cap and len(observed) > activity_cap:
            # Unique tx lower bound across overlapping split probes. Never
            # ingest the parent prefix or treat this as a complete history.
            return list(observed.values()), "truncated", "activity ceiling", reads
        if full and lo < hi:
            mid = (lo + hi) // 2
            pending.extend([(mid + 1, hi), (lo, mid)])
            continue
        if full or status != "complete":
            return rows, "truncated" if full else status, note or "single block saturated", reads
        rows.extend(page)
    return rows, "complete", "", reads


def _prefetch(pool, queue, limit, submit, *, checkpointed=False):
    # A frontier can change sharply after a single payment. Release only completed
    # successes backed by disk. Keep failures and in-flight jobs to avoid retries.
    wanted = list(islice(queue, limit))
    if checkpointed:
        for account, jobs in list(pool.items()):
            if account not in wanted and all(job.done() and job.result()[1] == "complete"
                                            for job in jobs.values()):
                del pool[account]
    for addr in wanted:
        if addr not in pool:
            if len(pool) >= limit:
                break
            pool[addr] = submit(addr)


def _priority_accounts(heap, visited, inflow, max_hops, limit):
    # Avoid sorting thousands of stale or lower-priority heap entries per wallet.
    candidates = ((value, depth, account) for value, depth, account in heap
                  if account not in visited and -value == inflow[account] and depth <= max_hops)
    return dict.fromkeys(account for _, _, account in heapq.nsmallest(limit, candidates))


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
    max_addresses: int = 300,
    workers: int = 1,
    checkpointed: bool = False,
    max_pages: int = 31,
    event_checks: int = 0,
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
    # Keep incomparable raw units out of ETH priority. Other assets still get a queue slot.
    token_recipients = set()
    candidate_hop: dict[str, int] = {seed_addr: 0}
    heap: list[tuple[int, int, str]] = [(-1, 0, seed_addr)]

    expanded_contracts = set()
    split_requests = 0
    infrastructure = set(rc.INFRA_STOP_CONTRACTS) | set(list_roles()["swap_hop"])
    infrastructure_stops = set()
    stops |= infrastructure
    unchecked_stops = set()
    if not 0 <= event_checks <= 100:
        raise ValueError("invalid receipt sample size")
    if not 1 <= workers <= 32 or not 1 <= page_size <= 10000 or max_pages < 1:
        raise ValueError("invalid worker, page size or split budget")
    if min(max_hops, max_addresses, max_txs_per_address) < 1:
        raise ValueError("positive hop, address and activity limits required")
    if not actions or len(set(actions)) != len(actions) or set(actions) - {"txlist", "txlistinternal", "tokentx"}:
        raise ValueError("invalid history actions")
    pending = {}
    seen_payments = set()
    incomplete_accounts = set()
    positions = {}
    located = {}
    disputed = set()
    conflicts = {}
    missing_positions = set()
    index_locations = set()

    reader = getattr(index_fetch, "__self__", None)
    rpc_name, index_name = getattr(reader, "providers", ("dRPC", "Routescan"))

    def submit(account):
        jobs = {}
        if check_code_hashes and rpc_call:
            jobs["code"] = executor.submit(rpc_call, "eth_getCode", [account, hex(to_block)])
        for method in actions:
            jobs[method] = executor.submit(_history, getattr(reader, "history", index_fetch), method, account, from_block,
                                           to_block, page_size, max_pages,
                                           None if account == seed_addr else max_txs_per_address)
        return jobs

    def gap(account, method, status, reason, provider=index_name):
        unserved_map[(account, method)] = dict(address=account, provider=provider, method=method,
                                                status=status, reason=reason or status)

    with ThreadPoolExecutor(max_workers=workers) as executor:
        while heap and len(visited) < max_addresses:
            neg_val, hop, addr = heapq.heappop(heap)
            if addr in visited or -neg_val != candidate_inflow[addr]:
                continue
            hop = candidate_hop[addr]
            if hop > max_hops:
                stopped_depth.add(addr)
                continue
            if addr not in pending:
                # A newly discovered, higher value recipient may preempt queued jobs.
                pending[addr] = submit(addr)
            jobs = pending.pop(addr)
            visited.add(addr)
            if workers > 1:
                capacity = min(workers, max_addresses - len(visited))
                upcoming = _priority_accounts(heap, visited, candidate_inflow, max_hops, capacity)
                _prefetch(pending, upcoming, capacity, submit, checkpointed=checkpointed)
            if progress:
                progress(f"[{incident}/{window}] [{len(visited)}/{max_addresses}] hop={hop}")

            if "code" in jobs:
                code, status, note = jobs["code"].result()
                if status == "complete" and not (isinstance(code, str) and re.fullmatch(r"0x(?:[0-9a-fA-F]{2})*|0x0", code)):
                    status, note = "error", "invalid code reply"
                provenance.append(rc._make_provenance(rpc_name, "eth_getCode", addr, to_block, to_block,
                                                       status, rows_returned=int(code is not None), limit_note=note))
                if status == "complete":
                    contract_flags[addr] = code not in ("0x", "0x0")
                    if contract_flags[addr]:
                        known_code_hashes[addr] = rc.sha256_hex(code.lower().encode())
                else:
                    gap(addr, "eth_getCode", status, note, rpc_name)

            records = {}
            incomplete = False
            for action in actions:
                rows, status, note, reads = jobs[action].result()
                split_requests += len(reads) - 1
                proof = rc._make_provenance(index_name, action, addr, from_block, to_block, status,
                                            rows_returned=len(rows), limit_note=note)
                if len(reads) > 1 or status != "complete":
                    proof["requests"] = [dict(start=a, end=b, status=s, rows=count, note=n)
                                         for a, b, s, count, n in reads]
                provenance.append(proof)
                if status != "complete" and note != "activity ceiling":
                    incomplete = True
                    gap(addr, action, status, note)
                # A truncated prefix cannot rule out a second indexed seed call.
                if (addr == seed_addr and index_name == "Alchemy"
                        and action == "txlistinternal" and status != "complete"):
                    rows = []
                records[action] = rows
            count = len({r.get("hash") or r.get("transactionHash")
                         for rows in records.values() for r in rows})
            if addr != seed_addr and count > max_txs_per_address:
                stopped_high_activity.add(addr)
                continue
            # Saturated ranges and high-activity accounts never need execution lookups.
            if hasattr(reader, "resolve") and (not incomplete or addr == seed_addr):
                for action, items in records.items():
                    try:
                        records[action] = reader.resolve(items)
                    except (ValueError, TypeError, KeyError, IndexError, AttributeError):
                        records[action] = []
                        gap(addr, action, "error", "missing or inconsistent execution evidence")
                        incomplete = True
            if incomplete:
                incomplete_accounts.add(addr)
                if addr != seed_addr:
                    continue
            addr_rows = []
            for action, rows in records.items():
                occurrences = Counter()
                for idx, row in enumerate(rows):
                    try:
                        t = rc._row_to_transfer(action, row, idx)
                    except (TypeError, ValueError, KeyError):
                        gap(addr, action, "error", "malformed index row")
                        incomplete = True
                        continue
                    if t is None:
                        continue
                    if addr not in (t["from"], t["to"]):
                        gap(addr, action, "error", "unrelated index row")
                        incomplete = True
                        continue
                    if t["asset"] != "ETH" and watched_set and t["asset"] not in watched_set:
                        dropped_unwatched_tokens += 1
                        continue
                    if t["asset"] == "ETH" and t["to"] == arena_events.ROUTER and int(t["raw"]):
                        t["routerOperation"] = (row.get("routerOperation", "unresolved") if index_name == "Alchemy"
                                                else arena_events.router_operation(row)
                                                if action == "txlist" else "unresolved")
                    if "transactionIndex" in row:
                        position = t["block"], t["txIndex"]
                        if positions.setdefault(t["tx"], position) != position:
                            conflicts.setdefault(t["tx"], []).append(t)
                    else:
                        missing_positions.add(t["tx"])
                    field = {"txlistinternal": "traceId", "tokentx": "logIndex"}.get(action)
                    if index_name == "Alchemy" and action == "txlistinternal" and "indexedLocation" in row:
                        t["location"] = row["indexedLocation"]
                        t["blockHash"] = row["blockHash"]
                        index_locations.add(rc._dedup_key(t))
                    elif field and row.get(field) in (None, ""):
                        # Rank identical records locally, never by a wallet's global
                        # row offset (which differs between the two accounts).
                        key = (t["tx"], t["from"], t["to"], t["asset"], t["raw"])
                        t["location"] = f"index:{occurrences[key]}"
                        occurrences[key] += 1
                        index_locations.add(rc._dedup_key(t))
                    addr_rows.append(t)
            if incomplete:
                incomplete_accounts.add(addr)
            if not incomplete and contract_flags.get(addr):
                expanded_contracts.add(addr)
            for t in addr_rows:
                dk = rc._dedup_key(t)
                # The same explicit execution location may be observed from both
                # endpoints. Conflicting economics or direction cannot be resolved
                # by choosing whichever endpoint was crawled first.
                if not t["location"].startswith("index:"):
                    location = t["tx"], t["location"]
                    prior = located.setdefault(location, t)
                    if (rc._dedup_key(prior) != dk or prior["gasFeeWei"] != t["gasFeeWei"]
                            or prior.get("blockHash") != t.get("blockHash")
                            or prior.get("routerOperation") != t.get("routerOperation")):
                        disputed.add(t["tx"])
                        conflicts.setdefault(t["tx"], []).append(t)
                transfers_by_key.setdefault(dk, t)
                if addr == seed_addr and t["to"] == seed_addr and int(t["raw"]) and t["tx"] in seed_filter:
                    seed_transfers_map.setdefault(dk, t)
                if incomplete or t["from"] != addr or t["block"] < seed_block or dk in seen_payments:
                    continue
                seen_payments.add(dk)
                amt, nxt = int(t["raw"]), t["to"]
                if not amt or nxt in visited:
                    continue
                if nxt in stops:
                    (infrastructure_stops if nxt in infrastructure else stopped_terminal).add(nxt)
                    continue
                if hop >= max_hops:
                    stopped_depth.add(nxt)
                    continue
                candidate_hop[nxt] = min(candidate_hop.get(nxt, hop + 1), hop + 1)
                if t["asset"] == "ETH":
                    candidate_inflow[nxt] += amt
                else:
                    token_recipients.add(nxt)
                if nxt not in token_recipients and candidate_inflow[nxt] < min_expand_wei:
                    skipped_dust_recipients.add(nxt)
                    continue
                skipped_dust_recipients.discard(nxt)
                heapq.heappush(heap, (-candidate_inflow[nxt], candidate_hop[nxt], nxt))
    stopped_depth -= visited | set(candidate_hop)
    for recipient in sorted(skipped_dust_recipients):
        gap(recipient, "frontier", "truncated", "below expansion floor", "arena")
    budget_stops = set(candidate_hop) - visited - skipped_dust_recipients
    for recipient in sorted(budget_stops):
        gap(recipient, "frontier", "truncated", "address budget exhausted", "arena")

    def check(method, edge):
        result, status, note = rpc_call(method, [edge["tx"]])
        if result is None and status == "complete":
            status, note = "error", "missing response"
        item = rc._make_provenance(rpc_name, method, edge["from"], edge["block"], edge["block"],
                                   status, rows_returned=int(result is not None), limit_note=note)
        item.update(transaction=edge["tx"], supplemental=True)
        provenance.append(item)
        return result if status == "complete" else None

    if check_code_hashes and rpc_call:
        for addr in sorted((stopped_terminal | infrastructure_stops) & set(ARENA_DEFAULT_STOP_ADDRESSES | infrastructure)):
            code, status, note = rpc_call("eth_getCode", [addr, hex(to_block)])
            if status == "complete" and isinstance(code, str) and re.fullmatch("0x(?:[a-fA-F0-9]{2})+", code):
                contract_flags[addr] = True
                known_code_hashes[addr] = rc.sha256_hex(code.lower().encode())
            else:
                if status == "complete" and code in ("0x", "0x0"):
                    contract_flags[addr] = False
                unchecked_stops.add(addr)
                if status == "complete":
                    status, note = "error", "no deployed bytecode at cutoff"
                gap(addr, "eth_getCode", status, note, rpc_name)
            provenance.append(rc._make_provenance(rpc_name, "eth_getCode", addr, to_block, to_block, status,
                                                   rows_returned=int(code is not None), limit_note=note))

    else:
        for addr in sorted(stopped_terminal & ARENA_DEFAULT_STOP_ADDRESSES):
            unchecked_stops.add(addr)
            gap(addr, "eth_getCode", "error", "cutoff bytecode not checked", rpc_name)

    # An outer value transfer precedes calls. Two indexed calls in one
    # transaction have no proven relative order, even with distinct IDs.
    indexed = Counter(t["tx"] for t in transfers_by_key.values()
                      if t["location"].startswith("alchemy-index:"))
    for key, t in list(transfers_by_key.items()):
        if indexed[t["tx"]] > 1 and t["location"].startswith("alchemy-index:"):
            if key in seed_transfers_map:
                raise ValueError("ambiguous indexed seed order")
            del transfers_by_key[key]
            for account in (t["from"], t["to"]):
                incomplete_accounts.add(account)
                gap(account, "txlistinternal", "error", "unknown internal execution order")

    # A receipt binds an indexed seed to the outer transaction only.
    # Reserve internalMatches and trace locations for independent trace proof.
    if rpc_call is not None:
        for txh in sorted(seed_filter):
            rc_obj, rc_status, rc_note = rpc_call("eth_getTransactionReceipt", [txh])
            provenance.append(
                rc._make_provenance(
                    rpc_name, "eth_getTransactionReceipt", seed_addr, from_block, to_block, rc_status,
                    rows_returned=1 if isinstance(rc_obj, dict) else 0, limit_note=rc_note,
                )
            )
            rc_ok = (rc_status == "complete" and isinstance(rc_obj, dict)
                     and str(rc_obj.get("status", "")).lower() in ("0x1", "1")
                     and rc_obj.get("transactionHash", txh) == txh)
            if rc_ok and "blockNumber" in rc_obj:
                if any(v["tx"] == txh and v["block"] != int(str(rc_obj["blockNumber"]), 0)
                       for v in seed_transfers_map.values()):
                    raise ValueError("seed block disagreement")
            if not rc_ok:
                gap(seed_addr, "eth_getTransactionReceipt", rc_status if rc_status != "complete" else "error",
                    rc_note or "missing or unsuccessful seed receipt", rpc_name)
                if isinstance(rc_obj, dict) and rc_obj.get("status") is not None:
                    raise ValueError("seed receipt conflict")
            seed_tx_verified[txh] = {
                "receiptStatus": rc_status,
                "receiptOk": rc_ok,
                "logCount": len(rc_obj.get("logs", [])) if isinstance(rc_obj, dict) else 0,
            }

            internal = [v for v in seed_transfers_map.values()
                        if v["tx"] == txh and v["asset"] == "ETH" and v["location"] != "outer"]
            if internal and indexed[txh]:
                entry, = internal
                if (not rc_ok or rc_obj.get("status") != "0x1" or rc_obj.get("transactionHash") != txh
                        or rc_obj.get("blockHash") != entry["blockHash"]
                        or arena_events._num(rc_obj.get("blockNumber")) != entry["block"]
                        or arena_events._num(rc_obj.get("transactionIndex")) != entry["txIndex"]):
                    raise ValueError("indexed seed receipt conflict")
                seed_tx_verified[txh]["indexedInternalMatches"] = 1
                continue
            if internal and rc_ok and "blockHash" in rc_obj:
                traces = check("trace_transaction", internal[0])
                matched_paths = set()
                for entry in internal:
                    try:
                        path = arena_events.internal_path(entry, rc_obj, traces)
                    except (TypeError, KeyError, ValueError):
                        path = None
                    if path is not None:
                        entry["txIndex"] = int(str(rc_obj["transactionIndex"]), 0)
                        positions[txh] = entry["block"], entry["txIndex"]
                        entry["location"] = "trace:" + ".".join(map(str, path))
                        if tuple(path) in matched_paths:
                            raise ValueError("repeated seed execution path")
                        matched_paths.add(tuple(path))
                seed_tx_verified[txh]["internalMatches"] = len(matched_paths)
                if len(matched_paths) != len(internal):
                    gap(seed_addr, "trace_transaction", "error", "internal seed not independently matched", rpc_name)

    # Some account responses retain a stale block position. Never choose
    # between two versions based on discovery order. Resolve only a pure
    # position discrepancy with the same, successful outer receipt.
    unresolved = set()
    if conflicts:
        for t in transfers_by_key.values():
            if t["tx"] in conflicts:
                conflicts[t["tx"]].append(t)
    for i, (tx, observed) in enumerate(sorted(conflicts.items())):
        receipt = check("eth_getTransactionReceipt", observed[0]) if rpc_call and i < 16 else None
        try:
            position = (int(str(receipt["blockNumber"]), 0), int(str(receipt["transactionIndex"]), 0))
            if (tx in disputed or receipt["transactionHash"] != tx or receipt["status"] != "0x1"
                    or position not in {(v["block"], v["txIndex"]) for v in observed}
                    or len({rc._dedup_key(v) for v in observed}) != 1
                    or any(v["location"] != "outer" or v["from"] != receipt["from"]
                           or v["to"] != receipt["to"] for v in observed)
                    or len({v["gasFeeWei"] for v in observed}) != 1):
                raise ValueError
        except (ValueError, TypeError, KeyError):
            if tx in seed_filter:
                raise ValueError("conflicting seed transaction positions")
            unresolved.add(tx)
            for t in observed:
                for account in (t["from"], t["to"]):
                    incomplete_accounts.add(account)
                    gap(account, "position", "error", "conflicting execution records"
                        if tx in disputed else "conflicting index positions")
        else:
            positions[tx] = position
    for transfer in transfers_by_key.values():
        if transfer["tx"] in positions:
            transfer["block"], transfer["txIndex"] = positions[transfer["tx"]]
    seed_transfers = sorted(
        seed_transfers_map.values(),
        key=lambda x: (x["block"], x["txIndex"], x["location"], x["tx"]),
    )
    transfers = sorted(
        (t for t in transfers_by_key.values() if t["tx"] not in unresolved),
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
        "expandedContracts": sorted(expanded_contracts),
        "unverifiedStops": sorted(unchecked_stops),
        "infrastructureStops": sorted(infrastructure_stops | stopped_high_activity),
        "unexpandedAccounts": sorted(budget_stops | incomplete_accounts | skipped_dust_recipients),
        "depthStops": sorted(stopped_depth),
        "contractFlags": dict(sorted(contract_flags.items())),
        "knownCodeHashes": dict(sorted(known_code_hashes.items())),
        "providerProvenance": provenance,
        "unservedAccounts": sorted(unserved_map.values(), key=lambda x: (x["address"], x["method"])),
        "crawlStats": {
            "maxAddresses": max_addresses,
            "maxHops": max_hops,
            "maxTxsPerAddress": max_txs_per_address,
            "expandedContracts": len(expanded_contracts),
            "stoppedInfrastructure": len(infrastructure_stops),
            "addressBudgetStops": len(budget_stops),
            "rangeSplitRequests": split_requests,
            "indexRequests": len(visited) * len(actions) + split_requests,
            "prefetchedUnused": len(pending),
            "addressesCrawled": len(visited),
            "addressesWithRequestedHistory": len(visited - incomplete_accounts - stopped_high_activity),
            "positionConflicts": len(conflicts),
            "executionConflicts": len(disputed),
            "positionsUnresolved": len(unresolved),
            "transactionsMissingIndex": len(missing_positions - positions.keys()),
            "eventsWithoutLogOrTraceId": len(index_locations),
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
    if event_checks and rpc_call:
        # Only check payments from expanded sources and observed WETH payouts
        # into those accounts. Do not annotate unrelated activity of a pool.
        scope = visited - incomplete_accounts - stopped_high_activity
        eligible = [t for t in transfers if t["from"] in scope or
                    (t["from"] == arena_events.WETH and t["to"] in scope)]
        if index_name == "Alchemy":
            # Sampling must never upgrade a missing or contradictory selector.
            eligible = [t for t in eligible if t.get("routerOperation") != "unresolved"
                        and not t["location"].startswith("alchemy-index:")]
        slice_body["eventSample"] = arena_events.sample(eligible, event_checks, check)
    slice_body["crawlStats"]["routerOperations"] = dict(sorted(Counter(
        t["routerOperation"] for t in transfers if "routerOperation" in t
    ).items()))
    pinned = rc._pin_slice(slice_body)
    if out_path is not None:
        rc.save_historical_slice(pinned, out_path)
    return pinned


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Capture a standardized Replay Arena historical slice")
    parser.add_argument("--source", choices=("auto", "routescan", "alchemy"), default="auto")
    parser.add_argument("--incident", required=True)
    parser.add_argument("--seed-address", required=True)
    parser.add_argument("--seed-tx", action="append", required=True, help="Seed tx hash (repeatable)")
    parser.add_argument("--seed-block", type=int, default=None, help="Seed block number (auto-resolved via RPC if omitted)")
    parser.add_argument("--window", required=True, choices=tuple(WINDOW_BLOCKS))
    parser.add_argument("--end-block", type=int, default=None)
    parser.add_argument("--lookback-blocks", type=int, default=0)
    parser.add_argument("--actions", help="Defaults to all supported history types")
    parser.add_argument("--watched-token", action="append", default=[], help="ERC-20 contract filter (repeatable)")
    parser.add_argument("--stop-addresses", action="append", default=[], help="Extra terminal stop address(es)")
    parser.add_argument("--out-of-coverage-chain", action="append", default=[], help="Non-EVM/uncovered chain name (repeatable)")
    parser.add_argument("--max-hops", type=int, default=6)
    parser.add_argument("--max-addresses", type=int, default=300)
    parser.add_argument("--event-checks", type=int, default=0, help="Sample up to 100 historical deposit/unwrap receipts")
    parser.add_argument("--workers", type=int, default=12)
    parser.add_argument("--max-pages", type=int, default=31)
    parser.add_argument("--checkpoint-dir", type=Path)
    parser.add_argument("--offline", action="store_true", help="Read checkpoint only. Hold missing history.")
    parser.add_argument("--offline-index", action="store_true",
                        help="Freeze Routescan history at the checkpoint, allow missing dRPC reads")
    parser.add_argument("--reuse-through", type=int, help="Reuse shorter prefix of a complete cached index range")
    parser.add_argument("--max-txs", type=int, default=2000)
    parser.add_argument("--page-size", type=int, default=10000)
    parser.add_argument("--min-expand-wei", type=int, default=10**16)
    parser.add_argument("--index-providers", choices=("routescan",), default="routescan",
                        help="Only the validated keyless Routescan reader is available")
    parser.add_argument("--index-budget", type=int, default=9500,
                        help="Logical attempts including retries (Routescan 0–9500, Alchemy 0–200000)")
    parser.add_argument("--index-timeout", type=int, default=45)
    parser.add_argument("--index-retries", type=int, default=2)
    parser.add_argument("--no-code-check", action="store_true")
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)

    if args.checkpoint_dir and args.checkpoint_dir.resolve().is_relative_to(Path(_TRACER_DIR).parent):
        parser.error("keep private checkpoints outside the repository")
    options = {}
    if not 0 <= args.index_retries <= 5 or args.index_timeout <= 0:
        parser.error("use 0–5 retries and a positive timeout")
    if (args.offline or args.offline_index or args.reuse_through) and not args.checkpoint_dir:
        parser.error("cache options require --checkpoint-dir")
    reader_type = Readers
    if args.source == "alchemy" or (args.source == "auto" and os.environ.get("ALCHEMY_API_KEY")):
        from arena_alchemy import Alchemy
        reader_type = Alchemy
        options = dict(interval_ms=int(os.getenv("ARENA_INTERVAL_MS", "50")),
                       batch_size=int(os.getenv("ARENA_BATCH_SIZE", "20")),
                       rate=int(os.getenv("ARENA_CU_RATE", "300")),
                       cu_limit=int(os.getenv("ARENA_CU_LIMIT", "250000")))
        if args.reuse_through:
            parser.error("prefix reuse is Routescan only")
        if args.actions is None:
            args.actions = "txlist,txlistinternal"
        if args.watched_token or "tokentx" in args.actions:
            parser.error("Alchemy supports native history only")
    elif not 0 <= args.index_budget <= 9500:
        parser.error("use a Routescan index budget of 0–9500")
    elif args.actions is None:
        args.actions = "txlist,txlistinternal,tokentx"
    readers = reader_type(
        args.checkpoint_dir, args.index_timeout, args.index_retries, offline=args.offline,
        reuse_through=args.reuse_through, offline_index=args.offline_index, index_budget=args.index_budget, **options,
    )
    rpc_call = readers.rpc
    if rpc_call("eth_chainId", [])[0] != "0x1":
        parser.error("Ethereum archive unavailable or wrong chain")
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
        index_fetch=readers.index,
        workers=args.workers,
        checkpointed=args.checkpoint_dir is not None,
        event_checks=args.event_checks,
        max_pages=args.max_pages,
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
        "usage": readers.usage() if options else {},
        "httpAttempts": {name: gate.calls for name, gate in readers.gates.items()},
        "cachedReads": dict(readers.hits),
        "cachedFailures": dict(readers.cached_failures),
        "providerStops": {name: gate.refusal or "local request ceiling"
                          for name, gate in readers.gates.items() if gate.refusal or gate.calls >= gate.limit},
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
