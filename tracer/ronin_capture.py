"""Generalizable historical Ethereum graph slice capturer with provider-limit provenance.

Pure Python 3.12 stdlib. Uses keyless public archives (Routescan Etherscan-compatible
account indexes + dRPC archive JSON-RPC for receipts/code/traces) to crawl multi-hop
native ETH and ERC-20 transfers from a seed address over a bounded historical block
range, stopping at known terminal contracts or high-activity service thresholds.

Never confuses "no transfers returned" with "not served": every empty, truncated,
rate-limited, or refused provider call is recorded explicitly in
``providerProvenance`` and ``unservedAccounts``.

Outputs a canonical SHA-256-pinned ``historical-graph-slice/1`` bundle (``.json``
or ``.json.gz``) compatible with ``tracer/dual_accounting.py``.
"""
from __future__ import annotations

import argparse
from collections import Counter
import gzip
import hashlib
import heapq
import json
from pathlib import Path
import re
import sys
import time
from typing import Any, Callable, Mapping, Sequence
import urllib.error
import urllib.parse
import urllib.request

SLICE_VERSION = "historical-graph-slice/1"
ROUTESCAN_ETH_API = "https://api.routescan.io/v2/network/mainnet/evm/1/etherscan/api"
DRPC_ETH_RPC = "https://eth.drpc.org"
SQD_ETH_STREAM = "https://portal.sqd.dev/datasets/ethereum-mainnet/stream"

RONIN_EXPLOITER = "0x098b716b8aaf21512996dc57eb0615e2383e2f96"
RONIN_BRIDGE_CONTRACT = "0x1a2a1c938ce3ec39b6d47113c7955baa9dd454f2"
RONIN_DEFAULT_FROM_BLOCK = 14_442_000
RONIN_DEFAULT_TO_BLOCK = 14_900_000  # Mar 23 -> Jun 2022

# Independent public Tornado Cash Ethereum protocol contracts (NOT an OFAC answer key).
TORNADO_CASH_ETH_CONTRACTS: dict[str, str] = {
    "0xd90e2f925da726b50c4ed8d0fb90ad053324f31b": "Tornado Cash Router",
    "0x722122df12d4e14e13ac3b6895a86e84145b6967": "Tornado Cash Proxy",
    "0x905b63fff465b9ffbf41dea908ceb12478ec7601": "Tornado Cash Old Proxy",
    "0x12d66f87a04a9e220743712ce6d9bb1b5616b8fc": "Tornado Cash 0.1 ETH Pool",
    "0x47ce0c6ed5b0ce3d3a51fdb1c52dc66a7c3c2936": "Tornado Cash 1 ETH Pool",
    "0x910cbd523d972eb0a6f4cae4618ad62622b39dbf": "Tornado Cash 10 ETH Pool",
    "0xa160cdab225685da1d56aa342ad8841c3b53f291": "Tornado Cash 100 ETH Pool",
}

# Known high-activity infrastructure/token contracts that must never be BFS-expanded.
INFRA_STOP_CONTRACTS: frozenset[str] = frozenset({
    "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",  # USDC
    "0xdac17f958d2ee523a2206206994597c13d831ec7",  # USDT
    "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2",  # WETH
    "0x6b175474e89094c44da98b954eedeac495271d0f",  # DAI
    "0x7a250d5630b4cf539739df2c5dacb4c659f2488d",  # Uniswap V2 Router
    "0xe592427a0aece92de3edee1f18e0157c05861564",  # Uniswap V3 SwapRouter
    "0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45",  # Uniswap V3 SwapRouter02
    "0x1111111254fb6c44bac0bed2854e76f90643097d",  # 1inch v4
    "0x1a2a1c938ce3ec39b6d47113c7955baa9dd454f2",  # Ronin Bridge
})

DEFAULT_STOP_ADDRESSES: frozenset[str] = frozenset(TORNADO_CASH_ETH_CONTRACTS.keys()) | INFRA_STOP_CONTRACTS

VALID_PROVENANCE_STATUSES: frozenset[str] = frozenset({
    "complete",
    "truncated",
    "unserved_archive_limit",
    "rate_limited",
    "error",
})

_ADDR_RE = re.compile(r"^0x[0-9a-f]{40}$")
_HASH_RE = re.compile(r"^0x[0-9a-f]{64}$")
_INT_STR_RE = re.compile(r"^(?:0|[1-9][0-9]*)$")
_USER_AGENT = "BlockDawg-historical-capture/1"


def canonical_json(obj: Any) -> bytes:
    """Serialize *obj* to deterministic canonical JSON bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def sha256_hex(data: bytes | Any) -> str:
    """Return lowercase SHA-256 hex digest of bytes or canonical JSON."""
    raw = data if isinstance(data, bytes) else canonical_json(data)
    return hashlib.sha256(raw).hexdigest()


def _norm_addr(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"invalid address: {value!r}")
    low = value.lower()
    if not _ADDR_RE.fullmatch(low):
        raise ValueError(f"invalid address: {value!r}")
    return low


def _norm_hash(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"invalid hash: {value!r}")
    low = value.lower()
    if not _HASH_RE.fullmatch(low):
        raise ValueError(f"invalid hash: {value!r}")
    return low


def _raw_uint_str(value: Any, name: str = "raw") -> str:
    if isinstance(value, bool) or isinstance(value, float):
        raise ValueError(f"{name} must be integer or decimal string, never float/bool")
    if type(value) is int:
        if value < 0:
            raise ValueError(f"{name} must be non-negative")
        return str(value)
    if isinstance(value, str):
        s = value.strip()
        if s == "":
            return "0"
        if _INT_STR_RE.fullmatch(s):
            return s
        if re.fullmatch(r"0x(?:0|[1-9a-fA-F][0-9a-fA-F]*)", s):
            return str(int(s, 16))
    raise ValueError(f"invalid {name}: {value!r}")


def _pin_slice(body: Mapping[str, Any]) -> dict[str, Any]:
    out = {k: v for k, v in body.items() if k != "sliceSha256"}
    out["sliceSha256"] = sha256_hex(out)
    return out


def verify_slice_pin(data: Mapping[str, Any]) -> bool:
    """Verify the SHA-256 content pin of a ``historical-graph-slice/1`` bundle."""
    pin = data.get("sliceSha256")
    if not isinstance(pin, str) or data.get("version") != SLICE_VERSION:
        return False
    body = {k: v for k, v in data.items() if k != "sliceSha256"}
    return sha256_hex(body) == pin


def save_historical_slice(slice_data: Mapping[str, Any], path: str | Path) -> str:
    """Write a content-pinned ``historical-graph-slice/1`` bundle to ``.json`` or ``.json.gz``."""
    if slice_data.get("version") != SLICE_VERSION:
        raise ValueError(f"expected {SLICE_VERSION}")
    pinned = _pin_slice(slice_data) if "sliceSha256" not in slice_data else dict(slice_data)
    if not verify_slice_pin(pinned):
        raise ValueError("sliceSha256 pin mismatch")
    dest = Path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(pinned, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")
    if dest.suffix == ".gz":
        dest.write_bytes(gzip.compress(raw, mtime=0))
    else:
        dest.write_bytes(raw)
    return pinned["sliceSha256"]


def load_historical_slice(path: str | Path, *, verify_pin: bool = True) -> dict[str, Any]:
    """Load a ``historical-graph-slice/1`` bundle from ``.json`` or ``.json.gz``."""
    src = Path(path)
    raw = src.read_bytes()
    if src.suffix == ".gz" or raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict) or data.get("version") != SLICE_VERSION:
        raise ValueError(f"expected {SLICE_VERSION}")
    if verify_pin and not verify_slice_pin(data):
        raise ValueError("sliceSha256 pin mismatch")
    return data


def _classify_http_status(status: int, message: str = "") -> str:
    if status in (401, 403):
        return "unserved_archive_limit"
    if status in (429, 529):
        return "rate_limited"
    low = message.lower()
    if any(k in low for k in ("archive", "pruned", "missing trie", "not available", "header not found")):
        return "unserved_archive_limit"
    if any(k in low for k in ("rate limit", "too many requests", "max rate")):
        return "rate_limited"
    return "error"


def _make_provenance(
    provider: str,
    method: str,
    address: str,
    from_block: int,
    to_block: int,
    status: str,
    *,
    rows_returned: int = 0,
    limit_note: str = "",
) -> dict[str, Any]:
    if status not in VALID_PROVENANCE_STATUSES:
        raise ValueError(f"invalid provenance status: {status!r}")
    return {
        "provider": provider,
        "method": method,
        "address": address,
        "fromBlock": from_block,
        "toBlock": to_block,
        "status": status,
        "rowsReturned": rows_returned,
        "limitNote": limit_note,
    }


def make_routescan_client(
    *,
    api_url: str = ROUTESCAN_ETH_API,
    min_interval: float = 0.4,
    timeout: float = 20.0,
    max_retries: int = 4,
) -> Callable[[str, str, int, int, int, int], tuple[list[dict[str, Any]], str, str]]:
    """Create a paced Routescan Etherscan-compatible account-history client.

    Returns ``(rows, status, limit_note)``.
    """
    last_call = [0.0]

    def _fetch(
        action: str,
        address: str,
        from_block: int,
        to_block: int,
        page: int = 1,
        offset: int = 1000,
    ) -> tuple[list[dict[str, Any]], str, str]:
        qs = urllib.parse.urlencode({
            "module": "account",
            "action": action,
            "address": address,
            "startblock": from_block,
            "endblock": to_block,
            "page": page,
            "offset": offset,
            "sort": "asc",
        })
        url = f"{api_url}?{qs}"
        last_status = "error"
        last_note = ""
        for attempt in range(max_retries):
            wait = last_call[0] + min_interval - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            last_call[0] = time.monotonic()
            req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
            try:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    payload = json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                body = ""
                try:
                    body = exc.read(256).decode("utf-8", errors="replace")
                except OSError:
                    pass
                last_status = _classify_http_status(exc.code, body)
                last_note = f"HTTP {exc.code}: {body[:120]}"
                if last_status == "rate_limited" or exc.code >= 500:
                    time.sleep(min(8.0, 0.8 * (2**attempt)))
                    continue
                return [], last_status, last_note
            except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
                last_status = "error"
                last_note = f"{type(exc).__name__}: {str(exc)[:120]}"
                time.sleep(min(4.0, 0.5 * (2**attempt)))
                continue

            result = payload.get("result")
            msg = str(payload.get("message", ""))
            st_flag = str(payload.get("status", ""))
            if isinstance(result, list):
                if st_flag == "0" and len(result) == 0:
                    return [], "complete", msg or "no transactions"
                if len(result) >= offset:
                    return result, "truncated", f"page {page} hit offset limit {offset}"
                return result, "complete", ""
            msg_full = f"{msg} {result}"
            if "no transactions found" in msg_full.lower() or "no records found" in msg_full.lower():
                return [], "complete", "no transactions found"
            last_status = _classify_http_status(0, msg_full)
            last_note = msg_full[:160]
            if last_status == "rate_limited":
                time.sleep(min(8.0, 0.8 * (2**attempt)))
                continue
            return [], last_status, last_note
        return [], last_status, last_note

    return _fetch


def make_archive_rpc_client(
    *,
    rpc_url: str = DRPC_ETH_RPC,
    min_interval: float = 0.2,
    timeout: float = 20.0,
    max_retries: int = 3,
) -> Callable[[str, list[Any]], tuple[Any, str, str]]:
    """Create a paced archive JSON-RPC client returning ``(result, status, note)``."""
    last_call = [0.0]

    def _call(method: str, params: list[Any]) -> tuple[Any, str, str]:
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode("utf-8")
        last_status = "error"
        last_note = ""
        for attempt in range(max_retries):
            wait = last_call[0] + min_interval - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            last_call[0] = time.monotonic()
            req = urllib.request.Request(
                rpc_url,
                data=body,
                headers={"Content-Type": "application/json", "User-Agent": _USER_AGENT},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    payload = json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                txt = ""
                try:
                    txt = exc.read(256).decode("utf-8", errors="replace")
                except OSError:
                    pass
                last_status = _classify_http_status(exc.code, txt)
                last_note = f"HTTP {exc.code}: {txt[:120]}"
                if last_status == "rate_limited" or exc.code >= 500:
                    time.sleep(min(6.0, 0.6 * (2**attempt)))
                    continue
                return None, last_status, last_note
            except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
                last_status = "error"
                last_note = f"{type(exc).__name__}: {str(exc)[:120]}"
                time.sleep(min(4.0, 0.5 * (2**attempt)))
                continue

            if "error" in payload and payload["error"] is not None:
                err_txt = str(payload["error"])
                last_status = _classify_http_status(0, err_txt)
                last_note = err_txt[:160]
                if last_status == "rate_limited":
                    time.sleep(min(6.0, 0.6 * (2**attempt)))
                    continue
                return None, last_status, last_note
            return payload.get("result"), "complete", ""
        return None, last_status, last_note

    return _call


def _row_to_transfer(action: str, row: Mapping[str, Any], internal_seq: int) -> dict[str, Any] | None:
    txh_raw = row.get("hash") or row.get("transactionHash")
    frm_raw = row.get("from")
    to_raw = row.get("to") or row.get("contractAddress")
    if not txh_raw or not frm_raw or not to_raw:
        return None
    if action in ("txlist", "txlistinternal") and str(row.get("isError", "0")) != "0":
        return None
    if action == "txlist" and str(row.get("txreceipt_status", "1")) == "0":
        return None
    txh = _norm_hash(txh_raw)
    frm = _norm_addr(frm_raw)
    to = _norm_addr(to_raw)
    block = int(str(row.get("blockNumber", "0")), 0)
    tx_index = int(str(row.get("transactionIndex", "0")), 0)
    raw = _raw_uint_str(row.get("value", "0"), "value")

    if action == "txlist":
        gas_used = int(_raw_uint_str(row.get("gasUsed", "0"), "gasUsed"))
        gas_price = int(_raw_uint_str(row.get("gasPrice", "0"), "gasPrice"))
        gas_fee_wei = str(gas_used * gas_price)
        if raw == "0" and gas_fee_wei == "0":
            return None
        return {
            "tx": txh,
            "block": block,
            "txIndex": tx_index,
            "location": "outer",
            "from": frm,
            "to": to,
            "asset": "ETH",
            "raw": raw,
            "gasFeeWei": gas_fee_wei,
        }
    if action == "txlistinternal":
        if raw == "0":
            return None
        trace_id = row.get("traceId")
        loc = f"internal:{trace_id}" if trace_id is not None and str(trace_id) != "" else f"internal:{internal_seq}"
        return {
            "tx": txh,
            "block": block,
            "txIndex": tx_index,
            "location": loc,
            "from": frm,
            "to": to,
            "asset": "ETH",
            "raw": raw,
            "gasFeeWei": "0",
        }
    # tokentx
    if raw == "0":
        return None
    token_raw = row.get("contractAddress")
    if not token_raw:
        return None
    token = _norm_addr(token_raw)
    log_index = row.get("logIndex")
    loc = f"log:{log_index}" if log_index is not None and str(log_index) != "" else f"log:{internal_seq}"
    return {
        "tx": txh,
        "block": block,
        "txIndex": tx_index,
        "location": loc,
        "from": frm,
        "to": to,
        "asset": token,
        "raw": raw,
        "gasFeeWei": "0",
    }


def _dedup_key(t: Mapping[str, Any]) -> tuple[str, str, str, str, str, str]:
    return (t["tx"], t["location"], t["from"], t["to"], t["asset"], t["raw"])


def capture_historical_slice(
    seed_address: str,
    from_block: int,
    to_block: int,
    *,
    incident: str = "ronin-bridge-2022",
    chain_id: int = 1,
    index_fetch: Callable[[str, str, int, int, int, int], tuple[list[dict[str, Any]], str, str]],
    rpc_call: Callable[[str, list[Any]], tuple[Any, str, str]] | None = None,
    stop_addresses: Sequence[str] | set[str] | frozenset[str] = DEFAULT_STOP_ADDRESSES,
    extra_stop_addresses: Sequence[str] | set[str] | frozenset[str] = (),
    max_hops: int = 3,
    max_addresses: int = 100,
    max_txs_per_address: int = 500,
    page_size: int = 1000,
    check_code_hashes: bool = True,
    actions: Sequence[str] = ("txlist", "txlistinternal", "tokentx"),
    seed_tx_filter: Sequence[str] | None = None,
    min_forward_wei: int = 10**16,
    min_expand_wei: int | None = None,
    out_path: str | Path | None = None,
    progress: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Crawl a bounded multi-hop historical transfer graph with strict provenance.

    Uses value-ordered expansion (largest cumulative ETH inflow first) so bounded
    address budgets follow the largest stolen-fund branches before tiny peels.
    Stops expansion at ``stop_addresses`` + ``extra_stop_addresses``, accounts
    exceeding ``max_txs_per_address``, or any account where ``txlist``/``txlistinternal``
    returned ``truncated``/``unserved``/``error``.
    """
    if chain_id != 1:
        raise ValueError("ronin_capture currently targets Ethereum mainnet (chainId=1)")
    seed_addr = _norm_addr(seed_address)
    if type(from_block) is not int or type(to_block) is not int or not (0 < from_block <= to_block):
        raise ValueError("invalid block range")
    expand_floor = min_forward_wei if min_expand_wei is None else min_expand_wei
    if type(expand_floor) is not int or expand_floor < 0:
        raise ValueError("min_expand_wei must be a non-negative integer")
    stops = {_norm_addr(a) for a in stop_addresses} | {_norm_addr(a) for a in extra_stop_addresses}
    seed_filter = {_norm_hash(h) for h in seed_tx_filter} if seed_tx_filter else None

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

    # Track best-known hop and cumulative ETH inflow per queued candidate.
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
        # Skip stale heap entries if a higher inflow was later recorded.
        if -neg_val < candidate_inflow[addr]:
            heapq.heappush(heap, (-candidate_inflow[addr], candidate_hop[addr], addr))
            continue
        visited.add(addr)
        if progress is not None:
            eth_hint = candidate_inflow[addr] // 10**18 if addr != seed_addr else 0
            progress(f"[{len(visited)}/{max_addresses}] hop={hop} {addr} (~{eth_hint} ETH)")

        # Optional archive eth_getCode check so contracts vs EOAs are explicitly known.
        if check_code_hashes and rpc_call is not None and addr not in contract_flags:
            code_res, code_status, code_note = rpc_call("eth_getCode", [addr, hex(to_block)])
            provenance.append(
                _make_provenance(
                    "dRPC", "eth_getCode", addr, to_block, to_block, code_status,
                    rows_returned=1 if code_res is not None else 0, limit_note=code_note,
                )
            )
            if code_status == "complete" and isinstance(code_res, str):
                is_contract = code_res.lower() not in ("0x", "0x0", "")
                contract_flags[addr] = is_contract
                if is_contract:
                    known_code_hashes[addr] = sha256_hex(code_res.lower().encode("utf-8"))
                    if addr != seed_addr:
                        # Stop expanding unknown contract addresses to avoid crawling routers/pools.
                        stopped_terminal.add(addr)
                        continue

        addr_rows: list[dict[str, Any]] = []
        eth_truncated = False
        token_truncated = False
        for action in actions:
            rows, status, note = index_fetch(action, addr, from_block, to_block, 1, page_size)
            provenance.append(
                _make_provenance(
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
                    _make_provenance(
                        "Routescan", action, addr, from_block, to_block, "truncated",
                        rows_returned=len(rows),
                        limit_note=f"exceeded max_txs_per_address={max_txs_per_address}; halted expansion",
                    )
                )
                continue

            for idx, raw_row in enumerate(rows):
                t = _row_to_transfer(action, raw_row, idx)
                if t is None:
                    continue
                if not (from_block <= t["block"] <= to_block):
                    continue
                dk = _dedup_key(t)
                transfers_by_key.setdefault(dk, t)
                addr_rows.append(t)
                if addr == seed_addr and t["to"] == seed_addr and int(t["raw"]) > 0:
                    if seed_filter is None or t["tx"] in seed_filter:
                        if t["asset"] != "ETH" or int(t["raw"]) >= expand_floor:
                            seed_transfers_map.setdefault(dk, t)

        if eth_truncated:
            continue

        # Aggregate outgoing flows and enqueue recipients above min_expand_wei.
        if hop < max_hops:
            seen_out: set[tuple[str, str, str, str, str, str]] = set()
            for t in addr_rows:
                if t["from"] != addr or int(t["raw"]) == 0:
                    continue
                dk = _dedup_key(t)
                if dk in seen_out:
                    continue
                seen_out.add(dk)
                if t["asset"] != "ETH" and token_truncated:
                    continue
                amt = int(t["raw"])
                nxt = t["to"]
                if t["asset"] == "ETH" and amt < expand_floor:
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
                    candidate_inflow[nxt] += 0
                prev_hop = candidate_hop.get(nxt)
                if prev_hop is None or hop + 1 < prev_hop:
                    candidate_hop[nxt] = hop + 1
                heapq.heappush(heap, (-candidate_inflow[nxt], candidate_hop[nxt], nxt))

    # Cross-verify seed tx receipts + internal traces via dRPC archive RPC.
    seed_transfers = sorted(
        seed_transfers_map.values(),
        key=lambda x: (x["block"], x["txIndex"], x["location"], x["tx"]),
    )
    if rpc_call is not None:
        seed_hashes = sorted({t["tx"] for t in seed_transfers})
        for txh in seed_hashes:
            rc, rc_status, rc_note = rpc_call("eth_getTransactionReceipt", [txh])
            provenance.append(
                _make_provenance(
                    "dRPC", "eth_getTransactionReceipt", seed_addr, from_block, to_block, rc_status,
                    rows_returned=1 if isinstance(rc, dict) else 0, limit_note=rc_note,
                )
            )
            tr, tr_status, tr_note = rpc_call("trace_transaction", [txh])
            provenance.append(
                _make_provenance(
                    "dRPC", "trace_transaction", seed_addr, from_block, to_block, tr_status,
                    rows_returned=len(tr) if isinstance(tr, list) else 0, limit_note=tr_note,
                )
            )
            rc_ok = isinstance(rc, dict) and str(rc.get("status", "")).lower() in ("0x1", "1")
            seed_tx_verified[txh] = {
                "receiptStatus": rc_status,
                "receiptOk": rc_ok,
                "traceStatus": tr_status,
                "traceCount": len(tr) if isinstance(tr, list) else 0,
            }

    transfers = sorted(
        transfers_by_key.values(),
        key=lambda x: (x["block"], x["txIndex"], x["location"], x["tx"]),
    )
    seed_block = min((t["block"] for t in seed_transfers), default=from_block)
    eth_seed_rows = [t for t in seed_transfers if t["asset"] == "ETH"]
    if eth_seed_rows:
        primary_seed_tx = max(eth_seed_rows, key=lambda t: (int(t["raw"]), -t["block"]))["tx"]
    else:
        primary_seed_tx = seed_transfers[0]["tx"] if seed_transfers else ""

    tornado_set = set(TORNADO_CASH_ETH_CONTRACTS.keys())
    eth_to_tornado = sum(
        int(t["raw"]) for t in transfers
        if t["asset"] == "ETH" and t["to"] in tornado_set and t["from"] not in tornado_set
    )
    total_gas_wei = sum(int(t["gasFeeWei"]) for t in transfers)
    unique_txs = len({t["tx"] for t in transfers})

    slice_body: dict[str, Any] = {
        "version": SLICE_VERSION,
        "chainId": chain_id,
        "incident": incident,
        "seedAddress": seed_addr,
        "seedTx": primary_seed_tx,
        "seedBlock": seed_block,
        "cutoffBlock": to_block,
        "fromBlock": from_block,
        "seedTransfers": seed_transfers,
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
            "transfersCount": len(transfers),
            "nativeTransfersCount": sum(1 for t in transfers if t["asset"] == "ETH"),
            "erc20TransfersCount": sum(1 for t in transfers if t["asset"] != "ETH"),
            "uniqueTxs": unique_txs,
            "ethToTornadoRaw": str(eth_to_tornado),
            "gasFeesPaidWei": str(total_gas_wei),
            "unservedCount": len(unserved_map),
        },
    }
    pinned = _pin_slice(slice_body)
    if out_path is not None:
        save_historical_slice(pinned, out_path)
    return pinned


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Capture a pinned historical Ethereum graph slice")
    parser.add_argument("--seed-address", default=RONIN_EXPLOITER)
    parser.add_argument("--from-block", type=int, default=RONIN_DEFAULT_FROM_BLOCK)
    parser.add_argument("--to-block", type=int, default=RONIN_DEFAULT_TO_BLOCK)
    parser.add_argument("--incident", default="ronin-bridge-2022")
    parser.add_argument("--max-hops", type=int, default=2)
    parser.add_argument("--max-addresses", type=int, default=60)
    parser.add_argument("--max-txs", type=int, default=500)
    parser.add_argument("--page-size", type=int, default=10000)
    parser.add_argument("--min-forward-wei", type=int, default=10**16)
    parser.add_argument("--min-expand-wei", type=int, default=None, help="Minimum ETH wei transfer to enqueue a recipient")
    parser.add_argument("--stop-addresses", action="append", default=[], help="Extra terminal stop address(es), comma-separated or repeatable")
    parser.add_argument("--actions", default="txlist,txlistinternal,tokentx")
    parser.add_argument("--seed-tx", action="append", help="Pin specific seed tx hash(es)")
    parser.add_argument("--no-code-check", action="store_true")
    parser.add_argument("--index-timeout", type=float, default=12.0)
    parser.add_argument("--index-retries", type=int, default=2)
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)

    action_list = tuple(a.strip() for a in args.actions.split(",") if a.strip())
    extra_stops = [
        item.strip()
        for entry in args.stop_addresses
        for item in entry.split(",")
        if item.strip()
    ]
    result = capture_historical_slice(
        args.seed_address,
        args.from_block,
        args.to_block,
        incident=args.incident,
        index_fetch=make_routescan_client(timeout=args.index_timeout, max_retries=args.index_retries),
        rpc_call=make_archive_rpc_client(),
        extra_stop_addresses=extra_stops,
        max_hops=args.max_hops,
        max_addresses=args.max_addresses,
        max_txs_per_address=args.max_txs,
        page_size=args.page_size,
        actions=action_list,
        min_forward_wei=args.min_forward_wei,
        min_expand_wei=args.min_expand_wei,
        check_code_hashes=not args.no_code_check,
        seed_tx_filter=args.seed_tx,
        out_path=args.out,
        progress=(lambda msg: print(msg, file=sys.stderr, flush=True)) if args.verbose else None,
    )
    print(json.dumps({
        "out": str(args.out),
        "sliceSha256": result["sliceSha256"],
        "seedTx": result["seedTx"],
        "seedBlock": result["seedBlock"],
        "cutoffBlock": result["cutoffBlock"],
        "seedTransfers": result["seedTransfers"],
        "crawlStats": result["crawlStats"],
    }, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
