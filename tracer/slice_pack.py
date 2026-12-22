"""Downloadable multi-chain blockchain slice packs and offline replay tuner.

Pure Python 3.12 stdlib. Captures bounded multi-chain windows via
``reorg_guard.ProviderPool`` (with adaptive ``eth_getLogs`` range splitting on
provider limits), stores them as content-pinned ``blockchain-slice/1`` JSON or
``.json.gz`` bundles, replays them through ``FirstResponderSession``, and scores
accuracy/latency against ground truth.
"""
from __future__ import annotations

import argparse
import email.utils
import gzip
import json
from pathlib import Path
import re
import sys
import time
from typing import Any, Callable, Mapping, Sequence
import urllib.error
import urllib.request

_TRACER_DIR = str(Path(__file__).resolve().parent)
_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _TRACER_DIR not in sys.path:
    sys.path.insert(0, _TRACER_DIR)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

import bridge_correlate as bc
from first_responder import FirstResponderSession, TRANSFER_TOPIC, _norm_addr, _norm_hash
from networks import NETWORKS
from reorg_guard import ProviderEndpoint, ProviderFailure, ProviderPool

SLICE_VERSION = "blockchain-slice/1"

_RANGE_ERROR_MARKERS = (
    "limit",
    "exceed",
    "too many",
    "10000",
    "range",
    "query returned more than",
    "response size",
)


def _require(ok: bool, msg: str) -> None:
    if not ok:
        raise ValueError(msg)


def _pin_slice(body: dict[str, Any]) -> dict[str, Any]:
    out = {k: v for k, v in body.items() if k != "sliceSha256"}
    out["sliceSha256"] = bc.sha256_hex(out)
    return out


def verify_slice_pin(data: Mapping[str, Any]) -> bool:
    """Verify the SHA-256 content pin of a ``blockchain-slice/1`` dict."""
    pin = data.get("sliceSha256")
    if not isinstance(pin, str) or data.get("version") != SLICE_VERSION:
        return False
    body = {k: v for k, v in data.items() if k != "sliceSha256"}
    return bc.sha256_hex(body) == pin


def save_slice(slice_data: Mapping[str, Any], path: str | Path) -> str:
    """Write a content-pinned ``blockchain-slice/1`` bundle to ``.json`` or ``.json.gz``."""
    _require(slice_data.get("version") == SLICE_VERSION, "expected blockchain-slice/1")
    pinned = _pin_slice(dict(slice_data)) if "sliceSha256" not in slice_data else dict(slice_data)
    _require(verify_slice_pin(pinned), "sliceSha256 mismatch")
    dest = Path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(pinned, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")
    if dest.suffix == ".gz":
        dest.write_bytes(gzip.compress(raw, mtime=0))
    else:
        dest.write_bytes(raw)
    return pinned["sliceSha256"]


def load_slice(path: str | Path, *, verify_pin: bool = True) -> dict[str, Any]:
    """Load a ``blockchain-slice/1`` bundle from ``.json`` or ``.json.gz``."""
    src = Path(path)
    raw = src.read_bytes()
    if src.suffix == ".gz" or raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    data = json.loads(raw.decode("utf-8"))
    _require(isinstance(data, dict) and data.get("version") == SLICE_VERSION, "expected blockchain-slice/1")
    if verify_pin:
        _require(verify_slice_pin(data), "sliceSha256 pin mismatch")
    return data


def _is_log_range_error(exc: ProviderFailure) -> bool:
    if exc.status in (413, 422):
        return True
    msg = str(exc).lower()
    return any(marker in msg for marker in _RANGE_ERROR_MARKERS)


def _fetch_logs_adaptive(
    pool: ProviderPool,
    rpc_call: Callable[[ProviderEndpoint, str, list[Any]], Any],
    from_block: int,
    to_block: int,
    log_filter: Mapping[str, Any],
    *,
    min_span: int = 1,
) -> list[dict[str, Any]]:
    """Fetch ``eth_getLogs`` with recursive range bisection on provider size limits."""
    params = dict(log_filter)
    params["fromBlock"] = hex(from_block)
    params["toBlock"] = hex(to_block)
    def _invoke(ep: ProviderEndpoint) -> tuple[bool, Any]:
        try:
            res = rpc_call(ep, "eth_getLogs", [params])
            return False, res
        except ProviderFailure as exc:
            if _is_log_range_error(exc):
                return True, exc
            raise

    _provider, (needs_split, payload) = pool.call(_invoke)
    if needs_split:
        if from_block >= to_block or (to_block - from_block + 1) <= min_span:
            raise payload
        mid = (from_block + to_block) // 2
        left = _fetch_logs_adaptive(pool, rpc_call, from_block, mid, log_filter, min_span=min_span)
        right = _fetch_logs_adaptive(pool, rpc_call, mid + 1, to_block, log_filter, min_span=min_span)
        return left + right
    if not isinstance(payload, list):
        raise ValueError("eth_getLogs must return a list")
    return list(payload)


_DATA_UINT256_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
_TOPIC_ADDR_RE = re.compile(r"^0x0{24}[0-9a-fA-F]{40}$")


def _rpc_int(value: Any, default: int = 0) -> int:
    if value is None:
        return default
    if type(value) is int:
        return value
    if isinstance(value, str):
        return int(value, 0)
    raise ValueError(f"invalid RPC integer: {value!r}")


def _parse_retry_after(header: str | None) -> float | None:
    if not header:
        return None
    try:
        val = float(header)
        return val if val >= 0 else None
    except ValueError:
        try:
            dt = email.utils.parsedate_to_datetime(header)
            return max(0.0, dt.timestamp() - time.time())
        except (TypeError, ValueError, OverflowError):
            return None


def make_json_rpc_transport(
    *,
    timeout: float = 20.0,
    user_agent: str = "BlockDawg-slice/1",
    max_bytes: int = 32_000_000,
) -> Callable[[ProviderEndpoint, str, list[Any]], Any]:
    """Build a pure-stdlib JSON-RPC POST transport raising ``ProviderFailure`` on errors."""

    def _call(endpoint: ProviderEndpoint, method: str, params: list[Any]) -> Any:
        body = json.dumps(
            {"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
            separators=(",", ":"),
        ).encode("utf-8")
        req = urllib.request.Request(
            endpoint.url,
            data=body,
            headers={
                "Content-Type": "application/json",
                "User-Agent": user_agent,
                "Accept-Encoding": "gzip",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read(max_bytes + 1)
                if len(raw) > max_bytes:
                    raise ProviderFailure("RPC response exceeds max_bytes", status=413)
                if resp.headers.get("Content-Encoding", "").lower() == "gzip":
                    raw = gzip.decompress(raw)
        except urllib.error.HTTPError as exc:
            retry_after = _parse_retry_after(exc.headers.get("Retry-After") if exc.headers else None)
            detail = ""
            try:
                detail = exc.read(512).decode("utf-8", errors="replace")
            except OSError:
                pass
            raise ProviderFailure(
                f"HTTP {exc.code}: {detail[:180]}",
                status=exc.code,
                retry_after=retry_after,
            ) from exc
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            raise ProviderFailure(f"transport error: {type(exc).__name__}: {exc}", status="transport") from exc

        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProviderFailure(f"invalid JSON response: {exc}", status="bad_json") from exc

        if not isinstance(parsed, dict):
            raise ProviderFailure("unexpected JSON-RPC response shape", status="bad_json")
        if "error" in parsed and parsed["error"] is not None:
            err = parsed["error"]
            if isinstance(err, dict):
                code = err.get("code", "rpc_error")
                msg = str(err.get("message", err))
            else:
                code = "rpc_error"
                msg = str(err)
            raise ProviderFailure(f"JSON-RPC {code}: {msg}", status=code)
        return parsed.get("result")

    return _call


def decode_native_transfers_from_block(
    block_obj: Mapping[str, Any],
    chain_id: int,
    *,
    failed_txs: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Decode positive native coin transfers from a full ``eth_getBlockByNumber`` object."""
    _require(type(chain_id) is int and chain_id in NETWORKS, f"unsupported chainId: {chain_id!r}")
    txs = block_obj.get("transactions")
    if not isinstance(txs, list):
        return []
    block_num = _rpc_int(block_obj.get("number"), 0)
    native = NETWORKS[chain_id].native
    failed = failed_txs or set()
    out: list[dict[str, Any]] = []
    for tx in txs:
        if not isinstance(tx, dict):
            continue
        txh_raw = tx.get("hash")
        frm_raw = tx.get("from")
        to_raw = tx.get("to")
        if not txh_raw or not frm_raw or not to_raw:
            continue  # Skip contract creations (to == None) and malformed entries.
        txh = _norm_hash(txh_raw, "tx hash")
        if txh in failed:
            continue
        val = _rpc_int(tx.get("value"), 0)
        if val <= 0:
            continue
        out.append({
            "tx": txh,
            "block": _rpc_int(tx.get("blockNumber"), block_num),
            "index": _rpc_int(tx.get("transactionIndex"), 0),
            "sequence": 0,
            "from": _norm_addr(frm_raw, "tx from"),
            "to": _norm_addr(to_raw, "tx to"),
            "asset": native,
            "raw": str(val),
            "ok": True,
        })
    return out


def decode_erc20_transfers_from_logs(
    logs: Sequence[Mapping[str, Any]],
    chain_id: int,
    *,
    failed_txs: set[str] | None = None,
) -> tuple[list[dict[str, Any]], int]:
    """Decode canonical ERC-20 ``Transfer(address,address,uint256)`` logs.

    Explicitly skips ERC-721 4-topic ``Transfer`` logs, removed logs, zero-value
    transfers, and reverted transactions. Returns ``(transfers, skipped_count)``.
    """
    _require(type(chain_id) is int and chain_id in NETWORKS, f"unsupported chainId: {chain_id!r}")
    failed = failed_txs or set()
    transfers: list[dict[str, Any]] = []
    skipped = 0
    seen: set[tuple[str, int]] = set()
    for log in logs:
        if not isinstance(log, dict):
            continue
        topics = log.get("topics")
        if not isinstance(topics, list) or not topics or not isinstance(topics[0], str):
            continue
        if topics[0].lower() != TRANSFER_TOPIC:
            continue
        if log.get("removed", False) is not False:
            skipped += 1
            continue
        if len(topics) != 3:
            # ERC-721 shares topic0 with ERC-20 Transfer but indexes tokenId (4 topics).
            skipped += 1
            continue
        t_from, t_to = topics[1], topics[2]
        data = log.get("data")
        if (
            not isinstance(t_from, str)
            or not isinstance(t_to, str)
            or not _TOPIC_ADDR_RE.fullmatch(t_from)
            or not _TOPIC_ADDR_RE.fullmatch(t_to)
            or not isinstance(data, str)
            or not _DATA_UINT256_RE.fullmatch(data)
        ):
            skipped += 1
            continue
        txh_raw = log.get("transactionHash")
        addr_raw = log.get("address")
        if not txh_raw or not addr_raw:
            skipped += 1
            continue
        txh = _norm_hash(txh_raw, "log txHash")
        if txh in failed:
            continue
        log_idx = _rpc_int(log.get("logIndex"), 0)
        dedup_key = (txh, log_idx)
        if dedup_key in seen:
            continue
        amount = int(data, 16)
        if amount <= 0:
            continue
        seen.add(dedup_key)
        transfers.append({
            "tx": txh,
            "block": _rpc_int(log.get("blockNumber"), 0),
            "index": _rpc_int(log.get("transactionIndex"), 0),
            "sequence": log_idx,
            "from": "0x" + t_from[26:].lower(),
            "to": "0x" + t_to[26:].lower(),
            "asset": _norm_addr(addr_raw, "token contract"),
            "raw": str(amount),
            "ok": True,
        })
    return transfers, skipped


def capture_slice(
    pool_by_chain: Mapping[int, ProviderPool],
    requests: Sequence[Mapping[str, Any]],
    out_path: str | Path | None = None,
    *,
    seed: Mapping[str, Any] | None = None,
    watchlist: Mapping[str, Any] | None = None,
    service_registry: Mapping[str, Any] | None = None,
    ground_truth: Mapping[str, Any] | None = None,
    rpc_call: Callable[[ProviderEndpoint, str, list[Any]], Any],
    initial_log_span: int = 1000,
    min_log_span: int = 1,
    include_native_transfers: bool = True,
    include_erc20_transfers: bool = True,
    fetch_receipts_for: str = "filtered",
) -> dict[str, Any]:
    """Capture a bounded multi-chain incident window into a ``blockchain-slice/1`` pack.

    Decodes raw EVM JSON-RPC responses (``eth_getBlockByNumber``, ``eth_getLogs``,
    ``eth_getTransactionReceipt``) into ``FirstResponderSession``-ready ``headers``,
    ``transfers`` (native + ERC-20), and ``bridgeLogs`` (OFT/CCTP/Across/THORChain).

    Each item in ``requests`` specifies:
      - ``chainId`` (int in ``NETWORKS``)
      - ``fromBlock`` / ``toBlock`` (inclusive ints)
      - optional ``logFilter`` (dict of ``address`` / ``topics`` filters)
      - optional ``txHashes`` (list of extra tx hashes to fetch receipts for)
    """
    _require(bool(requests), "capture requests must be non-empty")
    _require(initial_log_span >= 1 and min_log_span >= 1, "log spans must be >= 1")
    _require(fetch_receipts_for in ("filtered", "all", "none"), "invalid fetch_receipts_for")

    chains_out: dict[str, dict[str, Any]] = {}
    for req in requests:
        cid = req["chainId"]
        _require(type(cid) is int and cid in NETWORKS, f"unsupported chainId: {cid!r}")
        _require(cid in pool_by_chain, f"missing ProviderPool for chainId {cid}")
        from_blk = req["fromBlock"]
        to_blk = req["toBlock"]
        _require(type(from_blk) is int and type(to_blk) is int and 0 <= from_blk <= to_blk, "invalid block range")
        pool = pool_by_chain[cid]

        headers: list[dict[str, Any]] = []
        raw_blocks: list[Mapping[str, Any]] = []
        block_tx_hashes: list[str] = []
        for n in range(from_blk, to_blk + 1):
            _prov, hdr = pool.call(
                lambda ep, bn=n: rpc_call(ep, "eth_getBlockByNumber", [hex(bn), include_native_transfers])
            )
            _require(isinstance(hdr, dict) and hdr.get("hash") and hdr.get("parentHash"), f"missing header {cid}:{n}")
            ts = _rpc_int(hdr.get("timestamp"), 0)
            headers.append({
                "blockNumber": n,
                "blockHash": _norm_hash(hdr["hash"], "blockHash"),
                "parentHash": _norm_hash(hdr["parentHash"], "parentHash"),
                "blockTime": ts,
            })
            raw_blocks.append(hdr)
            if isinstance(hdr.get("transactions"), list):
                for tx in hdr["transactions"]:
                    if isinstance(tx, dict) and tx.get("hash"):
                        block_tx_hashes.append(tx["hash"])

        raw_logs: list[dict[str, Any]] = []
        log_filter = req.get("logFilter")
        if log_filter is not None:
            for start in range(from_blk, to_blk + 1, initial_log_span):
                end = min(to_blk, start + initial_log_span - 1)
                raw_logs.extend(
                    _fetch_logs_adaptive(pool, rpc_call, start, end, log_filter, min_span=min_log_span)
                )

        if fetch_receipts_for == "none":
            tx_hashes: set[str] = set()
        elif fetch_receipts_for == "all":
            tx_hashes = {
                _norm_hash(h, "txHash")
                for h in (
                    block_tx_hashes
                    + [lg["transactionHash"] for lg in raw_logs if lg.get("transactionHash")]
                    + list(req.get("txHashes", ()))
                )
            }
        else:
            tx_hashes = {
                _norm_hash(h, "txHash")
                for h in (
                    [lg["transactionHash"] for lg in raw_logs if lg.get("transactionHash")]
                    + list(req.get("txHashes", ()))
                )
            }

        receipts: list[dict[str, Any]] = []
        failed_txs: set[str] = set()
        combined_logs: list[dict[str, Any]] = list(raw_logs)
        for txh in sorted(tx_hashes):
            _prov, rc = pool.call(lambda ep, h=txh: rpc_call(ep, "eth_getTransactionReceipt", [h]))
            if isinstance(rc, dict):
                rc_hash = _norm_hash(rc.get("transactionHash", txh), "receipt tx")
                rc_status = _rpc_int(rc.get("status"), 1)
                if rc_status == 0:
                    failed_txs.add(rc_hash)
                rc_logs = list(rc.get("logs", ()))
                combined_logs.extend(rc_logs)
                receipts.append({
                    "transactionHash": rc_hash,
                    "blockNumber": _rpc_int(rc.get("blockNumber"), 0),
                    "transactionIndex": _rpc_int(rc.get("transactionIndex"), 0),
                    "status": rc_status,
                    "from": _norm_addr(rc["from"], "receipt from") if rc.get("from") else None,
                    "to": _norm_addr(rc["to"], "receipt to") if rc.get("to") else None,
                    "logs": rc_logs,
                })

        native_transfers: list[dict[str, Any]] = []
        if include_native_transfers:
            for blk in raw_blocks:
                native_transfers.extend(
                    decode_native_transfers_from_block(blk, cid, failed_txs=failed_txs)
                )

        # Deduplicate logs appearing in both eth_getLogs and receipt logs so
        # skipped-log metrics are exact.
        deduped_logs: list[dict[str, Any]] = []
        seen_raw_logs: set[tuple[str, int]] = set()
        for lg in combined_logs:
            if not isinstance(lg, dict):
                continue
            txh_raw = lg.get("transactionHash")
            if isinstance(txh_raw, str) and txh_raw:
                key = (txh_raw.lower(), _rpc_int(lg.get("logIndex"), 0))
                if key in seen_raw_logs:
                    continue
                seen_raw_logs.add(key)
            deduped_logs.append(lg)

        erc20_transfers: list[dict[str, Any]] = []
        skipped_non_erc20 = 0
        if include_erc20_transfers:
            erc20_transfers, skipped_non_erc20 = decode_erc20_transfers_from_logs(
                deduped_logs, cid, failed_txs=failed_txs
            )

        all_transfers = sorted(
            native_transfers + erc20_transfers,
            key=lambda t: (t["block"], t["index"], t["sequence"], t["tx"]),
        )

        bridge_logs: list[dict[str, Any]] = []
        seen_bridge: set[tuple[str, int]] = set()
        skipped_bridge = 0
        for lg in deduped_logs:
            if not isinstance(lg, dict):
                continue
            try:
                leg = bc.extract_leg_from_log(lg, cid)
            except (KeyError, TypeError, ValueError):
                skipped_bridge += 1
                continue
            if leg is None:
                continue
            if leg.tx in failed_txs:
                continue
            bkey = (leg.tx, leg.log_index)
            if bkey in seen_bridge:
                continue
            seen_bridge.add(bkey)
            bridge_logs.append(lg)

        bucket = chains_out.setdefault(str(cid), {
            "chainId": cid,
            "headers": [],
            "transfers": [],
            "conversions": [],
            "bridgeLogs": [],
            "receipts": [],
            "branches": [],
            "captureMeta": {
                "nativeTransferCount": 0,
                "erc20TransferCount": 0,
                "bridgeLogCount": 0,
                "skippedBridgeLogs": 0,
                "skippedNonErc20Transfers": 0,
                "revertedTxs": 0,
            },
        })
        bucket["headers"].extend(headers)
        bucket["transfers"].extend(all_transfers)
        bucket["bridgeLogs"].extend(bridge_logs)
        bucket["receipts"].extend(receipts)
        meta = bucket["captureMeta"]
        meta["nativeTransferCount"] += len(native_transfers)
        meta["erc20TransferCount"] += len(erc20_transfers)
        meta["bridgeLogCount"] += len(bridge_logs)
        meta["skippedBridgeLogs"] += skipped_bridge
        meta["skippedNonErc20Transfers"] += skipped_non_erc20
        meta["revertedTxs"] += len(failed_txs)

    slice_body: dict[str, Any] = {
        "version": SLICE_VERSION,
        "chains": dict(sorted(chains_out.items())),
        "seed": dict(seed) if seed is not None else None,
        "watchlist": dict(watchlist) if watchlist is not None else None,
        "serviceRegistry": dict(service_registry) if service_registry is not None else None,
        "groundTruth": dict(ground_truth) if ground_truth is not None else None,
    }
    pinned = _pin_slice(slice_body)
    if out_path is not None:
        save_slice(pinned, out_path)
    return pinned


def replay_slice(
    slice_pack: Mapping[str, Any] | str | Path,
    *,
    mode: str = "provisional",
    max_hops: int = 8,
    min_drain_raw: str | int = "1",
    verify_pin: bool = True,
) -> tuple[dict[str, Any], float]:
    """Replay a ``blockchain-slice/1`` pack through ``FirstResponderSession``.

    Returns ``(snapshot_dict, elapsed_ms)``.
    """
    data = load_slice(slice_pack, verify_pin=verify_pin) if isinstance(slice_pack, (str, Path)) else dict(slice_pack)
    _require(data.get("version") == SLICE_VERSION, "expected blockchain-slice/1")
    if verify_pin:
        _require(verify_slice_pin(data), "sliceSha256 pin mismatch")

    t0 = time.perf_counter()
    session = FirstResponderSession(
        mode=mode,
        max_hops=max_hops,
        service_registry=data.get("serviceRegistry"),
        watchlist=data.get("watchlist"),
        min_drain_raw=min_drain_raw,
    )
    if data.get("seed") is not None:
        session.ingest_seed(data["seed"])

    for cid_str in sorted(data.get("chains", {}), key=lambda s: int(s)):
        chain_data = data["chains"][cid_str]
        cid = int(cid_str)
        transfers_by_blk: dict[int, list[dict[str, Any]]] = {}
        convs_by_blk: dict[int, list[dict[str, Any]]] = {}
        bridges_by_blk: dict[int, list[dict[str, Any]]] = {}

        for tx in chain_data.get("transfers", ()):
            transfers_by_blk.setdefault(int(tx["block"]), []).append(tx)
        for cv in chain_data.get("conversions", ()):
            convs_by_blk.setdefault(int(cv["block"]), []).append(cv)
        for bl in chain_data.get("bridgeLogs", ()):
            inner = bl["log"] if isinstance(bl.get("log"), Mapping) else bl
            blk = inner["blockNumber"] if "blockNumber" in inner else inner.get("block", 0)
            blk_int = int(blk, 0) if isinstance(blk, str) else int(blk)
            bridges_by_blk.setdefault(blk_int, []).append(bl)

        for hdr in sorted(chain_data.get("headers", ()), key=lambda h: int(h["blockNumber"])):
            blk = int(hdr["blockNumber"])
            session.process_block(
                cid,
                hdr,
                transfers=transfers_by_blk.get(blk, ()),
                conversions=convs_by_blk.get(blk, ()),
                bridge_logs=bridges_by_blk.get(blk, ()),
                block_time=hdr.get("blockTime"),
            )

        for branch in chain_data.get("branches", ()):
            session.process_branch(cid, branch)

    snap = session.snapshot()
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    return snap, elapsed_ms


def score_replay(
    snapshot: Mapping[str, Any],
    ground_truth: Mapping[str, Any],
    *,
    elapsed_ms: float = 0.0,
) -> dict[str, Any]:
    """Compute endpoint precision/recall/F1, bridge match rate, swap continuity, and reorg status."""
    actual_eps = sorted({
        f"{ep['chainId']}:{ep['address'].lower()}"
        for ep in snapshot.get("endpoints", ())
    })
    expected_eps = sorted({
        f"{ep['chainId']}:{ep['address'].lower()}" if isinstance(ep, Mapping) else ep.lower()
        for ep in ground_truth.get("expectedEndpoints", ground_truth.get("expected_endpoints", ()))
    })
    actual_set, expected_set = set(actual_eps), set(expected_eps)
    tp = len(actual_set & expected_set)
    missed = sorted(expected_set - actual_set)
    extra = sorted(actual_set - expected_set)

    precision = (tp / len(actual_set)) if actual_set else (1.0 if not expected_set else 0.0)
    recall = (tp / len(expected_set)) if expected_set else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

    expected_bridges = list(
        ground_truth.get("expectedBridgeMatches", ground_truth.get("expected_bridge_matches", ()))
    )
    matched_bridge_keys = {
        h["correlationKey"].lower()
        for h in snapshot.get("bridgeCorrelation", {}).get("hops", ())
        if h["status"] == "matched"
    }
    bridge_hits = sum(1 for k in expected_bridges if k.lower() in matched_bridge_keys)
    bridge_rate = (bridge_hits / len(expected_bridges)) if expected_bridges else None

    expected_swaps = [
        a.lower()
        for a in ground_truth.get("expectedConversions", ground_truth.get("expected_conversions", ()))
    ]
    promoted_assets = {lot["asset"].lower() for lot in snapshot.get("promotedSwaps", ())}
    swap_hits = sum(1 for a in expected_swaps if a in promoted_assets)
    swap_continuity = (swap_hits / len(expected_swaps)) if expected_swaps else None

    total_reorgs = sum(
        c.get("reorgCount", 0) for c in snapshot.get("chains", {}).values()
    )
    invalid_decoy_addrs = {
        a.lower()
        for a in ground_truth.get("invalidatedDecoyAddresses", ())
    }
    decoy_leaked = any(ep["address"].lower() in invalid_decoy_addrs for ep in snapshot.get("endpoints", ()))
    expect_reorg = bool(ground_truth.get("expectReorgRecovered", ground_truth.get("expect_reorg_recovered", False)))
    reorg_recovered = (not decoy_leaked) and (total_reorgs >= 1 if expect_reorg else True)

    return {
        "version": "slice-scorecard/1",
        "snapshotSha256": snapshot.get("snapshotSha256"),
        "elapsedMs": round(float(elapsed_ms), 3),
        "endpointPrecision": round(precision, 4),
        "endpointRecall": round(recall, 4),
        "endpointF1": round(f1, 4),
        "missedEndpoints": missed,
        "extraEndpoints": extra,
        "bridgeMatchRate": round(bridge_rate, 4) if bridge_rate is not None else None,
        "swapContinuity": round(swap_continuity, 4) if swap_continuity is not None else None,
        "reorgCount": total_reorgs,
        "reorgRecovered": reorg_recovered,
        "basisConserved": bool(snapshot.get("accounting", {}).get("basisConserved", False)),
    }


def _hx32(n: int) -> str:
    return "0x" + f"{n:064x}"


def _addr(n: int) -> str:
    return "0x" + f"{n:040x}"


def _word_uint(n: int) -> str:
    return f"{n:064x}"


def _word_addr(a: str) -> str:
    return "0" * 24 + a.lower()[2:]


def build_demo_slice() -> dict[str, Any]:
    """Generate a deterministic multi-chain incident slice with swap + bridge + 2-block reorg."""
    attacker = _addr(0xA111)
    wallet_b = _addr(0xB222)
    dex_router = _addr(0xD333)
    usdc_eth = _addr(0xA0B8)
    bridge_pool_eth = _addr(0xB001)
    bridge_pool_arb = _addr(0xB002)
    arb_recipient = _addr(0xC444)
    cex_deposit = _addr(0xE555)
    decoy_addr = _addr(0xDEAD)
    guid = _hx32(0x77777)

    base_ts = 1_735_000_000  # 2024-12-24T00:00:00Z
    eth_h0 = _hx32(0x1000)
    eth_h1 = _hx32(0x1001)
    eth_h2_old = _hx32(0x1002)
    eth_h3_old = _hx32(0x1003)
    eth_h2_new = _hx32(0x2002)
    eth_h3_new = _hx32(0x2003)
    eth_h4_new = _hx32(0x2004)

    arb_h0 = _hx32(0x3000)
    arb_h1 = _hx32(0x3001)
    arb_h2 = _hx32(0x3002)

    oft_sent_log = {
        "address": bridge_pool_eth,
        "transactionHash": _hx32(0x505),
        "blockNumber": hex(21_000_003),
        "blockHash": eth_h3_new,
        "transactionIndex": hex(1),
        "logIndex": hex(2),
        "removed": False,
        "topics": [bc.TOPIC_OFT_SENT, guid, "0x" + _word_addr(wallet_b)],
        "data": "0x" + _word_uint(30110) + _word_uint(5 * 10**18) + _word_uint(4_990_000_000_000_000_000),
    }
    oft_recv_log = {
        "address": bridge_pool_arb,
        "transactionHash": _hx32(0x606),
        "blockNumber": hex(290_000_001),
        "blockHash": arb_h1,
        "transactionIndex": hex(0),
        "logIndex": hex(1),
        "removed": False,
        "topics": [bc.TOPIC_OFT_RECEIVED, guid, "0x" + _word_addr(arb_recipient)],
        "data": "0x" + _word_uint(30101) + _word_uint(4_990_000_000_000_000_000),
    }

    slice_body: dict[str, Any] = {
        "version": SLICE_VERSION,
        "seed": {
            "chainId": 1,
            "tx": _hx32(0x101),
            "asset": "ETH",
            "sender": _addr(0x9999),
            "recipient": attacker,
            "rawAmount": str(10 * 10**18),
            "blockNumber": 21_000_000,
            "blockTime": base_ts,
            "blockHash": eth_h0,
            "parentHash": _hx32(0x0FFF),
        },
        "serviceRegistry": {
            "version": "service-tiers/1",
            "maxAgeDays": 30,
            "entries": [
                {
                    "chainId": 42161,
                    "address": cex_deposit,
                    "category": "exchange",
                    "tier": "post-incident-corroborated",
                    "validFrom": "2024-01-01T00:00:00Z",
                    "validUntil": "2027-01-01T00:00:00Z",
                    "addressSource": {
                        "source": "https://example.org/disclosures/cex-arb-deposit",
                        "pageSHA256": "a" * 64,
                        "observedAt": "2024-12-24T00:05:00Z",
                        "collectedAt": "2024-12-24T00:06:00Z",
                    },
                    "categorySource": {
                        "source": "https://example.org/disclosures/cex-arb-category",
                        "pageSHA256": "b" * 64,
                        "observedAt": "2024-12-24T00:05:00Z",
                        "collectedAt": "2024-12-24T00:06:00Z",
                    },
                }
            ],
            "revocations": [],
        },
        "chains": {
            "1": {
                "chainId": 1,
                "headers": [
                    {"blockNumber": 21_000_001, "blockHash": eth_h1, "parentHash": eth_h0, "blockTime": base_ts + 12},
                    {"blockNumber": 21_000_002, "blockHash": eth_h2_old, "parentHash": eth_h1, "blockTime": base_ts + 24},
                    {"blockNumber": 21_000_003, "blockHash": eth_h3_old, "parentHash": eth_h2_old, "blockTime": base_ts + 36},
                ],
                "transfers": [
                    # Block 1: Attacker -> wallet_b (10 ETH)
                    {
                        "tx": _hx32(0x202), "block": 21_000_001, "index": 0,
                        "from": attacker, "to": wallet_b, "asset": "ETH", "raw": str(10 * 10**18),
                    },
                    # Orphaned block 2: decoy transfer (will be unwound by 2-block reorg)
                    {
                        "tx": _hx32(0x999), "block": 21_000_002, "index": 0,
                        "from": wallet_b, "to": decoy_addr, "asset": "ETH", "raw": str(5 * 10**18),
                    },
                ],
                "conversions": [],
                "bridgeLogs": [],
                # Canonical 2-block reorg replacing 21_000_002..21_000_003 with swap + bridge exit
                "branches": [
                    [
                        {
                            "header": {"blockNumber": 21_000_002, "blockHash": eth_h2_new, "parentHash": eth_h1},
                            "blockTime": base_ts + 25,
                            "transfers": [
                                {
                                    "tx": _hx32(0x404), "block": 21_000_002, "index": 0,
                                    "from": wallet_b, "to": dex_router, "asset": "ETH", "raw": str(5 * 10**18),
                                }
                            ],
                            "conversions": [
                                {
                                    "tx": _hx32(0x404), "block": 21_000_002, "index": 0, "blockHash": eth_h2_new,
                                    "holder": wallet_b, "inputAsset": "ETH", "inputWei": str(5 * 10**18),
                                    "outputAsset": usdc_eth, "outputRaw": str(15_000 * 10**6),
                                    "router": dex_router,
                                }
                            ],
                            "bridgeLogs": [],
                        },
                        {
                            "header": {"blockNumber": 21_000_003, "blockHash": eth_h3_new, "parentHash": eth_h2_new},
                            "blockTime": base_ts + 37,
                            "transfers": [
                                {
                                    "tx": _hx32(0x505), "block": 21_000_003, "index": 1,
                                    "from": wallet_b, "to": bridge_pool_eth, "asset": "ETH", "raw": str(5 * 10**18),
                                }
                            ],
                            "conversions": [],
                            "bridgeLogs": [oft_sent_log],
                        },
                        {
                            "header": {"blockNumber": 21_000_004, "blockHash": eth_h4_new, "parentHash": eth_h3_new},
                            "blockTime": base_ts + 49,
                            "transfers": [],
                            "conversions": [],
                            "bridgeLogs": [],
                        },
                    ]
                ],
            },
            "42161": {
                "chainId": 42161,
                "headers": [
                    {"blockNumber": 290_000_000, "blockHash": arb_h0, "parentHash": _hx32(0x2FFF), "blockTime": base_ts + 40},
                    {"blockNumber": 290_000_001, "blockHash": arb_h1, "parentHash": arb_h0, "blockTime": base_ts + 41},
                    {"blockNumber": 290_000_002, "blockHash": arb_h2, "parentHash": arb_h1, "blockTime": base_ts + 42},
                ],
                "transfers": [
                    {
                        "tx": _hx32(0x707), "block": 290_000_002, "index": 0,
                        "from": arb_recipient, "to": cex_deposit, "asset": "ETH", "raw": "4990000000000000000",
                    }
                ],
                "conversions": [],
                "bridgeLogs": [oft_recv_log],
                "branches": [],
            },
        },
        "groundTruth": {
            "expectedEndpoints": [
                {"chainId": 1, "address": wallet_b},
                {"chainId": 42161, "address": cex_deposit},
            ],
            "expectedBridgeMatches": [guid],
            "expectedConversions": [usdc_eth],
            "invalidatedDecoyAddresses": [decoy_addr],
            "expectReorgRecovered": True,
        },
    }
    return _pin_slice(slice_body)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="BlockDawg multi-chain slice pack & replay tuner")
    sub = parser.add_subparsers(dest="command", required=True)

    demo_p = sub.add_parser("demo-slice", help="Write a synthetic multi-chain demo slice pack")
    demo_p.add_argument("--out", type=Path, required=True)

    rep_p = sub.add_parser("replay", help="Replay a blockchain-slice/1 file and print scorecard")
    rep_p.add_argument("slice_file", type=Path)
    rep_p.add_argument("--mode", choices=("provisional", "finalized"), default="provisional")
    rep_p.add_argument("--out", type=Path)

    args = parser.parse_args(argv)
    if args.command == "demo-slice":
        slice_data = build_demo_slice()
        pin = save_slice(slice_data, args.out)
        print(json.dumps({"out": str(args.out), "sliceSha256": pin}, sort_keys=True))
        return 0

    data = load_slice(args.slice_file)
    snapshot, elapsed_ms = replay_slice(data, mode=args.mode)
    gt = data.get("groundTruth") or {}
    scorecard = score_replay(snapshot, gt, elapsed_ms=elapsed_ms)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(scorecard, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(scorecard, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
