"""Autonomous provisional-head first-responder tracer orchestrator.

Pure Python 3.12 stdlib. Wires together:
- ``reorg_guard.ReorgTracker`` / ``ProviderPool`` (provisional finality & reorg unwind)
- ``post_conversion.promote_exchange_record`` (verified DEX swap -> FIFO lots)
- ``bridge_correlate`` (OFT, CCTP, Across V3, THORChain extraction & correlation)
- ``service_registry.resolve_tiered`` (multi-chain tiered endpoint classification)
- ``scanner.schema`` ``watchlist-target/1`` auto-trigger intake

Never uses floating-point arithmetic for token amounts. All exported snapshots
carry a canonical SHA-256 content pin (``incident-live/1``).
"""
from __future__ import annotations

from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from fractions import Fraction
import json
from pathlib import Path
import re
import sys
from typing import Any, Iterable, Mapping, Sequence

_TRACER_DIR = str(Path(__file__).resolve().parent)
_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _TRACER_DIR not in sys.path:
    sys.path.insert(0, _TRACER_DIR)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

import bridge_correlate as bc
from networks import NETWORKS
import post_conversion as pc
from reorg_guard import BlockHeader, ProviderPool, ReorgTracker
import service_registry as sr
from scanner.schema import WATCHLIST_VERSION, verify_watchlist_pin

INCIDENT_LIVE_VERSION = "incident-live/1"
TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
ALERT_KINDS: frozenset[str] = frozenset({
    "seed_ingested",
    "hop_traced",
    "swap_promoted",
    "bridge_exit",
    "bridge_matched",
    "endpoint_labeled",
    "reorg_rewound",
    "block_finalized",
})

_ADDR_RE = re.compile(r"^0x[0-9a-f]{40}$")
_HASH_RE = re.compile(r"^0x[0-9a-f]{64}$")
_INT_STR_RE = re.compile(r"^(?:0|[1-9][0-9]{0,77})$")


def _require(ok: bool, msg: str) -> None:
    if not ok:
        raise ValueError(msg)


def _norm_addr(value: str, name: str = "address") -> str:
    _require(isinstance(value, str), f"invalid {name}")
    low = value.lower()
    _require(bool(_ADDR_RE.fullmatch(low)), f"invalid {name}: {value!r}")
    return low


def _norm_hash(value: str, name: str = "hash") -> str:
    _require(isinstance(value, str), f"invalid {name}")
    low = value.lower()
    _require(bool(_HASH_RE.fullmatch(low)), f"invalid {name}: {value!r}")
    return low


def _norm_asset(value: str, chain_id: int) -> str:
    _require(isinstance(value, str) and bool(value.strip()), "invalid asset")
    s = value.strip()
    if s.startswith("0x") or s.startswith("0X"):
        return _norm_addr(s, "asset contract")
    upper = s.upper()
    if upper == NETWORKS[chain_id].native:
        return upper
    return upper


def _raw_int(value: Any, name: str = "rawAmount", *, allow_zero: bool = False) -> int:
    if isinstance(value, bool) or isinstance(value, float):
        raise ValueError(f"{name} must be an integer or decimal string, never float/bool")
    if type(value) is int:
        n = value
    elif isinstance(value, str) and _INT_STR_RE.fullmatch(value):
        n = int(value)
    else:
        raise ValueError(f"invalid {name}: {value!r}")
    _require(n >= (0 if allow_zero else 1), f"{name} out of range")
    return n


def _iso_utc(ts: int | str | None) -> str:
    if isinstance(ts, str):
        _require(
            bool(re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", ts)),
            f"UTC timestamp required: {ts!r}",
        )
        return ts
    if type(ts) is int and ts >= 0:
        return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return "1970-01-01T00:00:00Z"


def _header_from_obj(obj: BlockHeader | Mapping[str, Any]) -> BlockHeader:
    if isinstance(obj, BlockHeader):
        return obj
    num = obj["blockNumber"]
    if isinstance(num, str):
        num = int(num, 0)
    return BlockHeader(num, obj["blockHash"], obj["parentHash"])


@dataclass(frozen=True)
class AlertEvent:
    """Structured real-time alert/status event emitted by FirstResponderSession."""

    seq: int
    kind: str
    chain_id: int
    block_number: int
    tx: str | None
    summary: str
    data: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        _require(self.kind in ALERT_KINDS, f"unknown alert kind: {self.kind!r}")
        _require(type(self.chain_id) is int and self.chain_id in NETWORKS, "unsupported chainId")
        _require(type(self.block_number) is int and self.block_number >= 0, "invalid blockNumber")

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "kind": self.kind,
            "chainId": self.chain_id,
            "blockNumber": self.block_number,
            "tx": self.tx,
            "summary": self.summary,
            "data": self.data,
        }


def _normalize_transfer(tx: Mapping[str, Any], chain_id: int, block_number: int) -> dict[str, Any]:
    return {
        "chainId": chain_id,
        "tx": _norm_hash(tx["tx"], "transfer tx"),
        "block": block_number,
        "index": int(tx.get("index", 0)),
        "sequence": int(tx.get("sequence", 0)),
        "from": _norm_addr(tx["from"], "transfer from"),
        "to": _norm_addr(tx["to"], "transfer to"),
        "asset": _norm_asset(tx["asset"], chain_id),
        "raw": str(_raw_int(tx.get("raw", tx.get("rawAmount")), "transfer raw", allow_zero=True)),
        "ok": tx.get("ok", True) is True,
    }


class FirstResponderSession:
    """Stateful provisional-first live tracer across all 5 EVM networks.

    Maintains canonical per-chain headers via ``ReorgTracker``. Whenever a reorg
    occurs, invalidated block payloads are dropped and the trace graph, DEX swap
    promotions, cross-chain bridge correlations, and tiered service labels are
    deterministically recomputed from surviving canonical blocks.
    """

    def __init__(
        self,
        *,
        mode: str = "provisional",
        max_hops: int = 8,
        finality_depth_by_chain: Mapping[int, int] | None = None,
        service_registry: Mapping[str, Any] | None = None,
        allowed_service_tiers: Sequence[str] = sr.TIERS,
        watchlist: Mapping[str, Any] | None = None,
        min_drain_raw: str | int = "1",
        min_transfer_raw: str | int = "0",
        providers_by_chain: Mapping[int, ProviderPool] | None = None,
        as_of: str | None = None,
    ) -> None:
        _require(mode in ("provisional", "finalized"), f"unsupported mode: {mode!r}")
        _require(type(max_hops) is int and 1 <= max_hops <= 32, "invalid max_hops")
        self.mode = mode
        self.max_hops = max_hops
        self._finality_depths = dict(finality_depth_by_chain or {})
        self.service_registry = dict(service_registry) if service_registry is not None else None
        self.allowed_service_tiers = tuple(allowed_service_tiers)
        self.min_drain_raw = _raw_int(min_drain_raw, "min_drain_raw", allow_zero=False)
        self.min_transfer_raw = _raw_int(min_transfer_raw, "min_transfer_raw", allow_zero=True)
        self.providers: dict[int, ProviderPool] = dict(providers_by_chain or {})
        self.as_of = as_of

        self.trackers: dict[int, ReorgTracker] = {}
        self._payloads: dict[int, dict[int, dict[str, Any]]] = defaultdict(dict)
        self._watched: dict[tuple[int, str], dict[str, Any]] = {}
        self._watchlist_pin: str | None = None

        self.seed: dict[str, Any] | None = None
        self.trigger_context: dict[str, Any] | None = None
        self.alerts: list[AlertEvent] = []
        self._seen_alert_keys: set[tuple[Any, ...]] = set()
        self.filtered_dust_count: int = 0

        # Derived canonical state (rebuilt deterministically on updates/reorgs).
        self._hops: list[dict[str, Any]] = []
        self._promoted_swaps: list[dict[str, Any]] = []
        self._bridge_result: bc.CorrelationResult = bc.correlate_legs([], [])
        self._endpoints: list[dict[str, Any]] = []
        self._labels: dict[str, dict[str, Any]] = {}
        self._accounting: dict[str, Any] = {}

        if watchlist is not None:
            self.load_watchlist(watchlist)

    def _tracker(self, chain_id: int) -> ReorgTracker:
        _require(type(chain_id) is int and chain_id in NETWORKS, f"unsupported chainId: {chain_id!r}")
        if chain_id not in self.trackers:
            depth = self._finality_depths.get(chain_id)
            self.trackers[chain_id] = ReorgTracker(chain_id, mode=self.mode, finality_depth=depth)
        return self.trackers[chain_id]

    def _emit(
        self,
        kind: str,
        chain_id: int,
        block_number: int,
        summary: str,
        *,
        tx: str | None = None,
        data: Mapping[str, Any] | None = None,
        dedup_key: tuple[Any, ...] | None = None,
    ) -> AlertEvent | None:
        if dedup_key is not None:
            if dedup_key in self._seen_alert_keys:
                return None
            self._seen_alert_keys.add(dedup_key)
        event = AlertEvent(
            seq=len(self.alerts) + 1,
            kind=kind,
            chain_id=chain_id,
            block_number=block_number,
            tx=tx,
            summary=summary,
            data=dict(data or {}),
        )
        self.alerts.append(event)
        return event

    def load_watchlist(self, watchlist: Mapping[str, Any], *, verify_pin: bool = True) -> int:
        """Load a ``watchlist-target/1`` manifest for automatic drain triggering."""
        _require(watchlist.get("version") == WATCHLIST_VERSION, "expected watchlist-target/1 manifest")
        if verify_pin and "watchlist_sha256" in watchlist:
            _require(verify_watchlist_pin(watchlist), "watchlist_sha256 pin mismatch")
        self._watchlist_pin = watchlist.get("watchlist_sha256")
        count = 0
        for entry in watchlist.get("entries", []):
            cid = entry.get("chain_id")
            addr_raw = entry.get("address", "")
            if type(cid) is not int or cid not in NETWORKS or not addr_raw:
                continue
            addr_norm = _norm_addr(addr_raw, "watchlist address")
            self._watched[(cid, addr_norm)] = {
                "chainId": cid,
                "address": addr_norm,
                "sourceSha256": entry.get("source_sha256", ""),
                "findingIds": list(entry.get("finding_ids", [])),
                "maxSeverity": entry.get("max_severity", "low"),
                "file": entry.get("file", ""),
                "label": entry.get("label", ""),
                "watchlistSha256": self._watchlist_pin,
            }
            count += 1
        return count

    def ingest_seed(self, seed: Mapping[str, Any]) -> dict[str, Any]:
        """Register the initial incident theft seed without requiring 65-block finality."""
        chain_id = seed["chainId"]
        _require(type(chain_id) is int and chain_id in NETWORKS, f"unsupported seed chainId: {chain_id!r}")
        block_num = seed["blockNumber"]
        _require(type(block_num) is int and block_num > 0, "seed blockNumber must be positive int")
        normalized = {
            "chainId": chain_id,
            "tx": _norm_hash(seed["tx"], "seed tx"),
            "asset": _norm_asset(seed["asset"], chain_id),
            "recipient": _norm_addr(seed["recipient"], "seed recipient"),
            "sender": _norm_addr(seed["sender"], "seed sender") if seed.get("sender") else None,
            "rawAmount": str(_raw_int(seed["rawAmount"], "seed rawAmount")),
            "blockNumber": block_num,
            "index": int(seed.get("index", 0)),
            "sequence": int(seed.get("sequence", 0)),
            "blockTime": _iso_utc(seed.get("blockTime")),
            "origin": 1,
        }
        self.seed = normalized
        if seed.get("blockHash") and seed.get("parentHash"):
            tracker = self._tracker(chain_id)
            update = tracker.ingest_header(block_num, seed["blockHash"], seed["parentHash"])
            tracker.attach_hop(f"seed:{chain_id}:{normalized['tx']}", block_num)
            for promoted_block in update.promotedBlocks:
                self._emit(
                    "block_finalized",
                    chain_id,
                    promoted_block,
                    f"Chain {chain_id} block {promoted_block} promoted to finalized",
                    dedup_key=("block_finalized", chain_id, promoted_block),
                )
        self._emit(
            "seed_ingested",
            chain_id,
            block_num,
            f"Seed ingested on chain {chain_id}: {normalized['rawAmount']} {normalized['asset']} -> {normalized['recipient']}",
            tx=normalized["tx"],
            data=dict(normalized),
            dedup_key=("seed_ingested", chain_id, normalized["tx"]),
        )
        self._recompute()
        return normalized

    def _maybe_auto_trigger(
        self,
        chain_id: int,
        header: BlockHeader,
        transfers: Sequence[dict[str, Any]],
        block_time: str,
    ) -> None:
        if self.seed is not None or not self._watched:
            return
        for tx in transfers:
            if not tx["ok"]:
                continue
            key = (chain_id, tx["from"])
            entry = self._watched.get(key)
            if entry is None:
                continue
            if int(tx["raw"]) < self.min_drain_raw:
                continue
            self.trigger_context = {
                "source": WATCHLIST_VERSION,
                "watchedContract": entry["address"],
                "chainId": chain_id,
                "findingIds": entry["findingIds"],
                "maxSeverity": entry["maxSeverity"],
                "sourceSha256": entry["sourceSha256"],
                "watchlistSha256": entry["watchlistSha256"],
                "file": entry["file"],
                "label": entry["label"],
            }
            self.ingest_seed({
                "chainId": chain_id,
                "tx": tx["tx"],
                "asset": tx["asset"],
                "sender": tx["from"],
                "recipient": tx["to"],
                "rawAmount": tx["raw"],
                "blockNumber": header.blockNumber,
                "index": tx["index"],
                "sequence": tx["sequence"],
                "blockTime": block_time,
                "blockHash": header.blockHash,
                "parentHash": header.parentHash,
            })
            return

    def _store_payload(
        self,
        chain_id: int,
        header: BlockHeader,
        transfers: Sequence[Mapping[str, Any]],
        conversions: Sequence[Mapping[str, Any]],
        bridge_logs: Sequence[Mapping[str, Any]],
        block_time: int | str | None,
    ) -> None:
        norm_transfers = [_normalize_transfer(t, chain_id, header.blockNumber) for t in transfers]
        time_iso = _iso_utc(block_time)
        self._payloads[chain_id][header.blockNumber] = {
            "header": header,
            "blockTime": time_iso,
            "transfers": norm_transfers,
            "conversions": [dict(c) for c in conversions],
            "bridgeLogs": [dict(b) for b in bridge_logs],
        }
        self._maybe_auto_trigger(chain_id, header, norm_transfers, time_iso)

    def _handle_reorg(self, chain_id: int, update: Any) -> None:
        reorg = update.reorg
        if reorg is None:
            return
        for blk in reorg.invalidatedBlocks:
            self._payloads[chain_id].pop(blk, None)
        self._emit(
            "reorg_rewound",
            chain_id,
            reorg.incomingBlock,
            f"Reorg on chain {chain_id}: rewound {len(reorg.invalidatedBlocks)} blocks to ancestor {reorg.commonAncestor}",
            data=reorg.to_dict(),
        )

    def process_block(
        self,
        chain_id: int,
        header: BlockHeader | Mapping[str, Any],
        *,
        transfers: Sequence[Mapping[str, Any]] = (),
        conversions: Sequence[Mapping[str, Any]] = (),
        bridge_logs: Sequence[Mapping[str, Any]] = (),
        block_time: int | str | None = None,
    ) -> dict[str, Any]:
        """Process a single incoming block in provisional or finalized mode."""
        hdr = _header_from_obj(header)
        tracker = self._tracker(chain_id)
        update = tracker.ingest_header(hdr)
        if update.status == "reorg":
            self._handle_reorg(chain_id, update)
        if update.status in ("accepted", "reorg", "duplicate"):
            if (
                hdr.blockNumber in tracker.headers
                and tracker.headers[hdr.blockNumber].blockHash == hdr.blockHash
                and (update.status != "duplicate" or hdr.blockNumber not in self._payloads[chain_id])
            ):
                self._store_payload(chain_id, hdr, transfers, conversions, bridge_logs, block_time)
        for promoted_block in update.promotedBlocks:
            self._emit(
                "block_finalized",
                chain_id,
                promoted_block,
                f"Chain {chain_id} block {promoted_block} promoted to finalized",
                dedup_key=("block_finalized", chain_id, promoted_block),
            )
        self._recompute()
        return update.to_dict()

    def process_branch(
        self,
        chain_id: int,
        block_items: Sequence[Mapping[str, Any]],
    ) -> dict[str, Any]:
        """Atomically apply a multi-block canonical branch (handles multi-block reorgs)."""
        _require(bool(block_items), "block_items must be non-empty")
        headers = [_header_from_obj(item["header"]) for item in block_items]
        tracker = self._tracker(chain_id)
        update = tracker.ingest_branch(headers)
        if update.status == "reorg":
            self._handle_reorg(chain_id, update)
        if update.status in ("accepted", "reorg", "duplicate"):
            for item, hdr in zip(block_items, headers, strict=True):
                if hdr.blockNumber in tracker.headers and tracker.headers[hdr.blockNumber].blockHash == hdr.blockHash:
                    self._store_payload(
                        chain_id,
                        hdr,
                        item.get("transfers", ()),
                        item.get("conversions", ()),
                        item.get("bridgeLogs", item.get("bridge_logs", ())),
                        item.get("blockTime", item.get("block_time")),
                    )
        for promoted_block in update.promotedBlocks:
            self._emit(
                "block_finalized",
                chain_id,
                promoted_block,
                f"Chain {chain_id} block {promoted_block} promoted to finalized",
                dedup_key=("block_finalized", chain_id, promoted_block),
            )
        self._recompute()
        return update.to_dict()

    def _extract_bridge_legs(self) -> tuple[list[bc.CrossChainLeg], list[bc.CrossChainLeg]]:
        src_legs: list[bc.CrossChainLeg] = []
        dst_legs: list[bc.CrossChainLeg] = []
        seen_ids: set[str] = set()
        for chain_id in sorted(self._payloads):
            tracker = self._tracker(chain_id)
            for block_num in sorted(self._payloads[chain_id]):
                if not tracker.is_traceable(block_num):
                    continue
                payload = self._payloads[chain_id][block_num]
                for item in payload["bridgeLogs"]:
                    leg: bc.CrossChainLeg | None
                    if "legHash" in item and "correlationKey" in item:
                        leg = bc.CrossChainLeg.from_dict(item)
                    elif "log" in item:
                        extra = {k: v for k, v in item.items() if k != "log"}
                        leg = bc.extract_leg_from_log(item["log"], chain_id, **extra)
                    else:
                        leg = bc.extract_leg_from_log(item, chain_id)
                    if leg is None or leg.leg_id in seen_ids:
                        continue
                    seen_ids.add(leg.leg_id)
                    if leg.direction == "source":
                        src_legs.append(leg)
                    else:
                        dst_legs.append(leg)
        return src_legs, dst_legs

    def _resolve_chain_labels(
        self,
        chain_id: int,
        endings: Iterable[str],
        last_block_time: str,
        first_credit_time: str,
    ) -> dict[str, dict[str, Any]]:
        if self.service_registry is None:
            return {}
        ending_list = sorted(set(endings))
        if not ending_list:
            return {}
        knowledge = self.as_of or max(last_block_time, first_credit_time)
        obj = {
            "chainId": chain_id,
            "asOf": knowledge,
            "accounting": {
                "credits": [{"blockTime": first_credit_time}],
                "lastBlockTime": last_block_time,
                "endings": ending_list,
            },
        }
        try:
            labels, _excluded = sr.resolve_tiered(
                self.service_registry,
                obj,
                allowed_tiers=self.allowed_service_tiers,
            )
            return labels
        except (KeyError, TypeError, ValueError):
            return {}

    def _recompute(self) -> None:
        """Deterministically rebuild flows, swaps, bridge correlations, and labels."""
        if self.seed is None:
            self._hops = []
            self._promoted_swaps = []
            self._bridge_result = bc.correlate_legs([], [])
            self._endpoints = []
            self._labels = {}
            self.filtered_dust_count = 0
            self._accounting = {
                "conserved": True,
                "seedRaw": "0",
                "trackedPrincipalByAsset": {},
                "filtered_dust_count": 0,
            }
            return

        seed = self.seed
        seed_chain = seed["chainId"]
        seed_block = seed["blockNumber"]
        seed_pos = (seed_block, seed["index"], seed["sequence"])
        seed_time = seed["blockTime"]

        # Reset tracker hop bindings before re-attaching canonical hops.
        for tracker in self.trackers.values():
            tracker.hop_blocks.clear()
            tracker.blocks_to_hops.clear()
        if seed_chain in self.trackers and seed_block in self.trackers[seed_chain].headers:
            self.trackers[seed_chain].attach_hop(f"seed:{seed_chain}:{seed['tx']}", seed_block)

        # 1. Extract and correlate bridge legs across all canonical chains.
        src_legs, dst_legs = self._extract_bridge_legs()
        bridge_res = bc.correlate_legs(src_legs, dst_legs)
        self._bridge_result = bridge_res

        # Index source bridge legs by (chain_id, tx, asset) so transfers to a bridge
        # contract promote cleanly into a cross-chain exit rather than double-counting.
        bridge_src_by_tx: dict[tuple[int, str], list[bc.CrossChainLeg]] = defaultdict(list)
        matched_by_src_id: dict[str, bc.CorrelatedHop] = {}
        hop_status_by_src_id: dict[str, bc.CorrelatedHop] = {}
        for bhop in bridge_res.hops:
            bridge_src_by_tx[(bhop.source.chain_id, bhop.source.tx)].append(bhop.source)
            hop_status_by_src_id[bhop.source.leg_id] = bhop
            if bhop.status == "matched" and bhop.destination is not None:
                matched_by_src_id[bhop.source.leg_id] = bhop

        # 2. Collect canonical events ordered chronologically across all chains.
        queues: dict[tuple[int, str, str], deque[list[Any]]] = defaultdict(deque)
        stopped_queues: dict[tuple[int, str, str], list[list[Any]]] = defaultdict(list)
        queues[(seed_chain, seed["recipient"], seed["asset"])].append([
            int(seed["rawAmount"]),
            Fraction(int(seed["rawAmount"])),
            0,  # hop
            1,  # origin
            f"seed:{seed_chain}:{seed['tx']}",
            seed["tx"],
            seed_pos,
        ])

        conv_by_tx: dict[tuple[int, str], list[dict[str, Any]]] = defaultdict(list)
        timeline: list[tuple[tuple[int, int, int], int, dict[str, Any]]] = []
        last_time_by_chain: dict[int, str] = {seed_chain: seed_time}
        all_addresses_by_chain: dict[int, set[str]] = defaultdict(set)
        all_addresses_by_chain[seed_chain].add(seed["recipient"])
        filtered_dust_count = 0

        for chain_id in sorted(self._payloads):
            tracker = self._tracker(chain_id)
            for block_num in sorted(self._payloads[chain_id]):
                if not tracker.is_traceable(block_num):
                    continue
                payload = self._payloads[chain_id][block_num]
                btime = payload["blockTime"]
                if btime > last_time_by_chain.get(chain_id, ""):
                    last_time_by_chain[chain_id] = btime
                for t in payload["transfers"]:
                    t_raw = int(t["raw"])
                    if not t["ok"] or t_raw == 0:
                        continue
                    if self.min_transfer_raw > 0 and t_raw < self.min_transfer_raw:
                        filtered_dust_count += 1
                        continue
                    all_addresses_by_chain[chain_id].add(t["from"])
                    all_addresses_by_chain[chain_id].add(t["to"])
                    pos = (t["block"], t["index"], t["sequence"])
                    timeline.append((pos, chain_id, t))
                for c in payload["conversions"]:
                    c_tx = _norm_hash(c["tx"], "conversion tx")
                    conv_by_tx[(chain_id, c_tx)].append(c)

        # Pre-resolve tiered service labels so labeled stops halt onward expansion.
        all_labels: dict[tuple[int, str], dict[str, Any]] = {}
        for chain_id, addrs in all_addresses_by_chain.items():
            resolved = self._resolve_chain_labels(
                chain_id,
                addrs,
                last_time_by_chain.get(chain_id, seed_time),
                seed_time,
            )
            for addr, info in resolved.items():
                all_labels[(chain_id, addr)] = info

        timeline.sort(key=lambda item: (item[0], item[1], item[2]["tx"]))

        hops: list[dict[str, Any]] = []
        promoted_swaps: list[dict[str, Any]] = []
        consumed_bridge_src: set[str] = set()
        consumed_convs: set[tuple[int, str, str]] = set()
        bridge_pending_endpoints: list[dict[str, Any]] = []
        bridge_fee_basis: Counter[str] = Counter()

        for pos, chain_id, t in timeline:
            # Skip seed-tx or earlier on seed chain.
            if chain_id == seed_chain and (t["tx"] == seed["tx"] or pos <= seed_pos):
                continue
            src, dst, asset = t["from"], t["to"], t["asset"]
            if (chain_id, src) in all_labels:
                continue
            q = queues[(chain_id, src, asset)]
            if not q or src == dst:
                continue

            want = int(t["raw"])
            taken: list[tuple[int, Fraction, int, int, str]] = []
            while want > 0 and q:
                avail, basis, hop, origin, lot_id, birth_tx, _bpos = q[0]
                if hop >= self.max_hops:
                    # Park hop-exhausted lots separately so shorter-path merged lots can continue.
                    stopped_queues[(chain_id, src, asset)].append(q.popleft())
                    continue
                if birth_tx == t["tx"]:
                    break
                take = min(avail, want)
                take_basis = basis * Fraction(take, avail)
                if take == avail:
                    q.popleft()
                else:
                    q[0] = [avail - take, basis - take_basis, hop, origin, lot_id, birth_tx, _bpos]
                want -= take
                taken.append((take, take_basis, hop, origin, lot_id))

            if not taken:
                continue

            tracker = self._tracker(chain_id)
            finality = tracker.finality_of(t["block"])
            total_taken = sum(x[0] for x in taken)
            total_basis = sum((x[1] for x in taken), Fraction(0))
            base_hop = max(x[2] for x in taken)

            # Check for verified conversion in this tx (via post_conversion).
            matched_conv = None
            for c in conv_by_tx.get((chain_id, t["tx"]), []):
                c_holder = _norm_addr(c.get("holder", src), "conversion holder")
                c_in_asset = _norm_asset(c.get("inputAsset", asset), chain_id)
                c_key = (chain_id, t["tx"], c_holder)
                if c_holder == src and c_in_asset == asset and c_key not in consumed_convs:
                    matched_conv = c
                    consumed_convs.add(c_key)
                    break

            # Check for bridge exit in this tx (via bridge_correlate).
            b_legs = [
                bl for bl in bridge_src_by_tx.get((chain_id, t["tx"]), [])
                if bl.leg_id not in consumed_bridge_src
                and (bl.asset == asset or (bl.metadata.get("burnToken") or "").lower() == asset)
            ]

            hop_id = f"hop:{chain_id}:{t['tx']}:{t['index']}:{t['sequence']}"
            tracker.attach_hop(hop_id, t["block"])
            hop_row = {
                "hopId": hop_id,
                "chainId": chain_id,
                "tx": t["tx"],
                "block": t["block"],
                "index": t["index"],
                "sequence": t["sequence"],
                "from": src,
                "to": dst,
                "asset": asset,
                "raw": str(total_taken),
                "basis": str(total_basis),
                "hop": base_hop + 1,
                "confidence": "Confirmed" if finality == "finalized" else "Probable",
                "finality": finality,
                "kind": "swap" if matched_conv else ("bridge_exit" if b_legs else "transfer"),
            }
            hops.append(hop_row)
            self._emit(
                "hop_traced",
                chain_id,
                t["block"],
                f"Hop {base_hop + 1} on chain {chain_id}: {total_taken} {asset} {src[:10]}.. -> {dst[:10]}..",
                tx=t["tx"],
                data=hop_row,
                dedup_key=("hop_traced", chain_id, t["tx"], t["block"], t["index"], t["sequence"]),
            )

            if matched_conv is not None:
                input_wei = int(matched_conv.get("inputWei", str(total_taken)))
                out_raw = int(matched_conv["outputRaw"])
                rec = dict(matched_conv)
                rec.setdefault("blockHash", tracker.headers[t["block"]].blockHash)
                rec.setdefault("block", t["block"])
                rec.setdefault("index", t["index"])
                rec.setdefault("inputWei", str(input_wei))
                if "credits" not in rec:
                    # Derive exact proportional credits from taken FIFO amount.
                    frac_out = Fraction(out_raw * total_taken, input_wei)
                    rec["credits"] = [{
                        "origin": 1,
                        "nativeWei": str(total_taken),
                        "tokenRaw": str(frac_out),
                    }]
                alloc_in = str(total_taken) if total_taken < input_wei else None
                promoted = pc.promote_exchange_record(
                    rec,
                    src,
                    chain_id=chain_id,
                    input_asset=asset,
                    parent_hop=base_hop,
                    allocated_input=alloc_in,
                )
                for lot in promoted:
                    # Tag promoted lot with rational basis for exact conservation.
                    lot["basis"] = str(total_basis * Fraction(int(lot["inputAmount"]), total_taken))
                    promoted_swaps.append(lot)
                    queues[(chain_id, lot["holder"], lot["asset"])].append([
                        int(lot["raw"]),
                        Fraction(lot["basis"]),
                        lot["hop"],
                        lot["origin"],
                        lot["lotId"],
                        lot["tx"],
                        pos,
                    ])
                    self._emit(
                        "swap_promoted",
                        chain_id,
                        t["block"],
                        f"Swap promoted on chain {chain_id}: {total_taken} {asset} -> {lot['raw']} {lot['asset']}",
                        tx=t["tx"],
                        data=lot,
                        dedup_key=("swap_promoted", chain_id, lot["lotId"]),
                    )
            elif b_legs:
                bl = b_legs[0]
                consumed_bridge_src.add(bl.leg_id)
                bhop = hop_status_by_src_id[bl.leg_id]
                self._emit(
                    "bridge_exit",
                    chain_id,
                    t["block"],
                    f"Bridge exit ({bl.protocol}) on chain {chain_id} -> {bl.dest_chain_name}: {bl.raw_amount} {bl.asset}",
                    tx=t["tx"],
                    data=bl.to_dict(),
                    dedup_key=("bridge_exit", bl.leg_id),
                )
                if bl.leg_id in matched_by_src_id:
                    dst_leg = matched_by_src_id[bl.leg_id].destination
                    assert dst_leg is not None
                    dst_amt = int(dst_leg.raw_amount)
                    dst_tracker = self._tracker(dst_leg.chain_id)
                    if dst_leg.block in dst_tracker.headers:
                        dst_tracker.attach_hop(f"bridge:{dst_leg.leg_id}", dst_leg.block)
                    all_addresses_by_chain[dst_leg.chain_id].add(dst_leg.recipient)
                    # Retire source funds cleanly and enqueue destination lot (anti-double-count).
                    if bhop.fee_delta_raw is not None:
                        bridge_fee_basis[bl.asset] += int(bhop.fee_delta_raw)
                    queues[(dst_leg.chain_id, dst_leg.recipient, dst_leg.asset)].append([
                        dst_amt,
                        total_basis,
                        base_hop + 1,
                        1,
                        dst_leg.leg_id,
                        dst_leg.tx,
                        (dst_leg.block, 0, dst_leg.log_index),
                    ])
                    self._emit(
                        "bridge_matched",
                        dst_leg.chain_id,
                        dst_leg.block,
                        f"Bridge matched ({dst_leg.protocol}): chain {chain_id} -> chain {dst_leg.chain_id} ({dst_leg.raw_amount} {dst_leg.asset})",
                        tx=dst_leg.tx,
                        data=matched_by_src_id[bl.leg_id].to_dict(),
                        dedup_key=("bridge_matched", dst_leg.leg_id),
                    )
                else:
                    bridge_pending_endpoints.append({
                        "chainId": chain_id,
                        "address": dst,
                        "asset": asset,
                        "raw": str(total_taken),
                        "basis": str(total_basis),
                        "hop": base_hop + 1,
                        "ending": f"bridge_{bhop.status}",
                        "protocol": bl.protocol,
                        "correlationKey": bl.correlation_key,
                        "destChainId": bl.dest_chain_id,
                        "destChainName": bl.dest_chain_name,
                        "label": None,
                    })
            else:
                queues[(chain_id, dst, asset)].append([
                    total_taken,
                    total_basis,
                    base_hop + 1,
                    taken[0][3],
                    hop_id,
                    t["tx"],
                    pos,
                ])

        # Merge parked hop-limit lots back so endpoints account for every unit without blocking shorter paths.
        for key, parked in stopped_queues.items():
            queues[key].extend(parked)

        # Re-resolve tiered labels including newly discovered bridge destinations.
        all_labels = {}
        for chain_id, addrs in all_addresses_by_chain.items():
            resolved = self._resolve_chain_labels(
                chain_id,
                addrs,
                last_time_by_chain.get(chain_id, seed_time),
                seed_time,
            )
            for addr, info in resolved.items():
                all_labels[(chain_id, addr)] = info

        # Emit endpoint_labeled alerts for newly labeled active addresses.
        labels_out: dict[str, dict[str, Any]] = {}
        for (chain_id, addr), info in sorted(all_labels.items()):
            labels_out[f"{chain_id}:{addr}"] = info
            self._emit(
                "endpoint_labeled",
                chain_id,
                self._tracker(chain_id).head or 0,
                f"Labeled {chain_id}:{addr[:10]}.. as {info['category']} ({info['tier']})",
                data=info,
                dedup_key=("endpoint_labeled", chain_id, addr, info["category"], info["tier"]),
            )

        # Build canonical endpoints from remaining queues + unresolved bridge exits.
        endpoints: list[dict[str, Any]] = []
        tracked_by_asset: Counter[str] = Counter()
        for (chain_id, addr, asset), q in sorted(queues.items()):
            if not q:
                continue
            raw_sum = sum(item[0] for item in q)
            basis_sum = sum((item[1] for item in q), Fraction(0))
            max_hop = max(item[2] for item in q)
            lbl = all_labels.get((chain_id, addr))
            ending = lbl["category"] if lbl else ("hop_limit" if max_hop >= self.max_hops else "unresolved")
            tracked_by_asset[asset] += raw_sum
            endpoints.append({
                "chainId": chain_id,
                "address": addr,
                "asset": asset,
                "raw": str(raw_sum),
                "basis": str(basis_sum),
                "hop": max_hop,
                "ending": ending,
                "label": lbl,
            })

        for be in bridge_pending_endpoints:
            tracked_by_asset[be["asset"]] += int(be["raw"])
            endpoints.append(be)

        total_basis_end = sum((Fraction(e["basis"]) for e in endpoints), Fraction(0))
        self.filtered_dust_count = filtered_dust_count
        self._hops = hops
        self._promoted_swaps = promoted_swaps
        self._endpoints = endpoints
        self._labels = labels_out
        self._accounting = {
            "seedAsset": seed["asset"],
            "seedRaw": seed["rawAmount"],
            "basisConserved": total_basis_end == Fraction(int(seed["rawAmount"])),
            "trackedPrincipalByAsset": {k: str(v) for k, v in sorted(tracked_by_asset.items())},
            "bridgeFeeRawByAsset": {k: str(v) for k, v in sorted(bridge_fee_basis.items())},
            "doubleCountPrevented": True,
            "filtered_dust_count": filtered_dust_count,
        }

    def snapshot(self) -> dict[str, Any]:
        """Export a canonical, SHA-256 content-pinned ``incident-live/1`` snapshot."""
        body: dict[str, Any] = {
            "version": INCIDENT_LIVE_VERSION,
            "mode": self.mode,
            "seed": self.seed,
            "watchlistTrigger": self.trigger_context,
            "chains": {
                str(cid): self.trackers[cid].snapshot()
                for cid in sorted(self.trackers)
            },
            "hops": list(self._hops),
            "promotedSwaps": list(self._promoted_swaps),
            "bridgeCorrelation": self._bridge_result.to_dict(),
            "endpoints": list(self._endpoints),
            "labels": dict(sorted(self._labels.items())),
            "alerts": [a.to_dict() for a in self.alerts],
            "accounting": dict(self._accounting),
        }
        body["snapshotSha256"] = bc.sha256_hex(body)
        return body


def verify_snapshot_pin(snapshot: Mapping[str, Any]) -> bool:
    """Verify the SHA-256 content pin of an ``incident-live/1`` snapshot."""
    pin = snapshot.get("snapshotSha256")
    if not isinstance(pin, str) or snapshot.get("version") != INCIDENT_LIVE_VERSION:
        return False
    body = {k: v for k, v in snapshot.items() if k != "snapshotSha256"}
    return bc.sha256_hex(body) == pin
