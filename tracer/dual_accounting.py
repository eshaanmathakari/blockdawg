"""Dual-convention historical hack accounting engine: exact FIFO + Haircut side-by-side.

Pure Python 3.12 stdlib. Uses exact ``int`` and ``fractions.Fraction`` arithmetic
for every amount, ratio, share, and conservation check — zero floating-point math
on monetary quantities.

Key invariants:
- Every terminal attribution MUST carry a valid ``https://`` ``source`` URL and
  ISO ``date``. Unsourced labels are rejected with ``ValueError``.
- FIFO (Clayton's Case) and Haircut (pro-rata / pari-passu) execute simultaneously
  over the exact same chronologically ordered transfer graph.
- Gas fees (for native ``ETH``) are tracked explicitly in ``coverageGaps.gas_fees``.
- Provider gaps (``unservedAccounts`` / non-complete ``providerProvenance``) are
  reported explicitly in ``coverageGaps.unserved_by_rpc`` so missing data is never
  conflated with zero outflow.
- Conservation holds identically under both methods with zero rounding drift:
  ``labeledTerminalTotal + sum(coverageGaps) == seedPrincipal``.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict, deque
from datetime import date
from fractions import Fraction
import gzip
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any, Mapping
from urllib.parse import urlsplit

REPORT_VERSION = "dual-trace-report/1"
SUPPORTED_SLICE_VERSIONS: frozenset[str] = frozenset({
    "historical-graph-slice/1",
    "blockchain-slice/1",
})
TERMINAL_CATEGORIES: frozenset[str] = frozenset({
    "mixer",
    "exchange",
    "bridge",
    "coinjoin",
    "sanctioned_service",
    "defi_pool",
})
GAP_BUCKETS: tuple[str, ...] = (
    "unserved_by_rpc",
    "unknown_service",
    "still_in_wallet",
    "hop_limit",
    "gas_fees",
)
UNSERVED_PROVENANCE_STATUSES: frozenset[str] = frozenset({
    "truncated",
    "unserved_archive_limit",
    "rate_limited",
    "error",
})
HAIRCUT_MODES: tuple[str, ...] = ("exact", "scaled", "auto")
HAIR_SCALE: int = 10**18  # 10^-18 sub-wei (10^-36 ETH) fixed-point precision, pure integer math
AUTO_SCALED_TRANSFER_THRESHOLD: int = 5000

_ADDR_RE = re.compile(r"^0x[0-9a-f]{40}$")
_HASH_RE = re.compile(r"^0x[0-9a-f]{64}$")
_INT_STR_RE = re.compile(r"^(?:0|[1-9][0-9]{0,77})$")
_ISO_DATE_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}(?:T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z)?$")
_CHAIN_NATIVE: dict[int, str] = {
    1: "ETH",
    56: "BNB",
    137: "POL",
    8453: "ETH",
    42161: "ETH",
}


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def canonical_json(obj: Any) -> bytes:
    """Serialize obj deterministically as UTF-8 canonical JSON bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sha256_hex(obj: Any) -> str:
    """Return lowercase SHA-256 hex digest of canonical JSON (or raw bytes)."""
    raw = obj if isinstance(obj, (bytes, bytearray)) else canonical_json(obj)
    return hashlib.sha256(raw).hexdigest()


def _norm_addr(value: Any, name: str = "address") -> str:
    _require(isinstance(value, str), f"invalid {name}: expected string")
    low = value.lower()
    _require(bool(_ADDR_RE.fullmatch(low)), f"invalid {name}: {value!r}")
    return low


def _norm_hash(value: Any, name: str = "tx") -> str:
    _require(isinstance(value, str), f"invalid {name}: expected string")
    low = value.lower()
    _require(bool(_HASH_RE.fullmatch(low)), f"invalid {name}: {value!r}")
    return low


def _norm_asset(value: Any, chain_id: int = 1) -> str:
    _require(isinstance(value, str) and bool(value.strip()), "invalid asset")
    s = value.strip()
    if s.startswith(("0x", "0X")):
        return _norm_addr(s, "asset contract")
    upper = s.upper()
    native = _CHAIN_NATIVE.get(chain_id, "ETH")
    if upper == native or upper == "ETH":
        return upper
    return upper


def _raw_int(value: Any, name: str = "raw", *, allow_zero: bool = False) -> int:
    if isinstance(value, bool) or isinstance(value, float):
        raise ValueError(f"{name} must be an integer or decimal string, never bool/float")
    if type(value) is int:
        n = value
    elif isinstance(value, str) and _INT_STR_RE.fullmatch(value):
        n = int(value)
    else:
        raise ValueError(f"invalid {name}: {value!r}")
    _require(n >= (0 if allow_zero else 1), f"{name} must be >= {0 if allow_zero else 1}")
    return n


def _validate_https_url(url: Any, context: str) -> str:
    _require(isinstance(url, str) and bool(url.strip()), f"{context}: missing source URL")
    _require(url == url.strip() and not any(ch.isspace() for ch in url), f"{context}: invalid source URL whitespace")
    parsed = urlsplit(url)
    _require(
        parsed.scheme == "https"
        and bool(parsed.hostname)
        and not parsed.username
        and not parsed.password,
        f"{context}: source must be a valid https:// URL",
    )
    return url


def _validate_iso_date(value: Any, context: str) -> str:
    _require(isinstance(value, str) and bool(_ISO_DATE_RE.fullmatch(value)), f"{context}: invalid ISO date {value!r}")
    date.fromisoformat(value[:10])
    return value


def _fmt_frac(f: Fraction) -> str:
    """Format Fraction as exact integer string when whole, else 'num/den'."""
    if f.denominator == 1:
        return str(f.numerator)
    return f"{f.numerator}/{f.denominator}"


def _fmt_ratio(f: Fraction) -> str:
    """Format Fraction strictly as 'num/den' rational string."""
    return f"{f.numerator}/{f.denominator}"


def _fmt_decimal6(f: Fraction) -> str:
    """Format Fraction as rounded 6-decimal string using pure integer math (zero floats)."""
    neg = f < 0
    af = -f if neg else f
    q, rem = divmod(af.numerator * 1_000_000, af.denominator)
    if rem * 2 >= af.denominator:
        q += 1
    whole, frac = divmod(q, 1_000_000)
    sign = "-" if neg and (whole or frac) else ""
    return f"{sign}{whole}.{frac:06d}"


def _location_sort_key(location: str) -> tuple[int, tuple[int, ...], str]:
    if location == "outer":
        return (0, (0,), location)
    if location.startswith("log:"):
        tail = location[4:]
        if tail.isdigit():
            return (1, (int(tail),), location)
    if location.startswith("internal:"):
        parts = location[9:].replace("_", ".").split(".")
        if all(p.isdigit() for p in parts):
            return (2, tuple(map(int, parts)), location)
    if location.startswith("trace:"):
        parts = location[6:].split(".")
        if parts and all(p.isdigit() for p in parts):
            return (2, tuple(int(p) for p in parts), location)
    if location.startswith("index:"):
        tail = location[6:]
        if tail.isdigit():
            return (3, (int(tail),), location)
    return (9, (0,), location)


def validate_terminal_labels(terminal_labels: Mapping[str, Mapping[str, Any]]) -> dict[str, dict[str, str]]:
    """Validate terminal labels, rejecting any entry missing a cited https:// source or ISO date."""
    _require(isinstance(terminal_labels, Mapping), "terminal_labels must be a mapping")
    normalized: dict[str, dict[str, str]] = {}
    for raw_addr, meta in terminal_labels.items():
        addr = _norm_addr(raw_addr, "terminal label address")
        _require(isinstance(meta, Mapping), f"terminal label for {addr} must be an object")
        label = meta.get("label")
        _require(isinstance(label, str) and bool(label.strip()), f"terminal label for {addr} missing label")
        category = meta.get("category")
        _require(
            category in TERMINAL_CATEGORIES,
            f"terminal label for {addr} has unsupported category {category!r}",
        )
        source = _validate_https_url(meta.get("source"), f"terminal label {addr}")
        iso_date = _validate_iso_date(meta.get("date"), f"terminal label {addr}")
        label_set_id = meta.get("labelSetId")
        _require(
            isinstance(label_set_id, str) and bool(label_set_id.strip()),
            f"terminal label for {addr} missing labelSetId",
        )
        normalized[addr] = {
            "address": addr,
            "label": label.strip(),
            "category": category,
            "source": source,
            "date": iso_date,
            "labelSetId": label_set_id.strip(),
        }
    return normalized


def _extract_unserved(slice_data: Mapping[str, Any]) -> dict[str, str]:
    reasons: dict[str, str] = {}
    raw_unserved = slice_data.get("unservedAccounts")
    if isinstance(raw_unserved, Mapping):
        for addr, reason in raw_unserved.items():
            reasons[_norm_addr(addr, "unserved address")] = str(reason or "unserved")
    elif isinstance(raw_unserved, list):
        for item in raw_unserved:
            if isinstance(item, str):
                reasons[_norm_addr(item, "unserved address")] = "unserved_by_rpc"
            elif isinstance(item, Mapping) and item.get("address"):
                reasons[_norm_addr(item["address"], "unserved address")] = str(
                    item.get("reason") or item.get("status") or "unserved_by_rpc"
                )
    for prov in slice_data.get("providerProvenance", ()) or ():
        if not isinstance(prov, Mapping) or prov.get("supplemental") is True:
            continue
        status = prov.get("status")
        addr = prov.get("address")
        if prov.get("limitNote") == "activity ceiling":
            continue
        if status in UNSERVED_PROVENANCE_STATUSES and isinstance(addr, str) and _ADDR_RE.fullmatch(addr.lower()):
            norm = addr.lower()
            note = str(prov.get("limitNote") or status)
            reasons.setdefault(norm, f"{status}: {note}")
    return reasons


def _extract_contract_flags(slice_data: Mapping[str, Any]) -> set[str]:
    contracts: set[str] = set()
    flags = slice_data.get("contractFlags") or {}
    if isinstance(flags, Mapping):
        for addr, is_contract in flags.items():
            if is_contract is True and isinstance(addr, str) and _ADDR_RE.fullmatch(addr.lower()):
                contracts.add(addr.lower())
    code_hashes = slice_data.get("knownCodeHashes") or {}
    if isinstance(code_hashes, Mapping):
        empty_hash = "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        for addr, code_hash in code_hashes.items():
            if (
                isinstance(addr, str)
                and _ADDR_RE.fullmatch(addr.lower())
                and isinstance(code_hash, str)
                and code_hash.lower() not in ("", "0x", empty_hash)
            ):
                contracts.add(addr.lower())
    return contracts


def _extract_slice_components(
    slice_data: Mapping[str, Any],
    asset_filter: str | None,
) -> tuple[int, str, str, list[dict[str, Any]], list[dict[str, Any]]]:
    version = slice_data.get("version")
    _require(version in SUPPORTED_SLICE_VERSIONS, f"unsupported slice version: {version!r}")
    chain_id = slice_data.get("chainId")
    if chain_id is None and isinstance(slice_data.get("seed"), Mapping):
        chain_id = slice_data["seed"].get("chainId")
    _require(type(chain_id) is int and chain_id > 0, f"invalid chainId: {chain_id!r}")

    slice_pin = slice_data.get("sliceSha256")
    if not isinstance(slice_pin, str) or not _HASH_RE.fullmatch("0x" + slice_pin if len(slice_pin) == 64 else slice_pin):
        body = {k: v for k, v in slice_data.items() if k != "sliceSha256"}
        slice_pin = sha256_hex(body)
    elif slice_pin.startswith("0x"):
        slice_pin = slice_pin[2:]

    # Collect seed transfers
    raw_seeds: list[Mapping[str, Any]] = []
    if slice_data.get("seedTransfers"):
        raw_seeds = list(slice_data["seedTransfers"])
    elif isinstance(slice_data.get("seed"), Mapping):
        raw_seeds = [slice_data["seed"]]
    _require(bool(raw_seeds), "slice contains no seed or seedTransfers")

    target_asset = _norm_asset(asset_filter, chain_id) if asset_filter else _norm_asset(raw_seeds[0]["asset"], chain_id)
    seeds: list[dict[str, Any]] = []
    for s in raw_seeds:
        s_asset = _norm_asset(s["asset"], chain_id)
        if s_asset != target_asset:
            continue
        blk = s.get("block", s.get("blockNumber"))
        _require(type(blk) is int and blk > 0, "seed block must be positive int")
        tx_idx = s.get("txIndex", s.get("index", 0))
        _require(type(tx_idx) is int and tx_idx >= 0, "seed txIndex must be non-negative int")
        seeds.append({
            "tx": _norm_hash(s["tx"], "seed tx"),
            "block": blk,
            "txIndex": tx_idx,
            "location": str(s.get("location") or "outer"),
            "from": _norm_addr(s["from"], "seed from") if s.get("from") or s.get("sender") else None,
            "to": _norm_addr(s.get("to") or s.get("recipient"), "seed to"),
            "asset": s_asset,
            "raw": _raw_int(s.get("raw", s.get("rawAmount")), "seed raw"),
        })
    _require(bool(seeds), f"no seed transfers found for asset {target_asset}")

    # Collect chronological transfers
    raw_transfers: list[Mapping[str, Any]] = []
    if "transfers" in slice_data and isinstance(slice_data["transfers"], list):
        raw_transfers = slice_data["transfers"]
    elif isinstance(slice_data.get("chains"), Mapping):
        chain_obj = slice_data["chains"].get(str(chain_id)) or {}
        raw_transfers = list(chain_obj.get("transfers", ()))

    transfers: list[dict[str, Any]] = []
    for t in raw_transfers:
        t_asset = _norm_asset(t["asset"], chain_id)
        if t_asset != target_asset:
            continue
        if t.get("ok", True) is not True:
            continue
        blk = t.get("block", t.get("blockNumber"))
        _require(type(blk) is int and blk > 0, "transfer block must be positive int")
        tx_idx = t.get("txIndex", t.get("index", 0))
        _require(type(tx_idx) is int and tx_idx >= 0, "transfer txIndex must be non-negative int")
        gas_raw = t.get("gasFeeWei", t.get("gas_fee_wei", "0"))
        transfers.append({
            "tx": _norm_hash(t["tx"], "transfer tx"),
            "block": blk,
            "txIndex": tx_idx,
            "location": str(t.get("location") or "outer"),
            "from": _norm_addr(t["from"], "transfer from"),
            "to": _norm_addr(t["to"], "transfer to"),
            "asset": t_asset,
            "raw": _raw_int(t.get("raw", t.get("rawAmount")), "transfer raw", allow_zero=True),
            "routerOperation": t.get("routerOperation"),
            "gasFeeWei": _raw_int(gas_raw, "gasFeeWei", allow_zero=True) if gas_raw is not None else 0,
        })

    return chain_id, slice_pin, target_asset, seeds, transfers


def _extract_out_of_coverage_chains(slice_data: Mapping[str, Any]) -> list[Any]:
    raw = slice_data.get("outOfCoverageChains")
    if not raw or not isinstance(raw, list):
        return []
    out: list[Any] = []
    for item in raw:
        if isinstance(item, str) and item.strip():
            out.append(item.strip())
        elif isinstance(item, Mapping):
            out.append(dict(item))
    return out


def _build_method_summary(
    *,
    method_name: str,
    seed_principal: int,
    terminal_totals: Mapping[str, Fraction],
    terminal_stats: Mapping[str, dict[str, Any]],
    validated_labels: Mapping[str, dict[str, str]],
    unserved_totals: Mapping[str, Fraction],
    unserved_reasons: Mapping[str, str],
    unknown_service_totals: Mapping[str, Fraction],
    tx_counts: Counter[str],
    wallet_totals: Mapping[str, tuple[Fraction, int]],
    hop_limit_totals: Mapping[str, tuple[Fraction, int]],
    gas_fees_total: Fraction,
    unobserved_prior_clean: Fraction,
    edges: list[dict[str, Any]],
    is_exact_int: bool,
    out_of_coverage_chains: list[Any] = (),
    haircut_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    fmt = (lambda v: str(v.numerator) if v.denominator == 1 else _fmt_frac(v)) if is_exact_int else _fmt_frac
    principal_frac = Fraction(seed_principal)

    terminals: list[dict[str, Any]] = []
    labeled_total = Fraction(0)
    for addr in sorted(terminal_totals):
        amt = terminal_totals[addr]
        if amt <= 0:
            continue
        meta = validated_labels[addr]
        st = terminal_stats[addr]
        share = amt / principal_frac
        labeled_total += amt
        terminals.append({
            "address": addr,
            "label": meta["label"],
            "category": meta["category"],
            "source": meta["source"],
            "date": meta["date"],
            "labelSetId": meta["labelSetId"],
            "amountRaw": fmt(amt),
            "share": _fmt_ratio(share),
            "shareDecimal": _fmt_decimal6(share),
            "txCount": st["txCount"],
            "firstBlock": st["firstBlock"],
            "lastBlock": st["lastBlock"],
        })

    unserved_accounts = [
        {"address": addr, "amountRaw": fmt(amt), "reason": unserved_reasons.get(addr, "unserved_by_rpc")}
        for addr, amt in sorted(unserved_totals.items())
        if amt > 0
    ]
    unserved_total = sum((amt for amt in unserved_totals.values() if amt > 0), Fraction(0))

    unknown_accounts = [
        {"address": addr, "amountRaw": fmt(amt), "txCount": tx_counts[addr]}
        for addr, amt in sorted(unknown_service_totals.items())
        if amt > 0
    ]
    unknown_total = sum((amt for amt in unknown_service_totals.values() if amt > 0), Fraction(0))

    wallet_accounts = [
        {"address": addr, "amountRaw": fmt(amt), "hop": hop}
        for addr, (amt, hop) in sorted(wallet_totals.items())
        if amt > 0
    ]
    wallet_total = sum((amt for amt, _ in wallet_totals.values() if amt > 0), Fraction(0))

    hop_accounts = [
        {"address": addr, "amountRaw": fmt(amt), "hop": hop}
        for addr, (amt, hop) in sorted(hop_limit_totals.items())
        if amt > 0
    ]
    hop_total = sum((amt for amt, _ in hop_limit_totals.values() if amt > 0), Fraction(0))

    gap_sum = unserved_total + unknown_total + wallet_total + hop_total + gas_fees_total
    conserved = (labeled_total + gap_sum) == principal_frac
    labeled_share = labeled_total / principal_frac

    gaps: dict[str, Any] = {
        "unserved_by_rpc": {"totalRaw": fmt(unserved_total), "accounts": unserved_accounts},
        "unknown_service": {"totalRaw": fmt(unknown_total), "accounts": unknown_accounts},
        "still_in_wallet": {"totalRaw": fmt(wallet_total), "accounts": wallet_accounts},
        "hop_limit": {"totalRaw": fmt(hop_total), "accounts": hop_accounts},
        "gas_fees": {"totalRaw": fmt(gas_fees_total)},
    }
    if out_of_coverage_chains:
        gaps["out_of_coverage_chain"] = {"totalRaw": "0", "chains": list(out_of_coverage_chains)}

    result: dict[str, Any] = {
        "method": method_name,
        "labeledTerminalTotalRaw": fmt(labeled_total),
        "labeledTerminalShare": _fmt_ratio(labeled_share),
        "labeledTerminalShareDecimal": _fmt_decimal6(labeled_share),
        "terminals": terminals,
        "coverageGaps": gaps,
        "unobservedPriorCleanRaw": fmt(unobserved_prior_clean),
        "edges": edges,
        "conserved": conserved,
    }
    if haircut_meta is not None:
        result.update(haircut_meta)
    return result


def _classify_remaining(
    addr: str,
    validated_labels: Mapping[str, dict[str, str]],
    unserved_reasons: Mapping[str, str],
    contract_addrs: set[str],
    tx_counts: Counter[str],
    unknown_service_tx_threshold: int,
) -> str:
    if addr in validated_labels:
        return "terminal"
    if addr in unserved_reasons:
        return "unserved_by_rpc"
    if addr in contract_addrs or tx_counts[addr] >= unknown_service_tx_threshold:
        return "unknown_service"
    return "still_in_wallet"


def trace_dual(
    slice_data: Mapping[str, Any],
    terminal_labels: Mapping[str, Mapping[str, Any]],
    *,
    asset: str | None = None,
    max_hops: int = 12,
    min_transfer_raw: str | int = "0",
    unknown_service_tx_threshold: int = 500,
    haircut_mode: str = "exact",
) -> dict[str, Any]:
    """Run exact FIFO and Haircut accounting side-by-side over the same transfer graph.

    ``haircut_mode``:
    - ``"exact"`` (default): exact unbounded ``Fraction`` arithmetic.
    - ``"scaled"``: O(1) per-edge fixed-point integer arithmetic scaled by
      ``HAIR_SCALE = 10**18`` sub-wei (``10^-36 ETH``), recording any sub-wei
      fractional remainder explicitly while keeping exact conservation.
    - ``"auto"``: selects ``"scaled"`` when transfer count exceeds
      ``AUTO_SCALED_TRANSFER_THRESHOLD``, else ``"exact"``.

    Raises ``ValueError`` on unsourced/undated terminal labels, float amounts,
    or invalid slice structures.
    """
    _require(isinstance(slice_data, Mapping), "slice_data must be a mapping")
    _require(type(max_hops) is int and 1 <= max_hops <= 64, "invalid max_hops")
    _require(type(unknown_service_tx_threshold) is int and unknown_service_tx_threshold >= 1,
             "invalid unknown_service_tx_threshold")
    _require(haircut_mode in HAIRCUT_MODES, f"invalid haircut_mode: {haircut_mode!r}")
    min_raw = _raw_int(min_transfer_raw, "min_transfer_raw", allow_zero=True)

    labels = validate_terminal_labels(terminal_labels)
    chain_id, slice_pin, target_asset, seeds, transfers = _extract_slice_components(slice_data, asset)
    unserved_reasons = _extract_unserved(slice_data)
    contract_addrs = _extract_contract_flags(slice_data)
    # A bytecode observation is not a service label. Keep legacy slices unchanged.
    expanded = {_norm_addr(a) for a in slice_data.get("expandedContracts", ())}
    infrastructure = {_norm_addr(a) for a in slice_data.get("infrastructureStops", ())}
    depth_stops = {_norm_addr(a) for a in slice_data.get("depthStops", ())}
    _require(expanded <= contract_addrs and not expanded & infrastructure, "invalid intermediary metadata")
    contract_addrs = (contract_addrs - expanded) | infrastructure
    # Other accounts' histories may contain incidental debits of a stopped account.
    # Do not spend its parked principal through those observations.
    blocked = infrastructure | depth_stops | {_norm_addr(a) for a in slice_data.get("unexpandedAccounts", ())}
    for address in slice_data.get("unverifiedStops", ()):
        labels.pop(_norm_addr(address), None)
    for a, meta in terminal_labels.items():
        if meta.get("role") == "swap_hop":
            labels.pop(_norm_addr(a), None)
    out_of_coverage_chains = _extract_out_of_coverage_chains(slice_data)
    is_native_eth = target_asset == "ETH"

    use_scaled = (
        haircut_mode == "scaled"
        or (haircut_mode == "auto" and len(transfers) > AUTO_SCALED_TRANSFER_THRESHOLD)
    )
    resolved_hc_mode = "scaled" if use_scaled else "exact"

    # FIFO state: per-address deque of [tag ("tainted"|"clean"), amount_int, hop]
    fifo_q: dict[str, deque[list[Any]]] = defaultdict(deque)
    fifo_stopped: dict[str, list[list[Any]]] = defaultdict(list)
    fifo_term: dict[str, Fraction] = defaultdict(Fraction)
    fifo_term_stats: dict[str, dict[str, Any]] = {}
    fifo_gas = 0
    fifo_unobserved_clean = 0

    # Haircut state (exact Fraction or scaled int sub-wei)
    hc_tainted: dict[str, Any] = defaultdict(int if use_scaled else Fraction)
    hc_clean: dict[str, Any] = defaultdict(int if use_scaled else Fraction)
    hc_hop: dict[str, int] = defaultdict(int)
    hc_stopped_tainted: dict[str, list[tuple[Any, int]]] = defaultdict(list)
    hc_term: dict[str, Any] = defaultdict(int if use_scaled else Fraction)
    hc_term_stats: dict[str, dict[str, Any]] = {}
    hc_gas: Any = 0 if use_scaled else Fraction(0)
    hc_unobserved_clean: Any = 0 if use_scaled else Fraction(0)

    def _to_frac(v: Any) -> Fraction:
        return Fraction(v, HAIR_SCALE) if use_scaled else v

    def _record_terminal(
        totals: dict[str, Any],
        stats: dict[str, dict[str, Any]],
        addr: str,
        amt: Any,
        block: int,
    ) -> None:
        if amt <= 0:
            return
        totals[addr] += amt
        st = stats.get(addr)
        if st is None:
            stats[addr] = {"txCount": 1, "firstBlock": block, "lastBlock": block}
        else:
            st["txCount"] += 1
            if block < st["firstBlock"]:
                st["firstBlock"] = block
            if block > st["lastBlock"]:
                st["lastBlock"] = block

    def credit_seed(s):
        amt = s["raw"]
        to_addr = s["to"]
        hc_seed_amt = (amt * HAIR_SCALE) if use_scaled else Fraction(amt)
        if to_addr in labels:
            _record_terminal(fifo_term, fifo_term_stats, to_addr, Fraction(amt), s["block"])
            _record_terminal(hc_term, hc_term_stats, to_addr, hc_seed_amt, s["block"])
        else:
            fifo_q[to_addr].append(["tainted", amt, 0])
            hc_tainted[to_addr] += hc_seed_amt

    def _fifo_consume(addr: str, need: int) -> tuple[int, int, int, int]:
        """Consume up to ``need`` units from FIFO active queue.

        Returns ``(tainted_out, clean_out, unobserved_shortfall, max_hop)``.
        """
        q = fifo_q[addr]
        left = need
        tainted_out = 0
        clean_out = 0
        max_hop = 0
        while left > 0 and q:
            tag, avail, hop = q[0]
            if tag == "tainted" and hop >= max_hops:
                fifo_stopped[addr].append(q.popleft())
                continue
            take = avail if avail < left else left
            if take == avail:
                q.popleft()
            else:
                q[0][1] = avail - take
            left -= take
            if tag == "tainted":
                tainted_out += take
                if hop > max_hop:
                    max_hop = hop
            else:
                clean_out += take
        return tainted_out, clean_out, left, max_hop

    def _hc_consume(addr: str, need: int) -> tuple[Any, Any, Any, int]:
        """Consume up to ``need`` units pro-rata from Haircut balances.

        Returns ``(tainted_out, clean_out, unobserved_shortfall, hop)``.
        """
        t_bal = hc_tainted[addr]
        c_bal = hc_clean[addr]
        total = t_bal + c_bal
        if use_scaled:
            need_s = need * HAIR_SCALE
            if total <= 0:
                return 0, 0, need_s, 0
            if need_s >= total:
                hc_tainted[addr] = 0
                hc_clean[addr] = 0
                return t_bal, c_bal, need_s - total, hc_hop[addr]
            t_out = (need_s * t_bal) // total
            c_out = need_s - t_out
            hc_tainted[addr] = t_bal - t_out
            hc_clean[addr] = c_bal - c_out
            return t_out, c_out, 0, hc_hop[addr]

        need_f = Fraction(need)
        if total <= 0:
            return Fraction(0), Fraction(0), need_f, 0
        if need_f >= total:
            hc_tainted[addr] = Fraction(0)
            hc_clean[addr] = Fraction(0)
            return t_bal, c_bal, need_f - total, hc_hop[addr]
        t_out = need_f * t_bal / total
        c_out = need_f - t_out
        hc_tainted[addr] = t_bal - t_out
        hc_clean[addr] = c_bal - c_out
        return t_out, c_out, Fraction(0), hc_hop[addr]

    # Insert seed lots at their ledger positions. Earlier debits cannot spend
    # later deposits, even when multiple reviewed credits share an account.
    def seed_key(t):
        return t["tx"], t["location"], t["to"], t["raw"]
    seed_keys = {seed_key(s) for s in seeds}
    _require(len(seed_keys) == len(seeds), "duplicate seed credit")
    seed_principal = sum(s["raw"] for s in seeds)
    transfers_sorted = sorted(
        [t for t in transfers if seed_key(t) not in seed_keys] + seeds,
        key=lambda t: (t["block"], t["txIndex"], _location_sort_key(t["location"]), t["tx"], t["from"] or "", t["to"], t["raw"]),
    )

    edges: list[dict[str, Any]] = []
    charged_gas_txs: set[tuple[str, str]] = set()
    tx_counts: Counter[str] = Counter()
    filtered_dust = 0

    fifo_unknown: dict[str, Fraction] = defaultdict(Fraction)
    hc_unknown: dict[str, Fraction] = defaultdict(Fraction)
    for t in transfers_sorted:
        if seed_key(t) in seed_keys:
            credit_seed(t)
            continue
        tx_hash = t["tx"]
        src, dst = t["from"], t["to"]
        raw = t["raw"]
        gas_fee = t["gasFeeWei"] if is_native_eth else 0

        if src in blocked:
            if raw and dst != src and dst not in labels:
                fifo_q[dst].append(["clean", raw, 0])
                hc_clean[dst] += raw * HAIR_SCALE if use_scaled else Fraction(raw)
            continue

        if raw > 0 and min_raw > 0 and raw < min_raw:
            filtered_dust += 1
            continue

        tx_counts[src] += 1
        tx_counts[dst] += 1

        # 1. Process value transfer (skipping self-transfers for balance changes).
        if raw > 0 and src != dst and src not in labels:
            # A sourced bidirectional router address alone cannot establish
            # a deposit. Legacy slices have no operation metadata.
            held = dst in labels and t["routerOperation"] not in (None, "deposit-call", "deposit-event")
            # FIFO
            ft_out, fc_out, f_unobs, f_hop = _fifo_consume(src, raw)
            fifo_unobserved_clean += f_unobs
            if ft_out > 0:
                next_hop = f_hop + 1
                if held:
                    fifo_unknown[dst] += ft_out
                elif dst in labels:
                    _record_terminal(fifo_term, fifo_term_stats, dst, Fraction(ft_out), t["block"])
                elif next_hop >= max_hops:
                    fifo_stopped[dst].append(["tainted", ft_out, next_hop])
                else:
                    fifo_q[dst].append(["tainted", ft_out, next_hop])
            clean_in_fifo = fc_out + f_unobs
            if clean_in_fifo > 0 and dst not in labels:
                fifo_q[dst].append(["clean", clean_in_fifo, 0])

            # Haircut
            ht_out, hc_out, h_unobs, h_hop = _hc_consume(src, raw)
            hc_unobserved_clean += h_unobs
            if ht_out > 0:
                next_h_hop = h_hop + 1
                if held:
                    hc_unknown[dst] += _to_frac(ht_out)
                elif dst in labels:
                    _record_terminal(hc_term, hc_term_stats, dst, ht_out, t["block"])
                elif next_h_hop >= max_hops:
                    hc_stopped_tainted[dst].append((ht_out, next_h_hop))
                else:
                    hc_tainted[dst] += ht_out
                    if next_h_hop > hc_hop[dst]:
                        hc_hop[dst] = next_h_hop
            clean_in_hc = hc_out + h_unobs
            if clean_in_hc > 0 and dst not in labels:
                hc_clean[dst] += clean_in_hc

            if ft_out > 0 or ht_out > 0:
                edge_hop = (f_hop + 1) if ft_out > 0 else (h_hop + 1)
                edges.append({
                    "tx": tx_hash,
                    "block": t["block"],
                    "txIndex": t["txIndex"],
                    "location": t["location"],
                    "from": src,
                    "to": dst,
                    "asset": target_asset,
                    "raw": str(raw),
                    **({"routerOperation": t["routerOperation"]} if t["routerOperation"] else {}),
                    "fifoTaintedRaw": str(ft_out),
                    "haircutTaintedFraction": _fmt_frac(_to_frac(ht_out)),
                    "hop": edge_hop,
                })

        # 2. Deduct gas fee once per (tx, sender) for native ETH.
        if gas_fee > 0 and src not in labels and (tx_hash, src) not in charged_gas_txs:
            charged_gas_txs.add((tx_hash, src))
            fg_t, _, fg_unobs, _ = _fifo_consume(src, gas_fee)
            fifo_gas += fg_t
            fifo_unobserved_clean += fg_unobs

            hg_t, _, hg_unobs, _ = _hc_consume(src, gas_fee)
            hc_gas += hg_t
            hc_unobserved_clean += hg_unobs

    # 3. Bucket remaining FIFO tainted lots cleanly (zero drift).
    fifo_unserved: dict[str, Fraction] = defaultdict(Fraction)
    fifo_wallet: dict[str, tuple[Fraction, int]] = {}
    fifo_hop_lim: dict[str, tuple[Fraction, int]] = {}

    for addr, parked in fifo_stopped.items():
        amt = sum(item[1] for item in parked if item[0] == "tainted")
        if amt <= 0:
            continue
        m_hop = max(item[2] for item in parked if item[0] == "tainted")
        if addr in unserved_reasons:
            fifo_unserved[addr] += Fraction(amt)
        else:
            prev_a, prev_h = fifo_hop_lim.get(addr, (Fraction(0), 0))
            fifo_hop_lim[addr] = (prev_a + Fraction(amt), max(prev_h, m_hop))

    for addr, q in fifo_q.items():
        tainted_lots = [item for item in q if item[0] == "tainted" and item[1] > 0]
        if not tainted_lots:
            continue
        amt = Fraction(sum(item[1] for item in tainted_lots))
        m_hop = max(item[2] for item in tainted_lots)
        bucket = _classify_remaining(addr, labels, unserved_reasons, contract_addrs, tx_counts, unknown_service_tx_threshold)
        if addr in depth_stops and addr not in unserved_reasons:
            bucket = "hop_limit"
        elif addr in expanded and bucket == "unknown_service":
            bucket = "still_in_wallet"
        if bucket == "unserved_by_rpc":
            fifo_unserved[addr] += amt
        elif bucket == "hop_limit":
            prev_a, prev_h = fifo_hop_lim.get(addr, (Fraction(0), 0))
            fifo_hop_lim[addr] = (prev_a + amt, max(prev_h, m_hop))
        elif bucket == "unknown_service":
            fifo_unknown[addr] += amt
        else:
            prev_a, prev_h = fifo_wallet.get(addr, (Fraction(0), 0))
            fifo_wallet[addr] = (prev_a + amt, max(prev_h, m_hop))

    # 4. Bucket remaining Haircut tainted balances cleanly (zero drift).
    hc_unserved: dict[str, Fraction] = defaultdict(Fraction)
    hc_wallet: dict[str, tuple[Fraction, int]] = {}
    hc_hop_lim: dict[str, tuple[Fraction, int]] = {}
    hc_term_frac: dict[str, Fraction] = {a: _to_frac(v) for a, v in hc_term.items()}

    for addr, parked in hc_stopped_tainted.items():
        raw_amt = sum((p[0] for p in parked), 0 if use_scaled else Fraction(0))
        if raw_amt <= 0:
            continue
        amt = _to_frac(raw_amt)
        m_hop = max(p[1] for p in parked)
        if addr in unserved_reasons:
            hc_unserved[addr] += amt
        else:
            prev_a, prev_h = hc_hop_lim.get(addr, (Fraction(0), 0))
            hc_hop_lim[addr] = (prev_a + amt, max(prev_h, m_hop))

    for addr, raw_amt in hc_tainted.items():
        if raw_amt <= 0:
            continue
        amt = _to_frac(raw_amt)
        m_hop = hc_hop[addr]
        bucket = _classify_remaining(addr, labels, unserved_reasons, contract_addrs, tx_counts, unknown_service_tx_threshold)
        if addr in depth_stops and addr not in unserved_reasons:
            bucket = "hop_limit"
        elif addr in expanded and bucket == "unknown_service":
            bucket = "still_in_wallet"
        if bucket == "unserved_by_rpc":
            hc_unserved[addr] += amt
        elif bucket == "hop_limit":
            prev_a, prev_h = hc_hop_lim.get(addr, (Fraction(0), 0))
            hc_hop_lim[addr] = (prev_a + amt, max(prev_h, m_hop))
        elif bucket == "unknown_service":
            hc_unknown[addr] += amt
        else:
            prev_a, prev_h = hc_wallet.get(addr, (Fraction(0), 0))
            hc_wallet[addr] = (prev_a + amt, max(prev_h, m_hop))

    hc_meta: dict[str, Any] | None = None
    if use_scaled:
        all_sub_buckets = (
            list(hc_term.values())
            + [int(v.numerator * HAIR_SCALE // v.denominator) for v in hc_unserved.values()]
            + [int(v.numerator * HAIR_SCALE // v.denominator) for v in hc_unknown.values()]
            + [int(v[0].numerator * HAIR_SCALE // v[0].denominator) for v in hc_wallet.values()]
            + [int(v[0].numerator * HAIR_SCALE // v[0].denominator) for v in hc_hop_lim.values()]
            + [int(hc_gas)]
        )
        dust_sub_wei = sum(v % HAIR_SCALE for v in all_sub_buckets if v > 0)
        hc_meta = {
            "haircutMode": "scaled",
            "haircutScale": str(HAIR_SCALE),
            "roundingDustSubWei": str(dust_sub_wei),
            "roundingDustWei": _fmt_frac(Fraction(dust_sub_wei, HAIR_SCALE)),
        }

    fifo_summary = _build_method_summary(
        method_name="fifo",
        seed_principal=seed_principal,
        terminal_totals=fifo_term,
        terminal_stats=fifo_term_stats,
        validated_labels=labels,
        unserved_totals=fifo_unserved,
        unserved_reasons=unserved_reasons,
        unknown_service_totals=fifo_unknown,
        tx_counts=tx_counts,
        wallet_totals=fifo_wallet,
        hop_limit_totals=fifo_hop_lim,
        gas_fees_total=Fraction(fifo_gas),
        unobserved_prior_clean=Fraction(fifo_unobserved_clean),
        edges=edges,
        is_exact_int=True,
        out_of_coverage_chains=out_of_coverage_chains,
    )
    haircut_summary = _build_method_summary(
        method_name="haircut",
        seed_principal=seed_principal,
        terminal_totals=hc_term_frac,
        terminal_stats=hc_term_stats,
        validated_labels=labels,
        unserved_totals=hc_unserved,
        unserved_reasons=unserved_reasons,
        unknown_service_totals=hc_unknown,
        tx_counts=tx_counts,
        wallet_totals=hc_wallet,
        hop_limit_totals=hc_hop_lim,
        gas_fees_total=_to_frac(hc_gas),
        unobserved_prior_clean=_to_frac(hc_unobserved_clean),
        edges=edges,
        is_exact_int=False,
        out_of_coverage_chains=out_of_coverage_chains,
        haircut_meta=hc_meta,
    )

    report: dict[str, Any] = {
        "version": REPORT_VERSION,
        "sliceSha256": slice_pin,
        "chainId": chain_id,
        "asset": target_asset,
        "seedPrincipalRaw": str(seed_principal),
        "seedTxCount": len(seeds),
        "maxHops": max_hops,
        "filteredDustCount": filtered_dust,
        "labelSetIds": sorted({m["labelSetId"] for m in labels.values()}),
        "labelSources": sorted({m["source"] for m in labels.values()}),
        "methods": {
            "fifo": fifo_summary,
            "haircut": haircut_summary,
        },
        "conserved": fifo_summary["conserved"] and haircut_summary["conserved"],
    }
    if haircut_mode != "exact":
        report["haircutMode"] = resolved_hc_mode
    report["reportSha256"] = sha256_hex(report)
    return report


def verify_report_pin(report: Mapping[str, Any]) -> bool:
    """Verify the canonical SHA-256 content pin on a dual-trace-report/1 dict."""
    pin = report.get("reportSha256")
    if not isinstance(pin, str) or report.get("version") != REPORT_VERSION:
        return False
    body = {k: v for k, v in report.items() if k != "reportSha256"}
    return sha256_hex(body) == pin


def _load_json_file(path: Path) -> dict[str, Any]:
    raw = path.read_bytes()
    if path.suffix == ".gz":
        raw = gzip.decompress(raw)
    data = json.loads(raw.decode("utf-8"))
    _require(isinstance(data, dict), f"expected JSON object in {path}")
    return data


def _extract_labels_mapping(raw_labels: Mapping[str, Any]) -> Mapping[str, Mapping[str, Any]]:
    if "labels" in raw_labels and isinstance(raw_labels["labels"], Mapping):
        return raw_labels["labels"]
    return raw_labels


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m tracer.dual_accounting",
        description="Run exact FIFO + Haircut dual-convention accounting over a historical slice.",
    )
    parser.add_argument("--slice", required=True, dest="slice_path", type=Path)
    parser.add_argument("--labels", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--asset", default=None, help="Optional asset filter (e.g. ETH or ERC-20 address)")
    parser.add_argument("--max-hops", type=int, default=12)
    parser.add_argument("--min-transfer-raw", default="0")
    parser.add_argument("--haircut-mode", choices=HAIRCUT_MODES, default="exact",
                        help="Haircut arithmetic mode: exact (default Fraction), scaled (O(1) 1e18 sub-wei), or auto")
    args = parser.parse_args(argv)

    slice_data = _load_json_file(args.slice_path)
    if slice_data.get("version") == "historical-graph-slice/1" and "sliceSha256" in slice_data:
        body = {k: v for k, v in slice_data.items() if k != "sliceSha256"}
        _require(sha256_hex(body) == str(slice_data["sliceSha256"]).removeprefix("0x"), "slice pin mismatch")
    labels_data = _extract_labels_mapping(_load_json_file(args.labels))
    report = trace_dual(
        slice_data,
        labels_data,
        asset=args.asset,
        max_hops=args.max_hops,
        min_transfer_raw=args.min_transfer_raw,
        haircut_mode=args.haircut_mode,
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    fifo = report["methods"]["fifo"]
    hc = report["methods"]["haircut"]
    print(
        f"dual-trace-report/1 saved to {args.out} "
        f"(sha256={report['reportSha256'][:12]}.., conserved={report['conserved']}, "
        f"fifo={fifo['labeledTerminalShareDecimal']}, haircut={hc['labeledTerminalShareDecimal']})"
    )
    return 0 if report["conserved"] else 1


if __name__ == "__main__":
    sys.exit(main())
