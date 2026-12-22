"""Promote verified swap/conversion outputs into downstream FIFO credit lots.

Pure Python 3.12 stdlib. Accepts verified conversion records matching the schema
emitted by ``tracer/exchange_check.py`` (``exchange()``, ``order_boundary()``, and
``audit()``), preserving exact rational shares (``Fraction``) and deterministic
integer raw-unit conservation across single-pool, router, partial, and multi-hop
chained conversions.

All promoted conversion lots carry ``confidence="Probable"`` by default because
proportional attribution across a conversion boundary is an accounting convention
rather than proof of coin identity.
"""
from collections import defaultdict, deque
from fractions import Fraction
import re

from networks import NETWORKS
from reconcile import require

ADDRESS_RE = re.compile(r"0x[0-9a-f]{40}")
HASH_RE = re.compile(r"0x[0-9a-f]{64}")
INT_RE = re.compile(r"(?:0|[1-9][0-9]*)")


def _address(value, name="address"):
    require(isinstance(value, str) and bool(ADDRESS_RE.fullmatch(value)) and int(value, 16) > 0,
            f"invalid {name}")
    return value


def _hash(value, name="hash"):
    require(isinstance(value, str) and bool(HASH_RE.fullmatch(value)), f"invalid {name}")
    return value


def _uint_str(value, name="amount", *, allow_zero=False):
    if type(value) is int:
        require(value >= (0 if allow_zero else 1), f"invalid {name}")
        return value
    require(isinstance(value, str) and bool(INT_RE.fullmatch(value)), f"invalid {name}")
    n = int(value)
    require(n >= (0 if allow_zero else 1), f"invalid {name}")
    return n


def _fraction(value, name="fraction"):
    require(isinstance(value, (str, int, Fraction)), f"invalid {name}")
    f = value if isinstance(value, Fraction) else Fraction(str(value))
    require(f >= 0, f"negative {name}")
    return f


def _split_integer_hamilton(exact_shares, total_raw):
    """Allocate integer units summing to total_raw via largest-remainder method.

    Ties break deterministically by lowest origin ID. Guarantees zero drift:
    sum(allocated.values()) == total_raw.
    """
    floors = {}
    remainders = []
    for origin, share in exact_shares:
        whole = share.numerator // share.denominator
        frac = share - whole
        floors[origin] = whole
        remainders.append((frac, -origin, origin))
    leftover = total_raw - sum(floors.values())
    require(0 <= leftover <= len(remainders), "share rounding invariant violated")
    if leftover:
        remainders.sort(reverse=True)
        for i in range(leftover):
            floors[remainders[i][2]] += 1
    require(sum(floors.values()) == total_raw, "integer conservation failed")
    return floors


def _event_sequence(record):
    """Pick a deterministic log sequence slot from an exchange_check record."""
    if "swap" in record and type(record["swap"]) is int:
        return record["swap"]
    if "orderLog" in record and type(record["orderLog"]) is int:
        return record["orderLog"]
    logs = record.get("outputLogs") or []
    if logs and isinstance(logs[0], dict) and type(logs[0].get("logIndex")) is int:
        return logs[0]["logIndex"]
    return 0


def promote_exchange_record(
    record,
    holder,
    *,
    chain_id=1,
    input_asset="ETH",
    parent_hop=1,
    parent_lot_ids=None,
    allocated_input=None,
    confidence="Probable",
):
    """Convert one verified exchange_check bound record into downstream FIFO credit lots.

    Supports both full swaps (all ``inputWei`` attributed) and partial swaps
    (when ``allocated_input`` < ``inputWei``): unallocated output stays excluded
    from the promoted lots and is never dropped silently.
    """
    require(isinstance(record, dict), "conversion record must be a dict")
    require(type(chain_id) is int and chain_id in NETWORKS, "unsupported chain")
    require(type(parent_hop) is int and parent_hop >= 0, "invalid parent hop")
    require(confidence in ("Probable", "Confirmed"), "invalid confidence tier")
    wallet = _address(holder, "holder")
    tx = _hash(record["tx"], "tx")
    block_hash = _hash(record["blockHash"], "blockHash")
    block = record["block"]
    index = record["index"]
    require(type(block) is int and block > 0 and type(index) is int and index >= 0,
            "invalid block or transaction index")
    output_asset = _address(record["outputAsset"], "outputAsset")
    output_raw = _uint_str(record["outputRaw"], "outputRaw", allow_zero=False)
    input_wei = _uint_str(record["inputWei"], "inputWei", allow_zero=False)
    fee_wei = _uint_str(record.get("feeWei", "0"), "feeWei", allow_zero=True)
    seq = _event_sequence(record)
    venue = record.get("pool") or record.get("router")
    if venue is not None:
        _address(venue, "venue")
    profile = record.get("profile") or ("router" if "router" in record else "single-pool")
    providers = list(record.get("providers") or [])

    credits = record.get("credits")
    require(isinstance(credits, list) and credits, "conversion credits required")

    seen_origins = set()
    parsed = []
    for entry in credits:
        origin = entry["origin"]
        require(type(origin) is int and origin > 0 and origin not in seen_origins,
                "invalid or duplicate credit origin")
        seen_origins.add(origin)
        native_in = _uint_str(entry["nativeWei"], "nativeWei", allow_zero=False)
        token_share = _fraction(entry["tokenRaw"], "tokenRaw")
        expected_share = Fraction(output_raw * native_in, input_wei)
        require(token_share == expected_share, "credit tokenRaw disagrees with input proportion")
        parsed.append((origin, native_in, token_share))

    parsed.sort(key=lambda item: item[0])
    total_credit_in = sum(n for _, n, _ in parsed)
    total_credit_out = sum((f for _, _, f in parsed), Fraction(0))

    if allocated_input is None:
        require(total_credit_in == input_wei and total_credit_out == Fraction(output_raw),
                "conversion credit shares do not sum to full output")
        target_int_out = output_raw
        unallocated_out = 0
    else:
        alloc_in = _uint_str(allocated_input, "allocated_input", allow_zero=False)
        require(alloc_in == total_credit_in <= input_wei,
                "allocated_input disagrees with credit shares")
        exact_target = Fraction(output_raw * alloc_in, input_wei)
        require(total_credit_out == exact_target, "partial credit shares mismatch")
        # Floor integer output for partial allocations so remaining capacity is never over-claimed.
        target_int_out = exact_target.numerator // exact_target.denominator
        unallocated_out = output_raw - target_int_out

    int_alloc = _split_integer_hamilton([(o, f) for o, _, f in parsed], target_int_out)
    parent_map = parent_lot_ids or {}
    lots = []
    for origin, native_in, token_share in parsed:
        lot_id = f"{chain_id}/{tx}/{output_asset}/origin:{origin}"
        lots.append(dict(
            lotId=lot_id,
            chainId=chain_id,
            tx=tx,
            block=block,
            blockHash=block_hash,
            index=index,
            sequence=seq,
            holder=wallet,
            asset=output_asset,
            inputAsset=input_asset,
            inputAmount=str(native_in),
            raw=str(int_alloc[origin]),
            exactShare=str(token_share),
            origin=origin,
            hop=parent_hop + 1,
            profile=profile,
            providers=providers,
            confidence=confidence,
            feeWei=str(fee_wei),
            unallocatedOutputRaw=str(unallocated_out),
            provenance=dict(
                parentTx=tx,
                parentLotId=parent_map.get(origin),
                inputAsset=input_asset,
                inputAmount=str(native_in),
                totalInputAmount=str(input_wei),
                totalOutputRaw=str(output_raw),
                poolOrRouter=venue,
                orderOrSwapLog=seq,
                exactFraction=str(token_share),
                source=record.get("source"),
            ),
        ))
    return lots


def promote_exchange_review(
    exchange_review,
    tx_holders,
    *,
    chain_id=1,
    input_asset="ETH",
    parent_hops=None,
    parent_lot_ids=None,
    partial_inputs=None,
):
    """Promote all bound records from an ``exchange_check.audit()`` summary.

    Abstained records are passed through unchanged so gaps remain visible and
    never produce fabricated downstream lots.
    """
    require(isinstance(exchange_review, dict), "exchange_review must be a dict")
    bound = exchange_review.get("bound", [])
    abstained = list(exchange_review.get("abstained", []))
    parent_hops = parent_hops or {}
    parent_lot_ids = parent_lot_ids or {}
    partial_inputs = partial_inputs or {}
    promoted = []
    for record in bound:
        tx = _hash(record["tx"], "tx")
        require(tx in tx_holders, f"missing holder address for conversion tx {tx}")
        lots = promote_exchange_record(
            record,
            tx_holders[tx],
            chain_id=chain_id,
            input_asset=input_asset,
            parent_hop=parent_hops.get(tx, 1),
            parent_lot_ids=parent_lot_ids.get(tx),
            allocated_input=partial_inputs.get(tx),
        )
        promoted.extend(lots)
    return dict(
        version="post-conversion-lots/1",
        chainId=chain_id,
        promotedLots=promoted,
        abstained=abstained,
        boundCount=len(bound),
        abstainedCount=len(abstained),
        outputTotals=_sum_by_asset(promoted),
    )


def _sum_by_asset(lots):
    totals = defaultdict(int)
    exact = defaultdict(Fraction)
    for lot in lots:
        asset = lot["asset"]
        totals[asset] += int(lot["raw"])
        exact[asset] += Fraction(lot["exactShare"])
    return {
        asset: dict(raw=str(totals[asset]), exactShare=str(exact[asset]))
        for asset in sorted(totals)
    }


def _order(item):
    return (item["block"], item["index"], item.get("sequence", 0))


def allocate_downstream(
    promoted_lots,
    token_events,
    *,
    conversions=(),
    max_hops=8,
    expanded=None,
    stops=(),
):
    """Deterministically allocate promoted token lots across multi-hop transfers & chained swaps.

    Parameters
    ----------
    promoted_lots:
        Iterable of lot dicts returned by ``promote_exchange_record``.
    token_events:
        Iterable of normalized transfer dicts with keys:
        ``tx, block, index, sequence, from, to, asset, raw`` (and optional ``ok``).
    conversions:
        Optional iterable of chained conversion specs mapping one outgoing transfer
        ``tx`` + ``from`` + ``inputAsset`` to an ``outputAsset`` + ``outputRaw`` (exact int/str)
        + ``sequence``, allowing multi-hop chains like ETH -> USDC -> DAI -> EOA.
    max_hops:
        Maximum hop depth for onward propagation.
    expanded:
        Optional set of addresses allowed to spend onward (``None`` means any non-stop address).
    stops:
        Addresses whose outgoing transfers are not propagated onward (e.g., labeled services).
    """
    require(type(max_hops) is int and 1 <= max_hops <= 32, "invalid max_hops")
    stop_set = set(stops)
    expanded_set = None if expanded is None else set(expanded)

    queues = defaultdict(deque)
    seen_lots = set()
    initial_basis = defaultdict(Fraction)
    events = []

    for lot in promoted_lots:
        lot_id = lot["lotId"]
        require(lot_id not in seen_lots, "duplicate promoted lot")
        seen_lots.add(lot_id)
        holder = _address(lot["holder"], "holder")
        asset = _address(lot["asset"], "asset")
        raw = _uint_str(lot["raw"], "lot raw", allow_zero=True)
        basis = _fraction(lot["exactShare"], "lot exactShare")
        origin = lot["origin"]
        hop = lot["hop"]
        require(type(hop) is int and hop >= 0, "invalid lot hop")
        if raw > 0 and basis > 0:
            initial_basis[origin] += basis
            events.append(("credit", _order(lot), dict(
                holder=holder, asset=asset, raw=raw, basis=basis,
                origin=origin, hop=hop, lotId=lot_id, tx=lot["tx"],
            )))

    conv_by_tx = {}
    for conv in conversions:
        key = (_hash(conv["tx"]), _address(conv["holder"], "holder"), _address(conv["inputAsset"], "inputAsset"))
        require(key not in conv_by_tx, "duplicate chained conversion")
        conv_by_tx[key] = dict(
            outputAsset=_address(conv["outputAsset"], "outputAsset"),
            outputRaw=_uint_str(conv["outputRaw"], "outputRaw", allow_zero=False),
            sequence=conv.get("sequence", 0),
        )

    for ev in token_events:
        if ev.get("ok", True) is not True:
            continue
        raw = _uint_str(ev["raw"], "event raw", allow_zero=True)
        if raw == 0:
            continue
        src = _address(ev["from"], "event from")
        dst = _address(ev["to"], "event to")
        asset = _address(ev["asset"], "event asset")
        tx = _hash(ev["tx"], "event tx")
        seq = ev.get("sequence", 0)
        events.append(("transfer", _order(ev), dict(
            tx=tx, block=ev["block"], index=ev["index"], sequence=seq,
            sender=src, receiver=dst, asset=asset, raw=raw,
        )))

    # Process credits before transfers at identical (block, index, sequence) only when
    # their transaction differs; same-tx debits must never spend a lot minted in that tx.
    events.sort(key=lambda item: (item[1], 0 if item[0] == "credit" else 1))

    flows = []
    chained_lots = []
    dust_rows = []
    for kind, _, payload in events:
        if kind == "credit":
            queues[payload["holder"], payload["asset"]].append([
                payload["raw"], payload["basis"], payload["hop"], payload["origin"],
                payload["lotId"], payload["tx"],
            ])
            continue

        src, dst, asset, want = payload["sender"], payload["receiver"], payload["asset"], payload["raw"]
        if src in stop_set or (expanded_set is not None and src not in expanded_set):
            continue
        q = queues[src, asset]
        if not q or src == dst:
            continue

        conv = conv_by_tx.get((payload["tx"], src, asset))
        cum = 0
        taken_pieces = []
        while want and q:
            avail, basis, hop, origin, lot_id, birth_tx = q[0]
            if hop >= max_hops or birth_tx == payload["tx"]:
                break
            take = min(avail, want)
            take_basis = basis * Fraction(take, avail)
            if take == avail:
                q.popleft()
            else:
                q[0] = [avail - take, basis - take_basis, hop, origin, lot_id, birth_tx]
            want -= take
            taken_pieces.append((take, take_basis, hop, origin, lot_id))

        for take, take_basis, hop, origin, lot_id in taken_pieces:
            flow = dict(
                tx=payload["tx"],
                block=payload["block"],
                index=payload["index"],
                sequence=payload["sequence"],
                sender=src,
                receiver=dst,
                asset=asset,
                amount=str(take),
                basis=str(take_basis),
                origin=origin,
                parentLotId=lot_id,
                hop=hop + 1,
                confidence="Probable",
            )
            if conv is not None:
                out_raw = conv["outputRaw"]
                out_exact = Fraction(out_raw * take, payload["raw"])
                out_int = (out_raw * (cum + take)) // payload["raw"] - (out_raw * cum) // payload["raw"]
                cum += take
                new_lot_id = f"{payload['tx']}/{conv['outputAsset']}/origin:{origin}/from:{lot_id}"
                flow.update(swapOutput=conv["outputAsset"], swapRaw=str(out_int), swapExact=str(out_exact))
                if out_int > 0:
                    queues[src, conv["outputAsset"]].append([
                        out_int, take_basis, hop + 1, origin, new_lot_id, payload["tx"],
                    ])
                    chained_lots.append(dict(
                        lotId=new_lot_id, holder=src, asset=conv["outputAsset"],
                        raw=str(out_int), exactShare=str(out_exact), basis=str(take_basis),
                        origin=origin, hop=hop + 1, tx=payload["tx"],
                    ))
                else:
                    # Retain exact rational basis as explicit rounding dust without enqueuing a zero-raw lot.
                    dust_rows.append(dict(
                        address=src, asset=conv["outputAsset"], raw="0", basis=str(take_basis),
                        hop=hop + 1, origin=origin, lotId=new_lot_id, ending="rounding dust",
                    ))
            else:
                queues[dst, asset].append([
                    take, take_basis, hop + 1, origin, lot_id, payload["tx"],
                ])
            flows.append(flow)

    remaining = []
    endpoints = []
    for (addr, asset), q in sorted(queues.items()):
        for raw, basis, hop, origin, lot_id, _ in q:
            row = dict(
                address=addr, asset=asset, raw=str(raw), basis=str(basis),
                hop=hop, origin=origin, lotId=lot_id,
                ending=("stop" if addr in stop_set else "hop limit" if hop >= max_hops else "open"),
            )
            remaining.append(row)
            endpoints.append(row)
    remaining.extend(dust_rows)
    endpoints.extend(dust_rows)

    result = dict(
        version="downstream-allocation/1",
        flows=flows,
        chainedConversions=chained_lots,
        remaining=remaining,
        endpoints=endpoints,
        initialBasis={str(k): str(v) for k, v in sorted(initial_basis.items())},
        conserved=False,
    )
    verify_conservation(initial_basis, result)
    result["conserved"] = True
    return result


def verify_conservation(initial_basis, allocation_result):
    """Verify exact Fraction conservation per origin with zero drift."""
    actual = defaultdict(Fraction)
    for row in allocation_result["remaining"]:
        actual[row["origin"]] += Fraction(row["basis"])
    for origin, expected in initial_basis.items():
        require(actual[origin] == expected,
                f"origin {origin} conservation mismatch: {actual[origin]} != {expected}")
    extra = set(actual) - set(initial_basis)
    require(not extra, f"unexpected origins introduced: {sorted(extra)}")
    return True
