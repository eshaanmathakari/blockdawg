"""Receipt-level conversion overlays for check_graph.py. No network access.

Supply --exchange-proof FILE to both --fingerprint and verification runs.
The exchange-receipts/1 JSON contains registry and records. The registry pins
chainId 1, wrapped address, source, routers and pools. Each router needs start,
end, source and abiSource. Each pool needs start, end, token0, token1, source
and abi (v2 or v3). The reviewer must trust the historical registry separately.

Each selected native payment has at most one record. Supply its tx, chainId,
blockHash, complete dRPC receipt (completeLogList=true), fullLogs=true,
projected trace_transaction list retaining child counts, profile, and either
a matching SQD block in index or a Routescan indexedOrder log for routers.
Registry citations are not fetched. Topic definitions follow the WETH9,
Uniswap V2/V3 and OKX EventLib interfaces. The public synthetic tests contain
the record layouts. An order's data may be replaced in the receipt by
payloadSHA256 of the exact indexed hex data string. No inferred swap from a
Transfer alone. Unsupported records abstain. Token outputs are annotations at
the payment boundary and do not certify later history or add native principal.
"""
from collections import Counter
from fractions import Fraction
import hashlib
import re

from reconcile import TRANSFER, flow, location, number, one, require, token, topic

# Event signatures from canonical-weth WETH9 and the V2 pair and V3 pool interfaces.
DEPOSIT = "0xe1fffcc4923d04b559f4d29a8bfc6cda04eb5b0d3c460751c2402c5c5cc9109c"
V2 = "0xd78ad95fa46c994b6551d0da85fc275fe613ce37657fb8d5e3d130840159d822"
V3 = "0xc42079f94a6350d7e6235f29174924f928cc2ac818eb64fed8004e115fbcca67"


def words(log, size):
    data = log["data"]
    require(re.fullmatch("0x[a-f0-9]{" + str(64*size) + "}", data), "event length")
    return [int(data[i:i+64], 16) for i in range(2, len(data), 64)]


def indexed(value):
    require(re.fullmatch("0x0{24}[a-f0-9]{40}", value), "indexed address")
    return "0x" + value[-40:]


def signed(n):
    return n if n < 2**255 else n-2**256


def swap_amounts(log, venue, wrapper):
    sig, caller, dest = log["topics"]
    indexed(caller)
    receiver = indexed(dest)
    first, second = venue["token0"], venue["token1"]
    require(wrapper in (first, second) and first != second, "unsupported pair")
    if sig == V2 and venue["abi"] == "v2":
        a, b, x, y = words(log, 4)
        require((a > 0 and y > 0 and b == x == 0) or (b > 0 and x > 0 and a == y == 0),
                "mixed pool input or output")
        amounts = a-x, b-y
    elif sig == V3 and venue["abi"] == "v3":
        a, b, sqrt_price, liquidity, tick = words(log, 5)
        require(0 < sqrt_price < 2**160 and liquidity < 2**128 and abs(signed(tick)) <= 887272,
                "invalid V3 event")
        amounts = signed(a), signed(b)
    else:
        raise ValueError("unregistered swap ABI")
    n = int(wrapper == second)
    require(amounts[n] > 0 > amounts[1-n], "wrong swap direction")
    return amounts[n], (first, second)[1-n], -amounts[1-n], receiver


def validate_traces(traces, payment, bh, *, include_reverts=False):
    require(0 < len(traces) <= 5000, "missing or excessive trace")
    paths = {}
    for row in traces:
        path = tuple(row["traceAddress"])
        require(path not in paths and all(type(n) is int and n >= 0 for n in path), "duplicate trace")
        require(row["transactionHash"] == payment["tx"] and row["blockNumber"] == payment["block"]
                and row["transactionPosition"] == payment["index"] and row.get("blockHash") in (None, bh),
                "trace identity")
        allowed = row["error"] in (None, "Reverted") if include_reverts else not row["error"]
        require(allowed and row["type"] == "call", "unsupported or failed execution")
        paths[path] = row
    require(() in paths and paths[()]["action"]["callType"] == "call" and
            flow(paths[()]["action"]) == (payment["from"], payment["to"], payment["raw"]), "root transfer")
    child_counts = Counter(path[:-1] for path in paths if path)
    for path, row in paths.items():
        require(not path or path[:-1] in paths, "detached execution path")
        require(number(row["subtraces"]) == child_counts[path] and
                (not path or (type(path[-1]) is int and 0 <= path[-1] < child_counts[path[:-1]])),
                "incomplete execution evidence")
    return paths


def native_chain(paths, payment, wrapper):
    # Require an unbroken full-value forwarding path from the outer recipient.
    payer, path = payment["to"], ()
    steps = []
    for p, t in sorted(paths.items()):
        if not p:
            continue
        action = t["action"]
        if action["callType"] in ("delegatecall", "staticcall"):
            continue
        require(action["callType"] == "call", "unsupported call type")
        src, dst, amount = flow(action)
        if not amount:
            continue
        require(dst != payment["from"], "native refund")
        require(payer != wrapper and src == payer and amount == payment["raw"] and p[:len(path)] == path,
                "split, fee or unrelated native value")
        steps.append(location(t))
        payer, path = dst, p
    require(steps and payer == wrapper, "no exact native wrap")
    return paths[path]["action"]["from"], steps


def boundary(payment, parts, evidence, registry):
    """Return a separate output boundary. Never add its value to the native endpoints."""
    receipt = evidence["receipt"]
    tx, b, i = payment["tx"], payment["block"], payment["index"]
    require(evidence["chainId"] == registry["chainId"] == 1, "exchange chain")
    require(number(receipt["status"]) == 1 and receipt["transactionHash"] == tx and
            number(receipt["transactionIndex"]) == i and number(receipt["blockNumber"]) == b and
            (receipt["from"], receipt["to"]) == (payment["from"], payment["to"]), "exchange receipt")
    bh = receipt["blockHash"]
    require(bh == evidence["blockHash"] and re.fullmatch("0x[a-f0-9]{64}", bh), "block identity")
    require(number(receipt["gasUsed"])*number(receipt["effectiveGasPrice"]) == payment["fee"], "gas fee")
    raw = payment["raw"]
    require(type(raw) is int and raw > 0 and payment["asset"] == "ETH" and payment["ok"] is True and
            payment["location"] == "outer", "native payment")
    require(parts and all(p["tx"] == tx and p["amount"] > 0 and p["basis"] == p["amount"]
                          and p["asset"] == "ETH" for p in parts)
            and sum(p["amount"] for p in parts) == raw, "mixed or partial payment")
    require(evidence["fullLogs"] is True, "projected receipt lacks exchange evidence")
    logs = receipt["logs"]
    ids = [number(log["logIndex"]) for log in logs]
    require(ids == sorted(set(ids)), "duplicate or reordered logs")
    for log in logs:
        require(log["removed"] is False and log.get("transactionHash", tx) == tx and
                log.get("blockHash", bh) == bh and number(log.get("transactionIndex", i)) == i
                and number(log.get("blockNumber", b)) == b, "removed or detached log")
    return receipt, tx, b, i, bh, raw, logs


def exchange(payment, parts, evidence, registry):
    receipt, tx, b, i, bh, raw, logs = boundary(payment, parts, evidence, registry)

    def select(*topics):
        return [log for log in logs if log["topics"] and log["topics"][0] in topics]
    swap = one(select(V2, V3), "single swap event")
    pool = swap["address"]
    venue = registry["pools"].get(pool)
    require(venue and venue["start"] <= b <= venue["end"] and venue["source"].startswith("https://"),
            "unknown pool or outside source interval")
    wrapper = registry["wrapped"]
    require(registry["source"].startswith("https://"), "missing wrapper source")
    amount, asset, received, recipient = swap_amounts(swap, venue, wrapper)
    require(amount == raw, "native input difference")
    paths = validate_traces(evidence["traces"], payment, bh)
    depositor, steps = native_chain(paths, payment, wrapper)
    deposit = one(select(DEPOSIT), "single wrapper deposit")
    require(deposit["address"] == wrapper and deposit["topics"] == [DEPOSIT, topic(depositor)] and
            words(deposit, 1) == [raw], "wrap mismatch")
    transfers = [(number(log["logIndex"]), *token(log)) for log in select(TRANSFER)]
    log_ids = []
    for coin, src, dst, value in ((wrapper, depositor, pool, raw), (asset, pool, payment["from"], received)):
        path = []
        seen = {src}
        for idx, currency, sender, to, qty in transfers:
            if currency != coin:
                continue
            require(src != dst and sender == src and qty == value and to not in seen,
                    "unrelated credit, fee or ambiguous path")
            if coin == asset and not path:
                require(to == recipient, "swap recipient mismatch")
            path.append(idx)
            seen.add(to)
            src = to
        require(path and src == dst, "incomplete token path")
        log_ids.extend(path)
    require(len(log_ids) == len(transfers), "other token movements")
    require(number(deposit["logIndex"]) < log_ids[0] and
            max(log_ids[0], next(idx for idx, c, *_ in transfers if c == asset)) < number(swap["logIndex"]),
            "event order")
    require(any(x["action"].get("to") == pool and x["action"]["callType"] == "call"
                for x in paths.values()), "pool execution missing")
    return dict(tx=tx, block=b, blockHash=bh, index=i, pool=pool, inputWei=str(raw), feeWei=str(payment["fee"]),
                outputAsset=asset, outputRaw=str(received), credits=shares(parts, raw, received), nativePath=steps,
                deposit=number(deposit["logIndex"]), swap=number(swap["logIndex"]), transfers=log_ids,
                source=venue["source"], wrapperSource=registry["source"])


def shares(parts, raw, received):
    units = Counter()
    for p in parts:
        units[p["origin"]] += p["amount"]
    # Exact rational output entitlements. Never round or assign a residual twice.
    credits = [dict(origin=j, nativeWei=str(n), tokenRaw=str(Fraction(received*n, raw)))
               for j, n in sorted(units.items())]
    return credits


# OKX EventLib.OrderRecord(address,address,address,uint256,uint256).
# Aggregator internals do not count as additional principal.
ORDER = "0x1bb43f2da90e35f7b0cf38521ca95a49e68eb42fac49924930a5bd73cdf7576c"


def project_logs(logs, tx, i):
    indexed_logs = {}
    for log in logs:
        if log["topics"] and log["topics"][0] in (TRANSFER, DEPOSIT, ORDER):
            require(log["transactionHash"] == tx and number(log["transactionIndex"]) == i,
                    "detached index log")
            key = number(log["logIndex"])
            require(key not in indexed_logs, "duplicate index log")
            indexed_logs[key] = log
    return indexed_logs


def compare_index(payment, bh, logs, block):
    tx, i = payment["tx"], payment["index"]
    require(block["header"]["number"] == payment["block"] and block["header"]["hash"] == bh,
            "index header conflict")
    t = one((t for t in block["transactions"] if t["hash"] == tx), "indexed transaction")
    require(t["transactionIndex"] == i and number(t["status"]) == 1
            and flow(t) == (payment["from"], payment["to"], payment["raw"])
            and number(t["gasUsed"]) * number(t["effectiveGasPrice"]) == payment["fee"],
            "index payment disagreement")
    other = project_logs(block["logs"], tx, i)
    original = project_logs(logs, tx, i)
    require(other.keys() == original.keys(), "event sets disagree")
    for key, l in original.items():
        entry = other[key]
        require(entry["address"] == l["address"] and entry["topics"] == l["topics"],
                "event identity conflict")
        if "data" in l:
            require(l["data"] == entry["data"], "event data conflict")
        else:
            require(hashlib.sha256(entry["data"].encode()).hexdigest() == l["payloadSHA256"],
                    "event payload disagreement")
    return other


def order_boundary(payment, parts, evidence, registry):
    """Reconcile the reported net order and wrap, independently of internal routing."""
    _, tx, b, i, bh, raw, logs = boundary(payment, parts, evidence, registry)
    sender, router = payment["from"], payment["to"]
    venue = registry["routers"].get(router)
    require(venue and venue["start"] <= b <= venue["end"] and
            all(venue[k].startswith("https://") for k in ("source", "abiSource")), "unregistered router")
    require(registry["source"].startswith("https://"), "wrapper source missing")
    if "indexedOrder" in evidence:
        order_log = evidence["indexedOrder"]
        require(number(order_log["blockNumber"]) == b and order_log["blockHash"] == bh
                and "index" not in evidence, "indexed order block")
        other = project_logs([order_log], tx, i)
        originals = project_logs(logs, tx, i)
        primary = one((l for l in originals.values() if l["topics"][0] == ORDER), "receipt order")
        require(number(primary["logIndex"]) == number(order_log["logIndex"])
                and primary["address"] == router and primary["topics"] == [ORDER] and
                hashlib.sha256(order_log["data"].encode()).hexdigest() == primary["payloadSHA256"],
                "indexed order disagreement")
        index_provider = "Routescan"
    else:
        other = compare_index(payment, bh, logs, evidence["index"])
        index_provider = "SQD"
    # Require one exact, terminal, sender-specific order in the receipt.
    order = one((x for x in other.values() if x["topics"][0] == ORDER), "order event")
    order_id = number(order["logIndex"])
    require(order["address"] == router and order["topics"] == [ORDER]
            and order_id == number(logs[-1]["logIndex"]), "order emitter or position")
    src, dst, payer, spent, net = words(order, 5)
    coin = f"0x{dst:040x}"
    require(src == int("e"*40, 16) and 0 < dst < 2**160 and dst != src and coin != registry["wrapped"]
            and payer == int(sender, 16) and raw == spent and net > 0, "order payment conflict")
    paths = validate_traces(evidence["traces"], payment, bh)
    wrapped = registry["wrapped"]
    deposits = []
    for path, t in paths.items():
        if not path:
            continue
        action = t["action"]
        require(action["callType"] in ("call", "delegatecall", "staticcall"), "unknown call type")
        if action["callType"] != "call":
            continue
        source, dest, amount = flow(action)
        if not amount:
            continue
        require(dest != sender, "native refund")
        require(source != sender, "additional sender debit")
        if source == router:
            require(dest == wrapped and amount == spent, "net input differs or native fee")
            deposits.append(location(t))
    trace = one(deposits, "native wrap")
    deposit = one((l for l in logs if l["topics"] and l["topics"][0] == DEPOSIT
                   and l["address"] == wrapped and l["topics"][1:] == [topic(router)]), "router wrap")
    require(words(deposit, 1) == [spent], "wrong wrapped input")
    # Only sender-facing transfers enter the output. Every one must match.
    incoming = []
    for l in logs:
        if not l["topics"] or l["topics"][0] != TRANSFER:
            continue
        require(len(l["topics"]) == 3, "ambiguous Transfer")
        asset, source, dest, amount = token(l)
        require(source != sender, "sender token debit or fee")
        if dest == sender:
            require(asset == coin and amount > 0 and source != "0x"+"0"*40, "mixed or unrelated credit")
            require(number(l["logIndex"]) > number(deposit["logIndex"]), "credit before input")
            incoming.append(dict(logIndex=number(l["logIndex"]), raw=str(amount)))
    require(sum(int(x["raw"]) for x in incoming) == net, "net output conflict")
    require(any(t["action"]["to"] == coin and t["action"]["callType"] == "call"
                for t in paths.values()), "output execution missing")
    return dict(tx=tx, block=b, blockHash=bh, index=i, inputWei=str(raw), feeWei=str(payment["fee"]),
                providers=["dRPC", index_provider], router=router, outputAsset=coin, outputRaw=str(net), orderLog=order_id,
                credits=shares(parts, raw, net), outputLogs=incoming,
                wrapTrace=trace, depositLog=number(deposit["logIndex"]),
                source=venue["source"], abiSource=venue["abiSource"], wrapperSource=registry["source"])


def cross_transfers(logs, sender, indexed_rows):
    """Some index projections omit log positions. Require matching multiplicity."""
    actual = Counter()
    for entry in logs:
        if entry["topics"] and entry["topics"][0] == TRANSFER:
            asset, source, dest, n = token(entry)
            if dest == sender:
                actual[asset, source, n] += 1
    require(actual and actual == Counter(indexed_rows), "indexed sender transfers disagree")


def audit(used, history, proof):
    """Only reconcile graph candidates. Unrelated records cannot expand the selection."""
    require(proof["version"] == "exchange-receipts/1", "unsupported exchange profile")
    records = {row["tx"]: row for row in proof["records"]}
    require(len(records) == len(proof["records"]) <= 2000, "duplicate or excessive exchange records")
    verified, unresolved, basis, tokens = [], [], Counter(), Counter()
    for payment, parts in used:
        tx = payment["tx"]
        if (tx, payment["from"]) not in history.returns:
            continue
        amount = sum(p["amount"] for p in parts)
        try:
            require(amount == payment["raw"], "mixed or partial payment")
            require(tx in records, "missing exchange evidence")
            row = records[tx]
            require(row["receipt"]["completeLogList"] is True and row["chainId"] == 1, "receipt projection")
            require("index" in row or "indexedOrder" in row, "missing second event source")
            if tx in history.index:
                bh = history.blocks[payment["block"]]["header"]["hash"]
                require(bh == row["blockHash"], "history block disagreement")
            for r in history.answers["eth_getTransactionReceipt", (tx,)]:
                require(r["blockHash"] == row["blockHash"], "prior receipt conflict")
            if "indexedOrder" in row:
                cross_transfers(row["receipt"]["logs"], payment["from"], history.token_rows[tx, payment["from"]])
            if row["profile"] == "router":
                result = order_boundary(payment, parts, row, proof["registry"])
            else:
                require(row["profile"] == "single-pool" and "index" in row and "indexedOrder" not in row,
                        "unsupported exchange route")
                compare_index(payment, row["blockHash"], row["receipt"]["logs"], row["index"])
                result = exchange(payment, parts, row, proof["registry"])
                result["providers"] = ["dRPC", "SQD"]
            result["profile"] = row["profile"]
            verified.append(result)
            tokens[result["outputAsset"]] += int(result["outputRaw"])
            basis["boundWei"] += amount
        except (AttributeError, LookupError, ValueError, TypeError, ArithmeticError) as exc:
            unresolved.append(dict(tx=tx, allocatedWei=str(amount), observedWei=str(payment["raw"]),
                                   unallocatedWei=str(payment["raw"]-amount), reason=str(exc)[:180]))
            basis["abstainedWei"] += amount
    require(set(records) <= {e["tx"] for e in verified + unresolved}, "outside exchange selection")
    require(basis["boundWei"] + basis["abstainedWei"] ==
            sum(p["amount"] for e, pieces in used if (e["tx"], e["from"]) in history.returns
                for p in pieces), "exchange principal mismatch")
    return dict(bound=verified, abstained=unresolved,
                boundWei=str(basis["boundWei"]), abstainedWei=str(basis["abstainedWei"]),
                outputRaw={a: str(q) for a, q in tokens.items()},
                scope="Receipt boundaries only. Native endpoints overlap. Token history after receipt is unchecked.")
