"""Offline Ethereum token-to-native review for a narrow, event-bound router profile."""
from normalize import address
from exchange_check import validate_traces, words
from reconcile import TRANSFER, flow, location, number, one, require, token, topic

# Swapped(address,address,address,address,uint256,uint256)
SWAPPED = "0xd6d4f5681c246c9f42c203e287975af1601f8df8035a9251f79aab5c8f09e2f8"
# Exchange(address,uint256,address), Withdrawal(address,uint256)
EXCHANGE = "0xddac40937f35385a34f721af292e5a83fc5b840f722bff57c2fc71adba708c48"
WITHDRAWAL = "0x7fcf532c15f0a6db0bd6d0e038bea71d30d808c7d98cb3bf7268a95bf5081b65"
FEE = "0x4c39b7ce5f4f514f45cb6f82b171b8b0b7f2cbf488ad28e4eff451588e2f014b"
NATIVE = int("e"*40, 16)


def receipt(payment, bh, record):
    """Bind a full receipt, block and second index to one observed token log."""
    require(record["profile"] == "token-native/1" and type(record["chainId"]) is int
            and record["chainId"] == 1 and record["blockHash"] == bh, "wrong receipt scope")
    h, b, i = payment["tx"], payment["block"], payment["index"]
    tx, rc, header = record["transaction"], record["receipt"], record["header"]
    idx = record["index"]
    require(idx["provider"] == "SQD" and idx["dataset"] == "ethereum-mainnet", "wrong index")
    require(number(header["timestamp"]) == number(idx["header"]["timestamp"]) and
            header["hash"] == idx["header"]["hash"] == bh and
            number(header["number"]) == number(idx["header"]["number"]) == b, "header conflict")
    require(record["tx"] == tx["hash"] == rc["transactionHash"] == h
            and rc["completeLogList"] is True and number(rc["status"]) == 1, "failed receipt")
    for obj in (tx, rc):
        require(obj["blockHash"] == bh and number(obj["blockNumber"]) == b and
                number(obj["transactionIndex"]) == i and obj["from"] == payment["from"]
                and obj["to"] == tx["to"], "transaction conflict")
    require(number(tx["value"]) == 0 and number(rc["type"]) in (0, 1, 2)
            and not any(k in rc for k in ("l1Fee", "blobGasPrice", "blobGasUsed")), "unsupported fee or value")
    indexed = one((t for t in idx["transactions"] if t["hash"] == h), "index transaction")
    require(flow(tx) == flow(indexed) and number(indexed["transactionIndex"]) == i
            and number(indexed["status"]) == 1, "index transaction conflict")
    for key in ("gasUsed", "effectiveGasPrice"):
        require(0 < number(rc[key]) == number(indexed[key]), "fee disagreement")

    def checked(log, full):
        require(log["transactionHash"] == h and number(log["transactionIndex"]) == i, "log identity")
        require(log.get("removed", False) is False and log.get("blockHash", bh) == bh
                and number(log.get("blockNumber", b)) == b, "conflicting index log")
        if full:
            require(log["removed"] is False and log["blockHash"] == bh and
                    number(log["blockNumber"]) == b, "detached log")
        return (number(log["logIndex"]), log["address"], log["topics"],
                log.get("data"), log.get("payloadSHA256"))

    logs = rc["logs"]
    ids = [number(l["logIndex"]) for l in logs]
    require(ids and ids == list(range(ids[0], ids[0]+len(ids))), "duplicate or missing log")
    require([checked(l, True) for l in logs] ==
            [checked(l, False) for l in idx["logs"] if l["transactionHash"] == h], "index log conflict")
    leg = one((l for l in logs if "log:"+str(number(l["logIndex"])) == payment["location"]), "debit")
    require(payment["kind"] == "log" and token(leg) ==
            (payment["asset"], payment["from"], payment["to"], payment["raw"]), "wrong debit")
    return number(rc["gasUsed"]) * number(rc["effectiveGasPrice"])


def router_events(payment, output, record, registry):
    tx, logs = record["transaction"], record["receipt"]["logs"]
    router, wallet, executor = tx["to"], payment["from"], payment["to"]
    venue = registry["routers"][router]
    wrapper, asset = registry["wrapped"], payment["asset"]
    require(all(address(a) and int(a, 16) for a in (router, wrapper))
            and type(registry["chainId"]) is int and type(venue["start"]) is int
            and type(venue["end"]) is int, "invalid registry")
    require(registry["chainId"] == 1 and venue["profile"] == "token-native/1"
            and venue["start"] <= payment["block"] <= venue["end"]
            and all(s.startswith("https://") for s in (registry["source"], venue["source"], venue["abiSource"])),
            "unregistered router")
    require(len({wrapper, wallet, asset, router, executor}) == 5 and output["kind"] == "trace"
            and output["asset"] == "ETH" and output["from"] == executor and output["to"] == wallet
            and output["ok"] is True and all(output[k] == payment[k] for k in ("tx", "block", "index")),
            "wrong return")
    net = number(output["raw"])
    require(net > 0, "empty output")

    def select(sig):
        return [l for l in logs if l["topics"] and l["topics"][0] == sig]

    order = one(select(SWAPPED), "swap")
    pair = one(select(EXCHANGE), "exchange")
    require(not select(FEE) and order["address"] == pair["address"] == router and
            order["topics"] == [SWAPPED] and pair["topics"] == [EXCHANGE], "ambiguous order")
    require(words(order, 6) == [int(wallet, 16), int(asset, 16), NATIVE, int(wallet, 16),
                                 payment["raw"], net], "order fields")
    require(words(pair, 3) == [int(executor, 16), net, int(wrapper, 16)], "exchange fields")
    j, k = number(order["logIndex"]), number(pair["logIndex"])
    require(int(payment["location"][4:]) < j < k, "order chronology")
    return j, k


def verify(payment, output, bh, record, registry):
    fee = receipt(payment, bh, record)
    swap, pair = router_events(payment, output, record, registry)
    return execution(payment, output, bh, record, registry, fee, swap, pair)


def surviving(paths, payer, bh):
    """Validate the complete tree before excluding reverted branches (EIP-140)."""
    effective, contexts, static, reverted = {}, {}, set(), []
    for path, row in paths.items():
        a = row["action"]
        kind = a["callType"]
        src, dest, value = flow(a)
        require(row["blockHash"] == bh and address(src) and address(dest)
                and kind in ("call", "staticcall", "delegatecall"), "unsupported frame")
        if path:
            require(src == contexts[path[:-1]], "caller context missing")
        contexts[path] = src if kind == "delegatecall" else dest
        if kind == "staticcall" or path[:-1] in static:
            static.add(path)
        require(not value or (kind == "call" and path not in static), "unsupported value context")
        if row["error"] or (path and path[:-1] not in effective):
            require(path and not value and payer not in (src, dest), "failed payment or root")
            if path[:-1] in effective:
                reverted.append(location(row))
            continue
        effective[path] = row
    return effective, reverted, static


def execution(payment, output, bh, record, registry, fee, swap, pair, *, packet=False):
    logs = record["receipt"]["logs"]
    w, payer, executor = registry["wrapped"], payment["from"], payment["to"]
    tx = record["transaction"]
    net = number(output["raw"])
    root = dict(payment, raw=0, to=tx["to"])
    paths = validate_traces(record["traces"], root, bh, include_reverts=packet)
    require(all(type(t["transactionPosition"]) is int and type(t["blockNumber"]) is int
                for t in paths.values()), "non-integer position")
    require(list(paths) == sorted(paths), "execution order")
    if packet:
        paths, reverted, static = surviving(paths, payer, bh)
    else:
        static = set()
    require(all(t["action"].get("to") != payer or number(t["action"]["value"]) > 0
                for t in paths.values()), "additional payer interaction")
    positive = []
    for path, t in paths.items():
        a = t["action"]
        require(a["callType"] in ("call", "staticcall", "delegatecall") and
                t["blockHash"] == bh, "unsupported execution")
        if a["callType"] != "call":
            require(number(a["value"]) == 0, "unexpected context value")
            continue
        if path:
            require(a["from"] != payer, "extra payer debit")
        if number(a["value"]):
            positive.append((path, flow(a)))
    require([x for _, x in positive] == [(w, executor, net), (executor, payer, net)],
            "unresolved native legs")
    unwrap, payout = (p for p, _ in positive)
    require(len(unwrap) >= 2 and unwrap[:-2] == payout[:-1] and unwrap[-2] < payout[-1]
            and flow(paths[unwrap[:-1]]["action"]) == (executor, w, 0)
            and paths[unwrap[:-1]]["action"]["callType"] == "call", "unbound withdrawal")
    require(any(p and p not in static and p < unwrap and t["action"]["callType"] == "call"
                and flow(t["action"]) == (tx["to"], payment["asset"], 0)
                for p, t in paths.items()), "missing token execution")
    require(any(p and p == payout[:len(p)] and t["action"]["callType"] == "call"
                and flow(t["action"]) == (tx["to"], executor, 0)
                for p, t in paths.items()), "unbound executor")
    withdrawn = one((l for l in logs if l["topics"] and l["topics"][0] == WITHDRAWAL), "withdrawal")
    wid = number(withdrawn["logIndex"])
    require(withdrawn["address"] == w and withdrawn["topics"] == [WITHDRAWAL, topic(executor)]
            and words(withdrawn, 1) == [net], "withdrawal fields")
    transfers = [(number(l["logIndex"]), *token(l)) for l in logs if l["topics"] and l["topics"][0] == TRANSFER]
    # A single inventory-neutral input and wrapper path. No intermediate fees or token change.
    require(len(transfers) == 3, "extra transfers")
    first, sent, wrapped = transfers
    pool = sent[3]
    require(first[0] == int(payment["location"][4:]) and first[0] < sent[0] < wrapped[0] < wid < swap
            and pool not in (payer, executor, w, payment["asset"], tx["to"]) and int(pool, 16)
            and sent[1:] == (payment["asset"], executor, pool, payment["raw"])
            and wrapped[1:] == (w, pool, executor, net), "unexplained token flow")
    path = location(paths[payout])
    if output["location"] != path:
        require(output.get("sources") == {"Routescan": output["location"]}, "conflicting return path")
    result = dict(verified=True, swapLog=swap, exchangeLog=pair, withdrawalLog=wid,
                canonicalLocation=path, unwrapLocation=location(paths[unwrap]),
                blockHash=bh, networkFeeWei=str(fee), netWei=str(net))
    if packet:
        result["excludedRevertRoots"] = reverted
    return result


def bind_history(tx, receipt_row, output, record, aliases):
    """The exchange supplement cannot replace the original transaction or indexed return."""
    actual = record["receipt"]
    require(flow(tx) == flow(record["transaction"]), "transaction disagreement")
    require(all(receipt_row[k] == actual[k] for k in ("from", "to", "blockHash", "transactionHash"))
            and all(number(receipt_row[k]) == number(actual[k]) for k in
                    ("transactionIndex", "blockNumber", "status", "gasUsed", "effectiveGasPrice")),
            "history receipt conflict")

    def transfers(row):
        return [(number(l["logIndex"]), token(l)) for l in row["logs"]
                if l["topics"] and l["topics"][0] == TRANSFER]

    require(transfers(receipt_row) == transfers(actual), "contradictory Transfer history")
    if "Routescan" in output.get("sources", {}):
        loc = output["sources"]["Routescan"]
        candidates = {(number(t["blockNumber"]), t["from"], t["to"], number(t["value"]),
                       t["type"], t["isError"]) for t in aliases if "trace:"+str(t["traceId"]) == loc}
        require(candidates == {(output["block"], output["from"], output["to"], number(output["raw"]),
                                "call", "0")}, "unbound index ordinal")
