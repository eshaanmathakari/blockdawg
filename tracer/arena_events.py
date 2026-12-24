"""Bounded event annotations for historical ETH samples. Never generate transfers."""
from __future__ import annotations

import re
from collections import Counter

ROUTER = "0xd37bbe5744d730a1d98d8dc97c42f0ca46ad7146"
WETH = "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2"
# Deposit(address indexed vault,address indexed asset,uint256 amount,string memo)
DEPOSIT = "0xef519b7eb82aaf6ac376a6df2d793843ebfd593de5f1a0601d3cc6ab49ebb395"
# Withdrawal(address indexed src,uint256 wad)
WITHDRAWAL = "0x7fcf532c15f0a6db0bd6d0e038bea71d30d808c7d98cb3bf7268a95bf5081b65"


def router_operation(row):
    """Historical direction only. Require the index description and input prefix to agree.

    The same source-chain router handles payments in both directions. Retain
    neither calldata nor any account classification inferred from a payment.
    """
    operations = {"0x44bc937b": ("depositWithExpiry", "deposit-call"),
                  "0x574da717": ("transferOut", "payout")}
    method = str(row.get("methodId", "")).lower()
    name = str(row.get("functionName", "")).partition("(")[0]
    prefix = str(row.get("input", ""))[:10].lower()
    if method in operations and method == prefix and name == operations[method][0]:
        return operations[method][1]
    return "unresolved"


def _num(x):
    if type(x) is int and x >= 0:
        return x
    if isinstance(x, str) and re.fullmatch("0x[0-9a-fA-F]+", x):
        return int(x, 16)
    raise ValueError("expected unsigned RPC quantity")


def _deposit(topics, data, raw):
    if len(topics) != 3 or topics[2] != "0x" + "0"*64:
        return None
    if not re.fullmatch("0x0{24}[a-f0-9]{40}", topics[1]) or not int(topics[1], 16):
        return None
    if len(data) < 96 or int.from_bytes(data[:32]) != raw or int.from_bytes(data[32:64]) != 64:
        return None
    length = int.from_bytes(data[64:96])
    if len(data) != 96 + ((length + 31) // 32)*32 or any(data[96+length:]):
        return None
    # Record only the public event family, never the memo or beneficiary.
    return "trade-deposit" if data[96:96+length].startswith(b"TRADE+:") else "deposit"


def internal_path(edge, receipt, traces):
    if (_num(receipt["status"]) != 1 or receipt["transactionHash"] != edge["tx"]
            or _num(receipt["blockNumber"]) != edge["block"]
            or not re.fullmatch("0x[a-f0-9]{64}", receipt["blockHash"])):
        return None
    if any(not isinstance(t["traceAddress"], list)
           or any(type(i) is not int or i < 0 for i in t["traceAddress"]) for t in traces):
        return None
    paths = {tuple(t["traceAddress"]): t for t in traces}
    if len(paths) != len(traces):
        return None
    found = []
    for path, t in paths.items():
        if not path or t["type"] != "call" or t["action"].get("callType") != "call":
            continue
        a = t["action"]
        if (a["from"], a["to"], _num(a["value"])) != (edge["from"], edge["to"], int(edge["raw"])):
            continue
        for depth in range(len(path)+1):
            frame = paths.get(path[:depth])
            if frame is None:
                return None
            if (frame.get("error") or not isinstance(frame.get("result"), dict)
                    or frame["transactionHash"] != edge["tx"] or frame["blockHash"] != receipt["blockHash"]
                    or _num(frame["blockNumber"]) != edge["block"]
                    or _num(frame["transactionPosition"]) != _num(receipt["transactionIndex"])):
                return None
        found.append(path)
    return list(found[0]) if len(found) == 1 else None


def evidence(edge, receipt, traces=None):
    """One successful receipt, unique matching event and (for internal ETH) full ancestry."""
    try:
        if (edge["asset"] != "ETH" or int(edge["raw"]) <= 0 or _num(receipt["status"]) != 1
                or receipt["transactionHash"] != edge["tx"] or _num(receipt["blockNumber"]) != edge["block"]
                or not re.fullmatch("0x[a-f0-9]{64}", receipt["blockHash"])):
            return None
        result = dict(blockHash=receipt["blockHash"], txIndex=_num(receipt["transactionIndex"]))
        if edge["location"] == "outer":
            if (receipt["from"], receipt["to"], result["txIndex"]) != (edge["from"], edge["to"], edge["txIndex"]):
                return None
        else:
            path = internal_path(edge, receipt, traces)
            if path is None:
                return None
            result["traceAddress"] = path
        if edge["to"] == ROUTER:
            emitter, signature = ROUTER, DEPOSIT
        elif edge["from"] == WETH and "traceAddress" in result:
            emitter, signature = WETH, WITHDRAWAL
        else:
            return None
        log, = [z for z in receipt["logs"] if z["address"] == emitter and z["topics"][:1] == [signature]]
        if (log["removed"] is not False or log["transactionHash"] != edge["tx"]
                or log["blockHash"] != receipt["blockHash"] or _num(log["blockNumber"]) != edge["block"]
                or _num(log["transactionIndex"]) != result["txIndex"]):
            return None
        if not re.fullmatch("0x(?:[0-9a-fA-F]{2})+", log["data"]):
            return None
        data = bytes.fromhex(log["data"][2:])
        if emitter == WETH:
            if (log["topics"][1:] != ["0x"+"0"*24+edge["to"][2:]]
                    or len(data) != 32 or int.from_bytes(data) != int(edge["raw"])):
                return None
            kind = "weth-withdrawal"
        else:
            kind = _deposit(log["topics"], data, int(edge["raw"]))
            if kind is None:
                return None
        return dict(result, kind=kind, logIndex=_num(log["logIndex"]))
    except (KeyError, ValueError, TypeError, IndexError):
        return None


def sample(edges, limit, ask):
    """At most one result per transaction. No inferred conversion or destination."""
    candidates = [t for t in edges if t["asset"] == "ETH" and int(t["raw"]) > 0
                  and (t["to"] == ROUTER or t["from"] == WETH)]
    repeats = Counter(t["tx"] for t in candidates)
    ordered = sorted(candidates, key=lambda t: (-int(t["raw"]), t["block"], t["tx"]))
    records = []
    for t in ordered:
        if len(records) >= limit:
            break
        if repeats[t["tx"]] != 1 or t.get("routerOperation") == "payout":
            continue
        receipt = ask("eth_getTransactionReceipt", t)
        traces = ask("trace_transaction", t) if receipt and t["location"] != "outer" else None
        proof = evidence(t, receipt, traces)
        if t["to"] == ROUTER:
            if proof:
                t["routerOperation"] = "deposit-event"
            elif receipt is not None:
                # Contradictory or ambiguous scoped evidence cannot support
                # address-only terminal credit, even on a decoded deposit call.
                t["routerOperation"] = "unresolved"
        records.append(dict(tx=t["tx"], location=t["location"], evidence=proof))
    return dict(candidates=len(candidates), ambiguous=sum(v > 1 for v in repeats.values()),
                matched=sum(bool(r["evidence"]) for r in records), checked=records)
