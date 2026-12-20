"""Acquire a bounded suffix, with exact lookup of pinned prefix queries."""
from fractions import Fraction
import re

from acquire_history import HASH, PublicTape, Stop, clean_result, direct
from credit_records import checked
from discover import run_many
from fetch import digest, encode
from multi import check_allocations
from reconcile import parse, number, require
from snapshot import iso


def decode(host, payload, body):
    value = clean_result(host, payload, body)
    if host == "dRPC":
        batch = type(payload) is list
        requests = payload if batch else [payload]
        if all(q["method"] == "eth_getBlockByNumber" for q in requests):
            response = parse(body)
            replies = sorted(response, key=lambda r: r["id"]) if batch else [response]
            for h, r in zip(value if batch else [value], replies, strict=True):
                h["parentHash"] = r["result"]["parentHash"]
    return value


def link(previous, current, height):
    require(number(current["number"]) == height and re.fullmatch(HASH, current["hash"])
            and current["parentHash"] == previous["hash"] != current["hash"]
            and number(previous["timestamp"]) < number(current["timestamp"]), "header discontinuity")


def headers(t, old, plan):
    first, end = t.start, t.end
    require(number(t.rpc("eth_chainId")) == t.chain and number(t.rpc("eth_blockNumber")) > end+64,
            "historical depth")
    anchor = t.rpc("eth_getBlockByNumber", hex(first), False)
    require(number(anchor["number"]) == first and re.fullmatch(HASH, anchor["hash"]) and
            iso(number(anchor["timestamp"])) > old["endTime"], "prior adjacent header")
    blocks = {first: anchor}
    for n in range(first+1, end+2, 3):
        batch = [dict(method="eth_getBlockByNumber", id=i-n+1, jsonrpc="2.0", params=[hex(i), False])
                 for i in range(n, min(n+3, end+2))]
        for i, h in enumerate(t.ask("dRPC", "", batch), n):
            link(blocks[i-1], h, i)
            blocks[i] = h
        require(len(blocks) == n-first+len(batch), "missing header")
        if end in blocks:
            require(iso(number(blocks[end]["timestamp"])) <= plan["endBy"], "time ceiling")
    return blocks


def validate(row, blocks, end):
    provider, query, value = row["provider"], row["payload"], row["value"]

    def check(height, hash_):
        n = number(height)
        require(n <= end and blocks[n]["hash"] == hash_, "provider header conflict")

    if provider == "SQD":
        last = query["fromBlock"]-1
        for b in value:
            h = b["header"]
            check(h["number"], h["hash"])
            require(last < h["number"] <= query["toBlock"]
                    and number(blocks[h["number"]]["timestamp"]) == h["timestamp"], "index interval")
            last = h["number"]
        require(bool(value), "empty index stream")
    elif provider == "Routescan":
        require(all(number(v["blockNumber"]) in blocks and number(v["blockNumber"]) <= end
                    for v in value), "out of range")
    elif isinstance(query, list):
        for request, result in zip(query, value, strict=True):
            if request["method"] in ("eth_getTransactionReceipt", "eth_getTransactionByHash"):
                check(result["blockNumber"], result["blockHash"])
            if request["method"] == "eth_getLogs":
                for log in result:
                    check(log["blockNumber"], log["blockHash"])


def permitted(t, host, suffix, payload, observed):
    if not PublicTape.permit(t, host, suffix, payload):
        return False
    if host != "dRPC":
        return bool(suffix)
    for q in payload if isinstance(payload, list) else [payload]:
        method, args = q["method"], q["params"]
        if method in ("eth_getTransactionByHash", "eth_getTransactionReceipt", "trace_transaction"):
            if args[0] not in observed:
                return False
        elif method == "eth_getBlockByNumber":
            if number(args[0]) <= t.start:
                return False  # anchor must come from the prefix
        elif method in ("eth_getBalance", "eth_getTransactionCount", "eth_getCode"):
            if number(args[1]) < t.start:
                return False
        elif method != "eth_getLogs":
            return False  # no new head, chain or other query
    return True


def observations(row):
    if row["provider"] == "SQD":
        return {tx["hash"] for b in row["value"] for tx in b.get("transactions", [])}
    if row["provider"] == "Routescan":
        return {r.get("hash") or r.get("transactionHash") for r in row["value"]}
    if isinstance(row["payload"], list):
        return {log["transactionHash"] for q, entries in zip(row["payload"], row["value"], strict=True)
                if q["method"] == "eth_getLogs" for log in entries}
    return set()


class Extension(PublicTape):
    decode = staticmethod(decode)

    def __init__(self, path, doc, budget, prefix, split):
        super().__init__(path, doc, budget, first=split+1)
        self.history_split = split
        self.prefix = prefix
        self.cache.update(prefix.cache)
        self.blocks = {}
        self.observed = set()

    def permit(self, host, suffix, payload):
        return permitted(self, host, suffix, payload, self.observed)

    def ask(self, host, suffix="", payload=None):
        key = digest(encode([self.hosts[host]+suffix, payload]))
        if key in self.prefix.cache:
            return self.prefix.ask(host, suffix, payload)
        if host == "dRPC" and isinstance(payload, dict) and payload.get("method") in (
                "eth_getBalance", "eth_getTransactionCount", "eth_getCode"):
            if number(payload["params"][1]) < self.start:
                raise Stop("missing-opening-state")
        result = super().ask(host, suffix, payload)
        if self.blocks:
            try:
                validate(self.cache[key], self.blocks, self.end)
                self.observed.update(observations(self.cache[key]))
            except (ValueError, LookupError, TypeError, AttributeError) as exc:
                self.reason = "inconsistent-suffix"
                raise Stop(self.reason) from exc
        return result


def extend(t, old, plan, doc):
    t.blocks = headers(t, old, plan)
    t.stage = "history"
    if t.chain == 137:
        direct(t, doc["credits"][0])
    else:
        credits = [checked(t, c) for c in doc["credits"]]
        results = run_many(t, credits, t.end, 8, Fraction(1, 1000), incident=True, use_labels=False)
        t.stage = "payments"
        check_allocations(t, [r[0] for r in credits], [list(r) for r in results], 8, incident=True)
