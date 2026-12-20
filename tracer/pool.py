"""Historical direct native transfers from a documented router to a documented pool."""
import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from fractions import Fraction
import json
from pathlib import Path
import re
from urllib.parse import urlsplit

from fetch import Missing, Tape

HOSTS = ("dRPC", "PublicNode")
TRACE = "trace_transaction"
RECEIPT = "eth_getTransactionReceipt"
HEADER = "eth_getBlockByNumber"


def address(value):
    return isinstance(value, str) and re.fullmatch("0x[0-9a-f]{40}", value) and int(value, 16)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def registry(path):
    p = json.loads(Path(path).read_bytes())
    u = urlsplit(p["source"])
    require(u.scheme == "https" and u.hostname and not u.username and not u.password,
            "documented service source required")
    date.fromisoformat(p["retrieved"])
    require(p["chainId"] == 1 and p["asset"] == "ETH" and 0 < p["fromBlock"] <= p["throughBlock"],
            "expected historical Ethereum scope")
    require(address(p["router"]) and p["pools"] and p["router"] not in p["pools"], "bad router")
    for a, size in p["pools"].items():
        require(address(a) and re.fullmatch("[1-9][0-9]*", size), "bad pool denomination")
    return p


def number(x):
    if type(x) is int and x >= 0:
        return x
    require(isinstance(x, str) and re.fullmatch("0x(?:0|[1-9a-f][0-9a-f]*)", x), "bad quantity")
    return int(x, 16)


def eligible(r, p):
    return (r.get("kind") == "outer" and r.get("location") == "outer" and r.get("to") == p["router"]
            and r.get("asset") == "ETH" and r.get("ok") is True and "swapOutput" not in r
            and p["fromBlock"] <= r["block"] <= p["throughBlock"]
            and re.fullmatch("0x[0-9a-f]{64}", r["tx"]) and address(r["from"])
            and str(r["raw"]) in p["pools"].values())


def check(r, p, receipt, header, traces):
    """Return one exact successful child, rejecting ambiguous or disconnected evidence."""
    require(eligible(r, p), "outside registry")
    h, n, pos = r["tx"], r["block"], r["index"]
    require(type(pos) is int and pos >= 0 and number(receipt["status"]) == 1, "failed or unpositioned")
    require(receipt["transactionHash"] == h and number(receipt["transactionIndex"]) == pos
            and number(receipt["blockNumber"]) == n == number(header["number"])
            and receipt["blockHash"] == header["hash"]
            and re.fullmatch("0x[0-9a-f]{64}", header["hash"])
            and (receipt["from"], receipt["to"]) == (r["from"], p["router"]), "receipt mismatch")
    paths = {}
    for call in traces:
        path = call["traceAddress"]
        require(isinstance(path, list) and all(type(i) is int and i >= 0 for i in path)
                and tuple(path) not in paths, "invalid or duplicate path")
        require(call["transactionHash"] == h and number(call["transactionPosition"]) == pos
                and number(call["blockNumber"]) == n
                and call.get("blockHash", header["hash"]) == header["hash"], "foreign trace")
        paths[tuple(path)] = call
    require(() in paths and all(k[:-1] in paths for k in paths), "disconnected trace")
    count = Counter(k[:-1] for k in paths if k)
    require(all(k[-1] < count[k[:-1]] for k in paths if k), "gapped execution")
    root = paths[()]
    a = root["action"]
    require(root["type"] == "call" and a["callType"] == "call" and root["error"] is None
            and a["from"] == r["from"] and a["to"] == p["router"]
            and number(a["value"]) == int(r["raw"]), "invalid root")
    # Count attempted transfers before filtering by success or amount. Never select
    # a convenient surviving child of a multi-pool or partially failed operation.
    matches = [(k, v) for k, v in paths.items() if k and v["action"].get("to") in p["pools"]
               and v["action"].get("callType") == "call"]
    require(len(matches) == 1, "missing or ambiguous pool call")
    k, child = matches[0]
    action = child["action"]
    require(len(k) == 1 and child["type"] == "call" and child["error"] is None
            and action["from"] == p["router"], "failed or indirect child")
    require(number(action["value"]) == int(r["raw"]) == int(p["pools"][action["to"]]),
            "amount mismatch")
    for j, v in paths.items():
        other = v["action"]
        if j != k and j and other.get("from") == p["router"] and other.get("callType") == "call":
            require(number(other["value"]) == 0, "competing router transfer")
    return dict(tx=h, block=n, index=pos, blockHash=header["hash"], location="trace:"+str(k[0]),
                terminal=action["to"], asset="ETH", raw=str(r["raw"]), category="mixer",
                router=p["router"], source=p["source"], retrieved=p["retrieved"])


def archive(tape):
    """Index existing individual and batched reads without replaying network failures."""
    records = defaultdict(dict)
    for row in tape.cache.values():
        host = row["provider"]
        if host not in HOSTS or row["status"] != 200 or "value" not in row:
            continue
        q, values = row["payload"], row["value"]
        if not isinstance(q, list):
            q, values = [q], [values]
        if not isinstance(values, list) or len(values) != len(q):
            continue
        for item, v in zip(q, values):
            if v is None or isinstance(v, dict) and "error" in v:
                continue
            key = item["method"], tuple(item["params"])
            if key[0] not in (HEADER, TRACE, RECEIPT, "eth_chainId", "eth_blockNumber"):
                continue
            old = records[host].setdefault(key, v)
            require(old == v, "conflicting ledger records")
    return records


def keys(h, n):
    return [(TRACE, (h,)), (RECEIPT, (h,)), (HEADER, (hex(n), False))]


def acquire(tape, items):
    require(tape.chain == 1 and tape.live, "Ethereum capture required")
    rows = sorted(set(items))
    for host in HOSTS:
        if not rows:
            break
        try:
            require(number(tape.rpc("eth_chainId", host=host)) == 1, "wrong network")
            height = number(tape.rpc("eth_blockNumber", host=host))
        except Missing:
            continue
        require(all(0 < n < height-64 and re.fullmatch("0x[0-9a-f]{64}", h) for h, n in rows),
                "expected historical hashes and blocks")
        def fetch(pair):
            payload = [dict(id=i, method=m, jsonrpc="2.0", params=list(params))
                       for i, (m, params) in enumerate(keys(*pair), 1)]
            try:
                values = tape.ask(host, "", payload)
            except Missing:
                return False
            return (isinstance(values, list) and len(values) == 3
                    and all(isinstance(v, (list, dict)) and "error" not in v for v in values))
        with ThreadPoolExecutor(max_workers=10) as pool:
            rows = [row for row, ok in zip(rows, pool.map(fetch, rows)) if not ok]
    return rows


def classify(row, p, records):
    results = []
    for host in HOSTS:
        index = records.get(host, {})
        if not all(key in index for key in keys(row["tx"], row["block"])):
            continue
        require(number(index[("eth_chainId", ())]) == 1 and
                number(index[("eth_blockNumber", ())]) > row["block"]+64, "network or age mismatch")
        tr, receipt, header = [index[key] for key in keys(row["tx"], row["block"])]
        result = check(row, p, receipt, header, tr)
        require(not results or results[0][1] == result, "provider disagreement")
        results.append((host, result))
    require(results, "execution unavailable")
    return dict(results[0][1], providers=[host for host, _ in results],
                confidence="Confirmed" if len(results) > 1 else "Probable")


def review(report, p, tape):
    require(tape.chain == report["chainId"] == p["chainId"] == 1, "wrong network")
    addr = p["router"]
    arrivals = [m for m in report["movements"] if m["to"] == addr]
    if not arrivals:
        return
    label = report["nodes"][addr].get("label") or {}
    require(label.get("category") == "mixer" and label.get("source", "").startswith("https://")
            and not any(m["from"] == addr for m in report["movements"]), "not a documented terminal")
    require("poolReview" not in report, "already reviewed")
    records = archive(tape)
    grouped = defaultdict(list)
    for m in arrivals:
        grouped[m["tx"]].append(m)
    abstentions = []
    events = []
    for h, lots in sorted(grouped.items()):
        try:
            first = lots[0]
            require(all(eligible(r, p) and r["from"] == first["from"] and r["block"] == first["block"]
                        and r["index"] == first["index"] and r["raw"] == first["raw"]
                        and r["confidence"] in ("Confirmed", "Probable")
                        and type(r["amount"]) in (int, str) and int(r["amount"]) > 0
                        and Fraction(r["basis"]) > 0 for r in lots), "unsupported or inconsistent lots")
            total = sum(int(r["amount"]) for r in lots)
            require(total <= int(first["raw"]), "excess allocation")
            e = classify(first, p, records)
            e.update(allocated=str(total), seedUnits=str(sum(Fraction(r["basis"]) for r in lots)))
            events.append(e)
        except (ValueError, KeyError, AttributeError, TypeError, IndexError, ZeroDivisionError) as exc:
            reason = str(exc) if isinstance(exc, ValueError) else "malformed evidence"
            abstentions.append(dict(tx=h, reason=reason))
    existing = report.setdefault("terminalEvents", [])
    require(not {x["tx"] for x in existing}.intersection(grouped), "overlapping terminal evidence")
    existing.extend(events)
    report["poolReview"] = dict(candidatePayments=len(grouped), exact=len(events), unresolved=abstentions,
                                evidenceAttempts=tape.calls, tiers=dict(Counter(e["confidence"] for e in events)),
                                allocated=str(sum(int(x["allocated"]) for x in events)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--capture", type=Path, required=True)
    parser.add_argument("--limit", type=int, required=True)
    args = parser.parse_args()
    data = json.loads(args.report.read_bytes())
    policy = registry(args.manifest)
    require(data["chainId"] == 1 and 0 < args.limit <= 5000, "invalid capture scope")
    tape = Tape(args.capture, True, args.limit)
    missing = acquire(tape, [(r["tx"], r["block"]) for r in data["movements"] if eligible(r, policy)])
    print("attempts", tape.calls, "incomplete", len(missing))
