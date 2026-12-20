"""Independent offline reconciliation of direct historical allocations. See CHECK.md."""
import argparse
from collections import Counter, defaultdict, deque
from decimal import Decimal, localcontext
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import zlib
from urllib.parse import parse_qs, urlsplit

TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
CHAINS = {1: ("eth", "ethereum"), 137: ("polygon", "polygon")}
LIMIT = 40_000_000


def require(test, msg):
    if not test:
        raise ValueError(msg)


def pairs(items):
    obj = dict(items)
    require(len(obj) == len(items), "duplicate JSON field")
    return obj


def parse(data):
    require(len(data) <= LIMIT, "input too large")
    return json.loads(data, object_pairs_hook=pairs, parse_float=reject, parse_constant=reject)


def reject(_):
    raise ValueError("non-integer JSON number")


def read(p):
    require(p.is_file() and p.stat().st_size <= LIMIT, f"missing or oversized {p.name}")
    with p.open("rb") as f:
        return f.read(LIMIT + 1)


def load(args):
    # Pin the exact evidence set independently of the report under review.
    files = {"manifest": args.manifest}
    if args.labels:
        files["labels"] = args.labels
    require(bool(args.registry) == bool(args.events), "need registry and event tape together")
    if args.registry:
        files["registry"] = args.registry
    for role, folder in (("history", args.tape), ("events", args.events)):
        if folder:
            paths = sorted(folder.glob("*.gz"))
            require(0 < len(paths) <= 5000, f"missing or excessive {role} records")
            for i, p in enumerate(paths, 1):
                require(p.name == f"{i:05d}.gz", f"{role} gap at {i}")
                files[f"{role}/{p.name}"] = p
    dig = hashlib.sha256()
    result = {"history": [], "events": []}
    size = 0
    for name, p in sorted(files.items()):
        data = read(p)
        dig.update(name.encode() + b"\0" + hashlib.sha256(data).digest())
        if "/" in name:
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as f:
                data = f.read(LIMIT + 1)
        size += len(data)
        require(size <= 128_000_000, "capture set too large")
        if "/" in name:
            result[name.split("/")[0]].append(parse(data))
        else:
            result[name] = parse(data)
    return dig.hexdigest(), result


def number(x):
    require(type(x) in (int, str) and re.fullmatch(r"(0|[1-9]\d{0,77}|0x[a-fA-F0-9]{1,64})", str(x), re.ASCII),
            "invalid quantity")
    return int(str(x), 0)


def check(actual, expected, context):
    """Exact structural match, accepting quoted decimal integers for large raw units."""
    if type(expected) is dict:
        require(type(actual) is dict and actual.keys() == expected.keys(), context + " fields")
        fields(actual, expected, context)
    elif type(expected) is list:
        require(type(actual) is list and len(actual) == len(expected), context + " count")
        for i, item in enumerate(expected):
            check(actual[i], item, f"{context}[{i}]")
    elif type(expected) is int:
        require(type(actual) in (int, str) and str(actual) == str(expected), context + " amount or index")
    else:
        require(type(actual) is type(expected) and actual == expected, context + " mismatch")


def fields(actual, expected, context):
    for k, v in expected.items():
        require(k in actual, f"{context}.{k} missing")
        check(actual[k], v, f"{context}.{k}")


def one(rows, reason):
    matches = list(rows)
    require(len(matches) == 1, reason + " missing or ambiguous")
    return matches[0]


def topic(addr):
    return "0x" + "0"*24 + addr[2:]


def token(log):
    a, b, c = log["topics"]
    require(a == TRANSFER and not log.get("removed") and
            all(re.fullmatch("0x0{24}[a-f0-9]{40}", t) for t in (b, c)) and
            re.fullmatch("0x[a-f0-9]{64}", log["data"]), "invalid Transfer")
    return log["address"], "0x"+b[-40:], "0x"+c[-40:], number(log["data"])


def location(t):
    return "trace:" + ".".join(str(number(n)) for n in t["traceAddress"])


def flow(obj):
    return obj["from"], obj["to"], number(obj["value"])


def contiguous(ranges, start, end, name):
    cursor = start
    for lo, hi in sorted(ranges):
        if hi < start or lo > end:
            continue
        require(max(lo, start) == cursor and hi >= lo, f"{name} gap or overlap at {cursor}")
        cursor = hi+1
    require(cursor > end, f"{name} stops at {cursor-1}")


class Tape:
    def __init__(self, rows, chain, *, credit_blocks=None):
        rpc, dataset = CHAINS[chain]
        self.answers = defaultdict(list)
        self.blocks, self.ranges, self.logs = {}, [], []
        self.routes = defaultdict(list)
        self.providers = Counter()
        for rec in rows:
            p, url, q = rec["provider"], rec["url"], rec["payload"]
            self.providers[p] += 1
            if rec["status"] != 200:
                continue
            v = rec["value"]
            if p == "dRPC" and url == f"https://{rpc}.drpc.org":
                if type(q) is dict:
                    q, v = [q], [v]
                for request, result in zip(q, v, strict=True):
                    method, args = request["method"], request["params"]
                    if method == "eth_getLogs":
                        self.logs.append((args[0], result))
                    else:
                        self.answers[method, tuple(args)].append(result)
            elif p == "SQD" and url == f"https://portal.sqd.dev/datasets/{dataset}-mainnet/stream":
                last = q["fromBlock"] - 1
                for block in v:
                    b = block["header"]["number"]
                    # The optional token comparison checks every non-credit observation
                    # itself. Never pick one of several competing debit observations.
                    if credit_blocks is not None and b not in credit_blocks:
                        continue
                    require(last < b <= q["toBlock"] and b not in self.blocks, "SQD block conflict")
                    self.blocks[b] = block
                    last = b
                if v:
                    self.ranges.append((q["fromBlock"], last, q["transactions"]))
            elif p == "Routescan" and url.partition("?")[0] == (
                    f"https://api.routescan.io/v2/network/mainnet/evm/{chain}/etherscan/api"):
                action = parse_qs(urlsplit(url).query)["action"][0]
                for tx in v:
                    self.routes[action, tx["hash"]].append(tx)
        require(number(self.rpc("eth_chainId")) == chain, "wrong capture chain")

    def rpc(self, method, *args):
        rows = self.answers[method, args]
        require(rows and rows[0] is not None and all(x == rows[0] for x in rows),
                f"{method} {args} missing or inconsistent")
        return rows[0]

    def receipt(self, tx, block, index, bh):
        r = self.rpc("eth_getTransactionReceipt", tx)
        require(r["transactionHash"] == tx and r["blockHash"] == bh and
                number(r["blockNumber"]) == block and number(r["transactionIndex"]) == index
                and number(r["status"]) == 1, f"receipt identity or failure {tx}")
        return r

    def transaction(self, tx, b, i, bh):
        require(re.fullmatch("0x[a-f0-9]{64}", tx) and re.fullmatch("0x[a-f0-9]{64}", bh), "hash syntax")
        r = self.receipt(tx, b, i, bh)
        t = self.rpc("eth_getTransactionByHash", tx)
        require(t["hash"] == tx and all(t[k] == r[k] for k in
                ("from", "to", "transactionIndex", "blockNumber", "blockHash")), "transaction identity")
        return t, r

    def call(self, tx, b, i, bh, transfer):
        answers = self.answers["trace_transaction", (tx,)]
        require(answers, f"no execution {tx}")
        matched = set()
        for rows in answers:
            by_path = {tuple(t["traceAddress"]): t for t in rows}
            require(len(rows) == len(by_path), "duplicate execution path")
            n, t = one(((n, t) for n, t in enumerate(rows, 1) if t["traceAddress"]
                        and t["type"] == "call" and t["action"]["callType"] == "call"
                        and flow(t["action"]) == transfer), "execution " + tx)
            path = tuple(t["traceAddress"])
            for level in range(len(path)+1):
                parent = by_path.get(path[:level])
                require(parent and not parent["error"] and parent["transactionHash"] == tx
                        and parent["blockNumber"] == b and parent["transactionPosition"] == i
                        and parent.get("blockHash", bh) == bh, "failed or detached execution")
            matched.add((location(t), n, path))
        return one(matched, "execution provider copies")

    def indexed(self, tx, b, i):
        block = self.blocks[b]
        row = one((t for t in block["transactions"] if t["transactionIndex"] == i), "SQD transaction")
        require(row["hash"] == tx and number(row["status"]) == 1, "SQD hash or failure")
        return block, row, block["header"]["hash"]

    def route(self, tx, b, transfer, i=None):
        method = "txlistinternal" if i is None else "txlist"
        row = one((t for t in self.routes[method, tx] if flow(t) == transfer), "Routescan " + tx)
        require(number(row["blockNumber"]) == b and row["isError"] == "0", "Routescan status")
        if i is None:
            require(row["type"] == "call", "unsupported indexed call")
            return "trace:" + row["traceId"]
        require(number(row["transactionIndex"]) == i and row["txreceipt_status"] == "1", "Routescan index")
        return "outer"


def log_at(rows, index):
    return one((x for x in rows if number(x["logIndex"]) == index), f"log {index}")


def seed(tape, spec, chain, legacy):
    tx, b, i = spec["tx"], spec["block"], spec["index"]
    src, dest, units = spec["sender"], spec["recipient"], number(spec["raw"])
    asset = spec["asset"]
    require(units > 0 and src != dest and all(re.fullmatch("0x[a-f0-9]{40}", s) for s in (src, dest)),
            "credit amount or address")
    block, top, bh = tape.indexed(tx, b, i)
    outer, receipt = tape.transaction(tx, b, i, bh)
    require(flow(top) == flow(outer), "credit outer mismatch")
    expected = {"block": b, "index": i, "tx": tx, "kind": spec["kind"], "from": src, "to": dest,
                "raw": units, "asset": asset, "fee": 0, "ok": True}
    paired = spec.get("pairedDebit")

    def cross_log(loc, wanted):
        n = number(loc.removeprefix("log:"))
        entry = log_at(block["logs"], n)
        require(loc == f"log:{n}" and entry["transactionHash"] == tx and entry["transactionIndex"] == i
                and token(entry) == token(log_at(receipt["logs"], n)) == wanted, "credit log mismatch")
        return n

    if spec["kind"] == "trace" and chain == 1 and asset == "ETH":
        transfer = src, dest, units
        loc, seq, path = tape.call(tx, b, i, bh, transfer)
        indexed = one((t for t in block["traces"] if t["transactionIndex"] == i and t["traceAddress"]
                       and t["type"] == "call" and t["action"]["type"] == "call"
                       and not t["error"] and flow(t["action"]) == transfer), "SQD credit trace")
        iloc = location(indexed)
        require(spec.get("location", loc) == loc, "pinned credit path")
        if paired:
            cross_log(paired["location"], (paired["asset"], dest, src, number(paired["raw"])))
        if legacy:
            expected.update(occurrence=1, confidence="Confirmed", sources={
                "dRPC": loc, "SQD": iloc, "Routescan": tape.route(tx, b, transfer)})
        else:
            expected["execution"] = dict(chainId=chain, blockHash=bh, movementId=f"{chain}/{tx}/{loc}",
                                         provider="dRPC", receiptProvider="dRPC", recordType="call",
                                         traceAddress=list(path))
    else:
        require(not legacy and spec["kind"] == "log" and not paired and
                re.fullmatch("0x[a-f0-9]{40}", asset), "unsupported seed")
        loc = iloc = spec["location"]
        seq = cross_log(loc, (asset, src, dest, units))
    if not legacy:
        expected["creditProof"] = dict(source=spec["source"], support=spec["support"], blockHash=bh,
                                       rpcLocation=loc, indexLocation=iloc, pairedDebit=paired)
    return dict(expected, location=loc, sequence=seq)


def native(tape, owner, start, end):
    ranges = [(lo, hi) for lo, hi, filters in tape.ranges if {"from": [owner]} in filters]
    contiguous(ranges, start, end, "SQD history")
    first = number(tape.rpc("eth_getTransactionCount", owner, hex(start-1)))
    last = number(tape.rpc("eth_getTransactionCount", owner, hex(end)))
    require(tape.rpc("eth_getCode", owner, hex(end)) is False, "unsupported code or missing state")
    nonces, hashes = [], set()
    for b, block in sorted(tape.blocks.items()):
        if not start <= b <= end:
            continue
        for tr in block.get("traces", []):
            action = tr["action"]
            require(not (tr["traceAddress"] and action.get("from") == owner and
                         number(action.get("value", 0))), "internal debit outside direct mode")
        for row in sorted(block.get("transactions", []), key=lambda t: t["transactionIndex"]):
            if row["from"] != owner:
                continue
            tx, i = row["hash"], row["transactionIndex"]
            _, _, bh = tape.indexed(tx, b, i)
            t, r = tape.transaction(tx, b, i, bh)
            require(flow(t) == flow(row) and t["to"] != owner and tx not in hashes, "native debit mismatch")
            fee = number(r["gasUsed"]) * number(r["effectiveGasPrice"])
            require(fee == number(row["gasUsed"]) * number(row["effectiveGasPrice"]), "gas mismatch")
            loc = tape.route(tx, b, flow(t), i)
            hashes.add(tx)
            nonces.append(number(row["nonce"]))
            yield {"tx": tx, "block": b, "index": i, "sequence": 0, "from": owner, "to": t["to"],
                   "kind": "outer", "asset": "ETH", "location": loc, "fee": fee, "ok": True,
                   "raw": number(t["value"]), "confidence": "Confirmed", "occurrence": 1,
                   "sources": {"Routescan": loc, "SQD": loc, "dRPC": loc}}
    require(last-first == len(nonces) and all(n == first+j for j, n in enumerate(nonces)),
            "nonce discontinuity")


def debits(tape, owner, start, end, asset):
    ranges = []
    for q, rows in tape.logs:
        if q["address"] != asset or q["topics"] != [TRANSFER, topic(owner)]:
            continue
        lo, hi = number(q["fromBlock"]), number(q["toBlock"])
        ranges.append((lo, hi))
        for log in rows:
            b, i = number(log["blockNumber"]), number(log["transactionIndex"])
            require(lo <= b <= hi, "log outside request")
            if not start <= b <= end:
                continue
            tx, n, bh = log["transactionHash"], number(log["logIndex"]), log["blockHash"]
            _, r = tape.transaction(tx, b, i, bh)
            header = tape.rpc("eth_getBlockByNumber", hex(b), False)
            require(number(header["number"]) == b and header["hash"] == bh, "log header conflict")
            a, src, dest, units = token(log)
            require(a == asset and src == owner and dest != owner and
                    token(log_at(r["logs"], n)) == (a, src, dest, units), "log vs receipt")
            loc = f"log:{n}"
            yield {"tx": tx, "block": b, "index": i, "sequence": n, "from": owner, "to": dest,
                   "kind": "log", "asset": asset, "location": loc, "fee": 0, "ok": True,
                   "raw": units, "confidence": "Probable", "sources": {"dRPC": loc}}
    contiguous(ranges, start, end, "sender log history")


def review(data, report, payments, chain, history):
    if not data["events"]:
        require("poolReview" not in report and "terminalEvents" not in report, "missing event tape")
        return 0
    registry = data["registry"]
    require(chain == registry["chainId"] == 1 and registry["asset"] == "ETH", "unsupported event registry")
    tape = Tape(data["events"], chain)
    expected = []
    for p, amount in payments:
        if p["to"] != registry["router"]:
            continue
        tx, b, i = p["tx"], p["block"], p["index"]
        require(registry["fromBlock"] <= b <= registry["throughBlock"] and p["asset"] == "ETH",
                "event outside registry")
        header = tape.rpc("eth_getBlockByNumber", hex(b), False)
        require(number(header["number"]) == b, "event block height")
        bh = header["hash"]
        r = tape.receipt(tx, b, i, bh)
        require(bh == history.blocks[b]["header"]["hash"] and
                (r["from"], r["to"]) == (p["from"], p["to"]), "event block or sender")
        traces = tape.rpc("trace_transaction", tx)
        root = one((t for t in traces if t["traceAddress"] == []), "event root")
        require(flow(root["action"]) == (p["from"], p["to"], p["raw"]), "event payment")
        pool = one((t["action"]["to"] for t in traces if t["type"] == "call"
                    and t["action"].get("from") == p["to"] and t["action"]["to"] in registry["pools"]
                    and number(t["action"]["value"]) > 0), "direct registered call")
        require(number(registry["pools"][pool]) == p["raw"], "pool denomination")
        loc, _, _ = tape.call(tx, b, i, bh, (p["to"], pool, p["raw"]))
        expected.append(dict(tx=tx, block=b, index=i, blockHash=bh, router=p["to"], location=loc,
                             terminal=pool, providers=["dRPC"], confidence="Probable", category="mixer",
                             raw=p["raw"], asset="ETH", allocated=amount, seedUnits=amount,
                             source=registry["source"], retrieved=registry["retrieved"]))
    n = len(expected)
    check(sorted(report["terminalEvents"], key=lambda e: e["tx"]),
          sorted(expected, key=lambda e: e["tx"]), "terminalEvents")
    check(report["poolReview"], dict(allocated=sum(e["allocated"] for e in expected), exact=n,
          candidatePayments=n, evidenceAttempts=len(data["events"]), unresolved=[],
          tiers={"Probable": n} if n else {}), "poolReview")
    return n


def share(part, total):
    with localcontext() as ctx:
        ctx.prec = 95
        return f"{Decimal(part)*100/total:.5f}%"


def allocate(seeds, payments, legacy):
    # In this direct profile, unspent seed intervals form a single FIFO queue.
    q, rows, used = deque(), [], []
    balances = [s["raw"] for s in seeds]
    fees = Counter()
    paid = defaultdict(list)
    cursor = 0
    grouped = {}
    position = lambda x: (x["block"], x["index"])
    inflows = {position(s) for s in seeds}
    for p in payments:
        while cursor < len(seeds) and position(seeds[cursor]) < position(p):
            q.append(cursor)
            cursor += 1
        require(position(p) not in inflows, "credit and debit in same transaction")
        sent = 0
        for charge, left in ((False, p["raw"]), (True, p["fee"])):
            while q and left:
                j = q[0]
                take = min(left, balances[j])
                left -= take
                balances[j] -= take
                if charge:
                    fees[j] += take
                else:
                    part = dict(p, amount=take, basis=take, hop=1, lowerBound=0)
                    if not legacy:
                        part.update(origin=j+1, basisAsset=p["asset"])
                    rows.append(part)
                    paid[j].append((p["to"], take))
                    sent += take
                if not balances[j]:
                    q.popleft()
        if sent:
            used.append((p, sent))
            key = p["from"], p["to"], p["asset"]
            g = grouped.setdefault(key, dict(sender=key[0], receiver=key[1], asset=key[2], first=p["tx"],
                                           count=0, total=0, hashes=[], hops=[1], movementIds=[],
                                           confidence=p["confidence"]))
            g.update(count=g["count"]+1, total=g["total"]+sent, last=p["tx"])
            g["hashes"].append(p["tx"])
            g["movementIds"].append([p["tx"], p["kind"], p["raw"], p.get("occurrence", 1)])
    return balances, fees, paid, rows, used, list(grouped.values())


def reconcile(report, data, *, token_evidence=False):
    manifest = data["manifest"]
    legacy = report["version"] == "first-pass-1"
    require(manifest["version"] == "incident-credits/1" and
            (legacy or report["version"] == manifest["version"]), "unsupported format")
    chain, end = manifest["chainId"], manifest["cutoff"]
    ticker = {1: "ETH", 137: "POL"}[chain]
    method = ("Traced funds leave first, FIFO after receipt, capped by available traced units. "
              f"Fees consume {ticker} separately. Same-transaction paired returns carry proportional seed value. "
              "This accounting convention does not establish individual coin provenance.")
    fields(report, dict(chainId=chain, cutoff=end, method=method,
                        notice="First pass, unreviewed, may contain errors."), "report")
    specs = manifest["credits"]
    if token_evidence:
        require(not legacy and type(chain) is int and chain == 137 and
                all(c["kind"] == "log" for c in specs), "requires a direct Polygon token report")
    tape = Tape(data["history"], chain,
                credit_blocks={c["block"] for c in specs} if token_evidence else None)
    require(0 < len(specs) <= 2000 and (not legacy or len(specs) == 1), "seed count")
    seeds = [seed(tape, s, chain, legacy) for s in specs]
    owner, asset, start = seeds[0]["to"], seeds[0]["asset"], seeds[0]["block"]
    require(all(type(x) is int and 0 <= x < 2**63 for x in
                (end, *(s[k] for s in seeds for k in ("block", "index")))), "invalid window")
    require(all(s["to"] == owner and s["asset"] == asset and s["block"] <= end for s in seeds),
            "requires one recipient and asset within cutoff")
    require(len({s["tx"] for s in seeds}) == len(seeds), "duplicate or same-transaction credits")
    positions = [(s["block"], s["index"]) for s in seeds]
    require(positions == sorted(set(positions)), "credit order")
    eth = asset == "ETH"
    for extra in ("bridgeEvents", "swaps", "conversions", "bridges"):
        require(extra not in report, "unsupported extra evidence")
    if eth:
        payments = list(native(tape, owner, start, end))
        check(report["coverage"], [dict(frontier=[owner], through=end)], "coverage")
        labels = data["labels"]
        require(owner not in labels, "labelled seed unsupported")
    else:
        payments = sorted(debits(tape, owner, start, end, asset),
                          key=lambda p: (p["block"], p["index"], p["sequence"]))
        require(not data.get("labels") and not data["events"], "direct token mode has no service evidence")
        labels = {}
        check(report["nodes"], {}, "direct nodes")
        check(report["scope"], "Direct token debits only. One hop. Receipt and log records share one provider.",
              "token scope")
    require(len({p["tx"] for p in payments}) == len(payments) and
            len({(p["block"], p["index"]) for p in payments}) == len(payments),
            "duplicate or multiple payments in one transaction")
    balances, fees, paid, movements, used, edges = allocate(seeds, payments, legacy)
    check(report["movements"], movements, "movements")
    check(sorted(report["edges"], key=lambda x: x["receiver"]),
          sorted(edges, key=lambda x: x["receiver"]), "edges")
    if legacy:
        require(not any(k in report for k in ("credits", "originDetails", "byAsset")), "mixed formats")
        check(report["seed"], seeds[0], "seed")
    else:
        require("seed" not in report and "summary" not in report and eth == ("originDetails" in report),
                "incompatible summaries")
        check(report["credits"], [dict(credit=s, origin=j+1, feeBasis=fees[j])
                                  for j, s in enumerate(seeds)], "credits")
        fields(report, dict(attempts=len(data["history"]), providers=dict(tape.providers)), "history")
        if eth:
            require(len(report["originDetails"]) == len(seeds), "origin count")
            check(report["nodes"], {g["receiver"]: {"label": labels[g["receiver"]]} for g in edges}, "nodes")
    first_receipts = {}
    for m in movements:
        first_receipts.setdefault((m.get("origin", 1), m["to"]), m)
    endings, origins = [], []
    totals = Counter()
    for j, s in enumerate(seeds):
        detail = []
        categories = Counter(bridge=0, exchange=0, mixer=0)
        if balances[j]:
            categories["residual balance" if paid[j] else "holding"] = balances[j]
        lots = ([(owner, balances[j])] if balances[j] else []) + paid[j]
        for address, quantity in lots:
            endpoint = dict(address=address, asset=asset, basis=quantity, raw=quantity, hop=int(address != owner))
            if eth:
                label = labels.get(address)
                reason = "residual balance" if paid[j] else "holding"
                if address != owner:
                    require(label and label["category"] in ("exchange", "bridge", "mixer"),
                            "unresolved native downstream history unsupported")
                    reason = label["category"]
                    categories[reason] += quantity
                detail.append(dict(endpoint, ending=reason, label=label))
            if not legacy:
                endings.append(dict(endpoint, basisAsset=asset, origin=j+1))
        outgoing = sum(amount for _, amount in paid[j])
        classified = outgoing if eth else 0
        require(outgoing + balances[j] + fees[j] == s["raw"], "credit conservation")
        if eth:
            d = report if legacy else report["originDetails"][j]
            check(d["endpoints"], detail, f"origin {j+1} endings")
            groups = len({addr for addr, _ in paid[j]})
            check(d["summary"], dict(addresses=groups+1, checked=1, confirmedGroups=groups,
                   groupedEdges=groups, hops=int(bool(groups)), nonceMatched=1, feeBasis=fees[j], labelledBasis=classified, endings=dict(categories),
                   terminalEdgeBasis={"Confirmed": classified} if classified else {},
                   labelledShare=share(classified, s["raw"])), f"origin {j+1} summary")
            require(set(d["nodes"]) == {owner} | {a for a, _ in lots}, "extra or missing origin node")
            received = Counter()
            for address, qty in paid[j]:
                received[address] += qty
            for address in d["nodes"]:
                first = s if address == owner else first_receipts[j+1, address]
                fields(d["nodes"][address], dict(label=labels.get(address), hop=int(address != owner),
                       firstAsset=asset, firstBlock=first["block"], firstRaw=first.get("amount", first["raw"]),
                       totalReceivedBasis=s["raw"] if address == owner else received[address]),
                       "origin node")
            prior = number(tape.rpc("eth_getBalance", owner, hex(s["block"]-1)))
            fields(d["nodes"][owner]["checks"], dict(code=False, nonceMatch=True, nonceDelta=len(payments),
                   externalCount=len(payments), priorWei=prior, mixed=10*prior > s["raw"],
                   firstBlock=s["block"], nonceStart=number(tape.rpc("eth_getTransactionCount", owner, hex(start-1))),
                   nonceEnd=number(tape.rpc("eth_getTransactionCount", owner, hex(end)))), "origin state")
        per = dict(principal=s["raw"], fees=fees[j], labelled=classified, unclassified=outgoing-classified,
                   retained=balances[j])
        totals.update(per)
        origins.append(dict(origin=j+1, tx=s["tx"], location=s["location"], **{k: str(v) for k, v in per.items()}))
    if not legacy:
        check(report["endpoints"], endings, "endpoints")
        check(report["byAsset"], {asset: dict(principal=totals["principal"], fees=totals["fees"],
              endpointBasis=totals["principal"]-totals["fees"], labelledBasis=totals["labelled"],
              labelledShare=share(totals["labelled"], totals["principal"]))}, "byAsset")
    events = review(data, report, used, chain, tape)
    parts = defaultdict(list)
    for m in movements:
        parts[m["tx"]].append(dict(origin=m.get("origin", 1), raw=str(m["amount"])))
    audit = [dict(tx=p["tx"], location=p["location"], observed=str(p["raw"]), allocated=str(n),
                  sources=p["sources"], confidence=p["confidence"], parts=parts[p["tx"]])
             for p, n in used]
    result = dict(paymentDetails=audit, unchecked=["narrative and operational metadata", "counterfactual send bounds",
                           "source authenticity and completeness beyond pinned records"],
                status="reconciled", scope="direct historical allocations only", chainId=chain, asset=asset,
                credits=len(seeds), payments=len(used), allocations=len(movements), supplementalEvents=events,
                shared=sum(n > 1 for n in Counter(m["tx"] for m in movements).values()),
                confidence=dict(Counter(p["confidence"] for p, _ in used)),
                totals={k: str(v) for k, v in totals.items()}, origins=origins)

    if token_evidence:
        from token_evidence import compare
        result["tokenEvidence"] = compare(data["history"], chain, used)
        if result["tokenEvidence"]["status"] != "matched":
            result.update(status="held", accountingStatus="reconciled")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--tape", type=Path, required=True)
    for name in ("labels", "registry", "events", "report"):
        parser.add_argument("--"+name, type=Path)
    parser.add_argument("--pin")
    parser.add_argument("--fingerprint", action="store_true")
    parser.add_argument("--token-evidence", action="store_true",
                        help="also compare direct Polygon payment logs with SQD")
    args = parser.parse_args()
    try:
        digest, data = load(args)
        if args.fingerprint:
            require(not args.report and not args.pin and not args.token_evidence, "fingerprint takes evidence only")
            print(digest)
            return 0
        require(args.report and args.pin, "need --report and trusted --pin")
        require(args.pin == digest, "evidence digest mismatch")
        raw = read(args.report)
        result = reconcile(parse(raw), data, token_evidence=args.token_evidence)
        result.update(notice="First pass, unreviewed, may contain errors.", pin=digest, reportSHA256=hashlib.sha256(raw).hexdigest())
        print(json.dumps(result, indent=2, sort_keys=True))
        return 3 if result["status"] == "held" else 0
    except (ValueError, TypeError, AttributeError, LookupError, OSError, EOFError, RecursionError,
            ArithmeticError, zlib.error) as exc:
        print(json.dumps(dict(status="unverified", error=type(exc).__name__, detail=str(exc)[:300])),
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
