"""Offline Arbitrum One source-account diagnostics for check_graph.

One internal ETH credit, complete filtered SQD pages and a separate execution
tree, with dRPC chain/header/transaction/receipt projections. Accept only
native outer payments exhausting the selected credit at unresolved first
hops. Always partial. A filtered range cannot prove opening state or later
disposition. See ARBITRUM.md. No network or tracer imports.
"""
from collections import defaultdict
import re

from reconcile import Tape, TRANSFER, require, number, one, check, fields, flow, topic, location

RPC = "https://arbitrum.drpc.org"
INDEX = "https://portal.sqd.dev/datasets/arbitrum-one/stream"
CHAIN = 42161


def addr(value):
    require(re.fullmatch("0x[a-f0-9]{40}", value) and int(value, 16), "address")
    return value


def path_of(t):
    p = t["traceAddress"]
    require(type(p) is list and len(p) <= 128 and all(type(i) is int and i >= 0 for i in p), "path")
    return tuple(p)


def successful(t):
    require(t["type"] == "call" and t["error"] is None and
            t["action"]["type"] in ("call", "delegatecall", "staticcall"), "unsupported or failed trace")


def execution(block, tx, spec):
    rows = [t for t in block["traces"] if t["transactionIndex"] == tx["transactionIndex"]]
    paths = {}
    previous = None
    for seq, t in enumerate(rows, 1):
        p = path_of(t)
        require(previous is None or previous < p, "duplicate or unordered execution")
        if p:
            require(p[:-1] in paths and (p[-1] == 0 or p[:-1]+(p[-1]-1,) in paths), "execution gap")
        paths[p] = (seq, t)
        previous = p
    require(() in paths and flow(paths[()][1]["action"]) == flow(tx)
            and paths[()][1]["action"]["type"] == "call", "execution root")
    matches = [(p, seq, t) for p, (seq, t) in paths.items() if p and t["type"] == "call"
               and t["action"]["type"] == "call" and flow(t["action"]) ==
               (spec["sender"], spec["recipient"], number(spec["raw"]))]
    path, seq, hit = one(matches, "credit execution")
    require(location(hit) == spec["location"], "trace location")
    context = tx["from"]
    for i in range(len(path)+1):
        t = paths[path[:i]][1]
        successful(t)
        action = t["action"]
        require(action["from"] == context and action["type"] != "staticcall", "broken execution ancestry")
        if action["type"] != "delegatecall":
            context = addr(action["to"])
        if i < len(path):
            require(context != spec["recipient"], "recursive credit")
    return seq, hit


class Archive(Tape):
    def __init__(self, records, spec, end):
        self.answers = defaultdict(list)
        self.pages, self.trees = [], []
        self.extra = {}
        a, b = spec["recipient"], spec["block"]
        for r in records:
            if r["status"] != 200:
                continue
            provider, url, q, v = (r[k] for k in ("provider", "url", "payload", "value"))
            if provider == "dRPC":
                require(url == RPC, "RPC network")
                if type(q) is dict:
                    q, v = [q], [v]
                for req, answer in zip(q, v, strict=True):
                    self.add(req, answer)
            if provider != "SQD" or not q:
                continue
            require(url == INDEX and q["type"] == "evm", "index network")
            if q["transactions"][0].get("traces"):
                if q["fromBlock"] == q["toBlock"] == b:
                    self.trees.append((q, one(v, "execution block")))
                continue
            if q["transactions"][0].get("from") != [a]:
                continue
            if q["toBlock"] < b or q["fromBlock"] > end:
                continue
            check(q["transactions"], [{"from": [a]}, {"to": [a]}], "external filters")
            check(q["traces"], [{"callFrom": [a], "transaction": True},
                                {"callTo": [a], "transaction": True}], "execution filters")
            check(q["logs"], [{"topic0": [TRANSFER], key: [topic(a)], "transaction": True}
                              for key in ("topic1", "topic2")], "token filters")
            require(set(q) == {"type", "fromBlock", "toBlock", "transactions", "logs", "traces", "fields"}
                    and q["toBlock"] == end and v, "stream coverage")
            for section, names in (("transaction", "hash nonce from to value status transactionIndex gasUsed effectiveGasPrice"),
                                   ("trace", "transactionIndex traceAddress callFrom callTo callValue callType type error"),
                                   ("log", "transactionHash transactionIndex address topics data logIndex"),
                                   ("block", "number hash")):
                require(all(q["fields"][section].get(k) is True for k in names.split()), "stream projection")
            self.pages.append((q["fromBlock"], v))
        require(number(self.rpc("eth_chainId")) == CHAIN, "chain id")

    def add(self, req, answer):
        method = req["method"]
        if method not in ("eth_chainId", "eth_getBlockByNumber", "eth_getTransactionByHash",
                          "eth_getTransactionReceipt"):
            return
        key = (method, tuple(req["params"]))
        if method in ("eth_getTransactionByHash", "eth_getTransactionReceipt"):
            # The earlier projection predates nonce and the L1 gas component.
            require(type(answer) is dict, "RPC response")
            row = answer.copy()
            field = "nonce" if method == "eth_getTransactionByHash" else "gasUsedForL1"
            if field in row:
                value = number(row.pop(field))
                require(self.extra.setdefault(key, value) == value, "conflicting receipt or nonce")
            answer = row
        self.answers[key].append(answer)

    def bind(self, b, bh, tx):
        i, h = tx["transactionIndex"], tx["hash"]
        require(type(i) is int and i >= 0 and number(tx["status"]) == 1, "failed transaction")
        block = self.rpc("eth_getBlockByNumber", hex(b), False)
        require(number(block["number"]) == b and block["hash"] == bh, "header")
        t, r = self.transaction(h, b, i, bh)
        require(flow(t) == flow(tx), "indexed payment")
        return r

    def credit(self, spec):
        q, block = one(self.trees, "full execution tree")
        b, i, h = spec["block"], spec["index"], spec["tx"]
        bh = block["header"]["hash"]
        tx = one((x for x in block["transactions"] if x["transactionIndex"] == i), "seed position")
        check(q["transactions"], [{"from": [tx["from"]], "traces": True}], "execution query")
        require(type(tx["transactionIndex"]) is int and block["header"]["number"] == b and tx["hash"] == h and
                tx["from"] != spec["recipient"], "seed transaction")
        self.bind(b, bh, tx)
        seq, hit = execution(block, tx, spec)
        require(not any(t["transactionIndex"] == tx["transactionIndex"] and t["type"] == "call"
                        and t["action"]["from"] == spec["recipient"]
                        and number(t["action"]["value"]) > 0 for t in block["traces"]),
                "seed recipient also spends within credit transaction")
        loc = spec["location"]
        metadata = dict(blockHash=bh, chainId=CHAIN, movementId=f"{CHAIN}/{h}/{loc}", provider="SQD",
                        receiptProvider="dRPC", recordType="call", traceAddress=hit["traceAddress"])
        seed = dict(tx=h, block=b, index=i, asset="ETH", raw=number(spec["raw"]), kind="trace",
                    sequence=seq, occurrence=1, fee=0, confidence="Probable", location=loc,
                    sources={"SQD": loc}, ok=True, execution=metadata)
        return {**seed, "from": spec["sender"], "to": spec["recipient"]}, hit, tx

    def payment(self, b, bh, tx):
        h = tx["hash"]
        src, dest, amount = flow(tx)
        require(src != addr(dest) and amount > 0, "self or zero payment")
        r = self.bind(b, bh, tx)
        gas, price = number(r["gasUsed"]), number(r["effectiveGasPrice"])
        require(("eth_getTransactionByHash", (h,)) in self.extra and
                ("eth_getTransactionReceipt", (h,)) in self.extra, "missing nonce or L1 gas projection")
        nonce = self.extra["eth_getTransactionByHash", (h,)]
        l1 = self.extra["eth_getTransactionReceipt", (h,)]
        require(0 <= l1 <= gas and gas > 0 and price > 0 and number(tx["gasUsed"]) == gas
                and number(tx["effectiveGasPrice"]) == price, "receipt fee")
        require(number(tx["nonce"]) == nonce, "nonce disagreement")
        for log in r["logs"]:
            require(log["removed"] is False and topic(src) not in log["topics"][1:], "token or removed log")
        event = {"from": src, "to": dest, "block": b, "index": tx["transactionIndex"],
                 "tx": h, "raw": amount, "asset": "ETH", "kind": "outer", "location": "outer",
                 "ok": True, "fee": gas*price, "confidence": "Confirmed", "sequence": 0,
                 "occurrence": 1, "sources": {"SQD": "outer", "dRPC": "outer"}}
        return event, dict(tx=h, block=b, index=tx["transactionIndex"], blockHash=bh, nonce=nonce,
                           sender=src, receiver=dest, sources=["SQD", "dRPC"],
                           gasUsed=gas, gasUsedForL1=l1, priceWei=str(price), feeWei=str(gas*price),
                           grossWei=str(amount))

    def activity(self, credit, hit, seed_tx, end):
        a, cursor = credit["to"], credit["block"]
        block_found = False
        events, debits, observed = [], [], []
        seen = set()
        for start, blocks in self.pages:
            require(start == cursor and blocks[0]["header"]["number"] == cursor, "stream gap or overlap")
            for block in blocks:
                b, bh = block["header"]["number"], block["header"]["hash"]
                require(type(b) is int and cursor <= b <= end, "page order")
                cursor = b + 1
                require(re.fullmatch("0x[a-f0-9]{64}", bh), "block hash")
                require(not block.get("logs"), "token activity outside profile")
                txs = block.get("transactions", [])
                traces = defaultdict(list)
                for t in block.get("traces", []):
                    require(type(t["transactionIndex"]) is int, "trace position")
                    traces[t["transactionIndex"]].append(t)
                last = -1
                for tx in txs:
                    i, h = tx["transactionIndex"], tx["hash"]
                    require(type(i) is int and i > last and number(tx["status"]) == 1, "transaction order or status")
                    last = i
                    require(re.fullmatch("0x[a-f0-9]{64}", h), "transaction hash")
                    require(h not in seen and len(seen) < 50000, "duplicate transaction or limit")
                    seen.add(h)
                    rows = traces.pop(i, [])
                    paths = set()
                    outbound = tx["from"] == a
                    root = False
                    for t in rows:
                        successful(t)
                        p = path_of(t)
                        require(p not in paths, "repeated account trace")
                        paths.add(p)
                        src, dst, val = flow(t["action"])
                        require(t["action"]["type"] == "call" and a in (src, dst)
                                and src != dst, "ambiguous account trace")
                        if not p:
                            require(flow(tx) == flow(t["action"]), "root transfer")
                            root = True
                        if src == a:
                            require(not p and outbound, "internal debit")
                        elif val and not (h == credit["tx"] and t == hit):
                            observed.append(dict(tx=h, block=b, location=location(t) if p else "outer",
                                                 wei=str(val), samePayment=outbound))
                    require(rows and (not (outbound or tx["to"] == a) or root), "missing account trace")
                    if h == credit["tx"]:
                        require(b == credit["block"] and bh == credit["execution"]["blockHash"]
                                and hit in rows, "credit outside stream")
                        fields(tx, seed_tx, "seed stream")
                        block_found = True
                    if outbound:
                        e, meta = self.payment(b, bh, tx)
                        require(not debits or meta["nonce"] == debits[-1]["nonce"]+1, "nonce gap")
                        events.append(e)
                        debits.append(meta)
                require(not traces, "detached account trace")
        require(cursor == end+1 and block_found, "incomplete range or absent credit")
        return events, debits, observed, len(seen)


def audit(report, data, replay, groups, check_rows):
    """Rebuild the observed source ledger only. Never certify range completeness."""
    scope = data["manifest"]
    s, end = one(scope["credits"], "one internal credit"), scope["cutoff"]
    require(report["version"] == "first-pass-1" and data["labels"] == {}
            and not data["events"] and "exchange" not in data
            and not ({"credits", "byAsset", "originDetails"} & report.keys()), "unsupported Arbitrum format")
    fields(report, dict(network="Arbitrum"), "network")
    require(s["kind"] == "trace" and s["asset"] == "ETH" and number(s["raw"]) > 0
            and addr(s["sender"]) != addr(s["recipient"]), "internal ETH seed")
    history = Archive(data["history"], s, end)
    seed, hit, tx = history.credit(s)
    check(report["seed"], seed, "execution credit")
    events, debits, observed, count = history.activity(seed, hit, tx, end)
    parts, used, balances, fees, incoming, _ = replay([seed], events, scope["maxHops"])
    account = seed["to"]
    require(used and not balances[account, "ETH"] and scope["maxHops"] > 1, "unspent or unsupported stop")
    require(not any("bridgeEntry" in row for row in report["movements"]), "separate event evidence required")
    check_rows(report["movements"], parts, True)
    edges = groups(used)
    order = lambda row: row["receiver"]
    check(sorted(report["edges"], key=order), sorted(edges, key=order), "edges")
    charged = {p["tx"]: p["amount"] for p in parts}
    require(all(m["hop"] == 1 for m in parts), "only source payments supported")
    require(not any(t["samePayment"] and t["tx"] in charged for t in observed), "return on allocated payment")
    for row in debits:
        row["allocatedWei"] = str(charged.get(row["tx"], 0))
    principal = seed["raw"]
    unresolved = principal - fees[1]
    require(sum(charged.values()) == unresolved, "source accounting")
    stop = "history incomplete"
    endpoints = [dict(address=a, asset="ETH", basis=v, raw=v, ending=stop, label=None, hop=1)
                 for (a, _), v in incoming.items() if a != account]
    check(sorted(report["endpoints"], key=lambda x: x["address"]),
          sorted(endpoints, key=lambda x: x["address"]), "unresolved")
    require(set(report["nodes"]) == {a for a, _ in incoming}, "node set")
    check(report["coverage"], [{"frontier": [account], "through": end}], "indexed range")
    first = {account: (seed["block"], principal)}
    for m in parts:
        first.setdefault(m["to"], (m["block"], m["amount"]))
    for (a, _), value in incoming.items():
        b, amount = first[a]
        fields(report["nodes"][a], dict(totalReceivedBasis=value, label=None, firstAsset="ETH",
                                       firstBlock=b, firstRaw=amount, hop=int(a != account)), "node")
        fields(report["nodes"][a]["checks"], dict(firstBlock=b, code=None, mixed=None, nonceEnd=None,
               nonceStart=None, priorWei=None), "unsupported state claim")
    fields(report["nodes"][account]["checks"], dict(nonceMatch=False, nonceStart=None, nonceEnd=None,
           nonceDelta=None, priorWei=None, mixed=None, externalCount=len(events), distinctTransactions=count),
           "incomplete source state")
    fields(report["nodes"][account]["checks"],
           dict(unrelated={"ETH": sum(int(x["wei"]) for x in observed)} if observed else {}),
           "other observed credits")
    check(report["summary"], dict(terminalEdgeBasis={}, hops=1, addresses=len(incoming),
          checked=len(incoming), groupedEdges=len(edges), feeBasis=fees[1], confirmedGroups=len(edges),
          endings={"exchange": 0, "bridge": 0, "mixer": 0, stop: unresolved},
          labelledBasis=0, labelledShare="0.00000%", nonceMatched=0), "summary")
    return dict(status="partial", chainId=CHAIN, asset="ETH", scope="observed Arbitrum One native source debits",
                detail="Opening state, boundary nonces and downstream history unverified",
                credit=dict(seed["execution"], tx=seed["tx"], block=seed["block"], index=seed["index"],
                            raw=str(principal), recipient=account, sender=seed["from"]),
                seedConfidence=seed["confidence"], payments=len(used),
                confidence={"Confirmed": len(used)}, observedDebits=debits, pages=len(history.pages),
                indexedThrough=end, boundaryNoncesVerified=False, otherObservedCredits=observed,
                totalObservedGrossWei=str(sum(e["raw"] for e in events)),
                totalObservedGasWei=str(sum(e["fee"] for e in events)),
                totals=dict(principal=str(principal), fees=str(fees[1]), labelled="0", unresolved=str(unresolved)),
                unchecked=["unselected credit ancestry and classification", "account balances and activity outside captures",
                           "event classifications and downstream disposition", "annotations and narrative"])
