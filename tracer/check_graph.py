"""Offline reconstruction of bounded native transfer graphs from pinned history.

Use Python 3.12 from the repository root. Keep all evidence outside Git.
  python3 -B tracer/check_graph.py --manifest FILE --tape DIR --labels FILE --fingerprint
  python3 -B tracer/check_graph.py --manifest FILE --tape DIR --labels FILE --pin SHA256 --report FILE

Freeze the pin separately from the report. The graph-scope/1 manifest has
chainId 1 or 42161, integer cutoff and maxHops (1..16), fraction string aggregateFloor,
and ordered credits using the fields in INCIDENT.md. Supply location for each
legacy seed. The input is the first-pass-1 or incident-credits/1 report.
To annotate native-to-token receipts, include --exchange-proof FILE in both
commands. See exchange_check.py. This does not extend the graph past receipt.
For additional projected receipts use both --events DIR and --registry FILE
in both commands. See CHECK.md for the evidence fingerprint convention.

For the partial Arbitrum One internal credit profile see ARBITRUM.md.
The default checks Ethereum external native allocations only, up to 1,000 credits,
10,000 addresses, 50,000 transactions and 100,000 allocated pieces. A
Routescan account history and boundary nonces must support active wallets.
The exact network URLs and corroborated seed identify the network on older
tapes without an explicit chain probe. Some projected receipts corroborate
execution and value only. Fees in that case use the index gas fields.

Exit 0 means allocations reconciled within this scope. Exit 1 means a
diagnostic or failed check. Same-transaction token receipts can mean a
conversion and prevent a successful result. Endings describe cutoff or
policy stops. No certificate of complete history, coin provenance, service
activity after a stop or bridge settlement is produced.
"""
import argparse
from collections import Counter, defaultdict, deque
from fractions import Fraction
import hashlib
import json
from pathlib import Path
import re
import sys
from urllib.parse import parse_qs, urlsplit
import zlib

# Only the separate evidence checker. Never import the tracing engine.
from reconcile import (Tape, check, fields, flow, load, number, one, parse, read,
                       require, seed, share, TRANSFER, token, location)


def unique(target, key, value, name):
    if key in target:
        require(target[key] == value, f"conflicting {name} {key}")
    else:
        target[key] = value


def position(event):
    return event["block"], event["index"]


def address(a):
    require(re.fullmatch("0x[a-f0-9]{40}", a), "invalid address")
    return a


class History(Tape):
    """Legacy captures can overlap and predate explicit chain probes."""

    def __init__(self, records, start, end):
        self.start, self.end = start, end
        self.answers = defaultdict(list)
        self.routes = defaultdict(list)
        self.blocks, self.index, self.by_sender = {}, {}, defaultdict(dict)
        self.activity = defaultdict(set)
        self.chain_probe = False
        self.current = set()
        self.returns = set()
        self.token_rows = defaultdict(list)
        route = "https://api.routescan.io/v2/network/mainnet/evm/1/etherscan/api"
        for rec in records:
            if rec["status"] != 200:
                continue
            p, url, q, result = (rec[k] for k in ("provider", "url", "payload", "value"))
            if p == "dRPC" and url == "https://eth.drpc.org":
                if isinstance(q, dict):
                    q, result = [q], [result]
                for req, value in zip(q, result, strict=True):
                    method = req["method"]
                    if method == "eth_chainId":
                        require(number(value) == 1, "wrong RPC chain")
                        self.chain_probe = True
                    if method == "eth_getTransactionReceipt" and value:
                        for log in value.get("logs", []):
                            self.observe_token(req["params"][0], log)
                    if method not in ("eth_getLogs", "eth_blockNumber"):
                        self.answers[method, tuple(req["params"])].append(value)
            elif p == "SQD" and url == "https://portal.sqd.dev/datasets/ethereum-mainnet/stream":
                for block in result:
                    self.index_block(block)
                    if q["toBlock"] == end:
                        self.current.update(t["hash"] for t in block.get("transactions", []))
            elif p == "Routescan" and url.partition("?")[0] == route and type(result) is list:
                params = parse_qs(urlsplit(url).query)
                action = one(params["action"], "action")
                owner = address(one(params["address"], "address"))
                for t in result:
                    b, tx = number(t["blockNumber"]), t["hash"]
                    if not start <= b <= end:
                        continue
                    if owner in (t.get("from"), t.get("to")):
                        self.activity[owner].add(tx)
                    if action == "tokentx" and number(t["value"]):
                        self.returns.add((tx, t["to"]))
                        if (owner == t["to"] and "contractAddress" in t and "endblock" in params
                                and number(params["endblock"][0]) == end):
                            self.token_rows[tx, owner].append((t["contractAddress"], t["from"], number(t["value"])))
                    if action in ("txlist", "txlistinternal"):
                        copies = self.routes[action, tx]
                        if t not in copies:
                            copies.append(t)
                    if action == "txlist" and t["from"] == owner:
                        unique(self.by_sender[owner], tx, t, "account history")

    def observe_token(self, tx, log):
        topics = log.get("topics", [])
        if len(topics) == 3 and topics[0] == TRANSFER and not log.get("removed"):
            _, _, dest, qty = token(log)
            if qty:
                self.returns.add((tx, dest))

    def index_block(self, block):
        b = block["header"]["number"]
        if not self.start <= b <= self.end:
            return
        target = self.blocks.setdefault(b, dict(header=block["header"], transactions=[], traces=[], logs=[]))
        require(target["header"]["hash"] == block["header"]["hash"], "index block disagreement")
        for row in block.get("transactions", []):
            unique(self.index, row["hash"], (b, row), "indexed transaction")
            if row not in target["transactions"]:
                target["transactions"].append(row)
        for entry in block.get("logs", []):
            self.observe_token(entry["transactionHash"], entry)
        for key in ("logs", "traces"):
            for row in block.get(key, []):
                if row not in target[key]:
                    target[key].append(row)

    def credit(self, spec, legacy):
        require(spec["asset"] == "ETH", "unsupported asset in native graph")
        if spec["kind"] == "trace":
            require(spec.get("location", "trace:").startswith("trace:"), "unsupported native record type")
            if legacy and any(t["type"] == "suicide" and location(t) == spec.get("location")
                              for rows in self.answers["trace_transaction", (spec["tx"],)] for t in rows):
                return self.balance_credit(spec)
            return seed(self, spec, 1, legacy)
        require(legacy and spec["kind"] == "outer" and spec["location"] == "outer",
                "unsupported credit kind")
        tx, b, i = spec["tx"], spec["block"], spec["index"]
        _, indexed, bh = self.indexed(tx, b, i)
        t, receipt = self.transaction(tx, b, i, bh)
        expected = spec["sender"], spec["recipient"], number(spec["raw"])
        require(flow(t) == flow(indexed) == expected, "outer seed facts")
        self.route(tx, b, expected, i)
        return {"from": expected[0], "to": expected[1], "raw": expected[2],
                "tx": tx, "block": b, "index": i, "kind": "outer", "location": "outer",
                "fee": number(receipt["gasUsed"]) * number(receipt["effectiveGasPrice"]),
                "sequence": 0, "ok": True, "asset": "ETH", "confidence": "Confirmed",
                "occurrence": 1, "sources": dict.fromkeys(("dRPC", "SQD", "Routescan"), "outer")}

    def balance_credit(self, spec):
        """Match a recorded non-call balance change and its separate index ordinal."""
        tx, b, i = spec["tx"], spec["block"], spec["index"]
        src, dst, raw = address(spec["sender"]), address(spec["recipient"]), number(spec["raw"])
        require(src != dst and raw > 0, "invalid balance credit")
        _, indexed, bh = self.indexed(tx, b, i)
        outer, _ = self.transaction(tx, b, i, bh)
        require(flow(indexed) == flow(outer), "outer record conflict")
        loc = spec["location"]
        copies = self.answers["trace_transaction", (tx,)]
        exact = set()
        for rows in copies:
            paths = {tuple(t["traceAddress"]): t for t in rows}
            require(len(paths) == len(rows), "duplicate path")
            n, row = one(((n, t) for n, t in enumerate(rows, 1)
                          if location(t) == loc and t["type"] == "suicide"), "balance record")
            path = tuple(row["traceAddress"])
            require(path, "invalid balance location")
            for depth in range(len(path)+1):
                t = paths.get(path[:depth])
                require(t and not t["error"] and t["blockNumber"] == b and t["transactionHash"] == tx
                        and t["transactionPosition"] == i and t.get("blockHash", bh) == bh,
                        "balance execution conflict")
            action = row["action"]
            if not any(k in action for k in ("address", "refundAddress", "balance")):
                # Early projections retained the path but omitted these fields.
                continue
            require((action["address"], action["refundAddress"], number(action["balance"])) == (src, dst, raw)
                    and row.get("blockHash") == bh, "balance amount or block conflict")
            exact.add((n, path))
        n, path = one(exact, "complete balance record")
        ix = one((t for t in self.routes["txlistinternal", tx] if t["type"] == "selfdestruct"
                  and flow(t) == (src, dst, raw)), "indexed balance credit")
        require(ix["isError"] == "0" and number(ix["blockNumber"]) == b and
                re.fullmatch("[0-9]+", ix["traceId"]), "index status or block")
        return {"asset": "ETH", "block": b, "index": i, "tx": tx, "from": src, "to": dst, "raw": raw,
                "kind": "trace", "location": loc, "sequence": n, "fee": 0, "occurrence": 1, "ok": True,
                "confidence": "Confirmed", "sources": {"Routescan": "index:"+ix["traceId"], "dRPC": loc},
                "execution": dict(blockHash=bh, chainId=1, movementId=f"1/{tx}/{loc}", provider="dRPC",
                                  receiptProvider="dRPC", recordType="suicide", traceAddress=list(path))}

    def state(self, a):
        def value(method, b):
            args = (a, hex(b))
            if (method, args) in self.answers:
                return self.rpc(method, *args)
        code = value("eth_getCode", self.end)
        if code is True:
            return "unresolved contract", []
        left = value("eth_getTransactionCount", self.start-1)
        right = value("eth_getTransactionCount", self.end)
        count = number(right)-number(left) if None not in (left, right) else None
        if len(self.activity[a]) > 5000 or (count is not None and count > 5000):
            return "service, unlabelled", []
        if code is not False or count is None:
            return "missing wallet state", []
        ordered = sorted(self.by_sender[a].values(),
                         key=lambda x: (number(x["blockNumber"]), number(x["transactionIndex"])))
        if len(ordered) != count or any(number(t["nonce"]) != number(left)+i for i, t in enumerate(ordered)):
            return "incomplete nonce range", []
        return "wallet", ordered

    def payment(self, t, claimed_sqd):
        tx = t["hash"]
        b, i = number(t["blockNumber"]), number(t["transactionIndex"])
        src, dest, amount = flow(t)
        require(re.fullmatch("0x[a-f0-9]{64}", tx), "payment hash")
        address(src)
        address(dest)
        ok = (t["isError"], t["txreceipt_status"])
        require(ok in (("0", "1"), ("1", "0")), "unknown execution status")
        success = ok == ("0", "1")
        fee = number(t["gasUsed"]) * number(t["gasPrice"])
        providers = {"Routescan": "outer"}
        bh = None
        if tx in self.index:
            height, row = self.index[tx]
            require(height == b and row["transactionIndex"] == i and flow(row) == flow(t)
                    and number(row["status"]) == int(success), f"index conflict {tx}")
            bh = self.blocks[b]["header"]["hash"]
            # A shorter archived request can corroborate a reported row, but
            # cannot establish a whole-window search or a mandatory source.
            if tx in self.current or tx in claimed_sqd:
                providers["SQD"] = "outer"
        if any((m, (tx,)) in self.answers for m in ("eth_getTransactionReceipt", "eth_getTransactionByHash")):
            receipts = self.answers["eth_getTransactionReceipt", (tx,)]
            require(receipts, "missing payment receipt")
            receipt = receipts[0]
            raw = self.rpc("eth_getTransactionByHash", tx)
            require(bh is None or receipt["blockHash"] == bh, "provider block conflict")
            for r in receipts:
                require(r["transactionHash"] == raw["hash"] == tx and
                        r["blockHash"] == raw["blockHash"] and
                        number(r["transactionIndex"]) == number(raw["transactionIndex"]) == i and
                        number(r["blockNumber"]) == number(raw["blockNumber"]) == b and
                        number(r["status"]) == int(success) and flow(raw) == flow(t) and
                        (r["from"], r["to"]) == (src, dest), f"receipt conflict {tx}")
                if "gasUsed" in r or "effectiveGasPrice" in r:
                    require(number(r["gasUsed"]) * number(r["effectiveGasPrice"]) == fee, "gas conflict")
                else:
                    require(type(r.get("deposits")) is list, "missing receipt fee fields")
            providers["dRPC"] = "outer"
        return {"tx": tx, "from": src, "to": dest, "raw": amount if success else 0,
                "block": b, "index": i, "fee": fee, "sources": providers, "asset": "ETH",
                "ok": success, "location": "outer", "kind": "outer", "sequence": 0, "occurrence": 1,
                "confidence": "Confirmed" if len(providers) > 1 else "Probable"}


def replay(credits, payments, cap):
    """Consume only lots present at the transaction position. Re-entry creates a new lot."""
    balances = defaultdict(deque)
    stopped = defaultdict(list)
    incoming, sent, fees = Counter(), set(), Counter()
    pieces, used, seen = [], [], set()
    slots = set()
    events = [(position(s), j, s) for j, s in enumerate(credits, 1)]
    events.extend((position(p), 0, p) for p in payments)
    require(len(events) <= 50000, "transaction bound")
    for slot, origin, event in sorted(events, key=lambda e: e[0]):
        tx, asset, raw = event["tx"], event["asset"], event["raw"]
        require(slot not in slots and tx not in seen, "reused transaction or position")
        slots.add(slot)
        seen.add(tx)
        require(type(raw) is int and raw >= 0, "invalid quantity")
        src, dest = event["from"], event["to"]
        if origin:
            require(raw > 0 and src != dest and not balances[src, asset], "overlapping or empty credit")
            balances[dest, asset].append((origin, 0, raw))
            incoming[dest, asset] += raw
            continue
        queue = balances[src, asset]
        if not queue:
            continue
        require(src != dest or not raw, "self payment unsupported")
        require(asset == "ETH" or not event["fee"], "cross-asset fee unsupported")
        before = len(pieces)
        for is_fee, need in ((False, raw), (True, event["fee"])):
            require(type(need) is int and need >= 0, "invalid debit")
            while queue and need:
                j, depth, available = queue.popleft()
                require(depth < cap, "invalid active lot")
                take = min(available, need)
                need -= take
                if available > take:
                    queue.appendleft((j, depth, available-take))
                if is_fee:
                    fees[j] += take
                else:
                    require(len(pieces) < 100000, "allocation bound")
                    pieces.append(dict(event, amount=take, basis=take, origin=j, hop=depth+1, lowerBound=0))
                    # Cap is per path. New funds reaching the same wallet on a
                    # shorter path are independently eligible to leave.
                    ledger = stopped if depth+1 == cap else balances
                    ledger[dest, asset].append((j, depth+1, take))
                    incoming[dest, asset] += take
                    sent.add((src, asset))
        if len(pieces) > before:
            used.append((event, pieces[before:]))
    for key, lots in stopped.items():
        balances[key].extend(lots)
    ending = Counter()
    for (a, asset), queue in balances.items():
        for j, depth, amount in queue:
            require(asset == credits[j-1]["asset"], "mixed inventory")
            ending[j] += amount
    for j, s in enumerate(credits, 1):
        require(ending[j] + fees[j] == s["raw"], f"credit {j} conservation")
    return pieces, used, balances, fees, incoming, sent


def groups(used):
    result = {}
    for e, pieces in used:
        key = e["from"], e["to"], e["asset"]
        tx = e["tx"]
        g = result.setdefault(key, dict(sender=key[0], receiver=key[1], asset=key[2], first=tx,
                                        count=0, total=0, hashes=[], movementIds=[], hops={},
                                        confidence="Confirmed"))
        g["count"] += 1
        g["last"] = tx
        g["hashes"].append(tx)
        g["movementIds"].append([tx, "outer", e["raw"], 1])
        g["total"] += sum(x["amount"] for x in pieces)
        g["hops"].update(dict.fromkeys(x["hop"] for x in pieces))
        if e["confidence"] == "Probable":
            g["confidence"] = "Probable"
    return [dict(g, hops=list(g["hops"])) for g in result.values()]


def check_rows(rows, expected, legacy):
    require(len(rows) == len(expected), f"allocation count {len(rows)} vs reconstructed {len(expected)}")
    for i, (row, part) in enumerate(zip(rows, expected)):
        e = part.copy()
        if legacy:
            del e["origin"]
        else:
            e["basisAsset"] = e["asset"]
        # Supplemental event classifiers have separate evidence requirements.
        check({k: v for k, v in row.items() if k != "bridgeEntry"}, e, f"movements[{i}]")


def graph(report, data):
    scope = data["manifest"]
    require(len(report["movements"]) <= 100000, "report movement bound")
    require(scope["version"] == "graph-scope/1" and scope["chainId"] in (1, 42161) and type(scope["chainId"]) is int,
            "Ethereum or Arbitrum One scope required")
    legacy = report["version"] == "first-pass-1"
    require(legacy or report["version"] == "incident-credits/1", "unsupported report")
    specs, end = scope["credits"], scope["cutoff"]
    cap, floor = scope["maxHops"], scope["aggregateFloor"]
    require(type(cap) is int and 1 <= cap <= 16 and re.fullmatch(r"[0-9]{1,9}/[1-9][0-9]{0,8}", floor)
            and 0 <= Fraction(floor) <= 1, "policy bounds")
    require(0 < len(specs) <= 1000 and (not legacy or len(specs) == 1), "credit count")
    require(type(end) is int and all(type(x["block"]) is int and type(x["index"]) is int
            and 0 < x["block"] <= end and x["index"] >= 0 for x in specs), "credit window")
    require([position(s) for s in specs] == sorted(set(position(s) for s in specs)), "credit order")
    fields(report, dict(chainId=scope["chainId"], cutoff=end, notice="First pass, unreviewed, may contain errors."), "scope")
    require(not any(k in report for k in ("swaps", "conversions", "portfolio")), "unsupported conversion")
    if legacy:
        fields(report, dict(maxHops=cap, aggregateFloor=floor), "policy")
    if scope["chainId"] == 42161:
        from arb_check import audit as audit_arbitrum
        return audit_arbitrum(report, data, replay, groups, check_rows)
    if data["events"]:
        registry = data["registry"]
        require(registry["chainId"] == 1 and registry["fromBlock"] <= specs[0]["block"]
                and registry["toBlock"] >= end, "supplemental window")
        address(registry["address"])
    history = History(data["history"] + data["events"], specs[0]["block"], end)
    credits = [history.credit(s, legacy) for s in specs]
    if legacy:
        require("credits" not in report and "byAsset" not in report, "mixed formats")
        check(report["seed"], credits[0], "seed")
    else:
        require("seed" not in report and "summary" not in report, "mixed formats")
    principal = sum(s["raw"] for s in credits)
    labels = data["labels"]
    require(type(labels) is dict, "missing label snapshot")
    claimed_sqd = {m["tx"] for m in report["movements"] if "SQD" in m["sources"]}
    payments = []
    candidates = set(history.by_sender) | {s["to"] for s in credits}
    seed_ids = {s["tx"] for s in credits}
    require(len(seed_ids) == len(credits), "duplicate credit")
    require(all(s["raw"] > 0 for s in credits), "invalid seed principal")
    require(not {s["from"] for s in credits} & {s["to"] for s in credits}, "seed sender overlaps roots")
    for a in sorted(candidates):
        if a in labels:
            continue
        _, rows = history.state(a)
        for t in rows:
            if t["hash"] in seed_ids:
                # The outer transaction on a nested credit may itself cost fees.
                # Refuse this ambiguity after activation of the graph.
                require(t["hash"] == credits[0]["tx"], "overlapping seed transaction")
            else:
                payments.append(history.payment(t, claimed_sqd))
    parts, used, balances, fees, incoming, sent = replay(credits, payments, cap)
    check_rows(report["movements"], parts, legacy)
    group_key = lambda g: (g["sender"], g["receiver"], g["asset"])
    edges = groups(used)
    check(sorted(report["edges"], key=group_key), sorted(edges, key=group_key), "edges")
    result = finish(report, history, credits, legacy, parts, used, balances, fees, incoming,
                    sent, edges, principal, labels, cap, Fraction(floor))
    if "exchange" in data:
        from exchange_check import audit
        result["exchangeReview"] = audit(used, history, data["exchange"])
    return result


def finish(report, history, credits, legacy, parts, used, balances, fees, incoming,
           sent, edges, principal, labels, cap, floor):
    endpoints = []
    totals = Counter(exchange=0, mixer=0, bridge=0)
    accounts = defaultdict(Counter)
    sent_lots = {(m["origin"], m["from"], m["asset"]) for m in parts}
    require(len(incoming) <= 10000, "address bound")
    for (a, asset), amount in incoming.items():
        label = labels.get(a)
        kind, rows = history.state(a)
        small = amount < floor * principal
        if label:
            require(label["category"] in ("mixer", "bridge", "exchange"), "unknown label")
        if not label and not small and any(d < cap for j, d, q in balances[a, asset]):
            require(kind in ("service, unlabelled", "unresolved contract", "wallet"), f"{kind} at {a}")
        if (a, asset) in sent:
            require(not small and kind == "wallet" and not label, "unsupported expansion")
        for j, depth, value in balances[a, asset]:
            if label:
                reason = label["category"]
            elif depth == cap:
                reason = "hop limit"
            elif small:
                reason = "below aggregate floor"
            elif kind != "wallet":
                reason = kind
            else:
                reason = "residual balance" if (j, a, asset) in sent_lots else "holding"
            totals[reason] += value
            accounts[j]["labelled" if label else "unresolved"] += value
            endpoints.append(dict(address=a, asset=asset, basis=value, raw=value, ending=reason,
                                  label=label, hop=depth, origin=j))
    labelled = sum(totals[k] for k in ("bridge", "exchange", "mixer"))
    def order(row):
        return row["origin"] if not legacy else 1, row["address"], row["hop"], number(row["raw"])
    if legacy:
        expected = [{k: v for k, v in e.items() if k != "origin"} for e in endpoints]
        tiers = Counter()
        for x in parts:
            if x["to"] in labels:
                tiers[x["confidence"]] += x["amount"]
        fields(report["summary"], dict(terminalEdgeBasis=dict(tiers), hops=max((m["hop"] for m in parts), default=0),
               addresses=len(incoming), groupedEdges=len(edges), feeBasis=sum(fees.values()),
               confirmedGroups=sum(g["confidence"] == "Confirmed" for g in edges),
               endings=dict(totals), labelledBasis=labelled, labelledShare=share(labelled, principal)), "summary")
        require(set(report["nodes"]) == {a for a, _ in incoming}, "node set")
        for (a, _), amount in incoming.items():
            node = report["nodes"][a]
            fields(node, dict(totalReceivedBasis=amount, label=labels.get(a)), "node")
            if (a, "ETH") in sent:
                left = number(history.rpc("eth_getTransactionCount", a, hex(history.start-1)))
                right = number(history.rpc("eth_getTransactionCount", a, hex(history.end)))
                fields(node["checks"], dict(code=False, nonceMatch=True, nonceStart=left,
                       nonceEnd=right, nonceDelta=right-left, externalCount=right-left), "sender coverage")
    else:
        check(report["credits"], [dict(origin=j, credit=s, feeBasis=fees[j])
                                  for j, s in enumerate(credits, 1)], "credits")
        expected = [dict({k: v for k, v in e.items() if k not in ("ending", "label")},
                         basisAsset=e["asset"]) for e in endpoints]
        check(report["nodes"], {a: dict(label=labels[a]) for a, _ in incoming if a in labels}, "nodes")
        check(report["byAsset"], {"ETH": dict(principal=principal, fees=sum(fees.values()),
              endpointBasis=sum(totals.values()), labelledBasis=labelled,
              labelledShare=share(labelled, principal))}, "byAsset")
        require(len(report["originDetails"]) == len(credits), "origin count")
        for j, item in enumerate(report["originDetails"], 1):
            detail = [{k: v for k, v in e.items() if k != "origin"} for e in endpoints if e["origin"] == j]
            key = lambda e: (e["address"], e["hop"], number(e["raw"]))
            check(sorted(item["endpoints"], key=key), sorted(detail, key=key), f"origin {j}")
            fields(item["summary"], dict(feeBasis=fees[j], labelledBasis=accounts[j]["labelled"]), "origin")
    check(sorted(report["endpoints"], key=order), sorted(expected, key=order), "endpoints")
    # An incoming token in the payment transaction could represent a conversion.
    # Retain only the native accounting diagnostic. No outgoing token is inferred.
    flagged = []
    for payment, pieces in used:
        if (payment["tx"], payment["from"]) in history.returns:
            require((payment["to"], payment["asset"]) not in sent,
                    "possible conversion before a later debit")
            flagged.append(dict(tx=payment["tx"], allocated=str(sum(p["amount"] for p in pieces))))
    return dict(status="partial" if flagged else "reconciled",
                possibleConversions=flagged, affectedWei=str(sum(int(x["allocated"]) for x in flagged)),
                scope="native outer payment allocations only", asset="ETH",
                chainId=1, chainProbe=history.chain_probe, payments=len(used), allocations=len(parts),
                hops=max((m["hop"] for m in parts), default=0), addresses=len(incoming),
                shared=sum(len(pieces) > 1 for _, pieces in used),
                confidence=dict(Counter(e["confidence"] for e, _ in used)),
                totals=dict(principal=str(principal), fees=str(sum(fees.values())), labelled=str(labelled),
                            unresolved=str(sum(totals.values())-labelled)),
                endings={a: str(v) for a, v in totals.items()},
                credits=[dict(origin=j, tx=s["tx"], principal=str(s["raw"]), fees=str(fees[j]),
                              labelled=str(accounts[j]["labelled"]), unresolved=str(accounts[j]["unresolved"]))
                         for j, s in enumerate(credits, 1)],
                unchecked=["supplemental event classifications", "ultimate disposition after stops",
                           "diagnostics and prose", "independent acquisition or completeness outside captures"])


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ("manifest", "tape", "labels", "report"):
        parser.add_argument("--"+name, type=Path, required=name != "report")
    parser.add_argument("--events", type=Path)
    parser.add_argument("--registry", type=Path)
    parser.add_argument("--exchange-proof", type=Path,
                        help="Optional pinned exchange-receipts/1 JSON, see exchange_check.py")
    parser.add_argument("--pin")
    parser.add_argument("--fingerprint", action="store_true")
    args = parser.parse_args()

    try:
        pin, data = load(args)
        if args.exchange_proof:
            proof = read(args.exchange_proof)
            pin = hashlib.sha256(b"exchange-receipts/1\0" + bytes.fromhex(pin)
                                 + hashlib.sha256(proof).digest()).hexdigest()
            data["exchange"] = parse(proof)
        if args.fingerprint:
            require(not args.report and not args.pin, "fingerprint takes inputs only")
            print(pin)
            return 0
        require(args.report and args.pin == pin, "require report and trusted evidence fingerprint")
        raw = read(args.report)
        result = graph(parse(raw), data)
        result.update(reportSHA256=hashlib.sha256(raw).hexdigest(), pin=pin,
                      notice="First pass, unreviewed, may contain errors.")
        if result["status"] == "partial":
            if "detail" not in result:
                result["detail"] = ("receipt review only, onward token history unverified" if "exchangeReview" in result
                                    else "same-transaction token credits, native diagnostic only")
            print(json.dumps(result, sort_keys=True, indent=2), file=sys.stderr)
            return 1
        print(json.dumps(result, sort_keys=True, indent=2))
        return 0
    except (ValueError, TypeError, AttributeError, LookupError, OSError, EOFError, RecursionError,
            ArithmeticError, zlib.error) as exc:
        print(json.dumps(dict(status="unverified", error=type(exc).__name__, detail=str(exc)[:300])),
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
