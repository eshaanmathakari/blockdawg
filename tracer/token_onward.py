"""Second-wallet observations for reviewed, bounded BNB token payments."""
from collections import defaultdict
import re

from anchor import qty, require, validate
from bnb_token import receipt, transfers
from live import fields, TRANSFER
from normalize import token
from reporting import WARNING, txlink


def pages(t, wallets, asset, start, end):
    dataset = t.net.dataset
    require(dataset in str(t.ask("SQD")), "dataset missing")
    topics = ["0x"+"0"*24+w[2:] for w in sorted(wallets)]
    while start <= end:
        q = dict(type="evm", fromBlock=start, toBlock=end,
                 logs=[{"address": [asset], "topic0": [TRANSFER], k: topics, "transaction": True}
                       for k in ("topic1", "topic2")],
                 fields=dict(block=fields("number hash timestamp"),
                             transaction=fields("transactionIndex hash from to value status"),
                             log=fields("address topics data transactionIndex transactionHash logIndex")))
        rows = t.ask("SQD", "/"+dataset+"/stream", q)
        require(rows, "empty page")
        for block in rows:
            n = qty(block["header"]["number"])
            require(start <= n <= end, "invalid page")
            yield block
            start = n+1


def history(t, wallets, plan, start):
    asset, end = plan["asset"], plan["through"]
    slots, hashes, events = set(), set(), []
    for block in pages(t, wallets, asset, start, end):
        header = block["header"]
        n, bh = qty(header["number"]), header["hash"]
        require(re.fullmatch("0x[0-9a-f]{64}", bh) and
                (n != end or bh == plan["throughHash"]), "boundary mismatch")
        positions = {}
        for tx in block.get("transactions", []):
            i, h = qty(tx["transactionIndex"]), tx["hash"]
            require(i not in positions and h not in hashes and
                    re.fullmatch("0x[0-9a-f]{64}", h), "ambiguous transaction")
            positions[i] = tx
            hashes.add(h)
        for log in block.get("logs", []):
            i, j = qty(log["transactionIndex"]), qty(log["logIndex"])
            tx = positions[i]
            require((n, j) not in slots and tx["hash"] == log["transactionHash"] and
                    log["address"] == asset and qty(tx["status"]) == 1, "ambiguous token log")
            require(len(log["topics"]) == 3 and log["topics"][0] == TRANSFER, "ambiguous token log")
            slots.add((n, j))
            e, = token(log, tx["hash"], n, i, True)
            require(e["from"] in wallets or e["to"] in wallets, "unexpected account")
            if e["raw"]:
                events.append(dict(e, outer=tx, header=bh))
    return sorted(events, key=lambda e: (e["block"], e["index"], e["sequence"]))


def identity(e):
    return e["tx"], e["location"]


def simple(tx, result, origin, asset):
    return (tx["from"] == origin and tx["to"] == asset and qty(tx["value"]) == 0
            and len(result["logs"]) == 1)


def evidence(t, e):
    h, n, i = e["tx"], e["block"], e["index"]
    tx, result, header = receipt(t, h, n)
    require(tx["hash"] == h and validate(tx, result, header) == (n, i)
            and header["hash"] == e["header"]
            and all(tx[k] == e["outer"][k] for k in ("from", "to"))
            and qty(tx["value"]) == qty(e["outer"]["value"]), "payment position mismatch")
    rows = transfers(result["logs"], e["asset"], e["from"], h, n, i)
    require(any(all(e[k] == v for k, v in r.items()) for r in rows), "payment log disagreement")
    return tx, result


def allocate(credits, payments, stop, *, excluded=None, isolate_unclassified=False):
    # A residual is an unextended allocation, never a balance observation.
    lots = [dict(tx=c["tx"], location=c["location"], assignedRaw=str(c["amount"]),
                 remainingRaw=str(c["amount"])) for c in credits]
    can_isolate = (isolate_unclassified and excluded is not None
                   and all(r == "ambiguous-debit" for r in stop))
    if not can_isolate:
        for p in payments:
            available = int(p["raw"])
            p["claims"] = []
            for c, lot in zip(credits, lots):
                if stop or not available or (c["block"], c["index"]) >= (p["block"], p["index"]):
                    break
                amount = min(available, int(lot["remainingRaw"]))
                if amount:
                    lot["remainingRaw"] = str(int(lot["remainingRaw"])-amount)
                    p["claims"].append(dict(tx=c["tx"], location=c["location"], raw=str(amount)))
                    available -= amount
            p["allocatedRaw"] = str(int(p["raw"])-available)
        return lots

    def _log_seq(row):
        if "sequence" in row:
            return row["sequence"]
        loc = row.get("location", "")
        return int(loc[4:]) if loc.startswith("log:") else 0

    timeline = [(p["block"], p["index"], _log_seq(p), 0, p) for p in payments]
    timeline += [(x["block"], x["index"], _log_seq(x), 1, x) for x in excluded]
    timeline.sort(key=lambda item: item[:4])
    for _, _, _, kind, row in timeline:
        available = int(row["raw"])
        row["claims"] = []
        for c, lot in zip(credits, lots):
            if not available or (c["block"], c["index"]) >= (row["block"], row["index"]):
                break
            amount = min(available, int(lot["remainingRaw"]))
            if amount:
                lot["remainingRaw"] = str(int(lot["remainingRaw"])-amount)
                row["claims"].append(dict(tx=c["tx"], location=c["location"], raw=str(amount)))
                available -= amount
        used = int(row["raw"]) - available
        if kind == 0:
            row["allocatedRaw"] = str(used)
        else:
            row["unclassifiedRaw"] = str(used)
    return lots


def review(t, plan, first, *, max_wallets=64, max_hops=2, isolate_unclassified=False, provisional=False):
    require(type(max_wallets) is int and 1 <= max_wallets <= 512, "wallet limit")
    require(type(max_hops) is int and 1 <= max_hops <= 16, "hop limit")
    parents = sorted(first["movements"], key=lambda e: (e["block"], e["index"], e["sequence"]))
    wallets = {m["to"] for m in parents}
    asset, root = plan["asset"], plan["recipient"]
    require(set(plan["observeOnly"]) <= wallets and len(wallets) <= max_wallets, "recipient scope")
    t.stage, t.cursor = "second-history", None
    events = history(t, wallets, plan, parents[0]["block"]) if parents else []
    indexed = {identity(e): e for e in events}
    groups = defaultdict(list)
    for e in events:
        groups[e["tx"]].append(e)
    t.stage = "second-receipts"
    branches, used = [], set()
    for w in sorted(wallets):
        credits = [c for c in parents if c["to"] == w]
        reasons = ["reviewed-stop"] if w in plan["observeOnly"] else []
        for c in credits:
            e = indexed.get(identity(c))
            require(e and all(e[k] == c[k] for k in ("block", "index", "from", "to", "asset", "raw")),
                    "recipient credit mismatch")
            tx, result = evidence(t, e)  # Exact first-hop batch is already cached.
            if not simple(tx, result, root, asset):
                reasons.append("non-direct-inflow")
        start = credits[0]["block"], credits[0]["index"]
        deposits = {identity(c) for c in credits}
        payments, unrelated, excluded = [], [], []
        for e in events:
            if (e["block"], e["index"]) < start or identity(e) in deposits:
                continue
            if e["to"] == w and e["from"] != w:
                unrelated.append(e)
            if e["from"] != w:
                continue
            item = {k: e[k] for k in ("block", "index", "tx", "location", "from", "to")}
            item["raw"] = str(e["raw"])
            if (e["outer"]["from"] != w or e["outer"]["to"] != asset or
                    len(groups[e["tx"]]) != 1 or e["to"] in wallets | {root}
                    or not int(e["to"], 16) or e["tx"] == plan["tx"]):
                item["reason"] = "indirect, shared transaction, burn or cycle"
                excluded.append(item)
                continue
            tx, result = evidence(t, e)
            if not simple(tx, result, w, asset):
                item["reason"] = "additional logs or native value"
                excluded.append(item)
                continue
            require(identity(e) not in used, "duplicate transfer")
            used.add(identity(e))
            item.update(feeBNBWei=str(qty(result["gasUsed"])*qty(result["effectiveGasPrice"])),
                        movement="Confirmed", sources=["SQD", "BSC"])
            payments.append(item)
        if excluded:
            reasons.append("ambiguous-debit")
        lots = allocate(credits, payments, reasons,
                        excluded=excluded, isolate_unclassified=isolate_unclassified)
        isolated = (isolate_unclassified and bool(excluded)
                    and all(r == "ambiguous-debit" for r in reasons))
        entry = dict(wallet=w, credits=lots, payments=payments, excluded=excluded,
                     otherIndexedCredits=len(unrelated),
                     otherIndexedRaw=str(sum(e["raw"] for e in unrelated)),
                     holds=sorted(set(reasons)), state="isolated" if isolated else "unknown")
        if isolate_unclassified:
            entry["unclassifiedRaw"] = str(sum(int(x.get("unclassifiedRaw", "0")) for x in excluded))
        branches.append(entry)
    sends = [p for b in branches for p in b["payments"]]
    allocated = sum(int(p["allocatedRaw"]) for p in sends)
    unclassified = sum(int(b.get("unclassifiedRaw", "0")) for b in branches)
    unresolved = sum(int(c["remainingRaw"]) for b in branches for c in b["credits"])
    require(allocated + unclassified + unresolved == int(first["directToken"]["allocatedRaw"]), "capacity")
    out = dict(version="bnb-token-continuation/1", notice=WARNING, status="partial",
               chainId=56, through=plan["through"], asset=asset, selectedRaw=plan["raw"],
               directPayments=len(sends), allocatedRaw=str(allocated),
               observedRaw=str(sum(int(p["raw"]) for p in sends)),
               unextendedRaw=str(int(plan["raw"])-allocated),
               feeBNBWei=str(sum(int(p["feeBNBWei"]) for p in sends)),
               terminalShare=None, branches=branches,
               method="Same-token observations only. Direct later sends use selected credits first, "
               "FIFO per log. Other credits add no capacity. Reviewed stops and ambiguous branches "
               "receive no onward allocation. Gross observations are not additional principal. "
               "Fees cover listed sends only. One index cannot prove history, balances or provenance.")
    if isolate_unclassified:
        out["unclassifiedRaw"] = str(unclassified)
    if provisional:
        out["finality"] = "provisional"
    return out


def markdown(r):
    lines = ["", "## Second-wallet observations", "", r["method"], "",
             f"Observed {r['observedRaw']} raw. Extended {r['allocatedRaw']} of {r['selectedRaw']}. "
             f"Unextended {r['unextendedRaw']}. Fees {r['feeBNBWei']} BNB wei. Terminal share unknown."]
    for b in r["branches"]:
        lines += ["", b["wallet"]+" · "+(", ".join(b["holds"]) or "partial history")+
                  f" · {len(b['excluded'])} excluded debits"]
        for p in b["payments"]:
            lines.append(f"- {txlink(p['tx'], 56)} {p['location']} → {p['to']} · "
                         f"Confirmed movement {p['raw']} · allocated {p['allocatedRaw']}")
    return "\n".join(lines)+"\n"
