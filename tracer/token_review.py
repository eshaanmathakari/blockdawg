"""Offline review of direct token continuations in pinned first-pass reports."""
from collections import Counter, defaultdict
from hashlib import sha256
import re
from urllib.parse import parse_qs, urlsplit

from fetch import digest, encode
from handoff import capture, read_input, sha
from networks import hosts
from reconcile import LIMIT, TRANSFER, Tape, number, parse, require, token, topic
from reporting import WARNING, write


class MissingRecord(ValueError):
    pass


def report_path(root):
    return root/"result/report.json" if (root/"result").exists() else root/"report.json"


def inputs(root):
    """Pin private inputs, never arbitrary paths from JSON."""
    from packet import children, private
    private(root)
    bnb = (root/"evidence").exists()
    if bnb:
        children(root, {"report.json", "evidence"})
        children(root/"evidence", {"plan.json", "history", "capture.json"})
        folders = ["evidence/history"]
        files = ["evidence/plan.json", "evidence/capture.json"]
    else:
        folders = ["history", "support"] if (root/"support").exists() else ["history"]
        if (root/"result").exists():
            children(root, {"result", *folders})
            children(root/"result", {"report.json", "report.md"})
            read_input(root/"result/report.md", LIMIT)  # layout only, never evidence
        else:
            children(root, {"report.json", *folders})
        files = []
    for name in folders:
        folder = root/name
        private(folder)
        n = sum(1 for _ in folder.iterdir())
        require(n <= 500, "too many records")
        names = {f"{i+1:05d}.gz" for i in range(n)}
        children(folder, names)
        files.extend(name+"/"+f for f in sorted(names))
    h = sha256()
    total = 0
    for name in ["report.json"]+files:
        raw = read_input(report_path(root) if name == "report.json" else root/name, LIMIT)
        total += len(raw)
        require(total <= 64_000_000, "packet too large")
        h.update(name.encode()+b"\0"+sha256(raw).digest())
    return h.hexdigest(), bnb, files


def identifier(s, length=40):
    require(isinstance(s, str) and re.fullmatch("0x[a-f0-9]{"+str(length)+"}", s), "identifier")
    return s


def position(m):
    return m["block"], m["index"], number(m["location"].removeprefix("log:"))


def event(m):
    n, i, j = position(m)
    require(m["location"] == f"log:{j}" and all(type(x) is int and 0 <= x < 2**53 for x in (n, i, j))
            and 0 < number(m["raw"]) < 2**256, "event scope")
    return dict(tx=identifier(m["tx"], 64), block=n, index=i, log=j, sender=identifier(m["from"]),
                recipient=identifier(m["to"]), raw=str(number(m["raw"])))


def identity(e):
    return e["tx"], e["log"]


def order(e):
    return e["block"], e["index"], e["log"]


def distribute(credits, payments, enabled):
    """Recompute FIFO independently of the traversal and exclude unrelated deposits."""
    for rows in (credits, payments):
        require(all(order(a) < order(b) for a, b in zip(rows, rows[1:])), "unordered branch")
    require(len({identity(e) for e in credits+payments}) == len(credits)+len(payments), "event reuse")
    for c in credits:
        c["remaining"] = c["assigned"]
    for p in payments:
        left = int(p["raw"])
        p["claims"] = []
        for c in credits:
            if not enabled or not left or order(c)[:2] >= order(p)[:2]:
                break
            require(p["tx"] != c["tx"], "same transaction")
            amount = min(left, int(c["remaining"]))
            if amount:
                c["remaining"] = str(int(c["remaining"])-amount)
                p["claims"].append(dict(tx=c["tx"], log=c["log"], amount=str(amount)))
                left -= amount
        p["allocated"] = str(int(p["raw"])-left)


def index_pages(rows, w, asset, start, end):
    """Require an unbroken SQD interval and both directional filters."""
    logs, nonces, blocks = {}, {}, {}
    cursor = start
    for p in rows:
        if p["provider"] != "SQD" or p["status"] != 200 or not p["payload"]:
            continue
        q = p["payload"]
        accounts = q["transactions"][0]["from"]
        if w not in accounts:
            continue
        require(q["transactions"] == [{"from": accounts}, {"to": accounts}] and q["type"] == "evm"
                and q["logs"] == [{"topic0": [TRANSFER], k: list(map(topic, accounts)), "transaction": True}
                                  for k in ("topic1", "topic2")], "history filters")
        if q["fromBlock"] != cursor or q["toBlock"] != end or not p["value"]:
            raise MissingRecord("page boundary")
        for b in p["value"]:
            n, bh = b["header"]["number"], identifier(b["header"]["hash"], 64)
            require(cursor <= n <= end, "history order")
            cursor = n+1
            blocks[n] = bh
            txs = {}
            for tx in b.get("transactions", []):
                i = number(tx["transactionIndex"])
                require(i not in txs, "transaction slot")
                txs[i] = tx
                if tx["from"] == w:
                    require(tx["hash"] not in nonces, "duplicate transaction")
                    nonces[tx["hash"]] = number(tx["nonce"])
            for l in b.get("logs", []):
                if l["address"] != asset or l["topics"][0] != TRANSFER:
                    continue
                _, a, dest, x = token(l)
                if w not in (a, dest):
                    continue
                i, j, h = number(l["transactionIndex"]), number(l["logIndex"]), l["transactionHash"]
                require(txs[i]["hash"] == h and number(txs[i]["status"]) == 1
                        and (n, j) not in logs, "event position")
                logs[n, j] = (n, i, h, a, dest, x, j, bh)
    if cursor != end+1:
        raise MissingRecord("short history")
    return sorted(logs.values()), nonces, blocks


def routes(rows, w, method, start, end):
    result = []
    page = 1
    for row in rows:
        if row["provider"] != "Routescan" or row["status"] != 200:
            continue
        q = parse_qs(urlsplit(row["url"]).query)
        if q.get("address") != [w] or q.get("action") != [method]:
            continue
        require(page and q == {k: [str(v)] for k, v in dict(
            module="account", address=w, action=method, page=page, sort="asc", offset=10000,
            startblock=start, endblock=end).items()}, "index scope")
        data = row["value"]
        require(isinstance(data, list) and len(data) <= 10000, "index format")
        result.extend(data)
        page = page+1 if len(data) == 10000 else None
    if page is not None:
        raise MissingRecord("short index")
    return result


def indexed(rows, rpc, w, asset, start, end, cutoff):
    logs, nonces, blocks = index_pages(rows, w, asset, start, end)
    require(blocks[end] == cutoff, "cutoff disagreement")
    require(len(logs) <= 4000, "history size")
    plain = [l[:6] for l in logs]
    other = [(number(r["blockNumber"]), number(r["transactionIndex"]), r["hash"], r["from"], r["to"],
              number(r["value"])) for r in routes(rows, w, "tokentx", start, end)
             if r["contractAddress"] == asset]
    require(len(set(plain)) == len(plain) and Counter(plain) == Counter(other), "history disagreement")
    ext = [(r["hash"], number(r["nonce"])) for r in routes(rows, w, "txlist", start, end) if r["from"] == w]
    a, b = (number(rpc("eth_getTransactionCount", w, hex(n))) for n in (start-1, end))
    require(len(ext) == len(nonces) == b-a <= 5000 and dict(ext) == nonces
            and sorted(nonces.values()) == list(range(a, b)), "external history disagreement")
    return logs


def compare(rows, rpc, w, asset, start, end, first, cutoff):
    logs = indexed(rows, rpc, w, asset, start, end, cutoff)
    require(all(rpc("eth_getCode", w, hex(n)) is False for n in (first-1, end)), "unsupported account")
    return logs


def receipt(tape, rpc, l, asset):
    n, i, h, a, dest, x, j, bh = l
    header = rpc("eth_getBlockByNumber", hex(n), False)
    require(number(header["number"]) == n and header["hash"] == bh, "header conflict")
    for m in ("eth_getTransactionReceipt", "eth_getTransactionByHash"):
        rpc(m, h)
    return event_receipt(tape, l, asset)


def event_receipt(tape, l, asset):
    n, i, h, a, dest, x, j, bh = l
    tx, rec = tape.transaction(h, n, i, bh)
    matching = [e for e in rec["logs"] if number(e["logIndex"]) == j]
    require(len(matching) == 1 and token(matching[0]) == (asset, a, dest, x), "receipt conflict")
    direct = (tx["from"] == a and tx["to"] == asset and number(tx["value"]) == 0 and
              a != dest and int(dest, 16) and len(rec["logs"]) == 1)
    return direct, str(number(rec["effectiveGasPrice"])*number(rec["gasUsed"]))


def binding(e, l):
    return order(e) == (l[0], l[1], l[6]) and identity(e)[0] == l[2] and (
        e["sender"], e["recipient"], int(e["raw"])) == l[3:6]


def credit(m):
    e = event(m)
    require(m["confidence"] in ("Confirmed", "Probable") and m["ok"] is True
            and 0 < number(m["amount"]) <= int(e["raw"]), "credit amount")
    return dict(e, assigned=str(number(m["amount"])), tier=m["confidence"])


def _distribute_isolated(credits, payments, excluded):
    """Allocate FIFO across chronological direct payments and excluded debits.

    Excluded/unsupported debits consume available capacity as explicit
    ``unclassifiedRaw`` deductions rather than freezing the entire branch.
    """
    for rows in (credits, payments, excluded):
        require(all(order(a) < order(b) for a, b in zip(rows, rows[1:])), "unordered branch")
    all_out = payments + excluded
    require(len({identity(e) for e in credits + all_out}) == len(credits) + len(all_out), "event reuse")
    for c in credits:
        c["remaining"] = c["assigned"]
    timeline = [(order(p), 0, p) for p in payments] + [(order(x), 1, x) for x in excluded]
    timeline.sort(key=lambda item: (item[0], item[1]))
    unclassified = 0
    for _, kind, item in timeline:
        left = int(item["raw"])
        item["claims"] = []
        for c in credits:
            if not left or order(c)[:2] >= order(item)[:2]:
                break
            require(item["tx"] != c["tx"], "same transaction")
            amount = min(left, int(c["remaining"]))
            if amount:
                c["remaining"] = str(int(c["remaining"]) - amount)
                item["claims"].append(dict(tx=c["tx"], log=c["log"], amount=str(amount)))
                left -= amount
        used = int(item["raw"]) - left
        if kind == 0:
            item["allocated"] = str(used)
        else:
            item["unclassifiedRaw"] = str(used)
            unclassified += used
    return unclassified


def branch(w, credits, payments, other, excluded, state, *, isolate_unclassified=False, max_events=4000):
    require(type(max_events) is int and max_events >= 1, "event limit")
    require(len(credits) + len(payments) + len(excluded) <= max_events, "branch size")
    require(credits and all(c["recipient"] == w for c in credits)
            and all(p["sender"] == w for p in payments), "branch scope")
    if isolate_unclassified and state == "unsupported" and excluded:
        unclassified = _distribute_isolated(credits, payments, excluded)
        return dict(wallet=w, credits=credits, payments=payments, otherRaw=str(other),
                    excluded=excluded, unclassifiedRaw=str(unclassified), state="isolated")
    distribute(credits, payments, state == "checked")
    result = dict(wallet=w, credits=credits, payments=payments, otherRaw=str(other),
                  excluded=excluded, state=state)
    if isolate_unclassified:
        result["unclassifiedRaw"] = "0"
    return result


def recipients(carriers, seed, r, *, max_recipients=4):
    require(type(max_recipients) is int and 1 <= max_recipients <= 64, "recipient limit")
    return sorted((a for a, x in carriers.items() if 1000*x >= int(seed["raw"])
                      and r["nodes"][a]["label"] is None
                      and (r["nodes"][a]["checks"] or {}).get("code") is False),
                     key=lambda a: (-carriers[a], a))[:max_recipients]


def records(root, files):
    rows, size = [], 0
    for name in files:
        row = capture(read_input(root/name, 16_000_000))
        size += len(encode(row))
        provider, url, payload = row["provider"], row["url"], row["payload"]
        base = hosts(1)[provider]
        expected = {"Routescan": url.partition("?")[0], "dRPC": url,
                    "SQD": url.removesuffix("/ethereum-mainnet/stream") if payload else url}
        require(size <= 96_000_000 and expected[provider] == base and
                digest(encode([url, payload])) == row["key"], "provider mismatch")
        rows.append(row)
    if not rows or not any(x["provider"] == "dRPC" for x in rows):
        raise MissingRecord("RPC")
    tape = Tape(rows, 1, credit_blocks=set())

    def rpc(m, *args):
        values = tape.answers[m, args]
        if not values or values[0] is None:
            raise MissingRecord(m)
        return tape.rpc(m, *args)

    return rows, tape, rpc


def ethereum(root, files, r, seed, asset, end, *, max_recipients=4, isolate_unclassified=False,
             provisional=False, max_events=4000):
    rows, tape, rpc = records(root, files)
    start, wallet = seed["block"], seed["recipient"]
    header = rpc("eth_getBlockByNumber", hex(end), False)
    cutoff = identifier(header["hash"], 64)
    head = number(rpc("eth_blockNumber"))
    require(number(header["number"]) == end and (head >= end if provisional else head > end+64), "boundary")
    logs = compare(rows, rpc, wallet, asset, start, end, start, cutoff)
    selected = [l for l in logs if binding(seed, l)]
    require(len(selected) == 1, "seed mismatch")
    receipt(tape, rpc, selected[0], asset)
    assigned, gross, deposits, carriers = defaultdict(list), 0, 0, Counter()
    reported = {}
    for m in r["movements"]:
        if m["asset"] == asset:
            k = identity(event(m))
            require(k not in reported, "repeated payment")
            reported[k] = m

    def matched(l, hop):
        m = reported[l[2], l[6]]
        e = credit(m)
        require(binding(e, l) and m["hop"] == hop and number(m["basis"]) == int(e["assigned"])
                and m["kind"] == "log", "allocation scope")
        return m, e

    left, seen = int(seed["raw"]), set()
    for l in logs:
        n, i, h, a, dest, x, j, _ = l
        if (n, i) == (start, seed["index"]) and j != seed["log"] and x:
            raise ValueError("shared seed transaction")
        if (n, i) <= (start, seed["index"]) or not x:
            continue
        require(a != dest, "unsupported self-transfer")
        if dest == wallet:
            deposits += x
            continue
        gross += x
        if not left:
            continue
        m, c = matched(l, 1)
        seen.add((h, j))
        require(int(c["assigned"]) == min(x, left), "first allocation")
        left -= int(c["assigned"])
        direct, _ = receipt(tape, rpc, l, asset)
        if direct and "swapOutput" not in m:
            assigned[dest].append(c)
            carriers[dest] += int(c["assigned"])
    require({k for k, m in reported.items() if m["from"] == wallet} == seen, "extra root debit")
    choices = recipients(carriers, seed, r, max_recipients=max_recipients)
    branches = []
    for w in choices:
        lots = assigned[w]
        first = lots[0]["block"]
        history = compare(rows, rpc, w, asset, start, end, first, cutoff)
        for c in lots:
            require(sum(binding(c, l) for l in history) == 1, "missing credit")
        payments, excluded, extra, debits = [], [], 0, set()
        for l in history:
            n, i, h, a, dest, x, j, _ = l
            if not x:
                continue
            if dest == w and a != w:
                if not any(binding(c, l) for c in lots):
                    extra += x
                continue
            if (n, i) < order(lots[0])[:2]:
                continue
            direct, fee = receipt(tape, rpc, l, asset)
            debits.add((h, j))
            if not direct or dest == wallet:
                if (h, j) in reported:
                    m, _ = matched(l, 2)
                    require(m["confidence"] == "Probable" or "swapOutput" not in m, "conversion tier")
                item = dict(tx=h, log=j, raw=str(x))
                if isolate_unclassified:
                    item.update(block=n, index=i)
                excluded.append(item)
                continue
            m, p = matched(l, 2)
            require("swapOutput" not in m, "unsupported conversion")
            payments.append(dict(event(m), feeWei=fee, tier=p["tier"]))
        require({k for k, m in reported.items() if m["from"] == w} <= debits, "extra debit")
        state = "unsupported" if excluded else "checked"
        b = branch(w, lots, payments, extra, excluded, state,
                   isolate_unclassified=isolate_unclassified, max_events=max_events)
        if not excluded:
            for p in payments:
                require(number(reported[identity(p)]["amount"]) == int(p["allocated"]), "second allocation")
        branches.append(b)
    return branches, gross, deposits, cutoff, number(header["timestamp"])


def bnb(root, work, r, report_pin):
    import prepare_token
    folder = root/"evidence"
    target = work/"replay"
    target.mkdir()
    meta = prepare_token.process(folder, sha(read_input(folder/"capture.json")), target)
    require(meta.get("reportSHA256") == report_pin, "capture disagrees with report")
    plan = meta["reviewedSeed"]
    parents = {identity(event(m)): credit(m) for m in r["movements"]}
    branches = []
    for b in r["continuation"]["branches"]:
        credits = [parents.pop((c["tx"], number(c["location"][4:]))) for c in b["credits"]]
        payments = [dict(event(p), feeWei=p["feeBNBWei"], tier=p["movement"]) for p in b["payments"]]
        excluded = [dict(tx=p["tx"], log=position(p)[2], raw=p["raw"]) for p in b["excluded"]]
        state = ("reviewed-stop" if "reviewed-stop" in b["holds"] else
                 "unsupported" if b["holds"] else "single-index")
        branches.append(branch(b["wallet"], credits, payments, int(b["otherIndexedRaw"]), excluded, state))
    require(not parents, "missing branch")
    d = r["directToken"]
    return branches, number(d["grossDebitRaw"]), number(d["otherIndexedRaw"]), plan["throughHash"], d["cutoffUnix"]


def review(root, files, work, r, bsc, report_pin, *, max_hops=2, max_recipients=4,
           isolate_unclassified=False, provisional=False, max_events=4000):
    require(type(max_hops) is int and 1 <= max_hops <= 16, "hop limit")
    require(type(max_recipients) is int and 1 <= max_recipients <= 64, "recipient limit")
    require(type(max_events) is int and max_events >= 1, "event limit")
    seed = event(r["seed"])
    asset = identifier(r["seed"]["asset"])
    end, chain = r["cutoff"], 56 if bsc else 1
    require(r["version"] == "first-pass-1" and r["chainId"] == chain and r["notice"] == WARNING
            and type(end) is int and seed["block"] <= end < 2**53 and r["seed"]["ok"] is True
            and r["seed"]["confidence"] in ("Probable", "Confirmed"), "report scope")
    if bsc:
        data = bnb(root, work, r, report_pin)
    else:
        hop_ok = (r["maxHops"] == 2) if max_hops == 2 else (1 <= r["maxHops"] <= max_hops)
        require(hop_ok and r["aggregateFloor"] == "1/1000", "review scope")
        data = ethereum(root, files, r, seed, asset, end,
                        max_recipients=max_recipients, isolate_unclassified=isolate_unclassified,
                        provisional=provisional, max_events=max_events)
    branches, gross, extra, cutoff, timestamp = data
    require(0 <= timestamp <= 253402300799 and type(timestamp) is int and identifier(cutoff, 64), "cutoff")
    credits = [e for b in branches for e in b["credits"]]
    payments = [e for b in branches for e in b["payments"]]
    excluded = [e for b in branches for e in b["excluded"]]
    events = [seed]+credits+payments+excluded
    require(len(events) <= max_events and len({identity(e) for e in events}) == len(events)
            and len({b["wallet"] for b in branches}) == len(branches) <= max(64, max_recipients), "event reuse")
    total = sum(int(p["allocated"]) for p in payments)
    unclassified = sum(int(b.get("unclassifiedRaw", "0")) for b in branches)
    principal = int(seed["raw"])
    reviewed = sum(int(c["assigned"]) for c in credits)
    require(total + unclassified <= reviewed <= min(principal, gross) and
            total + unclassified + sum(int(c["remaining"]) for c in credits) == reviewed, "conservation")
    active = any(b["state"] in ("checked", "isolated") for b in branches)
    result = dict(status="partial" if active else "held",
                  reason=None, chainId=chain, seed=seed, seedTier=r["seed"]["confidence"], asset=asset,
                  cutoff=end, blockHash=cutoff, timestamp=timestamp, openingRaw=None, terminalRaw=None,
                  rootGross=str(gross), otherRaw=str(extra), reviewed=str(reviewed), branches=branches,
                  observed=str(sum(int(p["raw"]) for p in payments)), allocated=str(total),
                  unextended=str(principal-total), feesWei=str(sum(int(p["feeWei"]) for p in payments)))
    if isolate_unclassified:
        result["unclassified"] = str(unclassified)
    if provisional:
        result["finality"] = "provisional"
    return result


def build(root, pin, work, stage):
    actual, bsc, files = inputs(root)
    require(actual == pin, "checkpoint mismatch")
    raw = read_input(report_path(root), LIMIT)
    report_pin = sha(raw)
    try:
        result = review(root, files, work, parse(raw), bsc, report_pin)
    except (MissingRecord, KeyError, IndexError):
        result = dict(status="held", reason="missing")
    except (ValueError, TypeError, AttributeError, ArithmeticError, EOFError, RecursionError):
        result = dict(status="held", reason="conflict")
    require(inputs(root)[0] == pin, "checkpoint changed")
    result.update(version="continuation-summary/1", notice=WARNING, packetPin=pin, reportPin=report_pin)
    write(stage/"summary.json", result)
    from packet import inventory
    lines = [WARNING, "", "Review state · "+result["status"], "Checkpoint "+pin]
    if result["reason"]:
        lines.append("Evidence "+result["reason"]+". Amounts unavailable.")
    else:
        lines.extend(["Asset "+result["asset"], "Cutoff block "+str(result["cutoff"]),
                      "Direct sends observed "+result["observed"]+" raw units.",
                      "Onward allocation "+result["allocated"]+" of "+result["seed"]["raw"]+".",
                      "Terminal evidence unavailable. Opening token balance unknown.",
                      "Selected credits leave first. Gross activity does not establish provenance."])
    (stage/"REVIEW.md").write_text("\n".join(lines)+"\n")
    write(stage/"manifest.json", dict(version="continuation-manifest/1", notice=WARNING, packetPin=pin,
                                     status=result["status"], outputs=inventory(stage)))
    return result["status"]
