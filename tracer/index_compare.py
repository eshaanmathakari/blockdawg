"""Compare two bounded Ethereum indexes. Never infer an execution path from an explorer ID."""
import re
from collections import Counter, defaultdict
from urllib.parse import parse_qs, urlencode

from anchor import resolve_path, validate
from check_graph import History
from fetch import encode
from handoff import sha
import ledger_review as ledger
from networks import hosts
from reconcile import number, require, token, topic, TRANSFER
from reporting import WARNING

ACTIONS = {"tokentx": "tokens", "txlistinternal": "internal"}
DIRECTIONS = ("incoming", "outgoing")
STATES = ("matched", "sqd-only", "routescan-only", "conflicting", "ambiguous", "unpositioned", "unknown")
NOTE = ("Counts are wallet-direction observations, never sums of principal. A self-transfer appears "
        "in both directions. Index agreement cannot prove complete history, separate upstreams, "
        "token economics, control or coin provenance.")
INVALID = (ValueError, TypeError, LookupError, AttributeError)


def request(row, provider, url):
    return (row["provider"] == provider and row["url"] == url and row["status"] == 200
            and row["key"] == sha(encode([url, row["payload"]])) and type(row.get("value")) is list)


def through(intervals, start, end):
    last = start-1
    for left, right in sorted(intervals):
        if left <= last:
            return None
        if left != last+1 or not left <= right <= end:
            break
        last = right
    return last if last >= start else None


def sqd_filters(q, wallets):
    """Recognize the standard stream projections separately for each direction."""
    fields = q.get("fields", {})
    if q.get("type") != "evm" or not set(q) <= {
            "type", "fromBlock", "toBlock", "fields", "transactions", "logs", "traces"}:
        return
    for section, names in (("transaction", "transactionIndex hash status"), ("block", "hash number")):
        if not all(fields.get(section, {}).get(k) is True for k in names.split()):
            return
    for kind, section, names, keys in (
        ("internal", "trace", "transactionIndex traceAddress type callType callFrom callTo callValue error",
         ("callTo", "callFrom")),
        ("tokens", "log", "address topics data transactionHash transactionIndex logIndex", ("topic2", "topic1")),
    ):
        if not all(fields.get(section, {}).get(k) is True for k in names.split()):
            continue
        for direction, key in zip(DIRECTIONS, keys):
            for f in q.get(section+"s", []):
                expected = {"transaction": True, key: f.get(key)}
                if kind == "tokens":
                    expected["topic0"] = [TRANSFER]
                if f != expected or type(f[key]) is not list:
                    continue
                values = set(f[key])
                for wallet in wallets:
                    if (topic(wallet) if kind == "tokens" else wallet) in values:
                        yield wallet, kind, direction


def fact(tx, block, index, location, asset, sender, receiver, amount):
    return dict(tx=tx, block=block, index=index, location=location, asset=asset,
                sender=sender, receiver=receiver, raw=str(amount))


def groups(event, kind):
    yield event["receiver"], kind, "incoming"
    yield event["sender"], kind, "outgoing"


def streams(rows, wallets, start, end, ranges, problems, left):
    url = hosts(1)["SQD"]+"/ethereum-mainnet/stream"
    for row in rows:
        if not request(row, "SQD", url) or not row["payload"] or not row["value"]:
            continue
        q = row["payload"]
        try:
            keys = set(sqd_filters(q, wallets))
        except INVALID:
            continue
        if not keys:
            continue
        try:
            first, cap = number(q["fromBlock"]), number(q["toBlock"])
            require(start <= first <= cap <= end, "stream outside observation")
            last = first-1
            invalid = set()
            for block in row["value"]:
                n = number(block["header"]["number"])
                require(type(block["header"]["number"]) is int and last < n <= cap, "stream order")
                last = n
                for kind in ACTIONS.values():
                    field, loc = ("logs", "logIndex") if kind == "tokens" else ("traces", "traceAddress")
                    seen = set()
                    for item in block.get(field, []):
                        identity = ((number(item["transactionIndex"]), tuple(number(i) for i in item[loc]))
                                    if kind == "internal" else number(item[loc]))
                        if identity in seen:
                            invalid.add(kind)
                        seen.add(identity)
            for key in keys:
                if key[1] in invalid:
                    problems[key].add("duplicate-stream-position")
            # Exclude seed lookups and incidental records outside the corresponding filter.
            for values in ledger.candidates(History([row], start, end), wallets):
                event = fact(*values)
                kind = "internal" if event["asset"] == "ETH" else "tokens"
                for key in groups(event, kind):
                    if key in keys and kind not in invalid:
                        left[key].append(event)
            for key in keys:
                ranges[key].append((first, last))
        except INVALID:
            for key in keys:
                problems[key].add("invalid-stream")


def account_event(item, kind, wallet, first, last):
    h = item["hash"]
    n = number(item["blockNumber"])
    src, dst = item["from"], item["to"]
    require(first <= n <= last and wallet in (src, dst) and re.fullmatch(ledger.TX, h),
            "outside account scope")
    asset, loc = "ETH", None
    qty = number(item["value"])
    index = number(item["transactionIndex"]) if item.get("transactionIndex") is not None else None
    if kind == "internal":
        require(item.get("isError") in ("0", "1"), "unknown execution")
        if item["isError"] == "1" or not qty:
            return None
        require(item["type"] == "call", "unsupported value operation")
    else:
        asset = item["contractAddress"]
        if item.get("logIndex") is not None:
            loc = "log:"+str(number(item["logIndex"]))
    require(all(re.fullmatch("0x[a-f0-9]{40}", s) for s in (src, dst))
            and (kind == "internal" or re.fullmatch("0x[a-f0-9]{40}", asset)), "invalid parties")
    return fact(h, n, index, loc, asset, src, dst, qty)


def accounts(rows, wallets, start, end, ranges, problems, right):
    base = hosts(1)["Routescan"]+"?"
    pages = defaultdict(dict)
    for row in rows:
        if row["provider"] != "Routescan" or not row["url"].startswith(base) or row["status"] != 200:
            continue
        q = parse_qs(row["url"][len(base):])
        action, wallet = q.get("action", [None])[0], q.get("address", [None])[0]
        if action not in ACTIONS or wallet not in wallets:
            continue
        kind = ACTIONS[action]
        try:
            first, last, page = (number(q[k][0]) for k in ("startblock", "endblock", "page"))
            args = dict(module="account", action=action, address=wallet, startblock=first, endblock=last,
                        page=page, offset=10000, sort="asc")
            require(request(row, "Routescan", base+urlencode(args)) and row["payload"] is None
                    and start <= first <= last <= end and page >= 1 and len(row["value"]) <= 10000,
                    "unrecognized account query")
            table = pages[wallet, kind, first, last]
            require(page not in table, "repeated page")
            table[page] = row["value"]
        except INVALID:
            for direction in DIRECTIONS:
                problems[wallet, kind, direction].add("invalid-or-duplicate-page")
    for (wallet, kind, first, last), table in pages.items():
        complete, previous = True, first
        for i, page in enumerate(sorted(table), 1):
            batch = table[page]
            if page != i or (len(batch) < 10000) != (i == len(table)):
                complete = False
            for item in batch:
                try:
                    event = account_event(item, kind, wallet, first, last)
                    n = number(item["blockNumber"])
                    require(previous <= n, "account order")
                    previous = n
                    if event:
                        for key in groups(event, kind):
                            if key[0] == wallet:
                                right[key].append(event)
                except INVALID:
                    complete = False
                    for direction in DIRECTIONS:
                        problems[wallet, kind, direction].add("unsupported-or-invalid-account-row")
        for direction in DIRECTIONS:
            if complete:
                ranges[wallet, kind, direction].append((first, last))
            else:
                problems[wallet, kind, direction].add("unfinished-account-range")


def position(event, h):
    """Resolve an account row only against direct evidence. traceId is never a trace path."""
    txid, n = event["tx"], event["block"]
    if event["location"] is not None and event["index"] is not None:
        return "indexed"
    try:
        tx = ledger.answer(h, "eth_getTransactionByHash", txid)
        receipt = ledger.answer(h, "eth_getTransactionReceipt", txid)
        header = (h.blocks[n]["header"] if n in h.blocks else
                  ledger.answer(h, "eth_getBlockByNumber", hex(n), False))
        for extra in h.answers.get(("eth_getBlockByNumber", (hex(n), False)), []):
            if extra and "error" not in extra:
                require(extra["hash"] == header["hash"] and number(extra["number"]) == n,
                        "disputed header")
        height, index = validate(tx, receipt, header)
        require(tx["hash"] == txid and height == n and event["index"] in (None, index), "position conflict")
        if event["asset"] == "ETH":
            paths = h.answers.get(("trace_transaction", (txid,)), [])
            if not paths or not all(paths):
                raise ledger.Gap()
            hits = []
            for path in paths:
                try:
                    hit = resolve_path(tx, receipt, header, path, event["receiver"], "dRPC", 1)
                except INVALID:
                    return "ambiguous"
                require((hit["from"], str(hit["raw"])) == (event["sender"], event["raw"])
                        and hit["execution"]["recordType"] == "call", "credit disagreement")
                hits.append(hit["location"])
            require(len(set(hits)) == 1, "trace disagreement")
            location = hits[0]
        else:
            target = (event["asset"], event["sender"], event["receiver"], int(event["raw"]))
            logs = [l for l in receipt["logs"] if len(l["topics"]) == 3 and l["topics"][0] == TRANSFER
                    and token(l) == target]
            if len(logs) > 1:
                return "ambiguous"
            require(len(logs) == 1, "no corresponding transfer")
            log = logs[0]
            loc = number(log["logIndex"])
            require(sum(number(l["logIndex"]) == loc for l in receipt["logs"]) == 1
                    and log.get("removed", False) is False
                    and log.get("transactionHash", txid) == txid
                    and log.get("blockHash", header["hash"]) == header["hash"]
                    and number(log.get("transactionIndex", index)) == index
                    and number(log.get("blockNumber", n)) == n, "ambiguous receipt")
            location = "log:"+str(loc)
            require(event["location"] in (None, location), "log conflict")
        event.update(location=location, index=index)
        return "rpc"
    except ledger.Gap:
        return "unpositioned"
    except INVALID:
        return "conflicting"


def compare_events(h, left, right, covered):
    """One-to-one at exact positions only. Keep every row of any unresolved group."""
    by_tx = defaultdict(lambda: ([], []))
    for side, rows in enumerate((left, right)):
        for event in rows:
            by_tx[event["tx"]][side].append(event)
    for tx, (a, b) in sorted(by_tx.items()):
        other = [dict(x) for x in b]
        bases = [position(e, h) for e in other]

        def emit(state, first, second, evidence):
            if not covered and state in ("sqd-only", "routescan-only"):
                state = "unknown"
            return dict(tx=tx, state=state, sqd=first, routescan=second, positionBasis=evidence)

        # A disproven account position cannot erase a separately resolved sibling.
        if "conflicting" in bases and any(x in ("rpc", "indexed") for x in bases):
            rejected = [event for event, basis in zip(other, bases) if basis == "conflicting"]
            yield emit("conflicting", [], rejected, ["conflicting"]*len(rejected))
            other = [event for event, basis in zip(other, bases) if basis != "conflicting"]
            bases = [basis for basis in bases if basis != "conflicting"]
        if any(x in ("unpositioned", "ambiguous", "conflicting") for x in bases):
            if "conflicting" in bases:
                state = "conflicting"
            elif not a:
                state = "routescan-only"
            elif "ambiguous" in bases or max(len(a), len(other)) > 1:
                state = "ambiguous"
            elif any(v is not None and a[0][k] != v for k, v in other[0].items()):
                state = "conflicting"
            else:
                state = "unpositioned"
            yield emit(state, a, other, bases)
            continue
        locations = defaultdict(lambda: ([], [], []))
        for event in a:
            locations[event["location"]][0].append(event)
        for event, source in zip(other, bases):
            cell = locations[event["location"]]
            cell[1].append(event)
            cell[2].append(source)
        for first, second, evidence in locations.values():
            if max(len(first), len(second)) > 1:
                state = "ambiguous"
            elif not first or not second:
                state = "sqd-only" if first else "routescan-only"
            else:
                state = "matched" if first == second else "conflicting"
            yield emit(state, first, second, evidence)


def compare(rows, history, starts):
    """Assess enumeration independently from gross balances or allocation confidence."""
    start, end = history.start, history.end
    wallets = set(starts)
    sq, rs, left, right = (defaultdict(list) for _ in range(4))
    problems = defaultdict(set)
    streams(rows, wallets, start, end, sq, problems, left)
    accounts(rows, wallets, start, end, rs, problems, right)
    sections = []
    totals = Counter()
    unknown = 0
    for wallet in sorted(wallets):
        for kind in ACTIONS.values():
            for direction in DIRECTIONS:
                k = wallet, kind, direction
                a, b = through(sq[k], start, end), through(rs[k], start, end)
                covered = a == b == end and not problems[k]
                unknown += int(not covered)
                events = list(compare_events(history, left[k], right[k], covered))
                counts = Counter(item["state"] for item in events)
                totals.update(counts)
                sections.append(dict(wallet=wallet, kind=kind, direction=direction,
                                     rangeStatus="observed" if covered else "unknown",
                                     sqdThrough=a, routescanThrough=b, problems=sorted(problems[k]),
                                     sqdRows=len(left[k]), routescanRows=len(right[k]),
                                     counts=dict(counts), comparisons=events))
    status = ("held" if any(totals[s] for s in ("conflicting", "sqd-only", "routescan-only"))
              else "partial" if not wallets or unknown or any(totals[s] for s in
                  ("unpositioned", "ambiguous", "unknown")) else "compared")
    return dict(version="ethereum-index-comparison/1", notice=WARNING, scope=NOTE,
                chainId=1, start=start, cutoff=end, wallets=len(wallets), unknownRanges=unknown,
                counts={s: totals[s] for s in STATES}, status=status, sections=sections)


def attach(root, rows, history, starts, detail):
    report = compare(rows, history, starts)
    report.update(ledgerPin=detail["ledgerPin"], resultPin=detail["resultPin"])
    raw = encode(report)
    require(len(raw) <= 32_000_000, "comparison size limit")
    (root/"indexes.json").write_bytes(raw)
    if report["status"] == "held":
        detail["status"] = "held"
    elif report["status"] == "partial" and detail["status"] == "reconciled":
        detail["status"] = "partial"
    detail["indexes"] = dict(status=report["status"], unknownRanges=report["unknownRanges"],
                             counts=report["counts"], sha256=sha(raw))
    if report["status"] == "held":
        detail["stop"] = detail["stop"] or "index-disagreement"
    elif report["status"] == "partial":
        detail["stop"] = detail["stop"] or "index-coverage-unknown"
    lines = ["", "### Historical index comparison · "+report["status"], "", NOTE, "",
             f'Blocks {history.start} through {history.end}. Expanded plain wallets only. '
             'An observed range requires both sets of filters and page boundaries. '
             'Zero rows never certify absence. See indexes.json for positions and disagreements.', "",
             "| Scope | Direction | Unknown ranges | SQD rows | Routescan rows | "+" | ".join(STATES)+" |",
             "|---|---|"+"---:|"*(3+len(STATES))]
    for kind in ACTIONS.values():
        for direction in DIRECTIONS:
            parts = [s for s in report["sections"] if s["kind"] == kind and s["direction"] == direction]
            values = [sum(s["rangeStatus"] == "unknown" for s in parts)]
            values += [sum(s[k] for s in parts) for k in ("sqdRows", "routescanRows")]
            values += [sum(s["counts"].get(k, 0) for s in parts) for k in STATES]
            lines.append(f"| {kind} | {direction} | "+" | ".join(map(str, values))+" |")
    return "\n".join(lines)+"\n"
