"""Bounded BNB token review. SQD enumerates, official BSC receipts verify direct debits."""
import re
from collections import defaultdict
from datetime import datetime, timezone
from fractions import Fraction

from anchor import qty, require, validate
from fetch import Missing, Tape
from flow import allocate
from live import stream, TRANSFER
from normalize import address, Book, token
from reporting import make, markdown, write, WARNING


class DirectTape(Tape):
    """Reject changed responses for an exact successful historical request."""
    def index(self, row):
        previous = self.cache.get(row["key"])
        if previous and previous["status"] == 200 and "value" in previous:
            require(row["status"] == 200 and previous["value"] == row.get("value"),
                    "conflicting repeated request")
        super().index(row)


def transfers(logs, asset, wallet, tx, block, index):
    rows = []
    for log in logs:
        if log["address"] != asset or log["topics"][0] != TRANSFER:
            continue
        require(not log.get("removed") and log.get("transactionHash", tx) == tx
                and qty(log.get("transactionIndex", index)) == index, "conflicting log")
        event, = token(log, tx, block, index, True)
        if wallet in (event["from"], event["to"]) and event["raw"]:
            require(event["to"] != event["from"], "unsupported self-transfer")
            rows.append(event)
    require(len({e["location"] for e in rows}) == len(rows), "duplicate transfer")
    return sorted(rows, key=lambda e: e["sequence"])


def observed(t, wallet, asset, start, end, headers):
    events = defaultdict(list)
    seen, slots = set(), set()
    last = None
    for b in stream(t, [wallet], start, end):
        header = b["header"]
        last = qty(header["number"])
        require(re.fullmatch("0x[0-9a-f]{64}", header["hash"]), "invalid indexed block")
        require(headers.setdefault(last, header["hash"]) == header["hash"], "boundary mismatch")
        positions = {}
        for x in b.get("transactions", []):
            i = qty(x["transactionIndex"])
            require(i not in positions, "duplicate transaction position")
            positions[i] = x
        for log in b.get("logs", []):
            if log["address"] != asset or log["topics"][0] != TRANSFER:
                continue
            i, h = qty(log["transactionIndex"]), log["transactionHash"]
            require(re.fullmatch("0x[0-9a-f]{64}", h) and positions[i]["hash"] == h
                    and qty(positions[i]["status"]) == 1, "unbound indexed log")
            loc = qty(log["logIndex"])
            require((last, loc) not in slots and (h, loc) not in seen, "repeated log position")
            slots.add((last, loc))
            seen.add((h, loc))
            for event in transfers([log], asset, wallet, h, last, i):
                events[h].append(event)
    require(last == end, "incomplete interval")
    return events


def receipt(t, h, n):
    requests = [("eth_getTransactionByHash", [h]), ("eth_getTransactionReceipt", [h]),
                ("eth_getBlockByNumber", [hex(n), False])]
    return t.ask("BSC", "", [dict(method=k, params=p, id=i, jsonrpc="2.0")
                             for i, (k, p) in enumerate(requests, 1)])


def review(t, h, wallet, asset, end, *, approved=None):
    def rpc(method, *params):
        return t.rpc(method, *params, host="BSC")

    require(qty(t.rpc("eth_chainId")) == qty(rpc("eth_chainId")) == 56
            and qty(t.rpc("eth_blockNumber")) > end+64, "chain or depth mismatch")
    if approved is not None:
        boundary = rpc("eth_getBlockByNumber", hex(end), False)
        require(qty(boundary["number"]) == end and boundary["hash"] == approved["throughHash"]
                and 0 < qty(boundary["timestamp"]) <= t.as_of - 7*86400, "cutoff mismatch")
        t.stage = "seed"
    tx = rpc("eth_getTransactionByHash", h)
    if approved is not None:
        require(tx["hash"] == h and qty(tx["blockNumber"]) == approved["block"]
                and qty(tx["transactionIndex"]) == approved["index"]
                and tx["blockHash"] == approved["blockHash"], "seed position mismatch")
    rec = rpc("eth_getTransactionReceipt", h)
    # A prior general lookup can have a null receipt. Never discard a positive
    # observation that disagrees with the official receipt or transaction.
    for method, value in (("eth_getTransactionByHash", tx), ("eth_getTransactionReceipt", rec)):
        q = dict(method=method, params=[h], id=1, jsonrpc="2.0")
        if t.cached("dRPC", "", q):
            try:
                other = t.rpc(method, h)
            except Missing:
                continue
            require(other == value, "conflicting seed evidence")
    n = qty(tx["blockNumber"])
    require(tx["hash"] == h and 0 < n <= end <= n+100000, "seed or range mismatch")
    first, last = (rpc("eth_getBlockByNumber", hex(b), False) for b in (n, end))
    _, i = validate(tx, rec, first)
    require(qty(last["number"]) == end and re.fullmatch("0x[0-9a-f]{64}", last["hash"])
            and 0 < qty(first["timestamp"]) <= qty(last["timestamp"])
            <= datetime.now(timezone.utc).timestamp()-7*86400, "historical cutoff required")
    seed_rows = transfers(rec["logs"], asset, wallet, h, n, i)
    if approved is not None:
        require(seed_rows, "selected asset or recipient missing")
    require(len(seed_rows) == 1 and seed_rows[0]["to"] == wallet, "ambiguous seed")
    seed = seed_rows[0]
    if approved is not None:
        require(seed["location"] == "log:"+str(approved["logIndex"]), "seed log mismatch")
        require(seed["from"] == approved["sender"] and str(seed["raw"]) == approved["raw"],
                "seed transfer mismatch")
        require(datetime.fromtimestamp(qty(first["timestamp"]), timezone.utc).date().isoformat()
                <= approved["publishedDay"], "publication predates credit")
        t.stage = "history"
    headers = {n: first["hash"]}
    require(headers.setdefault(end, last["hash"]) == last["hash"], "header conflict")
    records = observed(t, wallet, asset, n, end, headers)
    require(records.get(h) == seed_rows, "indexed credit mismatch")
    if approved is not None:
        t.stage = "payments"
    verified, book = [seed], Book()
    checked, fees, incoming = 0, 0, []
    for key, rows in records.items():
        rows.sort(key=lambda e: e["sequence"])
        e = rows[0]
        pos = e["block"], e["index"]
        require(all((r["block"], r["index"]) == pos for r in rows), "transaction moved")
        if key == h or pos <= (n, i):
            continue
        incoming.extend(r for r in rows if r["to"] == wallet)
        if not any(r["from"] == wallet for r in rows):
            continue
        payment, result, header = receipt(t, key, pos[0])
        require(payment["hash"] == key and validate(payment, result, header) == pos
                and headers[pos[0]] == header["hash"], "payment position mismatch")
        require(transfers(result["logs"], asset, wallet, key, *pos) == rows,
                "payment log disagreement")
        checked += 1
        if approved is not None:
            t.checked = checked
        if payment["from"] == wallet:
            fees += qty(result["gasUsed"]) * qty(result["effectiveGasPrice"])
        verified.extend(r for r in rows if r["from"] == wallet)
    # Both sides have been compared by chain, block, position, hash and exact log.
    for source in ("SQD", "BSC"):
        book.add(verified, source)
    require(not book.issues, "conflicting observations")
    events = book.events()
    ledger = allocate(seed, events, {wallet}, set(), 1)
    checks = {wallet: dict(nonceMatch=False, code=None, priorWei=None, nonceStart=None,
                           nonceEnd=None, mixed=None, firstBlock=n)}
    covered = [dict(frontier=[wallet], through=end)]
    book.issues.add("Single filtered history. Token balance, account state and later disposition unknown.")
    history = dict(total=t.calls, byProvider=t.counts, budget=t.budget, checkedTransactions=checked,
                   sqdThrough=end, reason=None,
                   note="SQD wallet stream and official BSC seed and payment receipts. "
                        "One hop only. Service coverage unknown. Recorded calls include prior lookups.")
    run = book, ledger, checks, {}, {}, {wallet}, covered
    report = make(seed, end, 1, Fraction(0), run, history)
    report.update(chainId=56, network=t.net.name)
    report["method"] = ("Selected units leave first, capped at the observed credit. Other credits are "
                        "excluded. Transfer agreement cannot establish asset provenance. "
                        "Network fees are separate and cover checked debits sent by this wallet only.")
    gross = sum(r["raw"] for r in verified[1:])
    spent = sum(r["amount"] for r in ledger["flows"])
    details = dict(status="partial", selectedRaw=str(seed["raw"]), allocatedRaw=str(spent),
                   unallocatedRaw=str(seed["raw"]-spent), grossDebitRaw=str(gross),
                   outsidePrincipalRaw=str(gross-spent), otherIndexedCredits=len(incoming),
                   otherIndexedRaw=str(sum(r["raw"] for r in incoming)), paidBNBWei=str(fees),
                   positiveDebits=len(verified)-1, cutoffUnix=qty(last["timestamp"]), terminalShare=None)
    details["unverifiedIncoming"] = [
        dict(tx=r["tx"], block=r["block"], index=r["index"], location=r["location"], raw=str(r["raw"]))
        for r in incoming]
    report["directToken"] = details
    return report


def execute(a):
    require(a.chain == 56 and a.tx and re.fullmatch("0x[0-9a-f]{64}", a.tx)
            and address(a.recipient) and a.asset and len(a.asset) == 1 and address(a.asset[0])
            and a.live != a.out and a.through and a.through > 0 and a.hops == 1 and 1 <= a.budget <= 5000
            and not any((a.incident, a.block, a.history_only, a.pools, a.bridge, a.native_bridge,
                         a.index_fallback, a.token_debits, a.paired_debits)), "invalid BNB token options")
    require(not a.live or not a.live.exists(), "choose a fresh tape")
    t = None
    try:
        t = DirectTape(a.live or a.replay, bool(a.live), a.budget, 56)
        require(t.calls <= a.budget, "recorded attempts exceed budget")
        report = review(t, a.tx, a.recipient, a.asset[0], a.through)
    except (Missing, ValueError, TypeError, KeyError, IndexError, AttributeError) as exc:
        reason = str(exc) if isinstance(exc, (ValueError, Missing)) else "missing or malformed evidence"
        a.out.mkdir(parents=True)
        write(a.out/"held.json", dict(notice=WARNING, status="held", attempts=t.calls if t else None,
                                     chainId=56, cutoff=a.through, reason=reason))
        print("Held", reason)
        return 2
    a.out.mkdir(parents=True)
    d = report["directToken"]
    export(a.out, report)
    print({k: v for k, v in d.items() if k != "unverifiedIncoming"})
    return 2


def export(out, report):
    write(out/"report.json", report)
    d = report["directToken"]
    (out/"report.md").write_text(markdown(report) + "\n## Partial direct token coverage\n\n"
        f"Gross {d['grossDebitRaw']} raw units. Allocated {d['allocatedRaw']}. "
        f"Outside principal {d['outsidePrincipalRaw']}. Unallocated {d['unallocatedRaw']}. "
        f"Other indexed credits {d['otherIndexedRaw']}. Network fees {d['paidBNBWei']} BNB wei.\n")
