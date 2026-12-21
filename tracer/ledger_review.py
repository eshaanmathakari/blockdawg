"""Supplement the checked Ethereum graph with gross wallet and direct event evidence."""
import argparse
from collections import Counter, defaultdict
import re

from anchor import resolve_path, validate
from base_packet import stream
from check_graph import History
from fetch import digest, encode
from handoff import exact, read_input
from reconcile import LIMIT, TRANSFER, load, number, parse, require, token
from reporting import WARNING, write

STATES = ("matched", "missing", "conflicting", "not-checked")
TX = r"0x[0-9a-f]{64}"
SCOPE = ("Gross ETH balances in wei. A match cannot rule out offsetting omissions. "
         "Event checks cover observed records only and establish neither allocation, "
         "ownership nor a terminal destination.")


class Gap(Exception):
    pass


def answer(history, method, *params):
    values = history.answers.get((method, params), [])
    valid = [v for v in values if v is not None and not (isinstance(v, dict) and "error" in v)]
    if not valid:
        raise Gap()
    require(all(encode(v) == encode(valid[0]) for v in valid), "conflicting copies")
    return valid[0]


def lookup(history, h, block, index):
    tx = answer(history, "eth_getTransactionByHash", h)
    receipt = answer(history, "eth_getTransactionReceipt", h)
    header = history.blocks[block]["header"]
    for item in history.answers.get(("eth_getBlockByNumber", (hex(block), False)), []):
        if item is not None and "error" not in item:
            require(item["hash"] == header["hash"] and number(item["number"]) == block,
                    "header disagreement")
    n, indexed = history.index[h]
    require(n == block and number(indexed["transactionIndex"]) == index and
            all(tx[k] == indexed[k] for k in ("from", "to")) and
            number(tx["value"]) == number(indexed["value"]), "indexed transaction")
    require(tx["hash"] == h and validate(tx, receipt, header) == (block, index), "execution identity")
    return tx, receipt, header


def corroborate(history, facts, requested):
    h, block, index, location, asset, src, dest, raw = facts
    row = dict(tx=h, block=block, index=index, location=location, asset=asset,
               sender=src, receiver=dest, raw=str(raw))
    if h not in requested:
        return dict(row, state="not-checked")
    try:
        tx, receipt, header = lookup(history, h, block, index)
        if asset == "ETH":
            # Legacy projections may omit blockHash and null action fields.
            # Validate every supplied path against the same receipt and indexed block.
            copies = history.answers.get(("trace_transaction", (h,)), [])
            if not copies:
                raise Gap()
            for traces in copies:
                if not traces:
                    raise Gap()
                hit = resolve_path(tx, receipt, header, traces, dest, "dRPC", 1)
                require((hit["from"], hit["location"], hit["raw"]) == (src, location, raw),
                        "internal identity")
        else:
            logs = [l for l in receipt["logs"] if "log:"+str(number(l["logIndex"])) == location]
            require(len(logs) == 1 and token(logs[0]) == (asset, src, dest, raw), "Transfer identity")
            # The projected receipt may omit redundant log fields. Check any that survive.
            log = logs[0]
            require(log.get("transactionHash", h) == h and log.get("blockHash", header["hash"]) == header["hash"]
                    and number(log.get("blockNumber", block)) == block
                    and number(log.get("transactionIndex", index)) == index, "foreign receipt log")
    except Gap:
        return dict(row, state="missing")
    except (ValueError, LookupError, TypeError, AttributeError):
        return dict(row, state="conflicting")
    return dict(row, state="matched")


def candidates(history, wallets):
    """Use the same indexed transactions as the graph. Never pair transfers on value alone."""
    seen = {}
    for n, block in sorted(history.blocks.items()):
        txs = {number(t["transactionIndex"]): t for t in block["transactions"]}
        require(len(txs) == len(block["transactions"]), "duplicate position")
        for kind in ("traces", "logs"):
            for x in block[kind]:
                index = number(x["transactionIndex"])
                t = txs[index]
                h = t["hash"]
                if number(t["status"]) != 1:
                    continue
                if kind == "logs":
                    if len(x["topics"]) != 3 or x["topics"][0] != TRANSFER:
                        continue
                    require(h == x["transactionHash"], "foreign log")
                    asset, src, dest, raw = token(x)
                    require(re.fullmatch("0x[a-f0-9]{40}", asset), "token contract")
                    loc = "log:"+str(number(x["logIndex"]))
                else:
                    a = x.get("action") or {}
                    path = x["traceAddress"]
                    if not path or x.get("error") or a.get("callType", a.get("type")) != "call":
                        continue
                    asset, src, dest = "ETH", a["from"], a["to"]
                    raw = number(a["value"])
                    loc = "trace:"+".".join(str(number(i)) for i in path)
                if (not raw and asset == "ETH") or not wallets.intersection((src, dest)):
                    continue
                require(all(re.fullmatch("0x[a-f0-9]{40}", a) for a in (src, dest))
                        and re.fullmatch(TX, h), "invalid party or transaction")
                item = (h, n, index, loc, asset, src, dest, raw)
                require(seen.setdefault((h, loc), item) == item, "inconsistent indexed event")
                require(len(seen) <= 20000, "event limit")
    return sorted(seen.values(), key=lambda f: (f[1], f[2], f[3]))


def wallet_starts(report):
    starts = {}
    for origin in report["originDetails"]:
        for addr, node in origin["nodes"].items():
            checks = node["checks"]
            if checks and checks["code"] is False and checks.get("nonceMatch"):
                n = number(node["firstBlock"])
                starts[addr] = min(starts.get(addr, n), n)
    return starts


def coverage(rows, start, end):
    """Demand contiguous sender, recipient and internal call filters for gross comparisons."""
    periods = defaultdict(list)
    for row in rows:
        if row["provider"] != "SQD" or row["status"] != 200 or not row.get("payload") or not row.get("value"):
            continue
        if row["url"] != "https://portal.sqd.dev/datasets/ethereum-mainnet/stream":
            continue
        q = row["payload"]
        sets = []
        for key, field in (("transactions", "from"), ("transactions", "to"),
                           ("traces", "callFrom"), ("traces", "callTo")):
            sets.append({a for f in q.get(key, []) if set(f) <= {field, "transaction"}
                         for a in f.get(field, [])})
        first = number(q["fromBlock"])
        last = first-1
        for b in row["value"]:
            n = number(b["header"]["number"])
            require(last < n <= number(q["toBlock"]), "index ordering")
            last = n
        for a in set.intersection(*sets):
            periods[a].append((first, last))
    covered = set()
    for a, windows in periods.items():
        cursor = start
        for left, right in sorted(windows):
            if left <= cursor:
                cursor = max(cursor, right+1)
        if cursor > end:
            covered.add(a)
    return covered


def balances(history, starts, end, covered, internal):
    amounts = defaultdict(Counter)
    blocked = {}
    for n, t in history.index.values():
        src, dest = t["from"], t.get("to")
        for a in {src, dest}:
            if a not in starts or n < starts[a]:
                continue
            if a == src:
                amounts[a]["fees"] += number(t["gasUsed"])*number(t["effectiveGasPrice"])
            if number(t["status"]) == 1:
                amounts[a]["external"] += number(t["value"])*(int(a == dest)-int(a == src))
    for event in internal:
        src, dest = event["sender"], event["receiver"]
        for a in {src, dest}:
            if a not in starts or event["block"] < starts[a]:
                continue
            if event["state"] != "matched":
                blocked[a] = "missing"
            else:
                amounts[a]["internal"] += int(event["raw"])*(int(a == dest)-int(a == src))
    result = []
    for a, first in sorted(starts.items()):
        f = amounts[a]
        row = dict(wallet=a, firstBlock=first, externalNet=str(f["external"]),
                   internalNet=str(f["internal"]), fees=str(f["fees"]),
                   opening=None, closing=None, delta=None)
        try:
            for name, n in (("opening", first-1), ("closing", end)):
                row[name] = str(number(answer(history, "eth_getBalance", a, hex(n))))
            if a not in covered or a in blocked:
                raise Gap()
            expected = int(row["opening"])+f["external"]+f["internal"]-f["fees"]
            row["delta"] = str(int(row["closing"])-expected)
            state = "matched" if row["delta"] == "0" else "conflicting"
        except Gap:
            state = "missing"
        except (TypeError, ValueError):
            state = "conflicting"
        result.append(dict(row, state=state))
    return result


def evaluate(history, starts, covered, requested, warnings):
    events = [corroborate(history, f, requested) for f in candidates(history, set(starts))]
    require(requested <= {e["tx"] for e in events}, "requested transaction outside observed events")
    internal = [e for e in events if e["asset"] == "ETH"]
    groups = dict(balances=balances(history, starts, history.end, covered, internal),
                  internal=internal, tokens=[e for e in events if e["asset"] != "ETH"])
    counts = {}
    for name, rows in groups.items():
        tally = Counter(e["state"] for e in rows)
        counts[name] = {state: tally[state] for state in STATES}
    states = {e["state"] for rows in groups.values() for e in rows}
    status = ("held" if "conflicting" in states else "partial" if warnings or not starts or
              states-{"matched"} else "reconciled")
    return dict(version="ethereum-ledger/1", chainId=1, notice=WARNING, cutoff=history.end,
                scope=SCOPE, status=status, providerIssues=warnings, counts=counts, **groups)


def review(folder, work, options, children):
    exact(options, "pins requested", "ledger options")
    pins, requested = options["pins"], options["requested"]
    require(type(pins) is list and len(pins) <= 2000 and type(requested) is list and
            len(requested) <= 20000 and all(re.fullmatch(TX, h) for h in requested)
            and len(set(requested)) == len(requested), "ledger limits")
    extra = []
    if pins:
        children(folder, {f"{i:05d}.gz" for i in range(1, len(pins)+1)})
        for r in stream(folder, pins):
            require(r["provider"] == "dRPC" and r["url"] == "https://eth.drpc.org"
                    and r["key"] == digest(encode([r["url"], r["payload"]])), "supplemental RPC source")
            q = r["payload"]
            batch = q if isinstance(q, list) else [q]
            require(1 <= len(batch) <= 3 and all(x["method"] in {
                "eth_getBalance", "eth_getTransactionByHash", "eth_getTransactionReceipt",
                "eth_getBlockByNumber", "trace_transaction"} for x in batch), "unexpected supplemental read")
            extra.append(r)
    _, data = load(argparse.Namespace(manifest=work/"scope.json", tape=work/"history",
                                      registry=None, events=None, labels=None))
    doc = data["manifest"]
    report = parse(read_input(work/"incident.json", LIMIT))
    start = min(c["block"] for c in doc["credits"])
    history = History(data["history"]+extra, start, doc["cutoff"])
    return evaluate(history, wallet_starts(report), coverage(data["history"], start, doc["cutoff"]),
                    set(requested), len(report["issues"]))


def summary(result):
    lines = ["### Ethereum ledger checks", "", SCOPE, "",
             "| Evidence | Matched | Missing | Conflicting | Not checked |",
             "|---|---:|---:|---:|---:|"]
    for name, counts in result["counts"].items():
        lines.append("| "+name.title()+" | "+" | ".join(str(counts[s]) for s in STATES)+" |")
    lines.extend(["", f'Provider issues in trace: {result["providerIssues"]}.',
                  "See check/ledger.json for individual records. Unchecked events remain unknown.", ""])
    return "\n".join(lines)
