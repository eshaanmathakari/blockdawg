"""Ordered historical withdrawal observations. No balance, fee or capacity authority."""
import re
from collections import Counter

from exchange_check import validate_traces, words
from native_return import WITHDRAWAL, surviving
from normalize import address
from reconcile import flow, location, number, one, require, topic
from reporting import WARNING

VERSION = "ordered-withdrawals/1"


def requested(plan):
    if "withdrawals" not in plan:
        return False
    require(plan["version"] in ("intake-packet/4", "saved-capacity/1")
            and plan["withdrawals"] == VERSION, "unsupported withdrawal observation")
    return True


def pair(chain, receipt, wrapper, receiver, credits):
    """Join by ordinal only after caller has checked event provenance and call ancestry."""
    h, bh = receipt["transactionHash"], receipt["blockHash"]
    height, position = number(receipt["blockNumber"]), number(receipt["transactionIndex"])
    require(type(chain) is int and chain in (1, 8453) and number(receipt["status"]) == 1
            and all(re.fullmatch("0x[a-f0-9]{64}", x) for x in (h, bh)), "receipt identity")
    require(wrapper != receiver and all(address(x) and int(x, 16) for x in (wrapper, receiver)),
            "invalid recipient")
    events = []
    previous = None
    for log in receipt["logs"]:
        j = number(log["logIndex"])
        require(previous is None or j == previous+1, "log order or gap")
        previous = j
        if log["topics"][:1] != [WITHDRAWAL]:
            continue
        require(log["transactionHash"] == h and log["blockHash"] == bh
                and number(log["blockNumber"]) == height and number(log["transactionIndex"]) == position
                and log["removed"] is False, "event identity")
        require(log["address"] == wrapper and log["topics"] == [WITHDRAWAL, topic(receiver)],
                "mixed wrapper or recipient")
        amount, = words(log, 1)
        require(amount > 0, "empty withdrawal")
        events.append((j, amount))
    require(0 < len(events) == len(credits) <= 5000, "missing or extra credit")
    pairs, last = [], ()
    for (index, amount), credit in zip(events, credits, strict=True):
        path = tuple(credit["traceAddress"])
        require(path and all(type(i) is int and i >= 0 for i in path) and path > last
                and (not last or path[:len(last)-1] != last[:-1]), "duplicate, nested or unordered credit")
        require(credit["transactionHash"] == h and credit["blockHash"] == bh
                and number(credit["blockNumber"]) == height and number(credit["transactionPosition"]) == position
                and credit["type"] == "call" and credit["error"] is None
                and credit["action"]["callType"] == "call" and flow(credit["action"]) == (wrapper, receiver, amount),
                "ordered credit mismatch")
        pairs.append(dict(logIndex=index, creditPath=location(credit), rawWei=str(amount)))
        last = path
    return dict(chainId=chain, tx=h, blockHash=bh, block=height, index=position,
                wrapper=wrapper, receiver=receiver, orderedPairs=pairs,
                repeatedAmount=len({v for _, v in events}) != len(events),
                grossWei=str(sum(v for _, v in events)))


def observe(payment, output, record, registry, swap):
    """Called only for a bound historical input receipt, paired order and indexed return."""
    tx, bh = record["transaction"], record["blockHash"]
    require(record["chainId"] == 1 and record["tx"] == payment["tx"] == output["tx"]
            and record["receipt"]["transactionHash"] == payment["tx"]
            and record["receipt"]["blockHash"] == bh, "record identity")
    payer, receiver, wrapper = payment["from"], payment["to"], registry["wrapped"]
    root = dict(payment, raw=0, to=tx["to"])
    paths = validate_traces(record["traces"], root, bh, include_reverts=True)
    require(list(paths) == sorted(paths) and all(type(t["transactionPosition"]) is int and
            type(t["blockNumber"]) is int for t in paths.values()), "invalid path order")
    paths, excluded, static = surviving(paths, payer, bh)
    require(all(not p or t["action"]["from"] != payer for p, t in paths.items()),
            "additional payer debit")
    positive = [(p, t) for p, t in paths.items() if p and t["action"]["callType"] == "call"
                and number(t["action"]["value"])]
    credits = []
    for p, t in positive:
        if t["action"]["from"] != wrapper:
            continue
        parent = paths[p[:-1]]["action"]
        require(p not in static and len(p) >= 2 and parent["callType"] == "call"
                and flow(parent) == (receiver, wrapper, 0), "unbound wrapper credit")
        credits.append(t)
    observed = pair(1, record["receipt"], wrapper, receiver, credits)
    debit = number(payment["location"].split(":")[1])
    require(all(debit < x["logIndex"] < swap for x in observed["orderedPairs"]), "event outside order")
    payout, returned = one(((p, t) for p, t in positive if t["action"]["to"] == payer), "return")
    net = number(output["raw"])
    require(flow(returned["action"]) == (receiver, payer, net) and net > 0, "wrong return")
    require(output["location"] == location(returned)
            or output.get("sources") == {"Routescan": output["location"]}, "conflicting return location")
    require(all(tuple(c["traceAddress"]) < payout and tuple(c["traceAddress"][:-2]) == payout[:-1]
                and c["traceAddress"][-2] < payout[-1] for c in credits), "unbound return order")
    require(any(p and p not in static and p == payout[:len(p)] and t["action"]["callType"] == "call"
                and flow(t["action"]) == (tx["to"], receiver, 0)
                for p, t in paths.items()), "missing executor")
    other = [dict(path=location(t), rawWei=str(number(t["action"]["value"])))
             for p, t in positive if p != payout and t["action"]["from"] != wrapper]
    observed.update(state="ordered", returnPath=location(returned), returnWei=str(net),
                    grossEqualsReturn=int(observed["grossWei"]) == net, otherNativeCalls=other,
                    excludedRevertRoots=excluded, feeAttribution=None, changeAttribution=None)
    return observed


def report(payments, bound):
    """Build after all capacity decisions. Never give a second order the same observations."""
    candidates = [p for p in payments if p["conversion"] and p["conversion"]["asset"] == "ETH"]
    counts = Counter(p["tx"] for p in candidates)
    rows = []
    for p in candidates:
        key = p["tx"], p["location"]
        item = dict(tx=p["tx"], debit=p["location"], chainId=1, state="held", grossWei=None,
                    conversionVerified=p["conversion"]["verified"])
        if counts[p["tx"]] != 1:
            item["reason"] = "ambiguous order"
        elif key not in bound:
            item["reason"] = "receipt or order evidence unavailable"
        else:
            try:
                item.update(observe(*bound[key]))
            except (ValueError, KeyError, TypeError, IndexError, ArithmeticError, AttributeError) as exc:
                known = ("missing or extra credit", "ordered credit mismatch", "unsupported value context",
                         "failed payment or root", "mixed wrapper or recipient", "unbound return order",
                         "unbound wrapper credit", "conflicting return location", "wrong return")
                item["reason"] = str(exc) if str(exc) in known else "incomplete or inconsistent execution"
        rows.append(item)
    ordered = [r for r in rows if r["state"] == "ordered"]
    multiple = [r for r in ordered if len(r["orderedPairs"]) > 1]
    summary = dict(candidates=len(rows), ordered=len(ordered), held=len(rows)-len(ordered),
                   matchedLegs=sum(len(r["orderedPairs"]) for r in ordered), multiple=len(multiple),
                   multipleEqualWithoutExtras=sum(r["grossEqualsReturn"] and not r["otherNativeCalls"]
                                                  for r in multiple))
    return dict(version=VERSION, notice=WARNING, summary=summary, rows=rows,
                method="Ordered agreement only. No credit, fee, change or destination is inferred.")
