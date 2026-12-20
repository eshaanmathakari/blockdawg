"""Historical ETH bridge-entry evidence. Never infer outbound settlement."""
from collections import Counter, defaultdict
from fractions import Fraction
import re

from bridge_reads import DEPOSIT, EntryTape, candidates, collect, registry
from flow import group_edges
from reporting import pct


def quantity(x):
    if not isinstance(x, str) or not re.fullmatch(r"0x(?:0|[1-9a-f][0-9a-f]*)", x):
        raise ValueError("invalid RPC quantity")
    return int(x, 16)


def classify(row, records, policy, chain=1):
    """Check an outer payment and its unique matching event against the same receipt."""
    if (chain != 1 or chain != policy["chainId"] or row["to"] != policy["address"]
            or row["asset"] != "ETH" or row["kind"] != "outer" or row["location"] != "outer"
            or row["ok"] is not True or "swapOutput" in row or int(row["raw"]) <= 0
            or not policy["fromBlock"] <= row["block"] <= policy["toBlock"]):
        return {"result": "outside scope"}
    if not records:
        return {"result": "missing pair"}
    try:
        provider, tx = records["eth_getTransactionByHash"]
        second, receipt = records["eth_getTransactionReceipt"]
        if (provider != second or provider not in ("dRPC", "PublicNode")
                or not re.fullmatch("0x[0-9a-f]{64}", tx["blockHash"])
                or tx["hash"] != row["tx"] or receipt["transactionHash"] != row["tx"]
                or quantity(tx["value"]) != int(row["raw"])
                or quantity(receipt["status"]) != 1):
            return {"result": "transaction mismatch"}
        for obj in (tx, receipt):
            if (obj["from"] != row["from"] or obj["to"] != row["to"]
                    or obj["blockHash"] != tx["blockHash"]
                    or quantity(obj["blockNumber"]) != row["block"]
                    or quantity(obj["transactionIndex"]) != row["index"]):
                return {"result": "transaction mismatch"}
        events = receipt["deposits"]
        if not isinstance(events, list):
            raise ValueError("invalid events")
        info = dict(provider=provider, blockHash=tx["blockHash"])
        if not events:
            return dict(info, result="no deposit event")
        if len(events) != 1:
            return dict(info, result="ambiguous deposit")
        event = events[0]
        topics = event["topics"]
        if (event["removed"] is not False or event["address"] != policy["address"]
                or event["transactionHash"] != row["tx"] or event["blockHash"] != tx["blockHash"]
                or quantity(event["blockNumber"]) != row["block"]
                or quantity(event["transactionIndex"]) != row["index"]
                or len(topics) != 3 or topics[0] != DEPOSIT
                or not re.fullmatch("0x0{24}[0-9a-f]{40}", topics[1]) or int(topics[1], 16) == 0
                or topics[2] != "0x" + "0"*64
                or not re.fullmatch("[0-9a-f]{64}", event["amount"])
                or int(event["amount"], 16) != int(row["raw"])
                or type(event["memoBytes"]) is not int or event["memoBytes"] < 0):
            return dict(info, result="event mismatch")
        return dict(info, result="bridge entry", logIndex=quantity(event["logIndex"]), topic=DEPOSIT)
    except (KeyError, IndexError, TypeError, ValueError, AttributeError):
        return {"result": "malformed evidence"}


def attach(report, policy, records, attempts):
    """Annotate individual deposits. Only wholly supported contract stops get a node label."""
    addr = policy["address"]
    flows = [m for m in report["movements"] if m["to"] == addr]
    if not flows:
        return
    groups = defaultdict(list)
    for m in flows:
        groups[m["tx"]].append(m)
    details = []
    tiers = Counter()
    payment_tiers = Counter()
    principal = Fraction()
    for h, lots in sorted(groups.items()):
        r = lots[0]
        evidence = classify(r, records.get(h), policy, report["chainId"])
        amount = sum(int(x["amount"]) for x in lots)
        basis = sum(Fraction(x["basis"]) for x in lots)
        fields = ("from", "to", "asset", "kind", "location", "block", "index", "raw")
        if (amount > int(r["raw"]) or any(int(x["amount"]) <= 0 or Fraction(x["basis"]) <= 0
                or x["ok"] is not True or "swapOutput" in x
                or x["confidence"] not in ("Confirmed", "Probable")
                or any(x[k] != r[k] for k in fields) for x in lots)):
            evidence = {"result": "inconsistent lots"}
        # Matching transaction and receipt corroborate the payment even if the
        # event is absent. An event mismatch cannot confer entry status.
        if "provider" in evidence:
            for x in lots:
                x["sources"][evidence["provider"]] = "outer"
                x["confidence"] = "Confirmed" if len(x["sources"]) >= 2 else "Probable"
            evidence["paymentConfidence"] = ("Confirmed" if all(x["confidence"] == "Confirmed" for x in lots)
                                             else "Probable")
            payment_tiers[evidence["paymentConfidence"]] += 1
        if evidence["result"] == "bridge entry":
            evidence["confidence"] = evidence["paymentConfidence"]
            for x in lots:
                x["bridgeEntry"] = evidence
            tiers[evidence["confidence"]] += 1
            principal += basis
        details.append(dict(evidence, tx=h, observed=str(r["raw"]), allocated=str(amount),
                            seedUnits=str(basis), block=r["block"]))
    ends = [e for e in report["endpoints"] if e["address"] == addr]
    supported = (len(groups) == sum(tiers.values()) and bool(ends)
                 and all(e["ending"] == "unresolved contract" and e["asset"] == "ETH" for e in ends)
                 and all(m["from"] != addr for m in report["movements"])
                 and sum(int(e["raw"]) for e in ends) == sum(int(x["amount"]) for x in flows)
                 and sum(Fraction(e["basis"]) for e in ends) == principal)
    summary = report["summary"]
    if supported:
        label = dict(category="bridge", source=policy["source"], retrieved=policy["retrieved"],
                     eventSource=policy["eventSource"])
        report["nodes"][addr]["label"] = label
        for end in ends:
            end.update(label=label, ending="bridge")
        summary["endings"]["unresolved contract"] -= principal
        summary["endings"]["bridge"] += principal
        summary["labelledBasis"] += principal
        summary["labelledShare"] = pct(summary["labelledBasis"], int(report["seed"]["raw"]))
        for m in flows:
            key = m["confidence"]
            values = summary["terminalEdgeBasis"]
            values[key] = values.get(key, 0) + m["basis"]
    report["edges"] = group_edges(report["movements"])
    summary["confirmedGroups"] = sum(e["confidence"] == "Confirmed" for e in report["edges"])
    report["bridgeReview"] = dict(manifest=policy, supplementalAttempts=attempts,
                                  outcomes=dict(Counter(x["result"] for x in details)),
                                  nodeLabelApplied=supported, finalTransfers=dict(tiers),
                                  paymentsWithReceipts=dict(payment_tiers),
                                  seedUnits=str(principal), seedShare=pct(principal, int(report["seed"]["raw"])),
                                  transactions=details)


def review(report, path, tape_path):
    policy = registry(path)
    if not candidates(report, policy):
        return
    tape = EntryTape(tape_path)
    attach(report, policy, collect(tape, report, policy), tape.calls)
