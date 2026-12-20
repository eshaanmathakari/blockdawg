"""Versioned offline terminal-event scoring. No address-wide inference."""
import argparse
import hashlib
import json
import re
from collections import Counter, defaultdict
from datetime import date, datetime
from pathlib import Path

from benchmark import NOTICE, TIERS, CATEGORIES, linked, ratio, require, units, valid_asset
from bridge_reads import DEPOSIT

VERSION = "terminal-events/1"


def identity(row):
    return row["tx"], row["location"]


def facts(row):
    return row["block"], row["terminal"], row["category"], row["asset"], units(row["raw"])


def valid_tx(h):
    return isinstance(h, str) and re.fullmatch("0x[0-9a-f]{64}", h)


def validate_event(event, case):
    require(valid_tx(event["tx"]), "invalid transaction")
    require(re.fullmatch(r"log:(?:0|[1-9][0-9]*)|trace:(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*))*",
                         event["location"]), "exact log or trace required")
    require(re.fullmatch("0x[0-9a-f]{40}", event["terminal"]), "invalid terminal")
    require(event["category"] in CATEGORIES and valid_asset(event["asset"]), "unknown category or asset")
    require(case["start"] <= event["block"] <= case["cutoff"], "outside frozen window")
    units(event["raw"])


def validate_case(c, seen):
    require(c["split"] == "development", "this version only evaluates development inputs")
    require(type(c["chainId"]) is int and c["chainId"] > 0, "invalid chain")
    require(0 < c["start"] <= c["cutoff"] and valid_tx(c["seedTx"]), "invalid window")
    require(c["cutoffUtc"].endswith("Z") and datetime.fromisoformat(c["cutoffUtc"]), "UTC required")
    require(linked(c["source"]), "case source required")
    if c["publicationDate"]:
        date.fromisoformat(c["publicationDate"])
    require(c["support"] in {"published-tx", "ledger"}, "unknown support tier")
    if c["support"] == "published-tx":
        require(c["publicationDate"] and c["publishedHashes"], "explicit dated citation required")
    for e in c["events"]:
        validate_event(e, c)
        require(linked(e["source"]), "missing event evidence")
        if c["support"] == "published-tx":
            require(e["tx"] in c["publishedHashes"], "uncited event transaction")
        k = c["chainId"], *identity(e)
        require(k not in seen, "duplicate reference")
        seen.add(k)
    keys = {(e["tx"], e["category"]) for e in c["events"]}
    negatives = [(n["tx"], n["category"]) for n in c["negatives"]]
    require(len(negatives) == len(set(negatives)) and not keys.intersection(negatives),
            "ambiguous negatives")
    require(all(valid_tx(h) and cat in CATEGORIES for h, cat in negatives), "bad negative")
    require(c["events"] or c.get("limitation"), "explain empty case")


def bridge_claims(report):
    """Read existing movement-level annotations. An unresolved node can have valid entries."""
    review = report.get("bridgeReview")
    if not review:
        return []
    manifest = review["manifest"]
    require(manifest["chainId"] == report["chainId"] and linked(manifest["eventSource"]),
            "wrong event manifest")
    entries = [x for x in review["transactions"] if x["result"] == "bridge entry"]
    indexed = {x["tx"]: x for x in entries}
    require(len(indexed) == len(entries), "duplicate review transaction")
    amounts = Counter()
    for m in report["movements"]:
        e = m.get("bridgeEntry")
        if not e:
            continue
        ref = indexed.get(m["tx"])
        require(ref and e["result"] == "bridge entry" and e["topic"] == DEPOSIT
                and e["logIndex"] == ref["logIndex"] and m["asset"] == "ETH"
                and m["to"] == manifest["address"] and m["block"] == ref["block"]
                and m["kind"] == "outer" and m["ok"] is True and "swapOutput" not in m
                and m["confidence"] in TIERS and units(m["raw"]) == units(ref["observed"]),
                "inconsistent entry annotation")
        amounts[m["tx"]] += units(m["amount"])
    require(set(amounts) == set(indexed), "missing allocated movement")
    events = []
    for h, entry in indexed.items():
        require(amounts[h] == units(entry["allocated"]), "lot total mismatch")
        events.append(dict(tx=h, location="log:"+str(entry["logIndex"]), category="bridge",
                           terminal=manifest["address"], block=entry["block"], asset="ETH",
                           raw=entry["observed"], allocated=str(amounts[h]), confidence=entry["confidence"]))
    return events


def evaluate(c, report):
    predictions = {}
    observed = set()
    if report is not None:
        require((report["chainId"], report["seed"]["tx"], report["seed"]["block"], report["cutoff"]) ==
                (c["chainId"], c["seedTx"], c["start"], c["cutoff"]), "wrong trace scope")
        observed = {m["tx"] for m in report["movements"]}
        for pred in bridge_claims(report) + report.get("terminalEvents", []):
            validate_event(pred, c)
            require(identity(pred) not in predictions, "duplicate prediction")
            require(units(pred["allocated"]) <= units(pred["raw"]), "allocation exceeds event")
            predictions[identity(pred)] = pred
    rows = []
    predicted_tx = {k[0] for k in predictions}
    for e in c["events"]:
        p = predictions.get(identity(e))
        amount, tier = 0, None
        if report is None:
            outcome = "missing report"
        elif not p:
            outcome = ("wrong location" if e["tx"] in predicted_tx else
                       "no event identity" if e["tx"] in observed else "no allocation")
        elif p["category"] != e["category"]:
            outcome = "wrong category"
        elif facts(p) != facts(e):
            outcome = "fact mismatch"
        elif p["confidence"] not in TIERS:
            outcome = "unsupported confidence"
        else:
            tier = p["confidence"]
            amount = units(p["allocated"])
            outcome = "full" if amount == units(e["raw"]) else "partial"
        rows.append(dict(e, case=c["id"], chainId=c["chainId"], support=c["support"],
                         outcome=outcome, tier=tier, credited=str(amount)))
    negative = {(n["tx"], n["category"]) for n in c["negatives"]}
    positive = {identity(e) for e in c["events"]}
    contradicted = {(p["tx"], p["category"]) for p in predictions.values()} & negative
    unassessed = [list(k) for k, p in predictions.items() if k not in positive
                  and (p["tx"], p["category"]) not in negative]
    return rows, dict(missingReport=report is None, negativeCount=len(negative),
                      contradicted=sorted(contradicted), unassessed=sorted(unassessed))


def summary(rows):
    amounts = defaultdict(Counter)
    tiers = Counter()
    outcomes = Counter()
    for r in rows:
        k = str(r["chainId"])+"/"+r["asset"]
        amounts[k]["gross"] += units(r["raw"])
        amounts[k]["credited"] += int(r["credited"])
        outcomes[r["outcome"]] += 1
        if r["tier"]:
            tiers[r["tier"]] += 1
    return dict(recall=ratio(sum(tiers.values()), len(rows)), tiers=dict(tiers), outcomes=dict(outcomes),
                abstentions=sum(outcomes[k] for k in ("no allocation", "no event identity",
                                                       "missing report", "unsupported confidence")),
                material={k: ratio(v["credited"], v["gross"]) for k, v in amounts.items()})


def score(panel, reports):
    require(panel["version"] == VERSION, "wrong event benchmark version")
    ids = {c["id"] for c in panel["cases"]}
    require(len(ids) == len(panel["cases"]) and set(reports) <= ids, "case mismatch")
    seen, rows, cases = set(), [], {}
    for c in panel["cases"]:
        validate_case(c, seen)
        events, meta = evaluate(c, reports.get(c["id"]))
        rows.extend(events)
        cases[c["id"]] = summary(events) | meta
    return dict(version=VERSION, notice=NOTICE, overall=summary(rows), cases=cases,
                categories={k:summary([r for r in rows if r["category"] == k]) for k in sorted(CATEGORIES)},
                support={k:summary([r for r in rows if r["support"] == k]) for k in ("published-tx","ledger")},
                rows=rows)


def controls(panel):
    blank, exact = {}, {}
    for c in panel["cases"]:
        empty = dict(chainId=c["chainId"], cutoff=c["cutoff"], movements=[],
                     seed=dict(tx=c["seedTx"], block=c["start"]))
        blank[c["id"]] = empty
        exact[c["id"]] = dict(empty, terminalEvents=[dict(e, allocated=e["raw"], confidence="Confirmed")
                                                     for e in c["events"]])
    return {k: score(panel, reports)["overall"] for k, reports in [("blank", blank), ("exact", exact)]}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("panel", type=Path)
    p.add_argument("--sha256", required=True)
    p.add_argument("--report", action="append", default=[])
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    raw = args.panel.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == args.sha256, "panel checksum mismatch")
    panel = json.loads(raw)
    reports = {}
    for pair in args.report:
        name, path = pair.split("=", 1)
        require(name not in reports, "duplicate report")
        reports[name] = json.loads(Path(path).read_bytes())
    result = score(panel, reports)
    result.update(controls=controls(panel), panelSHA256=args.sha256)
    args.out.write_text(json.dumps(result, indent=2, sort_keys=True)+"\n")
    print(NOTICE)
    print(json.dumps(result["overall"], sort_keys=True))


if __name__ == "__main__":
    main()
