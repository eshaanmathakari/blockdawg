"""Offline scoring of a frozen panel of terminal movements against CLI reports."""

import argparse
import hashlib
import json
import re
from collections import Counter, defaultdict
from fractions import Fraction
from pathlib import Path
from urllib.parse import urlsplit

NOTICE = "First pass, unreviewed, may contain errors."
CATEGORIES = {"mixer", "bridge", "exchange"}
TIERS = {"Confirmed", "Probable"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def units(value):
    require(type(value) in (int, str) and re.fullmatch("[1-9][0-9]*", str(value)),
            "expected positive integer raw units")
    return int(value)


def linked(url):
    return isinstance(url, str) and url.startswith("https://") and bool(urlsplit(url).hostname)


def key(row):
    return row["tx"], row["location"]


def endpoint(row):
    return row["asset"], row["to"], row["category"]


def facts(row):
    return (row["block"], row["index"], row["asset"], row["from"], row["to"], units(row["raw"]))


def valid_asset(asset):
    return isinstance(asset, str) and re.fullmatch(r"0x[0-9a-f]{40}|[A-Z][A-Z0-9]{1,14}", asset)


def validate(case, seen):
    require(case["split"] in ("development", "pilot", "holdout"), "unknown split")
    require(linked(case["source"]), "case source required")
    require(type(case["chainId"]) is int and case["chainId"] > 0, "invalid network")
    seed = case["seed"]
    units(seed["raw"])
    require(valid_asset(seed["asset"]), "invalid seed asset")
    require(re.fullmatch("0x[0-9a-f]{64}", seed["tx"]) and
            re.fullmatch("0x[0-9a-f]{40}", seed["to"]), "invalid seed")
    require(seed["block"] <= case["cutoff"], "invalid cutoff")
    categories = {}
    for row in case["movements"]:
        require(row["evidence"] in ("published", "ledger"), "missing evidence tier")
        require(valid_asset(row["asset"]), "invalid asset")
        require(linked(row["source"]) and row["category"] in CATEGORIES, "unsupported terminal")
        require(re.fullmatch("0x[0-9a-f]{64}", row["tx"]), "invalid transaction")
        require(all(re.fullmatch("0x[0-9a-f]{40}", row[k]) for k in ("from", "to")), "bad address")
        require(re.fullmatch(r"outer|log:[0-9]+|trace:[0-9]+(?:\.[0-9]+)*", row["location"]),
                "ambiguous movement location")
        require(seed["block"] <= row["block"] <= case["cutoff"] and row["index"] >= 0,
                "reference outside window")
        require(key(seed) != key(row), "seed is not a terminal movement")
        require(categories.setdefault(row["to"], row["category"]) == row["category"],
                "conflicting categories")
        movement = (case["chainId"], *key(row))
        require(movement not in seen, "duplicate reference")
        seen.add(movement)
        facts(row)


def reference_control(case):
    """Construct an exact matcher input. No principal-conservation claim is implied."""
    rows = case["movements"]
    return dict(chainId=case["chainId"], cutoff=case["cutoff"], seed=case["seed"],
                movements=[dict(r, ok=True, confidence="Probable", amount=r["raw"]) for r in rows],
                endpoints=[dict(address=r["to"], asset=r["asset"], ending=r["category"],
                                raw=r["raw"], label=dict(category=r["category"], source=r["source"]))
                           for r in rows])


def observations(case, report):
    grouped = defaultdict(list)
    labels = {}
    balances = Counter()
    if report is None:
        return grouped, labels, balances
    for field in ("chainId", "cutoff"):
        require(report[field] == case[field], "wrong " + field)
    seed = report["seed"]
    for field in ("tx", "location", "to", "block", "asset"):
        require(seed[field] == case["seed"][field], "wrong seed " + field)
    require(units(seed["raw"]) == units(case["seed"]["raw"]), "wrong principal")
    for row in report["movements"]:
        grouped[key(row)].append(row)
    for end in report["endpoints"]:
        k = end["asset"], end["address"]
        label = end.get("label") or {}
        cat = label.get("category")
        if cat in CATEGORIES and end["ending"] == cat and linked(label.get("source")):
            require(labels.setdefault(k, cat) == cat, "conflicting terminal labels")
            balances[k] += units(end["raw"])
    return grouped, labels, balances


def match(ref, parts, label, missing):
    """Return outcome, observed allocation before classification, credited units and final tier."""
    if not parts:
        return ("missing_report" if missing else "absent_movement", 0, 0, None)
    if any(facts(r) != facts(ref) for r in parts):
        return "fact_mismatch", 0, 0, None
    total = sum(units(r["amount"]) for r in parts)
    raw = units(ref["raw"])
    require(total <= raw, "allocation exceeds movement")
    if any(r.get("ok") is not True or r.get("confidence") not in TIERS for r in parts):
        return "unverified", 0, 0, None
    if any("swapOutput" in r for r in parts):
        return "conversion", 0, 0, None
    if not label:
        return "no_sourced_terminal", total, 0, None
    if label != ref["category"]:
        return "wrong_category", total, 0, None
    tier = "Probable" if any(r["confidence"] == "Probable" for r in parts) else "Confirmed"
    return ("full" if total == raw else "partial", total, total, tier)


def ratio(num, den):
    return dict(numerator=str(num), denominator=str(den), fraction=str(Fraction(num, den)) if den else None)


def summarize(rows):
    endpoints = set()
    hits = set()
    amounts = defaultdict(Counter)
    outcomes = Counter()
    tiers = Counter()
    for r in rows:
        k = (r["case"], r["chainId"], *endpoint(r))
        endpoints.add(k)
        if int(r["credited"]):
            hits.add(k)
            tiers[r["tier"]] += 1
        outcomes[r["outcome"]] += 1
        group = amounts[str(r["chainId"]) + "/" + r["asset"]]
        for field in ("raw", "allocated", "credited"):
            group[field] += int(r[field])
    return dict(endpointRecall=ratio(len(hits), len(endpoints)),
                movementRecall=ratio(sum(tiers.values()), len(rows)),
                outcomes=dict(outcomes), finalTiers=dict(tiers),
                material={k: dict(credited=ratio(a["credited"], a["raw"]),
                                  beforeClassification=ratio(a["allocated"], a["raw"]))
                          for k, a in amounts.items()})


def score(panel, reports, details=True):
    cases = panel["cases"]
    ids = {c["id"] for c in cases}
    require(len(ids) == len(cases) and set(reports) <= ids, "duplicate case or unknown report")
    seen = set()
    results = []
    extras = {}
    for c in cases:
        validate(c, seen)
        name = c["id"]
        report = reports.get(name)
        movements, labels, balances = observations(c, report)
        expected = {endpoint(r) for r in c["movements"]}
        extras[name] = sorted([a, b, cat] for (a, b), cat in labels.items() if (a, b, cat) not in expected)
        for ref in c["movements"]:
            asset, addr, cat = endpoint(ref)
            k = asset, addr
            outcome, allocated, credit, tier = match(ref, movements[key(ref)], labels.get(k), report is None)
            balances[k] -= credit
            require(balances[k] >= 0, "credited units exceed terminal balance")
            results.append(dict(case=name, split=c["split"], chainId=c["chainId"], asset=asset,
                                tx=ref["tx"], location=ref["location"], to=addr, category=cat,
                                evidence=ref["evidence"], raw=str(ref["raw"]), allocated=str(allocated),
                                credited=str(credit), outcome=outcome, tier=tier))

    def section(rows):
        def bucket(field, values):
            return {v: summarize([r for r in rows if r[field] == v]) for v in sorted(values)}
        return dict(overall=summarize(rows), cases=bucket("case", ids),
                    splits=bucket("split", {"development", "pilot", "holdout"}),
                    chains=bucket("chainId", {c["chainId"] for c in cases}),
                    categories=bucket("category", CATEGORIES),
                    withoutReferences=sorted(ids - {r["case"] for r in rows}))

    result = dict(notice=NOTICE, missingReports=sorted(ids - set(reports)), unlistedTerminals=extras,
                  scoped=section(results), published=section([r for r in results if r["evidence"] == "published"]))
    if details:
        result["rows"] = results
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("panel", type=Path)
    parser.add_argument("--report", action="append", default=[], metavar="CASE=FILE")
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    raw = args.panel.read_bytes()
    panel = json.loads(raw)
    reports = {}
    for spec in args.report:
        name, path = spec.split("=", 1)
        require(name not in reports, "duplicate report")
        reports[name] = json.loads(Path(path).read_bytes())
    result = score(panel, reports)
    controls = {c["id"]: reference_control(c) for c in panel["cases"]}
    result.update(panelSHA256=hashlib.sha256(raw).hexdigest(),
                  controls={"blank": score(panel, {}, False), "exact": score(panel, controls, False)})
    args.out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(NOTICE)
    for scope in ("scoped", "published"):
        print(scope, json.dumps(result[scope]["overall"], sort_keys=True))


if __name__ == "__main__":
    main()
