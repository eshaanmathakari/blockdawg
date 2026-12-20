"""Batch historical terminal scoring and offline accounting on pinned development inputs."""
import argparse
from collections import Counter
from datetime import datetime, timezone
from fractions import Fraction
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
import zlib

import benchmark as addresses
import event_benchmark as events
from benchmark import linked, ratio, units
from capabilities import describe
from check_graph import graph
from handoff import read_input
from multi_handoff import directory
from networks import NETWORKS
from reconcile import LIMIT, load, parse, reconcile, require
from reporting import WARNING


ERRORS = (ValueError, TypeError, AttributeError, LookupError, ArithmeticError, OSError,
          RecursionError, EOFError, zlib.error)
GROUPS = ("development", "supplemental")


def digest(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value)


def pinned(path, expected):
    raw = read_input(path, LIMIT)
    require(digest(expected) and sha256(raw).hexdigest() == expected, "pin mismatch")
    return parse(raw)


def valid_block(value):
    return type(value) is int and 0 < value < 2**63


def credit(row, chain, end):
    unit = row["asset"]
    require(unit == NETWORKS[chain].native or re.fullmatch("0x[0-9a-f]{40}", unit), "unknown unit")
    require(events.valid_tx(row["tx"]) and valid_block(row["block"]) and row["block"] <= end,
            "credit outside scope")
    require(re.fullmatch(r"outer|log:(?:0|[1-9][0-9]*)|trace:(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*))*",
                         row["location"]), "ambiguous credit")
    return row["tx"], row["location"], row["block"], unit, str(units(row["raw"]))


def scope(c):
    chain, end = c["chainId"], c["cutoff"]
    require(type(chain) is int and chain in NETWORKS and valid_block(end), "invalid chain or cutoff")
    require(all(set(r) == {"tx", "location", "raw", "block", "asset"} for r in c["credits"]),
            "invalid credit fields")
    require(c["cohort"] in GROUPS and c["scope"] in ("selected", "incident") and linked(c["source"]),
            "invalid selection")
    require(c["scope"] == "selected" or linked(c.get("scopeSource")), "incident scope needs evidence")
    require(type(c["credits"]) is list and 0 < len(c["credits"]) <= 1000, "invalid credit count")
    credits = [credit(r, chain, end) for r in c["credits"]]
    require(len({k[:2] for k in credits}) == len(credits), "repeated credit")
    require(len({k[3] for k in credits}) == 1, "one raw unit per case")
    require(c["report"] is None or digest(c["report"]), "invalid report pin")
    require(c["checker"] in ("graph", "token", "unsupported") and type(c["bridge"]) is bool,
            "unknown checker")
    require(not c["bridge"] or c["checker"] == "graph", "invalid event scope")
    require(c["evidence"] is None if c["checker"] == "unsupported" else digest(c["evidence"]),
            "invalid evidence pin")
    return credits


def references(root, suite, cases, credits):
    """Validate both complete panels before opening any case directory."""
    result = {}
    for kind, scorer in (("addresses", addresses), ("events", events)):
        pin = suite[kind]
        if pin is None:
            result[kind] = {}
            continue
        panel = pinned(root/(kind+".json"), pin)
        require(type(panel["cases"]) is list and 0 < len(panel["cases"]) <= len(cases), "panel size")
        for r in panel["cases"]:
            k = r["id"]
            c = cases[k]
            require(r["split"] in ("development", "pilot"), "reserved inputs prohibited")
            require((r["chainId"], r["cutoff"]) == (c["chainId"], c["cutoff"])
                    and valid_block(r["cutoff"]) and len(credits[k]) == 1, "reference scope")
            seed = credits[k][0]
            if kind == "addresses":
                require(credit(r["seed"], c["chainId"], c["cutoff"]) == seed, "reference seed")
                rows = r["movements"]
            else:
                require((r["seedTx"], r["start"]) == (seed[0], seed[2]) and valid_block(r["start"]),
                        "reference anchor")
                require(r.get("asset", seed[3]) == seed[3]
                        and units(r.get("principal", seed[4])) == int(seed[4]), "reference principal")
                require(datetime.fromisoformat(r["cutoffUtc"]).tzinfo == timezone.utc, "UTC cutoff")
                rows = r["events"]
            require(all(x["asset"] == seed[3] and valid_block(x["block"]) for x in rows),
                    "mixed reference units or invalid block")
        scorer.score(panel, {})  # Existing duplicate, attribution, category and window rules.
        result[kind] = {r["id"]: r for r in panel["cases"]}
    return result


def load_report(folder, c, credits):
    directory(folder)
    r = pinned(folder/"report.json", c["report"])
    chain, end = c["chainId"], c["cutoff"]
    require(type(r["chainId"]) is int and valid_block(r["cutoff"]) and
            (r["chainId"], r["cutoff"]) == (chain, end), "wrong report")
    require(r["version"] in ("first-pass-1", "incident-credits/1") and r["notice"] == WARNING,
            "unsupported report")
    seeds = [r["seed"]] if r["version"] == "first-pass-1" else [s["credit"] for s in r["credits"]]
    require([credit(s, chain, end) for s in seeds] == credits, "wrong credit sequence")
    start = min(s[2] for s in credits)
    require(type(r["movements"]) is list and type(r["endpoints"]) is list and
            all(valid_block(m["block"]) and start <= m["block"] <= end for m in r["movements"]),
            "movement outside window")
    return r


def accounting(folder, c, report):
    mode = c["checker"]
    if mode == "unsupported":
        return dict(status="unsupported")
    paths = dict(manifest=folder/"manifest.json", tape=folder/"history",
                 labels=folder/"labels.json" if mode == "graph" else None,
                 registry=folder/"registry.json" if c["bridge"] else None,
                 events=folder/"events" if c["bridge"] else None)
    for name, path in paths.items():
        if path is None:
            continue
        if name in ("tape", "events"):
            directory(path)
            for i, p in enumerate(path.iterdir(), 1):
                require(i <= 5000 and p.suffix == ".gz" and not p.is_symlink() and p.is_file(), "tape")
        else:
            require(not path.is_symlink() and path.is_file(), "input")
    pin, data = load(argparse.Namespace(**paths))
    require(pin == c["evidence"], "capture mismatch")
    result = graph(report, data) if mode == "graph" else reconcile(report, data, token_evidence=True)
    view = {k: result[k] for k in ("status", "totals", "confidence", "payments", "allocations",
                                   "accountingStatus") if k in result}
    view["scope"] = result["scope"]
    view["byCredit"] = result.get("origins") or (
        result["credits"] if isinstance(result.get("credits"), list) else [result["totals"]])
    require(len(view["byCredit"]) == len(c["credits"]) and
            result["asset"] == c["credits"][0]["asset"], "accounting scope mismatch")
    if result["status"] == "partial":
        view["reason"] = result.get("detail", "possible conversion, native accounting only")
    if "tokenEvidence" in result:
        view["tokenEvents"] = result["tokenEvidence"]["counts"]
    return view


def evaluate(k, panel, report):
    reports = {k: report} if report is not None else {}
    a, e = (panel[name].get(k) for name in ("addresses", "events"))
    ar = addresses.score(dict(cases=[a]), reports)["rows"] if a else []
    er, audit = events.evaluate(e, report) if e else ([], {})
    return ar, er, audit


def rates(rows):
    """Never add amounts across panels or across assets."""
    ar = [r for item in rows for r in item[0]]
    er = [r for item in rows for r in item[1]]
    def by_tier(data, key, summarize):
        return {k: summarize([r for r in data if r[key] == k]) for k in sorted({r[key] for r in data})}
    return dict(address=addresses.summarize(ar), event=events.summary(er),
                addressByEvidence=by_tier(ar, "evidence", addresses.summarize),
                eventByEvidence=by_tier(er, "support", events.summary),
                eventByCategory=by_tier(er, "category", events.summary))


def case_result(root, c, credits, panels):
    k = c["id"]
    folder = root/k
    report = None
    state = "missing-report"
    if c["report"] is not None:
        try:
            report = load_report(folder, c, credits)
            state = "pinned"
        except ERRORS:
            state = "invalid-report"
    try:
        ar, er, audit = evaluate(k, panels, report)
    except ERRORS:
        state, report = "invalid-report", None
        ar, er, audit = evaluate(k, panels, None)
    check = dict(status="held", reason=state)
    if report is not None:
        try:
            check = accounting(folder, c, report)
        except ERRORS:
            check = dict(status="held", reason="missing-invalid-or-unsupported-evidence")
    original = {}
    for name in panels:
        if k in panels[name]:
            ref = panels[name][k]
            original[name] = {field: ref[field] for field in (
                "split", "source", "support", "publicationDate", "cutoffUtc") if field in ref}
    if "events" in original:
        ref = original["events"]
        day = ref.get("publicationDate")
        ref["publicationVsCutoffDay"] = (
            "unknown" if not day else "later" if day > ref["cutoffUtc"][:10] else
            "earlier" if day < ref["cutoffUtc"][:10] else "same-day-unknown-order")
    issue_count = len(report["issues"]) if report and isinstance(report.get("issues"), list) else None
    return dict(chainId=c["chainId"], asset=credits[0][3], scope=c["scope"], cohort=c["cohort"],
                source=c["source"], scopeSource=c.get("scopeSource") if c["scope"] == "incident" else None,
                reportSHA256=c["report"], evidencePin=c["evidence"], cutoff=c["cutoff"], checker=c["checker"], report=state,
                selectedRaw=str(sum(int(x[4]) for x in credits)), credits=c["credits"],
                references=original, issues=issue_count, accounting=check,
                negativeContradictions=len(audit.get("contradicted", [])),
                unassessedEvents=len(audit.get("unassessed", [])),
                metrics=rates([(ar, er)])), (ar, er)


def macro(items, metric):
    ratios = []
    for item in items:
        field = item["metrics"]["address"]["endpointRecall"] if metric == "address" else (
            item["metrics"]["event"]["recall"])
        if field["fraction"] is not None:
            ratios.append(Fraction(field["fraction"]))
    return dict(casesWithReferences=len(ratios), casesWithoutReferences=len(items)-len(ratios),
                mean=str(sum(ratios)/len(ratios)) if ratios else None)


def summarize(items, scores):
    rows = list(items.values())
    checked = Counter(r["accounting"]["status"] for r in rows)
    # A hold never disappears from case coverage. Unreferenced rows have no event denominator.
    def coverage(key, field):
        eligible = [r for r in rows if r["metrics"][key][field]["fraction"] is not None]
        return dict(referencedCases=ratio(len(eligible), len(rows)),
                    anyHit=ratio(sum(int(r["metrics"][key][field]["numerator"]) > 0
                                     for r in eligible), len(rows)))
    accounting_status = {}
    for state in sorted(checked):
        subset = [scores[k] for k, v in items.items() if v["accounting"]["status"] == state]
        accounting_status[state] = dict(
            cases=len(subset),
            address=addresses.summarize([r for a, _ in subset for r in a])["endpointRecall"],
            event=events.summary([r for _, e in subset for r in e])["recall"])
    return dict(recallByAccounting=accounting_status,
                coverage=dict(address=coverage("address", "endpointRecall"), event=coverage("event", "recall")),
                cases=len(rows), caseIds=sorted(items), accounting=dict(checked),
                reconciledCases=ratio(checked["reconciled"], len(rows)),
                reports=dict(Counter(r["report"] for r in rows)),
                macro={k: macro(rows, k) for k in ("address", "event")},
                metrics=rates([scores[k] for k in items]))


def batch(root, pin):
    root = root.absolute()
    directory(root)
    suite = pinned(root/"suite.json", pin)
    require(suite["version"] == "historical-suite/1" and type(suite["reservedCount"]) is int
            and 0 <= suite["reservedCount"] <= 10000, "invalid suite")
    require(type(suite["cases"]) is list and 0 < len(suite["cases"]) <= 100, "invalid case count")
    cases, credits, seen = {}, {}, set()
    for c in suite["cases"]:
        k = c["id"]
        require(re.fullmatch("[A-Za-z0-9_-]{1,64}", k) and k.lower() not in seen, "invalid case id")
        seen.add(k.lower())
        cases[k] = c
        credits[k] = scope(c)
    panels = references(root, suite, cases, credits)
    assigned = set()
    for k, seeds in credits.items():
        for anchor in seeds:
            identity = cases[k]["chainId"], *anchor[:2]
            require(identity not in assigned, "duplicated principal")
            assigned.add(identity)
    results, scores = {}, {}
    for k in sorted(cases):
        results[k], scores[k] = case_result(root, cases[k], credits[k], panels)

    groups = {}
    for group in GROUPS:
        items = {k: v for k, v in results.items() if v["cohort"] == group}
        chains = {}
        for chain in sorted(NETWORKS):
            subset = {k: v for k, v in items.items() if v["chainId"] == chain}
            assets = {asset: summarize({k: v for k, v in subset.items() if v["asset"] == asset}, scores)
                      for asset in sorted({v["asset"] for v in subset.values()})}
            chains[str(chain)] = dict(summarize(subset, scores), assets=assets)
        groups[group] = dict(summarize(items, scores), chains=chains)
    return dict(version="historical-results/1", notice=WARNING, suiteSHA256=pin,
                cases=results, cohorts=groups, reservedCount=suite["reservedCount"],
                support={str(n): describe(n) for n in sorted(NETWORKS)},
                basis="Retrospective. Source availability at historical cutoff unverified. "
                      "Material is credited / gross reference raw units within chain, asset and panel. "
                      "Report recall includes held cases. Accounting checks are separate. "
                      "Missing references have no recall denominator. No full-incident or live performance inference.")


def main():
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument("--root", type=Path, required=True)
    p.add_argument("--pin", required=True)
    a = p.parse_args()
    try:
        doc = batch(a.root, a.pin)
        print(json.dumps(doc, indent=2, sort_keys=True, allow_nan=False))
        incomplete = any(r["accounting"]["status"] != "reconciled" or
                         r["negativeContradictions"] or not any(
                             r["metrics"][key][field]["fraction"] is not None
                             for key, field in (("address", "endpointRecall"), ("event", "recall")))
                         for r in doc["cases"].values())
        return 2 if incomplete else 0
    except ERRORS:
        print("Invalid historical suite. Check required files, pins, references, units and cutoffs.",
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
