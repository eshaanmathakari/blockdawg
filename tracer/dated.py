"""Offline, pinned comparison of two reconciled revisions. See DATED.md."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
import re
import sys
import tempfile
import zlib

from check_graph import address
from handoff import exact, read_input, sha
from multi_handoff import directory
from networks import NETWORKS
from reconcile import parse, require
from reporting import WARNING, write
from snapshot import run as snapshot, utc
from service_registry import resolve


def source_time(record):
    """This validates an operator's archive observation, never fetches a page."""
    exact(record, "archive pageSHA256", "source fields")
    url = record["archive"]
    require(isinstance(url, str) and len(url) <= 768 and
            re.fullmatch("[0-9a-f]{64}", record["pageSHA256"]), "invalid source digest or URL")
    match = re.fullmatch(
        r"https://web[.]archive[.]org/web/([0-9]{14})/https://"
        r"(?:[a-z0-9][a-z0-9-]*[.])+[a-z]{2,63}/[A-Za-z0-9/_-]+", url)
    require(match, "expected timestamped HTTPS archive")
    return datetime.strptime(match[1], "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)


def eligible(registry, chain, first):
    exact(registry, "version chainId entries", "registry fields")
    require(registry["version"] == "service-archives/1" and type(registry["chainId"]) is int
            and registry["chainId"] == chain, "registry network")
    rows = registry["entries"]
    require(type(rows) is list and len(rows) <= 5000, "registry limit")
    valid, seen = {}, set()
    for r in rows:
        exact(r, "address category addressSource categorySource", "label fields")
        dest = address(r["address"])
        require(int(dest, 16) and dest not in seen, "duplicate, conflicting or null address")
        seen.add(dest)
        require(r["category"] in ("exchange", "bridge", "mixer"), "unsupported service")
        sources = [r["addressSource"], r["categorySource"]]
        times = [source_time(s) for s in sources if s is not None]
        if len(times) == 2 and max(times) <= first:
            valid[dest] = r
    return valid


def payments(a):
    """Count each payment once even when it consumes many FIFO lots."""
    groups = {}
    for m in a["movements"]:
        key = (m["tx"], m["location"])
        fields = ("from", "to", "block", "index", "asset", "confidence", "raw")
        group = groups.setdefault(key, dict({k: m[k] for k in fields}, allocated=0))
        require(all(m[k] == group[k] for k in fields), "conflicting payment")
        group["allocated"] += int(m["amount"])
        require(0 < group["allocated"] <= int(m["raw"]), "payment over-allocation")
    require(len(groups) == a["payments"], "payment count mismatch")
    return groups


def endpoint_view(obj, labels, groups):
    a = obj["accounting"]
    start = a["credits"][0]["recipient"]
    outgoing = {p["from"] for p in groups.values()}
    # A crossing could otherwise create overlapping terminal claims downstream.
    require(not (labels.keys() & (outgoing | {start})), "service crossed or used as seed")
    incoming = defaultdict(list)
    for (tx, loc), p in groups.items():
        if p["to"] in labels:
            incoming[p["to"]].append(dict(tx=tx, location=loc, confidence=p["confidence"],
                                           raw=str(p["allocated"])))
    matches = []
    assigned = 0
    for dest in sorted(incoming):
        amount = sum(int(m["raw"]) for m in incoming[dest])
        require(amount == int(a["endings"][dest]), "nonterminal service credit")
        matches.append(dict(labels[dest], paymentEvidence=incoming[dest], raw=str(amount)))
        assigned += amount
    principal = int(a["totals"]["principal"])
    fees = int(a["totals"]["fees"])
    balance = sum(map(int, a["endings"].values()))
    require(assigned <= balance and balance+fees == principal, "unbalanced endpoints")
    return dict(knowledgeCutoff=obj["asOf"], observedThrough=a["cutoff"], block=a["lastBlock"],
                confirmed=a["counts"].get("Confirmed", 0), probable=a["counts"].get("Probable", 0),
                payments=len(groups), allocations=a["allocations"], fees=str(fees),
                seedBalance=str(a["endings"].get(start, 0)), supported=str(assigned),
                unknown=str(balance-assigned), services=matches,
                supportedShare=(f"{assigned}/{principal}" if labels else None))


def compare(first, last, registry, bps):
    require(type(bps) is int and 1 <= bps <= 10000, "materiality in basis points")
    require(first["status"] == last["status"] == "reconciled", "two reconciled observations required")
    a, b = first["accounting"], last["accounting"]
    require(first["chainId"] == last["chainId"] and first["caseId"] == last["caseId"]
            and a["asset"] == b["asset"] and a["credits"] == b["credits"]
            and b["lastBlock"] > a["lastBlock"], "same scope and strictly later block required")
    require(len({c["recipient"] for c in a["credits"]}) == 1, "single seed recipient required")
    first_time = min(utc(c["blockTime"]) for c in a["credits"])
    intervals = registry.get("version") == "service-intervals/1"
    if intervals:
        labels, rejected = resolve(registry, first)
        later, removed = resolve(registry, last)
    else:
        labels = later = eligible(registry, first["chainId"], first_time)
    before, after = payments(a), payments(b)
    require(all(after.get(k) == v for k, v in before.items()), "prior payment changed")
    early = endpoint_view(first, labels, before)
    update = endpoint_view(last, later, after)
    if intervals:
        early["exclusions"], update["exclusions"] = rejected, removed
    principal = int(a["totals"]["principal"])
    added = []
    for (tx, loc), p in after.items():
        if (tx, loc) in before:
            continue
        require(a["lastBlock"] < p["block"] <= b["lastBlock"], "backfilled payment")
        added.append(dict(tx=tx, location=loc, block=p["block"], allocated=str(p["allocated"]),
                          confidence=p["confidence"], material=p["allocated"]*10000 >= principal*bps))
    diff = dict(blocks=b["lastBlock"]-a["lastBlock"], newPayments=len(added),
                materialPayments=sum(p["material"] for p in added),
                newConfidence=dict(Counter(p["confidence"] for p in added)),
                feeIncrease=str(int(update["fees"])-int(early["fees"])),
                seedBalanceDecrease=str(int(early["seedBalance"])-int(update["seedBalance"])),
                supportedChange=str(int(update["supported"])-int(early["supported"])) if labels else None)
    if intervals:
        # Revalue the baseline using the update registry. Only then measure flows.
        baseline = endpoint_view(first, later, before)
        shift = int(baseline["supported"]) - int(early["supported"])
        gain = int(update["supported"]) - int(baseline["supported"])
        diff.update(registryRevaluation=str(shift), movementAtUpdateLabels=str(gain),
                    supportedChange=str(shift+gain) if labels and later else None)
    return dict(version="dated-endpoints/2" if intervals else "dated-endpoints/1",
                notice=WARNING, caseId=first["caseId"],
                chainId=first["chainId"], asset=a["asset"], principal=str(principal),
                materialBps=bps, early=early, update=update, delta=diff, newPayments=added)


def markdown(r):
    host = NETWORKS[r["chainId"]].explorer
    d = r["delta"]
    lines = ["# Historical endpoint comparison", "", WARNING, "",
             f'Chain {r["chainId"]} · {r["principal"]} raw {r["asset"]} selected.',
             "Traced funds leave first, FIFO. Allocations do not establish coin provenance.",
             "Only balances at dated service endpoints count. Service use and later disposition are unverified.",
             f'{d["newPayments"]} new payments, {d["materialPayments"]} at or above '
             f'{r["materialBps"]} basis points of principal. Do not add sequential payments as principal.',
             f'Seed balance decrease {d["seedBalanceDecrease"]} raw, fee increase {d["feeIncrease"]} raw.',
             ""]
    if "registryRevaluation" in d:
        lines += [f'Dated evidence changes prior supported balances by {d["registryRevaluation"]} raw.',
                  f'New movement under update labels accounts for {d["movementAtUpdateLabels"]} raw.',
                  'Unsupported balances are excluded. An unknown share cannot establish zero activity.', ""]
    for name in ("early", "update"):
        o = r[name]
        share = o["supportedShare"] or "unknown"
        lines += ["## "+name.title(), "",
                  f'Information through {o["knowledgeCutoff"]}. Ledger through {o["observedThrough"]}.',
                  f'{o["confirmed"]} Confirmed and {o["probable"]} Probable payments. Supported share {share}.',
                  f'Unclassified {o["unknown"]} raw. Fees {o["fees"]} raw.', ""]
        for addr, reasons in o.get("exclusions", {}).items():
            lines.append(f'- {addr} · unclassified · '+", ".join(reasons))
        for m in o["services"]:
            lines.append(f'- {m["address"]} · {m["category"]} · {m["raw"]} raw · '
                         f'[address]({m["addressSource"]["archive"]}) · [category]({m["categorySource"]["archive"]})')
            if "validFrom" in m:
                lines.append(f'  - Review interval from {m["validFrom"]} until {m["validUntil"]} exclusive. '
                             f'Address observed {m["addressSource"]["observedAt"]}, '
                             f'category observed {m["categorySource"]["observedAt"]}.')
            for e in m["paymentEvidence"]:
                lines.append(f'  - [{e["tx"]}](https://{host}/tx/{e["tx"]}) {e["location"]} '
                             f'· {e["raw"]} raw · {e["confidence"]}')
        lines.append("")
    lines += ["## New payments", ""]
    for p in r["newPayments"]:
        label = "material" if p["material"] else "below threshold"
        lines.append(f'- [{p["tx"]}](https://{host}/tx/{p["tx"]}) {p["location"]} · '
                     f'{p["allocated"]} raw · {p["confidence"]} · {label}')
    return "\n".join(lines)+"\n"


def run(root, pin, out):
    directory(root)
    directory(out.parent)
    require(not out.exists() and not out.is_symlink(), "fresh output required")
    raw = read_input(root/"pair.json")
    require(sha(raw) == pin, "pair pin mismatch")
    spec = parse(raw)
    exact(spec, "version earlyPin updatePin registryPin materialBps", "pair fields")
    require(spec["version"] == "dated-pair/1", "pair version")
    reg = read_input(root/"registry.json", 6_000_000)
    require(sha(reg) == spec["registryPin"], "registry pin mismatch")
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        stage = Path(tmp)/"pair"
        stage.mkdir()
        initial = stage/"early"/"snapshot.json"
        snapshot(root/"early", spec["earlyPin"], stage/"early")
        snapshot(root/"update", spec["updatePin"], stage/"update", initial)
        first, last = [parse(read_input(stage/n/"snapshot.json", 40_000_000))
                       for n in ("early", "update")]
        r = compare(first, last, parse(reg), spec["materialBps"])
        r.update(pairPin=pin, registryPin=spec["registryPin"])
        write(stage/"comparison.json", r)
        (stage/"comparison.md").write_text(markdown(r))
        require(not out.exists() and not out.is_symlink(), "output already exists")
        stage.rename(out)
    return r["delta"]


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--pin", required=True)
    args = parser.parse_args()
    try:
        print(run(args.root, args.pin, args.out))
    except (ValueError, TypeError, LookupError, OSError, EOFError, ArithmeticError,
            AttributeError, RecursionError, zlib.error) as exc:
        print("No comparison written.", type(exc).__name__, str(exc)[:200], file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
