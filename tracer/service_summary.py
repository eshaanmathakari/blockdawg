"""Private summary of the latest native Ethereum observation and its dated destinations."""
from collections import Counter
from decimal import Decimal, localcontext

import dated
from fetch import encode
from handoff import read_input, sha
from reconcile import LIMIT, parse, require
from reporting import WARNING


def percentage(amount, principal):
    with localcontext() as context:
        context.prec = 110
        return f"{Decimal(amount)*100/principal:.5f}%"


def evidence(registry, attachment, snapshot, status):
    """Replay the registry, including exclusions. Never trust an orphan service file."""
    a = snapshot["accounting"]
    principal, fees = int(a["totals"]["principal"]), int(a["totals"]["fees"])
    require(principal > 0 and fees >= 0 and fees + sum(map(int, a["endings"].values())) == principal,
            "unbalanced original units")
    groups = dated.payments(a)
    claims = []
    excluded = 0
    if registry is None:
        require(attachment is None, "unexpected service evidence")
        state = "unavailable"
    else:
        require(attachment is not None, "missing service evidence")
        labels, omissions = dated.resolve(registry, snapshot)
        view = dated.endpoint_view(snapshot, labels, groups)
        excluded = len(omissions)
        expected = dict(view, notice=WARNING, exclusions=omissions, registryPin=attachment["registryPin"])
        require(encode(expected) == encode(attachment), "service evidence disagreement")
        state = "withheld" if status == "held" else "eligible" if view["services"] else "no-eligible"
        if state == "eligible":
            for item in view["services"]:
                row = dict(item)
                entries = row.pop("paymentEvidence")
                row["confirmed"] = str(sum(int(e["raw"]) for e in entries if e["confidence"] == "Confirmed"))
                claims.append(row)
    by_type = Counter()
    for c in claims:
        by_type[c["category"]] += int(c["raw"])
    credited = sum(by_type.values())
    require(credited + fees <= principal, "excess service credit")
    return dict(state=state, excluded=excluded, principal=str(principal), fees=str(fees),
                credited=str(credited), share=percentage(credited, principal),
                confirmed=str(sum(int(c["confirmed"]) for c in claims)),
                categories={k: str(v) for k, v in by_type.items()},
                unclassified=str(principal-fees-credited)), claims


def render(info):
    lines = ["# Ethereum trace summary", "", WARNING, "",
             f'Review **{info["review"]}** · Accounting reconciled · Index comparison {info["indexes"]}',
             f'Information as of {info["asOf"]} · Ledger through {info["through"]} · Block {info["block"]}',
             f'Dated evidence **{info["state"]}** · {info["excluded"]} excluded destinations',
             f'Mixed balance flag {info["mixed"]} · Unrelated credit flag {info["unrelated"]}', "",
             "| Selected ETH | Wei |", "|---|---:|"]
    for key in ("principal", "fees", "credited", "unclassified"):
        lines.append(f'| {key.capitalize()} | {info[key]} |')
    lines += ["", f'{info["share"]} of selected principal credited to dated categories. '
              f'{info["confirmed"]} wei on Confirmed final payments.']
    for category, amount in sorted(info["categories"].items()):
        lines.append(f'* {category} · {amount} wei')
    lines += ["", "Fees reduce the selected principal available for allocation. "
              "Credited amounts use traced funds first and include only supported terminal allocations. "
              "Actual coverage is unknown even at zero credited. A category does not prove service use, "
              "control or coin provenance. Holds remain in force.", "",
              "Open summary.json in /evidence with the separately saved summaryPin. "
              "See ledger/REVIEW.md for conflicts and unchecked observations."]
    return "\n".join(lines)+"\n"


def export(out, name, source, review):
    packet = out/"review/packet"
    manifest = parse(read_input(packet/"manifest.json", LIMIT))
    require(manifest["status"] == manifest["observations"][name] == "reconciled", "base review held")

    def bound(path):
        key = name+"/"+path
        data = read_input(packet/key, LIMIT)
        require(sha(data) == manifest["outputs"][key], "changed observation file")
        return parse(data)

    snap = bound("check/snapshot.json")
    trace = bound("trace/incident.json")
    a = snap["accounting"]
    require(snap["status"] == "reconciled" and snap["chainId"] == trace["chainId"] == 1 and
            a["reportSHA256"] == manifest["outputs"][name+"/trace/incident.json"] and
            trace["cutoff"] == a["lastBlock"] and a["asset"] == "ETH", "unsupported trace summary")
    pin = manifest["registryPin"]
    reg = service = None
    if pin is not None:
        require(source is not None, "registry source required")
        raw = read_input(source/"registry.json", 6_000_000)
        require(sha(raw) == pin, "registry changed")
        reg = parse(raw)
        service = bound("services.json")
        require(service["registryPin"] == pin, "different service registry")
    else:
        require(not (packet/name/"services.json").exists(), "orphan service evidence")
    info, claims = evidence(reg, service, snap, review["status"])
    flags = [n["checks"] for origin in trace["originDetails"] for n in origin["nodes"].values()
             if n.get("checks")]
    indexes = review.get("indexes", {})
    info.update(review=review["status"], indexes=indexes.get("status", "not-checked"),
                conflicts=indexes.get("counts", {}).get("conflicting", 0),
                mixed=any(c.get("mixed") for c in flags), unrelated=any(c.get("unrelated") for c in flags),
                asOf=snap["asOf"], through=a["lastBlockTime"], block=a["lastBlock"],
                first=min(c["blockTime"] for c in a["credits"]))
    data = encode(dict(version="trace-summary/1", notice=WARNING, packetPin=manifest["packetPin"],
                       ledgerPin=review["ledgerPin"], registryPin=pin, maxAgeDays=reg and reg["maxAgeDays"],
                       summary=info, destinations=claims, trace=trace))
    if len(data) > LIMIT:
        return dict(traceSummary=info, summaryUnavailable="size-limit")
    with (out/"summary.json").open("xb") as f:
        f.write(data)
    with (out/"SUMMARY.md").open("x") as f:
        f.write(render(info))
    return dict(traceSummary=info, summaryPin=sha(data))
