"""Arbitrum One retrospective source ledger. A filtered stream always stays partial."""
from types import SimpleNamespace

import arb_check as arb
import check_graph
import reconcile as rec
from base_packet import stream
from fetch import digest, encode
from handoff import exact, read_input, sha
from multi_handoff import directory
from reconcile import number, require
from reporting import WARNING, write


def package(root, spec, children):
    exact(spec, "version chainId early evidencePin reportPin supplement", "source packet fields")
    require(spec["chainId"] == arb.CHAIN and type(spec["early"]) is int, "network or cutoff")
    pins = spec["supplement"]
    require(type(pins) is list and len(pins) <= 1000, "supplement bound")
    children(root, {"packet.json", "manifest.json", "labels.json", "history", "report.json", "supplement"})
    directory(root/"history")
    paths = list((root/"history").glob("*.gz"))
    require(len(paths) <= 5000 and all(not p.is_symlink() for p in paths), "unsafe archive")
    children(root/"history", {p.name for p in paths})
    children(root/"supplement", {f"{i:05d}.gz" for i in range(1, len(pins)+1)})
    for name in ["manifest.json", "labels.json"]:
        read_input(root/name)
    pin, data = rec.load(SimpleNamespace(manifest=root/"manifest.json", tape=root/"history",
                                        labels=root/"labels.json", events=None, registry=None))
    require(pin == spec["evidencePin"], "evidence pin")
    manifest = data["manifest"]
    credit = rec.one(manifest["credits"], "one source")
    require(manifest["chainId"] == arb.CHAIN and credit["block"] <= spec["early"] < manifest["cutoff"],
            "scope mismatch")
    report = read_input(root/"report.json", rec.LIMIT)
    require(sha(report) == spec["reportPin"], "report pin")
    return rec.parse(report), data, list(stream(root/"supplement", pins))


def fee(row):
    # The poster gas component is already expressed in child-chain gas.
    gas, parent = row["gasUsed"], row["gasUsedForL1"]
    price = number(row["priceWei"])
    require(type(gas) is type(parent) is int and 0 <= parent <= gas and price > 0 and
            gas * price == number(row["feeWei"]), "receipt fee mismatch")
    return dict(row, parentDataWei=str(parent*price), childExecutionWei=str((gas-parent)*price))


def extra(rows, history, targets):
    """Only accept receipt triples for other inflows. Never supplement the seed or replace a debit."""
    seen = set()
    for row in rows:
        q = row["payload"]
        require(row["provider"] == "dRPC" and row["url"] == arb.RPC and
                row["key"] == digest(encode([arb.RPC, q])) and type(q) is list and len(q) == 3,
                "supplement origin")
        tx = q[0]["params"][0]
        require(tx in targets, "outside scope")
        calls = [("eth_getTransactionByHash", [tx]), ("eth_getTransactionReceipt", [tx]),
                 ("eth_getBlockByNumber", [hex(targets[tx]), False])]
        rec.check(q, [dict(id=i, method=m, params=p, jsonrpc="2.0")
                      for i, (m, p) in enumerate(calls, 1)], "supplement methods")
        require(type(row["status"]) is int, "batch status")
        if row["status"] != 200:
            continue
        values = row["value"]
        require(tx not in seen and type(values) is list and len(values) == 3, "repeated or malformed batch")
        seen.add(tx)
        for request, value in zip(q, values):
            if value is None or type(value) is dict and "error" in value:
                continue
            require(type(value) is dict, "projection")
            history.add(request, value)


def credits(history, other):
    by_tx = {item["tx"]: item["block"] for item in other}
    matches = {}
    for _, blocks in history.pages:
        for b in blocks:
            for tx in b.get("transactions", []):
                h = tx["hash"]
                if h not in by_tx:
                    continue
                n, bh = b["header"]["number"], b["header"]["hash"]
                require(by_tx[h] == n and h not in matches, "credit position")
                expected = [("eth_getTransactionByHash", (h,)), ("eth_getTransactionReceipt", (h,)),
                            ("eth_getBlockByNumber", (hex(n), False))]
                for key in expected:
                    if history.answers.get(key):
                        value = history.rpc(key[0], *key[1])
                        if key[0] == "eth_getBlockByNumber":
                            require(number(value["number"]) == n and value["hash"] == bh, "header conflict")
                        else:
                            require(number(value["blockNumber"]) == n and value["blockHash"] == bh and
                                    number(value["transactionIndex"]) == tx["transactionIndex"], "position")
                            if key[0] == "eth_getTransactionReceipt":
                                require(number(value["status"]) == 1 and value["transactionHash"] == h and
                                        all(value[k] == tx[k] for k in ("from", "to")), "receipt conflict")
                            else:
                                require(value["hash"] == h and rec.flow(value) == rec.flow(tx), "tx conflict")
                bound = all(history.answers.get(key) for key in expected)
                if bound:
                    history.bind(n, bh, tx)
                matches[h] = n, bh, tx["transactionIndex"], bound
    rows = []
    for item in other:
        n, bh, i, bound = matches[item["tx"]]
        direct = item["location"] == "outer"
        rows.append(dict(item, index=i, blockHash=bh, outerBound=bound,
                         evidence="Confirmed" if direct and bound else "Probable",
                         lineage="external" if direct else "ancestors-unverified"))
    return rows


def boundaries(records, account, heights):
    methods = {"eth_getBalance": "balance", "eth_getTransactionCount": "nonce", "eth_getCode": "hasCode"}
    points = {n: dict(height=n, balance=None, nonce=None, hasCode=None, unavailable=[]) for n in heights}
    for row in records:
        q = row.get("payload")
        if (row["provider"] != "dRPC" or type(q) is not dict or q.get("method") not in methods):
            continue
        wallet, tag = q["params"]
        if wallet != account or number(tag) not in points:
            continue
        require(row["url"] == arb.RPC and tag == hex(number(tag)), "state source")
        point, field = points[number(tag)], methods[q["method"]]
        value = row.get("value")
        if row["status"] != 200 or value is None or type(value) is dict and "error" in value:
            require(type(row["status"]) is int, "status")
            point["unavailable"].append(dict(field=field, http=row["status"]))
            continue
        if field == "hasCode":
            require(type(value) is bool, "code projection")
        else:
            value = number(value)
            if field == "balance":
                value = str(value)
        require(point[field] in (None, value), "state disagreement")
        point[field] = value
    return points


def state(a, b, rows, net, need):
    matched = residual = None
    if rows and ((a["nonce"] is not None and rows[0]["nonce"] != a["nonce"]) or
                 (b["nonce"] is not None and rows[-1]["nonce"]+1 != b["nonce"])):
        matched = False
    if None not in (a["nonce"], b["nonce"]):
        matched = (b["nonce"] - a["nonce"] == len(rows) and
                   all(r["nonce"] == a["nonce"]+i for i, r in enumerate(rows)))
    if None not in (a["balance"], b["balance"]):
        residual = int(b["balance"]) - int(a["balance"]) - net
    issues = []
    if matched is None:
        issues.append("nonce-boundary-missing")
    elif not matched:
        issues.append("nonce-conflict")
    if residual is None:
        issues.append("balance-boundary-missing")
    elif residual:
        issues.append("balance-conflict")
    if a["balance"] is not None and int(a["balance"]) < need:
        issues.append("interim-funding-conflict")
    if True in (a["hasCode"], b["hasCode"]):
        issues.append("code-unsupported")
    elif None in (a["hasCode"], b["hasCode"]):
        issues.append("code-boundary-missing")
    return dict(opening=a, closing=b, nonceMatched=matched,
                residualWei=None if residual is None else str(residual)), issues


def observed(credit, others, debits):
    """Net at transaction boundaries plus the value needed before any same-payment return."""
    moves = {}
    seen = set()
    for row in [credit, *others, *debits]:
        slot = row["block"], row["index"]
        tx = row["tx"]
        entry = moves.setdefault(slot, dict(tx=tx, incoming=0, gross=0, cost=0))
        loc = row.get("location", "debit" if "grossWei" in row else "seed")
        require(entry["tx"] == tx and (tx, loc) not in seen, "duplicate event or position")
        seen.add((tx, loc))
        if "grossWei" in row:
            entry.update(gross=number(row["grossWei"]), cost=number(row["feeWei"]))
        else:
            entry["incoming"] += number(row["raw"] if row is credit else row["wei"])
    running = need = 0
    for slot in sorted(moves):
        row = moves[slot]
        running -= row["gross"]
        need = max(need, -running)
        running += row["incoming"] - row["cost"]
        need = max(need, -running)
    return running, need


TOTALS = ("selectedPrincipalWei", "selectedFeesWei", "selectedUnresolvedWei", "selectedAtSourceWei",
          "grossPaymentsWei", "senderFeesWei", "parentDataWei", "childExecutionWei",
          "otherObservedWei", "confirmedOtherWei", "unconfirmedOtherWei", "observedNetWei")


def snapshot(end, result, others, seed, events, cap, points):
    credit = result["credit"]
    out = [fee(row) for row in result["observedDebits"] if row["block"] <= end]
    incoming = [r for r in others if r["block"] <= end]
    selected = [r for r in events if r["block"] <= end]
    pieces, _, _, fees, _, _ = check_graph.replay([seed], selected, cap)
    allocated = {p["tx"]: p["amount"] for p in pieces}
    require(all(int(d["allocatedWei"]) == allocated.get(d["tx"], 0) for d in out), "prefix allocation")
    principal = int(credit["raw"])
    forwarded = sum(allocated.values())
    remaining = principal - forwarded - fees[1]
    require(remaining >= 0, "selected underflow")
    net, need = observed(credit, incoming, out)
    boundary, reasons = state(points[credit["block"]-1], points[end], out, net, need)
    held = any(i.endswith(("conflict", "unsupported")) for i in reasons)
    reasons.extend(["single-internal-credit-source", "downstream-unverified"])
    if any(not r["outerBound"] for r in incoming):
        reasons.append("other-receipts-unavailable")
    if any(r["lineage"] != "external" for r in incoming):
        reasons.append("other-internal-lineage-unknown")
    other = sum(int(i["wei"]) for i in incoming)
    direct = sum(int(i["wei"]) for i in incoming if i["evidence"] == "Confirmed")
    totals = dict(selectedPrincipalWei=principal, selectedFeesWei=fees[1], selectedUnresolvedWei=forwarded,
                  selectedAtSourceWei=remaining, grossPaymentsWei=sum(int(d["grossWei"]) for d in out),
                  senderFeesWei=sum(int(d["feeWei"]) for d in out),
                  parentDataWei=sum(int(d["parentDataWei"]) for d in out),
                  childExecutionWei=sum(int(d["childExecutionWei"]) for d in out),
                  otherObservedWei=other, confirmedOtherWei=direct, unconfirmedOtherWei=other-direct,
                  observedNetWei=net)
    require(net == principal + other - totals["grossPaymentsWei"] - totals["senderFeesWei"], "ledger net")
    return dict(version="arb-source-snapshot/1", notice=WARNING, chainId=arb.CHAIN, through=end,
                status="held" if held else "partial", reasons=reasons, unit="ETH wei", boundary=boundary,
                selectedCredit=credit, seedConfidence=result["seedConfidence"], observedDebits=out,
                otherObservedCredits=incoming, fundingNeededForObservedSequenceWei=str(need),
                totals={k: str(totals[k]) for k in TOTALS})


def pair(data, report, rows, early):
    result = check_graph.graph(report, data)
    scope = data["manifest"]
    source, end = scope["credits"][0], scope["cutoff"]
    history = arb.Archive(data["history"], source, end)
    seed, hit, tx = history.credit(source)
    events, _, others, _ = history.activity(seed, hit, tx, end)
    extra(rows, history, {x["tx"]: x["block"] for x in others if not x["samePayment"]})
    enriched = credits(history, others)
    points = boundaries(data["history"], seed["to"], [seed["block"]-1, early, end])
    return [snapshot(n, result, enriched, seed, events, scope["maxHops"], points) for n in (early, end)]


def render(rows, diff):
    lines = ["# Arbitrum One source review", "", WARNING, "", "ETH in wei. Historical account observations only.",
             "The same selected credit appears in both windows. Never add the two columns.",
             "Selected funds leave first. Payments precede fees under the frozen allocation convention.",
             "This cannot establish coin identity, ownership, downstream arrival or complete history.",
             "Parent data gas is included in the receipt fee. No second parent charge is added.",
             "Observed net includes all recorded inflows, including unverified internal legs.",
             "Funding needed is conditional on this sequence alone. Opening balance and residual",
             "remain unknown where boundary evidence is missing. An earlier cutoff is a retrospective",
             "prefix of the later history. No source publication time is established.", ""]
    if diff["delta"]:
        lines += ["| Wei | Early | Update | Change |", "|---|---:|---:|---:|"]
        for k, change in diff["delta"].items():
            lines.append(f'| {k} | {rows[0]["totals"][k]} | {rows[1]["totals"][k]} | {change} |')
    else:
        lines.append("Comparison held. No zero baseline assumed.")
    for r in rows:
        lines += ["", f'## Through {r["through"]} · {r["status"]}', ", ".join(r["reasons"])]
        if "totals" in r:
            lines += [f'Funding needed for the observed sequence · {r["fundingNeededForObservedSequenceWei"]} wei.',
                      f'Balance residual · {r["boundary"]["residualWei"] or "unknown"}.',
                      f'Probable internal credit · {r["selectedCredit"]["movementId"]}']
            for p in r["observedDebits"]:
                h = p["tx"]
                lines.append(f'- Confirmed payment [{h}](https://arbiscan.io/tx/{h}) · '
                             f'{p["grossWei"]} gross · {p["allocatedWei"]} selected · {p["feeWei"]} fee')
    return "\n".join(lines)+"\n"


def build(root, stage, spec, pin, children, inventory):
    report, data, supplement = package(root, spec, children)
    ends = [spec["early"], data["manifest"]["cutoff"]]
    require(all(type(n) is int and 0 < n < 2**63 for n in ends), "invalid heights")
    try:
        rows = pair(data, report, supplement, spec["early"])
    except (ValueError, TypeError, LookupError, AttributeError):
        rows = [dict(version="arb-source-snapshot/1", notice=WARNING, chainId=arb.CHAIN,
                     through=n, reasons=["conflicting-or-unsupported-evidence"], status="held") for n in ends]
    names = ("early", "update")
    states = {name: row["status"] for name, row in zip(names, rows)}
    status = "held" if "held" in states.values() else "partial"
    pins = []
    for name, row in zip(names, rows):
        target = stage/name/"check"
        target.mkdir(parents=True)
        write(target/"snapshot.json", dict(row, packetPin=pin, previousSnapshot=pins[-1] if pins else None))
        pins.append(sha((target/"snapshot.json").read_bytes()))
        write(stage/name/"decision.json", dict(version="arb-source-decision/1", notice=WARNING,
              through=row["through"], status=row["status"], reasons=row["reasons"],
              packetPin=pin, evidencePin=spec["evidencePin"], reportPin=spec["reportPin"],
              historicalAvailability="unknown", extraAttempts=len(supplement)))
    delta = None
    if status != "held":
        a, b = rows
        delta = {k: str(int(b["totals"][k])-int(a["totals"][k])) for k in TOTALS}
    diff = dict(version="arb-source-comparison/1", notice=WARNING, chainId=arb.CHAIN, packetPin=pin,
                status=status, snapshotPins=pins, cutoffs=ends, delta=delta, observations=states)
    write(stage/"comparison.json", diff)
    (stage/"comparison.md").write_text(render(rows, diff))
    (stage/"REVIEW.md").write_text(f'# Historical Arbitrum One review · {status}\n\n{WARNING}\n\n'
        'See comparison.md and each check/snapshot.json. This profile never certifies complete '
        'account history or downstream endpoints. No terminal share established.\n')
    write(stage/"manifest.json", dict(version="arb-source-review/1", packetPin=pin, notice=WARNING,
          status=status, observations=states, outputs=inventory(stage)))
    return status
